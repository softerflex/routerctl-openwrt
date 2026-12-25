// VPN Subscriptions & URI/Xray Parser: SSRF allowlist, safe TLS insecure flag, broken-sub resilience
import * as fs from "fs";
import * as util from "/usr/lib/routerctl/core/util.uc";
import * as lock from "/usr/lib/routerctl/core/lock.uc";
import * as store from "/usr/lib/routerctl/core/store.uc";
import * as net from "/usr/lib/routerctl/core/net.uc";
import * as proc from "/usr/lib/routerctl/core/proc.uc";
import * as pool from "/usr/lib/routerctl/domains/vpn/pool.uc";

const MARK_VPN      = 1073741824;
const MAX_SUB_BYTES = 2097152;
const MAX_REDIRECTS = 3;

function parse_query(qs) {
	let q = {};
	if (!qs) return q;
	for (let pair in split(qs, "&")) {
		let idx = index(pair, "=");
		if (idx >= 0) q[util.urldecode(substr(pair, 0, idx))] = util.urldecode(substr(pair, idx + 1));
		else if (pair) q[util.urldecode(pair)] = "";
	}
	return q;
}

function sanitize_tag(t) {
	t = trim(replace("" + (t ?? ""), /[\r\n"`'\\]/g, " "));
	return (length(t) > 64) ? substr(t, 0, 64) : (t || "Server");
}

function slugify_id(title, existing_ids) {
	let s = replace(replace(lc(replace(trim("" + (title ?? "")), /[^A-Za-z0-9]+/g, "_")), /^_+/, ""), /_+$/, "");
	if (length(s) < 2) s = "sub";
	if (length(s) > 20) s = substr(s, 0, 20);
	let cand = s, n = 2;
	while (existing_ids[cand]) { cand = s + "_" + n; n++; }
	return cand;
}

function str_or_null(v) {
	if (v == null) return null;
	let s = trim("" + v);
	return (length(s) > 0 && s != "0") ? s : null;
}

export function is_valid_hwid(hwid) {
	return !!match("" + (hwid ?? ""), /^[A-Za-z0-9._-]{0,128}$/);
};

export function validate_sub_url(url) {
	return net.validate_url(url, {
		schemes: ["https"], allowed_ports: net.SUB_ALLOWED_PORTS,
		allow_ipv4_literal: true, resolve: true, direct_dns_fallback: true
	});
};

function decode_b64_safe(s) {
	let clean = replace(replace(replace("" + (s ?? ""), /\s+/g, ""), "-", "+"), "_", "/");
	let rem = length(clean) % 4;
	if (rem == 2) clean += "==";
	else if (rem == 3) clean += "=";
	try { return b64dec(clean); } catch (e) { return null; }
}

function build_xhttp_transport(xs, extra) {
	let tr = { type: "xhttp", mode: (xs?.mode && xs.mode != "") ? xs.mode : "auto", path: (xs?.path && xs.path != "") ? xs.path : "/" };
	if (xs?.host && xs.host != "") tr.host = xs.host;
	let ex = (type(extra) == "object") ? extra : ((type(xs?.extra) == "object") ? xs.extra : null);
	if (ex) {
		if (type(ex.headers) == "object" && length(keys(ex.headers)) > 0) tr.headers = ex.headers;
		let map_str = [
			["xPaddingBytes","x_padding_bytes"], ["xPaddingKey","x_padding_key"], ["xPaddingPlacement","x_padding_placement"],
			["xPaddingMethod","x_padding_method"], ["seqPlacement","seq_placement"], ["seqKey","seq_key"],
			["uplinkDataPlacement","uplink_data_placement"], ["uplinkDataKey","uplink_data_key"],
			["scMaxEachPostBytes","sc_max_each_post_bytes"], ["scMinPostsIntervalMs","sc_min_posts_interval_ms"],
			["scStreamUpServerSecs","sc_stream_up_server_secs"]
		];
		for (let kv in map_str) { let v = str_or_null(ex[kv[0]]); if (v) tr[kv[1]] = v; }
		let sp = str_or_null(ex.sessionPlacement || ex.sessionIDPlacement); if (sp) tr.session_placement = sp;
		let sk = str_or_null(ex.sessionKey || ex.sessionIDKey); if (sk) tr.session_key = sk;
		if (ex.xPaddingObfsMode) tr.x_padding_obfs_mode = true;
		if (int(ex.uplinkChunkSize || 0) > 0) tr.uplink_chunk_size = int(ex.uplinkChunkSize);
		let sb = str_or_null(ex.scMaxBufferedPosts); if (sb) tr.sc_max_buffered_posts = int(sb);
		if (ex.noGRPCHeader) tr.no_grpc_header = true;
		if (type(ex.xmux) == "object") {
			let xm = {};
			for (let kv in [["maxConcurrency","max_concurrency"],["maxConnections","max_connections"],["cMaxReuseTimes","c_max_reuse_times"],["hMaxRequestTimes","h_max_request_times"],["hMaxReusableSecs","h_max_reusable_secs"]]) {
				let v = str_or_null(ex.xmux[kv[0]]); if (v) xm[kv[1]] = v;
			}
			if (int(ex.xmux.hKeepAlivePeriod || 0) > 0) xm.h_keep_alive_period = int(ex.xmux.hKeepAlivePeriod);
			if (length(keys(xm)) > 0) tr.xmux = xm;
		}
	}
	return tr;
}

export function parse_uri(uri, opts) {
	let allow_ins = !!(type(opts) == "object" && opts.allow_insecure === true);
	uri = trim(replace("" + (uri ?? ""), "\r", ""));
	if (!uri) return null;
	let frag = "", hi = index(uri, "#");
	if (hi >= 0) { frag = util.urldecode(substr(uri, hi + 1)); uri = substr(uri, 0, hi); }
	let qstr = "", qi = index(uri, "?");
	if (qi >= 0) { qstr = substr(uri, qi + 1); uri = substr(uri, 0, qi); }
	let q = parse_query(qstr), si = index(uri, "://");
	if (si < 0) return null;
	let scheme = lc(substr(uri, 0, si)), rest = substr(uri, si + 3), ai = index(rest, "@");
	if (ai < 0) return null;
	let auth = util.urldecode(substr(rest, 0, ai)), hp = substr(rest, ai + 1);
	let sl = index(hp, "/"); if (sl >= 0) hp = substr(hp, 0, sl);

	let host = hp, port = 443;
	if (substr(hp, 0, 1) == "[") {
		let br = index(hp, "]"); if (br < 0) return null;
		host = substr(hp, 1, br - 1);
		let col = index(hp, ":", br); if (col >= 0) port = int(substr(hp, col + 1)) || 443;
	} else {
		let col = index(hp, ":");
		if (col >= 0) { host = substr(hp, 0, col); port = int(substr(hp, col + 1)) || 443; }
	}
	if (!host || host == "0.0.0.0" || host == "cloud.mock") return null;
	let tag = sanitize_tag(frag || (host + ":" + port));
	let ins_req = (q.allowInsecure == "1" || q.insecure == "1");

	if (scheme == "vless") {
		let net_t = lc(q.type || "tcp"), sec = lc(q.security || "none");
		let ob = { type: "vless", tag: tag, server: host, server_port: port, uuid: auth, routing_mark: MARK_VPN };
		if (q.flow && net_t == "tcp") ob.flow = q.flow;
		if (sec == "reality") {
			ob.tls = { enabled: true, server_name: q.sni || host, utls: { enabled: true, fingerprint: q.fp || "chrome" },
				reality: { enabled: true, public_key: q.pbk || "", short_id: q.sid || "" } };
		} else if (sec == "tls") {
			ob.tls = { enabled: true, server_name: q.sni || host, utls: { enabled: true, fingerprint: q.fp || "chrome" } };
			if (q.alpn) ob.tls.alpn = split(q.alpn, ",");
			if (ins_req && allow_ins) ob.tls.insecure = true;
		}
		if (net_t == "xhttp" || net_t == "splithttp") {
			let ex = null; if (q.extra) { try { ex = json(q.extra); } catch (e) {} }
			ob.transport = build_xhttp_transport({ mode: q.mode || "auto", host: q.host || "", path: q.path || "/" }, ex);
		} else if (net_t == "ws") {
			ob.transport = { type: "ws", path: q.path || "/" };
			if (q.host) ob.transport.headers = { Host: q.host };
		} else if (net_t == "grpc") ob.transport = { type: "grpc", service_name: q.serviceName || "" };
		else if (net_t == "httpupgrade") {
			ob.transport = { type: "httpupgrade", path: q.path || "/" };
			if (q.host) ob.transport.host = q.host;
		} else if (net_t != "tcp" && net_t != "raw") return null;

		let dk = "vless|" + net_t + "|" + host + "|" + port + "|" + (ob.tls?.server_name || "") + "|" +
			(ob.tls?.reality?.public_key || "") + "|" + (ob.tls?.reality?.short_id || "") + "|" +
			(ob.transport?.path || "") + "|" + (ob.transport?.host || "");
		return { ob: ob, dedup: dk, insecure: ins_req };
	}
	if (scheme == "hysteria2" || scheme == "hy2") {
		let ob = {
			type: "hysteria2", tag: tag, server: host, server_port: port, password: auth, routing_mark: MARK_VPN,
			tls: { enabled: true, server_name: q.sni || host, alpn: q.alpn ? split(q.alpn, ",") : ["h3"] }
		};
		if (ins_req && allow_ins) ob.tls.insecure = true;
		if (q.obfs && q.obfs != "none") ob.obfs = { type: q.obfs, password: q["obfs-password"] || "" };
		return { ob: ob, dedup: "hysteria2|" + host + "|" + port + "|" + ob.tls.server_name, insecure: ins_req };
	}
	return null;
};

function convert_xray_item(item, allow_ins) {
	let rem = sanitize_tag(item?.remarks || "");
	if (!rem || index(rem, "⬇️") >= 0 || index(rem, "ℹ️") >= 0) return null;
	let o = null;
	for (let x in (item?.outbounds || [])) {
		if (x && x.protocol && !(x.protocol in ["freedom", "blackhole", "dns"])) { o = x; break; }
	}
	if (!o) return null;
	let p = lc(o.protocol || ""), st = o.streamSettings || {}, net_t = lc(st.network || "tcp"), sec = lc(st.security || "none");

	if (p == "vless") {
		let vn = o?.settings?.vnext?.[0];
		if (!vn || !vn.address || vn.address == "0.0.0.0" || vn.address == "cloud.mock") return null;
		let usr = vn.users?.[0] || {};
		if (!usr.id) return null;
		let ob = { type: "vless", tag: rem, server: vn.address, server_port: int(vn.port || 443), uuid: usr.id, routing_mark: MARK_VPN };
		if (usr.flow && (net_t == "tcp" || net_t == "raw")) ob.flow = usr.flow;
		let ins_req = false;
		if (sec == "tls") {
			let ts = st.tlsSettings || {};
			ob.tls = { enabled: true, server_name: ts.serverName || vn.address, utls: { enabled: true, fingerprint: ts.fingerprint || "firefox" } };
			if (type(ts.alpn) == "array" && length(ts.alpn) > 0) ob.tls.alpn = ts.alpn;
			ins_req = !!ts.allowInsecure;
			if (ins_req && allow_ins) ob.tls.insecure = true;
		} else if (sec == "reality") {
			let rs = st.realitySettings || {};
			ob.tls = { enabled: true, server_name: rs.serverName || vn.address, utls: { enabled: true, fingerprint: rs.fingerprint || "firefox" },
				reality: { enabled: true, public_key: rs.publicKey || "", short_id: rs.shortId || "" } };
		} else return null;

		if (net_t == "xhttp" || net_t == "splithttp") {
			let xs = st.xhttpSettings || st.splithttpSettings || {};
			ob.transport = build_xhttp_transport(xs, xs.extra);
		} else if (net_t == "ws") {
			let ws = st.wsSettings || {};
			ob.transport = { type: "ws", path: ws.path || "/" };
			if (type(ws.headers) == "object" && length(keys(ws.headers)) > 0) ob.transport.headers = ws.headers;
			else if (ws.host) ob.transport.headers = { Host: ws.host };
		} else if (net_t == "grpc") ob.transport = { type: "grpc", service_name: st.grpcSettings?.serviceName || "" };
		else if (net_t != "tcp" && net_t != "raw") return null;

		let dk = "vless|" + net_t + "|" + vn.address + "|" + ob.server_port + "|" + (ob.tls?.server_name || "") + "|" +
			(ob.tls?.reality?.public_key || "") + "|" + (ob.tls?.reality?.short_id || "") + "|" +
			(ob.transport?.path || "") + "|" + (ob.transport?.host || "");
		return { ob: ob, dedup: dk, insecure: ins_req };
	}
	if (p == "hysteria" || p == "hysteria2") {
		let hs = st.hysteriaSettings || {}, ts = st.tlsSettings || {};
		let addr = o?.settings?.address || "", port = int(o?.settings?.port || 443), pw = hs.auth || o?.settings?.auth || "";
		if (!addr || !pw || addr == "0.0.0.0") return null;
		let ins_req = !!ts.allowInsecure;
		let ob = {
			type: "hysteria2", tag: rem, server: addr, server_port: port, password: pw, routing_mark: MARK_VPN,
			tls: { enabled: true, server_name: ts.serverName || addr, alpn: (type(ts.alpn) == "array" && length(ts.alpn) > 0) ? ts.alpn : ["h3"] }
		};
		if (ins_req && allow_ins) ob.tls.insecure = true;
		return { ob: ob, dedup: "hysteria2|" + addr + "|" + port + "|" + ob.tls.server_name, insecure: ins_req };
	}
	return null;
}

// Parse raw subscription payload (exposed cleanly for broken-sub resilience testing!)
export function parse_payload(body, opts) {
	let allow_ins = !!(type(opts) == "object" && opts.allow_insecure === true);
	let trimmed = trim("" + (body ?? ""));
	if (!trimmed) return { ok: false, err: "Пустой ответ подписки" };
	if (match(lc(substr(trimmed, 0, 128)), /^(<!doctype\s+html|<html[\s>])/)) {
		return { ok: false, err: "Сервер вернул HTML-страницу вместо подписки" };
	}
	let parsed = [], seen = {};
	if (substr(trimmed, 0, 1) == "[") {
		let arr = null;
		try { arr = json(trimmed); } catch (e) { return { ok: false, err: "Некорректный JSON подписки" }; }
		if (type(arr) != "array") return { ok: false, err: "Некорректный JSON-массив подписки" };
		for (let item in arr) {
			let conv = convert_xray_item(item, allow_ins);
			if (!conv || seen[conv.dedup]) continue;
			seen[conv.dedup] = true;
			push(parsed, { ob: conv.ob, insecure: !!conv.insecure });
		}
	} else {
		if (index(trimmed, "vless://") < 0 && index(trimmed, "hysteria2://") < 0 && index(trimmed, "hy2://") < 0) {
			let dec = decode_b64_safe(trimmed);
			if (dec) trimmed = dec;
		}
		for (let line in split(trimmed, "\n")) {
			let p = parse_uri(line, { allow_insecure: allow_ins });
			if (!p || seen[p.dedup]) continue;
			seen[p.dedup] = true;
			push(parsed, { ob: p.ob, insecure: !!p.insecure });
		}
	}
	if (length(parsed) == 0) return { ok: false, err: "Нет поддерживаемых серверов в ответе" };
	return { ok: true, items: parsed };
};

function curl_fetch_checked(url, hdr_cmd, use_socks, tmp, hdr_file) {
	let cur_url = url;
	for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
		let v = validate_sub_url(cur_url);
		if (!v.ok) return { ok: false, blocked: !!v.blocked, http_code: "000", err: v.err };
		if (!v.ip || !util.is_valid_ipv4(v.ip)) {
			return { ok: false, blocked: true, http_code: "000", err: "Нет публичного IPv4-адреса для хоста" };
		}
		fs.unlink(tmp); fs.unlink(hdr_file);
		let pxy = use_socks ? "--socks5 127.0.0.1:10808 " : "";
		let rsv = (v.host && v.host != v.ip) ? ("--resolve " + util.shell_quote(v.host + ":" + (v.port || 443) + ":" + v.ip) + " ") : "";
		let cmd = "curl -4 -s " + pxy + rsv + "--proto =https --proto-redir =https --max-redirs 0 --max-filesize " + MAX_SUB_BYTES +
			" --connect-timeout 4 --max-time 8 " + hdr_cmd + " -D " + util.shell_quote(hdr_file) +
			" -o " + util.shell_quote(tmp) + " -w '%{http_code}' " + util.shell_quote(v.url);
		let rc_http = trim(proc.sh_exec(cmd).out) || "000";
		if (rc_http == "200") {
			let st = fs.stat(tmp);
			if (st && st.size > MAX_SUB_BYTES) return { ok: false, http_code: "413", err: "Размер ответа подписки превышает 2 МБ" };
			return { ok: true, http_code: "200" };
		}
		if ((rc_http in ["301", "302", "303", "307", "308"]) && hop < MAX_REDIRECTS) {
			let loc = "";
			for (let hl in split(fs.readfile(hdr_file) || "", "\n")) {
				let lm = match(trim(replace(hl, "\r", "")), /^[Ll]ocation:\s*(.+)$/);
				if (lm) { loc = trim(lm[1]); break; }
			}
			if (!loc) return { ok: false, http_code: rc_http, err: "HTTP " + rc_http };
			cur_url = (substr(loc, 0, 2) == "//") ? ("https:" + loc) : ((substr(loc, 0, 1) == "/") ? ("https://" + v.authority + loc) : loc);
			continue;
		}
		return { ok: false, http_code: rc_http, err: "HTTP " + rc_http };
	}
	return { ok: false, http_code: "310", err: "Слишком много редиректов" };
}

function fetch_sub_once(url, hwid) {
	if (hwid && !is_valid_hwid(hwid)) return { ok: false, http_code: "400", err: "Некорректный формат HWID" };
	let v0 = validate_sub_url(url);
	if (!v0.ok) return { ok: false, blocked: !!v0.blocked, http_code: "000", err: v0.err };
	let base = util.ensure_dir(util.RUN_DIR + "/tmp", util.MODE_DIR_700) || "/tmp";
	let rnd = util.random_hex(4) || "0";
	let tmp = base + "/rctl_sub_" + rnd + ".dat", hdr_file = base + "/rctl_sub_" + rnd + ".hdr";
	let hdr_cmd = "-A 'Throne/1.4.5'" + (hwid ? (" -H " + util.shell_quote("x-hwid: " + hwid) + " -H 'x-device-os: Windows' -H 'x-ver-os: 11' -H 'x-device-model: PC'") : "");

	let body = "", fres = null, err = null;
	try {
		if (index(fs.readfile("/proc/net/tcp") || "", ":2A38 ") >= 0) fres = curl_fetch_checked(v0.url, hdr_cmd, true, tmp, hdr_file);
		if ((!fres || !fres.ok) && !(fres && fres.blocked)) fres = curl_fetch_checked(v0.url, hdr_cmd, false, tmp, hdr_file);
		if (fres && fres.ok) body = fs.readfile(tmp) || "";
	} catch (e) { err = e; }
	fs.unlink(tmp); fs.unlink(hdr_file);
	if (err != null) return { ok: false, http_code: "000", err: "" + err };
	if (!fres || !fres.ok) return { ok: false, blocked: !!fres?.blocked, http_code: fres?.http_code || "000", err: fres?.err || "HTTP 000" };
	let parsed = parse_payload(body);
	if (!parsed.ok) return { ok: false, http_code: "200", err: parsed.err };
	return { ok: true, http_code: "200", items: parsed.items };
}

function fetch_sub(sub) {
	let st = store.load_state(), eff_hwid = trim("" + (sub.hwid || st.default_hwid || ""));
	if (eff_hwid && !is_valid_hwid(eff_hwid)) eff_hwid = "";
	let res = fetch_sub_once(sub.url || "", eff_hwid);
	if (!res.ok && !res.blocked && eff_hwid && (res.http_code in ["400", "401", "403", "404"])) {
		let fb = fetch_sub_once(sub.url || "", "");
		if (fb.ok) return fb;
	}
	return res;
}

function merge_sub_results_locked(fetched, any_ok, report) {
	let data = store.load_servers(), cur_subs = data.subscriptions || [];
	let old_auto = {}, had_prof = {}, old_prof_auto = {};
	for (let s in (data.servers || [])) {
		let p = s.profile || "custom";
		old_auto[s.tag] = !!s.in_auto;
		had_prof[p] = true;
		if (s.in_auto) old_prof_auto[p] = (old_prof_auto[p] || 0) + 1;
	}
	let updated_map = {};
	for (let sub in cur_subs) {
		if (!(sub.id in fetched)) continue;
		let res = fetched[sub.id];
		if (!res.ok || type(res.items) != "array" || length(res.items) == 0) {
			// Broken-subscription resilience: NEVER wipe existing servers!
			sub.last_status = "ERR: " + (res.err || "Пустой ответ");
			continue;
		}
		let is_new = !had_prof[sub.id], list = [], matched = 0;
		for (let i = 0; i < length(res.items); i++) {
			let ob = res.items[i].ob;
			let ia = (ob.tag in old_auto) ? old_auto[ob.tag] : (is_new ? (i < 8) : false);
			if (ia) matched++;
			let srv = { tag: ob.tag, profile: sub.id, in_auto: ia, outbound: ob };
			if (res.items[i].insecure) srv.insecure = true;
			push(list, srv);
		}
		if (!is_new && (old_prof_auto[sub.id] || 0) > 0 && matched == 0) {
			let cap = (length(list) < 8) ? length(list) : 8;
			for (let i = 0; i < cap; i++) list[i].in_auto = true;
		}
		updated_map[sub.id] = list;
		sub.last_update = time();
		sub.last_status = "OK (" + length(list) + ")";
	}

	let by_prof = {}, prof_order = [];
	for (let sub in cur_subs) { push(prof_order, sub.id); if (updated_map[sub.id]) by_prof[sub.id] = updated_map[sub.id]; }
	for (let s in (data.servers || [])) {
		let p = s.profile || "custom";
		if (updated_map[p]) continue;
		if (!by_prof[p]) { by_prof[p] = []; if (!(p in prof_order)) push(prof_order, p); }
		push(by_prof[p], s);
	}
	let new_srvs = [], used = {};
	for (let p in prof_order) {
		for (let s in (by_prof[p] || [])) {
			let tag = s.tag, base = tag, n = 2;
			while (used[tag]) { tag = base + " #" + n; n++; }
			s.tag = tag; s.outbound.tag = tag; used[tag] = true;
			push(new_srvs, s);
		}
	}
	let changed = (sprintf("%J", data.servers || []) != sprintf("%J", new_srvs));
	data.servers = new_srvs;
	data.subscriptions = cur_subs;
	store.save_servers(data);
	if (changed) pool.reconcile_vpn_refs();
	if (any_ok) util.syslog("routerctl-sub", "info", "Updated subscriptions (total=" + length(new_srvs) + ")");
	return { ok: true, any_ok: any_ok, changed: changed, total: length(new_srvs), report: report };
}

export function update_subs(target_id, prefetched, job_ctx) {
	let run_inner = function() {
		let snap = store.load_servers(), subs = snap.subscriptions || [];
		if (length(subs) == 0) return { ok: true, changed: false, total: length(snap.servers || []), report: [], empty: true };
		let fetched = {}, report = [], any_ok = false, targets = [];
		for (let sub in subs) {
			if (target_id && sub.id != target_id) continue;
			if (!target_id && sub.auto_update == false) continue;
			push(targets, sub);
		}
		for (let i = 0; i < length(targets); i++) {
			if (job_ctx && job_ctx.is_cancelled()) break;
			let sub = targets[i];
			if (job_ctx) job_ctx.progress(i, length(targets), "Обновление " + (sub.title || sub.id));
			let res = (prefetched && prefetched[sub.id]) ? prefetched[sub.id] : fetch_sub(sub);
			fetched[sub.id] = res;
			if (!res.ok) {
				push(report, { id: sub.id, title: sub.title || sub.id, ok: false, err: res.err });
				util.syslog("routerctl-sub", "warning", "Update failed for " + sub.id + ": " + res.err);
			} else {
				any_ok = true;
				push(report, { id: sub.id, title: sub.title || sub.id, ok: true, count: length(res.items) });
			}
		}
		let out = lock.with_lock("state.lock", function() {
			return merge_sub_results_locked(fetched, any_ok, report);
		}, { reentrant: true });
		if (job_ctx) job_ctx.progress(length(targets), length(targets), "Готово");
		return out;
	};
	return lock.with_lock("sub-update.lock", run_inner, { reentrant: true });
};

// Atomic add_sub: fetches FIRST, then inserts sub + servers in ONE state.lock transaction (fixes P0-6!)
export function add_sub(title, url, hwid) {
	let vu = validate_sub_url(trim("" + (url ?? "")));
	if (!vu.ok) return { ok: false, status: vu.blocked ? 422 : 400, code: vu.blocked ? "SSRF_BLOCKED" : "INVALID_URL", err: vu.err };
	title = trim(replace("" + (title ?? ""), /[\r\n]/g, " "));
	hwid = trim("" + (hwid ?? ""));
	if (!is_valid_hwid(hwid)) return { ok: false, status: 422, code: "INVALID_HWID", err: "HWID может содержать только латинские буквы, цифры и . _ -" };

	let res = fetch_sub({ url: vu.url, hwid: hwid });
	if (!res.ok) return { ok: false, status: res.blocked ? 422 : 502, code: res.blocked ? "SSRF_BLOCKED" : "FETCH_FAILED", err: "Не удалось загрузить подписку: " + res.err };

	return lock.with_lock("state.lock", function() {
		let data = store.load_servers(), ex = {};
		for (let sb in data.subscriptions) ex[sb.id] = true;
		if (!title) title = "Подписка " + (length(data.subscriptions) + 1);
		let id = slugify_id(title, ex);
		let sub = { id: id, title: title, url: vu.url, hwid: hwid, auto_update: true, last_update: time(), last_status: "OK (" + length(res.items) + ")" };
		push(data.subscriptions, sub);
		if (!store.save_servers(data)) return { ok: false, status: 500, code: "IO_ERROR", err: "Не удалось сохранить подписку" };
		let pref = { [id]: res };
		let rep = [{ id: id, title: title, ok: true, count: length(res.items) }];
		let upd = merge_sub_results_locked(pref, true, rep);
		return { ok: true, id: id, title: title, count: length(res.items), total: upd.total, report: upd.report };
	}, { reentrant: true });
};

export function del_sub(id) {
	id = trim("" + (id ?? ""));
	if (!id) return { ok: false, status: 422, code: "INVALID_PARAMS", err: "Укажите id подписки" };
	return lock.with_lock("state.lock", function() {
		let data = store.load_servers(), new_subs = [], new_srvs = [], rem_sub = false, rem_srvs = 0;
		for (let sb in data.subscriptions) { if (sb.id == id) rem_sub = true; else push(new_subs, sb); }
		for (let s in data.servers) { if ((s.profile || "custom") == id) rem_srvs++; else push(new_srvs, s); }
		if (!rem_sub && rem_srvs == 0) return { ok: false, status: 404, code: "NOT_FOUND", err: "Подписка не найдена: " + id };
		data.subscriptions = new_subs; data.servers = new_srvs;
		if (!store.save_servers(data)) return { ok: false, status: 500, code: "IO_ERROR", err: "Не удалось удалить подписку" };
		pool.reconcile_vpn_refs();
		return { ok: true, id: id, removed_servers: rem_srvs, remaining_servers: length(new_srvs) };
	}, { reentrant: true });
};

export function import_links(text, profile) {
	return lock.with_lock("state.lock", function() {
		let data = store.load_servers(), ex = {};
		for (let s in data.servers) ex[s.tag] = true;
		let added = [], skipped = [], prof = trim("" + (profile ?? "")) || "custom";
		for (let raw in split("" + (text ?? ""), "\n")) {
			let line = trim(replace(raw, "\r", ""));
			if (!line) continue;
			let p = parse_uri(line);
			if (!p) { push(skipped, substr(line, 0, 60)); continue; }
			let tag = p.ob.tag, base = tag, n = 2;
			while (ex[tag]) { tag = base + " #" + n; n++; }
			p.ob.tag = tag; ex[tag] = true;
			let rec = { tag: tag, profile: prof, in_auto: true, outbound: p.ob };
			if (p.insecure) rec.insecure = true;
			push(data.servers, rec);
			push(added, tag);
		}
		if (length(added) > 0 && !store.save_servers(data)) return { ok: false, status: 500, code: "IO_ERROR", err: "Не удалось сохранить серверы" };
		return { ok: true, added: added, skipped: skipped, total: length(data.servers) };
	}, { reentrant: true });
};
