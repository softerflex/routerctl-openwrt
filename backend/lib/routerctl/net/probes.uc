// Unified network & protocol probes: curl -Z (max 4, 0600 cfg), fixed MTProto resPQ, YT 1MB, WSS, STUN, QUIC, trace
import * as fs from "fs";
import * as sock from "socket";
import * as util from "/usr/lib/routerctl/core/util.uc";
import * as net from "/usr/lib/routerctl/core/net.uc";
import * as proc from "/usr/lib/routerctl/core/proc.uc";

const BROWSER_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36";
const IOS_YT_UA  = "com.google.ios.youtube/20.10.4 (iPhone16,2; U; CPU iOS 18_3_2 like Mac OS X;)";
const VR_YT_UA   = "com.google.android.apps.youtube.vr.oculus/1.60.19 (Linux; U; Android 12L; eureka-user Build/SQ3A.220605.009.A1) gzip";
const MAX_PAR    = 4;

function now_ms() { let c = clock(true); return int(c[0]) * 1000 + int(c[1] / 1000000); }
function curl_esc(s) { return replace(replace(replace(replace("" + (s ?? ""), "\x00", ""), /[\r\n]/g, ""), "\\", "\\\\"), "\"", "\\\""); }
function ipv4_to_bytes(ip) {
	if (!util.is_valid_ipv4(ip)) return null;
	let p = split(ip, ".");
	return chr(int(p[0])) + chr(int(p[1])) + chr(int(p[2])) + chr(int(p[3]));
}
function pack_u32_le(v) {
	return chr(v & 0xff) + chr((v >> 8) & 0xff) + chr((v >> 16) & 0xff) + chr((v >> 24) & 0xff);
}

export function sweep_stale_probe_tmp(max_age_sec) {
	let root = util.RUN_DIR + "/tmp", entries = fs.lsdir(root);
	if (type(entries) != "array") return 0;
	let now = time(), max_age = int(max_age_sec ?? 120), swept = 0;
	for (let name in entries) {
		let mp = match(name, /^(prb|yi)_([0-9]+)_[0-9a-f]+(\.json)?$/);
		let mu = !mp && match(name, /^(prb_[0-9a-f]+|yi_[0-9a-f]+\.json)$/);
		if (!mp && !mu) continue;
		let p = root + "/" + name, st = fs.stat(p);
		if (!st) continue;
		if (mp) { if (fs.stat("/proc/" + mp[2])) continue; }
		else if (max_age > 0 && (now - int(st.mtime || 0)) < max_age) continue;
		if (st.type == "directory") {
			for (let fn in (fs.lsdir(p) || [])) fs.unlink(p + "/" + fn);
			fs.rmdir(p);
		} else fs.unlink(p);
		swept++;
	}
	return swept;
};

// ── 1. Single curl -Z Parallel Runner (0600 temp -K config, zero CLI secret leak, zero heredoc) ──

export function curl_parallel(items, opts) {
	let out = {};
	if (type(items) != "array" || length(items) == 0) return out;
	let o = (type(opts) == "object") ? opts : {};
	let pmax = int(o.parallel_max || MAX_PAR);
	if (pmax < 1) pmax = 1;
	if (pmax > MAX_PAR) pmax = MAX_PAR;

	sweep_stale_probe_tmp(120);
	let tmp_root = util.ensure_dir(util.RUN_DIR + "/tmp", util.MODE_DIR_700) || "/tmp";
	let self_pid = int(fs.readlink("/proc/self") || 0);
	let dir = tmp_root + "/prb_" + self_pid + "_" + (util.random_hex(5) || ("" + time()));
	if (!util.ensure_dir(dir, util.MODE_DIR_700)) return out;

	let cfg_file = dir + "/curl.cfg", body_files = {}, blocks = [];
	for (let i = 0; i < length(items); i++) {
		let it = items[i];
		if (type(it) != "object" || !it.url) continue;
		let key = "" + (it.id || it.key || ("item_" + i)), target_out = "/dev/null";
		if (it.keep_body) { target_out = dir + "/b_" + i + ".dat"; body_files[key] = target_out; }
		let lines = [
			'url = "' + curl_esc(it.url) + '"', "silent", 'output = "' + curl_esc(target_out) + '"',
			"connect-timeout = " + int(it.connect_timeout || o.connect_timeout || 4),
			"max-time = " + int(it.max_time || o.max_time || 7)
		];
		if (it.ipv4 || o.ipv4) push(lines, "ipv4");
		if (it.proto) push(lines, 'proto = "' + curl_esc(it.proto) + '"');
		let pxy = it.proxy ?? o.proxy;
		if (pxy) push(lines, (it.socks5_resolve ? 'socks5 = "' : 'socks5-hostname = "') + curl_esc(pxy) + '"');
		if (it.resolve) push(lines, 'resolve = "' + curl_esc(it.resolve) + '"');
		if (it.ua !== false) push(lines, 'user-agent = "' + curl_esc(it.ua || o.ua || BROWSER_UA) + '"');
		if (it.http11) push(lines, "http1.1");
		if (it.location) { push(lines, "location", "max-redirs = " + int(it.max_redirs || 3)); }
		if (it.method == "HEAD") push(lines, "head");
		else if (it.method == "POST") push(lines, 'request = "POST"');
		if (it.data_file) push(lines, 'data-binary = "@' + curl_esc(it.data_file) + '"');
		if (it.range) push(lines, 'range = "' + curl_esc(it.range) + '"');
		if (it.speed_limit) push(lines, "speed-limit = " + int(it.speed_limit));
		if (it.speed_time)  push(lines, "speed-time = " + int(it.speed_time));
		for (let h in (type(it.headers) == "array" ? it.headers : [])) push(lines, 'header = "' + curl_esc(h) + '"');
		push(lines, 'write-out = "' + curl_esc(key) + '\\t%{http_code}\\t%{exitcode}\\t%{time_total}\\t%{time_starttransfer}\\t%{size_download}\\t%{speed_download}\\t%{redirect_url}\\t%{url_effective}\\t%header{cf-mitigated}\\n"');
		push(blocks, join("\n", lines));
	}

	let raw = "";
	try {
		if (length(blocks) > 0 && util.atomic_write_text(cfg_file, join("\nnext\n", blocks) + "\n", util.MODE_FIL_600)) {
			raw = proc.sh_exec(sprintf("curl -Z --parallel-max %d --parallel-immediate -K %s 2>/dev/null", pmax, util.shell_quote(cfg_file))).out || "";
		}
		fs.unlink(cfg_file);
		for (let ln in split(raw, "\n")) {
			if (!trim(ln)) continue;
			let p = split(ln, "\t"), key = p[0] || "";
			if (!key) continue;
			let bytes = int(p[5] || 0), bps = (p[6] || "0") * 1.0;
			out[key] = {
				code: int(p[1] || 0), rc: int(p[2] || 0),
				ms: int(((p[3] || "0") * 1.0) * 1000.0 + 0.5),
				ttfb_ms: int(((p[4] || "0") * 1.0) * 1000.0 + 0.5),
				bytes: bytes, kb: int((bytes + 512) / 1024), bps: bps,
				kbps: int((bps + 512) / 1024), mbps: int(((bps * 8.0) / 1000000.0) * 100.0 + 0.5) / 100.0,
				redir: trim(p[7] || ""), eff_url: trim(p[8] || ""), cf: trim(p[9] || ""),
				body: body_files[key] ? (fs.readfile(body_files[key]) || "") : ""
			};
		}
	} catch (e) {}
	for (let k, bf in body_files) fs.unlink(bf);
	fs.unlink(cfg_file);
	fs.rmdir(dir);
	return out;
};

// ── 2. FIXED SOCKS5 + MTProto Abridged req_pq_multi -> resPQ (Zero 80B Stall!) ──

function recv_exact_dl(s, need, deadline) {
	let buf = "";
	while (length(buf) < need) {
		let rem = deadline - now_ms();
		if (rem <= 0) break;
		let ev = sock.poll(rem, [s, sock.POLLIN]);
		if (!ev || length(ev) == 0 || !(ev[0][1] & sock.POLLIN)) break;
		let chunk = s.recv(need - length(buf));
		if (!chunk || length(chunk) == 0) break;
		buf += chunk;
	}
	return buf;
}

function send_all_dl(s, data, deadline) {
	let pos = 0, total = length(data);
	while (pos < total) {
		let rem = deadline - now_ms();
		if (rem <= 0) return false;
		let ev = sock.poll(rem, [s, sock.POLLOUT]);
		if (!ev || length(ev) == 0 || !(ev[0][1] & sock.POLLOUT)) return false;
		let n = s.send(substr(data, pos));
		if (n == null || n <= 0) return false;
		pos += n;
	}
	return true;
}

export function mtproto_respq(socks_host, socks_port, dc_ip, dc_port, timeout_ms) {
	let ip_bytes = ipv4_to_bytes(dc_ip);
	if (!ip_bytes) return { ok: false, ms: 0, err: "bad_ip" };
	let dport = int(dc_port || 443), tmo = int(timeout_ms || 4000);
	if (tmo < 500) tmo = 500;
	let addr = sock.sockaddr({ address: socks_host || "127.0.0.1", port: int(socks_port || 1080) });
	let s = addr ? sock.create(sock.AF_INET, sock.SOCK_STREAM | sock.SOCK_NONBLOCK) : null;
	if (!s) return { ok: false, ms: 0, err: "socket_create" };

	let t0 = now_ms(), deadline = t0 + tmo;
	let fail = function(step, err) {
		try { s.close(); } catch (e) {}
		let ms = now_ms() - t0;
		return { ok: false, ms: (ms < 1) ? 1 : ms, step: step, err: err };
	};
	try {
		s.connect(addr);
		let rem = deadline - now_ms(), ev = (rem > 0) ? sock.poll(rem, [s, sock.POLLOUT]) : null;
		if (!ev || length(ev) == 0 || !(ev[0][1] & sock.POLLOUT) || s.getopt(sock.SOL_SOCKET, sock.SO_ERROR) != 0) return fail("connect", "socks_connect_timeout");
		if (!send_all_dl(s, "\x05\x01\x00", deadline)) return fail("greeting", "send_failed");
		let g = recv_exact_dl(s, 2, deadline);
		if (length(g) != 2 || ord(g, 0) != 5 || ord(g, 1) != 0) return fail("greeting", "socks_greeting_failed");

		let port_b = chr((dport >> 8) & 0xff) + chr(dport & 0xff);
		if (!send_all_dl(s, "\x05\x01\x00\x01" + ip_bytes + port_b, deadline)) return fail("socks_connect", "send_failed");
		let h4 = recv_exact_dl(s, 4, deadline);
		if (length(h4) < 4 || ord(h4, 1) != 0) return fail("socks_connect", "socks_rep_" + (length(h4) > 1 ? ord(h4, 1) : -1));
		let atyp = ord(h4, 3), tail_need = (atyp == 1) ? 6 : ((atyp == 4) ? 18 : 0);
		if (atyp == 3) { let lb = recv_exact_dl(s, 1, deadline); if (length(lb) < 1) return fail("socks_connect", "socks_bnd_eof"); tail_need = ord(lb, 0) + 2; }
		if (tail_need > 0 && length(recv_exact_dl(s, tail_need, deadline)) < tail_need) return fail("socks_connect", "socks_bnd_eof");

		let rf = fs.open("/dev/urandom", "r"), nonce = rf ? rf.read(16) : null;
		if (rf) rf.close();
		if (!nonce || length(nonce) < 16) return fail("urandom", "urandom_failed");

		let payload = "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00" + pack_u32_le(time()) + pack_u32_le(20) + "\xf1\x8e\x7e\xbe" + nonce;
		if (!send_all_dl(s, "\xef\x0a" + payload, deadline)) return fail("mtproto_send", "send_failed");

		// Track remaining wall-clock deadline; parse abridged header & return IMMEDIATELY when resPQ + echoed nonce arrive!
		let rep = "", frame_need = 0;
		while (length(rep) < 512) {
			if (index(rep, "\x63\x24\x16\x05") >= 0 && index(rep, nonce) >= 0) break;
			if (frame_need > 0 && length(rep) >= frame_need) break;
			let r_rem = deadline - now_ms();
			if (r_rem <= 0) break;
			let e2 = sock.poll(r_rem, [s, sock.POLLIN]);
			if (!e2 || length(e2) == 0 || !(e2[0][1] & sock.POLLIN)) break;
			let chunk = s.recv(512 - length(rep));
			if (!chunk || length(chunk) == 0) break;
			rep += chunk;
			if (frame_need == 0 && length(rep) >= 1) {
				let b0 = ord(rep, 0);
				if (b0 > 0 && b0 < 0x7f) frame_need = 1 + b0 * 4;
				else if (b0 == 0x7f && length(rep) >= 4) {
					let l24 = ord(rep, 1) | (ord(rep, 2) << 8) | (ord(rep, 3) << 16);
					if (l24 > 0 && l24 < 128) frame_need = 4 + l24 * 4;
				}
			}
		}
		try { s.close(); } catch (e) {}
		let ms = now_ms() - t0;
		let ok = (index(rep, nonce) >= 0 && index(rep, "\x63\x24\x16\x05") >= 0);
		return { ok: ok, ms: (ms < 1) ? 1 : ms, rep_len: length(rep), err: ok ? "" : ("mtproto_no_respq(len=" + length(rep) + ")") };
	} catch (e) { return fail("exception", "" + e); }
};

// ── 3. ISP DNS Resolver & YouTube 1 MB InnerTube Stream Probe ──

function query_dns_a(host, server_ip) {
	let r = proc.sh_exec("nslookup -type=A " + util.shell_quote(host) + " " + util.shell_quote(server_ip) + " 2>/dev/null");
	let ips = [], after_name = false;
	for (let line in split(r.out || "", "\n")) {
		let t = trim(line);
		if (substr(t, 0, 5) == "Name:") { after_name = true; continue; }
		if (!after_name) continue;
		let m = match(t, /^Address(\s+[0-9]+)?:\s*([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)/);
		if (m && net.is_public_ipv4(m[2])) push(ips, m[2]);
	}
	return ips;
}

function tcp_syn_ok(ip, port, tmo_ms) {
	let s = sock.create(sock.AF_INET, sock.SOCK_STREAM | sock.SOCK_NONBLOCK), ok = false;
	if (!s) return true;
	try {
		s.connect(sock.sockaddr({ address: ip, port: port || 443 }));
		let ev = sock.poll(tmo_ms || 1500, [s, sock.POLLOUT]);
		ok = !!(ev && length(ev) > 0 && (ev[0][1] & sock.POLLOUT) && s.getopt(sock.SOL_SOCKET, sock.SO_ERROR) == 0);
	} catch (e) {}
	try { s.close(); } catch (e) {}
	return ok;
}

export function resolve_isp_ipv4(host, check_tcp443) {
	let isps = net.read_isp_dns();
	let dns = (length(isps) > 0) ? isps[0] : "";
	let isp_ips = dns ? query_dns_a(host, dns) : [];
	if (length(isp_ips) > 0) {
		if (!check_tcp443) return isp_ips[0];
		for (let i = 0; i < length(isp_ips) && i < 3; i++) if (tcp_syn_ok(isp_ips[i], 443, 1500)) return isp_ips[i];
		for (let alt in ["1.1.1.1", "8.8.8.8"]) for (let ip in query_dns_a(host, alt)) if (tcp_syn_ok(ip, 443, 1500)) return ip;
		return isp_ips[0];
	}
	for (let alt in ["1.1.1.1", "8.8.8.8"]) { let a = query_dns_a(host, alt); if (length(a) > 0) return a[0]; }
	try { let ais = sock.addrinfo(host, null, { family: sock.AF_INET }); if (type(ais) == "array" && net.is_public_ipv4(ais[0]?.addr?.address)) return ais[0].addr.address; } catch (e) {}
	return null;
};

export function is_valid_googlevideo_url(u) {
	if (type(u) != "string" || length(u) == 0 || length(u) > 4096) return false;
	if (index(u, "\r") >= 0 || index(u, "\n") >= 0 || index(u, "\x00") >= 0) return false;
	return !!match(u, /^https:\/\/[A-Za-z0-9._-]+\.googlevideo\.com\/[^ \t\r\n"'\\]+$/);
};

function fetch_innertube_url(proxy, o) {
	let tmp_dir = util.ensure_dir(util.RUN_DIR + "/tmp", util.MODE_DIR_700) || "/tmp";
	let eps = [
		{ host: "youtubei.googleapis.com", ip: o.ip_yi || null, url: "https://youtubei.googleapis.com/youtubei/v1/player?prettyPrint=false" },
		{ host: "www.youtube.com",         ip: o.ip_yt || null, url: "https://www.youtube.com/youtubei/v1/player?prettyPrint=false" }
	];
	let clients = [
		{ name: "IOS", ua: IOS_YT_UA, ctx: { clientName: "IOS", clientVersion: "20.10.4", deviceMake: "Apple", deviceModel: "iPhone16,2", hl: "en", gl: "US" } },
		{ name: "ANDROID_VR", ua: VR_YT_UA, ctx: { clientName: "ANDROID_VR", clientVersion: "1.60.19", deviceMake: "Oculus", deviceModel: "Quest 3", hl: "en", gl: "US" } }
	];
	let last_err = "innertube_unreachable";
	for (let cl in clients) {
		for (let ep in eps) {
			for (let vid in ["aqz-KE-bpKQ", "dQw4w9WgXcQ"]) {
				let pf = tmp_dir + "/yi_" + int(fs.readlink("/proc/self") || 0) + "_" + (util.random_hex(4) || "0") + ".json";
				if (!util.atomic_write_json(pf, { videoId: vid, context: { client: cl.ctx } }, util.MODE_FIL_600, false)) continue;
				let r = curl_parallel([{
					id: "yi", url: ep.url, method: "POST", proxy: proxy || null, ipv4: !proxy,
					resolve: (!proxy && ep.ip) ? (ep.host + ":443:" + ep.ip) : null,
					ua: cl.ua, headers: ["Content-Type: application/json"], data_file: pf,
					connect_timeout: 4, max_time: 7, keep_body: true
				}]).yi;
				fs.unlink(pf);
				if (!r || length(r.body || "") < 200) { last_err = "innertube_empty_" + cl.name; break; }
				let j = null; try { j = json(r.body); } catch (e) {}
				if (!j || !j.streamingData) { last_err = "innertube_" + cl.name + "_" + (j?.playabilityStatus?.status || "no_stream"); continue; }
				let best = null;
				for (let list in [j.streamingData.adaptiveFormats || [], j.streamingData.formats || []]) {
					for (let f in list) {
						if (!f || !is_valid_googlevideo_url(f.url) || index(f.url, "/videoplayback") < 0) continue;
						if (int(f.contentLength || 0) >= 5000000) { best = f.url; break; }
						if (!best) best = f.url;
					}
					if (best) break;
				}
				if (best) { let mh = match(best, /^https:\/\/([^\/]+)/); return { ok: true, client: cl.name, host: mh ? mh[1] : "", url: best, err: "" }; }
				last_err = "no_videoplayback_" + cl.name;
			}
			if (proxy) break;
		}
	}
	return { ok: false, client: "", host: "", url: "", err: last_err };
}

export function yt_stream_1mb(proxy, timeout_ms, opts) {
	let o = (type(opts) == "object") ? opts : {}, max_t = int((int(timeout_ms || 10000) + 999) / 1000);
	if (max_t < 5) max_t = 5;
	let gv = fetch_innertube_url(proxy, o);
	if (!gv.ok || !is_valid_googlevideo_url(gv.url)) {
		return { ok: false, code: 0, bytes: 0, kb: 0, kbps: 0, speed_mbps: 0, ms: 0, rc: -1, host: "", client: "", err: gv.err || "innertube_failed" };
	}
	let ip_gv = (!proxy && gv.host) ? resolve_isp_ipv4(gv.host, true) : null;
	let dl_url = gv.url + ((index(gv.url, "?") >= 0) ? "&range=0-1048575" : "?range=0-1048575");
	let last = { code: 0, bytes: 0, kb: 0, kbps: 0, mbps: 0, ms: 0, rc: -1 }, err = "";
	for (let att = 0; att < int(o.retries || 1); att++) {
		let r = curl_parallel([{
			id: "yt_stream", url: dl_url, proxy: proxy || null, ipv4: !proxy,
			resolve: (!proxy && ip_gv) ? (gv.host + ":443:" + ip_gv) : null, location: true, max_redirs: 3,
			ua: IOS_YT_UA, connect_timeout: 5, speed_limit: 25000, speed_time: 4, max_time: max_t
		}]).yt_stream || last;
		last = r;
		let min_kbps = int(o.min_kbps || 0);
		if ((r.code == 200 || r.code == 206) && r.bytes >= 512000 && r.kbps >= min_kbps) {
			return { ok: true, code: r.code, bytes: r.bytes, kb: r.kb, kbps: r.kbps, speed_mbps: r.mbps, ms: r.ms, rc: r.rc, host: gv.host, client: gv.client, err: "" };
		}
		err = (r.bytes < 512000) ? sprintf("stall_%dKB_rc%d", r.kb, r.rc) : ((r.kbps < min_kbps) ? sprintf("slow_%dKBps", r.kbps) : ("http_" + r.code));
	}
	return { ok: false, code: last.code, bytes: last.bytes, kb: last.kb, kbps: last.kbps, speed_mbps: last.mbps, ms: last.ms, rc: last.rc, host: gv.host, client: gv.client, err: err };
};

// ── 4. Discord WSS 101, STUN UDP, QUIC UDP 443, Exit IP Trace ──

export function dc_wss_check(proxy, timeout_ms, resolve_ip) {
	let max_t = int((int(timeout_ms || 3000) + 999) / 1000);
	let r = curl_parallel([{
		id: "dc_wss", url: "https://gateway.discord.gg/?v=10&encoding=json", proxy: proxy || null, ipv4: !proxy,
		resolve: (!proxy && resolve_ip) ? ("gateway.discord.gg:443:" + resolve_ip) : null, http11: true, connect_timeout: 4, max_time: (max_t < 2) ? 2 : max_t,
		headers: ["Connection: Upgrade", "Upgrade: websocket", "Sec-WebSocket-Version: 13", "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ=="]
	}]).dc_wss || { code: 0, ms: 0, ttfb_ms: 0, rc: 28 };
	return { ok: (r.code == 101), code: r.code, ms: (r.code == 101 && r.ttfb_ms > 0) ? r.ttfb_ms : r.ms, rc: r.rc };
};

function stun_one(host, port, tmo_ms) {
	let ip = resolve_isp_ipv4(host, false);
	if (!ip) return { ok: false, server: host + ":" + port, ip: "", ms: 0, err: "dns_failed" };
	let addr = sock.sockaddr({ address: ip, port: port }), last_err = "timeout";
	for (let att = 0; addr && att < 2; att++) {
		let s = sock.create(sock.AF_INET, sock.SOCK_DGRAM | sock.SOCK_NONBLOCK);
		let rf = fs.open("/dev/urandom", "r"), txid = rf ? rf.read(12) : null;
		if (rf) rf.close();
		if (!s || !txid || length(txid) < 12) { if (s) s.close(); return { ok: false, server: host + ":" + port, ip: ip, ms: 0, err: "socket_err" }; }
		let t0 = now_ms(), rep = null;
		if (s.connect(addr)) { s.send("\x00\x01\x00\x00\x21\x12\xa4\x42" + txid); let ev = sock.poll(tmo_ms || 2000, [s, sock.POLLIN]); if (ev && length(ev) > 0 && (ev[0][1] & sock.POLLIN)) rep = s.recv(512); }
		s.close();
		let ms = now_ms() - t0;
		if (rep && length(rep) >= 20 && ord(rep, 0) == 1 && ord(rep, 1) == 1 && substr(rep, 4, 4) == "\x21\x12\xa4\x42" && substr(rep, 8, 12) == txid) {
			return { ok: true, server: host + ":" + port, ip: ip, ms: (ms < 1) ? 1 : ms, err: "" };
		}
		last_err = rep ? "invalid_stun_reply" : "timeout";
	}
	return { ok: false, server: host + ":" + port, ip: ip, ms: tmo_ms || 2000, err: last_err };
}

export function stun_udp_check(timeout_ms) {
	let r = stun_one("stun.cloudflare.com", 3478, int(timeout_ms || 2000));
	if (r.ok) return r;
	let r2 = stun_one("stun.l.google.com", 19302, int(timeout_ms || 2000));
	return r2.ok ? r2 : r;
};

export function quic_udp443_check(ip) {
	let note = "sing-box отклоняет YouTube QUIC для LAN — браузеры используют быстрый TCP+Zapret2";
	let addr = ip ? sock.sockaddr({ address: ip, port: 443 }) : null;
	let s = addr ? sock.create(sock.AF_INET, sock.SOCK_DGRAM | sock.SOCK_NONBLOCK) : null;
	if (!s) return { ok: false, status: "quic_blocked", ms: 0, note: note };
	let rf = fs.open("/dev/urandom", "r"), dcid = (rf ? rf.read(8) : null) || "\x01\x02\x03\x04\x05\x06\x07\x08";
	if (rf) rf.close();
	let hdr = "\xc0\x00\x00\x00\x01\x08" + dcid + "\x00\x00\x44\x9e", blk = "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00", pad = "";
	while (length(pad) + 16 <= 1200 - length(hdr)) pad += blk;
	while (length(pad) < 1200 - length(hdr)) pad += "\x00";
	let t0 = now_ms(), ok = false;
	try { if (s.connect(addr)) { s.send(hdr + pad); let ev = sock.poll(1200, [s, sock.POLLIN]); if (ev && length(ev) > 0 && (ev[0][1] & sock.POLLIN) && length(s.recv(1500) || "") >= 16) ok = true; } } catch (e) {}
	s.close();
	let ms = now_ms() - t0;
	return { ok: ok, status: ok ? "quic_ok" : "quic_blocked", ms: (ms < 1) ? 1 : ms, note: note };
};

export function exit_ip_trace(proxy, timeout_ms) {
	let r = curl_parallel([{ id: "trace", url: "https://www.cloudflare.com/cdn-cgi/trace", proxy: proxy || null, connect_timeout: 4, max_time: int((int(timeout_ms || 5000) + 999) / 1000), keep_body: true }]).trace;
	let ip = "", loc = "", colo = "";
	if (r && r.code == 200 && r.body) {
		for (let ln in split(r.body, "\n")) {
			let t = trim(ln), m1 = match(t, /^ip=(.+)$/), m2 = match(t, /^loc=([A-Za-z]{2})$/), m3 = match(t, /^colo=([A-Za-z0-9-]+)$/);
			if (m1) ip = trim(m1[1]); if (m2) loc = uc(trim(m2[1])); if (m3) colo = trim(m3[1]);
		}
	}
	if (!ip) {
		let cand = trim(curl_parallel([{ id: "ipify", url: "https://api.ipify.org", proxy: proxy || null, connect_timeout: 3, max_time: 4, keep_body: true }]).ipify?.body || "");
		if (util.is_valid_ipv4(cand) || match(cand, /^[0-9a-fA-F:]+$/)) ip = cand;
	}
	return { ok: length(ip) > 0, ip: ip, loc: loc, colo: colo, ms: r ? int(r.ms || 0) : 0 };
};
