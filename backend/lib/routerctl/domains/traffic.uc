// Live Connections & Traffic Inspector (:9090 Clash API) + 1-Click Inline Routing (0 MB extra RAM)
import * as fs from "fs";
import * as util from "/usr/lib/routerctl/core/util.uc";
import * as store from "/usr/lib/routerctl/core/store.uc";
import * as instance from "/usr/lib/routerctl/core/instance.uc";
import * as clash from "/usr/lib/routerctl/net/clash.uc";

const LIST_CACHE = util.RUN_DIR + "/list-map.cache.json";
const CONN_CACHE = util.RUN_DIR + "/conn-counts.json";
const LIST_P = "/etc/routerctl/lists/proxy-domains.txt";
const LIST_D = "/etc/routerctl/lists/direct-domains.txt";

function build_ip_names() {
	let map = {};
	for (let ln in split(fs.readfile("/tmp/dhcp.leases") || "", "\n")) {
		let p = split(trim(ln), /\s+/);
		if (length(p) >= 4 && util.is_valid_ipv4(p[2]) && p[3] && p[3] != "*") map[p[2]] = p[3];
	}
	for (let mac, d in (store.load_devices().devices || {})) {
		if (d && util.is_valid_ipv4(d.ip) && type(d.name) == "string" && length(trim(d.name)) > 0) map[d.ip] = trim(d.name);
	}
	return map;
}

function read_domain_file(path) {
	let out = [];
	for (let ln in split(fs.readfile(path) || "", "\n")) {
		let s = trim(replace(replace(ln, "\r", ""), /#.*/, ""));
		if (length(s) > 0) push(out, lc(s));
	}
	return out;
}

function load_list_map() {
	let sp = fs.stat(LIST_P), sd = fs.stat(LIST_D);
	let key = sprintf("%d:%d:%d:%d:%d:%d",
		int(sp?.mtime || 0), int(sp?.size || 0), int(sp?.inode || 0),
		int(sd?.mtime || 0), int(sd?.size || 0), int(sd?.inode || 0));
	let cached = store.read_json(LIST_CACHE, null);
	if (type(cached) == "object" && cached.key == key && type(cached.map) == "object") return cached.map;
	let m = {};
	for (let k in read_domain_file(LIST_D)) m[k] = "direct";
	for (let k in read_domain_file(LIST_P)) m[k] = "proxy";
	util.ensure_dir(util.RUN_DIR, util.MODE_DIR_700);
	util.atomic_write_json(LIST_CACHE, { key: key, map: m }, util.MODE_FIL_600, false);
	return m;
}

function fast_list_match(host, lmap, cache) {
	if (!host) return null;
	let lh = lc(host);
	if (lh in cache) return cache[lh];
	let cur = (substr(lh, 0, 4) == "www.") ? substr(lh, 4) : lh, res = null;
	while (length(cur) > 0) {
		if (cur in lmap) { res = lmap[cur]; break; }
		let dot = index(cur, ".");
		if (dot < 0) break;
		cur = substr(cur, dot + 1);
	}
	cache[lh] = res;
	return res;
}

function maybe_save_conn_counts(total, by_ip) {
	let now = time(), st = fs.stat(CONN_CACHE);
	if (st && (now - int(st.mtime || 0)) < 5) return;
	util.ensure_dir(util.RUN_DIR, util.MODE_DIR_700);
	util.atomic_write_json(CONN_CACHE, { ts: now, total: total, by_ip: by_ip }, util.MODE_FIL_600, false);
}

export function list_connections(opts) {
	let o = (type(opts) == "object") ? opts : {};
	let csock = clash.kick_connections();
	let ip_names = build_ip_names(), lmap = load_list_map();
	let data = csock ? clash.finish_connections(csock, 1500) : clash.get_connections(1500);
	if (!data || type(data.connections) != "array") {
		return { running: false, total_count: 0, filtered_count: 0, upload_total: 0, download_total: 0, by_device: {}, connections: [] };
	}

	let q = lc(trim("" + (o.q || ""))), dev_f = trim("" + (o.device || "")), ldev_f = lc(dev_f);
	let chain_f = lc(trim("" + (o.chain || ""))), sort_by = lc(trim("" + (o.sort || "bytes")));
	let limit = int(o.limit || 80);
	if (limit < 1) limit = 1;
	if (limit > 150) limit = 150;

	let by_dev = {}, by_ip = {}, items = [];
	for (let c in data.connections) {
		if (!c || !c.id) continue;
		let md = (type(c.metadata) == "object") ? c.metadata : {};
		let host = md.host || "", dst_ip = md.destinationIP || "", eff_host = host || dst_ip;
		let src_ip = md.sourceIP || "", is_of = (index(md.type || "", "tproxy-of-") >= 0);
		let dev_key = is_of ? "openflux" : (src_ip || "router");
		let dev_name = is_of ? "OpenFlux" : (ip_names[src_ip] || ((src_ip == "127.0.0.1" || !src_ip) ? "Роутер" : src_ip));
		let top = (type(c.chains) == "array" && length(c.chains) > 0) ? ("" + c.chains[0]) : "direct";
		let ckind = (top == "direct" || top == "direct-nozapret" || top == "DIRECT") ? "direct" : ((top == "block" || top == "reject" || top == "REJECT") ? "block" : "vpn");
		let csrv = (ckind == "vpn") ? top : "";
		let up = int(c.upload || 0), dn = int(c.download || 0);

		if (src_ip) by_ip[src_ip] = (by_ip[src_ip] || 0) + 1;
		let bd = by_dev[dev_key];
		if (!bd) { bd = { ip: is_of ? "" : src_ip, name: dev_name, count: 0, vpn_count: 0, direct_count: 0, upload: 0, download: 0 }; by_dev[dev_key] = bd; }
		bd.count++;
		if (ckind == "vpn") bd.vpn_count++; else if (ckind == "direct") bd.direct_count++;
		bd.upload += up; bd.download += dn;

		if (dev_f && src_ip != dev_f && dev_key != dev_f && lc(dev_name) != ldev_f) continue;
		if (chain_f && ckind != chain_f) continue;
		if (q && index(lc(eff_host), q) < 0 && index(lc(dst_ip), q) < 0 && index(lc(dev_name), q) < 0 && index(lc(csrv), q) < 0 && index(lc(c.rule || ""), q) < 0) continue;

		let c0 = length(host) > 0 ? ord(host, 0) : 0;
		push(items, {
			id: "" + c.id, host: eff_host,
			is_domain: (length(host) > 0 && !(c0 >= 48 && c0 <= 57 && util.is_valid_ipv4(host))),
			dst_ip: dst_ip, dst_port: int(md.destinationPort || 0), network: md.network || "tcp",
			src_ip: src_ip, device_name: dev_name, rule: c.rule || "", rule_payload: c.rulePayload || "",
			chain: ckind, outbound: (ckind == "vpn") ? "VPN" : top, server: csrv, upload: up, download: dn,
			start: c.start || "", route_list: null, _raw_host: host, _tot: up + dn
		});
	}
	maybe_save_conn_counts(length(data.connections), by_ip);

	if (sort_by == "newest") {
		items = sort(items, function(a, b) { return (a.start > b.start) ? -1 : ((a.start < b.start) ? 1 : 0); });
	} else {
		items = sort(items, function(a, b) { let d = b._tot - a._tot; return d ? d : ((a.start > b.start) ? -1 : 1); });
	}
	let filtered = length(items);
	if (filtered > limit) items = slice(items, 0, limit);

	let lcache = {};
	for (let it in items) {
		if (it._raw_host) it.route_list = fast_list_match(it._raw_host, lmap, lcache);
		delete it._raw_host;
		delete it._tot;
	}
	return {
		running: true, total_count: length(data.connections), filtered_count: filtered,
		upload_total: int(data.uploadTotal || 0), download_total: int(data.downloadTotal || 0),
		by_device: by_dev, connections: items
	};
};

export function kill_connections(params) {
	if (type(params) != "object") return { ok: false, status: 400, code: "INVALID_PARAMS", err: "Укажите id, host или all: true" };
	let id = (type(params.id) == "string") ? trim(params.id) : "";
	let host = (type(params.host) == "string") ? lc(trim(params.host)) : "";
	let kill_all = (params.all === true);
	if (!id && !host && !kill_all) return { ok: false, status: 422, code: "INVALID_PARAMS", err: "Укажите id, host или all: true" };

	if (id) {
		if (length(id) > 128 || !match(id, /^[A-Za-z0-9._-]+$/)) return { ok: false, status: 422, code: "INVALID_ID", err: "Некорректный ID соединения" };
		return { ok: true, killed: clash.delete_connection(id) ? 1 : 0 };
	}
	if (kill_all) {
		let cur = clash.get_connections(1500), total = (cur && type(cur.connections) == "array") ? length(cur.connections) : 0;
		if (clash.request("DELETE", "/connections", null, 2000).ok) return { ok: true, killed: total };
		let k = 0;
		for (let c in (cur?.connections || [])) if (c?.id && clash.delete_connection(c.id)) k++;
		return { ok: true, killed: k };
	}

	let clean_h = util.clean_domain(host, { strip_www: true }) || host;
	let data = clash.get_connections(1500);
	if (!data || type(data.connections) != "array") return { ok: true, killed: 0 };
	let killed = 0;
	for (let c in data.connections) {
		if (!c || !c.id) continue;
		let md = c.metadata || {}, ch = lc(trim("" + (md.host || ""))), dip = lc(trim("" + (md.destinationIP || "")));
		let match_h = (ch == host || ch == clean_h || dip == host || (clean_h && ch && substr(ch, -(length(clean_h) + 1)) == ("." + clean_h)));
		if (match_h && clash.delete_connection(c.id)) killed++;
	}
	return { ok: true, killed: killed };
};

export function route_quick(host_raw, target_raw) {
	let target = lc(trim("" + (target_raw ?? "")));
	if (!(target in ["proxy", "direct"])) return { ok: false, status: 422, code: "INVALID_TARGET", err: "Укажите target: proxy или direct" };
	let raw = trim("" + (host_raw ?? ""));
	let clean = util.clean_domain(raw, { strip_www: true, allow_leading_dot: false });
	if (!raw || !clean || !util.is_valid_domain(clean) || util.is_valid_ipv4(clean) || index(clean, ":") >= 0) {
		return { ok: false, status: 422, code: "INVALID_DOMAIN", err: "Укажите корректное доменное имя (не IP): " + raw };
	}

	let groups = loadstring('import * as m from "/usr/lib/routerctl/domains/routing/groups.uc"; return m;')();
	let proc = loadstring('import * as m from "/usr/lib/routerctl/core/proc.uc"; return m;')();
	let gp = groups.get_lists_payload();
	let list_groups = (gp.groups && type(gp.groups[target]) == "array") ? gp.groups[target] : [];
	let dest = null;
	// 1. Already present (exact or suffix match) in an existing group on the target list
	for (let g in list_groups) if (g && (clean in (g.domains || []))) { dest = g; break; }
	if (!dest) {
		for (let g in list_groups) {
			if (g && g.id != ("custom_" + target) && g.name != "Пользовательские" && util.domain_matches_suffix(clean, g.domains || [])) { dest = g; break; }
		}
	}
	// 2. Match brand catalog entry whose group already exists on the target list
	if (!dest) {
		let cat = store.read_json("/usr/lib/routerctl/data/route_catalog.json", null)?.catalog || [];
		let brand_id = null;
		for (let c in cat) if (c && util.domain_matches_suffix(clean, c.domains || [])) { brand_id = c.id; break; }
		if (brand_id) for (let g in list_groups) if (g && g.id == brand_id) { dest = g; break; }
	}
	// 3. Fallback to "Пользовательские"
	if (!dest) for (let g in list_groups) if (g && (g.id == ("custom_" + target) || g.name == "Пользовательские")) { dest = g; break; }

	let save_params = dest
		? { id: dest.id, name: dest.name, list: target, enabled: true, icon: dest.icon, domains: (clean in (dest.domains || [])) ? dest.domains : [...(dest.domains || []), clean], force: true }
		: { id: "custom_" + target, name: "Пользовательские", list: target, enabled: true, domains: [clean], force: true };

	let res = groups.save_group(save_params);
	if (!res || !res.ok) return { ok: false, status: int(res?.status || 422), code: res?.code || "SAVE_FAILED", err: res?.err || "Не удалось обновить правило маршрутизации" };
	if (res.need_reload) proc.spawn_bg("/usr/bin/routerctl reload-fast");
	let kr = kill_connections({ host: clean });
	return {
		ok: true, host: clean, target: target,
		group_id: res.group?.id || save_params.id, group_name: res.group?.name || save_params.name,
		killed: int(kr?.killed || 0), reload_started: !!res.need_reload
	};
};

export function summary_fast() {
	let csock = clash.kick_connections(), ip_names = build_ip_names();
	let data = csock ? clash.finish_connections(csock, 1500) : clash.get_connections(1500);
	let conns = (data && type(data.connections) == "array") ? data.connections : [];
	let by_dev = {}, by_ip = {};
	for (let c in conns) {
		if (!c) continue;
		let md = c.metadata || {}, src_ip = md.sourceIP || "", is_of = (index(md.type || "", "tproxy-of-") >= 0);
		let k = is_of ? "openflux" : (src_ip || "router");
		let nm = is_of ? "OpenFlux" : (ip_names[src_ip] || ((src_ip == "127.0.0.1" || !src_ip) ? "Роутер" : src_ip));
		let top = (type(c.chains) == "array" && length(c.chains) > 0) ? ("" + c.chains[0]) : "direct";
		let ckind = (top == "direct" || top == "direct-nozapret" || top == "DIRECT") ? "direct" : ((top == "block" || top == "reject" || top == "REJECT") ? "block" : "vpn");
		if (src_ip) by_ip[src_ip] = (by_ip[src_ip] || 0) + 1;
		let bd = by_dev[k];
		if (!bd) { bd = { ip: is_of ? "" : src_ip, name: nm, count: 0, vpn_count: 0, direct_count: 0, upload: 0, download: 0 }; by_dev[k] = bd; }
		bd.count++;
		if (ckind == "vpn") bd.vpn_count++; else if (ckind == "direct") bd.direct_count++;
		bd.upload += int(c.upload || 0); bd.download += int(c.download || 0);
	}
	if (data != null) maybe_save_conn_counts(length(conns), by_ip);
	return {
		running: (data != null), total_count: length(conns),
		upload_total: int(data?.uploadTotal || 0), download_total: int(data?.downloadTotal || 0),
		by_device: by_dev
	};
};

export function read_wan_speed(sample_ms) {
	let wdev = instance.get_wan_dev();
	let rx_p = "/sys/class/net/" + wdev + "/statistics/rx_bytes", tx_p = "/sys/class/net/" + wdev + "/statistics/tx_bytes";
	let r1 = trim(fs.readfile(rx_p) || ""), t1 = trim(fs.readfile(tx_p) || "");
	if (match(r1, /^[0-9]+$/) && match(t1, /^[0-9]+$/)) {
		let wait = int(sample_ms || 300);
		if (wait < 100) wait = 100;
		if (wait > 1000) wait = 1000;
		let c0 = clock(true);
		sleep(wait);
		let r2 = trim(fs.readfile(rx_p) || ""), t2 = trim(fs.readfile(tx_p) || ""), c1 = clock(true);
		let dt_ms = ((c1[0] - c0[0]) * 1000) + int((c1[1] - c0[1]) / 1000000);
		if (dt_ms > 0 && match(r2, /^[0-9]+$/) && match(t2, /^[0-9]+$/)) {
			let drx = int(r2) - int(r1), dtx = int(t2) - int(t1);
			return { ok: true, source: "wan", sample_ms: dt_ms, rx_bps: (drx > 0) ? int((drx * 1000) / dt_ms) : 0, tx_bps: (dtx > 0) ? int((dtx * 1000) / dt_ms) : 0 };
		}
	}
	let sp = clash.get_traffic_sample(1200);
	return { ok: !!sp.ok, source: "clash", sample_ms: 1000, rx_bps: int(sp.down || 0), tx_bps: int(sp.up || 0) };
};
