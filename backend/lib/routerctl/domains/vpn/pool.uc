// VPN Server Pool: (mtime,size,ino) index cache, overview builder, node selection, ping, pause/resume
import * as fs from "fs";
import * as util from "/usr/lib/routerctl/core/util.uc";
import * as lock from "/usr/lib/routerctl/core/lock.uc";
import * as store from "/usr/lib/routerctl/core/store.uc";
import * as proc from "/usr/lib/routerctl/core/proc.uc";
import * as jobs from "/usr/lib/routerctl/core/jobs.uc";
import * as common from "/usr/lib/routerctl/common.uc";
import * as clash from "/usr/lib/routerctl/net/clash.uc";
import * as health from "/usr/lib/routerctl/domains/health_store.uc";

const SRV_IDX_FILE = util.RUN_DIR + "/srv-idx.json";
const PING_CACHE   = lock.LOCK_DIR + "/ping.cache.json";
const WD_DEAD_FILE = lock.LOCK_DIR + "/wd-dead.ts";

export function is_running(ctx) {
	if (ctx && type(ctx.service_pid) == "function") return ctx.service_pid("vpn-router", "sing-box") > 0;
	return length(proc.find_pids("sing-box")) > 0;
};

export function get_proxies(timeout_ms) { return clash.get_proxies(timeout_ms || 3000); };
export function select_node(group, tag) { return clash.select_proxy(group, tag); };
export function ping_node(tag, timeout_ms) { return clash.get_delay(tag, null, int(timeout_ms || 4000)); };

export function server_proto_label(ob) {
	if (!ob) return "?";
	if (ob.type == "hysteria2") return "HY2";
	if (ob.type == "vless") {
		let tr = lc(ob.transport?.type || "");
		if (tr == "xhttp") return "XHTTP";
		if (tr == "ws") return "WS";
		if (tr == "grpc") return "gRPC";
		return ob.tls?.reality?.enabled ? "REALITY" : "TCP";
	}
	return uc(ob.type || "?");
};

export function resolve_leaf(px, tag) {
	let cur = tag || "", depth = 0;
	while (cur && px && px[cur] && px[cur].now && depth < 4) { cur = px[cur].now; depth++; }
	return cur;
};

export function resolve_active(proxies) {
	let px = proxies || get_proxies();
	if (!px || !px.VPN) return { active_group: "", active_server: "", active_delay: -1 };
	let now = px.VPN.now || "", cur = resolve_leaf(px, now), delay = -1;
	if (cur && px[cur] && type(px[cur].history) == "array" && length(px[cur].history) > 0) {
		let last = px[cur].history[length(px[cur].history) - 1];
		if (last && last.delay > 0) delay = int(last.delay);
	}
	return { active_group: now, active_server: cur, active_delay: delay };
};

export function resolve_dev_active(px, ip, target) {
	if (!px) return "";
	let sel_tag = ip ? ("DEV_" + replace(ip, ".", "_")) : "";
	let cur = (sel_tag && px[sel_tag]) ? (px[sel_tag].now || target || "VPN") : (target || "VPN");
	return resolve_leaf(px, cur) || "";
};

// Server index cache keyed strictly on (mtime, size, ino) — eliminates 1-second staleness!
export function load_srv_index() {
	let st = fs.stat(store.SERVERS_FILE);
	if (!st) return { subs: [], srvs: [] };
	let idx = store.read_json(SRV_IDX_FILE, null);
	if (type(idx) == "object" && idx.mtime == st.mtime && idx.size == st.size && idx.ino == st.inode &&
	    type(idx.subs) == "array" && type(idx.srvs) == "array") {
		return idx;
	}
	let sdata = store.load_servers();
	let subs = [], srvs = [];
	for (let sb in (sdata.subscriptions || [])) {
		push(subs, {
			id: sb.id, title: sb.title || sb.id, url: sb.url || "",
			has_url: !!(sb.url && length(sb.url) > 0),
			has_hwid: !!(sb.hwid && length(sb.hwid) > 0),
			auto_update: (sb.auto_update !== false),
			last_update: int(sb.last_update || 0),
			last_status: sb.last_status || ""
		});
	}
	for (let i = 0; i < length(sdata.servers || []); i++) {
		let s = sdata.servers[i];
		push(srvs, {
			gidx: i, tag: s.tag, profile: s.profile || "custom",
			type: server_proto_label(s.outbound), in_auto: !!s.in_auto,
			insecure: !!(s.insecure || s.outbound?.tls?.insecure)
		});
	}
	let out = { mtime: st.mtime, size: st.size, ino: st.inode, subs: subs, srvs: srvs };
	util.atomic_write_json(SRV_IDX_FILE, out, util.MODE_FIL_600, false);
	return out;
};

function singbox_start_ts(ctx) {
	let pid = (ctx && type(ctx.service_pid) == "function") ? ctx.service_pid("vpn-router", "sing-box") : int((proc.find_pids("sing-box")[0]) || 0);
	if (pid <= 0) return 0;
	let st = fs.stat("/proc/" + pid);
	return st ? int(st.mtime || 0) : 0;
}

export function load_ping_cache(ctx) {
	let cur = store.read_json(PING_CACHE, null);
	if (type(cur) != "object" || type(cur.items) != "object") return {};
	let sb_start = singbox_start_ts(ctx);
	if (sb_start > 0 && int(cur.ts || 0) < sb_start) return {};
	return cur.items;
};

function save_ping_cache(delays, prev_proxies) {
	if (type(delays) != "object") return;
	let now = time(), sb_start = singbox_start_ts(null);
	let cur = store.read_json(PING_CACHE, null);
	let items = (type(cur) == "object" && type(cur.items) == "object" && (sb_start == 0 || int(cur.ts || 0) >= sb_start)) ? cur.items : {};
	let px = (type(prev_proxies) == "object") ? prev_proxies : {};
	for (let tag, d in delays) {
		let di = int(d);
		if (di > 0) items[tag] = { delay: di, hist_time: "" };
		else {
			let hist = px[tag]?.history;
			let ht = (type(hist) == "array" && length(hist) > 0) ? ("" + (hist[length(hist) - 1]?.time || "")) : "";
			items[tag] = { delay: -1, hist_time: ht };
		}
	}
	util.ensure_dir(lock.LOCK_DIR, util.MODE_DIR_700);
	util.atomic_write_json(PING_CACHE, { ts: now, items: items }, util.MODE_FIL_600, false);
}

export function build_urltest_tested(proxies) {
	let tested = {};
	for (let k, v in (proxies || {})) {
		if (v && v.type == "URLTest" && type(v.history) == "array" && length(v.history) > 0 && type(v.all) == "array") {
			for (let t in v.all) tested[t] = true;
		}
	}
	return tested;
};

export function resolve_ping_state(tag, proxies, ping_cache, urltest_tested) {
	let hist = (type(proxies) == "object" && type(proxies[tag]?.history) == "array") ? proxies[tag].history : [];
	let cached = (type(ping_cache) == "object") ? ping_cache[tag] : null;
	if (length(hist) > 0) {
		let last = hist[length(hist) - 1], d = int(last?.delay || 0), ht = "" + (last?.time || "");
		if (d > 0) {
			if (cached && int(cached.delay || 0) <= 0 && cached.hist_time == ht) return { delay: null, ping_state: "timeout" };
			return { delay: d, ping_state: "ok" };
		}
		return { delay: null, ping_state: "timeout" };
	}
	if (cached && ("delay" in cached)) {
		let cd = int(cached.delay || 0);
		return (cd > 0) ? { delay: cd, ping_state: "ok" } : { delay: null, ping_state: "timeout" };
	}
	return (type(urltest_tested) == "object" && urltest_tested[tag]) ? { delay: null, ping_state: "timeout" } : { delay: null, ping_state: "untested" };
};

export function build_overview(opts) {
	let o = (type(opts) == "object") ? opts : {};
	let ctx = o.ctx || null;
	let px = (type(o.proxies) == "object") ? o.proxies : (get_proxies(2500) || {});
	let running = (length(keys(px)) > 0) ? true : is_running(ctx);
	let active = resolve_active(px);
	let sidx = load_srv_index();
	let ping_cache = load_ping_cache(ctx);
	let ut_tested = build_urltest_tested(px);
	let pings = {};
	for (let gn in ["VPN", "Auto (Best)"]) {
		let h = px[gn]?.history;
		if (type(h) == "array" && length(h) > 0 && int(h[length(h) - 1].delay || 0) > 0) pings[gn] = int(h[length(h) - 1].delay);
	}
	if (int(active.active_delay || 0) > 0) pings["VPN"] = int(active.active_delay);

	let meta = {}, order = [];
	for (let sb in sidx.subs) {
		meta[sb.id] = { id: sb.id, title: sb.title, auto_tag: "Auto (" + sb.id + ")", servers: [], auto_count: 0, has_url: sb.has_url };
		push(order, sb.id);
	}
	for (let s in sidx.srvs) {
		let p = s.profile || "custom";
		if (!meta[p]) {
			meta[p] = { id: p, title: (p == "custom") ? "🔧 Свои серверы" : ("📁 " + p), auto_tag: (p == "custom") ? "Auto (Best)" : ("Auto (" + p + ")"), servers: [], auto_count: 0, has_url: false };
			push(order, p);
		}
		let ps = resolve_ping_state(s.tag, px, ping_cache, ut_tested);
		if (ps.delay != null && ps.delay > 0) pings[s.tag] = ps.delay;
		push(meta[p].servers, { gidx: s.gidx, tag: s.tag, type: s.type, in_auto: !!s.in_auto, delay: ps.delay, ping_state: ps.ping_state });
		if (s.in_auto) meta[p].auto_count++;
	}
	let groups = [];
	for (let id in order) {
		let g = meta[id];
		if (length(g.servers) == 0 && !g.has_url) continue;
		let apx = g.auto_tag ? px[g.auto_tag] : null;
		if (apx && type(apx.history) == "array" && length(apx.history) > 0 && int(apx.history[length(apx.history) - 1].delay || 0) > 0) pings[g.auto_tag] = int(apx.history[length(apx.history) - 1].delay);
		push(groups, { id: g.id, title: g.title, auto_tag: g.auto_tag, now: apx ? (apx.now || "") : "", servers: g.servers });
	}
	let st = o.state || store.load_state();
	let has_dev_ov = (o.has_dev_override != null) ? !!o.has_dev_override : common.has_device_vpn_override();
	let vpn_should = !!(st.vpn_enabled !== false && length(sidx.srvs) > 0 && (st.mode != "direct" || has_dev_ov || (st.openflux_enabled === true && (st.openflux_egress || "vpn") == "vpn")));
	let paused_eff = !!(st.vpn_failover_paused && vpn_should), paused_srv = paused_eff ? (st.vpn_paused_server || "") : "", paused_missing = false;
	if (paused_eff && paused_srv) { paused_missing = true; for (let s in sidx.srvs) if (s.tag == paused_srv) { paused_missing = false; break; } }

	let out = {
		running: !!running, vpn_auto_failover: (st.vpn_auto_failover !== false), vpn_failover_paused: paused_eff,
		vpn_paused_server: paused_srv, vpn_paused_missing: paused_missing, vpn_selected_server: st.vpn_selected_server || "",
		vpn_effectively_active: !!(vpn_should && !paused_eff), active_group: active.active_group || "",
		active_server: active.active_server || "", active_delay: (int(active.active_delay || 0) > 0) ? int(active.active_delay) : null,
		server_count: length(sidx.srvs), sub_count: length(sidx.subs), groups: groups, pings: pings
	};
	if (o.include_subs !== false) {
		let subs = [];
		for (let sb in sidx.subs) {
			let g = meta[sb.id];
			push(subs, { id: sb.id, title: sb.title, url: sb.url, has_hwid: sb.has_hwid, auto_update: sb.auto_update, last_update: sb.last_update, last_status: sb.last_status, count: g ? length(g.servers) : 0, auto_count: g ? g.auto_count : 0 });
		}
		out.subscriptions = subs;
	}
	if (o.include_health !== false) {
		let tags = [];
		for (let s in sidx.srvs) push(tags, s.tag);
		let h_raw = health.load_health();
		let h_sum = health.compact_summary(h_raw, active.active_server || "");
		out.node_health = health.node_health_map(h_raw, tags);
		out.vpn_health = h_sum.vpn;
		out.vpn_degraded = !!h_sum.vpn_degraded;
		out.dns_err_60s = int(h_sum.dns_err_60s || 0);
		out.dial_err_60s = int(h_sum.dial_err_60s || 0);
		out.deep_job = jobs.status("vpn.deep");
	}
	return out;
};

export function ping_tags_parallel(tags, timeout_ms, prev_proxies) {
	if (type(tags) != "array" || length(tags) == 0) return {};
	let tmo = int(timeout_ms || 3500);
	if (tmo < 500) tmo = 500;
	if (tmo > 10000) tmo = 10000;
	let max_t = int((tmo + 1500) / 1000);
	if (max_t < 2) max_t = 2;
	let px_before = (type(prev_proxies) == "object") ? prev_proxies : (get_proxies(2000) || {});
	let sec = clash.read_secret();
	let hdrs = (length(sec) > 0) ? ["Authorization: Bearer " + sec] : [];

	let items = [];
	for (let i = 0; i < length(tags); i++) {
		push(items, {
			id: "t_" + i,
			url: common.CLASH_API + "/proxies/" + util.urlencode(tags[i]) + "/delay?timeout=" + tmo + "&url=https://www.gstatic.com/generate_204",
			headers: hdrs, ua: false, connect_timeout: 2, max_time: max_t, keep_body: true
		});
	}
	let res = common.mod("probes").curl_parallel(items, { parallel_max: 4 });
	let delays = {};
	for (let i = 0; i < length(tags); i++) {
		let r = res["t_" + i], d = -1;
		if (r && r.body) { try { let j = json(r.body); if (j && int(j.delay || 0) > 0) d = int(j.delay); } catch (e) {} }
		delays[tags[i]] = d;
	}
	try { save_ping_cache(delays, px_before); } catch (e) {}
	return delays;
};

export function ping_all(timeout_ms) {
	let srvs = store.load_servers().servers || [];
	if (length(srvs) == 0) return [];
	let tags = [];
	for (let s in srvs) push(tags, s.tag);
	let delays = ping_tags_parallel(tags, timeout_ms || 3500);
	let out = [];
	for (let i = 0; i < length(srvs); i++) {
		let s = srvs[i];
		push(out, { gidx: i, tag: s.tag, profile: s.profile || "custom", delay: (s.tag in delays) ? delays[s.tag] : -1, in_auto: !!s.in_auto });
	}
	return out;
};

export function pick_best_healthy(failed_tag, prefer_tags) {
	let all = ping_all(3000), pref = null;
	if (type(prefer_tags) == "array" && length(prefer_tags) > 0) {
		pref = {}; for (let t in prefer_tags) pref[t] = true;
	}
	let bp = null, ba = null, bany = null;
	for (let x in all) {
		if (x.delay <= 0 || x.tag == failed_tag) continue;
		if (pref && pref[x.tag] && (!bp || x.delay < bp.delay)) bp = x;
		if (x.in_auto && (!ba || x.delay < ba.delay)) ba = x;
		if (!bany || x.delay < bany.delay) bany = x;
	}
	return bp || ba || bany;
};

export function reconcile_vpn_refs() {
	lock.with_lock("state.lock", function() {
		let st = store.load_state(), srvs = store.load_servers().servers || [], ex = {};
		for (let s in srvs) if (s && s.tag) ex[s.tag] = true;
		let patch = {}, ch = false;
		if (st.vpn_paused_server && !ex[st.vpn_paused_server]) { patch.vpn_failover_paused = false; patch.vpn_paused_server = ""; ch = true; }
		if (st.vpn_selected_server && !ex[st.vpn_selected_server] && substr(st.vpn_selected_server, 0, 5) != "Auto ") { patch.vpn_selected_server = ""; ch = true; }
		if (length(srvs) == 0 && st.vpn_failover_paused) { patch.vpn_failover_paused = false; patch.vpn_paused_server = ""; ch = true; }
		if (ch) store.save_state(patch);
	}, { reentrant: true });
};

function resolve_server_index(srvs, sel) {
	let wt = (type(sel) == "object" && type(sel.tag) == "string" && length(trim(sel.tag)) > 0) ? sel.tag : ((type(sel) == "string" && length(trim(sel)) > 0) ? sel : null);
	let wg = (type(sel) == "object" && type(sel.gidx) == "int") ? sel.gidx : ((type(sel) == "int") ? sel : null);
	if (wt != null) { for (let i = 0; i < length(srvs); i++) if (srvs[i].tag == wt) return i; }
	if (wg != null && wg >= 0 && wg < length(srvs)) return wg;
	return -1;
}

export function toggle_auto(selector, in_auto) {
	return lock.with_lock("state.lock", function() {
		let data = store.load_servers(), srvs = data.servers || [], idx = resolve_server_index(srvs, selector);
		if (idx < 0) return { ok: false, status: 404, code: "NOT_FOUND", err: "Сервер не найден" };
		srvs[idx].in_auto = (type(in_auto) == "bool") ? in_auto : !srvs[idx].in_auto;
		data.servers = srvs;
		if (!store.save_servers(data)) return { ok: false, status: 500, code: "IO_ERROR", err: "Не удалось сохранить список серверов" };
		return { ok: true, gidx: idx, tag: srvs[idx].tag, in_auto: !!srvs[idx].in_auto };
	}, { reentrant: true });
};

export function delete_server(selector) {
	return lock.with_lock("state.lock", function() {
		let data = store.load_servers(), srvs = data.servers || [], idx = resolve_server_index(srvs, selector);
		if (idx < 0) return { ok: false, status: 404, code: "NOT_FOUND", err: "Сервер не найден" };
		let tag = srvs[idx].tag, next = [];
		for (let i = 0; i < length(srvs); i++) if (i != idx) push(next, srvs[i]);
		data.servers = next;
		if (!store.save_servers(data)) return { ok: false, status: 500, code: "IO_ERROR", err: "Не удалось сохранить список серверов" };
		reconcile_vpn_refs();
		return { ok: true, gidx: idx, tag: tag, remaining: length(next) };
	}, { reentrant: true });
};

export function clear_all() {
	return lock.with_lock("state.lock", function() {
		if (!store.save_servers({ subscriptions: [], servers: [] })) return { ok: false, status: 500, err: "Не удалось очистить серверы" };
		store.save_state({ vpn_failover_paused: false, vpn_paused_server: "", vpn_selected_server: "" });
		return { ok: true };
	}, { reentrant: true });
};

export function select_vpn_target(group, target) {
	let grp = trim("" + (group || "VPN")), tgt = trim("" + (target || ""));
	if (!tgt || length(tgt) > 160 || index(tgt, "\r") >= 0 || index(tgt, "\n") >= 0 || index(tgt, "\x00") >= 0) {
		return { ok: false, status: 422, code: "INVALID_TARGET", err: "Некорректный сервер" };
	}
	let px = get_proxies(2500);
	if (!px) return { ok: false, status: 503, code: "DAEMON_UNAVAILABLE", err: "sing-box / Clash API недоступен" };
	if (!px[grp] || !(px[grp].type in ["Selector", "URLTest", "Fallback"])) {
		return { ok: false, status: 404, code: "NOT_FOUND", err: "Группа прокси не найдена" };
	}
	if (grp == "VPN" && store.load_state().vpn_auto_failover === false && (substr(tgt, 0, 5) == "Auto " || px[tgt]?.type == "URLTest")) {
		return { ok: false, status: 422, code: "AUTO_FAILOVER_DISABLED", err: "Автоподбор выключен — выберите конкретный сервер" };
	}
	let old_act = (grp == "VPN") ? (resolve_active(px).active_server || "") : "";
	if (!clash.select_proxy(grp, tgt)) {
		return { ok: false, status: 404, code: "SELECT_FAILED", err: "Сервер не найден в группе " + grp };
	}
	let resumed = false;
	if (grp == "VPN") {
		let new_px = get_proxies(2000) || px;
		let new_act = resolve_active(new_px).active_server || tgt;
		if (old_act && old_act != new_act) try { clash.close_connections_by_chain(old_act); } catch (e) {}
		lock.with_lock("state.lock", function() {
			let cur = store.load_state();
			resumed = !!cur.vpn_failover_paused;
			store.save_state({ vpn_selected_server: tgt, vpn_failover_paused: false, vpn_paused_server: "" });
		}, { reentrant: true });
		if (resumed) { common.mod("fw").run("up"); util.syslog("routerctl-vpn", "info", "Manual select '" + tgt + "' resumed VPN"); }
		proc.spawn_bg("/usr/bin/routerctl gen-config");
		px = new_px;
	}
	let active = resolve_active(px), st = store.load_state();
	return {
		ok: true, group: grp, target: tgt, resumed: resumed,
		vpn_auto_failover: (st.vpn_auto_failover !== false), vpn_failover_paused: !!st.vpn_failover_paused,
		vpn_paused_server: st.vpn_paused_server || "", vpn_selected_server: st.vpn_selected_server || "",
		active_group: active.active_group, active_server: active.active_server,
		active_delay: (active.active_delay > 0) ? active.active_delay : null
	};
};

export function sync_device_selectors() {
	if (!is_running()) return { ok: false, synced: 0, skipped: "not_running" };
	let px = null;
	for (let i = 0; i < 8; i++) { px = get_proxies(2000); if (px && px.VPN) break; sleep(300); }
	if (!px) return { ok: false, synced: 0, err: "clash_api_unreachable" };
	let desired = {}, devs = store.load_devices().devices || {};
	for (let mac, d in devs) if (d && util.is_valid_ipv4(d.ip)) desired["DEV_" + replace(d.ip, ".", "_")] = trim("" + (d.vpn_target || "")) || "VPN";
	let synced = 0, changes = [], st = store.load_state();
	let want = st.vpn_failover_paused ? (st.vpn_paused_server || "") : ((st.vpn_auto_failover === false) ? (st.vpn_selected_server || "") : "");
	if (st.vpn_auto_failover === false && px.VPN) {
		if (want && px[want]?.type == "URLTest") want = resolve_leaf(px, want);
		else if (!want && px[px.VPN.now || ""]?.type == "URLTest") want = resolve_leaf(px, px.VPN.now);
	}
	if (want && px.VPN && (want in (px.VPN.all || [])) && (px.VPN.now || "") != want && clash.select_proxy("VPN", want)) {
		synced++; push(changes, "VPN -> " + want);
	}
	for (let k, v in px) {
		if (substr(k, 0, 4) != "DEV_" || v?.type != "Selector") continue;
		let w = desired[k] || "VPN";
		if (type(v.all) == "array" && !(w in v.all)) w = "VPN";
		if ((v.now || "") != w && clash.select_proxy(k, w)) { synced++; push(changes, k + " -> " + w); }
	}
	if (synced > 0) util.syslog("routerctl-vpn", "info", "Synced selectors: " + join(", ", changes));
	return { ok: true, synced: synced, changes: changes };
};

export function probe_paused_server(server_tag) {
	let st = store.load_state();
	if (!st.vpn_failover_paused) return { ok: true, paused: false, recovered: false, server: st.vpn_selected_server || "", delay: null };
	let watch_srv = trim("" + (server_tag || st.vpn_paused_server || st.vpn_selected_server || ""));
	if (!watch_srv) return { ok: false, err: "Сервер на паузе не указан" };
	let in_srvs = false;
	for (let s in (store.load_servers().servers || [])) if (s && s.tag == watch_srv) { in_srvs = true; break; }
	if (!in_srvs) return { ok: true, paused: true, recovered: false, missing: true, server: watch_srv, delay: null };
	if (!is_running()) return { ok: false, err: "sing-box не запущен" };
	let px = get_proxies(2500);
	if (px && !px[watch_srv]) return { ok: true, paused: true, recovered: false, missing: true, server: watch_srv, delay: null };
	let d1 = ping_node(watch_srv, 4500);
	if (d1 <= 0) return { ok: true, paused: true, recovered: false, server: watch_srv, delay: null };
	sleep(1200);
	let d2 = ping_node(watch_srv, 4500);
	if (d2 <= 0) return { ok: true, paused: true, recovered: false, server: watch_srv, delay: null };
	try { save_ping_cache({ [watch_srv]: d2 }, px); } catch (e) {}
	let did = false, already = false;
	lock.with_lock("state.lock", function() {
		let cur = store.load_state();
		if (!cur.vpn_failover_paused) already = true;
		else if (!cur.vpn_paused_server || cur.vpn_paused_server == watch_srv) {
			store.save_state({ vpn_failover_paused: false, vpn_paused_server: "", vpn_selected_server: watch_srv });
			did = true;
		}
	}, { reentrant: true });
	if (did) {
		clash.select_proxy("VPN", watch_srv);
		common.mod("fw").run("up");
		proc.spawn_bg("/usr/bin/routerctl gen-config");
		if (fs.stat(WD_DEAD_FILE)) fs.unlink(WD_DEAD_FILE);
		util.syslog("routerctl-wd", "info", sprintf("Paused VPN '%s' recovered (%dms/%dms)", watch_srv, d1, d2));
	}
	return { ok: true, paused: !(did || already), recovered: (did || already), server: watch_srv, delay: d2 };
};

export function resume_from_pause_auto() {
	let old_p = "", can_run = false;
	lock.with_lock("state.lock", function() {
		let cur = store.load_state();
		old_p = cur.vpn_paused_server || "";
		store.save_state({ vpn_auto_failover: true, vpn_failover_paused: false, vpn_paused_server: "" });
		can_run = common.should_run_vpn();
	}, { reentrant: true });
	if (!can_run) return { ok: true, resumed: false, selected: "", smart_started: false };
	if (!is_running()) { proc.sh_exec("/etc/init.d/vpn-router start >/dev/null 2>&1"); sleep(1500); }
	let chosen = "Auto (Best)", px = is_running() ? get_proxies(2500) : null;
	if (px && px.VPN) {
		let best = pick_best_healthy(old_p, px["Auto (Best)"]?.all);
		if (best && best.tag) chosen = best.tag;
		clash.select_proxy("VPN", chosen);
		if (old_p && old_p != chosen) clash.close_connections_by_chain(old_p);
		store.save_state({ vpn_selected_server: (chosen != "Auto (Best)") ? chosen : "" });
	}
	common.mod("fw").run("up");
	proc.spawn_bg("/usr/bin/routerctl gen-config");
	if (fs.stat(WD_DEAD_FILE)) fs.unlink(WD_DEAD_FILE);
	let sm = jobs.start("vpn.smart", { force: false });
	util.syslog("routerctl-wd", "info", "Auto-failover resumed VPN -> '" + chosen + "'");
	return { ok: true, resumed: true, selected: chosen, smart_started: !!(sm && (sm.ok || sm.already_running)) };
};
