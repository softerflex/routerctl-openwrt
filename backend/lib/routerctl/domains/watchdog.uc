// Self-healing watchdog: split fast/deep locks, 5-plane VPN heal, 1h metrics buffer, dns_vpn degradation
import * as fs from "fs";
import * as sock from "socket";
import * as util from "/usr/lib/routerctl/core/util.uc";
import * as lock from "/usr/lib/routerctl/core/lock.uc";
import * as store from "/usr/lib/routerctl/core/store.uc";
import * as instance from "/usr/lib/routerctl/core/instance.uc";
import * as proc from "/usr/lib/routerctl/core/proc.uc";
import * as jobs from "/usr/lib/routerctl/core/jobs.uc";
import * as common from "/usr/lib/routerctl/common.uc";
import * as clash from "/usr/lib/routerctl/net/clash.uc";
import * as fw from "/usr/lib/routerctl/net/fw.uc";
import * as health from "/usr/lib/routerctl/domains/health.uc";
import * as pool from "/usr/lib/routerctl/domains/vpn/pool.uc";

function _zapret() { return common.mod("zapret"); }

const FAST_LOCK = "watchdog-fast.lock", DEEP_LOCK = "watchdog-deep.lock";
const WD_DEAD = lock.LOCK_DIR + "/wd-dead.ts", METRICS_FILE = util.RUN_DIR + "/metrics.json";
const METRICS_PREV = util.RUN_DIR + "/metrics-net.prev", DNS_FILE = "/tmp/routerctl-dns.servers";
const DEAD_CD = 240, DEEP_INTERVAL = 600, METRICS_MAX = 60;
const MONTHS = { Jan:1, Feb:2, Mar:3, Apr:4, May:5, Jun:6, Jul:7, Aug:8, Sep:9, Oct:10, Nov:11, Dec:12 };

function in_dead_cd() { let r = trim(fs.readfile(WD_DEAD) || ""); return !!(r && match(r, /^[0-9]+$/) && (time() - int(r)) < DEAD_CD); }
function mark_dead() { util.ensure_dir(lock.LOCK_DIR, util.MODE_DIR_700); util.atomic_write_text(WD_DEAD, "" + time() + "\n", util.MODE_FIL_600); }
function clear_dead() { if (fs.stat(WD_DEAD)) fs.unlink(WD_DEAD); }
function gen_cfg_bg() { proc.spawn_bg("/usr/bin/routerctl gen-config"); }

function persist_dev_targets(upd) {
	if (length(keys(upd)) == 0) return;
	let ch = false;
	lock.with_lock("state.lock", function() {
		let data = store.load_devices();
		for (let mac, dev in (data.devices || {})) {
			if (dev && dev.ip && (dev.ip in upd) && (dev.vpn_target || "VPN") != upd[dev.ip]) { dev.vpn_target = upd[dev.ip]; ch = true; }
		}
		if (ch) store.save_devices(data);
	}, { reentrant: true });
	if (ch) gen_cfg_bg();
}

function set_fb(key, on, now, reason, cd) {
	health.update_health(function(h) {
		h.fallback[key + "_vpn"] = !!on; h.fallback[key + "_since"] = on ? now : 0;
		h.fallback[key + "_reason"] = on ? (reason || "") : "";
		if (cd > 0) h.cooldowns[key + "_retry_ts"] = now + cd;
	});
	proc.sh_exec("/usr/bin/routerctl fw-reload >/dev/null 2>&1");
}
function set_cd(key, ts) { health.update_health(function(h) { h.cooldowns[key + "_retry_ts"] = ts; }); }

export function probe_dns_5354() {
	let pkt = "\x42\x19\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x0acloudflare\x03com\x00\x00\x01\x00\x01";
	for (let i = 0; i < 2; i++) {
		let s = null;
		try {
			s = sock.create(sock.AF_INET, sock.SOCK_DGRAM | sock.SOCK_NONBLOCK);
			if (!s) continue;
			s.connect(sock.sockaddr({ address: "127.0.0.1", port: 5354 })); s.send(pkt);
			let ev = sock.poll(1800, [s, sock.POLLIN]);
			let r = (ev && length(ev) > 0 && (ev[0][1] & sock.POLLIN)) ? s.recv(512) : null;
			try { s.close(); } catch (e) {}
			if (r && length(r) >= 12 && ord(r, 0) == 0x42 && ord(r, 1) == 0x19 &&
			    (ord(r, 2) & 0x80) != 0 && (ord(r, 3) & 0x0f) == 0 && (ord(r, 6) * 256 + ord(r, 7)) >= 1) return true;
		} catch (e) { if (s) { try { s.close(); } catch (e2) {} } }
	}
	return false;
};
export const probe_dns_5353 = probe_dns_5354;

function scan_vpn_degradation() {
	let now = time(), lt = localtime(now), now_sod = lt.hour * 3600 + lt.min * 60 + lt.sec;
	let dns_err = 0, dial_err = 0;
	for (let ln in split(proc.sh_exec("logread -l 120 2>/dev/null").out || "", "\n")) {
		let m = match(ln, /^[A-Z][a-z]{2}\s+([A-Z][a-z]{2})\s+([0-9]{1,2})\s+([0-9]{2}):([0-9]{2}):([0-9]{2})\s+([0-9]{4})\s+(.*)$/);
		if (!m) continue;
		let sod = int(m[3]) * 3600 + int(m[4]) * 60 + int(m[5]), diff = now_sod - sod;
		if (!(int(m[6]) == lt.year && (MONTHS[m[1]] || 0) == lt.mon && int(m[2]) == lt.mday)) {
			if (now_sod < 120 && sod > 86280) diff = now_sod + 86400 - sod; else continue;
		}
		if (diff < -5 || diff > 60) continue;
		let b = m[7] || "";
		if (match(b, /dns_vpn.*failed|server dns_vpn:/i)) dns_err++;
		if (match(b, /(sing-box|vpn-router).*dial (tcp|udp).*i\/o timeout/i)) dial_err++;
	}
	let degraded = (dns_err >= 3 || dial_err >= 5);
	try { health.update_health(function(h) { h.vpn_degraded = degraded; h.dns_err_60s = dns_err; h.dial_err_60s = dial_err; h.degraded_ts = now; }); } catch (e) {}
	return { vpn_degraded: degraded, dns_err_60s: dns_err, dial_err_60s: dial_err };
}

function record_metrics(sb_up) {
	let now = time(), rx_b = 0, tx_b = 0, rx_bps = 0, tx_bps = 0;
	let wdev = instance.get_wan_dev();
	let rx_s = trim(fs.readfile("/sys/class/net/" + wdev + "/statistics/rx_bytes") || "");
	let tx_s = trim(fs.readfile("/sys/class/net/" + wdev + "/statistics/tx_bytes") || "");
	let have_wan = (match(rx_s, /^[0-9]+$/) && match(tx_s, /^[0-9]+$/));
	if (have_wan) { rx_b = int(rx_s); tx_b = int(tx_s); }
	else {
		for (let ln in split(fs.readfile("/proc/net/dev") || "", "\n")) {
			let col = index(ln, ":");
			if (col <= 0 || trim(substr(ln, 0, col)) != wdev) continue;
			let cols = split(trim(substr(ln, col + 1)), /\s+/);
			if (length(cols) >= 9 && match(cols[0], /^[0-9]+$/) && match(cols[8], /^[0-9]+$/)) {
				rx_b = int(cols[0]); tx_b = int(cols[8]); have_wan = true;
			}
			break;
		}
	}
	if (have_wan) {
		let prev = store.read_json(METRICS_PREV, null), dt = (type(prev) == "object" && int(prev.ts || 0) > 0) ? (now - int(prev.ts)) : 0;
		if (dt > 0 && dt <= 600) {
			if (rx_b >= int(prev.rx || 0)) rx_bps = int((rx_b - int(prev.rx || 0)) / dt);
			if (tx_b >= int(prev.tx || 0)) tx_bps = int((tx_b - int(prev.tx || 0)) / dt);
		}
		util.ensure_dir(util.RUN_DIR, util.MODE_DIR_700);
		util.atomic_write_json(METRICS_PREV, { ts: now, rx: rx_b, tx: tx_b }, util.MODE_FIL_600, false);
	}
	let mi = fs.readfile("/proc/meminfo") || "";
	let tot = int((match(mi, /MemTotal:\s+(\d+)/) || [])[1] || 0);
	let eff = int((match(mi, /MemAvailable:\s+(\d+)/) || match(mi, /MemFree:\s+(\d+)/) || [])[1] || 0);
	let used = (tot > eff) ? (tot - eff) : 0;
	let la0 = split(trim(fs.readfile("/proc/loadavg") || "0"), /\s+/)[0] || "0";
	let load1 = match(la0, /^[0-9]+(\.[0-9]+)?$/) ? (int((la0 * 1.0) * 100.0 + 0.5) / 100.0) : 0.0;
	let cd = sb_up ? clash.get_connections(1000) : null;
	let conns = (cd && type(cd.connections) == "array") ? length(cd.connections) : proc.count_conntrack();
	if (cd && type(cd.connections) == "array") {
		let by_ip = {};
		for (let c in cd.connections) { let sip = c?.metadata?.sourceIP; if (sip) by_ip[sip] = (by_ip[sip] || 0) + 1; }
		util.ensure_dir(util.RUN_DIR, util.MODE_DIR_700);
		util.atomic_write_json(util.RUN_DIR + "/conn-counts.json", { ts: now, total: conns, by_ip: by_ip }, util.MODE_FIL_600, false);
	}
	let entry = { ts: now, rx_bps: rx_bps, tx_bps: tx_bps, ram_used_mb: int((used * 10 + 512) / 1024) / 10.0, ram_avail_mb: int((eff * 10 + 512) / 1024) / 10.0, load1: load1, conns: conns };
	let arr = store.read_json(METRICS_FILE, []);
	if (type(arr) != "array") arr = [];
	push(arr, entry);
	if (length(arr) > METRICS_MAX) arr = slice(arr, length(arr) - METRICS_MAX);
	util.ensure_dir(util.RUN_DIR, util.MODE_DIR_700);
	util.atomic_write_json(METRICS_FILE, arr, util.MODE_FIL_600, false);
	return entry;
}

function check_dataplane(st, sv, dv) {
	let actions = [];
	// Sweep dead-worker or stale probe tmp dirs so crashed/cancelled workers never leave curl.cfg on tmpfs
	let tmp_dir = util.RUN_DIR + "/tmp", now_ts = time();
	for (let fn in (fs.lsdir(tmp_dir) || [])) {
		let mp = match(fn, /^(prb|yi)_([0-9]+)_[0-9a-f]+(\.json)?$/);
		let mu = !mp && match(fn, /^(prb_[0-9a-f]+|yi_[0-9a-f]+\.json)$/);
		if (!mp && !mu) continue;
		let p = tmp_dir + "/" + fn, st_p = fs.stat(p);
		if (!st_p) continue;
		if (mp) { if (fs.stat("/proc/" + mp[2])) continue; }
		else if ((now_ts - int(st_p.mtime || 0)) < 300) continue;
		if (st_p.type == "directory") { for (let c in (fs.lsdir(p) || [])) fs.unlink(p + "/" + c); fs.rmdir(p); } else fs.unlink(p);
	}
	if (common.should_run_vpn(st, sv, dv) && !st.vpn_failover_paused) {
		let alive = pool.is_running(), p_ok = alive && fw.ports_ready();
		if (!alive || !p_ok) {
			util.syslog("routerctl-wd", "warning", sprintf("sing-box unhealthy (pid=%d ports=%d) — restarting", alive?1:0, p_ok?1:0));
			proc.sh_exec(alive ? "/etc/init.d/vpn-router restart >/dev/null 2>&1" : "/etc/init.d/vpn-router start >/dev/null 2>&1");
			fw.run("up"); push(actions, "restarted_vpn");
		} else {
			let tbl = proc.sh_exec("nft list table inet singbox 2>/dev/null");
			let nft_ok = (tbl.code == 0 && index(tbl.out, "chain prerouting {") >= 0 && index(tbl.out, "chain dns_hijack {") >= 0);
			let ipr_ok = !!match(proc.sh_exec("ip -4 rule show 2>/dev/null").out || "", /(^|\n)100:.*fwmark 0x1\b.*lookup 100\b/);
			let rt_ok  = (index(proc.sh_exec("ip -4 route show table 100 2>/dev/null").out || "", "local default dev lo") >= 0);
			let dns_ok = (index(fs.readfile(DNS_FILE) || "", "127.0.0.1#5354") >= 0);
			if (!nft_ok || !ipr_ok || !rt_ok || !dns_ok) {
				util.syslog("routerctl-wd", "warning", sprintf("VPN data-plane broken (nft=%d ipr=%d rt=%d dns=%d) — healing", nft_ok?1:0, ipr_ok?1:0, rt_ok?1:0, dns_ok?1:0));
				fw.run("up"); push(actions, "healed_dataplane");
			} else if (!probe_dns_5354()) {
				if (!clash.get_proxies(1500)) {
					util.syslog("routerctl-wd", "warning", "sing-box DNS :5354 & Clash API hung — restarting");
					proc.sh_exec("/etc/init.d/vpn-router restart >/dev/null 2>&1"); fw.run("up"); push(actions, "restarted_hung_vpn");
				} else push(actions, "dns_5354_timeout");
			}
		}
	}
	if (fs.stat("/etc/init.d/zapret2") && _zapret().expected_running() && !proc.is_q300_active()) {
		util.syslog("routerctl-wd", "warning", "Zapret2 nfqws2 (q300) down — restarting");
		proc.sh_exec("/etc/init.d/zapret2 restart >/dev/null 2>&1"); push(actions, "restarted_zapret");
	}
	if (fs.stat("/etc/init.d/tg-ws-proxy") && st.tgws_enabled !== false) {
		let alive = (length(proc.find_pids("tg-ws-proxy")) > 0);
		let tbl = proc.sh_exec("nft list chain inet tg_ws_proxy_rs prerouting 2>/dev/null");
		let nft_ok = (tbl.code == 0 && length(trim(tbl.out)) > 0);
		let ipr_ok = (index(proc.sh_exec("ip -4 rule show 2>/dev/null").out || "", "727:") >= 0);
		if (!alive || !nft_ok || !ipr_ok) {
			util.syslog("routerctl-wd", "warning", sprintf("TGWS broken (pid=%d nft=%d ipr=%d) — restarting", alive?1:0, nft_ok?1:0, ipr_ok?1:0));
			proc.sh_exec("/etc/init.d/tg-ws-proxy restart >/dev/null 2>&1"); push(actions, "restarted_tgws");
		} else if (index(tbl.out, 'comment "tgws-counter"') < 0) {
			proc.sh_exec('nft insert rule inet tg_ws_proxy_rs prerouting iifname @lan meta l4proto tcp ip daddr @ip_telegram meta mark == 0x00000000 counter comment "\\"tgws-counter\\"" 2>/dev/null || true');
			push(actions, "reattached_tgws_counter");
		}
	}
	return actions;
}

function find_best_deep_replacement(failed_tag, nodes_pool, px) {
	let nodes = (type(nodes_pool) == "array") ? nodes_pool : [];
	if (length(nodes) == 0) return null;
	let delays = pool.ping_tags_parallel(nodes, 3000, px), alive = [];
	for (let n in nodes) if (n != failed_tag && (delays[n] || 0) > 0) push(alive, { tag: n, delay: delays[n] });
	alive = sort(alive, function(a, b) { return a.delay - b.delay; });
	let best = null, lim = (length(alive) < 5) ? length(alive) : 5;
	for (let i = 0; i < lim; i++) {
		let dr = health.check_vpn_node_deep(alive[i].tag);
		if (!dr.healthy) continue;
		let tier = dr.openai_ok ? 1 : 2;
		if (!best || tier < best.tier || (tier == best.tier && (dr.avg_ms || 9999) < (best.avg_ms || 9999))) {
			best = { tag: alive[i].tag, tier: tier, avg_ms: dr.avg_ms || alive[i].delay, deep: dr };
		}
		if (tier == 1 && alive[i].delay < 350) break;
	}
	return best;
}

function deep_vpn_phase(st, px, auto_fo, actions) {
	let cur = pool.resolve_active(px).active_server || "";
	if (!cur) return { healthy: false, info: null };
	let vr = health.check_vpn_node_deep(cur, { is_active: true, active_server: cur });
	let info = null, healthy = false;
	if (vr.healthy) { healthy = true; info = { ok: true, server: cur, passed: vr.passed }; }
	else {
		sleep(3000);
		let vr2 = health.check_vpn_node_deep(cur, { is_active: true, active_server: cur });
		if (vr2.healthy) { healthy = true; info = { ok: true, server: cur, passed: vr2.passed, retried: true }; }
		else if (auto_fo) {
			let rep = find_best_deep_replacement(cur, px["Auto (Best)"]?.all, px);
			if (rep) {
				clash.select_proxy("VPN", rep.tag); clash.close_connections_by_chain(cur);
				store.save_state({ vpn_selected_server: rep.tag }); gen_cfg_bg();
				health.update_health(function(h) { h.vpn = rep.deep; });
				healthy = true;
				util.syslog("routerctl-wd", "warning", sprintf("VPN deep failover: '%s' -> '%s' (%d/10)", cur, rep.tag, rep.deep.passed || 0));
				push(actions, "vpn_deep_failover:" + cur + "->" + rep.tag);
				info = { ok: true, failover: true, from: cur, to: rep.tag, failed: vr2.failed };
			} else info = { ok: false, server: cur, failed: vr2.failed };
		} else info = { ok: false, server: cur, failed: vr2.failed, auto_failover: false };
	}
	if (auto_fo) {
		let seen = { [cur]: true }, upd = {};
		for (let k, v in px) {
			if (substr(k, 0, 4) != "DEV_" || v.type != "Selector" || !v.now || v.now == "VPN") continue;
			let leaf = pool.resolve_leaf(px, v.now);
			if (!leaf || seen[leaf]) continue;
			seen[leaf] = true;
			if (!health.check_vpn_node_deep(leaf, { is_active: false, active_server: cur }).healthy) {
				sleep(3000);
				if (!health.check_vpn_node_deep(leaf, { is_active: false, active_server: cur }).healthy && clash.select_proxy(k, "VPN")) {
					clash.close_connections_by_chain(leaf);
					let dip = replace(substr(k, 4), "_", ".");
					if (util.is_valid_ipv4(dip)) upd[dip] = "VPN";
					push(actions, "dev_deep_failover:" + k);
				}
			}
		}
		persist_dev_targets(upd);
	}
	return { healthy: healthy, info: info };
}

export function run_deep() {
	let dlk = lock.try_lock(DEEP_LOCK);
	if (!dlk) return { ok: true, skipped: "deep_busy" };
	let report = null, err = null;
	try {
		if (lock.is_held("smart.lock") || lock.is_held("apply.lock")) { dlk.release(); return { ok: true, skipped: "smart_or_apply_busy" }; }
		let st = store.load_state(), now = time();
		health.update_health(function(h) { h.deep_last_ts = now; });
		report = { ok: true, ts: now, vpn: null, zapret: null, tgws: null, actions: [] };
		let px = pool.is_running() ? clash.get_proxies() : null, vpn_ok = false;

		if (px && px.VPN && !st.vpn_failover_paused && !in_dead_cd()) {
			let vr = deep_vpn_phase(st, px, st.vpn_auto_failover !== false, report.actions);
			vpn_ok = vr.healthy; report.vpn = vr.info;
		}
		if (_zapret().expected_running()) {
			let hz = health.load_health(), z_fb = !!hz.fallback.zapret_vpn;
			if (st.zapret_youtube === false && st.zapret_discord === false) {
				if (z_fb) set_fb("zapret", false, now, "", 0);
				report.zapret = { ok: true, skipped: "services_disabled" };
			} else {
				let zr = health.check_zapret_deep(true);
				if (!z_fb && zr.healthy) report.zapret = { ok: true, strategy: zr.strategy };
				else if (!z_fb) {
					sleep(3000); let zr2 = health.check_zapret_deep(true);
					if (zr2.healthy) report.zapret = { ok: true, strategy: zr2.strategy, retried: true };
					else if (now < int(hz.cooldowns.zapret_retry_ts || 0)) report.zapret = { ok: false, cooldown: true, failed: zr2.failed };
					else {
						let ar = _zapret().auto_strategy();
						if (ar.code == "JOB_ALREADY_RUNNING") { report.zapret = { ok: false, busy: true }; }
						else if (ar.ok && ar.healthy) { report.zapret = { ok: true, recovered_strategy: ar.strategy }; push(report.actions, "zapret_rotated:" + ar.strategy); }
						else if (vpn_ok) { set_fb("zapret", true, now, join(",", zr2.failed || []), 600); push(report.actions, "zapret_fallback_vpn"); report.zapret = { ok: false, fallback_vpn: true, failed: zr2.failed }; }
						else { set_cd("zapret", now + 600); report.zapret = { ok: false, fallback_vpn: false, failed: zr2.failed }; }
					}
				} else {
					if (!zr.healthy && now >= int(hz.cooldowns.zapret_retry_ts || 0)) { set_cd("zapret", now + 600); let ar = _zapret().auto_strategy(); if (ar.ok && ar.deep) zr = ar.deep; }
					if (zr.healthy) { set_fb("zapret", false, now, "", 0); push(report.actions, "zapret_recovered"); report.zapret = { ok: true, recovered: true, strategy: zr.strategy }; }
					else report.zapret = { ok: false, fallback_vpn: true, failed: zr.failed };
				}
			}
		}
		if (st.tgws_enabled !== false) {
			let ht = health.load_health(), t_fb = !!ht.fallback.tgws_vpn, tr = health.check_tgws_deep(true);
			if (!t_fb && tr.healthy) report.tgws = { ok: true, profile: st.tgws_profile || "auto" };
			else if (!t_fb) {
				sleep(3000); let tr2 = health.check_tgws_deep(true);
				if (tr2.healthy) report.tgws = { ok: true, retried: true };
				else if (now < int(ht.cooldowns.tgws_retry_ts || 0)) report.tgws = { ok: false, cooldown: true, failed: tr2.failed };
				else {
					proc.sh_exec("/etc/init.d/tg-ws-proxy restart >/dev/null 2>&1"); sleep(3000);
					let tr3 = health.check_tgws_deep(true);
					if (tr3.healthy) { push(report.actions, "tgws_restarted_ok"); report.tgws = { ok: true, recovered: "restart" }; }
					else {
						if ((st.tgws_profile || "auto") == "auto") {
							util.syslog("routerctl-wd", "warning", "TGWS Step 2: switching profile auto -> fast_http");
							store.save_state({ tgws_profile: "fast_http" });
							proc.sh_exec("/etc/init.d/tg-ws-proxy restart >/dev/null 2>&1"); sleep(4000);
							tr3 = health.check_tgws_deep(true);
						}
						if (tr3.healthy) { push(report.actions, "tgws_fast_http_ok"); report.tgws = { ok: true, recovered: "fast_http" }; }
						else if (vpn_ok) { set_fb("tgws", true, now, join(",", tr3.failed || []), 300); push(report.actions, "tgws_fallback_vpn"); report.tgws = { ok: false, fallback_vpn: true, failed: tr3.failed }; }
						else { set_cd("tgws", now + 300); report.tgws = { ok: false, fallback_vpn: false, failed: tr3.failed }; }
					}
				}
			} else {
				if (!tr.healthy && now >= int(ht.cooldowns.tgws_retry_ts || 0)) { set_cd("tgws", now + 300); proc.sh_exec("/etc/init.d/tg-ws-proxy restart >/dev/null 2>&1"); sleep(3000); tr = health.check_tgws_deep(true); }
				if (tr.healthy) { set_fb("tgws", false, now, "", 0); push(report.actions, "tgws_recovered"); report.tgws = { ok: true, recovered: true }; }
				else report.tgws = { ok: false, fallback_vpn: true, failed: tr.failed };
			}
		}
	} catch (e) { err = e; }
	dlk.release();
	if (err != null) die(err);
	return report;
};

export function run(force_deep) {
	let wlk = lock.try_lock(FAST_LOCK);
	if (!wlk) return { ok: true, skipped: "watchdog_fast_busy" };
	let res = null, err = null, do_sync = false, do_bg = false;
	try {
		let sb_up = pool.is_running();
		let metrics = record_metrics(sb_up), deg = scan_vpn_degradation();
		if (lock.is_held("apply.lock")) {
			res = { ok: true, skipped: "apply_busy", metrics: metrics, degradation: deg };
		} else {
			let st = store.load_state(), sv = store.load_servers(), dv = store.load_devices(), now = time();
			let liveness = check_dataplane(st, sv, dv);
			sb_up = pool.is_running();
			let auto_fo = (st.vpn_auto_failover !== false), paused = !!st.vpn_failover_paused;
			let psrv = trim("" + (st.vpn_paused_server || "")), target = "", switched = "", res_srv = "";
			let fo_main = false, paused_now = false, resumed = false, all_dead = false, dev_fo = [];
			let need_vpn = common.should_run_vpn(st, sv, dv), smart_busy = lock.is_held("smart.lock");
			let px = sb_up ? clash.get_proxies() : null;

			if (!need_vpn && paused) {
				lock.with_lock("state.lock", function() { let cur = store.load_state(); if (cur.vpn_failover_paused && !common.should_run_vpn(cur)) store.save_state({ vpn_failover_paused: false, vpn_paused_server: "" }); }, { reentrant: true });
				paused = false; psrv = "";
			} else if (need_vpn && paused && auto_fo) {
				let rr = pool.resume_from_pause_auto();
				if (rr && rr.resumed) { paused = false; resumed = true; res_srv = rr.selected || ""; switched = res_srv; psrv = ""; }
			} else if (need_vpn && paused && !auto_fo) {
				target = psrv || st.vpn_selected_server || (px ? pool.resolve_active(px).active_server : "") || "";
				if (sb_up && !smart_busy && px && target && px[target] && clash.get_delay(target, null, 5000) > 0) {
					sleep(1500);
					if (clash.get_delay(target, null, 5000) > 0) {
						let ok_r = false;
						lock.with_lock("state.lock", function() { let cur = store.load_state(); if (cur.vpn_failover_paused && (!cur.vpn_paused_server || cur.vpn_paused_server == target)) { store.save_state({ vpn_failover_paused: false, vpn_paused_server: "", vpn_selected_server: target }); ok_r = true; } }, { reentrant: true });
						if (ok_r) { clash.select_proxy("VPN", target); fw.run("up"); gen_cfg_bg(); clear_dead(); paused = false; resumed = true; res_srv = target; psrv = ""; }
					}
				}
			} else if (need_vpn && sb_up && !smart_busy && px && px.VPN) {
				target = pool.resolve_active(px).active_server;
				if (!auto_fo) {
					let pin = st.vpn_selected_server || "";
					if (pin && px[pin]?.type == "URLTest") pin = pool.resolve_leaf(px, pin);
					if (pin && (pin in (px.VPN.all || [])) && (px.VPN.now || "") != pin && clash.select_proxy("VPN", pin)) target = pin;
					else if (target && px[px.VPN.now || ""]?.type == "URLTest" && (target in (px.VPN.all || []))) { clash.select_proxy("VPN", target); store.save_state({ vpn_selected_server: target }); }
					if (target && clash.get_delay(target, null, 5000) <= 0) {
						sleep(2000);
						if (clash.get_delay(target, null, 5000) <= 0) {
							let cpx = clash.get_proxies(), did_p = false;
							if (cpx && pool.resolve_active(cpx).active_server == target) {
								lock.with_lock("state.lock", function() { let cur = store.load_state(); if (cur.vpn_auto_failover === false && !cur.vpn_failover_paused && cur.vpn_enabled !== false && (!cur.vpn_selected_server || cur.vpn_selected_server == target)) { store.save_state({ vpn_failover_paused: true, vpn_paused_server: target, vpn_selected_server: target }); did_p = true; } }, { reentrant: true });
							}
							if (did_p) { clash.close_connections_by_chain(target); fw.run("up"); gen_cfg_bg(); util.syslog("routerctl-wd", "warning", "Pinned VPN '" + target + "' failed — paused"); paused = true; paused_now = true; psrv = target; }
						} else clear_dead();
					} else if (target) clear_dead();
				} else if (target) {
					if (clash.get_delay(target, null, 5000) > 0) clear_dead();
					else if (in_dead_cd()) all_dead = true;
					else {
						sleep(2000);
						if (clash.get_delay(target, null, 5000) > 0) clear_dead();
						else {
							fo_main = true;
							let best = pool.pick_best_healthy(target, px["Auto (Best)"]?.all);
							if (best && best.tag) {
								switched = best.tag; clash.select_proxy("VPN", switched); clash.close_connections_by_chain(target);
								clear_dead(); store.save_state({ vpn_selected_server: switched }); gen_cfg_bg();
								util.syslog("routerctl-wd", "warning", "Failover '" + target + "' -> '" + switched + "' (purged hung flows)");
								jobs.start("vpn.smart", { force: false });
							} else { all_dead = true; mark_dead(); util.syslog("routerctl-wd", "err", "All VPN nodes unreachable — fail-closed " + DEAD_CD + "s"); }
						}
					}
					if (!all_dead) {
						let upd = {};
						for (let k, v in px) {
							if (substr(k, 0, 4) != "DEV_" || v.type != "Selector" || !v.now || v.now == "VPN") continue;
							let leaf = pool.resolve_leaf(px, v.now);
							if (!leaf || clash.get_delay(leaf, null, 4500) > 0) continue;
							sleep(2000);
							if (clash.get_delay(leaf, null, 4500) > 0) continue;
							let dest = "VPN";
							if (substr(v.now, 0, 5) == "Auto " && type(px[v.now]?.all) == "array") { let b = pool.pick_best_healthy(leaf, px[v.now].all); if (b) dest = b.tag; }
							if (clash.select_proxy(k, dest)) {
								clash.close_connections_by_chain(leaf);
								let dip = replace(substr(k, 4), "_", ".");
								if (util.is_valid_ipv4(dip)) upd[dip] = dest;
								push(dev_fo, k + " (" + v.now + " -> " + dest + ")");
							}
						}
						persist_dev_targets(upd);
					}
				}
			}

			let h0 = health.load_health();
			if ((!!force_deep || ((now - int(h0.deep_last_ts || 0)) >= DEEP_INTERVAL)) && !smart_busy && !lock.is_held(DEEP_LOCK)) {
				if (force_deep) do_sync = true; else do_bg = true;
			}
			res = { ok: true, liveness_actions: liveness, auto_failover: auto_fo, vpn_failover_paused: paused, vpn_paused_server: psrv, paused_now: paused_now, resumed_from_pause: resumed, resumed_server: res_srv, target: target, failover_main: fo_main, switched_to: switched, all_dead: all_dead, dev_failovers: dev_fo, degradation: deg, metrics: metrics, deep_spawned: do_bg, deep: null };
		}
	} catch (e) { err = e; }
	wlk.release();
	if (err != null) die(err);
	if (do_sync && res) res.deep = run_deep();
	else if (do_bg) proc.spawn_bg("/usr/bin/routerctl watchdog --deep-bg", util.RUN_DIR + "/wd-deep.last");
	return res;
};
