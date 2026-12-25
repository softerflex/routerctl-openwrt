// System Metrics (shared proc ctx, unified flash_pct int, metrics.json sparklines), Fast Redacted Logs & Reboot
import * as fs from "fs";
import * as util from "/usr/lib/routerctl/core/util.uc";
import * as store from "/usr/lib/routerctl/core/store.uc";
import * as instance from "/usr/lib/routerctl/core/instance.uc";
import * as proc from "/usr/lib/routerctl/core/proc.uc";
import * as openflux from "/usr/lib/routerctl/domains/openflux.uc";

const METRICS_FILE = util.RUN_DIR + "/metrics.json";

function read_loadavg() {
	let p = split(trim(fs.readfile("/proc/loadavg") || ""), /\s+/);
	let f = function(s) { return (s && match(s, /^[0-9]+(\.[0-9]+)?$/)) ? (int((s * 1.0) * 100.0 + 0.5) / 100.0) : 0.0; };
	return [f(p[0]), f(p[1]), f(p[2])];
}

function read_zram() {
	let tot_kb = 0, used_kb = 0;
	for (let line in split(fs.readfile("/proc/swaps") || "", "\n")) {
		if (index(line, "/zram") < 0) continue;
		let p = split(trim(line), /\s+/);
		if (length(p) >= 4) { tot_kb += int(p[2] || 0); used_kb += int(p[3] || 0); }
	}
	return { zram_total_mb: int((tot_kb + 512) / 1024), zram_used_mb: int((used_kb + 512) / 1024) };
}

function read_mem(sys_info) {
	if (sys_info && type(sys_info.memory) == "object" && int(sys_info.memory.total || 0) > 0) {
		let tot = int((int(sys_info.memory.total / 1024) + 512) / 1024);
		let av  = int((int((sys_info.memory.available || sys_info.memory.free || 0) / 1024) + 512) / 1024);
		return { ram_total_mb: tot, ram_avail_mb: av, ram_used_mb: (tot >= av) ? (tot - av) : 0 };
	}
	let tot_kb = 0, av_kb = 0, fr_kb = 0;
	for (let l in split(fs.readfile("/proc/meminfo") || "", "\n")) {
		let m1 = match(l, /^MemTotal:\s+(\d+)/), m2 = match(l, /^MemAvailable:\s+(\d+)/), m3 = match(l, /^MemFree:\s+(\d+)/);
		if (m1) tot_kb = int(m1[1]); else if (m2) av_kb = int(m2[1]); else if (m3) fr_kb = int(m3[1]);
	}
	let tot = int((tot_kb + 512) / 1024), av = int(((av_kb || fr_kb) + 512) / 1024);
	return { ram_total_mb: tot, ram_avail_mb: av, ram_used_mb: (tot >= av) ? (tot - av) : 0 };
}

function read_flash(sys_info) {
	if (sys_info && type(sys_info.root) == "object" && int(sys_info.root.total || 0) > 0) {
		let rt = int(sys_info.root.total || 0), ru = int(sys_info.root.used || 0), ra = int(sys_info.root.avail || 0);
		let denom = ru + ra;
		return {
			flash_total: util.fmt_kb_h(rt), flash_used: util.fmt_kb_h(ru),
			flash_avail: util.fmt_kb_h(ra), flash_pct: (denom > 0) ? int((ru * 100 + int(denom / 2)) / denom) : 0
		};
	}
	let dfp = split(trim(proc.sh_exec("df -h /overlay | awk 'NR==2{print $2\" \"$3\" \"$4\" \"$5}'").out), /\s+/);
	return {
		flash_total: dfp[0] || "?", flash_used: dfp[1] || "?",
		flash_avail: dfp[2] || "?", flash_pct: int(replace("" + (dfp[3] || "0"), /[^0-9]/g, "") || 0)
	};
}

function read_net_speed(iface) {
	let s = trim(fs.readfile("/sys/class/net/" + iface + "/speed") || "");
	return (!s || s == "-1") ? "down" : (s + " Мбит/с");
}

function build_svc_info(pids) {
	if (!pids || length(pids) == 0) return { running: false, pid: 0, pids: [], rss_kb: 0, rss_mb: 0.0 };
	let rss = 0;
	for (let p in pids) rss += proc.read_rss_kb(p);
	return { running: true, pid: int(pids[0] || 0), pids: pids, rss_kb: rss, rss_mb: int((rss * 10 + 512) / 1024) / 10.0 };
}

export function get_luci_url(ctx) { return instance.get_luci_url(ctx); };
export function get_brand_name() { return instance.get_brand_name(); };

export function read_metrics() {
	let arr = store.read_json(METRICS_FILE, []);
	return (type(arr) == "array") ? arr : [];
};

export function latest_metric() {
	let raw = fs.readfile(METRICS_FILE);
	if (!raw) return { ts: 0, rx_bps: 0, tx_bps: 0, conns: 0 };
	let p1 = rindex(raw, "{"), p2 = rindex(raw, "}");
	if (p1 < 0 || p2 <= p1) return { ts: 0, rx_bps: 0, tx_bps: 0, conns: 0 };
	let last = null;
	try { last = json(substr(raw, p1, p2 - p1 + 1)); } catch (e) { last = null; }
	if (type(last) != "object") return { ts: 0, rx_bps: 0, tx_bps: 0, conns: 0 };
	return {
		ts: int(last.ts || 0),
		rx_bps: int(last.rx_bps || 0),
		tx_bps: int(last.tx_bps || 0),
		conns: int(last.conns || 0)
	};
};

// Shared by dashboard (fast=true) and system.info (fast=false) — ZERO drift on flash_pct (int) or RAM!
export function summary(fast, ctx) {
	let own_ctx = !ctx;
	let c_ctx = ctx || proc.create_ctx();
	let si = c_ctx.system_info();
	let up_sec = (si && si.uptime != null) ? int(si.uptime) : int(split(trim(fs.readfile("/proc/uptime") || "0"), " ")[0] || 0);
	let ms = read_mem(si), zs = read_zram(), fl = read_flash(si), la = read_loadavg();

	let res = {
		uptime_sec: up_sec,
		uptime: util.fmt_uptime(up_sec),
		loadavg: la,
		ram_total_mb: ms.ram_total_mb,
		ram_avail_mb: ms.ram_avail_mb,
		ram_used_mb: ms.ram_used_mb,
		zram_total_mb: zs.zram_total_mb,
		zram_used_mb: zs.zram_used_mb,
		flash_total: fl.flash_total,
		flash_used: fl.flash_used,
		flash_avail: fl.flash_avail,
		flash_pct: fl.flash_pct,
		conntrack_count: proc.count_conntrack()
	};
	if (fast) {
		if (own_ctx) c_ctx.close();
		return res;
	}

	let cfg = instance.get_config();
	let wan_iface = instance.get_wan_iface();
	let wan_dev = instance.get_wan_dev(c_ctx);
	let lan_iface = instance.get_lan_iface();
	let wan_speed = read_net_speed(wan_dev), lan_ports = {}, lan_speed = "down";
	let br_ports = [];
	let brif = fs.lsdir("/sys/class/net/" + lan_iface + "/brif");
	if (type(brif) == "array") {
		for (let p in sort(brif)) {
			if (!match(p, /^[A-Za-z0-9_.:-]{1,15}$/)) continue;
			if (fs.stat("/sys/class/net/" + p + "/wireless") || match(p, /^(phy|wlan|wl|ra|ap)/)) continue;
			push(br_ports, p);
		}
	}
	if (length(br_ports) == 0) {
		for (let fb in ["lan1", "lan2", "lan3", "lan4"]) {
			if (fs.stat("/sys/class/net/" + fb)) push(br_ports, fb);
		}
	}
	for (let lp in br_ports) {
		let sp = read_net_speed(lp);
		lan_ports[lp] = sp;
		if (sp != "down" && lan_speed == "down") lan_speed = lp + ": " + sp;
	}

	let wan_ip = "", lan_ip = "", ub = c_ctx.ubus();
	if (ub) {
		try {
			let ws = ub.call("network.interface." + wan_iface, "status");
			if (type(ws?.["ipv4-address"]) == "array" && length(ws["ipv4-address"]) > 0) wan_ip = ws["ipv4-address"][0].address || "";
			let ls = ub.call("network.interface.lan", "status");
			if (type(ls?.["ipv4-address"]) == "array" && length(ls["ipv4-address"]) > 0) lan_ip = ls["ipv4-address"][0].address || "";
		} catch (e) {}
	}
	let eff_lan_ip = lan_ip || instance.get_lan_ip(c_ctx);
	let luci_url = instance.get_luci_url(c_ctx);
	let wifi_clients = length(keys(c_ctx.wifi_clients()));

	let svc_names = ["sing-box", "nfqws2", "tg-ws-proxy", "openflux", "nginx", "uhttpd", "dnsmasq"];
	let procs = proc.find_procs(svc_names);
	let svc_map = {
		vpn: build_svc_info(procs["sing-box"]), zapret: build_svc_info(procs["nfqws2"]),
		tgws: build_svc_info(procs["tg-ws-proxy"]), openflux: build_svc_info(procs["openflux"]),
		nginx: build_svc_info(procs["nginx"]), uhttpd: build_svc_info(procs["uhttpd"]),
		dnsmasq: build_svc_info(procs["dnsmasq"])
	};
	if (own_ctx) c_ctx.close();

	res.wan_ip = wan_ip;
	res.lan_ip = eff_lan_ip;
	res.wan_iface = wan_iface;
	res.wan_dev = wan_dev;
	res.lan_iface = lan_iface;
	res.wan_speed = wan_speed;
	res.lan_speed = lan_speed;
	res.lan_ports = lan_ports;
	let fw_raw = fs.readfile("/etc/config/firewall") || "";
	res.hw_offload = (index(fw_raw, "flow_offloading '1'") >= 0 || index(fw_raw, "flow_offloading_hw '1'") >= 0) ? proc.count_conntrack_matches("HW_OFFLOAD") : 0;
	res.wifi_clients = wifi_clients;
	res.services = svc_map;
	res.metrics_1h = read_metrics();
	res.brand_name = cfg.brand_name;
	res.profile = cfg.profile;
	res.https_mode = cfg.https_mode;
	res.features = cfg.features;
	res.luci_url = luci_url;
	return res;
};

export function read_logs(src, lines) {
	let n = int(lines || 80);
	if (n < 10) n = 10;
	if (n > 300) n = 300;
	if (src == "system") src = "sys";
	if (!(src in ["vpn", "zapret", "tgws", "openflux", "panel", "sys"])) {
		return { ok: false, status: 422, code: "INVALID_LOG_SOURCE", err: "Неизвестный источник логов: " + src };
	}
	if (src == "openflux") {
		return { ok: true, src: "openflux", text: openflux.read_sanitized_logs_text(n) };
	}
	let cmd = "logread -l " + n + " 2>&1";
	if (src == "vpn") cmd = "logread -l 600 2>&1 | grep -Ei 'sing-box|vpn-router|routerctl|vpn-' | grep -Eiv 'nginx_auth|routerctl-api' | tail -n " + n;
	else if (src == "zapret") cmd = "logread -l 600 2>&1 | grep -Ei 'zapret|nfqws' | grep -Eiv 'nginx_auth|routerctl-api' | tail -n " + n;
	else if (src == "tgws") cmd = "logread -l 600 2>&1 | grep -Ei 'tg-ws-proxy|tg_ws_proxy' | grep -Eiv 'nginx_auth|routerctl-api' | tail -n " + n;
	else if (src == "panel") cmd = "logread -l 600 2>&1 | grep -Ei 'uhttpd|nginx|routerctl-api|routerctl-ssl|uacme|PANEL-BAN' | tail -n " + n;
	return { ok: true, src: src, text: util.redact_log_text(proc.sh_exec(cmd).out || "", false) };
};

export function trigger_reboot(ip) {
	util.syslog("routerctl-api", "warning", sprintf("system reboot requested from %s", ip || "unknown"));
	proc.spawn_bg("sleep 1; /sbin/reboot");
	return { ok: true, rebooting: true };
};
