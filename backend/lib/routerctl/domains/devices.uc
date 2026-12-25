// LAN Devices Discovery (shared proc ctx, /proc/net/arp fallback, zero dashboard drift) + Atomic CRUD + WoL
import * as fs from "fs";
import * as util from "/usr/lib/routerctl/core/util.uc";
import * as lock from "/usr/lib/routerctl/core/lock.uc";
import * as store from "/usr/lib/routerctl/core/store.uc";
import * as instance from "/usr/lib/routerctl/core/instance.uc";
import * as proc from "/usr/lib/routerctl/core/proc.uc";
import * as clash from "/usr/lib/routerctl/net/clash.uc";
import * as common from "/usr/lib/routerctl/common.uc";
import * as pool from "/usr/lib/routerctl/domains/vpn/pool.uc";

function fmt_mac_or_clean(m) { return util.format_mac(m) || util.clean_mac(m); }

let _rtnl_mod = null;
function is_unicast_lan_entry(ip, mac, ignored_macs) {
	if (!mac || mac == "00:00:00:00:00:00" || mac == "ff:ff:ff:ff:ff:ff") return false;
	if (ignored_macs && ignored_macs[mac]) return false;
	if ((hex(substr(mac, 0, 2)) & 1) != 0) return false; // skip multicast/IGMP MACs (e.g. 01:00:5e:*)
	if (ip) {
		let dot = index(ip, ".");
		if (dot > 0 && int(substr(ip, 0, dot)) >= 224) return false;
	}
	return true;
}

function get_static_map() {
	let smap = {}, in_host = false;
	for (let ln in split(fs.readfile("/etc/config/dhcp") || "", "\n")) {
		if (index(ln, "config ") >= 0) { in_host = (index(trim(ln), "config host") == 0); continue; }
		if (in_host && index(ln, "mac") >= 0) {
			let m = match(trim(ln), /^option\s+mac\s+['"]?([0-9a-fA-F:]+)['"]?/);
			if (m) smap[lc(m[1])] = true;
		}
	}
	return smap;
}

function ensure_static_lease_locked(mac, ip, name) {
	mac = util.format_mac(mac);
	if (!mac || !ip || !util.is_valid_ipv4(ip)) return false;
	let c = proc.open_uci();
	if (!c) return false;
	let found = null;
	c.foreach("dhcp", "host", function(s) { if (lc(s.mac || "") == mac) found = s[".name"]; });
	let sname = replace(trim("" + (name ?? "")), /[^A-Za-z0-9_-]/g, "") || ("dev-" + substr(util.clean_mac(mac), 8, 4));
	if (found) {
		if (c.get("dhcp", found, "ip") == ip) return false;
		c.set("dhcp", found, "ip", ip);
		c.commit("dhcp");
		common.mod("fw").hup_dnsmasq();
		return true;
	}
	let sec = c.add("dhcp", "host");
	c.set("dhcp", sec, "name", sname);
	c.set("dhcp", sec, "mac", mac);
	c.set("dhcp", sec, "ip", ip);
	c.set("dhcp", sec, "leasetime", "12h");
	c.commit("dhcp");
	common.mod("fw").hup_dnsmasq();
	return true;
}

// Shared device discovery (accepts shared proc ctx + proxies -> 0 duplicate ubus/uci opens, 0 dashboard drift!)
export function list_devices(proxies, ctx, conns_in) {
	let own_ctx = !ctx;
	let c_ctx = ctx || proc.create_ctx();
	let saved = store.load_devices().devices || {};
	let lan_iface = instance.get_lan_iface();
	let ignored_macs = instance.get_ignore_macs(lan_iface);
	let static_map = get_static_map();
	let wifi_macs = c_ctx.wifi_clients();
	let px = (type(proxies) == "object") ? proxies : ((proxies === false) ? null : clash.get_proxies(2000));
	let conn_counts = {};
	if (type(conns_in) == "object") {
		conn_counts = conns_in;
	} else if (type(conns_in) == "array") {
		for (let c in conns_in) {
			let sip = c?.metadata?.sourceIP;
			if (sip) conn_counts[sip] = (conn_counts[sip] || 0) + 1;
		}
	}
	let map = {};

	let add_or_upd = function(mac, ip, hname, is_up) {
		if (!mac || (!map[mac] && ignored_macs[mac])) return;
		let is_w = !!wifi_macs[mac];
		if (!map[mac]) {
			map[mac] = {
				mac: mac, cmac: util.clean_mac(mac), ip: ip, name: hname || ("Устройство " + ip),
				vpn: "on", vpn_mode: "auto", vpn_target: "VPN",
				active_server: pool.resolve_dev_active(px, ip, "VPN"),
				zapret: "on", tgws: "on", wol_macs: [mac],
				active_conns: ip ? (conn_counts[ip] || 0) : 0,
				online: is_up || is_w, wifi: wifi_macs[mac] || false,
				configured: false, static_lease: !!static_map[mac]
			};
		} else {
			if (is_up || is_w) map[mac].online = true;
			if (!map[mac].ip && ip) { map[mac].ip = ip; map[mac].active_conns = conn_counts[ip] || 0; }
			if (!map[mac].name && hname) map[mac].name = hname;
			if (is_w) map[mac].wifi = wifi_macs[mac];
		}
	};

	for (let mac, d in saved) {
		if (!d) continue;
		let fm = fmt_mac_or_clean(mac), tgt = d.vpn_target || "VPN", is_w = !!wifi_macs[fm];
		map[fm] = {
			mac: fm, cmac: util.clean_mac(fm), ip: d.ip || "", name: d.name || ("Устройство " + (d.ip || fm)),
			vpn: d.vpn || "on", vpn_mode: d.vpn_mode || "auto", vpn_target: tgt,
			active_server: (d.vpn == "off") ? "" : pool.resolve_dev_active(px, d.ip, tgt),
			zapret: d.zapret || "on", tgws: (d.tgws == "off") ? "off" : "on",
			wol_macs: (type(d.wol_macs) == "array" && length(d.wol_macs) > 0) ? d.wol_macs : [fm],
			active_conns: d.ip ? (conn_counts[d.ip] || 0) : 0,
			online: is_w, wifi: wifi_macs[fm] || false, configured: true, static_lease: !!static_map[fm]
		};
	}

	for (let line in split(fs.readfile("/tmp/dhcp.leases") || "", "\n")) {
		let p = split(trim(line), /\s+/);
		if (length(p) >= 4) add_or_upd(fmt_mac_or_clean(p[1]), p[2], (p[3] && p[3] != "*") ? p[3] : "", false);
	}

	let neigh_cnt = 0, rtnl_ok = false;
	try {
		if (!_rtnl_mod) _rtnl_mod = require("rtnl");
		let nbs = _rtnl_mod.request(_rtnl_mod.const.RTM_GETNEIGH, _rtnl_mod.const.NLM_F_DUMP, { family: 2 });
		if (type(nbs) == "array") {
			rtnl_ok = true;
			for (let e in nbs) {
				if (!e || e.dev != lan_iface || !e.dst || !e.lladdr) continue;
				let mac = util.format_mac(e.lladdr);
				if (!is_unicast_lan_entry(e.dst, mac, ignored_macs)) continue;
				neigh_cnt++;
				add_or_upd(mac, e.dst, "", (int(e.state || 0) & 0x1a) != 0);
			}
		}
	} catch (e) {}
	if (!rtnl_ok) {
		for (let line in split(proc.sh_exec("ip -4 neigh show dev " + util.shell_quote(lan_iface) + " 2>/dev/null").out || "", "\n")) {
			let m = match(trim(line), /^([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)\s+lladdr\s+([0-9a-fA-F:]+)\s+(.*)$/);
			if (!m) continue;
			let mac = util.format_mac(m[2]);
			if (!is_unicast_lan_entry(m[1], mac, ignored_macs)) continue;
			neigh_cnt++;
			add_or_upd(mac, m[1], "", !!match(m[3] || "", /\b(REACHABLE|DELAY|PROBE)\b/));
		}
	}
	// Shared /proc/net/arp fallback (zero drift between dashboard & devices.list!)
	if (neigh_cnt == 0) {
		let lines = split(fs.readfile("/proc/net/arp") || "", "\n");
		for (let i = 1; i < length(lines); i++) {
			let p = split(trim(lines[i]), /\s+/);
			if (length(p) < 6 || p[5] != lan_iface) continue;
			let mac = util.format_mac(p[3]);
			if (is_unicast_lan_entry(p[0], mac, ignored_macs)) add_or_upd(mac, p[0], "", p[2] != "0x0");
		}
	}

	if (own_ctx) c_ctx.close();
	let arr = [];
	for (let mac, d in map) push(arr, d);
	return sort(arr, function(a, b) {
		if (a.online != b.online) return a.online ? -1 : 1;
		let ka = util.ip_sort_key(a.ip), kb = util.ip_sort_key(b.ip);
		return (ka != kb) ? ((ka < kb) ? -1 : 1) : ((a.mac < b.mac) ? -1 : ((a.mac > b.mac) ? 1 : 0));
	});
};

export function extract_overrides(devs) {
	let out = [];
	for (let d in (devs || [])) {
		if (d.vpn == "off" || (d.vpn_mode && d.vpn_mode != "auto") || (d.vpn_target && d.vpn_target != "VPN") || d.zapret == "off" || d.tgws == "off") {
			push(out, { cmac: d.cmac, name: d.name, ip: d.ip, online: !!d.online, vpn: d.vpn, vpn_mode: d.vpn_mode, vpn_target: d.vpn_target, zapret: d.zapret, tgws: d.tgws });
		}
	}
	return out;
};

// Fast single-device lookup WITHOUT scanning ubus/uci/all devices!
export function find_one(cmac) {
	let target = util.clean_mac(cmac);
	let fm = util.format_mac(target);
	if (!fm) return null;
	let saved = store.load_devices().devices || {};
	if (type(saved[fm]) == "object") {
		let d = saved[fm];
		return {
			mac: fm, cmac: target, ip: d.ip || "", name: d.name || ("Устройство " + (d.ip || fm)),
			vpn: d.vpn || "on", vpn_mode: d.vpn_mode || "auto", vpn_target: d.vpn_target || "VPN",
			zapret: d.zapret || "on", tgws: (d.tgws == "off") ? "off" : "on",
			wol_macs: (type(d.wol_macs) == "array" && length(d.wol_macs) > 0) ? d.wol_macs : [fm], configured: true
		};
	}
	for (let line in split(fs.readfile("/tmp/dhcp.leases") || "", "\n")) {
		let p = split(trim(line), /\s+/);
		if (length(p) >= 4 && util.clean_mac(p[1]) == target) {
			return { mac: fm, cmac: target, ip: p[2], name: (p[3] && p[3] != "*") ? p[3] : ("Устройство " + p[2]), vpn: "on", vpn_mode: "auto", vpn_target: "VPN", zapret: "on", tgws: "on", wol_macs: [fm], configured: false };
		}
	}
	let lan_iface = instance.get_lan_iface();
	try {
		let rtnl = require("rtnl");
		for (let e in (rtnl.request(rtnl.const.RTM_GETNEIGH, rtnl.const.NLM_F_DUMP, { family: 2 }) || [])) {
			if (e && e.dev == lan_iface && e.lladdr && util.clean_mac(e.lladdr) == target) {
				return { mac: fm, cmac: target, ip: e.dst || "", name: "Устройство " + (e.dst || fm), vpn: "on", vpn_mode: "auto", vpn_target: "VPN", zapret: "on", tgws: "on", wol_macs: [fm], configured: false };
			}
		}
	} catch (e) {}
	let lines = split(fs.readfile("/proc/net/arp") || "", "\n");
	for (let i = 1; i < length(lines); i++) {
		let p = split(trim(lines[i]), /\s+/);
		if (length(p) >= 6 && p[5] == lan_iface && util.clean_mac(p[3]) == target) {
			return { mac: fm, cmac: target, ip: p[0], name: "Устройство " + p[0], vpn: "on", vpn_mode: "auto", vpn_target: "VPN", zapret: "on", tgws: "on", wol_macs: [fm], configured: false };
		}
	}
	return null;
};

export function update_device(cmac, patch) {
	let disc = find_one(cmac);
	if (!disc) return { ok: false, status: 404, code: "NOT_FOUND", err: "Устройство не найдено" };
	if (type(patch) != "object") patch = {};

	let d = null, need_reload = false, need_fw = false, instant_clash = false, clash_req = null, save_ok = false;
	lock.with_lock("state.lock", function() {
		let data = store.load_devices(), ex = data.devices[disc.mac], was_cfg = (type(ex) == "object");
		d = {
			mac: disc.mac, cmac: disc.cmac, ip: (ex && ex.ip) ? ex.ip : (disc.ip || ""),
			name: (ex && ex.name) ? ex.name : disc.name,
			vpn: (ex && ex.vpn) ? ex.vpn : "on", vpn_mode: (ex && ex.vpn_mode) ? ex.vpn_mode : "auto",
			vpn_target: (ex && ex.vpn_target) ? ex.vpn_target : "VPN",
			zapret: (ex && ex.zapret) ? ex.zapret : "on", tgws: (ex && ex.tgws == "off") ? "off" : "on",
			wol_macs: (ex && type(ex.wol_macs) == "array" && length(ex.wol_macs) > 0) ? ex.wol_macs : disc.wol_macs,
			configured: was_cfg, static_lease: false
		};
		let was_vpn_on = (d.vpn != "off");
		if ("name" in patch && patch.name != null) { let nm = trim(replace("" + patch.name, /[\r\n]/g, " ")); if (nm) d.name = substr(nm, 0, 48); if (!was_cfg) need_reload = true; }
		if ("wol_macs" in patch && type(patch.wol_macs) == "array") {
			let cl = [], sm = {};
			for (let rm in patch.wol_macs) { let fm = util.format_mac(rm); if (fm && !sm[fm]) { sm[fm] = true; push(cl, fm); } }
			d.wol_macs = (length(cl) > 0) ? cl : [d.mac];
		}
		if ("vpn" in patch && (patch.vpn in ["on", "off"]) && d.vpn != patch.vpn) { d.vpn = patch.vpn; need_fw = true; need_reload = true; }
		if ("zapret" in patch && (patch.zapret in ["on", "off"]) && d.zapret != patch.zapret) { d.zapret = patch.zapret; need_fw = true; if (d.vpn != "off") need_reload = true; }
		if ("tgws" in patch && (patch.tgws in ["on", "off"]) && d.tgws != patch.tgws) { d.tgws = patch.tgws; need_fw = true; need_reload = true; }
		if ("vpn_mode" in patch && (patch.vpn_mode in ["auto", "all", "blacklist", "whitelist"]) && d.vpn_mode != patch.vpn_mode) { d.vpn_mode = patch.vpn_mode; need_fw = true; if (d.vpn != "off") need_reload = true; }
		if ("vpn_target" in patch && patch.vpn_target != null) {
			let tgt = trim("" + patch.vpn_target) || "VPN";
			d.vpn_target = tgt;
			if (d.vpn == "off") { d.vpn = "on"; need_fw = true; need_reload = true; }
			else if (was_cfg && was_vpn_on && d.ip) clash_req = { sel_tag: "DEV_" + replace(d.ip, ".", "_"), tgt: tgt };
			else { need_fw = true; need_reload = true; }
		}
		let entry = { ip: d.ip, name: d.name, vpn: d.vpn, vpn_mode: d.vpn_mode, vpn_target: d.vpn_target, zapret: d.zapret, tgws: d.tgws };
		if (type(d.wol_macs) == "array" && length(d.wol_macs) > 0) entry.wol_macs = d.wol_macs;
		data.devices[d.mac] = entry;
		save_ok = !!store.save_devices(data);
		if (save_ok) { ensure_static_lease_locked(d.mac, d.ip, d.name); d.static_lease = true; d.configured = true; }
	}, { reentrant: true });
	if (!save_ok) return { ok: false, status: 500, code: "IO_ERROR", err: "Не удалось сохранить настройки устройства" };

	if (clash_req) {
		let px = clash.get_proxies(2000);
		if (px && px[clash_req.sel_tag]) { clash.select_proxy(clash_req.sel_tag, clash_req.tgt); instant_clash = true; }
		else { need_fw = true; need_reload = true; }
	}
	if (need_fw) common.mod("fw").run("sync-devices");
	if (instant_clash && !need_reload) proc.spawn_bg("/usr/bin/routerctl gen-config");
	return { ok: true, device: d, need_reload: need_reload, instant_clash: instant_clash };
};

export function reset_device(cmac) {
	let d = find_one(cmac);
	if (!d) return { ok: false, status: 404, code: "NOT_FOUND", err: "Устройство не найдено" };
	let save_ok = true;
	lock.with_lock("state.lock", function() {
		let data = store.load_devices(), ex = data.devices[d.mac];
		if (type(ex) == "object") {
			let has_name = (type(ex.name) == "string" && length(trim(ex.name)) > 0);
			let has_wol = (type(ex.wol_macs) == "array" && length(ex.wol_macs) > 0);
			if (has_name || has_wol) {
				let kept = { ip: ex.ip || d.ip || "", name: has_name ? ex.name : d.name, vpn: "on", vpn_mode: "auto", vpn_target: "VPN", zapret: "on", tgws: "on" };
				if (has_wol) kept.wol_macs = ex.wol_macs;
				data.devices[d.mac] = kept;
			} else delete data.devices[d.mac];
			save_ok = !!store.save_devices(data);
		}
	}, { reentrant: true });
	if (!save_ok) return { ok: false, status: 500, code: "IO_ERROR", err: "Не удалось сбросить устройство" };
	if (d.ip && util.is_valid_ipv4(d.ip) && pool.is_running()) clash.select_proxy("DEV_" + replace(d.ip, ".", "_"), "VPN");
	common.mod("fw").run("sync-devices");
	return { ok: true, mac: d.mac, need_reload: true };
};

// Wake-on-LAN (merged from wol.uc!)
export function wake_macs(macs) {
	let sent = [], errs = [], seen = {};
	let qif = util.shell_quote(instance.get_lan_iface());
	for (let raw in (macs || [])) {
		let mac = util.format_mac(raw);
		if (!mac || seen[mac]) continue;
		seen[mac] = true;
		let r = proc.sh_exec("etherwake -b -i " + qif + " " + mac + " 2>&1 && etherwake -b -i " + qif + " " + mac + " 2>&1");
		if (r.code == 0) push(sent, mac); else push(errs, mac + ": " + trim(r.out));
	}
	return { ok: length(sent) > 0, sent: sent, errs: errs };
};

export function wol(cmac) {
	let d = cmac ? find_one(cmac) : null, macs = [];
	if (d && type(d.wol_macs) == "array" && length(d.wol_macs) > 0) macs = d.wol_macs;
	else if (cmac) { let fm = util.format_mac(cmac); if (fm) macs = [fm]; }
	else {
		let pc = store.load_state().wol_pc;
		if (type(pc?.macs) == "array") macs = pc.macs;
	}
	if (length(macs) == 0) return { ok: false, status: 422, code: "INVALID_MAC", err: "Некорректный MAC-адрес для Wake-on-LAN" };
	let w = wake_macs(macs);
	if (!w.ok) return { ok: false, status: 500, code: "WOL_FAILED", err: join("; ", w.errs) || "Ошибка отправки WoL" };
	return { ok: true, cmac: cmac || "", macs: macs, sent: w.sent };
};

export function pc_status_from_devs(st, devs) {
	let pc = (type(st?.wol_pc) == "object") ? st.wol_pc : { name: "ПК", ip: "", macs: [] };
	let online = false;
	if (pc.ip && type(devs) == "array") {
		for (let d in devs) if (d.ip == pc.ip) { online = !!d.online; break; }
	}
	return { name: pc.name || "ПК", ip: pc.ip || "", macs: pc.macs || [], online: online };
};
