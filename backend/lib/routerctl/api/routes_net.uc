// API v2 Routing, Route-Groups, Domain Inspector & Devices Routes (statically bundled for .ucb)
import * as util from "/usr/lib/routerctl/core/util.uc";
import * as lock from "/usr/lib/routerctl/core/lock.uc";
import * as store from "/usr/lib/routerctl/core/store.uc";
import * as proc from "/usr/lib/routerctl/core/proc.uc";
import * as common from "/usr/lib/routerctl/common.uc";
import * as clash from "/usr/lib/routerctl/net/clash.uc";
import * as groups from "/usr/lib/routerctl/domains/routing/groups.uc";
import * as inspect from "/usr/lib/routerctl/domains/routing/inspect.uc";
import * as devices from "/usr/lib/routerctl/domains/devices.uc";
import * as pool from "/usr/lib/routerctl/domains/vpn/pool.uc";

function send_group_res(req, res) {
	if (!res || !res.ok) {
		let det = {};
		if (res?.conflict) { det.conflict = true; det.conflicts = res.conflicts || []; det.conflict_domains = res.conflict_domains || []; }
		if (type(res?.invalid) == "array") det.invalid = res.invalid;
		req.fail(int(res?.status || 400), res?.code || "GROUP_ERROR", res?.err || "Ошибка операции с группой", length(keys(det)) > 0 ? det : null);
	}
	if (res.need_reload) proc.spawn_bg("/usr/bin/routerctl reload-fast");
	let out = {};
	for (let k, v in res) if (k != "ok" && k != "need_reload" && k != "code" && k != "err" && !(k == "status" && type(v) == "int")) out[k] = v;
	req.ok(out);
}

export function routing_config(req) {
	let b = req.body, patch = {}, has_any = false;
	if ("mode" in b && b.mode != null) {
		if (!(b.mode in ["all", "blacklist", "whitelist", "direct"])) req.fail(422, "INVALID_MODE", "Недопустимый режим: " + b.mode);
		patch.mode = b.mode; has_any = true;
	}
	if ("quic" in b && b.quic != null) {
		if (!(b.quic in ["reject", "proxy"])) req.fail(422, "INVALID_QUIC", "Недопустимое значение QUIC: " + b.quic);
		patch.quic = b.quic; has_any = true;
	}
	if (!has_any) req.fail(422, "INVALID_PARAMS", "Укажите mode и/или quic");
	lock.with_lock("state.lock", function() {
		let cur = store.load_state();
		if ("mode" in patch) {
			patch.vpn_enabled = (patch.mode != "direct") ? true : (cur.vpn_enabled !== false);
			if (patch.mode == "direct" && !common.has_device_vpn_override()) { patch.vpn_failover_paused = false; patch.vpn_paused_server = ""; }
		}
		store.save_state(patch);
	}, { reentrant: true });
	proc.spawn_bg("/usr/bin/routerctl fw-reload");
	let st = store.load_state();
	req.ok({ mode: st.mode, quic: st.quic });
};

export function routing_groups(req) {
	let st = store.load_state(), saved = store.load_devices().devices || {};
	let clean_ip = replace(trim(req.ip || ""), /^::ffff:/i, ""), caller_cmac = null;
	let overrides = [], active_modes = [], seen_m = {};
	let add_m = function(m) { if (m && !seen_m[m]) { seen_m[m] = true; push(active_modes, m); } };
	add_m((st.vpn_enabled !== false) ? st.mode : "direct");
	for (let mac, d in saved) {
		if (!d) continue;
		let cm = util.clean_mac(mac);
		if (clean_ip && d.ip == clean_ip && !caller_cmac) caller_cmac = cm;
		let dv = d.vpn || "on", dm = d.vpn_mode || "auto", dt = d.vpn_target || "VPN", dz = d.zapret || "on", dg = (d.tgws == "off") ? "off" : "on";
		if (dv == "off" || dm != "auto" || dt != "VPN" || dz == "off" || dg == "off") {
			push(overrides, { cmac: cm, name: d.name || ("Устройство " + (d.ip || mac)), ip: d.ip || "", vpn: dv, vpn_mode: dm, vpn_target: dt, zapret: dz, tgws: dg });
		}
		if (st.vpn_enabled !== false) { if (dv == "off") add_m("direct"); else if (dm in ["all", "blacklist", "whitelist"]) add_m(dm); }
	}
	overrides = sort(overrides, function(a, b) {
		let ka = util.ip_sort_key(a.ip), kb = util.ip_sort_key(b.ip);
		return (ka != kb) ? ((ka < kb) ? -1 : 1) : ((a.name < b.name) ? -1 : ((a.name > b.name) ? 1 : 0));
	});
	let gp = groups.get_lists_payload();
	req.ok({
		caller_ip: req.ip, caller_cmac: caller_cmac, mode: st.mode, quic: st.quic,
		proxy: gp.proxy, direct: gp.direct, ips: common.read_list("i") || [],
		groups: gp.groups, total_groups: gp.total_groups, enabled_domains: gp.enabled_domains,
		icon_palette: gp.icon_palette, device_overrides: overrides, active_modes: active_modes
	});
};

export function routing_groups_save(req)   { send_group_res(req, groups.save_group(req.body)); };
export function routing_groups_toggle(req) { send_group_res(req, groups.toggle_group(req.body.id, ("enabled" in req.body) ? req.body.enabled : null)); };
export function routing_groups_move(req)   { send_group_res(req, groups.move_group(req.body.id, req.body.to)); };
export function routing_groups_delete(req) { send_group_res(req, groups.delete_group(req.body.id)); };

export function routing_ips(req) {
	let b = req.body, kind = (type(b.kind) == "string") ? b.kind : "i";
	let op = (type(b.op) == "string") ? b.op : "";
	if (type(b.items) != "string" && type(b.items) != "array") req.fail(422, "INVALID_PARAMS", "Неверный формат items");
	let res = groups.modify_list(kind, op, b.items);
	if (!res.ok) req.fail(int(res.status || 422), res.code || "LIST_ERROR", res.err);
	if (res.changed > 0) proc.spawn_bg((kind == "i" || kind == "ips") ? "/usr/bin/routerctl fw-reload" : "/usr/bin/routerctl reload-fast");
	let out = {};
	for (let k, v in res) if (k != "ok" && k != "status" && k != "code" && k != "err") out[k] = v;
	req.ok(out);
};

export function routing_inspect(req) {
	if (type(req.body.domain) != "string") req.fail(422, "INVALID_DOMAIN", "Укажите корректный домен");
	let opts = { client_ip: req.ip };
	if (type(req.body.mode) == "string" && (req.body.mode in ["all", "blacklist", "whitelist", "direct"])) opts.mode = req.body.mode;
	let res = inspect.check_domain(trim(req.body.domain), opts);
	if (!res.ok) req.fail(int(res.status || 422), res.code || "INVALID_DOMAIN", res.err);
	let out = {};
	for (let k, v in res) if (k != "ok" && k != "status" && k != "code" && k != "err") out[k] = v;
	req.ok(out);
};

export function devices_list(req) {
	let clash_sock = clash.kick_proxies();
	let cc = store.read_json(util.RUN_DIR + "/conn-counts.json", null);
	let cc_fresh = (type(cc) == "object" && (time() - int(cc.ts || 0)) <= 15 && type(cc.by_ip) == "object");
	let conn_sock  = cc_fresh ? null : clash.kick_connections();
	let ctx = proc.create_ctx();
	let st = store.load_state();
	let px = clash.finish_proxies(clash_sock, 2500);
	let conn_raw = conn_sock ? clash.finish_connections_raw(conn_sock, 1000) : "";
	let by_ip_map = cc_fresh ? cc.by_ip : null;
	if (!cc_fresh && length(conn_raw) > 20) {
		let parts = split(conn_raw, '"sourceIP":"');
		by_ip_map = {};
		for (let i = 1; i < length(parts); i++) {
			let q = index(parts[i], '"');
			if (q > 0) { let sip = substr(parts[i], 0, q); by_ip_map[sip] = (by_ip_map[sip] || 0) + 1; }
		}
		util.ensure_dir(util.RUN_DIR, util.MODE_DIR_700);
		util.atomic_write_json(util.RUN_DIR + "/conn-counts.json", { ts: time(), total: length(parts) - 1, by_ip: by_ip_map }, util.MODE_FIL_600, false);
	}
	let devs = devices.list_devices(px, ctx, by_ip_map);
	let ov = pool.build_overview({ ctx: ctx, proxies: px, state: st, include_subs: false, include_health: false });
	ctx.close();

	let clean_ip = replace(trim(req.ip || ""), /^::ffff:/i, ""), caller_cmac = null;
	for (let d in devs) if (clean_ip && d.ip == clean_ip && d.cmac) { caller_cmac = d.cmac; break; }
	req.ok({
		caller_ip: req.ip, caller_cmac: caller_cmac, global_mode: st.mode,
		devices: devs, pings: ov.pings, targets: { groups: ov.groups }
	});
};

export function devices_update(req) {
	let b = req.body, cmac = trim("" + (b.cmac || b.mac || ""));
	if (!cmac || !match(cmac, /^[0-9a-fA-F:_-]{12,17}$/)) req.fail(422, "INVALID_MAC", "Некорректный MAC-адрес");
	let patch = {};
	if ("name" in b && b.name != null) {
		if (type(b.name) != "string" || length(trim(b.name)) > 64 || match(b.name, /[[:cntrl:]]/)) req.fail(422, "INVALID_PARAM", "Некорректное имя устройства");
		patch.name = trim(b.name);
	}
	if ("vpn" in b && b.vpn != null) {
		if (!(b.vpn in ["on", "off"])) req.fail(422, "INVALID_PARAM", "vpn: on|off");
		patch.vpn = b.vpn;
	}
	if ("vpn_mode" in b && b.vpn_mode != null) {
		if (!(b.vpn_mode in ["auto", "all", "blacklist", "whitelist", "direct"])) req.fail(422, "INVALID_PARAM", "vpn_mode: auto|all|blacklist|whitelist|direct");
		if (b.vpn_mode == "direct" && b.vpn != "on") { patch.vpn = "off"; patch.vpn_mode = "auto"; }
		else if (b.vpn_mode != "direct") patch.vpn_mode = b.vpn_mode;
	}
	if ("vpn_target" in b && b.vpn_target != null) {
		if (type(b.vpn_target) != "string" || length(trim(b.vpn_target)) == 0 || length(b.vpn_target) > 160 || match(b.vpn_target, /[[:cntrl:]]/)) req.fail(422, "INVALID_PARAM", "Некорректная цель vpn_target");
		patch.vpn_target = trim(b.vpn_target);
	}
	if ("zapret" in b && b.zapret != null) {
		if (!(b.zapret in ["on", "off"])) req.fail(422, "INVALID_PARAM", "zapret: on|off");
		patch.zapret = b.zapret;
	}
	if ("tgws" in b && b.tgws != null) {
		if (!(b.tgws in ["on", "off"])) req.fail(422, "INVALID_PARAM", "tgws: on|off");
		patch.tgws = b.tgws;
	}
	if ("wol_macs" in b && b.wol_macs != null) {
		if (type(b.wol_macs) != "array") req.fail(422, "INVALID_PARAM", "wol_macs должен быть массивом");
		patch.wol_macs = b.wol_macs;
	}
	let res = devices.update_device(cmac, patch);
	if (!res.ok) req.fail(int(res.status || 400), res.code || "UPDATE_FAILED", res.err);
	if (res.need_reload) proc.spawn_bg("/usr/bin/routerctl reload-fast");
	req.ok({ device: res.device, need_reload: !!res.need_reload, instant_clash: !!res.instant_clash });
};

export function devices_reset(req) {
	let cmac = trim("" + (req.body.cmac || req.body.mac || ""));
	if (!cmac || !match(cmac, /^[0-9a-fA-F:_-]{12,17}$/)) req.fail(422, "INVALID_MAC", "Некорректный MAC-адрес");
	let res = devices.reset_device(cmac);
	if (!res.ok) req.fail(int(res.status || 400), res.code || "RESET_FAILED", res.err);
	if (res.need_reload) proc.spawn_bg("/usr/bin/routerctl reload-fast");
	req.ok({ mac: res.mac, need_reload: !!res.need_reload });
};

export function devices_wake(req) {
	let cmac = trim("" + (req.body.cmac || req.body.mac || ""));
	if (cmac && !match(cmac, /^[0-9a-fA-F:_-]{12,17}$/)) req.fail(422, "INVALID_MAC", "Некорректный MAC-адрес");
	let res = devices.wol(cmac);
	if (!res.ok) req.fail(int(res.status || 400), res.code || "WOL_FAILED", res.err);
	req.ok({ cmac: res.cmac, macs: res.macs, sent: res.sent });
};
