// API v2 VPN & Subscription Route Handlers (statically bundled for .ucb)
import * as util from "/usr/lib/routerctl/core/util.uc";
import * as lock from "/usr/lib/routerctl/core/lock.uc";
import * as store from "/usr/lib/routerctl/core/store.uc";
import * as proc from "/usr/lib/routerctl/core/proc.uc";
import * as common from "/usr/lib/routerctl/common.uc";
import * as clash from "/usr/lib/routerctl/net/clash.uc";
import * as pool from "/usr/lib/routerctl/domains/vpn/pool.uc";

function send_domain(req, res, status_ok) {
	if (!res || !res.ok) {
		req.fail(int(res?.status || 400), res?.code || "BAD_REQUEST", res?.err || "Ошибка операции");
	}
	let out = {};
	for (let k, v in res) if (k != "ok" && k != "code" && k != "err" && !(k == "status" && type(v) == "int")) out[k] = v;
	req.ok(out, status_ok || 200);
}

export function vpn_overview(req) {
	let ctx = proc.create_ctx();
	let ov = pool.build_overview({ ctx: ctx, include_subs: true, include_health: true });
	ctx.close();
	req.ok(ov);
};

export function vpn_config(req) {
	let body = req.body;
	if (!("vpn_auto_failover" in body) || type(body.vpn_auto_failover) != "bool") {
		req.fail(422, "INVALID_PARAMS", "Требуется логический параметр vpn_auto_failover");
	}
	let en = !!body.vpn_auto_failover, resumed = false, smart_started = false, selected = "";
	if (en) {
		if (store.load_state().vpn_failover_paused) {
			let rr = pool.resume_from_pause_auto() || {};
			resumed = !!rr.resumed; smart_started = !!rr.smart_started; selected = rr.selected || "";
		} else {
			store.save_state({ vpn_auto_failover: true });
		}
	} else {
		let px = clash.get_proxies(2000) || {};
		let act = pool.resolve_active(px);
		let pin = act.active_server || "";
		if (pin && act.active_group && act.active_group != pin && px.VPN && (pin in (px.VPN.all || []))) {
			clash.select_proxy("VPN", pin);
		}
		lock.with_lock("state.lock", function() {
			let cur = store.load_state(), patch = { vpn_auto_failover: false };
			if (pin) patch.vpn_selected_server = pin;
			else if (!cur.vpn_selected_server && act.active_group) patch.vpn_selected_server = act.active_group;
			store.save_state(patch);
		}, { reentrant: true });
		proc.spawn_bg("/usr/bin/routerctl gen-config");
	}
	let st = store.load_state();
	util.syslog("routerctl-api", "info", sprintf("vpn.config auto_failover=%d resumed=%d from %s", en?1:0, resumed?1:0, req.ip));
	req.ok({
		vpn_auto_failover: (st.vpn_auto_failover !== false),
		vpn_failover_paused: !!st.vpn_failover_paused,
		vpn_paused_server: st.vpn_paused_server || "",
		vpn_selected_server: st.vpn_selected_server || "",
		resumed: resumed, smart_started: smart_started, selected: selected
	});
};

export function vpn_select(req) {
	send_domain(req, pool.select_vpn_target(req.body.group || "VPN", req.body.target || ""));
};

export function vpn_restart(req) {
	proc.spawn_bg("/usr/bin/routerctl apply");
	req.ok({ restarting: true }, 202);
};

export function vpn_subs_add(req) {
	let b = req.body;
	let res = common.mod("subs").add_sub(b.title || "", b.url || "", b.hwid || "");
	if (res.ok) proc.spawn_bg("/usr/bin/routerctl reload-fast");
	send_domain(req, res);
};

export function vpn_subs_delete(req) {
	let res = common.mod("subs").del_sub(req.body.id || "");
	if (res.ok) proc.spawn_bg("/usr/bin/routerctl reload-fast");
	send_domain(req, res);
};

export function vpn_servers_import(req) {
	let text = "" + (req.body.text ?? req.body.links ?? "");
	if (!trim(text)) req.fail(422, "EMPTY_INPUT", "Вставьте хотя бы одну ссылку");
	let res = common.mod("subs").import_links(text, req.body.profile || "custom");
	if (res.ok && length(res.added || []) > 0) proc.spawn_bg("/usr/bin/routerctl reload-fast");
	send_domain(req, res);
};

export function vpn_servers_mutate(req) {
	let b = req.body, op = trim("" + (b.op || ""));
	if (op == "clear") {
		let res = pool.clear_all();
		if (res.ok) {
			proc.spawn_bg("/usr/bin/routerctl reload-fast");
			util.syslog("routerctl-api", "info", sprintf("vpn.servers.clear from %s", req.ip));
		}
		send_domain(req, res);
	}
	let sel = {};
	if (type(b.tag) == "string" && length(trim(b.tag)) > 0) sel.tag = b.tag;
	if (type(b.gidx) == "int") sel.gidx = b.gidx;
	if (sel.tag == null && sel.gidx == null) req.fail(422, "INVALID_SELECTOR", "Укажите tag или gidx сервера");

	if (op == "toggle_auto") {
		let res = pool.toggle_auto(sel, (type(b.in_auto) == "bool") ? b.in_auto : null);
		if (res.ok) proc.spawn_bg("/usr/bin/routerctl reload-fast");
		send_domain(req, res);
	}
	if (op == "delete") {
		let res = pool.delete_server(sel);
		if (res.ok) proc.spawn_bg("/usr/bin/routerctl reload-fast");
		send_domain(req, res);
	}
	req.fail(422, "INVALID_OP", "Укажите op: toggle_auto | delete | clear");
};
