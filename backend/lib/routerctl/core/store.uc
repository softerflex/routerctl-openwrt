// Unified atomic JSON state/servers/devices/health storage under strict locking
import * as fs from "fs";
import * as util from "/usr/lib/routerctl/core/util.uc";
import * as lock from "/usr/lib/routerctl/core/lock.uc";
import * as instance from "/usr/lib/routerctl/core/instance.uc";

export const STATE_FILE   = "/etc/routerctl/state.json";
export const SERVERS_FILE = "/etc/routerctl/servers.json";
export const DEVICES_FILE = "/etc/routerctl/devices.json";
export const HEALTH_FILE  = lock.LOCK_DIR + "/health.json";

export const DEFAULT_STATE = {
	mode: "blacklist",
	default_hwid: "",
	quic: "reject",
	vpn_enabled: true,
	vpn_auto_failover: true,
	vpn_failover_paused: false,
	vpn_paused_server: "",
	vpn_selected_server: "",
	zapret_enabled: true,
	zapret_youtube: true,
	zapret_discord: true,
	tgws_enabled: true,
	tgws_mode: "transparent",
	tgws_profile: "auto",
	tgws_cf_domain: "",
	tgws_cf_worker: "",
	tgws_mtproto_proxy: "",
	tgws_faketls_domain: "",
	tgws_cf_disable_tls: false,
	tgws_secret: "",
	wol_pc: {
		name: "ПК",
		ip: "",
		macs: []
	}
};

export function read_json(path, fallback) {
	let raw = fs.readfile(path);
	if (!raw) return fallback;
	try {
		let v = json(raw);
		return (v != null) ? v : fallback;
	} catch (e) {
		return fallback;
	}
};

export function write_json(path, obj, mode, pretty) {
	return util.atomic_write_json(path, obj, (mode != null) ? mode : util.MODE_FIL_600, pretty);
};

function normalize_state(raw) {
	if (type(raw) != "object") raw = {};
	let feats = instance.get_config().features || {};
	let def_zap = ("zapret" in feats) ? !!feats.zapret : DEFAULT_STATE.zapret_enabled;
	let def_tgw = ("tgws" in feats) ? !!feats.tgws : DEFAULT_STATE.tgws_enabled;
	let tprof = raw.tgws_profile || DEFAULT_STATE.tgws_profile;
	if (!(tprof in ["auto", "fast_http", "custom"])) tprof = "auto";
	let st = {
		mode: raw.mode || DEFAULT_STATE.mode,
		quic: raw.quic || DEFAULT_STATE.quic,
		vpn_enabled: (raw.vpn_enabled != null) ? !!raw.vpn_enabled : DEFAULT_STATE.vpn_enabled,
		vpn_auto_failover: (raw.vpn_auto_failover != null) ? !!raw.vpn_auto_failover : DEFAULT_STATE.vpn_auto_failover,
		vpn_failover_paused: !!raw.vpn_failover_paused,
		vpn_paused_server: (type(raw.vpn_paused_server) == "string") ? trim(raw.vpn_paused_server) : "",
		vpn_selected_server: (type(raw.vpn_selected_server) == "string") ? trim(raw.vpn_selected_server) : "",
		zapret_enabled: (raw.zapret_enabled != null) ? !!raw.zapret_enabled : def_zap,
		zapret_youtube: (raw.zapret_youtube != null) ? !!raw.zapret_youtube : DEFAULT_STATE.zapret_youtube,
		zapret_discord: (raw.zapret_discord != null) ? !!raw.zapret_discord : DEFAULT_STATE.zapret_discord,
		tgws_enabled: (raw.tgws_enabled != null) ? !!raw.tgws_enabled : def_tgw,
		tgws_mode: (raw.tgws_mode == "dual") ? "dual" : "transparent",
		tgws_profile: tprof,
		tgws_cf_domain: (type(raw.tgws_cf_domain) == "string") ? trim(raw.tgws_cf_domain) : "",
		tgws_cf_worker: (type(raw.tgws_cf_worker) == "string") ? trim(raw.tgws_cf_worker) : "",
		tgws_mtproto_proxy: (type(raw.tgws_mtproto_proxy) == "string") ? trim(raw.tgws_mtproto_proxy) : "",
		tgws_faketls_domain: (type(raw.tgws_faketls_domain) == "string") ? trim(raw.tgws_faketls_domain) : "",
		tgws_cf_disable_tls: !!raw.tgws_cf_disable_tls,
		tgws_secret: (raw.tgws_secret && match(raw.tgws_secret, /^[0-9a-fA-F]{32}$/)) ? lc(raw.tgws_secret) : "",
		default_hwid: (raw.default_hwid != null) ? ("" + raw.default_hwid) : DEFAULT_STATE.default_hwid,
		wol_pc: (type(raw.wol_pc) == "object") ? raw.wol_pc : { name: "ПК", ip: "", macs: [] }
	};
	if ("openflux_enabled" in raw) st.openflux_enabled = !!raw.openflux_enabled;
	if (raw.openflux_egress in ["vpn", "direct"]) st.openflux_egress = raw.openflux_egress;
	if (type(raw.openflux_transports) == "array") st.openflux_transports = raw.openflux_transports;
	if (!(st.mode in ["all", "blacklist", "whitelist", "direct"])) st.mode = "blacklist";
	if (!(st.quic in ["reject", "proxy"])) st.quic = "reject";
	return st;
}

function read_existing_state_strict() {
	if (!fs.stat(STATE_FILE)) return { ok: true, data: {} };
	let raw = fs.readfile(STATE_FILE);
	if (type(raw) != "string" || length(trim(raw)) == 0) {
		util.syslog("routerctl-store", "err", "Refusing to overwrite unreadable/empty state.json");
		return { ok: false, data: null };
	}
	try {
		let parsed = json(raw);
		if (type(parsed) != "object") {
			util.syslog("routerctl-store", "err", "Refusing to overwrite non-object state.json");
			return { ok: false, data: null };
		}
		return { ok: true, data: parsed };
	} catch (e) {
		util.syslog("routerctl-store", "err", "Refusing to overwrite corrupt state.json: " + e);
		return { ok: false, data: null };
	}
}

export function load_state() {
	let raw = read_json(STATE_FILE, {});
	let st = normalize_state(raw);
	if (!st.tgws_secret) {
		lock.with_lock("state.lock", function() {
			let cur_chk = read_existing_state_strict();
			if (!cur_chk.ok) return;
			let recheck = cur_chk.data;
			if (recheck.tgws_secret && match(recheck.tgws_secret, /^[0-9a-fA-F]{32}$/)) {
				st.tgws_secret = lc(recheck.tgws_secret);
			} else {
				let rnd = util.random_hex(16);
				if (!rnd) die("Unable to generate tgws_secret from /dev/urandom");
				let merged = normalize_state(recheck);
				merged.tgws_secret = rnd;
				if (write_json(STATE_FILE, merged, util.MODE_FIL_600, true)) {
					st.tgws_secret = rnd;
				}
			}
		}, { reentrant: true });
	}
	return st;
};

function merge_state_patch(cur, st) {
	if (type(st) != "object") return cur;
	let merged = {
		mode: (st.mode in ["all", "blacklist", "whitelist", "direct"]) ? st.mode : cur.mode,
		quic: (st.quic in ["reject", "proxy"]) ? st.quic : cur.quic,
		vpn_enabled: (st.vpn_enabled != null) ? !!st.vpn_enabled : cur.vpn_enabled,
		vpn_auto_failover: ("vpn_auto_failover" in st && st.vpn_auto_failover != null) ? !!st.vpn_auto_failover : cur.vpn_auto_failover,
		vpn_failover_paused: ("vpn_failover_paused" in st && st.vpn_failover_paused != null) ? !!st.vpn_failover_paused : cur.vpn_failover_paused,
		vpn_paused_server: ("vpn_paused_server" in st && type(st.vpn_paused_server) == "string") ? trim(st.vpn_paused_server) : cur.vpn_paused_server,
		vpn_selected_server: ("vpn_selected_server" in st && type(st.vpn_selected_server) == "string") ? trim(st.vpn_selected_server) : cur.vpn_selected_server,
		zapret_enabled: ("zapret_enabled" in st && st.zapret_enabled != null) ? !!st.zapret_enabled : cur.zapret_enabled,
		zapret_youtube: ("zapret_youtube" in st && st.zapret_youtube != null) ? !!st.zapret_youtube : cur.zapret_youtube,
		zapret_discord: ("zapret_discord" in st && st.zapret_discord != null) ? !!st.zapret_discord : cur.zapret_discord,
		tgws_enabled: (st.tgws_enabled != null) ? !!st.tgws_enabled : cur.tgws_enabled,
		tgws_mode: (st.tgws_mode == "dual") ? "dual" : ((st.tgws_mode == "transparent") ? "transparent" : cur.tgws_mode),
		tgws_profile: (st.tgws_profile in ["auto", "fast_http", "custom"]) ? st.tgws_profile : cur.tgws_profile,
		tgws_cf_domain: ("tgws_cf_domain" in st && type(st.tgws_cf_domain) == "string") ? trim(st.tgws_cf_domain) : cur.tgws_cf_domain,
		tgws_cf_worker: ("tgws_cf_worker" in st && type(st.tgws_cf_worker) == "string") ? trim(st.tgws_cf_worker) : cur.tgws_cf_worker,
		tgws_mtproto_proxy: ("tgws_mtproto_proxy" in st && type(st.tgws_mtproto_proxy) == "string") ? trim(st.tgws_mtproto_proxy) : cur.tgws_mtproto_proxy,
		tgws_faketls_domain: ("tgws_faketls_domain" in st && type(st.tgws_faketls_domain) == "string") ? trim(st.tgws_faketls_domain) : cur.tgws_faketls_domain,
		tgws_cf_disable_tls: ("tgws_cf_disable_tls" in st && st.tgws_cf_disable_tls != null) ? !!st.tgws_cf_disable_tls : cur.tgws_cf_disable_tls,
		tgws_secret: (st.tgws_secret && match(st.tgws_secret, /^[0-9a-fA-F]{32}$/)) ? lc(st.tgws_secret) : cur.tgws_secret,
		default_hwid: (st.default_hwid != null) ? ("" + st.default_hwid) : cur.default_hwid,
		wol_pc: (type(st.wol_pc) == "object") ? st.wol_pc : cur.wol_pc
	};
	if ("openflux_enabled" in st && st.openflux_enabled != null) merged.openflux_enabled = !!st.openflux_enabled;
	else if ("openflux_enabled" in cur) merged.openflux_enabled = !!cur.openflux_enabled;
	if (st.openflux_egress in ["vpn", "direct"]) merged.openflux_egress = st.openflux_egress;
	else if ("openflux_egress" in cur) merged.openflux_egress = cur.openflux_egress;
	if (type(st.openflux_transports) == "array") merged.openflux_transports = st.openflux_transports;
	else if ("openflux_transports" in cur) merged.openflux_transports = cur.openflux_transports;
	if (!merged.tgws_secret) {
		let rnd = util.random_hex(16);
		if (rnd) merged.tgws_secret = rnd;
	}
	return merged;
}

export function save_state(patch) {
	return lock.with_lock("state.lock", function() {
		let chk = read_existing_state_strict();
		if (!chk.ok) return false;
		let cur = normalize_state(chk.data);
		let merged = merge_state_patch(cur, patch);
		return write_json(STATE_FILE, merged, util.MODE_FIL_600, true);
	}, { reentrant: true });
};

export function update_state(mutator) {
	return lock.with_lock("state.lock", function() {
		let chk = read_existing_state_strict();
		if (!chk.ok) return false;
		let cur = normalize_state(chk.data);
		let patch = (type(mutator) == "function") ? mutator(cur) : mutator;
		let next = (type(patch) == "object") ? merge_state_patch(cur, patch) : cur;
		return write_json(STATE_FILE, next, util.MODE_FIL_600, true);
	}, { reentrant: true });
};

export function load_servers() {
	let d = read_json(SERVERS_FILE, null);
	if (type(d) != "object") return { servers: [], subscriptions: [] };
	if (type(d.servers) != "array") d.servers = [];
	if (type(d.subscriptions) != "array") d.subscriptions = [];
	return d;
};

export function save_servers(data) {
	return lock.with_lock("state.lock", function() {
		let d = {
			servers: (type(data?.servers) == "array") ? data.servers : [],
			subscriptions: (type(data?.subscriptions) == "array") ? data.subscriptions : []
		};
		return write_json(SERVERS_FILE, d, util.MODE_FIL_600, true);
	}, { reentrant: true });
};

export function load_devices() {
	let d = read_json(DEVICES_FILE, null);
	if (type(d) != "object" || type(d.devices) != "object") return { devices: {} };
	return d;
};

export function save_devices(data) {
	return lock.with_lock("state.lock", function() {
		let d = { devices: (type(data?.devices) == "object") ? data.devices : {} };
		return write_json(DEVICES_FILE, d, util.MODE_FIL_600, true);
	}, { reentrant: true });
};

export function load_health() {
	let d = read_json(HEALTH_FILE, null);
	return (type(d) == "object") ? d : {};
};

export function save_health(obj) {
	return lock.with_lock("health.lock", function() {
		util.ensure_dir(lock.LOCK_DIR, util.MODE_DIR_700);
		return write_json(HEALTH_FILE, obj, util.MODE_FIL_600, false);
	}, { reentrant: true });
};
