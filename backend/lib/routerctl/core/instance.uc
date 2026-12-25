// Instance configuration loader (/etc/routerctl/config.json, 0644) with safe defaults & ubus auto-detection
import * as fs from "fs";
import * as util from "/usr/lib/routerctl/core/util.uc";

export const CONFIG_FILE = "/etc/routerctl/config.json";

export const DEFAULT_CONFIG = {
	brand_name: "RouterCtl",
	profile: "standard",
	https_mode: "lan-selfsigned",
	panel_domain: "",
	www_redirect: false,
	luci_domain: "",
	luci_url: "",
	panel_port: 443,
	lan_ip: "192.168.1.1",
	lan_cidr: "192.168.1.0/24",
	lan_iface: "br-lan",
	wan_iface: "wan",
	wan_dev: "",
	acme_email: "",
	ignore_macs: [],
	features: {
		zapret: true,
		tgws: true,
		openflux: false
	}
};

const VALID_KEYS = {
	brand_name: true, profile: true, https_mode: true, panel_domain: true,
	www_redirect: true, luci_domain: true, luci_url: true, panel_port: true,
	lan_ip: true, lan_cidr: true, lan_iface: true, wan_iface: true,
	wan_dev: true, acme_email: true, ignore_macs: true, features: true
};

const FEATURE_KEYS = ["zapret", "tgws", "openflux"];

let _cfg_cache = null;
let _cfg_sig = "";
let _cfg_has_lan_ip = false;
let _ubus_lan_ip = null;
let _ubus_wan_dev = {};
let _ubus_mod = null;

function stat_sig(path) {
	let st = fs.stat(path);
	return st ? (st.mtime + ":" + st.size + ":" + st.inode) : "missing";
}

export function sanitize_iface(val, fallback) {
	if (type(val) != "string") return fallback;
	let s = trim(val);
	if (!s || length(s) > 15 || s == "." || s == ".." || index(s, "..") >= 0) return fallback;
	return match(s, /^[A-Za-z0-9_.:-]{1,15}$/) ? s : fallback;
};

export function sanitize_uci_iface(val, fallback) {
	if (type(val) != "string") return fallback;
	let s = trim(val);
	return (length(s) >= 1 && length(s) <= 32 && !!match(s, /^[A-Za-z0-9_-]{1,32}$/)) ? s : fallback;
};

function sanitize_domain(val) {
	if (type(val) != "string") return "";
	let s = lc(trim(val));
	return (s && util.is_valid_domain(s)) ? s : "";
}

function sanitize_brand(val) {
	if (type(val) != "string") return DEFAULT_CONFIG.brand_name;
	let s = replace(val, "\x00", " ");
	s = trim(replace(s, /[[:cntrl:]]+/g, " "));
	if (!s) return DEFAULT_CONFIG.brand_name;
	return (length(s) > 32) ? substr(s, 0, 32) : s;
}

export function sanitize_luci_url(val) {
	if (type(val) != "string") return "";
	if (index(val, "\x00") >= 0) return "";
	let s = trim(val);
	if (!s || length(s) > 256 || match(s, /[[:cntrl:] "'<>]/)) return "";
	return match(s, /^https?:\/\/[][A-Za-z0-9._:@-]+(\/[^[:space:]"'<>]*)?$/i) ? s : "";
};

function sanitize_email(val) {
	if (type(val) != "string") return "";
	let s = trim(val);
	if (!s || length(s) > 128) return "";
	return match(s, /^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$/) ? s : "";
}

function sanitize_mac_list(arr) {
	if (type(arr) != "array") return [];
	let out = [], seen = {};
	for (let raw in arr) {
		let fm = util.format_mac(raw);
		if (fm && fm != "00:00:00:00:00:00" && fm != "ff:ff:ff:ff:ff:ff" && !seen[fm]) {
			seen[fm] = true;
			push(out, fm);
			if (length(out) >= 64) break;
		}
	}
	return out;
}

function default_features_for(profile) {
	if (profile == "minimal") return { zapret: false, tgws: false, openflux: false };
	if (profile == "full") return { zapret: true, tgws: true, openflux: true };
	return { zapret: true, tgws: true, openflux: false };
}

function normalize_config(raw) {
	if (type(raw) != "object") raw = {};
	let prof = (raw.profile in ["minimal", "standard", "full"]) ? raw.profile : DEFAULT_CONFIG.profile;
	let hmode = (raw.https_mode in ["lan-selfsigned", "domain-acme"]) ? raw.https_mode : DEFAULT_CONFIG.https_mode;
	let pport = int(raw.panel_port || DEFAULT_CONFIG.panel_port);
	if (pport < 1 || pport > 65535) pport = DEFAULT_CONFIG.panel_port;
	let lip = (type(raw.lan_ip) == "string" && util.is_valid_ipv4(trim(raw.lan_ip))) ? trim(raw.lan_ip) : DEFAULT_CONFIG.lan_ip;
	let lcidr = (type(raw.lan_cidr) == "string" && util.is_valid_ip_or_cidr(trim(raw.lan_cidr)) && index(trim(raw.lan_cidr), "/") > 0)
		? trim(raw.lan_cidr) : DEFAULT_CONFIG.lan_cidr;
	let df = default_features_for(prof);
	let rf = (type(raw.features) == "object") ? raw.features : {};
	let feats = {
		zapret: ("zapret" in rf && rf.zapret != null) ? !!rf.zapret : df.zapret,
		tgws: ("tgws" in rf && rf.tgws != null) ? !!rf.tgws : df.tgws,
		openflux: ("openflux" in rf && rf.openflux != null) ? !!rf.openflux : df.openflux
	};
	return {
		brand_name: sanitize_brand(raw.brand_name),
		profile: prof,
		https_mode: hmode,
		panel_domain: sanitize_domain(raw.panel_domain),
		www_redirect: !!raw.www_redirect,
		luci_domain: sanitize_domain(raw.luci_domain),
		luci_url: sanitize_luci_url(raw.luci_url),
		panel_port: pport,
		lan_ip: lip,
		lan_cidr: lcidr,
		lan_iface: sanitize_iface(raw.lan_iface, DEFAULT_CONFIG.lan_iface),
		wan_iface: sanitize_uci_iface(raw.wan_iface, DEFAULT_CONFIG.wan_iface),
		wan_dev: (type(raw.wan_dev) == "string" && trim(raw.wan_dev) != "") ? sanitize_iface(raw.wan_dev, "") : "",
		acme_email: sanitize_email(raw.acme_email),
		ignore_macs: sanitize_mac_list(raw.ignore_macs),
		features: feats
	};
}

export function validate_config(raw) {
	if (type(raw) != "object") return { ok: false, err: "config.json должен быть JSON-объектом" };
	for (let k in keys(raw)) {
		if (!VALID_KEYS[k]) return { ok: false, err: "Недопустимый ключ в config.json: " + k };
	}
	if ("brand_name" in raw && (type(raw.brand_name) != "string" || index(raw.brand_name, "\x00") >= 0 || length(trim(raw.brand_name)) == 0 || length(raw.brand_name) > 64 || match(raw.brand_name, /[[:cntrl:]]/))) {
		return { ok: false, err: "Некорректное значение brand_name" };
	}
	if ("profile" in raw && !(raw.profile in ["minimal", "standard", "full"])) {
		return { ok: false, err: "Недопустимый profile (minimal|standard|full)" };
	}
	if ("https_mode" in raw && !(raw.https_mode in ["lan-selfsigned", "domain-acme"])) {
		return { ok: false, err: "Недопустимый https_mode (lan-selfsigned|domain-acme)" };
	}
	if ("panel_domain" in raw && (type(raw.panel_domain) != "string" || (trim(raw.panel_domain) != "" && !util.is_valid_domain(trim(raw.panel_domain))))) {
		return { ok: false, err: "Некорректный panel_domain" };
	}
	if ("www_redirect" in raw && type(raw.www_redirect) != "bool") {
		return { ok: false, err: "www_redirect должен быть булевым" };
	}
	if ("luci_domain" in raw && (type(raw.luci_domain) != "string" || (trim(raw.luci_domain) != "" && !util.is_valid_domain(trim(raw.luci_domain))))) {
		return { ok: false, err: "Некорректный luci_domain" };
	}
	if ("luci_url" in raw && (type(raw.luci_url) != "string" || (trim(raw.luci_url) != "" && !sanitize_luci_url(raw.luci_url)))) {
		return { ok: false, err: "Некорректный luci_url (требуется http:// или https://)" };
	}
	if ("panel_port" in raw && (type(raw.panel_port) != "int" || raw.panel_port < 1 || raw.panel_port > 65535)) {
		return { ok: false, err: "Некорректный panel_port (1..65535)" };
	}
	if ("lan_ip" in raw && (type(raw.lan_ip) != "string" || (trim(raw.lan_ip) != "" && !util.is_valid_ipv4(trim(raw.lan_ip))))) {
		return { ok: false, err: "Некорректный lan_ip" };
	}
	if ("lan_cidr" in raw && (type(raw.lan_cidr) != "string" || (trim(raw.lan_cidr) != "" && (!util.is_valid_ip_or_cidr(trim(raw.lan_cidr)) || index(trim(raw.lan_cidr), "/") < 0)))) {
		return { ok: false, err: "Некорректный lan_cidr" };
	}
	if ("lan_iface" in raw && !sanitize_iface(raw.lan_iface, "")) {
		return { ok: false, err: "Некорректный lan_iface" };
	}
	if ("wan_iface" in raw && !sanitize_uci_iface(raw.wan_iface, "")) {
		return { ok: false, err: "Некорректный wan_iface" };
	}
	if ("wan_dev" in raw && (type(raw.wan_dev) != "string" || (trim(raw.wan_dev) != "" && !sanitize_iface(raw.wan_dev, "")))) {
		return { ok: false, err: "Некорректный wan_dev" };
	}
	if ("acme_email" in raw && (type(raw.acme_email) != "string" || (trim(raw.acme_email) != "" && !sanitize_email(raw.acme_email)))) {
		return { ok: false, err: "Некорректный acme_email" };
	}
	if ("ignore_macs" in raw) {
		if (type(raw.ignore_macs) != "array" || length(raw.ignore_macs) > 64) return { ok: false, err: "Некорректный массив ignore_macs" };
		for (let m in raw.ignore_macs) if (!util.format_mac(m)) return { ok: false, err: "Некорректный MAC в ignore_macs" };
	}
	if ("features" in raw) {
		if (type(raw.features) != "object") return { ok: false, err: "features должен быть объектом" };
		for (let fk, fv in raw.features) {
			if (!(fk in FEATURE_KEYS) || type(fv) != "bool") return { ok: false, err: "Некорректное поле features." + fk };
		}
	}
	return { ok: true, config: normalize_config(raw) };
};

export function get_config(force_reload) {
	let sig = stat_sig(CONFIG_FILE);
	if (!force_reload && _cfg_cache && _cfg_sig == sig) return _cfg_cache;
	let raw = null;
	let txt = fs.readfile(CONFIG_FILE);
	if (txt) {
		try {
			let parsed = json(txt);
			if (type(parsed) == "object") raw = parsed;
		} catch (e) { raw = null; }
	}
	_cfg_has_lan_ip = !!(raw && type(raw.lan_ip) == "string" && util.is_valid_ipv4(trim(raw.lan_ip)));
	_cfg_cache = normalize_config(raw);
	_cfg_sig = sig;
	return _cfg_cache;
};

function call_ubus_iface(iface_name, ctx) {
	let ub = (ctx && type(ctx.ubus) == "function") ? ctx.ubus() : null;
	let own = false;
	if (!ub) {
		try {
			if (!_ubus_mod) _ubus_mod = require("ubus");
			ub = _ubus_mod.connect();
			own = !!ub;
		} catch (e) { ub = null; }
	}
	let res = null;
	if (ub) {
		try { res = ub.call("network.interface." + iface_name, "status"); } catch (e) { res = null; }
		if (own) { try { ub.disconnect(); } catch (e) {} }
	}
	return (type(res) == "object") ? res : null;
}

export function get_lan_ip(ctx) {
	let cfg = get_config();
	if (_cfg_has_lan_ip && util.is_valid_ipv4(cfg.lan_ip)) return cfg.lan_ip;
	if (_ubus_lan_ip && util.is_valid_ipv4(_ubus_lan_ip)) return _ubus_lan_ip;
	let ls = call_ubus_iface("lan", ctx);
	if (ls && type(ls["ipv4-address"]) == "array" && length(ls["ipv4-address"]) > 0) {
		let addr = trim("" + (ls["ipv4-address"][0]?.address || ""));
		if (util.is_valid_ipv4(addr)) { _ubus_lan_ip = addr; return addr; }
	}
	return DEFAULT_CONFIG.lan_ip;
};

export function get_lan_cidr() { return get_config().lan_cidr; };
export function get_lan_iface() { return get_config().lan_iface; };
export function get_wan_iface() { return get_config().wan_iface; };

export function get_wan_dev(ctx) {
	let cfg = get_config();
	if (cfg.wan_dev) return cfg.wan_dev;
	let wi = cfg.wan_iface;
	if (_ubus_wan_dev[wi]) return _ubus_wan_dev[wi];
	let ws = call_ubus_iface(wi, ctx);
	if (ws) {
		let cand = sanitize_iface(ws.l3_device, "") || sanitize_iface(ws.device, "");
		if (cand) { _ubus_wan_dev[wi] = cand; return cand; }
	}
	let fb = sanitize_iface(wi, "");
	if (fb && fs.stat("/sys/class/net/" + fb)) return fb;
	return "wan";
};

export function get_brand_name() { return get_config().brand_name; };

export function get_luci_url(ctx) {
	let cfg = get_config();
	if (cfg.luci_url) return cfg.luci_url;
	if (cfg.luci_domain) return "https://" + cfg.luci_domain + "/";
	return "http://" + get_lan_ip(ctx) + "/";
};

export function get_ignore_macs(lan_iface_opt) {
	let lif = sanitize_iface(lan_iface_opt || get_lan_iface(), DEFAULT_CONFIG.lan_iface);
	let map = {};
	let own = util.format_mac(fs.readfile("/sys/class/net/" + lif + "/address") || "");
	if (own && own != "00:00:00:00:00:00" && own != "ff:ff:ff:ff:ff:ff") map[own] = true;
	for (let m in get_config().ignore_macs) map[m] = true;
	return map;
};
