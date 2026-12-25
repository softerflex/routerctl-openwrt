// Thin HTTP/CGI Layer: strict API v2 envelope, universal 405+Allow, CSRF/auth, cached route loading
import * as fs from "fs";
import * as util from "/usr/lib/routerctl/core/util.uc";
import * as lock from "/usr/lib/routerctl/core/lock.uc";
import * as bc from "/usr/lib/routerctl/core/bc.uc";

const D = "/usr/lib/routerctl/";
export const SESS_DIR = util.RUN_DIR + "/sessions";
const SESS_TTL = 604800;
const SESS_ABS_TTL = 2592000;
const W_CORE = [D+"core/util.uc", D+"core/lock.uc", D+"core/store.uc", D+"core/instance.uc", D+"core/proc.uc", D+"core/jobs.uc", D+"common.uc"];
const API_WATCH = {
	auth:           [D+"api/auth.uc", D+"core/util.uc", D+"core/lock.uc"],
	jobs:           [D+"core/jobs.uc", D+"core/util.uc", D+"core/lock.uc"],
	dashboard:      [...W_CORE, D+"api/dashboard.uc", D+"net/clash.uc", D+"domains/health_store.uc", D+"domains/vpn/pool.uc", D+"domains/devices.uc", D+"domains/zapret/service.uc", D+"domains/tgws.uc", D+"domains/openflux.uc", D+"domains/system.uc"],
	routes_vpn:     [...W_CORE, D+"api/routes_vpn.uc", D+"net/clash.uc", D+"domains/health_store.uc", D+"domains/vpn/pool.uc"],
	routes_net:     [...W_CORE, D+"api/routes_net.uc", D+"net/clash.uc", D+"domains/health_store.uc", D+"domains/vpn/pool.uc", D+"domains/devices.uc", D+"domains/routing/groups.uc", D+"domains/routing/inspect.uc", D+"domains/zapret/lists.uc"],
	routes_traffic: [D+"core/util.uc", D+"core/lock.uc", D+"core/store.uc", D+"core/instance.uc", D+"net/clash.uc", D+"domains/traffic.uc", D+"api/routes_traffic.uc"],
	routes_svc:     [...W_CORE, D+"api/routes_svc.uc", D+"domains/health_store.uc", D+"domains/zapret/service.uc", D+"domains/zapret/lists.uc", D+"domains/tgws.uc", D+"domains/openflux.uc", D+"domains/system.uc"]
};

function load_api(name) {
	let entry = (name == "jobs") ? (D + "core/jobs.uc") : (D + "api/" + name + ".uc");
	return bc.load_cached(name, entry, API_WATCH[name]);
}

export function load_valid_session(sid) {
	if (!sid || !match(sid, /^[0-9a-f]{64}$/)) return null;
	let p = SESS_DIR + "/" + sid + ".json", raw = fs.readfile(p), sess = null;
	if (raw) { try { sess = json(raw); } catch (e) {} }
	if (!sess || type(sess) != "object" || !util.const_eq(sess.sid || "", sid)) return null;
	let now = time(), abs_exp = int(sess.abs_expires || (int(sess.created || 0) + SESS_ABS_TTL));
	if (int(sess.expires || 0) <= now || abs_exp <= now) {
		lock.with_lock("session.lock", function() { fs.unlink(p); });
		return null;
	}
	if (now - int(sess.last_seen || 0) >= 300) {
		lock.with_lock("session.lock", function() {
			let r2 = fs.readfile(p), s2 = null;
			if (r2) { try { s2 = json(r2); } catch (e) {} }
			if (!s2 || type(s2) != "object") return;
			let next_exp = now + SESS_TTL; if (next_exp > abs_exp) next_exp = abs_exp;
			s2.last_seen = now; s2.expires = next_exp; s2.abs_expires = abs_exp;
			util.atomic_write_json(p, s2, util.MODE_FIL_600, false);
			sess = s2;
		});
	}
	return sess;
};

const MAX_BODY = 262144;
const STATUS_TEXT = {
	"200": "OK", "202": "Accepted", "400": "Bad Request", "401": "Unauthorized", "403": "Forbidden",
	"404": "Not Found", "405": "Method Not Allowed", "409": "Conflict", "410": "Gone",
	"413": "Payload Too Large", "422": "Unprocessable Entity", "429": "Too Many Requests",
	"500": "Internal Server Error", "502": "Bad Gateway", "503": "Service Unavailable"
};

function is_valid_client_ip(val) {
	return (type(val) == "string" && length(val) > 0 && length(val) <= 45 && (util.is_valid_ipv4(val) || (index(val, ":") >= 0 && !!match(val, /^[0-9a-fA-F:]+$/))));
}

let _pm = null;
function get_proxy_meta() {
	if (_pm != null) return _pm;
	let out = { ip: "", xrw: "", proto: "", sfs: "" }, ra = getenv("REMOTE_ADDR") || "";
	if (ra == "127.0.0.1" || ra == "::1") {
		for (let part in split(getenv("HTTP_X_HTTP_METHOD_OVERRIDE") || "", ";")) {
			let eq = index(part, "="); if (eq <= 0) continue;
			let k = substr(part, 0, eq), v = substr(part, eq + 1);
			if (k == "ip" && is_valid_client_ip(v)) out.ip = v;
			else if (k == "xrw") out.xrw = v;
			else if (k == "proto" && (v == "http" || v == "https")) out.proto = v;
			else if (k == "sfs") out.sfs = v;
		}
		let xr = trim(getenv("HTTP_X_REAL_IP") || "");
		if (!out.ip && is_valid_client_ip(xr)) out.ip = xr;
	}
	_pm = out;
	return out;
}

function is_https() {
	let pm = get_proxy_meta();
	if (pm.proto == "https") return true;
	if (pm.proto == "http") return false;
	let h = lc(getenv("HTTPS") || ""), sp = getenv("SERVER_PORT") || "";
	return (h == "on" || h == "1" || h == "true" || sp == "443" || sp == "8082" || sp == "8443");
}

function client_ip() {
	let ra = getenv("REMOTE_ADDR") || "127.0.0.1";
	return ((ra == "127.0.0.1" || ra == "::1") && get_proxy_meta().ip) ? get_proxy_meta().ip : ra;
}

function get_cookie(name) {
	for (let part in split(getenv("HTTP_COOKIE") || "", ";")) {
		let eq = index(part, "=");
		if (eq >= 0 && trim(substr(part, 0, eq)) == name) return trim(substr(part, eq + 1));
	}
	return null;
}

function get_sid_cookie() {
	let v = get_cookie("__Host-rctl_sid");
	if (v && match(v, /^[0-9a-f]{64}$/)) return v;
	let leg = get_cookie("rctl_sid");
	return (leg && match(leg, /^[0-9a-f]{64}$/)) ? leg : null;
}

function make_sid_cookie(val, max_age) {
	return is_https()
		? sprintf("Set-Cookie: __Host-rctl_sid=%s; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=%d", val, max_age)
		: sprintf("Set-Cookie: rctl_sid=%s; Path=/; HttpOnly; SameSite=Strict; Max-Age=%d", val, max_age);
}

function make_clear_cookies() {
	return is_https()
		? ["Set-Cookie: __Host-rctl_sid=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0", "Set-Cookie: rctl_sid=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0"]
		: ["Set-Cookie: rctl_sid=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"];
}

function write_raw_json(code, raw_json, extra_headers) {
	let hdrs = [
		sprintf("Status: %d %s", code, STATUS_TEXT["" + code] || "OK"),
		"Content-Type: application/json; charset=utf-8",
		"Cache-Control: no-store, no-cache, must-revalidate", "Pragma: no-cache",
		"X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Referrer-Policy: no-referrer",
		"X-API-Version: 2"
	];
	for (let h in (type(extra_headers) == "array" ? extra_headers : [])) if (type(h) == "string" && length(h) > 0) push(hdrs, h);
	print(join("\r\n", hdrs) + "\r\n\r\n" + raw_json);
	exit(0);
}

function write_response(code, obj, extra_headers) {
	write_raw_json(code, sprintf("%J", obj), extra_headers);
}

function write_binary(code, content_type, raw_bytes, extra_headers) {
	let hdrs = [
		sprintf("Status: %d %s", code, STATUS_TEXT["" + code] || "OK"),
		"Content-Type: " + (content_type || "application/octet-stream"),
		"Content-Length: " + length(raw_bytes || ""),
		"Cache-Control: no-store, no-cache, must-revalidate", "Pragma: no-cache",
		"X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Referrer-Policy: no-referrer",
		"X-API-Version: 2"
	];
	for (let h in (type(extra_headers) == "array" ? extra_headers : [])) if (type(h) == "string" && length(h) > 0) push(hdrs, h);
	fs.stdout.write(join("\r\n", hdrs) + "\r\n\r\n");
	if (raw_bytes && length(raw_bytes) > 0) fs.stdout.write(raw_bytes);
	exit(0);
}

function parse_query(qs, fail_fn) {
	let out = {}, seen_a = false;
	for (let part in split(qs || "", "&")) {
		if (!part) continue;
		let eq = index(part, "="), rk = (eq < 0) ? part : substr(part, 0, eq), rv = (eq < 0) ? "" : substr(part, eq + 1);
		let k = util.urldecode(rk);
		if (rk == "a" || k == "a") {
			if (seen_a) fail_fn(400, "DUPLICATE_ACTION", "Duplicate action parameter");
			if (rk != "a" || index(rv, "%") >= 0) fail_fn(400, "ENCODED_ACTION", "Encoded action parameter not allowed");
			if (length(rv) > 0 && !match(rv, /^[a-z0-9_.]{1,48}$/)) fail_fn(400, "INVALID_ACTION", "Invalid action parameter");
			seen_a = true; out.a = rv; continue;
		}
		out[k] = util.urldecode(rv);
	}
	return out;
}

function read_json_body(fail_fn) {
	let cl = int(getenv("CONTENT_LENGTH") || 0);
	if (cl > MAX_BODY) fail_fn(413, "PAYLOAD_TOO_LARGE", "Request body exceeds 256 KB limit");
	if (cl <= 0) return {};
	let chunks = [], rem = cl;
	while (rem > 0) { let c = fs.stdin.read(rem); if (!c || length(c) == 0) break; push(chunks, c); rem -= length(c); }
	let raw = join("", chunks);
	if (!trim(raw)) return {};
	let parsed = null;
	try { parsed = json(raw); } catch (e) { fail_fn(400, "INVALID_JSON", "Invalid JSON body"); }
	if (type(parsed) != "object") fail_fn(400, "INVALID_JSON", "JSON body must be an object");
	return parsed;
}

function check_csrf(fail_fn) {
	let pm = get_proxy_meta();
	if ((getenv("HTTP_X_REQUESTED_WITH") || pm.xrw || "") != "routerctl") fail_fn(403, "CSRF_REQUIRED", "X-Requested-With: routerctl required");
	if (index(lc(getenv("CONTENT_TYPE") || ""), "application/json") < 0) fail_fn(403, "INVALID_CONTENT_TYPE", "Content-Type application/json required");
	let sfs = lc(trim(getenv("HTTP_SEC_FETCH_SITE") || pm.sfs || ""));
	if (length(sfs) > 0 && !(sfs in ["same-origin", "none"])) fail_fn(403, "CSRF_BLOCKED", "Cross-site Sec-Fetch-Site blocked");
	let https = is_https(), strip_def = function(h) { return https ? replace(h, /:443$/, "") : replace(h, /:80$/, ""); };
	let host = strip_def(lc(trim(getenv("HTTP_HOST") || "")));
	let origin = lc(trim(getenv("HTTP_ORIGIN") || ""));
	if (length(origin) > 0) {
		let m = https ? match(origin, /^https:\/\/([^\/]+)$/) : match(origin, /^https?:\/\/([^\/]+)$/);
		if (origin == "null" || !m || !host || strip_def(m[1]) != host) fail_fn(403, "CSRF_BLOCKED", "Cross-origin request blocked");
	}
	let ref = lc(trim(getenv("HTTP_REFERER") || ""));
	if (length(ref) > 0) {
		let m2 = https ? match(ref, /^https:\/\/([^\/]+)/) : match(ref, /^https?:\/\/([^\/]+)/);
		if (!m2 || !host || strip_def(m2[1]) != host) fail_fn(403, "CSRF_BLOCKED", "Cross-origin referer blocked");
	}
}

const V2_ROUTES = {
	"auth.status":          { method: "GET",  auth: false, fn: function(req) { req.ok({ authenticated: !!load_valid_session(get_sid_cookie()) }); } },
	"auth.login":           { method: "POST", auth: false, fn: function(req) { load_api("auth").handle_login(req.ip, req.body, req); } },
	"auth.logout":          { method: "POST", auth: false, fn: function(req) { load_api("auth").delete_sessions([get_cookie("__Host-rctl_sid"), get_cookie("rctl_sid")]); util.syslog("routerctl-api", "info", "logout from " + req.ip); req.ok({ authenticated: false }, 200, make_clear_cookies()); } },
	"auth.password":        { method: "POST", auth: true,  fn: function(req) { load_api("auth").handle_change_password(req.ip, req.body, req); } },

	"dashboard":            { method: "GET",  auth: true,  fn: function(req) {
		let r = load_api("dashboard").build(req.ip, req.qs.rev || "");
		if (r.unchanged) req.ok({ unchanged: true }, 200, null, r.rev);
		if (r.raw_json) write_raw_json(200, sprintf('{"ok":true,"data":%s,"meta":{"ts":%d,"rev":"%s"}}', r.raw_json, time(), r.rev), null);
		req.ok(r.data, 200, null, r.rev);
	} },
	"system.info":          { method: "GET",  auth: true,  mod: "routes_svc", h: "system_info" },
	"system.logs":          { method: "GET",  auth: true,  mod: "routes_svc", h: "system_logs" },
	"system.reboot":        { method: "POST", auth: true,  mod: "routes_svc", h: "system_reboot" },
	"system.backup.export": { method: "POST", auth: true,  mod: "routes_svc", h: "system_backup_export" },
	"system.backup.restore":{ method: "POST", auth: true,  mod: "routes_svc", h: "system_backup_restore" },
	"routing.inspect":      { method: "POST", auth: true,  mod: "routes_net", h: "routing_inspect" },
	"routing.config":       { method: "POST", auth: true,  mod: "routes_net", h: "routing_config" },
	"routing.groups":       { method: "GET",  auth: true,  mod: "routes_net", h: "routing_groups" },
	"routing.groups.save":  { method: "POST", auth: true,  mod: "routes_net", h: "routing_groups_save" },
	"routing.groups.toggle":{ method: "POST", auth: true,  mod: "routes_net", h: "routing_groups_toggle" },
	"routing.groups.move":  { method: "POST", auth: true,  mod: "routes_net", h: "routing_groups_move" },
	"routing.groups.delete":{ method: "POST", auth: true,  mod: "routes_net", h: "routing_groups_delete" },
	"routing.ips":          { method: "POST", auth: true,  mod: "routes_net", h: "routing_ips" },

	"vpn.overview":         { method: "GET",  auth: true,  mod: "routes_vpn", h: "vpn_overview" },
	"vpn.config":           { method: "POST", auth: true,  mod: "routes_vpn", h: "vpn_config" },
	"vpn.select":           { method: "POST", auth: true,  mod: "routes_vpn", h: "vpn_select" },
	"vpn.restart":          { method: "POST", auth: true,  mod: "routes_vpn", h: "vpn_restart" },
	"vpn.subs.add":         { method: "POST", auth: true,  mod: "routes_vpn", h: "vpn_subs_add" },
	"vpn.subs.delete":      { method: "POST", auth: true,  mod: "routes_vpn", h: "vpn_subs_delete" },
	"vpn.servers.import":   { method: "POST", auth: true,  mod: "routes_vpn", h: "vpn_servers_import" },
	"vpn.servers.mutate":   { method: "POST", auth: true,  mod: "routes_vpn", h: "vpn_servers_mutate" },

	"devices.list":         { method: "GET",  auth: true,  mod: "routes_net", h: "devices_list" },
	"devices.update":       { method: "POST", auth: true,  mod: "routes_net", h: "devices_update" },
	"devices.reset":        { method: "POST", auth: true,  mod: "routes_net", h: "devices_reset" },
	"devices.wake":         { method: "POST", auth: true,  mod: "routes_net", h: "devices_wake" },

	"traffic.connections":  { method: "GET",  auth: true,  mod: "routes_traffic", h: "traffic_connections" },
	"traffic.summary":      { method: "GET",  auth: true,  mod: "routes_traffic", h: "traffic_summary" },
	"traffic.kill":         { method: "POST", auth: true,  mod: "routes_traffic", h: "traffic_kill" },
	"traffic.route_quick":  { method: "POST", auth: true,  mod: "routes_traffic", h: "traffic_route_quick" },
	"traffic.speed":        { method: "GET",  auth: true,  mod: "routes_traffic", h: "traffic_speed" },

	"zapret.status":        { method: "GET",  auth: true,  mod: "routes_svc", h: "zapret_status" },
	"zapret.config":        { method: "POST", auth: true,  mod: "routes_svc", h: "zapret_config" },
	"zapret.groups.save":   { method: "POST", auth: true,  mod: "routes_svc", h: "zapret_groups_save" },
	"zapret.groups.delete": { method: "POST", auth: true,  mod: "routes_svc", h: "zapret_groups_delete" },
	"tgws.status":          { method: "GET",  auth: true,  mod: "routes_svc", h: "tgws_status" },
	"tgws.config":          { method: "POST", auth: true,  mod: "routes_svc", h: "tgws_config" },
	"openflux.status":      { method: "GET",  auth: true,  mod: "routes_svc", h: "openflux_status" },
	"openflux.config":      { method: "POST", auth: true,  mod: "routes_svc", h: "openflux_config" },

	"jobs.start":           { method: "POST", auth: true,  fn: function(req) {
		let b = req.body, jobs = load_api("jobs"), jtype = trim("" + (b.type || ""));
		let params = (type(b.params) == "object") ? b.params : {};
		for (let k in ["tag", "scope", "limit", "id", "timeout_ms", "force", "dry_run", "domain", "mode", "device_ip"]) {
			if ((k in b) && !(k in params)) params[k] = b[k];
		}
		if (jtype == "vpn.ping" && ("timeout_ms" in params)) {
			let tmo = int(params.timeout_ms || 4000);
			params.timeout_ms = (tmo < 500) ? 500 : ((tmo > 10000) ? 10000 : tmo);
		}
		if (jtype == "troubleshoot.domain") {
			let dom = (type(params.domain) == "string") ? trim(params.domain) : "";
			let cln = util.clean_domain(dom, { strip_www: false, allow_leading_dot: false });
			if (!dom || !cln || !util.is_valid_domain(cln) || util.is_valid_ipv4(cln) || index(cln, ":") >= 0 || lc(cln) == "localhost" || match(lc(cln), /\.(localhost|local|lan|internal|arpa|localdomain|home|router|invalid)$/)) {
				req.fail(422, "INVALID_DOMAIN", "Укажите корректный публичный домен для диагностики");
			}
			if (!params.device_ip && req.ip) params.device_ip = req.ip;
		}
		let res = jobs.start(jtype, params);
		if (!res.ok) req.fail(int(res.status || 400), res.code || "JOB_ERROR", res.message || "Не удалось запустить задачу", res.job ? { already_running: !!res.already_running, job: res.job } : null);
		req.ok({ job: res.job }, 202);
	} },
	"jobs.status":          { method: "GET",  auth: true,  fn: function(req) {
		let jtype = trim("" + (req.qs.type || "")), jobs = load_api("jobs");
		if (!jtype) req.ok({ jobs: jobs.list_all() });
		if (!jobs.is_valid_type(jtype)) req.fail(404, "JOB_TYPE_NOT_FOUND", "Неизвестный тип задачи: " + jtype);
		req.ok({ job: jobs.status(jtype) });
	} },
	"jobs.cancel":          { method: "POST", auth: true,  fn: function(req) {
		let jtype = trim("" + (req.body.type || "")), jobs = load_api("jobs");
		if (!jobs.is_valid_type(jtype)) req.fail(404, "JOB_TYPE_NOT_FOUND", "Неизвестный тип задачи: " + jtype);
		let res = jobs.cancel(jtype);
		if (!res.ok) req.fail(int(res.status || 400), res.code || "CANCEL_ERROR", res.message || "Ошибка отмены");
		req.ok({ cancelled: !!res.cancelled, job: res.job });
	} },
	"vpn_scan_status":      { method: "ANY",  auth: true,  fn: function(req) { req.fail(410, "ENDPOINT_REMOVED", "Функция удалена в API v2"); } },
	"vpn_scan_start":       { method: "ANY",  auth: true,  fn: function(req) { req.fail(410, "ENDPOINT_REMOVED", "Функция удалена в API v2"); } },
	"vpn_scan_cancel":      { method: "ANY",  auth: true,  fn: function(req) { req.fail(410, "ENDPOINT_REMOVED", "Функция удалена в API v2"); } },
	"group_icon_upload":    { method: "ANY",  auth: true,  fn: function(req) { req.fail(410, "ENDPOINT_REMOVED", "Функция удалена в API v2"); } },
	"group_icon_fetch":     { method: "ANY",  auth: true,  fn: function(req) { req.fail(410, "ENDPOINT_REMOVED", "Функция удалена в API v2"); } },
	"route_icon":           { method: "ANY",  auth: true,  fn: function(req) { req.fail(410, "ENDPOINT_REMOVED", "Функция удалена в API v2"); } }
};

export function handle_cgi() {
	let action = "", ip = "unknown";
	let fail = function(code, err_code, msg, details, extra_hdrs) {
		let eobj = { code: err_code || "ERROR", message: msg || "Ошибка" };
		if (details != null) eobj.details = details;
		write_response(code, { ok: false, error: eobj, meta: { ts: time() } }, extra_hdrs);
	};
	try {
		let method = uc(getenv("REQUEST_METHOD") || "GET");
		if (method != "GET" && method != "POST") fail(405, "METHOD_NOT_ALLOWED", "Method not allowed", null, ["Allow: GET, POST"]);
		ip = client_ip();
		let qs = parse_query(getenv("QUERY_STRING") || "", fail);
		action = qs.a || "";
		if (method == "POST") check_csrf(fail);

		let route = V2_ROUTES[action] || null;
		if (!route) fail(404, "UNKNOWN_ACTION", "Unknown action");
		if (route.method != "ANY" && route.method != method) fail(405, "METHOD_NOT_ALLOWED", route.method + " method required", null, ["Allow: " + route.method]);
		if (route.auth && !load_valid_session(get_sid_cookie())) fail(401, "UNAUTHORIZED", "Требуется авторизация");

		let body = (method == "POST") ? read_json_body(fail) : {};
		let req = {
			v2: true, action: action, method: method, qs: qs, body: body, ip: ip,
			make_sid_cookie: make_sid_cookie, fail: fail,
			send_raw: function(c, s, o, eh) { write_response(c, o, eh); },
			send_binary: function(c, ct, bytes, eh) { write_binary(c, ct, bytes, eh); },
			ok: function(data, code, extra_hdrs, rev) {
				let meta = { ts: time() }; if (rev) meta.rev = rev;
				write_response(code || 200, { ok: true, data: data, meta: meta }, extra_hdrs);
			}
		};
		if (route.fn) route.fn(req);
		else load_api(route.mod)[route.h](req);
	} catch (e) {
		util.syslog("routerctl-api", "err", sprintf("unhandled error (action=%s ip=%s): %s", action, ip, "" + (e?.message ?? e)));
		fail(500, "INTERNAL_ERROR", "Внутренняя ошибка сервера");
	}
};
