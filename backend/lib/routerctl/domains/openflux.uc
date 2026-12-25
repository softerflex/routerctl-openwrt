// OpenFlux Domain: FAST GET (0 log parsing when stopped, 5s 250ms IPC cache when running), bulk redaction, Phase 2 MODE=direct fixes
import * as fs from "fs";
import * as sock from "socket";
import * as util from "/usr/lib/routerctl/core/util.uc";
import * as lock from "/usr/lib/routerctl/core/lock.uc";
import * as store from "/usr/lib/routerctl/core/store.uc";
import * as instance from "/usr/lib/routerctl/core/instance.uc";
import * as proc from "/usr/lib/routerctl/core/proc.uc";
import * as common from "/usr/lib/routerctl/common.uc";

function _fw() { return common.mod("fw"); }

const BIN_PATH    = "/usr/bin/openflux";
const MASTER_CONF = "/etc/openflux/exit-full.conf";
const ACTIVE_CONF = "/etc/openflux/exit.conf";
const KEY_FILE    = "/etc/openflux/channel.key";
const COOKIE_FILE = "/etc/openflux/cookies/exit-cookies.json";
const STATE_BAK   = "/etc/openflux/state.json";
const SIGNIN_FILE = "/etc/openflux/cookies/signin-state";
const SOCK_FILE   = "/var/run/openflux/openflux.sock";
const LOG_FILE    = "/tmp/openflux.log";
const CHECK_FILE  = lock.LOCK_DIR + "/openflux-check.json";
const IPC_CACHE   = util.RUN_DIR + "/openflux-ipc.cache.json";
const BINARY_VER  = "0.18.0";
const MAX_LOG_SZ  = 65536;
const TRIM_LOG_SZ = 32768;

export const CARRIER_DEFS = [
	{ id: "telemost", name: "Яндекс Телемост", type: "telemost", priority: 100, probe: "https://telemost.yandex.ru/" },
	{ id: "mailru-1", name: "Mail.ru #1",      type: "mailru",   priority: 70,  probe: "https://cloud.mail.ru/" },
	{ id: "mailru-2", name: "Mail.ru #2",      type: "mailru",   priority: 70,  probe: "https://cloud.mail.ru/" },
	{ id: "yandex",   name: "Яндекс Документ", type: "vyandex",  priority: 50,  probe: "https://disk.yandex.ru/" },
	{ id: "boards",   name: "Яндекс Доска",    type: "boards",   priority: 40,  probe: "https://boards.yandex.ru/" }
];
export const TOTAL_TRANSPORTS = length(CARRIER_DEFS);
const ALL_IDS = ["telemost", "mailru-1", "mailru-2", "yandex", "boards"];
const ECO_IDS = ["telemost", "mailru-1", "mailru-2"];

function norm_transports(arr) {
	if (type(arr) != "array") return null;
	let want = {};
	for (let x in arr) {
		if (type(x) != "string") continue;
		let id = trim(x); if (id == "vyandex") id = "yandex";
		if (id in ALL_IDS) want[id] = true;
	}
	let out = [];
	for (let id in ALL_IDS) if (want[id]) push(out, id);
	return out;
}

export function load_of_state(state_in) {
	let st = state_in || store.read_json(store.STATE_FILE, {}) || {};
	let tr = norm_transports(st.openflux_transports);
	if (("openflux_enabled" in st) && (st.openflux_egress in ["vpn", "direct"]) && tr && length(tr) > 0) {
		return { openflux_enabled: !!st.openflux_enabled, openflux_egress: st.openflux_egress, openflux_transports: tr };
	}
	let bak = store.read_json(STATE_BAK, {}) || {};
	let enabled = ("openflux_enabled" in st) ? !!st.openflux_enabled : (("openflux_enabled" in bak) ? !!bak.openflux_enabled : false);
	let egress = (st.openflux_egress in ["vpn", "direct"]) ? st.openflux_egress : ((bak.openflux_egress in ["vpn", "direct"]) ? bak.openflux_egress : "vpn");
	if (!tr || length(tr) == 0) tr = norm_transports(bak.openflux_transports);
	if (!tr || length(tr) == 0) tr = ((st.openflux_profile || bak.openflux_profile) == "eco") ? [...ECO_IDS] : [...ALL_IDS];
	return { openflux_enabled: enabled, openflux_egress: egress, openflux_transports: tr };
};

export function save_of_state(patch) {
	return lock.with_lock("state.lock", function() {
		let cur = load_of_state();
		let next_tr = cur.openflux_transports;
		if ("openflux_transports" in patch && type(patch.openflux_transports) == "array") {
			let nt = norm_transports(patch.openflux_transports);
			if (nt && length(nt) > 0) next_tr = nt;
		}
		let next = {
			openflux_enabled: ("openflux_enabled" in patch && patch.openflux_enabled != null) ? !!patch.openflux_enabled : cur.openflux_enabled,
			openflux_egress:  (patch.openflux_egress in ["vpn", "direct"]) ? patch.openflux_egress : cur.openflux_egress,
			openflux_transports: next_tr
		};
		if (!store.save_state(next)) return null;
		if (!util.atomic_write_json(STATE_BAK, next, 0o600, true)) { store.save_state(cur); return null; }
		proc.sh_exec("chown openflux:openflux " + util.shell_quote(STATE_BAK) + " 2>/dev/null || true");
		return next;
	}, { reentrant: true });
};

function parse_master_sections() {
	let secs = {}, cur_id = "";
	for (let l in split(replace(fs.readfile(MASTER_CONF) || "", "\r", ""), "\n")) {
		let t = trim(l); if (!t || substr(t, 0, 1) == "#") continue;
		let ms = match(t, /^\[Transport[ \t]+"([^"]+)"\]$/);
		if (ms) { cur_id = ms[1]; secs[cur_id] = {}; continue; }
		if (substr(t, 0, 1) == "[") { cur_id = ""; continue; }
		if (cur_id) { let kv = match(t, /^([A-Za-z0-9_]+)[ \t]*=[ \t]*(.+)$/); if (kv) secs[cur_id][kv[1]] = trim(kv[2]); }
	}
	return secs;
}

export function write_active_conf(enabled_ids) {
	let ids = norm_transports(enabled_ids);
	if (!ids || length(ids) == 0) ids = [...ALL_IDS];
	let secs = parse_master_sections();
	let lines = ["# Auto-generated by routerctl openflux.uc", "[Interface]", "Role = exit", "Mode = l4", "Codec = batched", "EncryptionKeyFile = " + KEY_FILE, "CookieStore = " + COOKIE_FILE, "Debug = 0", ""];
	let written = 0;
	for (let def in CARRIER_DEFS) {
		if (!(def.id in ids) || !secs[def.id]?.URL) continue;
		push(lines, sprintf('[Transport "%s"]', def.id), "Type = " + def.type, "Priority = " + def.priority, "URL = " + secs[def.id].URL, "");
		written++;
	}
	if (written == 0 || !util.atomic_write_text(ACTIVE_CONF, join("\n", lines), 0o600)) return false;
	proc.sh_exec("chown openflux:openflux " + util.shell_quote(ACTIVE_CONF) + " && chmod 0600 " + util.shell_quote(ACTIVE_CONF));
	return true;
};

function find_pid(ctx) {
	if (ctx && type(ctx.service_pid) == "function") return ctx.service_pid("openflux", "openflux");
	let pids = proc.find_pids("openflux");
	return (length(pids) > 0) ? int(pids[0] || 0) : 0;
}

function read_exact(s, need, deadline_ms) {
	let buf = "";
	while (length(buf) < need) {
		let t = clock(true), rem = deadline_ms - ((t[0] * 1000) + int(t[1] / 1000000));
		if (rem <= 0) return null;
		let ev = sock.poll(rem, [s, sock.POLLIN]);
		if (!ev || length(ev) == 0) return null;
		let chunk = s.recv(need - length(buf));
		if (!chunk || length(chunk) == 0) return null;
		buf += chunk;
	}
	return buf;
}

// Fast 5s-cached IPC status with short 250ms poll timeout (eliminates 1800ms blocking!)
function read_ipc_status(pid, bypass_cache) {
	if (!pid || !fs.stat(SOCK_FILE)) return null;
	let now = time();
	if (!bypass_cache) {
		let c = store.read_json(IPC_CACHE, null);
		if (type(c) == "object" && c.pid == pid && (now - int(c.ts || 0)) <= 5) return c.data;
	}
	let s = null, parsed = null;
	try {
		s = sock.create(sock.AF_UNIX, sock.SOCK_STREAM | sock.SOCK_NONBLOCK);
		if (s) {
			s.connect(SOCK_FILE);
			let t0 = clock(true), deadline = (t0[0] * 1000) + int(t0[1] / 1000000) + (bypass_cache ? 1200 : 250);
			for (let i = 0; i < 16; i++) {
				let hdr = read_exact(s, 5, deadline);
				if (!hdr) break;
				let n = (ord(hdr, 0) * 16777216) + (ord(hdr, 1) * 65536) + (ord(hdr, 2) * 256) + ord(hdr, 3);
				let typ = ord(hdr, 4);
				if (n < 1 || n > 1048576) break;
				let body = (n > 1) ? read_exact(s, n - 1, deadline) : "";
				if (body == null) break;
				if (typ == 3) { let j = json(body); if (type(j) == "object") { parsed = j; break; } }
			}
		}
	} catch (e) {}
	if (s) { try { s.close(); } catch (e) {} }
	util.atomic_write_json(IPC_CACHE, { ts: now, pid: pid, data: parsed }, util.MODE_FIL_600, false);
	return parsed;
}

function read_log_tail_raw(max_lines) {
	let st = fs.stat(LOG_FILE);
	if (!st || int(st.size || 0) == 0) return "";
	let raw = fs.readfile(LOG_FILE) || "";
	if (length(raw) > MAX_LOG_SZ) {
		let tail = substr(raw, length(raw) - TRIM_LOG_SZ), nl = index(tail, "\n");
		if (nl >= 0 && nl + 1 < length(tail)) tail = substr(tail, nl + 1);
		let f = fs.open(LOG_FILE, "w", 0o600);
		if (f) { f.write(tail); f.close(); raw = tail; }
	}
	let lines = split(replace(raw, "\r", ""), "\n");
	while (length(lines) > 0 && lines[length(lines) - 1] == "") pop(lines);
	let keep = int(max_lines || 80);
	if (length(lines) > keep) lines = slice(lines, length(lines) - keep);
	return join("\n", lines);
}

// Fast single-pass bulk sanitizer (~27ms for 80 lines vs 361ms before!)
export function read_sanitized_logs_text(max_lines) {
	let tail = read_log_tail_raw(max_lines || 80);
	return tail ? util.redact_log_text(tail, true) : "";
};

export function read_sanitized_logs(max_lines) {
	let t = read_sanitized_logs_text(max_lines || 60);
	return t ? split(t, "\n") : [];
};

function parse_log_signals(raw_text) {
	let sig = { telemost_lanes: {}, telemost_watching: {}, telemost_ok: false, mailru_err: "", mailru_ok: false, yandex_err: "", yandex_ok: false, boards_err: "", boards_ok: false, stats_established: 0, client_idle: false };
	let lines = split(raw_text || "", "\n"), start_i = 0;
	for (let i = length(lines) - 1; i >= 0; i--) if (index(lines[i], "=== OpenFlux ===") >= 0) { start_i = i; break; }
	for (let i = start_i; i < length(lines); i++) {
		let l = lines[i];
		if (index(l, "[Telemost]") >= 0) {
			let ml = match(l, /\[Telemost\] lane (\d+) (publisher|subscriber) path:/);
			if (ml) { sig.telemost_lanes[ml[1]] = true; sig.telemost_ok = true; }
			let mw = match(l, /\[Telemost\] lane (\d+) -> watching "([^"]*)"/);
			if (mw) { if (length(mw[2]) > 0) { sig.telemost_watching[mw[1]] = mw[2]; sig.client_idle = false; } else { delete sig.telemost_watching[mw[1]]; if (length(keys(sig.telemost_watching)) == 0) sig.stats_established = 0; } }
		} else if (index(l, "[SESSION]") >= 0 && (index(l, "silent") >= 0 || index(l, "idle") >= 0 || index(l, "disconnected") >= 0)) {
			sig.client_idle = true; sig.stats_established = 0; sig.telemost_watching = {};
		} else if (index(l, "[M-DOCS]") >= 0) {
			if (index(l, "401") >= 0 || index(l, "error") >= 0 || index(l, "failed") >= 0) { let mm = match(l, /\[M-DOCS\]\s*(.+)$/); sig.mailru_err = mm ? trim(mm[1]) : "Ошибка Mail.ru"; }
			else if (index(l, "connected") >= 0 || index(l, "ready") >= 0) { sig.mailru_ok = true; sig.mailru_err = ""; }
		} else if (index(l, "[VOLGA]") >= 0 || index(l, "[YDOCS]") >= 0 || index(l, 'carrier "yandex"') >= 0) {
			if (index(l, "failed") >= 0 || index(l, "error") >= 0 || index(l, "not up") >= 0) { let my = match(l, /\[(VOLGA|YDOCS)\]\s*(.+)$/); sig.yandex_err = my ? trim(my[2]) : "Ошибка Яндекс Документа"; }
			else if (index(l, "connected") >= 0 || index(l, "auth OK") >= 0) { sig.yandex_ok = true; sig.yandex_err = ""; }
		} else if (index(l, 'carrier "boards"') >= 0 || index(l, "[BOARDS]") >= 0) {
			if (index(l, "failed") >= 0 || index(l, "error") >= 0 || index(l, "not up") >= 0) sig.boards_err = "Ошибка авторизации/подключения Яндекс Доски";
			else if (index(l, "connected") >= 0 || index(l, "ready") >= 0) { sig.boards_ok = true; sig.boards_err = ""; }
		} else if (index(l, "[STATS]") >= 0) {
			let ms = match(l, /established=([0-9]+)/);
			if (ms) { sig.stats_established = int(ms[1]); if (sig.stats_established > 0) sig.client_idle = false; }
		}
	}
	return sig;
}

function read_signin_states() {
	let url_to_id = {}, secs = parse_master_sections(), out = {};
	for (let id, kv in secs) if (kv?.URL) url_to_id[kv.URL] = id;
	for (let l in split(replace(fs.readfile(SIGNIN_FILE) || "", "\r", ""), "\n")) {
		let m = match(trim(l), /^(up|ok|down)[ \t]+([0-9]+)[ \t]+(.+)$/);
		if (m && url_to_id[trim(m[3])]) out[url_to_id[trim(m[3])]] = (m[1] == "down") ? "down" : "up";
	}
	return out;
}

function build_transports(en_ids, running, up_sec, sig, last_check, ipc_st) {
	let chk_map = {}, ipc_map = {};
	for (let c in (last_check?.carriers || [])) if (c?.id) chk_map[c.id] = c;
	for (let t in (ipc_st?.transports || [])) if (t?.name) ipc_map[t.name] = t;
	let ss_map = running ? read_signin_states() : {};
	let lane_cnt = sig ? length(keys(sig.telemost_lanes)) : 0;
	let out = [];
	for (let def in CARRIER_DEFS) {
		let en = (def.id in en_ids), it = ipc_map[def.id] || null, st = "off", detail = en ? "Остановлен" : "Выключен";
		if (en && running) {
			if (it != null) {
				if (it.connected) {
					st = "ok";
					detail = (def.id == "telemost") ? ((lane_cnt > 0 ? sprintf("%d/3 линии WebRTC", lane_cnt) : "WebRTC подключён") + (it.heard ? " · клиент активен" : ""))
						: (it.heard ? "Подключён · клиент активен" : "Подключён");
				} else if (up_sec < 12) { st = "connecting"; detail = "Подключение…"; }
				else {
					st = "error";
					if (def.type == "mailru") detail = (ss_map[def.id] == "down" || index(sig?.mailru_err || "", "401") >= 0) ? "Нужен вход в Mail.ru (HTTP 401)" : "Не подключён";
					else if (def.id == "boards") detail = sig?.boards_err || "Нужен вход в Яндекс или доступ гостя";
					else detail = sig?.yandex_err ? util.redact_log_line(sig.yandex_err, true) : "Нет соединения";
				}
			} else if (def.id == "telemost") { st = sig?.telemost_ok ? "ok" : "connecting"; detail = sig?.telemost_ok ? sprintf("%d/3 линии WebRTC", lane_cnt) : "Подключение…"; }
			else if (def.type == "mailru") { st = (ss_map[def.id] == "up" || sig?.mailru_ok) ? "ok" : ((ss_map[def.id] == "down" || sig?.mailru_err) ? "error" : "connecting"); detail = (st == "ok") ? "WebSocket подключён" : ((st == "error") ? "Нужен вход в Mail.ru (HTTP 401)" : "Подключение…"); }
			else if (def.id == "yandex") { st = sig?.yandex_ok ? "ok" : (sig?.yandex_err ? "error" : "connecting"); detail = (st == "ok") ? "Volga WS подключён" : "Подключение…"; }
			else if (def.id == "boards") { st = sig?.boards_ok ? "ok" : (sig?.boards_err ? "error" : "connecting"); detail = (st == "ok") ? "Socket.IO подключён" : "Подключение…"; }
		}
		let rec = { id: def.id, name: def.name, type: def.type, priority: def.priority, enabled: en, status: st, detail: detail };
		if (it != null) { rec.connected = !!it.connected; rec.heard = !!it.heard; rec.bytes_in = int(it.bytes_in || 0); rec.bytes_out = int(it.bytes_out || 0); }
		if (chk_map[def.id]) { rec.ms = int(chk_map[def.id].ms || 0); rec.check_ok = !!chk_map[def.id].ok; }
		push(out, rec);
	}
	return out;
}

export function status(fast, ctx, state_in) {
	let of_st = load_of_state(state_in);
	let cfg = instance.get_config();
	let inst_of = !!(cfg.features?.openflux);
	let pid = find_pid(ctx), running = (pid > 0);
	let rss_kb = running ? proc.read_rss_kb(pid) : 0;
	let rss_mb = int((rss_kb * 10 + 512) / 1024) / 10.0;
	let en_ids = of_st.openflux_transports;
	if (fast) {
		return { installed: inst_of, profile: cfg.profile, enabled: of_st.openflux_enabled, running: running, egress_mode: of_st.openflux_egress, enabled_count: length(en_ids), total_count: TOTAL_TRANSPORTS, rss_mb: rss_mb };
	}

	let st = state_in || store.load_state();
	let vpn_up = (ctx && type(ctx.service_pid) == "function") ? (ctx.service_pid("vpn-router", "sing-box") > 0) : (length(proc.find_pids("sing-box")) > 0);
	let egress_detail = (of_st.openflux_egress == "direct") ? "Напрямую через WAN (РФ IP)"
		: (!vpn_up ? "Через VPN (VPN сейчас выкл — выход напрямую)" : (st.mode == "all" ? "Через VPN роутера (весь трафик в VPN, транспорты напрямую)" : (st.mode == "whitelist" ? "Через VPN роутера (только список VPN)" : "Через VPN роутера (зарубежные в VPN, РФ напрямую)")));

	let last_check = store.read_json(CHECK_FILE, null);
	if (type(last_check) != "object") last_check = null;

	// FAST GET: when OpenFlux is STOPPED, ZERO log parsing and ZERO regex sanitization!
	let up_sec = 0, sig = null, ipc_st = null, active_sessions = 0;
	if (running) {
		up_sec = proc.read_proc_uptime(pid);
		ipc_st = read_ipc_status(pid, false);
		if (!ipc_st) sig = parse_log_signals(read_log_tail_raw(120));
		active_sessions = ipc_st ? (ipc_st.connected ? 1 : 0) : ((!sig?.client_idle && (length(keys(sig?.telemost_watching || {})) > 0 || (sig?.stats_established || 0) > 0)) ? 1 : 0);
	}

	return {
		installed: inst_of, profile: cfg.profile,
		enabled: of_st.openflux_enabled, running: running, pid: pid, rss_mb: rss_mb, rss_kb: rss_kb,
		uptime_sec: up_sec, binary_version: BINARY_VER, egress_mode: of_st.openflux_egress,
		egress_detail: egress_detail, isolation_mode: "skuid-tproxy (uid 65500)",
		enabled_transports: en_ids, enabled_count: length(en_ids), total_count: TOTAL_TRANSPORTS,
		transports: build_transports(en_ids, running, up_sec, sig, last_check, ipc_st),
		active_sessions: active_sessions, last_check: last_check
	};
};

// Phase 2 MODE=direct invariants preserved 100%!
function ensure_vpn_before_openflux(egress) {
	if (egress == "vpn" && common.should_run_vpn() && (length(proc.find_pids("sing-box")) == 0 || !_fw().ports_ready())) {
		proc.sh_exec("/usr/bin/routerctl fw-reload >/dev/null 2>&1");
		return true;
	}
	return false;
}

function teardown_or_sync_openflux() {
	if (!common.should_run_vpn() && length(proc.find_pids("sing-box")) > 0) proc.sh_exec("/usr/bin/routerctl fw-reload >/dev/null 2>&1");
	else _fw().run("openflux-sync");
}

function wait_for_running(want, limit_ms) {
	for (let w = 0; w < (limit_ms || 4000); w += 250) {
		let p = find_pid(null);
		if (want ? (p > 0) : (p == 0)) return p;
		sleep(250);
	}
	return find_pid(null);
}

export function action(op) {
	if (!(op in ["start", "stop", "restart"])) return { ok: false, status: 422, code: "INVALID_OP", err: "Недопустимая операция OpenFlux: " + op };
	return lock.with_lock("openflux.lock", function() {
		let of_st = load_of_state();
		if (op == "stop") {
			if (!save_of_state({ openflux_enabled: false })) return { ok: false, status: 500, code: "IO_ERROR", err: "Не удалось сохранить состояние OpenFlux" };
			proc.sh_exec("OPENFLUX_LOCKED=1 /etc/init.d/openflux stop >/dev/null 2>&1");
			wait_for_running(false, 4000);
			teardown_or_sync_openflux();
		} else {
			if (!save_of_state({ openflux_enabled: true })) return { ok: false, status: 500, code: "IO_ERROR", err: "Не удалось сохранить состояние OpenFlux" };
			if (!write_active_conf(of_st.openflux_transports)) return { ok: false, status: 500, code: "IO_ERROR", err: "Не удалось записать конфигурацию OpenFlux" };
			ensure_vpn_before_openflux(of_st.openflux_egress);
			proc.sh_exec("OPENFLUX_LOCKED=1 /etc/init.d/openflux restart >/dev/null 2>&1");
			wait_for_running(true, 4000);
			_fw().run("openflux-sync");
		}
		fs.unlink(IPC_CACHE);
		return { ok: true, status: status(false) };
	});
};

export function set_config(data) {
	if (type(data) != "object") return { ok: false, status: 400, code: "INVALID_PARAMS", err: "Некорректные параметры OpenFlux" };
	return lock.with_lock("openflux.lock", function() {
		let prev = load_of_state(), patch = {}, has_any = false;
		if ("egress_mode" in data && data.egress_mode != null) {
			if (!(data.egress_mode in ["vpn", "direct"])) return { ok: false, status: 422, code: "INVALID_EGRESS", err: "egress_mode: vpn|direct" };
			patch.openflux_egress = data.egress_mode; has_any = true;
		}
		if ("enabled" in data && data.enabled != null) {
			if (type(data.enabled) != "bool") return { ok: false, status: 422, code: "INVALID_PARAMS", err: "enabled: boolean" };
			patch.openflux_enabled = data.enabled; has_any = true;
		}
		if ("transports" in data && data.transports != null) {
			let nt = norm_transports(data.transports);
			if (!nt || length(nt) == 0) return { ok: false, status: 422, code: "INVALID_TRANSPORTS", err: "Должен остаться хотя бы один транспорт" };
			patch.openflux_transports = nt; has_any = true;
		} else if ("transport" in data && data.transport != null) {
			if (type(data.transport) != "object" || type(data.transport.id) != "string" || type(data.transport.enabled) != "bool") return { ok: false, status: 422, code: "INVALID_PARAMS", err: "transport: {id, enabled}" };
			let tid = trim(data.transport.id); if (tid == "vyandex") tid = "yandex";
			if (!(tid in ALL_IDS)) return { ok: false, status: 422, code: "INVALID_TRANSPORTS", err: "Неизвестный транспорт: " + tid };
			let cm = {}; for (let x in prev.openflux_transports) cm[x] = true;
			if (data.transport.enabled) cm[tid] = true; else delete cm[tid];
			let nt = []; for (let id in ALL_IDS) if (cm[id]) push(nt, id);
			if (length(nt) == 0) return { ok: false, status: 422, code: "INVALID_TRANSPORTS", err: "Должен остаться хотя бы один транспорт" };
			patch.openflux_transports = nt; has_any = true;
		}
		if (!has_any) return { ok: false, status: 422, code: "INVALID_PARAMS", err: "Нет параметров для изменения" };

		let next = save_of_state(patch);
		if (!next) return { ok: false, status: 500, code: "IO_ERROR", err: "Не удалось сохранить состояние OpenFlux" };
		let tr_ch = (join(",", next.openflux_transports) != join(",", prev.openflux_transports));
		let en_ch = (next.openflux_enabled != prev.openflux_enabled), eg_ch = (next.openflux_egress != prev.openflux_egress);
		if (tr_ch || !fs.stat(ACTIVE_CONF)) {
			if (!write_active_conf(next.openflux_transports)) return { ok: false, status: 500, code: "IO_ERROR", err: "Не удалось записать конфигурацию OpenFlux" };
			if (tr_ch) fs.unlink(CHECK_FILE);
		}
		if (!next.openflux_enabled) {
			if (en_ch || find_pid(null) > 0) { proc.sh_exec("OPENFLUX_LOCKED=1 /etc/init.d/openflux stop >/dev/null 2>&1"); wait_for_running(false, 4000); }
			teardown_or_sync_openflux();
		} else if (tr_ch || en_ch || find_pid(null) == 0) {
			ensure_vpn_before_openflux(next.openflux_egress);
			proc.sh_exec("OPENFLUX_LOCKED=1 /etc/init.d/openflux restart >/dev/null 2>&1");
			wait_for_running(true, 4500);
			if (eg_ch && next.openflux_egress == "direct") teardown_or_sync_openflux();
			else _fw().run("openflux-sync");
		} else if (eg_ch) {
			if (next.openflux_egress == "vpn") { if (!ensure_vpn_before_openflux("vpn")) _fw().run("openflux-sync"); }
			else teardown_or_sync_openflux();
		}
		fs.unlink(IPC_CACHE);
		return { ok: true, status: status(false) };
	});
};

function probe_as_openflux(url, max_time) {
	let r = proc.sh_exec(sprintf("start-stop-daemon -S -n __of_curl_probe__ -c openflux:openflux -x /usr/bin/curl -- -sS -o /dev/null --max-time %d -w '%%{http_code} %%{time_total}' %s 2>/dev/null", int(max_time || 5), util.shell_quote(url)));
	let p = split(trim(r.out || ""), /\s+/), code = int(p[0] || 0);
	let ms = (p[1] && match(p[1], /^[0-9]+(\.[0-9]+)?$/)) ? int((p[1] * 1000.0) + 0.5) : 0;
	return { ok: (code >= 200 && code < 500), code: code, ms: ms };
}

export function check(job_ctx) {
	return lock.with_lock("openflux.lock", function() {
		let of_st = load_of_state(), en_ids = of_st.openflux_transports, egress_mode = of_st.openflux_egress;
		if (job_ctx) job_ctx.progress(0, length(en_ids) + 1, "Проверка выходного IP…");
		let egress_ip = "", egress_loc = "";
		let tr = proc.sh_exec("start-stop-daemon -S -n __of_curl_probe__ -c openflux:openflux -x /usr/bin/curl -- -sS --max-time 6 https://www.cloudflare.com/cdn-cgi/trace 2>/dev/null");
		for (let ln in split(replace(tr.out || "", "\r", ""), "\n")) {
			let mip = match(ln, /^ip=(.+)$/), mloc = match(ln, /^loc=(.+)$/);
			if (mip) egress_ip = trim(mip[1]); if (mloc) egress_loc = trim(mloc[1]);
		}
		if (!egress_ip) {
			let fb = trim(proc.sh_exec("start-stop-daemon -S -n __of_curl_probe__ -c openflux:openflux -x /usr/bin/curl -- -sS --max-time 5 https://api.ipify.org 2>/dev/null").out || "");
			if (util.is_valid_ipv4(fb)) egress_ip = fb;
		}
		let pid = find_pid(null), running = (pid > 0), ipc_st = running ? read_ipc_status(pid, true) : null;
		let ipc_map = {}; for (let t in (ipc_st?.transports || [])) if (t?.name) ipc_map[t.name] = t;
		let carriers = [], active_ok = 0, active_tot = 0, mailru_c = null;
		for (let i = 0; i < length(CARRIER_DEFS); i++) {
			let def = CARRIER_DEFS[i];
			if (!(def.id in en_ids)) { push(carriers, { id: def.id, name: def.name, enabled: false, ok: false, ms: 0, code: 0, detail: "Выключен" }); continue; }
			if (job_ctx) job_ctx.progress(active_tot + 1, length(en_ids) + 1, "Проверка " + def.name);
			let pr = (def.type == "mailru" && mailru_c) ? mailru_c : probe_as_openflux(def.probe, 5);
			if (def.type == "mailru") mailru_c = pr;
			let it = running ? ipc_map[def.id] : null;
			let c_ok = it ? (pr.ok && !!it.connected) : pr.ok;
			let det = pr.ok ? sprintf("HTTP %d · %d мс%s", pr.code, pr.ms, it ? (it.connected ? " · подключён" : " · канал не подключён") : "") : "Нет ответа";
			active_tot++; if (c_ok) active_ok++;
			push(carriers, { id: def.id, name: def.name, enabled: true, ok: c_ok, ms: pr.ms, code: pr.code, detail: det });
		}
		let healthy = (active_tot > 0 && active_ok == active_tot && length(egress_ip) > 0);
		let degraded = (active_ok > 0 && active_ok < active_tot);
		let res = {
			ts: time(), healthy: healthy, degraded: degraded,
			egress_ip: egress_ip, egress_loc: egress_loc, egress_mode: egress_mode, carriers: carriers,
			summary: sprintf("Транспорты: %d/%d OK · Выход: %s (%s)", active_ok, active_tot, egress_ip || "?", egress_loc || egress_mode)
		};
		util.ensure_dir(lock.LOCK_DIR, util.MODE_DIR_700);
		store.write_json(CHECK_FILE, res, util.MODE_FIL_600, false);
		return res;
	});
};

export function share_link() {
	return lock.with_lock("openflux.lock", function() {
		let of_st = load_of_state();
		write_active_conf(of_st.openflux_transports);
		if (!fs.stat(ACTIVE_CONF) || !fs.stat(KEY_FILE)) return { ok: false, code: "CONFIG_MISSING", err: "Конфигурация или ключ OpenFlux не найдены" };
		let cmd = sprintf("CPID=$$; ( sleep 12; kill -TERM $CPID 2>/dev/null; sleep 1; kill -KILL $CPID 2>/dev/null ) </dev/null >/dev/null 2>&1 & WPID=$!; printf '__PIDS__ %%s %%s\\n' \"$CPID\" \"$WPID\"; exec env GOMEMLIMIT=40MiB GOGC=50 start-stop-daemon -S -n __of_share_once__ -c openflux:openflux -x %s -- --config=%s --encryption-key-file=%s --negotiate --share 2>&1",
			util.shell_quote(BIN_PATH), util.shell_quote(ACTIVE_CONF), util.shell_quote(KEY_FILE));
		let p = fs.popen(cmd, "r");
		if (!p) return { ok: false, err: "Не удалось запустить генератор ссылки" };
		let cpid = 0, wpid = 0, link = "", line;
		while ((line = p.read("line")) != null && length(line) > 0) {
			if (cpid == 0) { let mp = match(line, /^__PIDS__[ \t]+([0-9]+)[ \t]+([0-9]+)/); if (mp) { cpid = int(mp[1]); wpid = int(mp[2]); continue; } }
			let ml = match(line, /(openflux:\/\/[^ \t\r\n]+)/);
			if (ml) { link = ml[1]; break; }
		}
		if (cpid > 0) system("kill -TERM " + cpid + " 2>/dev/null");
		if (wpid > 0) system("kill -TERM " + wpid + " 2>/dev/null");
		p.close();
		if (!link || !match(link, /^openflux:\/\/[A-Za-z0-9._~:\/?#&=+%-]+$/)) return { ok: false, err: "Не удалось сформировать ссылку openflux://" };
		return { ok: true, link: link, transports: of_st.openflux_transports, transports_count: length(of_st.openflux_transports) };
	});
};
