// Auth & Session Manager (Phase 1 hardened: __Host-rctl_sid, session.lock, abs_expires, stdin KDF, capped dirs)
import * as fs from "fs";
import * as util from "/usr/lib/routerctl/core/util.uc";
import * as lock from "/usr/lib/routerctl/core/lock.uc";

const AUTH_FILE      = "/etc/routerctl/auth.json";
export const SESS_DIR = util.RUN_DIR + "/sessions";
const FAIL_DIR       = util.RUN_DIR + "/fail";
const KDF_TMP_DIR    = util.RUN_DIR + "/tmp";
const KDF_NAME       = "sha512-crypt";
const KDF_ROUNDS     = 50000;
const KDF_MIN_ROUNDS = 10000;
const CRYPT_B64      = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
export const SESS_TTL     = 604800;   // 7d sliding idle TTL
export const SESS_ABS_TTL = 2592000;  // 30d absolute max lifetime
const FAIL_WINDOW    = 900;
const FAIL_MAX       = 5;
const MAX_FAIL_FILES = 2000;
const MAX_SESSIONS   = 16;

function read_json_file(path) {
	let raw = fs.readfile(path);
	if (!raw) return null;
	try { return json(raw); } catch (e) { return null; }
}

function has_bad_pw_chars(s) {
	return (index(s, "\r") >= 0 || index(s, "\n") >= 0 || index(s, "\x00") >= 0);
}

function random_crypt_salt(num_chars) {
	let f = fs.open("/dev/urandom", "r");
	if (!f) return null;
	let buf = f.read(num_chars);
	f.close();
	if (!buf || length(buf) < num_chars) return null;
	let out = [];
	for (let i = 0; i < num_chars; i++) push(out, substr(CRYPT_B64, ord(buf, i) & 63, 1));
	return join("", out);
}

function sweep_orphan_kdf_files() {
	let now = time(), entries = fs.lsdir(KDF_TMP_DIR);
	if (type(entries) != "array") return;
	for (let name in entries) {
		if (!match(name, /^rctl_kdf_.*\.(pw|out)$/)) continue;
		let p = KDF_TMP_DIR + "/" + name, st = fs.stat(p);
		if (st && (now - int(st.mtime || 0) > 60)) fs.unlink(p);
	}
}

function sha512_crypt(password, salt, rounds) {
	if (type(password) != "string" || length(password) == 0 || length(password) > 512 || has_bad_pw_chars(password)) return null;
	if (type(salt) != "string" || !match(salt, /^[.\/0-9A-Za-z]{8,16}$/)) return null;
	rounds = int(rounds || 0);
	if (rounds < KDF_MIN_ROUNDS || rounds > 1000000) return null;
	if (!util.ensure_dir(KDF_TMP_DIR, util.MODE_DIR_700)) return null;
	sweep_orphan_kdf_files();
	let rnd = util.random_hex(8);
	if (!rnd) return null;
	let out_tmp = KDF_TMP_DIR + "/rctl_kdf_" + rnd + ".out";
	let f0 = fs.open(out_tmp, "w", util.MODE_FIL_600);
	if (!f0) return null;
	f0.close(); fs.chmod(out_tmp, util.MODE_FIL_600);

	let raw = "", rc = -1;
	try {
		let cmd = sprintf("openssl passwd -6 -quiet -salt %s -stdin > %s 2>/dev/null",
			util.shell_quote(sprintf("rounds=%d$%s", rounds, salt)), util.shell_quote(out_tmp));
		let p = fs.popen(cmd, "w");
		if (p) { p.write(password + "\n"); rc = p.close(); }
		if (rc == 0) raw = trim(fs.readfile(out_tmp) || "");
	} catch (e) { raw = ""; rc = -1; }
	fs.unlink(out_tmp);
	return (rc == 0 && match(raw, /^\$6\$rounds=[0-9]+\$[.\/0-9A-Za-z]{8,16}\$[.\/0-9A-Za-z]{86}$/)) ? raw : null;
}

function safe_ip_key(ip) {
	let k = replace(ip || "unknown", /[^0-9a-fA-F._-]/g, "_");
	if (length(k) == 0 || k == "." || k == "..") k = "unknown";
	return (length(k) > 64) ? substr(k, 0, 64) : k;
}
function fail_path(ip) { return FAIL_DIR + "/" + safe_ip_key(ip) + ".json"; }

function prune_fails_unlocked(now) {
	let entries = fs.lsdir(FAIL_DIR);
	if (type(entries) != "array") return;
	let unlocked = [], total = 0;
	for (let name in entries) {
		let p = FAIL_DIR + "/" + name, st = fs.stat(p);
		if (!st) continue;
		if (match(name, /\.tmp\./)) { if (now - int(st.mtime || 0) > 60) fs.unlink(p); continue; }
		let rec = match(name, /\.json$/) ? read_json_file(p) : null;
		let locked = (rec && type(rec) == "object" && int(rec.locked_until || 0) > now);
		if (now - int(st.mtime || 0) > FAIL_WINDOW && !locked) { fs.unlink(p); continue; }
		total++;
		if (!locked) push(unlocked, { path: p, mtime: int(st.mtime || 0) });
	}
	if (total > MAX_FAIL_FILES && length(unlocked) > 0) {
		unlocked = sort(unlocked, function(a, b) { return a.mtime - b.mtime; });
		for (let i = 0, ex = total - MAX_FAIL_FILES; i < length(unlocked) && ex > 0; i++, ex--) fs.unlink(unlocked[i].path);
	}
}

function check_bf_unlocked(ip, now) {
	util.ensure_dir(FAIL_DIR, util.MODE_DIR_700);
	prune_fails_unlocked(now);
	let rec = read_json_file(fail_path(ip));
	if (!rec || type(rec) != "object") return { locked: false, fails: [], locked_until: 0 };
	let lu = int(rec.locked_until || 0);
	if (lu > now) return { locked: true, retry_after: lu - now, fails: rec.fails || [], locked_until: lu };
	let recent = [];
	for (let ts in (type(rec.fails) == "array" ? rec.fails : [])) if (int(ts) >= now - FAIL_WINDOW) push(recent, int(ts));
	return { locked: false, fails: recent, locked_until: 0 };
}

function check_bf(ip) { return lock.with_lock("bruteforce.lock", function() { return check_bf_unlocked(ip, time()); }); }

function record_fail(ip) {
	return lock.with_lock("bruteforce.lock", function() {
		let now = time(), bf = check_bf_unlocked(ip, now);
		if (bf.locked) return { locked: true, retry_after: bf.retry_after, attempts_left: 0 };
		let fails = bf.fails; push(fails, now);
		let lu = (length(fails) >= FAIL_MAX) ? (now + FAIL_WINDOW) : 0;
		util.atomic_write_json(fail_path(ip), { fails: fails, locked_until: lu, updated: now }, util.MODE_FIL_600, false);
		return { locked: lu > now, retry_after: (lu > now) ? (lu - now) : 0, attempts_left: (lu > now) ? 0 : (FAIL_MAX - length(fails)) };
	});
}

function clear_fail(ip) {
	lock.with_lock("bruteforce.lock", function() {
		util.ensure_dir(FAIL_DIR, util.MODE_DIR_700);
		fs.unlink(fail_path(ip));
		prune_fails_unlocked(time());
	});
}

function prune_sessions_locked(now, reserve) {
	util.ensure_dir(SESS_DIR, util.MODE_DIR_700);
	let entries = fs.lsdir(SESS_DIR);
	if (type(entries) != "array") return;
	let active = [];
	for (let name in entries) {
		let p = SESS_DIR + "/" + name;
		if (!match(name, /^[0-9a-f]{64}\.json$/)) {
			if (match(name, /\.tmp\./)) { let st = fs.stat(p); if (st && (now - int(st.mtime || 0) > 300)) fs.unlink(p); }
			continue;
		}
		let s = read_json_file(p);
		if (!s || type(s) != "object") { fs.unlink(p); continue; }
		let abs_exp = int(s.abs_expires || (int(s.created || 0) + SESS_ABS_TTL));
		if (int(s.expires || 0) <= now || abs_exp <= now) { fs.unlink(p); continue; }
		push(active, { path: p, last_seen: int(s.last_seen || s.created || 0) });
	}
	let lim = MAX_SESSIONS - int(reserve || 0);
	if (lim < 0) lim = 0;
	if (length(active) > lim) {
		active = sort(active, function(a, b) { return a.last_seen - b.last_seen; });
		for (let i = 0; i < length(active) - lim; i++) fs.unlink(active[i].path);
	}
}

// Note: read-only/sliding session validation lives canonically in api/http.uc (load_valid_session)
export function create_session(ip) {
	return lock.with_lock("session.lock", function() {
		let now = time();
		prune_sessions_locked(now, 1);
		let sid = util.random_hex(32);
		if (!sid) return null;
		let sess = { sid: sid, created: now, last_seen: now, expires: now + SESS_TTL, abs_expires: now + SESS_ABS_TTL, ip: ip };
		return util.atomic_write_json(SESS_DIR + "/" + sid + ".json", sess, util.MODE_FIL_600, false) ? sess : null;
	});
};

export function delete_sessions(sids) {
	lock.with_lock("session.lock", function() {
		for (let sid in (sids || [])) if (sid && match(sid, /^[0-9a-f]{64}$/)) fs.unlink(SESS_DIR + "/" + sid + ".json");
	});
};

export function revoke_all_sessions(keep_sid) {
	lock.with_lock("session.lock", function() {
		util.ensure_dir(SESS_DIR, util.MODE_DIR_700);
		for (let name in (fs.lsdir(SESS_DIR) || [])) {
			if (!match(name, /\.json$/) || (keep_sid && name == (keep_sid + ".json"))) continue;
			fs.unlink(SESS_DIR + "/" + name);
		}
	});
};

export function verify_password(pw) {
	if (type(pw) != "string" || length(pw) == 0 || length(pw) > 512 || has_bad_pw_chars(pw)) return false;
	let auth = read_json_file(AUTH_FILE);
	if (!auth || type(auth) != "object" || type(auth.salt) != "string" || type(auth.hash) != "string") return false;
	if (auth.kdf != KDF_NAME || int(auth.rounds || 0) < KDF_MIN_ROUNDS) return false;
	let comp = sha512_crypt(pw, auth.salt, int(auth.rounds));
	return comp ? util.const_eq(comp, auth.hash) : false;
};

export function check_password_ratelimited(ip, pw) {
	let bf = check_bf(ip);
	if (bf.locked) return { ok: false, status: 429, code: "RATE_LIMITED", retry_after: bf.retry_after, err: sprintf("Слишком много неудачных попыток. Подождите %d мин.", int((bf.retry_after + 59) / 60)) };
	if (!verify_password(pw)) {
		let fr = record_fail(ip);
		util.syslog("routerctl-api", "warning", sprintf("privileged password check failed from %s (left=%d)", ip || "unknown", fr.attempts_left));
		if (fr.locked) return { ok: false, status: 429, code: "RATE_LIMITED", retry_after: fr.retry_after, err: "Слишком много неудачных попыток. Повторите через 15 мин." };
		return { ok: false, status: 403, code: "INVALID_PASSWORD", attempts_left: fr.attempts_left, err: "Неверный текущий пароль панели" };
	}
	clear_fail(ip);
	return { ok: true };
};

function save_auth_password(pw) {
	let salt = random_crypt_salt(16); if (!salt) return false;
	let hash = sha512_crypt(pw, salt, KDF_ROUNDS); if (!hash) return false;
	return lock.with_lock("auth.lock", function() {
		return util.atomic_write_json(AUTH_FILE, { kdf: KDF_NAME, rounds: KDF_ROUNDS, salt: salt, hash: hash }, util.MODE_FIL_600, false);
	});
}

export function handle_login(ip, body, req) {
	let bf = check_bf(ip);
	if (bf.locked) {
		let mins = int((bf.retry_after + 59) / 60);
		util.syslog("routerctl-api", "warning", sprintf("login blocked (rate limit) from %s", ip));
		req.fail(429, "RATE_LIMITED", sprintf("Слишком много попыток входа. Подождите %d мин.", mins), { retry_after: bf.retry_after }, [sprintf("Retry-After: %d", bf.retry_after)]);
	}
	let pw = (type(body.password) == "string") ? body.password : "";
	if (!verify_password(pw)) {
		let fr = record_fail(ip);
		util.syslog("routerctl-api", "warning", sprintf("login failed from %s (left=%d)", ip, fr.attempts_left));
		if (fr.locked) req.fail(429, "RATE_LIMITED", "Слишком много попыток входа. Вход заблокирован на 15 мин.", { retry_after: fr.retry_after }, [sprintf("Retry-After: %d", fr.retry_after)]);
		req.fail(401, "INVALID_CREDENTIALS", sprintf("Неверный пароль (осталось попыток: %d)", fr.attempts_left), { attempts_left: fr.attempts_left, authenticated: false });
	}
	clear_fail(ip);
	let sess = create_session(ip);
	if (!sess) req.fail(500, "IO_ERROR", "Внутренняя ошибка сервера");
	util.syslog("routerctl-api", "info", sprintf("login ok from %s", ip));
	req.ok({ authenticated: true }, 200, [req.make_sid_cookie(sess.sid, SESS_TTL)]);
};

export function handle_change_password(ip, body, req) {
	let bf = check_bf(ip);
	if (bf.locked) {
		let mins = int((bf.retry_after + 59) / 60);
		req.fail(429, "RATE_LIMITED", sprintf("Слишком много неудачных попыток. Подождите %d мин.", mins), { retry_after: bf.retry_after }, [sprintf("Retry-After: %d", bf.retry_after)]);
	}
	let cur_pw = (type(body.current_password) == "string") ? body.current_password : "";
	let new_pw = (type(body.new_password) == "string") ? body.new_password : "";
	if (!verify_password(cur_pw)) {
		let fr = record_fail(ip);
		util.syslog("routerctl-api", "warning", sprintf("change_password rejected from %s (left=%d)", ip, fr.attempts_left));
		if (fr.locked) req.fail(429, "RATE_LIMITED", "Слишком много неудачных попыток. Повторите через 15 мин.", { retry_after: fr.retry_after }, [sprintf("Retry-After: %d", fr.retry_after)]);
		req.fail(403, "INVALID_PASSWORD", "Неверный текущий пароль", { attempts_left: fr.attempts_left });
	}
	if (length(new_pw) < 8 || length(new_pw) > 256 || has_bad_pw_chars(new_pw)) {
		req.fail(422, "WEAK_PASSWORD", "Новый пароль должен быть от 8 до 256 символов (без переносов строк)");
	}
	if ("confirm_password" in body && (type(body.confirm_password) != "string" || !util.const_eq(body.confirm_password, new_pw))) {
		req.fail(422, "PASSWORD_MISMATCH", "Пароли не совпадают");
	}
	if (!save_auth_password(new_pw)) req.fail(500, "IO_ERROR", "Внутренняя ошибка сервера");
	clear_fail(ip);
	let ns = create_session(ip);
	if (!ns) { revoke_all_sessions(null); req.fail(500, "IO_ERROR", "Внутренняя ошибка сервера"); }
	revoke_all_sessions(ns.sid);
	util.syslog("routerctl-api", "info", sprintf("password changed from %s (sessions rotated)", ip));
	req.ok({ changed: true }, 200, [req.make_sid_cookie(ns.sid, SESS_TTL)]);
};
