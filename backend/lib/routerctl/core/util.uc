// Core utility primitives: atomic writes, CSPRNG, constant-time compare, syslog, redaction, validators
import * as fs from "fs";

export const MODE_DIR_700 = 0o700;
export const MODE_FIL_600 = 0o600;
export const LOCK_DIR     = "/var/lock/routerctl";
export const RUN_DIR      = "/var/run/routerctl";

let _log_mod = null;
const TRIM_CHARS = " \t\r\n\"'`<>()[]";

export function ensure_dir(path, mode) {
	if (type(path) != "string" || length(path) == 0) return null;
	let m = (mode != null) ? mode : MODE_DIR_700;
	let st = fs.stat(path);
	if (st) {
		if (st.type != "directory") return null;
		fs.chmod(path, m);
		return path;
	}
	let slash = rindex(path, "/");
	if (slash > 0) {
		let parent = substr(path, 0, slash);
		if (!fs.stat(parent)) {
			let pm = (substr(parent, 0, length(RUN_DIR)) == RUN_DIR || substr(parent, 0, length(LOCK_DIR)) == LOCK_DIR)
				? MODE_DIR_700 : 0o755;
			if (!ensure_dir(parent, pm)) return null;
		}
	}
	if (!fs.mkdir(path, m)) {
		st = fs.stat(path);
		if (!st || st.type != "directory") return null;
	}
	fs.chmod(path, m);
	return path;
};

export function random_hex(nbytes) {
	let n = int(nbytes || 16);
	if (n <= 0 || n > 1024) return null;
	let f = fs.open("/dev/urandom", "r");
	if (!f) return null;
	let raw = f.read(n);
	f.close();
	if (type(raw) != "string" || length(raw) != n) return null;
	let out = [];
	for (let i = 0; i < n; i++) push(out, sprintf("%02x", ord(raw, i)));
	return join("", out);
};

export function const_eq(a, b) {
	if (type(a) != "string" || type(b) != "string") return false;
	let la = length(a), lb = length(b);
	let diff = la ^ lb;
	let n = (lb > 0) ? lb : 1;
	for (let i = 0; i < n; i++) {
		let ca = (la > 0) ? ord(a, i % la) : 0;
		let cb = (lb > 0) ? ord(b, i) : 0;
		diff |= (ca ^ cb);
	}
	return diff == 0;
};

export function shell_quote(s) {
	return "'" + replace("" + (s ?? ""), "'", "'\\''") + "'";
};

export function syslog(tag, level, msg) {
	try {
		if (!_log_mod) _log_mod = require("log");
		let lvl = _log_mod.LOG_INFO;
		if (level == "err" || level == "error") lvl = _log_mod.LOG_ERR;
		else if (level == "warn" || level == "warning") lvl = _log_mod.LOG_WARNING;
		else if (level == "notice") lvl = _log_mod.LOG_NOTICE;
		else if (level == "debug") lvl = _log_mod.LOG_DEBUG;
		_log_mod.openlog(tag || "routerctl", _log_mod.LOG_PID, _log_mod.LOG_DAEMON);
		_log_mod.syslog(lvl, "" + (msg ?? ""));
		return true;
	} catch (e) {
		return false;
	}
};

export function atomic_write_text(path, text, mode) {
	if (type(path) != "string" || length(path) == 0) return false;
	let payload = "" + (text ?? "");
	let m = (mode != null) ? mode : MODE_FIL_600;
	let slash = rindex(path, "/");
	if (slash > 0) {
		let dir = substr(path, 0, slash);
		if (!fs.stat(dir)) {
			let dm = (substr(dir, 0, length(RUN_DIR)) == RUN_DIR || substr(dir, 0, length(LOCK_DIR)) == LOCK_DIR)
				? MODE_DIR_700 : 0o755;
			if (!ensure_dir(dir, dm)) return false;
		}
	}
	let rnd = random_hex(4);
	if (!rnd) return false;
	let tmp = path + ".tmp." + rnd;
	let f = fs.open(tmp, "w", m);
	if (!f) return false;

	let want = length(payload);
	let written = null, flushed = null, closed = null;
	try {
		written = f.write(payload);
		flushed = f.flush();
		closed = f.close();
		f = null;
	} catch (e) {
		if (f) { try { f.close(); } catch (e2) {} }
		fs.unlink(tmp);
		return false;
	}
	if (written == null || written === false || int(written) != want || flushed !== true || closed !== true) {
		fs.unlink(tmp);
		return false;
	}
	if (!fs.chmod(tmp, m) || !fs.rename(tmp, path)) {
		fs.unlink(tmp);
		return false;
	}
	return true;
};

export function atomic_write_json(path, obj, mode, pretty) {
	let text = null;
	try { text = pretty ? sprintf("%.2J\n", obj) : sprintf("%J\n", obj); } catch (e) { return false; }
	if (type(text) != "string") return false;
	return atomic_write_text(path, text, (mode != null) ? mode : MODE_FIL_600);
};

function apply_redact_rules(s, strict_urls) {
	s = replace(s, /openflux:\/\/[^ \t\r\n"']+/gi, "[REDACTED openflux-link]");
	s = replace(s, /tg:\/\/proxy\?[^ \t\r\n"']+/gi, "[REDACTED tg-proxy-link]");
	s = replace(s, /https?:\/\/t\.me\/proxy\?[^ \t\r\n"']+/gi, "[REDACTED tg-proxy-link]");
	if (strict_urls) {
		s = replace(s, /(https?:\/\/[^\/ \t\r\n]+\/)([^ \t\r\n]+)/g, function(m, p1) { return p1 + "[REDACTED]"; });
	}
	s = replace(s, /(Authorization:[ \t]*)([^\r\n,;"]+)/gi, function(m, p1) { return p1 + "[REDACTED]"; });
	s = replace(s, /((Set-Cookie|Cookie):[ \t]*)([^\r\n"]+)/gi, function(m, p1) { return p1 + "[REDACTED]"; });
	s = replace(s, /((__Host-)?rctl_sid=)([^ \t\r\n;,&"']+)/gi, function(m, p1) { return p1 + "[REDACTED]"; });
	s = replace(s, /((token|secret|key|password|pass|auth|session|sid|csrf)["']?[ \t]*[=:][ \t]*["']?)([^] \t\r\n,;'"&}]+)/gi, function(m, p1) { return p1 + "[REDACTED]"; });
	if (strict_urls) s = replace(s, /[A-Za-z0-9+_-]{40,}={0,2}/g, "[REDACTED]");
	s = replace(s, /[0-9a-fA-F]{32,}/g, "[REDACTED]");
	return s;
}

export function redact_log_line(line, strict_urls) {
	if (type(line) != "string") return "";
	let s = replace(replace(line, "\r", ""), "\n", "");
	if (index(s, "█") >= 0 || index(s, "▄") >= 0 || index(s, "▀") >= 0 || index(s, "▌") >= 0 || index(s, "▐") >= 0) {
		return "[REDACTED QR]";
	}
	return apply_redact_rules(s, !!strict_urls);
};

// Fast single-pass bulk redactor (~8x faster than per-line loop on Cortex-A53)
export function redact_log_text(raw, strict_urls) {
	if (type(raw) != "string" || length(raw) == 0) return "";
	let s = replace(raw, "\r", "");
	if (index(s, "█") >= 0 || index(s, "▄") >= 0 || index(s, "▀") >= 0 || index(s, "▌") >= 0 || index(s, "▐") >= 0) {
		let lines = [];
		for (let l in split(s, "\n")) {
			if (index(l, "█") >= 0 || index(l, "▄") >= 0 || index(l, "▀") >= 0 || index(l, "▌") >= 0 || index(l, "▐") >= 0) {
				push(lines, "[REDACTED QR]");
			} else {
				push(lines, l);
			}
		}
		s = join("\n", lines);
	}
	return trim(apply_redact_rules(s, !!strict_urls));
};

export function clean_mac(mac) {
	return lc(replace(trim("" + (mac ?? "")), /[:-]/g, ""));
};

export function format_mac(mac) {
	let c = clean_mac(mac);
	if (length(c) != 12 || !match(c, /^[0-9a-f]{12}$/)) return null;
	return substr(c, 0, 2) + ":" + substr(c, 2, 2) + ":" + substr(c, 4, 2) + ":" +
		substr(c, 6, 2) + ":" + substr(c, 8, 2) + ":" + substr(c, 10, 2);
};

export function is_valid_ipv4(ip) {
	if (type(ip) != "string") return false;
	let m = match(ip, /^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$/);
	if (!m) return false;
	for (let i = 1; i <= 4; i++) {
		let p = m[i];
		if (length(p) > 1 && substr(p, 0, 1) == "0") return false;
		let v = int(p);
		if (v < 0 || v > 255) return false;
	}
	return true;
};

export function is_valid_ip_or_cidr(val) {
	if (type(val) != "string") return false;
	let slash = index(val, "/");
	if (slash < 0) return is_valid_ipv4(val);
	let ip = substr(val, 0, slash), pfx = substr(val, slash + 1);
	if (!is_valid_ipv4(ip) || !match(pfx, /^[0-9]{1,2}$/)) return false;
	if (length(pfx) > 1 && substr(pfx, 0, 1) == "0") return false;
	let pv = int(pfx);
	return (pv >= 0 && pv <= 32);
};

export function is_valid_domain(d) {
	if (type(d) != "string") return false;
	let h = lc(trim(d));
	if (!h || length(h) > 253 || index(h, "..") >= 0) return false;
	if (!match(h, /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/)) return false;
	let parts = split(h, ".");
	return !!match(parts[length(parts) - 1], /[a-z]/);
};

export function ip_sort_key(ip) {
	if (!ip || !is_valid_ipv4(ip)) return 4294967295;
	let p = split(ip, ".");
	return int(p[0]) * 16777216 + int(p[1]) * 65536 + int(p[2]) * 256 + int(p[3]);
};

export function fmt_uptime(secs) {
	secs = int(secs || 0);
	let days = int(secs / 86400), hrs = int((secs % 86400) / 3600), mins = int((secs % 3600) / 60);
	return (days > 0) ? (days + "д " + hrs + "ч " + mins + "м") : (hrs + "ч " + mins + "м");
};

export function fmt_kb_h(kb) {
	kb = int(kb || 0);
	if (kb >= 1048576) return sprintf("%.1fG", kb / 1048576.0);
	if (kb >= 1024) return sprintf("%.1fM", kb / 1024.0);
	return sprintf("%dK", kb);
};

export function parse_nft_counter(text, needle) {
	let pkts = 0, bytes = 0;
	for (let line in split(text || "", "\n")) {
		if (needle && index(line, needle) < 0) continue;
		let m = match(line, /counter packets (\d+) bytes (\d+)/);
		if (m) { pkts += int(m[1]); bytes += int(m[2]); }
	}
	return { pkts: pkts, bytes: bytes };
};

export function urlencode(s) {
	s = "" + (s ?? "");
	let out = "";
	for (let i = 0; i < length(s); i++) {
		let b = ord(s, i);
		if ((b >= 48 && b <= 57) || (b >= 65 && b <= 90) || (b >= 97 && b <= 122) ||
		    b == 45 || b == 46 || b == 95 || b == 126) out += chr(b);
		else out += sprintf("%%%02X", b);
	}
	return out;
};

export function urldecode(s) {
	if (!s || (index(s, "%") < 0 && index(s, "+") < 0)) return s || "";
	let out = "", i = 0, len = length(s);
	while (i < len) {
		let ch = substr(s, i, 1);
		if (ch == "%" && i + 2 < len) {
			let hx = substr(s, i + 1, 2);
			if (match(hx, /^[0-9A-Fa-f]{2}$/)) { out += chr(hex(hx)); i += 3; continue; }
		} else if (ch == "+") { out += " "; i += 1; continue; }
		out += ch; i += 1;
	}
	return out;
};

export function strip_outer_punct(s) {
	let a = 0, b = length(s);
	while (a < b && index(TRIM_CHARS, substr(s, a, 1)) >= 0) a++;
	while (b > a && index(TRIM_CHARS, substr(s, b - 1, 1)) >= 0) b--;
	return substr(s, a, b - a);
};

export function domain_matches_suffix(host, list) {
	host = lc(trim("" + (host ?? "")));
	if (!host) return null;
	for (let s in (list || [])) {
		s = lc(trim("" + (s ?? "")));
		if (!s) continue;
		if (substr(s, 0, 1) == ".") {
			if (substr(host, -length(s)) == s) return s;
		} else if (host == s || substr(host, -(length(s) + 1)) == ("." + s)) {
			return s;
		}
	}
	return null;
};

export function clean_domain(raw, opts) {
	let strip_www = (type(opts) == "object" && "strip_www" in opts) ? !!opts.strip_www : (opts !== false);
	let allow_dot = (type(opts) == "object" && "allow_leading_dot" in opts) ? !!opts.allow_leading_dot : true;
	let v = lc(strip_outer_punct("" + (raw ?? "")));
	if (!v) return null;
	v = replace(replace(v, /^https?:\/\//, ""), /^\/\//, "");
	let cut = -1;
	for (let ch in ["/", "?", "#"]) {
		let idx = index(v, ch);
		if (idx >= 0 && (cut < 0 || idx < cut)) cut = idx;
	}
	if (cut >= 0) v = substr(v, 0, cut);
	let at = rindex(v, "@");
	if (at >= 0) v = substr(v, at + 1);
	let col = index(v, ":");
	if (col >= 0) {
		let port = substr(v, col + 1);
		if (port != "" && (!match(port, /^[0-9]{1,5}$/) || int(port) < 1 || int(port) > 65535)) return null;
		v = substr(v, 0, col);
	}
	v = trim(replace(strip_outer_punct(v), /\.+$/, ""));
	if (!v || length(v) > 253 || index(v, "..") >= 0) return null;
	if (strip_www && substr(v, 0, 4) == "www.") {
		let rest = substr(v, 4);
		if (index(rest, ".") >= 0) v = rest;
	}
	if (substr(v, 0, 1) == ".") {
		if (!allow_dot) return null;
		let tld = substr(v, 1);
		if (!tld || !match(tld, /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$/) || !match(tld, /[a-z]/)) return null;
		return v;
	}
	if (index(v, ".") < 0 || !match(v, /^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)+$/)) return null;
	let parts = split(v, ".");
	return match(parts[length(parts) - 1], /[a-z]/) ? v : null;
};

export function normalize_items(items) {
	let out = [];
	let src = (type(items) == "array") ? items : [items];
	for (let x in src) {
		for (let w in split(replace("" + (x ?? ""), /[\r\n,;]+/g, " "), /\s+/)) {
			w = lc(trim(w));
			if (w) push(out, w);
		}
	}
	return out;
};
