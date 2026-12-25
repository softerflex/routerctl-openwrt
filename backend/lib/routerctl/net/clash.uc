// Native loopback Clash API HTTP/1.1 client (zero curl forks, clash.secret enforced)
import * as fs from "fs";
import * as sock from "socket";
import * as util from "/usr/lib/routerctl/core/util.uc";

const CLASH_HOST  = "127.0.0.1";
const CLASH_PORT  = 9090;
const SECRET_FILE = "/etc/routerctl/clash.secret";
const DEFAULT_URL = "https://www.gstatic.com/generate_204";

let _sec_mtime = -1;
let _sec_val   = "";

function now_ms() {
	let c = clock(true);
	return int(c[0]) * 1000 + int(c[1] / 1000000);
}

export function read_secret() {
	let st = fs.stat(SECRET_FILE);
	if (!st) { _sec_mtime = -1; _sec_val = ""; return ""; }
	if (st.mtime != _sec_mtime) {
		_sec_mtime = st.mtime;
		_sec_val = trim(fs.readfile(SECRET_FILE) || "");
	}
	return _sec_val;
};

function build_req(method, path, body_str, http11) {
	let hdrs = [method + " " + path + (http11 ? " HTTP/1.1" : " HTTP/1.0"), "Host: 127.0.0.1:9090"];
	if (http11) push(hdrs, "Connection: close");
	let sec = read_secret();
	if (length(sec) > 0) push(hdrs, "Authorization: Bearer " + sec);
	if (body_str != null) {
		push(hdrs, "Content-Type: application/json", "Content-Length: " + length(body_str));
		return join("\r\n", hdrs) + "\r\n\r\n" + body_str;
	}
	return join("\r\n", hdrs) + "\r\n\r\n";
}

function send_all(s, data, deadline) {
	let pos = 0, total = length(data);
	while (pos < total) {
		let rem = deadline - now_ms();
		if (rem <= 0) return false;
		let ev = sock.poll(rem, [s, sock.POLLOUT]);
		if (!ev || length(ev) == 0 || !(ev[0][1] & sock.POLLOUT)) return false;
		let n = s.send(substr(data, pos));
		if (n == null || n <= 0) return false;
		pos += n;
	}
	return true;
}

function open_conn(timeout_ms) {
	let s = sock.create(sock.AF_INET, sock.SOCK_STREAM | sock.SOCK_NONBLOCK);
	if (!s) return null;
	s.connect(sock.sockaddr({ address: CLASH_HOST, port: CLASH_PORT }));
	let ev = sock.poll(timeout_ms, [s, sock.POLLOUT]);
	if (!ev || length(ev) == 0 || !(ev[0][1] & sock.POLLOUT) || s.getopt(sock.SOL_SOCKET, sock.SO_ERROR) != 0) {
		try { s.close(); } catch (e) {}
		return null;
	}
	return s;
}

function decode_chunked(body) {
	let out = [], pos = 0, blen = length(body);
	while (pos < blen) {
		let rel = index(substr(body, pos), "\r\n");
		if (rel < 0) break;
		let cr = pos + rel;
		let sz = hex(trim(split(substr(body, pos, cr - pos), ";")[0] || ""));
		if (sz == null || sz <= 0) break;
		push(out, substr(body, cr + 2, sz));
		pos = cr + 2 + sz + 2;
	}
	return join("", out);
}

function parse_http(raw) {
	let sep = index(raw, "\r\n\r\n");
	if (sep < 0) return { ok: false, code: 0, body: "", json: null };
	let hdr_raw = substr(raw, 0, sep);
	let body = substr(raw, sep + 4);
	let m = match(hdr_raw, /^HTTP\/[0-9.]+[ \t]+([0-9]{3})/);
	let code = m ? int(m[1]) : 0;
	if (index(hdr_raw, "chunked") >= 0 && index(lc(hdr_raw), "transfer-encoding: chunked") >= 0) body = decode_chunked(body);
	let parsed = null;
	if (length(body) > 0) { try { parsed = json(body); } catch (e) {} }
	return { ok: (code >= 200 && code < 300), code: code, body: body, json: parsed };
}

function read_response(s, deadline) {
	let chunks = [];
	while (true) {
		let rem = deadline - now_ms();
		if (rem <= 0) break;
		let ev = sock.poll(rem, [s, sock.POLLIN]);
		if (!ev || length(ev) == 0 || !(ev[0][1] & sock.POLLIN)) break;
		let c = s.recv(65536);
		if (!c || length(c) == 0) break;
		push(chunks, c);
	}
	try { s.close(); } catch (e) {}
	return parse_http(join("", chunks));
}

export function request(method, path, body_obj, timeout_ms) {
	let tmo = int(timeout_ms || 3000);
	if (tmo < 200) tmo = 200;
	let deadline = now_ms() + tmo;
	let body_str = (body_obj != null) ? sprintf("%J", body_obj) : null;
	let s = null;
	try {
		s = open_conn((tmo < 1500) ? tmo : 1500);
		if (!s) return { ok: false, code: 0, body: "", json: null };
		if (!send_all(s, build_req(method || "GET", path || "/", body_str), deadline)) {
			try { s.close(); } catch (e) {}
			return { ok: false, code: 0, body: "", json: null };
		}
		return read_response(s, deadline);
	} catch (e) {
		if (s) { try { s.close(); } catch (e2) {} }
		return { ok: false, code: 0, body: "", json: null };
	}
};

export function get_proxies(timeout_ms) {
	let r = request("GET", "/proxies", null, int(timeout_ms || 3000));
	return (r.ok && type(r.json?.proxies) == "object") ? r.json.proxies : null;
};

function kick_get(path) {
	let s = null;
	try {
		s = open_conn(200);
		if (!s) return null;
		if (!send_all(s, build_req("GET", path, null), now_ms() + 300)) {
			try { s.close(); } catch (e) {}
			return null;
		}
		return s;
	} catch (e) {
		if (s) { try { s.close(); } catch (e2) {} }
		return null;
	}
}

export function kick_proxies() { return kick_get("/proxies"); };

export function finish_proxies(handle, timeout_ms) {
	if (!handle) return {};
	try {
		let r = read_response(handle, now_ms() + int(timeout_ms || 2500));
		return (r.ok && type(r.json?.proxies) == "object") ? r.json.proxies : {};
	} catch (e) {
		try { handle.close(); } catch (e2) {}
		return {};
	}
};

export function kick_connections() { return kick_get("/connections"); };

export function finish_connections_raw(handle, timeout_ms) {
	if (!handle) return "";
	let deadline = now_ms() + int(timeout_ms || 1200);
	let chunks = [];
	try {
		while (true) {
			let rem = deadline - now_ms();
			if (rem <= 0) break;
			let ev = sock.poll(rem, [handle, sock.POLLIN]);
			if (!ev || length(ev) == 0 || !(ev[0][1] & sock.POLLIN)) break;
			let c = handle.recv(65536);
			if (!c || length(c) == 0) break;
			push(chunks, c);
		}
		try { handle.close(); } catch (e) {}
		let raw = join("", chunks), sep = index(raw, "\r\n\r\n");
		if (sep < 0 || !match(substr(raw, 0, sep), /^HTTP\/[0-9.]+[ \t]+200\b/)) return "";
		return substr(raw, sep + 4);
	} catch (e) {
		try { handle.close(); } catch (e2) {}
		return "";
	}
};

export function finish_connections(handle, timeout_ms) {
	if (!handle) return null;
	try {
		let r = read_response(handle, now_ms() + int(timeout_ms || 1500));
		return (r.ok && type(r.json) == "object") ? r.json : null;
	} catch (e) {
		try { handle.close(); } catch (e2) {}
		return null;
	}
};

export function select_proxy(group, target) {
	if (!group || !target) return false;
	return !!request("PUT", "/proxies/" + util.urlencode(group), { name: target }, 4000).ok;
};

export function get_delay(tag, url, timeout_ms) {
	if (!tag) return -1;
	let tmo = int(timeout_ms || 4000);
	let path = "/proxies/" + util.urlencode(tag) + "/delay?timeout=" + tmo + "&url=" + util.urlencode(url || DEFAULT_URL);
	let r = request("GET", path, null, tmo + 2000);
	return (r.ok && r.json && int(r.json.delay || 0) > 0) ? int(r.json.delay) : -1;
};

export function get_connections(timeout_ms) {
	let r = request("GET", "/connections", null, int(timeout_ms || 2500));
	return (r.ok && type(r.json) == "object") ? r.json : null;
};

export function delete_connection(id) {
	return id ? !!request("DELETE", "/connections/" + util.urlencode(id), null, 2000).ok : false;
};

export function close_connections_by_chain(chain_tag) {
	if (!chain_tag) return { ok: false, closed: 0, matched: 0, total: 0 };
	let data = get_connections(2000);
	if (!data || type(data.connections) != "array") return { ok: false, closed: 0, matched: 0, total: 0 };
	let matched = 0, closed = 0;
	for (let c in data.connections) {
		if (!c || !c.id || type(c.chains) != "array") continue;
		if (chain_tag == "*" || (chain_tag in c.chains)) {
			matched++;
			if (delete_connection(c.id)) closed++;
		}
	}
	return { ok: true, closed: closed, matched: matched, total: length(data.connections) };
};

export function get_traffic_sample(timeout_ms) {
	let deadline = now_ms() + int(timeout_ms || 1400);
	let s = null;
	try {
		s = open_conn(300);
		if (!s || !send_all(s, build_req("GET", "/traffic", null, true), deadline)) {
			if (s) { try { s.close(); } catch (e) {} }
			return { ok: false, up: 0, down: 0 };
		}
		let buf = "";
		while (true) {
			let rem = deadline - now_ms();
			if (rem <= 0) break;
			let ev = sock.poll(rem, [s, sock.POLLIN]);
			if (!ev || length(ev) == 0 || !(ev[0][1] & sock.POLLIN)) break;
			let c = s.recv(4096);
			if (!c || length(c) == 0) break;
			buf += c;
			let sep = index(buf, "\r\n\r\n");
			if (sep < 0) continue;
			let m = match(substr(buf, sep + 4), /(\{[^\r\n{}]*\})/);
			if (m) {
				try {
					let j = json(m[1]);
					if (type(j) == "object" && ("up" in j || "down" in j)) {
						try { s.close(); } catch (e) {}
						return { ok: true, up: int(j.up || 0), down: int(j.down || 0) };
					}
				} catch (e) {}
			}
		}
		try { s.close(); } catch (e) {}
	} catch (e) {
		if (s) { try { s.close(); } catch (e2) {} }
	}
	return { ok: false, up: 0, down: 0 };
};
