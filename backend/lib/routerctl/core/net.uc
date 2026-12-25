// Strict anti-SSRF IPv4/IPv6 allowlist (2000::/3 only) and native socket.addrinfo() resolver
import * as fs from "fs";
import * as sock from "socket";
import * as util from "/usr/lib/routerctl/core/util.uc";

export const SUB_ALLOWED_PORTS = [443, 8443, 2053, 2083, 2087, 2096];

const BLOCKED_TLDS = {
	localhost: true, local: true, lan: true, internal: true,
	arpa: true, localdomain: true, home: true, router: true, invalid: true
};

export function read_isp_dns() {
	let srvs = [], seen = {};
	for (let line in split(fs.readfile("/tmp/resolv.conf.d/resolv.conf.auto") || "", "\n")) {
		let m = match(trim(line), /^nameserver\s+([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)/);
		if (m && util.is_valid_ipv4(m[1]) && m[1] != "127.0.0.1" && !seen[m[1]]) {
			seen[m[1]] = true;
			push(srvs, m[1]);
		}
	}
	return srvs;
};

export function is_public_ipv4(ip) {
	if (!util.is_valid_ipv4(ip)) return false;
	let p = split(ip, ".");
	let a = int(p[0]), b = int(p[1]), c = int(p[2]);
	if (a == 0 || a == 10 || a == 127 || a >= 224) return false;
	if (a == 100 && b >= 64 && b <= 127) return false;
	if (a == 169 && b == 254) return false;
	if (a == 172 && b >= 16 && b <= 31) return false;
	if (a == 192 && (b == 168 || (b == 0 && (c == 0 || c == 2)))) return false;
	if (a == 198 && (b == 18 || b == 19 || (b == 51 && c == 100))) return false;
	if (a == 203 && b == 0 && c == 113) return false;
	return true;
};

export function parse_ipv6_words(ip) {
	if (type(ip) != "string" || index(ip, ":") < 0 || index(ip, "%") >= 0) return null;
	let s = lc(trim(ip));
	if (!s || length(s) > 45) return null;

	let tail_words = [];
	if (index(s, ".") >= 0) {
		let lc_idx = rindex(s, ":");
		if (lc_idx < 0) return null;
		let v4 = substr(s, lc_idx + 1);
		if (!util.is_valid_ipv4(v4)) return null;
		let oct = split(v4, ".");
		push(tail_words, (int(oct[0]) << 8) | int(oct[1]), (int(oct[2]) << 8) | int(oct[3]));
		s = substr(s, 0, lc_idx);
		if (substr(s, -1) == ":") s += ":";
	}

	let dbl = index(s, "::"), left_parts = [], right_parts = [];
	if (dbl >= 0) {
		let rest = substr(s, dbl + 2);
		if (index(rest, "::") >= 0) return null;
		let ls = substr(s, 0, dbl);
		if (length(ls) > 0) left_parts = split(ls, ":");
		if (length(rest) > 0) right_parts = split(rest, ":");
	} else {
		left_parts = split(s, ":");
	}

	let parse_hex = function(arr) {
		let out = [];
		for (let p in arr) {
			if (!match(p, /^[0-9a-f]{1,4}$/)) return null;
			push(out, hex(p));
		}
		return out;
	};
	let lw = parse_hex(left_parts), rw = parse_hex(right_parts);
	if (!lw || !rw) return null;
	let total = length(lw) + length(rw) + length(tail_words);
	if ((dbl >= 0 && total > 8) || (dbl < 0 && total != 8)) return null;

	let words = [];
	for (let w in lw) push(words, w);
	for (let i = 0; i < 8 - total; i++) push(words, 0);
	for (let w in rw) push(words, w);
	for (let w in tail_words) push(words, w);
	return (length(words) == 8) ? words : null;
};

export function is_public_ipv6(ip) {
	let w = parse_ipv6_words(ip);
	if (!w) return false;
	let z5 = (w[0] == 0 && w[1] == 0 && w[2] == 0 && w[3] == 0 && w[4] == 0);
	if (z5 && w[5] == 0) return false; // ::/96 (::, ::1, 0:0:0:0:0:0:0:1)
	if (z5 && w[5] == 0xffff) { // ::ffff:0:0/96 IPv4-mapped (::ffff:127.0.0.1, ::ffff:7f00:1)
		return is_public_ipv4(sprintf("%d.%d.%d.%d", (w[6] >> 8) & 0xff, w[6] & 0xff, (w[7] >> 8) & 0xff, w[7] & 0xff));
	}
	if (w[0] == 0x0064 && w[1] == 0xff9b && w[2] == 0 && w[3] == 0 && w[4] == 0 && w[5] == 0) {
		return is_public_ipv4(sprintf("%d.%d.%d.%d", (w[6] >> 8) & 0xff, w[6] & 0xff, (w[7] >> 8) & 0xff, w[7] & 0xff));
	}
	if (w[0] == 0x0064 && w[1] == 0xff9b && w[2] == 0x0001) return false;
	if (w[0] == 0x0100 && w[1] == 0 && w[2] == 0 && w[3] == 0) return false;
	if ((w[0] & 0xfe00) == 0xfc00 || (w[0] & 0xffc0) == 0xfe80 || (w[0] & 0xffc0) == 0xfec0) return false;
	if ((w[0] & 0xff00) == 0xff00 || w[0] == 0x2002) return false;
	if (w[0] == 0x2001 && (w[1] == 0x0db8 || w[1] == 0x0000)) return false;
	return ((w[0] & 0xe000) == 0x2000); // Strict Global Unicast 2000::/3 allowlist
};

export function is_public_ip(ip) {
	if (type(ip) != "string" || !ip) return false;
	return (index(ip, ":") >= 0) ? is_public_ipv6(ip) : is_public_ipv4(ip);
};

export function validate_host(raw, opts) {
	let o = (type(opts) == "object") ? opts : {};
	if (type(raw) != "string") return { ok: false, blocked: true, err: "Укажите корректный хост" };
	let h = lc(trim(raw));
	if (!h || length(h) > 253) return { ok: false, blocked: true, err: "Некорректная длина хоста" };
	if (match(h, /[\[\]:\/\\@?# \t]/) || index(h, "..") >= 0) {
		return { ok: false, blocked: true, err: "Недопустимый формат хоста" };
	}
	if (match(h, /^[0-9.]+$/) || match(h, /^0x[0-9a-f]+$/)) {
		if (!o.allow_ipv4_literal) return { ok: false, blocked: true, err: "IP-адреса запрещены — укажите публичный домен" };
		if (!is_public_ipv4(h)) return { ok: false, blocked: true, err: "Запрещённый (локальный/приватный) IP-адрес" };
		return { ok: true, host: h, is_ip: true, ip: h };
	}
	if (!util.is_valid_domain(h)) return { ok: false, blocked: true, err: "Недопустимое имя домена" };
	let parts = split(h, ".");
	if (h == "localhost" || BLOCKED_TLDS[parts[length(parts) - 1]]) {
		return { ok: false, blocked: true, err: "Запрос к локальному или внутреннему домену запрещён" };
	}
	return { ok: true, host: h, is_ip: false };
};

function direct_dns_resolve_checked(host) {
	let srvs = read_isp_dns();
	if (!("1.1.1.1" in srvs)) push(srvs, "1.1.1.1");
	for (let ds in srvs) {
		let p = fs.popen("nslookup " + util.shell_quote(host) + " " + util.shell_quote(ds) + " 2>/dev/null", "r");
		if (!p) continue;
		let out = p.read("all") || "";
		p.close();
		let in_ans = false, ipv4s = [], ipv6s = [], seen = {};
		for (let ln in split(out, "\n")) {
			let t = trim(ln);
			if (match(t, /^Name:/)) { in_ans = true; continue; }
			if (!in_ans) continue;
			let ma = match(t, /^Address([ \t]+[0-9]+)?:[ \t]+([^ \t]+)/);
			if (!ma) continue;
			let addr = lc(ma[2]);
			if (seen[addr]) continue;
			seen[addr] = true;
			if (!is_public_ip(addr)) return { ok: false, blocked: true, err: "Домен указывает на приватный/локальный IP (" + addr + ")" };
			if (index(addr, ":") >= 0) push(ipv6s, addr); else push(ipv4s, addr);
		}
		if (length(ipv4s) > 0 || length(ipv6s) > 0) {
			let chosen = (length(ipv4s) > 0) ? ipv4s[0] : ipv6s[0];
			return { ok: true, host: host, ip: chosen, ipv4s: ipv4s, ipv6s: ipv6s, is_v6: (index(chosen, ":") >= 0) };
		}
	}
	return { ok: false, blocked: false, err: "Не удалось разрешить публичный IP для " + host };
}

export function resolve_public_host(host, opts) {
	let o = (type(opts) == "object") ? opts : {};
	let hv = validate_host(host, o);
	if (!hv.ok) return hv;
	if (hv.is_ip) return { ok: true, host: hv.host, ip: hv.ip, ipv4s: [hv.ip], ipv6s: [], is_v6: false };

	let infos = null;
	try { infos = sock.addrinfo(hv.host); } catch (e) { infos = null; }
	let ipv4s = [], ipv6s = [], seen = {};
	if (type(infos) == "array" && length(infos) > 0) {
		for (let info in infos) {
			let addr = info?.addr?.address;
			if (type(addr) != "string" || !addr || seen[addr]) continue;
			seen[addr] = true;
			if (!is_public_ip(addr)) {
				return { ok: false, blocked: true, err: "Запрос к внутреннему или приватному IP-адресу запрещён (" + addr + ")" };
			}
			if (index(addr, ":") >= 0) push(ipv6s, addr); else push(ipv4s, addr);
		}
	}
	if (length(ipv4s) > 0 || length(ipv6s) > 0) {
		let chosen = (length(ipv4s) > 0) ? ipv4s[0] : ipv6s[0];
		return { ok: true, host: hv.host, ip: chosen, ipv4s: ipv4s, ipv6s: ipv6s, is_v6: (index(chosen, ":") >= 0) };
	}
	if (o.direct_dns_fallback) return direct_dns_resolve_checked(hv.host);
	return { ok: false, blocked: false, err: "Не удалось разрешить публичный IP для " + hv.host };
};

function has_bad_url_chars(s) {
	for (let i = 0; i < length(s); i++) {
		let b = ord(s, i);
		if (b <= 32 || b == 127) return true;
	}
	return false;
}

export function validate_url(url, opts) {
	let o = (type(opts) == "object") ? opts : {};
	let schemes = (type(o.schemes) == "array") ? o.schemes : ["https"];
	let allowed_ports = (type(o.allowed_ports) == "array") ? o.allowed_ports : SUB_ALLOWED_PORTS;
	let allow_v4 = ("allow_ipv4_literal" in o) ? !!o.allow_ipv4_literal : true;
	let do_resolve = ("resolve" in o) ? !!o.resolve : true;

	let u = trim("" + (url ?? ""));
	if (!u || length(u) > 2048 || has_bad_url_chars(u)) {
		return { ok: false, blocked: true, err: "Некорректный URL" };
	}
	let m = match(u, /^([A-Za-z][A-Za-z0-9+.-]*):\/\/([^\/?#]+)(\/[^#]*)?$/);
	if (!m) return { ok: false, blocked: true, err: "Некорректный формат URL" };
	let scheme = lc(m[1]), authority = m[2], path = m[3] || "/";
	if (!(scheme in schemes)) return { ok: false, blocked: true, err: "Запрещённый протокол URL (" + scheme + ")" };
	if (index(authority, "@") >= 0) return { ok: false, blocked: true, err: "Учётные данные в URL запрещены" };
	if (index(authority, "[") >= 0 || index(authority, "]") >= 0) {
		return { ok: false, blocked: true, err: "IPv6-литералы в URL запрещены" };
	}
	let host = lc(authority), port = (scheme == "https") ? 443 : 80;
	let col = index(host, ":");
	if (col >= 0) {
		let pstr = substr(host, col + 1);
		host = substr(host, 0, col);
		if (!match(pstr, /^[0-9]{1,5}$/) || int(pstr) < 1 || int(pstr) > 65535) {
			return { ok: false, blocked: true, err: "Некорректный порт в URL" };
		}
		port = int(pstr);
	}
	if (!(port in allowed_ports)) return { ok: false, blocked: true, err: "Запрещённый порт в URL (" + port + ")" };
	let hv = validate_host(host, { allow_ipv4_literal: allow_v4 });
	if (!hv.ok) return hv;
	let ip = hv.is_ip ? hv.ip : "", is_v6 = false;
	if (do_resolve && !hv.is_ip) {
		let r = resolve_public_host(host, { allow_ipv4_literal: allow_v4, direct_dns_fallback: !!o.direct_dns_fallback });
		if (!r.ok) return { ok: false, blocked: !!r.blocked, err: r.err };
		ip = r.ip;
		is_v6 = !!r.is_v6;
	}
	return { ok: true, blocked: false, url: u, scheme: scheme, host: host, port: port, ip: ip, is_v6: is_v6, authority: authority, path: path };
};
