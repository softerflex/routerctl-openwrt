// 1-Click Live End-to-End Domain Troubleshooter ("Что-то не открывается") with strict anti-SSRF
import * as fs from "fs";
import * as sock from "socket";
import * as util from "/usr/lib/routerctl/core/util.uc";
import * as lock from "/usr/lib/routerctl/core/lock.uc";
import * as store from "/usr/lib/routerctl/core/store.uc";
import * as net from "/usr/lib/routerctl/core/net.uc";
import * as proc from "/usr/lib/routerctl/core/proc.uc";
import * as common from "/usr/lib/routerctl/common.uc";
import * as clash from "/usr/lib/routerctl/net/clash.uc";
import * as probes from "/usr/lib/routerctl/net/probes.uc";
import * as inspect from "/usr/lib/routerctl/domains/routing/inspect.uc";

function now_ms() { let c = clock(true); return int(c[0]) * 1000 + int(c[1] / 1000000); }

function encode_dns_qname(host) {
	let out = "";
	for (let lbl in split(host, ".")) {
		if (length(lbl) == 0 || length(lbl) > 63) return null;
		out += chr(length(lbl)) + lbl;
	}
	return out + "\x00";
}

function parse_dns_a_records(pkt) {
	if (!pkt || length(pkt) < 12) return { ok: false, rcode: -1, ips: [] };
	let rcode = ord(pkt, 3) & 0x0f, qd = (ord(pkt, 4) << 8) | ord(pkt, 5), an = (ord(pkt, 6) << 8) | ord(pkt, 7);
	let pos = 12, plen = length(pkt);
	for (let i = 0; i < qd && pos < plen; i++) {
		while (pos < plen) { let l = ord(pkt, pos); if (l == 0) { pos++; break; } if ((l & 0xc0) == 0xc0) { pos += 2; break; } pos += 1 + l; }
		pos += 4;
	}
	let ips = [], seen = {};
	for (let i = 0; i < an && pos + 10 <= plen; i++) {
		while (pos < plen) { let l = ord(pkt, pos); if (l == 0) { pos++; break; } if ((l & 0xc0) == 0xc0) { pos += 2; break; } pos += 1 + l; }
		if (pos + 10 > plen) break;
		let rtype = (ord(pkt, pos) << 8) | ord(pkt, pos + 1), rlen = (ord(pkt, pos + 8) << 8) | ord(pkt, pos + 9);
		pos += 10;
		if (rtype == 1 && rlen == 4 && pos + 4 <= plen) {
			let ip = sprintf("%d.%d.%d.%d", ord(pkt, pos), ord(pkt, pos + 1), ord(pkt, pos + 2), ord(pkt, pos + 3));
			if (!seen[ip]) { seen[ip] = true; push(ips, ip); }
		}
		pos += rlen;
	}
	return { ok: (rcode == 0 && length(ips) > 0), rcode: rcode, ips: ips };
}

function dns_udp_query(host, server_ip, port, tmo_ms) {
	let qn = encode_dns_qname(host);
	if (!qn) return { ok: false, rcode: -1, ips: [], ms: 0, resolver: server_ip + ":" + port, err: "bad_qname" };
	let tid_b = "\x5a\x3c", pkt = tid_b + "\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + qn + "\x00\x01\x00\x01";
	let s = sock.create(sock.AF_INET, sock.SOCK_DGRAM | sock.SOCK_NONBLOCK);
	if (!s) return { ok: false, rcode: -1, ips: [], ms: 0, resolver: server_ip + ":" + port, err: "socket_err" };
	let t0 = now_ms(), rep = null;
	try {
		if (s.connect(sock.sockaddr({ address: server_ip, port: int(port || 53) }))) {
			s.send(pkt);
			let ev = sock.poll(int(tmo_ms || 2500), [s, sock.POLLIN]);
			if (ev && length(ev) > 0 && (ev[0][1] & sock.POLLIN)) rep = s.recv(1024);
		}
	} catch (e) {}
	try { s.close(); } catch (e) {}
	let ms = now_ms() - t0;
	if (!rep || length(rep) < 12 || substr(rep, 0, 2) != tid_b) {
		return { ok: false, rcode: -1, ips: [], ms: (ms < 1) ? 1 : ms, resolver: server_ip + ":" + port, err: "dns_timeout" };
	}
	let p = parse_dns_a_records(rep);
	return { ok: p.ok, rcode: p.rcode, ips: p.ips, ms: (ms < 1) ? 1 : ms, resolver: server_ip + ":" + port, err: p.ok ? "" : (p.rcode == 3 ? "NXDOMAIN" : ("rcode_" + p.rcode)) };
}

function is_telegram_dc_ip(ip) {
	let p = split(ip || "", ".");
	if (length(p) != 4) return false;
	let a = int(p[0]), b = int(p[1]), c = int(p[2]);
	if (a == 149 && b == 154 && c >= 160 && c <= 175) return true;
	if (a == 91 && b == 108 && ((c >= 4 && c <= 23) || (c >= 56 && c <= 59))) return true;
	if (a == 91 && b == 105 && (c == 192 || c == 193)) return true;
	if (a == 95 && b == 161 && c >= 64 && c <= 79) return true;
	return (a == 185 && b == 76 && c == 151);
}

function resolve_device_info(device_ip, ins, st) {
	let ip = replace(trim("" + (device_ip || "")), /^::ffff:/i, "");
	let saved = store.load_devices().devices || {}, found = null;
	for (let mac, d in saved) if (d && d.ip == ip) { found = d; break; }
	let cdev = ins.caller_device;
	return {
		ip: ip || "",
		name: found?.name || cdev?.name || (ip ? ("Устройство " + ip) : "Роутер"),
		effective_mode: cdev ? cdev.eff_mode : (st.mode || "blacklist"),
		vpn_on: found ? (found.vpn != "off") : (st.vpn_enabled !== false),
		zapret_on: found ? (found.zapret != "off") : (st.zapret_enabled !== false),
		tgws_on: found ? (found.tgws != "off") : (st.tgws_enabled !== false)
	};
}

function resolve_vpn_tags(device_ip) {
	let px = clash.get_proxies(1500);
	if (!px || !px.VPN) return { dev_tag: "", global_tag: "", custom_dev: false };
	let walk_leaf = function(tag) {
		let cur = tag || "", d = 0;
		while (cur && px[cur] && px[cur].now && d < 4) { cur = px[cur].now; d++; }
		return cur || "";
	};
	let global_tag = walk_leaf(px.VPN.now || "");
	let sel = device_ip ? ("DEV_" + replace(device_ip, ".", "_")) : "";
	let dev_raw = (sel && px[sel] && px[sel].now) ? px[sel].now : "VPN";
	let dev_tag = (dev_raw == "VPN") ? global_tag : walk_leaf(dev_raw);
	return { dev_tag: dev_tag || global_tag, global_tag: global_tag, custom_dev: (dev_raw != "VPN" && dev_tag != "" && dev_tag != global_tag) };
}

// Strict anti-SSRF HTTPS probe: always pins validated public IPv4 (--resolve + --socks5) & --proto =https
function probe_https_path(host, via_vpn, resolved_ip, proxy_addr) {
	if (!resolved_ip || !net.is_public_ipv4(resolved_ip)) {
		return { ok: false, http_code: 0, ms: 0, tls_ok: false, geo_blocked_hint: false, err: "Нет публичного IP" };
	}
	let item = {
		id: "p", url: "https://" + host + "/", method: "HEAD", proto: "=https",
		ipv4: true, resolve: host + ":443:" + resolved_ip,
		connect_timeout: 4, max_time: 5, location: false
	};
	if (via_vpn) { item.proxy = proxy_addr || "127.0.0.1:10808"; item.socks5_resolve = true; }
	let r = probes.curl_parallel([item], { parallel_max: 1 }).p || { code: 0, rc: 28, ms: 0, redir: "", cf: "" };
	let code = int(r.code || 0), rc = int(r.rc || 0);
	let geo = (code == 451 || (code == 403 && length(r.cf || "") == 0) ||
		(code >= 300 && code < 400 && !!match(lc(r.redir || ""), /(geo-block|geoblock|unavailable|restricted|sorry)/)));
	let cf_ch = (length(r.cf || "") > 0);
	let ok = (code >= 200 && code < 400 && !geo && !cf_ch) || (code == 401 || code == 404 || code == 405);
	let tls_ok = (code > 0 && rc != 35 && rc != 51 && rc != 60);
	let err = ok ? "" : (geo ? ("Геоблок (HTTP " + code + ")") : (cf_ch ? "Cloudflare challenge" : (rc == 28 ? "Таймаут" : (code > 0 ? ("HTTP " + code) : ("Сброс соединения (rc=" + rc + ")")))));
	return { ok: ok, http_code: code, ms: int(r.ms || 0), tls_ok: tls_ok, geo_blocked_hint: geo || cf_ch, err: err };
}

function probe_vpn_for_device(host, pub_ip, vtags) {
	if (!vtags.custom_dev) return { reach: probe_https_path(host, true, pub_ip, "127.0.0.1:10808"), tested_tag: vtags.global_tag };
	let blk = lock.try_lock("bench.lock");
	if (blk) {
		let res = null, sel_ok = false;
		try {
			sel_ok = clash.select_proxy("Bench", vtags.dev_tag);
			if (sel_ok) res = probe_https_path(host, true, pub_ip, "127.0.0.1:10809");
		} catch (e) {}
		blk.release();
		if (sel_ok && res) return { reach: res, tested_tag: vtags.dev_tag };
	}
	return { reach: probe_https_path(host, true, pub_ip, "127.0.0.1:10808"), tested_tag: vtags.global_tag };
}

export function run(params, job_ctx) {
	let p = (type(params) == "object") ? params : {};
	let raw = trim("" + (p.domain || ""));
	if (!raw) return { ok: false, status: 422, code: "INVALID_DOMAIN", err: "Укажите домен для проверки" };
	let clean = util.clean_domain(raw, { strip_www: false, allow_leading_dot: false });
	if (!clean || !util.is_valid_domain(clean)) return { ok: false, status: 422, code: "INVALID_DOMAIN", err: "Некорректный домен: " + raw };

	let hv = net.validate_host(clean, { allow_ipv4_literal: false });
	if (!hv.ok) return { ok: false, status: 422, code: "SSRF_BLOCKED", blocked: true, err: hv.err || "Запрещённый домен" };

	let raw_dip = replace(trim("" + (p.device_ip || p.client_ip || "")), /^::ffff:/i, "");
	let device_ip = util.is_valid_ipv4(raw_dip) ? raw_dip : "";
	if (job_ctx) job_ctx.progress(1, 4, "Анализ правил маршрутизации…");
	let ins = inspect.check_domain(clean, { client_ip: device_ip });
	if (!ins || !ins.ok) return { ok: false, status: 422, code: "INVALID_DOMAIN", err: ins?.err || "Некорректный домен" };

	let st = store.load_state();
	let dev = resolve_device_info(device_ip, ins, st);
	let eff_route = ins.caller_device ? ins.caller_device.route : ins.route;
	let eff_zapret = ins.caller_device ? !!ins.caller_device.via_zapret : !!ins.via_zapret;
	let layer = (eff_route == "vpn") ? "vpn" : (eff_zapret ? "zapret" : "direct");
	let dev_ignores_lists = (dev.effective_mode == "all" || dev.effective_mode == "direct" || !dev.vpn_on);
	let sb_up = (length(proc.find_pids("sing-box")) > 0);
	let vtags = (sb_up && (layer == "vpn" || dev.vpn_on)) ? resolve_vpn_tags(dev.ip) : { dev_tag: "", global_tag: "", custom_dev: false };
	let srv_tag = (layer == "vpn") ? vtags.dev_tag : "";

	let route_info = {
		layer: layer, server_tag: srv_tag,
		reason: ins.caller_device ? ins.caller_device.reason : ins.reason,
		list_match: ins.in_proxy ? "proxy" : (ins.in_direct ? "direct" : null),
		group_name: ins.group?.name || null, device_ignores_lists: dev_ignores_lists
	};

	if (job_ctx) job_ctx.progress(2, 4, "Проверка DNS…");
	let isp_srvs = net.read_isp_dns(), isp_dns = (length(isp_srvs) > 0) ? isp_srvs[0] : "1.1.1.1";
	// Match real LAN DNS 1:1: dnsmasq forwards all LAN queries to 127.0.0.1:5354 when sing-box is active!
	let use_sb_dns = sb_up && common.should_run_vpn(st) && (index(fs.readfile("/tmp/routerctl-dns.servers") || "", "127.0.0.1#5354") >= 0);
	let dns_res = use_sb_dns ? dns_udp_query(clean, "127.0.0.1", 5354, 2500) : dns_udp_query(clean, isp_dns, 53, 2500);

	let poisoned = false, blocked_priv = false, has_non_zero_priv = false, has_tg_ip = false, pub_ip = null;
	for (let ip in (dns_res.ips || [])) {
		if (ip == "0.0.0.0") poisoned = true;
		if (!net.is_public_ipv4(ip)) { blocked_priv = true; if (ip != "0.0.0.0") has_non_zero_priv = true; }
		else { if (!pub_ip) pub_ip = ip; if (is_telegram_dc_ip(ip)) has_tg_ip = true; }
	}
	dns_res.poisoned_hint = poisoned;

	if (has_non_zero_priv || (blocked_priv && !poisoned)) {
		return { ok: false, status: 422, code: "SSRF_BLOCKED", blocked: true, err: "Домен указывает на приватный/локальный IP-адрес — проверка заблокирована" };
	}
	if (layer == "direct" && has_tg_ip && dev.tgws_on && st.tgws_enabled !== false) {
		layer = "tgws";
		route_info.layer = "tgws";
	}

	let resolve_vpn_public_ip = function() {
		if (use_sb_dns) return (!blocked_priv && pub_ip) ? pub_ip : null;
		if (!sb_up) return null;
		let vd = dns_udp_query(clean, "127.0.0.1", 5354, 2000), vpub = null;
		if (!vd.ok || length(vd.ips) == 0) return null;
		for (let vip in vd.ips) { if (!net.is_public_ipv4(vip)) return null; if (!vpub) vpub = vip; }
		return vpub;
	};

	if (job_ctx) job_ctx.progress(3, 4, "Проверка доступности HTTPS…");
	let reach = { ok: false, http_code: 0, ms: 0, tls_ok: false, geo_blocked_hint: false, err: "Нет публичного IP" };
	let alt_reach = null;
	if (layer == "vpn" && sb_up) {
		if (!blocked_priv && pub_ip) {
			let vp = probe_vpn_for_device(clean, pub_ip, vtags);
			reach = vp.reach;
			if (vp.tested_tag) { srv_tag = vp.tested_tag; route_info.server_tag = vp.tested_tag; }
		}
		if ((!reach.ok || reach.ms > 2500) && pub_ip) alt_reach = probe_https_path(clean, false, pub_ip, null);
	} else {
		if (pub_ip && !blocked_priv) reach = probe_https_path(clean, false, pub_ip, null);
		if (!reach.ok && sb_up) {
			let vpub = resolve_vpn_public_ip();
			if (vpub) alt_reach = probe_vpn_for_device(clean, vpub, vtags).reach;
		}
	}

	let diag = "", actions = [];
	if (!dns_res.ok || poisoned) {
		if (poisoned) {
			diag = "DNS вернул заглушку 0.0.0.0 (подмена IP) — направьте домен через VPN.";
			if (!dev_ignores_lists && layer != "vpn") push(actions, { kind: "route_proxy", label: "Пустить через VPN", domain: clean });
		} else if (dns_res.rcode == 3) {
			diag = "Домен не существует (NXDOMAIN) — проверьте написание адреса.";
		} else {
			diag = "Не удалось разрешить DNS-имя домена — проверьте написание или переключите маршрут.";
			if (!dev_ignores_lists && layer != "vpn") push(actions, { kind: "route_proxy", label: "Пустить через VPN", domain: clean });
			if (layer == "vpn") push(actions, { kind: "switch_vpn_smart", label: "Подобрать другой сервер VPN" });
		}
	} else if (reach.ok) {
		diag = (layer == "vpn")
			? sprintf("Сайт открывается через VPN (%s) за %d мс (HTTP %d).", srv_tag || "VPN", reach.ms, reach.http_code)
			: (layer == "zapret"
				? sprintf("Сайт открывается напрямую через Zapret2 за %d мс (HTTP %d).", reach.ms, reach.http_code)
				: (layer == "tgws"
					? sprintf("Сайт открывается через TGWS-прокси за %d мс (HTTP %d).", reach.ms, reach.http_code)
					: sprintf("Сайт открывается напрямую за %d мс (HTTP %d).", reach.ms, reach.http_code)));
		if (reach.ms > 2500 && layer == "vpn") {
			diag = sprintf("Через VPN (%s) сайт отвечает медленно (%d мс)%s.", srv_tag || "VPN", reach.ms, (alt_reach?.ok && alt_reach.ms < 1000) ? sprintf(", напрямую быстрее (%d мс)", alt_reach.ms) : "");
			if (alt_reach?.ok && !dev_ignores_lists) push(actions, { kind: "route_direct", label: "Пустить напрямую", domain: clean });
			push(actions, { kind: "switch_vpn_smart", label: "Подобрать другой сервер VPN" });
		}
	} else {
		if (layer == "vpn") {
			if (reach.geo_blocked_hint && alt_reach?.ok) {
				diag = sprintf("Сервер VPN (%s) заблокирован сайтом (геоблок/Cloudflare), но напрямую сайт открывается за %d мс.", srv_tag || "VPN", alt_reach.ms);
				if (!dev_ignores_lists) push(actions, { kind: "route_direct", label: "Пустить напрямую", domain: clean });
				push(actions, { kind: "switch_vpn_smart", label: "Подобрать другой сервер VPN" });
			} else if (alt_reach?.ok) {
				diag = sprintf("Через VPN (%s) сайт не отвечает (%s), но напрямую открывается за %d мс.", srv_tag || "VPN", reach.err, alt_reach.ms);
				if (!dev_ignores_lists) push(actions, { kind: "route_direct", label: "Пустить напрямую", domain: clean });
				push(actions, { kind: "switch_vpn_smart", label: "Подобрать другой сервер VPN" });
			} else {
				diag = sprintf("Через VPN (%s) сайт недоступен (%s) — попробуйте другой сервер.", srv_tag || "VPN", reach.err);
				push(actions, { kind: "switch_vpn_smart", label: "Подобрать другой сервер VPN" });
			}
		} else if (layer == "zapret") {
			diag = alt_reach?.ok
				? sprintf("Zapret2 не пробивает этот домен (%s), но через VPN он открывается за %d мс.", reach.err, alt_reach.ms)
				: sprintf("Через Zapret2 сайт недоступен (%s) — попробуйте другую стратегию или VPN.", reach.err);
			push(actions, { kind: "open_zapret", label: "Настроить Zapret2", route: "#bypass/zapret" });
			if (!dev_ignores_lists) push(actions, { kind: "route_proxy", label: "Пустить через VPN", domain: clean });
		} else {
			diag = alt_reach?.ok
				? sprintf("Напрямую сайт заблокирован (%s), но через VPN открывается за %d мс.", reach.err, alt_reach.ms)
				: sprintf("Напрямую сайт недоступен (%s).", reach.err);
			if (!dev_ignores_lists) push(actions, { kind: "route_proxy", label: "Пустить через VPN", domain: clean });
		}
	}

	if (dev_ignores_lists) push(actions, { kind: "open_dashboard", label: "Изменить режим устройства", route: "#dashboard" });
	if (job_ctx) job_ctx.progress(4, 4, "Готово");

	return {
		domain: clean, device: dev, route: route_info, dns: dns_res,
		reachability: reach, alt_reachability: alt_reach, diagnosis: diag, actions: actions
	};
};
