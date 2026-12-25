// 3-Layer Domain Route Inspector (mirrors live net/config.uc + net/fw.uc rules 1:1)
import * as fs from "fs";
import * as util from "/usr/lib/routerctl/core/util.uc";
import * as store from "/usr/lib/routerctl/core/store.uc";
import * as proc from "/usr/lib/routerctl/core/proc.uc";
import * as common from "/usr/lib/routerctl/common.uc";
import * as groups from "/usr/lib/routerctl/domains/routing/groups.uc";
import * as zlists from "/usr/lib/routerctl/domains/zapret/lists.uc";

function zapret_match(host, list) {
	host = lc(trim(host || ""));
	if (!host) return null;
	for (let s in (list || [])) {
		s = lc(trim(s));
		if (!s || index(s, "/") >= 0 || index(s, ":") >= 0 || match(s, /^[0-9.]+$/)) continue;
		if (substr(s, 0, 1) == "^") { if (host == substr(s, 1)) return s; continue; }
		if (substr(s, 0, 1) == ".") { if (substr(host, -length(s)) == s) return s; }
		else if (host == s || substr(host, -(length(s) + 1)) == ("." + s)) return s;
	}
	return null;
}

export function check_domain(dom, opts) {
	let raw_dom = trim("" + (dom ?? ""));
	if (!raw_dom) return { ok: false, status: 422, code: "INVALID_DOMAIN", err: "Пустой домен" };
	let clean = util.clean_domain(raw_dom, { strip_www: true });
	if (!clean) return { ok: false, status: 422, code: "INVALID_DOMAIN", err: "Укажите корректный домен" };
	let raw_host = util.clean_domain(raw_dom, { strip_www: false }) || clean;

	let st = store.load_state();
	let hl = store.load_health();
	let srv_cnt = length(store.load_servers().servers || []);
	let global_mode = (type(opts) == "object" && (opts.mode in ["all", "blacklist", "whitelist", "direct"])) ? opts.mode : (st.mode || "blacklist");
	let vpn_en = (st.vpn_enabled !== false), vpn_paused = !!st.vpn_failover_paused;
	let tgws_en = (st.tgws_enabled !== false);
	let z_en = (st.zapret_enabled !== false), z_yt = (st.zapret_youtube !== false), z_dc = (st.zapret_discord !== false);
	let z_fb = !!(hl.fallback?.zapret_vpn), t_fb = !!(hl.fallback?.tgws_vpn);

	let matched_proxy  = util.domain_matches_suffix(clean, common.read_list("p") || []);
	let matched_direct = util.domain_matches_suffix(clean, common.read_list("d") || []);
	let is_tg = !!(util.domain_matches_suffix(clean, common.TG_DOMAINS) || (raw_host != clean && util.domain_matches_suffix(raw_host, common.TG_DOMAINS)));
	let is_yt = !!(util.domain_matches_suffix(clean, common.YT_DOMAINS) || (raw_host != clean && util.domain_matches_suffix(raw_host, common.YT_DOMAINS)));
	let is_dc = !!(util.domain_matches_suffix(clean, common.DC_DOMAINS) || (raw_host != clean && util.domain_matches_suffix(raw_host, common.DC_DOMAINS)));
	let z_running = proc.is_q300_active();

	// Exact same effective Zapret2 bypass domain set used by net/config.uc
	let z_eff = zlists.get_effective_bypass_domains(st);
	let in_z_eff = false, z_eff_m = null, z_grp = null, z_kind = null;
	for (let ex in (z_eff.exact || [])) {
		if (raw_host == ex) { in_z_eff = true; z_eff_m = "^" + ex; z_grp = z_eff.group_of?.[ex] || "Zapret2"; z_kind = z_eff.kind_of?.[ex] || "custom"; break; }
	}
	if (!in_z_eff) {
		let sm = util.domain_matches_suffix(raw_host, z_eff.suffixes);
		if (sm) { in_z_eff = true; z_eff_m = sm; z_grp = z_eff.group_of?.[sm] || "Zapret2"; z_kind = z_eff.kind_of?.[sm] || "custom"; }
	}
	let z_excl = zapret_match(raw_host, zlists.read_list("e") || []);
	let z_excluded = (z_excl != null);
	let z_auto = !z_excluded ? zapret_match(raw_host, zlists.read_list("a") || []) : null;
	let in_z = in_z_eff || (z_auto != null);
	let z_list = in_z_eff ? ((z_kind == "youtube") ? "g" : "u") : (z_auto ? "a" : null);
	let z_matched = in_z_eff ? z_eff_m : z_auto;

	let eval_mode = function(eff_m, dv_off) {
		if (dv_off) return { route: "direct", fallback: false, reason: "VPN выключен для устройства (всё напрямую)" };
		if (vpn_paused) return { route: "direct", fallback: false, reason: "VPN на паузе (выбранный сервер недоступен)" };
		if (!vpn_en || srv_cnt == 0) return { route: "direct", fallback: false, reason: (srv_cnt == 0) ? "Нет серверов VPN — всё напрямую" : "Режим «Без VPN» (всё напрямую)" };
		if (eff_m == "direct") return { route: "direct", fallback: false, reason: "Режим «Без VPN» (всё напрямую)" };
		if (eff_m == "all") return { route: "vpn", fallback: false, reason: "Режим «Полный VPN (всё)» — включая РФ-домены" };
		if (eff_m == "blacklist") return matched_direct ? { route: "direct", fallback: false, reason: "Список «Напрямую»: " + matched_direct } : { route: "vpn", fallback: false, reason: "Режим «Всё, кроме списка»" };
		if (eff_m == "whitelist") return matched_proxy ? { route: "vpn", fallback: false, reason: "Список «В VPN»: " + matched_proxy } : { route: "direct", fallback: false, reason: "Режим «Только мой список» (нет в списке «В VPN»)" };
		return { route: "vpn", fallback: false, reason: "VPN" };
	};

	let eval_route = function(eff_m, dv_off, dz_off, dt_off) {
		let dv_on = (!dv_off && vpn_en && !vpn_paused && srv_cnt > 0 && eff_m != "direct");
		let dt_eff = (tgws_en && !t_fb && !dt_off);
		let dz_eff = (z_en && z_running && !z_fb && !dz_off);

		if (is_tg) {
			if (!dt_eff) {
				if (dv_on) {
					if (t_fb && !dt_off) return { route: "vpn", via_zapret: false, fallback: true, reason: "Аварийный резерв VPN (TGWS-proxy недоступен)" };
					return { route: "vpn", via_zapret: false, fallback: false, reason: dt_off ? "Через VPN (TGWS выключен для устройства)" : "Через VPN (TGWS-proxy выключен)" };
				}
				return { route: "direct", via_zapret: false, fallback: false, reason: dt_off ? "Напрямую (VPN и TGWS выключены)" : "Напрямую (VPN выключен)" };
			}
			let mr = eval_mode(eff_m, dv_off);
			return (mr.route == "vpn")
				? { route: "vpn", via_zapret: false, fallback: false, reason: "Через VPN (веб-домен Telegram — TGWS проксирует только MTProto)" }
				: { route: "direct", via_zapret: false, fallback: false, reason: dv_on ? "Напрямую (веб-домен Telegram не в списке «В VPN»; TGWS только для MTProto)" : "Напрямую (VPN выключен; TGWS проксирует только MTProto)" };
		}

		// Mirrors net/config.uc 1:1 — vpn_mode=all offloads ONLY core YouTube/Discord
		if (in_z_eff && (eff_m != "all" || z_kind == "youtube" || z_kind == "discord")) {
			if (dz_eff) {
				let lbl = (z_kind == "youtube") ? ("YouTube мимо VPN: " + z_eff_m) : ((z_kind == "discord") ? ("Discord мимо VPN: " + z_eff_m) : ("категория «" + z_grp + "»: " + z_eff_m));
				return { route: "direct", via_zapret: true, fallback: false, reason: "Через Zapret2 (" + lbl + ")" };
			}
			if (dv_on) {
				if (z_fb && !dz_off) return { route: "vpn", via_zapret: false, fallback: true, reason: "Аварийный резерв VPN (Zapret2 недоступен)" };
				let mr = eval_mode(eff_m, dv_off);
				return (mr.route == "vpn")
					? { route: "vpn", via_zapret: false, fallback: false, reason: dz_off ? "Через VPN (Zapret2 выключен для устройства)" : "Через VPN (Zapret2 неактивен)" }
					: { route: "direct", via_zapret: false, fallback: false, reason: mr.reason };
			}
			return { route: "direct", via_zapret: false, fallback: false, reason: dz_off ? "Напрямую (VPN и Zapret2 выключены)" : "Напрямую (Zapret2 неактивен)" };
		}

		if ((is_yt && !z_yt) || (is_dc && !z_dc)) {
			let svc = (is_yt && !z_yt) ? "YouTube" : "Discord", mr = eval_mode(eff_m, dv_off);
			return (mr.route == "vpn")
				? { route: "vpn", via_zapret: false, fallback: false, reason: "Через VPN (" + svc + " выключен в Zapret2)" }
				: { route: "direct", via_zapret: false, fallback: false, reason: mr.reason + " (" + svc + " выключен в Zapret2)" };
		}

		let r = eval_mode(eff_m, dv_off);
		r.via_zapret = (r.route == "direct" && dz_eff && z_auto != null && !z_excluded);
		if (r.via_zapret) r.reason = "Напрямую через Zapret2 (список «Авто»: " + z_auto + ")";
		return r;
	};

	let eff_g = (!vpn_en || srv_cnt == 0) ? "direct" : global_mode;
	let g_res = eval_route(global_mode, false, false, false);

	let saved = store.load_devices().devices || {};
	let caller_ip = (type(opts) == "object" && type(opts.client_ip) == "string") ? replace(trim(opts.client_ip), /^::ffff:/i, "") : "";
	let lease_mac = "";
	if (caller_ip) {
		let found_ip = false;
		for (let mac, d in saved) if (d && d.ip == caller_ip) { found_ip = true; break; }
		if (!found_ip) {
			for (let ln in split(fs.readfile("/tmp/dhcp.leases") || "", "\n")) {
				let p = split(trim(ln), /\s+/);
				if (length(p) >= 3 && p[2] == caller_ip) { lease_mac = util.clean_mac(p[1]); break; }
			}
		}
	}

	let overrides = [], caller_dev = null;
	for (let mac, d in saved) {
		if (!d) continue;
		let dv = d.vpn || "on", dm = d.vpn_mode || "auto", dz = d.zapret || "on", dt = (d.tgws == "off") ? "off" : "on";
		let eff_d = (!vpn_en || srv_cnt == 0 || dv == "off") ? "direct" : ((dm in ["all", "blacklist", "whitelist"]) ? dm : eff_g);
		let dr = eval_route(eff_d, dv == "off", dz == "off", dt == "off");
		let rec = {
			cmac: util.clean_mac(mac), name: d.name || ("Устройство " + (d.ip || mac)), ip: d.ip || "",
			vpn: dv, vpn_mode: dm, eff_mode: eff_d, zapret: dz, tgws: dt,
			route: dr.route, reason: dr.reason, via_zapret: !!dr.via_zapret, fallback: !!dr.fallback
		};
		if (eff_d != eff_g || dr.route != g_res.route || dr.via_zapret != g_res.via_zapret || dr.fallback != g_res.fallback || dz == "off" || dt == "off") push(overrides, rec);
		if ((caller_ip && d.ip == caller_ip) || (lease_mac && util.clean_mac(mac) == lease_mac)) caller_dev = rec;
	}
	overrides = sort(overrides, function(a, b) {
		let ka = util.ip_sort_key(a.ip), kb = util.ip_sort_key(b.ip);
		return (ka != kb) ? ((ka < kb) ? -1 : 1) : ((a.name < b.name) ? -1 : ((a.name > b.name) ? 1 : 0));
	});

	let gi = groups.match_domain_group(clean, raw_host, (global_mode == "whitelist") ? "proxy" : "direct");
	let dom_out = (raw_host != clean && (substr(z_eff_m || "", 0, 1) == "^" || substr(z_excl || "", 0, 1) == "^")) ? raw_host : clean;
	return {
		ok: true, domain: dom_out, host: raw_host, route: g_res.route, reason: g_res.reason,
		via_zapret: !!g_res.via_zapret, fallback: !!g_res.fallback, mode: global_mode,
		in_proxy: (matched_proxy != null), matched_proxy: matched_proxy,
		in_direct: (matched_direct != null), matched_direct: matched_direct,
		group: gi.group, group_hint: gi.group_hint,
		in_zapret: in_z, in_zapret_eff: in_z_eff, zapret_group: z_grp, zapret_kind: z_kind,
		zapret_list: z_list, zapret_matched: z_matched, zapret_excluded: z_excluded,
		zapret_running: z_running, zapret_youtube: z_yt, zapret_discord: z_dc,
		tg_web: is_tg, is_yt: is_yt, is_dc: is_dc,
		fallback_state: { zapret_vpn: z_fb, tgws_vpn: t_fb },
		caller_device: caller_dev, overridden_devices: overrides
	};
};
