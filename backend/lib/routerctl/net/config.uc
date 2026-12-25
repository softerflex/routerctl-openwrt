// sing-box config generator: UDP dns_vpn, single-compile inline rule_set, dedicated tproxy-of-in :7894, clash.secret
import * as fs from "fs";
import * as util from "/usr/lib/routerctl/core/util.uc";
import * as lock from "/usr/lib/routerctl/core/lock.uc";
import * as net from "/usr/lib/routerctl/core/net.uc";
import * as common from "/usr/lib/routerctl/common.uc";
import * as clash from "/usr/lib/routerctl/net/clash.uc";

const MARK_VPN       = 1073741824; // 0x40000000 - skipped by zapret2
const MARK_DIRECT    = 256;        // 0x100 - passes through zapret2
const RU_TLDS        = [".ru", ".su", ".xn--p1ai"];
const DC_VOICE_CIDRS = ["66.22.192.0/18"];

function get_isp_dns_info() {
	let srvs = net.read_isp_dns();
	return (length(srvs) > 0) ? { ip: srvs[0], available: true } : { ip: "77.88.8.8", available: false };
}

function check_q300_now() {
	for (let line in split(fs.readfile("/proc/net/netfilter/nfnetlink_queue") || "", "\n")) {
		let p = split(trim(line), /\s+/);
		if (length(p) >= 2 && p[0] == "300" && match(p[1], /^[0-9]+$/) && fs.stat("/proc/" + p[1])) return true;
	}
	return false;
}

function is_zapret_running() {
	if (check_q300_now()) return true;
	if (lock.is_held("zapret-reload.lock")) {
		for (let i = 0; i < 18; i++) {
			sleep(200);
			if (check_q300_now()) return true;
			if (!lock.is_held("zapret-reload.lock")) break;
		}
	}
	return check_q300_now();
}

function split_zapret_core(z_eff) {
	let suf = [], ex = [], km = z_eff.kind_of || {};
	for (let s in (z_eff.suffixes || [])) if (km[s] == "youtube" || km[s] == "discord") push(suf, s);
	for (let e in (z_eff.exact || [])) if (km[e] == "youtube" || km[e] == "discord") push(ex, e);
	return { suffixes: suf, exact: ex, has: (length(suf) > 0 || length(ex) > 0) };
}

function build_domain_rs(tag, suffixes, exact) {
	let rule = {}, ok = false;
	if (type(suffixes) == "array" && length(suffixes) > 0) { rule.domain_suffix = suffixes; ok = true; }
	if (type(exact) == "array" && length(exact) > 0) { rule.domain = exact; ok = true; }
	return ok ? { tag: tag, type: "inline", rules: [rule] } : null;
}

function push_rs_route(rules, src_cidr, rs_tag, ob_tag, reject_quic) {
	if (reject_quic) {
		let rq = { rule_set: [rs_tag], protocol: "quic", action: "reject" };
		if (src_cidr) rq.source_ip_cidr = src_cidr;
		push(rules, rq);
	}
	let rr = { rule_set: [rs_tag], outbound: ob_tag };
	if (src_cidr) rr.source_ip_cidr = src_cidr;
	push(rules, rr);
}

export function generate_and_validate() {
	let st = common.load_state();
	let srv_data = common.load_servers();
	let dev_data = common.load_devices();
	let health = common.load_json(common.HEALTH_FILE, {}) || {};

	let MODE = (st.mode in ["all", "blacklist", "whitelist", "direct"]) ? st.mode : "blacklist";
	let QUIC_MODE = (st.quic in ["reject", "proxy"]) ? st.quic : "reject";
	let TGWS_ON = (st.tgws_enabled !== false);
	let ZAPRET_EN = (st.zapret_enabled !== false);
	let ZAPRET_YT = (st.zapret_youtube !== false);
	let ZAPRET_DC = (st.zapret_discord !== false);
	let zapret_running = is_zapret_running();
	let zapret_fallback_vpn = !!(health?.fallback?.zapret_vpn || health?.zapret_fallback_vpn);
	let tgws_fallback_vpn = !!(health?.fallback?.tgws_vpn || health?.tgws_fallback_vpn);

	let z_eff = common.mod("zapret").get_effective_bypass_domains(st);
	let z_has_domains = (length(z_eff.suffixes) > 0 || length(z_eff.exact) > 0);
	let z_core = split_zapret_core(z_eff);
	let glob_zapret_eff = (ZAPRET_EN && zapret_running && !zapret_fallback_vpn && z_has_domains);
	let zapret_dc_eff = (ZAPRET_EN && zapret_running && !zapret_fallback_vpn && ZAPRET_DC);
	let glob_tgws_eff = (TGWS_ON && !tgws_fallback_vpn);

	let isp_info = get_isp_dns_info();
	let ISP_DNS = isp_info.ip;
	let has_dev_override = common.has_device_vpn_override(dev_data);
	let need_vpn = common.should_run_vpn(st, srv_data, dev_data);

	let proxy_domains = common.read_list("p") || [];
	let direct_domains = common.read_list("d") || [];
	let direct_ips = [];
	for (let ip in (common.read_list("i") || [])) if (common.is_valid_ip_or_cidr(ip)) push(direct_ips, ip);

	let proxy_has_discord = false;
	for (let pd in proxy_domains) {
		let p = lc(trim(pd));
		if (p == "discord.com" || p == "discord.gg" || p == "discordapp.com" || p == "discord.media") { proxy_has_discord = true; break; }
	}
	let wl_dc_need = (proxy_has_discord || (zapret_fallback_vpn && ZAPRET_DC));

	let outbounds = [
		{ type: "direct", tag: "direct", routing_mark: MARK_DIRECT },
		{ type: "direct", tag: "direct-nozapret", routing_mark: MARK_VPN }
	];
	let all_tags = [], auto_best = [], prof_groups = {}, prof_all_groups = {}, prof_order = [];
	for (let sb in (srv_data.subscriptions || [])) {
		if (sb.id && !prof_groups[sb.id]) { prof_groups[sb.id] = []; prof_all_groups[sb.id] = []; push(prof_order, sb.id); }
	}
	for (let s in (srv_data.servers || [])) {
		let ob = s?.outbound;
		if (!ob || !ob.tag) continue;
		let clone = json(sprintf("%J", ob));
		clone.routing_mark = MARK_VPN;
		push(outbounds, clone);
		push(all_tags, clone.tag);
		if (s.in_auto) push(auto_best, clone.tag);
		let p = s.profile || "custom";
		if (p != "custom") {
			if (!prof_groups[p]) { prof_groups[p] = []; prof_all_groups[p] = []; push(prof_order, p); }
			push(prof_all_groups[p], clone.tag);
			if (s.in_auto) push(prof_groups[p], clone.tag);
		}
	}

	if (length(all_tags) == 0) {
		return {
			ok: true, valid: true, changed: false, empty: true, mode: MODE, quic: QUIC_MODE,
			vpn_enabled: !!st.vpn_enabled, need_vpn: false, tgws_enabled: TGWS_ON,
			tgws_fallback_vpn: tgws_fallback_vpn, zapret_fallback_vpn: zapret_fallback_vpn,
			zapret_running: zapret_running, zapret_youtube: ZAPRET_YT, zapret_discord: ZAPRET_DC,
			zapret_dc_eff: zapret_dc_eff, servers: 0
		};
	}

	if (length(auto_best) == 0) auto_best = [all_tags[0]];
	let vpn_choices = ["Auto (Best)"];
	push(outbounds, {
		type: "urltest", tag: "Auto (Best)", outbounds: auto_best,
		url: "https://www.gstatic.com/generate_204", interval: "3m",
		tolerance: 40, idle_timeout: "30m", interrupt_exist_connections: false
	});
	for (let pname in prof_order) {
		let ptags = (length(prof_groups[pname] || []) > 0) ? prof_groups[pname] : (prof_all_groups[pname] || []);
		if (length(ptags) == 0) continue;
		let gtag = "Auto (" + pname + ")";
		push(outbounds, {
			type: "urltest", tag: gtag, outbounds: ptags,
			url: "https://www.gstatic.com/generate_204", interval: "5m",
			tolerance: 40, idle_timeout: "30m", interrupt_exist_connections: false
		});
		push(vpn_choices, gtag);
	}
	for (let t in all_tags) push(vpn_choices, t);

	let default_vpn = (st.vpn_auto_failover === false) ? (auto_best[0] || all_tags[0]) : "Auto (Best)";
	if (st.vpn_failover_paused && st.vpn_paused_server && (st.vpn_paused_server in all_tags)) {
		default_vpn = st.vpn_paused_server;
	} else if (st.vpn_selected_server) {
		if (st.vpn_auto_failover === false) { if (st.vpn_selected_server in all_tags) default_vpn = st.vpn_selected_server; }
		else if (st.vpn_selected_server in vpn_choices) default_vpn = st.vpn_selected_server;
	}
	push(outbounds, { type: "selector", tag: "VPN", outbounds: vpn_choices, default: default_vpn, interrupt_exist_connections: false });
	push(outbounds, { type: "selector", tag: "Bench", outbounds: all_tags, default: auto_best[0] });

	// Single-compilation inline rule_sets (one compiled trie per list across all route & DNS rules)
	let rule_sets = [], rs_has = {};
	let add_rs = function(rs) { if (rs) { push(rule_sets, rs); rs_has[rs.tag] = true; } };
	add_rs(build_domain_rs("rs_zapret", z_eff.suffixes, z_eff.exact));
	add_rs(build_domain_rs("rs_zapret_core", z_core.suffixes, z_core.exact));
	add_rs(build_domain_rs("rs_direct", direct_domains, null));
	add_rs(build_domain_rs("rs_proxy", proxy_domains, null));
	add_rs(build_domain_rs("rs_tg_dom", common.TG_DOMAINS, null));
	add_rs({ tag: "rs_tg", type: "inline", rules: [{ ip_cidr: common.TG_CIDRS }, { domain_suffix: common.TG_DOMAINS }] });
	if (length(direct_ips) > 0) add_rs({ tag: "rs_ru_ip", type: "inline", rules: [{ ip_cidr: direct_ips }] });

	let rules = [
		{ inbound: ["mixed-bench"], outbound: "Bench" },
		{ inbound: ["mixed-in"], outbound: "VPN" },
		{ action: "sniff" },
		{ protocol: "dns", action: "hijack-dns" },
		{ ip_is_private: true, outbound: "direct-nozapret" },
		{ protocol: "bittorrent", outbound: "direct-nozapret" },
		{ inbound: ["tproxy-of-in", "tproxy-of-udp-in"], outbound: "VPN" }
	];

	let dev_selectors_added = {}, devs = dev_data.devices || {};
	if (MODE != "direct" || has_dev_override) {
		for (let mac, d in devs) {
			let ip = d?.ip;
			if (!ip || !common.is_valid_ipv4(ip)) continue;
			let is_override = (d.vpn != "off" && (d.vpn_mode in ["all", "blacklist", "whitelist"]));
			if (MODE == "direct" && !is_override) {
				if (d.zapret == "off") push(rules, { source_ip_cidr: [ip + "/32"], outbound: "direct-nozapret" });
				continue;
			}
			if (d.vpn == "off") continue;

			let sel_tag = "DEV_" + replace(ip, ".", "_");
			if (!dev_selectors_added[sel_tag]) {
				dev_selectors_added[sel_tag] = true;
				let dchoices = ["VPN"];
				for (let vc in vpn_choices) push(dchoices, vc);
				push(outbounds, {
					type: "selector", tag: sel_tag, outbounds: dchoices,
					default: (d.vpn_target in dchoices) ? d.vpn_target : "VPN",
					interrupt_exist_connections: false
				});
			}

			let dev_dir = (d.zapret == "off") ? "direct-nozapret" : "direct";
			let dmode = (d.vpn_mode in ["all", "blacklist", "whitelist"]) ? d.vpn_mode : MODE;
			let src = [ip + "/32"];
			let dev_zapret_eff = (ZAPRET_EN && zapret_running && !zapret_fallback_vpn && d.zapret != "off" && z_has_domains);
			let dev_zapret_core_eff = (ZAPRET_EN && zapret_running && !zapret_fallback_vpn && d.zapret != "off" && z_core.has);
			let dev_zapret_dc_eff = (ZAPRET_EN && zapret_running && !zapret_fallback_vpn && d.zapret != "off" && ZAPRET_DC);
			let dev_tgws_eff = (TGWS_ON && !tgws_fallback_vpn && d.tgws != "off");

			if (!dev_tgws_eff) push(rules, { source_ip_cidr: src, rule_set: ["rs_tg"], outbound: sel_tag });

			// vpn_mode == "all": NEVER offload broad Zapret2 CDN rules (only explicit YT/DC core when zapret=on)
			if (dmode == "all") {
				if (dev_zapret_core_eff && rs_has.rs_zapret_core) push_rs_route(rules, src, "rs_zapret_core", "direct", QUIC_MODE == "reject");
				if (QUIC_MODE == "reject") push(rules, { source_ip_cidr: src, protocol: "quic", action: "reject" });
				push(rules, { source_ip_cidr: src, outbound: sel_tag });
				continue;
			}

			if (dev_zapret_eff && rs_has.rs_zapret) push_rs_route(rules, src, "rs_zapret", "direct", QUIC_MODE == "reject");
			else if (dmode == "whitelist" && zapret_fallback_vpn && d.zapret != "off" && rs_has.rs_zapret) {
				push_rs_route(rules, src, "rs_zapret", sel_tag, QUIC_MODE == "reject");
			}

			if (dmode == "blacklist") {
				if (rs_has.rs_ru_ip) push(rules, { source_ip_cidr: src, rule_set: ["rs_ru_ip"], outbound: dev_dir });
				if (rs_has.rs_direct) push(rules, { source_ip_cidr: src, rule_set: ["rs_direct"], outbound: dev_dir });
				if (QUIC_MODE == "reject") push(rules, { source_ip_cidr: src, protocol: "quic", action: "reject" });
				push(rules, { source_ip_cidr: src, outbound: sel_tag });
			} else {
				if (!dev_zapret_dc_eff && (proxy_has_discord || (zapret_fallback_vpn && d.zapret != "off" && ZAPRET_DC))) {
					push(rules, { source_ip_cidr: src, ip_cidr: DC_VOICE_CIDRS, outbound: sel_tag });
					push(rules, { source_ip_cidr: src, network: "udp", port_range: ["19294:19344", "50000:65535"], outbound: sel_tag });
				}
				if (rs_has.rs_proxy) push_rs_route(rules, src, "rs_proxy", sel_tag, QUIC_MODE == "reject");
				push(rules, { source_ip_cidr: src, outbound: dev_dir });
			}
		}

		if (!glob_tgws_eff) push(rules, { rule_set: ["rs_tg"], outbound: "VPN" });
		if (MODE == "all") {
			if (glob_zapret_eff && z_core.has && rs_has.rs_zapret_core) push_rs_route(rules, null, "rs_zapret_core", "direct", QUIC_MODE == "reject");
			if (QUIC_MODE == "reject") push(rules, { protocol: "quic", action: "reject" });
		} else {
			if (glob_zapret_eff && rs_has.rs_zapret) push_rs_route(rules, null, "rs_zapret", "direct", QUIC_MODE == "reject");
			else if (MODE == "whitelist" && zapret_fallback_vpn && rs_has.rs_zapret) push_rs_route(rules, null, "rs_zapret", "VPN", QUIC_MODE == "reject");
			if (MODE == "blacklist") {
				if (rs_has.rs_ru_ip) push(rules, { rule_set: ["rs_ru_ip"], outbound: "direct" });
				if (rs_has.rs_direct) push(rules, { rule_set: ["rs_direct"], outbound: "direct" });
				if (QUIC_MODE == "reject") push(rules, { protocol: "quic", action: "reject" });
			} else if (MODE == "whitelist") {
				if (!zapret_dc_eff && (proxy_has_discord || (zapret_fallback_vpn && ZAPRET_DC))) {
					push(rules, { ip_cidr: DC_VOICE_CIDRS, outbound: "VPN" });
					push(rules, { network: "udp", port_range: ["19294:19344", "50000:65535"], outbound: "VPN" });
				}
				if (rs_has.rs_proxy) push_rs_route(rules, null, "rs_proxy", "VPN", QUIC_MODE == "reject");
			}
		}
	} else {
		for (let mac, d in devs) {
			if (d?.ip && common.is_valid_ipv4(d.ip) && d.zapret == "off") {
				push(rules, { source_ip_cidr: [d.ip + "/32"], outbound: "direct-nozapret" });
			}
		}
	}

	let final_ob = (MODE == "whitelist" || MODE == "direct") ? "direct" : "VPN";
	let local_dns = isp_info.available ? "dns_ru" : "dns_direct";
	let has_dev_all = false, has_dev_all_or_bl = false;
	for (let mac, d in devs) {
		if (!d || !common.is_valid_ipv4(d.ip) || d.vpn == "off") continue;
		if (d.vpn_mode == "all") { has_dev_all = true; has_dev_all_or_bl = true; }
		else if (d.vpn_mode == "blacklist") has_dev_all_or_bl = true;
	}

	// DNS routing: resolve rs_zapret via unpoisoned dns_vpn (never Russian ISP DNS); avoid ISP DNS leaks when vpn_mode=all exists
	let final_dns = "dns_vpn", dns_rules = [];
	if (rs_has.rs_zapret) push(dns_rules, { rule_set: ["rs_zapret"], server: "dns_vpn" });
	if (!glob_tgws_eff && (MODE == "whitelist" || MODE == "direct")) push(dns_rules, { rule_set: ["rs_tg_dom"], server: "dns_vpn" });
	if (MODE == "all" || has_dev_all) {
		final_dns = "dns_vpn";
	} else if (MODE == "blacklist") {
		final_dns = "dns_vpn";
		if (rs_has.rs_direct) push(dns_rules, { rule_set: ["rs_direct"], server: local_dns });
	} else if (MODE == "whitelist") {
		if (rs_has.rs_proxy) push(dns_rules, { rule_set: ["rs_proxy"], server: "dns_vpn" });
		if (rs_has.rs_direct) push(dns_rules, { rule_set: ["rs_direct"], server: local_dns });
		push(dns_rules, { domain_suffix: RU_TLDS, server: local_dns });
		final_dns = has_dev_all_or_bl ? "dns_vpn" : local_dns;
	} else if (MODE == "direct") {
		if (rs_has.rs_proxy) push(dns_rules, { rule_set: ["rs_proxy"], server: "dns_vpn" });
		if (rs_has.rs_direct) push(dns_rules, { rule_set: ["rs_direct"], server: local_dns });
		if (has_dev_all_or_bl) { push(dns_rules, { domain_suffix: RU_TLDS, server: local_dns }); final_dns = "dns_vpn"; }
		else final_dns = local_dns;
	}

	let cfg = {
		log: { level: "warn", timestamp: false },
		dns: {
			strategy: "ipv4_only",
			servers: [
				{ tag: "dns_ru", type: "udp", server: ISP_DNS, detour: "direct-nozapret" },
				{ tag: "dns_direct", type: "udp", server: "1.1.1.1", detour: "direct-nozapret" },
				{ tag: "dns_vpn", type: "udp", server: "1.1.1.1", detour: "VPN" },
				{ tag: "dns_vpn_fb", type: "udp", server: "8.8.8.8", detour: "VPN" }
			],
			rules: dns_rules,
			final: final_dns
		},
		inbounds: [
			{ type: "direct", tag: "dns-in", listen: "127.0.0.1", listen_port: 5354 },
			{ type: "tproxy", tag: "tproxy-in", listen: "127.0.0.1", listen_port: 7893, network: "tcp" },
			{ type: "tproxy", tag: "tproxy-udp-in", listen: "127.0.0.1", listen_port: 7893, network: "udp" },
			{ type: "tproxy", tag: "tproxy-of-in", listen: "127.0.0.1", listen_port: 7894, network: "tcp" },
			{ type: "tproxy", tag: "tproxy-of-udp-in", listen: "127.0.0.1", listen_port: 7894, network: "udp" },
			{ type: "mixed", tag: "mixed-in", listen: "127.0.0.1", listen_port: 10808 },
			{ type: "mixed", tag: "mixed-bench", listen: "127.0.0.1", listen_port: 10809 }
		],
		outbounds: outbounds,
		route: { default_domain_resolver: local_dns, rule_set: rule_sets, rules: rules, final: final_ob },
		experimental: {
			cache_file: { enabled: true, path: "/tmp/sing-box-cache.db" },
			clash_api: { external_controller: "127.0.0.1:9090", secret: clash.read_secret(), default_mode: "rule" }
		}
	};

	let meta = {
		ok: true, valid: true, changed: false, empty: false, mode: MODE, quic: QUIC_MODE,
		vpn_enabled: !!st.vpn_enabled, need_vpn: need_vpn, has_dev_override: has_dev_override,
		tgws_enabled: TGWS_ON, tgws_fallback_vpn: tgws_fallback_vpn,
		zapret_fallback_vpn: zapret_fallback_vpn, zapret_running: zapret_running,
		zapret_youtube: ZAPRET_YT, zapret_discord: ZAPRET_DC, zapret_dc_eff: zapret_dc_eff,
		wl_dc_need: wl_dc_need, isp_dns: ISP_DNS, servers: length(all_tags)
	};

	if (!fs.stat("/etc/sing-box")) fs.mkdir("/etc/sing-box", 0o755);
	let new_json = sprintf("%J\n", cfg);
	if (fs.readfile(common.SINGBOX_CFG) === new_json) return meta;

	let tmp_cfg = "/etc/sing-box/config.json.new." + (util.random_hex(4) || "0");
	if (!util.atomic_write_text(tmp_cfg, new_json, 0o600)) {
		return { ok: false, valid: false, changed: false, empty: false, err: "Failed to write temp config file" };
	}
	let chk = common.sh_exec("GOMEMLIMIT=36MiB GOGC=20 /usr/bin/sing-box check --disable-color -c " + common.shell_quote(tmp_cfg) + " 2>&1");
	if (chk.code != 0) {
		fs.unlink(tmp_cfg);
		return { ok: false, valid: false, changed: false, empty: false, err: trim(chk.out) || "sing-box check failed" };
	}
	if (!fs.rename(tmp_cfg, common.SINGBOX_CFG)) {
		fs.unlink(tmp_cfg);
		return { ok: false, valid: false, changed: false, empty: false, err: "Failed to install validated sing-box config" };
	}
	fs.chmod(common.SINGBOX_CFG, 0o600);
	meta.changed = true;
	return meta;
};
