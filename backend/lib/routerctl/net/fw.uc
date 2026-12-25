// Single-VM nftables + zero-gap ip rule + zero-blip dnsmasq serversfile SIGHUP manager
import * as fs from "fs";
import * as util from "/usr/lib/routerctl/core/util.uc";
import * as lock from "/usr/lib/routerctl/core/lock.uc";
import * as instance from "/usr/lib/routerctl/core/instance.uc";
import * as common from "/usr/lib/routerctl/common.uc";

const DIRECT_IPS_FILE  = "/etc/routerctl/lists/direct-ips.txt";
const OF_CARRIERS_FILE = "/etc/openflux/carrier-ips.txt";
const OF_STATE_BAK     = "/etc/openflux/state.json";
const DNS_SERVERS_FILE = "/tmp/routerctl-dns.servers";
const RESOLV_AUTO      = "/tmp/resolv.conf.d/resolv.conf.auto";
const OPENFLUX_UID     = 65500;
const DC_VOICE_CIDRS   = "66.22.192.0/18";
const PRIV_BYPASS_SET  = "{ 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 240.0.0.0/4 }";
const TG_WEB_IPS       = join(", ", common.TG_WEB_IPS);
const TG_RAW_CIDRS     = "91.105.192.0/23, 91.108.4.0/22, 91.108.8.0/22, 91.108.12.0/22, 91.108.16.0/22, 91.108.20.0/22, 91.108.56.0/22, 95.161.76.100/32, 149.154.160.0/20, 185.76.151.0/24";

function nft_apply(lines) {
	let dir = util.ensure_dir(util.RUN_DIR + "/tmp", util.MODE_DIR_700) || "/tmp";
	let tmp = dir + "/fw_" + (util.random_hex(4) || "0") + ".nft";
	if (!util.atomic_write_text(tmp, join("\n", lines) + "\n", 0o600)) return false;
	let r = common.sh_exec("nft -f " + common.shell_quote(tmp) + " 2>&1");
	fs.unlink(tmp);
	if (r.code != 0) util.syslog("routerctl-fw", "err", "nft -f failed: " + trim(r.out));
	return (r.code == 0);
}

function read_valid_cidrs(path) {
	let out = [];
	for (let ln in split(fs.readfile(path) || "", "\n")) {
		ln = trim(replace(replace(ln, "\r", ""), /#.*/, ""));
		if (ln && common.is_valid_ip_or_cidr(ln)) push(out, ln);
	}
	return join(", ", out);
}

function check_q300() {
	for (let ln in split(fs.readfile("/proc/net/netfilter/nfnetlink_queue") || "", "\n")) {
		let p = split(trim(ln), /\s+/);
		if (length(p) >= 2 && p[0] == "300" && match(p[1], /^[0-9]+$/) && fs.stat("/proc/" + p[1])) return true;
	}
	return false;
}

export function ports_ready() {
	let tcp = fs.readfile("/proc/net/tcp") || "";
	for (let h in ["14EA", "1ED5", "1ED6", "2A38"]) {
		if (index(tcp, "0100007F:" + h + " 00000000:0000 0A") < 0) return false;
	}
	let udp = fs.readfile("/proc/net/udp") || "";
	for (let h in ["14EA", "1ED5", "1ED6"]) {
		if (index(udp, "0100007F:" + h + " ") < 0) return false;
	}
	return true;
};

export function wait_ports(timeout_ms) {
	let limit = int(timeout_ms || 25000);
	for (let waited = 0; waited <= limit; waited += 250) {
		if (ports_ready()) return true;
		sleep(250);
	}
	util.syslog("routerctl-fw", "err", sprintf("sing-box sockets (5354/7893/7894/10808 TCP+UDP) failed to bind within %dms", limit));
	return false;
};

function read_ctx(force_vpn_off) {
	let st = common.load_state();
	let sv = common.load_servers();
	let dv = common.load_devices();
	let hl = common.load_json(common.HEALTH_FILE, {}) || {};
	let ofb = common.load_json(OF_STATE_BAK, {}) || {};

	let mode = (st.mode in ["all", "blacklist", "whitelist", "direct"]) ? st.mode : "blacklist";
	let vpn_en = force_vpn_off ? false : (st.vpn_enabled !== false);
	let vpn_paused = !!st.vpn_failover_paused;
	let tgws_en = (st.tgws_enabled !== false);
	let tgws_fb = !!(hl?.fallback?.tgws_vpn || hl?.tgws_fallback_vpn);
	let z_en = (st.zapret_enabled !== false);
	let z_dc = (st.zapret_discord !== false);
	let z_fb = !!(hl?.fallback?.zapret_vpn || hl?.zapret_fallback_vpn);
	let of_en = ("openflux_enabled" in st) ? !!st.openflux_enabled : !!ofb.openflux_enabled;
	let of_eg = (st.openflux_egress in ["vpn", "direct"]) ? st.openflux_egress : ((ofb.openflux_egress in ["vpn", "direct"]) ? ofb.openflux_egress : "vpn");
	let scnt = (type(sv?.servers) == "array") ? length(sv.servers) : 0;

	let px_dc = false;
	for (let pd in (common.read_list("p") || [])) {
		let d = lc(trim(pd));
		if (d == "discord.com" || d == "discord.gg" || d == "discordapp.com" || d == "discord.media") { px_dc = true; break; }
	}

	let sets = { no_vpn: [], vpn_all: [], vpn_udp: [], vpn_wl: [], vpn_ov: [], no_zapret: [], no_tgws: [] };
	for (let mac, d in (dv?.devices || {})) {
		let ip = d?.ip;
		if (!ip || !common.is_valid_ipv4(ip)) continue;
		if (d.vpn == "off") push(sets.no_vpn, ip);
		else {
			if (d.vpn_mode == "all") push(sets.vpn_all, ip);
			if (d.vpn_mode == "all" || d.vpn_mode == "blacklist") push(sets.vpn_udp, ip);
			if (d.vpn_mode == "whitelist") push(sets.vpn_wl, ip);
			if (d.vpn_mode in ["all", "blacklist", "whitelist"]) push(sets.vpn_ov, ip);
		}
		if (d.zapret == "off") push(sets.no_zapret, ip);
		if (d.tgws == "off") push(sets.no_tgws, ip);
	}

	let has_ov = (length(sets.vpn_ov) > 0);
	let tproxy = (vpn_en && !vpn_paused && scnt > 0 && (mode != "direct" || has_ov || (of_en && of_eg == "vpn")));
	let lan_ip = instance.get_lan_ip();
	let lan_iface = instance.get_lan_iface();
	let wan_dev = instance.get_wan_dev();
	return {
		mode: mode, vpn_en: vpn_en, vpn_paused: vpn_paused, tgws_en: tgws_en, tgws_fb: tgws_fb,
		z_dc_eff: (z_en && check_q300() && z_dc && !z_fb), wl_dc_need: (px_dc || (z_fb && z_dc)),
		of_en: of_en, of_eg: of_eg, tproxy: tproxy,
		lan_ip: lan_ip, lan_iface: lan_iface, wan_dev: wan_dev,
		has_bypass: (length(sets.no_zapret) > 0 || length(sets.no_tgws) > 0), sets: sets
	};
}

function valid_net_ctx(ctx) {
	return (common.is_valid_ipv4(ctx?.lan_ip) &&
		!!match(ctx?.lan_iface || "", /^[A-Za-z0-9_.:-]{1,15}$/) &&
		!!match(ctx?.wan_dev || "", /^[A-Za-z0-9_.:-]{1,15}$/));
}

function find_real_dnsmasq_pids() {
	let out = [];
	for (let pid in common.find_pids("dnsmasq")) {
		let cmd = fs.readfile("/proc/" + pid + "/cmdline") || "";
		if (substr(cmd, 0, 17) == "/usr/sbin/dnsmasq") push(out, pid);
	}
	return out;
}

export function hup_dnsmasq() {
	let pids = find_real_dnsmasq_pids();
	if (length(pids) == 0) return false;
	for (let pid in pids) common.sh_exec("kill -HUP " + pid + " 2>/dev/null || true");
	return true;
};

function dnsmasq_has_serversfile_mount() {
	for (let pid in find_real_dnsmasq_pids()) {
		if (index(fs.readfile("/proc/" + pid + "/mountinfo") || "", "routerctl-dns.servers") >= 0) return true;
	}
	return false;
}

function write_dns_servers_and_hup(content) {
	let changed = (fs.readfile(DNS_SERVERS_FILE) !== content);
	let mounted = dnsmasq_has_serversfile_mount();
	if (changed || !fs.stat(DNS_SERVERS_FILE)) {
		// In-place write preserves inode so ujail single-file bind-mount sees new servers immediately on SIGHUP
		let f = fs.stat(DNS_SERVERS_FILE) ? fs.open(DNS_SERVERS_FILE, "r+") : fs.open(DNS_SERVERS_FILE, "w", 0o644);
		if (!f) return false;
		f.seek(0);
		let w = f.write(content);
		f.truncate(length(content));
		let fl = f.flush(), cl = f.close();
		fs.chmod(DNS_SERVERS_FILE, 0o644);
		if (w == null || int(w) != length(content) || fl !== true || cl !== true) return false;
	}
	for (let dn in (fs.lsdir("/tmp") || [])) {
		if (match(dn, /^dnsmasq\.[^\/]+\.d$/)) {
			let leg = "/tmp/" + dn + "/99-vpn-dns.conf";
			if (fs.stat(leg)) fs.unlink(leg);
		}
	}
	if (!mounted) { common.sh_exec("/etc/init.d/dnsmasq restart >/dev/null 2>&1 || true"); return true; }
	if (changed) hup_dnsmasq();
	return true;
}

function do_dns_up() { return write_dns_servers_and_hup("server=127.0.0.1#5354\n"); }

function do_dns_down() {
	let ips = [];
	for (let ln in split(fs.readfile(RESOLV_AUTO) || "", "\n")) {
		let m = match(trim(ln), /^nameserver\s+([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)/);
		if (m && common.is_valid_ipv4(m[1]) && m[1] != "127.0.0.1" && !(m[1] in ips)) push(ips, m[1]);
	}
	if (length(ips) == 0) ips = ["77.88.8.8", "1.1.1.1"];
	let lines = [];
	for (let ip in ips) push(lines, "server=" + ip);
	return write_dns_servers_and_hup(join("\n", lines) + "\n");
}

function sync_ip_rule(enable) {
	let r = common.sh_exec("ip -4 rule show 2>/dev/null").out || "";
	let has100 = !!match(r, /(^|\n)100:.*fwmark 0x1\b.*lookup 100\b/);
	if (enable) {
		if (!has100) common.sh_exec("ip -4 rule add fwmark 1 lookup 100 pref 100 2>/dev/null");
		common.sh_exec("ip -4 route replace local default dev lo table 100 2>/dev/null");
	} else {
		if (has100 || index(r, "fwmark 0x1") >= 0) common.sh_exec("while ip -4 rule del fwmark 1 table 100 2>/dev/null; do :; done");
		common.sh_exec("ip -4 route flush table 100 2>/dev/null || true");
	}
}

function emit_of_rules(out, ctx) {
	push(out, sprintf('add rule inet singbox of_dns_nat meta skuid %d ip daddr != { 127.0.0.0/8, %s } ip daddr != @of_carrier_ips meta l4proto { tcp, udp } th dport 53 counter dnat ip to %s:53 comment "openflux:dns-hijack"', OPENFLUX_UID, ctx.lan_ip, ctx.lan_ip));
	push(out, sprintf("add rule inet singbox of_output meta skuid != %d return", OPENFLUX_UID));
	push(out, "add rule inet singbox of_output meta mark == 0x00000100 return");
	push(out, "add rule inet singbox of_output meta mark == 0x40000000 return");
	push(out, "add rule inet singbox of_output ip daddr " + PRIV_BYPASS_SET + " return");
	push(out, 'add rule inet singbox of_output ip daddr @of_carrier_ips meta mark set 0x40000000 counter return comment "openflux:carriers-direct"');
	push(out, "add rule inet singbox of_output meta l4proto { tcp, udp } th dport 53 return");
	if (ctx.of_eg == "vpn" && ctx.tproxy) {
		push(out, 'add rule inet singbox of_output meta l4proto tcp counter meta mark set 0x00000001 comment "openflux:egress-vpn-tcp"');
		push(out, 'add rule inet singbox of_output meta l4proto udp udp dport != { 53, 67, 68, 123 } counter meta mark set 0x00000001 comment "openflux:egress-vpn-udp"');
	}
}

function emit_wl_dc_voice(out, ctx, src_expr) {
	if (!ctx.wl_dc_need) return;
	let pfx = src_expr ? (src_expr + " ") : "";
	push(out, sprintf('add rule inet singbox prerouting %smeta l4proto udp ct mark & 0x00000400 != 0 counter meta mark set 1 tproxy ip to 127.0.0.1:7893 accept comment "vpn:dc-voice-wl-est"', pfx));
	push(out, sprintf('add rule inet singbox prerouting %sudp dport { 19294-19344, 50000-65535 } udp length == 82 @ih,0,32 0x00010046 add @dc_voice_dyn { ip daddr } ct mark set ct mark | 0x00000400 counter meta mark set 1 tproxy ip to 127.0.0.1:7893 accept comment "vpn:dc-voice-wl-disc"', pfx));
	push(out, sprintf('add rule inet singbox prerouting %sudp dport { 19294-19344, 50000-65535 } ip daddr @dc_voice_dyn ct mark set ct mark | 0x00000400 counter meta mark set 1 tproxy ip to 127.0.0.1:7893 accept comment "vpn:dc-voice-wl-dyn"', pfx));
	push(out, sprintf('add rule inet singbox prerouting %sudp dport { 19294-19344, 50000-65535 } ip daddr @dc_voice_ip ct mark set ct mark | 0x00000400 counter meta mark set 1 tproxy ip to 127.0.0.1:7893 accept comment "vpn:dc-voice-wl"', pfx));
}

function do_fw_up(ctx) {
	if (!valid_net_ctx(ctx)) {
		util.syslog("routerctl-fw", "err", "Refusing to apply nftables with invalid network context");
		return false;
	}
	sync_ip_rule(ctx.tproxy);
	let s = ctx.sets;
	let out = [
		"add table inet singbox", "delete table inet singbox", "add table inet singbox",
		"add set inet singbox no_zapret_src { type ipv4_addr; }"
	];
	if (length(s.no_zapret) > 0) push(out, "add element inet singbox no_zapret_src { " + join(", ", s.no_zapret) + " }");
	push(out, "add chain inet singbox zapret_bypass { type filter hook forward priority -5; policy accept; }");
	push(out, "add rule inet singbox zapret_bypass ip saddr @no_zapret_src meta mark set meta mark | 0x40000000");
	push(out, "add chain inet singbox zapret_ct_mark { type filter hook postrouting priority 95; policy accept; }");
	push(out, sprintf('add rule inet singbox zapret_ct_mark oifname "%s" meta mark & 0x60000000 == 0x40000000 ct state != untracked ct mark set ct mark | 0x08000000 counter comment "zapret:mark-skip-ct"', ctx.wan_dev));
	push(out, "add chain inet singbox zapret_reply_bypass { type filter hook prerouting priority -105; policy accept; }");
	push(out, sprintf('add rule inet singbox zapret_reply_bypass iifname "%s" ct mark & 0x08000000 != 0 meta mark set meta mark | 0x40000000 counter comment "zapret:skip-reply"', ctx.wan_dev));

	if (ctx.tgws_en) {
		push(out, "add set inet singbox no_tgws_src { type ipv4_addr; }");
		if (length(s.no_tgws) > 0) push(out, "add element inet singbox no_tgws_src { " + join(", ", s.no_tgws) + " }");
		push(out, "add set inet singbox tg_ip { type ipv4_addr; flags interval; auto-merge; }");
		push(out, "add element inet singbox tg_ip { " + TG_RAW_CIDRS + " }");
		push(out, "delete element inet singbox tg_ip { " + TG_WEB_IPS + " }");
		push(out, "add set inet singbox tg_web_ip { type ipv4_addr; }");
		push(out, "add element inet singbox tg_web_ip { " + TG_WEB_IPS + " }");
		push(out, "add chain inet singbox tgws_bypass { type filter hook prerouting priority -95; policy accept; }");
		push(out, sprintf('add rule inet singbox tgws_bypass iifname "%s" meta l4proto tcp ip daddr @tg_web_ip meta mark == 0x0 meta mark set 0x02000000 counter comment "exclude-tg-web"', ctx.lan_iface));
		push(out, sprintf('add rule inet singbox tgws_bypass iifname "%s" ip saddr @no_tgws_src meta l4proto tcp ip daddr @tg_ip meta mark == 0x0 meta mark set 0x02000000 counter comment "exclude-no-tgws"', ctx.lan_iface));
	}

	let of_cidrs = read_valid_cidrs(OF_CARRIERS_FILE);
	push(out, "add set inet singbox of_carrier_ips { type ipv4_addr; flags interval; auto-merge; }");
	if (of_cidrs) push(out, "add element inet singbox of_carrier_ips { " + of_cidrs + " }");
	push(out, "add chain inet singbox of_dns_nat { type nat hook output priority -100; policy accept; }");
	push(out, "add chain inet singbox of_output { type route hook output priority mangle; policy accept; }");

	if (ctx.tproxy) {
		let ru_cidrs = read_valid_cidrs(DIRECT_IPS_FILE);
		push(out, "add set inet singbox ru_ip { type ipv4_addr; flags interval; auto-merge; }");
		if (ru_cidrs) push(out, "add element inet singbox ru_ip { " + ru_cidrs + " }");
		push(out, "add set inet singbox dc_voice_ip { type ipv4_addr; flags interval; auto-merge; }");
		push(out, "add element inet singbox dc_voice_ip { " + DC_VOICE_CIDRS + " }");
		push(out, "add set inet singbox dc_voice_dyn { type ipv4_addr; size 4096; flags dynamic, timeout; timeout 30m; }");
		for (let kv in [["no_vpn_src", s.no_vpn], ["vpn_all_src", s.vpn_all], ["vpn_udp_src", s.vpn_udp], ["vpn_wl_src", s.vpn_wl], ["vpn_override_src", s.vpn_ov]]) {
			push(out, "add set inet singbox " + kv[0] + " { type ipv4_addr; }");
			if (length(kv[1]) > 0) push(out, "add element inet singbox " + kv[0] + " { " + join(", ", kv[1]) + " }");
		}

		push(out, "add chain inet singbox dns_hijack { type nat hook prerouting priority -100; policy accept; }");
		push(out, sprintf('add rule inet singbox dns_hijack iifname "%s" ip daddr != { 127.0.0.0/8, %s } meta l4proto { tcp, udp } th dport 53 counter dnat ip to %s:53 comment "dns:hijack-lan"', ctx.lan_iface, ctx.lan_ip, ctx.lan_ip));

		push(out, "add chain inet singbox prerouting { type filter hook prerouting priority mangle; policy accept; }");
		push(out, 'add rule inet singbox prerouting iifname "lo" meta mark == 0x00000001 meta l4proto { tcp, udp } tproxy ip to 127.0.0.1:7894 accept comment "openflux:tproxy-vpn"');
		push(out, sprintf('add rule inet singbox prerouting iifname != "%s" return', ctx.lan_iface));
		push(out, "add rule inet singbox prerouting meta mark == 0x00000100 return");
		push(out, "add rule inet singbox prerouting ct status dnat return");
		push(out, "add rule inet singbox prerouting fib daddr type local return");
		push(out, "add rule inet singbox prerouting ip daddr " + PRIV_BYPASS_SET + " return");
		push(out, 'add rule inet singbox prerouting meta l4proto { tcp, udp } th dport 53 return comment "dns:to-hijack"');

		if (ctx.tgws_en && !ctx.tgws_fb) {
			push(out, 'add rule inet singbox prerouting ip saddr != @no_tgws_src meta l4proto tcp ip daddr @tg_ip counter return comment "tgws:active"');
			push(out, "add rule inet singbox prerouting ip saddr @no_vpn_src return");
		} else if (ctx.tgws_en && ctx.tgws_fb) {
			push(out, 'add rule inet singbox prerouting ip saddr @no_vpn_src return comment "tgws:fallback-vpn"');
		} else {
			push(out, 'add rule inet singbox prerouting ip saddr @no_vpn_src return comment "tgws:off"');
		}

		if (ctx.z_dc_eff) {
			let zsrc = "ip saddr != @no_zapret_src ip saddr != @vpn_all_src";
			push(out, sprintf('add rule inet singbox prerouting %s meta l4proto udp ct mark & 0x00000200 != 0 counter return comment "zapret:dc-voice-est"', zsrc));
			push(out, sprintf('add rule inet singbox prerouting %s udp dport { 19294-19344, 50000-65535 } udp length == 82 @ih,0,32 0x00010046 add @dc_voice_dyn { ip daddr } ct mark set ct mark | 0x00000200 counter return comment "zapret:dc-voice-disc"', zsrc));
			push(out, sprintf('add rule inet singbox prerouting %s udp dport { 19294-19344, 50000-65535 } ip daddr @dc_voice_ip udp length >= 28 @ih,32,32 0x2112a442 @ih,0,2 0 @ih,30,2 0 ct mark set ct mark | 0x00000200 counter return comment "zapret:dc-voice-stun"', zsrc));
			push(out, sprintf('add rule inet singbox prerouting %s udp dport { 19294-19344, 50000-65535 } ip daddr @dc_voice_dyn udp length >= 28 @ih,32,32 0x2112a442 @ih,0,2 0 @ih,30,2 0 ct mark set ct mark | 0x00000200 counter return comment "zapret:dc-voice-stun-dyn"', zsrc));
			push(out, sprintf('add rule inet singbox prerouting %s udp dport { 19294-19344, 50000-65535 } ip daddr @dc_voice_dyn ct mark set ct mark | 0x00000200 counter return comment "zapret:dc-voice-dyn"', zsrc));
			push(out, sprintf('add rule inet singbox prerouting %s udp dport { 19294-19344, 50000-65535 } ip daddr @dc_voice_ip ct mark set ct mark | 0x00000200 counter return comment "zapret:dc-voice-cidr"', zsrc));
		}

		if (ctx.mode == "direct") {
			push(out, "add rule inet singbox prerouting ip saddr != @vpn_override_src return");
			push(out, 'add rule inet singbox prerouting meta l4proto tcp meta mark set 1 tproxy ip to 127.0.0.1:7893 accept comment "mode:direct-override"');
			push(out, "add rule inet singbox prerouting ip saddr @vpn_udp_src meta l4proto udp th dport != { 53, 67, 68, 123 } meta mark set 1 tproxy ip to 127.0.0.1:7893 accept");
			emit_wl_dc_voice(out, ctx, ctx.z_dc_eff ? "ip saddr @vpn_wl_src ip saddr @no_zapret_src" : "ip saddr @vpn_wl_src");
			push(out, "add rule inet singbox prerouting meta l4proto udp th dport 443 meta mark set 1 tproxy ip to 127.0.0.1:7893 accept");
		} else if (ctx.mode == "all" || ctx.mode == "blacklist") {
			if (ctx.mode == "blacklist") push(out, "add rule inet singbox prerouting ip saddr != @vpn_all_src ip daddr @ru_ip return");
			push(out, sprintf('add rule inet singbox prerouting meta l4proto tcp meta mark set 1 tproxy ip to 127.0.0.1:7893 accept comment "mode:%s"', ctx.mode));
			emit_wl_dc_voice(out, ctx, ctx.z_dc_eff ? "ip saddr @vpn_wl_src ip saddr @no_zapret_src" : "ip saddr @vpn_wl_src");
			push(out, "add rule inet singbox prerouting ip saddr @vpn_wl_src meta l4proto udp th dport != 443 return");
			push(out, "add rule inet singbox prerouting meta l4proto udp th dport != { 53, 67, 68, 123 } meta mark set 1 tproxy ip to 127.0.0.1:7893 accept");
		} else {
			push(out, 'add rule inet singbox prerouting meta l4proto tcp meta mark set 1 tproxy ip to 127.0.0.1:7893 accept comment "mode:whitelist"');
			push(out, "add rule inet singbox prerouting ip saddr @vpn_udp_src meta l4proto udp th dport != { 53, 67, 68, 123 } meta mark set 1 tproxy ip to 127.0.0.1:7893 accept");
			emit_wl_dc_voice(out, ctx, ctx.z_dc_eff ? "ip saddr @no_zapret_src" : "");
			push(out, "add rule inet singbox prerouting meta l4proto udp th dport 443 meta mark set 1 tproxy ip to 127.0.0.1:7893 accept");
		}
	}
	emit_of_rules(out, ctx);
	return nft_apply(out);
}

function do_fw_down() {
	common.sh_exec("nft delete table inet singbox 2>/dev/null || true");
	sync_ip_rule(false);
	return true;
}

function do_sync_devices(ctx) {
	let tbl = common.sh_exec("nft list table inet singbox 2>/dev/null");
	let has_tbl = (tbl.code == 0 && length(tbl.out) > 0);
	let has_pre = has_tbl && (index(tbl.out, "chain prerouting {") >= 0);

	// Safe sync: NEVER install unbound TPROXY when tproxy flips 0<->1 or ports aren't ready
	if (ctx.tproxy != has_pre) {
		if (has_tbl && !ctx.tproxy && index(tbl.out, "set vpn_override_src {") >= 0) nft_apply(["flush set inet singbox vpn_override_src"]);
		if (!has_tbl && !ctx.tproxy && (ctx.has_bypass || ctx.tgws_en || ctx.of_en)) return do_fw_up(ctx);
		return true;
	}
	if (!has_tbl) {
		if (ctx.tproxy && !ports_ready()) return true;
		return (ctx.tproxy || ctx.has_bypass || ctx.tgws_en || ctx.of_en) ? do_fw_up(ctx) : true;
	}

	let s = ctx.sets, out = ["flush set inet singbox no_zapret_src"];
	if (length(s.no_zapret) > 0) push(out, "add element inet singbox no_zapret_src { " + join(", ", s.no_zapret) + " }");
	if (index(tbl.out, "set no_tgws_src {") >= 0) {
		push(out, "flush set inet singbox no_tgws_src");
		if (length(s.no_tgws) > 0) push(out, "add element inet singbox no_tgws_src { " + join(", ", s.no_tgws) + " }");
	}
	if (has_pre) {
		for (let kv in [["no_vpn_src", s.no_vpn], ["vpn_all_src", s.vpn_all], ["vpn_udp_src", s.vpn_udp], ["vpn_wl_src", s.vpn_wl], ["vpn_override_src", s.vpn_ov]]) {
			if (index(tbl.out, "set " + kv[0] + " {") >= 0) {
				push(out, "flush set inet singbox " + kv[0]);
				if (length(kv[1]) > 0) push(out, "add element inet singbox " + kv[0] + " { " + join(", ", kv[1]) + " }");
			}
		}
	}
	return nft_apply(out);
}

function do_openflux_sync(ctx) {
	if (!valid_net_ctx(ctx)) {
		util.syslog("routerctl-fw", "err", "Refusing to sync openflux nftables with invalid network context");
		return false;
	}
	let tbl = common.sh_exec("nft list table inet singbox 2>/dev/null");
	let ok_tbl = (tbl.code == 0 && index(tbl.out, "chain of_output {") >= 0 && index(tbl.out, "chain of_dns_nat {") >= 0 && index(tbl.out, "set of_carrier_ips {") >= 0);
	let need_pre = (ctx.of_eg == "vpn" && ctx.tproxy);
	if (!ok_tbl || (need_pre && index(tbl.out, "chain prerouting {") < 0)) {
		if (ctx.tproxy && !ports_ready()) ctx = read_ctx(true);
		return (ctx.tproxy || ctx.has_bypass || ctx.tgws_en || ctx.of_en) ? do_fw_up(ctx) : true;
	}
	let out = ["flush chain inet singbox of_output", "flush chain inet singbox of_dns_nat"];
	emit_of_rules(out, ctx);
	return nft_apply(out);
}

function soft_fallback() {
	let c = read_ctx(true);
	do_dns_down();
	return (c.has_bypass || c.tgws_en || c.of_en || c.vpn_paused) ? do_fw_up(c) : do_fw_down();
}

export function run(cmd) {
	return lock.with_lock("fw.lock", function() {
		let ctx = read_ctx(false);
		if (cmd == "up") {
			if (!ctx.tproxy) { soft_fallback(); return 0; }
			if (wait_ports(25000)) { let ok = do_fw_up(ctx); do_dns_up(); return ok ? 0 : 1; }
			soft_fallback(); return 1;
		}
		if (cmd == "wait-sync") {
			if (!ctx.tproxy) { soft_fallback(); return 0; }
			if (wait_ports(25000)) { do_sync_devices(ctx); do_dns_up(); return 0; }
			soft_fallback(); return 1;
		}
		if (cmd == "base-up") {
			if (!fs.stat(DNS_SERVERS_FILE) || length(trim(fs.readfile(DNS_SERVERS_FILE) || "")) == 0) do_dns_down();
			return do_fw_up(read_ctx(true)) ? 0 : 1;
		}
		if (cmd == "soft-down") { soft_fallback(); return 0; }
		if (cmd == "down") { do_dns_down(); do_fw_down(); return 0; }
		if (cmd == "dns-up") return do_dns_up() ? 0 : 1;
		if (cmd == "dns-down") return do_dns_down() ? 0 : 1;
		if (cmd == "fw-only") return do_fw_up(ctx) ? 0 : 1;
		if (cmd == "sync-devices") return do_sync_devices(ctx) ? 0 : 1;
		if (cmd == "openflux-sync") return do_openflux_sync(ctx) ? 0 : 1;
		return 0;
	});
};

export function cli(argv) { return run((type(argv) == "array" && length(argv) > 0) ? argv[0] : ""); };
