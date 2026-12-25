// Thin Fast Dashboard Aggregator: 1 proc ctx, non-blocking Clash kick, ZERO drift across domains, <= 70ms SLA
import * as digest from "digest";
import * as util from "/usr/lib/routerctl/core/util.uc";
import * as store from "/usr/lib/routerctl/core/store.uc";
import * as instance from "/usr/lib/routerctl/core/instance.uc";
import * as proc from "/usr/lib/routerctl/core/proc.uc";
import * as clash from "/usr/lib/routerctl/net/clash.uc";
import * as health from "/usr/lib/routerctl/domains/health_store.uc";
import * as pool from "/usr/lib/routerctl/domains/vpn/pool.uc";
import * as devices from "/usr/lib/routerctl/domains/devices.uc";
import * as zapret from "/usr/lib/routerctl/domains/zapret/service.uc";
import * as tgws from "/usr/lib/routerctl/domains/tgws.uc";
import * as openflux from "/usr/lib/routerctl/domains/openflux.uc";
import * as sys from "/usr/lib/routerctl/domains/system.uc";

const CONN_CACHE = util.RUN_DIR + "/conn-counts.json";

export function build(ip, req_rev) {
	let clash_sock = clash.kick_proxies();
	let cc = store.read_json(CONN_CACHE, null);
	let cc_fresh = (type(cc) == "object" && (time() - int(cc.ts || 0)) <= 15 && type(cc.by_ip) == "object");
	let conn_sock = cc_fresh ? null : clash.kick_connections();
	let ctx = proc.create_ctx();

	let st = store.load_state();
	let h_raw = health.load_health();
	let sys_fast = sys.summary(true, ctx);
	let z_fast   = zapret.status(true, ctx, st, h_raw);
	let t_fast   = tgws.status(true, ctx, st, h_raw);
	let of_fast  = openflux.status(true, ctx, st);

	let proxies = clash.finish_proxies(clash_sock, 2500);
	let conn_raw = conn_sock ? clash.finish_connections_raw(conn_sock, 1000) : "";
	let live_conns = cc_fresh ? int(cc.total || 0) : -1;
	let by_ip_map = cc_fresh ? cc.by_ip : null;
	if (!cc_fresh && length(conn_raw) > 20) {
		let parts = split(conn_raw, '"sourceIP":"');
		live_conns = length(parts) - 1;
		by_ip_map = {};
		for (let i = 1; i < length(parts); i++) {
			let q = index(parts[i], '"');
			if (q > 0) { let sip = substr(parts[i], 0, q); by_ip_map[sip] = (by_ip_map[sip] || 0) + 1; }
		}
		util.ensure_dir(util.RUN_DIR, util.MODE_DIR_700);
		util.atomic_write_json(CONN_CACHE, { ts: time(), total: live_conns, by_ip: by_ip_map }, util.MODE_FIL_600, false);
	}

	let devs = devices.list_devices(proxies, ctx, by_ip_map);
	let clean_ip = replace(trim(ip || ""), /^::ffff:/i, "");
	let caller_cmac = null, dev_online = 0, has_dev_ov = false;
	for (let d in devs) {
		if (d.online) dev_online++;
		if (clean_ip && d.ip == clean_ip && d.cmac && !caller_cmac) caller_cmac = d.cmac;
		if (d.vpn != "off" && (d.vpn_mode in ["all", "blacklist", "whitelist"])) has_dev_ov = true;
	}
	let dev_overrides = devices.extract_overrides(devs);
	let pc = devices.pc_status_from_devs(st, devs);

	let ov = pool.build_overview({
		ctx: ctx, proxies: proxies, state: st,
		has_dev_override: has_dev_ov, include_subs: false, include_health: false
	});
	let cfg = instance.get_config();
	let luci_url = instance.get_luci_url(ctx);
	ctx.close();

	let h_sum = health.compact_summary(h_raw, ov.active_server || "");
	let m_last = sys.latest_metric();

	let data = {
		caller_ip: ip,
		caller_cmac: caller_cmac,
		mode: st.mode,
		quic: st.quic,
		vpn_enabled: st.vpn_enabled,
		vpn_running: ov.running,
		vpn_auto_failover: ov.vpn_auto_failover,
		vpn_failover_paused: ov.vpn_failover_paused,
		vpn_paused_server: ov.vpn_paused_server,
		vpn_paused_missing: ov.vpn_paused_missing,
		vpn_selected_server: ov.vpn_selected_server,
		vpn_effectively_active: ov.vpn_effectively_active,
		active_group: ov.active_group,
		active_server: ov.active_server,
		active_delay: ov.active_delay,
		server_count: ov.server_count,
		sub_count: ov.sub_count,
		health: h_sum,
		zapret: z_fast,
		tgws: t_fast,
		openflux: of_fast,
		pc: pc,
		devices: devs,
		devices_online: dev_online,
		devices_total: length(devs),
		device_overrides: dev_overrides,
		vpn_groups: ov.groups,
		pings: ov.pings,
		traffic: { rx_bps: m_last.rx_bps, tx_bps: m_last.tx_bps, conns: (live_conns >= 0) ? live_conns : m_last.conns, ts: m_last.ts },
		brand_name: cfg.brand_name,
		profile: cfg.profile,
		features: cfg.features,
		luci_url: luci_url,
		ram_used_mb: sys_fast.ram_used_mb,
		ram_avail_mb: sys_fast.ram_avail_mb,
		ram_total_mb: sys_fast.ram_total_mb,
		zram_used_mb: sys_fast.zram_used_mb,
		zram_total_mb: sys_fast.zram_total_mb,
		loadavg: sys_fast.loadavg,
		flash_avail: sys_fast.flash_avail,
		flash_pct: sys_fast.flash_pct,
		uptime: sys_fast.uptime,
		uptime_sec: 0
	};

	let saved_up = sys_fast.uptime_sec;
	let j0 = sprintf("%J", data);
	let rev = substr(digest.sha256(j0), 0, 12);
	if (req_rev && req_rev == rev) {
		return { unchanged: true, rev: rev };
	}
	return { raw_json: replace(j0, /"uptime_sec":\s*0\b/, '"uptime_sec": ' + saved_up), rev: rev };
};
