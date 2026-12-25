// Shared Health State Store & Canonical v2 Normalizer (zero probes/clash imports — fast for dashboard & domain GETs)
import * as util from "/usr/lib/routerctl/core/util.uc";
import * as lock from "/usr/lib/routerctl/core/lock.uc";
import * as store from "/usr/lib/routerctl/core/store.uc";
import * as jobs from "/usr/lib/routerctl/core/jobs.uc";

export const HEALTH_FILE = store.HEALTH_FILE;

function default_health() {
	return {
		updated_ts: 0, deep_last_ts: 0, vpn_degraded: false, dns_err_60s: 0, dial_err_60s: 0, degraded_ts: 0,
		fallback: { zapret_vpn: false, tgws_vpn: false, zapret_since: 0, tgws_since: 0, zapret_reason: "", tgws_reason: "" },
		tgws_cf_fallback: false, cooldowns: { zapret_retry_ts: 0, tgws_retry_ts: 0 },
		zapret: null, tgws: null, vpn: null, nodes: {}
	};
}

// Normalize a VPN node record strictly into the canonical 10-probe v2 schema (discards legacy pre-v2 6-probe records!)
export function normalize_vpn_node(v, tag) {
	if (type(v) != "object") return null;
	if (int(v.total || 0) != 10 || type(v.probes) != "object" || length(keys(v.probes)) == 0) return null;
	let srv = v.server_tag || v.active_server || v.tag || tag || "";
	return {
		server_tag: srv,
		healthy: !!(v.healthy ?? v.hard_ok),
		ts: int(v.ts || 0),
		passed: int(v.passed || 0),
		total: 10,
		core_pass: int(v.core_pass || 0),
		core_total: int(v.core_total || 3),
		ai_pass: int(v.ai_pass || 0),
		ai_total: int(v.ai_total || 6),
		openai_ok: !!v.openai_ok,
		exit_ip: v.exit_ip || "",
		exit_loc: v.exit_loc || "",
		speed_mbps: v.speed_mbps || 0,
		avg_ms: int(v.avg_ms || 0),
		failed: (type(v.failed) == "array") ? v.failed : [],
		probes: v.probes
	};
};

// Normalize TGWS deep record strictly into canonical v2 shape (drops legacy ok & duplicate checks!)
export function normalize_tgws_deep(t, cf_fallback) {
	if (type(t) != "object") return null;
	let h = !!(t.healthy ?? t.ok);
	let dcs = (type(t.dcs) == "array") ? t.dcs : [];
	return {
		healthy: h,
		full_ok: !!(t.full_ok ?? h),
		degraded: !!t.degraded,
		ok_count: int(t.ok_count || 0),
		total: int(t.total || 4),
		ts: int(t.ts || 0),
		profile: t.profile || "",
		daemon_ok: (t.daemon_ok !== false),
		nft_ok: (t.nft_ok !== false),
		iprule_ok: (t.iprule_ok !== false),
		socks_ok: (t.socks_ok !== false),
		cf_mode: !!(t.cf_mode || cf_fallback),
		direct_ws_ok: !!t.direct_ws_ok,
		avg_ms: int(t.avg_ms || 0),
		summary: t.summary || "",
		dcs: dcs,
		failed: (type(t.failed) == "array") ? t.failed : []
	};
};

// Normalize Zapret2 deep record strictly into canonical v2 shape (drops legacy ok!)
export function normalize_zapret_deep(z) {
	if (type(z) != "object") return null;
	let out = {};
	for (let k, v in z) if (k != "ok") out[k] = v;
	out.healthy = !!(z.healthy ?? z.ok);
	out.ts = int(z.ts || 0);
	out.failed = (type(z.failed) == "array") ? z.failed : [];
	return out;
};

export function load_health() {
	let raw = store.read_json(HEALTH_FILE, null), d = default_health();
	if (type(raw) != "object") return d;
	d.updated_ts = int(raw.updated_ts || 0); d.deep_last_ts = int(raw.deep_last_ts || 0);
	d.vpn_degraded = !!raw.vpn_degraded; d.dns_err_60s = int(raw.dns_err_60s || 0);
	d.dial_err_60s = int(raw.dial_err_60s || 0); d.degraded_ts = int(raw.degraded_ts || 0);
	d.tgws_cf_fallback = !!raw.tgws_cf_fallback;
	if (type(raw.fallback) == "object") {
		d.fallback = {
			zapret_vpn: !!raw.fallback.zapret_vpn, tgws_vpn: !!raw.fallback.tgws_vpn,
			zapret_since: int(raw.fallback.zapret_since || 0), tgws_since: int(raw.fallback.tgws_since || 0),
			zapret_reason: "" + (raw.fallback.zapret_reason || ""), tgws_reason: "" + (raw.fallback.tgws_reason || "")
		};
	}
	if (type(raw.cooldowns) == "object") {
		d.cooldowns = { zapret_retry_ts: int(raw.cooldowns.zapret_retry_ts || 0), tgws_retry_ts: int(raw.cooldowns.tgws_retry_ts || 0) };
	}
	d.zapret = normalize_zapret_deep(raw.zapret);
	d.tgws   = normalize_tgws_deep(raw.tgws, d.tgws_cf_fallback);
	d.vpn    = normalize_vpn_node(raw.vpn, "");
	if (type(raw.nodes) == "object") {
		for (let tag, rec in raw.nodes) {
			let nr = normalize_vpn_node(rec, tag);
			if (nr) d.nodes[tag] = nr;
		}
	}
	return d;
};

export function update_health(mutator) {
	return lock.with_lock("health.lock", function() {
		let h = load_health();
		if (type(mutator) == "function") mutator(h);
		// Prune obsolete non-v2 entries and enforce canonical shape before persisting
		h.zapret = normalize_zapret_deep(h.zapret);
		h.tgws   = normalize_tgws_deep(h.tgws, h.tgws_cf_fallback);
		h.vpn    = normalize_vpn_node(h.vpn, "");
		let clean_nodes = {};
		for (let tag, rec in (h.nodes || {})) {
			let nr = normalize_vpn_node(rec, tag);
			if (nr) clean_nodes[tag] = nr;
		}
		h.nodes = clean_nodes;
		h.updated_ts = time();
		util.ensure_dir(lock.LOCK_DIR, util.MODE_DIR_700);
		store.write_json(HEALTH_FILE, h, util.MODE_FIL_600, false);
		return h;
	});
};

export function node_health_map(h_raw, valid_tags) {
	let h = (type(h_raw) == "object") ? h_raw : load_health();
	let nodes = (type(h.nodes) == "object") ? h.nodes : {};
	let allow = null;
	if (type(valid_tags) == "array") { allow = {}; for (let t in valid_tags) allow[t] = true; }
	let out = {};
	for (let k, v in nodes) {
		if (allow && !allow[k]) continue;
		let nr = normalize_vpn_node(v, k);
		if (nr) out[k] = nr;
	}
	return out;
};

// Single source of truth for dashboard & vpn.overview — strictly keyed by active_server!
export function compact_summary(h_raw, active_server) {
	let cur = (type(h_raw) == "object") ? h_raw : load_health();
	let fb = (type(cur.fallback) == "object") ? cur.fallback : {};
	let z = normalize_zapret_deep(cur.zapret);
	let t = normalize_tgws_deep(cur.tgws, cur.tgws_cf_fallback);
	let nodes = (type(cur.nodes) == "object") ? cur.nodes : {};

	let v_src = null;
	if (type(active_server) == "string" && length(active_server) > 0) {
		if (type(nodes[active_server]) == "object") v_src = nodes[active_server];
		else if (type(cur.vpn) == "object" && (cur.vpn.server_tag || "") == active_server) v_src = cur.vpn;
	} else if (type(cur.vpn) == "object") {
		let vt = cur.vpn.server_tag || "";
		v_src = (vt && type(nodes[vt]) == "object") ? nodes[vt] : cur.vpn;
	}

	return {
		updated_ts: int(cur.updated_ts || 0), deep_ts: int(cur.deep_last_ts || cur.updated_ts || 0),
		deep_busy: jobs.is_running("vpn.deep"), vpn_degraded: !!cur.vpn_degraded,
		dns_err_60s: int(cur.dns_err_60s || 0), dial_err_60s: int(cur.dial_err_60s || 0),
		fallback: {
			zapret_vpn: !!fb.zapret_vpn, tgws_vpn: !!fb.tgws_vpn,
			zapret_since: int(fb.zapret_since || 0), tgws_since: int(fb.tgws_since || 0),
			zapret_reason: "" + (fb.zapret_reason || ""), tgws_reason: "" + (fb.tgws_reason || "")
		},
		vpn: normalize_vpn_node(v_src, active_server),
		zapret: z ? {
			healthy: z.healthy, ts: z.ts, strategy: z.strategy || "",
			yt_enabled: (z.yt_enabled !== false), dc_enabled: (z.dc_enabled !== false),
			speed_mbps: z.speed_mbps || z.checks?.yt_stream?.speed_mbps || 0,
			chunk_kb: int(z.chunk_kb || z.checks?.yt_stream?.kb || 0),
			quic_status: z.quic_status || z.checks?.yt_quic?.status || "",
			summary: z.summary || "", failed: z.failed
		} : null,
		tgws: t ? {
			healthy: t.healthy, full_ok: t.full_ok, degraded: t.degraded,
			ok_count: t.ok_count, total: t.total, profile: t.profile, ts: t.ts,
			cf_mode: t.cf_mode, summary: t.summary, failed: t.failed
		} : null
	};
};
