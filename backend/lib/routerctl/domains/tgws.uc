// TGWS-proxy Domain: FAST GET (skips nft & conntrack when stopped!), unified cf_mode, async auto-profile
import * as fs from "fs";
import * as util from "/usr/lib/routerctl/core/util.uc";
import * as lock from "/usr/lib/routerctl/core/lock.uc";
import * as store from "/usr/lib/routerctl/core/store.uc";
import * as instance from "/usr/lib/routerctl/core/instance.uc";
import * as proc from "/usr/lib/routerctl/core/proc.uc";
import * as common from "/usr/lib/routerctl/common.uc";
import * as health from "/usr/lib/routerctl/domains/health_store.uc";

const RT_FILE       = "/tmp/run/tg-ws-proxy-rs/transparent.json";
const CTR_CACHE     = util.RUN_DIR + "/tgws-ctr.json";
const VER_CACHE     = util.RUN_DIR + "/tgws-version.txt";
const BAD_SHELL     = ";|&`$(){}<>\\'\"?*~[]!#%\x00\r\n\t";

export const TGWS_PROFILES = [
	{ id: "auto", name: "Авто: Прямой DC2/4 + CF TLS→HTTP", desc: "Прямой TLS WS для DC2/DC4 (SNI fronting) + Cloudflare TLS 443 (через Zapret2) с авто-откатом на HTTP 80 за 3с для DC1/DC3/DC5." },
	{ id: "fast_http", name: "Быстрый WS: Прямой DC2/4 + CF HTTP 80", desc: "Прямой TLS WS для DC2/DC4 + мгновенный Cloudflare HTTP 80 WS для DC1/DC3/DC5 без 3с паузы на TLS-таймаут." },
	{ id: "custom", name: "Свой релей", desc: "Собственный домен Cloudflare, Cloudflare Worker (*.workers.dev), внешний MTProto-прокси или FakeTLS." }
];

function find_pid(ctx) {
	let j = store.read_json(RT_FILE, null);
	let p = int(j?.pid || 0);
	if (p > 0 && trim(fs.readfile("/proc/" + p + "/comm") || "") == "tg-ws-proxy") return p;
	if (ctx && type(ctx.service_pid) == "function") return ctx.service_pid("tg-ws-proxy", "tg-ws-proxy");
	let pids = proc.find_pids("tg-ws-proxy");
	return (length(pids) > 0) ? int(pids[0] || 0) : 0;
}

function get_version() {
	let cached = trim(fs.readfile(VER_CACHE) || "");
	if (cached) return cached;
	let ver = trim(proc.sh_exec("/usr/bin/tg-ws-proxy --version 2>/dev/null").out) || "unknown";
	if (ver != "unknown") util.atomic_write_text(VER_CACHE, ver + "\n", util.MODE_FIL_600);
	return ver;
}

function str_to_hex(s) {
	let out = "";
	for (let i = 0; i < length(s); i++) out += sprintf("%02x", ord(s, i));
	return out;
}

function has_bad_shell(s) {
	if (index(s, "\x00") >= 0 || match(s, /[[:cntrl:]]/)) return true;
	for (let i = 0; i < length(s); i++) if (index(BAD_SHELL, substr(s, i, 1)) >= 0) return true;
	return false;
}

function validate_hostname(raw) {
	let orig = trim("" + (raw ?? ""));
	if (!orig) return { ok: true, value: "" };
	if (has_bad_shell(orig) || match(orig, /\s/)) return { ok: false, err: "Недопустимые символы в домене: " + orig };
	let s = replace(replace(lc(orig), /^https?:\/\//, ""), /\/$/, "");
	if (index(s, "/") >= 0 || index(s, ":") >= 0 || index(s, "@") >= 0) return { ok: false, err: "Укажите только имя хоста без пути: " + orig };
	s = replace(s, /\.+$/, "");
	if (length(s) < 3 || length(s) > 253 || !util.is_valid_domain(s)) return { ok: false, err: "Некорректный домен: " + orig };
	return { ok: true, value: s };
}

function validate_hostname_list(raw) {
	let s = trim("" + (raw ?? ""));
	if (!s) return { ok: true, value: "" };
	let no_nl = replace(replace(s, "\r", " "), "\n", " ");
	if (has_bad_shell(no_nl)) return { ok: false, err: "Недопустимые символы в списке CF-доменов" };
	let out = [], seen = {};
	for (let part in split(no_nl, /[,\s]+/)) {
		part = trim(part); if (!part) continue;
		let v = validate_hostname(part);
		if (!v.ok) return v;
		if (v.value && !seen[v.value]) { seen[v.value] = true; push(out, v.value); }
	}
	if (length(out) > 8) return { ok: false, err: "Максимум 8 CF-доменов" };
	return { ok: true, value: join(",", out) };
}

function validate_mtproto_list(raw) {
	let s = trim("" + (raw ?? ""));
	if (!s) return { ok: true, value: "" };
	let no_nl = replace(replace(s, "\r", " "), "\n", " ");
	if (has_bad_shell(no_nl)) return { ok: false, err: "Недопустимые символы в списке MTProto-прокси" };
	let out = [], seen = {};
	for (let part in split(no_nl, /[,\s]+/)) {
		part = trim(part); if (!part) continue;
		let m = match(part, /^([a-zA-Z0-9.-]{1,253}):([0-9]{1,5}):([0-9a-fA-F]{32,128})$/);
		if (!m) return { ok: false, err: "Неверный формат MTProto-прокси (host:port:secret): " + part };
		let host = lc(m[1]), port = int(m[2]), sec = lc(m[3]);
		if (port < 1 || port > 65535) return { ok: false, err: "Неверный порт MTProto-прокси: " + port };
		if (!util.is_valid_ipv4(host)) { let hv = validate_hostname(host); if (!hv.ok) return hv; host = hv.value; }
		let canon = host + ":" + port + ":" + sec;
		if (!seen[canon]) { seen[canon] = true; push(out, canon); }
	}
	if (length(out) > 4) return { ok: false, err: "Максимум 4 внешних MTProto-прокси" };
	return { ok: true, value: join(",", out) };
}

// Single source of truth for cf_mode (zero drift between dashboard & tgws.status!)
export function compute_cf_mode(st, h) {
	let prof = (st?.tgws_profile in ["auto", "fast_http", "custom"]) ? st.tgws_profile : "auto";
	return !!(prof == "auto" || prof == "fast_http" ||
		length(st?.tgws_cf_domain || "") > 0 || length(st?.tgws_cf_worker || "") > 0 || h?.tgws_cf_fallback);
};

function read_nft_stats_cached(pid, fast) {
	if (pid <= 0) return { active: false, packets: 0, bytes: 0, flows: 0 };
	let now = time(), cached = store.read_json(CTR_CACHE, null);
	if (type(cached) == "object" && cached.pid == pid && (now - int(cached.ts || 0)) <= 5 && (fast || ("flows" in cached))) {
		return { active: !!cached.active, packets: int(cached.packets || 0), bytes: int(cached.bytes || 0), flows: int(cached.flows || 0) };
	}
	let pkts = 0, bytes = 0, flows = 0;
	let r = proc.sh_exec("nft list chain inet tg_ws_proxy_rs prerouting 2>/dev/null");
	let active = (r.code == 0 && length(trim(r.out)) > 0);
	if (active) { let c = util.parse_nft_counter(r.out, null); pkts = c.pkts; bytes = c.bytes; }
	if (pkts == 0) {
		let r2 = proc.sh_exec("nft list chain inet singbox prerouting 2>/dev/null");
		if (r2.code == 0 && r2.out) { let c2 = util.parse_nft_counter(r2.out, "@tg_ip"); pkts = c2.pkts; bytes = c2.bytes; }
	}
	if (!fast) flows = proc.count_conntrack_matches("mark=16777216");
	util.atomic_write_json(CTR_CACHE, { ts: now, pid: pid, active: active, packets: pkts, bytes: bytes, flows: flows }, util.MODE_FIL_600, false);
	return { active: active, packets: pkts, bytes: bytes, flows: flows };
}

export function status(fast, ctx, state_in, health_in) {
	let st = state_in || store.load_state();
	let enabled = !!st.tgws_enabled;
	let pid = find_pid(ctx);
	let running = (pid > 0);
	let mode = (st.tgws_mode == "dual") ? "dual" : "transparent";
	let profile = (st.tgws_profile in ["auto", "fast_http", "custom"]) ? st.tgws_profile : "auto";
	let h = health_in || health.load_health();
	let cfg = instance.get_config();
	let cf_mode = compute_cf_mode(st, h);

	// FAST GET: when disabled or stopped, skip BOTH nft list subshells AND /proc/net/nf_conntrack!
	let stats = (enabled && running) ? read_nft_stats_cached(pid, !!fast) : { active: false, packets: 0, bytes: 0, flows: 0 };
	let base = {
		installed: !!(cfg.features?.tgws), instance_profile: cfg.profile,
		enabled: enabled, running: running, mode: mode, profile: profile,
		port: (mode == "dual") ? 1443 : 0, tproxy_port: 1444, socks_port: 1080,
		nft_active: stats.active, fallback_vpn: !!(h.fallback?.tgws_vpn), cf_mode: cf_mode,
		packets: stats.packets, bytes: stats.bytes, flows: stats.flows, pid: pid
	};
	if (fast) return base;

	let mtproto_link = "";
	if (mode == "dual" && st.tgws_secret) {
		let lan_ip = instance.get_lan_ip(ctx);
		mtproto_link = (profile == "custom" && st.tgws_faketls_domain)
			? ("tg://proxy?server=" + lan_ip + "&port=1443&secret=ee" + st.tgws_secret + str_to_hex(st.tgws_faketls_domain))
			: ("tg://proxy?server=" + lan_ip + "&port=1443&secret=dd" + st.tgws_secret);
	}
	base.profiles = TGWS_PROFILES;
	base.custom = {
		cf_domain: st.tgws_cf_domain || "", cf_worker: st.tgws_cf_worker || "",
		mtproto_proxy: st.tgws_mtproto_proxy || "", faketls_domain: st.tgws_faketls_domain || "",
		cf_disable_tls: !!st.tgws_cf_disable_tls
	};
	base.binary_version = get_version();
	base.mtproto_link = mtproto_link;
	base.rss_kb = running ? proc.read_rss_kb(pid) : 0;
	base.deep = health.normalize_tgws_deep(h.tgws, h.tgws_cf_fallback);
	return base;
};

export function set_config(data) {
	if (type(data) != "object") return { ok: false, status: 400, code: "INVALID_PARAMS", err: "Некорректные параметры TGWS" };
	let patch = {};
	let mode_val = data.mode ?? data.tgws_mode;
	if (mode_val != null) {
		if (!(mode_val in ["transparent", "dual"])) return { ok: false, status: 422, code: "INVALID_MODE", err: "Неизвестный режим TGWS: " + mode_val };
		patch.tgws_mode = mode_val;
	}
	let prof_val = data.profile ?? data.tgws_profile;
	if (prof_val != null) {
		if (!(prof_val in ["auto", "fast_http", "custom"])) return { ok: false, status: 422, code: "INVALID_PROFILE", err: "Неизвестный профиль TGWS: " + prof_val };
		patch.tgws_profile = prof_val;
	}
	let cf_dom = ("tgws_cf_domain" in data) ? data.tgws_cf_domain : (("cf_domain" in data) ? data.cf_domain : null);
	if (cf_dom != null) { let v = validate_hostname_list(cf_dom); if (!v.ok) return { ok: false, status: 422, code: "INVALID_HOST", err: v.err }; patch.tgws_cf_domain = v.value; }
	let cf_wrk = ("tgws_cf_worker" in data) ? data.tgws_cf_worker : (("cf_worker" in data) ? data.cf_worker : null);
	if (cf_wrk != null) { let v = validate_hostname(cf_wrk); if (!v.ok) return { ok: false, status: 422, code: "INVALID_HOST", err: v.err }; patch.tgws_cf_worker = v.value; }
	let mtp = ("tgws_mtproto_proxy" in data) ? data.tgws_mtproto_proxy : (("mtproto_proxy" in data) ? data.mtproto_proxy : null);
	if (mtp != null) { let v = validate_mtproto_list(mtp); if (!v.ok) return { ok: false, status: 422, code: "INVALID_MTPROTO", err: v.err }; patch.tgws_mtproto_proxy = v.value; }
	let ftls = ("tgws_faketls_domain" in data) ? data.tgws_faketls_domain : (("faketls_domain" in data) ? data.faketls_domain : null);
	if (ftls != null) { let v = validate_hostname(ftls); if (!v.ok) return { ok: false, status: 422, code: "INVALID_HOST", err: v.err }; patch.tgws_faketls_domain = v.value; }
	let dtls = ("tgws_cf_disable_tls" in data) ? data.tgws_cf_disable_tls : (("cf_disable_tls" in data) ? data.cf_disable_tls : null);
	if (dtls != null) patch.tgws_cf_disable_tls = !!dtls;
	if ("enabled" in data && data.enabled != null) {
		if (type(data.enabled) != "bool") return { ok: false, status: 422, code: "INVALID_PARAMS", err: "enabled должен быть булевым" };
		patch.tgws_enabled = data.enabled;
	}

	if (!store.save_state(patch)) return { ok: false, status: 500, code: "IO_ERROR", err: "Не удалось сохранить состояние TGWS" };
	if ("tgws_enabled" in patch) {
		health.update_health(function(h) {
			h.fallback.tgws_vpn = false; h.fallback.tgws_since = 0; h.fallback.tgws_reason = "";
			if (!patch.tgws_enabled) h.tgws_cf_fallback = false;
		});
	}
	let st = store.load_state();
	let op = (type(data.op) == "string") ? data.op : "";
	if (st.tgws_enabled) {
		proc.spawn_bg("/etc/init.d/tg-ws-proxy restart >/dev/null 2>&1" + (("tgws_enabled" in patch) ? "; /usr/bin/routerctl fw-reload >/dev/null 2>&1" : ""));
	} else if (("tgws_enabled" in patch) || op == "restart") {
		proc.spawn_bg("/etc/init.d/tg-ws-proxy stop >/dev/null 2>&1; /usr/bin/routerctl fw-reload >/dev/null 2>&1");
	}
	return { ok: true, applying: true, status: status(false) };
};

function wait_socks(max_ms) {
	for (let w = 0; w < (max_ms || 5000); w += 250) {
		if (index(fs.readfile("/proc/net/tcp") || "", "0100007F:0438 ") >= 0 && find_pid(null) > 0) { sleep(600); return true; }
		sleep(250);
	}
	return false;
}

export function auto_profile(job_ctx) {
	return lock.with_lock("tgws-auto.lock", function() {
		let st = store.load_state(), orig_prof = st.tgws_profile || "auto", orig_en = !!st.tgws_enabled;
		let cands = ["auto", "fast_http"];
		if (length(st.tgws_cf_domain || "") > 0 || length(st.tgws_cf_worker || "") > 0 || length(st.tgws_mtproto_proxy || "") > 0) push(cands, "custom");
		let tested = [], best = null, last_prof = null;
		for (let i = 0; i < length(cands); i++) {
			if (job_ctx && job_ctx.is_cancelled()) break;
			let prof = cands[i];
			if (job_ctx) job_ctx.progress(i, length(cands), "Тест профиля " + prof);
			store.save_state({ tgws_profile: prof, tgws_enabled: true });
			proc.sh_exec("/etc/init.d/tg-ws-proxy restart >/dev/null 2>&1");
			wait_socks(5000); sleep(1200); last_prof = prof;
			let dr = common.mod("health").check_tgws_deep(false);
			let rec = { profile: prof, healthy: !!dr.healthy, full_ok: !!dr.full_ok, degraded: !!dr.degraded, ok_count: int(dr.ok_count || 0), total: 4, avg_ms: int(dr.avg_ms || 0), dcs: dr.dcs || [], summary: dr.summary || "" };
			push(tested, rec);
			if (rec.ok_count > 0 && (!best || rec.ok_count > best.ok_count || (rec.ok_count == best.ok_count && (rec.avg_ms || 99999) < (best.avg_ms || 99999)))) best = rec;
		}
		let winner = best ? best.profile : orig_prof;
		store.save_state({ tgws_profile: winner, tgws_enabled: orig_en || !!best });
		if (orig_en || best) {
			if (last_prof != winner) { proc.sh_exec("/etc/init.d/tg-ws-proxy restart >/dev/null 2>&1"); wait_socks(5000); sleep(1000); }
			if (!orig_en && best) proc.spawn_bg("/usr/bin/routerctl fw-reload");
		} else proc.sh_exec("/etc/init.d/tg-ws-proxy stop >/dev/null 2>&1");
		let fdeep = (orig_en || best) ? common.mod("health").check_tgws_deep(true) : null;
		if (fdeep && fdeep.healthy) health.update_health(function(h) { h.fallback.tgws_vpn = false; h.fallback.tgws_since = 0; h.fallback.tgws_reason = ""; });
		util.syslog("routerctl-tgws", "info", sprintf("Auto-profile selected TGWS=%s (%s)", winner, fdeep?.summary || "no-pass"));
		return { ok: true, healthy: !!(best && best.healthy), winner: winner, tested: tested, deep: fdeep };
	});
};
