// Unified Deep Health Engine: 10 real protocol VPN probes (bound strictly to server_tag), Zapret2, TGWS
import * as fs from "fs";
import * as lock from "/usr/lib/routerctl/core/lock.uc";
import * as store from "/usr/lib/routerctl/core/store.uc";
import * as proc from "/usr/lib/routerctl/core/proc.uc";
import * as common from "/usr/lib/routerctl/common.uc";
import * as hs from "/usr/lib/routerctl/domains/health_store.uc";

function _clash()  { return common.mod("clash"); }
function _probes() { return common.mod("probes"); }

export const HEALTH_FILE     = hs.HEALTH_FILE;
export const load_health     = hs.load_health;
export const update_health   = hs.update_health;
export const node_health_map = hs.node_health_map;
export const compact_summary = hs.compact_summary;

const SLOW_MS = 2500;
const GOOGLE_AI_RESTRICTED = ["RU", "BY", "CN", "HK", "IR", "KP", "SY", "CU"];
const CORE_KEYS = ["youtube", "discord", "telegram"];
const AI_KEYS   = ["openai", "claude", "gemini", "cursor", "openrouter", "grok"];

// ── 1. Unified 10-Probe Deep VPN Node Verifier (Bench :10809, zero LAN impact) ──

function is_geo_redir(url) {
	return !!(url && match(lc(url), /(geo-restriction|geo-block|geoblock|unsupported|unavailable-in|region-not|country-not|restricted-region)/));
}

function eval_ai_probe(r, ok_codes, extra_fn) {
	let code = r ? int(r.code || 0) : 0, rc = r ? int(r.rc || 0) : 28, ms = r ? int(r.ms || 0) : 0;
	let cf = r ? (r.cf || "") : "", redir = r ? (r.redir || "") : "";
	if (extra_fn) {
		let ov = extra_fn(code, rc, ms, cf, redir);
		if (ov) return { ok: !!ov.ok, status: ov.status, code: code, ms: ms, detail: ov.detail };
	}
	if (rc == 28 && code == 0) return { ok: false, status: "timeout", code: 0, ms: ms, detail: "Таймаут" };
	if (code == 0) return { ok: false, status: "blocked", code: 0, ms: ms, detail: "Сброс (rc=" + rc + ")" };
	if (length(cf) > 0) return { ok: false, status: "cf_challenge", code: code, ms: ms, detail: "Cloudflare challenge" };
	if (code == 451 || code == 403) return { ok: false, status: "geo_blocked", code: code, ms: ms, detail: "Геоблок (HTTP " + code + ")" };
	if (code >= 300 && code < 400 && is_geo_redir(redir)) return { ok: false, status: "geo_blocked", code: code, ms: ms, detail: "Геоблок (редирект)" };
	if (code in ok_codes) return { ok: true, status: (ms > SLOW_MS) ? "slow" : "ok", code: code, ms: ms, detail: sprintf("HTTP %d · %dмс", code, ms) };
	return { ok: false, status: "error", code: code, ms: ms, detail: "HTTP " + code };
}

function clash_active_server() {
	let px = _clash().get_proxies(2500);
	if (!px || !px.VPN) return "";
	let cur = px.VPN.now || "", d = 0;
	while (cur && px[cur] && px[cur].now && d < 4) { cur = px[cur].now; d++; }
	return cur || "";
}

export function speed_probe_bench(tag, bytes) {
	let b = int(bytes || 524288), clash = _clash(), probes = _probes();
	return lock.with_lock("bench.lock", function() {
		if (tag && !clash.select_proxy("Bench", tag)) return { ok: false, mbps: 0, http_code: "000" };
		let r = probes.curl_parallel([{
			id: "sp", url: "https://speed.cloudflare.com/__down?bytes=" + b,
			proxy: "127.0.0.1:10809", connect_timeout: 4, max_time: 6
		}]).sp;
		if (!r || r.code != 200 || r.bps <= 0) return { ok: false, mbps: 0, http_code: "" + (r?.code || "000") };
		return { ok: true, mbps: r.mbps, http_code: "200" };
	});
};

export function check_vpn_node_deep(tag, opts) {
	if (!tag) return { ok: false, err: "missing_tag" };
	if (length(proc.find_pids("sing-box")) == 0) return { ok: false, err: "sing-box не запущен" };
	let o = (type(opts) == "object") ? opts : {};
	let ts = time(), clash = _clash(), probes = _probes();
	let pxy = "127.0.0.1:10809";

	let raw_res = lock.with_lock("bench.lock", function() {
		if (!clash.select_proxy("Bench", tag)) return { err: "bench_select_failed" };
		let trace = probes.exit_ip_trace(pxy, 5000);
		let c = probes.curl_parallel([
			{ id: "yt_page",        url: "https://www.youtube.com/",                       method: "HEAD", max_time: 6 },
			{ id: "dc_api",         url: "https://discord.com/api/v10/gateway",            max_time: 6, keep_body: true },
			{ id: "dc_cdn",         url: "https://cdn.discordapp.com/embed/avatars/0.png", method: "HEAD", max_time: 6 },
			{ id: "dc_wss",         url: "https://gateway.discord.gg/?v=10&encoding=json", http11: true, max_time: 5,
			  headers: ["Connection: Upgrade", "Upgrade: websocket", "Sec-WebSocket-Version: 13", "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ=="] },
			{ id: "tg_api",         url: "https://api.telegram.org/",                      method: "HEAD", max_time: 6 },
			{ id: "ai_openai",      url: "https://api.openai.com/v1/models",               max_time: 6 },
			{ id: "ai_chatgpt",     url: "https://chatgpt.com/backend-api/models",         max_time: 6 },
			{ id: "ai_claude",      url: "https://api.anthropic.com/v1/messages",          max_time: 6 },
			{ id: "ai_gemini",      url: "https://gemini.google.com/app",                  method: "HEAD", max_time: 6 },
			{ id: "ai_antigravity", url: "https://antigravity.google/",                    range: "0-2047", max_time: 6 },
			{ id: "ai_cloudcode",   url: "https://cloudcode-pa.googleapis.com/",           max_time: 6 },
			{ id: "ai_cursor",      url: "https://api2.cursor.sh/",                        max_time: 6 },
			{ id: "ai_openrouter",  url: "https://openrouter.ai/api/v1/auth/key",          max_time: 6 },
			{ id: "ai_grok",        url: "https://api.x.ai/v1/models",                     max_time: 6 }
		], { proxy: pxy, connect_timeout: 5, max_time: 7 });

		let yt_st = probes.yt_stream_1mb(pxy, 10000, { retries: 1 });
		let dc2 = probes.mtproto_respq("127.0.0.1", 10809, "149.154.167.51", 443, 3500);
		if (!dc2.ok) dc2 = probes.mtproto_respq("127.0.0.1", 10809, "149.154.167.51", 443, 4000);
		let dc4 = probes.mtproto_respq("127.0.0.1", 10809, "149.154.167.91", 443, 3500);
		if (!dc4.ok && dc2.ok) dc4 = probes.mtproto_respq("127.0.0.1", 10809, "149.154.167.91", 443, 4000);
		return { trace: trace, c: c, yt_st: yt_st, dc2: dc2, dc4: dc4 };
	});

	if (raw_res.err) return { ok: false, server_tag: tag, err: raw_res.err };
	let tr = raw_res.trace || { ok: false, ip: "", loc: "", colo: "", ms: 0 };
	let c = raw_res.c || {}, yts = raw_res.yt_st || {}, dc2 = raw_res.dc2 || {}, dc4 = raw_res.dc4 || {};
	let ytp = c.yt_page || { code: 0, ms: 0, redir: "" };
	let dca = c.dc_api  || { code: 0, ms: 0, body: "" };
	let dcc = c.dc_cdn  || { code: 0, ms: 0 };
	let dcw = c.dc_wss  || { code: 0, ms: 0, ttfb_ms: 0 };
	let tga = c.tg_api  || { code: 0, ms: 0 };

	let yt_page_ok = (ytp.code in [200, 206, 301, 302]) && index(lc(ytp.redir || ""), "/sorry") < 0;
	let yt_ok = yt_page_ok && !!yts.ok;
	let dc_ok = (dca.code == 200 && index(dca.body || "", "wss://") >= 0 && (dcc.code == 200 || dcc.code == 206) && dcw.code == 101);
	let tg_ok = ((tga.code in [200, 301, 302]) && (!!dc2.ok || !!dc4.ok));

	let cgp = c.ai_chatgpt;
	let p_openai = eval_ai_probe(c.ai_openai, [200, 401], function(code) {
		if (code in [200, 401]) {
			if (cgp && length(cgp.cf || "") > 0) return { ok: false, status: "cf_challenge", detail: "ChatGPT Cloudflare challenge" };
			if (cgp && (cgp.code == 403 || cgp.code == 451)) return { ok: false, status: "geo_blocked", detail: "ChatGPT геоблок (" + cgp.code + ")" };
		}
		return null;
	});
	let p_claude = eval_ai_probe(c.ai_claude, [200, 401, 405], null);
	let agy = c.ai_antigravity, ccp = c.ai_cloudcode;
	let p_gemini = eval_ai_probe(c.ai_gemini, [200, 206, 301, 302], function(code, rc, ms, cf, redir) {
		if (tr.loc && (tr.loc in GOOGLE_AI_RESTRICTED)) return { ok: false, status: "geo_blocked", detail: "Регион " + tr.loc + " ограничен Google AI" };
		if (agy && (agy.code == 403 || agy.code == 451)) return { ok: false, status: "geo_blocked", detail: "Antigravity геоблок (" + agy.code + ")" };
		if (ccp && ccp.code == 403) return { ok: false, status: "geo_blocked", detail: "CloudCode API 403" };
		if ((code in [200, 206, 301, 302]) && !is_geo_redir(redir)) {
			let ag_ok = !!(agy && (agy.code in [200, 206, 301, 302]));
			return { ok: true, status: (ms > SLOW_MS) ? "slow" : "ok", detail: (tr.loc ? (tr.loc + " · ") : "") + "Gemini " + ms + "мс" + (ag_ok ? " · AGY OK" : "") };
		}
		return null;
	});
	let p_cursor     = eval_ai_probe(c.ai_cursor, [200, 401], null);
	let p_openrouter = eval_ai_probe(c.ai_openrouter, [200, 401], null);
	let p_grok       = eval_ai_probe(c.ai_grok, [200, 401], null);

	let pmap = {
		exit: { ok: !!tr.ok, status: tr.ok ? "ok" : "error", ip: tr.ip, loc: tr.loc, colo: tr.colo, ms: tr.ms, detail: tr.ok ? sprintf("%s (%s%s)", tr.ip, tr.loc || "?", tr.colo ? ("/" + tr.colo) : "") : "Нет ответа" },
		youtube: { ok: yt_ok, status: yt_ok ? ((yts.speed_mbps < 2.0) ? "slow" : "ok") : "blocked", ms: ytp.ms, speed_mbps: yts.speed_mbps || 0, chunk_kb: yts.kb || 0, detail: yt_ok ? sprintf("%.1f Мбит/с (%d КБ)", yts.speed_mbps || 0, yts.kb || 0) : (yts.err || ("HTTP " + ytp.code)) },
		discord: { ok: dc_ok, status: dc_ok ? ((dca.ms > SLOW_MS) ? "slow" : "ok") : "blocked", api_ms: dca.ms, cdn_ms: dcc.ms, wss_ok: (dcw.code == 101), wss_ms: (dcw.code == 101 && dcw.ttfb_ms > 0) ? dcw.ttfb_ms : dcw.ms, detail: dc_ok ? sprintf("API %dмс · WSS %dмс", dca.ms, dcw.ttfb_ms || dcw.ms) : sprintf("API %d · CDN %d · WSS %d", dca.code, dcc.code, dcw.code) },
		telegram: { ok: tg_ok, status: (tg_ok && dc2.ok && dc4.ok) ? "ok" : (tg_ok ? "slow" : "blocked"), api_ms: tga.ms, dc2_ms: dc2.ok ? dc2.ms : 0, dc4_ms: dc4.ok ? dc4.ms : 0, detail: sprintf("API %s · DC2 %s · DC4 %s", (tga.code in [200,301,302]) ? (tga.ms + "мс") : ("HTTP " + tga.code), dc2.ok ? (dc2.ms + "мс") : "FAIL", dc4.ok ? (dc4.ms + "мс") : "FAIL") },
		openai: p_openai, claude: p_claude, gemini: p_gemini, cursor: p_cursor, openrouter: p_openrouter, grok: p_grok
	};
	let core_pass = 0, ai_pass = 0, passed = tr.ok ? 1 : 0, failed = [];
	if (!tr.ok) push(failed, "exit");
	for (let k in CORE_KEYS) { if (pmap[k].ok) { core_pass++; passed++; } else push(failed, k); }
	for (let k in AI_KEYS)   { if (pmap[k].ok) { ai_pass++; passed++; }   else push(failed, k); }
	let hard_ok = (tr.ok && core_pass == length(CORE_KEYS)), ms_sum = 0, ms_cnt = 0;
	for (let m in [tr.ms, ytp.ms, dca.ms, tga.ms, p_openai.ms, p_claude.ms, p_gemini.ms]) if (m > 0) { ms_sum += m; ms_cnt++; }
	let rec = {
		server_tag: tag, healthy: hard_ok, ts: ts,
		passed: passed, total: 10, core_pass: core_pass, core_total: 3, ai_pass: ai_pass, ai_total: 6,
		openai_ok: !!p_openai.ok, exit_ip: tr.ip || "", exit_loc: tr.loc || "",
		speed_mbps: yts.speed_mbps || 0, avg_ms: ms_cnt > 0 ? int(ms_sum / ms_cnt) : 0, failed: failed, probes: pmap
	};

	if (o.save !== false) {
		let act_srv = o.active_server || clash_active_server();
		let is_act = (o.is_active === true) || (act_srv && act_srv == tag);
		update_health(function(h) {
			if (type(h.nodes) != "object") h.nodes = {};
			h.nodes[tag] = rec;
			if (is_act) h.vpn = rec;
		});
	}
	return rec;
};

// ── 2. Honest Real-Media Deep Zapret2 Verifier (Direct WAN, zero VPN!) ──

function get_zapret_strategy() {
	let uc = proc.open_uci();
	let opt = uc ? (uc.get("zapret2", "config", "NFQWS2_OPT") || "") : "";
	let m = match(opt, /--comment=Strategy__([A-Za-z0-9._-]+)/);
	return m ? m[1] : (trim(fs.readfile("/etc/zapret2-profiles/.current") || "") || "custom");
}

export function check_zapret_deep(save_to_health) {
	let ts = time(), nfq = proc.read_nfqueue(), strat = get_zapret_strategy();
	let st = store.load_state();
	let yt_en = (st.zapret_youtube !== false), dc_en = (st.zapret_discord !== false);

	if (!yt_en && !dc_en) {
		let failed = nfq.q300 ? [] : ["nfqws2_q300"];
		let out = {
			healthy: nfq.q300, ts: ts, strategy: strat, q300: nfq.q300, q65300: nfq.q65300,
			yt_enabled: false, dc_enabled: false, yt_ok: null, dc_ok: null,
			speed_mbps: 0, chunk_kb: 0, quic_status: "", quic_note: "",
			passed: 0, total: 0, checks: {}, summary: nfq.q300 ? "YouTube и Discord выключены в Zapret2" : "Сбой: nfqws2_q300", failed: failed
		};
		if (save_to_health !== false) update_health(function(h) { h.zapret = out; });
		return out;
	}

	let probes = _probes();
	let ip_yt  = yt_en ? probes.resolve_isp_ipv4("www.youtube.com", true) : null;
	let ip_yi  = yt_en ? probes.resolve_isp_ipv4("youtubei.googleapis.com", true) : null;
	let ip_img = yt_en ? probes.resolve_isp_ipv4("i.ytimg.com", true) : null;
	let ip_dc  = dc_en ? probes.resolve_isp_ipv4("discord.com", false) : null;
	let ip_cdn = dc_en ? probes.resolve_isp_ipv4("cdn.discordapp.com", false) : null;
	let ip_wss = dc_en ? probes.resolve_isp_ipv4("gateway.discord.gg", false) : null;

	let jobs_arr = [];
	if (yt_en) {
		push(jobs_arr, { id: "yt_page", url: "https://www.youtube.com/", ipv4: true, resolve: ip_yt ? ("www.youtube.com:443:" + ip_yt) : null, connect_timeout: 5, max_time: 9 });
		push(jobs_arr, { id: "yt_img",  url: "https://i.ytimg.com/vi/dQw4w9WgXcQ/maxresdefault.jpg", ipv4: true, resolve: ip_img ? ("i.ytimg.com:443:" + ip_img) : null, connect_timeout: 5, max_time: 8 });
	}
	if (dc_en) {
		push(jobs_arr, { id: "dc_api", url: "https://discord.com/api/v10/gateway", ipv4: true, resolve: ip_dc ? ("discord.com:443:" + ip_dc) : null, connect_timeout: 5, max_time: 7, keep_body: true });
		push(jobs_arr, { id: "dc_cdn", url: "https://cdn.discordapp.com/embed/avatars/0.png", ipv4: true, resolve: ip_cdn ? ("cdn.discordapp.com:443:" + ip_cdn) : null, connect_timeout: 5, max_time: 7 });
		push(jobs_arr, { id: "dc_wss", url: "https://gateway.discord.gg/?v=10&encoding=json", ipv4: true, resolve: ip_wss ? ("gateway.discord.gg:443:" + ip_wss) : null, http11: true, connect_timeout: 4, max_time: 3,
		                 headers: ["Connection: Upgrade", "Upgrade: websocket", "Sec-WebSocket-Version: 13", "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ=="] });
	}
	let res = probes.curl_parallel(jobs_arr);

	let yts = yt_en ? probes.yt_stream_1mb(null, 12000, { ip_yi: ip_yi, ip_yt: ip_yt, retries: 2, min_kbps: 250 }) : null;
	let stun = dc_en ? probes.stun_udp_check(2000) : null;
	let yt_quic = yt_en ? probes.quic_udp443_check(ip_yt) : null;

	let ytp = res.yt_page || { code: 0, bytes: 0, kb: 0, kbps: 0, ms: 0 };
	let yti = res.yt_img  || { code: 0, bytes: 0, kb: 0, ms: 0 };
	let dca = res.dc_api  || { code: 0, ms: 0, body: "" };
	let dcc = res.dc_cdn  || { code: 0, bytes: 0, ms: 0 };
	let dcw = res.dc_wss  || { code: 0, ms: 0 };

	let yt_page_ok   = yt_en ? (ytp.code == 200 && ytp.bytes >= 100000) : null;
	let yt_stream_ok = yt_en ? (!!yts.ok && yti.code == 200 && yti.bytes >= 50000) : null;
	let dc_api_ok    = dc_en ? (dca.code == 200 && index(dca.body || "", "wss://") >= 0 && dcc.code == 200 && dcc.bytes >= 500) : null;
	let dc_wss_ok    = dc_en ? (dcw.code == 101) : null;
	let dc_udp_ok    = dc_en ? (!!stun.ok && nfq.q65300) : null;

	let checks = {}, failed = [], passed = 0, total = 0;
	if (!nfq.q300) push(failed, "nfqws2_q300");
	if (yt_en) {
		checks.yt_page = { ok: yt_page_ok, code: ytp.code, kb: ytp.kb, kbps: ytp.kbps, ms: ytp.ms };
		checks.yt_stream = { ok: yt_stream_ok, code: yts.code, bytes: yts.bytes, kb: yts.kb, kbps: yts.kbps, speed_mbps: yts.speed_mbps, ms: yts.ms, host: yts.host, client: yts.client, img_code: yti.code, img_kb: yti.kb, err: yt_stream_ok ? "" : (yts.err || "yt_stream_fail") };
		checks.yt_quic = yt_quic;
		total += 2;
		if (yt_page_ok) passed++; else push(failed, "yt_page");
		if (yt_stream_ok) passed++; else push(failed, "yt_stream");
	}
	if (dc_en) {
		checks.dc_api = { ok: dc_api_ok, code: dca.code, cdn_code: dcc.code, ms: dca.ms };
		checks.dc_wss = { ok: dc_wss_ok, code: dcw.code, ms: dcw.ms };
		checks.dc_udp = { ok: dc_udp_ok, server: stun.server, ip: stun.ip, ms: stun.ms, q65300: nfq.q65300, err: stun.ok ? (nfq.q65300 ? "" : "q65300_down") : stun.err };
		total += 3;
		if (dc_api_ok) passed++; else push(failed, "dc_api");
		if (dc_wss_ok) passed++; else push(failed, "dc_wss");
		if (dc_udp_ok) passed++; else push(failed, "dc_udp");
	}

	let healthy = (length(failed) == 0);
	let spd = yt_en ? (yts.speed_mbps || 0) : 0;
	let summary = healthy
		? (yt_en && dc_en ? sprintf("YT %d КБ (%.1f Мбит/с) · DC API/WSS/UDP %dмс", yts.kb, spd, stun.ms || 0)
			: (yt_en ? sprintf("YT %d КБ (%.1f Мбит/с) · DC выкл", yts.kb, spd) : sprintf("DC API/WSS/UDP %dмс · YT выкл", stun.ms || 0)))
		: ("Сбой: " + join(", ", failed) + ((yt_en && yts.err) ? (" (" + yts.err + ")") : ""));

	let out = {
		healthy: healthy, ts: ts, strategy: strat, q300: nfq.q300, q65300: nfq.q65300,
		yt_enabled: yt_en, dc_enabled: dc_en, yt_ok: yt_en ? (yt_page_ok && yt_stream_ok) : null, dc_ok: dc_en ? (dc_api_ok && dc_wss_ok && dc_udp_ok) : null,
		speed_mbps: spd, chunk_kb: yt_en ? yts.kb : 0, quic_status: yt_quic ? yt_quic.status : "", quic_note: yt_quic ? yt_quic.note : "",
		passed: passed, total: total, checks: checks, summary: summary, failed: failed
	};
	if (save_to_health !== false) update_health(function(h) { h.zapret = out; });
	return out;
};

// ── 3. Deep Multi-DC TGWS-proxy Live Verifier (DC1/DC2/DC4/DC5 fixed MTProto resPQ!) ──

export function check_tgws_deep(save_to_health) {
	let ts = time(), st = store.load_state(), profile = st.tgws_profile || "auto", probes = _probes();
	let pids = proc.find_pids("tg-ws-proxy");
	let pid = (length(pids) > 0) ? int(pids[0]) : 0;
	let daemon_ok = (pid > 0);
	let cf_mode = false;
	if (daemon_ok) {
		let cmdl = fs.readfile("/proc/" + pid + "/cmdline") || "";
		cf_mode = (index(cmdl, "--default-domains") >= 0 || index(cmdl, "--cf-domain") >= 0 || index(cmdl, "--cf-worker-domain") >= 0);
	}
	let nft_ok = (proc.sh_exec("nft list table inet tg_ws_proxy_rs >/dev/null 2>&1").code == 0);
	let ipr = proc.sh_exec("ip rule show 2>/dev/null").out || "";
	let tbl = proc.sh_exec("ip route show table 10443 2>/dev/null").out || "";
	let iprule_ok = (index(ipr, "727:") >= 0 && index(ipr, "10443") >= 0 && index(tbl, "149.154.160.0/20") >= 0);
	let socks_ok = (index(fs.readfile("/proc/net/tcp") || "", "0100007F:0438 ") >= 0);

	let targets = [
		{ dc: 1, ip: "149.154.175.50", alt: null,             tmo: 6000 },
		{ dc: 2, ip: "149.154.167.51", alt: "149.154.167.220", tmo: 4500 },
		{ dc: 4, ip: "149.154.167.91", alt: null,             tmo: 4500 },
		{ dc: 5, ip: "91.108.56.130",  alt: "149.154.171.5",  tmo: 6000 }
	];
	let dcs = [], by_dc = {}, ok_cnt = 0, ms_sum = 0, ms_cnt = 0;
	for (let dt in targets) {
		let r = { ok: false, ms: 0, err: "socks_down" }, used = dt.ip;
		if (daemon_ok && socks_ok) {
			r = probes.mtproto_respq("127.0.0.1", 1080, dt.ip, 443, dt.tmo);
			if (!r.ok && dt.alt) {
				sleep(150);
				let ra = probes.mtproto_respq("127.0.0.1", 1080, dt.alt, 443, dt.tmo);
				if (ra.ok) { r = ra; used = dt.alt; }
			}
			if (!r.ok) { sleep(250); r = probes.mtproto_respq("127.0.0.1", 1080, dt.ip, 443, dt.tmo); }
		}
		let rec = { dc: dt.dc, ip: used, ok: !!r.ok, ms: r.ok ? int(r.ms || 1) : null, error: r.ok ? "" : (r.err || ("dc" + dt.dc + "_fail")) };
		push(dcs, rec); by_dc[dt.dc] = rec;
		if (rec.ok) { ok_cnt++; if (rec.ms > 0) { ms_sum += rec.ms; ms_cnt++; } }
	}

	let ws = probes.curl_parallel([
		{ id: "kws2", url: "https://kws2.web.telegram.org/apiws", ipv4: true, resolve: "kws2.web.telegram.org:443:149.154.167.220", http11: true, connect_timeout: 4, max_time: 3,
		  headers: ["Connection: Upgrade", "Upgrade: websocket", "Sec-WebSocket-Version: 13", "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==", "Sec-WebSocket-Protocol: binary"] },
		{ id: "kws4", url: "https://kws4.web.telegram.org/apiws", ipv4: true, resolve: "kws4.web.telegram.org:443:149.154.167.220", http11: true, connect_timeout: 4, max_time: 3,
		  headers: ["Connection: Upgrade", "Upgrade: websocket", "Sec-WebSocket-Version: 13", "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==", "Sec-WebSocket-Protocol: binary"] }
	]);
	let failed = [];
	if (!daemon_ok) push(failed, "daemon");
	if (!nft_ok)    push(failed, "nft");
	if (!iprule_ok) push(failed, "iprule");
	if (!socks_ok)  push(failed, "socks1080");
	for (let d in dcs) if (!d.ok) push(failed, "dc" + d.dc);

	let infra_ok = (daemon_ok && nft_ok && iprule_ok && socks_ok);
	let core_ok  = (infra_ok && !!by_dc[2]?.ok && !!by_dc[4]?.ok);
	let full_ok  = (core_ok && !!by_dc[1]?.ok && !!by_dc[5]?.ok);
	let avg_ms   = ms_cnt > 0 ? int(ms_sum / ms_cnt) : 0;
	let parts = [];
	for (let d in dcs) push(parts, d.ok ? sprintf("DC%d %dмс", d.dc, d.ms || 0) : sprintf("DC%d сбой", d.dc));
	let summary = core_ok ? sprintf("%d/4 DC: %s%s", ok_cnt, join(" · ", parts), !full_ok ? " (частично)" : "") : ("Сбой: " + join(", ", failed));

	let out = {
		healthy: core_ok, full_ok: full_ok, degraded: (core_ok && !full_ok),
		ok_count: ok_cnt, total: 4, ts: ts, profile: profile,
		daemon_ok: daemon_ok, nft_ok: nft_ok, iprule_ok: iprule_ok, socks_ok: socks_ok,
		cf_mode: cf_mode, direct_ws_ok: ((ws.kws2?.code || 0) == 101 && (ws.kws4?.code || 0) == 101),
		avg_ms: avg_ms, summary: summary, dcs: dcs, failed: failed
	};
	if (save_to_health !== false) update_health(function(h) { h.tgws = out; });
	return out;
};
