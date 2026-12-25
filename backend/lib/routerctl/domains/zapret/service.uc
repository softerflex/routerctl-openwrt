// Zapret2 Service Manager: FAST GET (zero zapret-profile fork!), UCI persistence, debounced reload, auto-strategy
import * as fs from "fs";
import * as util from "/usr/lib/routerctl/core/util.uc";
import * as lock from "/usr/lib/routerctl/core/lock.uc";
import * as store from "/usr/lib/routerctl/core/store.uc";
import * as instance from "/usr/lib/routerctl/core/instance.uc";
import * as proc from "/usr/lib/routerctl/core/proc.uc";
import * as jobs from "/usr/lib/routerctl/core/jobs.uc";
import * as common from "/usr/lib/routerctl/common.uc";
import * as health from "/usr/lib/routerctl/domains/health_store.uc";

function _zlists() { return common.mod("zlists"); }

const PROF_DIR      = "/etc/zapret2-profiles";
const PROF_DATA     = "/usr/lib/routerctl/data/zapret_profiles.json";
const RELOAD_LOCK   = lock.LOCK_DIR + "/zapret-reload.lock";
const RELOAD_DIRTY  = lock.LOCK_DIR + "/zapret-reload.dirty";
const RELOAD_SYNC   = lock.LOCK_DIR + "/zapret-reload.sync";
const STOPPED_FLAG  = lock.LOCK_DIR + "/zapret-stopped";

let _prof_cfg = null;
function load_prof_cfg() {
	if (_prof_cfg) return _prof_cfg;
	let d = store.read_json(PROF_DATA, null) || {};
	_prof_cfg = {
		primary: d.primary_profile || "Flowseal2_ALT14_Multidisorder",
		builtin: (type(d.builtin_profiles) == "array") ? d.builtin_profiles : ["default", "v1_by_Routerich", "v2_by_Schiz23", "v1_by_AnonymTsk", "v1_by_Schiz23"],
		profiles: (type(d.profiles) == "array") ? d.profiles : []
	};
	return _prof_cfg;
}

export function profile_meta() { return load_prof_cfg().profiles; };

export function profile_descriptions() {
	let m = {};
	for (let p in load_prof_cfg().profiles) m[p.id] = p.desc;
	return m;
};

// Direct ucode fs.lsdir() — ZERO /usr/bin/zapret-profile shell fork!
export function list_curated_profiles() {
	let entries = fs.lsdir(PROF_DIR);
	if (type(entries) != "array") return [];
	let avail = {};
	for (let fn in entries) if (match(fn, /\.opt$/)) avail[substr(fn, 0, length(fn) - 4)] = true;
	let out = [], added = {};
	for (let pm in load_prof_cfg().profiles) if (avail[pm.id]) { push(out, pm.id); added[pm.id] = true; }
	let extra = [];
	for (let k in keys(avail)) if (!added[k]) push(extra, k);
	for (let n in sort(extra)) push(out, n);
	return out;
};

export function list_profiles() {
	let entries = fs.lsdir(PROF_DIR), custom = [];
	if (type(entries) == "array") {
		for (let fn in entries) if (match(fn, /\.opt$/)) push(custom, substr(fn, 0, length(fn) - 4));
	}
	let out = sort(custom);
	for (let b in load_prof_cfg().builtin) push(out, b);
	return out;
};

export function expected_running(ctx) {
	let st = store.load_state();
	if (st.zapret_enabled === false || fs.stat(STOPPED_FLAG)) return false;
	let c = ctx ? ctx.uci() : proc.open_uci();
	try { if (c && c.get("zapret2", "config", "run_on_boot") == "0") return false; } catch (e) {}
	return true;
};

export function schedule_reload(sync_singbox) {
	let should = (proc.is_q300_active() || lock.is_held("zapret-reload.lock") || expected_running());
	if (!should) {
		if (sync_singbox) proc.spawn_bg("/usr/bin/routerctl reload-fast");
		return false;
	}
	util.ensure_dir(lock.LOCK_DIR, util.MODE_DIR_700);
	if (!fs.stat(RELOAD_LOCK)) { let lf = fs.open(RELOAD_LOCK, "a+", util.MODE_FIL_600); if (lf) lf.close(); }
	fs.chmod(RELOAD_LOCK, util.MODE_FIL_600);
	util.atomic_write_text(RELOAD_DIRTY, "" + time() + "\n", util.MODE_FIL_600);
	if (sync_singbox) util.atomic_write_text(RELOAD_SYNC, "" + time() + "\n", util.MODE_FIL_600);
	let ql = util.shell_quote(RELOAD_LOCK), qd = util.shell_quote(RELOAD_DIRTY), qs = util.shell_quote(RELOAD_SYNC);
	proc.spawn_bg(
		"exec 9>>" + ql + "; flock -n 9 || { sleep 1; flock -n 9 || exit 0; }; " +
		"while [ -f " + qd + " ]; do rm -f " + qd + "; /etc/init.d/zapret2 restart >/dev/null 2>&1 || true; done; " +
		"if [ -f " + qs + " ]; then rm -f " + qs + "; /usr/bin/routerctl reload-fast >/dev/null 2>&1 || true; fi"
	);
	return true;
};

function read_zapret_uci_fast() {
	let raw = fs.readfile("/etc/config/zapret2") || "";
	let mo = match(raw, /option\s+FLOWOFFLOAD\s+['"]?([^'"\n]+)['"]?/);
	let mm = match(raw, /option\s+MODE_FILTER\s+['"]?([^'"\n]+)['"]?/);
	let ms = match(raw, /--comment=Strategy__([A-Za-z0-9._-]+)/);
	return { offload: mo ? trim(mo[1]) : "none", mode_f: mm ? trim(mm[1]) : "hostlist", strat: ms ? ms[1] : "" };
}

export function status(fast, ctx, state_in, health_in, zlists_in) {
	let own_ctx = !ctx;
	let c_ctx = ctx || proc.create_ctx();
	let nfq = c_ctx.nfqueue();
	let st = state_in || store.load_state();
	let zf = read_zapret_uci_fast();
	let offload = zf.offload, mode_f = zf.mode_f;
	let preset = zf.strat || trim(fs.readfile(PROF_DIR + "/.current") || "") || "custom";
	let h = health_in || health.load_health();
	let cfg = instance.get_config();
	let auto_job = fast ? null : jobs.status("zapret.auto");

	let res = {
		installed: !!(cfg.features?.zapret),
		profile: cfg.profile,
		enabled: (st.zapret_enabled !== false),
		running: nfq.q300,
		queue300: nfq.q300,
		queue65300: nfq.q65300,
		preset: preset,
		offload: offload,
		mode_filter: mode_f,
		zapret_youtube: (st.zapret_youtube !== false),
		zapret_discord: (st.zapret_discord !== false),
		fallback_vpn: !!(h.fallback?.zapret_vpn),
		auto_busy: fast ? (jobs.is_running("zapret.auto") || lock.is_held("zapret-auto.lock")) : ((auto_job?.status == "running") || lock.is_held("zapret-auto.lock"))
	};
	if (!fast) {
		res.profiles = list_profiles();
		res.curated_profiles = list_curated_profiles();
		res.profile_meta = profile_meta();
		let zg = (zlists_in || _zlists()).groups_get_fast();
		res.groups = zg.groups;
		res.counts = zg.counts;
		res.deep = health.normalize_zapret_deep(h.zapret);
		res.auto_job = auto_job;
	}
	if (own_ctx) c_ctx.close();
	return res;
};

function sync_discord_uci(dc_on) {
	let want_udp = dc_on ? "443,19294-19344,50000-65535" : "443", want_dis = dc_on ? "0" : "1";
	try {
		let c = proc.open_uci();
		if (!c) return false;
		if ((c.get("zapret2", "config", "NFQWS2_PORTS_UDP") || "") != want_udp || (c.get("zapret2", "config", "DISABLE_CUSTOM") || "0") != want_dis) {
			c.set("zapret2", "config", "NFQWS2_PORTS_UDP", want_udp);
			c.set("zapret2", "config", "DISABLE_CUSTOM", want_dis);
			c.commit("zapret2");
			proc.sh_exec("/opt/zapret2/sync_config.sh >/dev/null 2>&1");
			return true;
		}
	} catch (e) {}
	return false;
}

function persist_zapret_boot(enabled) {
	store.save_state({ zapret_enabled: !!enabled });
	try {
		let c = proc.open_uci(), want = enabled ? "1" : "0";
		if (c && c.get("zapret2", "config", "run_on_boot") != want) {
			c.set("zapret2", "config", "run_on_boot", want);
			c.commit("zapret2");
		}
	} catch (e) {}
}

export function set_services(data) {
	if (type(data) != "object") return { ok: false, status: 400, code: "INVALID_PARAMS", err: "Некорректные параметры сервисов Zapret2" };
	let has_yt = ("zapret_youtube" in data) || ("youtube" in data);
	let has_dc = ("zapret_discord" in data) || ("discord" in data);
	if (!has_yt && !has_dc) return { ok: false, status: 422, code: "INVALID_PARAMS", err: "Укажите zapret_youtube и/или zapret_discord (true/false)" };
	let yt_raw = ("zapret_youtube" in data) ? data.zapret_youtube : data.youtube;
	let dc_raw = ("zapret_discord" in data) ? data.zapret_discord : data.discord;
	if ((has_yt && type(yt_raw) != "bool") || (has_dc && type(dc_raw) != "bool")) {
		return { ok: false, status: 422, code: "INVALID_PARAMS", err: "zapret_youtube и zapret_discord должны быть булевыми" };
	}

	let next_st = null, comp = null, doc_out = null, inner_err = null;
	lock.with_lock("state.lock", function() {
		let patch = {};
		if (has_yt) patch.zapret_youtube = !!yt_raw;
		if (has_dc) patch.zapret_discord = !!dc_raw;
		if (!store.save_state(patch)) { inner_err = "Не удалось сохранить состояние Zapret2"; return; }
		next_st = store.load_state();
		let zl = _zlists(), doc = zl.load_sync_groups_locked();
		comp = zl.compile_groups_to_flat_locked(doc, next_st);
		if (!comp || !comp.ok) { inner_err = comp?.err || "Не удалось пересобрать списки Zapret2"; return; }
		doc_out = zl.format_groups_out(doc);
	}, { reentrant: true });
	if (inner_err) return { ok: false, status: 500, code: "IO_ERROR", err: inner_err };

	let yt_on = (next_st.zapret_youtube !== false), dc_on = (next_st.zapret_discord !== false);
	sync_discord_uci(dc_on);

	health.update_health(function(h) {
		if (!yt_on && !dc_on) { h.fallback.zapret_vpn = false; h.fallback.zapret_since = 0; h.fallback.zapret_reason = ""; }
		if (type(h.zapret) == "object") {
			let hz = h.zapret, ck = (type(hz.checks) == "object") ? hz.checks : {};
			hz.yt_enabled = yt_on; hz.dc_enabled = dc_on;
			if (!yt_on) { hz.yt_ok = null; hz.speed_mbps = 0; hz.chunk_kb = 0; hz.quic_status = ""; delete ck.yt_page; delete ck.yt_stream; delete ck.yt_quic; }
			if (!dc_on) { hz.dc_ok = null; delete ck.dc_api; delete ck.dc_cdn; delete ck.dc_wss; delete ck.dc_udp; }
			hz.checks = ck;
			if (!yt_on && !dc_on) { hz.healthy = true; hz.failed = []; hz.summary = "YouTube и Discord выключены в Zapret2"; }
			else {
				let kf = [];
				for (let f in (hz.failed || [])) {
					if ((!yt_on && (f == "yt_page" || f == "yt_stream")) || (!dc_on && (f == "dc_api" || f == "dc_wss" || f == "dc_udp"))) continue;
					push(kf, f);
				}
				hz.failed = kf;
				if (length(kf) == 0) {
					hz.healthy = true; h.fallback.zapret_vpn = false; h.fallback.zapret_since = 0; h.fallback.zapret_reason = "";
					hz.summary = (yt_on && dc_on) ? "Ожидает проверки (YouTube и Discord)" : (yt_on ? "Ожидает проверки (YouTube)" : "Ожидает проверки (Discord)");
				} else hz.summary = "Сбой: " + join(", ", kf);
			}
		}
	});

	// Non-blocking debounced reload (prevents 8-22s CGI block!)
	let scheduled = schedule_reload(true);
	util.syslog("routerctl-zapret", "info", sprintf("Zapret2 services updated: yt=%d dc=%d reload_bg=%d", yt_on?1:0, dc_on?1:0, scheduled?1:0));
	return { ok: true, zapret_youtube: yt_on, zapret_discord: dc_on, reloading: true, groups: doc_out, counts: comp.counts, status: status(false) };
};

export function apply_profile(name, sync_now) {
	name = trim("" + (name ?? ""));
	if (!(name in list_profiles())) return { ok: false, status: 404, code: "NOT_FOUND", err: "Неизвестный профиль: " + name };
	if (fs.stat(STOPPED_FLAG)) fs.unlink(STOPPED_FLAG);
	let cmd = "/usr/bin/zapret-profile apply " + util.shell_quote(name);
	if (sync_now) {
		let r = proc.sh_exec(cmd + " 2>&1");
		if (r.code != 0) return { ok: false, status: 500, code: "APPLY_FAILED", err: trim(r.out) || "Ошибка применения профиля" };
		return { ok: true, preset: name, out: trim(r.out) };
	}
	health.update_health(function(h) { if (h.fallback.zapret_vpn) { h.fallback.zapret_vpn = false; h.fallback.zapret_since = 0; h.fallback.zapret_reason = ""; } });
	proc.spawn_bg(cmd + " >/dev/null 2>&1 && /usr/bin/routerctl reload-fast >/dev/null 2>&1 || true");
	return { ok: true, preset: name, applying: true };
};

export function action(op, arg) {
	if (op == "start") {
		if (fs.stat(STOPPED_FLAG)) fs.unlink(STOPPED_FLAG);
		persist_zapret_boot(true);
		health.update_health(function(h) { h.fallback.zapret_vpn = false; h.fallback.zapret_since = 0; h.fallback.zapret_reason = ""; });
		proc.spawn_bg("/etc/init.d/zapret2 start >/dev/null 2>&1 && /usr/bin/routerctl fw-reload >/dev/null 2>&1 || true");
		return { ok: true, op: op, applying: true };
	}
	if (op == "stop") {
		util.ensure_dir(lock.LOCK_DIR, util.MODE_DIR_700);
		util.atomic_write_text(STOPPED_FLAG, "" + time() + "\n", util.MODE_FIL_600);
		persist_zapret_boot(false);
		proc.spawn_bg("/etc/init.d/zapret2 stop >/dev/null 2>&1; /usr/bin/routerctl fw-reload >/dev/null 2>&1 || true");
		return { ok: true, op: op, applying: true };
	}
	if (op == "restart") {
		if (fs.stat(STOPPED_FLAG)) fs.unlink(STOPPED_FLAG);
		persist_zapret_boot(true);
		proc.spawn_bg("/etc/init.d/zapret2 restart >/dev/null 2>&1 || true");
		return { ok: true, op: op, applying: true };
	}
	if (op == "clear_auto") {
		let zl = _zlists();
		zl.save_list(zl.IPSET_DIR + "/zapret-hosts-auto.txt", "", true);
		schedule_reload(false);
		return { ok: true, op: op, applying: true };
	}
	if (op == "apply_profile") return apply_profile(arg, false);
	return { ok: false, status: 422, code: "INVALID_OP", err: "Неизвестное действие Zapret2: " + op };
};

export function auto_strategy(job_ctx) {
	let lk = lock.try_lock("zapret-auto.lock");
	if (!lk) return { ok: false, code: "JOB_ALREADY_RUNNING", err: "Автоподбор стратегии Zapret2 уже выполняется" };
	let out = null, err = null;
	try {
		let curated = list_curated_profiles(), st = status(true), orig = st.preset || load_prof_cfg().primary;
		let yt_on = (st.zapret_youtube !== false), dc_on = (st.zapret_discord !== false);
		if (!yt_on && !dc_on) {
			out = { ok: true, skipped: true, strategy: orig, tested: [], summary: "Включите YouTube или Discord в Zapret2" };
		} else {
			let tested = [], winners = [], last_applied = null;
			for (let i = 0; i < length(curated); i++) {
				if (job_ctx && job_ctx.is_cancelled()) break;
				let prof = curated[i];
				if (job_ctx) job_ctx.progress(i, length(curated), "Тест " + prof);
				let ap = apply_profile(prof, true);
				if (!ap.ok) { push(tested, { strategy: prof, healthy: false, speed_mbps: 0, summary: "Ошибка применения", failed: ["apply"] }); continue; }
				last_applied = prof; sleep(2000);
				let dr = common.mod("health").check_zapret_deep(false);
				let mbps = (dr.speed_mbps || 0) * 1.0, dc_ms = int(dr.checks?.dc_api?.ms || 0) + int(dr.checks?.dc_udp?.ms || 0);
				push(tested, { strategy: prof, healthy: !!dr.healthy, speed_mbps: mbps, chunk_kb: int(dr.chunk_kb || 0), dc_ms: dc_ms, summary: dr.summary || "", failed: dr.failed || [] });
				if (dr.healthy) push(winners, { strategy: prof, speed_mbps: mbps, dc_ms: dc_ms, deep: dr });
			}
			if (length(winners) > 0) {
				winners = sort(winners, function(a, b) {
					if (yt_on && a.speed_mbps != b.speed_mbps) return (a.speed_mbps > b.speed_mbps) ? -1 : 1;
					if (!yt_on) { let am = a.dc_ms || 99999, bm = b.dc_ms || 99999; if (am != bm) return (am < bm) ? -1 : 1; }
					return 0;
				});
				let best = winners[0], fdeep = best.deep;
				if (last_applied != best.strategy) { apply_profile(best.strategy, true); sleep(2000); fdeep = common.mod("health").check_zapret_deep(true); }
				else health.update_health(function(h) { h.zapret = fdeep; });
				if (health.load_health().fallback.zapret_vpn) {
					health.update_health(function(h) { h.fallback.zapret_vpn = false; h.fallback.zapret_since = 0; h.fallback.zapret_reason = ""; });
					proc.spawn_bg("/usr/bin/routerctl reload-fast");
				}
				util.syslog("routerctl-zapret", "info", sprintf("Auto-strategy selected %s (%.2f Mbps)", best.strategy, best.speed_mbps));
				out = { ok: true, healthy: true, switched: (best.strategy != orig), from: orig, strategy: best.strategy, speed_mbps: best.speed_mbps, passed_count: length(winners), tested: tested, deep: fdeep };
			} else {
				let restore = (orig in curated) ? orig : (curated[0] || load_prof_cfg().primary);
				if (last_applied != restore) { apply_profile(restore, true); sleep(1500); }
				let rdeep = common.mod("health").check_zapret_deep(true);
				out = { ok: true, healthy: false, all_failed: true, strategy: restore, speed_mbps: 0, passed_count: 0, tested: tested, deep: rdeep };
			}
		}
	} catch (e) { err = e; }
	lk.release();
	if (err != null) die(err);
	return out;
};

export function get_effective_bypass_domains(st) { return _zlists().get_effective_bypass_domains(st); };
