// 2-Stage Service-Aware Smart Select & Deep Pool Check (unified domains/health.uc + core/jobs.uc)
import * as fs from "fs";
import * as util from "/usr/lib/routerctl/core/util.uc";
import * as lock from "/usr/lib/routerctl/core/lock.uc";
import * as store from "/usr/lib/routerctl/core/store.uc";
import * as proc from "/usr/lib/routerctl/core/proc.uc";
import * as clash from "/usr/lib/routerctl/net/clash.uc";
import * as fw from "/usr/lib/routerctl/net/fw.uc";
import * as health from "/usr/lib/routerctl/domains/health.uc";
import * as pool from "/usr/lib/routerctl/domains/vpn/pool.uc";

const WD_DEAD_FILE = lock.LOCK_DIR + "/wd-dead.ts";
const MAX_DEEP_CANDIDATES = 6;

function candidate_better(cand, best) {
	if (!best) return true;
	if (cand.tier != best.tier) return cand.tier < best.tier;
	if (cand.tier == 3) {
		if (cand.core_pass != best.core_pass) return cand.core_pass > best.core_pass;
		if (cand.ai_pass != best.ai_pass) return cand.ai_pass > best.ai_pass;
	}
	if (cand.score != best.score) return cand.score > best.score;
	return cand.delay < best.delay;
}

export function check_vpn_pool(scope, opts, job_ctx) {
	if (!pool.is_running()) return { ok: false, code: "DAEMON_UNAVAILABLE", err: "sing-box не запущен" };
	let o = (type(opts) == "object") ? opts : {};
	let sc = scope || "active";

	if (sc == "node") {
		let tag = trim("" + (o.tag || ""));
		if (!tag) return { ok: false, code: "INVALID_PARAMS", err: "Не указан сервер" };
		let found = false;
		for (let s in (store.load_servers().servers || [])) if (s && s.tag == tag) { found = true; break; }
		if (!found) return { ok: false, code: "NOT_FOUND", err: "Сервер не найден" };
		if (job_ctx) job_ctx.progress(0, 1, "Проверка " + tag);
		let r = health.check_vpn_node_deep(tag);
		if (!r || r.err) return { ok: false, err: r?.err || "Ошибка проверки узла" };
		if (job_ctx) job_ctx.progress(1, 1, tag);
		return { ok: true, scope: "node", server_tag: tag, result: r };
	}

	let px = clash.get_proxies(3000);
	if (!px || !px.VPN) return { ok: false, code: "DAEMON_UNAVAILABLE", err: "Clash API недоступен" };
	let act_srv = pool.resolve_active(px).active_server || "";

	if (sc == "active") {
		let targets = [], seen = {};
		if (act_srv) { push(targets, act_srv); seen[act_srv] = true; }
		for (let k, v in px) {
			if (substr(k, 0, 4) != "DEV_" || v?.type != "Selector" || !v.now || v.now == "VPN") continue;
			let leaf = pool.resolve_leaf(px, v.now);
			if (leaf && !seen[leaf]) { seen[leaf] = true; push(targets, leaf); }
		}
		let results = [];
		for (let i = 0; i < length(targets); i++) {
			if (job_ctx && job_ctx.is_cancelled()) return { ok: true, cancelled: true, results: results };
			let t = targets[i];
			if (job_ctx) job_ctx.progress(i, length(targets), "Проверка " + t);
			push(results, health.check_vpn_node_deep(t, { is_active: (t == act_srv), active_server: act_srv }));
		}
		if (job_ctx) job_ctx.progress(length(targets), length(targets), "Готово");
		return { ok: true, scope: "active", active_server: act_srv, results: results };
	}

	// "top": Stage 1 parallel ping -> Stage 2 unified 10-probe check on top N alive candidates
	let dlk = lock.try_lock("deep.lock");
	if (!dlk) return { ok: false, code: "JOB_ALREADY_RUNNING", running: true, err: "Глубокая проверка пула уже выполняется" };
	let out = null, err = null;
	try {
		let nodes = (type(px["Auto (Best)"]?.all) == "array") ? px["Auto (Best)"].all : [];
		let limit = int(o.limit || 5);
		if (limit < 1) limit = 5;
		if (limit > 8) limit = 8;
		if (job_ctx) job_ctx.progress(0, limit, "Пинг пула серверов…");
		let delays = pool.ping_tags_parallel(nodes, 3500, px);
		let alive = [];
		for (let n in nodes) if ((delays[n] || 0) > 0) push(alive, { tag: n, delay: delays[n] });
		alive = sort(alive, function(a, b) { return a.delay - b.delay; });

		let cands = [], seen = {};
		if (act_srv && (delays[act_srv] || 0) > 0) { push(cands, act_srv); seen[act_srv] = true; }
		for (let a in alive) {
			if (length(cands) >= limit) break;
			if (!seen[a.tag]) { seen[a.tag] = true; push(cands, a.tag); }
		}
		let results = [];
		for (let i = 0; i < length(cands); i++) {
			if (job_ctx && job_ctx.is_cancelled()) break;
			let tag = cands[i];
			if (job_ctx) job_ctx.progress(i, length(cands), "Проверка " + tag);
			push(results, health.check_vpn_node_deep(tag, { is_active: (tag == act_srv), active_server: act_srv }));
		}
		if (job_ctx) job_ctx.progress(length(results), length(cands), "Готово");
		out = { ok: true, scope: "top", active_server: act_srv, tested: length(results), results: results };
	} catch (e) { err = e; }
	dlk.release();
	if (err != null) die(err);
	return out;
};

export function smart_select(dry_run, force, job_ctx) {
	if (!force && !dry_run && store.load_state().vpn_auto_failover === false) {
		return { ok: true, skipped: "auto_failover_disabled" };
	}
	if (!pool.is_running()) return { ok: false, code: "DAEMON_UNAVAILABLE", err: "sing-box не запущен" };
	let lk = lock.try_lock("smart.lock");
	if (!lk) return { ok: false, code: "JOB_ALREADY_RUNNING", err: "Автоподбор уже выполняется" };

	let out = null, err = null;
	try {
		let px = clash.get_proxies(3000);
		let nodes = (px && type(px["Auto (Best)"]?.all) == "array") ? px["Auto (Best)"].all : [];
		if (length(nodes) == 0) {
			out = { ok: false, err: "Нет узлов в Auto (Best)" };
		} else {
			let cur_act = pool.resolve_active(px).active_server || "";
			if (job_ctx) job_ctx.progress(0, length(nodes), "Пинг серверов…");
			let delays = pool.ping_tags_parallel(nodes, 3500, px);
			let alive = [], results = [];
			for (let n in nodes) {
				let d = (n in delays) ? delays[n] : -1;
				if (d > 0) push(alive, { tag: n, delay: d });
				else push(results, { tag: n, delay: -1, mbps: 0, score: 0, tier: 4, core_pass: 0, ai_pass: 0, passed: 0 });
			}
			alive = sort(alive, function(a, b) { return a.delay - b.delay; });

			let limit = (length(alive) < MAX_DEEP_CANDIDATES) ? length(alive) : MAX_DEEP_CANDIDATES;
			let best = null;
			for (let i = 0; i < limit; i++) {
				if (job_ctx && job_ctx.is_cancelled()) break;
				let node = alive[i].tag, d = alive[i].delay;
				if (job_ctx) job_ctx.progress(i, limit, "Тест " + node);
				let dr = health.check_vpn_node_deep(node, { active_server: cur_act });
				let hard_ok = !!dr.healthy, openai_ok = !!dr.openai_ok;
				let tier = (hard_ok && openai_ok) ? 1 : (hard_ok ? 2 : 3);
				let mbps = (dr.speed_mbps || 0) * 1.0;
				if (mbps <= 0 && (hard_ok || ((!best || best.tier == 3) && int(dr.core_pass || 0) >= 2))) {
					let sp = health.speed_probe_bench(node, 524288);
					if (sp.ok && sp.mbps > 0) mbps = sp.mbps;
				}
				let score = (mbps > 0) ? int((mbps * 1000.0) / d + 0.5) : int(10000 / d);
				if (score < 1) score = 1;
				let rec = {
					tag: node, delay: d, mbps: int(mbps * 10 + 0.5) / 10.0, score: score, tier: tier,
					hard_ok: hard_ok, core_pass: int(dr.core_pass || 0), ai_pass: int(dr.ai_pass || 0),
					openai_ok: openai_ok, passed: int(dr.passed || 0), total: 10, failed: dr.failed || [], _deep: dr
				};
				if (candidate_better(rec, best)) best = rec;
				push(results, {
					tag: rec.tag, delay: rec.delay, mbps: rec.mbps, score: rec.score, tier: rec.tier,
					hard_ok: rec.hard_ok, passed: rec.passed, total: 10, failed: rec.failed
				});
			}
			for (let i = limit; i < length(alive); i++) push(results, { tag: alive[i].tag, delay: alive[i].delay, skipped: true });

			let selected = "";
			if (length(alive) > 0 && fs.stat(WD_DEAD_FILE)) fs.unlink(WD_DEAD_FILE);
			if (best && !dry_run && !(job_ctx && job_ctx.is_cancelled())) {
				let allow_apply = true, was_paused = false;
				lock.with_lock("state.lock", function() {
					let cur = store.load_state();
					if (!force && cur.vpn_auto_failover === false) { allow_apply = false; return; }
					was_paused = !!cur.vpn_failover_paused;
					store.save_state({ vpn_selected_server: best.tag, vpn_failover_paused: false, vpn_paused_server: "" });
				}, { reentrant: true });
				if (allow_apply) {
					selected = best.tag;
					clash.select_proxy("VPN", selected);
					if (cur_act && cur_act != selected) clash.close_connections_by_chain(cur_act);
					if (was_paused) fw.run("up");
					proc.spawn_bg("/usr/bin/routerctl gen-config");
					if (best._deep) health.update_health(function(h) { h.vpn = best._deep; });
					util.syslog("routerctl-smart", "info", sprintf("Selected best (T%d %d/10 %.1fMbps %dms score=%d): %s", best.tier, best.passed, best.mbps, best.delay, best.score, selected));
				}
			} else if (best && dry_run) {
				selected = best.tag;
			}
			if (job_ctx) job_ctx.progress(limit, limit, selected ? ("Выбран " + selected) : "Готово");
			out = {
				ok: true, selected: selected, best_score: best ? best.score : 0,
				best_tier: best ? best.tier : 0, tested: limit, total_candidates: length(nodes), results: results
			};
		}
	} catch (e) { err = e; }
	lk.release();
	if (err != null) die(err);
	return out;
};
