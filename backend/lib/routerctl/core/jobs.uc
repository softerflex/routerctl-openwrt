// Unified async job runner (202 Accepted, per-type flock, progress, PGID cancel, crash detection)
import * as fs from "fs";
import * as util from "/usr/lib/routerctl/core/util.uc";
import * as lock from "/usr/lib/routerctl/core/lock.uc";

export const JOBS_DIR = util.RUN_DIR + "/jobs";

export const VALID_TYPES = {
	"vpn.deep":            true,
	"vpn.smart":           true,
	"vpn.ping":            true,
	"vpn.check_paused":    true,
	"subs.update":         true,
	"zapret.test":         true,
	"zapret.auto":         true,
	"tgws.check":          true,
	"tgws.auto":           true,
	"openflux.check":      true,
	"openflux.share":      true,
	"health.all":          true,
	"troubleshoot.domain": true
};

export function is_valid_type(jtype) {
	return (type(jtype) == "string" && !!VALID_TYPES[jtype]);
};

function lock_name_for(jtype) {
	return "job-" + jtype + ".lock";
}

function state_path(jtype)  { return JOBS_DIR + "/" + jtype + ".json"; }
function params_path(jtype) { return JOBS_DIR + "/" + jtype + ".params.json"; }
function cancel_path(jtype) { return JOBS_DIR + "/" + jtype + ".cancel"; }
function log_path(jtype)    { return JOBS_DIR + "/" + jtype + ".log"; }

function read_json(path) {
	let raw = fs.readfile(path);
	if (!raw) return null;
	try { let v = json(raw); return (type(v) == "object") ? v : null; } catch (e) { return null; }
}

function empty_job(jtype) {
	return {
		id: "",
		type: jtype,
		status: "idle",
		pid: 0,
		pgid: 0,
		started_at: 0,
		updated_at: 0,
		finished_at: 0,
		progress: { done: 0, total: 0, label: "" },
		result: null,
		error: null
	};
}

function public_job(j) {
	if (type(j) != "object") return null;
	return {
		id: j.id || "",
		type: j.type || "",
		status: j.status || "idle",
		started_at: int(j.started_at || 0),
		updated_at: int(j.updated_at || 0),
		finished_at: int(j.finished_at || 0),
		progress: (type(j.progress) == "object") ? {
			done: int(j.progress.done || 0),
			total: int(j.progress.total || 0),
			label: "" + (j.progress.label || "")
		} : { done: 0, total: 0, label: "" },
		result: (j.result != null) ? j.result : null,
		error: (j.error != null) ? j.error : null
	};
}

function read_own_pgid(pid) {
	let raw = fs.readfile("/proc/" + pid + "/stat");
	if (!raw) return pid;
	let rp = rindex(raw, ")");
	if (rp < 0) return pid;
	let f = split(trim(substr(raw, rp + 1)), /[ \t]+/);
	// After ") ": state(0) ppid(1) pgrp(2)
	return (length(f) >= 3 && match(f[2], /^[0-9]+$/)) ? int(f[2]) : pid;
}

export function is_running(jtype) {
	if (!is_valid_type(jtype)) return false;
	return lock.is_held(lock_name_for(jtype));
};

export function status(jtype) {
	if (!is_valid_type(jtype)) return null;
	let j = read_json(state_path(jtype));
	if (!j) return public_job(empty_job(jtype));
	let active = lock.is_held(lock_name_for(jtype));
	if (j.status == "running" && !active && (time() - int(j.started_at || 0)) >= 4) {
		// Re-read once to avoid racing with worker's final status write before unlock
		let j2 = read_json(state_path(jtype));
		if (j2 && j2.status != "running") {
			j = j2;
		} else if (!lock.is_held(lock_name_for(jtype))) {
			j.status = "error";
			j.finished_at = time();
			j.updated_at = j.finished_at;
			j.error = { code: "WORKER_CRASHED", message: "Фоновый процесс задачи завершился аварийно" };
			util.atomic_write_json(state_path(jtype), j, util.MODE_FIL_600, false);
		}
	}
	return public_job(j);
};

export function list_all() {
	let out = {};
	for (let k in keys(VALID_TYPES)) {
		if (fs.stat(state_path(k))) out[k] = status(k);
	}
	return out;
};

export function start(jtype, params) {
	if (!is_valid_type(jtype)) {
		return { ok: false, status: 422, code: "INVALID_JOB_TYPE", message: "Неизвестный тип задачи: " + (jtype || "") };
	}
	if (!util.ensure_dir(JOBS_DIR, util.MODE_DIR_700)) {
		return { ok: false, status: 500, code: "IO_ERROR", message: "Каталог задач недоступен" };
	}
	let p_obj = (type(params) == "object") ? params : {};
	let res = null;
	lock.with_lock("job.lock", function() {
		let now = time(), cur = read_json(state_path(jtype));
		let held = lock.is_held(lock_name_for(jtype));
		let fresh_start = (cur && cur.status == "running" && (now - int(cur.started_at || 0)) < 5 && int(cur.finished_at || 0) == 0);
		if (held || fresh_start) {
			res = { ok: false, status: 409, code: "JOB_ALREADY_RUNNING", message: "Задача «" + jtype + "» уже выполняется", already_running: true, job: public_job(cur || empty_job(jtype)) };
			return;
		}
		let jid = util.random_hex(8) || ("" + now);
		fs.unlink(cancel_path(jtype));
		if (!util.atomic_write_json(params_path(jtype), p_obj, util.MODE_FIL_600, false)) {
			res = { ok: false, status: 500, code: "IO_ERROR", message: "Не удалось записать параметры задачи" };
			return;
		}
		let job = { id: jid, type: jtype, status: "running", pid: 0, pgid: 0, started_at: now, updated_at: now, finished_at: 0, progress: { done: 0, total: 0, label: "Запуск…" }, result: null, error: null };
		if (!util.atomic_write_json(state_path(jtype), job, util.MODE_FIL_600, false)) {
			res = { ok: false, status: 500, code: "IO_ERROR", message: "Не удалось сохранить состояние задачи" };
			return;
		}
		system(sprintf("(setsid /usr/bin/routerctl job-run %s %s </dev/null >%s 2>&1 &) </dev/null >/dev/null 2>&1",
			util.shell_quote(jtype), util.shell_quote(jid), util.shell_quote(log_path(jtype))));
		res = { ok: true, status: 202, job: public_job(job) };
	});
	return res;
};

function sweep_dead_probe_tmp() {
	let root = util.RUN_DIR + "/tmp", entries = fs.lsdir(root);
	if (type(entries) != "array") return;
	let now = time();
	for (let name in entries) {
		let mp = match(name, /^(prb|yi)_([0-9]+)_[0-9a-f]+(\.json)?$/);
		let mu = !mp && match(name, /^(prb_[0-9a-f]+|yi_[0-9a-f]+\.json)$/);
		if (!mp && !mu) continue;
		let p = root + "/" + name, st = fs.stat(p);
		if (!st) continue;
		if (mp) { if (fs.stat("/proc/" + mp[2])) continue; }
		else if ((now - int(st.mtime || 0)) < 120) continue;
		if (st.type == "directory") {
			for (let fn in (fs.lsdir(p) || [])) fs.unlink(p + "/" + fn);
			fs.rmdir(p);
		} else fs.unlink(p);
	}
}

export function cancel(jtype) {
	if (!is_valid_type(jtype)) {
		return { ok: false, status: 422, code: "INVALID_JOB_TYPE", message: "Неизвестный тип задачи: " + (jtype || "") };
	}
	util.ensure_dir(JOBS_DIR, util.MODE_DIR_700);
	let j = read_json(state_path(jtype));
	if (!j || (j.status != "running" && !lock.is_held(lock_name_for(jtype)))) {
		fs.unlink(params_path(jtype));
		fs.unlink(cancel_path(jtype));
		return { ok: true, status: 200, cancelled: false, job: public_job(j || empty_job(jtype)) };
	}
	util.atomic_write_text(cancel_path(jtype), "" + time() + "\n", util.MODE_FIL_600);
	let pgid = int(j.pgid || j.pid || 0);
	let pid = int(j.pid || 0);
	if (pgid > 1) {
		let cmdl = fs.readfile("/proc/" + (pid > 1 ? pid : pgid) + "/cmdline") || "";
		if (index(cmdl, "routerctl") >= 0) {
			system("kill -TERM -" + pgid + " 2>/dev/null || kill -TERM " + pgid + " 2>/dev/null || true");
			for (let w = 0; w < 10; w++) {
				if (!lock.is_held(lock_name_for(jtype))) break;
				sleep(50);
			}
		}
	}
	j.status = "cancelled";
	j.finished_at = time();
	j.updated_at = j.finished_at;
	j.error = null;
	util.atomic_write_json(state_path(jtype), j, util.MODE_FIL_600, false);
	fs.unlink(params_path(jtype));
	if (pid > 0 && !lock.is_held(lock_name_for(jtype))) {
		fs.unlink(cancel_path(jtype));
		sweep_dead_probe_tmp();
	}
	return { ok: true, status: 200, cancelled: true, job: public_job(j) };
};

export function run_worker(jtype, job_id, dispatch_fn) {
	if (!is_valid_type(jtype)) return 1;
	util.ensure_dir(JOBS_DIR, util.MODE_DIR_700);
	let lk = lock.try_lock(lock_name_for(jtype));
	if (!lk) return 0;

	let pid = int(fs.readlink("/proc/self") || 0);
	let pgid = read_own_pgid(pid);
	let now = time();
	let params = read_json(params_path(jtype)) || {};
	let cur = read_json(state_path(jtype)) || empty_job(jtype);
	if (job_id && cur.id && cur.id != job_id) {
		lk.release();
		return 0;
	}
	let is_cancelled = function() { return !!fs.stat(cancel_path(jtype)); };
	if (cur.status == "cancelled" || is_cancelled()) {
		cur.status = "cancelled";
		cur.finished_at = int(cur.finished_at || now);
		cur.updated_at = now;
		util.atomic_write_json(state_path(jtype), cur, util.MODE_FIL_600, false);
		fs.unlink(params_path(jtype));
		fs.unlink(cancel_path(jtype));
		lk.release();
		return 0;
	}
	cur.id = job_id || cur.id || ("" + now);
	cur.type = jtype;
	cur.status = "running";
	cur.pid = pid;
	cur.pgid = pgid;
	cur.started_at = int(cur.started_at || now);
	cur.updated_at = now;
	cur.finished_at = 0;
	util.atomic_write_json(state_path(jtype), cur, util.MODE_FIL_600, false);

	let ctx = {
		id: cur.id,
		type: jtype,
		params: params,
		is_cancelled: is_cancelled,
		progress: function(done, total, label) {
			if (is_cancelled()) return;
			cur.progress = { done: int(done || 0), total: int(total || 0), label: "" + (label || "") };
			cur.updated_at = time();
			util.atomic_write_json(state_path(jtype), cur, util.MODE_FIL_600, false);
		}
	};

	let rc = 0;
	try {
		if (is_cancelled()) {
			cur.status = "cancelled";
		} else {
			let out = dispatch_fn(jtype, params, ctx);
			if (is_cancelled()) {
				cur.status = "cancelled";
			} else if (type(out) == "object" && out.ok === false) {
				cur.status = "error";
				cur.error = { code: out.code || "JOB_FAILED", message: out.message || out.err || "Ошибка выполнения задачи" };
				rc = 1;
			} else {
				cur.status = "done";
				cur.result = out;
				cur.error = null;
				if (int(cur.progress.total || 0) > 0) cur.progress.done = cur.progress.total;
			}
		}
	} catch (e) {
		if (is_cancelled()) {
			cur.status = "cancelled";
		} else {
			cur.status = "error";
			cur.error = { code: "JOB_EXCEPTION", message: "" + (e?.message ?? e) };
			util.syslog("routerctl-jobs", "err", sprintf("Job %s (%s) failed: %s", jtype, cur.id, "" + e));
			rc = 1;
		}
	}
	cur.finished_at = time();
	cur.updated_at = cur.finished_at;
	util.atomic_write_json(state_path(jtype), cur, util.MODE_FIL_600, false);
	fs.unlink(params_path(jtype));
	fs.unlink(cancel_path(jtype));
	lk.release();
	return rc;
};
