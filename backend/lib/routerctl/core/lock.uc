// Fail-closed kernel flock manager with strict lock hierarchy (zero O_TRUNC, zero mtime race)
import * as fs from "fs";
import * as util from "/usr/lib/routerctl/core/util.uc";

export const LOCK_DIR = util.LOCK_DIR;
export const RUN_DIR  = util.RUN_DIR;

// Strict ascending lock order:
//  -2: async job coordinators (job-*.lock) — outermost per-job worker lock
//  -1: watchdog (top-level periodic coordinator; may invoke zapret-auto, state, health, bench)
//   0: outer subsystem/job coordinators (sub-update, openflux, tgws-auto, smart, deep, zapret-auto)
//   1: apply
//   2: state (zapret-list aliased -> state to eliminate AB/BA deadlock structurally)
//   3: health
//   4: bench
//   5: fw
//   6: job (job.lock start-guard, zapret-reload, default for custom locks)
//   7: independent leaves (auth, session, bruteforce, apply-dirty) — never acquire other locks inside
export const TIERS = {
	"watchdog.lock":      -1,
	"watchdog-fast.lock": -1,
	"watchdog-deep.lock": -1,
	"sub-update.lock":     0,
	"openflux.lock":       0,
	"tgws-auto.lock":      0,
	"smart.lock":          0,
	"deep.lock":           0,
	"zapret-auto.lock":    0,
	"apply.lock":          1,
	"state.lock":          2,
	"health.lock":         3,
	"bench.lock":          4,
	"fw.lock":             5,
	"job.lock":            6,
	"zapret-reload.lock":  6,
	"auth.lock":           7,
	"session.lock":        7,
	"bruteforce.lock":     7,
	"apply-dirty.lock":    7
};

const ALIASES = {
	"zapret-list.lock": "state.lock",
	"sub.lock":         "sub-update.lock"
};

let _held_stack = [];

export function canonical_name(name) {
	if (type(name) != "string" || length(name) == 0) die("Invalid lock name");
	let base = name;
	let pfx = LOCK_DIR + "/";
	if (substr(base, 0, length(pfx)) == pfx) base = substr(base, length(pfx));
	if (index(base, "/") >= 0 || index(base, "..") >= 0 || !match(base, /^[A-Za-z0-9._-]+$/)) {
		die("Invalid lock name: " + name);
	}
	if (substr(base, -5) != ".lock") base += ".lock";
	return ALIASES[base] || base;
};

export function tier_of(canon) {
	if (substr(canon, 0, 4) == "job-") return -2;
	return (canon in TIERS) ? TIERS[canon] : 6;
};

function find_held(canon) {
	for (let i = 0; i < length(_held_stack); i++) {
		if (_held_stack[i].canon == canon) return _held_stack[i];
	}
	return null;
}

function remove_held_entry(entry) {
	for (let i = length(_held_stack) - 1; i >= 0; i--) {
		if (_held_stack[i] == entry) {
			splice(_held_stack, i, 1);
			return;
		}
	}
}

function check_hierarchy(canon, tier, allow_reentrant) {
	let existing = find_held(canon);
	if (existing) {
		if (allow_reentrant) return existing;
		die(sprintf("Lock hierarchy violation: lock %s (tier %d) already held (reentrant not opted-in)", canon, tier));
	}
	if (length(_held_stack) > 0) {
		let top = _held_stack[length(_held_stack) - 1];
		if (tier <= top.tier) {
			die(sprintf("Lock hierarchy violation: cannot acquire %s (tier %d) while holding %s (tier %d)",
				canon, tier, top.canon, top.tier));
		}
	}
	return null;
}

export function held_stack() {
	let out = [];
	for (let e in _held_stack) push(out, { name: e.canon, tier: e.tier, depth: e.depth });
	return out;
};

export function with_lock(name, fn, opts) {
	let canon = canonical_name(name);
	let tier = tier_of(canon);
	let reentrant = !!(type(opts) == "object" && opts.reentrant === true);
	let existing = check_hierarchy(canon, tier, reentrant);
	if (existing) {
		existing.depth++;
		let res = null, err = null;
		try { res = fn(); } catch (e) { err = e; }
		existing.depth--;
		if (err != null) die(err);
		return res;
	}

	if (!util.ensure_dir(LOCK_DIR, util.MODE_DIR_700)) {
		die("Lock directory unavailable: " + LOCK_DIR);
	}
	let path = LOCK_DIR + "/" + canon;
	let f = fs.open(path, "a+", util.MODE_FIL_600);
	if (!f) {
		die("Lock open failed (fail-closed): " + path);
	}
	fs.chmod(path, util.MODE_FIL_600);
	if (!f.lock("x")) {
		try { f.close(); } catch (e) {}
		die("Lock acquire failed (fail-closed): " + path);
	}

	let entry = { canon: canon, tier: tier, depth: 1 };
	push(_held_stack, entry);
	let res = null, err = null;
	try {
		res = fn();
	} catch (e) {
		err = e;
	}
	remove_held_entry(entry);
	try { f.lock("u"); } catch (e) {}
	try { f.close(); } catch (e) {}
	if (err != null) die(err);
	return res;
};

export function try_lock(name) {
	let canon = canonical_name(name);
	let tier = tier_of(canon);
	check_hierarchy(canon, tier, false);

	if (!util.ensure_dir(LOCK_DIR, util.MODE_DIR_700)) {
		die("Lock directory unavailable: " + LOCK_DIR);
	}
	let path = LOCK_DIR + "/" + canon;
	let f = fs.open(path, "a+", util.MODE_FIL_600);
	if (!f) {
		die("Lock open failed (fail-closed): " + path);
	}
	fs.chmod(path, util.MODE_FIL_600);
	if (!f.lock("xn")) {
		try { f.close(); } catch (e) {}
		return null;
	}
	let pid = fs.readlink("/proc/self") || "0";
	try {
		f.truncate(0);
		f.seek(0);
		f.write(pid + "\n");
		f.flush();
	} catch (e) {}

	let entry = { canon: canon, tier: tier, depth: 1 };
	push(_held_stack, entry);
	let released = false;
	return {
		f: f,
		path: path,
		name: canon,
		release: function() {
			if (released) return;
			released = true;
			remove_held_entry(entry);
			try { f.lock("u"); } catch (e) {}
			try { f.close(); } catch (e) {}
		}
	};
};

export function is_held(name) {
	let canon = canonical_name(name);
	if (find_held(canon)) return true;
	let path = LOCK_DIR + "/" + canon;
	if (!fs.stat(path)) return false;
	let f = fs.open(path, "a+", util.MODE_FIL_600);
	if (!f) return false;
	if (f.lock("xn")) {
		try { f.lock("u"); } catch (e) {}
		try { f.close(); } catch (e) {}
		return false;
	}
	try { f.close(); } catch (e) {}
	return true;
};
