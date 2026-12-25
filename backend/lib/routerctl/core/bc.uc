// Transparent tmpfs bytecode cache (/tmp/routerctl-run/bc, 0700 root-only, mtime-invalidated)
import * as fs from "fs";
import * as util from "/usr/lib/routerctl/core/util.uc";

export const BC_DIR = util.RUN_DIR + "/bc";

function newest_mtime(files) {
	let mx = 0;
	for (let p in (files || [])) {
		let st = fs.stat(p);
		if (st && int(st.mtime || 0) > mx) mx = int(st.mtime);
	}
	return mx;
}

export function load_cached(name, entry_path, watch_files) {
	if (!global.__rctl_bc) global.__rctl_bc = {};
	if (global.__rctl_bc[name]) return global.__rctl_bc[name];

	let ucb = BC_DIR + "/" + name + ".ucb";
	let st = fs.stat(ucb);
	let src_mt = newest_mtime(watch_files || [entry_path]);
	if (!st || int(st.mtime || 0) < src_mt) {
		util.ensure_dir(BC_DIR, util.MODE_DIR_700);
		let rnd = util.random_hex(6) || ("" + time());
		let tmp_src = BC_DIR + "/." + name + "." + rnd + ".uc";
		let tmp_ucb = BC_DIR + "/." + name + "." + rnd + ".ucb";
		let f = fs.open(tmp_src, "w", util.MODE_FIL_600);
		if (f) {
			f.write('import * as m from "' + entry_path + '"; return m;\n');
			f.close();
			let rc = system(sprintf("ucode -c -s -o %s %s >/dev/null 2>&1", util.shell_quote(tmp_ucb), util.shell_quote(tmp_src)));
			fs.unlink(tmp_src);
			if (rc == 0) {
				fs.chmod(tmp_ucb, util.MODE_FIL_600);
				fs.rename(tmp_ucb, ucb);
			} else {
				fs.unlink(tmp_ucb);
			}
		}
	}
	let mod = null;
	try {
		let fn = loadfile(ucb);
		if (fn) mod = fn();
	} catch (e) { mod = null; }
	if (!mod) mod = loadstring('import * as m from "' + entry_path + '"; return m;')();
	global.__rctl_bc[name] = mod;
	return mod;
};
