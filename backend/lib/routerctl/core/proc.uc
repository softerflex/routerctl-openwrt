// Shared per-request ubus/uci context, /proc inspectors, nfqueue, conntrack & bg spawn
import * as fs from "fs";
import * as util from "/usr/lib/routerctl/core/util.uc";

let _ubus_mod = null;
let _uci_mod  = null;

function _ubus() { if (!_ubus_mod) _ubus_mod = require("ubus"); return _ubus_mod; }
function _uci()  { if (!_uci_mod)  _uci_mod  = require("uci");  return _uci_mod;  }
export function open_uci() { try { return _uci().cursor(); } catch (e) { return null; } };

export function sh_exec(cmd) {
	let p = fs.popen(cmd, "r");
	if (!p) return { code: -1, out: "" };
	let out = p.read("all") || "";
	return { code: p.close(), out: out };
};

export function spawn_bg(cmd, log_path) {
	let target = "/dev/null";
	if (type(log_path) == "string" && length(log_path) > 0) {
		let slash = rindex(log_path, "/");
		if (slash > 0) util.ensure_dir(substr(log_path, 0, slash), util.MODE_DIR_700);
		target = util.shell_quote(log_path);
	}
	system("(" + cmd + " </dev/null >" + target + " 2>&1 &) </dev/null >/dev/null 2>&1");
};

export function read_rss_kb(pid) {
	if (!pid || int(pid) <= 0) return 0;
	let raw = fs.readfile("/proc/" + int(pid) + "/status");
	if (!raw) return 0;
	let m = match(raw, /VmRSS:\s*(\d+)\s*kB/);
	return m ? int(m[1]) : 0;
};

export function read_proc_uptime(pid) {
	if (!pid || int(pid) <= 0) return 0;
	let stat_raw = fs.readfile("/proc/" + int(pid) + "/stat");
	let up_raw = fs.readfile("/proc/uptime");
	if (!stat_raw || !up_raw) return 0;
	let rp = rindex(stat_raw, ")");
	if (rp < 0) return 0;
	let fields = split(trim(substr(stat_raw, rp + 1)), /[ \t]+/);
	if (length(fields) <= 19 || !match(fields[19], /^[0-9]+$/)) return 0;
	let diff = int(split(trim(up_raw), /[ \t]+/)[0] || 0) - int(fields[19]) / 100;
	return (diff > 0) ? diff : 0;
};

export function find_procs(target_names) {
	let want = {}, res = {};
	for (let n in (target_names || [])) { want[n] = true; res[n] = []; }
	let entries = fs.lsdir("/proc");
	if (type(entries) != "array") return res;
	for (let pid in entries) {
		if (!match(pid, /^[0-9]+$/)) continue;
		let comm = trim(fs.readfile("/proc/" + pid + "/comm") || "");
		if (comm && want[comm]) push(res[comm], pid);
	}
	return res;
};

export function find_pids(comm) {
	return find_procs([comm])[comm] || [];
};

export function read_nfqueue() {
	let raw = fs.readfile("/proc/net/netfilter/nfnetlink_queue") || "";
	let q300 = false, q65300 = false, seen = {}, pids = [];
	for (let line in split(raw, "\n")) {
		let p = split(trim(line), /\s+/);
		if (length(p) < 2 || !match(p[1], /^[0-9]+$/) || !fs.stat("/proc/" + p[1])) continue;
		if (p[0] == "300") q300 = true;
		if (p[0] == "65300") q65300 = true;
		if (!seen[p[1]]) { seen[p[1]] = true; push(pids, p[1]); }
	}
	return { q300: q300, q65300: q65300, pids: pids };
};

export function is_q300_active() {
	return read_nfqueue().q300;
};

export function count_conntrack() {
	return int(trim(fs.readfile("/proc/sys/net/netfilter/nf_conntrack_count") || "0"));
};

export function count_conntrack_matches(needle) {
	if (!needle) return count_conntrack();
	let raw = fs.readfile("/proc/net/nf_conntrack");
	if (!raw) return 0;
	return length(split(raw, needle)) - 1;
};

export function create_ctx() {
	let _ub = null, _ub_tried = false;
	let _uc = null, _uc_tried = false;
	let _sys_info = null, _sys_tried = false;
	let _wifi = null, _svc_pids = {}, _nfq = null;

	let get_ubus = function() {
		if (!_ub_tried) {
			_ub_tried = true;
			try { _ub = _ubus().connect(); } catch (e) { _ub = null; }
		}
		return _ub;
	};
	let get_uci = function() {
		if (!_uc_tried) {
			_uc_tried = true;
			try { _uc = _uci().cursor(); } catch (e) { _uc = null; }
		}
		return _uc;
	};

	return {
		ubus: get_ubus,
		uci: get_uci,
		system_info: function() {
			if (!_sys_tried) {
				_sys_tried = true;
				let ub = get_ubus();
				if (ub) { try { _sys_info = ub.call("system", "info"); } catch (e) {} }
			}
			return _sys_info;
		},
		wifi_clients: function() {
			if (_wifi != null) return _wifi;
			let map = {};
			let ub = get_ubus();
			if (ub) {
				let aps = null;
				try { aps = ub.list("hostapd.*"); } catch (e) { aps = null; }
				if (type(aps) != "array" || length(aps) == 0) aps = ["hostapd.phy0-ap0", "hostapd.phy1-ap0"];
				for (let ap in aps) {
					try {
						let cl = ub.call(ap, "get_clients");
						if (cl && cl.clients) {
							let freq = 0;
							try { freq = int(ub.call(ap, "get_status")?.freq || 0); } catch (e2) {}
							let band = (freq >= 5900) ? "6 ГГц" : ((freq >= 5000) ? "5 ГГц" : ((freq > 0) ? "2.4 ГГц" : ((index(ap, "phy1") >= 0 || index(ap, "wlan1") >= 0) ? "5 ГГц" : "2.4 ГГц")));
							for (let m, info in cl.clients) map[lc(m)] = band;
						}
					} catch (e) {}
				}
			}
			_wifi = map;
			return map;
		},
		service_pid: function(svc_name, comm_name) {
			let key = svc_name + "|" + (comm_name || "");
			if (key in _svc_pids) return _svc_pids[key];
			let pid = 0, procd_answered = false;
			let ub = get_ubus();
			if (ub) {
				try {
					let sv = ub.call("service", "list", { name: svc_name });
					if (type(sv) == "object") {
						procd_answered = true;
						let inst = sv[svc_name]?.instances;
						if (type(inst) == "object") {
							for (let k, v in inst) {
								if (v && v.running && int(v.pid || 0) > 0) {
									let p = int(v.pid);
									if (!comm_name || trim(fs.readfile("/proc/" + p + "/comm") || "") == comm_name) { pid = p; break; }
								}
							}
						}
					}
				} catch (e) {}
			}
			if (pid == 0 && !procd_answered && comm_name) {
				let pids = find_pids(comm_name);
				if (length(pids) > 0) pid = int(pids[0] || 0);
			}
			_svc_pids[key] = pid;
			return pid;
		},
		nfqueue: function() {
			if (_nfq == null) _nfq = read_nfqueue();
			return _nfq;
		},
		close: function() {
			if (_ub) {
				try { _ub.disconnect(); } catch (e) {}
				_ub = null;
			}
		}
	};
};
