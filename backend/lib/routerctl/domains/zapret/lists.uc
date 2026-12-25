// Zapret2 Domain Categories, Compiler & Effective Bypass Set (cached counts by mtime/size/ino!)
import * as fs from "fs";
import * as digest from "digest";
import * as util from "/usr/lib/routerctl/core/util.uc";
import * as lock from "/usr/lib/routerctl/core/lock.uc";
import * as store from "/usr/lib/routerctl/core/store.uc";
import * as proc from "/usr/lib/routerctl/core/proc.uc";
import * as common from "/usr/lib/routerctl/common.uc";

export const IPSET_DIR          = "/opt/zapret2/ipset";
export const ZGROUPS_FILE       = "/etc/routerctl/zapret-groups.json";
export const DISABLED_EXCL_MARK = "# --- routerctl:disabled-services ---";
const COUNT_CACHE_FILE          = util.RUN_DIR + "/zapret-counts.json";

const LIST_FILES = {
	u: "zapret-hosts-user.txt",    user: "zapret-hosts-user.txt",
	g: "zapret-hosts-google.txt",  google: "zapret-hosts-google.txt",
	e: "zapret-hosts-user-exclude.txt", exclude: "zapret-hosts-user-exclude.txt",
	a: "zapret-hosts-auto.txt",    auto: "zapret-hosts-auto.txt"
};

export function list_filename(kind) { return LIST_FILES[kind] || null; };

function stat_sig(path) {
	let st = fs.stat(path);
	return st ? (st.mtime + ":" + st.size + ":" + st.inode) : "0:0:0";
}

function count_lines_raw(fname) {
	let raw = fs.readfile(IPSET_DIR + "/" + fname);
	if (!raw) return 0;
	let is_excl = (fname == "zapret-hosts-user-exclude.txt"), n = 0;
	for (let l in split(replace(raw, "\r", ""), "\n")) {
		if (is_excl && trim(l) == DISABLED_EXCL_MARK) break;
		if (length(trim(replace(l, /#.*/, ""))) > 0) n++;
	}
	return n;
}

export function get_counts_cached() {
	let sigs = {
		user:    stat_sig(IPSET_DIR + "/zapret-hosts-user.txt"),
		google:  stat_sig(IPSET_DIR + "/zapret-hosts-google.txt"),
		exclude: stat_sig(IPSET_DIR + "/zapret-hosts-user-exclude.txt"),
		auto:    stat_sig(IPSET_DIR + "/zapret-hosts-auto.txt")
	};
	let cur = store.read_json(COUNT_CACHE_FILE, null);
	if (type(cur) == "object" && type(cur.sigs) == "object" && type(cur.counts) == "object" &&
	    cur.sigs.user == sigs.user && cur.sigs.google == sigs.google &&
	    cur.sigs.exclude == sigs.exclude && cur.sigs.auto == sigs.auto) {
		return cur.counts;
	}
	let counts = {
		user:    count_lines_raw("zapret-hosts-user.txt"),
		google:  count_lines_raw("zapret-hosts-google.txt"),
		exclude: count_lines_raw("zapret-hosts-user-exclude.txt"),
		auto:    count_lines_raw("zapret-hosts-auto.txt")
	};
	util.atomic_write_json(COUNT_CACHE_FILE, { sigs: sigs, counts: counts }, util.MODE_FIL_600, false);
	return counts;
};

export function save_list(path, content, is_auto) {
	if (!util.atomic_write_text(path, content, 0o644)) return false;
	if (is_auto) proc.sh_exec("chown daemon:root " + util.shell_quote(path) + " 2>/dev/null || true");
	return true;
};

function is_valid_ipv6_or_cidr(val) {
	if (type(val) != "string" || index(val, ":") < 0) return false;
	let sl = index(val, "/"), addr = (sl < 0) ? val : substr(val, 0, sl);
	if (length(addr) < 2 || length(addr) > 39 || !match(addr, /^[0-9a-fA-F:]+$/)) return false;
	if (sl >= 0) {
		let pfx = substr(val, sl + 1);
		if (!match(pfx, /^[0-9]{1,3}$/) || (length(pfx) > 1 && substr(pfx, 0, 1) == "0") || int(pfx) > 128) return false;
	}
	return true;
}

function clean_entry(raw, allow_ip, strip_www_url) {
	let s = trim("" + (raw ?? ""));
	if (!s) return null;
	if (substr(s, 0, 1) == "^") {
		let dom = util.clean_domain(substr(s, 1), { strip_www: false });
		return dom ? ("^" + dom) : null;
	}
	if (allow_ip) {
		let tok = lc(util.strip_outer_punct(s));
		if (util.is_valid_ip_or_cidr(tok) || is_valid_ipv6_or_cidr(tok)) return tok;
	}
	let has_url = (index(s, "://") >= 0 || index(s, "/") >= 0);
	return util.clean_domain(s, { strip_www: (strip_www_url === true) ? true : has_url });
}

function strip_caret(dom) { let d = lc(trim("" + (dom ?? ""))); return (substr(d, 0, 1) == "^") ? substr(d, 1) : d; }
function is_ip_token(tok) { let t = strip_caret(tok); return (!t || index(t, "/") >= 0 || index(t, ":") >= 0 || !!match(t, /^[0-9.]+$/)); }

export function is_yt_domain(dom) {
	let d = strip_caret(dom);
	if (!d || is_ip_token(d)) return false;
	if (util.domain_matches_suffix(d, common.YT_DOMAINS)) return true;
	return !!match(d, /(^|\.)(youtube\.[a-z]{2,}(\.[a-z]{2,})?|youtubego\.[a-z]{2,}(\.[a-z]{2,})?|youtu\.be|yt\.be|googlevideo\.com|ytimg\.com|ggpht\.com|youtube-nocookie\.com|youtubeeducation\.com|youtubefanfest\.com|youtubegaming\.com|youtubekids\.com|youtubemobilesupport\.com|withyoutube\.com|nhacmp3youtube\.com|returnyoutubedislikeapi\.com|yting\.com)$/);
};

export function is_dc_domain(dom) {
	let d = strip_caret(dom);
	if (!d || is_ip_token(d)) return false;
	if (util.domain_matches_suffix(d, common.DC_DOMAINS)) return true;
	return !!match(d, /(^|\.)(discord|discordapp|discordcdn|discordstatus|discordmerch|discordpartygames|discordsays|discordsez|discordactivities|discord-activities|dis\.gd)(\.|$)/) || index(d, "discord-") == 0;
};

export function is_tg_domain(dom) {
	let d = strip_caret(dom);
	return (!d || is_ip_token(d)) ? false : !!util.domain_matches_suffix(d, common.TG_DOMAINS);
};

function is_yt_group(g) { return (type(g) == "object" && (g.id == "youtube_google" || g.target == "google")); }
function is_dc_group(g) { return (type(g) == "object" && g.id == "discord"); }

function classify_user_domain(dom) {
	let d = strip_caret(dom);
	if (is_dc_domain(d)) return "discord";
	if (match(d, /(^|\.)(pclead\.co\.uk|offshor\.co\.uk|cakeisalie\.co\.uk|noskomnadzor\.co\.uk|lovetrue\.co\.uk|workers\.dev|cloudflare|encryptedsni\.com)/)) return "telegram_cf";
	return "other";
}

function parse_flat_file(fn) {
	let raw = fs.readfile(IPSET_DIR + "/" + fn) || "", is_excl = (fn == "zapret-hosts-user-exclude.txt");
	let out = [], seen = {};
	for (let l in split(replace(raw, "\r", ""), "\n")) {
		if (is_excl && trim(l) == DISABLED_EXCL_MARK) break;
		l = trim(replace(l, /#.*/, ""));
		if (l && !seen[lc(l)]) { seen[lc(l)] = true; push(out, l); }
	}
	return { raw: raw, sha: digest.sha256(raw), items: out };
}

function seed_groups_from_flat() {
	let u = parse_flat_file("zapret-hosts-user.txt"), g = parse_flat_file("zapret-hosts-google.txt"), e = parse_flat_file("zapret-hosts-user-exclude.txt");
	let st = store.load_state(), dc = [], tg = [], oth = [];
	for (let d in u.items) { let c = classify_user_domain(d); if (c == "discord") push(dc, d); else if (c == "telegram_cf") push(tg, d); else push(oth, d); }
	let doc = {
		version: 1,
		_meta: { user_sha: u.sha, google_sha: g.sha, exclude_sha: e.sha, zapret_youtube: (st.zapret_youtube !== false), zapret_discord: (st.zapret_discord !== false) },
		groups: [
			{ id: "youtube_google", name: "YouTube / Google", target: "google", domains: g.items },
			{ id: "discord", name: "Discord", target: "user", domains: dc },
			{ id: "telegram_cf", name: "Cloudflare / TGWS", target: "user", domains: tg },
			{ id: "other", name: "Другие", target: "user", domains: oth },
			{ id: "exclude", name: "Исключения", target: "exclude", domains: e.items }
		]
	};
	store.write_json(ZGROUPS_FILE, doc, util.MODE_FIL_600, true);
	return doc;
}

function reconcile_target(doc, target, flat_items, st) {
	let yt_on = (st?.zapret_youtube !== false), dc_on = (st?.zapret_discord !== false);
	if (target == "google" && !yt_on) return;
	let fmap = {}, known = {};
	for (let it in flat_items) fmap[lc(it)] = it;
	for (let grp in doc.groups) {
		if (grp.target != target) continue;
		if (target == "user" && !dc_on && is_dc_group(grp)) { for (let d in (grp.domains || [])) known[lc(d)] = true; continue; }
		let kept = [];
		for (let d in (grp.domains || [])) { let kl = lc(d); if (fmap[kl] && !known[kl]) { known[kl] = true; push(kept, fmap[kl]); } }
		grp.domains = kept;
	}
	let find_grp = function(id, name) {
		for (let grp in doc.groups) if (grp.id == id && grp.target == target) return grp;
		for (let grp in doc.groups) if (grp.target == target) return grp;
		let ng = { id: id, name: name, target: target, domains: [] }; push(doc.groups, ng); return ng;
	};
	for (let it in flat_items) {
		let kl = lc(it); if (known[kl]) continue; known[kl] = true;
		if (target == "user") {
			let cid = classify_user_domain(it);
			push(find_grp(cid, (cid == "discord") ? "Discord" : ((cid == "telegram_cf") ? "Cloudflare / TGWS" : "Другие")).domains, it);
		} else if (target == "google") push(find_grp("youtube_google", "YouTube / Google").domains, it);
		else push(find_grp("exclude", "Исключения").domains, it);
	}
}

export function load_sync_groups_locked() {
	let doc = store.read_json(ZGROUPS_FILE, null);
	if (type(doc) != "object" || type(doc.groups) != "array") return seed_groups_from_flat();
	let st = store.load_state();
	if (type(doc._meta) != "object" || (!doc._meta.user_sha && !doc._meta.google_sha && !doc._meta.exclude_sha)) {
		if (length(doc.groups) == 0) return seed_groups_from_flat();
		if (fs.stat(IPSET_DIR)) compile_groups_to_flat_locked(doc, st);
		return doc;
	}
	let dirty = false;
	for (let spec in [["user", "zapret-hosts-user.txt"], ["google", "zapret-hosts-google.txt"], ["exclude", "zapret-hosts-user-exclude.txt"]]) {
		let f = parse_flat_file(spec[1]);
		if (doc._meta[spec[0] + "_sha"] != f.sha) {
			reconcile_target(doc, spec[0], f.items, st);
			doc._meta[spec[0] + "_sha"] = f.sha;
			dirty = true;
		}
	}
	if (dirty) store.write_json(ZGROUPS_FILE, doc, util.MODE_FIL_600, true);
	return doc;
};

export function format_groups_out(doc) {
	let out = [];
	for (let g in (doc?.groups || [])) {
		let doms = (type(g.domains) == "array") ? g.domains : [];
		push(out, { id: g.id, name: g.name, target: g.target, domains: doms, count: length(doms) });
	}
	return out;
};

// Fast read-only groups getter for GET zapret.status (skips lock + SHA recomputation when mtimes fresh!)
export function groups_get_fast() {
	let doc = store.read_json(ZGROUPS_FILE, null);
	if (type(doc) == "object" && type(doc.groups) == "array") {
		let counts = get_counts_cached();
		return { ok: true, version: doc.version || 1, groups: format_groups_out(doc), counts: counts, auto_domains_count: counts.auto };
	}
	return lock.with_lock("state.lock", function() {
		let d = load_sync_groups_locked();
		let counts = get_counts_cached();
		return { ok: true, version: d.version || 1, groups: format_groups_out(d), counts: counts, auto_domains_count: counts.auto };
	}, { reentrant: true });
};

export function compile_groups_to_flat_locked(doc, st_override) {
	let st = (type(st_override) == "object") ? st_override : store.load_state();
	let yt_on = (st.zapret_youtube !== false), dc_on = (st.zapret_discord !== false);
	let buckets = { user: [], google: [], exclude: [] }, seen = { user: {}, google: {}, exclude: {} }, dis = [], seen_dis = {};
	let add_dis = function(d) { let kl = lc(d); if (kl && !seen.exclude[kl] && !seen_dis[kl]) { seen_dis[kl] = true; push(dis, d); } };

	for (let grp in (doc.groups || [])) {
		if (grp.target != "exclude") continue;
		for (let d in (grp.domains || [])) { let kl = lc(d); if (kl && !seen.exclude[kl]) { seen.exclude[kl] = true; push(buckets.exclude, d); } }
	}
	for (let grp in (doc.groups || [])) {
		let t = grp.target;
		if (t == "exclude" || !(t in ["user", "google"])) continue;
		if (is_yt_group(grp)) {
			for (let d in (grp.domains || [])) { let kl = lc(d); if (!kl) continue; if (yt_on) { if (!seen.google[kl]) { seen.google[kl] = true; push(buckets.google, d); } } else add_dis(d); }
		} else if (is_dc_group(grp)) {
			for (let d in (grp.domains || [])) { let kl = lc(d); if (!kl) continue; if (dc_on) { if (!seen.user[kl]) { seen.user[kl] = true; push(buckets.user, d); } } else add_dis(d); }
		} else {
			for (let d in (grp.domains || [])) {
				let kl = lc(d); if (!kl) continue;
				if (!yt_on && is_yt_domain(d)) add_dis(d);
				else if (!dc_on && is_dc_domain(d)) add_dis(d);
				else if (!seen.user[kl]) { seen.user[kl] = true; push(buckets.user, d); }
			}
		}
	}
	if (!yt_on) for (let d in common.YT_DOMAINS) add_dis(d);
	if (!dc_on) for (let d in common.DC_DOMAINS) add_dis(d);

	let shas = { zapret_youtube: yt_on, zapret_discord: dc_on };
	for (let spec in [["user", "zapret-hosts-user.txt"], ["google", "zapret-hosts-google.txt"], ["exclude", "zapret-hosts-user-exclude.txt"]]) {
		let t = spec[0], p = IPSET_DIR + "/" + spec[1], content = "";
		if (t == "exclude") {
			let lines = [...buckets.exclude];
			if (length(dis) > 0) { push(lines, DISABLED_EXCL_MARK); for (let d in dis) push(lines, d); }
			content = (length(lines) > 0) ? (join("\n", lines) + "\n") : "";
		} else content = (length(buckets[t]) > 0) ? (join("\n", buckets[t]) + "\n") : "";
		if (!save_list(p, content, false)) return { ok: false, err: "Не удалось записать " + p };
		shas[t + "_sha"] = digest.sha256(content);
	}
	if (!yt_on || !dc_on) {
		let ap = IPSET_DIR + "/zapret-hosts-auto.txt", raw = fs.readfile(ap) || "", kept = [], rem = 0;
		for (let l in split(replace(raw, "\r", ""), "\n")) {
			let cl = trim(replace(l, /#.*/, "")); if (!cl) continue;
			if ((!yt_on && is_yt_domain(cl)) || (!dc_on && is_dc_domain(cl))) rem++; else push(kept, cl);
		}
		if (rem > 0) save_list(ap, (length(kept) > 0) ? (join("\n", kept) + "\n") : "", true);
	}
	doc._meta = shas;
	store.write_json(ZGROUPS_FILE, doc, util.MODE_FIL_600, true);
	return { ok: true, counts: get_counts_cached() };
};

export function get_effective_bypass_domains(st_override) {
	let st = (type(st_override) == "object") ? st_override : store.load_state();
	let yt_on = (st.zapret_youtube !== false), dc_on = (st.zapret_discord !== false);
	let doc = store.read_json(ZGROUPS_FILE, null);
	if (type(doc) != "object" || type(doc.groups) != "array") {
		doc = lock.with_lock("state.lock", load_sync_groups_locked, { reentrant: true });
	}
	let excl_ex = {}, excl_suf = [];
	for (let g in (doc?.groups || [])) {
		if (g.target != "exclude") continue;
		for (let raw in (g.domains || [])) {
			let s = lc(trim("" + (raw ?? ""))); if (!s || is_ip_token(s)) continue;
			if (substr(s, 0, 1) == "^") excl_ex[substr(s, 1)] = true; else push(excl_suf, s);
		}
	}
	let suffixes = [], exact = [], seen_s = {}, seen_e = {}, group_of = {}, kind_of = {};
	let add = function(raw, gname, kind) {
		let s = lc(trim("" + (raw ?? ""))); if (!s) return;
		let is_ex = (substr(s, 0, 1) == "^"), dom = is_ex ? substr(s, 1) : s;
		if (!dom || is_ip_token(dom) || index(dom, ".") < 0 || !match(dom, /^[a-z0-9_.-]+$/)) return;
		if (is_tg_domain(dom) || (!yt_on && is_yt_domain(dom)) || (!dc_on && is_dc_domain(dom))) return;
		if (excl_ex[dom] || util.domain_matches_suffix(dom, excl_suf)) return;
		if (is_ex) { if (!seen_e[dom]) { seen_e[dom] = true; push(exact, dom); group_of[dom] = group_of[dom] || gname; kind_of[dom] = kind_of[dom] || kind; } }
		else if (!seen_s[dom]) { seen_s[dom] = true; push(suffixes, dom); group_of[dom] = group_of[dom] || gname; kind_of[dom] = kind_of[dom] || kind; }
	};
	if (yt_on) for (let d in common.YT_DOMAINS) add(d, "YouTube / Google", "youtube");
	if (dc_on) for (let d in common.DC_DOMAINS) add(d, "Discord", "discord");
	for (let g in (doc?.groups || [])) {
		if (!g || g.target == "exclude") continue;
		if (is_yt_group(g)) { if (yt_on) for (let d in (g.domains || [])) add(d, g.name || "YouTube / Google", "youtube"); }
		else if (is_dc_group(g)) { if (dc_on) for (let d in (g.domains || [])) add(d, g.name || "Discord", "discord"); }
		else if (g.target == "user") {
			for (let d in (g.domains || [])) add(d, g.name || g.id || "Zapret2", is_yt_domain(d) ? "youtube" : (is_dc_domain(d) ? "discord" : "custom"));
		}
	}
	return { yt_enabled: yt_on, dc_enabled: dc_on, suffixes: suffixes, exact: exact, group_of: group_of, kind_of: kind_of, excl_exact: excl_ex, excl_suffix: excl_suf };
};

export function read_list(k) {
	let fn = list_filename(k);
	return fn ? parse_flat_file(fn).items : [];
};

export function group_save(data, schedule_reload_fn) {
	if (type(data) != "object") return { ok: false, status: 400, code: "INVALID_PARAMS", err: "Некорректные данные категории" };
	let name = trim(replace(replace("" + (data.name ?? ""), "\x00", ""), /[[:cntrl:]]+/g, " "));
	if (!name || length(name) > 64) return { ok: false, status: 422, code: "INVALID_NAME", err: "Укажите название категории (1–64 символа)" };
	let target = (data.target != null && data.target != "") ? trim("" + data.target) : "user";
	if (!(target in ["user", "google", "exclude"])) return { ok: false, status: 422, code: "INVALID_TARGET", err: "Недопустимый целевой список: " + target };
	let tokens = (type(data.domains) == "array" || type(data.domains) == "string") ? util.normalize_items(data.domains) : [];
	let allow_ip = (target == "exclude" || target == "user"), cleaned = [], seen = {}, invalid = [], iseen = {};
	for (let tok in tokens) {
		let cv = clean_entry(tok, allow_ip, true);
		if (!cv) { if (!iseen[tok]) { iseen[tok] = true; push(invalid, tok); } continue; }
		if (!seen[lc(cv)]) { seen[lc(cv)] = true; push(cleaned, cv); }
	}
	if (length(tokens) > 0 && length(cleaned) == 0 && length(invalid) > 0) return { ok: false, status: 422, code: "INVALID_DOMAINS", err: "Не найдено ни одного корректного домена", invalid: invalid };

	let out = lock.with_lock("state.lock", function() {
		let doc = load_sync_groups_locked(), req_id = (type(data.id) == "string") ? trim(data.id) : "", ex = {}, found = null;
		for (let g in doc.groups) { ex[g.id] = true; if (req_id && g.id == req_id) found = g; }
		if (req_id && !found) return { ok: false, status: 404, code: "NOT_FOUND", err: "Категория не найдена: " + req_id };
		if (found) { found.name = name; found.target = target; found.domains = cleaned; }
		else {
			let base = replace(replace(lc(replace(trim(name), /[^a-zA-Z0-9_-]+/g, "_")), /^_+/, ""), /_+$/, "");
			if (length(base) < 2) base = "cat_" + (util.random_hex(3) || "0");
			if (length(base) > 32) base = substr(base, 0, 32);
			let cand = base, n = 2; while (ex[cand]) { cand = base + "_" + n; n++; }
			found = { id: cand, name: name, target: target, domains: cleaned };
			push(doc.groups, found);
		}
		let comp = compile_groups_to_flat_locked(doc);
		if (!comp.ok) return { ok: false, status: 500, code: "IO_ERROR", err: comp.err };
		return { ok: true, group: { id: found.id, name: found.name, target: found.target, domains: found.domains, count: length(found.domains) }, groups: format_groups_out(doc), counts: comp.counts, auto_domains_count: comp.counts.auto, invalid: invalid };
	}, { reentrant: true });
	if (out.ok && schedule_reload_fn) out.reloaded = schedule_reload_fn(true);
	return out;
};

export function group_delete(id, schedule_reload_fn) {
	let gid = trim("" + (id ?? ""));
	if (!gid) return { ok: false, status: 422, code: "INVALID_PARAMS", err: "Не указан id категории" };
	let out = lock.with_lock("state.lock", function() {
		let doc = load_sync_groups_locked(), kept = [], del = false;
		for (let g in doc.groups) if (g.id == gid) del = true; else push(kept, g);
		if (!del) return { ok: false, status: 404, code: "NOT_FOUND", err: "Категория не найдена: " + gid };
		doc.groups = kept;
		let comp = compile_groups_to_flat_locked(doc);
		if (!comp.ok) return { ok: false, status: 500, code: "IO_ERROR", err: comp.err };
		return { ok: true, deleted_id: gid, groups: format_groups_out(doc), counts: comp.counts, auto_domains_count: comp.counts.auto };
	}, { reentrant: true });
	if (out.ok && schedule_reload_fn) out.reloaded = schedule_reload_fn(true);
	return out;
};

export function modify_list(k, op, items, schedule_reload_fn) {
	let fn = list_filename(k);
	if (!fn) return { ok: false, status: 422, code: "INVALID_LIST", err: "Неизвестный список: " + k };
	if (!(op in ["add", "del"])) return { ok: false, status: 422, code: "INVALID_OP", err: "Неизвестная операция: " + op };
	let changed = 0, out = lock.with_lock("state.lock", function() {
		let path = IPSET_DIR + "/" + fn, vals = util.normalize_items(items), is_excl = (fn == "zapret-hosts-user-exclude.txt");
		let lines = [];
		for (let l in split(replace(fs.readfile(path) || "", "\r", ""), "\n")) { if (is_excl && trim(l) == DISABLED_EXCL_MARK) break; push(lines, l); }
		while (length(lines) > 0 && lines[length(lines) - 1] == "") pop(lines);
		let added = [], dups = [], invalid = [];
		if (op == "add") {
			let allow_ip = (k == "e" || k == "exclude" || k == "u" || k == "user"), ex = {}, dseen = {}, iseen = {};
			for (let l in lines) { let cl = lc(trim(replace(l, /#.*/, ""))); if (cl) ex[cl] = true; }
			for (let v in vals) {
				let cv = clean_entry(v, allow_ip, false);
				if (!cv) { if (!iseen[v]) { iseen[v] = true; push(invalid, v); } continue; }
				if (ex[cv]) { if (!dseen[cv]) { dseen[cv] = true; push(dups, cv); } continue; }
				push(lines, cv); ex[cv] = true; push(added, cv); changed++;
			}
		} else {
			let tmap = {}, kept = [];
			for (let v in vals) { tmap[v] = true; let cv = util.clean_domain(v, { strip_www: false }); if (cv) tmap[cv] = true; }
			for (let l in lines) { let cl = lc(trim(replace(l, /#.*/, ""))); if (cl && tmap[cl]) changed++; else push(kept, l); }
			lines = kept;
		}
		if (changed > 0) {
			save_list(path, (length(lines) > 0) ? (join("\n", lines) + "\n") : "", fn == "zapret-hosts-auto.txt");
			if (fn != "zapret-hosts-auto.txt") compile_groups_to_flat_locked(load_sync_groups_locked());
		}
		return { ok: true, changed: changed, added: added, duplicates: dups, invalid: invalid, items: read_list(k) };
	}, { reentrant: true });
	if (out.ok && changed > 0 && schedule_reload_fn) schedule_reload_fn(fn != "zapret-hosts-auto.txt");
	return out;
};
