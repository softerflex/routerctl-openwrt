// Route-Groups CRUD + atomic compiler to proxy/direct lists (zero custom favicon scraper/uploader!)
import * as fs from "fs";
import * as digest from "digest";
import * as util from "/usr/lib/routerctl/core/util.uc";
import * as lock from "/usr/lib/routerctl/core/lock.uc";
import * as store from "/usr/lib/routerctl/core/store.uc";
import * as common from "/usr/lib/routerctl/common.uc";

const CATALOG_FILE = "/usr/lib/routerctl/data/route_catalog.json";
const MAX_GROUPS   = 200;
const MAX_DOMAINS  = 500;

let _cat_cache = null;
function load_catalog() {
	if (_cat_cache) return _cat_cache;
	let d = store.read_json(CATALOG_FILE, null) || {}, vb = {}, lp = {};
	for (let b in (d.valid_brands || [])) vb[b] = true;
	let pal = (type(d.letter_palette) == "array" && length(d.letter_palette) > 0) ? d.letter_palette : ["#5b8def", "#34c77b", "#e5a93c", "#e05d6f", "#9b7bf7", "#38b6c9", "#e07b47", "#7b8494"];
	for (let c in pal) lp[c] = true;
	_cat_cache = { valid_brands: vb, letter_palette: pal, palette_set: lp, catalog: (type(d.catalog) == "array") ? d.catalog : [] };
	return _cat_cache;
}

export function letter_palette() { return load_catalog().letter_palette; };

const CYR_MAP = {
	"а":"a","б":"b","в":"v","г":"g","д":"d","е":"e","ё":"e","ж":"zh","з":"z","и":"i","й":"y","к":"k","л":"l","м":"m",
	"н":"n","о":"o","п":"p","р":"r","с":"s","т":"t","у":"u","ф":"f","х":"h","ц":"ts","ч":"ch","ш":"sh","щ":"sch","ъ":"",
	"ы":"y","ь":"","э":"e","ю":"yu","я":"ya","А":"a","Б":"b","В":"v","Г":"g","Д":"d","Е":"e","Ё":"e","Ж":"zh","З":"z",
	"И":"i","Й":"y","К":"k","Л":"l","М":"m","Н":"n","О":"o","П":"p","Р":"r","С":"s","Т":"t","У":"u","Ф":"f","Х":"h",
	"Ц":"ts","Ч":"ch","Ш":"sh","Щ":"sch","Ъ":"","Ы":"y","Ь":"","Э":"e","Ю":"yu","Я":"ya"
};

export function is_valid_group_id(id) {
	return (type(id) == "string" && length(id) >= 1 && length(id) <= 48 && index(id, "\x00") < 0 && !!match(id, /^[a-z0-9_-]{1,48}$/));
};

function utf8_len(s) { let c = 0; for (let i = 0; i < length(s || ""); i++) if ((ord(s, i) & 0xc0) != 0x80) c++; return c; }
function has_ctrl(s) { for (let i = 0; i < length(s || ""); i++) { let b = ord(s, i); if (b < 0x20 || b == 0x7f) return true; } return false; }
function norm_list(v) { return (v == "proxy" || v == "p") ? "proxy" : ((v == "direct" || v == "d") ? "direct" : null); }
function file_sha256(p) { let r = fs.readfile(p); return digest.sha256(type(r) == "string" ? r : ""); }

function sanitize_icon(ic) {
	let cat = load_catalog();
	if (type(ic) != "object") return { kind: "brand", value: "globe" };
	if (ic.kind == "brand") { let v = lc(trim("" + (ic.value ?? ""))); return cat.valid_brands[v] ? { kind: "brand", value: v } : { kind: "brand", value: "globe" }; }
	if (ic.kind == "letter") { let col = lc(trim("" + (ic.color ?? "#5b8def"))); return { kind: "letter", text: trim("" + (ic.text ?? "S")) || "S", color: cat.palette_set[col] ? col : "#5b8def" }; }
	return { kind: "brand", value: "globe" };
}

function validate_icon(ic, existing) {
	if (ic == null) return { ok: true, icon: existing ? sanitize_icon(existing) : null };
	if (type(ic) != "object") return { ok: false, err: "Неверный формат иконки" };
	let cat = load_catalog();
	if (ic.kind == "brand") {
		let val = lc(trim("" + (ic.value ?? "")));
		return cat.valid_brands[val] ? { ok: true, icon: { kind: "brand", value: val } } : { ok: false, err: "Неизвестная иконка бренда: " + val };
	}
	if (ic.kind == "letter") {
		let txt = trim("" + (ic.text ?? "")), ulen = utf8_len(txt), col = lc(trim("" + (ic.color ?? "")));
		if (ulen < 1 || ulen > 2 || length(txt) > 8 || has_ctrl(txt) || match(txt, /[<>"'&]/)) return { ok: false, err: "Буквенная иконка: 1–2 допустимых символа" };
		if (!cat.palette_set[col]) return { ok: false, err: "Недопустимый цвет иконки" };
		return { ok: true, icon: { kind: "letter", text: txt, color: col } };
	}
	return { ok: false, err: "Поддерживаются только иконки брендов и буквенные монограммы" };
}

function slugify_name(name, used) {
	let s = "" + (name ?? ""), out = "", i = 0, n = length(s);
	while (i < n) {
		let b = ord(s, i);
		if (b < 0x80) { let ch = lc(substr(s, i, 1)); out += match(ch, /^[a-z0-9]$/) ? ch : "-"; i++; }
		else if ((b & 0xe0) == 0xc0 && i + 1 < n) { let pr = substr(s, i, 2); out += (pr in CYR_MAP) ? CYR_MAP[pr] : "-"; i += 2; }
		else { out += "-"; i++; }
	}
	out = replace(replace(replace(out, /-+/g, "-"), /^-+/, ""), /-+$/, "");
	if (length(out) > 40) out = replace(substr(out, 0, 40), /-+$/, "");
	if (!out || !is_valid_group_id(out)) out = "svc-" + substr(util.random_hex(4) || "000000", 0, 6);
	let cand = out, idx = 2;
	while (used && used[cand]) { let suf = "-" + idx; cand = ((length(out) + length(suf) > 48) ? substr(out, 0, 48 - length(suf)) : out) + suf; idx++; }
	return cand;
}

function clean_group_domains(raw_domains) {
	let src = (type(raw_domains) == "array") ? raw_domains : ((type(raw_domains) == "string") ? [raw_domains] : null);
	if (!src) return { ok: false, err: "Неверный формат списка доменов", domains: [], invalid: [] };
	let domains = [], seen = {}, invalid = [], inv_seen = {};
	for (let el in src) {
		if (type(el) != "string") continue;
		for (let line in split(replace(el, "\r", ""), "\n")) {
			for (let w in split(replace(replace(line, /#.*/, ""), /[,;]+/g, " "), /\s+/)) {
				w = trim(w); if (!w) continue;
				let cd = util.clean_domain(w, { strip_www: true });
				if (!cd) { if (!inv_seen[w]) { inv_seen[w] = true; push(invalid, w); } continue; }
				if (!seen[cd]) { seen[cd] = true; push(domains, cd); }
			}
		}
	}
	return { ok: true, domains: domains, invalid: invalid };
}

function classify_domain(dom) {
	let d = lc(trim(dom || ""));
	if (!d) return null;
	if (substr(d, 0, 1) == ".") d = substr(d, 1);
	let cat = load_catalog().catalog, best = null, blen = 0;
	for (let c in cat) {
		for (let cd in c.domains) {
			if (d == cd) return c;
			if (substr(d, -(length(cd) + 1)) == ("." + cd) && length(cd) > blen) { best = c; blen = length(cd); }
		}
	}
	return best;
}

function guess_icon(domains) {
	for (let d in (domains || [])) { let c = classify_domain(d); if (c) return sanitize_icon(c.icon); }
	return { kind: "brand", value: "globe" };
}

function public_group(g) { return { id: g.id, name: g.name, list: g.list, enabled: !!g.enabled, icon: sanitize_icon(g.icon), domains: [...(g.domains || [])] }; }

export function split_groups(data) {
	let out = { proxy: [], direct: [] };
	for (let g in (data?.groups || [])) if (g && (g.list == "proxy" || g.list == "direct")) push(out[g.list], public_group(g));
	return out;
};

function compile_list_lines(groups, list_name) {
	let lines = [(list_name == "proxy") ? "# Домены через VPN" : "# Домены напрямую"], domains = [], seen = {};
	for (let g in (groups || [])) {
		if (!g || g.list != list_name || !g.enabled) continue;
		let gdoms = [];
		for (let d in (g.domains || [])) { let cd = lc(trim(d)); if (cd && !seen[cd]) { seen[cd] = true; push(gdoms, cd); push(domains, cd); } }
		if (length(gdoms) > 0) {
			let gt = replace(trim("" + (g.name || g.id || "")), /[\r\n]+/g, " ");
			if (gt) push(lines, "# " + gt);
			for (let d in gdoms) push(lines, d);
		}
	}
	return { lines: lines, domains: domains };
}

function arrays_equal(a, b) {
	if (length(a) != length(b)) return false;
	for (let i = 0; i < length(a); i++) if (a[i] != b[i]) return false;
	return true;
}

function sync_lists_from_groups(data, dest_first) {
	let cur_p = common.read_list("p") || [], cur_d = common.read_list("d") || [];
	let cp = compile_list_lines(data.groups, "proxy"), cd = compile_list_lines(data.groups, "direct");
	let p_ch = !arrays_equal(cur_p, cp.domains), d_ch = !arrays_equal(cur_d, cd.domains);
	let order = (dest_first == "direct") ? [["d", d_ch, cd.lines], ["p", p_ch, cp.lines]] : [["p", p_ch, cp.lines], ["d", d_ch, cd.lines]];
	for (let it in order) if (it[1] && !common.write_list_atomic(common.list_path(it[0]), it[2])) return { ok: false, err: "Не удалось записать список доменов (" + it[0] + ")" };
	data._meta = { proxy_sha: file_sha256(common.list_path("p")), direct_sha: file_sha256(common.list_path("d")) };
	return { ok: true, any_changed: (p_ch || d_ch), proxy: cp.domains, direct: cd.domains };
}

function add_domains_into_groups(data, list_name, new_domains) {
	let changed = false, used = {}, by_id = {}, in_list = {};
	for (let g in data.groups) { used[g.id] = true; by_id[g.id] = g; if (g.list == list_name) for (let d in (g.domains || [])) in_list[lc(d)] = g; }
	for (let raw_d in new_domains) {
		let d = lc(trim(raw_d)); if (!d) continue;
		if (in_list[d]) { if (!in_list[d].enabled) { in_list[d].enabled = true; changed = true; } continue; }
		let cat = classify_domain(d);
		if (cat && by_id[cat.id] && by_id[cat.id].list == list_name) {
			push(by_id[cat.id].domains, d); by_id[cat.id].enabled = true; in_list[d] = by_id[cat.id]; changed = true;
		} else {
			let gid = cat ? (used[cat.id] ? slugify_name(cat.id + "-" + list_name, used) : cat.id) : slugify_name(replace(d, /^\./, ""), used);
			used[gid] = true;
			let ng = { id: gid, name: cat ? cat.name : replace(d, /^\./, ""), list: list_name, enabled: true, icon: cat ? sanitize_icon(cat.icon) : { kind: "brand", value: "globe" }, domains: [d] };
			push(data.groups, ng); by_id[gid] = ng; in_list[d] = ng; changed = true;
		}
	}
	return changed;
}

function remove_domains_from_groups(data, list_name, del_domains, enabled_only) {
	let del_set = {}, changed = false, kept = [], deleted_ids = [];
	for (let d in del_domains) { let cd = lc(trim(d)); if (cd) del_set[cd] = true; }
	for (let g in data.groups) {
		if (g.list != list_name || (enabled_only && !g.enabled)) { push(kept, g); continue; }
		let nd = [];
		for (let d in (g.domains || [])) if (del_set[lc(d)]) changed = true; else push(nd, d);
		if (length(nd) > 0) { g.domains = nd; push(kept, g); } else { push(deleted_ids, g.id); changed = true; }
	}
	if (changed) data.groups = kept;
	return { changed: changed, deleted_groups: deleted_ids };
}

function load_groups_unlocked() {
	let raw = store.read_json(common.GROUPS_FILE, null);
	if (type(raw) != "object" || type(raw.groups) != "array") {
		let m = { version: 1, groups: [], _meta: {} };
		add_domains_into_groups(m, "proxy", common.read_list("p") || []);
		add_domains_into_groups(m, "direct", common.read_list("d") || []);
		m._meta = { proxy_sha: file_sha256(common.list_path("p")), direct_sha: file_sha256(common.list_path("d")) };
		store.write_json(common.GROUPS_FILE, m, util.MODE_FIL_600, true);
		return m;
	}
	if (!raw._meta?.proxy_sha && !raw._meta?.direct_sha && length(raw.groups) > 0 &&
	    length(common.read_list("p") || []) == 0 && length(common.read_list("d") || []) == 0) {
		sync_lists_from_groups(raw, "proxy");
		store.write_json(common.GROUPS_FILE, raw, util.MODE_FIL_600, true);
		return raw;
	}
	let p_sha = file_sha256(common.list_path("p")), d_sha = file_sha256(common.list_path("d"));
	if (raw._meta?.proxy_sha != p_sha || raw._meta?.direct_sha != d_sha) {
		for (let pair in [["proxy", "p"], ["direct", "d"]]) {
			let txt = common.read_list(pair[1]) || [], tset = {}, eset = {}, added = [], removed = [];
			for (let d in txt) tset[lc(d)] = true;
			for (let g in raw.groups) if (g.list == pair[0] && g.enabled) for (let d in (g.domains || [])) eset[lc(d)] = true;
			for (let d in txt) if (!eset[lc(d)]) push(added, lc(d));
			for (let d in keys(eset)) if (!tset[d]) push(removed, d);
			if (length(added) > 0) add_domains_into_groups(raw, pair[0], added);
			if (length(removed) > 0) remove_domains_from_groups(raw, pair[0], removed, true);
		}
		raw._meta = { proxy_sha: p_sha, direct_sha: d_sha };
		store.write_json(common.GROUPS_FILE, raw, util.MODE_FIL_600, true);
	}
	return raw;
}

export function load_groups() {
	let raw = store.read_json(common.GROUPS_FILE, null);
	if (type(raw) == "object" && type(raw.groups) == "array" &&
	    raw._meta?.proxy_sha == file_sha256(common.list_path("p")) &&
	    raw._meta?.direct_sha == file_sha256(common.list_path("d"))) return raw;
	return lock.with_lock("state.lock", load_groups_unlocked, { reentrant: true });
};

export function get_lists_payload() {
	let data = load_groups(), sp = split_groups(data);
	let proxy = common.read_list("p") || [], direct = common.read_list("d") || [];
	return {
		groups: sp, proxy: proxy, direct: direct,
		total_groups: { proxy: length(sp.proxy), direct: length(sp.direct) },
		enabled_domains: { proxy: length(proxy), direct: length(direct) },
		icon_palette: letter_palette()
	};
};

export function match_domain_group(dom, raw_host, preferred_list) {
	let data = load_groups(), d1 = lc(trim(dom || "")), d2 = lc(trim(raw_host || "")), best = null;
	for (let g in (data.groups || [])) {
		if (!g || type(g.domains) != "array") continue;
		let m = d1 ? util.domain_matches_suffix(d1, g.domains) : null;
		if (!m && d2 && d2 != d1) m = util.domain_matches_suffix(d2, g.domains);
		if (!m) continue;
		let cand = {
			group: { id: g.id, name: g.name, list: g.list, enabled: !!g.enabled, icon: sanitize_icon(g.icon), matched_domain: m },
			enabled: !!g.enabled, pref: (preferred_list && g.list == preferred_list) ? 1 : 0,
			exact: (m == d1 || m == d2) ? 1 : 0, mlen: length(m)
		};
		if (!best || (cand.enabled != best.enabled ? cand.enabled : (cand.pref != best.pref ? cand.pref > best.pref : (cand.exact != best.exact ? cand.exact > best.exact : cand.mlen > best.mlen)))) best = cand;
	}
	return best ? { group: best.group, group_hint: "В группе: " + best.group.name + (best.group.enabled ? "" : " (выкл)") } : { group: null, group_hint: null };
};

export function save_group(params) {
	if (type(params) != "object") return { ok: false, status: 400, code: "INVALID_PARAMS", err: "Неверный формат запроса" };
	let list_name = norm_list(params.list);
	if (!list_name) return { ok: false, status: 422, code: "INVALID_LIST", err: "Укажите список: proxy или direct" };
	let name = trim("" + (params.name ?? "")), ulen = utf8_len(name);
	if (ulen < 1 || ulen > 48 || length(name) > 128 || has_ctrl(name)) return { ok: false, status: 422, code: "INVALID_NAME", err: "Укажите название сервиса (1–48 символов)" };
	let req_id = (type(params.id) == "string") ? trim(params.id) : "";
	if (length(req_id) > 0 && !is_valid_group_id(req_id)) return { ok: false, status: 422, code: "INVALID_ID", err: "Некорректный идентификатор группы" };
	let dres = clean_group_domains(params.domains);
	if (!dres.ok || length(dres.domains) == 0) return { ok: false, status: 422, code: "INVALID_DOMAINS", err: dres.ok ? "Добавьте хотя бы один корректный домен" : dres.err, invalid: dres.invalid };
	if (length(dres.domains) > MAX_DOMAINS) return { ok: false, status: 422, code: "LIMIT_EXCEEDED", err: "Максимум " + MAX_DOMAINS + " доменов в группе" };

	let force = (params.force === true);
	return lock.with_lock("state.lock", function() {
		let data = load_groups_unlocked(), ex_idx = -1, used = {};
		for (let i = 0; i < length(data.groups); i++) { used[data.groups[i].id] = true; if (req_id && data.groups[i].id == req_id) ex_idx = i; }
		let is_new = (ex_idx < 0);
		if (is_new && length(data.groups) >= MAX_GROUPS) return { ok: false, status: 422, code: "LIMIT_EXCEEDED", err: "Достигнут лимит групп (" + MAX_GROUPS + ")" };
		let existing = is_new ? null : data.groups[ex_idx], gid = is_new ? (req_id || slugify_name(name, used)) : existing.id;
		let ic_res = validate_icon(("icon" in params) ? params.icon : null, existing ? existing.icon : null);
		if (!ic_res.ok) return { ok: false, status: 422, code: "INVALID_ICON", err: ic_res.err };

		let other_list = (list_name == "proxy") ? "direct" : "proxy", dset = {}, conflicts = [], cdoms = [], cseen = {};
		for (let d in dres.domains) dset[d] = true;
		for (let g in data.groups) {
			if ((existing && g.id == existing.id) || g.list != other_list) continue;
			for (let d in (g.domains || [])) {
				let ld = lc(d);
				if (dset[ld]) { push(conflicts, { domain: ld, group_id: g.id, group_name: g.name, list: g.list, enabled: !!g.enabled }); if (!cseen[ld]) { cseen[ld] = true; push(cdoms, ld); } }
			}
		}
		if (length(conflicts) > 0 && !force) {
			return { ok: false, status: 409, code: "CONFLICT_DOMAINS", conflict: true, conflicts: conflicts, conflict_domains: cdoms, err: "Домены уже находятся в списке «" + ((other_list == "proxy") ? "В VPN" : "Напрямую") + "»: " + join(", ", cdoms) };
		}

		let resolved = [], deleted_groups = [], cleaned = [];
		for (let i = 0; i < length(data.groups); i++) {
			let g = data.groups[i];
			if (!is_new && i == ex_idx) { push(cleaned, g); continue; }
			if ((g.list == other_list && force) || g.list == list_name) {
				let kept = [];
				for (let d in (g.domains || [])) { let ld = lc(d); if (dset[ld]) { if (g.list == other_list) push(resolved, ld); } else push(kept, d); }
				if (length(kept) > 0) { g.domains = kept; push(cleaned, g); } else push(deleted_groups, g.id);
				continue;
			}
			push(cleaned, g);
		}
		data.groups = cleaned;
		let en = ("enabled" in params && type(params.enabled) == "bool") ? params.enabled : (existing ? !!existing.enabled : true);
		let final_icon = ic_res.icon || guess_icon(dres.domains), added_cnt = length(dres.domains);
		if (existing) {
			let pset = {}; for (let d in (existing.domains || [])) pset[lc(d)] = true;
			added_cnt = 0; for (let d in dres.domains) if (!pset[d]) added_cnt++;
			existing.name = name; existing.list = list_name; existing.enabled = en; existing.icon = final_icon; existing.domains = dres.domains;
		} else {
			existing = { id: gid, name: name, list: list_name, enabled: en, icon: final_icon, domains: dres.domains };
			push(data.groups, existing);
		}
		let sync = sync_lists_from_groups(data, list_name);
		if (!sync.ok || !store.write_json(common.GROUPS_FILE, data, util.MODE_FIL_600, true)) return { ok: false, status: 500, code: "IO_ERROR", err: sync.err || "Не удалось сохранить route-groups.json" };
		return { ok: true, created: is_new, need_reload: sync.any_changed, group: public_group(existing), groups: split_groups(data), proxy: sync.proxy, direct: sync.direct, added_count: added_cnt, invalid: dres.invalid, resolved_conflicts: resolved, deleted_groups: deleted_groups };
	}, { reentrant: true });
};

export function toggle_group(id, enabled) {
	id = (type(id) == "string") ? trim(id) : "";
	if (!is_valid_group_id(id)) return { ok: false, status: 422, code: "INVALID_ID", err: "Некорректный идентификатор группы" };
	if (enabled != null && type(enabled) != "bool") return { ok: false, status: 422, code: "INVALID_PARAMS", err: "enabled должен быть логическим" };
	return lock.with_lock("state.lock", function() {
		let data = load_groups_unlocked(), target = null;
		for (let g in data.groups) if (g.id == id) { target = g; break; }
		if (!target) return { ok: false, status: 404, code: "NOT_FOUND", err: "Группа не найдена" };
		let next_en = (enabled != null) ? enabled : !target.enabled, changed = (!!target.enabled != !!next_en);
		target.enabled = !!next_en;
		let sync = sync_lists_from_groups(data, target.list);
		if (!sync.ok || !store.write_json(common.GROUPS_FILE, data, util.MODE_FIL_600, true)) return { ok: false, status: 500, code: "IO_ERROR", err: sync.err || "Ошибка сохранения" };
		return { ok: true, changed: changed, need_reload: sync.any_changed, group: public_group(target), groups: split_groups(data), proxy: sync.proxy, direct: sync.direct };
	}, { reentrant: true });
};

export function move_group(id, to_raw) {
	id = (type(id) == "string") ? trim(id) : "";
	let to_list = norm_list(to_raw);
	if (!is_valid_group_id(id) || !to_list) return { ok: false, status: 422, code: "INVALID_PARAMS", err: "Укажите корректный id и целевой список (proxy|direct)" };
	return lock.with_lock("state.lock", function() {
		let data = load_groups_unlocked(), target = null;
		for (let g in data.groups) if (g.id == id) { target = g; break; }
		if (!target) return { ok: false, status: 404, code: "NOT_FOUND", err: "Группа не найдена" };
		if (target.list == to_list) return { ok: true, moved: false, need_reload: false, deleted_groups: [], group: public_group(target), groups: split_groups(data), proxy: common.read_list("p") || [], direct: common.read_list("d") || [] };
		let tdoms = {}, kept = [], deleted_groups = [];
		for (let d in (target.domains || [])) tdoms[lc(d)] = true;
		for (let g in data.groups) {
			if (g.id == target.id) { g.list = to_list; push(kept, g); continue; }
			if (g.list == to_list) {
				let nd = []; for (let d in (g.domains || [])) if (!tdoms[lc(d)]) push(nd, d);
				if (length(nd) > 0) { g.domains = nd; push(kept, g); } else push(deleted_groups, g.id);
				continue;
			}
			push(kept, g);
		}
		data.groups = kept;
		let sync = sync_lists_from_groups(data, to_list);
		if (!sync.ok || !store.write_json(common.GROUPS_FILE, data, util.MODE_FIL_600, true)) return { ok: false, status: 500, code: "IO_ERROR", err: sync.err || "Ошибка сохранения" };
		return { ok: true, moved: true, need_reload: sync.any_changed, deleted_groups: deleted_groups, group: public_group(target), groups: split_groups(data), proxy: sync.proxy, direct: sync.direct };
	}, { reentrant: true });
};

export function delete_group(id) {
	id = (type(id) == "string") ? trim(id) : "";
	if (!is_valid_group_id(id)) return { ok: false, status: 422, code: "INVALID_ID", err: "Некорректный идентификатор группы" };
	return lock.with_lock("state.lock", function() {
		let data = load_groups_unlocked(), found = null, kept = [];
		for (let g in data.groups) if (g.id == id) found = g; else push(kept, g);
		if (!found) return { ok: false, status: 404, code: "NOT_FOUND", err: "Группа не найдена" };
		data.groups = kept;
		let sync = sync_lists_from_groups(data, found.list);
		if (!sync.ok || !store.write_json(common.GROUPS_FILE, data, util.MODE_FIL_600, true)) return { ok: false, status: 500, code: "IO_ERROR", err: sync.err || "Ошибка сохранения" };
		return { ok: true, need_reload: sync.any_changed, deleted: public_group(found), deleted_groups: [found.id], groups: split_groups(data), proxy: sync.proxy, direct: sync.direct };
	}, { reentrant: true });
};

export function modify_list(kind, op, items) {
	let path = common.list_path(kind);
	if (!path || !(op in ["add", "del"])) return { ok: false, status: 422, code: "INVALID_PARAMS", err: "Неизвестный список или операция" };
	let is_ip = (kind == "i" || kind == "ips"), list_name = norm_list(kind);
	return lock.with_lock("state.lock", function() {
		let vals = util.normalize_items(items), lines = split(replace(fs.readfile(path) || "", "\r", ""), "\n");
		while (length(lines) > 0 && lines[length(lines) - 1] == "") pop(lines);
		let changed = 0, added = [], dups = [], invalid = [], conflicts = [];
		if (op == "add") {
			let exists = {}, other = {}, dseen = {}, iseen = {}, cseen = {};
			for (let l in lines) { let cl = lc(trim(replace(l, /#.*/, ""))); if (cl) exists[cl] = true; }
			if (!is_ip) for (let o in common.read_list(list_name == "proxy" ? "d" : "p")) other[lc(trim(o))] = true;
			for (let v in vals) {
				let cv = is_ip ? (util.is_valid_ip_or_cidr(util.strip_outer_punct(v)) ? util.strip_outer_punct(v) : null) : util.clean_domain(v, { strip_www: true });
				if (!cv) { if (!iseen[v]) { iseen[v] = true; push(invalid, v); } continue; }
				if (exists[cv]) { if (!dseen[cv]) { dseen[cv] = true; push(dups, cv); } continue; }
				push(lines, cv); exists[cv] = true; push(added, cv); changed++;
				if (!is_ip && other[cv] && !cseen[cv]) { cseen[cv] = true; push(conflicts, cv); }
			}
		} else {
			let tmap = {}, kept = [];
			for (let v in vals) { tmap[v] = true; if (!is_ip) { let cv = util.clean_domain(v, { strip_www: true }); if (cv) tmap[cv] = true; } }
			for (let l in lines) { let cl = lc(trim(replace(l, /#.*/, ""))); if (cl && tmap[cl]) changed++; else push(kept, l); }
			lines = kept;
		}
		if (changed > 0 && !common.write_list_atomic(path, lines)) return { ok: false, status: 500, code: "IO_ERROR", err: "Не удалось сохранить список" };
		let groups_out = null;
		if (!is_ip) {
			let data = load_groups_unlocked();
			if (changed > 0) {
				if (op == "add") add_domains_into_groups(data, list_name, added); else remove_domains_from_groups(data, list_name, vals, true);
				data._meta = { proxy_sha: file_sha256(common.list_path("p")), direct_sha: file_sha256(common.list_path("d")) };
				store.write_json(common.GROUPS_FILE, data, util.MODE_FIL_600, true);
			}
			groups_out = split_groups(data);
		}
		return { ok: true, changed: changed, added: added, duplicates: dups, invalid: invalid, conflicts: conflicts, items: common.read_list(kind), groups: groups_out };
	}, { reentrant: true });
};

export function move_items(from_k, to_k, items) {
	let fl = norm_list(from_k), tl = norm_list(to_k);
	if (!fl || !tl || fl == tl) return { ok: false, status: 422, code: "INVALID_PARAMS", err: "Недопустимое направление перемещения" };
	let fpath = common.list_path(fl), tpath = common.list_path(tl);
	return lock.with_lock("state.lock", function() {
		let vals = util.normalize_items(items), tmap = {}, invalid = [], iseen = {};
		for (let v in vals) { let cv = util.clean_domain(v, { strip_www: true }); if (!cv) { if (!iseen[v]) { iseen[v] = true; push(invalid, v); } } else { tmap[cv] = cv; tmap[v] = cv; } }
		let flines = split(replace(fs.readfile(fpath) || "", "\r", ""), "\n"), tlines = split(replace(fs.readfile(tpath) || "", "\r", ""), "\n");
		while (length(flines) > 0 && flines[length(flines) - 1] == "") pop(flines);
		while (length(tlines) > 0 && tlines[length(tlines) - 1] == "") pop(tlines);
		let tex = {}; for (let l in tlines) { let cl = lc(trim(replace(l, /#.*/, ""))); if (cl) tex[cl] = true; }
		let kept_f = [], moved = [], mset = {}, added = [], dups = [], f_ch = 0, t_ch = 0;
		for (let l in flines) {
			let cl = lc(trim(replace(l, /#.*/, "")));
			if (cl && tmap[cl]) { f_ch++; let c = tmap[cl]; if (!mset[c]) { mset[c] = true; push(moved, c); } continue; }
			push(kept_f, l);
		}
		for (let cv in moved) { if (!tex[cv]) { push(tlines, cv); tex[cv] = true; push(added, cv); t_ch++; } else push(dups, cv); }
		// Write destination BEFORE removing from source!
		if (t_ch > 0 && !common.write_list_atomic(tpath, tlines)) return { ok: false, status: 500, code: "IO_ERROR", err: "Не удалось обновить целевой список" };
		if (f_ch > 0 && !common.write_list_atomic(fpath, kept_f)) return { ok: false, status: 500, code: "IO_ERROR", err: "Не удалось обновить исходный список" };
		let data = load_groups_unlocked(), deleted_groups = [];
		if (length(moved) > 0) {
			deleted_groups = remove_domains_from_groups(data, fl, moved, true).deleted_groups;
			add_domains_into_groups(data, tl, moved);
			data._meta = { proxy_sha: file_sha256(common.list_path("p")), direct_sha: file_sha256(common.list_path("d")) };
			store.write_json(common.GROUPS_FILE, data, util.MODE_FIL_600, true);
		}
		return { ok: true, moved: length(moved), moved_items: moved, added: added, duplicates: dups, invalid: invalid, deleted_groups: deleted_groups, proxy: common.read_list("p"), direct: common.read_list("d"), groups: split_groups(data) };
	}, { reentrant: true });
};
