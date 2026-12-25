// 1-Click AES-256-CBC (PBKDF2 100k, stdin password) Encrypted Config Backup & Dry-Run Validated Restore
import * as fs from "fs";
import * as util from "/usr/lib/routerctl/core/util.uc";
import * as lock from "/usr/lib/routerctl/core/lock.uc";
import * as instance from "/usr/lib/routerctl/core/instance.uc";
import * as proc from "/usr/lib/routerctl/core/proc.uc";
import * as auth from "/usr/lib/routerctl/api/auth.uc";

const MAX_DECODED_BYTES = 196608;
const MAX_EXTRACT_BYTES = 1048576;

// Strict allowlist (NEVER includes auth.json, key.pem, cert.pem, or clash.secret!)
const EXPORT_PATHS = [
	"etc/routerctl/config.json",
	"etc/routerctl/state.json", "etc/routerctl/devices.json", "etc/routerctl/servers.json",
	"etc/routerctl/route-groups.json", "etc/routerctl/zapret-groups.json", "etc/routerctl/lists",
	"etc/openflux/exit.conf", "etc/openflux/exit-full.conf", "etc/openflux/state.json",
	"etc/openflux/channel.key", "etc/openflux/carrier-ips.txt", "etc/openflux/cookies"
];
const REQUIRED_JSONS = [
	"etc/routerctl/state.json", "etc/routerctl/devices.json", "etc/routerctl/servers.json",
	"etc/routerctl/route-groups.json", "etc/routerctl/zapret-groups.json"
];

function rm_rf_tmp(dir) {
	if (!dir || index(dir, "/var/run/routerctl/tmp/") != 0) return;
	let walk = null;
	walk = function(p) {
		let st = fs.lstat(p);
		if (!st) return;
		if (st.type == "directory") { for (let fn in (fs.lsdir(p) || [])) walk(p + "/" + fn); fs.rmdir(p); }
		else fs.unlink(p);
	};
	walk(dir);
}

function make_work_dir(prefix) {
	let root = util.ensure_dir(util.RUN_DIR + "/tmp", util.MODE_DIR_700);
	if (!root) return null;
	let dir = root + "/" + prefix + "_" + (util.random_hex(6) || ("" + time()));
	return util.ensure_dir(dir, util.MODE_DIR_700) ? dir : null;
}

function prune_root_backups() {
	let entries = fs.lsdir("/root");
	if (type(entries) != "array") return;
	let baks = [];
	for (let name in entries) {
		if (!match(name, /^backup-.*\.tar\.gz$/) || name == "backup-initial.tar.gz") continue;
		let st = fs.stat("/root/" + name);
		if (st) push(baks, { path: "/root/" + name, mtime: int(st.mtime || 0) });
	}
	if (length(baks) <= 2) return;
	baks = sort(baks, function(a, b) { return b.mtime - a.mtime; });
	for (let i = 2; i < length(baks); i++) fs.unlink(baks[i].path);
}

function openssl_pipe(encrypt, in_path, out_path, password) {
	let cmd = sprintf("openssl enc -aes-256-cbc %s-pbkdf2 -iter 100000 -salt -pass stdin -in %s -out %s 2>/dev/null",
		encrypt ? "" : "-d ", util.shell_quote(in_path), util.shell_quote(out_path));
	let p = fs.popen(cmd, "w");
	if (!p) return false;
	p.write(password + "\n");
	return (p.close() == 0);
}

function is_allowed_archive_path(p) {
	if (!p || substr(p, 0, 1) == "/" || index(p, "..") >= 0 || index(p, "\x00") >= 0 || index(p, "\n") >= 0 || index(p, "\r") >= 0 || p != trim(p)) return false;
	let clean = replace(p, /\/+$/, "");
	if (clean == "etc/routerctl/auth.json" || clean == "etc/routerctl/key.pem" || clean == "etc/routerctl/clash.secret") return false;
	return (clean in [
		"etc/routerctl/config.json",
		"etc/routerctl/state.json", "etc/routerctl/devices.json", "etc/routerctl/servers.json",
		"etc/routerctl/route-groups.json", "etc/routerctl/zapret-groups.json",
		"etc/routerctl/lists", "etc/routerctl/lists/direct-domains.txt",
		"etc/routerctl/lists/direct-ips.txt", "etc/routerctl/lists/proxy-domains.txt",
		"etc/openflux/exit.conf", "etc/openflux/exit-full.conf", "etc/openflux/state.json",
		"etc/openflux/channel.key", "etc/openflux/carrier-ips.txt",
		"etc/openflux/cookies", "etc/openflux/cookies/exit-cookies.json", "etc/openflux/cookies/signin-state"
	]);
}

function is_allowed_parent_dir(rel) {
	return (rel in ["etc", "etc/routerctl", "etc/routerctl/lists", "etc/openflux", "etc/openflux/cookies"]);
}

export function validate_tar_members(tar_path) {
	let rv = proc.sh_exec("tar -tvzf " + util.shell_quote(tar_path) + " 2>&1");
	if (rv.code != 0) return { ok: false, err: "Повреждённый архив tar.gz" };
	let rz = proc.sh_exec("tar -tzf " + util.shell_quote(tar_path) + " 2>&1");
	if (rz.code != 0) return { ok: false, err: "Повреждённый архив tar.gz" };
	let v_lines = [], z_lines = [];
	for (let ln in split(rv.out || "", "\n")) if (length(ln) > 0) push(v_lines, ln);
	for (let ln in split(rz.out || "", "\n")) if (length(ln) > 0) push(z_lines, ln);
	if (length(v_lines) == 0 || length(v_lines) != length(z_lines)) return { ok: false, err: "Несогласованная структура архива" };
	let files = [], seen = {}, total_sz = 0;
	for (let i = 0; i < length(v_lines); i++) {
		let ln = v_lines[i], zn = z_lines[i], fc = substr(ln, 0, 1);
		if (zn != trim(zn)) return { ok: false, err: "Недопустимые пробелы в имени файла архива" };
		if (fc != "-" && fc != "d") return { ok: false, err: "Архив содержит недопустимый тип объекта (" + fc + ")" };
		let m = match(ln, /^[-d][rwxstST-]{9}\s+\S+\s+([0-9]+)\s+[0-9-]+\s+[0-9:]+\s+(.+)$/);
		if (!m) return { ok: false, err: "Некорректная запись в архиве" };
		let sz = int(m[1] || 0), name = m[2];
		if (name != trim(name) || name != zn) return { ok: false, err: "Некорректное имя объекта в архиве" };
		if (index(name, " -> ") >= 0 || index(name, " link to ") >= 0) return { ok: false, err: "Ссылки в архиве запрещены" };
		if (substr(name, 0, 2) == "./") name = substr(name, 2);
		let norm = replace(name, /\/+$/, "");
		if (fc == "d" ? (!is_allowed_archive_path(norm) && !is_allowed_parent_dir(norm)) : !is_allowed_archive_path(name)) {
			return { ok: false, err: "Недопустимый путь в архиве: " + name };
		}
		if (seen[norm]) return { ok: false, err: "Дублирующийся файл в архиве: " + norm };
		seen[norm] = true; total_sz += sz;
		if (total_sz > MAX_EXTRACT_BYTES) return { ok: false, err: "Превышен безопасный размер распакованного архива" };
		if (fc == "-") push(files, norm);
	}
	return (length(files) > 0) ? { ok: true, files: files } : { ok: false, err: "Архив пуст" };
};

function verify_extracted_tree(ext_dir) {
	let files = [], total_sz = 0, err = null, walk = null;
	walk = function(abs_dir, rel_pfx) {
		if (err) return;
		for (let fn in (fs.lsdir(abs_dir) || [])) {
			let full = abs_dir + "/" + fn, rel = rel_pfx ? (rel_pfx + "/" + fn) : fn, st = fs.lstat(full);
			if (!st || (st.type != "file" && st.type != "directory")) { err = "Недопустимый тип распакованного объекта: " + rel; return; }
			if (st.type == "directory") {
				if (!is_allowed_parent_dir(rel)) { err = "Недопустимый каталог в архиве: " + rel; return; }
				walk(full, rel);
			} else {
				if (!is_allowed_archive_path(rel)) { err = "Недопустимый файл в архиве: " + rel; return; }
				total_sz += int(st.size || 0);
				if (total_sz > MAX_EXTRACT_BYTES) { err = "Превышен фактический размер распакованного архива"; return; }
				push(files, rel);
			}
		}
	};
	walk(ext_dir, "");
	return err ? { ok: false, err: err } : ((length(files) > 0) ? { ok: true, files: files } : { ok: false, err: "Архив пуст" });
}

export function dry_run_singbox_check(stage_dir, servers_obj) {
	if (type(servers_obj) != "object" || type(servers_obj.servers) != "array" || ("subscriptions" in servers_obj && type(servers_obj.subscriptions) != "array")) {
		return { ok: false, err: "Некорректная структура servers.json (ожидаются массивы servers/subscriptions)" };
	}
	let srvs = servers_obj.servers;
	if (length(srvs) == 0) return { ok: true };
	let outbounds = [{ type: "direct", tag: "direct" }];
	for (let s in srvs) {
		if (type(s?.outbound) != "object" || !s.outbound.tag) return { ok: false, err: "Некорректный outbound в servers.json" };
		push(outbounds, s.outbound);
	}
	let cfg_p = stage_dir + "/sb-dryrun.json";
	let test_cfg = {
		log: { level: "error" },
		inbounds: [{ type: "mixed", tag: "mixed-in", listen: "127.0.0.1", listen_port: 10808 }],
		outbounds: outbounds, route: { final: "direct" },
		experimental: { clash_api: { external_controller: "127.0.0.1:9090", secret: "dryrun_check_only" } }
	};
	if (!util.atomic_write_json(cfg_p, test_cfg, util.MODE_FIL_600, false)) return { ok: false, err: "Ошибка создания тестового конфига sing-box" };
	let chk = proc.sh_exec("GOMEMLIMIT=36MiB GOGC=20 /usr/bin/sing-box check --disable-color -c " + util.shell_quote(cfg_p) + " 2>&1");
	fs.unlink(cfg_p);
	if (chk.code != 0) return { ok: false, err: "sing-box check отклонил серверы из бэкапа: " + substr(trim(chk.out || ""), 0, 180) };
	return { ok: true };
};

export function build_encrypted_archive(passphrase) {
	if (type(passphrase) != "string" || length(passphrase) < 1 || length(passphrase) > 512 || index(passphrase, "\n") >= 0 || index(passphrase, "\r") >= 0 || index(passphrase, "\x00") >= 0) {
		return { ok: false, status: 422, code: "INVALID_PASSPHRASE", err: "Некорректный пароль шифрования" };
	}
	let dir = make_work_dir("exp");
	if (!dir) return { ok: false, status: 500, code: "IO_ERROR", err: "Не удалось создать временный каталог" };
	let tar_p = dir + "/bkp.tar.gz", enc_p = dir + "/bkp.tar.gz.enc", res = null;
	try {
		let existing = [];
		for (let rel in EXPORT_PATHS) if (fs.stat("/" + rel)) push(existing, util.shell_quote(rel));
		if (length(existing) == 0) res = { ok: false, status: 500, code: "EMPTY_BACKUP", err: "Нет файлов конфигурации для резервного копирования" };
		else if (proc.sh_exec("tar -czf " + util.shell_quote(tar_p) + " -C / " + join(" ", existing) + " 2>/dev/null").code != 0 || !fs.stat(tar_p)) res = { ok: false, status: 500, code: "TAR_FAILED", err: "Не удалось создать архив конфигурации" };
		else if (!openssl_pipe(true, tar_p, enc_p, passphrase)) res = { ok: false, status: 500, code: "ENCRYPT_FAILED", err: "Не удалось зашифровать резервную копию" };
		else {
			let bytes = fs.readfile(enc_p);
			if (!bytes || length(bytes) == 0) res = { ok: false, status: 500, code: "IO_ERROR", err: "Пустой зашифрованный архив" };
			else {
				let lt = localtime(time());
				let fname = sprintf("routerctl-backup-%04d%02d%02d-%02d%02d.tar.gz.enc", lt.year, lt.mon, lt.mday, lt.hour, lt.min);
				prune_root_backups();
				res = { ok: true, filename: fname, bytes: bytes, size: length(bytes) };
			}
		}
	} catch (e) { res = { ok: false, status: 500, code: "INTERNAL_ERROR", err: "Ошибка экспорта: " + e }; }
	rm_rf_tmp(dir);
	return res;
};

export function stage_and_validate_archive(passphrase, archive_b64, dir) {
	if (type(archive_b64) != "string" || length(trim(archive_b64)) < 16) return { ok: false, status: 422, code: "INVALID_BACKUP", err: "Передайте зашифрованный архив в archive_b64" };
	let raw_enc = null;
	try { raw_enc = b64dec(replace(archive_b64, /\s+/g, "")); } catch (e) { raw_enc = null; }
	if (!raw_enc || length(raw_enc) < 16 || length(raw_enc) > MAX_DECODED_BYTES) return { ok: false, status: 422, code: "INVALID_BACKUP", err: "Некорректный размер или формат base64 архива (макс. 192 КБ)" };
	let enc_p = dir + "/in.enc", tar_p = dir + "/in.tar.gz", ext_dir = dir + "/ext";
	let f = fs.open(enc_p, "w", util.MODE_FIL_600);
	if (!f) return { ok: false, status: 500, code: "IO_ERROR", err: "Ошибка записи временного файла" };
	f.write(raw_enc); f.close(); fs.chmod(enc_p, util.MODE_FIL_600);

	if (!openssl_pipe(false, enc_p, tar_p, passphrase) || !fs.stat(tar_p)) return { ok: false, status: 422, code: "INVALID_BACKUP", err: "Не удалось расшифровать архив (неверный пароль архива или повреждённый файл)" };
	let mv = validate_tar_members(tar_p);
	if (!mv.ok) return { ok: false, status: 422, code: "INVALID_BACKUP", err: mv.err };
	util.ensure_dir(ext_dir, util.MODE_DIR_700);
	if (proc.sh_exec("tar -xzf " + util.shell_quote(tar_p) + " -C " + util.shell_quote(ext_dir) + " 2>/dev/null").code != 0) return { ok: false, status: 422, code: "INVALID_BACKUP", err: "Не удалось распаковать архив" };
	let tv = verify_extracted_tree(ext_dir);
	if (!tv.ok) return { ok: false, status: 422, code: "INVALID_BACKUP", err: tv.err };

	let parsed_jsons = {};
	for (let rp in tv.files) {
		if (substr(rp, -5) != ".json") continue;
		try {
			let obj = json(fs.readfile(ext_dir + "/" + rp) || "");
			if (type(obj) != "object" && type(obj) != "array") return { ok: false, status: 422, code: "INVALID_BACKUP", err: "Некорректный JSON: " + rp };
			parsed_jsons[rp] = obj;
		} catch (e) { return { ok: false, status: 422, code: "INVALID_BACKUP", err: "Повреждённый JSON: " + rp }; }
	}
	for (let rp in REQUIRED_JSONS) {
		if (type(parsed_jsons[rp]) != "object") return { ok: false, status: 422, code: "INVALID_BACKUP", err: "Отсутствует или повреждён обязательный файл: " + rp };
	}
	if ("etc/routerctl/config.json" in parsed_jsons) {
		let cv = instance.validate_config(parsed_jsons["etc/routerctl/config.json"]);
		if (!cv.ok) return { ok: false, status: 422, code: "INVALID_BACKUP", err: "Некорректный config.json: " + cv.err };
	}
	let dry = dry_run_singbox_check(dir, parsed_jsons["etc/routerctl/servers.json"]);
	return dry.ok ? { ok: true, ext_dir: ext_dir, files: tv.files } : { ok: false, status: 422, code: "INVALID_BACKUP", err: dry.err };
};

export function install_staged_files(stg, root_prefix) {
	let pfx = (type(root_prefix) == "string" && length(root_prefix) > 0) ? replace(root_prefix, /\/+$/, "") : "", installed = 0;
	for (let rel in (stg?.files || [])) {
		let src = stg.ext_dir + "/" + rel, dst = pfx + "/" + rel, ls = fs.lstat(src);
		if (!ls || ls.type != "file") continue;
		let slash = rindex(dst, "/");
		if (slash > 0) {
			let parent = substr(dst, 0, slash), is_of_dir = (index(rel, "etc/openflux") == 0);
			util.ensure_dir(parent, is_of_dir ? 0o700 : 0o755);
			if (is_of_dir) proc.sh_exec("chown openflux:openflux " + util.shell_quote(parent) + " 2>/dev/null || true");
		}
		let data = fs.readfile(src);
		if (data == null) continue;
		let mode = (rel == "etc/openflux/carrier-ips.txt" || rel == "etc/routerctl/config.json") ? 0o644 : 0o600;
		if (util.atomic_write_text(dst, data, mode)) {
			if (index(rel, "etc/openflux/") == 0 && rel != "etc/openflux/carrier-ips.txt") proc.sh_exec("chown openflux:openflux " + util.shell_quote(dst) + " 2>/dev/null || true");
			installed++;
		}
	}
	return installed;
};

export function export_backup(ip, password) {
	let chk = auth.check_password_ratelimited(ip, password);
	return chk.ok ? build_encrypted_archive(password) : chk;
};
export function restore_backup(ip, password, archive_b64) {
	let chk = auth.check_password_ratelimited(ip, password);
	if (!chk.ok) return chk;
	let dir = make_work_dir("rst");
	if (!dir) return { ok: false, status: 500, code: "IO_ERROR", err: "Не удалось создать временный каталог" };
	let res = null;
	try {
		let stg = stage_and_validate_archive(password, archive_b64, dir);
		if (!stg.ok) res = stg;
		else {
			let installed = 0;
			lock.with_lock("apply.lock", function() {
				lock.with_lock("state.lock", function() {
					let ex_snap = [];
					for (let rel in EXPORT_PATHS) if (fs.stat("/" + rel)) push(ex_snap, util.shell_quote(rel));
					if (length(ex_snap) > 0) {
						proc.sh_exec("(umask 077 && tar -czf /root/backup-pre-restore.tar.gz -C / " + join(" ", ex_snap) + ") 2>/dev/null && chmod 600 /root/backup-pre-restore.tar.gz");
						prune_root_backups();
					}
					installed = install_staged_files(stg, "");
				}, { reentrant: true });
			});
			proc.spawn_bg("/usr/bin/routerctl apply");
			util.syslog("routerctl-api", "info", sprintf("Restored encrypted backup (%d files) from %s", installed, ip || "unknown"));
			res = { ok: true, restored_files: installed, apply_started: true };
		}
	} catch (e) { res = { ok: false, status: 500, code: "INTERNAL_ERROR", err: "Ошибка восстановления: " + e }; }
	rm_rf_tmp(dir);
	return res;
};
