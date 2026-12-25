// API v2 Service (Zapret2, TGWS, OpenFlux), System & Logs Routes
import * as proc from "/usr/lib/routerctl/core/proc.uc";
import * as zapret from "/usr/lib/routerctl/domains/zapret/service.uc";
import * as zlists from "/usr/lib/routerctl/domains/zapret/lists.uc";
import * as tgws from "/usr/lib/routerctl/domains/tgws.uc";
import * as openflux from "/usr/lib/routerctl/domains/openflux.uc";
import * as sys from "/usr/lib/routerctl/domains/system.uc";
import * as common from "/usr/lib/routerctl/common.uc";

function send_res(req, res, ok_code) {
	if (!res || !res.ok) {
		let det = (type(res?.invalid) == "array") ? { invalid: res.invalid } : null;
		req.fail(int(res?.status || 400), res?.code || "SERVICE_ERROR", res?.err || "Ошибка операции", det);
	}
	let out = {};
	for (let k, v in res) if (k != "ok" && k != "code" && k != "err" && !(k == "status" && type(v) == "int")) out[k] = v;
	req.ok(out, ok_code || 200);
}

export function zapret_status(req) {
	req.ok(zapret.status(false, null, null, null, zlists));
};

export function zapret_config(req) {
	let b = req.body, op = (type(b.op) == "string") ? trim(b.op) : "";
	if (op == "apply_profile" || (!op && type(b.profile) == "string" && length(trim(b.profile)) > 0)) send_res(req, zapret.apply_profile(b.profile || "", false));
	if (op == "set_services" || (!op && ("zapret_youtube" in b || "zapret_discord" in b || "youtube" in b || "discord" in b))) send_res(req, zapret.set_services(b));
	if (op in ["start", "stop", "restart", "clear_auto"]) send_res(req, zapret.action(op));
	req.fail(422, "INVALID_PARAMS", "Укажите op (start|stop|restart|clear_auto|apply_profile|set_services) или zapret_youtube/zapret_discord/profile");
};

export function zapret_groups_save(req) {
	let r = zlists.group_save(req.body, zapret.schedule_reload);
	if (r) delete r.auto_domains_count;
	send_res(req, r);
};

export function zapret_groups_delete(req) {
	let r = zlists.group_delete(req.body.id || "", zapret.schedule_reload);
	if (r) delete r.auto_domains_count;
	send_res(req, r);
};

export function tgws_status(req) {
	let ctx = proc.create_ctx();
	let t = tgws.status(false, ctx);
	ctx.close();
	req.ok(t);
};

export function tgws_config(req) {
	let b = req.body;
	if (b.op == "enable")  b = { enabled: true };
	else if (b.op == "disable") b = { enabled: false };
	else if (b.op == "mode" || b.op == "set_mode") b = { mode: b.mode };
	send_res(req, tgws.set_config(b));
};

export function openflux_status(req) {
	let ctx = proc.create_ctx();
	let o = openflux.status(false, ctx);
	ctx.close();
	req.ok(o);
};

export function openflux_config(req) {
	let b = req.body, op = (type(b.op) == "string") ? trim(b.op) : "";
	if (op in ["start", "stop", "restart"]) send_res(req, openflux.action(op));
	send_res(req, openflux.set_config(b));
};

export function system_info(req) {
	let ctx = proc.create_ctx();
	let s = sys.summary(false, ctx);
	ctx.close();
	req.ok(s);
};

export function system_logs(req) {
	let src = req.qs.src || "vpn", lines = req.qs.lines ? int(req.qs.lines) : 80;
	send_res(req, sys.read_logs(src, lines));
};

export function system_reboot(req) { req.ok(sys.trigger_reboot(req.ip), 202); };

export function system_backup_export(req) {
	let pw = (type(req.body.current_password) == "string") ? req.body.current_password : "";
	let res = common.mod("backup").export_backup(req.ip, pw);
	if (!res || !res.ok) {
		let eh = res?.retry_after ? [sprintf("Retry-After: %d", int(res.retry_after))] : null;
		let det = res?.retry_after ? { retry_after: res.retry_after } : (res?.attempts_left != null ? { attempts_left: res.attempts_left } : null);
		req.fail(int(res?.status || 400), res?.code || "BACKUP_ERROR", res?.err || "Ошибка экспорта", det, eh);
	}
	if (req.body.format == "b64" || req.qs.format == "b64") {
		req.ok({ filename: res.filename, size: res.size, archive_b64: b64enc(res.bytes) });
	}
	req.send_binary(200, "application/octet-stream", res.bytes, [
		sprintf('Content-Disposition: attachment; filename="%s"', res.filename)
	]);
};

export function system_backup_restore(req) {
	let pw = (type(req.body.current_password) == "string") ? req.body.current_password : "";
	let b64 = (type(req.body.archive_b64) == "string") ? req.body.archive_b64 : "";
	let res = common.mod("backup").restore_backup(req.ip, pw, b64);
	if (!res || !res.ok) {
		let eh = res?.retry_after ? [sprintf("Retry-After: %d", int(res.retry_after))] : null;
		let det = res?.retry_after ? { retry_after: res.retry_after } : (res?.attempts_left != null ? { attempts_left: res.attempts_left } : null);
		req.fail(int(res?.status || 422), res?.code || "INVALID_BACKUP", res?.err || "Ошибка восстановления", det, eh);
	}
	req.ok({ restored_files: res.restored_files, apply_started: !!res.apply_started });
};
