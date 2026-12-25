// API v2 Live Connections, Traffic Summary, Speed & 1-Click Quick Routing (dedicated tiny .ucb for <= 80ms SLA)
import * as util from "/usr/lib/routerctl/core/util.uc";
import * as traffic from "/usr/lib/routerctl/domains/traffic.uc";

export function fast_connections(qs_str) {
	let q = {};
	for (let part in split(qs_str || "", "&")) {
		if (!part) continue;
		let eq = index(part, "=");
		let k = util.urldecode((eq < 0) ? part : substr(part, 0, eq));
		let v = (eq < 0) ? "" : util.urldecode(substr(part, eq + 1));
		if (k && k != "a") q[k] = v;
	}
	return traffic.list_connections({
		q: q.q || "", device: q.device || "", chain: q.chain || "",
		sort: q.sort || "bytes", limit: q.limit ? int(q.limit) : 80
	});
};

export function fast_summary() {
	return traffic.summary_fast();
};

export function traffic_connections(req) {
	let q = req.qs;
	let res = traffic.list_connections({
		q: q.q || "", device: q.device || "", chain: q.chain || "",
		sort: q.sort || "bytes", limit: q.limit ? int(q.limit) : 80
	});
	req.ok(res);
};

export function traffic_kill(req) {
	let res = traffic.kill_connections(req.body);
	if (!res || !res.ok) req.fail(int(res?.status || 400), res?.code || "KILL_FAILED", res?.err || "Ошибка закрытия соединений");
	req.ok({ killed: int(res.killed || 0) });
};

export function traffic_route_quick(req) {
	let b = req.body;
	let res = traffic.route_quick(b.host ?? b.domain ?? "", b.target || "");
	if (!res || !res.ok) req.fail(int(res?.status || 422), res?.code || "ROUTE_QUICK_FAILED", res?.err || "Ошибка маршрутизации");
	req.ok({
		host: res.host, target: res.target, group_id: res.group_id,
		group_name: res.group_name, killed: res.killed, reload_started: res.reload_started
	});
};

export function traffic_summary(req) {
	req.ok(traffic.summary_fast());
};

export function traffic_speed(req) {
	let ms = req.qs.ms ? int(req.qs.ms) : 300;
	let sp = traffic.read_wan_speed(ms);
	req.ok({ source: sp.source, sample_ms: sp.sample_ms, rx_bps: sp.rx_bps, tx_bps: sp.tx_bps });
};
