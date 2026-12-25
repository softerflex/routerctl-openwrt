import { set } from "../core/dom.js";
import { store } from "../core/store.js";
import { PageHeader, SegmentedTabs, createTabPanel } from "../ui/primitives.js";
import { renderVpn } from "./vpn.js";
import { renderZapret } from "./zapret.js";
import { renderTgws } from "./tgws.js";
import { renderOpenflux } from "./openflux.js";
import { renderConnections } from "./connections.js";

function statusDotFor(sub, data, dash) {
  const s = sub === "vpn" ? (data && "running" in data ? data : dash) : sub === "zapret" ? (data && "zapret_youtube" in data ? data : dash?.zapret) : sub === "tgws" ? (data && "tproxy_port" in data ? data : dash?.tgws) : sub === "openflux" ? (data && "transports" in data ? data : dash?.openflux) : null;
  if (!s) return sub === "connections" ? "" : "off";
  if (sub === "vpn") return s.vpn_failover_paused || s.vpn_degraded || s.health?.vpn_degraded ? "warn" : (s.running ?? s.vpn_running) ? "ok" : "off";
  return s.running ? (sub !== "openflux" && s.fallback_vpn ? "warn" : "ok") : "off";
}

export function renderBypassHub(container, route, data, ctx) {
  const sub = route.sub || "vpn";
  const dash = store.getData("dashboard");
  const panelId = `bypass-panel-${sub}`;
  const dotFor = (id) => statusDotFor(id, sub === id ? data : null, dash);
  const optTabs = [["zapret", "Zapret2"], ["tgws", "TGWS"], ["openflux", "OpenFlux"]].filter(([id]) => store.featOn(id, sub === id ? data : dash?.[id] || data) || sub === id);
  const tabItems = [["vpn", "VPN", "", dotFor("vpn"), 1], ...optTabs.map(([id, l]) => [id, l, "", dotFor(id), 1]), ["connections", "Соединения"]];

  const tabs = SegmentedTabs("bypass-tab", "Разделы обхода", tabItems, sub, (id) => ctx.navigate({ view: "bypass", sub: id, param: "" }), 1, panelId);
  const panel = createTabPanel(panelId, `bypass-tab-${sub}`);
  set(container, PageHeader("Обход и туннели", `${["VPN", ...optTabs.map((x) => x[1])].join(", ")} и соединения`), tabs, panel);

  if (sub === "zapret") return renderZapret(panel, data, ctx);
  if (sub === "tgws") return renderTgws(panel, data, ctx);
  if (sub === "openflux") return renderOpenflux(panel, data, ctx);
  if (sub === "connections") return renderConnections(panel, data, ctx);
  return renderVpn(panel, data, route, ctx);
}
