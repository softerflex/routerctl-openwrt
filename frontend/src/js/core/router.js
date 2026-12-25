export const VIEWS = "dashboard bypass routes system".split(" ");
export const BYPASS_SUBS = "vpn zapret tgws openflux connections".split(" ");
export const LOG_SRCS = "vpn zapret tgws openflux panel sys".split(" ");

export const VIEW_TITLES = { dashboard: "Главная", bypass: "Обход", routes: "Маршруты", system: "Система" };
const SUB_TITLES = { vpn: "VPN", zapret: "Zapret2", tgws: "TGWS", openflux: "OpenFlux", connections: "Соединения", router: "Роутер", logs: "Логи" };

const mk = (view, sub = "", param = "", filter = "", legacy = false) => ({ view, sub, param, filter, legacy });
const safeDecode = (s) => { try { return decodeURIComponent(s); } catch { return s; } };

export function parseHash(raw) {
  const [p0 = "", p1 = "", p2 = ""] = String(raw || "").replace(/^#/, "").split("/").filter(Boolean);
  if (!p0 || p0 === "dashboard") return mk("dashboard");
  if (p0 === "devices") return mk("dashboard", "", "", "", true);
  if (BYPASS_SUBS.includes(p0) && p0 !== "vpn") return mk("bypass", p0, "", "", true);
  if (p0 === "vpn") return BYPASS_SUBS.includes(p1) ? mk("bypass", p1, "", "", true) : p1 === "subs" ? mk("bypass", "vpn", "subs", "", true) : !p1 || p1 === "servers" ? mk("bypass", "vpn", "", "", true) : mk("bypass", "vpn", "", safeDecode(p1), true);
  if (p0 === "bypass") return !p1 || p1 === "vpn" ? mk("bypass", "vpn", p2 === "subs" ? "subs" : "") : BYPASS_SUBS.includes(p1) ? mk("bypass", p1) : p1 === "subs" ? mk("bypass", "vpn", "subs") : mk("bypass", "vpn", "", safeDecode(p1), true);
  if (p0 === "system" && p1 === "bypass") return mk("bypass", "zapret", "", "", true);
  if (p0 === "lists") return p1 === "logs" ? mk("system", "logs", LOG_SRCS.includes(p2) ? p2 : "vpn", "", true) : p1 === "system" ? mk("system", "router", "", "", true) : mk("routes", p2 === "d" || p2 === "i" ? p2 : "p", "", "", true);
  if (p0 === "routes") {
    const sub = p1 === "d" || p1 === "i" || p1 === "p" ? p1 : "";
    return mk("routes", sub, "", "", !!p1 && !sub);
  }
  if (p0 === "system") return p1 === "logs" ? mk("system", "logs", LOG_SRCS.includes(p2) ? p2 : "vpn", "", !!p2 && !LOG_SRCS.includes(p2)) : mk("system", "router", "", "", !!p1 && p1 !== "router");
  return mk("dashboard", "", "", "", true);
}

export function buildHash(route) {
  const view = VIEWS.includes(route?.view) ? route.view : "dashboard";
  const sub = route?.sub || "";
  const param = route?.param || "";
  if (view === "bypass") return sub && sub !== "vpn" && BYPASS_SUBS.includes(sub) ? `#bypass/${sub}` : param === "subs" ? "#bypass/subs" : "#bypass";
  if (view === "routes") return sub === "d" || sub === "i" ? `#routes/${sub}` : "#routes";
  if (view === "system") return sub === "logs" ? `#system/logs/${LOG_SRCS.includes(param) ? param : "vpn"}` : "#system/router";
  return "#dashboard";
}

let brandName = "RouterCtl";
export const setBrandName = (n) => (brandName = String(n || "").trim() || "RouterCtl");
export const routeTitle = (r, b = brandName) => {
  const m = VIEW_TITLES[r?.view] || VIEW_TITLES.dashboard;
  const s = (r?.view === "bypass" || r?.view === "system") && r?.sub && SUB_TITLES[r.sub];
  return `${s ? `${s} · ` : ""}${m} — ${String(b || "").trim() || "RouterCtl"}`;
};

export function createRouter({ onNavigate, canLeave, onExit, announce }) {
  let current = parseHash(typeof location !== "undefined" ? location.hash : "");
  let navCtrl = null;
  let navSeq = 0;
  let lastHash = "";
  let started = false;

  const commit = async (nextRoute, { replace = false, force = false, silentAuth = false, fromHistory = false } = {}) => {
    if (!fromHistory && canLeave && !(await canLeave(current, nextRoute))) return false;
    navCtrl?.abort();
    onExit?.(current, nextRoute);
    navCtrl = new AbortController();
    const seq = ++navSeq;
    current = { ...nextRoute };
    const canonical = buildHash(current);
    lastHash = canonical;
    if (typeof history !== "undefined" && typeof location !== "undefined" && location.hash !== canonical) {
      history[replace || current.legacy ? "replaceState" : "pushState"](null, "", canonical);
    }
    const title = routeTitle(current);
    if (typeof document !== "undefined") {
      document.title = title;
      for (const a of document.querySelectorAll(".nb")) a.dataset.v === current.view ? a.setAttribute("aria-current", "page") : a.removeAttribute("aria-current");
    }
    announce?.(`Раздел: ${title.replace(` — ${brandName}`, "")}`);
    await onNavigate(current, { signal: navCtrl.signal, navSeq: seq, force, silentAuth });
    return true;
  };

  const onHistoryChange = () => {
    if (!started || location.hash === lastHash) return;
    const p = parseHash(location.hash);
    commit(p, { replace: p.legacy, fromHistory: true });
  };

  return {
    start({ silentAuth = false } = {}) {
      if (!started && typeof window !== "undefined") {
        window.addEventListener("popstate", onHistoryChange);
        window.addEventListener("hashchange", onHistoryChange);
      }
      started = true;
      return commit(parseHash(typeof location !== "undefined" ? location.hash : ""), { replace: true, force: true, silentAuth });
    },
    stop() {
      started = false;
      if (typeof window !== "undefined") {
        window.removeEventListener("popstate", onHistoryChange);
        window.removeEventListener("hashchange", onHistoryChange);
      }
      navCtrl?.abort();
      navCtrl = null;
      onExit?.(current, null);
    },
    navigate: (target, opts = {}) => commit(typeof target === "string" ? parseHash(target) : { ...current, ...target, legacy: false }, opts),
    refresh: () => commit(typeof location !== "undefined" && location.hash ? parseHash(location.hash) : current, { replace: true, force: true }),
    syncTitle: () => { if (typeof document !== "undefined") document.title = routeTitle(current); },
    current: () => ({ ...current }),
    signal: () => navCtrl?.signal || null,
    isActive: (view, sub = "") => current.view === view && (!sub || current.sub === sub),
  };
}
