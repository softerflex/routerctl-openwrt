import { isFeatureOn, isSafeLuciUrl } from "./format.js";

export const SLICE_TTLS = {
  system: 5_000,
  logs: 5_000,
  connections: 5_000,
  presets: 3_600_000,
};

const D_RV = ["dashboard", "routeVerdict"];
const VPN_D = ["vpn", "vpnHealth", "dashboard", "connections"];
const RT_D = ["routes", "routeVerdict", "dashboard"];
const ZAP_D = ["zapret", "zapretAuto", "dashboard", "routeVerdict"];
const DEV_D = [...D_RV, "devices", "connections"];
const SUB_D = ["vpn", "dashboard"];

const mkMap = (pairs) => Object.fromEntries(pairs.flatMap(([ks, v]) => ks.split(" ").map((k) => [k, v])));
export const INVALIDATION_MAP = mkMap([
  ["routing.config", [...RT_D, "devices", "connections"]],
  ["devices.update devices.reset", DEV_D],
  ["devices.wake", ["dashboard", "devices"]],
  ["vpn.select vpn.restart", VPN_D],
  ["vpn.config vpn.subs.add vpn.subs.delete vpn.servers.import", SUB_D],
  ["zapret.config zapret.groups.save zapret.groups.delete zapret.clear_auto", ZAP_D],
  ["tgws.config", ["tgws", ...D_RV]],
  ["openflux.config", ["openflux", "dashboard"]],
  ["routing.groups.save routing.groups.move routing.groups.delete routing.ips", RT_D],
  ["traffic.kill", ["connections"]],
  ["traffic.route_quick", ["connections", ...RT_D]],
]);

const defaultUi = () => ({ logSrc: "vpn", logQuery: "", logErrOnly: false, logNewest: true, routeList: "", routeQuery: "", vpnFilter: "all", vpnQuery: "", connFilter: "", connDev: "all", connChain: "all", features: null, profile: "", luciUrl: "" });
const fk = (s, k) => (k ? `${s}:${k}` : s);

export function createStore({ now = () => Date.now(), ttls = SLICE_TTLS } = {}) {
  const entries = new Map();
  const listeners = new Map();
  const dirtyOwners = new Set();
  const ui = defaultUi();
  const notify = (s, p) => listeners.get(s)?.forEach((fn) => { try { fn(p); } catch {} });

  return {
    ui,
    get(slice, key = "") {
      const e = entries.get(fk(slice, key));
      return e ? { ...e, stale: now() - e.fetchedAt >= e.ttl } : null;
    },
    getData(slice, key = "") {
      return this.get(slice, key)?.data ?? null;
    },
    isFresh(slice, key = "", atMs = now()) {
      const e = entries.get(fk(slice, key));
      return !!e && atMs - e.fetchedAt < e.ttl;
    },
    set(slice, data, { key = "", rev = "", ttl, atMs = now() } = {}) {
      const e = { slice, key, data, rev, fetchedAt: atMs, ttl: ttl ?? ttls[slice] ?? 15_000 };
      entries.set(fk(slice, key), e);
      notify(slice, e);
      return e;
    },
    invalidate(list, key = "") {
      for (const s of Array.isArray(list) ? list : [list]) {
        if (key) entries.delete(fk(s, key));
        else for (const k of [...entries.keys()]) if (k === s || k.startsWith(`${s}:`)) entries.delete(k);
        notify(s, null);
      }
    },
    invalidateByMutation(action) {
      const t = INVALIDATION_MAP[action];
      if (t?.length) this.invalidate(t);
      return t || [];
    },
    subscribe(slice, fn) {
      let set = listeners.get(slice);
      if (!set) listeners.set(slice, (set = new Set()));
      set.add(fn);
      return () => set.delete(fn);
    },
    setDirty: (id, d) => (d ? dirtyOwners.add(id) : dirtyOwners.delete(id)),
    isDirty: (id = "") => (id ? dirtyOwners.has(id) : dirtyOwners.size > 0),
    canReplaceSubtree(rootEl) {
      if (dirtyOwners.size > 0) return false;
      if (typeof document === "undefined" || !rootEl) return true;
      const ae = document.activeElement;
      return !ae || !rootEl.contains(ae) || !/^(INPUT|TEXTAREA|SELECT)$/.test(ae.tagName);
    },
    resetAll() {
      entries.clear();
      dirtyOwners.clear();
      Object.assign(ui, defaultUi());
      for (const s of listeners.keys()) notify(s, null);
    },
    featOn: (k, s) => isFeatureOn(k, s, ui.features || entries.get("dashboard")?.data?.features),
    luciUrl: (s) => [s?.luci_url, entries.get("system")?.data?.luci_url, entries.get("dashboard")?.data?.luci_url, ui.luciUrl].find(isSafeLuciUrl)?.trim() || "",
    size: () => entries.size,
  };
}

export const store = createStore();
