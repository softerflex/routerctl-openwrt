import { NT, debounceRaf, div, el, lc, patchKeyedList, qs, rb, row, set, sp, tx } from "../core/dom.js";
import { fb, fi, fmtOpt } from "../core/format.js";
import { api, post } from "../core/api.js";
import { store } from "../core/store.js";
import { createPoller } from "../core/poller.js";
import { DataTable, MetaTag, SegmentedTabs, StatusPill, SurfaceCard, ibtn, mkSearch, runAction, sbtn } from "../ui/primitives.js";
import { toast } from "../ui/toast.js";

export function renderConnections(container, data, { signal }) {
  let cur = data || {};
  let paused = false;

  const totalLbl = sp("muted num", "");
  const listWrap = div("t-panel");
  const devFilterSlot = div("");
  const emptyNote = el("p", { c: "dim", t: "Соединений нет", hidden: true });

  const pauseBtn = sbtn("Пауза", () => {
    paused = !paused;
    tx(qs(pauseBtn, "[data-lbl]"), paused ? "Возобновить" : "Пауза");
    paused ? poller.stop() : poller.start();
  });

  async function quickRoute(host, target, ctrlBtn) {
    if (
      await runAction(ctrlBtn, () => post("traffic.route_quick", { host, target }, { signal }), {
        okMsg: (r) => `${r.host}: ${target === "proxy" ? "в VPN" : "напрямую"}${r.group_name ? ` (${r.group_name})` : ""}`,
        busyText: "…",
      })
    ) fetchNow();
  }

  async function killConn(id, ctrlBtn) {
    if (await runAction(ctrlBtn, () => post("traffic.kill", { id }, { signal }), { okMsg: "Соединение закрыто" })) fetchNow();
  }

  function createConnRow(c) {
    const hostEl = sp("set-title tr mn", "", NT);
    const subEl = sp("muted tr", "");
    const devTag = MetaTag("—");
    const chainPill = StatusPill("off", "Напрямую");
    const bytesEl = sp("t-num", "");
    const toVpnBtn = sbtn("→ VPN", (b) => quickRoute(rowEl._c.host, "proxy", b));
    const toDirBtn = sbtn("→ Напрямую", (b) => quickRoute(rowEl._c.host, "direct", b));
    const rowEl = div(
      "t-row srv-row",
      div("conn-host", row(devTag, hostEl), subEl),
      div("conn-act", chainPill, bytesEl, toVpnBtn, toDirBtn, ibtn("x", "Разорвать соединение", (b) => killConn(rowEl._c.id, b), "bi", "ic-xs")),
    );
    rowEl._r = [hostEl, subEl, devTag, chainPill, bytesEl, toVpnBtn, toDirBtn];
    patchConnRow(rowEl, c);
    return rowEl;
  }

  function patchConnRow(rowEl, c) {
    rowEl._c = c;
    const [hostEl, subEl, devTag, chainPill, bytesEl, toVpnBtn, toDirBtn] = rowEl._r;
    const isVpn = c.chain === "vpn";
    tx(hostEl, `${c.host || c.dst_ip || "—"}:${c.dst_port || ""}`);
    tx(devTag, c.device_name || c.src_ip || "—");
    tx(subEl, `${String(c.network || "tcp").toUpperCase()}${isVpn && c.server ? ` · ${fmtOpt(c.server)}` : ""}${c.route_list ? ` · ${c.route_list === "proxy" ? "В VPN" : "Напрямую"}` : ""}`);
    tx(bytesEl, `↓ ${fb(c.download)} · ↑ ${fb(c.upload)}`);
    const k = isVpn ? "acc" : "off";
    chainPill.className = `pill pill-${k}`;
    const cDot = qs(chainPill, ".dot");
    if (cDot) cDot.className = `dot dot-sm dot-${k}`;
    const cSpan = qs(chainPill, "span:last-child");
    if (cSpan) tx(cSpan, isVpn ? "VPN" : "Напрямую");
    toVpnBtn.hidden = !c.is_domain || isVpn;
    toDirBtn.hidden = !c.is_domain || !isVpn;
  }

  let devSig = "";
  let devBar = null;

  const chainBar = SegmentedTabs("conn-chain", "Фильтр маршрута", [["all", "Все маршруты"], ["vpn", "VPN"], ["direct", "Напрямую"]], store.ui.connChain || "all", (id) => ((store.ui.connChain = id), drawRows()), 2);

  function syncDevFilter() {
    const byDev = Object.values(cur.by_device || {})
      .map((d) => ({ ...d, key: d.ip || d.name || "" }))
      .filter((d) => d.key)
      .sort((a, b) => (b.count || 0) - (a.count || 0));
    if (store.ui.connDev !== "all" && !byDev.some((d) => d.key === store.ui.connDev)) store.ui.connDev = "all";
    const items = [["all", "Все", fi(cur.total_count || 0)], ...byDev.map((d) => [d.key, d.name || d.ip, fi(d.count || 0)])];
    const nextSig = items.map((x) => x[0]).join("|");
    if (devBar && nextSig === devSig) {
      items.forEach((it, i) => {
        const cEl = qs(devBar._btns?.[i], ".tab-cnt");
        if (cEl) tx(cEl, it[2]);
      });
      return;
    }
    if (devBar && devFilterSlot.contains(document.activeElement)) return;
    devSig = nextSig;
    devBar = SegmentedTabs("conn-dev", "Фильтр по устройству", items, store.ui.connDev || "all", (id) => ((store.ui.connDev = id), drawRows()), 2);
    set(devFilterSlot, devBar);
  }

  function drawRows() {
    const devF = store.ui.connDev || "all";
    const chF = store.ui.connChain || "all";
    const q = lc(store.ui.connFilter).trim();
    const items = (cur.connections || []).filter(
      (c) => (devF === "all" || c.src_ip === devF || c.device_name === devF) && (chF === "all" || c.chain === chF) && (!q || lc(`${c.host} ${c.dst_ip} ${c.device_name} ${c.server}`).includes(q)),
    );
    tx(totalLbl, `Активно: ${fi(cur.total_count || 0)} · ↓ ${fb(cur.download_total || 0)} · ↑ ${fb(cur.upload_total || 0)}`);
    emptyNote.hidden = items.length > 0;
    listWrap.hidden = items.length === 0;
    patchKeyedList(listWrap, items, (c) => c.id, createConnRow, patchConnRow);
  }

  async function pull(sig, reportErr = false) {
    try {
      const fresh = await api("traffic.connections", { params: { limit: 80 }, signal: sig, dedupe: false });
      store.set("connections", fresh);
      cur = fresh;
      syncDevFilter();
      drawRows();
    } catch (err) {
      if (reportErr && !err?.isAbort && !err?.isUnauthorized) toast(err?.message || "Ошибка обновления", "err");
    }
  }
  const fetchNow = () => pull(signal, true);
  const poller = createPoller((sig) => pull(sig), 2500, { signal });
  poller.start();

  const search = mkSearch(store.ui.connFilter, "conn_search", "Домен, IP или сервер…", debounceRaf((v) => ((store.ui.connFilter = v), drawRows())));
  syncDevFilter();
  drawRows();

  set(
    container,
    SurfaceCard(
      "Живые соединения",
      [rb(devFilterSlot, chainBar), search.box, listWrap, emptyNote, !cur.running ? DataTable([], null, "VPN-движок не запущен") : null],
      { r: row(totalLbl, pauseBtn) },
    ),
  );
}
