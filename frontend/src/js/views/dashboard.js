import { NT, div, el, opt, patchKeyedList, qs, qsa, rb, row, set, sp, tx } from "../core/dom.js";
import { CLEAN_COPY, MODES, fi, fmtOpt, fmtSpeed, mShort, plur } from "../core/format.js";
import { api, post, runAsyncJob } from "../core/api.js";
import { store } from "../core/store.js";
import { createPoller } from "../core/poller.js";
import { confirmDlg, openFormDialog } from "../ui/dialog.js";
import { ActionBanner, ActionBar, ChoiceGroup, Disclosure, MetaTag, PageHeader, StatusPill, SurfaceCard, SwitchStrip, dot, ibtn, pbtn, runAction, sbtn } from "../ui/primitives.js";
import { errToast, toast, undoToast } from "../ui/toast.js";
import { openAddSubModal } from "./vpn.js";

const devQueues = new Map();

export function enqueueDeviceOp(cmac, fn) {
  const next = (devQueues.get(cmac) || Promise.resolve()).catch(() => {}).then(fn);
  devQueues.set(cmac, next);
  next.finally(() => devQueues.get(cmac) === next && devQueues.delete(cmac));
  return next;
}

const isCustMode = (m) => ["all", "blacklist", "whitelist"].includes(m);
const effDevMode = (d, gm) => (d.vpn === "off" ? "direct" : isCustMode(d.vpn_mode) ? d.vpn_mode : gm || "blacklist");

function buildServerOptions(groups = []) {
  const opts = [opt("VPN", "Общий VPN")];
  for (const g of groups) {
    const og = el("optgroup", { label: g.title || g.id });
    if (g.auto_tag) og.append(opt(g.auto_tag, `Авто · ${g.title}`));
    for (const s of g.servers || []) og.append(opt(s.tag, fmtOpt(s.tag)));
    opts.push(og);
  }
  return opts;
}

const fmtLive = (t = {}) => `↓ ${fmtSpeed(t.rx_bps || 0)} · ↑ ${fmtSpeed(t.tx_bps || 0)} · ${fi(t.conns || 0)} соед.`;

export function renderDashboard(container, data, { signal, navigate, refresh, openTroubleshooter, syncChrome }) {
  let cur = data || {};
  syncChrome(cur);
  const openSet = new Set();
  const devGrid = div("dev-grid");
  const devEmpty = el("p", { c: "dim", t: "Нет устройств", hidden: true });
  const fZap = store.featOn("zapret", cur.zapret || cur);
  const fTg = store.featOn("tgws", cur.tgws || cur);
  const fOf = store.featOn("openflux", cur.openflux || cur);
  const noVpn = !(cur.server_count > 0) && !(cur.sub_count > 0);
  const nav = (h) => (e) => (e.preventDefault(), navigate(h));
  const syncSw = (sw, ck, off) => sw && ((sw.checked = ck), (sw.disabled = off), sw.classList.toggle("is-muted", off));

  const vpnDeg = !!cur.health?.vpn_degraded;
  const vpnPaused = !!cur.vpn_failover_paused;
  const zRun = !!cur.zapret?.running;
  const zFb = !!cur.zapret?.fallback_vpn || !!cur.health?.fallback?.zapret_vpn;
  const tRun = !!cur.tgws?.running;
  const tFb = !!cur.tgws?.fallback_vpn || !!cur.health?.fallback?.tgws_vpn;
  const ofRun = !!cur.openflux?.running;
  const zSvc = [cur.zapret?.zapret_youtube && "YT", cur.zapret?.zapret_discord && "DC"].filter(Boolean).join("+");

  const liveLink = el("a", { c: "pill pill-btn live-pill", href: "#bypass/connections", onclick: nav("#bypass/connections") }, sp("", fmtLive(cur.traffic)));

  const smartBtn = (vpnPaused || vpnDeg ? pbtn : sbtn)(
    "Подобрать рабочий",
    (b) =>
      runAction(b, async () => {
        const job = await runAsyncJob("vpn.smart", { force: true }, { signal });
        store.invalidate(["dashboard", "vpn"]);
        refresh();
        return job?.result?.selected ? `Выбран: ${fmtOpt(job.result.selected)}` : "Подбор завершён";
      }, "Подбор…"),
    "zap",
    { disabled: !(cur.server_count > 0) },
  );

  const banner = vpnPaused
    ? ActionBanner("warn", `${CLEAN_COPY.vpnPaused}${cur.vpn_paused_server ? ` · ${fmtOpt(cur.vpn_paused_server)}` : ""}`, [smartBtn, sbtn("Выбрать сервер", () => navigate("#bypass"))])
    : vpnDeg
      ? ActionBanner("warn", `Нестабильный VPN (DNS ${fi(cur.health?.dns_err_60s || 0)} · сбои ${fi(cur.health?.dial_err_60s || 0)})`, [smartBtn, sbtn("Логи VPN", () => navigate("#system/logs/vpn"))])
      : noVpn
        ? ActionBanner("acc", CLEAN_COPY.addSub, pbtn("Подписка", () => openAddSubModal(refresh), "plus"))
        : null;

  function patchCard(card, dev) {
    const [dDot, nameEl, callerPill, connsPill, metaEl, swVpn, swZap, swTg, offRow, offTxt, offLnk, modeRow, modeSel, modeAutoOpt, srvSel, srvMeta, macVal, wolTopBtn, wolDetBtn] = card._r;
    const zNow = !!cur.zapret?.running;
    const tNow = !!cur.tgws?.running;
    const modeVal = dev.vpn === "off" ? "direct" : isCustMode(dev.vpn_mode) ? dev.vpn_mode : "auto";
    dDot.className = `dot dot-sm ${dev.online ? "dot-ok" : "dot-off"}`;
    tx(nameEl, dev.name || dev.ip || dev.mac);
    callerPill.hidden = !(dev.cmac && dev.cmac === cur.caller_cmac);
    tx(connsPill, `${fi(dev.active_conns || 0)} соед.`);
    connsPill.hidden = !dev.online && !(dev.active_conns > 0);
    tx(metaEl, `${dev.ip || "—"} · ${dev.wifi || (dev.online ? "Кабель" : "Офлайн")}`);

    swVpn.checked = dev.vpn !== "off";
    syncSw(swZap, dev.zapret !== "off", !zNow);
    syncSw(swTg, dev.tgws !== "off", !tNow);

    const offs = [fZap && !zNow && "Zapret2", fTg && !tNow && "TGWS"].filter(Boolean);
    offRow.hidden = !offs.length;
    if (offs.length) {
      tx(offTxt, `Выкл на роутере: ${offs.join(", ")}`);
      offLnk.setAttribute("href", fZap && !zNow ? "#bypass/zapret" : "#bypass/tgws");
    }

    modeRow.hidden = dev.vpn === "off";
    tx(modeAutoOpt, `Роутер · ${mShort(cur.mode)}`);
    if (modeSel.value !== modeVal && document.activeElement !== modeSel) modeSel.value = modeVal;

    const hasWol = !!dev.wol_macs?.length && (dev.cmac === cur.pc?.cmac || /пк|pc/i.test(dev.name || ""));
    wolTopBtn.hidden = !hasWol || !!dev.online;
    wolDetBtn.hidden = !dev.wol_macs?.length;

    const customSrv = dev.vpn_target && dev.vpn_target !== "VPN";
    tx(srvMeta, customSrv ? `Сервер: ${fmtOpt(dev.vpn_target)}` : mShort(effDevMode(dev, cur.mode)));
    if (srvSel.value !== (dev.vpn_target || "VPN") && document.activeElement !== srvSel) srvSel.value = dev.vpn_target || "VPN";
    tx(macVal, `${dev.mac || "—"} · ${dev.ip || "—"}`);
    card._dev = dev;
  }

  function mutateDev(card, patch, msg) {
    const dev = card._dev;
    const snap = Object.fromEntries(Object.keys(patch).map((k) => [k, dev[k]]));
    Object.assign(dev, patch);
    patchCard(card, dev);
    return enqueueDeviceOp(dev.cmac, async () => {
      try {
        await post("devices.update", { cmac: dev.cmac, ...patch }, { signal });
        if (msg) {
          undoToast(msg, () =>
            enqueueDeviceOp(dev.cmac, async () => {
              await post("devices.update", { cmac: dev.cmac, ...snap });
              refresh();
              toast("Отменено");
            }),
          );
        }
        return true;
      } catch (err) {
        Object.assign(card._dev, snap);
        patchCard(card, card._dev);
        errToast(err, "Ошибка обновления");
        return false;
      }
    });
  }

  const sendWol = (dev, ctrlBtn) =>
    runAction(ctrlBtn, async () => {
      await post("devices.wake", { cmac: dev.cmac }, { signal });
      createPoller(
        async (sig) => {
          const fresh = await api("dashboard", { signal: sig, dedupe: false });
          store.set("dashboard", fresh);
          cur = fresh;
          syncDevs();
          const f = (fresh.devices || []).find((x) => x.cmac === dev.cmac);
          return f?.online ? (toast(`${f.name} в сети`), false) : true;
        },
        3000,
        { signal, maxTicks: 10 },
      ).start();
      return `WOL отправлен для ${dev.name}`;
    }, "Отправка…");

  function createCard(dev) {
    const dDot = dot("off", true);
    const nameEl = sp("set-title tr", "");
    const callerPill = sp("pill pill-acc", "Это устройство");
    const connsPill = el("a", { c: "pill pill-btn num", href: "#bypass/connections", onclick: (e) => (e.preventDefault(), (store.ui.connDev = card._dev.ip || "all"), navigate("#bypass/connections")) });
    const metaEl = sp("muted mn", "");
    const renBtn = ibtn("edit", `Переименовать ${dev.name}`, () => openFormDialog(
      "Переименовать устройство",
      [["name", "Название", { value: card._dev.name || "", maxlength: 48, required: 1, placeholder: "Рабочий ПК" }]],
      async ({ name }) => {
        const nm = name.trim();
        if (!nm) throw new Error("Введите название");
        await enqueueDeviceOp(card._dev.cmac, () => post("devices.update", { cmac: card._dev.cmac, name: nm }));
        refresh();
        return `Переименовано: ${nm}`;
      },
    ), "bi", "ic-xs");
    const wolTopBtn = pbtn("Включить ПК", (b) => sendWol(card._dev, b), "power");

    const mkSw = (k, lbl, dis) => [lbl, dev[k] !== "off", `${lbl} для ${dev.name}`, (on) => mutateDev(card, { [k]: on ? "on" : "off" }, `${card._dev.name}: ${lbl} ${on ? "вкл" : "выкл"}`), dis, dis];
    const strip = SwitchStrip([mkSw("vpn", "VPN"), fZap && mkSw("zapret", "Zapret2", !zRun), fTg && mkSw("tgws", "TGWS", !tRun)].filter(Boolean));
    const [swVpn, swA, swB] = qsa(strip, ".sw-in");
    const swZap = fZap ? swA : null;
    const swTg = fTg ? (fZap ? swB : swA) : null;
    const offTxt = sp("muted", "");
    const offLnk = el("a", { c: "muted off-lnk", href: "#bypass/tgws", t: "Включить →", onclick: (e) => (e.preventDefault(), navigate(fZap && !cur.zapret?.running ? "#bypass/zapret" : "#bypass/tgws")) });
    const offRow = row(offTxt, offLnk);

    const modeAutoOpt = opt("auto", "");
    const modeSel = el("select", { id: `dm-${dev.cmac}`, onchange: () => mutateDev(card, { vpn_mode: modeSel.value }, `${card._dev.name}: режим обновлён`) }, modeAutoOpt, ...MODES.slice(0, 3).map(([v]) => opt(v, mShort(v))));
    const modeRow = div("dev-mode", el("label", { for: `dm-${dev.cmac}`, t: "Режим VPN" }), modeSel);

    const srvSel = el("select", { id: `ds-${dev.cmac}`, onchange: () => mutateDev(card, { vpn_target: srvSel.value }, `${card._dev.name}: сервер обновлён`) }, ...buildServerOptions(cur.vpn_groups));
    const srvMeta = sp("muted", "");
    const macVal = sp("muted mn", "", NT);
    const wolDetBtn = sbtn("Отправить WOL", (b) => sendWol(card._dev, b), "power");
    const resetBtn = sbtn("Сбросить", async (b) => {
      if (!(await confirmDlg(`Сбросить ${card._dev.name}?`, "Перейдёт на настройки роутера.", { okText: "Сбросить", danger: false }))) return;
      await runAction(b, () => enqueueDeviceOp(card._dev.cmac, async () => (await post("devices.reset", { cmac: card._dev.cmac }, { signal }), refresh(), `${card._dev.name}: сброшено`)), "Сброс…");
    });

    const det = Disclosure(
      "Подробнее",
      [div("fld", el("label", { for: `ds-${dev.cmac}`, t: "Сервер VPN" }), srvSel), rb(macVal, row(wolDetBtn, resetBtn))],
      "",
      openSet.has(dev.cmac),
      (o) => (o ? openSet.add(dev.cmac) : openSet.delete(dev.cmac)),
    );
    qs(det, ".disc-sum > .row")?.append(srvMeta);

    const card = SurfaceCard(div("card-head", row(dDot, nameEl, callerPill), row(connsPill, wolTopBtn, renBtn)), [metaEl, strip, offRow, modeRow, det]);
    card._r = [dDot, nameEl, callerPill, connsPill, metaEl, swVpn, swZap, swTg, offRow, offTxt, offLnk, modeRow, modeSel, modeAutoOpt, srvSel, srvMeta, macVal, wolTopBtn, wolDetBtn];
    patchCard(card, dev);
    return card;
  }

  const syncDevs = () => {
    const devs = Array.isArray(cur.devices) ? cur.devices : [];
    devEmpty.hidden = devs.length > 0;
    patchKeyedList(devGrid, devs, (d) => d.cmac || d.mac, createCard, (card, d) => !devQueues.has(d.cmac) && patchCard(card, d));
  };
  syncDevs();

  const follow = [];
  const custom = [];
  for (const d of cur.devices || []) (d.vpn === "off" || isCustMode(d.vpn_mode) ? custom : follow).push(d.name || d.ip);
  const totDevs = (cur.devices || []).length;
  const ownTxt = !totDevs
    ? "Для новых устройств по умолчанию"
    : [
        follow.length ? `Для: ${follow.join(", ")} (${fi(follow.length)} из ${fi(totDevs)})` : `У всех ${fi(totDevs)} ${plur(totDevs, "устройства", "устройств", "устройств")} свой режим`,
        custom.length ? `Свой режим: ${custom.join(", ")}` : "",
      ].filter(Boolean).join(" · ");

  const modeChoice = ChoiceGroup("global_mode", "Режим роутера", MODES, cur.mode || "blacklist", async (nextMode, prev) => {
    cur.mode = nextMode;
    syncDevs();
    try {
      await post("routing.config", { mode: nextMode }, { signal });
      store.ui.routeList = "";
      undoToast(`Режим: ${mShort(nextMode)}`, async () => (await post("routing.config", { mode: prev }), (store.ui.routeList = ""), refresh(), toast(`Возвращён: ${mShort(prev)}`)));
    } catch (err) {
      cur.mode = prev;
      syncDevs();
      throw err;
    }
  }, 4);

  createPoller(
    async (sig) => {
      const fresh = await api("dashboard", { signal: sig, dedupe: false });
      store.set("dashboard", fresh);
      cur = fresh;
      syncChrome(fresh);
      tx(liveLink, fmtLive(fresh.traffic));
      syncDevs();
    },
    12_000,
    { signal },
  ).start();

  const engPill = (on, fb, lbl, sub, href) => StatusPill(!on ? "off" : fb ? "warn" : "ok", `${lbl} · ${!on ? "Выкл" : fb ? "Резерв VPN" : sub}`, () => navigate(href));
  set(
    container,
    PageHeader("Главная", `${fi(cur.devices_online || 0)} из ${fi(totDevs)} в сети · ${mShort(cur.mode)}`, ActionBar(sbtn("Что-то не открывается?", () => openTroubleshooter(""), "search"), !vpnPaused && !vpnDeg ? smartBtn : null)),
    banner,
    SurfaceCard(
      "Сервисы и трафик",
      row(
        StatusPill(vpnPaused || vpnDeg ? "warn" : cur.vpn_running ? "ok" : "off", `VPN · ${vpnPaused ? "Пауза" : cur.vpn_running ? (cur.active_server ? fmtOpt(cur.active_server) : "Работает") : "Выкл"}`, () => navigate("#bypass")),
        fZap && engPill(zRun, zFb, "Zapret2", zSvc || "Работает", "#bypass/zapret"),
        fTg && engPill(tRun, tFb, "TGWS", "Работает", "#bypass/tgws"),
        fOf && engPill(ofRun, false, "OpenFlux", `${fi(cur.openflux?.enabled_count || 0)}/${fi(cur.openflux?.total_count || 5)}`, "#bypass/openflux"),
        sbtn("Логи", () => navigate("#system/logs/vpn")),
      ),
      { r: liveLink },
    ),
    div("sec", el("h2", { t: "Устройства сети" }), devEmpty, devGrid),
    SurfaceCard("Режим роутера", [el("p", { c: "dim", t: ownTxt }), modeChoice.el], { r: MetaTag(`${fi(follow.length)} / ${fi(totDevs)}`) }),
  );
}
