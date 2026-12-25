import { D, $, at, div, on, openDlg, plainClk, qs, qsa, set, sp, tx } from "./core/dom.js";
import { OPT_ENGINES, fmtFlash, fmtOpt, fmtRam, isSafeLuciUrl, shouldRehydrate } from "./core/format.js";
import { api, configureApi, post } from "./core/api.js";
import { store } from "./core/store.js";
import { createRouter, setBrandName } from "./core/router.js";
import { clearAllToasts, initToasts, say, toast } from "./ui/toast.js";
import { clearFormDialog, confirmDiscard, confirmDlg, initDialogs } from "./ui/dialog.js";
import { SurfaceCard, errBox, spinBox } from "./ui/primitives.js";
import { initPalette } from "./ui/palette.js";
import { abortTroubleshooterJobs, initTroubleshooter } from "./ui/troubleshooter.js";
import { enqueueDeviceOp, renderDashboard } from "./views/dashboard.js";
import { renderBypassHub } from "./views/bypass-hub.js";
import { openAddSubModal } from "./views/vpn.js";
import { renderRoutes } from "./views/routes.js";
import { openBackupExportModal, openBackupRestoreModal, openPasswordModal, renderSystem } from "./views/system.js";

const bootEl = $("boot");
const bootSpinEl = $("boot-spin");
const bootRetryEl = $("boot-retry");
const bootErrEl = $("boot-err");
const loginEl = $("login");
const appEl = $("app");
const skipEl = $("skip-link");
const mainEl = $("main");
const railSysEl = $("rail-sys");

let activeEditor = null;
let router = null;
let palette = null;
let troubleshooter = null;
let idleCtrl = null;

function setPwVis(show, clear = false) {
  const pw = $("lp");
  if (pw) {
    if (clear) pw.value = "";
    pw.type = show ? "text" : "password";
  }
  const tp = $("tp");
  if (tp) {
    const lbl = show ? "Скрыть пароль" : "Показать пароль";
    at(tp, "aria-pressed", String(show));
    at(tp, "aria-label", lbl);
    at(tp, "title", lbl);
    const u = qs(tp, "use");
    if (u) at(u, "href", show ? "#i-eye-off" : "#i-eye");
  }
}

function setActiveEditor(ed) {
  if (activeEditor && activeEditor !== ed) activeEditor.destroy?.();
  activeEditor = ed || null;
}

const cleanupActiveView = () => (activeEditor?.destroy?.(), (activeEditor = null));

function setScreen(mode, msg = "") {
  bootEl.hidden = mode !== "boot" && mode !== "offline";
  bootSpinEl.hidden = mode !== "boot";
  bootRetryEl.hidden = mode !== "offline";
  loginEl.hidden = mode !== "login";
  appEl.hidden = mode !== "app";
  if (skipEl) skipEl.hidden = mode !== "app";
  if (mode === "offline" && bootErrEl) tx(bootErrEl, msg || "Нет связи с роутером");
  if (mode === "login") {
    idleCtrl?.abort();
    idleCtrl = null;
    abortTroubleshooterJobs();
    clearFormDialog();
    router?.stop();
    cleanupActiveView();
    clearAllToasts();
    const errEl = $("le");
    if (errEl) (tx(errEl, msg), (errEl.hidden = !msg));
    const bl = $("bluci");
    if (bl) bl.hidden = true;
    setPwVis(false, true);
    const pw = $("lp");
    if (pw) requestAnimationFrame(() => pw.focus());
  }
}

function syncRailChrome(src) {
  if (!src) return;
  const bn = typeof src.brand_name === "string" && src.brand_name.trim();
  if (bn) (setBrandName(bn), [$("bname"), $("lt")].forEach((e) => e && tx(e, bn)), router?.syncTitle?.());
  if (src.features) store.ui.features = src.features;
  if (src.profile) store.ui.profile = src.profile;
  if ("luci_url" in src) {
    const u = isSafeLuciUrl(src.luci_url) ? src.luci_url.trim() : "";
    store.ui.luciUrl = u;
    const bl = $("bluci");
    if (bl) ((bl.hidden = !u), u && at(bl, "href", u));
  }
  const hdot = $("hdot");
  if (hdot) {
    const deg = !!src.health?.vpn_degraded || !!src.vpn_failover_paused;
    const up = !!(src.vpn_running || src.services?.vpn?.running || src.zapret?.running || src.services?.zapret?.running || src.tgws?.running || src.openflux?.running);
    hdot.className = `dot ${deg ? "dot-warn" : up ? "dot-ok" : "dot-off"}`;
  }
  if (!railSysEl || src.ram_total_mb == null) return;
  railSysEl.hidden = false;
  set(
    railSysEl,
    ...[
      ["RAM", fmtRam(src.ram_used_mb, src.ram_total_mb, src.ram_avail_mb)],
      ["Flash", `${String(src.flash_pct ?? 0).replace(/%/g, "")}% · ${fmtFlash(src.flash_avail)}`],
      ["Аптайм", src.uptime || "—"],
    ].map(([k, v]) => div("rs-row", sp("", k), sp("rs-v", v))),
  );
}

const BYPASS_EPS = {
  zapret: ["zapret", "zapret.status"],
  tgws: ["tgws", "tgws.status"],
  openflux: ["openflux", "openflux.status"],
  connections: ["connections", "traffic.connections", { limit: 80 }],
};

function routeEndpoint(route) {
  if (route.view === "bypass") {
    const [slice, action, params] = BYPASS_EPS[route.sub] || ["vpn", "vpn.overview"];
    return { slice, action, params };
  }
  if (route.view === "routes") return { slice: "routes", action: "routing.groups" };
  if (route.view === "system") {
    if (route.sub === "logs") {
      const src = route.param || store.ui.logSrc || "vpn";
      return { slice: "logs", key: src, action: "system.logs", params: { src } };
    }
    return { slice: "system", action: "system.info" };
  }
  return { slice: "dashboard", action: "dashboard" };
}

function renderView(route, data, signal) {
  cleanupActiveView();
  const ctx = {
    signal,
    navigate: (t) => router.navigate(t),
    refresh: () => router.refresh(),
    openTroubleshooter: (dom) => troubleshooter.open(dom),
    syncChrome: syncRailChrome,
    setActiveEditor,
    onLogout: doLogout,
  };
  if (route.view === "dashboard") return renderDashboard(mainEl, data, ctx);
  if (route.view === "bypass") return renderBypassHub(mainEl, route, data, ctx);
  if (route.view === "routes") return renderRoutes(mainEl, route, data, ctx);
  return renderSystem(mainEl, route, data, ctx);
}

async function handleNavigate(route, { signal, force, silentAuth }) {
  if (route.view === "bypass" && OPT_ENGINES.includes(route.sub) && store.ui.features?.[route.sub] === false) {
    return (setScreen("app"), renderView(route, { installed: false, profile: store.ui.profile || "minimal", features: store.ui.features }, signal));
  }
  const ep = routeEndpoint(route);
  const cached = !force ? store.get(ep.slice, ep.key || "") : null;
  if (cached && !cached.stale) return (setScreen("app"), renderView(route, cached.data, signal));

  let fromStale = false;
  if (cached && !appEl.hidden) ((fromStale = true), renderView(route, cached.data, signal));
  else if (!appEl.hidden) set(mainEl, spinBox("Загрузка…"));

  try {
    const data = await api(ep.action, { params: ep.params, signal, silentAuth });
    if (signal.aborted) return;
    store.set(ep.slice, data, { key: ep.key || "" });
    setScreen("app");
    if (!fromStale || store.canReplaceSubtree(mainEl)) renderView(route, data, signal);
    if (ep.slice !== "dashboard" && ep.slice !== "system" && !store.getData("dashboard")) {
      idleCtrl?.abort();
      idleCtrl = new AbortController();
      const iSig = idleCtrl.signal;
      (window.requestIdleCallback || ((fn) => setTimeout(fn, 600)))(() => {
        if (!iSig.aborted && !appEl.hidden && !store.getData("dashboard")) {
          api("dashboard", { silentAuth: true, signal: iSig }).then((d) => {
            if (iSig.aborted) return;
            store.set("dashboard", d);
            syncRailChrome(d);
            const cur = router.current();
            if (shouldRehydrate(cur, d?.features) && store.canReplaceSubtree(mainEl)) {
              const cep = routeEndpoint(cur);
              const cd = store.getData(cep.slice, cep.key || "");
              if (cd) renderView(cur, cd, router.signal() || signal);
            }
          }).catch(() => {});
        }
      });
    }
  } catch (err) {
    if (err?.isAbort || err?.isUnauthorized) return;
    if (appEl.hidden && err?.isNetwork) return setScreen("offline", err.message);
    setScreen("app");
    if (!fromStale) set(mainEl, SurfaceCard(null, errBox(err?.message || "Ошибка загрузки", () => router.refresh())));
  }
}

async function doLogout() {
  if (!(await confirmDlg("Выйти из панели?", "Завершить сессию?", { okText: "Выйти", danger: false }))) return;
  try {
    await post("auth.logout", {});
  } catch {}
  store.resetAll();
  setScreen("login");
}

function buildPaletteCommands() {
  const nav = (h) => () => router.navigate(h);
  const ref = () => router.refresh();
  const luciUrl = store.luciUrl();
  const cmds = [
    ..."Главная|home|#dashboard;Обход · VPN|globe|#bypass;Обход · Zapret2|zap|#bypass/zapret|zapret;Обход · TGWS|globe|#bypass/tgws|tgws;Обход · OpenFlux|globe|#bypass/openflux|openflux;Обход · Соединения|activity|#bypass/connections;Маршруты|route|#routes;Система · Роутер|sys|#system/router;Система · Логи|activity|#system/logs/vpn"
      .split(";")
      .map((s) => s.split("|"))
      .filter((x) => !x[3] || store.featOn(x[3]))
      .map(([t, ic, h]) => [t, "Раздел", ic, nav(h)]),
    ["Что-то не открывается?", "Диагностика", "search", () => troubleshooter.open("")],
    ["Добавить подписку", "VPN", "plus", () => openAddSubModal(ref)],
    ["Скачать бэкап", "Система", "download", openBackupExportModal],
    ["Восстановить бэкап", "Система", "upload", () => openBackupRestoreModal(ref)],
    ["Сменить пароль", "Система", "lock", openPasswordModal],
    ...(luciUrl ? [["OpenWrt LuCI", "Внешнее", "external", () => window.open(luciUrl, "_blank", "noopener")]] : []),
    ["Выйти", "Аккаунт", "logout", doLogout],
  ];

  const vpn = store.getData("vpn");
  const dash = store.getData("dashboard");
  for (const g of vpn?.groups || dash?.vpn_groups || []) {
    for (const s of g.servers || []) {
      const lbl = fmtOpt(s.tag);
      cmds.push([
        `Сервер VPN: ${lbl}`,
        "VPN",
        "globe",
        async () => {
          try {
            await post("vpn.select", { group: "VPN", target: s.tag });
            toast(`Выбран сервер: ${lbl}`);
            ref();
          } catch (err) {
            toast(err?.message || "Ошибка переключения", "err");
          }
        },
        `${g.title} ${s.type}`,
      ]);
    }
  }

  for (const d of dash?.devices || []) {
    cmds.push([
      `${d.vpn === "off" ? "Включить" : "Выключить"} VPN: ${d.name}`,
      "Устройство",
      "swap",
      async () => {
        const next = d.vpn === "off" ? "on" : "off";
        await enqueueDeviceOp(d.cmac, async () => {
          await post("devices.update", { cmac: d.cmac, vpn: next });
          toast(`${d.name}: VPN ${next === "on" ? "включён" : "выключен"}`);
          ref();
        });
      },
      d.ip,
    ]);
    if (!d.online && d.wol_macs?.length) {
      cmds.push([
        `WOL: ${d.name}`,
        "Устройство",
        "power",
        async () => (await post("devices.wake", { cmac: d.cmac }), toast(`WOL отправлен: ${d.name}`)),
      ]);
    }
  }
  return cmds;
}

function bindGlobalControls() {
  initToasts();
  initDialogs();
  const bh = $("bhost");
  if (bh && typeof location !== "undefined") tx(bh, location.host || "");
  configureApi({
    onUnauthorized: ({ silent, message }) => setScreen("login", silent ? "" : message),
    onRateLimit: (ms) => toast(`Слишком часто — пауза ${Math.max(1, Math.ceil(ms / 1000))} с`, "warn"),
  });

  troubleshooter = initTroubleshooter({ navigate: (h) => router.navigate(h), onRouted: () => router.refresh() });
  const tp = $("tp");
  if (tp) on(tp, "click", () => setPwVis($("lp")?.type === "password"));

  on($("f-login"), "submit", async (ev) => {
    ev.preventDefault();
    const pw = $("lp").value;
    const errEl = $("le");
    const btnEl = $("lb");
    if (!pw) return (tx(errEl, "Введите пароль"), (errEl.hidden = false), $("lp").focus());
    errEl.hidden = true;
    btnEl.disabled = true;
    tx(btnEl, "Вход…");
    try {
      await post("auth.login", { password: pw });
      setPwVis(false, true);
      store.resetAll();
      setScreen("boot");
      await router.start({ silentAuth: false });
    } catch (err) {
      tx(errEl, err?.message || "Неверный пароль");
      errEl.hidden = false;
      $("lp").focus();
    } finally {
      btnEl.disabled = false;
      tx(btnEl, "Войти");
    }
  });

  on($("boot-btn"), "click", () => (setScreen("boot"), router.start({ silentAuth: true })));
  for (const a of qsa(D, ".nb, .brand")) {
    on(a, "click", (ev) => plainClk(ev) && (ev.preventDefault(), router.navigate(`#${a.dataset.v || "dashboard"}`)));
  }
  on($("bout"), "click", doLogout);

  palette = initPalette({ getBaseCommands: buildPaletteCommands, onDiagnose: (raw) => troubleshooter.open(raw) });
  on($("bpal"), "click", () => palette.open());

  on(D, "keydown", (ev) => {
    if (appEl.hidden || openDlg() || ev.key !== "/" || ev.ctrlKey || ev.metaKey || ev.altKey) return;
    if (/^(INPUT|TEXTAREA|SELECT)$/.test(D.activeElement?.tagName || "")) return;
    ev.preventDefault();
    const inp = qs(mainEl, '[data-search="1"]');
    if (inp) (inp.focus(), inp.select());
    else palette.open();
  });
}

router = createRouter({
  onNavigate: handleNavigate,
  onExit: cleanupActiveView,
  canLeave: async () => (activeEditor?.isDirty?.() ? await activeEditor.requestClose(false) : store.isDirty() ? await confirmDiscard() : true),
  announce: say,
});

bindGlobalControls();
setScreen("boot");
router.start({ silentAuth: true });
