import { $, AH, NT, div, downloadBlob, el, rb, row, set, sp, tx } from "../core/dom.js";
import { LOG_SOURCE_LABELS, OPT_ENGINES, daemonName, f1, f2, fi, fmtFlashFull, fmtRam, fmtSpeed, locNet } from "../core/format.js";
import { api, post, postBinary } from "../core/api.js";
import { store } from "../core/store.js";
import { confirmDlg, mkDlg, openFormDialog, openModal } from "../ui/dialog.js";
import { ic } from "../ui/icons.js";
import { createLogViewer } from "../ui/log-viewer.js";
import { ActionBar, DataTable, MetricBand, PageHeader, SegmentedTabs, StatusPill, SurfaceCard, btn, createTabPanel, dot, mkProg, runAction, sbtn } from "../ui/primitives.js";
import { createSparkline } from "../ui/sparkline.js";

const SVC_ORDER = ["vpn", "zapret", "tgws", "openflux", "dnsmasq", "nginx", "uhttpd"];
const svcLogSrc = (k) => ({ dnsmasq: "sys", nginx: "sys", uhttpd: "panel" })[k] || k;
const PW_CUR = { type: "password", autocomplete: "current-password", required: 1 };
const PW_NEW = { type: "password", autocomplete: "new-password", minlength: 8, maxlength: 256, required: 1 };

const readFileAsBase64 = (file) =>
  new Promise((res, rej) => {
    const fr = new FileReader();
    fr.onload = () => {
      const s = String(fr.result || "");
      res(s.slice(s.indexOf(",") + 1));
    };
    fr.onerror = () => rej(new Error("Ошибка чтения файла"));
    fr.readAsDataURL(file);
  });

let rebootCtrl = null;
let rebootGen = 0;

function openRebootOverlay(onBackOnline) {
  const dlg =
    $("d-reboot") ||
    mkDlg(
      "d-reboot",
      "reb-msg",
      "",
      false,
      el("h2", { id: "reb-msg", t: "Перезагрузка роутера…" }),
      div("emp", el("div", { c: "spin", ...AH }), el("p", { id: "reb-sub", c: "dim", t: "Ожидаем восстановления связи…" })),
    );
  rebootCtrl?.abort();
  rebootCtrl = new AbortController();
  const sig = rebootCtrl.signal;
  const gen = ++rebootGen;
  tx($("reb-msg"), "Роутер перезагружается…");
  tx($("reb-sub"), "Восстановление (40–60 с)…");
  const blockEsc = (ev) => ev.preventDefault();
  dlg.addEventListener("cancel", blockEsc);
  const cleanup = () => (dlg.removeEventListener("cancel", blockEsc), rebootCtrl?.abort(), (rebootCtrl = null));
  openModal(dlg);
  let ticks = 0;
  let sawDown = false;
  let tid = null;
  const dead = () => sig.aborted || gen !== rebootGen || !dlg.open;
  const poll = async () => {
    if (dead()) return cleanup();
    ticks++;
    try {
      await api("auth.status", { timeoutMs: 2500, dedupe: false, signal: sig });
      if (dead()) return cleanup();
      if (sawDown || ticks >= 5) {
        tx($("reb-msg"), "Роутер снова в сети");
        return setTimeout(() => (cleanup(), dlg.open && dlg.close("ok"), onBackOnline()), 700);
      }
    } catch {
      if (dead()) return cleanup();
      sawDown = true;
      tx($("reb-sub"), `Перезагрузка… #${fi(ticks)}`);
    }
    if (ticks < 60 && !dead()) tid = setTimeout(poll, 3000);
    else cleanup();
  };
  tid = setTimeout(poll, 3500);
  sig.addEventListener("abort", () => tid && clearTimeout(tid), { once: true });
}

export function renderSystem(container, route, data, { signal, navigate, refresh, syncChrome, onLogout }) {
  const sub = route.sub === "logs" ? "logs" : "router";
  const panelId = `sys-panel-${sub}`;
  const luciHref = store.luciUrl(data);
  const luciBtn = luciHref ? el("a", { c: "btn btn-sm", href: luciHref, target: "_blank", rel: "noopener noreferrer" }, sp("", "OpenWrt LuCI"), ic("external", "ic-xs")) : null;

  const tabs = SegmentedTabs("sys-tab", "Разделы системы", [["router", "Роутер"], ["logs", "Логи"]], sub, (id) => navigate({ view: "system", sub: id, param: id === "logs" ? store.ui.logSrc : "" }), 1, panelId);

  if (sub === "logs") {
    const src = route.param || store.ui.logSrc || "vpn";
    store.ui.logSrc = src;
    const logTabs = LOG_SOURCE_LABELS.filter(([id]) => id === src || !OPT_ENGINES.includes(id) || store.featOn(id, data)).map(([id, label, nt]) => [id, label, "", "", nt]);
    const viewer = createLogViewer(
      "Журнал событий",
      src,
      typeof data?.text === "string" ? data.text : "",
      store.ui,
      SegmentedTabs(
        "log-src",
        "Источники логов",
        logTabs,
        src,
        (nx) => ((store.ui.logSrc = nx), navigate({ view: "system", sub: "logs", param: nx })),
        2,
      ),
      (ctrl) =>
        runAction(ctrl, async () => {
          const fresh = await api("system.logs", { params: { src }, signal, dedupe: false });
          store.set("logs", fresh, { key: src });
          viewer.setText(fresh?.text || "", src);
        }, "…"),
      (st) => Object.assign(store.ui, { logQuery: st.query, logErrOnly: st.errOnly, logNewest: st.newest }),
    );
    return set(container, PageHeader("Система", "Журнал событий", luciBtn), tabs, createTabPanel(panelId, `sys-tab-${sub}`, SurfaceCard(null, viewer.el)));
  }

  const s = data || {};
  syncChrome(s);
  const ramTot = +s.ram_total_mb || 0;
  const ramAvail = +s.ram_avail_mb || 0;
  const ramUsed = s.ram_used_mb != null ? +s.ram_used_mb : Math.max(0, ramTot - ramAvail);
  const ramRatio = ramTot > 0 ? ramUsed / ramTot : 0;
  const zTot = +s.zram_total_mb || 0;
  const zUsed = +s.zram_used_mb || 0;
  const m1h = Array.isArray(s.metrics_1h) ? s.metrics_1h : [];
  const lanStr = s.lan_ports ? Object.entries(s.lan_ports).map(([k, v]) => `${k}: ${locNet(v)}`).join(" · ") : locNet(s.lan_speed);

  const resCard = SurfaceCard(
    "Ресурсы",
    [
      div(
        "card-body",
        div(
          "res-bars",
          div("res-item", rb(sp("metric-k", "RAM"), sp("mn num dim", `${fmtRam(ramUsed, ramTot, ramAvail)} · своб. ${fi(ramAvail)} МБ`)), mkProg(ramUsed, Math.max(1, ramTot), ramRatio > 0.88 ? "err" : ramRatio > 0.75 ? "warn" : "ok", "RAM")),
          zTot > 0 ? div("res-item", rb(sp("metric-k", "ZRAM"), sp("mn num dim", `${fi(zUsed)} / ${fi(zTot)} МБ`)), mkProg(zUsed, zTot, zUsed / zTot > 0.85 ? "warn" : "ok", "ZRAM")) : null,
        ),
        div(
          "spark-grid",
          createSparkline("WAN (1 ч)", m1h.map((p) => (p.rx_bps || 0) + (p.tx_bps || 0)), fmtSpeed),
          createSparkline("RAM (1 ч)", m1h.map((p) => p.ram_used_mb ?? 0), (v) => `${fi(v)} МБ`, "ok"),
          createSparkline("CPU (1 ч)", m1h.map((p) => p.load1 ?? 0), f2, "warn"),
        ),
      ),
      MetricBand(
        [
          ["Flash", fmtFlashFull(s.flash_avail, s.flash_pct)],
          ["CPU", Array.isArray(s.loadavg) ? s.loadavg.slice(0, 3).map(f2).join(" · ") : "—"],
          ["Аптайм", s.uptime || "—"],
          ["Соединения / Wi-Fi", `${fi(s.conntrack_count || 0)} · Wi-Fi ${fi(s.wifi_clients || 0)}`],
          ["WAN / LAN IP", `${s.wan_ip || "—"} · ${s.lan_ip || "—"}`, { nt: true }],
          ["WAN", locNet(s.wan_speed)],
          ["LAN", lanStr],
          ["Ускорение", Number(s.hw_offload) > 0 ? `Активно (${fi(s.hw_offload)})` : "Выкл"],
        ],
        4,
      ),
    ],
    { fl: 1 },
  );

  const svcs = s.services || {};
  const svcKeys = [...SVC_ORDER.filter((k) => k in svcs), ...Object.keys(svcs).filter((k) => !SVC_ORDER.includes(k))];
  const svcRows = svcKeys.map((k) => {
    const inf = svcs[k] || {};
    const up = !!inf.running;
    if (!up && OPT_ENGINES.includes(k) && !store.featOn(k, s)) return null;
    return div(
      "t-row srv-row",
      div("srv-main", dot(up ? "ok" : "off", true), sp("set-title", daemonName(k)), inf.pid ? sp("muted mn", `PID ${inf.pid}`, NT) : null),
      div("srv-meta", StatusPill(up ? "ok" : "off", up ? "Работает" : "Остановлен"), sp("t-num", inf.rss_mb > 0 ? `${f1(inf.rss_mb)} МБ` : "—"), sbtn("Логи", () => navigate(`#system/logs/${svcLogSrc(k)}`))),
    );
  }).filter(Boolean);

  const rebootBtn = btn("Перезагрузить роутер", "btn btn-sm btn-err", async (b) => {
    if (!(await confirmDlg("Перезагрузить роутер?", "Связь прервётся на ~1 мин.", { okText: "Перезагрузить" }))) return;
    if (await runAction(b, () => post("system.reboot", {}, { signal }), "…")) openRebootOverlay(() => (store.resetAll(), refresh()));
  }, "power", { icCls: "ic-xs" });

  set(
    container,
    PageHeader("Система", "Ресурсы и бэкапы", luciBtn),
    tabs,
    createTabPanel(
      panelId,
      `sys-tab-${sub}`,
      resCard,
      SurfaceCard("Сервисы", DataTable(svcRows, [sp("", "Сервис"), sp("", "Статус / RAM")]), { fl: 1 }),
      SurfaceCard("Управление", [
        sp("dim", "Бэкап AES-256 шифруется паролем панели."),
        ActionBar(
          sbtn("Скачать бэкап", openBackupExportModal, "download"),
          sbtn("Восстановить", () => openBackupRestoreModal(refresh), "upload"),
          sbtn("Сменить пароль", openPasswordModal, "lock"),
          sbtn("Выйти", onLogout, "logout"),
          rebootBtn,
        ),
      ]),
    ),
  );
}

export function openBackupExportModal() {
  openFormDialog(
    "Скачать бэкап (AES-256)",
    [["pw", "Текущий пароль", PW_CUR]],
    async ({ pw }) => {
      if (!pw) throw new Error("Введите пароль");
      const { blob, filename } = await postBinary("system.backup.export", { current_password: pw });
      downloadBlob(blob, filename);
      return `Сохранён: ${filename}`;
    },
    "Скачать .enc",
  );
}

export function openBackupRestoreModal(onRestored) {
  openFormDialog(
    "Восстановить из бэкапа",
    [
      ["file", "Файл (.tar.gz.enc)", { type: "file", accept: ".enc,.gz", required: 1 }],
      ["pw", "Пароль", PW_CUR],
    ],
    async ({ file, pw }) => {
      if (!file) throw new Error("Выберите файл");
      if (!pw) throw new Error("Введите пароль");
      const res = await post("system.backup.restore", { current_password: pw, archive_b64: await readFileAsBase64(file) }, { timeoutMs: 30_000 });
      store.resetAll();
      onRestored?.();
      return `Восстановлено: ${fi(res?.restored_files || 0)}`;
    },
    "Восстановить",
  );
}

export function openPasswordModal() {
  openFormDialog(
    "Сменить пароль панели",
    [
      ["cur", "Текущий пароль", PW_CUR],
      ["nw", "Новый пароль", { ...PW_NEW, placeholder: "От 8 символов" }],
      ["rep", "Повторите пароль", PW_NEW],
    ],
    async ({ cur, nw, rep }) => {
      if (!cur) throw new Error("Введите пароль");
      if (nw.length < 8 || nw.length > 256) throw new Error("От 8 до 256 символов");
      if (nw !== rep) throw new Error("Пароли не совпадают");
      await post("auth.password", { current_password: cur, new_password: nw, confirm_password: rep });
      return "Пароль изменён";
    },
  );
}
