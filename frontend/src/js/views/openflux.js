import { div, el, qs, row, set, sp, stks, tx } from "../core/dom.js";
import { CLEAN_COPY, fd, fi, fms, fmtPriority } from "../core/format.js";
import { post } from "../core/api.js";
import { store } from "../core/store.js";
import { copyText, openShareDialog } from "../core/clipboard.js";
import { bic } from "../ui/icons.js";
import { ActionBar, ChoiceGroup, MetaTag, SettingRow, StatusPill, SurfaceCard, guardEngine, mkSwitch, pbtn, runJobInSlot, runRestart, sbtn, swLbl } from "../ui/primitives.js";
import { toast } from "../ui/toast.js";

const EGRESS_ITEMS = [
  ["vpn", "Через VPN", "По правилам VPN"],
  ["direct", "Напрямую", "Без VPN"],
];

const trDesc = (tr, up) =>
  !tr.enabled ? "Выключен" : !up ? "Активен при запуске" : tr.status === "connected" || tr.status === "ok" ? (tr.ms > 0 ? `Подключён · ${fms(tr.ms)}` : "Подключён") : tr.status === "connecting" ? "Подключение…" : tr.detail || "Готов";

export function renderOpenflux(container, data, { signal, navigate, refresh }) {
  const o = data || {};
  if (guardEngine(container, "openflux", "OpenFlux", o)) return;
  const enabled = !!o.enabled;
  const running = !!o.running;
  const trs = Array.isArray(o.transports) ? o.transports : [];
  let enCnt = o.enabled_count ?? trs.filter((x) => x.enabled).length;
  const totCnt = o.total_count ?? trs.length;
  const jobSlot = div("");
  const statusPill = StatusPill(!enabled ? "off" : running ? "ok" : "warn", !enabled ? "Выкл" : running ? `${fi(enCnt)} из ${fi(totCnt)} каналов` : "Запуск…");
  const trRefs = [];

  const syncTrRows = () => {
    enCnt = trRefs.filter((r) => r.tr.enabled).length;
    if (enabled && running) {
      const s = qs(statusPill, "span:last-child");
      if (s) tx(s, `${fi(enCnt)} из ${fi(totCnt)} каналов`);
    }
    for (const r of trRefs) {
      const last = r.tr.enabled && enCnt <= 1;
      r.sw.disabled = last;
      r.row.classList.toggle("is-off", !r.tr.enabled);
      if (r.desc) tx(r.desc, `${trDesc(r.tr, running)}${last ? " · Нужен мин. 1 канал" : ""}`);
    }
  };

  const masterSw = mkSwitch(enabled, "Включить OpenFlux", async (on) => (await post("openflux.config", { enabled: on }, { signal }), toast(on ? "OpenFlux запускается…" : "OpenFlux остановлен"), setTimeout(() => !signal.aborted && refresh(), 1200), true));

  const runOfJob = (type, label, ctrlBtn) =>
    runJobInSlot(jobSlot, type, {}, label, ctrlBtn, {
      signal,
      onDone: async (job) => {
        if (type === "openflux.share") {
          const link = job.result?.link || "";
          if (!link) return toast("Ссылка не получена", "err");
          if (!(await copyText(link, { okMsg: "Ссылка скопирована", openShare: true }))) openShareDialog(link, "Ссылка OpenFlux");
          return;
        }
        store.invalidate(["openflux", "dashboard"]);
        refresh();
        toast("Проверка каналов завершена");
      },
    });

  const trRows = trs.map((tr) => {
    const last = tr.enabled && enCnt <= 1;
    const isMail = String(tr.id || tr.type || "").toLowerCase().includes("mail");
    const rowEl = SettingRow(tr.name || tr.id, {
      ic: bic(isMail ? "mailru" : "yandex", "bic-sm"),
      d: `${trDesc(tr, running)}${last ? " · Нужен мин. 1 канал" : ""}`,
      m: MetaTag(fmtPriority(tr.priority)),
      ck: !!tr.enabled,
      dis: last,
      mu: !running,
      off: !tr.enabled,
      l: `Канал ${tr.name || tr.id}`,
      fn: async (on) => {
        await post("openflux.config", { transport: { id: tr.id, enabled: on } }, { signal });
        tr.enabled = on;
        syncTrRows();
        toast(`${tr.name}: ${on ? "вкл" : "выкл"}`);
        return true;
      },
    });
    trRefs.push({ tr, row: rowEl, sw: qs(rowEl, ".sw-in"), desc: qs(rowEl, ".set-desc") });
    return rowEl;
  });

  const heroCard = SurfaceCard(
    div(
      "card-head",
      row(sp("set-title", "OpenFlux"), statusPill),
      row(sbtn("Логи", () => navigate("#system/logs/openflux")), swLbl(masterSw)),
    ),
    [
      div(
        "card-body",
        el("p", { c: "dim", t: CLEAN_COPY.openfluxSub }),
        ActionBar(
          (running ? pbtn : sbtn)("Ссылка для телефона", (b) => (!enabled && toast("Включите OpenFlux для подключения", "warn"), runOfJob("openflux.share", "Подготовка ссылки", b)), "copy", { disabled: !trs.length && !running }),
          sbtn("Проверить каналы", (b) => runOfJob("openflux.check", "Проверка каналов", b), "activity", { disabled: !running }),
          sbtn(CLEAN_COPY.restart, (b) => runRestart(b, "openflux.config", { op: "restart" }, "OpenFlux", { signal, refresh, delay: 1200 }), "refresh", { disabled: !enabled }),
        ),
      ),
      jobSlot,
      trs.length ? div("set-list", ...trRows) : div("card-body", sp("dim", "Каналы не настроены")),
    ],
    { fl: 1, f: sp("muted", `OpenFlux${o.binary_version ? ` v${o.binary_version}` : ""}${o.last_check?.ts ? ` · ${fd(o.last_check.ts)}` : ""}`) },
  );

  const egressChoice = ChoiceGroup("of_egress", "Маршрутизация клиентов", EGRESS_ITEMS, o.egress_mode || "vpn", async (egress_mode) => (await post("openflux.config", { egress_mode }, { signal }), toast(egress_mode === "vpn" ? "Клиенты: через VPN" : "Клиенты: напрямую")));

  set(container, heroCard, SurfaceCard("Маршрутизация клиентов", [stks(sp("dim", "Трафик клиентов"), egressChoice.el)]));
}
