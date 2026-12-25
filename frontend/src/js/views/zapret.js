import { div, el, opt, qs, row, set, sp, tx } from "../core/dom.js";
import { CLEAN_COPY, fd, fi, fmbps, fms } from "../core/format.js";
import { loadPresets, post } from "../core/api.js";
import { store } from "../core/store.js";
import { confirmDiscard, confirmDlg } from "../ui/dialog.js";
import { createDomainEditor } from "../ui/domain-editor.js";
import { bic } from "../ui/icons.js";
import { ActionBanner, ActionBar, DataTable, Disclosure, EntityPill, MetaTag, SettingRow, StatusPill, SurfaceCard, btn, dot, guardEngine, mkSwitch, pbtn, runAction, runJobInSlot, runRestart, sbtn, swLbl } from "../ui/primitives.js";
import { toast } from "../ui/toast.js";

export function renderZapret(container, data, { signal, navigate, refresh, setActiveEditor }) {
  const z = data || {};
  if (guardEngine(container, "zapret", "Zapret2", z)) return;
  const stratMap = store.getData("presets")?.strategies || {};
  const metaMap = new Map((z.profile_meta || []).map((m) => [m.id, m]));
  const stratLbl = (id) => stratMap[id] || metaMap.get(id)?.label || id;
  const running = !!z.running;
  const offDevs = (store.getData("dashboard")?.devices || []).filter((d) => d.zapret === "off").map((d) => d.name || d.ip);

  const masterSw = mkSwitch(!!z.enabled, "Включить Zapret2", async (on) => (await post("zapret.config", { op: on ? "start" : "stop" }, { signal }), toast(on ? "Zapret2 запускается…" : "Zapret2 остановлен"), refresh(), true));

  const mkSvcRow = (slug, title, key, onDesc) => {
    const ck = !!z[key];
    const dTxt = (on) => (on ? onDesc : "Идёт по правилам VPN");
    const r = SettingRow(title, {
      ic: bic(slug, "bic-sm"),
      d: dTxt(ck),
      ck,
      off: !ck,
      mu: !running,
      fn: async (on) => {
        await post("zapret.config", { op: "set_services", [key]: on }, { signal });
        r.classList.toggle("is-off", !on);
        const dEl = qs(r, ".set-desc");
        if (dEl) tx(dEl, dTxt(on));
        toast(`${title} в Zapret2 ${on ? "вкл" : "выкл"}`);
        return true;
      },
    });
    return r;
  };

  const jobSlot = div("");
  const runZJob = (type, label, ctrlBtn) =>
    runJobInSlot(jobSlot, type, {}, label, ctrlBtn, {
      signal,
      onDone: () => (store.invalidate(["zapret", "dashboard"]), refresh(), toast(type === "zapret.auto" ? "Стратегия подобрана" : "Проверка завершена")),
    });

  const deep = z.deep || null;
  const ch = deep?.checks || {};
  const chkRows = [];
  const addChk = (slug, name, ok, okTxt, failTxt) =>
    chkRows.push(div("t-row", row(dot(ok ? "ok" : "err", true), bic(slug, "bic-sm"), sp("", name)), sp(ok ? "t-num st-ok" : "t-num st-err", ok ? okTxt : failTxt)));

  if (deep && running) {
    if (z.zapret_youtube && ch.yt_stream) addChk("youtube", "YouTube (видео)", !!ch.yt_stream.ok, `${fmbps(deep.speed_mbps || 0)} · ${fms(ch.yt_stream.ms)}`, "Недоступен");
    if (z.zapret_discord) {
      for (const [k, l] of [["dc_api", "API"], ["dc_wss", "чат"], ["dc_udp", "голос UDP"]]) {
        if (ch[k]) addChk("discord", `Discord (${l})`, !!ch[k].ok, fms(ch[k].ms), "Сбой");
      }
    }
  }

  const allProfs = [...new Set([...(z.curated_profiles || []), ...(z.profiles || []), z.preset].filter(Boolean))];
  const stratSel = el("select", { id: "z-strat-sel", "aria-label": "Стратегия Zapret2", disabled: !allProfs.length }, ...allProfs.map((id) => opt(id, stratMap[id] || id)));
  stratSel.value = z.preset || allProfs[0] || "";
  const titleEl = sp("set-title", stratMap[z.preset] || "Zapret2");
  const descFor = (id) => {
    const d = (metaMap.get(id)?.desc || "").replace(/\.$/, "");
    return d ? `${id} · ${d}` : id;
  };
  if (!Object.keys(stratMap).length) {
    loadPresets(signal).then((p) => {
      if (signal.aborted || !p?.strategies) return;
      Object.assign(stratMap, p.strategies);
      if (p.strategies[z.preset]) tx(titleEl, p.strategies[z.preset]);
      for (const o of stratSel.options) if (p.strategies[o.value]) tx(o, p.strategies[o.value]);
    }).catch(() => {});
  }

  const applyBtn = pbtn("Применить", (b) => runAction(b, async () => (await post("zapret.config", { op: "apply_profile", profile: stratSel.value }, { signal }), refresh(), `Применено: ${stratLbl(stratSel.value)}`), "…"), "check", { disabled: true });
  const stratDesc = sp("muted", descFor(stratSel.value));
  stratSel.addEventListener("change", () => ((applyBtn.disabled = stratSel.value === z.preset), tx(stratDesc, descFor(stratSel.value))));

  const mainCard = SurfaceCard(
    div(
      "card-head",
      row(titleEl, z.preset ? MetaTag(z.preset) : null, StatusPill(!running ? "off" : z.fallback_vpn ? "warn" : "ok", !running ? "Выкл" : z.fallback_vpn ? "Резерв VPN" : "Работает")),
      row(sbtn("Логи", () => navigate("#system/logs/zapret")), swLbl(masterSw)),
    ),
    [
      offDevs.length ? div("card-body", ActionBanner("acc", `Выкл на: ${offDevs.join(", ")}`, sbtn("Устройства", () => navigate("#dashboard")))) : null,
      div("set-list", mkSvcRow("youtube", "YouTube", "zapret_youtube", "Через Zapret2"), mkSvcRow("discord", "Discord", "zapret_discord", "Чат и голос (UDP)")),
      div(
        "card-body",
        ActionBar(
          sbtn("Проверить", (b) => runZJob("zapret.test", "Проверка", b), "activity", { disabled: !running }),
          sbtn("Автоподбор", (b) => runZJob("zapret.auto", "Подбор", b), "zap", { disabled: !running }),
          sbtn(CLEAN_COPY.restart, (b) => runRestart(b, "zapret.config", { op: "restart" }, "Zapret2", { signal, refresh }), "refresh", { disabled: !z.enabled }),
        ),
      ),
      jobSlot,
      chkRows.length ? div("card-body", DataTable(chkRows, [sp("", "Проверка"), sp("", "Статус")])) : null,
      div("card-body sep", div("fld", el("label", { for: "z-strat-sel", t: "Стратегия обхода" }), div("strat-row", stratSel, applyBtn), stratDesc)),
    ],
    { fl: 1, f: deep?.ts ? sp("muted", `Проверка: ${fd(deep.ts)}`) : null },
  );

  const edSlot = div("");
  const pillsSlot = div("epill-grid");
  let activeCatId = null;

  function drawPills() {
    const grps = z.groups || [];
    set(
      pillsSlot,
      grps.length
        ? grps.map((g) => {
            const off = ((g.id === "youtube_google" || g.target === "google") && !z.zapret_youtube) || (g.id === "discord" && !z.zapret_discord);
            return EntityPill(g.name, () => openCatEditor(g), {
              ic: g.id === "youtube_google" ? bic("youtube", "bic-sm") : g.id === "discord" ? bic("discord", "bic-sm") : null,
              n: fi(g.count ?? g.domains?.length ?? 0),
              b: off ? MetaTag("Выкл") : null,
              a: activeCatId === g.id,
              off,
            });
          })
        : sp("dim", "Нет категорий"),
    );
  }

  async function openCatEditor(group) {
    if (store.isDirty("zapret-editor") && !(await confirmDiscard())) return;
    activeCatId = group?.id || "__new__";
    const ed = createDomainEditor("zapret-editor", group, {
      ic: false,
      en: false,
      tgt: true,
      close: () => ((activeCatId = null), setActiveEditor(null), set(edSlot), drawPills()),
      save: async (p, b) => !!(await runAction(b, async () => (await post("zapret.groups.save", { id: p.id, name: p.name, target: p.target, domains: p.domains }, { signal }), setActiveEditor(null), refresh(), `Сохранено: ${p.name}`), "…")),
      del: async (grp, b) => {
        if (!(await confirmDlg(`Удалить «${grp.name}»?`, "Удалить из Zapret2?", { okText: "Удалить" }))) return;
        await runAction(b, async () => (await post("zapret.groups.delete", { id: grp.id }, { signal }), setActiveEditor(null), refresh(), `Удалено: ${grp.name}`));
      },
    });
    setActiveEditor(ed);
    set(edSlot, ed.el);
    drawPills();
    ed.focus();
  }

  drawPills();
  const autoCnt = z.counts?.auto || 0;
  set(
    container,
    mainCard,
    SurfaceCard("Категории доменов", [pillsSlot, edSlot], { r: sbtn("Категория", () => openCatEditor(null), "plus") }),
    Disclosure(
      `Автодобавленные домены (${fi(autoCnt)})`,
      [
        sp("dim", autoCnt > 0 ? `В автосписке: ${fi(autoCnt)}` : "Автосписок пуст."),
        row(
          btn(
            "Очистить автосписок",
            "btn btn-sm btn-err",
            async (b) => {
              if (!(await confirmDlg("Очистить автосписок?", "Удалить автодобавленные домены?", { okText: "Очистить" }))) return;
              await runAction(b, async () => (await post("zapret.config", { op: "clear_auto" }, { signal }), refresh(), "Автосписок очищен"));
            },
            "trash",
            { disabled: !autoCnt, icCls: "ic-xs" },
          ),
        ),
      ],
      "При сбоях DPI",
    ),
  );
}
