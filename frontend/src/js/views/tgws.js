import { NA, div, el, lblFor, row, set, sp, stks } from "../core/dom.js";
import { CLEAN_COPY, fd, fi, fms, isSafeTgLink } from "../core/format.js";
import { post } from "../core/api.js";
import { store } from "../core/store.js";
import { copyText } from "../core/clipboard.js";
import { ActionBar, ChoiceGroup, Disclosure, MetaTag, MetricBand, SettingRow, StatusPill, SurfaceCard, guardEngine, mkSwitch, pbtn, runAction, runJobInSlot, runRestart, sbtn, swLbl } from "../ui/primitives.js";
import { toast } from "../ui/toast.js";

const TGWS_MODES = [
  ["transparent", "Прозрачный", "Перехват на роутере"],
  ["dual", "Двойной (+ MTProto)", "Прозрачный + ссылка"],
];
const TGWS_PROFILES = [
  ["auto", "Авто", "Прямой DC2/DC4 + резерв Cloudflare"],
  ["fast_http", "Быстрый HTTP", "Cloudflare HTTP 80 без TLS"],
  ["custom", "Свой релей", "Cloudflare, Worker или MTProto"],
];

export function renderTgws(container, data, { signal, navigate, refresh }) {
  const t = data || {};
  if (guardEngine(container, "tgws", "TGWS", t)) return;
  const enabled = !!t.enabled;
  const running = !!t.running;
  const statusKind = !enabled ? "off" : !running ? "err" : t.fallback_vpn ? "warn" : "ok";
  const statusText = !enabled ? "Выкл" : !running ? "Сбой" : t.fallback_vpn ? "Резерв VPN" : "Работает";

  const masterSw = mkSwitch(enabled, "Включить TGWS", async (on) => (await post("tgws.config", { enabled: on }, { signal }), toast(on ? "TGWS включается…" : "TGWS выключен"), setTimeout(() => !signal.aborted && refresh(), 1200), true));

  const jobSlot = div("");
  const runTgJob = (type, label, ctrlBtn) =>
    runJobInSlot(jobSlot, type, {}, label, ctrlBtn, {
      signal,
      onDone: () => (store.invalidate(["tgws", "dashboard"]), refresh(), toast(type === "tgws.auto" ? "Профиль TGWS выбран" : "Проверка DC завершена")),
    });

  const safeLink = isSafeTgLink(t.mtproto_link) ? t.mtproto_link.trim() : "";
  const linkRow = running && safeLink
    ? row(el("a", { c: "btn btn-sm", href: safeLink, t: "Открыть в Telegram" }), sbtn("Скопировать ссылку", () => copyText(safeLink, { okMsg: "Ссылка скопирована" }), "copy"))
    : null;

  const deep = t.deep || null;
  const dcs = Array.isArray(deep?.dcs) ? deep.dcs : [];
  const dcBand = dcs.length ? MetricBand(dcs.map((d) => [`Telegram DC${d.dc}`, d.ok ? `Доступен · ${fms(d.ms)}` : d.error || "Недоступен", { title: d.ip || "" }]), 4) : null;
  const dcSection = !dcBand ? null : running ? div("stks", dcBand) : div("card-body", Disclosure("Последняя проверка (выключен)", dcBand, deep?.ts ? fd(deep.ts) : `${fi(deep?.ok_count || 0)}/${fi(deep?.total || 4)}`));

  const heroCard = SurfaceCard(
    div(
      "card-head",
      row(sp("set-title", "TGWS"), t.binary_version ? MetaTag(t.binary_version) : null, StatusPill(statusKind, statusText)),
      row(sbtn("Логи", () => navigate("#system/logs/tgws")), swLbl(masterSw)),
    ),
    [
      div(
        "card-body",
        ActionBar(
          (running ? pbtn : sbtn)("Проверить DC", (b) => runTgJob("tgws.check", "Проверка DC", b), "activity", { disabled: !running }),
          sbtn("Автоподбор", (b) => runTgJob("tgws.auto", "Подбор профиля", b), "zap", { disabled: !running }),
          sbtn(CLEAN_COPY.restart, (b) => runRestart(b, "tgws.config", { op: "restart" }, "TGWS", { signal, refresh, delay: 1200 }), "refresh", { disabled: !enabled }),
        ),
        linkRow,
      ),
      jobSlot,
      dcSection,
    ],
    { fl: 1, f: sp("muted", running && deep?.ts ? `Проверено: ${fd(deep.ts)} · DC1/2/4/5 (${fi(deep.ok_count || 0)}/${fi(deep.total || 4)})` : "Прокси Telegram (DC1/2/4/5)") },
  );

  const custom = { ...(t.custom || {}) };
  let draftMode = t.mode || "transparent";
  let draftProf = t.profile || "auto";
  let noTls = !!custom.cf_disable_tls;

  const mkIn = (id, key, ph) => el("input", { id, type: "text", value: custom[key] || "", placeholder: ph, ...NA });
  const F = [
    ["cf_domain", mkIn("tg-cf-dom", "cf_domain", "relay.example.com")],
    ["cf_worker", mkIn("tg-cf-wrk", "cf_worker", "worker.workers.dev")],
    ["mtproto_proxy", mkIn("tg-mtp", "mtproto_proxy", "host:port:secret")],
    ["faketls_domain", mkIn("tg-ftls", "faketls_domain", "www.google.com")],
  ];
  const [, [, cfDom], [, cfWrk], [, mtpInp], [, ftlsInp]] = [null, ...F];

  const saveCustomBtn = pbtn(
    "Сохранить релей",
    (b) =>
      runAction(b, async () => {
        const pay = { ...Object.fromEntries(F.map(([k, i]) => [k, i.value.trim()])), cf_disable_tls: noTls };
        await post("tgws.config", { profile: "custom", ...pay }, { signal });
        Object.assign(custom, pay);
        syncDirty();
        return "Релей TGWS сохранён";
      }, "…"),
    "check",
    { disabled: true },
  );

  const syncDirty = () => {
    const d = draftProf === "custom" && (noTls !== !!custom.cf_disable_tls || F.some(([k, i]) => i.value.trim() !== (custom[k] || "")));
    saveCustomBtn.disabled = !d;
    store.setDirty("tgws-custom", d);
  };
  signal?.addEventListener("abort", () => store.setDirty("tgws-custom", false), { once: true });
  for (const [, inp] of F) inp.addEventListener("input", syncDirty);

  const customWrap = div(
    "stk sep",
    div(
      "form-grid",
      div("fld", lblFor("tg-cf-dom", "Домен Cloudflare"), cfDom),
      div("fld", lblFor("tg-cf-wrk", "Cloudflare Worker"), cfWrk),
      div("fld", lblFor("tg-mtp", "Внешний MTProto"), mtpInp),
      div("fld", lblFor("tg-ftls", "FakeTLS SNI"), ftlsInp),
    ),
    div("set-list", SettingRow("Без TLS для Cloudflare", { d: "HTTP 80 вместо TLS 443", ck: noTls, fn: (v) => ((noTls = v), syncDirty(), true) })),
    row(saveCustomBtn),
  );
  customWrap.hidden = draftProf !== "custom";

  const modeChoice = ChoiceGroup("tg_mode", "Режим работы TGWS", TGWS_MODES, draftMode, async (mode) => (await post("tgws.config", { mode }, { signal }), (draftMode = mode), toast(`Режим: ${mode === "dual" ? "Двойной" : "Прозрачный"}`)));

  const profChoice = ChoiceGroup("tg_prof", "Профиль обхода TGWS", TGWS_PROFILES, draftProf, async (profile, prev) => {
    customWrap.hidden = profile !== "custom";
    if (profile === "custom") return ((draftProf = profile), syncDirty());
    try {
      await post("tgws.config", { profile }, { signal });
      draftProf = profile;
      store.setDirty("tgws-custom", false);
      toast(`Профиль: ${profile === "auto" ? "Авто" : "Быстрый HTTP"}`);
    } catch (err) {
      customWrap.hidden = prev !== "custom";
      throw err;
    }
  });

  set(container, heroCard, SurfaceCard("Параметры работы", [stks(sp("muted", "Режим работы"), modeChoice.el), stks(sp("muted", "Профиль подключения"), profChoice.el), customWrap]));
}
