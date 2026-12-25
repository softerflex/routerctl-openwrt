import { debounceRaf, div, el, lc, qs, row, set, sp, tx } from "../core/dom.js";
import { CLEAN_COPY, fd, fi, fmbps, fms, fmtOpt, isSafeHttpsUrl, parseTag, plur } from "../core/format.js";
import { post } from "../core/api.js";
import { store } from "../core/store.js";
import { confirmDlg, openFormDialog } from "../ui/dialog.js";
import { bic } from "../ui/icons.js";
import { ActionBanner, ActionBar, DataTable, Disclosure, MetaTag, MetricBand, SegmentedTabs, SettingRow, StatusPill, SurfaceCard, dot, ibtn, mkSearch, pbtn, runAction, runJobInSlot, runRestart, sbtn } from "../ui/primitives.js";
import { toast, undoToast } from "../ui/toast.js";

export function openAddSubModal(onAdded) {
  openFormDialog(
    "Добавить подписку",
    [
      ["title", "Название", { placeholder: "Основная", required: 1 }],
      ["url", "Ссылка (HTTPS)", { type: "url", placeholder: "https://…", required: 1 }],
      ["hwid", "HWID (опционально)", { placeholder: "Авто" }],
    ],
    async ({ title, url, hwid }) => {
      const t = title.trim();
      const u = url.trim();
      if (!t || !isSafeHttpsUrl(u)) throw new Error("Укажите название и HTTPS-ссылку");
      await post("vpn.subs.add", { title: t, url: u, hwid: hwid.trim() });
      onAdded?.();
      return `Подписка «${t}» добавлена`;
    },
    "Добавить",
  );
}

const AI_PROBES = "openai:OpenAI:openai|claude:Claude:claude|gemini:Gemini:google|cursor:Cursor:cursor|openrouter:OpenRouter:openrouter|grok:Grok:x".split("|").map((x) => x.split(":"));
const pingCls = (ms) => (ms == null || ms <= 0 ? "st-off" : ms < 180 ? "st-ok" : ms < 400 ? "st-warn" : "st-err");

export function renderVpn(container, data, route, { signal, navigate, refresh }) {
  const ov = data || {};
  const allSrvs = (ov.groups || []).flatMap((g) => (g.servers || []).map((s) => ({ ...s, subId: g.id, subTitle: g.title || g.id })));
  const subs = ov.subscriptions || [];
  const activeTag = ov.active_server || "";
  const nodeHealth = ov.node_health || {};
  const activeHealth = ov.vpn_health || (activeTag ? nodeHealth[activeTag] : null) || null;

  if (route.filter) {
    const f = subs.find((s) => s.id === route.filter || s.title === route.filter);
    if (f) store.ui.vpnFilter = f.id;
  }
  if (store.ui.vpnFilter !== "all" && !subs.some((s) => s.id === store.ui.vpnFilter)) store.ui.vpnFilter = "all";

  const pAct = parseTag(activeTag);
  const paused = !!ov.vpn_failover_paused;
  const deg = !!ov.vpn_degraded;
  const heroKind = paused || deg ? "warn" : ov.running ? "ok" : "off";
  const heroStatus = paused ? "Пауза" : !ov.running ? "Выкл" : deg ? "Нестабильно" : "Активен";
  const actObj = allSrvs.find((s) => s.tag === activeTag);
  const pinned = (store.getData("dashboard")?.devices || []).filter((d) => d.vpn !== "off" && d.vpn_target && d.vpn_target !== "VPN" && d.vpn_target !== activeTag);
  const jobSlot = div("stks");

  const runVpnJob = (type, params, label, ctrlBtn) =>
    runJobInSlot(jobSlot, type, params, label, ctrlBtn, {
      signal,
      onDone: (job) => {
        store.invalidate(["vpn", "dashboard", "vpnHealth"]);
        refresh();
        const m = {
          "vpn.smart": job.result?.selected ? `Выбран: ${fmtOpt(job.result.selected)}` : "Подбор завершён",
          "vpn.ping": "Пинг обновлён",
          "vpn.deep": "Проверка завершена",
          "subs.update": "Подписки обновлены",
        }[type];
        if (m) toast(m);
      },
    });

  const smartBtn = (paused || deg ? pbtn : sbtn)("Подобрать лучший", (b) => runVpnJob("vpn.smart", { force: true }, "Подбор сервера", b), "zap", { disabled: !allSrvs.length });
  const pingBtn = sbtn("Пинг", (b) => runVpnJob("vpn.ping", { timeout_ms: 4000 }, "Пинг", b), "activity", { disabled: !allSrvs.length });
  const restartBtn = sbtn(CLEAN_COPY.restart, (b) => runRestart(b, "vpn.restart", {}, "VPN", { signal, refresh, delay: 1800 }), "refresh", { disabled: !allSrvs.length && !ov.running });

  const failDesc = (en) => (en ? "Автопереключение на рабочий узел" : "Пауза VPN при падении");
  const failRow = SettingRow("Автоподбор при сбое", {
    d: failDesc(ov.vpn_auto_failover !== false),
    ck: ov.vpn_auto_failover !== false,
    fn: async (en) => {
      await post("vpn.config", { vpn_auto_failover: en }, { signal });
      const dEl = qs(failRow, ".set-desc");
      if (dEl) tx(dEl, failDesc(en));
      toast(en ? "Автоподбор включён" : "Автоподбор выключен");
      if (paused && en) refresh();
      return true;
    },
  });

  const heroBanner = paused
    ? ActionBanner("warn", `${CLEAN_COPY.vpnPaused}${ov.vpn_paused_server ? ` · ${fmtOpt(ov.vpn_paused_server)}` : ""}`, sbtn("Проверить сервер", (b) => runVpnJob("vpn.check_paused", { tag: ov.vpn_paused_server || "" }, "Проверка", b)))
    : deg
      ? ActionBanner("warn", `Ошибки за 60 с: DNS ${fi(ov.dns_err_60s || 0)} · сбои ${fi(ov.dial_err_60s || 0)}`, sbtn("Логи VPN", () => navigate("#system/logs/vpn")))
      : null;

  const heroCard = SurfaceCard(
    div(
      "card-head",
      row(pAct.cc ? MetaTag(pAct.cc) : null, sp("set-title tr", pAct.name || "Сервер не выбран"), actObj?.type ? MetaTag(actObj.type) : null, ov.active_delay > 0 ? sp(`t-num ${pingCls(ov.active_delay)}`, fms(ov.active_delay)) : null),
      StatusPill(heroKind, heroStatus),
    ),
    [
      heroBanner ? div("card-body", heroBanner) : null,
      pinned.length ? div("card-body", sp("muted", `Свой сервер: ${pinned.map((d) => `${d.name} (${fmtOpt(d.vpn_target)})`).join(", ")}`)) : null,
      div("set-list", failRow),
      div("card-body", ActionBar(smartBtn, pingBtn, restartBtn, sbtn("Логи", () => navigate("#system/logs/vpn")))),
      jobSlot,
    ],
    { fl: 1 },
  );

  const subStat = new Map();
  for (const s of allSrvs) {
    const st = subStat.get(s.subId) || [0, 0];
    st[1]++;
    if (s.delay > 0) st[0]++;
    subStat.set(s.subId, st);
  }
  const subInfo = (s) => {
    const [al = 0, t] = subStat.get(s.id) || [];
    const tot = t ?? s.count ?? 0;
    return [al, tot, tot > 0 && al === 0 ? "warn" : al > 0 ? "ok" : "off"];
  };

  const aliveRows = [];
  const deadRows = [];
  const rowRefs = [];

  async function selectServer(srv, rowEl) {
    if (srv.tag === activeTag && !paused) return;
    if (!(srv.delay > 0) && !(await confirmDlg(`Выбрать ${fmtOpt(srv.tag)}?`, "Сервер не ответил на пинг.", { okText: "Выбрать", danger: false }))) return;
    const prev = activeTag;
    await runAction(rowEl, async () => {
      await post("vpn.select", { group: "VPN", target: srv.tag }, { signal });
      refresh();
      if (prev && prev !== srv.tag) {
        undoToast(`Сервер: ${fmtOpt(srv.tag)}`, async () => (await post("vpn.select", { group: "VPN", target: prev }), refresh(), toast(`Возвращён: ${fmtOpt(prev)}`)));
      } else toast(`Сервер: ${fmtOpt(srv.tag)}`);
    });
  }

  for (const srv of allSrvs) {
    const p = parseTag(srv.tag);
    const isAct = srv.tag === activeTag;
    const isAl = srv.delay > 0;
    const h = nodeHealth[srv.tag];
    const rBtn = el(
      "button",
      { type: "button", c: isAct ? "t-row t-row-btn srv-row is-active" : "t-row t-row-btn srv-row", "aria-current": isAct ? "true" : null, onclick: () => selectServer(srv, rBtn) },
      div("srv-main", dot(isAct ? "acc" : isAl ? "ok" : "off", true), p.cc ? MetaTag(p.cc) : null, sp("tr", p.name)),
      div("srv-meta", srv.type ? MetaTag(srv.type) : null, h ? StatusPill(h.healthy ? "ok" : h.core_pass >= 2 ? "warn" : "err", `${fi(h.passed)}/${fi(h.total)}`) : null, sp(`t-num ${pingCls(srv.delay)}`, isAl ? fms(srv.delay) : "—")),
    );
    rowRefs.push({ el: rBtn, srv, isAl, key: lc(`${p.cc} ${p.name} ${srv.type} ${srv.subTitle}`) });
    (isAl || isAct ? aliveRows : deadRows).push(rBtn);
  }

  const emptyFlt = el("p", { c: "dim", t: "Серверы не найдены", hidden: true });
  const deadDisc = deadRows.length ? Disclosure("Недоступны / не проверены", DataTable(deadRows), fi(deadRows.length)) : null;

  function applyFilter() {
    const q = lc(store.ui.vpnQuery).trim();
    const sf = store.ui.vpnFilter;
    let va = 0;
    let vd = 0;
    for (const r of rowRefs) {
      const v = (sf === "all" || r.srv.subId === sf) && (!q || r.key.includes(q));
      r.el.hidden = !v;
      if (v) (r.isAl || r.srv.tag === activeTag ? va++ : vd++);
    }
    emptyFlt.hidden = va + vd > 0;
    if (deadDisc) deadDisc.hidden = vd === 0;
  }

  const subFilterBar = SegmentedTabs(
    "vpn-sub-flt",
    "Фильтр подписок",
    [
      ["all", "Все", fi(allSrvs.length)],
      ...subs.map((s) => {
        const [al, tot, sk] = subInfo(s);
        return [s.id, s.title || s.id, `${fi(al)}/${fi(tot)}`, sk];
      }),
    ],
    store.ui.vpnFilter,
    (id) => ((store.ui.vpnFilter = id), applyFilter()),
    2,
  );

  const searchBox = mkSearch(store.ui.vpnQuery, "vpn_search", "Найти сервер…", debounceRaf((v) => ((store.ui.vpnQuery = v), applyFilter())));
  applyFilter();

  const shownH = activeHealth || Object.values(nodeHealth).filter((v) => v && typeof v === "object").sort((a, b) => (b.ts || 0) - (a.ts || 0))[0] || null;
  const isStale = !!(shownH && activeTag && shownH.server_tag && shownH.server_tag !== activeTag);
  const pr = shownH?.probes || {};
  const diagBody = [];

  if (isStale) {
    diagBody.push(
      div("card-body", ActionBanner("warn", `От другого сервера (${fmtOpt(shownH.server_tag)}) · Текущий: ${fmtOpt(activeTag)}`, pbtn("Проверить текущий", (b) => runVpnJob("vpn.deep", { scope: "active" }, "Проверка", b)))),
    );
  }

  if (shownH) {
    const { exit = {}, youtube: yt = {}, discord: dc = {}, telegram: tg = {} } = pr;
    diagBody.push(
      MetricBand(
        [
          ["Выходной IP / Локация", exit.ip ? `${exit.ip} (${exit.loc || "—"})` : "—", { nt: true }],
          ["YouTube (1 МБ)", yt.ok ? `${fmbps(yt.speed_mbps || 0)} · ${fms(yt.ms)}` : yt.status || "Сбой", { icon: bic("youtube", "bic-sm") }],
          ["Discord", dc.ok ? `Подключён · ${fms(dc.wss_ms || dc.api_ms)}` : dc.status || "Сбой", { icon: bic("discord", "bic-sm") }],
          ["Telegram", tg.ok ? `DC2 ${fms(tg.dc2_ms)} / DC4 ${fms(tg.dc4_ms)}` : tg.status || "Сбой", { icon: bic("telegram", "bic-sm") }],
        ],
        2,
      ),
      div(
        "card-body",
        sp("muted", "AI и сервисы"),
        div(
          "probe-grid",
          ...AI_PROBES.map(([k, name, slug]) => {
            const p = pr[k];
            return div("probe-item", row(bic(slug, "bic-sm"), sp("tr", name)), StatusPill(!p ? "off" : p.ok ? "ok" : "err", !p ? "—" : p.ok ? fms(p.ms) : p.status || "Сбой"));
          }),
        ),
      ),
    );
  } else diagBody.push(div("card-body", sp("dim", "Нажмите «Быстрая проверка» для теста сервисов.")));

  const diagCard = SurfaceCard("Диагностика VPN", diagBody, {
    fl: 1,
    r: row(
      shownH ? StatusPill(isStale ? "warn" : shownH.healthy ? "ok" : "err", `${fi(shownH.passed)}/${fi(shownH.total)}`) : null,
      sbtn(CLEAN_COPY.quickCheck, (b) => runVpnJob("vpn.deep", { scope: "active" }, "Проверка", b), "activity", { disabled: !ov.running }),
    ),
    f: shownH?.ts ? sp("muted", `${fd(shownH.ts)} · ${fmtOpt(shownH.server_tag || activeTag)}`) : null,
  });

  const subRows = subs.map((s) => {
    const [al, tot, sk] = subInfo(s);
    const emp = tot > 0 && al === 0;
    return div(
      "t-row srv-row",
      div("srv-main", dot(sk, true), div("set-txt", sp("set-title", s.title || s.id), sp("muted", `${s.last_status || "—"} · ${s.last_update ? fd(s.last_update) : "—"}`))),
      div(
        "srv-meta",
        StatusPill(sk, emp ? `0/${fi(tot)} · нет живых` : `${fi(al)}/${fi(tot)}`),
        ibtn("refresh", `Обновить ${s.title}`, (b) => runVpnJob("subs.update", { id: s.id }, `Обновление «${s.title}»`, b), "bi", "ic-xs"),
        ibtn("trash", `Удалить ${s.title}`, async (b) => {
          if (!(await confirmDlg(`Удалить «${s.title}»?`, `Удалится ${fi(tot)} ${plur(tot, "сервер", "сервера", "серверов")}.`, { okText: "Удалить" }))) return;
          await runAction(b, async () => (await post("vpn.subs.delete", { id: s.id }, { signal }), refresh(), `Удалена: ${s.title}`));
        }, "bi", "ic-xs"),
      ),
    );
  });

  const impTa = el("textarea", { rows: 3, name: "vpn_import_links", placeholder: "vless://… или hysteria2://…", "aria-label": "Ссылки VPN" });
  const subsCard = SurfaceCard(
    "Подписки и импорт",
    [
      DataTable(subRows, null, "Подписки не добавлены"),
      Disclosure(
        "Импорт ссылок",
        [
          impTa,
          row(
            sbtn("Импортировать", (b) =>
              runAction(b, async () => {
                const text = impTa.value.trim();
                if (!text) throw new Error("Вставьте ссылку");
                const r = await post("vpn.servers.import", { text }, { signal });
                impTa.value = "";
                refresh();
                return `Добавлено: ${fi(r?.added?.length || 0)}`;
              }, "Импорт…"),
            ),
          ),
        ],
        "VLESS / HY2",
        !allSrvs.length && !subs.length,
      ),
    ],
    {
      r: row(
        sbtn("Обновить все", (b) => runVpnJob("subs.update", {}, "Обновление", b), "refresh", { disabled: !subs.length }),
        sbtn("Подписка", () => openAddSubModal(refresh), "plus"),
      ),
    },
  );

  const srvCard = allSrvs.length
    ? SurfaceCard(`Серверы (${fi(allSrvs.length)})`, [subFilterBar, searchBox.box, DataTable(aliveRows, [sp("", "Сервер"), sp("", "Пинг")], "Нет доступных серверов"), emptyFlt, deadDisc])
    : SurfaceCard("Серверы (0)", div("emp", sp("dim", CLEAN_COPY.addSub), pbtn("Подписка", () => openAddSubModal(refresh), "plus")));

  set(container, heroCard, srvCard, diagCard, subsCard);
  if (route.param === "subs") requestAnimationFrame(() => subsCard.scrollIntoView({ behavior: "smooth" }));
}
