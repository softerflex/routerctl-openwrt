import { debounceRaf, div, el, lc, rb, row, set, sp, stks } from "../core/dom.js";
import { fi, mShort, normDom, parseLines } from "../core/format.js";
import { loadPresets, post, postRaw } from "../core/api.js";
import { store } from "../core/store.js";
import { confirmDiscard, confirmDlg } from "../ui/dialog.js";
import { createDomainEditor } from "../ui/domain-editor.js";
import { bic, mkEntityIcon } from "../ui/icons.js";
import { ActionBanner, ActionBar, Disclosure, EntityPill, MetaTag, PageHeader, SegmentedTabs, SettingRow, StatusPill, SurfaceCard, createTabPanel, errBox, mkBatch, mkChip, mkSearch, pbtn, runAction, sbtn, spinBox } from "../ui/primitives.js";
import { toast, undoToast } from "../ui/toast.js";

export function renderRoutes(container, route, data, { signal, navigate, refresh, openTroubleshooter, setActiveEditor }) {
  const r = data || {};
  const mode = r.mode || "blacklist";
  const activeModeList = mode === "blacklist" ? "d" : mode === "whitelist" ? "p" : "";
  let curList = route.sub === "d" || route.sub === "p" ? route.sub : store.ui.routeList || activeModeList || "p";
  store.ui.routeList = curList;

  const groupsByList = { p: r.groups?.proxy || [], d: r.groups?.direct || [] };
  const callerOv = (r.device_overrides || []).find((d) => d.cmac === r.caller_cmac);
  const callerIgnores = !!(callerOv && (callerOv.vpn === "off" || callerOv.vpn_mode === "all"));
  const dash = store.getData("dashboard");
  const zYtOn = !!(dash?.zapret?.running && dash?.zapret?.zapret_youtube);
  const zDcOn = !!(dash?.zapret?.running && dash?.zapret?.zapret_discord);

  const listLbl = (l) => (l === "d" ? "Напрямую" : "В VPN");
  const ctxBanner = callerIgnores
    ? ActionBanner("warn", `${callerOv.name}: «${callerOv.vpn === "off" ? "Без VPN" : "Весь через VPN"}» — списки выкл`, sbtn("Устройства", () => navigate("#dashboard")))
    : ActionBanner("acc", `Режим: ${mShort(mode)}${activeModeList ? ` · активен список «${listLbl(activeModeList)}»` : " · списки выкл"}`);

  const verdictSlot = div("");
  const bulkSlot = div("");
  let bulkOpen = false;
  let activeGrpId = null;

  async function inspectDomain(raw, ctrlBtn) {
    const dom = normDom(raw);
    if (!dom) return toast("Введите домен", "warn");
    const res = await runAction(ctrlBtn, () => post("routing.inspect", { domain: dom }, { signal }), "Проверка…");
    if (!res || signal.aborted) return;

    const eff = res.caller_device || res;
    const isVpn = eff.route === "vpn";
    const isZap = !!eff.via_zapret;
    const acts = [];
    const addQ = (lbl, target) =>
      sbtn(lbl, (b) => runAction(b, async () => (await post("traffic.route_quick", { host: res.domain, target }, { signal }), refresh(), `${res.domain} → «${target === "proxy" ? "В VPN" : "Напрямую"}»`)));
    if (!callerIgnores) {
      if (!res.in_proxy) acts.push(addQ("В «В VPN»", "proxy"));
      if (!res.in_direct) acts.push(addQ("В «Напрямую»", "direct"));
    }
    if (isZap || res.is_yt || res.is_dc) acts.push(sbtn("Открыть Zapret2", () => navigate("#bypass/zapret")));
    acts.push(pbtn("Проверить доступность", () => openTroubleshooter(res.domain), "activity"));

    set(
      verdictSlot,
      div(
        "verdict",
        rb(row(sp("set-title mn", res.domain), StatusPill(isZap ? "acc" : isVpn ? "ok" : "off", isZap ? "Zapret2" : isVpn ? "VPN" : "Напрямую")), res.group_hint ? MetaTag(res.group_hint) : null),
        sp("dim", eff.reason || res.reason || ""),
        ActionBar(...acts),
      ),
    );
  }

  function drawBulk() {
    if (!bulkOpen) return set(bulkSlot);
    const listName = listLbl(curList);
    const batch = mkBatch("routes_bulk", "example.com\napi.example.com", `Домены в «${listName}»`, async (txt, subBtn) => {
      const doms = [...new Set(parseLines(txt).map(normDom).filter(Boolean))];
      if (!doms.length) return (toast("Нет корректных доменов", "warn"), false);
      const ok = await runAction(subBtn, async () => {
        const res = await post("routing.ips", { kind: curList, op: "add", items: doms }, { signal });
        refresh();
        return res?.added?.length ? `Добавлено: ${fi(res.added.length)}` : "Уже в списке";
      }, "…");
      if (ok) ((bulkOpen = false), drawBulk());
      return !!ok;
    });
    set(bulkSlot, div("ged", rb(sp("set-title", `Вставить в «${listName}»`), sbtn("Закрыть", () => ((bulkOpen = false), drawBulk()))), batch.form));
  }

  const search = mkSearch(store.ui.routeQuery, "route_search", "Сервис или домен…", debounceRaf((v) => ((store.ui.routeQuery = v), filterPills())));
  const checkBtn = sbtn("Проверить", (b) => inspectDomain(search.inp.value, b));
  const omniForm = el(
    "form",
    { c: "stk", onsubmit: (e) => (e.preventDefault(), inspectDomain(search.inp.value, checkBtn)) },
    div("row", search.box, ActionBar(checkBtn, sbtn("Доступность", () => openTroubleshooter(search.inp.value.trim()), "activity"), sbtn("Вставить список", () => ((bulkOpen = !bulkOpen), drawBulk()), "plus"))),
  );

  const inactiveBannerSlot = div("");
  const crossHintSlot = div("");
  const pillsGrid = div("epill-grid");
  const edSlot = div("");
  const pillNodes = [];
  const listPanel = createTabPanel("routes-panel", `routes-tab-${curList}`, inactiveBannerSlot, crossHintSlot, pillsGrid, edSlot);
  const listTabs = SegmentedTabs(
    "routes-tab",
    "Списки маршрутизации",
    ["p", "d"].map((k) => [k, activeModeList === k ? `${listLbl(k)} · Активен` : listLbl(k), fi(groupsByList[k].length), activeModeList === k ? "ok" : ""]),
    curList,
    (id) => switchList(id),
    2,
    "routes-panel",
  );

  async function saveGroupPayload(p, force = false) {
    const res = await postRaw("routing.groups.save", { id: p.id || "", list: curList === "d" ? "direct" : "proxy", name: p.name, enabled: p.enabled, icon: p.icon, domains: p.domains, force }, { signal });
    if (!res.ok && res.status === 409) {
      return (await confirmDlg("Конфликт доменов", `${res.error?.message || "Есть в другом списке"}. Перенести?`, { okText: "Перенести", danger: false })) ? saveGroupPayload(p, true) : false;
    }
    if (!res.ok) throw new Error(res.error?.message || "Ошибка сохранения");
    setActiveEditor(null);
    refresh();
    toast(`Сохранено: ${p.name}`);
    return true;
  }

  const syncPillActive = () => pillNodes.forEach((rec) => {
    const a = rec.grp.id === activeGrpId;
    rec.el.classList.toggle("is-active", a);
    rec.el.setAttribute("aria-pressed", String(a));
  });

  function openEditor(grp) {
    activeGrpId = grp?.id || "__new__";
    const toLbl = listLbl(curList === "d" ? "p" : "d");
    const ed = createDomainEditor("routes-editor", grp, {
      mv: `В «${toLbl}»`,
      close: () => ((activeGrpId = null), setActiveEditor(null), set(edSlot), syncPillActive()),
      save: async (p, b) => !!(await runAction(b, () => saveGroupPayload(p, false), "…")),
      onMv: (g, b) => runAction(b, async () => (await post("routing.groups.move", { id: g.id, to: curList === "d" ? "proxy" : "direct" }, { signal }), setActiveEditor(null), refresh(), `«${g.name}» → «${toLbl}»`)),
      del: (g, b) =>
        runAction(b, async () => {
          await post("routing.groups.delete", { id: g.id }, { signal });
          setActiveEditor(null);
          refresh();
          undoToast(`Удалено: ${g.name}`, async () => (await post("routing.groups.save", { id: g.id, list: g.list, name: g.name, enabled: g.enabled, icon: g.icon, domains: g.domains, force: true }), refresh(), toast(`Восстановлено: ${g.name}`)));
        }),
    });
    setActiveEditor(ed);
    set(edSlot, ed.el);
    syncPillActive();
    ed.focus();
  }

  async function tryOpenEditor(grp) {
    if (store.isDirty("routes-editor") && !(await confirmDiscard())) return;
    openEditor(grp);
  }

  function filterPills() {
    const q = lc(store.ui.routeQuery).trim();
    let vis = 0;
    for (const rec of pillNodes) {
      const hit = !q || rec.hay.includes(q);
      rec.el.hidden = !hit;
      if (hit) vis++;
    }
    const other = curList === "d" ? "p" : "d";
    const oh = q ? (groupsByList[other] || []).filter((g) => lc(`${g.name} ${(g.domains || []).join(" ")}`).includes(q)).length : 0;
    if (q && oh > 0) {
      const l = listLbl(other);
      set(crossHintSlot, ActionBanner("acc", `В «${l}» найдено: ${fi(oh)}`, sbtn(`Открыть «${l}»`, () => switchList(other))));
    } else set(crossHintSlot, q && !vis ? sp("dim", "Ничего не найдено") : null);
  }

  function drawList() {
    const listGroups = groupsByList[curList] || [];
    listTabs._setSel?.(curList);
    listPanel.setAttribute("aria-labelledby", `routes-tab-${curList}`);

    set(
      inactiveBannerSlot,
      (activeModeList && activeModeList !== curList) || !activeModeList
        ? ActionBanner("warn", activeModeList ? `Список не активен в режиме «${mShort(mode)}»` : `В режиме «${mShort(mode)}» списки отключены`, activeModeList ? sbtn(`В «${listLbl(activeModeList)}»`, () => switchList(activeModeList)) : null)
        : null,
    );

    pillNodes.length = 0;
    const nodes = listGroups.map((g) => {
      const pEl = EntityPill(g.name, () => tryOpenEditor(g), {
        ic: mkEntityIcon(g.icon, g.name),
        n: fi(g.domains?.length || 0),
        b: (g.id === "youtube" && zYtOn) || (g.id === "discord" && zDcOn) ? MetaTag("Zapret2") : null,
        a: activeGrpId === g.id,
        off: g.enabled === false,
      });
      pillNodes.push({ el: pEl, grp: g, hay: lc(`${g.name} ${(g.domains || []).join(" ")}`) });
      return pEl;
    });
    set(pillsGrid, nodes.length ? nodes : sp("dim", "Список пуст."));
    filterPills();
    drawBulk();
  }

  async function switchList(nx) {
    if (nx === curList) return;
    if (store.isDirty("routes-editor") && !(await confirmDiscard("Переключить без сохранения?"))) {
      listTabs._setSel?.(curList);
      return;
    }
    curList = nx;
    store.ui.routeList = nx;
    activeGrpId = null;
    setActiveEditor(null);
    set(edSlot);
    if (typeof history !== "undefined") history.replaceState(null, "", nx === "d" ? "#routes/d" : "#routes");
    drawList();
  }

  drawList();

  const presetBody = div("stks");
  const presetGrid = div("epill-grid");
  let presetCat = "all";
  let presetQ = "";
  let loadedPresets = null;

  function drawPresetGrid() {
    if (!loadedPresets) return;
    const q = lc(presetQ).trim();
    const items = (loadedPresets.presets || []).filter((p) => (presetCat === "all" || p.cat === presetCat) && (!q || lc(`${p.name} ${(p.domains || []).join(" ")}`).includes(q)));
    set(
      presetGrid,
      items.length
        ? items.map((p) =>
            EntityPill(p.name, (e) => runAction(e.currentTarget, () => saveGroupPayload({ id: p.id, name: p.name, enabled: true, icon: { kind: "brand", value: p.icon }, domains: p.domains }, false), "…"), {
              ic: bic(p.icon),
              n: fi(p.domains?.length || 0),
            }),
          )
        : sp("dim", "Ничего не найдено"),
    );
  }

  function mountPresets() {
    set(
      presetBody,
      SegmentedTabs("preset-cat", "Категории наборов", loadedPresets.categories || [["all", "Все"]], presetCat, (id) => ((presetCat = id), drawPresetGrid()), 2),
      mkSearch(presetQ, "preset_search", "Поиск набора…", debounceRaf((v) => ((presetQ = v), drawPresetGrid())), false).box,
      presetGrid,
    );
    drawPresetGrid();
  }

  const presetsDisc = Disclosure("Быстрые наборы сервисов", presetBody, "27 наборов", false, async (open) => {
    if (!open || loadedPresets) return;
    set(presetBody, spinBox("Загрузка…"));
    try {
      loadedPresets = await loadPresets(signal);
      mountPresets();
    } catch (err) {
      if (!err?.isAbort) set(presetBody, errBox(err?.message));
    }
  });

  const ips = r.ips || [];
  const ipBatch = mkBatch("direct_ips", "203.0.113.10/32, 10.0.0.0/8", "IP напрямую", async (txt, b) =>
    !!(await runAction(b, async () => (await post("routing.ips", { kind: "i", op: "add", items: parseLines(txt) }, { signal }), refresh(), "IP добавлены"))),
  );

  const qVpn = r.quic === "proxy";
  const advDisc = Disclosure(
    "Расширенные параметры",
    [
      stks(
        sp("set-title", "IP напрямую"),
        ipBatch.form,
        ips.length
          ? div(
              "chip-list",
              ...ips.map((ip) =>
                mkChip(ip, (b) =>
                  runAction(b, async () => {
                    await post("routing.ips", { kind: "i", op: "del", items: [ip] }, { signal });
                    refresh();
                    undoToast(`Удалён IP: ${ip}`, async () => (await post("routing.ips", { kind: "i", op: "add", items: [ip] }), refresh()));
                  }),
                ),
              ),
            )
          : sp("dim", "Список пуст"),
      ),
      div(
        "set-list sep",
        SettingRow("UDP QUIC через VPN", {
          d: qVpn ? "HTTP/3 через VPN" : "Отклонён (TCP)",
          ck: qVpn,
          fn: async (on) => (await post("routing.config", { quic: on ? "proxy" : "reject" }, { signal }), toast(on ? "QUIC: VPN" : "QUIC: TCP"), true),
        }),
      ),
    ],
    `IP: ${fi(ips.length)} · QUIC: ${qVpn ? "VPN" : "TCP"}`,
    route.sub === "i",
  );

  set(
    container,
    PageHeader("Маршруты", "Сервисы и домены"),
    ctxBanner,
    SurfaceCard(null, [omniForm, verdictSlot, bulkSlot]),
    SurfaceCard(null, [rb(listTabs, sbtn("Новый сервис", () => tryOpenEditor(null), "plus")), listPanel]),
    presetsDisc,
    advDisc,
  );
}
