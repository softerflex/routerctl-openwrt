import { AH, NA, NT, busy, div, el, h2, on, qs, rb, row, set, sp, tx } from "../core/dom.js";
import { cancelJob, post, runAsyncJob } from "../core/api.js";
import { store } from "../core/store.js";
import { ic } from "./icons.js";
import { errToast, toast } from "./toast.js";

export async function runAction(ctrl, fn, opts = "") {
  const { okMsg = "", busyText = "" } = typeof opts === "string" ? { busyText: opts } : opts || {};
  const prevDis = ctrl?.disabled;
  const lbl = qs(ctrl, "[data-lbl]");
  const prevLbl = lbl ? lbl.textContent : "";
  const spin = qs(ctrl, ".ic");
  if (ctrl) {
    ctrl.disabled = true;
    busy(ctrl, true);
    if (busyText && lbl) tx(lbl, busyText);
    if (qs(spin, "use")?.getAttribute("href") === "#i-refresh") spin.classList.add("ic-spin");
  }
  try {
    const out = await fn();
    if (okMsg) {
      const t = typeof okMsg === "function" ? okMsg(out) : okMsg;
      if (t) toast(t);
    }
    return out === undefined ? true : out;
  } catch (err) {
    errToast(err);
    return null;
  } finally {
    if (ctrl) {
      ctrl.disabled = !!prevDis;
      busy(ctrl, false);
      if (busyText && lbl) tx(lbl, prevLbl);
      spin?.classList.remove("ic-spin");
    }
  }
}

export function btn(label, cls = "btn", onClick = null, ico = "", extra = {}) {
  const { icCls = "", ...rest } = extra;
  const b = el("button", { type: "button", c: cls, onclick: onClick ? (ev) => onClick(b, ev) : null, ...rest }, ico ? ic(ico, icCls) : null, label ? el("span", { "data-lbl": "1", t: label }) : null);
  return b;
}

export const sbtn = (l, fn, ico = "", ex = {}) => btn(l, "btn btn-sm", fn, ico, { icCls: "ic-xs", ...ex });
export const pbtn = (l, fn, ico = "", ex = {}) => btn(l, "btn btn-pri btn-sm", fn, ico, { icCls: "ic-xs", ...ex });
export const ibtn = (ico, label, fn, cls = "bi", icCls = "") => {
  const b = el("button", { type: "button", c: cls, onclick: fn ? (ev) => fn(b, ev) : null, "aria-label": label, title: label }, ic(ico, icCls));
  return b;
};

export async function runJobInSlot(slot, type, params, label, ctrlBtn, { signal, onDone } = {}) {
  const prog = mkProg(0, 100, "", label);
  const stLbl = sp("dim", `${label}…`);
  const jCtrl = new AbortController();
  const onPar = () => jCtrl.abort();
  signal?.addEventListener("abort", onPar, { once: true });
  set(
    slot,
    div(
      "job-bar",
      rb(
        stLbl,
        sbtn("Отменить", () => (jCtrl.abort(), cancelJob(type).catch(() => {}), set(slot), toast("Задача отменена", "warn"))),
      ),
      prog,
    ),
  );
  try {
    const job = await runAction(
      ctrlBtn,
      () =>
        runAsyncJob(type, params, {
          signal: jCtrl.signal,
          onProgress: (j) => j?.progress && ((prog.max = Math.max(1, j.progress.total || 100)), (prog.value = j.progress.done || 0), j.progress.label && tx(stLbl, j.progress.label)),
        }),
      `${label}…`,
    );
    if (job && job.status === "done" && !jCtrl.signal.aborted && !signal?.aborted) await onDone?.(job);
    return job;
  } finally {
    signal?.removeEventListener("abort", onPar);
    if (!signal?.aborted) set(slot);
  }
}

export const runRestart = (btnEl, action, body, label, { signal, refresh, delay = 1500 } = {}) =>
  runAction(
    btnEl,
    async () => (await post(action, body, { signal }), setTimeout(() => !signal?.aborted && refresh?.(), delay), `${label} перезапускается…`),
    "…",
  );

export const ActionBar = (...b) => div("act-bar", ...b);
export const PageHeader = (t, sub = "", act = null) =>
  el("header", "pg-head", div("pg-title", el("h1", { t }), sub ? el("p", { c: "pg-sub", t: sub }) : null), act ? div("pg-act", act) : null);
export const SurfaceCard = (hd, body = [], { r = null, f = null, fl = false, c = "" } = {}) =>
  el(
    "section",
    { c: [fl ? "card card-flush" : "card", c].filter(Boolean).join(" ") },
    typeof hd === "string" ? (hd || r ? div("card-head", hd ? h2(hd) : sp("", ""), r) : null) : hd,
    div("card-body", ...(Array.isArray(body) ? body : [body])),
    f ? div("card-foot", ...(Array.isArray(f) ? f : [f])) : null,
  );

export function mkSwitch(checked, label, onChange = null, { dis = false, mu = false } = {}) {
  const inp = el("input", {
    type: "checkbox",
    role: "switch",
    c: mu ? "sw-in is-muted" : "sw-in",
    checked: !!checked,
    disabled: !!dis,
    "aria-label": label,
    onchange: onChange
      ? async () => {
          const prev = !inp.checked;
          try {
            if ((await onChange(inp.checked, inp)) === false) inp.checked = prev;
          } catch (err) {
            inp.checked = prev;
            errToast(err);
          }
        }
      : null,
  });
  return inp;
}

export const swLbl = (sw, txt = "") => el("label", "sw", txt ? sp("dim", txt) : null, sw);

export function SettingRow(title, { d = "", ic: ico = null, m = null, ck = false, dis = false, mu = false, off = false, l = "", fn = null, ctrl = null } = {}) {
  return div(
    off ? "set-row is-off" : "set-row",
    div("set-main", ico, div("set-txt", sp("set-title", title), d ? sp("set-desc", d) : null)),
    div("set-ctrl", m, ctrl ?? swLbl(mkSwitch(ck, l || title, fn, { dis, mu }))),
  );
}

export const SwitchStrip = (items = []) =>
  div(
    "sw-strip",
    ...items.map(([label, ck, ariaLabel, fn, dis, mu]) => el("label", "sw-cell", sp("dim", label), mkSwitch(ck, ariaLabel || label, fn, { dis, mu }))),
  );

export function ChoiceGroup(name, legend, items = [], value = "", onChange = null, cols = 2) {
  const cards = new Map();
  let curVal = value;
  const fieldset = el(
    "fieldset",
    null,
    el("legend", { c: "sr", t: legend || name }),
    div(
      cols === 4 ? "choice-grid choice-grid-4" : cols === 2 ? "choice-grid choice-grid-2" : "choice-grid",
      ...items.map(([val, title, desc]) => {
        const sel = val === value;
        const inp = el("input", {
          type: "radio",
          c: "sr",
          name,
          value: val,
          checked: sel,
          onchange: async () => {
            if (!inp.checked) return;
            const prev = curVal;
            update(val);
            if (onChange) {
              try {
                if ((await onChange(val, prev, inp)) === false) update(prev);
              } catch (err) {
                update(prev);
                errToast(err);
              }
            }
          },
        });
        const card = el(
          "label",
          { c: sel ? "choice-card is-sel" : "choice-card" },
          inp,
          sp("choice-radio", "", AH),
          div("choice-body", sp("choice-title", title), desc ? sp("choice-desc", desc) : null),
        );
        cards.set(val, { card, inp });
        return card;
      }),
    ),
  );

  function update(nextVal) {
    curVal = nextVal;
    for (const [val, ref] of cards) {
      const sel = val === nextVal;
      ref.inp.checked = sel;
      ref.card.classList.toggle("is-sel", sel);
    }
  }
  return { el: fieldset, update };
}

export const dot = (kind = "off", sm = true) => sp(sm ? `dot dot-sm dot-${kind}` : `dot dot-${kind}`, "", AH);

export function StatusPill(kind = "off", text = "", onClick = null) {
  const c = `pill pill-${kind}${onClick ? " pill-btn" : ""}`;
  const ch = [dot(kind, true), sp("", text), onClick ? ic("chev-r", "ic-xs") : null];
  return onClick ? el("button", { type: "button", c, onclick: onClick }, ...ch) : el("span", { c }, ...ch);
}

export const MetaTag = (text, extra = {}) => sp("mtag", text, { ...NT, ...extra });

export function SegmentedTabs(idPrefix, label, items = [], selected = "", onSelect = null, lv = 1, panelId = "") {
  let curSel = selected;
  const buttons = [];
  const bar = el("div", { c: lv === 2 ? "tabs-seg" : "tabs-line", role: "tablist", "aria-label": label });
  const setSel = (id) => {
    curSel = id;
    buttons.forEach((b, i) => {
      const s = items[i][0] === id;
      b.setAttribute("aria-selected", String(s));
      b.tabIndex = s ? 0 : -1;
    });
  };
  items.forEach(([id, txt, cnt, dt, nt], idx) => {
    const sel = id === curSel;
    const b = el(
      "button",
      {
        type: "button",
        id: `${idPrefix}-${id}`,
        c: lv === 2 ? "tab-seg" : "tab-line",
        role: "tab",
        "aria-selected": String(sel),
        "aria-controls": panelId || null,
        tabindex: sel ? "0" : "-1",
        onclick: () => id !== curSel && (setSel(id), onSelect?.(id)),
        onkeydown: (ev) => {
          const n = buttons.length;
          const nx = ev.key === "ArrowRight" ? (idx + 1) % n : ev.key === "ArrowLeft" ? (idx + n - 1) % n : ev.key === "Home" ? 0 : ev.key === "End" ? n - 1 : -1;
          if (nx >= 0) {
            ev.preventDefault();
            buttons[nx]?.focus();
            if (items[nx][0] !== curSel) (setSel(items[nx][0]), onSelect?.(items[nx][0]));
          }
        },
      },
      dt ? dot(dt, true) : null,
      sp("", txt, nt ? NT : null),
      cnt != null && cnt !== "" ? sp("tab-cnt", cnt) : null,
    );
    buttons.push(b);
    bar.append(b);
  });
  bar._setSel = setSel;
  bar._btns = buttons;
  return bar;
}

export const createTabPanel = (id, labelledBy, ...ch) => el("div", { id, role: "tabpanel", "aria-labelledby": labelledBy, c: "stk" }, ...ch);

export const DataTable = (rows = [], head = null, empty = "Нет данных", cls = "") =>
  div(cls ? `t-panel ${cls}` : "t-panel", head ? div("t-head", ...(Array.isArray(head) ? head : [head])) : null, rows.length ? rows : div("emp", sp("dim", empty)));

export const MetricBand = (items = [], cols = 4) =>
  div(
    cols === 2 ? "metric-band metric-band-2" : "metric-band",
    ...items.map(([k, v, ex = {}]) => el("div", { c: "metric-cell", title: ex.title || null }, ex.icon ? row(ex.icon, sp("metric-k", k)) : sp("metric-k", k), sp("metric-v", v ?? "—", ex.nt ? NT : null))),
  );

export const EntityPill = (name, onClick, { ic: ico = null, n = null, b = null, a = false, off = false } = {}) =>
  el("button", { type: "button", c: ["epill", a ? "is-active" : "", off ? "is-off" : ""].filter(Boolean).join(" "), "aria-pressed": String(!!a), onclick: onClick }, ico, sp("", name), n != null ? sp("epill-cnt", n) : null, b);

export const ActionBanner = (kind = "warn", text = "", actions = null) =>
  el("div", { c: `banner banner-${kind}`, role: kind === "err" ? "alert" : "status" }, div("banner-body", ic("alert", "ic-xs"), sp("", text)), actions ? div("row", ...(Array.isArray(actions) ? actions : [actions])) : null);

export function Disclosure(summary, body = [], meta = "", open = false, onToggle = null) {
  const det = el(
    "details",
    { c: "disc", open: !!open, ontoggle: onToggle ? () => onToggle(det.open) : null },
    el("summary", "disc-sum", row(sp("", summary), meta ? sp("muted num", meta) : null), sp("disc-chev", "", AH)),
    div("disc-body", ...(Array.isArray(body) ? body : [body])),
  );
  qs(det, ".disc-chev")?.append(ic("chev", "ic-xs"));
  return det;
}

export function mkSearch(value, name, placeholder, onChange, isMain = true) {
  const inp = el("input", { type: "search", name, value, placeholder, ...NA, ...(isMain ? { "data-search": "1" } : {}), "aria-label": placeholder });
  const kbd = el("kbd", { c: "kbd", ...AH, t: "/" });
  const clr = ibtn("x", "Очистить поиск", () => ((inp.value = ""), sync(), onChange?.(""), inp.focus()), "sclr", "ic-xs");
  const sync = () => ((clr.hidden = !inp.value), (kbd.hidden = !!inp.value));
  sync();
  on(inp, "input", () => (sync(), onChange?.(inp.value)));
  on(inp, "keydown", (ev) => ev.key === "Escape" && inp.value && (ev.preventDefault(), ev.stopPropagation(), (inp.value = ""), sync(), onChange?.("")));
  return { box: div("sbox", ic("search", "sic"), inp, kbd, clr), inp, reset: () => ((inp.value = ""), sync()) };
}

export function mkBatch(name, placeholder, label, onSubmit) {
  const inp = el("textarea", { rows: 2, name, placeholder, ...NA, "aria-label": label });
  const sub = el("button", { type: "submit", c: "btn btn-pri", t: "Добавить" });
  const submit = async () => {
    const val = inp.value.trim();
    if (!val) return (toast("Введите значение", "warn"), inp.focus());
    if (await onSubmit?.(val, sub)) inp.value = "";
  };
  on(inp, "keydown", (ev) => ev.key === "Enter" && !ev.shiftKey && (ev.preventDefault(), submit()));
  return { form: el("form", { c: "frow", onsubmit: (ev) => (ev.preventDefault(), submit()) }, inp, sub), inp };
}

export function mkProg(val, max = 100, kind = "", label = "") {
  const m = Math.max(1, +max || 1);
  return el("progress", { c: kind ? `pbar pbar-${kind}` : "pbar", max: m, value: val == null ? null : Math.max(0, Math.min(m, +val || 0)), "aria-label": label || null });
}

export const mkChip = (item, onDelete = null) =>
  el("span", "chip", sp("", item, NT), onDelete ? ibtn("x", `Удалить ${item}`, onDelete, "chip-x", "ic-xs") : null);

export const errBox = (msg = "Ошибка загрузки", onRetry = null) =>
  div("stk", el("p", { c: "ferr", t: msg }), onRetry ? row(sbtn("Повторить", onRetry, "refresh")) : null);

export const spinBox = (text = "Загрузка…") => div("emp", div("spin spin-sm"), sp("dim", text));

export const guardEngine = (box, k, name, d) =>
  !store.featOn(k, d) && (set(box, SurfaceCard(name, sp("dim", `Не установлен (профиль ${d?.instance_profile || d?.profile || store.ui.profile || "minimal"})`), { r: StatusPill("off", "Не установлен") })), true);
