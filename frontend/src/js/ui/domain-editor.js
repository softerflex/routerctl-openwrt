import { NA, div, el, lblFor, on, opt, rb, row, set, sp, stks } from "../core/dom.js";
import { normDom, parseLines } from "../core/format.js";
import { loadPresets } from "../core/api.js";
import { store } from "../core/store.js";
import { ICON_PAL, bic, mkEntityIcon, mkMonogram, palIdx } from "./icons.js";
import { ActionBar, SegmentedTabs, btn, mkChip, mkSwitch, pbtn, sbtn, swLbl } from "./primitives.js";
import { confirmDiscard } from "./dialog.js";
import { toast } from "./toast.js";

const ZAPRET_TARGETS = [
  ["user", "Основной (user)"],
  ["google", "YouTube / Google (google)"],
  ["exclude", "Исключения (exclude)"],
];

export function createDomainEditor(editorId, group, { ic = true, en = true, tgt = false, mv = "", save = null, del = null, onMv = null, close = null } = {}) {
  const isNew = !group?.id;
  const initName = group?.name || "";
  const initEn = group?.enabled !== false;
  const initDoms = [...(group?.domains || [])];
  const initIcon = group?.icon || { kind: "brand", value: "globe" };
  const initTgt = group?.target || "user";

  let name = initName;
  let enabled = initEn;
  let domTxt = initDoms.join("\n");
  let icon = { ...initIcon };
  let target = initTgt;
  let pickOpen = false;
  let pickTab = icon.kind === "letter" ? "letter" : "brand";

  const iconSlot = sp("", "");
  const dirtyBadge = sp("pill pill-warn", "Не сохранено");
  const pickerSlot = div("stks");

  const normList = (t) => parseLines(t).map((x) => (tgt ? x.trim().toLowerCase() : normDom(x))).filter(Boolean);
  const initNorm = normList(initDoms.join("\n")).join("\n");
  const isDirty = () =>
    name.trim() !== initName.trim() ||
    (en && enabled !== initEn) ||
    (tgt && target !== initTgt) ||
    (ic && JSON.stringify(icon) !== JSON.stringify(initIcon)) ||
    normList(domTxt).join("\n") !== initNorm;

  const syncDirty = () => {
    const d = isDirty();
    dirtyBadge.hidden = !d;
    if (saveBtn) saveBtn.disabled = !isNew && !d;
    store.setDirty(editorId, d);
  };
  const syncPrev = () => ic && set(iconSlot, mkEntityIcon(icon, name || "?", true));

  const nameInp = el("input", {
    id: `${editorId}-name`,
    type: "text",
    value: name,
    maxlength: 48,
    placeholder: tgt ? "Название категории" : "Название сервиса",
    ...NA,
    oninput: () => ((name = nameInp.value), syncPrev(), syncDirty()),
  });

  const targetSel = tgt
    ? el("select", { id: `${editorId}-tgt`, onchange: () => ((target = targetSel.value), syncDirty()) }, ...ZAPRET_TARGETS.map(([v, l]) => opt(v, l)))
    : null;
  if (targetSel) targetSel.value = target;

  const domTa = el("textarea", {
    id: `${editorId}-dom`,
    rows: 5,
    value: domTxt,
    placeholder: "example.com\napi.example.com",
    ...NA,
    oninput: () => ((domTxt = domTa.value), syncDirty()),
  });

  const enSw = en ? mkSwitch(enabled, "Включить группу", (v) => ((enabled = v), syncDirty())) : null;

  function drawPicker() {
    if (!ic || !pickOpen) return set(pickerSlot);
    const tabs = SegmentedTabs(`${editorId}-ptab`, "Тип иконки", [["brand", "Логотипы"], ["letter", "Буква"]], pickTab, (id) => ((pickTab = id), drawPicker()), 2);

    if (pickTab === "brand") {
      if (!store.getData("presets")) {
        loadPresets().then(() => pickOpen && pickTab === "brand" && drawPicker()).catch(() => {});
        return set(pickerSlot, tabs, sp("dim", "Загрузка иконок…"));
      }
      const icons = store.getData("presets")?.icons || [];
      return set(
        pickerSlot,
        tabs,
        div(
          "ipk-grid",
          ...icons.map(([slug, lbl]) =>
            el(
              "button",
              {
                type: "button",
                c: icon.kind === "brand" && icon.value === slug ? "ipk-item is-sel" : "ipk-item",
                title: lbl,
                "aria-label": lbl,
                onclick: () => setIcon({ kind: "brand", value: slug }),
              },
              bic(slug, "bic-lg"),
            ),
          ),
        ),
      );
    }

    const curC = palIdx(icon.color);
    const letInp = el("input", {
      type: "text",
      maxlength: 2,
      value: icon.kind === "letter" ? icon.text || "" : [...(name || "A")].slice(0, 2).join(""),
      placeholder: "2 буквы",
      ...NA,
      "aria-label": "Текст монограммы",
      oninput: () => setIcon({ kind: "letter", text: letInp.value.trim() || "?", color: ICON_PAL[curC] }, false),
    });
    const palRow = div(
      "pal-row",
      ...ICON_PAL.map((hex, i) =>
        el("button", {
          type: "button",
          c: `pal-dot ic-c${i}${curC === i ? " is-sel" : ""}`,
          "aria-label": `Цвет ${i + 1}`,
          onclick: () => setIcon({ kind: "letter", text: letInp.value.trim() || name.slice(0, 2) || "?", color: hex }),
        }),
      ),
    );
    set(pickerSlot, tabs, row(mkMonogram(letInp.value || name || "?", curC, true), letInp), palRow);
  }
  const setIcon = (nx, redr = true) => ((icon = nx), syncPrev(), syncDirty(), redr && drawPicker());

  async function requestClose(force = false) {
    if (!force && isDirty() && !(await confirmDiscard("Закрыть без сохранения?", "Закрыть"))) return false;
    store.setDirty(editorId, false);
    close?.();
    return true;
  }

  let saveBtn = null;
  saveBtn = pbtn(isNew ? "Создать" : "Сохранить", async () => {
    const nm = name.trim();
    const doms = [...new Set(normList(domTxt))];
    if (!nm) return (toast("Укажите название", "warn"), nameInp.focus());
    if (!doms.length) return (toast("Добавьте домен", "warn"), domTa.focus());
    if ((await save?.({ id: group?.id || "", name: nm, enabled, target, icon, domains: doms }, saveBtn)) !== false) store.setDirty(editorId, false);
  }, "check");

  const chips = initDoms.length
    ? div(
        "chip-list",
        ...initDoms.slice(0, 8).map((dom) => {
          let node = null;
          node = mkChip(dom, () => {
            domTa.value = parseLines(domTa.value).filter((x) => x.trim().toLowerCase() !== dom.trim().toLowerCase()).join("\n");
            domTxt = domTa.value;
            node?.remove();
            syncDirty();
          });
          return node;
        }),
      )
    : null;

  syncPrev();
  syncDirty();

  const root = el(
    "div",
    { c: "ged", tabindex: "-1" },
    rb(
      row(ic ? iconSlot : null, sp("set-title", isNew ? (tgt ? "Новая категория" : "Новый сервис") : initName), dirtyBadge),
      row(ic ? sbtn("Иконка", () => ((pickOpen = !pickOpen), drawPicker()), "edit") : null, enSw ? swLbl(enSw, "Активен") : null),
    ),
    pickerSlot,
    div("fld", lblFor(`${editorId}-name`, "Название"), nameInp),
    targetSel ? div("fld", lblFor(`${editorId}-tgt`, "Список Zapret2"), targetSel) : null,
    div("fld", lblFor(`${editorId}-dom`, "Домены (по строкам)"), domTa),
    chips ? stks(sp("muted", "Быстрое удаление"), chips) : null,
    ActionBar(
      saveBtn,
      !isNew && mv && onMv ? sbtn(mv, (b) => onMv(group, b), "swap") : null,
      !isNew && del ? btn("Удалить", "btn btn-sm btn-err", (b) => del(group, b), "trash", { icCls: "ic-xs" }) : null,
      sbtn("Закрыть", () => requestClose(false), "x"),
    ),
  );

  on(root, "keydown", (ev) => ev.key === "Escape" && (ev.preventDefault(), ev.stopPropagation(), requestClose(false)));

  return { el: root, isDirty, requestClose, focus: () => (isNew ? nameInp.focus() : root.focus()), destroy: () => store.setDirty(editorId, false) };
}
