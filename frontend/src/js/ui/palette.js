import { D, $, div, el, lc, on, openDlg, qsa, row, set, sp } from "../core/dom.js";
import { ic } from "./icons.js";
import { mkDlg, openModal } from "./dialog.js";

export function initPalette({ getBaseCommands = () => [], onDiagnose = null } = {}) {
  const inp = el("input", { id: "pal-in", type: "search", autocomplete: "off", placeholder: "Раздел, сервер или домен…" });
  const list = el("div", { id: "pal-list", c: "pal-list", role: "listbox", "aria-label": "Список команд" });
  const dlg = mkDlg(
    "d-pal",
    "pal-t",
    "pal-dlg",
    true,
    el("h2", { id: "pal-t", c: "sr", t: "Быстрые команды" }),
    div("fld", el("label", { for: "pal-in", c: "sr", t: "Поиск команды" }), inp),
    list,
  );

  let items = [];
  let sel = 0;

  const runCmd = (cmd) => cmd && (dlg.close("ok"), cmd[3]?.());

  function syncHighlight() {
    qsa(list, ".pal-item").forEach((n, i) => {
      const a = i === sel;
      n.classList.toggle("is-sel", a);
      n.setAttribute("aria-selected", String(a));
      if (a) n.scrollIntoView({ block: "nearest" });
    });
  }

  function render() {
    const raw = inp.value.trim();
    const q = lc(raw);
    const all = getBaseCommands();
    items = q ? all.filter((c) => lc(`${c[0]} ${c[1]} ${c[4] || ""}`).includes(q)) : all;
    if (onDiagnose && raw && (raw.includes(".") || raw.includes("://"))) {
      items = [[`Проверить «${raw}»`, "Диагностика", "activity", () => onDiagnose(raw)], ...items];
    }
    if (sel >= items.length) sel = 0;
    if (!items.length) return set(list, div("emp", sp("dim", "Ничего не найдено")));
    set(
      list,
      ...items.map((c, i) =>
        el(
          "button",
          {
            type: "button",
            c: i === sel ? "pal-item is-sel" : "pal-item",
            role: "option",
            "aria-selected": String(i === sel),
            onclick: () => runCmd(c),
            onmouseenter: () => ((sel = i), syncHighlight()),
          },
          row(c[2] ? ic(c[2], "ic-xs") : null, sp("", c[0])),
          c[1] ? sp("pal-cat", c[1]) : null,
        ),
      ),
    );
  }

  const open = () => ((inp.value = ""), (sel = 0), render(), openModal(dlg, inp));
  on(inp, "input", () => ((sel = 0), render()));
  on(inp, "keydown", (ev) => {
    if (ev.key === "Escape") {
      ev.preventDefault();
      if (inp.value) ((inp.value = ""), (sel = 0), render());
      else dlg.close("cancel");
      return;
    }
    if (!items.length) return;
    if (ev.key === "ArrowDown" || ev.key === "ArrowUp") {
      ev.preventDefault();
      sel = (sel + (ev.key === "ArrowDown" ? 1 : -1) + items.length) % items.length;
      syncHighlight();
    } else if (ev.key === "Enter") {
      ev.preventDefault();
      runCmd(items[sel]);
    }
  });
  on(D, "keydown", (ev) => {
    if ((ev.ctrlKey || ev.metaKey) && (lc(ev.key) === "k" || ev.code === "KeyK")) {
      const app = $("app");
      if (!app || app.hidden) return;
      ev.preventDefault();
      if (dlg.open) dlg.close("cancel");
      else if (!openDlg()) open();
    }
  });

  return { open };
}
