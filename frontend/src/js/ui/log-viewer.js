import { D, at, div, downloadBlob, el, lc, rb, row, set, sp, tx } from "../core/dom.js";
import { fi, isLogError, isLogWarn, noAnsi } from "../core/format.js";
import { copyText } from "../core/clipboard.js";
import { mkSearch, sbtn } from "./primitives.js";
import { toast } from "./toast.js";

const RE_SYSLOG_PREFIX =
  /^[A-Z][a-z]{2}\s+[A-Z][a-z]{2}\s+\d+\s+(\d\d:\d\d:\d\d)\s+\d{4}\s+\S+\s+([^\s:\[]+)(?:\[\d+\])?:\s+(?:(?:[+-]\d{4}\s+)?\d{4}[-/]\d\d[-/]\d\d[T\s]\d\d:\d\d:\d\d(?:\.\d+)?Z?\s+)?/;
const RE_LINE_PARTS = /^((?:\d{4}-\d\d-\d\d[T\s])?\d\d:\d\d:\d\d(?:\.\d+)?)\s+(?:([^\s:]+:)\s*)?(.*)$/;

const cleanLogLine = (l) => noAnsi(l).trimEnd().replace(RE_SYSLOG_PREFIX, "$1 $2: ");

export function createLogViewer(title, sourceName, initialText, st, topSlot, onRefresh, onStateChange) {
  let rawText = initialText;
  let query = st.logQuery || "";
  let errOnly = !!st.logErrOnly;
  let newest = !!st.logNewest;

  const pre = div("log");
  const cntBadge = sp("muted num", "");
  const emit = () => onStateChange?.({ query, errOnly, newest });
  const mkTog = (init, label, onFlip) => {
    const b = el("button", {
      type: "button",
      c: "tog",
      "aria-pressed": String(init),
      t: label,
      onclick: () => (at(b, "aria-pressed", String(onFlip())), emit(), renderLines()),
    });
    return b;
  };
  const errBtn = mkTog(errOnly, "", () => (errOnly = !errOnly));
  const newestBtn = mkTog(newest, "Сначала новые", () => (newest = !newest));

  const search = mkSearch(query, "log_search", "Поиск по логу…", (val) => ((query = val), emit(), renderLines()));

  const isBad = (l) => isLogError(l) || isLogWarn(l);
  function getProcessed() {
    const all = String(rawText || "").split(/\r?\n/).map(cleanLogLine).filter(Boolean);
    const errCount = all.reduce((n, l) => n + (isBad(l) ? 1 : 0), 0);
    let lines = newest ? all.slice().reverse() : all;
    if (errOnly) lines = lines.filter(isBad);
    const q = lc(query).trim();
    if (q) lines = lines.filter((l) => lc(l).includes(q));
    return { lines, total: all.length, errCount };
  }

  function renderLines() {
    const { lines, total, errCount } = getProcessed();
    tx(errBtn, `Только ошибки (${fi(errCount)})`);
    tx(cntBadge, lines.length === total ? `Строк: ${fi(total)}` : `Показано ${fi(lines.length)} из ${fi(total)}`);
    if (!lines.length) {
      const hasF = !!query.trim() || errOnly;
      return set(
        pre,
        div(
          "emp",
          sp("dim", hasF && total ? "Ничего не найдено" : "Записей пока нет"),
          hasF && total
            ? sbtn("Сбросить", () => ((query = ""), (errOnly = false), search.reset(), at(errBtn, "aria-pressed", "false"), emit(), renderLines()))
            : null,
        ),
      );
    }
    const frag = D.createDocumentFragment();
    for (const line of lines) {
      const cls = isLogError(line) ? "ll ll-err" : isLogWarn(line) ? "ll ll-warn" : "ll";
      const m = RE_LINE_PARTS.exec(line);
      frag.append(m ? div(cls, sp("lt-ts", `${m[1]} `), m[2] ? sp("lt-src", `${m[2]} `) : null, sp("lt-msg", m[3])) : div(cls, sp("lt-msg", line)));
    }
    pre.replaceChildren(frag);
  }

  const withLines = (fn) => () => {
    const { lines } = getProcessed();
    lines.length ? fn(lines) : toast("Нет строк", "warn");
  };
  const copyBtn = sbtn("Копировать", withLines((lines) => copyText(lines.join("\n"), { okMsg: `Скопировано: ${fi(lines.length)}` })), "copy");
  const dlBtn = sbtn("Скачать .txt", withLines((lines) => (downloadBlob(new Blob([`${lines.join("\n")}\n`], { type: "text/plain;charset=utf-8" }), `routerctl-${sourceName}.log.txt`), toast("Лог сохранён"))), "download");
  const refBtn = onRefresh ? sbtn("Обновить", () => onRefresh(refBtn), "refresh") : null;

  renderLines();

  return {
    el: div("stk", rb(el("h2", { t: title }), row(copyBtn, dlBtn, refBtn)), topSlot, div("log-bar", search.box, errBtn, newestBtn, cntBadge), pre),
    setText(nextText, nextSource = sourceName) {
      rawText = nextText || "";
      sourceName = nextSource;
      renderLines();
    },
  };
}