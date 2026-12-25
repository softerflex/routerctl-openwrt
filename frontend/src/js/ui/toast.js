import { D, $, at, el, on, sp, tx } from "../core/dom.js";
import { ic } from "./icons.js";

const hasPop = typeof HTMLElement !== "undefined" && Object.hasOwn(HTMLElement.prototype, "popover");
const timers = new WeakMap();
const getHost = () => $("toasts");
const hidePop = (h) => {
  if (h && hasPop && h.matches(":popover-open")) try { h.hidePopover(); } catch {}
};

export const initToasts = () => hasPop && getHost() && at(getHost(), "popover", "manual");

export function promoteToasts() {
  const h = getHost();
  if (!h || !hasPop || !h.children.length) return;
  hidePop(h);
  try { h.showPopover(); } catch {}
}

export function say(msg) {
  if (!msg) return;
  if (typeof D.ariaNotify === "function") {
    try {
      return void D.ariaNotify(msg);
    } catch {}
  }
  const live = $("live");
  if (live) (tx(live, ""), requestAnimationFrame(() => tx(live, msg)));
}

const clrT = (n) => (timers.has(n) && (clearTimeout(timers.get(n)), timers.delete(n)));

export function removeToast(n) {
  clrT(n);
  if (n.isConnected) n.remove();
  const h = getHost();
  if (h && !h.children.length) hidePop(h);
}

export function clearAllToasts() {
  const h = getHost();
  if (!h) return;
  for (const ch of [...h.children]) (clrT(ch), ch.remove());
  hidePop(h);
}

export function toast(msg, kind = "ok", actLbl = "", onAct = null, actIco = "") {
  const h = getHost();
  if (!h || !msg) return null;
  const isErr = kind === "err";
  let node = null;
  const actBtn =
    actLbl && onAct
      ? el(
          "button",
          {
            type: "button",
            c: "t-act",
            onclick: async () => {
              removeToast(node);
              try { await onAct(); } catch (e) { toast(e?.message || "Ошибка", "err"); }
            },
          },
          actIco ? ic(actIco, "ic-xs") : null,
          sp("", actLbl),
        )
      : null;

  node = el(
    "div",
    { c: `toast t-${kind}`, role: isErr ? "alert" : "status", "aria-live": isErr ? "assertive" : "polite" },
    ic(isErr ? "x" : kind === "warn" ? "alert" : "check", "t-ic"),
    sp("t-msg", msg),
    actBtn,
    el("button", { type: "button", c: "t-x", "aria-label": "Закрыть", onclick: () => removeToast(node) }, ic("x", "ic-xs")),
  );
  h.append(node);
  promoteToasts();
  say(msg);

  const arm = () => {
    clrT(node);
    if (!node.isConnected) return;
    timers.set(node, setTimeout(() => (!node.isConnected ? clrT(node) : node.matches(":hover, :focus-within") ? arm() : removeToast(node)), actBtn ? 8000 : 5500));
  };
  on(node, "mouseenter", () => clrT(node));
  on(node, "focusin", () => clrT(node));
  on(node, "mouseleave", arm);
  on(node, "focusout", arm);
  arm();
  return node;
}

export const undoToast = (msg, onUndo) => toast(msg, "ok", "Отменить", onUndo, "refresh");
export const errToast = (err, fb = "Ошибка") => !err?.isAbort && toast(err?.message || fb, "err");