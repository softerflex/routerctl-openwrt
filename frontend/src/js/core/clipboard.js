import { D, $, NT, div, el, lblFor, on, openDlg, tx } from "./dom.js";
import { toast } from "../ui/toast.js";
import { mkDlg, openModal } from "../ui/dialog.js";

function fallbackCopy(text) {
  const prev = D.activeElement;
  const ta = el("textarea", { c: "sr", value: text, readOnly: true, tabindex: "-1", "aria-hidden": "true" });
  (openDlg() || D.body).append(ta);
  ta.focus({ preventScroll: true });
  ta.select();
  ta.setSelectionRange(0, text.length);
  let ok = false;
  try {
    ok = !!D.execCommand("copy");
  } catch {}
  ta.remove();
  prev?.isConnected && prev.focus?.({ preventScroll: true });
  return ok;
}

const DEF_SHARE = "Ссылка OpenFlux";

function ensureShareDlg() {
  if ($("d-share")) return $("d-share");
  const inp = el("input", { id: "dsh-in", c: "mn", readOnly: true, autocomplete: "off", ...NT });
  const cpBtn = el("button", {
    id: "dsh-cp",
    c: "btn btn-pri",
    type: "button",
    t: "Скопировать",
    onclick: async () => inp.value && (await copyText(inp.value, { okMsg: "Ссылка скопирована" })) && ((inp.value = ""), dlg.close("ok")),
  });
  const dlg = mkDlg(
    "d-share",
    "dsh-t",
    "",
    true,
    el("h2", { id: "dsh-t", t: DEF_SHARE }),
    el("p", { c: "dim", t: "Скопируйте ссылку." }),
    div("fld", lblFor("dsh-in", "Ссылка"), inp),
    div("dlg-act", cpBtn, el("button", { c: "btn", type: "button", "data-x": "", t: "Закрыть" })),
  );
  const wipe = () => (inp.value = "");
  on(dlg, "close", wipe);
  on(dlg, "cancel", wipe);
  return dlg;
}

export function openShareDialog(text, title = DEF_SHARE) {
  const dlg = ensureShareDlg();
  const inp = $("dsh-in");
  if (!dlg || !inp) return false;
  tx($("dsh-t"), title);
  inp.value = text;
  openModal(dlg, $("dsh-cp") || inp);
  return true;
}

export async function copyText(text, { okMsg = "Скопировано", openShare = false, shareTitle = DEF_SHARE } = {}) {
  const s = String(text || "");
  if (!s) return (toast("Нет данных", "warn"), false);
  let ok = false;
  if (window.isSecureContext && navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(s);
      ok = true;
    } catch {}
  }
  if (!ok) ok = fallbackCopy(s);
  if (ok) return (toast(okMsg), true);
  if (openShare && openShareDialog(s, shareTitle)) return (toast("Скопируйте вручную", "warn"), false);
  return (toast("Ошибка копирования", "err"), false);
}
