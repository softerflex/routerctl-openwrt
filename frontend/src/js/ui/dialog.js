import { D, $, busy, div, el, lblFor, on, qs, qsa, set, tx } from "../core/dom.js";
import { promoteToasts, toast } from "./toast.js";

let pendingConfirm = null;
let activeConfirmClose = null;
let activeFormHandler = null;
let formBusy = false;

const isOut = (e, d) => {
  const r = d.getBoundingClientRect();
  return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
};

const wireOutside = (dlg) => {
  if ("closedBy" in HTMLDialogElement.prototype) return;
  let o = false;
  on(dlg, "pointerdown", (e) => (o = isOut(e, dlg)));
  on(dlg, "pointerup", (e) => o && isOut(e, dlg) && dlg.close("cancel"));
};

export function mkDlg(id, labelledBy, cls = "", closable = true, ...ch) {
  const dlg = el("dialog", { id, c: cls || null, closedby: closable ? "any" : null, "aria-labelledby": labelledBy }, ...ch);
  if (closable) wireOutside(dlg);
  D.body.append(dlg);
  return dlg;
}

export function clearFormDialog() {
  activeFormHandler = null;
  formBusy = false;
  const body = $("df-body");
  if (body) (qsa(body, "input").forEach((i) => (i.value = "")), set(body));
}

export function initDialogs() {
  for (const dlg of qsa(D, 'dialog[closedby="any"]')) wireOutside(dlg);
  on(D, "click", (e) => {
    const x = e.target?.closest?.("[data-x]");
    if (x && !formBusy) x.closest("dialog")?.close("cancel");
  });

  const dfDlg = $("d-form");
  if (dfDlg) {
    on(dfDlg, "cancel", (ev) => (formBusy ? ev.preventDefault() : clearFormDialog()));
    on(dfDlg, "close", clearFormDialog);
  }

  const dynForm = $("f-dyn");
  if (dynForm) {
    on(dynForm, "submit", async (ev) => {
      ev.preventDefault();
      if (!activeFormHandler || formBusy) return;
      const errEl = $("df-err");
      const sub = $("df-ok");
      errEl.hidden = true;
      formBusy = true;
      sub.disabled = true;
      busy(sub, true);
      try {
        const vals = {};
        for (const inp of qsa(dynForm, "input")) vals[inp.name] = inp.type === "file" ? inp.files?.[0] : inp.value;
        const msg = await activeFormHandler(vals);
        formBusy = false;
        $("d-form")?.close("ok");
        if (msg) toast(msg);
      } catch (err) {
        tx(errEl, err?.message || "Ошибка");
        errEl.hidden = false;
      } finally {
        formBusy = false;
        sub.disabled = false;
        busy(sub, false);
      }
    });
  }
}

export function openModal(dlg, foc = null) {
  if (!dlg) return;
  if (!dlg.open) dlg.showModal();
  promoteToasts();
  if (foc) requestAnimationFrame(() => foc.focus());
}

export function openFormDialog(title, fields, onSubmit, okText = "Сохранить") {
  const dlg = $("d-form");
  const body = $("df-body");
  if (!dlg || !body) return;
  tx($("df-t"), title);
  tx($("df-ok"), okText);
  $("df-err").hidden = true;
  activeFormHandler = onSubmit;
  let firstInp = null;
  set(
    body,
    ...fields.map(([name, label, ex = {}], i) => {
      const id = `df-in-${i}`;
      const inp = el("input", { id, name, autocomplete: "off", type: "text", value: "", ...ex, required: !!ex.required });
      if (!firstInp) firstInp = inp;
      return div("fld", lblFor(id, label), inp);
    }),
  );
  openModal(dlg, firstInp);
}

export function confirmDlg(title, msg, { okText = "Подтвердить", cancelText = "Отмена", danger = true } = {}) {
  const dlg = $("d-cf");
  const okBtn = $("dc-ok");
  const cBtn = qs(dlg, 'button[value="cancel"]');
  if (!dlg || !okBtn) return Promise.resolve(false);

  if (activeConfirmClose) (dlg.removeEventListener("close", activeConfirmClose), (activeConfirmClose = null));
  if (pendingConfirm) {
    const prev = pendingConfirm;
    pendingConfirm = null;
    prev(false);
    if (dlg.open) dlg.close("cancel");
  }

  tx($("dc-t"), title);
  tx($("dc-m"), msg);
  tx(okBtn, okText);
  if (cBtn) tx(cBtn, cancelText);
  okBtn.className = danger ? "btn btn-err" : "btn btn-pri";

  return new Promise((resolve) => {
    const finish = (ok) => {
      if (pendingConfirm === finish) pendingConfirm = null;
      dlg.returnValue = "";
      resolve(ok);
    };
    const onClose = () => {
      if (dlg.open) return;
      dlg.removeEventListener("close", onClose);
      if (activeConfirmClose === onClose) activeConfirmClose = null;
      finish(dlg.returnValue === "ok");
    };
    pendingConfirm = finish;
    activeConfirmClose = onClose;
    dlg.addEventListener("close", onClose);
    openModal(dlg, cBtn || okBtn);
  });
}

export const confirmDiscard = (msg = "Переключиться без сохранения?", okText = "Переключить") =>
  confirmDlg("Несохранённые изменения", msg, { okText, danger: true });
