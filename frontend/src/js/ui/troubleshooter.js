import { div, el, lblFor, on, row, set, sp, stks, tx } from "../core/dom.js";
import { fmtOpt, fms } from "../core/format.js";
import { cancelJob, post, runAsyncJob } from "../core/api.js";
import { store } from "../core/store.js";
import { mkDlg, openModal } from "./dialog.js";
import { ActionBanner, ActionBar, MetricBand, mkProg, pbtn, runAction, sbtn } from "./primitives.js";
import { toast } from "./toast.js";

let tsCtrl = null;
let smartCtrl = null;

export function abortTroubleshooterJobs() {
  tsCtrl?.abort();
  tsCtrl = null;
  smartCtrl?.abort();
  smartCtrl = null;
}

export function initTroubleshooter({ navigate, onRouted }) {
  const inp = el("input", { id: "ts-in", autocomplete: "off", placeholder: "youtube.com или https://…" });
  const goBtn = el("button", { id: "ts-go", c: "btn btn-pri", type: "submit", t: "Проверить" });
  const out = el("div", { id: "ts-out", c: "ts-res" });
  const form = el("form", { id: "f-ts", c: "stk", novalidate: true }, div("fld", lblFor("ts-in", "Домен или ссылка"), div("ts-bar", inp, goBtn)));
  const dlg = mkDlg(
    "d-ts",
    "ts-t",
    "pal-dlg",
    true,
    el("h2", { id: "ts-t", t: "Что-то не открывается?" }),
    form,
    out,
    div("dlg-act", el("button", { c: "btn", type: "button", "data-x": "", t: "Закрыть" })),
  );

  const abortCurrent = () => (tsCtrl?.abort(), (tsCtrl = null));
  on(dlg, "close", abortCurrent);
  on(dlg, "cancel", abortCurrent);
  on(form, "submit", async (ev) => {
    ev.preventDefault();
    const raw = inp.value.trim();
    if (!raw) return (toast("Введите домен или URL", "warn"), inp.focus());
    await runDiagnosis(raw);
  });

  async function execAction(act, ctrlBtn) {
    if (act.kind === "route_proxy" || act.kind === "route_direct") {
      const target = act.kind === "route_proxy" ? "proxy" : "direct";
      const res = await runAction(ctrlBtn, () => post("traffic.route_quick", { host: act.domain, target }), {
        okMsg: (r) => `${r.host}: ${target === "proxy" ? "в VPN" : "напрямую"}${r.group_name ? ` (${r.group_name})` : ""}`,
        busyText: "Применение…",
      });
      if (res) onRouted?.();
      return;
    }
    if (act.kind === "switch_vpn_smart") {
      dlg.close("ok");
      navigate("#bypass");
      toast("Подбор сервера…");
      smartCtrl?.abort();
      const ctrl = new AbortController();
      smartCtrl = ctrl;
      const sig = ctrl.signal;
      try {
        await runAsyncJob("vpn.smart", { force: true }, { signal: sig });
        if (sig.aborted) return;
        store.invalidate(["vpn", "dashboard"]);
        toast("Сервер выбран");
        onRouted?.();
      } catch (err) {
        if (!err?.isAbort) toast(err?.message || "Ошибка автоподбора", "err");
      }
      return;
    }
    if (act.route) (dlg.close("ok"), navigate(act.route));
  }

  function renderResult(res) {
    const r = res.route || {};
    const dns = res.dns || {};
    const reach = res.reachability || {};
    const alt = res.alt_reachability;
    const layers = { vpn: r.server_tag ? `VPN · ${fmtOpt(r.server_tag)}` : "VPN", zapret: "Zapret2", tgws: "TGWS", direct: "Напрямую" };
    const acts = (res.actions || []).map((a, i) => (i === 0 ? pbtn : sbtn)(a.label, (b) => execAction(a, b)));

    const fmtHttp = (x) => (x.ok ? `HTTP ${x.http_code} · ${fms(x.ms)}` : x.err || "Недоступен");

    set(
      out,
      div(
        "ts-res",
        ActionBanner(!dns.ok || dns.poisoned_hint || !reach.ok ? "warn" : "ok", res.diagnosis || "Проверка завершена"),
        MetricBand(
          [
            ["Устройство", res.device?.name || "Роутер"],
            ["Маршрут", layers[r.layer] || r.layer || "—"],
            ["DNS", dns.ok ? `${(dns.ips || []).slice(0, 2).join(", ")} (${fms(dns.ms)})` : dns.err || "Ошибка DNS"],
            ["HTTPS", fmtHttp(reach)],
          ],
          2,
        ),
        alt ? sp("muted", `Альтернативный путь: ${fmtHttp(alt)}`) : null,
        acts.length ? ActionBar(...acts) : null,
      ),
    );
  }

  async function runDiagnosis(rawDomain) {
    abortCurrent();
    tsCtrl = new AbortController();
    const signal = tsCtrl.signal;
    goBtn.disabled = true;

    const prog = mkProg(0, 4, "", "Диагностика домена");
    const statusTxt = sp("dim", "Запуск диагностики…");
    const cancelB = sbtn("Отменить", () => (abortCurrent(), cancelJob("troubleshoot.domain").catch(() => {}), set(out, sp("dim", "Диагностика отменена"))));
    set(out, stks(row(statusTxt, cancelB), prog));

    try {
      const job = await runAsyncJob("troubleshoot.domain", { domain: rawDomain }, {
        signal,
        intervalMs: 700,
        onProgress: (j) => j?.progress && ((prog.max = Math.max(1, j.progress.total || 4)), (prog.value = j.progress.done || 0), j.progress.label && tx(statusTxt, j.progress.label)),
      });
      if (signal.aborted) return;
      if (job?.status === "cancelled") set(out, sp("dim", "Диагностика отменена"));
      else if (job?.result) renderResult(job.result);
      else set(out, sp("ferr", "Нет результата диагностики"));
    } catch (err) {
      if (!err?.isAbort) set(out, ActionBanner("err", err?.message || "Ошибка диагностики"));
    } finally {
      goBtn.disabled = false;
    }
  }

  return {
    open(initialDomain = "") {
      abortCurrent();
      inp.value = initialDomain || "";
      set(out, sp("dim", "Введите домен или URL — проверим правила, DNS и доступность."));
      openModal(dlg, inp);
      if (initialDomain) runDiagnosis(initialDomain);
    },
  };
}
