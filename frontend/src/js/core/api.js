import { store } from "./store.js";
import { pauseAllPollers } from "./poller.js";

const DEFAULT_TIMEOUT_MS = 15_000;
const inflightGets = new Map();
let hooks = { onUnauthorized: null, onRateLimit: null };
const mkAbort = () => new ApiError("Запрос отменён", { code: "ABORTED", isAbort: true });

export class ApiError extends Error {
  constructor(message, o = {}) {
    super(message);
    this.name = "ApiError";
    Object.assign(this, { status: 0, code: "API_ERROR", details: null, retryAfter: 0, isNetwork: false, isAbort: false, isTimeout: false, ...o, isUnauthorized: o.status === 401 });
  }
}

export const configureApi = (next = {}) => (hooks = { ...hooks, ...next });

function closeAllOpenDialogs() {
  if (typeof document === "undefined") return;
  for (const dlg of document.querySelectorAll("dialog[open]")) try { dlg.close("auth"); } catch {}
  const df = document.getElementById?.("df-body");
  if (df) (df.querySelectorAll("input").forEach((i) => (i.value = "")), df.replaceChildren());
}

const clampMs = (ms) => Math.min(60_000, Math.max(1000, Math.round(ms)));

function parseRetryAfterMs(val) {
  if (!val) return 5000;
  const s = Number(val);
  if (Number.isFinite(s) && s > 0) return clampMs(s * 1000);
  const dt = Date.parse(val);
  return Number.isFinite(dt) ? clampMs(dt - Date.now()) : 5000;
}

function combineSignals(u, ms) {
  const t = AbortSignal?.timeout?.(ms);
  if (!u && t) return { signal: t, cleanup: () => {} };
  if (u && t && AbortSignal.any) return { signal: AbortSignal.any([u, t]), cleanup: () => {} };
  const c = new AbortController();
  const ab = () => c.abort(u.reason);
  if (u) u.aborted ? ab() : u.addEventListener("abort", ab, { once: true });
  const id = setTimeout(() => c.abort(new DOMException("Timeout", "TimeoutError")), ms);
  return { signal: c.signal, cleanup: () => (clearTimeout(id), u?.removeEventListener("abort", ab)) };
}

function buildUrl(action, params) {
  const qs = new URLSearchParams({ a: action });
  if (params) for (const [k, v] of Object.entries(params)) if (v != null && v !== "") qs.set(k, String(v));
  return `/cgi-bin/api?${qs}`;
}

const wrapNetErr = (err, userSignal, sig) =>
  err instanceof ApiError
    ? err
    : userSignal?.aborted || err?.name === "AbortError"
      ? mkAbort()
      : err?.name === "TimeoutError" || sig.reason?.name === "TimeoutError"
        ? new ApiError("Таймаут роутера", { code: "TIMEOUT", isNetwork: true, isTimeout: true })
        : new ApiError("Нет связи с роутером", { code: "NETWORK_ERROR", isNetwork: true });

async function execRequest(action, { method = "GET", body, params, signal, timeoutMs = DEFAULT_TIMEOUT_MS, silentAuth = false, raw = false, allowEmpty = false, binary = false } = {}) {
  const headers = { "X-API-Version": "2" };
  const opts = { method, credentials: "same-origin", headers };
  if (method === "POST") {
    headers["Content-Type"] = "application/json";
    headers["X-Requested-With"] = "routerctl";
    opts.body = JSON.stringify(body ?? {});
  }

  const combined = combineSignals(signal, timeoutMs);
  opts.signal = combined.signal;
  let res;
  let payload = null;
  let parseErr = null;
  let blobOut = null;

  try {
    res = await fetch(buildUrl(action, params), opts);
    const ct = res.headers.get("Content-Type") || "";
    if (binary && res.ok && !ct.includes("application/json")) {
      blobOut = await res.blob();
    } else {
      try {
        payload = await res.json();
      } catch (err) {
        if (signal?.aborted || err?.name === "AbortError" || err?.name === "TimeoutError" || combined.signal.reason?.name === "TimeoutError") {
          throw wrapNetErr(err, signal, combined.signal);
        }
        parseErr = err;
      }
    }
  } catch (err) {
    throw wrapNetErr(err, signal, combined.signal);
  } finally {
    combined.cleanup();
  }

  if (blobOut) {
    const m = /filename="([^"]+)"/i.exec(res.headers.get("Content-Disposition") || "");
    return { ok: true, status: res.status, blob: blobOut, filename: m ? m[1] : "routerctl-backup.tar.gz.enc" };
  }

  const pe = payload?.error;
  const peObj = pe && typeof pe === "object" ? pe : null;
  const peMsg = peObj ? peObj.message : pe;
  const peCode = peObj?.code || "";

  if (res.status === 401 && action !== "auth.login" && action !== "auth.status") {
    closeAllOpenDialogs();
    store.resetAll();
    hooks.onUnauthorized?.({ silent: silentAuth, message: silentAuth ? "" : "Сессия истекла — войдите снова" });
    throw new ApiError(peMsg || "Требуется вход", { status: 401, code: peCode || "UNAUTHORIZED" });
  }

  if (res.status === 429) {
    const waitMs = parseRetryAfterMs(res.headers.get("Retry-After"));
    pauseAllPollers(waitMs);
    hooks.onRateLimit?.(waitMs);
    throw new ApiError(peMsg || `Пауза ${Math.max(1, Math.ceil(waitMs / 1000))} с`, { status: 429, code: peCode || "RATE_LIMITED", retryAfter: waitMs });
  }

  const isV2 = payload && typeof payload === "object" && "ok" in payload;
  if (!res.ok || (isV2 && payload.ok === false)) {
    const code = peCode || `HTTP_${res.status}`;
    const details = peObj?.details ?? null;
    const message = peMsg || payload?.message || `Ошибка роутера (${res.status})`;
    if (raw && res.status === 409) return { ok: false, status: res.status, error: { code, message, details }, meta: payload?.meta || null };
    throw new ApiError(message, { status: res.status, code, details });
  }

  if ((payload === null || parseErr) && !allowEmpty && res.status !== 204) {
    throw new ApiError("Некорректный ответ сервера", { status: res.status, code: "INVALID_JSON" });
  }

  return { ok: true, status: res.status, data: isV2 && "data" in payload ? payload.data : payload, meta: isV2 ? payload.meta || null : null };
}

export async function apiFull(action, opts = {}) {
  const method = (opts.method || "GET").toUpperCase();
  if (method !== "GET" || opts.dedupe === false || opts.signal) return execRequest(action, { ...opts, method });
  const key = buildUrl(action, opts.params);
  let p = inflightGets.get(key);
  if (!p) inflightGets.set(key, (p = execRequest(action, { ...opts, method }).finally(() => inflightGets.delete(key))));
  return p;
}

export const api = async (action, opts = {}) => (await apiFull(action, opts)).data;

export async function loadPresets(signal) {
  const c = store.getData("presets");
  if (c) return c;
  const url = typeof document !== "undefined" ? document.querySelector('meta[name="presets-url"]')?.getAttribute("content") || "presets.json" : "presets.json";
  const res = await fetch(url, { credentials: "same-origin", signal });
  if (!res.ok) throw new Error("Не удалось загрузить наборы");
  const j = await res.json();
  return (store.set("presets", j), j);
}

export async function post(action, body = {}, opts = {}) {
  const res = await apiFull(action, { ...opts, method: "POST", body });
  store.invalidateByMutation(action);
  return res.data;
}

export async function postRaw(action, body = {}, opts = {}) {
  const res = await apiFull(action, { ...opts, method: "POST", body, raw: true });
  if (res.ok) store.invalidateByMutation(action);
  return res;
}

export const postBinary = (action, body = {}, opts = {}) =>
  execRequest(action, { ...opts, method: "POST", body, binary: true, timeoutMs: opts.timeoutMs || 30_000 });

export const cancelJob = (type, opts = {}) => post("jobs.cancel", { type }, opts);

export async function runAsyncJob(type, params = {}, { signal, intervalMs = 1100, onProgress = null } = {}) {
  let job = null;
  try {
    job = (await apiFull("jobs.start", { signal, method: "POST", body: { type, ...params } })).data?.job || null;
  } catch (err) {
    if (err?.status === 409 && err?.details?.job) job = err.details.job;
    else throw err;
  }
  if (job) onProgress?.(job);
  if (job && job.status !== "running" && job.status !== "queued") return job;

  const waitStep = () =>
    new Promise((res) => {
      const doc = typeof document !== "undefined" ? document : null;
      const done = () => (clearTimeout(tid), signal?.removeEventListener("abort", done), doc?.removeEventListener("visibilitychange", onVis), res());
      const onVis = () => !doc.hidden && done();
      const tid = setTimeout(done, intervalMs);
      signal?.addEventListener("abort", done, { once: true });
      if (doc?.hidden) doc.addEventListener("visibilitychange", onVis, { once: true });
    });

  while (!signal?.aborted) {
    await waitStep();
    if (signal?.aborted) throw mkAbort();
    if (typeof document !== "undefined" && document.hidden) continue;
    job = (await api("jobs.status", { signal, params: { type }, dedupe: false }))?.job || null;
    if (job) onProgress?.(job);
    if (!job || (job.status !== "running" && job.status !== "queued")) {
      if (job?.status === "error") throw new ApiError(job.error?.message || job.error || "Ошибка задачи", { code: job.error?.code || "JOB_FAILED" });
      return job;
    }
  }
  throw mkAbort();
}
