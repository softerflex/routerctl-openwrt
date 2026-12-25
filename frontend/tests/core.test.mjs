import test from "node:test";
import assert from "node:assert/strict";

import {
  NB,
  daemonName,
  fmtFlash,
  fmtFlashFull,
  fmtOpt,
  fmtPriority,
  fmtRam,
  fmtUp,
  isFeatureOn,
  isLogError,
  isLogWarn,
  isSafeHttpsUrl,
  isSafeLuciUrl,
  isSafeTgLink,
  locNet,
  mName,
  noAnsi,
  normDom,
  parseLines,
  parseTag,
  plur,
  shouldRehydrate,
} from "../src/js/core/format.js";

import { buildHash, createRouter, parseHash, routeTitle, setBrandName } from "../src/js/core/router.js";
import { createStore, store } from "../src/js/core/store.js";
import { ApiError, api, apiFull, configureApi, post, runAsyncJob } from "../src/js/core/api.js";
import { patchKeyedList } from "../src/js/core/dom.js";
import { clearPollerPause, createPoller } from "../src/js/core/poller.js";
import { confirmDlg } from "../src/js/ui/dialog.js";

// ── format.js tests ───────────────────────────────────────────────────────

test("normDom strips protocol, www, port, path, query, hash, trailing dot", () => {
  assert.equal(normDom("  HTTPS://WWW.YouTube.com:443/watch?v=1#top  "), "youtube.com");
  assert.equal(normDom("http://sub.example.org./path"), "sub.example.org");
  assert.equal(normDom("www.chatgpt.com"), "chatgpt.com");
  assert.equal(normDom(""), "");
});

test("parseLines splits newlines, commas, semicolons and spaces", () => {
  assert.deepEqual(
    parseLines("a.com, b.com; c.com\n  d.com\r\ne.com   f.com"),
    ["a.com", "b.com", "c.com", "d.com", "e.com", "f.com"],
  );
  assert.deepEqual(parseLines("   \n , ; "), []);
});

test("parseTag extracts country code and strips ALL leading, middle & trailing emojis", () => {
  const lt = parseTag("\u{1F1F1}\u{1F1F9} [RU] Литва");
  assert.equal(lt.cc, "LT");
  assert.equal(lt.name, "[RU] Литва");

  // Trailing satellite emoji bug from live audit (FM Моб операторы #1 📡)
  const fm = parseTag("\u{1F1EB}\u{1F1F2} Моб операторы #1 \u{1F4E1}");
  assert.equal(fm.cc, "FM");
  assert.equal(fm.name, "Моб операторы #1");

  // Leading + embedded + trailing emojis + variation selectors
  const multi = parseTag("\u{1F680} Fast \u26A1 Node \u{1F525}\uFE0F");
  assert.equal(multi.cc, "");
  assert.equal(multi.name, "Fast Node");

  assert.equal(fmtOpt("\u{1F1E9}\u{1F1EA} Германия \u{1F4E1}"), "DE · Германия");
  assert.equal(fmtOpt("Plain Node \u{1F4E1}"), "Plain Node");
});

test("fmtFlash and fmtFlashFull format sizes in ru-RU with explicit free/used copy", () => {
  assert.equal(fmtFlash("17.2M"), `17,2${NB}МБ`);
  assert.equal(fmtFlash("1.25GiB"), `1,25${NB}ГБ`);
  assert.equal(fmtFlash("512K"), `512${NB}КБ`);
  assert.equal(fmtFlash(""), "—");
  assert.equal(fmtFlashFull("17.2M", "71%"), `свободно 17,2${NB}МБ (занято 71%)`);
  assert.equal(fmtRam(176, 233), `176 / 233${NB}МБ`);
  assert.equal(fmtRam(null, 233, 57), `176 / 233${NB}МБ`);
});

test("fmtUp formats days, hours, minutes, seconds cleanly", () => {
  assert.equal(fmtUp(0), "");
  assert.equal(fmtUp(-5), "");
  assert.equal(fmtUp(42), `42${NB}с`);
  assert.equal(fmtUp(305), `5${NB}м`);
  assert.equal(fmtUp(7500), `2${NB}ч 5${NB}м`);
  assert.equal(fmtUp(90000), `1${NB}д 1${NB}ч`);
});

test("plur applies Russian singular/few/many rules across all edge cases", () => {
  const f = (n) => plur(n, "домен", "домена", "доменов");
  assert.equal(f(0), "доменов");
  assert.equal(f(1), "домен");
  assert.equal(f(2), "домена");
  assert.equal(f(4), "домена");
  assert.equal(f(5), "доменов");
  assert.equal(f(11), "доменов");
  assert.equal(f(14), "доменов");
  assert.equal(f(21), "домен");
  assert.equal(f(22), "домена");
  assert.equal(f(112), "доменов");
});

test("isSafeTgLink enforces strict tg://proxy? allowlist", () => {
  assert.equal(
    isSafeTgLink("tg://proxy?server=192.168.1.1&port=1443&secret=dd0123456789abcdef"),
    true,
  );
  assert.equal(isSafeTgLink("javascript:alert(1)"), false);
  assert.equal(isSafeTgLink("https://t.me/proxy?server=1.1.1.1&port=443&secret=0123456789abcdef"), false);
  assert.equal(isSafeTgLink("tg://resolve?domain=evil"), false);
  assert.equal(isSafeTgLink("tg://proxy?server=1.1.1.1&port=0&secret=0123456789abcdef"), false);
  assert.equal(isSafeTgLink("tg://proxy?server=1.1.1.1&port=70000&secret=0123456789abcdef"), false);
  assert.equal(isSafeTgLink("tg://proxy?server=bad host&port=443&secret=0123456789abcdef"), false);
  assert.equal(isSafeTgLink("tg://proxy?server=1.1.1.1&port=443&secret=short"), false);
  assert.equal(isSafeTgLink(null), false);
});

test("clean copy helpers, ANSI stripping, and benign log noise filter", () => {
  assert.equal(noAnsi("\x1b[31merror\x1b[0m"), "error");
  assert.equal(locNet("down"), "не подключён");
  assert.equal(locNet("1000Mb/s"), `1000${NB}Мбит/с`);
  assert.equal(daemonName("sing-box"), "VPN (sing-box)");
  assert.equal(daemonName("nfqws2"), "Zapret2 (nfqws2)");
  assert.equal(mName("all"), "Весь трафик через VPN");
  assert.equal(fmtPriority(100), "P100");
  assert.equal(isSafeHttpsUrl("https://sub.example.com/list"), true);
  assert.equal(isSafeHttpsUrl("http://insecure.local/list"), false);

  // False-positive sing-box XHTTP client disconnect must NOT trigger error highlighting
  assert.equal(isLogError("xhttp: upload: http2: client connection lost"), false);
  assert.equal(isLogWarn("xhttp: upload: http2: client connection lost"), false);
  assert.equal(isLogError("dns exchange failed: dial timeout"), true);
  assert.equal(isLogWarn("retrying upstream connection"), true);
});

// ── router.js tests ───────────────────────────────────────────────────────

test("parseHash handles canonical hashes and all legacy redirects (#vpn* -> #bypass*)", () => {
  assert.deepEqual(parseHash(""), { view: "dashboard", sub: "", param: "", filter: "", legacy: false });
  assert.deepEqual(parseHash("#dashboard"), { view: "dashboard", sub: "", param: "", filter: "", legacy: false });
  assert.deepEqual(parseHash("#devices"), { view: "dashboard", sub: "", param: "", filter: "", legacy: true });

  // Legacy #vpn* -> #bypass*
  assert.deepEqual(parseHash("#vpn"), { view: "bypass", sub: "vpn", param: "", filter: "", legacy: true });
  assert.deepEqual(parseHash("#vpn/zapret"), { view: "bypass", sub: "zapret", param: "", filter: "", legacy: true });
  assert.deepEqual(parseHash("#vpn/tgws"), { view: "bypass", sub: "tgws", param: "", filter: "", legacy: true });
  assert.deepEqual(parseHash("#vpn/openflux"), { view: "bypass", sub: "openflux", param: "", filter: "", legacy: true });
  assert.deepEqual(parseHash("#vpn/servers"), { view: "bypass", sub: "vpn", param: "", filter: "", legacy: true });
  assert.deepEqual(parseHash("#vpn/subs"), { view: "bypass", sub: "vpn", param: "subs", filter: "", legacy: true });
  assert.deepEqual(parseHash("#vpn/Cloud"), { view: "bypass", sub: "vpn", param: "", filter: "Cloud", legacy: true });

  // Direct legacy engine aliases & system/bypass
  assert.deepEqual(parseHash("#zapret"), { view: "bypass", sub: "zapret", param: "", filter: "", legacy: true });
  assert.deepEqual(parseHash("#system/bypass"), { view: "bypass", sub: "zapret", param: "", filter: "", legacy: true });

  // Legacy #lists/*
  assert.deepEqual(parseHash("#lists/logs/tgws"), { view: "system", sub: "logs", param: "tgws", filter: "", legacy: true });
  assert.deepEqual(parseHash("#lists/system"), { view: "system", sub: "router", param: "", filter: "", legacy: true });
  assert.deepEqual(parseHash("#lists/domains/d"), { view: "routes", sub: "d", param: "", filter: "", legacy: true });

  // Canonical #bypass/*, #routes/*, #system/*
  assert.deepEqual(parseHash("#bypass/connections"), { view: "bypass", sub: "connections", param: "", filter: "", legacy: false });
  assert.deepEqual(parseHash("#routes/d"), { view: "routes", sub: "d", param: "", filter: "", legacy: false });
  assert.deepEqual(parseHash("#system/logs/openflux"), { view: "system", sub: "logs", param: "openflux", filter: "", legacy: false });
});

test("buildHash and routeTitle produce canonical URLs and Russian titles", () => {
  assert.equal(buildHash({ view: "dashboard" }), "#dashboard");
  assert.equal(buildHash({ view: "bypass", sub: "vpn" }), "#bypass");
  assert.equal(buildHash({ view: "bypass", sub: "zapret" }), "#bypass/zapret");
  assert.equal(buildHash({ view: "bypass", sub: "connections" }), "#bypass/connections");
  assert.equal(buildHash({ view: "routes", sub: "p" }), "#routes");
  assert.equal(buildHash({ view: "routes", sub: "d" }), "#routes/d");
  assert.equal(buildHash({ view: "system", sub: "router" }), "#system/router");
  assert.equal(buildHash({ view: "system", sub: "logs", param: "sys" }), "#system/logs/sys");

  setBrandName("RouterCtl");
  assert.equal(routeTitle({ view: "dashboard" }), "Главная — RouterCtl");
  assert.equal(routeTitle({ view: "bypass", sub: "zapret" }), "Zapret2 · Обход — RouterCtl");
  assert.equal(routeTitle({ view: "system", sub: "logs" }), "Логи · Система — RouterCtl");
  assert.equal(routeTitle({ view: "dashboard" }, "HomeGW"), "Главная — HomeGW");
});

// ── store.js tests ────────────────────────────────────────────────────────

test("store enforces slice TTL expiry (5s system/logs vs 15s dashboard)", () => {
  let clock = 10_000;
  const st = createStore({ now: () => clock });

  st.set("system", { ram: 176 });
  st.set("logs", { text: "ok" }, { key: "vpn" });
  st.set("dashboard", { mode: "blacklist" });

  assert.equal(st.isFresh("system"), true);
  assert.equal(st.isFresh("logs", "vpn"), true);
  assert.equal(st.isFresh("dashboard"), true);

  clock += 5_000;
  assert.equal(st.isFresh("system"), false);
  assert.equal(st.isFresh("logs", "vpn"), false);
  assert.equal(st.get("system").stale, true);
  assert.equal(st.isFresh("dashboard"), true);

  clock += 10_000;
  assert.equal(st.isFresh("dashboard"), false);
});

test("store cross-slice invalidation clears dependent caches & composite keys", () => {
  const st = createStore({ now: () => 1000 });
  const events = [];
  const unsub = st.subscribe("routeVerdict", (val) => events.push(val));

  st.set("zapret", { running: true });
  st.set("zapretAuto", ["a.com", "b.com"]);
  st.set("dashboard", { mode: "blacklist" });
  st.set("routeVerdict", { domain: "youtube.com", via: "zapret" });
  st.set("logs", "line1", { key: "vpn" });
  st.set("logs", "line2", { key: "sys" });

  // Clearing Zapret2 auto-list invalidates zapret, zapretAuto, dashboard, routeVerdict
  st.invalidateByMutation("zapret.clear_auto");
  assert.equal(st.get("zapret"), null);
  assert.equal(st.get("zapretAuto"), null);
  assert.equal(st.get("dashboard"), null);
  assert.equal(st.get("routeVerdict"), null);
  assert.equal(events.length, 2); // initial set + invalidation null

  // Invalidating "logs" clears all composite log keys
  st.invalidate("logs");
  assert.equal(st.get("logs", "vpn"), null);
  assert.equal(st.get("logs", "sys"), null);
  unsub();
});

test("store dirty-guard and resetAll clear all state cleanly", () => {
  const st = createStore({ now: () => 1000 });
  st.set("dashboard", { ok: true });
  st.set("vpn", { active: "LT" });
  st.ui.logQuery = "timeout";
  st.ui.logErrOnly = true;

  st.setDirty("routes-editor", true);
  assert.equal(st.isDirty(), true);
  assert.equal(st.canReplaceSubtree(null), false);

  st.resetAll();
  assert.equal(st.size(), 0);
  assert.equal(st.isDirty(), false);
  assert.equal(st.canReplaceSubtree(null), true);
  assert.equal(st.ui.logQuery, "");
  assert.equal(st.ui.logErrOnly, false);
});

// ── api.js tests ──────────────────────────────────────────────────────────

test("api.js sends X-API-Version: 2 and unwraps strict v2 { ok, data, meta } envelope", async () => {
  const origFetch = globalThis.fetch;
  let captured = null;
  globalThis.fetch = async (url, opts) => {
    captured = { url, opts };
    return new Response(
      JSON.stringify({ ok: true, data: { mode: "blacklist" }, meta: { ts: 1735000000, rev: "abc123" } }),
      { status: 200, headers: { "Content-Type": "application/json" } },
    );
  };
  try {
    const res = await apiFull("dashboard", { dedupe: false });
    assert.equal(captured.url, "/cgi-bin/api?a=dashboard");
    assert.equal(captured.opts.headers["X-API-Version"], "2");
    assert.deepEqual(res.data, { mode: "blacklist" });
    assert.equal(res.meta.rev, "abc123");

    const data = await api("dashboard", { dedupe: false });
    assert.equal(data.mode, "blacklist");
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("api.js closes open dialogs, resets store, and fires silent/non-silent 401 hooks", async () => {
  const origFetch = globalThis.fetch;
  const origDoc = globalThis.document;
  const closed = [];
  const authEvents = [];

  globalThis.document = {
    querySelectorAll: (sel) => (sel === "dialog[open]" ? [{ close: (r) => closed.push(r) }] : []),
  };
  configureApi({ onUnauthorized: (ev) => authEvents.push(ev) });
  store.set("dashboard", { mode: "all" });

  globalThis.fetch = async () =>
    new Response(
      JSON.stringify({ ok: false, error: { code: "UNAUTHORIZED", message: "Требуется вход" } }),
      { status: 401, headers: { "Content-Type": "application/json" } },
    );

  try {
    await assert.rejects(
      () => api("dashboard", { silentAuth: true, dedupe: false }),
      (err) => err instanceof ApiError && err.status === 401 && err.isUnauthorized,
    );
    assert.deepEqual(closed, ["auth"]);
    assert.equal(store.size(), 0);
    assert.deepEqual(authEvents[0], { silent: true, message: "" });

    await assert.rejects(() => api("dashboard", { silentAuth: false, dedupe: false }), ApiError);
    assert.equal(authEvents[1].silent, false);
    assert.ok(authEvents[1].message.includes("Сессия истекла"));
  } finally {
    globalThis.fetch = origFetch;
    globalThis.document = origDoc;
    configureApi({ onUnauthorized: null, onRateLimit: null });
  }
});

test("api.js handles HTTP 429 Retry-After backoff and POST cross-slice invalidation", async () => {
  const origFetch = globalThis.fetch;
  let rateLimitMs = 0;
  configureApi({ onRateLimit: (ms) => (rateLimitMs = ms) });

  try {
    globalThis.fetch = async () =>
      new Response(
        JSON.stringify({ ok: false, error: { code: "RATE_LIMITED", message: "Слишком часто" } }),
        { status: 429, headers: { "Content-Type": "application/json", "Retry-After": "3" } },
      );

    await assert.rejects(
      () => api("vpn.overview", { dedupe: false }),
      (err) => err instanceof ApiError && err.status === 429 && err.retryAfter === 3000,
    );
    assert.equal(rateLimitMs, 3000);

    // POST triggers automatic cross-slice store invalidation
    store.set("vpn", { active: "LT" });
    store.set("dashboard", { mode: "blacklist" });
    globalThis.fetch = async () =>
      new Response(JSON.stringify({ ok: true, data: { switched: true }, meta: { ts: 1 } }), { status: 200 });

    const out = await post("vpn.select", { tag: "DE" });
    assert.equal(out.switched, true);
    assert.equal(store.get("vpn"), null);
    assert.equal(store.get("dashboard"), null);
  } finally {
    globalThis.fetch = origFetch;
    configureApi({ onRateLimit: null });
    clearPollerPause();
  }
});

// ── poller.js tests ───────────────────────────────────────────────────────

test("poller.js executes ticks and stops immediately on AbortSignal", async () => {
  clearPollerPause();
  const ctrl = new AbortController();
  let ticks = 0;
  const p = createPoller(
    () => {
      ticks++;
      if (ticks >= 2) ctrl.abort();
    },
    10,
    { signal: ctrl.signal, immediate: true, pauseWhenHidden: false },
  );
  p.start();
  await new Promise((r) => setTimeout(r, 80));
  assert.equal(ticks, 2);
  assert.equal(p.isRunning(), false);
});

// ── Regression tests (v-fe #215 P0/P1 findings) ───────────────────────────

test("api.js aborts mid-body res.json() without mutating store and rejects non-JSON 200", async () => {
  const origFetch = globalThis.fetch;
  store.set("vpn", { active: "LT" });
  const ctrl = new AbortController();

  try {
    // 1. Abort while reading body must throw ABORTED and NOT invalidate store
    globalThis.fetch = async () => ({
      ok: true,
      status: 200,
      headers: new Headers(),
      json: () =>
        new Promise((_, reject) => {
          ctrl.abort();
          reject(new DOMException("Aborted", "AbortError"));
        }),
    });

    await assert.rejects(
      () => post("vpn.select", { tag: "DE" }, { signal: ctrl.signal }),
      (err) => err instanceof ApiError && err.isAbort && err.code === "ABORTED",
    );
    assert.deepEqual(store.getData("vpn"), { active: "LT" });

    // 2. Non-JSON 200 HTML error page must reject with INVALID_JSON instead of { ok: true, data: null }
    globalThis.fetch = async () =>
      new Response("<html>502 Bad Gateway</html>", {
        status: 200,
        headers: { "Content-Type": "text/html" },
      });

    await assert.rejects(
      () => api("dashboard", { dedupe: false }),
      (err) => err instanceof ApiError && err.code === "INVALID_JSON",
    );
  } finally {
    globalThis.fetch = origFetch;
    store.resetAll();
  }
});

test("router.stop() detaches history listeners and calls onExit (prevents login fetch & dirty deadlock)", async () => {
  const origWin = globalThis.window;
  const origLoc = globalThis.location;
  const origHist = globalThis.history;
  const origDoc = globalThis.document;

  const listeners = new Map();
  const mockLoc = { hash: "#routes" };
  globalThis.window = {
    addEventListener: (ev, fn) => {
      if (!listeners.has(ev)) listeners.set(ev, new Set());
      listeners.get(ev).add(fn);
    },
    removeEventListener: (ev, fn) => listeners.get(ev)?.delete(fn),
  };
  globalThis.location = mockLoc;
  globalThis.history = {
    pushState: (_s, _t, h) => {
      mockLoc.hash = h;
    },
    replaceState: (_s, _t, h) => {
      mockLoc.hash = h;
    },
  };
  globalThis.document = {
    title: "",
    querySelectorAll: () => [],
  };

  let navCalls = 0;
  let exitCalls = 0;
  try {
    const r = createRouter({
      onNavigate: async () => {
        navCalls++;
      },
      onExit: () => {
        exitCalls++;
      },
    });
    await r.start({ silentAuth: true });
    assert.equal(navCalls, 1);
    assert.equal(exitCalls, 1);

    // Browser Back triggers onExit so dirty editor is destroyed before target renders
    mockLoc.hash = "#dashboard";
    for (const fn of [...(listeners.get("hashchange") || [])]) fn();
    await new Promise((res) => setTimeout(res, 10));
    assert.equal(navCalls, 2);
    assert.equal(exitCalls, 2);

    // After stop() (e.g. on #login), hashchange/popstate must NOT trigger navigation
    r.stop();
    assert.equal(exitCalls, 3);
    assert.equal(listeners.get("popstate")?.size || 0, 0);
    assert.equal(listeners.get("hashchange")?.size || 0, 0);

    mockLoc.hash = "#bypass";
    for (const fn of [...(listeners.get("hashchange") || [])]) fn();
    assert.equal(navCalls, 2);
  } finally {
    globalThis.window = origWin;
    globalThis.location = origLoc;
    globalThis.history = origHist;
    globalThis.document = origDoc;
  }
});

test("confirmDlg() re-entrancy ignores stale async close from Call #1 while Call #2 stays open", async () => {
  const origDoc = globalThis.document;
  const origRaf = globalThis.requestAnimationFrame;

  const makeEl = () => ({ textContent: "", className: "", focus() {} });
  const closeListeners = new Set();
  const mockDlg = {
    open: false,
    returnValue: "",
    querySelector: () => makeEl(),
    addEventListener: (ev, fn) => {
      if (ev === "close") closeListeners.add(fn);
    },
    removeEventListener: (ev, fn) => {
      if (ev === "close") closeListeners.delete(fn);
    },
    showModal() {
      this.open = true;
    },
    close(val = "") {
      this.open = false;
      this.returnValue = val;
      // Mirror WHATWG HTML spec: native dialog "close" event fires asynchronously!
      queueMicrotask(() => {
        for (const fn of [...closeListeners]) fn();
      });
    },
  };

  const els = {
    "d-cf": mockDlg,
    "dc-ok": makeEl(),
    "dc-t": makeEl(),
    "dc-m": makeEl(),
    toasts: null,
  };
  globalThis.document = {
    getElementById: (id) => els[id] || null,
    querySelectorAll: () => [],
  };
  globalThis.requestAnimationFrame = () => 0;

  try {
    const p1 = confirmDlg("Prompt 1", "First");
    // Synchronously re-enter while Call #1 is still open
    const p2 = confirmDlg("Prompt 2", "Second");

    // Call #1 resolves false immediately
    assert.equal(await p1, false);
    // Let Call #1's async close event flush — Call #2 MUST remain pending & open!
    let p2Settled = false;
    p2.then(() => {
      p2Settled = true;
    });
    await new Promise((res) => setTimeout(res, 15));
    assert.equal(mockDlg.open, true);
    assert.equal(p2Settled, false);

    // User confirms Call #2 -> resolves true
    mockDlg.close("ok");
    assert.equal(await p2, true);
  } finally {
    globalThis.document = origDoc;
    globalThis.requestAnimationFrame = origRaf;
  }
});

test("runAsyncJob aborts cleanly without leaking listeners and surfaces cancelled status", async () => {
  const origFetch = globalThis.fetch;
  let polls = 0;
  globalThis.fetch = async (url) => {
    if (String(url).includes("a=jobs.start")) {
      return new Response(
        JSON.stringify({ ok: true, data: { job: { status: "running", progress: { done: 0, total: 2 } } }, meta: { ts: 1 } }),
        { status: 202, headers: { "Content-Type": "application/json" } },
      );
    }
    polls++;
    const st = polls >= 2 ? "cancelled" : "running";
    return new Response(
      JSON.stringify({ ok: true, data: { job: { status: st } }, meta: { ts: 2 } }),
      { status: 200, headers: { "Content-Type": "application/json" } },
    );
  };
  try {
    // 1. Cancelled status returns job with status === "cancelled"
    const res = await runAsyncJob("vpn.ping", {}, { intervalMs: 10 });
    assert.equal(res.status, "cancelled");
    assert.equal(polls, 2);

    // 2. AbortController cancels immediately during waitStep
    polls = 0;
    const ctrl = new AbortController();
    const p = runAsyncJob("vpn.ping", {}, { signal: ctrl.signal, intervalMs: 200 });
    setTimeout(() => ctrl.abort(), 15);
    await assert.rejects(() => p, (err) => err instanceof ApiError && err.isAbort);
    assert.equal(polls, 0);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("patchKeyedList reuses existing DOM nodes in place and removes deleted keys", () => {
  const makeNode = (id) => ({ id, parentNode: null, nextSibling: null, prev: null, val: 0, remove() { this.parentNode?._remove(this); } });
  const container = {
    _kids: [],
    get firstChild() { return this._kids[0] || null; },
    _syncLinks() {
      this._kids.forEach((n, i) => {
        n.parentNode = this;
        n.nextSibling = this._kids[i + 1] || null;
      });
    },
    _remove(node) {
      const i = this._kids.indexOf(node);
      if (i >= 0) this._kids.splice(i, 1);
      node.parentNode = null;
      node.nextSibling = null;
      this._syncLinks();
    },
    insertBefore(node, ref) {
      if (node.parentNode === this) this._remove(node);
      const idx = ref ? this._kids.indexOf(ref) : this._kids.length;
      this._kids.splice(idx < 0 ? this._kids.length : idx, 0, node);
      this._syncLinks();
    },
  };

  let created = 0;
  const create = (item) => { created++; const n = makeNode(item.id); n.val = item.v; return n; };
  const update = (node, item) => { node.val = item.v; };

  const first = patchKeyedList(container, [{ id: "a", v: 1 }, { id: "b", v: 2 }], (x) => x.id, create, update);
  assert.equal(created, 2);
  const nodeA = first[0];
  const nodeB = first[1];

  // Reorder + update + add + remove
  const second = patchKeyedList(container, [{ id: "b", v: 20 }, { id: "c", v: 30 }], (x) => x.id, create, update);
  assert.equal(created, 3);
  assert.equal(second[0], nodeB);
  assert.equal(nodeB.val, 20);
  assert.equal(nodeA.parentNode, null);
  assert.deepEqual(container._kids.map((n) => n.id), ["b", "c"]);
});

test("router.refresh() re-syncs from location.hash after history.replaceState (#routes/d <-> #routes)", async () => {
  const origWin = globalThis.window;
  const origLoc = globalThis.location;
  const origHist = globalThis.history;
  const origDoc = globalThis.document;

  const seen = [];
  globalThis.window = { addEventListener() {}, removeEventListener() {} };
  globalThis.location = { hash: "#routes/d" };
  globalThis.history = {
    replaceState: (_s, _t, u) => { globalThis.location.hash = u; },
    pushState: (_s, _t, u) => { globalThis.location.hash = u; },
  };
  globalThis.document = { title: "", querySelectorAll: () => [] };

  try {
    const r = createRouter({ onNavigate: async (route) => seen.push(`${route.view}:${route.sub}`) });
    await r.start();
    assert.deepEqual(seen, ["routes:d"]);
    assert.equal(globalThis.location.hash, "#routes/d");

    // Simulate routes.js switchList("p") updating URL via history.replaceState
    globalThis.history.replaceState(null, "", "#routes");
    await r.refresh();
    assert.deepEqual(seen, ["routes:d", "routes:"]);
    assert.equal(globalThis.location.hash, "#routes");

    // Reverse direction: switchList("d") -> #routes/d -> refresh() stays on #routes/d
    globalThis.history.replaceState(null, "", "#routes/d");
    await r.refresh();
    assert.deepEqual(seen, ["routes:d", "routes:", "routes:d"]);
    assert.equal(globalThis.location.hash, "#routes/d");
    r.stop();
  } finally {
    globalThis.window = origWin;
    globalThis.location = origLoc;
    globalThis.history = origHist;
    globalThis.document = origDoc;
  }
});

// ── Portable release tests (LuCI URL guard, profiles, empty-state safety) ─

test("isSafeLuciUrl accepts https and RFC1918/local http, rejects unsafe & public http", () => {
  // Valid HTTPS URLs
  assert.equal(isSafeLuciUrl("https://router.example.com/"), true);
  assert.equal(isSafeLuciUrl("https://192.168.1.1:8443/cgi-bin/luci"), true);
  assert.equal(isSafeLuciUrl("  https://luci.my-domain.org/  "), true);

  // Valid RFC1918 / LAN HTTP URLs
  assert.equal(isSafeLuciUrl("http://192.168.1.1/"), true);
  assert.equal(isSafeLuciUrl("http://192.168.88.1:8080/cgi-bin/luci"), true); // privacy-allow: test-ip
  assert.equal(isSafeLuciUrl("http://10.0.0.1/"), true);
  assert.equal(isSafeLuciUrl("http://172.16.0.1/"), true); // privacy-allow: test-ip
  assert.equal(isSafeLuciUrl("http://172.31.255.1/"), true); // privacy-allow: test-ip
  assert.equal(isSafeLuciUrl("http://127.0.0.1/"), true);
  assert.equal(isSafeLuciUrl("http://routerctl.local/"), true);
  assert.equal(isSafeLuciUrl("http://openwrt.lan/"), true);

  // Rejected: public HTTP, non-RFC1918 HTTP, XSS schemes, credentials, invalid
  assert.equal(isSafeLuciUrl("http://public-site.com/"), false);
  assert.equal(isSafeLuciUrl("http://8.8.8.8/"), false);
  assert.equal(isSafeLuciUrl("http://172.32.0.1/"), false); // privacy-allow: test-ip
  assert.equal(isSafeLuciUrl("http://192.169.1.1/"), false); // privacy-allow: test-ip
  assert.equal(isSafeLuciUrl("http://admin:pass@192.168.1.1/"), false);
  assert.equal(isSafeLuciUrl("javascript:alert(1)"), false);
  assert.equal(isSafeLuciUrl("JAVASCRIPT:alert(1)"), false);
  assert.equal(isSafeLuciUrl("data:text/html,<script>alert(1)</script>"), false);
  assert.equal(isSafeLuciUrl("ftp://192.168.1.1/"), false);
  assert.equal(isSafeLuciUrl("//evil.example.com/"), false);
  assert.equal(isSafeLuciUrl(""), false);
  assert.equal(isSafeLuciUrl(null), false);
  assert.equal(isSafeLuciUrl(undefined), false);
});

test("isFeatureOn handles minimal/standard/full profiles, installed=false, and defaults", () => {
  const minimal = { zapret: false, tgws: false, openflux: false };
  const standard = { zapret: true, tgws: true, openflux: false };
  const full = { zapret: true, tgws: true, openflux: true };

  assert.equal(isFeatureOn("zapret", null, minimal), false);
  assert.equal(isFeatureOn("tgws", null, minimal), false);
  assert.equal(isFeatureOn("openflux", null, minimal), false);

  assert.equal(isFeatureOn("zapret", null, standard), true);
  assert.equal(isFeatureOn("tgws", null, standard), true);
  assert.equal(isFeatureOn("openflux", null, standard), false);

  assert.equal(isFeatureOn("openflux", null, full), true);
  assert.equal(isFeatureOn("zapret", { installed: false }, full), false);
  assert.equal(isFeatureOn("tgws", { available: false }, full), false);
  assert.equal(isFeatureOn("zapret", {}, null), true);
});

test("setBrandName updates routeTitle dynamically and falls back to RouterCtl", () => {
  try {
    setBrandName("MyOpenWrt");
    assert.equal(routeTitle({ view: "dashboard" }), "Главная — MyOpenWrt");
    assert.equal(routeTitle({ view: "system", sub: "router" }), "Роутер · Система — MyOpenWrt");
    setBrandName("   ");
    assert.equal(routeTitle({ view: "routes" }), "Маршруты — RouterCtl");
  } finally {
    setBrandName("RouterCtl");
  }
});

test("views render clean empty initial state and minimal profile without TypeErrors", async () => {
  const origDoc = globalThis.document;
  const origWin = globalThis.window;

  function mkMockNode(tag = "div") {
    const attrs = new Map();
    const classes = new Set();
    const node = {
      tagName: String(tag).toUpperCase(),
      nodeType: 1,
      children: [],
      _text: "",
      parentNode: null,
      nextSibling: null,
      hidden: false,
      disabled: false,
      checked: false,
      value: "",
      options: [],
      dataset: {},
      classList: {
        add: (...cs) => cs.forEach((c) => classes.add(c)),
        remove: (...cs) => cs.forEach((c) => classes.delete(c)),
        toggle: (c, f) => (f === undefined ? (classes.has(c) ? classes.delete(c) : classes.add(c)) : f ? classes.add(c) : classes.delete(c)),
        contains: (c) => classes.has(c),
      },
      get className() { return [...classes].join(" "); },
      set className(v) { classes.clear(); String(v || "").split(/\s+/).filter(Boolean).forEach((c) => classes.add(c)); },
      get textContent() { return this._text + this.children.map((c) => (typeof c === "string" ? c : c.textContent)).join(""); },
      set textContent(v) { this.children = []; this._text = String(v ?? ""); },
      get firstChild() { return this.children[0] || null; },
      setAttribute(k, v) { attrs.set(k, String(v)); if (k === "class") this.className = v; },
      getAttribute(k) { return attrs.has(k) ? attrs.get(k) : null; },
      removeAttribute(k) { attrs.delete(k); },
      addEventListener() {},
      removeEventListener() {},
      focus() {},
      contains() { return false; },
      _sync() {
        this.children.forEach((c, i) => {
          if (c && typeof c === "object") {
            c.parentNode = this;
            c.nextSibling = this.children[i + 1] || null;
          }
        });
      },
      append(...nodes) {
        for (const n of nodes) {
          if (n == null) continue;
          if (n.tagName === "#FRAGMENT") this.children.push(...n.children);
          else this.children.push(n);
        }
        this._sync();
      },
      replaceChildren(...nodes) {
        this.children = [];
        this._text = "";
        this.append(...nodes);
      },
      insertBefore(n, ref) {
        const idx = ref ? this.children.indexOf(ref) : this.children.length;
        this.children.splice(idx < 0 ? this.children.length : idx, 0, n);
        this._sync();
      },
      remove() {
        if (!this.parentNode) return;
        const i = this.parentNode.children.indexOf(this);
        if (i >= 0) this.parentNode.children.splice(i, 1);
        this.parentNode._sync();
        this.parentNode = null;
      },
      querySelector(sel) { return this.querySelectorAll(sel)[0] || null; },
      querySelectorAll(sel) {
        const out = [];
        const walk = (n) => {
          for (const c of n.children) {
            if (!c || typeof c !== "object") continue;
            const match =
              (sel.startsWith(".") && c.classList.contains(sel.slice(1))) ||
              (sel === "a" && c.tagName === "A") ||
              (sel === "button" && c.tagName === "BUTTON") ||
              (sel.includes(">") && c.classList.contains(sel.split(">").pop().trim().replace(/^\./, "")));
            if (match) out.push(c);
            walk(c);
          }
        };
        walk(this);
        return out;
      },
    };
    return node;
  }

  globalThis.document = {
    createElement: (tag) => mkMockNode(tag),
    createElementNS: (_ns, tag) => mkMockNode(tag),
    createDocumentFragment: () => mkMockNode("#FRAGMENT"),
    getElementById: () => null,
    querySelector: () => null,
    querySelectorAll: () => [],
    addEventListener() {},
    removeEventListener() {},
    hidden: false,
  };
  globalThis.window = { addEventListener() {}, removeEventListener() {} };

  const ctrl = new AbortController();
  const ctx = {
    signal: ctrl.signal,
    navigate() {},
    refresh() {},
    openTroubleshooter() {},
    syncChrome() {},
    setActiveEditor() {},
    onLogout() {},
  };

  try {
    const [{ renderDashboard }, { renderVpn }, { renderZapret }, { renderTgws }, { renderOpenflux }, { renderBypassHub }, { renderSystem }, { renderRoutes }, { renderConnections }] = await Promise.all([
      import("../src/js/views/dashboard.js"),
      import("../src/js/views/vpn.js"),
      import("../src/js/views/zapret.js"),
      import("../src/js/views/tgws.js"),
      import("../src/js/views/openflux.js"),
      import("../src/js/views/bypass-hub.js"),
      import("../src/js/views/system.js"),
      import("../src/js/views/routes.js"),
      import("../src/js/views/connections.js"),
    ]);

    store.resetAll();
    const minimalFeats = { zapret: false, tgws: false, openflux: false };
    store.ui.features = minimalFeats;
    store.ui.profile = "minimal";

    // 1. Dashboard with 0 servers, 0 subs, 0 devices, minimal profile
    const cDash = mkMockNode("main");
    renderDashboard(cDash, { mode: "blacklist", server_count: 0, sub_count: 0, devices: [], features: minimalFeats, profile: "minimal" }, ctx);
    assert.ok(cDash.textContent.includes("Добавьте VPN-подписку или ссылку VLESS/HY2"));

    // 2. VPN with 0 subscriptions & 0 servers -> friendly empty state + Подписка button
    const cVpn = mkMockNode("div");
    renderVpn(cVpn, { groups: [], subscriptions: [], running: false }, { view: "bypass", sub: "vpn" }, ctx);
    assert.ok(cVpn.textContent.includes("Добавьте VPN-подписку или ссылку VLESS/HY2"));
    assert.ok(cVpn.querySelectorAll("button").some((b) => b.textContent.includes("Подписка")));

    // 3. Minimal profile disables Zapret2, TGWS, OpenFlux gracefully (incl. tgws instance_profile)
    for (const [fn, name, payload] of [
      [renderZapret, "Zapret2", { installed: false, profile: "minimal", features: minimalFeats }],
      [renderTgws, "TGWS", { installed: false, profile: "auto", instance_profile: "minimal", features: minimalFeats }],
      [renderOpenflux, "OpenFlux", { installed: false, profile: "minimal", features: minimalFeats }],
    ]) {
      const c = mkMockNode("div");
      fn(c, payload, ctx);
      assert.ok(c.textContent.includes("Не установлен (профиль minimal)"), `${name} should show minimal profile notice`);
    }

    // 4. BypassHub on minimal hides optional tabs cleanly
    const cHub = mkMockNode("main");
    renderBypassHub(cHub, { view: "bypass", sub: "vpn" }, { groups: [], subscriptions: [], features: minimalFeats }, ctx);
    assert.ok(!cHub.textContent.includes("Zapret2"));
    assert.ok(!cHub.textContent.includes("OpenFlux"));

    // 5. System view hides LuCI button when luci_url is empty, shows when valid LAN HTTP
    const cSysEmpty = mkMockNode("main");
    renderSystem(cSysEmpty, { view: "system", sub: "router" }, { luci_url: "", features: minimalFeats }, ctx);
    assert.equal(cSysEmpty.querySelectorAll("a").filter((a) => a.textContent.includes("OpenWrt LuCI")).length, 0);

    const cSysLan = mkMockNode("main");
    renderSystem(cSysLan, { view: "system", sub: "router" }, { luci_url: "http://192.168.1.1/", features: minimalFeats }, ctx);
    const luciLinks = cSysLan.querySelectorAll("a").filter((a) => a.textContent.includes("OpenWrt LuCI"));
    assert.equal(luciLinks.length, 1);
    assert.equal(luciLinks[0].getAttribute("href"), "http://192.168.1.1/");

    // 6. Routes & Connections empty payloads do not throw
    const cRoutes = mkMockNode("main");
    renderRoutes(cRoutes, { view: "routes" }, {}, ctx);
    const cConns = mkMockNode("div");
    renderConnections(cConns, {}, ctx);

    // 7. Cold reload on #bypass and #system/logs/vpn: re-render drops disabled tabs once features arrive
    store.resetAll();
    const coldHub = mkMockNode("main");
    const coldLogs = mkMockNode("main");
    renderBypassHub(coldHub, { view: "bypass", sub: "vpn" }, { groups: [], subscriptions: [] }, ctx);
    renderSystem(coldLogs, { view: "system", sub: "logs", param: "vpn" }, { text: "" }, ctx);
    assert.ok(coldHub.textContent.includes("Zapret2"));
    assert.ok(coldLogs.textContent.includes("OpenFlux"));

    // Simulate idle dashboard hydration arriving with minimal features
    assert.equal(shouldRehydrate({ view: "bypass", sub: "vpn" }, minimalFeats), true);
    assert.equal(shouldRehydrate({ view: "system", sub: "logs", param: "vpn" }, minimalFeats), true);
    assert.equal(shouldRehydrate({ view: "system", sub: "router" }, minimalFeats), false);
    assert.equal(shouldRehydrate({ view: "routes" }, minimalFeats), false);
    assert.equal(shouldRehydrate({ view: "bypass", sub: "vpn" }, { zapret: true, tgws: true, openflux: true }), false);

    store.ui.features = minimalFeats;
    store.ui.profile = "minimal";
    renderBypassHub(coldHub, { view: "bypass", sub: "vpn" }, { groups: [], subscriptions: [] }, ctx);
    renderSystem(coldLogs, { view: "system", sub: "logs", param: "vpn" }, { text: "" }, ctx);
    assert.ok(!coldHub.textContent.includes("Zapret2"));
    assert.ok(!coldHub.textContent.includes("TGWS"));
    assert.ok(!coldHub.textContent.includes("OpenFlux"));
    assert.ok(!coldLogs.textContent.includes("Zapret2"));
    assert.ok(!coldLogs.textContent.includes("TGWS"));
    assert.ok(!coldLogs.textContent.includes("OpenFlux"));
  } finally {
    ctrl.abort();
    store.resetAll();
    globalThis.document = origDoc;
    globalThis.window = origWin;
  }
});
