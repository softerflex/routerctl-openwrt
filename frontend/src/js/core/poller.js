const activePollers = new Set();
let globalPauseUntil = 0;
let listenersBound = false;

const isEnvPaused = () => (typeof document !== "undefined" && document.hidden) || (typeof navigator !== "undefined" && navigator.onLine === false);
const syncAll = () => activePollers.forEach((p) => p._sync());

export function pauseAllPollers(ms) {
  const wait = Math.max(1000, Math.min(60_000, +ms || 5000));
  globalPauseUntil = Math.max(globalPauseUntil, Date.now() + wait);
  activePollers.forEach((p) => p._resched(wait));
}

export function clearPollerPause() {
  globalPauseUntil = 0;
  syncAll();
}

export function createPoller(fn, intervalMs, { signal, maxTicks = Infinity, immediate = false, pauseWhenHidden = true } = {}) {
  if (!listenersBound && typeof window !== "undefined") {
    listenersBound = true;
    document.addEventListener("visibilitychange", syncAll);
    window.addEventListener("online", syncAll);
    window.addEventListener("offline", syncAll);
  }
  let tid = null;
  let running = false;
  let inFlight = false;
  let ticks = 0;
  const clr = () => (tid != null && clearTimeout(tid), (tid = null));
  const stop = () => ((running = false), clr(), activePollers.delete(h));

  const sched = (ov) => {
    clr();
    if (!running || signal?.aborted || ticks >= maxTicks) return stop();
    if (pauseWhenHidden && isEnvPaused()) return;
    tid = setTimeout(tick, Math.max(ov ?? intervalMs, Math.max(0, globalPauseUntil - Date.now())));
  };

  const tick = async () => {
    clr();
    if (!running || signal?.aborted || inFlight || (pauseWhenHidden && isEnvPaused())) return;
    const b = globalPauseUntil - Date.now();
    if (b > 0) return sched(b);
    inFlight = true;
    ticks++;
    try {
      if ((await fn(signal)) === false) return stop();
    } catch {} finally {
      inFlight = false;
    }
    sched();
  };

  const h = {
    start: () => (running || signal?.aborted ? h : ((running = true), (ticks = 0), activePollers.add(h), immediate ? tick() : sched(), h)),
    stop,
    triggerNow: () => running && !signal?.aborted && (clr(), tick()),
    isRunning: () => running,
    _sync: () => running && !signal?.aborted && (pauseWhenHidden && isEnvPaused() ? clr() : tid == null && !inFlight && sched(200)),
    _resched: (ms) => running && !signal?.aborted && sched(ms),
  };

  if (signal) signal.aborted ? stop() : signal.addEventListener("abort", stop, { once: true });
  return h;
}