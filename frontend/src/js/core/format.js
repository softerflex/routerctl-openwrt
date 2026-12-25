export const LOC = "ru-RU";
export const NB = "\u00a0";

const mkNf = (d) => new Intl.NumberFormat(LOC, d ? { maximumFractionDigits: d } : undefined);
const NF = mkNf();
const NF1 = mkNf(1);
const NF2 = mkNf(2);
const DF = new Intl.DateTimeFormat(LOC, { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" });

export const fi = (n) => NF.format(Math.round(+n || 0));
export const f1 = (n) => NF1.format(+n || 0);
export const f2 = (n) => NF2.format(+n || 0);
export const fmbps = (m) => `${NF1.format(+m || 0)}${NB}Мбит/с`;
export const fms = (ms) => `${fi(ms)}${NB}мс`;
export const fmtPriority = (n) => `P${Math.round(+n || 0)}`;

export function fmtSpeed(bps) {
  const v = Math.max(0, +bps || 0);
  if (v < 1024) return `${fi(v)}${NB}Б/с`;
  return v < 1048576 ? `${NF1.format(v / 1024)}${NB}КБ/с` : `${NF1.format(v / 1048576)}${NB}МБ/с`;
}

const UNITS = ["Б", "КБ", "МБ", "ГБ", "ТБ"];

export function fb(bytes) {
  let v = +bytes || 0;
  let i = 0;
  while (v >= 1024 && i < 3) ((v /= 1024), i++);
  return `${i ? (i < 3 ? NF1 : NF2).format(v) : fi(v)}${NB}${UNITS[i]}`;
}

export function fmtFlash(s) {
  const m = /^(\d+(?:[.,]\d+)?)\s*([KMGT]?)(?:i?B)?$/i.exec(String(s || "").trim());
  if (!m) return s ? String(s) : "—";
  const ui = "KMGT".indexOf(m[2].toUpperCase()) + 1;
  return `${(ui >= 3 ? NF2 : NF1).format(parseFloat(m[1].replace(",", ".")))}${NB}${UNITS[ui]}`;
}

export const fmtFlashFull = (avail, pct) => `свободно ${fmtFlash(avail)} (занято ${String(pct ?? "0").replace(/%/g, "").trim()}%)`;

export function fmtRam(usedMb, totalMb, availMb) {
  const tot = +totalMb || 0;
  return `${fi(usedMb != null ? +usedMb : Math.max(0, tot - (+availMb || 0)))} / ${fi(tot)}${NB}МБ`;
}

export const fd = (ts) => (!ts ? "" : +ts > 1e9 ? DF.format(new Date(+ts * 1e3)) : String(ts));

export function fmtUp(sec) {
  const s = Math.floor(+sec || 0);
  if (s <= 0) return "";
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (d > 0) return `${fi(d)}${NB}д ${fi(h)}${NB}ч`;
  if (h > 0) return `${fi(h)}${NB}ч ${fi(m)}${NB}м`;
  return m > 0 ? `${fi(m)}${NB}м` : `${fi(s)}${NB}с`;
}

export function plur(n, one, few, many) {
  const a = Math.abs(Math.round(+n || 0)) % 100;
  const b = a % 10;
  return a > 10 && a < 20 ? many : b === 1 ? one : b >= 2 && b <= 4 ? few : many;
}

export const noAnsi = (s) => String(s || "").replace(/\x1b\[[0-9;]*[a-zA-Z]/g, "");

export const locNet = (s) =>
  String(s || "—")
    .replace(/\bdown\b/gi, "не подключён")
    .replace(/\b(\d+)\s*([MG])b\/s\b/gi, (_, n, u) => `${n}${NB}${u.toUpperCase() === "G" ? "Г" : "М"}бит/с`);

const RE_FLAG_LEAD = /^([\u{1F1E6}-\u{1F1FF}])([\u{1F1E6}-\u{1F1FF}])\s*(.*)$/u;
const RE_ALL_EMOJI = /[\u{1F1E6}-\u{1F1FF}\u{1F300}-\u{1FAFF}\u{2600}-\u{27BF}\u{2300}-\u{23FF}\u{2B00}-\u{2BFF}\uFE0F\u200D\u20E3]+/gu;

export function parseTag(raw) {
  const s = String(raw || "").trim();
  const m = RE_FLAG_LEAD.exec(s);
  const cc = m ? String.fromCharCode(m[1].codePointAt(0) - 127397, m[2].codePointAt(0) - 127397) : "";
  const clean = (m ? m[3] : s).replace(RE_ALL_EMOJI, " ").replace(/\s+/g, " ").trim();
  return { cc, name: clean || s.replace(RE_ALL_EMOJI, "").trim() || s, raw: s };
}

export const fmtOpt = (raw) => {
  const p = parseTag(raw);
  return p.cc ? `${p.cc} · ${p.name}` : p.name;
};

export const normDom = (raw) =>
  String(raw || "").toLowerCase().trim().replace(/^[a-z][a-z0-9+.-]*:\/\//, "").split(/[/?#]/)[0].replace(/:\d+$/, "").replace(/^www\.|\.+$/g, "");

export const parseLines = (txt) => String(txt || "").split(/[\r\n,;]+/).flatMap((x) => x.trim().split(/\s+/)).filter(Boolean);

export function isSafeTgLink(raw) {
  const s = typeof raw === "string" ? raw.trim() : "";
  if (!/^tg:\/\/proxy\?[A-Za-z0-9._~%!$&'()*+,;=:@/?-]+$/i.test(s)) return false;
  const p = new URLSearchParams(s.slice(s.indexOf("?") + 1));
  const [srv, ps, sec] = ["server", "port", "secret"].map((k) => (p.get(k) || "").trim());
  const port = +ps;
  return /^[A-Za-z0-9.-]+$/.test(srv) && /^\d{1,5}$/.test(ps) && port >= 1 && port <= 65535 && /^[A-Za-z0-9_-]{8,512}$/.test(sec);
}

const RE_URL = /^https?:\/\/[^\s<>"{}|\\^`]+$/i;
export const isSafeHttpsUrl = (raw) => typeof raw === "string" && /^https:/i.test(raw.trim()) && RE_URL.test(raw.trim());

const RE_LAN = /^(?:localhost|.+\.(?:local|lan)|(?:10|127)(?:\.\d+){3}|(?:192\.168|172\.(?:1[6-9]|2\d|3[01]))(?:\.\d+){2})$/i;

export function isSafeLuciUrl(raw) {
  const s = typeof raw === "string" ? raw.trim() : "";
  if (!RE_URL.test(s)) return false;
  try {
    const u = new URL(s);
    return !u.username && !u.password && !!u.hostname && (u.protocol === "https:" || RE_LAN.test(u.hostname));
  } catch {
    return false;
  }
}

export const OPT_ENGINES = ["zapret", "tgws", "openflux"];

export const isFeatureOn = (k, s, fb) =>
  s?.installed !== false && s?.available !== false && (s?.features || fb?.features || fb)?.[k] !== false;

export const shouldRehydrate = (r, f) =>
  !!(f && (r?.view === "bypass" || (r?.view === "system" && r?.sub === "logs")) && OPT_ENGINES.some((k) => f[k] === false));

const LOG_NOISE = /client connection lost|context canceled|use of closed network connection|\bEOF\b/i;
const LOG_ERR = /(err|fail|fatal|crit|panic|cannot|refused|dns.*timeout|status [45]\d\d|ошиб)/i;
const LOG_WRN = /(warn|timeout|retry|retrying|reconnect|degrad|предупр)/i;
export const isLogError = (l) => !LOG_NOISE.test(l) && LOG_ERR.test(l);
export const isLogWarn = (l) => !LOG_NOISE.test(l) && !LOG_ERR.test(l) && LOG_WRN.test(l);

export const MODES = [
  ["all", "Весь трафик через VPN", "Без исключений"],
  ["blacklist", "Кроме «Напрямую»", "Всё через VPN, кроме списка"],
  ["whitelist", "Только «В VPN»", "Только домены из списка"],
  ["direct", "Всё напрямую", "Без VPN"],
];

export const mName = (m) => MODES.find((x) => x[0] === m)?.[1] || m || "—";
export const mShort = (m) => (m === "all" ? "Весь через VPN" : mName(m));

const DN = Object.fromEntries(
  "sing-box|VPN (sing-box);nfqws2|Zapret2 (nfqws2);tg-ws-proxy|TGWS (tg-ws-proxy);openflux|OpenFlux;nginx|Веб-сервер (nginx);uhttpd|Панель (uhttpd);dnsmasq|DNS / DHCP (dnsmasq)"
    .split(";")
    .map((s) => s.split("|")),
);
export const daemonName = (raw) => {
  const k = String(raw || "").toLowerCase();
  return DN[{ vpn: "sing-box", zapret: "nfqws2", tgws: "tg-ws-proxy" }[k] || k] || String(raw || "—");
};

export const LOG_SOURCE_LABELS = "vpn:VPN:1|zapret:Zapret2:1|tgws:TGWS:1|openflux:OpenFlux:1|panel:Панель:|sys:Система:".split("|").map((s) => {
  const [id, l, nt] = s.split(":");
  return [id, l, !!nt];
});

export const CLEAN_COPY = {
  vpnPaused: "VPN на паузе · напрямую",
  quickCheck: "Быстрая проверка",
  restart: "Перезапуск",
  openfluxSub: "Резервный доступ через российские облака",
  addSub: "Добавьте VPN-подписку или ссылку VLESS/HY2",
};