import { AH, NT, el, getDoc, lc, mkSvg, qs } from "../core/dom.js";

export const ICON_PAL = "#669df6 #3dd68c #e5b84b #f26877 #a78bfa #38bdf8 #fb923c #94a3b8".split(" ");
const getBrandSprite = () => qs(getDoc(), 'meta[name="brand-sprite"]')?.getAttribute("content") || "icons-brands.svg";

export const ic = (name, cls = "") => mkSvg(cls ? `ic ${cls}` : "ic", `#i-${name}`);

export function bic(slug, cls = "") {
  const k = typeof slug === "string" && /^[a-z0-9-]+$/.test(slug) ? slug : "globe";
  return mkSvg(cls ? `bic b-${k} ${cls}` : `bic b-${k}`, `${getBrandSprite()}#b-${k}`);
}

export const palIdx = (v) => (typeof v === "number" && v >= 0 && v < ICON_PAL.length ? Math.floor(v) : Math.max(0, ICON_PAL.indexOf(lc(v))));

export function mkMonogram(text, color = 0, lg = false) {
  const chars = [...String(text || "?").trim()].slice(0, 2).join("").toUpperCase() || "?";
  return el("span", { c: `${lg ? "mic mic-lg" : "mic"} ic-c${palIdx(color)}`, ...AH, ...NT, t: chars });
}

export function mkEntityIcon(icon, name = "", lg = false) {
  if (icon?.kind === "letter") return mkMonogram(icon.text || name, icon.color, lg);
  const slug = typeof icon === "string" ? icon : icon?.kind === "brand" ? icon.value : "globe";
  return bic(slug, lg ? "bic-lg" : "");
}