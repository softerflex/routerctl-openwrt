export const D = typeof document !== "undefined" ? document : null;
export const SVG_NS = "http://www.w3.org/2000/svg";
export const NT = { translate: "no" };
export const AH = { "aria-hidden": "true" };
export const NA = { autocomplete: "off", autocorrect: "off", autocapitalize: "none", spellcheck: "false" };

export const getDoc = () => (typeof document !== "undefined" ? document : D);
export const $ = (id) => getDoc()?.getElementById(id) || null;
export const qs = (n, s) => n?.querySelector(s) || null;
export const qsa = (n, s) => n?.querySelectorAll(s) || [];
export const at = (n, k, v) => (v == null ? n.removeAttribute(k) : n.setAttribute(k, String(v)));
export const on = (n, ev, fn, opts) => (n.addEventListener(ev, fn, opts), () => n.removeEventListener(ev, fn, opts));
export const tx = (n, s) => {
  const v = s == null ? "" : String(s);
  if (n.textContent !== v) n.textContent = v;
  return n;
};
export const lc = (s) => String(s || "").toLowerCase();
export const busy = (n, v) => at(n, "aria-busy", v ? "true" : null);
export const openDlg = () => getDoc()?.querySelector("dialog[open]") || null;
export const plainClk = (e) => !(e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || e.button);

const BOOL_PROPS = new Set("checked disabled hidden open selected required readOnly".split(" "));

export function el(tag, attrs, ...children) {
  const n = getDoc().createElement(tag);
  if (typeof attrs === "string") {
    if (attrs) n.className = attrs;
  } else if (attrs) {
    const sig = attrs.$signal;
    if (tag === "button" && !attrs.type) n.type = "button";
    for (const [k, v] of Object.entries(attrs)) {
      if (k === "$signal" || v == null || v === false || lc(k) === "style") continue;
      if (k === "c") n.className = v;
      else if (k === "t") n.textContent = String(v);
      else if (k === "value") n.value = v;
      else if (BOOL_PROPS.has(k)) n[k] = !!v;
      else if (k.startsWith("on")) typeof v === "function" && n.addEventListener(k.slice(2), v, sig ? { signal: sig } : undefined);
      else at(n, k, v === true ? "" : v);
    }
  } else if (tag === "button") n.type = "button";

  for (const child of children.flat(2)) {
    if (child != null && child !== false) n.append(child);
  }
  return n;
}

export const set = (node, ...ch) => (node.replaceChildren(...ch.flat(2).filter((x) => x != null && x !== false)), node);

export function mkSvg(cls, href) {
  const doc = getDoc();
  const s = doc.createElementNS(SVG_NS, "svg");
  const u = doc.createElementNS(SVG_NS, "use");
  if (cls) at(s, "class", cls);
  at(s, "aria-hidden", "true");
  at(u, "href", href);
  s.append(u);
  return s;
}

export function downloadBlob(blob, filename) {
  const url = URL.createObjectURL(blob);
  const a = el("a", { href: url, download: filename, c: "sr" });
  getDoc().body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1500);
}

export const div = (c, ...ch) => el("div", c, ...ch);
export const row = (...ch) => div("row", ...ch);
export const rb = (...ch) => div("rb", ...ch);
export const stks = (...ch) => div("stks", ...ch);
export const sp = (c, t, ex) => el("span", { c, t, ...(ex || {}) });
export const h2 = (t, ex) => el("h2", { t, ...(ex || {}) });
export const opt = (value, t) => el("option", { value, t });
export const lblFor = (id, t) => el("label", { for: id, t });

const KEY_MAPS = new WeakMap();

export function patchKeyedList(container, items, getKey, createNode, updateNode) {
  let map = KEY_MAPS.get(container);
  if (!map) KEY_MAPS.set(container, (map = new Map()));
  const nextKeys = new Set();
  const ordered = [];

  for (let i = 0; i < items.length; i++) {
    const item = items[i];
    const key = String(getKey(item, i));
    nextKeys.add(key);
    let node = map.get(key);
    if (!node) map.set(key, (node = createNode(item, i)));
    else if (updateNode) updateNode(node, item, i);
    ordered.push(node);
  }

  for (const [key, node] of map) {
    if (!nextKeys.has(key)) {
      if (node.parentNode === container) node.remove();
      map.delete(key);
    }
  }

  let cursor = container.firstChild;
  for (const node of ordered) {
    if (node === cursor) cursor = cursor.nextSibling;
    else container.insertBefore(node, cursor);
  }
  while (cursor) {
    const nxt = cursor.nextSibling;
    cursor.remove();
    cursor = nxt;
  }
  return ordered;
}

export function debounceRaf(fn) {
  let id = 0;
  let last = null;
  return (...a) => ((last = a), id || (id = requestAnimationFrame(() => ((id = 0), fn(...last)))));
}