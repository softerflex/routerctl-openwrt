import { SVG_NS, at, div, getDoc, rb, sp } from "../core/dom.js";

export function createSparkline(title, values = [], formatValue = String, kind = "") {
  const nums = (Array.isArray(values) ? values : []).map(Number).filter(Number.isFinite);
  const last = nums.length ? nums[nums.length - 1] : null;
  const minV = nums.length ? Math.min(...nums) : 0;
  const maxV = nums.length ? Math.max(...nums) : 1;
  const span = maxV - minV || 1;
  const w = 200;
  const h = 40;
  const doc = getDoc();

  const svg = doc.createElementNS(SVG_NS, "svg");
  at(svg, "class", "spark-svg");
  at(svg, "viewBox", `0 0 ${w} ${h}`);
  at(svg, "preserveAspectRatio", "none");
  at(svg, "role", "img");
  at(svg, "aria-label", last != null ? `${title}: ${formatValue(last)}` : `${title}: нет данных`);

  if (nums.length >= 2) {
    const pts = nums.map((v, i) => `${((i * w) / (nums.length - 1)).toFixed(1)},${(4 + (h - 8) * (1 - (v - minV) / span)).toFixed(1)}`).join(" ");
    const area = doc.createElementNS(SVG_NS, "polygon");
    at(area, "class", "spark-area");
    at(area, "points", `0,${h} ${pts} ${w},${h}`);
    const line = doc.createElementNS(SVG_NS, "polyline");
    at(line, "class", "spark-line");
    at(line, "points", pts);
    svg.append(area, line);
  }

  return div(
    kind ? `spark spark-${kind}` : "spark",
    rb(sp("muted", title), sp("spark-val", last != null ? formatValue(last) : "—")),
    svg,
    nums.length ? rb(sp("muted num", `мин ${formatValue(minV)}`), sp("muted num", `макс ${formatValue(maxV)}`)) : sp("muted", "Ожидание"),
  );
}
