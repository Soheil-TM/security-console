/*
 * Charts for the Security Console. No dependency, SVG only.
 *
 * Rules this file keeps:
 * - Every name comes from scan data, so it only enters the page through textContent.
 * - Colours are CSS variables: a theme change needs no redraw.
 * - A chart is one tab stop. Arrow keys move the reading point, Enter opens it.
 * - Each chart has a data table behind "Show data".
 * - The entry animation runs once for a chart, never again on a data refresh.
 */
(function () {
  "use strict";
  const NS = "http://www.w3.org/2000/svg";
  const nf = new Intl.NumberFormat("en-US");
  const compact = new Intl.NumberFormat("en-US", {notation: "compact", maximumFractionDigits: 1});

  function svg(name, attrs, parent) {
    const node = document.createElementNS(NS, name);
    Object.keys(attrs || {}).forEach((key) => {
      if (attrs[key] !== undefined && attrs[key] !== null) node.setAttribute(key, attrs[key]);
    });
    if (parent) parent.appendChild(node);
    return node;
  }

  function el(name, className, text, parent) {
    const node = document.createElement(name);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = text;
    if (parent) parent.appendChild(node);
    return node;
  }

  function fmt(value) {
    const number = Number(value) || 0;
    return Math.abs(number) >= 10000 ? compact.format(number) : nf.format(number);
  }

  function niceMax(value) {
    if (value <= 4) return 4;
    const power = Math.pow(10, Math.floor(Math.log10(value)));
    const unit = value / power;
    const step = unit <= 1 ? 1 : unit <= 1.5 ? 1.5 : unit <= 2 ? 2 : unit <= 3 ? 3 : unit <= 4 ? 4 : unit <= 5 ? 5 : unit <= 6 ? 6 : unit <= 8 ? 8 : 10;
    return step * power;
  }

  function ticksFor(max) {
    const count = max <= 4 ? 4 : (max / 3) % 1 === 0 && (max / 4) % 1 !== 0 ? 3 : 4;
    const out = [];
    for (let i = 0; i <= count; i += 1) out.push((max / count) * i);
    return out.every((v) => Number.isInteger(v)) ? out : [0, max / 2, max].map((v) => Math.round(v));
  }

  /* ---------- tooltip ---------- */
  let tip = null;
  function tooltip() {
    if (!tip) {
      tip = el("div", "viz-tip", null, document.body);
      tip.setAttribute("role", "status");
      tip.setAttribute("aria-live", "polite");
      tip.hidden = true;
    }
    return tip;
  }

  function showTip(x, y, title, rows, foot) {
    const box = tooltip();
    box.textContent = "";
    if (title) el("div", "viz-tip-title", title, box);
    rows.forEach((row) => {
      const line = el("div", "viz-tip-row", null, box);
      const key = el("i", "viz-key", null, line);
      if (row.color) key.style.background = row.color;
      else key.style.visibility = "hidden";
      el("b", "", typeof row.value === "number" ? fmt(row.value) : row.value, line);
      el("span", "", row.label, line);
    });
    if (foot) el("div", "viz-tip-foot", foot, box);
    box.hidden = false;
    const rect = box.getBoundingClientRect();
    let left = x + 14;
    if (left + rect.width > window.innerWidth - 8) left = x - rect.width - 14;
    let top = y - rect.height - 12;
    if (top < 8) top = y + 16;
    box.style.transform = "translate(" + Math.round(Math.max(8, left)) + "px," + Math.round(top) + "px)";
  }

  function hideTip() {
    if (tip) tip.hidden = true;
  }
  window.addEventListener("scroll", hideTip, {passive: true, capture: true});

  /* ---------- frame shared by the plotted charts ---------- */
  const watched = new Map();
  const resize = typeof ResizeObserver === "function" ? new ResizeObserver((entries) => {
    entries.forEach((entry) => {
      const item = watched.get(entry.target);
      if (!item) return;
      if (!entry.target.isConnected) {
        resize.unobserve(entry.target);
        watched.delete(entry.target);
        return;
      }
      const width = Math.round(entry.contentRect.width);
      if (width && Math.abs(width - item.width) > 2) {
        item.width = width;
        item.draw(width);
      }
    });
  }) : null;

  function mount(box, draw) {
    const width = Math.round(box.clientWidth) || 480;
    watched.set(box, {width, draw});
    if (resize) resize.observe(box);
    draw(width);
  }

  function legend(parent, series) {
    if (series.length < 2) return;
    const list = el("ul", "viz-legend", null, parent);
    series.forEach((item) => {
      const row = el("li", "", null, list);
      el("i", "viz-swatch", null, row).style.background = item.color;
      el("span", "", item.label, row);
    });
  }

  function dataTable(parent, label, head, rows) {
    const details = el("details", "viz-data", null, parent);
    el("summary", "", "Show data", details);
    const wrap = el("div", "viz-data-scroll", null, details);
    wrap.tabIndex = 0;
    wrap.setAttribute("role", "region");
    wrap.setAttribute("aria-label", "Data of the chart: " + (label || "values"));
    details.addEventListener("toggle", () => {
      if (!details.open || wrap.childElementCount) return;
      const table = el("table", "", null, wrap);
      const header = el("tr", "", null, el("thead", "", null, table));
      head.forEach((text) => el("th", "", text, header).setAttribute("scope", "col"));
      const body = el("tbody", "", null, table);
      rows.forEach((row) => {
        const line = el("tr", "", null, body);
        row.forEach((cell) => el("td", typeof cell === "number" ? "num" : "", typeof cell === "number" ? nf.format(cell) : cell, line));
      });
    });
  }

  function grid(root, width, top, height, left, max) {
    ticksFor(max).forEach((value) => {
      const y = top + height - (value / max) * height;
      svg("line", {x1: left, x2: width, y1: y, y2: y, class: value ? "viz-grid" : "viz-base"}, root);
      svg("text", {x: left - 8, y: y + 4, "text-anchor": "end", class: "viz-axis"}, root).textContent = fmt(value);
    });
  }

  function xLabels(root, labels, centers, y, width) {
    const every = Math.max(1, Math.ceil((labels.length * 58) / Math.max(1, width)));
    labels.forEach((text, i) => {
      if ((labels.length - 1 - i) % every !== 0) return;
      const anchor = i === labels.length - 1 && centers[i] > width - 24 ? "end" : "middle";
      svg("text", {x: centers[i], y, "text-anchor": anchor, class: "viz-axis"}, root).textContent = text;
    });
  }

  function keyboard(root, count, focusAt, choose, clear) {
    let index = -1;
    root.setAttribute("tabindex", "0");
    root.addEventListener("keydown", (event) => {
      const move = {ArrowRight: 1, ArrowUp: 1, ArrowLeft: -1, ArrowDown: -1}[event.key];
      if (move) index = index < 0 ? (move > 0 ? 0 : count - 1) : Math.min(count - 1, Math.max(0, index + move));
      else if (event.key === "Home") index = 0;
      else if (event.key === "End") index = count - 1;
      else if (event.key === "Escape") { index = -1; clear(); return; }
      else if ((event.key === "Enter" || event.key === " ") && index >= 0 && choose) { event.preventDefault(); choose(index); return; }
      else return;
      event.preventDefault();
      focusAt(index);
    });
    root.addEventListener("blur", () => { index = -1; clear(); });
  }

  /* ---------- stacked columns: one column per scan or per day ---------- */
  function stackedColumns(box, options) {
    const series = options.series;
    const rows = options.rows;
    let first = !box.dataset.drawn;
    box.textContent = "";
    box.classList.add("viz");
    const plot = el("div", "viz-plot", null, box);
    const totals = rows.map((row) => series.reduce((sum, item) => sum + (Number(row.values[item.key]) || 0), 0));
    const max = niceMax(Math.max(0, ...totals));
    const height = options.height || 170;
    function draw(width) {
      plot.textContent = "";
      const left = 40;
      const top = 8;
      const inner = height - top - 24;
      const root = svg("svg", {width, height, viewBox: "0 0 " + width + " " + height, role: options.onSelect ? "application" : "img", "aria-label": options.label, class: first ? "viz-enter" : ""}, plot);
      grid(root, width, top, inner, left, max);
      const band = (width - left) / Math.max(1, rows.length);
      const bar = Math.max(3, Math.min(24, band * 0.62));
      const centers = rows.map((row, i) => left + band * (i + 0.5));
      const groups = rows.map((row, i) => {
        const group = svg("g", {class: "viz-col" + (row.active ? " on" : ""), style: "--i:" + i}, root);
        let base = top + inner;
        const live = series.filter((item) => Number(row.values[item.key]) > 0);
        live.forEach((item, k) => {
          const value = Number(row.values[item.key]);
          const full = Math.max(2, (value / max) * inner);
          const h = Math.max(1, full - (k < live.length - 1 ? 2 : 0));
          const y = base - full;
          const x = centers[i] - bar / 2;
          const r = k === live.length - 1 ? Math.min(4, bar / 2, h) : 0;
          svg("path", {
            d: "M" + x + " " + (y + full) + "V" + (y + (full - h) + r) + "Q" + x + " " + (y + (full - h)) + " " + (x + r) + " " + (y + (full - h)) + "H" + (x + bar - r) + "Q" + (x + bar) + " " + (y + (full - h)) + " " + (x + bar) + " " + (y + (full - h) + r) + "V" + (y + full) + "Z",
            fill: item.color, transform: "translate(0 " + (k ? -2 : 0) + ")"
          }, group);
          base -= full;
        });
        if (!live.length) svg("rect", {x: centers[i] - bar / 2, y: top + inner - 2, width: bar, height: 2, class: row.failed ? "viz-fail" : "viz-zero"}, group);
        return group;
      });
      xLabels(root, rows.map((row) => row.label), centers, height - 6, width);
      const at = (i) => {
        groups.forEach((group, k) => group.classList.toggle("hot", k === i));
        const rect = root.getBoundingClientRect();
        const list = series.map((item) => ({color: item.color, label: item.label, value: Number(rows[i].values[item.key]) || 0})).reverse();
        if (series.length > 1) list.push({label: options.totalLabel || "Total", value: totals[i]});
        showTip(rect.left + centers[i] * (rect.width / width), rect.top + top + inner - (totals[i] / max) * inner, rows[i].title || rows[i].label, list, rows[i].note || "");
      };
      const clear = () => { groups.forEach((group) => group.classList.remove("hot")); hideTip(); };
      const layer = svg("rect", {x: left, y: 0, width: Math.max(0, width - left), height, fill: "transparent", style: options.onSelect ? "cursor:pointer" : ""}, root);
      const where = (event) => {
        const rect = root.getBoundingClientRect();
        return Math.min(rows.length - 1, Math.max(0, Math.floor(((event.clientX - rect.left) * (width / rect.width) - left) / band)));
      };
      layer.addEventListener("pointermove", (event) => at(where(event)));
      layer.addEventListener("pointerleave", clear);
      if (options.onSelect) layer.addEventListener("click", (event) => { hideTip(); options.onSelect(rows[where(event)]); });
      keyboard(root, rows.length, at, options.onSelect ? (i) => { hideTip(); options.onSelect(rows[i]); } : null, clear);
    }
    mount(plot, draw);
    first = false;
    legend(box, series);
    dataTable(box, options.label, [options.xTitle || "When"].concat(series.map((item) => item.label), series.length > 1 ? [options.totalLabel || "Total"] : []), rows.map((row, i) => [row.title || row.label].concat(series.map((item) => Number(row.values[item.key]) || 0), series.length > 1 ? [totals[i]] : [])));
    box.dataset.drawn = "1";
  }

  /* ---------- stacked area over time ---------- */
  function stackedArea(box, options) {
    const series = options.series;
    const points = options.points;
    let first = !box.dataset.drawn;
    box.textContent = "";
    box.classList.add("viz");
    const plot = el("div", "viz-plot", null, box);
    const totals = points.map((point) => series.reduce((sum, item) => sum + (Number(point.values[item.key]) || 0), 0));
    const max = niceMax(Math.max(0, ...totals));
    const height = options.height || 210;
    function draw(width) {
      plot.textContent = "";
      const left = 42;
      const top = 10;
      const right = 10;
      const inner = height - top - 24;
      const root = svg("svg", {width, height, viewBox: "0 0 " + width + " " + height, role: "img", "aria-label": options.label, class: first ? "viz-enter" : ""}, plot);
      grid(root, width, top, inner, left, max);
      const step = (width - left - right) / Math.max(1, points.length - 1);
      const xs = points.map((point, i) => left + step * i);
      const y = (value) => top + inner - (value / max) * inner;
      const floor = points.map(() => 0);
      const tops = [];
      const layer = svg("g", {class: "viz-areas"}, root);
      series.forEach((item) => {
        const low = floor.slice();
        points.forEach((point, i) => { floor[i] += Number(point.values[item.key]) || 0; });
        const high = floor.slice();
        tops.push(high);
        if (high.every((value, i) => value === low[i])) return;
        const up = xs.map((x, i) => (i ? "L" : "M") + x.toFixed(1) + " " + y(high[i]).toFixed(1)).join("");
        const down = xs.map((x, i) => "L" + xs[xs.length - 1 - i].toFixed(1) + " " + y(low[low.length - 1 - i]).toFixed(1)).join("");
        svg("path", {d: up + down + "Z", fill: item.color, class: "viz-area"}, layer);
        svg("path", {d: up, stroke: item.color, class: "viz-line", pathLength: 1}, layer);
      });
      xLabels(root, points.map((point) => point.label), xs, height - 6, width);
      const cross = svg("line", {y1: top, y2: top + inner, class: "viz-cross", visibility: "hidden"}, root);
      const dots = series.map((item) => svg("circle", {r: 4.5, fill: item.color, class: "viz-dot", visibility: "hidden"}, root));
      const at = (i) => {
        cross.setAttribute("x1", xs[i]);
        cross.setAttribute("x2", xs[i]);
        cross.setAttribute("visibility", "visible");
        dots.forEach((dot, k) => {
          const has = Number(points[i].values[series[k].key]) > 0;
          dot.setAttribute("cx", xs[i]);
          dot.setAttribute("cy", y(tops[k][i]));
          dot.setAttribute("visibility", has ? "visible" : "hidden");
        });
        const rect = root.getBoundingClientRect();
        showTip(rect.left + xs[i] * (rect.width / width), rect.top + y(totals[i]), points[i].title || points[i].label,
          series.map((item) => ({color: item.color, label: item.label, value: Number(points[i].values[item.key]) || 0})).reverse().concat([{label: "Total", value: totals[i]}]), points[i].note || "");
      };
      const clear = () => {
        cross.setAttribute("visibility", "hidden");
        dots.forEach((dot) => dot.setAttribute("visibility", "hidden"));
        hideTip();
      };
      const hit = svg("rect", {x: left - 6, y: 0, width: Math.max(0, width - left + 6), height, fill: "transparent"}, root);
      hit.addEventListener("pointermove", (event) => {
        const rect = root.getBoundingClientRect();
        at(Math.min(points.length - 1, Math.max(0, Math.round(((event.clientX - rect.left) * (width / rect.width) - left) / Math.max(1, step)))));
      });
      hit.addEventListener("pointerleave", clear);
      keyboard(root, points.length, at, null, clear);
    }
    mount(plot, draw);
    first = false;
    legend(box, series);
    dataTable(box, options.label, ["Day"].concat(series.map((item) => item.label), ["Total"]), points.map((point, i) => [point.title || point.label].concat(series.map((item) => Number(point.values[item.key]) || 0), [totals[i]])));
    box.dataset.drawn = "1";
  }

  /* ---------- ranked bars: HTML, so long names wrap or cut cleanly ---------- */
  function rankedBars(box, options) {
    const first = !box.dataset.drawn;
    box.textContent = "";
    box.classList.add("viz", "viz-bars");
    box.classList.toggle("viz-enter", first);
    const max = Math.max(1, ...options.rows.map((row) => row.value));
    const list = el("ul", "", null, box);
    if (options.label) list.setAttribute("aria-label", options.label);
    options.rows.forEach((row, i) => {
      const item = el("li", "", null, list);
      item.style.setProperty("--i", i);
      const line = el(options.onSelect ? "button" : "div", "viz-bar-row" + (row.active ? " on" : ""), null, item);
      if (options.onSelect) {
        line.type = "button";
        line.addEventListener("click", () => { hideTip(); options.onSelect(row); });
        if (row.active !== undefined) line.setAttribute("aria-pressed", row.active ? "true" : "false");
      }
      const name = el("span", "viz-bar-name", row.label, line);
      name.title = row.label;
      if (options.mono) name.classList.add("mono");
      const track = el("span", "viz-bar-track", null, line);
      const fill = el("i", "", null, track);
      fill.style.width = Math.max(row.value ? 1.5 : 0, (row.value / max) * 100) + "%";
      fill.style.background = row.color || options.color || "var(--viz-1)";
      el("b", "viz-bar-value", fmt(row.value), line);
      line.addEventListener("pointermove", (event) => showTip(event.clientX, event.clientY, row.label, row.detail || [{label: options.unit || "findings", value: row.value}], row.note || ""));
      line.addEventListener("pointerleave", hideTip);
    });
    box.dataset.drawn = "1";
  }

  /* ---------- small pieces, returned as safe markup (numbers and fixed keys only) ---------- */
  function segments(parts, options) {
    const total = parts.reduce((sum, part) => sum + (Number(part.value) || 0), 0);
    const label = parts.map((part) => part.label + " " + (Number(part.value) || 0)).join(", ");
    const scale = options && options.max ? Math.max(options.max, 1) : Math.max(total, 1);
    const inner = parts.map((part) => {
      const value = Number(part.value) || 0;
      return value ? '<i style="width:' + ((value / scale) * 100).toFixed(2) + "%;background:" + part.color + '"></i>' : "";
    }).join("");
    return '<span class="segbar' + (options && options.className ? " " + options.className : "") + '" role="img" aria-label="' + label + '">' + inner + "</span>";
  }

  function spark(values, options) {
    const w = (options && options.width) || 84;
    const h = (options && options.height) || 26;
    const list = values.map((value) => Number(value) || 0);
    if (list.length < 2) return '<span class="spark none" aria-hidden="true"></span>';
    const max = Math.max(...list);
    const min = Math.min(...list);
    const span = max - min || 1;
    const pts = list.map((value, i) => [3 + (i * (w - 7)) / (list.length - 1), max === min ? h / 2 : 3 + (1 - (value - min) / span) * (h - 6)]);
    const path = pts.map((p, i) => (i ? "L" : "M") + p[0].toFixed(1) + " " + p[1].toFixed(1)).join("");
    const last = pts[pts.length - 1];
    return '<svg class="spark" viewBox="0 0 ' + w + " " + h + '" width="' + w + '" height="' + h + '" role="img" aria-label="Trend: ' + list.join(", ") + '"><path d="' + path + "L" + last[0].toFixed(1) + " " + h + "L3 " + h + 'Z" class="spark-fill"/><path d="' + path + '" class="spark-line"/><circle cx="' + last[0].toFixed(1) + '" cy="' + last[1].toFixed(1) + '" r="2.8" class="spark-dot"/></svg>';
  }

  function ring(percent, options) {
    const value = Math.max(0, Math.min(100, Number(percent) || 0));
    const tone = (options && options.tone) || "";
    return '<svg class="ring ' + tone + '" viewBox="0 0 120 120" aria-hidden="true"><circle cx="60" cy="60" r="50" class="ring-track"/><circle cx="60" cy="60" r="50" class="ring-value" pathLength="100" stroke-dasharray="' + value + ' 100" transform="rotate(-90 60 60)"/></svg>';
  }

  window.Charts = {stackedColumns, stackedArea, rankedBars, segments, spark, ring, fmt, hideTip};
})();
