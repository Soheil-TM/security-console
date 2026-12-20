/*
 * Page behaviour that every screen shares: dialogs and side sheets (focus, Escape,
 * scroll lock), questions, short messages, the jump box, the side menu, number
 * counting and the sliding thumb of a segmented control.
 *
 * A dialog or a sheet is any element with data-layer. The page code only sets its
 * `hidden` attribute, as it always did. This file watches that attribute and does the rest.
 */
(function () {
  "use strict";
  const quiet = window.matchMedia("(prefers-reduced-motion: reduce)");
  const FOCUS = 'a[href],button:not([disabled]),input:not([disabled]):not([type="hidden"]),select:not([disabled]),textarea:not([disabled]),summary,[tabindex]:not([tabindex="-1"])';
  const stack = [];

  function visible(node) {
    return Boolean(node && node.getClientRects().length);
  }

  function focusable(layer) {
    return [...layer.querySelectorAll(FOCUS)].filter(visible);
  }

  /* ---------- layers ---------- */
  const trail = [];
  document.addEventListener("focusin", (event) => {
    trail.unshift(event.target);
    trail.length = Math.min(trail.length, 4);
  }, true);

  function opened(layer) {
    if (stack.some((item) => item.layer === layer)) return;
    const now = document.activeElement && document.activeElement !== document.body ? document.activeElement : null;
    // A form may focus its own field before this runs. The opener is then the control used just before.
    const back = now && layer.contains(now) ? trail.find((node) => !layer.contains(node)) || null : now;
    stack.push({layer, back, dirty: false});
    document.documentElement.classList.add("layer-open");
    syncScrim();
    requestAnimationFrame(() => {
      if (!stack.some((item) => item.layer === layer) || layer.contains(document.activeElement)) return;
      const first = layer.querySelector("[data-autofocus]") || focusable(layer).find((node) => node.matches("input,select,textarea")) || focusable(layer).find((node) => !node.matches("[data-layer-close]")) || focusable(layer)[0];
      if (first) first.focus({preventScroll: true});
    });
  }

  function closed(layer) {
    const index = stack.findIndex((item) => item.layer === layer);
    if (index < 0) return;
    const item = stack.splice(index, 1)[0];
    if (!stack.length) document.documentElement.classList.remove("layer-open");
    syncScrim();
    // Return the focus only when it would otherwise be lost with the closed layer.
    if (item.back && item.back.isConnected && (!document.activeElement || document.activeElement === document.body || layer.contains(document.activeElement))) {
      if (visible(item.back)) item.back.focus({preventScroll: true});
    }
  }

  function syncScrim() {
    const scrim = document.querySelector("#sheet-scrim");
    if (scrim) scrim.hidden = !stack.some((item) => item.layer.classList.contains("sheet"));
  }

  function topLayer() {
    return stack[stack.length - 1] || null;
  }

  async function askClose(item) {
    const close = item.layer.querySelector("[data-layer-close]");
    if (!close) return;
    if (item.dirty) {
      const ok = await confirmBox({title: "Discard your changes?", text: "What you typed in this form is not saved.", action: "Discard", cancel: "Keep editing", danger: true});
      if (!ok) return;
    }
    close.click();
  }

  document.addEventListener("keydown", (event) => {
    const item = topLayer();
    if (!item) return;
    if (event.key === "Tab") {
      const list = focusable(item.layer);
      if (!list.length) return;
      const first = list[0];
      const last = list[list.length - 1];
      if (!item.layer.contains(document.activeElement)) { event.preventDefault(); first.focus(); }
      else if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last.focus(); }
      else if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first.focus(); }
    }
    if (event.key === "Escape" && item.layer.classList.contains("sheet")) {
      event.preventDefault();
      event.stopImmediatePropagation();
      askClose(item);
    }
  }, true);

  function markDirty(event) {
    const item = stack.find((entry) => entry.layer.contains(event.target));
    if (item && event.isTrusted) item.dirty = true;
  }

  function watchLayers() {
    const seen = (layer) => (layer.hidden ? closed(layer) : opened(layer));
    const watcher = new MutationObserver((list) => list.forEach((item) => seen(item.target)));
    document.querySelectorAll("[data-layer]").forEach((layer) => {
      watcher.observe(layer, {attributes: true, attributeFilter: ["hidden"]});
      layer.addEventListener("input", markDirty);
      layer.addEventListener("change", markDirty);
      seen(layer);
    });
    // Sign-in and the first-password form are shown with a class on <body>.
    const gates = [["login-open", "#login-screen"], ["must-change", "#password-gate"]];
    const sync = () => gates.forEach((gate) => {
      const layer = document.querySelector(gate[1]);
      if (document.body.classList.contains(gate[0])) opened(layer); else closed(layer);
    });
    new MutationObserver(sync).observe(document.body, {attributes: true, attributeFilter: ["class"]});
    sync();
    const scrim = document.querySelector("#sheet-scrim");
    if (scrim) scrim.addEventListener("click", () => {
      const item = [...stack].reverse().find((entry) => entry.layer.classList.contains("sheet"));
      if (item) askClose(item);
    });
    document.querySelectorAll("[data-closes]").forEach((button) => button.addEventListener("click", () => {
      const item = stack.find((entry) => entry.layer.contains(button));
      if (item) askClose(item);
    }));
  }

  function closeSheets() {
    [...stack].forEach((item) => {
      if (!item.layer.classList.contains("sheet")) return;
      const close = item.layer.querySelector("[data-layer-close]");
      if (close) close.click();
    });
  }

  /* ---------- questions ---------- */
  let answer = null;
  function confirmBox(options) {
    const box = document.querySelector("#confirm-dialog");
    if (answer) answer(false);
    document.querySelector("#confirm-title").textContent = options.title;
    document.querySelector("#confirm-text").textContent = options.text || "";
    const yes = document.querySelector("#confirm-yes");
    yes.textContent = options.action || "Continue";
    yes.classList.toggle("danger", Boolean(options.danger));
    document.querySelector("#confirm-no").textContent = options.cancel || "Cancel";
    box.hidden = false;
    document.querySelector("#confirm-no").focus();
    return new Promise((resolve) => {
      answer = (ok) => {
        answer = null;
        box.hidden = true;
        resolve(ok);
      };
    });
  }

  /* ---------- short messages ---------- */
  function toast(text, kind) {
    const rack = document.querySelector("#toasts");
    if (!rack || !text) return;
    const last = [...rack.children].find((node) => node.dataset.text === text && !node.classList.contains("out"));
    if (last) last.remove();
    const node = document.createElement("div");
    node.className = "toast " + (kind || "ok");
    node.dataset.text = text;
    const mark = document.createElement("i");
    mark.setAttribute("aria-hidden", "true");
    const copy = document.createElement("span");
    copy.textContent = text;
    const close = document.createElement("button");
    close.type = "button";
    close.setAttribute("aria-label", "Dismiss");
    close.textContent = "×";
    node.append(mark, copy, close);
    rack.appendChild(node);
    const leave = () => {
      node.classList.add("out");
      setTimeout(() => node.remove(), quiet.matches ? 0 : 220);
    };
    close.addEventListener("click", leave);
    let timer = setTimeout(leave, kind === "bad" ? 9000 : 4500);
    node.addEventListener("pointerenter", () => clearTimeout(timer));
    node.addEventListener("pointerleave", () => { timer = setTimeout(leave, 2500); });
    while (rack.children.length > 4) rack.firstChild.remove();
  }

  /* ---------- jump box ---------- */
  let jumpItems = [];
  let jumpRows = [];
  let jumpAt = 0;
  let jumpSource = () => [];

  function paintJump() {
    const query = document.querySelector("#jump-q").value.trim().toLowerCase();
    const words = query.split(/\s+/).filter(Boolean);
    const list = document.querySelector("#jump-list");
    jumpRows = jumpItems.filter((item) => words.every((word) => (item.label + " " + (item.hint || "") + " " + item.group).toLowerCase().includes(word))).slice(0, 40);
    jumpAt = Math.min(jumpAt, Math.max(0, jumpRows.length - 1));
    list.textContent = "";
    let group = "";
    jumpRows.forEach((item, i) => {
      if (item.group !== group) {
        group = item.group;
        const head = document.createElement("li");
        head.className = "jump-group";
        head.setAttribute("role", "presentation");
        head.textContent = group;
        list.appendChild(head);
      }
      const row = document.createElement("li");
      row.id = "jump-" + i;
      row.setAttribute("role", "option");
      row.setAttribute("aria-selected", i === jumpAt ? "true" : "false");
      row.className = i === jumpAt ? "on" : "";
      const name = document.createElement("b");
      name.textContent = item.label;
      const hint = document.createElement("span");
      hint.textContent = item.hint || "";
      row.append(name, hint);
      row.addEventListener("click", () => runJump(i));
      row.addEventListener("pointermove", () => { if (jumpAt !== i) { jumpAt = i; markJump(); } });
      list.appendChild(row);
    });
    document.querySelector("#jump-none").hidden = jumpRows.length > 0;
    markJump();
  }

  function markJump() {
    const list = document.querySelector("#jump-list");
    list.querySelectorAll('[role="option"]').forEach((row, i) => {
      row.classList.toggle("on", i === jumpAt);
      row.setAttribute("aria-selected", i === jumpAt ? "true" : "false");
    });
    const on = document.querySelector("#jump-" + jumpAt);
    document.querySelector("#jump-q").setAttribute("aria-activedescendant", on ? on.id : "");
    if (on) on.scrollIntoView({block: "nearest"});
  }

  function runJump(i) {
    const item = jumpRows[i];
    closeJump();
    if (item) item.run();
  }

  function openJump() {
    const box = document.querySelector("#jump-dialog");
    if (!box.hidden || !document.body.classList.contains("authed") || document.body.classList.contains("must-change")) return;
    if (stack.length) return;
    jumpItems = jumpSource();
    jumpAt = 0;
    document.querySelector("#jump-q").value = "";
    box.hidden = false;
    paintJump();
  }

  function closeJump() {
    document.querySelector("#jump-dialog").hidden = true;
  }

  /* ---------- side menu ---------- */
  function setRail(slim) {
    document.documentElement.classList.toggle("rail-slim", slim);
    try { localStorage.setItem("console-rail", slim ? "slim" : "wide"); } catch (err) { /* private mode */ }
    const button = document.querySelector("#rail-toggle");
    if (button) {
      button.setAttribute("aria-pressed", slim ? "true" : "false");
      button.setAttribute("aria-label", slim ? "Widen the menu" : "Narrow the menu");
      button.title = slim ? "Widen the menu" : "Narrow the menu";
    }
  }

  function setDrawer(open) {
    document.body.classList.toggle("nav-open", open);
    const button = document.querySelector("#nav-toggle");
    if (button) button.setAttribute("aria-expanded", open ? "true" : "false");
    if (open) {
      const on = document.querySelector(".rail nav .active") || document.querySelector(".rail nav button");
      if (on) on.focus({preventScroll: true});
    }
  }

  /* ---------- numbers and thumbs ---------- */
  const nf = new Intl.NumberFormat("en-US");
  function countUp(root) {
    (root || document).querySelectorAll("[data-count]").forEach((node) => {
      const to = Number(node.dataset.count) || 0;
      const from = Number(node.dataset.shown || 0);
      node.dataset.shown = String(to);
      if (quiet.matches || document.hidden || from === to) { node.textContent = nf.format(to); return; }
      const start = performance.now();
      const run = (now) => {
        if (node.dataset.shown !== String(to)) return;
        const k = Math.min(1, (now - start) / 620);
        node.textContent = nf.format(Math.round(from + (to - from) * (1 - Math.pow(1 - k, 4))));
        if (k < 1) requestAnimationFrame(run);
      };
      node.textContent = nf.format(from);
      requestAnimationFrame(run);
    });
  }

  // A hidden control has no size yet, so the thumb is placed again when it gets one.
  const segments = typeof ResizeObserver === "function" ? new ResizeObserver((entries) => entries.forEach((entry) => thumb(entry.target))) : null;

  function thumb(box) {
    if (!box) return;
    if (segments) segments.observe(box);
    const on = box.querySelector(".on");
    if (!on || !visible(on)) { box.style.setProperty("--thumb-w", "0px"); return; }
    box.style.setProperty("--thumb-x", on.offsetLeft + "px");
    box.style.setProperty("--thumb-y", on.offsetTop + "px");
    box.style.setProperty("--thumb-w", on.offsetWidth + "px");
    box.style.setProperty("--thumb-h", on.offsetHeight + "px");
    if (!box.classList.contains("slides")) requestAnimationFrame(() => box.classList.add("slides"));
  }

  function skeleton(rows, kind) {
    let out = "";
    for (let i = 0; i < rows; i += 1) out += '<span class="skel' + (kind ? " " + kind : "") + '" style="--i:' + i + '"></span>';
    return '<div class="skels" role="status" aria-label="Loading">' + out + "</div>";
  }

  function start(options) {
    jumpSource = (options && options.jump) || jumpSource;
    watchLayers();
    const box = document.querySelector("#confirm-dialog");
    document.querySelector("#confirm-yes").addEventListener("click", () => answer && answer(true));
    document.querySelector("#confirm-no").addEventListener("click", () => answer && answer(false));
    box.addEventListener("click", (event) => { if (event.target === box && answer) answer(false); });
    document.addEventListener("keydown", (event) => {
      if (event.key === "Escape" && answer) { event.stopImmediatePropagation(); answer(false); return; }
      if (event.key === "Escape" && !document.querySelector("#jump-dialog").hidden) { event.stopImmediatePropagation(); closeJump(); return; }
      if (event.key === "Escape" && document.body.classList.contains("nav-open")) { setDrawer(false); document.querySelector("#nav-toggle").focus(); return; }
      if ((event.ctrlKey || event.metaKey) && !event.shiftKey && !event.altKey && event.key.toLowerCase() === "k") { event.preventDefault(); openJump(); }
    }, true);
    const jump = document.querySelector("#jump-dialog");
    jump.addEventListener("click", (event) => { if (event.target === jump) closeJump(); });
    document.querySelector("#jump-open").addEventListener("click", openJump);
    document.querySelector("#jump-q").addEventListener("input", () => { jumpAt = 0; paintJump(); });
    document.querySelector("#jump-q").addEventListener("keydown", (event) => {
      if (event.key === "ArrowDown") { event.preventDefault(); jumpAt = Math.min(jumpRows.length - 1, jumpAt + 1); markJump(); }
      if (event.key === "ArrowUp") { event.preventDefault(); jumpAt = Math.max(0, jumpAt - 1); markJump(); }
      if (event.key === "Enter") { event.preventDefault(); runJump(jumpAt); }
    });
    let slim = false;
    try { slim = localStorage.getItem("console-rail") === "slim"; } catch (err) { /* private mode */ }
    setRail(slim);
    document.querySelector("#rail-toggle").addEventListener("click", () => setRail(!document.documentElement.classList.contains("rail-slim")));
    document.querySelector("#nav-toggle").addEventListener("click", () => setDrawer(!document.body.classList.contains("nav-open")));
    document.querySelector("#nav-scrim").addEventListener("click", () => setDrawer(false));
    document.querySelectorAll(".seg").forEach(thumb);
    // The signed-out page and the app are two documents in one file. Only one may be exposed.
    const sides = () => {
      const inside = document.body.classList.contains("authed");
      document.querySelector(".public").hidden = inside;
      document.querySelector(".app").hidden = !inside;
    };
    new MutationObserver(sides).observe(document.body, {attributes: true, attributeFilter: ["class"]});
    sides();
  }

  window.UI = {start, confirm: confirmBox, toast, countUp, thumb, skeleton, setDrawer, closeSheets, openJump};
})();
