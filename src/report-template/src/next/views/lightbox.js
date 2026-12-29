// Picture zoom: click-to-open lightbox with wheel / pinch / button zoom, drag to pan, reset, next/previous and a same-value panel, click anywhere or Esc to close; the match region stays drawn on the picture.
import { el, icon, previewEl, thumbSrc, sevPill } from "./ui.js";
import { reduced, slideIn } from "../shell/motion.js";
import { flatPhotos, indexOfPhoto, photosOf, stepCard } from "./gallery-nav.js";

let open = null;
const MIN = 1, MAX = 8;

/** Opens a picture. `nav` ({ cards, card, pi, info(card) -> { note, action } }) adds next/previous over the cards' photos and the same-value panel; `from` is the element focus returns to; `origin` is the thumbnail the picture grows out of. */
export function zoomImage(F, { title = "Picture", note = "", action = null, nav = null, from = null, origin = from } = {}) {
  if (!thumbSrc(F) || open) return;
  const opener = from ?? document.activeElement, t = { k: 1, x: 0, y: 0 };
  const flat = nav ? flatPhotos(nav.cards) : [{ card: null, pi: 0, pic: { F, file: title } }];
  let cur = nav ? indexOfPhoto(flat, nav.card, nav.pi) : 0, pv = null;
  const layer = el("div", { class: "vw-lb-layer" });
  const stage = el("div", { class: "vw-lb-stage" }, [layer]);
  const level = el("span", { class: "vw-lb-level", "aria-live": "polite" }, "100%");
  const apply = () => { layer.style.transform = `translate(${t.x}px, ${t.y}px) scale(${t.k})`; level.textContent = `${Math.round(t.k * 100)}%`; stage.classList.toggle("zoomed", t.k > 1); };
  const clamp = () => { const r = stage.getBoundingClientRect(), lw = pv.offsetWidth * t.k, lh = pv.offsetHeight * t.k, mx = Math.max(0, (lw - r.width) / 2 + 80), my = Math.max(0, (lh - r.height) / 2 + 80); t.x = Math.min(mx, Math.max(-mx, t.x)); t.y = Math.min(my, Math.max(-my, t.y)); };
  // zoom about a point given relative to the stage centre, so the pixel under the pointer stays put
  const zoomAt = (f, qx = 0, qy = 0) => { const k = Math.min(MAX, Math.max(MIN, t.k * f)), r = k / t.k; t.x = qx - (qx - t.x) * r; t.y = qy - (qy - t.y) * r; t.k = k; if (k === 1) { t.x = 0; t.y = 0; } clamp(); apply(); };
  const reset = () => { t.k = 1; t.x = 0; t.y = 0; apply(); };
  const rel = (e) => { const r = stage.getBoundingClientRect(); return [e.clientX - r.left - r.width / 2, e.clientY - r.top - r.height / 2]; };

  stage.addEventListener("wheel", (e) => { e.preventDefault(); zoomAt(Math.exp(-e.deltaY * (e.ctrlKey ? 0.01 : 0.0018)), ...rel(e)); }, { passive: false });
  const ptrs = new Map(); let pinch = 0, moved = false;
  stage.addEventListener("pointerdown", (e) => { ptrs.set(e.pointerId, e); moved = false; stage.setPointerCapture(e.pointerId); if (ptrs.size === 2) { const [a, b] = [...ptrs.values()]; pinch = Math.hypot(a.clientX - b.clientX, a.clientY - b.clientY); } });
  stage.addEventListener("pointermove", (e) => {
    const prev = ptrs.get(e.pointerId); if (!prev) return;
    if (ptrs.size === 2) {
      ptrs.set(e.pointerId, e); const [a, b] = [...ptrs.values()], d = Math.hypot(a.clientX - b.clientX, a.clientY - b.clientY);
      if (pinch) zoomAt(d / pinch, ...rel({ clientX: (a.clientX + b.clientX) / 2, clientY: (a.clientY + b.clientY) / 2 })); pinch = d; moved = true; return;
    }
    const dx = e.clientX - prev.clientX, dy = e.clientY - prev.clientY; ptrs.set(e.pointerId, e);
    if (Math.abs(dx) + Math.abs(dy) > 3) moved = true;
    if (t.k > 1) { t.x += dx; t.y += dy; clamp(); apply(); }
  });
  const up = (e) => { ptrs.delete(e.pointerId); pinch = 0; };
  stage.addEventListener("pointerup", up); stage.addEventListener("pointercancel", up);

  const mk = (ico, label, fn) => el("button", { type: "button", "aria-label": label, title: label, onClick: fn }, [icon(ico)]);
  const closeBtn = mk("close", "Close Picture", () => close());
  const capTitle = el("b"), capNote = el("span"), pos = el("span", { class: "vw-lb-pos" }), actSlot = el("span", { class: "vw-lb-actslot" });
  const tools = el("div", { class: "vw-viztools" }, [actSlot, mk("plus", "Zoom In", () => zoomAt(1.5)), mk("minus", "Zoom Out", () => zoomAt(1 / 1.5)), mk("reset", "Reset Zoom", reset), closeBtn]);
  const cap = el("div", { class: "vw-lb-cap" }, [capTitle, capNote, pos, level]);
  const arrow = (dir) => el("button", { type: "button", class: `vw-lb-nav ${dir < 0 ? "prev" : "next"}`, "aria-label": dir < 0 ? "Previous photo" : "Next photo", onClick: () => go(stepCard(flat, cur, dir)) }, [el("span", { class: "vw-lb-chev" }, dir < 0 ? "\u2039" : "\u203a")]);
  const prevB = nav ? arrow(-1) : null, nextB = nav ? arrow(1) : null;
  const panel = el("aside", { class: "vw-lb-panel", "aria-label": "Photos of this value", hidden: true });
  const body = el("div", { class: "vw-lb-body" }, [el("div", { class: "vw-lb-main" }, [stage, prevB, nextB].filter(Boolean)), panel]);
  const root = el("div", { class: "vw-lb", role: "dialog", "aria-modal": "true", "aria-label": "Zoomable picture" }, [el("div", { class: "vw-lb-bar" }, [cap, tools]), body]);
  // click anywhere closes except on controls; a drag that panned the picture is not a click
  root.addEventListener("click", (e) => { if (e.target.closest("button, .vw-lb-panel, .vw-lb-bar .vw-viztools")) return; if (moved) { moved = false; return; } close(); });

  let shownCard = undefined, items = [], picItems = [];
  function drawPanel(card) {
    const list = card ? photosOf(card) : [];
    if (card?.matches) { drawMatches(card); return; }
    panel.hidden = list.length < 2; root.classList.toggle("with-panel", list.length >= 2);
    if (shownCard === card) return; shownCard = card; items = [];
    if (list.length < 2) { panel.replaceChildren(); return; }
    const head = el("div", { class: "vw-lbp-head" }, [el("div", { class: "vw-lbp-kind" }, [card.kind, sevPill(card.f)]), card.value ? el("div", { class: "vw-lbp-val" }, card.value) : null, el("div", { class: "av-meta" }, `Found in ${list.length} photos`)].filter(Boolean));
    const col = el("div", { class: "vw-lbp-list" }, list.map((e, k) => {
      const b = el("button", { type: "button", class: "vw-lbp-it", title: e.path || e.file || "Picture", "aria-label": `Show ${e.file || "picture"}` }, [el("span", { class: "vw-lbp-th" }, previewEl(e.F, { onFail: () => b.classList.add("miss") })), el("span", { class: "vw-lbp-nm" }, e.file || "Picture")]);
      b.addEventListener("click", () => go(cur - flat[cur].pi + k)); items.push(b); return b;
    }));
    panel.replaceChildren(head, col);
  }
  // every match on the picture: click one to highlight its spot, click again to show all
  function drawMatches(card) {
    picItems = []; panel.hidden = false; root.classList.add("with-panel"); panel.setAttribute("aria-label", "Matches on this picture"); items = []; shownCard = card;
    const regs = () => [...layer.querySelectorAll(".vw-region")], pick = (k) => { const on = items[k]?.classList.contains("on"); items.forEach((b, j) => b.classList.toggle("on", !on && j === k)); layer.classList.toggle("has-hot", !on); const rs = regs(); rs.forEach((r, j) => r.classList.toggle("hot", !on && card.matches[k].ri.includes(j))); };
    const pics = photosOf(card), locs = card.locations ?? [], head = el("div", { class: "vw-lbp-head" }, [el("div", { class: "vw-lbp-kind" }, `${card.matches.length} ${card.matches.length === 1 ? "match" : "matches"}`)]);
    const where = locs.length > 1 ? el("div", { class: "vw-lbp-loc" }, [el("div", { class: "av-meta" }, `Also at ${locs.length - 1} other ${locs.length === 2 ? "location" : "locations"}`), ...locs.slice(1).map((p) => el("div", { class: "vw-lbp-p" }, p))]) : null;
    const col = el("div", { class: "vw-lbp-list" }, card.matches.map((m, k) => {
      const b = el("button", { type: "button", class: "vw-lbp-m", "aria-label": `${m.kind} ${m.value}${m.ri.length ? ". Highlight on the picture" : ""}` }, [el("span", { class: "mk" }, [m.kind, sevPill(m.f)]), m.value ? el("span", { class: "mv" }, m.value) : null,
        m.ri.length ? null : el("span", { class: "av-meta" }, "Position not recorded")].filter(Boolean));
      b.addEventListener("click", () => pick(k)); items.push(b); return b;
    }));
    const groups = new Map(); pics.forEach((e, k) => { const g = `${e.path}\n${e.file}`; (groups.get(g) ?? groups.set(g, []).get(g)).push([e, k]); });
    const thumb = (e, k, n, label) => { const b = el("button", { type: "button", class: label ? "vw-lbp-pt" : "vw-lbp-it", title: [e.path || e.file || "Picture", e.copies?.length ? `${e.copies.length} more ${e.copies.length === 1 ? "copy" : "copies"} of this picture` : ""].filter(Boolean).join("\n"), "aria-label": `Show ${e.file || "picture"}${label ? `, picture ${label}` : ""}` },
      [el("span", { class: "vw-lbp-th" }, previewEl(e.F, { onFail: () => b.classList.add("miss") })), label ? el("span", { class: "vw-lbp-n" }, label) : el("span", { class: "vw-lbp-nm" }, [e.file || "Picture", e.path ? el("span", { class: "vw-lbp-p" }, e.path) : null])]);
      b.addEventListener("click", () => go(cur - flat[cur].pi + k)); picItems[k] = b; return b; };
    const pcol = pics.length > 1 ? el("div", { class: "vw-lbp-pics" }, [el("div", { class: "av-meta" }, `The same values are on ${pics.length} pictures`), ...[...groups.values()].map((g) => g.length === 1 ? thumb(g[0][0], g[0][1], 1, "") : el("div", { class: "vw-lbp-grp" }, [
      el("div", { class: "vw-lbp-nm" }, [g[0][0].file || "Picture", g[0][0].path ? el("span", { class: "vw-lbp-p" }, g[0][0].path) : null, el("span", { class: "vw-lbp-p" }, `${g.length} pictures`)]),
      el("div", { class: "vw-lbp-grid" }, g.map(([e, k], j) => thumb(e, k, g.length, String(j + 1))))]))]) : null;
    panel.replaceChildren(head, col, ...(pcol ? [pcol] : []), ...(where ? [where] : []));
  }
  function go(i) {
    const dir = Math.sign(i - cur); cur = i; const { card, pi, pic } = flat[cur], inf = nav ? nav.info(card) : { note, action };
    pv = previewEl(pic.F); if (!pv) return;
    layer.replaceChildren(pv); layer.classList.remove("has-hot"); reset(); if (dir) slideIn([pv], dir);
    capTitle.textContent = pic.file || title; capNote.textContent = inf.note || "";
    actSlot.replaceChildren(...(inf.action ? [el("button", { type: "button", class: "vw-btn vw-lb-act", onClick: () => { close(); inf.action.onClick(); } }, inf.action.label)] : []));
    if (nav) { const n = nav.cards.length, ci = nav.cards.indexOf(flat[cur].card); pos.textContent = `${ci + 1} / ${n}`; prevB.disabled = ci === 0; nextB.disabled = ci === n - 1; } // counts facts, not photos
    drawPanel(card); if (!card?.matches) items.forEach((b, k) => { b.classList.toggle("on", k === pi); k === pi ? b.setAttribute("aria-current", "true") : b.removeAttribute("aria-current"); });
    if (card?.matches) picItems.forEach((b, k) => { b.classList.toggle("on", k === pi); k === pi ? b.setAttribute("aria-current", "true") : b.removeAttribute("aria-current"); });
    if (!card?.matches) items[pi]?.scrollIntoView({ block: "nearest", behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth" });
  }
  const esc = (e) => { if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); close(); } else if (nav && (e.key === "ArrowLeft" || e.key === "ArrowRight")) { e.preventDefault(); e.stopPropagation(); go(stepCard(flat, cur, e.key === "ArrowLeft" ? -1 : 1)); } else if ((e.key === "+" || e.key === "=")) zoomAt(1.5); else if (e.key === "-") zoomAt(1 / 1.5); else if (e.key === "0") reset(); };
  function close() { window.removeEventListener("keydown", esc, true); open = null; if (reduced()) root.remove(); else { root.style.pointerEvents = "none"; root.animate([{ opacity: 1 }, { opacity: 0 }], { duration: 140 }).finished.finally(() => root.remove()); } opener?.focus?.({ preventScroll: true }); }
  // the picture opens out of its thumbnail, so the reader sees which one it was
  function growFrom(src) {
    const a = src?.isConnected && src.getBoundingClientRect(), b = stage.getBoundingClientRect(); if (reduced() || !a?.width) return;
    const w = pv?.offsetWidth || b.width * .6;
    layer.animate([{ transform: `translate(${a.left + a.width / 2 - b.left - b.width / 2}px, ${a.top + a.height / 2 - b.top - b.height / 2}px) scale(${Math.min(1, a.width / w)})` }, { transform: "none" }], { duration: 320, easing: "cubic-bezier(.32,.72,0,1)" });
  }
  window.addEventListener("keydown", esc, true); // capture: Esc closes the picture only, never the drawer beneath it
  document.body.appendChild(root); open = { close };
  go(cur); growFrom(origin); closeBtn.focus({ preventScroll: true });
}

/** Opens the photo `pi` of `card` among `cards` (the gallery's shown order); `info(card)` gives { note, action }. */
export const zoomPhotos = ({ cards, card, pi = 0, info, from }) => zoomImage(photosOf(card)[pi].F, { nav: { cards, card, pi, info }, from });

/** Round zoom button laid over a picture; stops the click so a tile or drawer under it does not also react. */
export function zoomButton(F, opts, custom = null) {
  const b = el("button", { type: "button", class: "vw-zoombtn", "aria-label": "Zoom In", title: "Zoom In" }, [icon("expand", 14)]);
  b.addEventListener("click", (e) => { e.stopPropagation(); e.preventDefault(); custom ? custom() : zoomImage(F, typeof opts === "function" ? opts() : opts); });
  return b;
}
