// Document reader for "Document Extraction": one entry per document or photo that holds matches; the extracted text is shown with every matched value marked.
import { el, icon, chip, sevPill, previewEl, thumbSrc } from "../ui.js";
import { opener, basename, dirname } from "../kit.js";
import { fmtN } from "../../../modules/dom.js";
import { readModuleFacts } from "../../../modules/data.js";
import { severityTier } from "../../../modules/theme.js";
import { prettyEnum } from "../drawer.js";
import { searchBox, trunc, nice } from "./shared.js";
import { snippetNodes } from "./hits-gallery.js";
import { zoomButton, zoomImage } from "../lightbox.js";

const RANK = { low: 0, medium: 1, high: 2, critical: 3 };
const kindOf = (x) => { const k = String(x.entityType ?? x.matchKind ?? "Match"), p = prettyEnum(k); return p === k && /^[A-Z0-9_]+$/.test(k) ? nice(k) : p; };
let bodies = null; // path -> extracted text, read once from the document module's own island
const loadBodies = () => (bodies ??= readModuleFacts("crossplatform.contentextraction").then((fs) => new Map(fs.filter((f) => f.Fields?.text_content && f.Fields?.path).map((f) => [f.Fields.path, String(f.Fields.text_content)]))).catch(() => new Map()));

/** Merged [start, end) ranges of every matched value in `text`: the recorded offset when it lands on the value, else each occurrence of it. */
function rangesIn(text, hits) {
  const out = [], seen = new Set();
  for (const h of hits) {
    const v = String(h.Fields.matchedValue ?? ""); if (!v) continue;
    const off = Number(h.Fields.offset);
    if (Number.isFinite(off) && text.startsWith(v, off)) { out.push([off, off + v.length]); }
    if (v.length < 3 || seen.has(v)) continue;
    seen.add(v); let i = text.indexOf(v), n = 0;
    while (i >= 0 && n++ < 40) { out.push([i, i + v.length]); i = text.indexOf(v, i + v.length); }
  }
  out.sort((a, b) => a[0] - b[0] || b[1] - a[1]);
  const merged = [];
  for (const r of out) { const l = merged[merged.length - 1]; if (l && r[0] <= l[1]) l[1] = Math.max(l[1], r[1]); else merged.push([...r]); }
  return merged;
}
const markup = (text, ranges, from, to) => {
  const nodes = []; let at = from;
  for (const [a, b] of ranges) { if (b <= from || a >= to) continue; const s = Math.max(a, from), e = Math.min(b, to); if (s > at) nodes.push(text.slice(at, s)); nodes.push(el("mark", {}, text.slice(s, e))); at = e; }
  if (at < to) nodes.push(text.slice(at, to));
  return nodes;
};

export function mount(host, app, ctx) {
  const open = opener(app);
  const byPath = new Map();
  for (const f of ctx.facts) { const p = f.Fields?.path ?? "(no path)"; (byPath.get(p) ?? byPath.set(p, []).get(p)).push(f); }
  const items = [...byPath].map(([path, hits]) => {
    const tier = hits.reduce((m, f) => (RANK[severityTier(f)] > RANK[m] ? severityTier(f) : m), "low"), img = hits.find((f) => thumbSrc(f.Fields) != null) ?? null;
    const kinds = [...hits.reduce((m, f) => m.set(kindOf(f.Fields), (m.get(kindOf(f.Fields)) ?? 0) + 1), new Map())].sort((a, b) => b[1] - a[1]);
    return { path, title: basename(path) || path, dir: dirname(path), hits, tier, img, kinds, hay: `${path} ${hits.map((f) => `${f.Fields.matchedValue ?? ""} ${kindOf(f.Fields)}`).join(" ")}`.toLowerCase() };
  }).sort((a, b) => (RANK[b.tier] - RANK[a.tier]) || (b.hits.length - a.hits.length) || a.title.localeCompare(b.title));
  const kindN = new Map(); items.forEach((i) => i.kinds.forEach(([k]) => kindN.set(k, (kindN.get(k) ?? 0) + 1)));
  const st = { kinds: new Set(), photos: false, q: "", sel: items[0] ?? null, lim: 120, full: false };
  const bar = [...(items.some((i) => i.img) ? [chip("Photos", false, (on) => { st.photos = on; redo(); }, items.filter((i) => i.img).length)] : []),
    ...[...kindN].sort((a, b) => b[1] - a[1]).slice(0, 6).map(([k, n]) => chip(k, false, (on) => { on ? st.kinds.add(k) : st.kinds.delete(k); redo(); }, n)),
    el("span", { class: "grow" }), searchBox((q) => { st.q = q; redo(); }, "Search documents")];
  host.appendChild(el("div", { class: "av-bar" }, bar));
  const l = el("div", { class: "l" }), r = el("div", { class: "r ct-read" });
  host.appendChild(el("div", { class: "av-stage av-split" }, [l, r]));
  const redo = () => { st.lim = 120; draw(); };
  let list = [], dead = false, token = 0;

  function draw() {
    list = items.filter((i) => (!st.photos || i.img) && (!st.kinds.size || i.kinds.some(([k]) => st.kinds.has(k))) && (!st.q || i.hay.includes(st.q)));
    if (!list.includes(st.sel)) { st.sel = list[0] ?? null; st.full = false; }
    l.replaceChildren(...[el("div", { class: "av-meta", style: "padding:4px 8px 8px" }, `${fmtN(list.length)} document${list.length === 1 ? "" : "s"} with matches`), ...list.slice(0, st.lim).map((i) => {
      const row = el("button", { type: "button", class: `av-row ${i === st.sel ? "sel" : ""}`, style: "flex-direction:column;align-items:stretch;gap:2px;padding:8px 12px" }, [
        el("div", { style: "display:flex;gap:6px;align-items:center" }, [i.img ? icon("grid", 13) : null, el("b", { class: "grow" }, trunc(i.title, 60)), el("span", { class: `vw-sevdot ${i.tier}`, title: `${i.tier} severity` })]),
        el("div", { class: "av-meta ct-snip" }, `${fmtN(i.hits.length)} match${i.hits.length === 1 ? "" : "es"}: ${i.kinds.slice(0, 3).map(([k, n]) => (n > 1 ? `${k} x${n}` : k)).join(", ")}`),
        el("div", { class: "av-meta ct-snip" }, trunc(i.dir.split("/").slice(-3).join("/"), 60))]);
      row.addEventListener("click", () => { st.sel = i; st.full = false; draw(); });
      return row;
    }), list.length > st.lim ? el("button", { type: "button", class: "vw-btn av-more", onClick: () => { st.lim += 120; draw(); } }, `Show more (${fmtN(list.length - st.lim)})`) : null].filter(Boolean));
    const i = st.sel;
    if (!i) { r.replaceChildren(el("div", { class: "av-empty" }, "Nothing matches.")); return; }
    r.scrollTop = 0;
    const mine = ++token, textHost = el("div", {}, el("div", { class: "av-meta", style: "margin-top:var(--s4)" }, "Loading text…"));
    const first = i.hits[0];
    r.replaceChildren(
      el("div", { style: "display:flex;gap:12px;align-items:flex-start" }, [el("div", { style: "flex:1;min-width:0" }, [el("h2", { class: "av-title", style: "font-size:var(--fs-title3)" }, i.title), el("div", { class: "av-meta" }, `${fmtN(i.hits.length)} match${i.hits.length === 1 ? "" : "es"}`), el("div", { class: "av-mono", style: "overflow-wrap:anywhere;margin-top:4px" }, i.path)]),
        el("div", { style: "display:flex;gap:8px;align-items:center" }, [sevPill(i.tier), el("button", { type: "button", class: "vw-btn", onClick: () => open(first, i.hits, { title: i.title, subtitle: "Matches in this document" }) }, "Open full record")])]),
      i.img ? el("div", { class: "dr-pic" }, [(() => { const pv = previewEl(i.img.Fields, { sheet: true }); if (!pv) return null; pv.append(zoomButton(i.img.Fields, { title: i.title, note: `${kindOf(i.img.Fields)}: ${i.img.Fields.matchedValue ?? ""}` })); pv.addEventListener("click", () => zoomImage(i.img.Fields, { title: i.title, note: `${kindOf(i.img.Fields)}: ${i.img.Fields.matchedValue ?? ""}` })); return pv; })()]) : null,
      el("h4", { class: "dr-h" }, "Matched values"),
      el("div", { class: "dr-hits" }, i.hits.slice(0, 40).map((h) => el("button", { type: "button", class: "dr-hit", title: "Open this match", onClick: () => open(h, i.hits, { title: String(h.Fields.matchedValue ?? kindOf(h.Fields)).slice(0, 80), subtitle: i.title }) }, [el("span", { class: "k" }, kindOf(h.Fields)), el("code", {}, trunc(String(h.Fields.matchedValue ?? ""), 60))])).concat(i.hits.length > 40 ? [el("span", { class: "av-meta" }, `and ${fmtN(i.hits.length - 40)} more in the table view`)] : [])),
      el("h4", { class: "dr-h" }, "Document text"), textHost);
    loadBodies().then((m) => {
      if (dead || mine !== token) return;
      const text = m.get(i.path);
      if (!text) {
        textHost.replaceChildren(el("div", { class: "av-meta", style: "margin-bottom:var(--s3)" }, "The full text of this file is not carried in the report, so each match is shown with the text around it."), ...i.hits.slice(0, 60).map((h) => el("div", { class: "ct-body dr-snip" }, snippetNodes(h.Fields))));
        return;
      }
      const ranges = rangesIn(text, i.hits), cap = st.full ? text.length : Math.max(40000, (ranges[0]?.[1] ?? 0) + 4000), to = Math.min(text.length, cap);
      textHost.replaceChildren(el("div", { class: "ct-body dr-text" }, [...markup(text, ranges, 0, to), text.length > to ? el("button", { type: "button", class: "vw-btn av-more", onClick: () => { st.full = true; draw(); } }, `Show the remaining ${fmtN(text.length - to)} characters`) : null].filter(Boolean)));
      const m1 = textHost.querySelector("mark");
      const box = textHost.firstChild; // the text scrolls on its own, so the title, picture and match list stay in view
      if (m1 && !st.full) requestAnimationFrame(() => { box.scrollTop += m1.getBoundingClientRect().top - box.getBoundingClientRect().top - 60; });
    });
  }
  draw();
  return { destroy() { dead = true; } };
}
