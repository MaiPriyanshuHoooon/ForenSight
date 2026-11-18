// Hits gallery: every Medium, High and Critical hit as a square tile. Image hits show their preview, everything else a snippet card with the match marked.
import "../views.css";
import { el, seg, chip, sevPill, previewEl, thumbSrc } from "../ui.js";
import { opener, basename } from "../kit.js";
import { fmtN } from "../../../modules/dom.js";
import { severityTier } from "../../../modules/theme.js";
import { prettyEnum } from "../drawer.js";
import { searchBox, trunc, nice } from "./shared.js";
import { zoomButton, zoomImage } from "../lightbox.js";
import { coverIndex } from "../gallery-nav.js";

export const HIT_SUBS = new Set(["PII Hit", "Regex Hit", "Keyword Hit", "Crypto Address Watchlist Hit", "Hash Match"]);
const RANK = { medium: 1, high: 2, critical: 3 }, SEV_LABEL = { critical: "Critical", high: "High", medium: "Medium" };
const PAGE = 120, SIZES = [{ key: "112px", label: "Small" }, { key: "150px", label: "Medium" }, { key: "210px", label: "Large" }];
/** A hit is a fact from a hit sub-artifact, or any fact that carries a preview or a context snippet. */
export const isHit = (f) => HIT_SUBS.has(f.SubArtifact) || f.Fields?.contextSnippet != null || thumbSrc(f.Fields) != null || f.Fields?.ThumbnailFile != null;
/** Facts that carry a picture preview. */
export const imageFactsOf = (facts) => facts.filter((f) => RANK[severityTier(f)] >= 1 && thumbSrc(f.Fields) != null);
export const hitsOf = (facts) => facts.filter((f) => RANK[severityTier(f)] >= 1 && isHit(f));

const kindOf = (f) => { const x = f.Fields ?? {}, k = x.entityType ?? x.listName ?? x.matchKind ?? f.SubArtifact; const p = prettyEnum(String(k)); return p === k && /^[A-Z0-9_]+$/.test(k) ? nice(k) : p; };
const valueOf = (x) => String(x.matchedValue ?? x.excerpt ?? x.address ?? "");

/** The snippet around the match, with the match in <mark>; offsets come from snippetMatchStart/Length, else the value is searched for. */
export function snippetNodes(x) {
  const s = String(x.contextSnippet ?? ""), v = valueOf(x);
  if (!s) return v ? [v] : [];
  let a = Number(x.snippetMatchStart), n = Number(x.snippetMatchLength);
  if (!Number.isFinite(a) || !Number.isFinite(n) || n <= 0) { a = v ? s.toLowerCase().indexOf(v.toLowerCase()) : -1; n = v.length; }
  const from = Math.max(0, (a >= 0 ? a : 0) - 70), to = Math.min(s.length, (a >= 0 ? a + n : 0) + 130);
  const pre = (from > 0 ? "…" : "") + s.slice(from, a >= 0 ? a : to), post = a >= 0 ? s.slice(a + n, to) + (to < s.length ? "…" : "") : "";
  return a >= 0 ? [pre, el("mark", {}, s.slice(a, a + n)), post] : [pre + (to < s.length ? "…" : "")];
}

/** One gallery entry for a hit fact: its fields, tier, kind, matched value, file and whether it carries a picture. */
export function hitItem(f) {
  const x = f.Fields ?? {}, tier = severityTier(f), path = x.path ?? x.file_path ?? "";
  const n = Number(x.occurrenceCount) || 1, rep = x.pages ? `on page${/[–,]/.test(x.pages) ? "s" : ""} ${x.pages}` : n > 1 ? `${fmtN(n)} times` : "";   // aggregated hit: "on pages 1–50"
  return { f, x, tier, rep, kind: kindOf(f), value: valueOf(x), file: path ? basename(path) : "", src: x.sourceSubArtifact ?? "", img: thumbSrc(x) != null, hay: `${kindOf(f)} ${valueOf(x)} ${path} ${x.contextSnippet ?? ""}`.toLowerCase() };
}

/** Observes snippet boxes so only whole lines show; one observer per gallery, disconnected on destroy. */
export const lineClamp = () => new ResizeObserver((es) => es.forEach((e) => e.target.style.setProperty("--n", Math.max(1, Math.floor(e.contentRect.height / 16.5)))));

/** One square tile. `i` is a hitItem (optionally with `.note` replacing the file line and `.zoomFact` naming the fact whose picture opens); onClick defaults to the record drawer. */
export function hitTile(i, list, { open, clampRO, onClick, openPhoto }) {
  const snippetCard = (note) => {
    const nodes = snippetNodes(i.x), txt = el("div", { class: "hg-txt" }, nodes); // whole lines only: the clamp follows the room the tile leaves
    if (nodes.length) clampRO.observe(txt);
    return el("div", { class: "hg-snip" }, [nodes.length ? txt : el("div", { class: "hg-val" }, i.value || i.file || i.kind), note ? el("div", { class: "hg-note", title: note }, note) : null]);
  };
  const pv = el("div", { class: `ct-pv hg-pv${i.img ? " img" : ""}` });
  const badge = () => el("div", { class: "ct-b tl" }, sevPill(i.f));
  const fallback = () => { pv.classList.remove("img"); pv.replaceChildren(snippetCard("Preview file not found"), badge()); cell.querySelector(".vw-zoombtn")?.remove(); };
  const im = i.img ? previewEl(i.x, { onFail: fallback }) : null;
  if (im) pv.append(el("div", { class: "hg-pvc" }, im), badge()); else pv.append(snippetCard(), badge());
  const seen = i.photos > 1 ? `Seen in ${fmtN(i.photos)} photos` : i.places > 1 ? `${fmtN(i.places)} files` : "";
  const base = i.note ?? ((i.file || (i.src ? `from ${i.src}` : "No file")) + (i.rep ? ` · ${i.rep}` : ""));
  const b = el("button", { type: "button", class: "ct-tile hg-tile", title: i.title ?? `${i.kind}${i.value ? `: ${i.value}` : ""}${i.file ? ` in ${i.file}` : ""}` }, [pv, el("div", { class: "ct-cap" }, [
    el("div", { class: "ct-name" }, i.kind), el("div", { class: "hg-mv" }, i.value ? trunc(i.value, 60) : " "), el("div", { class: "av-meta hg-file" }, seen ? `${seen} · ${base}` : base)])]);
  b.addEventListener("click", onClick ?? (() => open(i.f, list.map((z) => z.f), { title: i.value ? trunc(i.value, 80) : i.kind, subtitle: i.file || i.src || i.kind })));
  const note = i.value ? `${i.kind}: ${i.value}` : i.kind;
  // every photo of the value in a horizontal scroller; each opens the expanded view at that photo
  const thumbs = (i.strip?.length ?? 0) > 1 ? el("div", { class: "hg-strip", role: "list", tabindex: "0", "aria-label": `All ${i.strip.length} photos of this value` }, i.strip.map((e, k) => {
    const sb = el("button", { type: "button", class: "hg-sth", role: "listitem", title: e.path || e.file || "Picture", "aria-label": `Open ${e.file || "picture"}` }, previewEl(e.F, { onFail: () => sb.remove() }));
    sb.addEventListener("click", () => (openPhoto ? openPhoto(i, k, sb) : zoomImage(e.F, { title: e.file || i.kind, note, from: sb }))); return sb;
  })) : null;
  const cell = el("div", { class: "hg-cell" }, [b, i.img ? zoomButton(i.x, () => ({ title: i.file || i.kind, note }), openPhoto ? () => openPhoto(i, coverIndex(i), cell.querySelector(".vw-zoombtn")) : null) : null, thumbs]);
  return cell;
}

/** Mounts the gallery for `facts` (any facts; only Medium+ hits are shown). */
export function mountHitsGallery(host, app, facts) {
  const open = opener(app), all = hitsOf(facts);
  const items = all.map(hitItem).sort((a, b) => (RANK[b.tier] - RANK[a.tier]) || (b.img - a.img) || a.kind.localeCompare(b.kind));
  if (!items.length) { host.appendChild(el("div", { class: "av-empty" }, "No Medium, High or Critical hit in this view.")); return { destroy() {} }; }
  const count = (fn) => items.filter(fn).length;
  const sevs = ["critical", "high", "medium"].map((t) => [t, count((i) => i.tier === t)]).filter(([, n]) => n);
  const kinds = [...items.reduce((m, i) => m.set(i.kind, (m.get(i.kind) ?? 0) + 1), new Map())].sort((a, b) => b[1] - a[1]);
  const st = { sev: new Set(), kind: new Set(), q: "", lim: PAGE };
  const root = el("div", { class: "hg-host", style: "--tile:150px" }), status = el("span", { class: "av-meta", "aria-live": "polite" });
  const bar = [...(sevs.length > 1 ? sevs.map(([t, n]) => chip(SEV_LABEL[t], false, (on) => { on ? st.sev.add(t) : st.sev.delete(t); redo(); }, n)) : []),
    ...(kinds.length > 1 ? kinds.slice(0, 8).map(([k, n]) => chip(k, false, (on) => { on ? st.kind.add(k) : st.kind.delete(k); redo(); }, n)) : []),
    el("span", { class: "grow" }), status, seg(SIZES, "150px", (k) => root.style.setProperty("--tile", k), "Tile size").node, searchBox((q) => { st.q = q; redo(); }, "Search hits")];
  host.append(el("div", { class: "av-bar" }, bar), root);
  const redo = () => { st.lim = PAGE; draw(); };
  const clampRO = lineClamp();
  function draw() {
    const list = items.filter((i) => (!st.sev.size || st.sev.has(i.tier)) && (!st.kind.size || st.kind.has(i.kind)) && (!st.q || i.hay.includes(st.q)));
    status.textContent = `${fmtN(list.length)} of ${fmtN(items.length)} hits`;
    const shown = list.slice(0, st.lim);
    root.replaceChildren(...(list.length ? [el("div", { class: "ct-row hg-row" }, shown.map((i) => hitTile(i, list, { open, clampRO })))] : [el("div", { class: "av-empty" }, "No hit matches these filters.")]),
      ...(list.length > st.lim ? [el("button", { type: "button", class: "vw-btn av-more", onClick: () => { st.lim += PAGE; draw(); } }, `Show more (${fmtN(list.length - st.lim)} left)`)] : []));
  }
  draw();
  return { destroy() { clampRO.disconnect(); } };
}
