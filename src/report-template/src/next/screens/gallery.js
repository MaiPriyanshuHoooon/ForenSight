// Gallery: every picture that carries a matched value, from every source, as one filterable catalogue; click a tile for the zoomable picture.
import "../views/views.css";
import "../views/archetypes.css";
import "./gallery.css";
import { el, fmtN } from "../../modules/dom.js";
import { chip, pickChip, seg } from "../views/ui.js";
import { opener } from "../views/kit.js";
import { searchBox, trunc } from "../views/archetypes/shared.js";
import { hitTile, lineClamp } from "../views/archetypes/hits-gallery.js";
import { zoomPhotos } from "../views/lightbox.js";
import { coverIndex } from "../views/gallery-nav.js";
import { pageHead, empty, card } from "../shell/ui.js";
import { RANK } from "./gallery-model.js";

const PAGE = 120, FIRST = 36, idle = (fn) => (globalThis.requestIdleCallback ? requestIdleCallback(fn, { timeout: 200 }) : setTimeout(fn, 16));
let fillTok = 0;
const SIZES = [{ key: "112px", label: "Small" }, { key: "150px", label: "Medium" }, { key: "210px", label: "Large" }];
const SEV = { critical: "Critical", high: "High", medium: "Medium", low: "Low" };

export async function mount(host, app) {
  host.append(pageHead("Media Gallery"), el("div", { class: "card flat" }, el("p", { class: "t-subhead c-3" }, "Loading media gallery…")));
  let pics;
  try { pics = await app.pictures(); } catch (e) { host.replaceChildren(pageHead("Media Gallery"), el("div", { class: "card flat" }, el("p", { class: "t-subhead c-2" }, `Unable to load the media gallery. ${e?.message ?? e}`))); return {}; }
  const { tiles, facts } = pics, open = opener(app);
  host.replaceChildren(pageHead("Media Gallery"));
  if (!tiles.length) { host.appendChild(card("Media Gallery", null, empty("No pictures with matched values recorded."))); return {}; }

  const count = (fn) => tiles.filter(fn).length;
  const sevs = ["critical", "high", "medium", "low"].map((t) => [t, count((i) => i.tier === t)]).filter(([, n]) => n);
  const kinds = [...tiles.reduce((m, i) => { i.kinds.forEach((k) => m.set(k, (m.get(k) ?? 0) + 1)); return m; }, new Map())].sort((a, b) => b[1] - a[1]);
  const srcs = [...tiles.reduce((m, i) => { new Set(i.srcs.map((s) => s.mod)).forEach((k) => m.set(k, (m.get(k) ?? 0) + 1)); return m; }, new Map())].sort((a, b) => b[1] - a[1]);
  const total = tiles.reduce((n, t) => n + t.matches.length, 0);
  host.firstChild.replaceWith(pageHead("Media Gallery", `${fmtN(tiles.length)} ${tiles.length === 1 ? "picture holds" : "pictures hold"} ${fmtN(total)} ${total === 1 ? "match" : "matches"}.`));
  const st = { sev: new Set(), kind: new Set(), src: new Set(), q: "", loc: false, sort: "sev", lim: PAGE };
  const root = el("div", { class: "hg-host gl-grid", style: "--tile:150px" }), status = el("span", { class: "av-meta", "aria-live": "polite" });
  const redo = () => { st.lim = PAGE; draw(); };
  const group = (label, items, set) => items.length > 1 ? el("div", { class: "gl-row" }, [el("span", { class: "gl-k" }, label), ...items.map(([k, n, name]) => pickChip(name ?? k, set, k, () => { redo(); }, n))]) : null;
  const locN = count((i) => i.region);
  const sortSeg = seg([{ key: "sev", label: "Severity" }, { key: "new", label: "Newest" }], "sev", (k) => { st.sort = k; redo(); }, "Sort");
  sortSeg.node.title = "Newest uses the date in the file name. Files with no date in the name come last.";
  host.append(el("div", { class: "gl-bar" }, [
    group("Severity", sevs.map(([t, n]) => [t, n, SEV[t]]), st.sev), group("Type", kinds.slice(0, 12), st.kind), group("Source", srcs, st.src),
    el("div", { class: "gl-row" }, [...(locN ? [chip("Highlighted Location Only", false, (on) => { st.loc = on; redo(); }, locN)] : []), el("span", { class: "grow" }), status, el("span", { class: "gl-k" }, "Sort"), sortSeg.node, seg(SIZES, "150px", (k) => root.style.setProperty("--tile", k), "Tile size").node, searchBox((q) => { st.q = q; redo(); }, "Search file or value")])].filter(Boolean)),
  root);
  const clampRO = lineClamp();

  const info = (i) => ({ note: i.matches.length > 1 ? `${fmtN(i.matches.length)} matches on this picture` : i.value ? `${i.kind}: ${i.value}` : i.kind, action: { label: "Open Artifact", onClick: () => open(i.f, i.facts, { title: i.value ? trunc(i.value, 80) : i.kind, subtitle: i.file || i.kind }) } });
  const SHOW = 2;
  // the caption lists every value on the picture with its type; the tile keeps its size
  const caption = (i) => [el("div", { class: "ct-name gl-name", title: i.file }, i.file || i.kind),
    ...i.matches.slice(0, SHOW).map((m) => el("div", { class: "gl-m", title: `${m.kind}: ${m.value}` }, [el("b", {}, m.kind), m.value ? el("span", {}, m.value) : null])),
    i.matches.length > SHOW ? el("div", { class: "av-meta gl-more" }, `${fmtN(i.matches.length - SHOW)} more ${i.matches.length - SHOW === 1 ? "match" : "matches"}`) : null,
    i.locations.length > 1 ? el("div", { class: "av-meta gl-more" }, `Also at ${fmtN(i.locations.length - 1)} other ${i.locations.length === 2 ? "location" : "locations"}`) : null].filter(Boolean);
  const tileOf = (i, list) => { const openPhoto = (card, pi, from) => zoomPhotos({ cards: list, card, pi, info, from }); const cell = hitTile(i, list, { open, clampRO, openPhoto, onClick: (e) => openPhoto(i, 0, e.currentTarget) }); cell.querySelector(".ct-cap")?.replaceChildren(...caption(i)); return cell; };
  function draw(sync) {
    const list = tiles.filter((i) => (!st.sev.size || st.sev.has(i.tier)) && (!st.kind.size || [...i.kinds].some((k) => st.kind.has(k))) && (!st.src.size || i.srcs.some((s) => st.src.has(s.mod))) && (!st.loc || i.region) && (!st.q || i.hay.includes(st.q)));
    list.sort(st.sort === "new" ? (a, b) => b.t - a.t || RANK[b.tier] - RANK[a.tier] || a.file.localeCompare(b.file) : (a, b) => RANK[b.tier] - RANK[a.tier] || b.region - a.region || a.kind.localeCompare(b.kind) || a.file.localeCompare(b.file));
    status.textContent = `${fmtN(list.length)} of ${fmtN(tiles.length)} pictures`;
    const shown = list.slice(0, st.lim), row = el("div", { class: "ct-row hg-row" }, shown.slice(0, sync ? shown.length : FIRST).map((i) => tileOf(i, list))), my = ++fillTok;
    let at = row.children.length; const fill = () => { if (my !== fillTok || !row.isConnected) return; const t0 = performance.now(); while (at < shown.length && performance.now() - t0 < 8) row.append(tileOf(shown[at++], list)); if (at < shown.length) idle(fill); };   // the rest of the page arrives in idle chunks
    if (at < shown.length) idle(fill);
    root.replaceChildren(...(list.length ? [row] : [el("div", { class: "av-empty" }, "No pictures match these filters.")]),
      ...(list.length > st.lim ? [el("button", { type: "button", class: "vw-btn av-more", onClick: () => { st.lim += PAGE; draw(); } }, `Show More (${fmtN(list.length - st.lim)} left)`)] : []));
  }
  // print shows every tile, loaded now, so the page is a complete catalogue
  const beforePrint = () => { st.lim = Infinity; draw(true); root.querySelectorAll("img[loading=lazy]").forEach((im) => { im.loading = "eager"; }); };
  window.addEventListener("beforeprint", beforePrint);
  draw();
  return { unmount() { clampRO.disconnect(); window.removeEventListener("beforeprint", beforePrint); } };
}
