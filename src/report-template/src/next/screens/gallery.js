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
  host.append(pageHead("Gallery"), el("div", { class: "card flat" }, el("p", { class: "t-subhead c-3" }, "Gathering the pictures.")));
  let pics;
  try { pics = await app.pictures(); } catch (e) { host.replaceChildren(pageHead("Gallery"), el("div", { class: "card flat" }, el("p", { class: "t-subhead c-2" }, `The pictures could not be read: ${e?.message ?? e}`))); return {}; }
  const { tiles, facts } = pics, open = opener(app);
  host.replaceChildren(pageHead("Gallery", "Every picture that carries a matched value, from every source, with the value outlined where its place was recorded."));
  if (!tiles.length) { host.appendChild(card("Gallery", null, empty("No picture in this report carries a matched value."))); return {}; }

  const count = (fn) => tiles.filter(fn).length;
  const sevs = ["critical", "high", "medium", "low"].map((t) => [t, count((i) => i.tier === t)]).filter(([, n]) => n);
  const kinds = [...tiles.reduce((m, i) => { i.kinds.forEach((k) => m.set(k, (m.get(k) ?? 0) + 1)); return m; }, new Map())].sort((a, b) => b[1] - a[1]);
  const srcs = [...tiles.reduce((m, i) => { new Set(i.srcs.map((s) => s.mod)).forEach((k) => m.set(k, (m.get(k) ?? 0) + 1)); return m; }, new Map())].sort((a, b) => b[1] - a[1]);
  const st = { sev: new Set(), kind: new Set(), src: new Set(), q: "", loc: false, sort: "sev", lim: PAGE };
  const root = el("div", { class: "hg-host gl-grid", style: "--tile:150px" }), status = el("span", { class: "av-meta", "aria-live": "polite" });
  const redo = () => { st.lim = PAGE; draw(); };
  const group = (label, items, set) => items.length > 1 ? el("div", { class: "gl-row" }, [el("span", { class: "gl-k" }, label), ...items.map(([k, n, name]) => pickChip(name ?? k, set, k, () => { redo(); }, n))]) : null;
  const locN = count((i) => i.region);
  const sortSeg = seg([{ key: "sev", label: "Severity" }, { key: "new", label: "Newest" }], "sev", (k) => { st.sort = k; redo(); }, "Sort");
  sortSeg.node.title = "Newest uses the date in the file name; files with no date in the name come last.";
  host.append(el("div", { class: "gl-bar" }, [
    group("Severity", sevs.map(([t, n]) => [t, n, SEV[t]]), st.sev), group("Kind", kinds.slice(0, 12), st.kind), group("Source", srcs, st.src),
    el("div", { class: "gl-row" }, [...(locN ? [chip("Only with a highlighted location", false, (on) => { st.loc = on; redo(); }, locN)] : []), el("span", { class: "grow" }), status, el("span", { class: "gl-k" }, "Sort"), sortSeg.node, seg(SIZES, "150px", (k) => root.style.setProperty("--tile", k), "Tile size").node, searchBox((q) => { st.q = q; redo(); }, "Search file or value")])].filter(Boolean)),
  root, el("p", { class: "av-meta gl-foot" }, `${fmtN(tiles.length)} tiles from ${fmtN(facts)} matches. One card per matched value; its strip scrolls through every picture it was seen in.`));
  const clampRO = lineClamp();

  const info = (i) => ({ note: i.value ? `${i.kind}: ${i.value}` : i.kind, action: { label: "Open the record", onClick: () => open(i.f, i.facts, { title: i.value ? trunc(i.value, 80) : i.kind, subtitle: i.file || i.kind }) } });
  const tileOf = (i, list) => { const openPhoto = (card, pi, from) => zoomPhotos({ cards: list, card, pi, info, from }); return hitTile(i, list, { open, clampRO, openPhoto, onClick: (e) => openPhoto(i, coverIndex(i), e.currentTarget) }); };
  function draw(sync) {
    const list = tiles.filter((i) => (!st.sev.size || st.sev.has(i.tier)) && (!st.kind.size || [...i.kinds].some((k) => st.kind.has(k))) && (!st.src.size || i.srcs.some((s) => st.src.has(s.mod))) && (!st.loc || i.region) && (!st.q || i.hay.includes(st.q)));
    list.sort(st.sort === "new" ? (a, b) => b.t - a.t || RANK[b.tier] - RANK[a.tier] || a.file.localeCompare(b.file) : (a, b) => RANK[b.tier] - RANK[a.tier] || b.region - a.region || a.kind.localeCompare(b.kind) || a.file.localeCompare(b.file));
    status.textContent = `${fmtN(list.length)} of ${fmtN(tiles.length)} pictures`;
    const shown = list.slice(0, st.lim), row = el("div", { class: "ct-row hg-row" }, shown.slice(0, sync ? shown.length : FIRST).map((i) => tileOf(i, list))), my = ++fillTok;
    let at = row.children.length; const fill = () => { if (my !== fillTok || !row.isConnected) return; const t0 = performance.now(); while (at < shown.length && performance.now() - t0 < 8) row.append(tileOf(shown[at++], list)); if (at < shown.length) idle(fill); };   // the rest of the page arrives in idle chunks
    if (at < shown.length) idle(fill);
    root.replaceChildren(...(list.length ? [row] : [el("div", { class: "av-empty" }, "No picture matches these filters.")]),
      ...(list.length > st.lim ? [el("button", { type: "button", class: "vw-btn av-more", onClick: () => { st.lim += PAGE; draw(); } }, `Show more (${fmtN(list.length - st.lim)} left)`)] : []));
  }
  // print shows every tile, loaded now, so the page is a complete catalogue
  const beforePrint = () => { st.lim = Infinity; draw(true); root.querySelectorAll("img[loading=lazy]").forEach((im) => { im.loading = "eager"; }); };
  window.addEventListener("beforeprint", beforePrint);
  draw();
  return { unmount() { clampRO.disconnect(); window.removeEventListener("beforeprint", beforePrint); } };
}
