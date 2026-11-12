// Gallery and reader: a Photos-style grid for pictures, media and recovered files; a Notes-style reader for notes and extracted document text.
import { el, icon, seg, chip, fmtBytes, thumbSrc } from "../ui.js";
import { opener } from "../kit.js";
import { fmtN, highlight } from "../../../modules/dom.js";
import { mount as hitReader } from "./doc-reader.js";
import { fx, msOf, dayKey, dayLabel, shortDay, fmtDur, searchBox, trunc, hueOf, modulesWith } from "./shared.js";

const READER = new Set(["Notes", "Document Content", "Document Extraction", "Files With No Findings"]);
const base = (p) => String(p ?? "").split(/[\\/]/).pop();
const extOf = (n) => (/\.([A-Za-z0-9]{1,6})$/.exec(n ?? "")?.[1] ?? "").toUpperCase();
const VIDEO = /^(MOV|MP4|M4V|AVI|MKV|3GP|WEBM)$/, IMAGE = /^(JPG|JPEG|PNG|HEIC|HEIF|GIF|WEBP|BMP|TIF|TIFF|DNG)$/;
const PAGE = 240;
export const viable = (facts) => facts.length >= 6 && (!READER.has(facts[0]?.SubArtifact) || facts.filter((f) => f.Fields?.body || f.Fields?.text_content).length >= facts.length * 0.25);

function kindOf(x, name) {
  if (x.type === "Screenshot" || /screenshot/i.test(name)) return "Screenshot";
  const e = extOf(name), mime = String(x.mime_type ?? "");
  if (x.kind && !/^photo$/i.test(x.kind) && !/^video$/i.test(x.kind)) return String(x.kind);
  if (/^video/.test(mime) || VIDEO.test(e) || /^video$/i.test(x.kind ?? "")) return "Video";
  if (/^image/.test(mime) || IMAGE.test(e) || /^photo$/i.test(x.kind ?? "")) return "Photo";
  if (/^(PDF|DOCX?|XLSX?|PPTX?|TXT|RTF|ODT|CSV)$/.test(e)) return "Document";
  if (/^(ZIP|RAR|7Z|TAR|GZ|DMG)$/.test(e)) return "Archive";
  if (/^(DB|SQLITE|SQLITE3|MDB)$/.test(e)) return "Database";
  return "File";
}
const appOf = (x) => { const s = x.saved_by ?? x.album ?? x.source_app; return s ? String(s).replace(/\s*\(.*\)$/, "").replace(/^com\.apple\./, "") : null; };

export function mount(host, app, ctx) {
  if (ctx.subArtifact === "Document Extraction") return hitReader(host, app, ctx); // its rows are matches, not documents: grouped per file and read with the matches marked
  return READER.has(ctx.subArtifact) ? reader(host, app, ctx) : grid(host, app, ctx);
}

function grid(host, app, ctx) {
  const open = opener(app), carved = /^(Recovered|Carved)/.test(ctx.subArtifact);
  const items = ctx.facts.map((f) => {
    const x = f.Fields, name = fx(f, "file_name", "original_name", "matched_name") ?? base(fx(f, "path", "original_file_name") ?? "") ?? "(unnamed)";
    const t = msOf(fx(f, "taken_utc", "timestamp_utc", "modified_utc", "created_utc"));
    return { f, x, name: name || "(unnamed)", ext: extOf(name), kind: kindOf(x, name), t, app: appOf(x), del: String(x.deleted) === "true" || !!x.deleted_utc, hidden: String(x.hidden) === "true", fav: String(x.favorite) === "true", gps: x.gps_latitude != null && x.gps_latitude !== "", thumb: thumbSrc(x) };
  }).sort((a, b) => (b.t ?? 0) - (a.t ?? 0));
  const count = (fn) => items.filter(fn).length;
  const kinds = [...items.reduce((m, i) => m.set(i.kind, (m.get(i.kind) ?? 0) + 1), new Map())].sort((a, b) => b[1] - a[1]);
  const apps = [...items.reduce((m, i) => (i.app ? m.set(i.app, (m.get(i.app) ?? 0) + 1) : m), new Map())].sort((a, b) => b[1] - a[1]).slice(0, 6);
  const st = { kinds: new Set(), apps: new Set(), del: false, hidden: false, gps: false, q: "", lim: PAGE };
  const bar = [];
  if (kinds.length > 1) for (const [k, n] of kinds.slice(0, 6)) bar.push(chip(k, false, (on) => { on ? st.kinds.add(k) : st.kinds.delete(k); redo(); }, n));
  if (count((i) => i.del)) bar.push(chip("Deleted", false, (on) => { st.del = on; redo(); }, count((i) => i.del)));
  if (count((i) => i.hidden)) bar.push(chip("Hidden", false, (on) => { st.hidden = on; redo(); }, count((i) => i.hidden)));
  if (count((i) => i.gps)) bar.push(chip("Has location", false, (on) => { st.gps = on; redo(); }, count((i) => i.gps)));
  if (apps.length > 1) for (const [a, n] of apps) bar.push(chip(`Saved by ${a}`, false, (on) => { on ? st.apps.add(a) : st.apps.delete(a); redo(); }, n));
  const root = el("div", { class: "ct-grid-host", style: "--tile:150px" });
  bar.push(el("span", { class: "grow" }), seg([{ key: "112px", label: "Small" }, { key: "150px", label: "Medium" }, { key: "210px", label: "Large" }], "150px", (k) => root.style.setProperty("--tile", k), "Tile size").node, searchBox((q) => { st.q = q; redo(); }, "Search file names"));
  host.append(el("div", { class: "av-bar" }, bar), root);
  const redo = () => { st.lim = PAGE; draw(); };

  function tile(i, list) {
    const b = el("button", { type: "button", class: "ct-tile", title: i.name }, [
      el("div", { class: `ct-pv ${i.thumb ? "has" : ""}`, style: `--c:${hueOf(i.kind)}` }, [
        (() => { const ty = el("div", { class: "ct-type" }, [icon(i.kind === "Video" ? "target" : "file", 22), el("b", {}, i.ext || i.kind)]); if (!i.thumb) return ty; const im = el("img", { src: i.thumb, alt: "", loading: "lazy" }); im.addEventListener("error", () => im.replaceWith(ty), { once: true }); return im; })(),
        el("div", { class: "ct-b tl" }, [i.kind === "Screenshot" || i.kind === "Video" ? el("span", {}, i.kind === "Video" && i.x.duration_seconds ? fmtDur(i.x.duration_seconds) : i.kind) : null, carved ? el("span", {}, "Carved") : null].filter(Boolean)),
        el("div", { class: "ct-b tr" }, [i.fav ? el("span", { title: "Favourite" }, "★") : null, i.gps ? el("span", { title: "Has location" }, icon("target", 11)) : null].filter(Boolean)),
        i.del || i.hidden ? el("div", { class: "ct-b bl" }, [el("span", { class: i.del ? "bad" : "" }, i.del ? "Deleted" : "Hidden")]) : null,
      ]),
      el("div", { class: "ct-cap" }, [el("div", { class: "ct-name" }, trunc(i.name, 38)), el("div", { class: "av-meta" }, [i.app, i.x.size_bytes ? fmtBytes(Number(i.x.size_bytes)) : null, i.x.dimensions].filter(Boolean).join(" · "))]),
    ]);
    b.addEventListener("click", () => open(i.f, list.map((z) => z.f), { title: i.name, subtitle: [i.kind, i.t ? shortDay(i.t) : "no date recorded"].join(" · ") }));
    return b;
  }
  function draw() {
    const terms = st.q;
    const list = items.filter((i) => (!st.kinds.size || st.kinds.has(i.kind)) && (!st.apps.size || st.apps.has(i.app)) && (!st.del || i.del) && (!st.hidden || i.hidden) && (!st.gps || i.gps) && (!terms || i.name.toLowerCase().includes(terms)));
    const shown = list.slice(0, st.lim), nodes = []; let day = null, row = null;
    for (const i of shown) {
      const d = i.t ? dayKey(i.t) : "none";
      if (d !== day) { day = d; nodes.push(el("h3", { class: "ct-day" }, [d === "none" ? "No date recorded" : dayLabel(d), el("span", { class: "av-meta" }, ` ${fmtN(list.filter((z) => (z.t ? dayKey(z.t) : "none") === d).length)}`)])); row = el("div", { class: "ct-row" }); nodes.push(row); }
      row.appendChild(tile(i, list));
    }
    root.replaceChildren(...nodes, ...(list.length ? [] : [el("div", { class: "av-empty" }, "Nothing matches.")]), ...(list.length > st.lim ? [el("button", { type: "button", class: "vw-btn av-more", onClick: () => { st.lim += PAGE; draw(); } }, `Show more (${fmtN(list.length - st.lim)})`)] : []));
  }
  draw();
  return { destroy() {} };
}

function reader(host, app, ctx) {
  const open = opener(app), notes = ctx.subArtifact === "Notes";
  const items = ctx.facts.map((f) => {
    const x = f.Fields, body = fx(f, "body", "text_content"), locked = String(x.locked) === "true", deleted = String(x.deleted) === "true";
    return { f, x, title: fx(f, "title") ?? (base(fx(f, "path")) || "(untitled)"), body: locked ? null : body, locked, deleted, folder: deleted ? "Recently Deleted" : (fx(f, "folder", "source_root") ?? "Documents"), t: msOf(fx(f, "modified_utc", "created_utc")), hits: fx(f, "entity_hits") === "yes" || !!x.finding_refs };
  }).sort((a, b) => (!!b.body - !!a.body) || (b.t ?? 0) - (a.t ?? 0) || a.title.localeCompare(b.title));
  const folders = [...items.reduce((m, i) => m.set(i.folder, (m.get(i.folder) ?? 0) + 1), new Map())].sort((a, b) => b[1] - a[1]);
  const st = { folders: new Set(), hits: false, locked: false, q: "", sel: null, lim: 120, full: false };
  const bar = [];
  if (folders.length > 1) for (const [k, n] of folders.slice(0, 6)) bar.push(chip(k, false, (on) => { on ? st.folders.add(k) : st.folders.delete(k); redo(); }, n));
  if (items.some((i) => i.hits)) bar.push(chip("Has hits", false, (on) => { st.hits = on; redo(); }, items.filter((i) => i.hits).length));
  if (items.some((i) => i.locked)) bar.push(chip("Locked", false, (on) => { st.locked = on; redo(); }, items.filter((i) => i.locked).length));
  host.appendChild(el("div", { class: "av-bar" }, [...bar, el("span", { class: "grow" }), searchBox((q) => { st.q = q; redo(); }, "Search titles and text")]));
  const l = el("div", { class: "l" }), r = el("div", { class: "r ct-read" });
  host.appendChild(el("div", { class: "av-stage av-split" }, [l, r]));
  const redo = () => { st.lim = 120; draw(); };
  let list = [];

  function draw() {
    list = items.filter((i) => (!st.folders.size || st.folders.has(i.folder)) && (!st.hits || i.hits) && (!st.locked || i.locked) && (!st.q || `${i.title} ${i.body ?? ""}`.toLowerCase().includes(st.q)));
    if (!list.includes(st.sel)) { st.sel = list[0] ?? null; st.full = false; }
    l.replaceChildren(...[el("div", { class: "av-meta", style: "padding:4px 8px 8px" }, `${fmtN(list.length)} ${notes ? "note" : "document"}${list.length === 1 ? "" : "s"}`), ...list.slice(0, st.lim).map((i) => {
      const row = el("button", { type: "button", class: `av-row ${i === st.sel ? "sel" : ""}`, style: "flex-direction:column;align-items:stretch;gap:2px;padding:8px 12px" }, [
        el("div", { style: "display:flex;gap:6px;align-items:center" }, [i.locked ? icon("lock", 13) : null, el("b", { class: "grow" }, trunc(i.title, 60)), i.hits ? el("span", { class: "vw-flag" }, "Hits") : null]),
        el("div", { class: "av-meta ct-snip" }, i.locked ? "Locked. Content not readable." : trunc((i.body ?? "").replace(/\s+/g, " "), 70) || "No text extracted"),
        el("div", { class: "av-meta" }, [i.folder, i.t ? shortDay(i.t) : null].filter(Boolean).join(" · ")),
      ]);
      row.addEventListener("click", () => { st.sel = i; st.full = false; draw(); });
      return row;
    }), list.length > st.lim ? el("button", { type: "button", class: "vw-btn av-more", onClick: () => { st.lim += 120; draw(); } }, `Show more (${fmtN(list.length - st.lim)})`) : null].filter(Boolean));
    const i = st.sel;
    if (!i) { r.replaceChildren(el("div", { class: "av-empty" }, "Nothing matches.")); return; }
    const x = i.x, terms = st.q ? [st.q] : [], text = i.body ?? "", cap = st.full ? text.length : 20000;
    const piiMod = modulesWith(app, "PII Hit")[0];
    r.replaceChildren(...[
      el("div", { style: "display:flex;gap:12px;align-items:flex-start" }, [el("div", { style: "flex:1;min-width:0" }, [el("h2", { class: "av-title", style: "font-size:var(--fs-title3)" }, i.title), el("div", { class: "av-meta" }, [i.folder, i.t ? `Modified ${shortDay(i.t)}` : null, x.format, x.page_count ? `${x.page_count} page(s)` : null, x.account].filter(Boolean).join(" · ")), x.path ? el("div", { class: "av-mono", style: "overflow-wrap:anywhere;margin-top:4px" }, x.path) : null]), el("button", { type: "button", class: "vw-btn", onClick: () => open(i.f, list.map((z) => z.f), { title: i.title, subtitle: i.folder }) }, "Open full record")]),
      x.ocr_confidence != null || String(x.probabilistic_transcription) === "true" ? el("div", { class: "vw-note", style: "margin:12px 0" }, [icon("warn", 16), el("div", {}, `Read from an image by character recognition${x.ocr_confidence != null ? ` (confidence ${x.ocr_confidence}%)` : ""}. The text may contain mistakes.`)]) : null,
      i.hits ? el("div", { class: "av-meta", style: "margin:10px 0" }, ["This text contains personal data or keyword matches. ", piiMod ? el("a", { href: `#/m/${encodeURIComponent(piiMod)}/PII%20Hit`, style: "color:var(--tint-strong)" }, "Open the hits in context") : null]) : null,
      i.locked ? el("div", { class: "av-empty" }, "This note is locked. Its content is not readable without the owner's password.") : text ? el("div", { class: "ct-body" }, [...(terms.length ? highlight(text.slice(0, cap), terms, [], []) : [text.slice(0, cap)]), text.length > cap ? el("button", { type: "button", class: "vw-btn av-more", onClick: () => { st.full = true; draw(); } }, `Show the remaining ${fmtN(text.length - cap)} characters`) : null]) : el("div", { class: "av-empty" }, [x.extraction_error ?? x.content_class_reason ?? "No text could be extracted from this item.", x.hex_preview ? el("div", { class: "av-mono", style: "margin-top:8px;overflow-wrap:anywhere" }, trunc(x.hex_preview, 400)) : null])].filter(Boolean));
  }
  draw();
  return { destroy() {} };
}
