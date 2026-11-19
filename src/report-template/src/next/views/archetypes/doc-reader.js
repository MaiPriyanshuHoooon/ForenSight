// Reader for "Files With No Findings": one entry per file, its extracted body text read from the document module's own island, no highlights.
import { el, icon, chip, pickChip } from "../ui.js";
import { opener, basename, dirname } from "../kit.js";
import { fmtN } from "../../../modules/dom.js";
import { readModuleFacts } from "../../../modules/data.js";
import { searchBox, trunc } from "./shared.js";

let bodies = null; // path -> extracted text, read once from the document module's island
const loadBodies = () => (bodies ??= readModuleFacts("crossplatform.contentextraction").then((fs) => new Map(fs.filter((f) => f.Fields?.text_content && f.Fields?.path).map((f) => [f.Fields.path, String(f.Fields.text_content)]))).catch(() => new Map()));
const FORMAT = { pdf: "PDF", image: "Image", text: "Text", docx: "Word", xlsx: "Excel", pptx: "PowerPoint" };
const fmtName = (f) => FORMAT[String(f).toLowerCase()] ?? (f ? String(f).toUpperCase() : "Unknown");
const CAP = 40000;

export const viable = (facts) => facts.length > 0;

export function mount(host, app, ctx) {
  const open = opener(app);
  let dead = false;
  const note = el("div", { class: "av-meta", style: "padding:var(--s4)" }, "Loading the extracted text…");
  host.appendChild(note);
  loadBodies().then((map) => { if (!dead) { note.remove(); build(map); } });

  function build(map) {
    const byPath = new Map();
    for (const f of ctx.facts) { const p = f.Fields?.path ?? "(no path)"; (byPath.get(p) ?? byPath.set(p, []).get(p)).push(f); }
    const items = [...byPath].map(([path, fs]) => {
      const f = fs[0], x = f.Fields ?? {}, body = map.get(path) ?? (x.text_content ? String(x.text_content) : "");
      return { path, f, fs, x, title: basename(path) || path, dir: dirname(path), body, format: fmtName(x.format), err: x.extraction_error && x.extraction_error !== "None" ? String(x.extraction_error) : "", hay: `${path} ${body}`.toLowerCase() };
    }).sort((a, b) => (!!b.body - !!a.body) || a.title.localeCompare(b.title));
    const formats = [...items.reduce((m, i) => m.set(i.format, (m.get(i.format) ?? 0) + 1), new Map())].sort((a, b) => b[1] - a[1]);
    const st = { formats: new Set(), nobody: false, q: "", sel: items[0] ?? null, lim: 120, full: false };
    const noBody = items.filter((i) => !i.body).length;
    const bar = [...(formats.length > 1 ? formats.slice(0, 6).map(([k, n]) => pickChip(k, st.formats, k, () => { redo(); }, n)) : []),
      ...(noBody ? [chip("No text carried", false, (on) => { st.nobody = on; redo(); }, noBody)] : []), el("span", { class: "grow" }), searchBox((q) => { st.q = q; redo(); }, "Search files and text")];
    host.appendChild(el("div", { class: "av-bar" }, bar));
    const l = el("div", { class: "l" }), r = el("div", { class: "r ct-read" });
    host.appendChild(el("div", { class: "av-stage av-split" }, [l, r]));
    const redo = () => { st.lim = 120; draw(); };

    function draw() {
      const list = items.filter((i) => (!st.formats.size || st.formats.has(i.format)) && (!st.nobody || !i.body) && (!st.q || i.hay.includes(st.q)));
      if (!list.includes(st.sel)) { st.sel = list[0] ?? null; st.full = false; }
      l.replaceChildren(...[el("div", { class: "av-meta", style: "padding:4px 8px 8px" }, `${fmtN(list.length)} file${list.length === 1 ? "" : "s"} with no findings`), ...list.slice(0, st.lim).map((i) => {
        const row = el("button", { type: "button", class: `av-row ${i === st.sel ? "sel" : ""}`, style: "flex-direction:column;align-items:stretch;gap:2px;padding:8px 12px" }, [
          el("div", { style: "display:flex;gap:6px;align-items:center" }, [el("b", { class: "grow" }, trunc(i.title, 60)), el("span", { class: "vw-flag" }, i.format)]),
          el("div", { class: "av-meta ct-snip" }, i.body ? trunc(i.body.replace(/\s+/g, " "), 70) : i.err ? "Could not be read" : "No text carried"),
          el("div", { class: "av-meta ct-snip" }, trunc(i.dir.split("/").slice(-3).join("/"), 60))]);
        row.addEventListener("click", () => { st.sel = i; st.full = false; draw(); });
        return row;
      }), list.length > st.lim ? el("button", { type: "button", class: "vw-btn av-more", onClick: () => { st.lim += 120; draw(); } }, `Show more (${fmtN(list.length - st.lim)})`) : null].filter(Boolean));
      const i = st.sel;
      if (!i) { r.replaceChildren(el("div", { class: "av-empty" }, "Nothing matches.")); return; }
      r.scrollTop = 0;
      const x = i.x, cap = st.full ? i.body.length : CAP, meta = [i.format, x.extraction_method && x.extraction_method !== "None" ? x.extraction_method : null, x.page_count && x.page_count !== "None" ? `${x.page_count} page${x.page_count === "1" ? "" : "s"}` : null, i.dir].filter(Boolean).join(" · ");
      r.replaceChildren(
        el("div", { style: "display:flex;gap:12px;align-items:flex-start" }, [el("div", { style: "flex:1;min-width:0" }, [el("h2", { class: "av-title", style: "font-size:var(--fs-title3)" }, i.title), el("div", { class: "av-meta", style: "overflow-wrap:anywhere" }, meta)]),
          el("button", { type: "button", class: "vw-btn", onClick: () => open(i.f, i.fs, { title: i.title, subtitle: "File with no findings" }) }, "Open full record")]),
        x.ocr_confidence != null && x.ocr_confidence !== "None" || String(x.probabilistic_transcription) === "true" ? el("div", { class: "vw-note", style: "margin:12px 0" }, [icon("warn", 16), el("div", {}, `Read from an image by character recognition${x.ocr_confidence && x.ocr_confidence !== "None" ? ` (${x.ocr_confidence}% confidence)` : ""}. Words may be misread.`)]) : "", // "" not null: replaceChildren(null) prints "null"
        el("h4", { class: "dr-h" }, "Extracted text"),
        i.body ? el("div", { class: "ct-body dr-text" }, [i.body.slice(0, cap), i.body.length > cap ? el("button", { type: "button", class: "vw-btn av-more", onClick: () => { st.full = true; draw(); } }, `Show the remaining ${fmtN(i.body.length - cap)} characters`) : null])
          : el("div", { class: "vw-note", style: "margin:4px 0" }, [icon("warn", 16), el("div", {}, i.err ? `This file could not be read: ${i.err}. No text was extracted.` : "No extracted text is carried for this file. It may hold no text, be binary or empty, or its text was left out of the report to keep it small. The complete record is in facts.json beside this report.")]));
    }
    draw();
  }
  return { destroy() { dead = true; } };
}
