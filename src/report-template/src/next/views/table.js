// The modern table every sub-artifact falls back to: virtualised rows, sort, per-column filters, export.
import { el, icon, sevPill, isScored, fmtBytes, downloadBlob, btn, PREVIEW_KEY } from "./ui.js";
import { fmtInstant, isInstant, fmtN, onDisplayTimezoneChange, instantSearchSpellings } from "../../modules/dom.js";
import { collectColumns, CREDENTIAL_KEY_PATTERN } from "../../modules/data.js";
import { fieldLabelFor, fieldValueFor, isHiddenField, isRedundantField } from "../../modules/field-labels.js";
import { inferColumn, newColumnState, isActive, rowPasses, sortRows } from "../../modules/column-filters.js";
import { estimateColumnWidth } from "../../modules/resizable-table.js";
import { severityTier } from "../../modules/theme.js";
import { openRecord, prettyEnum, XML_RE } from "./drawer.js";
import { menu, landOn } from "../shell/kit.js";
import { viewExport } from "../shell/viewexport.js";

// one-shot target from a link ("Open in Table"): the next table holding this artifact pages to it, scrolls it to the top and highlights it
let landTarget = null, landT = 0;
export const landInTable = (f) => { landTarget = f; clearTimeout(landT); landT = setTimeout(() => { landTarget = null; }, 8000); };
export const hasLandTarget = (sub) => landTarget?.SubArtifact === sub;
const sameFact = (a, b) => a === b || (a?.SubArtifact === b?.SubArtifact && a?.ModuleId === b?.ModuleId && JSON.stringify(a?.Fields) === JSON.stringify(b?.Fields));

const savedWidths = new Map(); // column widths the operator dragged, kept per sub-artifact for the session

const OVERSCAN = 8, LONG_FIELD = 500, PAGE_SIZE = 250; // page size matches main's facts-table
const HIDDEN = new Set(["noise_class", "noise_reason"]);
const NOISE = "noise_class";
const SEARCH_LONG = 500;
const BYTE_KEY = /(^|_)(size|allocated|bytes)(_bytes)?$|_bytes$/i;
const MONO_RE = /^[\/~]|^[A-Za-z]:\\|\.[a-z0-9]{2,5}$|^[0-9a-f]{16,}$/i;
const plural = (n, one, many) => `${fmtN(n)} ${n === 1 ? one : many}`;
const blank = (v) => v == null || v === "";
const ymd = (t) => { const d = new Date(t), p = (n) => String(n).padStart(2, "0"); return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`; };

// Mirrors main's facts-table.js ranked recency (RECENCY_FIELD_ORDER, then any *_utc) and tie-breaks; kept local so the bundle skips main's chart code.
const RECENCY = ["si_modified_utc", "modified_utc", "last_modified_utc", "last_modified", "mtime", "time_created_utc", "event_time", "timestamp_utc", "timestamp", "last_change_utc", "first_change_utc", "last_run_utc", "start_time_utc", "start_utc", "visit_time_utc", "last_visit_utc", "visit_utc", "deletion_time_utc", "deleted_utc", "si_mft_changed_utc", "key_last_write_utc", "date_added_utc", "date_created_utc", "created_utc", "si_created_utc", "si_accessed_utc", "accessed_utc"];
const FORMAT_RANK = new Map(["image", "pdf", "docx", "text", "pptx"].map((f, i) => [f, i]));
const ORPHAN = "Path unknown (";
const parseAt = (F, k) => { const v = F?.[k]; if (blank(v)) return null; const t = new Date(v).getTime(); return Number.isNaN(t) ? null : t; };
const recencyKey = (fact) => { const F = fact.Fields; for (const k of RECENCY) if (parseAt(F, k) != null) return k; for (const k of Object.keys(F ?? {})) if (/_utc$/i.test(k) && parseAt(F, k) != null) return k; return null; };
const tsOf = (fact) => { const k = recencyKey(fact); return k == null ? null : parseAt(fact.Fields, k); };
const formatRank = (f) => FORMAT_RANK.get(String(f.Fields?.format ?? "").toLowerCase()) ?? FORMAT_RANK.size;
const bySeqDesc = (a, b) => { const x = Number(a.fact.Fields?.sequence), y = Number(b.fact.Fields?.sequence); return Number.isNaN(x) || Number.isNaN(y) ? 0 : y - x; };
const byOrphan = (a, b) => {
  const o = (e) => String(e.fact.Fields?.path ?? "").startsWith(ORPHAN), ao = o(a), bo = o(b);
  if (ao !== bo) return ao ? 1 : -1;
  if (!ao) return 0;
  const pr = (e) => { const n = parseInt(e.fact.Fields?.parent_record, 10); return Number.isNaN(n) ? Infinity : n; }, ap = pr(a), bp = pr(b);
  return ap === bp ? 0 : ap < bp ? -1 : 1;
};
const HEX_DUMP = /^(?:[0-9a-f]{8}\s+)?(?:[0-9a-f]{2}\s+){7,}/i;
const cellText = (k, v) => {
  if (blank(v)) return "";
  if (typeof v === "string" && HEX_DUMP.test(v)) return `Hex dump, ${fmtN((v.match(/(?:^|\s)[0-9a-f]{2}(?=\s)/gi) ?? []).length)} bytes`; // rule 28: raw hex never shows as the value
  if (BYTE_KEY.test(k) && /^\d+$/.test(String(v))) return fmtBytes(v) ?? String(v);
  const d = prettyEnum(fmtInstant(fieldValueFor(k, v)));
  return typeof d === "object" ? JSON.stringify(d) : String(d).replace(/\s*\n\s*/g, " \u00b7 "); // a one-line cell: line breaks read as separators
};
const csvCell = (v) => { let s = blank(v) ? "" : String(v); if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`; return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s; };

/** Mounts the table into `host`; the CSV/JSON/row-count line goes into opts.controls (the page head) when given. opts: { facts, subArtifact, stem, controls, onChange(count) } -> { destroy, matched() } */
export function mountTable(host, app, opts) {
  const { facts, subArtifact } = opts;
  const isXml = (c) => facts.some((f) => !blank(f.Fields?.[c])) && facts.every((f) => blank(f.Fields?.[c]) || XML_RE.test(String(f.Fields[c])));
  const avgLen = (c) => { let n = 0, t = 0; for (const f of facts.slice(0, 200)) { const v = f.Fields?.[c]; if (!blank(v)) { n++; t += String(v).length; } } return n ? t / n : 0; };
  const populated = collectColumns(facts).filter((c) => !HIDDEN.has(c) && !isHiddenField(c) && !PREVIEW_KEY.test(c) && !isXml(c) && !facts.every((f) => blank(f.Fields?.[c]) || isRedundantField(c, f.Fields))); // preview keys and event XML stay in the drawer (decoded), search and exports
  const constant = facts.length < 3 ? [] : populated.filter((c) => {
    const seen = new Set();
    for (const f of facts) { const v = f.Fields?.[c]; if (blank(v)) return false; seen.add(v); if (seen.size > 1) return false; }
    return seen.size === 1;
  });
  const sparse = populated.filter((c) => !constant.includes(c) && facts.length >= 2 && facts.filter((f) => !blank(f.Fields?.[c])).length <= facts.length * 0.05);
  const keep = populated.filter((c) => !constant.includes(c) && !sparse.includes(c));
  // column order by what an officer reads first: the object, then when, then the rest, then long text, then bookkeeping ids
  const OBJECT = /(file_?name|process_?name|command_?line|command|cmdline|path|executable|url|host|domain|title|term|ssid|matchedvalue|entitytype)$|(^|_)(name|exe|image|app|application|label)$/i;
  const ACTOR = /(user|username|account|user_?name)$/i;
  const WHEN = /_utc$|time|date|(^|_)(at|when|modified|created|accessed)$/i;
  const PLUMB = /(sid|_id|record_number|rowid|sequence|offset|provider|channel|keywords|task|opcode|level|version|correlation|computer|inode|parent_record)$/i;
  const rank = (c) => (/(^|_)event_id$/i.test(c) ? 1 : PLUMB.test(c) ? 4 : avgLen(c) > 160 ? 3 : OBJECT.test(c) ? 0 : ACTOR.test(c) ? 0.5 : WHEN.test(c) ? 1 : 2);
  const sameAs = (c, e) => { let n = 0; for (const f of facts.slice(0, 300)) { const v = f.Fields?.[c]; if (blank(v)) continue; n++; if (cellText(c, v) !== cellText(e, f.Fields?.[e])) return false; } return n > 0; }; // a column that repeats an earlier one adds nothing
  const base0 = keep.length ? keep : populated.filter((c) => !constant.includes(c));
  const columns = base0.filter((c, i) => !base0.slice(0, i).some((e) => sameAs(c, e))).map((c, i) => [c, i]).sort((a, b) => rank(a[0]) - rank(b[0]) || a[1] - b[1]).map((x) => x[0]);
  const emptied = sparse.filter((c) => !columns.includes(c)); // empty columns stay in the drawer and exports
  const scored = facts.some(isScored);
  const dated = facts.some((f) => tsOf(f) != null);
  const noiseCount = facts.filter((f) => f.Fields?.[NOISE]).length;
  const allKeys = collectColumns(facts); // exports and search read every field, noise columns included

  const entries = facts.map((fact) => ({ fact, ts: tsOf(fact), st: null }));
  const defaultSource = facts.find((f) => f.Fields?.is_default_browser === "yes")?.Fields?.browser ?? null;
  const anyFormat = facts.some((f) => !blank(f.Fields?.format)), anySeq = facts.some((f) => !blank(f.Fields?.sequence) && !Number.isNaN(Number(f.Fields.sequence)));
  const anyOrphan = facts.some((f) => String(f.Fields?.path ?? "").startsWith(ORPHAN));
  if (dated || defaultSource || anyFormat || anySeq || anyOrphan) {
    const pin = (f) => (f.Fields?.is_default_browser === "yes" ? 0 : 1);
    entries.sort((a, b) => (defaultSource ? pin(a.fact) - pin(b.fact) : 0) || (anyOrphan ? byOrphan(a, b) : 0) || (a.ts === b.ts ? 0 : a.ts == null ? 1 : b.ts == null ? -1 : b.ts - a.ts) || (anySeq ? bySeqDesc(a, b) : 0) || (anyFormat ? formatRank(a.fact) - formatRank(b.fact) : 0));
  }

  let sort = null;
  const colState = new Map();
  let measure = null;
  const hdrW = (label) => { const g = (measure ??= document.createElement("canvas").getContext("2d")); g.font = `600 12px ${getComputedStyle(document.body).fontFamily}`; return Math.ceil(g.measureText(label).width) + 52; };
  const labels = columns.map((c) => fieldLabelFor(c, facts.some((f) => isInstant(f.Fields?.[c]))));
  const widths = columns.map((c, i) => Math.max(Math.min(420, hdrW(labels[i])), Math.min(380, Math.max(110, Math.round(estimateColumnWidth(c, facts) * 0.88)))));
  if (scored) widths.unshift(104);
  const wKey = subArtifact + "\u0000" + columns.join("|");
  const saved = savedWidths.get(wKey);
  if (saved?.length === widths.length) widths.splice(0, widths.length, ...saved);
  const sevOffset = scored ? 1 : 0;
  let scale = 1; // spare card width is spread across every column in proportion, not dumped on the last one
  const base = () => widths.reduce((a, b) => a + b, 0);
  const wOf = (i) => Math.round(widths[i] * scale);
  const total = () => widths.reduce((a, _, i) => a + wOf(i), 0);
  const fitRowH = () => { // lines needed by the 90th-percentile row; long paths wrap instead of ending in an ellipsis
    let lines = 1;
    const sample = matched.slice(0, 300);
    columns.forEach((c, i) => {
      const w = Math.max(40, wOf(i + sevOffset) - 24), need = sample.map((e) => { const v = e.fact.Fields?.[c]; return blank(v) ? 1 : Math.min(3, Math.ceil(Math.min(300, cellText(c, v).length) * 7 / w)); }).sort((a, b) => a - b);
      lines = Math.max(lines, need[Math.floor(need.length * 0.9)] ?? 1);
    });
    ROW_H = Math.max(40, 22 + lines * 18);
  };
  const fitWidth = () => { scale = Math.max(1, ((scroll.clientWidth || 0) - 2) / base()); };
  const applyWidths = () => { fitWidth(); fitRowH(); [...thead.children].forEach((c, k) => { c.style.width = `${wOf(k)}px`; }); thead.style.width = `${total()}px`; renderRows(true); };
  const infer = columns.map((c) => inferColumn(facts.map((f) => f.Fields?.[c]), (v) => fieldValueFor(c, v)));
  const monoCol = columns.map((c) => { let n = 0, m = 0; for (const f of facts) { const v = f.Fields?.[c]; if (blank(v)) continue; n++; if (typeof v === "string" && MONO_RE.test(v)) m++; } return n > 0 && m >= n * 0.8; });
  columns.forEach((c, i) => { if (infer[i]) colState.set(c, { kind: infer[i].kind, state: newColumnState(), disp: (v) => fieldValueFor(c, v), choices: infer[i].choices }); });

  let ROW_H = 40; // grows with the longest wrapped cell so no value is cut off
  let matched = entries, printing = false, query = "", showNoise = false, page = 0;
  const unpaged = () => printing || !!document.documentElement.dataset.printMode; // an exhibit prints every matched row
  const pageCount = () => Math.max(1, Math.ceil(matched.length / PAGE_SIZE));
  const view = () => (unpaged() ? matched : matched.slice(page * PAGE_SIZE, (page + 1) * PAGE_SIZE));

  // ---- controls ----
  const status = el("span", { class: "vw-status", "aria-live": "polite" }, "");
  const clearBtn = btn("Clear Filters", null, () => { sort = null; query = ""; searchIn.value = ""; for (const c of colState.values()) Object.assign(c.state, newColumnState()); refilter(); }, "ghost");
  clearBtn.hidden = true;

  // The top bar owns the time-zone switch; tables only re-render when it changes.
  const tzHandler = () => renderRows(true);
  onDisplayTimezoneChange(tzHandler);

  const exportRows = () => matched.map((e) => e.fact);
  const searchIn = el("input", { type: "search", class: "vw-input", placeholder: "Search this table", "aria-label": `Search ${subArtifact}`, autocomplete: "off" });
  const searchBox = el("label", { class: "vw-search no-print" }, [icon("search", 14), searchIn]);
  let debounce = 0;
  searchIn.addEventListener("input", () => { clearTimeout(debounce); const go = () => { query = searchIn.value.trim().toLowerCase(); refilter(); }; if (facts.length > 1500) debounce = setTimeout(go, 160); else go(); });
  const noiseCb = el("input", { type: "checkbox", "aria-label": "Show artifacts excluded as system activity" });
  noiseCb.addEventListener("change", () => { showNoise = noiseCb.checked; refilter(); });
  const noiseToggle = noiseCount ? el("label", { class: "vw-noise no-print" }, [noiseCb, `Show ${fmtN(noiseCount)} excluded as system activity`]) : null;
  // one string per row: every field in raw, UTC and zone spelling (like main); long fields are checked lazily
  const rowText = (e) => (e.st ??= [subArtifact, ...allKeys.flatMap((c) => { const v = e.fact.Fields?.[c] ?? ""; return typeof v === "string" && v.length > SEARCH_LONG ? [] : instantSearchSpellings(v); })].join(" ").toLowerCase());
  const rowMatches = (e, q) => rowText(e).includes(q) || allKeys.some((c) => { const v = e.fact.Fields?.[c]; return typeof v === "string" && v.length > SEARCH_LONG && v.toLowerCase().includes(q); });
  const mask = (k, v) => (CREDENTIAL_KEY_PATTERN.test(k) && v ? "•".repeat(8) : v);
  const stem = opts.stem ?? "forensight-" + subArtifact.toLowerCase().replace(/[^a-z0-9]+/g, "-");
  const doCsv = () => { // raw field keys, every field (noise columns too), module and sub-artifact first, like facts.json
    let out = ["ModuleId", "SubArtifact", "Severity", "Classification", ...allKeys].map(csvCell).join(",") + "\r\n";
    for (const f of exportRows()) out += [f.ModuleId ?? "", f.SubArtifact ?? subArtifact, f.Severity ?? "", f.Classification ?? "", ...allKeys.map((c) => mask(c, f.Fields?.[c]))].map(csvCell).join(",") + "\r\n";
    downloadBlob(`${stem}.csv`, out, "text/csv");
  };
  const doJson = () => downloadBlob(`${stem}.json`, JSON.stringify(exportRows().map((f) => ({ ...f, Fields: Object.fromEntries(Object.entries(f.Fields ?? {}).map(([k, v]) => [k, mask(k, v)])) })), null, 2), "application/json");

  const dl = btn("Download", "download", () => menu(dl, [[`CSV (${plural(matched.length, "artifact", "artifacts")})`, doCsv], [`JSON (${plural(matched.length, "artifact", "artifacts")})`, doJson]]));
  dl.setAttribute("aria-haspopup", "menu");
  const me = { label: subArtifact, rows: () => matched.length, csv: doCsv, json: doJson };
  if (!document.documentElement.dataset.printMode) viewExport.cur = me; // print-root copies must not hijack the toolbar export
  const bar = el("div", { class: "vw-tools no-print" }, [searchBox, status, noiseToggle, clearBtn, dl]);

  // ---- table ----
  const thead = el("div", { class: "vw-thead", role: "row" });
  const body = el("div", { class: "vw-body", role: "rowgroup" });
  const scroll = el("div", { class: "vw-scroll", role: "table", "aria-label": subArtifact, "aria-rowcount": String(facts.length) }, [thead, body]);
  const pgLabel = el("span", { class: "vw-pglabel", "aria-live": "polite" }, "");
  const pgBtn = (label, aria, fn) => { const b = el("button", { type: "button", class: "vw-btn", "aria-label": aria }, label); b.addEventListener("click", fn); return b; };
  const pgFirst = pgBtn("« First", "First page", () => setPage(0)), pgPrev = pgBtn("‹ Prev", "Previous page", () => setPage(page - 1)), pgNext = pgBtn("Next ›", "Next page", () => setPage(page + 1)), pgLast = pgBtn("Last »", "Last page", () => setPage(Infinity));
  const foot = el("div", { class: "vw-foot no-print", role: "navigation", "aria-label": "Pages" }, [pgFirst, pgPrev, pgLabel, pgNext, pgLast]);
  status.title = dated ? "Newest first unless sorted" : "Collection order unless sorted";
  const root = el("div", { class: "vw-table" }, [scroll, foot]);

  let popover = null;
  const closePop = () => { popover?.remove(); popover = null; };
  const onDoc = (e) => { if (popover && !popover.contains(e.target) && !e.target.closest(".vw-th button")) closePop(); };
  document.addEventListener("pointerdown", onDoc);
  const onKey = (e) => { if (e.key === "Escape" && popover) { closePop(); } };
  document.addEventListener("keydown", onKey);

  function openFilter(ci, anchor) {
    if (popover?._anchor === anchor) return closePop(); // second click on the same trigger closes it
    closePop();
    const c = columns[ci], cs = colState.get(c); if (!cs) return;
    const { kind, state } = cs;
    const parts = [el("h5", {}, labels[ci])];
    const mkSort = (dir, label) => { const b = btn(label, dir === "asc" ? "up" : "down", () => { setSort(c, dir); closePop(); }); return b; };
    parts.push(el("div", { class: "sortrow" }, [mkSort("asc", kind === "time" ? "Oldest" : "A–Z"), mkSort("desc", kind === "time" ? "Newest" : "Z–A")]));
    const apply = () => { refilter(); };
    if (kind === "choice") {
      const counts = new Map(); for (const f of facts) { const v = f.Fields?.[c]; const k = blank(v) ? "" : String(cs.disp(v)); counts.set(k, (counts.get(k) ?? 0) + 1); }
      parts.push(el("div", { class: "opts" }, cs.choices.map(([val, n]) => {
        const cb = el("input", { type: "checkbox" }); cb.checked = state.sel.has(val);
        cb.addEventListener("change", () => { cb.checked ? state.sel.add(val) : state.sel.delete(val); apply(); });
        return el("label", {}, [cb, el("span", {}, val), el("span", { class: "n" }, fmtN(n))]);
      })));
    } else if (kind === "number") {
      const lo = el("input", { type: "number", placeholder: "Min" }), hi = el("input", { type: "number", placeholder: "Max" });
      lo.value = state.min ?? ""; hi.value = state.max ?? "";
      lo.addEventListener("input", () => { state.min = lo.value === "" ? null : Number(lo.value); apply(); });
      hi.addEventListener("input", () => { state.max = hi.value === "" ? null : Number(hi.value); apply(); });
      parts.push(lo, hi);
    } else if (kind === "time") {
      const a = el("input", { type: "date", "aria-label": `${labels[ci]} from` }), z = el("input", { type: "date", "aria-label": `${labels[ci]} to` });
      if (state.from != null) a.value = ymd(state.from); if (state.to != null) z.value = ymd(state.to);
      a.addEventListener("input", () => { state.from = a.value ? new Date(`${a.value}T00:00:00`).getTime() : null; apply(); }); // whole days on the browser clock, like main
      z.addEventListener("input", () => { state.to = z.value ? new Date(`${z.value}T23:59:59.999`).getTime() : null; apply(); });
      parts.push(el("h5", {}, "From"), a, el("h5", {}, "To"), z);
    } else {
      const has = el("input", { type: "text", placeholder: "Contains" }), not = el("input", { type: "text", placeholder: "Does not contain" });
      has.value = state.has; not.value = state.not;
      has.addEventListener("input", () => { state.has = has.value.trim().toLowerCase(); apply(); });
      not.addEventListener("input", () => { state.not = not.value.trim().toLowerCase(); apply(); });
      parts.push(has, not);
    }
    parts.push(el("div", { class: "row2" }, [btn("Reset Column", null, () => { Object.assign(state, newColumnState()); if (sort?.col === c) sort = null; closePop(); refilter(); }, "ghost")]));
    popover = el("div", { class: "vw-pop", role: "dialog", "aria-label": `Filter ${labels[ci]}` }, parts);
    popover._anchor = anchor;
    document.body.appendChild(popover);
    const r = anchor.getBoundingClientRect(), pr = popover.getBoundingClientRect();
    popover.style.left = Math.max(8, Math.min(r.left, innerWidth - pr.width - 8)) + "px";
    popover.style.top = Math.min(r.bottom + 6, innerHeight - pr.height - 8) + "px";
  }
  function setSort(col, dir) { sort = dir ? { col, dir } : null; refilter(); }

  function buildHead() {
    const kids = [];
    if (scored) kids.push(el("div", { class: "vw-th", style: `width:${wOf(0)}px` }, [el("span", { class: "t" }, "Severity")]));
    columns.forEach((c, i) => {
      const w = wOf(i + sevOffset);
      const active = sort?.col === c, cs = colState.get(c);
      const t = el("button", { type: "button", class: "sortbtn", "aria-label": `Sort by ${labels[i]}`, style: "width:auto;flex:0 1 auto;min-width:0" }, [el("span", { class: "t" }, labels[i]), active ? icon(sort.dir === "asc" ? "up" : "down", 12) : null]);
      t.addEventListener("click", () => setSort(c, active ? (sort.dir === "asc" ? "desc" : null) : (infer[i]?.kind === "time" ? "desc" : "asc")));
      const fOn = cs && isActive(cs.kind, cs.state);
      const fb = cs ? el("button", { type: "button", class: fOn ? "on" : "", "aria-label": `Filter ${labels[i]}`, "aria-pressed": String(!!fOn) }, [icon("filter", 13)]) : null;
      fb?.addEventListener("click", () => openFilter(i, fb));
      const rz = el("span", { class: "rz", "aria-hidden": "true", title: "Drag to resize. Double-click to fit." });
      const k = i + sevOffset, setW = (w) => { widths[k] = Math.max(70, Math.min(900, Math.round(w))); applyWidths(); savedWidths.set(wKey, widths.slice()); };
      rz.addEventListener("pointerdown", (e) => {
        e.preventDefault(); e.stopPropagation();
        const x0 = e.clientX, w0 = widths[k]; // document-level listeners: no pointer capture needed, so the drag survives leaving the handle
        const mv = (m) => setW(w0 + (m.clientX - x0) / scale);
        const up = () => { document.removeEventListener("pointermove", mv); document.removeEventListener("pointerup", up); document.removeEventListener("pointercancel", up); };
        document.addEventListener("pointermove", mv); document.addEventListener("pointerup", up); document.addEventListener("pointercancel", up);
      });
      rz.addEventListener("click", (e) => e.stopPropagation());
      rz.addEventListener("dblclick", (e) => { e.stopPropagation(); setW(fitOf(columns[i], labels[i], !!cs)); });
      kids.push(el("div", { class: `vw-th ${infer[i]?.kind === "number" ? "num" : ""}`, role: "columnheader", style: `width:${w}px` }, [t, fb, rz]));
    });
    thead.style.width = `${total()}px`;
    thead.replaceChildren(...kids);
  }

  // content-fit width: widest of the header and the first rows, plus cell padding and the filter button
  function fitOf(c, label, filterable) {
    measure ??= document.createElement("canvas").getContext("2d");
    measure.font = `13px ${getComputedStyle(scroll).fontFamily}`;
    let w = measure.measureText(label).width + (filterable ? 44 : 24);
    for (let r = 0, n = Math.min(matched.length, 300); r < n; r++) { const v = matched[r].fact.Fields?.[c]; if (!blank(v)) w = Math.max(w, measure.measureText(cellText(c, v).slice(0, 300)).width + 26); }
    return w;
  }

  function buildRow(e, i) {
    const f = e.fact, tier = scored ? severityTier(f) : null;
    const cells = [];
    if (scored) cells.push(el("div", { class: "vw-td", style: `width:${wOf(0)}px` }, isScored(f) ? sevPill(f) : el("span", { class: "vw-td dim" }, "")));
    columns.forEach((c, ci) => {
      const v = f.Fields?.[c], w = wOf(ci + sevOffset);
      if (blank(v)) { cells.push(el("div", { class: "vw-td dim", style: `width:${w}px` }, "—")); return; }
      const t = cellText(c, v);
      const num = infer[ci]?.kind === "number";
      cells.push(el("div", { class: `vw-td ${num ? "num" : ""} ${monoCol[ci] ? "mono" : ""}`, style: `width:${w}px`, title: t.length > 40 ? t.slice(0, 600) : null }, t.length > 300 ? t.slice(0, 300) : t));
    });
    const row = el("div", { class: `vw-row ${scored && ["medium", "high", "critical"].includes(tier) && isScored(f) ? "sev-" + tier : ""}`, role: "row", tabindex: "0", "data-i": String(i), style: `top:${i * ROW_H}px;height:${ROW_H}px;width:${total()}px` }, cells);
    const open = () => openRecord(app, f, { siblings: matched.map((m) => m.fact) });
    row.addEventListener("click", () => { if (!window.getSelection().toString()) open(); });
    row.addEventListener("keydown", (ev) => { if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); open(); } });
    return row;
  }

  function syncPager() {
    const pc = pageCount(), a = page * PAGE_SIZE;
    foot.hidden = matched.length <= PAGE_SIZE || unpaged();
    pgLabel.textContent = matched.length ? `${fmtN(a + 1)}\u2013${fmtN(Math.min(matched.length, a + PAGE_SIZE))} of ${fmtN(matched.length)} \u00b7 Page ${fmtN(page + 1)} of ${fmtN(pc)}` : "No artifacts match these filters.";
    pgFirst.disabled = pgPrev.disabled = page === 0; pgNext.disabled = pgLast.disabled = page >= pc - 1;
  }
  function setPage(n) { page = Math.min(Math.max(0, n), pageCount() - 1); syncPager(); scroll.scrollTop = 0; renderRows(true); root.scrollIntoView({ block: "nearest" }); }
  // pages to row i, puts it just under the sticky header, then lands the page on it (top of the view, 1 s highlight)
  function landAt(i) {
    const p = Math.floor(i / PAGE_SIZE), k = i % PAGE_SIZE; if (p !== page) { page = p; syncPager(); }
    requestAnimationFrame(() => { scroll.scrollTop = k * ROW_H; renderRows(true); landOn(body.querySelector(`[data-i="${k}"]`)); });
  }
  let lastKey = "";
  function renderRows(force) {
    const rows = view(), n = rows.length;
    body.style.height = `${n * ROW_H}px`; body.style.width = `${total()}px`;
    let a = 0, z = n;
    if (!printing) {
      const top = scroll.scrollTop, vh = scroll.clientHeight || 600;
      a = Math.max(0, Math.floor(top / ROW_H) - OVERSCAN); z = Math.min(n, Math.ceil((top + vh) / ROW_H) + OVERSCAN);
    }
    if (n === 0) { lastKey = ""; body.style.height = `${ROW_H}px`; body.replaceChildren(el("div", { class: "vw-brk", style: "top:0" }, "No artifacts match these filters.")); return; }
    const key = `${a}:${z}:${n}:${page}`;
    if (!force && key === lastKey) return;
    lastKey = key;
    const frag = document.createDocumentFragment();
    for (let i = a; i < z; i++) frag.appendChild(buildRow(rows[i], i));
    body.replaceChildren(frag);
  }
  const cue = () => { // right-edge fade while columns are clipped; "scroll" hint only when rows overflow
    root.classList.toggle("more-x", scroll.scrollWidth - scroll.clientWidth - scroll.scrollLeft > 4);
  };
  scroll.addEventListener("scroll", () => { renderRows(false); cue(); }, { passive: true });

  function refilter() {
    const active = new Map([...colState].filter(([, c]) => isActive(c.kind, c.state)));
    // noise is a filter like any other and the first thing a search overrides, as on main
    const out = entries.filter((e) => (query || showNoise || !e.fact.Fields?.[NOISE]) && (!query || rowMatches(e, query)) && (!active.size || rowPasses(e.fact.Fields, active)));
    matched = sort ? sortRows(out, sort.col, colState.get(sort.col)?.kind ?? "text", sort.dir) : out;
    clearBtn.hidden = !(active.size || sort || query);
    const how = [query ? `search \u201c${query}\u201d` : "", active.size ? `${active.size} column filter${active.size > 1 ? "s" : ""}` : ""].filter(Boolean).join(", ");
    status.textContent = how ? `${fmtN(matched.length)} of ${plural(facts.length, "artifact", "artifacts")} (${how})` : ""; // the page head already counts them
    page = 0; syncPager();
    scroll.scrollTop = 0;
    fitWidth(); fitRowH(); buildHead(); renderRows(true); cue();
    opts.onChange?.(matched.length);
  }

  if (opts.controls) opts.controls.replaceChildren(bar); else host.append(bar);
  const single = facts.length === 1 && (columns.length > 5 || columns.some((c) => String(facts[0].Fields[c]).length > 120));
  if (single) { searchBox.hidden = true; status.hidden = true; } // one record: nothing to search
  if (facts.length === 1 && (columns.length > 5 || columns.some((c) => String(facts[0].Fields[c]).length > 120))) { // one record with many or prose-long fields: a key/value strip reads better than a one-row grid
    const f = facts[0];
    const nice = (l) => l.replace(/^Macos\b/, "macOS").replace(/^Ios\b/, "iOS");
    const kv = el("div", { class: "vw-flow" }, columns.filter((c) => !blank(f.Fields?.[c])).map((c) => { const t = cellText(c, f.Fields[c]); return el("section", { class: `vw-card${t.length > 600 ? " wide" : ""}`, style: "--min:280px" }, [el("h3", {}, nice(labels[columns.indexOf(c)])), el("p", { class: `ss-prose${MONO_RE.test(String(f.Fields[c])) ? " mono" : ""}` }, t.length > 1500 ? t.slice(0, 1500) : t)]); }));
    host.append(kv, btn("Open Full Record", null, () => openRecord(app, f, { siblings: [f] }), "ghost"));
  } else host.append(root);
  if (constant.length) host.appendChild(el("p", { class: "vw-same" }, `Same on every artifact: ${constant.map((c) => `${fieldLabelFor(c)} = ${cellText(c, facts[0].Fields[c])}`).join(" · ")}`));
  if (emptied.length) host.appendChild(el("p", { class: "vw-same" }, `Mostly empty: ${emptied.map((c) => fieldLabelFor(c)).join(" · ")}`));
  refilter();
  if (landTarget) { const t = landTarget, i = matched.findIndex((e) => sameFact(e.fact, t)); if (i >= 0) { landTarget = null; landAt(i); } }
  const ro = new ResizeObserver(() => { const b = scale; fitWidth(); if (b !== scale) { buildHead(); renderRows(true); } cue(); }); ro.observe(scroll);
  const onBefore = () => { printing = true; renderRows(true); }, onAfter = () => { printing = false; syncPager(); renderRows(true); };
  window.addEventListener("beforeprint", onBefore); window.addEventListener("afterprint", onAfter);

  return {
    node: root,
    matched: () => matched.map((e) => e.fact),
    destroy() { if (viewExport.cur === me) viewExport.cur = null; bar.remove(); ro.disconnect(); closePop(); document.removeEventListener("pointerdown", onDoc); document.removeEventListener("keydown", onKey); window.removeEventListener("beforeprint", onBefore); window.removeEventListener("afterprint", onAfter); },
    relayout: () => renderRows(true),
  };
}
