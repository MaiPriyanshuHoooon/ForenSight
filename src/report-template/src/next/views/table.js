// The modern table every sub-artifact falls back to: virtualised rows, sort, column filters, facets, search, tz toggle, export.
import { el, icon, sevPill, isScored, fmtBytes, downloadBlob, btn } from "./ui.js";
import { fmtInstant, isInstant, instantSearchSpellings, highlight, fmtN, hasDisplayZone, isUtcDisplayZone, isZoneTimeDisplay, setZoneTimeDisplay, displayZoneName, onDisplayTimezoneChange } from "../../modules/dom.js";
import { collectColumns, pickFilterFields, pickTimestampField, pickValueOf, pickLabel, CREDENTIAL_KEY_PATTERN } from "../../modules/data.js";
import { fieldLabelFor, fieldValueFor } from "../../modules/field-labels.js";
import { inferColumn, newColumnState, isActive, rowPasses, sortRows } from "../../modules/column-filters.js";
import { estimateColumnWidth } from "../../modules/resizable-table.js";
import { severityTier } from "../../modules/theme.js";
import { openRecord } from "./drawer.js";

const ROW_H = 40, OVERSCAN = 8, LONG_FIELD = 500;
const HIDDEN = new Set(["noise_class", "noise_reason"]);
const BYTE_KEY = /(^|_)(size|allocated|bytes)(_bytes)?$|_bytes$/i;
const blank = (v) => v == null || v === "";

const tsOf = (fact) => {
  for (const [k, v] of Object.entries(fact.Fields ?? {})) {
    if (!/_utc$/i.test(k) || blank(v)) continue;
    const t = Date.parse(v); if (!Number.isNaN(t)) return t;
  }
  return null;
};
const cellText = (k, v) => {
  if (blank(v)) return "";
  if (BYTE_KEY.test(k) && /^\d+$/.test(String(v))) return fmtBytes(v) ?? String(v);
  const d = fmtInstant(fieldValueFor(k, v));
  return typeof d === "object" ? JSON.stringify(d) : String(d);
};
const csvCell = (v) => { let s = blank(v) ? "" : String(v); if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`; return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s; };

/** Mounts the table into `host`. opts: { facts, subArtifact, stem, onChange(count) } -> { destroy, matched() } */
export function mountTable(host, app, opts) {
  const { facts, subArtifact } = opts;
  const populated = collectColumns(facts).filter((c) => !HIDDEN.has(c));
  const constant = facts.length < 2 ? [] : populated.filter((c) => {
    const seen = new Set();
    for (const f of facts) { const v = f.Fields?.[c]; if (blank(v)) return false; seen.add(v); if (seen.size > 1) return false; }
    return seen.size === 1;
  });
  const columns = populated.filter((c) => !constant.includes(c));
  const scored = facts.some(isScored);
  const dated = facts.some((f) => tsOf(f) != null);

  const entries = facts.map((fact) => {
    const long = [];
    const text = columns.flatMap((c) => {
      const v = fact.Fields?.[c];
      if (typeof v === "string" && v.length > LONG_FIELD) { long.push(c); return []; }
      return instantSearchSpellings(v ?? "");
    }).join(" ").toLowerCase();
    return { fact, ts: tsOf(fact), text, long };
  });
  if (dated) entries.sort((a, b) => (a.ts === b.ts ? 0 : a.ts == null ? 1 : b.ts == null ? -1 : b.ts - a.ts));

  // facets: data-driven chips for any field with more than one value
  const picks = pickFilterFields(facts).filter((p) => columns.includes(p.field) || p.readValue);
  const facetState = picks.map((p) => ({ pick: p, read: pickValueOf(p), value: null }));
  const tsField = dated ? pickTimestampField(facts) : null;
  let query = "", from = null, to = null, sort = null;
  const colState = new Map();
  const widths = columns.map((c) => Math.min(380, Math.max(110, Math.round(estimateColumnWidth(c, facts) * 0.88))));
  if (scored) widths.unshift(104);
  const sevOffset = scored ? 1 : 0;
  let extra = 0; // slack added to the last column so a narrow table still fills its card
  const total = () => widths.reduce((a, b) => a + b, 0) + extra;
  const wOf = (i) => widths[i] + (i === widths.length - 1 ? extra : 0);
  const fitWidth = () => { const base = widths.reduce((a, b) => a + b, 0); extra = Math.max(0, (scroll.clientWidth || 0) - base - 2); };
  const labels = columns.map((c) => fieldLabelFor(c, facts.some((f) => isInstant(f.Fields?.[c]))));
  const infer = columns.map((c) => inferColumn(facts.map((f) => f.Fields?.[c]), (v) => fieldValueFor(c, v)));
  columns.forEach((c, i) => { if (infer[i]) colState.set(c, { kind: infer[i].kind, state: newColumnState(), disp: (v) => fieldValueFor(c, v), choices: infer[i].choices }); });

  let matched = entries, terms = [], printing = false;

  // ---- controls ----
  const status = el("span", { class: "vw-status", "aria-live": "polite" }, "");
  const search = el("input", { type: "search", class: "vw-input", placeholder: "Search this table", "aria-label": `Search ${subArtifact}` });
  search.addEventListener("input", () => { query = search.value.trim().toLowerCase(); refilter(); });
  const clearBtn = btn("Clear filters", null, () => { query = ""; search.value = ""; from = to = null; fromIn.value = toIn.value = ""; sort = null; facetState.forEach((f) => (f.value = null)); for (const c of colState.values()) Object.assign(c.state, newColumnState()); syncFacets(); refilter(); }, "ghost");
  clearBtn.hidden = true;
  const fromIn = el("input", { type: "date", class: "vw-date", "aria-label": "From date" });
  const toIn = el("input", { type: "date", class: "vw-date", "aria-label": "To date" });
  fromIn.addEventListener("change", () => { from = fromIn.value ? Date.parse(`${fromIn.value}T00:00:00`) : null; refilter(); });
  toIn.addEventListener("change", () => { to = toIn.value ? Date.parse(`${toIn.value}T23:59:59.999`) : null; refilter(); });

  const zoneBtns = (hasDisplayZone() && !isUtcDisplayZone() && facts.some((f) => Object.values(f.Fields ?? {}).some(isInstant))) ? [true, false].map((z) => {
    const b = el("button", { type: "button" }, ""); b.addEventListener("click", () => setZoneTimeDisplay(z)); return { b, z };
  }) : null;
  const syncZone = () => zoneBtns?.forEach(({ b, z }) => { b.textContent = z ? displayZoneName() : "UTC"; b.setAttribute("aria-pressed", String(isZoneTimeDisplay() === z)); });
  const zoneNode = zoneBtns ? el("div", { class: "vw-seg", role: "group", "aria-label": "Timestamp display time zone" }, zoneBtns.map((z) => z.b)) : null;
  syncZone();
  const tzHandler = () => { syncZone(); renderRows(true); };
  onDisplayTimezoneChange(tzHandler);

  const exportRows = () => matched.map((e) => e.fact);
  const mask = (k, v) => (CREDENTIAL_KEY_PATTERN.test(k) && v ? "•".repeat(8) : v);
  const stem = opts.stem ?? "forensight-" + subArtifact.toLowerCase().replace(/[^a-z0-9]+/g, "-");
  const doCsv = () => {
    const cols = populated;
    let out = ["Severity", "Classification", ...cols.map((c) => fieldLabelFor(c))].map(csvCell).join(",") + "\r\n";
    for (const f of exportRows()) out += [f.Severity ?? "", f.Classification ?? "", ...cols.map((c) => mask(c, f.Fields?.[c]))].map(csvCell).join(",") + "\r\n";
    downloadBlob(`${stem}.csv`, out, "text/csv");
  };
  const doJson = () => downloadBlob(`${stem}.json`, JSON.stringify(exportRows().map((f) => ({ ...f, Fields: Object.fromEntries(Object.entries(f.Fields ?? {}).map(([k, v]) => [k, mask(k, v)])) })), null, 2), "application/json");

  const facetRows = facetState.map((fs) => {
    const btns = fs.pick.counts.map(([val, n]) => {
      const b = el("button", { type: "button", class: "vw-chip", "aria-pressed": "false" }, [String(fieldValueFor(fs.pick.field, val)), el("span", { class: "n" }, fmtN(n))]);
      b.addEventListener("click", () => { fs.value = fs.value === val ? null : val; syncFacets(); refilter(); });
      return { b, val };
    });
    fs.btns = btns;
    return el("div", { class: "vw-facets" }, [el("span", { class: "vw-facet-l" }, pickLabel(fs.pick)), ...btns.map((x) => x.b), fs.pick.omitted ? el("span", { class: "vw-status" }, `+${fs.pick.omitted} more, use search`) : null]);
  });
  function syncFacets() { facetState.forEach((fs) => fs.btns.forEach(({ b, val }) => b.setAttribute("aria-pressed", String(fs.value === val)))); }

  const bar = el("div", { class: "vw-bar no-print" }, [
    el("span", { class: "vw-search" }, [icon("search"), search]),
    tsField ? el("span", { class: "vw-facets" }, [el("span", { class: "vw-facet-l" }, "Dates"), fromIn, "–", toIn]) : null,
    zoneNode, clearBtn, el("span", { class: "grow" }), status,
    btn("CSV", "download", doCsv), btn("JSON", "download", doJson),
  ]);

  // ---- table ----
  const thead = el("div", { class: "vw-thead", role: "row" });
  const body = el("div", { class: "vw-body", role: "rowgroup" });
  const scroll = el("div", { class: "vw-scroll", role: "table", "aria-label": subArtifact, "aria-rowcount": String(facts.length) }, [thead, body]);
  const foot = el("div", { class: "vw-foot" }, [el("span", {}, ""), el("span", {}, dated ? "Newest first unless sorted" : "Collector order unless sorted")]);
  const root = el("div", { class: "vw-table" }, [scroll, foot]);

  let popover = null;
  const closePop = () => { popover?.remove(); popover = null; };
  const onDoc = (e) => { if (popover && !popover.contains(e.target) && !e.target.closest(".vw-th button")) closePop(); };
  document.addEventListener("pointerdown", onDoc);
  const onKey = (e) => { if (e.key === "Escape" && popover) { closePop(); } };
  document.addEventListener("keydown", onKey);

  function openFilter(ci, anchor) {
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
      const a = el("input", { type: "datetime-local" }), z = el("input", { type: "datetime-local" });
      a.addEventListener("input", () => { state.from = a.value ? Date.parse(a.value) : null; apply(); });
      z.addEventListener("input", () => { state.to = z.value ? Date.parse(z.value) : null; apply(); });
      parts.push(el("h5", {}, "From (your clock)"), a, el("h5", {}, "To"), z);
    } else {
      const has = el("input", { type: "text", placeholder: "Contains" }), not = el("input", { type: "text", placeholder: "Does not contain" });
      has.value = state.has; not.value = state.not;
      has.addEventListener("input", () => { state.has = has.value.toLowerCase(); apply(); });
      not.addEventListener("input", () => { state.not = not.value.toLowerCase(); apply(); });
      parts.push(has, not);
    }
    parts.push(el("div", { class: "row2" }, [btn("Reset column", null, () => { Object.assign(state, newColumnState()); if (sort?.col === c) sort = null; closePop(); refilter(); }, "ghost")]));
    popover = el("div", { class: "vw-pop", role: "dialog", "aria-label": `Filter ${labels[ci]}` }, parts);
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
      const rz = el("span", { class: "rz", "aria-hidden": "true" });
      rz.addEventListener("pointerdown", (e) => {
        e.preventDefault(); rz.setPointerCapture(e.pointerId);
        const x0 = e.clientX, w0 = widths[i + sevOffset];
        const mv = (m) => { widths[i + sevOffset] = Math.max(70, w0 + m.clientX - x0); fitWidth(); buildHead(); renderRows(true); };
        const up = () => { rz.removeEventListener("pointermove", mv); rz.removeEventListener("pointerup", up); };
        rz.addEventListener("pointermove", mv); rz.addEventListener("pointerup", up);
      });
      kids.push(el("div", { class: "vw-th", role: "columnheader", style: `width:${w}px` }, [t, fb, rz]));
    });
    thead.style.width = `${total()}px`;
    thead.replaceChildren(...kids);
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
      cells.push(el("div", { class: `vw-td ${num ? "num" : ""} ${typeof v === "string" && /^[\/~]|^[A-Za-z]:\\|\.[a-z0-9]{2,5}$|^[0-9a-f]{16,}$/i.test(v) ? "mono" : ""}`, style: `width:${w}px`, title: t.length > 40 ? t.slice(0, 600) : null }, terms.length ? highlight(t.length > 300 ? t.slice(0, 300) : t, terms, [], []) : (t.length > 300 ? t.slice(0, 300) : t)));
    });
    const row = el("div", { class: `vw-row ${scored && ["medium", "high", "critical"].includes(tier) && isScored(f) ? "sev-" + tier : ""}`, role: "row", tabindex: "0", style: `top:${i * ROW_H}px;width:${total()}px` }, cells);
    const open = () => openRecord(app, f, { siblings: matched.map((m) => m.fact) });
    row.addEventListener("click", () => { if (!window.getSelection().toString()) open(); });
    row.addEventListener("keydown", (ev) => { if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); open(); } });
    return row;
  }

  let lastKey = "";
  function renderRows(force) {
    const n = matched.length;
    body.style.height = `${n * ROW_H}px`; body.style.width = `${total()}px`;
    let a = 0, z = n;
    if (!printing) {
      const top = scroll.scrollTop, vh = scroll.clientHeight || 600;
      a = Math.max(0, Math.floor(top / ROW_H) - OVERSCAN); z = Math.min(n, Math.ceil((top + vh) / ROW_H) + OVERSCAN);
    }
    const key = `${a}:${z}:${n}`;
    if (!force && key === lastKey) return;
    lastKey = key;
    const frag = document.createDocumentFragment();
    for (let i = a; i < z; i++) frag.appendChild(buildRow(matched[i], i));
    body.replaceChildren(frag);
  }
  scroll.addEventListener("scroll", () => renderRows(false), { passive: true });

  function refilter() {
    const q = query;
    terms = q ? [...new Set([q, ...q.split(/\s+/)])].filter(Boolean) : [];
    const active = new Map([...colState].filter(([, c]) => isActive(c.kind, c.state)));
    const out = [];
    for (const e of entries) {
      const f = e.fact;
      if (q && !e.text.includes(q) && !(e.long.length && e.long.some((c) => String(f.Fields?.[c] ?? "").toLowerCase().includes(q)))) continue;
      let ok = true;
      for (const fs of facetState) if (fs.value != null && fs.read(f) !== fs.value) { ok = false; break; }
      if (!ok) continue;
      if ((from != null || to != null) && (e.ts == null || (from != null && e.ts < from) || (to != null && e.ts > to))) continue;
      if (active.size && !rowPasses(f.Fields, active)) continue;
      out.push(e);
    }
    matched = sort ? sortRows(out, sort.col, colState.get(sort.col)?.kind ?? "text", sort.dir) : out;
    const filtered = query || from != null || to != null || active.size || sort || facetState.some((x) => x.value != null);
    clearBtn.hidden = !filtered;
    status.textContent = `${fmtN(matched.length)} of ${fmtN(facts.length)} rows`;
    foot.firstChild.textContent = matched.length === 0 ? "No rows match these filters." : `${fmtN(matched.length)} rows, scroll to browse. Click a row for every field.`;
    scroll.scrollTop = 0;
    fitWidth(); buildHead(); renderRows(true);
    opts.onChange?.(matched.length);
  }

  host.append(bar, ...facetRows.map((r) => el("div", { class: "vw-bar no-print" }, [r])), root);
  if (constant.length) host.appendChild(el("p", { class: "vw-same" }, `Same on every row, so not shown as columns: ${constant.map((c) => `${fieldLabelFor(c)} = ${cellText(c, facts[0].Fields[c])}`).join(" · ")}. Each stays in the record drawer.`));
  refilter();
  const ro = new ResizeObserver(() => { const b = extra; fitWidth(); if (b !== extra) { buildHead(); renderRows(true); } }); ro.observe(scroll);
  const onBefore = () => { printing = true; renderRows(true); }, onAfter = () => { printing = false; renderRows(true); };
  window.addEventListener("beforeprint", onBefore); window.addEventListener("afterprint", onAfter);

  return {
    node: root,
    matched: () => matched.map((e) => e.fact),
    destroy() { ro.disconnect(); closePop(); document.removeEventListener("pointerdown", onDoc); document.removeEventListener("keydown", onKey); window.removeEventListener("beforeprint", onBefore); window.removeEventListener("afterprint", onAfter); },
    relayout: () => renderRows(true),
  };
}
