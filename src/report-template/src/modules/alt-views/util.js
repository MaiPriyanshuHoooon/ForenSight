// Shared helpers for alternate views, built on dom.js (el, highlight, display-zone time); data reaches the page via textContent only.
import { el, highlight, fmtInstant, displayParts, fmtN } from "../dom.js";
export { el };
import { fieldLabelFor, fieldValueFor } from "../field-labels.js";
export { fieldLabelFor, fieldValueFor };

const blank = (v) => v == null || v === "" || v === "None" || v === "null";
export const pick = (F, keys) => { for (const k of keys) if (!blank(F?.[k])) return String(F[k]); return ""; };
export const val = (fact, ...keys) => pick(fact.Fields, keys);
export const num = (s) => { const n = Number(s); return Number.isFinite(n) ? n : 0; };
const p2 = (n) => String(n).padStart(2, "0");

// A data string in its own bidi isolate so an RLO in the data cannot reorder neighbouring tool text.
export const bdi = (text, cls) => el("bdi", cls ? { class: cls } : {}, String(text ?? ""));
// Pill tones: "", "cyan", "violet", "slate" are neutral; "rose"/"amber"/"red" are reserved for analyzer severity (UI.md §10).
export const pill = (text, tone) => el("span", { class: "abb-pill" + (tone ? " " + tone : "") }, bdi(text));
export const sevTone = (s) => ({ Critical: "red", High: "rose", Medium: "amber", Low: "slate" })[s] ?? "";
// The chat view's colour tokens (--c0..c4, defined on .alt-host); one colour per string.
export const swatch = (s) => { let h = 0; for (const ch of String(s)) h = (h * 31 + ch.charCodeAt(0)) >>> 0; return `var(--c${h % 5})`; };
export const nameWarn = (fact) => (val(fact, "name_warning") ? pill(val(fact, "name_warning"), "violet") : null);

// ---- time: instants are parsed as UTC, shown in the report's display zone (dom.js) ----
export const parseT = (v) => {
  const s = String(v ?? "").trim().replace(/(\.\d{3})\d+/, "$1");
  return s ? Date.parse(/Z$|[+-]\d\d:?\d\d$/.test(s) ? s : s.replace(" ", "T") + "Z") : NaN;
};
// First parseable time among the keys (a ";"-joined list yields its first entry).
export const tsOf = (F, keys) => { for (const k of keys) { const t = parseT(String(F?.[k] ?? "").split(";")[0]); if (!Number.isNaN(t)) return t; } return NaN; };
export const fmtT = (ms) => (Number.isNaN(ms) ? "no time" : fmtInstant(new Date(ms).toISOString()));
export const fmtV = (v) => (v == null || v === "" ? "" : fmtInstant(String(v)));
export const dayOf = (ms) => displayParts(ms).day;
export const clock = (ms, secs) => { const p = displayParts(ms); return `${p2(p.hour)}:${p2(p.minute)}${secs ? ":" + p2(new Date(ms).getUTCSeconds()) : ""}`; };
export const dur = (s) => { const n = Math.round(num(s)); return n <= 0 ? "" : n >= 3600 ? `${Math.floor(n / 3600)}h ${Math.floor((n % 3600) / 60)}m` : n >= 60 ? `${Math.floor(n / 60)}m ${p2(n % 60)}s` : `${n}s`; };

// The act-time key per sub-artifact (mirrors CorrelationTable.cs); ";"-joined values are lists, one time each.
export const ACT = {
  Prefetch: ["last_run_times_utc"], "BAM/DAM": ["last_execution_utc"], UserAssist: ["last_executed_utc"], Amcache: ["key_last_write_utc"],
  "Process Execution": ["first_event_utc", "time_created_utc"], "Interactive Sessions": ["first_event_utc", "time_created_utc"], "RDP Sessions": ["first_event_utc", "time_created_utc"],
  "System Journal (journald)": ["realtime_utc"], "Unified Logs": ["event_time"], "App Usage": ["start_utc"], "Process Activity": ["first_seen_utc"],
  "iPhone Unified Log Events": ["timestamp_utc"], "Android Log Events": ["timestamp_utc"], "Logged Process Starts": ["timestamp_utc", "start_time_utc"],
};
const GENERIC = ["timestamp_utc", "time_created_utc", "start_utc", "visit_time_utc", "first_seen_utc", "last_seen_utc", "start_time_utc", "quarantined_utc", "last_modified_utc"];
export function actTimes(fact) {
  const F = fact.Fields ?? {};
  for (const k of ACT[fact.SubArtifact] ?? GENERIC) {
    const out = String(F[k] ?? "").split(";").map(parseT).filter((t) => !Number.isNaN(t));
    if (out.length) return out;
  }
  return [];
}

// ---- DOM bits ----
export const clickable = (node, ctx, fact) => {
  node.classList.add("abb-item");
  node.tabIndex = 0;
  node.setAttribute("role", "button");
  node.addEventListener("click", () => ctx.openRecord(fact));
  node.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); ctx.openRecord(fact); } });
  return node;
};
// Appends text to node with every occurrence of the terms marked; tone ("" = accent, or a severity tone) picks the visible highlight colour.
export const mark = (node, text, terms, tone = "") => {
  const nodes = highlight(String(text ?? ""), [...new Set((terms ?? []).map((t) => String(t).toLowerCase()).filter((t) => t.length > 1))], [], []);
  for (const n of nodes) if (n.tagName === "MARK") n.className = "abb-mark" + (tone ? " " + tone : "");
  node.append(...nodes);
  return node;
};
export const search = (onInput, placeholder) => {
  const q = el("input", { class: "abb-q", type: "search", placeholder, "aria-label": placeholder });
  q.addEventListener("input", () => onInput(q.value.trim().toLowerCase()));
  return q;
};
// Virtual list in a bounded box; the registry disposes every list a view creates. rowHeight is a number, or a per-item estimate function for variable rows.
export function vlist(ctx, container, items, renderItem, cls = "", rowHeight = 24) {
  const box = el("div", { class: "bc-list " + cls });
  container.appendChild(box);
  ctx.virtualList(box, items, renderItem, typeof rowHeight === "function" ? { estimate: rowHeight } : { rowHeight });
  return box;
}
// Facet chips for the fields that actually vary: specs are [label, getter(item)]; a field with fewer than two values (or a hundred) gets no chips.
// A literal null marker in the data is a value, shown as "not recorded"; a truly empty value gets no chip.
const NOT_RECORDED = "not recorded";
const key = (v) => (v == null || v === "" ? null : /^\(?(null|none)\)?$/i.test(String(v).trim()) ? NOT_RECORDED : String(v));
export function facets(items, specs, onChange) {
  const sel = new Map();
  const bar = el("div", { class: "abb abb-facets no-print" });
  for (const [label, get] of specs) {
    const counts = new Map();
    for (const it of items) { const v = key(get(it)); if (v != null) counts.set(v, (counts.get(v) ?? 0) + 1); }
    if (counts.size < 2 || counts.size > 100) continue;
    const row = el("div", { class: "abb-facet" }, el("span", { class: "abb-muted" }, label));
    const top = [...counts].sort((a, b) => b[1] - a[1]).slice(0, 12), chips = [];
    for (const [v, n] of top) {
      const b = el("button", { type: "button", class: "abb-chip", "aria-pressed": "false" }, [bdi(v), ` ${fmtN(n)}`]);
      b.addEventListener("click", () => {
        if (sel.get(label) === v) sel.delete(label); else sel.set(label, v);
        chips.forEach((c, i) => c.setAttribute("aria-pressed", String(sel.get(label) === top[i][0])));
        onChange();
      });
      chips.push(b);
      row.append(b);
    }
    bar.append(row);
  }
  const pass = (it) => { for (const [label, get] of specs) { const v = sel.get(label); if (v != null && key(get(it)) !== v) return false; } return true; };
  return { node: bar.childElementCount ? bar : null, pass };
}
// A facet spec for a raw field.
export const fld = (key) => [fieldLabelFor(key), (f) => fieldValueFor(key, f.Fields?.[key])];
// An honest chip for rows a view cannot place (no name / no date / no path): the table still lists them.
export const hiddenChip = (n, why, cls) => (n > 0 ? el("span", { class: cls }, `${fmtN(n)} row${n === 1 ? "" : "s"} not shown (${why}) \u2014 see Table`) : null);
// Chips telling what a family() answer holds: rows pulled from other sub-artifacts, trimmed ones, and a pending cross-module join.
export const famChips = (fam, cls) => [
  ...fam.from.map(({ sub, n }) => el("span", { class: cls }, `+${fmtN(n)} from ${sub}`)),
  ...fam.trimmed.map((t) => el("span", { class: cls }, `${t.sub}: showing ${fmtN(t.carried)} of ${fmtN(t.total)}`)),
  fam.pending ? el("span", { class: cls }, "analyzer findings still loading") : null,
].filter(Boolean);
