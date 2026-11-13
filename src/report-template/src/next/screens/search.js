// Filter search: one term across every collected fact (metadata only), smart match with disclosed expansions, module scope, suggestions.
import { el, clear, ico, sevPill, chip, emptyState, fmt, ct, lbl } from "./evkit.js";
import { expand, boundaryIncludes, CONCEPTS, HIGH_VALUE } from "../../modules/smart-match.js";

const MAX_RENDERED = 500; // ponytail: caps rendered rows, the summary always reports the true total
const CONCEPT_SAMPLE = 40000;

// raw stored strings only, exactly as main's Filter Search matches
const blobOf = (f) => [f.ModuleId ?? "", f.SubArtifact ?? "", ...Object.values(f.Fields ?? {}).filter((v) => v != null).map(String)].join(" ").toLowerCase();
const matchBlob = (blob, sets) => sets.every((s) => s.substring.some((t) => blob.includes(t)) || s.boundary.some((t) => boundaryIncludes(blob, t)));

/** Text with literal hits and expanded-term hits marked; literal wins on overlap, boundary terms mark whole words only. */
function mark(value, lit, expSub, expBound) {
  const text = String(value ?? "");
  if (!lit.length && !expSub.length && !expBound.length) return [text];
  const low = text.toLowerCase(), cover = new Int8Array(text.length);
  const alnum = (c) => (c >= 48 && c <= 57) || (c >= 97 && c <= 122);
  const paint = (terms, kind, bound) => { for (const t of terms) { if (!t) continue; let i = low.indexOf(t); while (i !== -1) { const end = i + t.length; if (!bound || ((i === 0 || !alnum(low.charCodeAt(i - 1))) && (end === low.length || !alnum(low.charCodeAt(end))))) for (let j = i; j < end; j++) if (cover[j] < kind) cover[j] = kind; i = low.indexOf(t, i + 1); } } };
  paint(expSub, 1, false); paint(expBound, 1, true); paint(lit, 2, false);
  const out = []; let run = 0;
  for (let i = 1; i <= text.length; i++) if (i === text.length || cover[i] !== cover[run]) { const s = text.slice(run, i); out.push(cover[run] === 0 ? s : el("mark", { class: cover[run] === 2 ? "lit" : "exp" }, s)); run = i; }
  return out;
}

// the index and the common-term counts live at module level: built once in the background after first paint, instant on every return visit
const W = { facts: null, blobs: new Map(), done: new Map(), pending: new Map(), idx: null };
const blobFor = (f) => { let b = W.blobs.get(f); if (b == null) W.blobs.set(f, (b = blobOf(f))); return b; };
const tick = () => new Promise((r) => { const c = new MessageChannel(); c.port1.onmessage = () => { c.port1.close(); r(); }; c.port2.postMessage(0); }); // message-channel yield: no timer clamping
const poolOf = (facts, scope) => (scope ? facts.filter((f) => f.ModuleId === scope) : facts);
const indexAll = (facts) => (W.idx ??= (async () => {
  let t = performance.now();
  for (const f of facts) { blobFor(f); if (performance.now() - t > 10) { await tick(); t = performance.now(); } }
})());
/** Common-term counts for one scope, computed once; resolves to [{c, n, hi}]. */
function concepts(facts, key) {
  if (!W.pending.has(key)) W.pending.set(key, (async () => {
    await indexAll(facts);
    const p = poolOf(facts, key), out = [];
    for (const c of CONCEPTS) {
      await tick();
      const set = expand(c); let n = 0;
      for (let i = 0; i < Math.min(p.length, CONCEPT_SAMPLE); i++) { const b = blobFor(p[i]); if (set.substring.some((t) => b.includes(t)) || set.boundary.some((t) => boundaryIncludes(b, t))) n++; }
      out.push({ c, n, hi: HIGH_VALUE.has(c) });
    }
    const res = out.filter((x) => x.n); W.done.set(key, res); return res;
  })());
  return W.pending.get(key);
}
/** Called once after first paint: loads facts, builds the index, then every scope's common terms, in idle slices. */
export function warmSearch(app) {
  const idle = globalThis.requestIdleCallback ?? ((fn) => setTimeout(fn, 200));
  idle(async () => {
    const facts = (W.facts ??= await app.allFacts());
    await concepts(facts, "");
    const ids = [...new Set(facts.map((f) => f.ModuleId))].filter((id) => id !== "analyzers.correlation");
    for (const id of ids) await concepts(facts, id);
  });
}

export function mount(host, app, opts = {}) {
  let pendingTerm = opts.args?.[0] || null; // #/search/<term> is a literal hand-off (e.g. a finding id)
  let alive = true, scope = null, smart = true;
  clear(host);
  if (!W.facts) host.appendChild(el("div", { class: "card empty" }, "Preparing the search index…"));
  Promise.resolve(W.facts ?? app.allFacts()).then((all) => { W.facts ??= all; if (alive) build(all); });
  function build(all) {
    clear(host);
    const facts = all;
    const blob = blobFor;
    const names = new Map(app.modules.map((m) => [m.Id, m.DisplayName ?? m.Id]));
    const counts = new Map(); for (const f of facts) if (f.ModuleId !== "analyzers.correlation") counts.set(f.ModuleId, (counts.get(f.ModuleId) ?? 0) + 1);
    const input = el("input", { type: "search", class: "ev-input", placeholder: "Search every collected record", "aria-label": "Search every collected record", autocomplete: "off" });
    const smartBox = el("input", { type: "checkbox", checked: "checked", "aria-label": "Smart match", onChange: () => run() });
    const disclosure = el("p", { class: "t-footnote tone-warn", style: "min-height:16px;margin:0 0 var(--s2)" }), summary = el("p", { class: "t-subhead c-3", style: "margin:0 0 var(--s3)", "aria-live": "polite" });
    const sugg = el("div", {}), results = el("div", { class: "stack gap3" });
    const scopeRow = el("div", { class: "filters no-print", style: "margin:var(--s3) 0" });
    const btns = [];
    const setScope = (id) => { scope = id; btns.forEach(([b, v]) => b.setAttribute("aria-pressed", String(v === id))); run(); };
    const mkScope = (label, id, n) => { const b = chip(label, scope === id, () => setScope(scope === id ? null : id), n); btns.push([b, id]); return b; };
    if (counts.size > 1) { scopeRow.appendChild(mkScope("All modules", null, facts.length)); for (const [id, n] of [...counts].sort((a, b) => b[1] - a[1])) scopeRow.appendChild(mkScope(names.get(id) ?? id, id, n)); }
    host.append(el("div", { class: "page-head" }, [el("div", {}, [el("h1", {}, "Filter Search"), el("p", {}, `Every collected record mentioning a term, across all modules: filenames, paths, URLs, values, hit descriptions. Case-insensitive; several words must all match. Metadata only; document interiors stay in the Lab content index. ${fmt(facts.length)} records searched.`)])]),
      el("div", { class: "filters", style: "margin-bottom:var(--s2)" }, [input, el("label", { class: "chip", style: "cursor:pointer" }, [smartBox, "Smart match"])]), scopeRow, disclosure, summary, sugg, results);

    const pool = () => poolOf(facts, scope);
    let sgTok = 0;
    async function suggestions() {
      const tok = ++sgTok, key = scope ?? "";
      let present = W.done.get(key);
      if (!present) { clear(sugg); sugg.appendChild(el("p", { class: "t-footnote c-3", style: "margin:var(--s3) 0" }, "Finding common terms in this report…")); present = await concepts(facts, key); }
      if (tok !== sgTok || !alive) return;
      clear(sugg);
      if (!present.length) return;
      const row = (label, list) => list.length ? [el("p", { class: "t-footnote c-3", style: "margin:var(--s3) 0 var(--s2)" }, label), el("div", { class: "filters", style: "margin:0" }, list.map((x) => el("button", { type: "button", class: "chip", onClick: () => { input.value = x.c; run(); input.focus(); } }, [x.hi ? el("i", { class: "sevdot medium", "aria-hidden": "true" }) : null, x.c, el("span", { class: "n c-3" }, fmt(x.n))])))] : [];
      sugg.append(...row("High-value terms found in this report", present.filter((x) => x.hi).sort((a, b) => b.n - a.n)), ...row("Also present", present.filter((x) => !x.hi).sort((a, b) => b.n - a.n).slice(0, 14)));
    }
    // the matching fields come first, each shown around the hit, so a listed record always shows why it matched
    function card(f, hl) {
      const m = (v) => mark(v, ...hl), terms = [...hl[0], ...hl[1], ...hl[2]];
      const hit = (t) => { const low = t.toLowerCase(); return terms.some((x) => x && low.includes(x)); };
      const win = (t) => { if (t.length <= 400) return t; const low = t.toLowerCase(), at = Math.max(0, Math.min(...terms.filter(Boolean).map((x) => low.indexOf(x)).filter((i) => i >= 0), t.length) - 120); return `${at ? "… " : ""}${t.slice(at, at + 400)}${at + 400 < t.length ? " …" : ""}`; };
      const all = Object.entries(f.Fields ?? {}).filter(([, v]) => v != null && v !== "").map(([k, v]) => [k, String(v)]);
      const hits = all.filter(([, v]) => hit(v)), rest = all.filter(([, v]) => !hit(v)).slice(0, Math.max(0, 14 - hits.length));
      const fields = [...hits, ...rest];
      return el("button", { type: "button", class: "card sr-card", style: "text-align:left;width:100%", onClick: () => app.openRecord(f, { title: f.SubArtifact, siblings: [] }) }, [
        el("div", { class: "flex gap3", style: "flex-wrap:wrap" }, [el("b", {}, m(f.SubArtifact ?? "—")), el("span", { class: "c-3 t-footnote" }, m(names.get(f.ModuleId) ?? f.ModuleId ?? "")), f.Severity ? sevPill(f) : null]),
        el("div", { class: "sr-fields" }, fields.flatMap(([k, v]) => [el("span", {}, lbl(k)), el("span", {}, m(win(v.startsWith("data:") ? `${v.slice(0, 60)}… (${fmt(v.length)} characters)` : v)))])),
      ]);
    }
    function run() {
      smart = smartBox.checked;
      const tokens = input.value.trim().split(/\s+/).filter(Boolean), p = pool(), scopeName = scope ? names.get(scope) ?? scope : null;
      clear(results); clear(disclosure);
      if (!tokens.length) { summary.textContent = scopeName ? `Searching ${scopeName} only (${fmt(p.length)} records). Type a term, or pick a suggestion.` : "Type a term, or pick a suggestion."; sugg.hidden = false; suggestions(); return; }
      sugg.hidden = true; sgTok++;
      const sets = tokens.map((t) => (smart ? expand(t) : { substring: [t.toLowerCase()], boundary: [] })), lit = tokens.map((t) => t.toLowerCase());
      if (smart) { const lines = []; tokens.forEach((t, i) => { const x = [...sets[i].substring, ...sets[i].boundary].filter((s) => s !== t.toLowerCase()); if (x.length) lines.push(`${t} → ${x.join(", ")}`); }); if (lines.length) disclosure.textContent = `Smart match also matching: ${lines.join("  ·  ")}`; }
      const expSub = smart ? [...new Set(sets.flatMap((s) => s.substring))].filter((t) => !lit.includes(t)) : [], expBound = smart ? [...new Set(sets.flatMap((s) => s.boundary))] : [];
      const hits = p.filter((f) => matchBlob(blob(f), sets)), within = scopeName ? ` in ${scopeName}` : "";
      if (!hits.length) { summary.textContent = `No records${within} match "${input.value.trim()}"${smart ? " (smart match)" : ""}.`; return; }
      const shown = hits.slice(0, MAX_RENDERED);
      summary.textContent = hits.length > shown.length ? `${fmt(hits.length)} records${within} match; showing the first ${shown.length}.` : `${fmt(hits.length)} of ${fmt(p.length)} records${within} match.`;
      for (const f of shown) results.appendChild(card(f, [lit, expSub, expBound]));
    }
    input.addEventListener("input", run);
    if (pendingTerm != null) { input.value = pendingTerm; smartBox.checked = false; pendingTerm = null; }
    run(); input.focus();
  }
  return { unmount() { alive = false; } };
}
