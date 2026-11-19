// Filter search: one term across every collected fact (metadata only), smart match with disclosed expansions, module scope, suggestions.
import { el, clear, ico, sevPill, chip, emptyState, fmt, ct, lbl, SEV, TIER_LABEL } from "./evkit.js";
import { severityTier } from "../../modules/theme.js";
import { icon } from "../shell/icons.js";
import "./dossier.css";
import { expand, boundaryIncludes } from "../../modules/smart-match.js";
import { tallyConcepts } from "./search-concepts.js";

const PAGE = 100;   // matches are drawn a page at a time as you scroll; nothing is dropped and the summary always holds the true total

// raw stored strings only, exactly as main's Filter Search matches
const blobOf = (f) => [f.ModuleId ?? "", f.SubArtifact ?? "", ...Object.values(f.Fields ?? {}).filter((v) => v != null).map(String)].join(" ").toLowerCase();
export const matchBlob = (blob, sets) => sets.every((s) => s.substring.some((t) => blob.includes(t)) || s.boundary.some((t) => boundaryIncludes(blob, t)));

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
export const W = { facts: null, blobs: new Map(), done: new Map(), tally: null, idx: null };
export const blobFor = (f) => { let b = W.blobs.get(f); if (b == null) W.blobs.set(f, (b = blobOf(f))); return b; };
const tick = () => new Promise((r) => { const c = new MessageChannel(); c.port1.onmessage = () => { c.port1.close(); r(); }; c.port2.postMessage(0); }); // message-channel yield: no timer clamping
const poolOf = (facts, scope) => (scope ? facts.filter((f) => f.ModuleId === scope) : facts);
const indexAll = (facts) => (W.idx ??= (async () => {
  let t = performance.now();
  for (const f of facts) { blobFor(f); if (performance.now() - t > 10) { await tick(); t = performance.now(); } }
})());
/** Common-term counts for one scope: one sliced pass tallies every scope at once, on first use of Filter Search. */
function concepts(facts, key) {
  W.tally ??= indexAll(facts).then(() => tallyConcepts(facts, blobFor, { yieldFn: tick })).then((m) => { for (const [k, v] of m) W.done.set(k, v); return m; });
  return W.tally.then((m) => m.get(key) ?? []);
}
/** Starts the warm-up (index, then common terms); called when Filter Search first opens, never at boot. */
export function warmSearch(app) {
  return Promise.resolve(W.facts ?? app.allFacts()).then((facts) => { W.facts ??= facts; return concepts(facts, ""); });
}
/** Just the blob index, for the first dock search; sliced, off the critical path. */
export function warmIndex(app) { return Promise.resolve(W.facts ?? app.allFacts()).then((facts) => { W.facts ??= facts; return indexAll(facts); }); }

export function mount(host, app, opts = {}) {
  let pendingTerm = opts.args?.[0] || null; // #/search/<term> is a literal hand-off (e.g. a finding id)
  let alive = true, scope = null, smart = true; const onUnmount = [];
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
    const sugg = el("div", {}), caseSugg = el("div", {}), results = el("div", { class: "dz-pane dz-scroll sr-scroll", style: "max-height:none" });   // the result cards scroll inside this one card, not the page
    const scopeRow = el("div", { class: "filters no-print", style: "margin:var(--s3) 0" });
    const btns = [];
    const setScope = (id) => { scope = id; btns.forEach(([b, v]) => b.setAttribute("aria-pressed", String(v === id))); run(); };
    const mkScope = (label, id, n) => { const b = chip(label, scope === id, () => setScope(scope === id ? null : id), n); btns.push([b, id]); return b; };
    if (counts.size > 1) { scopeRow.appendChild(mkScope("All modules", null, facts.length)); for (const [id, n] of [...counts].sort((a, b) => b[1] - a[1])) scopeRow.appendChild(mkScope(names.get(id) ?? id, id, n)); }
    const side = el("aside", { class: "dz-pane", "aria-label": "Result insights" });
    const clearBtn = el("button", { type: "button", class: "dz-clear", "aria-label": "Clear the search", title: "Clear the search", hidden: "", onClick: () => { input.value = ""; run(); input.focus(); } }, icon("x"));
    const qbar = el("div", { class: "dz-query" }, [ico("search", 18), input, el("span", { class: "dz-qr" }, [clearBtn, el("label", { class: "chip", style: "cursor:pointer" }, [smartBox, "Smart match"])])]);
    host.append(el("div", { class: "page-head" }, [el("div", {}, [el("h1", {}, "Filter Search"), el("p", {}, `Every collected record mentioning a term, across all modules: filenames, paths, URLs, values, hit descriptions. Case-insensitive; several words must all match. Metadata only; document interiors stay in the Lab content index. ${fmt(facts.length)} records searched.`)])]),
      el("div", { class: "stack gap3" }, [qbar, scopeRow, disclosure, summary, el("div", { class: "dz-split two" }, [results, side])]));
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
    const tKey = new Map();   // sub-artifact -> the _utc field that last gave a valid time, tried first
    const scanT = (f, skip) => { for (const [k, v] of Object.entries(f.Fields ?? {})) if (k !== skip && /_utc$/.test(k) && v) { const t = Date.parse(v); if (!Number.isNaN(t)) { tKey.set(f.SubArtifact, k); return t; } } return null; };
    const tOf = (f) => { const k = tKey.get(f.SubArtifact), v = k && f.Fields?.[k]; if (v) { const t = Date.parse(v); if (!Number.isNaN(t)) return t; } return scanT(f, k); };
    const day = (t) => new Date(t).toISOString().slice(0, 10);
    // the matching fields come first, each shown around the hit, so a listed record always shows why it matched (main's card)
    function card(f, hl) {
      const m = (v) => mark(v, ...hl), terms = [...hl[0], ...hl[1], ...hl[2]];
      const hit = (t) => { const low = t.toLowerCase(); return terms.some((x) => x && low.includes(x)); };
      const win = (t) => { if (t.length <= 400) return t; const low = t.toLowerCase(), at = Math.max(0, Math.min(...terms.filter(Boolean).map((x) => low.indexOf(x)).filter((i) => i >= 0), t.length) - 120); return `${at ? "… " : ""}${t.slice(at, at + 400)}${at + 400 < t.length ? " …" : ""}`; };
      const all = Object.entries(f.Fields ?? {}).filter(([, v]) => v != null && v !== "").map(([k, v]) => [k, String(v)]);
      const hits = all.filter(([, v]) => hit(v)), rest = all.filter(([, v]) => !hit(v)).slice(0, Math.max(0, 14 - hits.length));
      return el("button", { type: "button", class: "card sr-card", style: "text-align:left;width:100%", onClick: () => app.openRecord(f, { title: f.SubArtifact, siblings: [] }) }, [
        el("div", { class: "flex gap3", style: "flex-wrap:wrap" }, [el("b", {}, m(f.SubArtifact ?? "-")), el("span", { class: "c-3 t-footnote" }, m(names.get(f.ModuleId) ?? f.ModuleId ?? "")), f.Severity ? sevPill(f) : null]),
        el("div", { class: "sr-fields" }, [...hits, ...rest].flatMap(([k, v]) => [el("span", {}, lbl(k)), el("span", {}, m(win(v.startsWith("data:") ? `${v.slice(0, 60)}… (${fmt(v.length)} characters)` : v)))])),
      ]);
    }
    let cardScope = null, modAll = null; const modBtns = [];   // the content card's own module scope (plain single-select), separate from the search scope chips
    const sumBy = (arr, keyFn) => { const mp = new Map(); for (const f of arr) { const k = keyFn(f); if (k != null) mp.set(k, (mp.get(k) ?? 0) + 1); } return [...mp].sort((a, b) => b[1] - a[1]); };
    // insight rail: severity mix, modules (click to scope) and the time span of whatever set is on screen
    function insights(set, label) {
      const sev = { critical: 0, high: 0, medium: 0, low: 0 }; let unscored = 0, lo = Infinity, hi = -Infinity;
      for (const f of set) { if (f.Severity) sev[severityTier(f)]++; else unscored++; const t = tOf(f); if (t != null) { lo = Math.min(lo, t); hi = Math.max(hi, t); } }
      const scored = set.length - unscored, mods = sumBy(set, (f) => f.ModuleId).slice(0, 8);
      side.replaceChildren(el("h3", {}, label), el("div", { class: "dz-ent", style: "padding:0 var(--s4) var(--s4)" }, [
        el("p", { class: "dz-tile", style: "margin:var(--s2) 0" }, [el("span", { class: "v" }, fmt(set.length)), el("span", { class: "k", style: "display:block" }, `records, ${fmt(scored)} with a severity`)]),
        scored ? el("div", { class: "dz-bar", role: "img", "aria-label": "Severity mix" }, ["critical", "high", "medium", "low"].filter((k) => sev[k]).map((k) => el("i", { style: `width:${(sev[k] / scored) * 100}%;background:${SEV[k]}`, title: `${TIER_LABEL[k]}: ${fmt(sev[k])}` }))) : null,
        el("ul", { class: "dz-bullets", style: "margin-top:var(--s3)" }, ["critical", "high", "medium", "low"].filter((k) => sev[k]).map((k) => el("li", {}, `${fmt(sev[k])} ${TIER_LABEL[k]}`))),
        el("h4", { style: "margin:var(--s4) 0 var(--s1)", class: "t-footnote c-3" }, "By module"),
        (modBtns.length = 0, modAll = el("button", { type: "button", class: "dz-link", "aria-pressed": String(!cardScope), onClick: () => setCardScope(null) }, ["All modules", el("small", {}, `${fmt(set.length)} records`)])),
        ...sumBy(set, (f) => f.ModuleId).map(([id, n]) => { const b = el("button", { type: "button", class: "dz-link", "aria-pressed": String(cardScope === id), title: "Show only this module's matches", onClick: () => setCardScope(cardScope === id ? null : id) }, [names.get(id) ?? id, el("small", {}, `${fmt(n)} records`)]); modBtns.push([b, id]); return b; }),
        lo <= hi ? [el("h4", { style: "margin:var(--s4) 0 var(--s1)", class: "t-footnote c-3" }, "Time span"), el("p", { class: "t-subhead", style: "margin:0" }, `${day(lo)} to ${day(hi)}`)] : null].flat().filter(Boolean)));
    }
    // suggested hunts from this case: most-hit keyword lists, most active accounts, most common file extensions
    let caseTop = null;
    function caseSuggestions() {
      caseSugg.replaceChildren(); if (input.value.trim()) return;
      caseTop ??= (() => {
        const lists = sumBy(facts, (f) => f.Fields?.listName || null).slice(0, 5), users = sumBy(facts, (f) => f.Fields?.user ?? f.Fields?.username ?? f.Fields?.account_name ?? null).filter(([k]) => k && !/^(root|system|nobody|daemon|_)/i.test(k)).slice(0, 5);
        const exts = sumBy(facts, (f) => { const p = f.Fields?.path ?? f.Fields?.file_path ?? f.Fields?.target_path; const m = typeof p === "string" ? /\.([A-Za-z0-9]{2,5})$/.exec(p) : null; return m ? `.${m[1].toLowerCase()}` : null; }).slice(0, 5);
        return [["Keyword lists with hits", lists], ["Most active accounts", users], ["Common file types", exts]].filter(([, l]) => l.length);
      })();
      for (const [label, list] of caseTop) caseSugg.append(el("p", { class: "t-footnote c-3", style: "margin:var(--s3) 0 var(--s2)" }, label), el("div", { class: "filters", style: "margin:0" }, list.map(([k, n]) => el("button", { type: "button", class: "chip", onClick: () => { input.value = k; run(); input.focus(); } }, [k, el("span", { class: "n c-3" }, fmt(n))]))));
    }
    // the results card and the module pane fill the screen down to 20 px from the bottom and scroll on their own
    const fit = () => { const top = results.getBoundingClientRect().top, h = `${Math.max(260, Math.round(innerHeight - top - 20))}px`; results.style.height = h; side.style.height = h; side.style.maxHeight = "none"; side.style.overflowY = "auto"; };   // both cards share one top line and one height
    window.addEventListener("resize", fit); onUnmount.push(() => window.removeEventListener("resize", fit));
    let runTok = 0, io = null, view = null;   // view: the current result set, grouped by module, ready to be drawn a page at a time
    const stopIO = () => { io?.disconnect(); io = null; }; onUnmount.push(stopIO);
    function setCardScope(id) {
      cardScope = id; modAll?.setAttribute("aria-pressed", String(!id)); modBtns.forEach(([b, v]) => b.setAttribute("aria-pressed", String(v === id)));
      renderCards();
    }
    // every match is listed: a page of cards now, the next page when the sentinel at the bottom scrolls near the screen
    function renderCards() {
      stopIO(); clear(results); results.scrollTop = 0; if (!view) { fit(); return; }
      const list = cardScope ? view.groups.get(cardScope) ?? [] : view.flat; let n = 0;
      const wrap = el("div", { class: "stack gap3" }), foot = el("p", { class: "t-footnote c-3", style: "margin:var(--s3) 0", "aria-live": "polite" }), sentinel = el("div", { "aria-hidden": "true", style: "height:1px" });
      const moreBtn = el("button", { type: "button", class: "chip", onClick: () => { for (let i = 0; i < 4; i++) more(); } }, `Show ${PAGE * 4} more`);
      if (cardScope) results.append(el("p", { class: "t-subhead c-3", style: "margin:0 0 var(--s3)" }, `Showing only ${names.get(cardScope) ?? cardScope}: ${fmt(list.length)} matching records. Click the module again, or All modules, to show every module.`));
      results.append(wrap, sentinel, foot);
      function more() {
        const end = Math.min(list.length, n + PAGE), frag = document.createDocumentFragment();
        for (; n < end; n++) frag.appendChild(card(list[n], view.hl));
        wrap.appendChild(frag); foot.textContent = n < list.length ? `Showing ${fmt(n)} of ${fmt(list.length)}.${io ? " More load as you scroll." : ""}` : `All ${fmt(list.length)} shown.`;
        if (n >= list.length) { stopIO(); sentinel.remove(); moreBtn.remove(); } else if (io) { io.unobserve(sentinel); io.observe(sentinel); }
      }
      if (list.length > PAGE && "IntersectionObserver" in window) io = new IntersectionObserver((es) => { if (es.some((e) => e.isIntersecting)) more(); }, { root: results, rootMargin: "0px 0px 1200px 0px" });
      more();
      if (n < list.length) { if (io) io.observe(sentinel); else foot.after(moreBtn); }
      fit();
    }
    async function run() {
      smart = smartBox.checked; clearBtn.hidden = !input.value;
      const tok = ++runTok, tokens = input.value.trim().split(/\s+/).filter(Boolean), p = pool(), scopeName = scope ? names.get(scope) ?? scope : null;
      stopIO(); view = null; clear(results); clear(disclosure); caseSuggestions();
      if (!tokens.length) { summary.textContent = scopeName ? `Searching ${scopeName} only (${fmt(p.length)} records). Type a term, or pick a suggestion.` : "Type a term, or pick a suggestion."; sugg.hidden = false; results.append(el("p", { class: "t-subhead c-2", style: "margin:0 0 var(--s2)" }, "Start with a suggestion, or type a term above."), caseSugg, sugg); suggestions(); insights(p, scopeName ? `${scopeName}, whole module` : "This case"); fit(); return; }
      sugg.hidden = true; sgTok++;
      const sets = tokens.map((t) => (smart ? expand(t) : { substring: [t.toLowerCase()], boundary: [] })), lit = tokens.map((t) => t.toLowerCase());
      if (smart) { const lines = []; tokens.forEach((t, i) => { const x = [...sets[i].substring, ...sets[i].boundary].filter((s2) => s2 !== t.toLowerCase()); if (x.length) lines.push(`${t} → ${x.join(", ")}`); }); if (lines.length) disclosure.textContent = `Smart match also matches: ${lines.join("  ·  ")}`; }
      const expSub = smart ? [...new Set(sets.flatMap((s2) => s2.substring))].filter((t) => !lit.includes(t)) : [], expBound = smart ? [...new Set(sets.flatMap((s2) => s2.boundary))] : [];
      // a large pool is scanned in slices that yield to the page, and a newer keystroke cancels the older scan
      let hits;
      if (p.length > 15000) { summary.textContent = "Searching every record…"; hits = []; let t = performance.now(); for (let i = 0; i < p.length; i++) { const f = p[i]; if (matchBlob(blobFor(f), sets)) hits.push(f); if ((i & 255) === 255 && performance.now() - t > 10) { await tick(); if (tok !== runTok || !alive) return; t = performance.now(); } } }
      else hits = p.filter((f) => matchBlob(blobFor(f), sets));
      if (tok !== runTok || !alive) return;
      const within = scopeName ? ` in ${scopeName}` : "";
      if (!hits.length) { summary.textContent = `No records${within} match "${input.value.trim()}"${smart ? " (smart match)" : ""}.`; insights([], "No matches"); results.append(el("p", { class: "t-subhead c-2", style: "margin:0" }, "Nothing to list. Try a shorter or different term, or turn on Smart match.")); fit(); return; }
      summary.textContent = `${fmt(hits.length)} of ${fmt(p.length)} records${within} match.`;
      insights(hits, "Result set");
      const order = { critical: 3, high: 2, medium: 1, low: 0 }, groups = new Map();
      for (const f of hits) { const g = groups.get(f.ModuleId) ?? groups.set(f.ModuleId, []).get(f.ModuleId); g.push(f); }
      const ranked = [...groups].sort((a2, b2) => b2[1].length - a2[1].length);
      for (const [, list] of ranked) list.sort((a2, b2) => (b2.Severity ? order[severityTier(b2)] : -1) - (a2.Severity ? order[severityTier(a2)] : -1));
      view = { groups, flat: ranked.flatMap(([, list]) => list), hl: [lit, expSub, expBound] };
      if (cardScope && !groups.has(cardScope)) { cardScope = null; modAll?.setAttribute("aria-pressed", "true"); }
      renderCards();
    }
    input.addEventListener("input", run);
    if (pendingTerm != null) { input.value = pendingTerm; smartBox.checked = false; pendingTerm = null; }
    run(); input.focus();
  }
  return { unmount() { alive = false; onUnmount.forEach((f) => f()); } };
}
