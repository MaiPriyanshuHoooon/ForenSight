// Search: one term across every collected artifact (metadata only), smart match with listed expansions, module scope, suggestions.
import { loading, loadBar } from "../shell/motion.js";
import { moduleLabel } from "../shell/names.js";
import { el, clear, ico, sevPill, chip, emptyState, fmt, ct, lbl, SEV, TIER_LABEL } from "./evkit.js";
import { severityTier } from "../../modules/theme.js";
import { icon } from "../shell/icons.js";
import "./dossier.css";
import { blobOf, matchBlob } from "../../modules/scan-core.js";
import { expand, conceptLabel } from "../../modules/smart-match.js";
import { uniqueFindings } from "./critical.js";
import { tallyConcepts } from "./search-concepts.js";

const REST_LIST = 20000;   // matches past the artifacts loaded at the start: every one is counted, this many are kept for the list
const PAGE = 100;   // matches are drawn a page at a time as you scroll; nothing is dropped and the summary always holds the true total

export { matchBlob };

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
  return Promise.resolve(W.facts ?? app.startFacts()).then((facts) => { W.facts ??= facts; return concepts(facts, ""); });
}
/** Just the blob index, for the first dock search; sliced, off the critical path. */
export function warmIndex(app) { return Promise.resolve(W.facts ?? app.startFacts()).then((facts) => { W.facts ??= facts; return indexAll(facts); }); }

export function mount(host, app, opts = {}) {
  const sevArg = /^sev:(critical|high|medium|low)$/.exec(opts.args?.[0] ?? "")?.[1] ?? null;   // #/search/sev:medium lists that severity's unique findings
  let pendingTerm = sevArg ? null : opts.args?.[0] || null; // #/search/<term> is a literal hand-off (e.g. a finding id)
  let sevBase = sevArg;
  let alive = true, scope = null, sevScope = null, smart = true; const onUnmount = [];
  clear(host);
  if (!W.facts) host.appendChild(loading("Loading search…"));
  Promise.resolve(W.facts ?? app.startFacts()).then((all) => { W.facts ??= all; if (alive) build(all); });
  function build(all) {
    clear(host);
    let facts = all;
    const sevPool = () => (sevBase ? uniqueFindings(all, app.meta?.HostOs).filter((f) => severityTier(f) === sevBase) : all);
    facts = sevPool();
    const blob = blobFor;
    const names = { get: moduleLabel };
    const counts = new Map(); for (const f of facts) counts.set(f.ModuleId, (counts.get(f.ModuleId) ?? 0) + 1);
    const rest = sevBase ? new Map() : app.overflowCounts?.() ?? new Map(), restN = [...rest.values()].reduce((a, b) => a + b, 0);   // artifacts Search reads from the zipped parts
    for (const [id, n] of rest) counts.set(id, (counts.get(id) ?? 0) + n);
    let stopRest = null; const bar = loadBar(), endRest = () => { stopRest?.abort(); stopRest = null; bar.node.remove(); }; onUnmount.push(endRest);
    const input = el("input", { type: "search", class: "ev-input", placeholder: "Search all artifacts", "aria-label": "Search all artifacts", autocomplete: "off" });
    const smartBox = el("input", { type: "checkbox", checked: "checked", "aria-label": "Smart Match", onChange: () => run() });
    const disclosure = el("p", { class: "t-footnote c-3", style: "margin:0", hidden: "" }), summary = el("p", { class: "t-subhead c-3", style: "margin:0", "aria-live": "polite", hidden: "" });
    const say = (t) => { summary.textContent = t; summary.hidden = !t; };
    const sugg = el("div", {}), caseSugg = el("div", {}), results = el("div", { class: "dz-pane dz-scroll sr-scroll", style: "max-height:none" });   // the result cards scroll inside this one card, not the page
    const scopeRow = el("div", { class: "filters no-print", style: "margin:var(--s3) 0" });
    const sevRow = el("div", { class: "filters no-print", style: "margin:0" });
    const drawSev = () => { sevRow.replaceChildren(); sevRow.hidden = !sevBase; if (!sevBase) return; sevRow.append(el("button", { type: "button", class: "chip", "aria-pressed": "true", "aria-label": `Severity filter: ${TIER_LABEL[sevBase]}. Clear.`, onClick: () => { sevBase = null; facts = all; if (location.hash.startsWith("#/search/sev:")) history.replaceState(null, "", "#/search"); drawSev(); caseTop = null; run(); } }, [el("i", { class: `sevdot ${sevBase}`, "aria-hidden": "true" }), `Severity: ${TIER_LABEL[sevBase]}`, icon("x")])); };
    // the module chips are the one module scope: whole-case counts before a search, match counts after it
    const sumCounts = (m) => [...m.values()].reduce((a, b) => a + b, 0);
    function renderChips(cnt) {
      scopeRow.replaceChildren(); if (cnt.size < 2 && !(cnt.size === 1 && scope)) return;
      const mk = (label, id, n) => el("button", { type: "button", class: "chip", "aria-pressed": String(scope === id), onClick: () => setScope(scope === id ? null : id) }, [label, el("span", { class: "n c-3" }, fmt(n))]);
      scopeRow.append(mk("All Modules", null, sumCounts(cnt)), ...[...cnt].filter(([, n]) => n > 0).sort((a, b) => b[1] - a[1]).map(([id, n]) => mk(names.get(id) ?? id, id, n)));
    }
    const setScope = (id) => { scope = id; sevScope = null; if (view) refresh(); else { renderChips(counts); run(); } };
    const side = el("aside", { class: "dz-pane", "aria-label": "Result summary" });
    const clearBtn = el("button", { type: "button", class: "dz-clear", "aria-label": "Clear search", title: "Clear search", hidden: "", onClick: () => { input.value = ""; run(); input.focus(); } }, icon("x"));
    const qbar = el("div", { class: "dz-query" }, [ico("search", 18), input, el("span", { class: "dz-qr" }, [clearBtn, el("label", { class: "chip", style: "cursor:pointer" }, [smartBox, "Smart Match"])])]);
    host.append(el("div", { class: "page-head" }, [el("div", {}, [el("h1", {}, "Search")])]),
      el("div", { class: "stack gap3" }, [qbar, sevRow, scopeRow, disclosure, summary, el("div", { class: "dz-split two" }, [results, side])]));
    let sgTok = 0;
    async function suggestions() {
      const tok = ++sgTok, key = scope ?? "";
      let present = W.done.get(key);
      if (!present) { clear(sugg); sugg.appendChild(el("p", { class: "t-footnote c-3", style: "margin:var(--s3) 0" }, "Finding common terms…")); present = await concepts(facts, key); }
      if (tok !== sgTok || !alive) return;
      clear(sugg);
      if (!present.length) return;
      const row = (label, list) => list.length ? [el("p", { class: "t-footnote c-3", style: "margin:var(--s3) 0 var(--s2)" }, label), el("div", { class: "filters", style: "margin:0" }, list.map((x) => el("button", { type: "button", class: "chip", onClick: () => { input.value = x.c; run(); input.focus(); } }, [x.hi ? el("i", { class: "sevdot medium", "aria-hidden": "true" }) : null, conceptLabel(x.c), el("span", { class: "n c-3" }, fmt(x.n))])))] : [];
      sugg.append(...row("High-Value Terms Found", present.filter((x) => x.hi).sort((a, b) => b.n - a.n)), ...row("Other Terms Found", present.filter((x) => !x.hi).sort((a, b) => b.n - a.n).slice(0, 14)));
    }
    const tKey = new Map();   // sub-artifact -> the _utc field that last gave a valid time, tried first
    const scanT = (f, skip) => { for (const [k, v] of Object.entries(f.Fields ?? {})) if (k !== skip && /_utc$/.test(k) && v) { const t = Date.parse(v); if (!Number.isNaN(t)) { tKey.set(f.SubArtifact, k); return t; } } return null; };
    const tOf = (f) => { const k = tKey.get(f.SubArtifact), v = k && f.Fields?.[k]; if (v) { const t = Date.parse(v); if (!Number.isNaN(t)) return t; } return scanT(f, k); };
    const day = (t) => new Date(t).toISOString().slice(0, 10);
    // the matching fields come first, each shown around the hit, so a listed record always shows why it matched (main's card)
    function card(f, hl) {
      const m = (v) => mark(v, ...hl), terms = [...hl[0], ...hl[1], ...hl[2]];
      const hit = (t) => { const low = t.toLowerCase(); return terms.some((x) => x && low.includes(x)); };
      const win = (t) => { if (t.length <= 700) return t; const low = t.toLowerCase(), at = Math.max(0, Math.min(...terms.filter(Boolean).map((x) => low.indexOf(x)).filter((i) => i >= 0), t.length) - 200); return `${at ? "\u2026 " : ""}${t.slice(at, at + 700)}${at + 700 < t.length ? " \u2026" : ""}`; };
      const all = Object.entries(f.Fields ?? {}).filter(([, v]) => v != null && v !== "").map(([k, v]) => [k, String(v)]);
      const hits = all.filter(([, v]) => hit(v)), rest = all.filter(([, v]) => !hit(v)).slice(0, Math.max(0, 4 - hits.length));
      return el("button", { type: "button", class: "card sr-card", style: "text-align:left;width:100%", onClick: () => app.openRecord(f, { title: f.SubArtifact, siblings: [] }) }, [
        el("div", { class: "flex gap3", style: "flex-wrap:wrap" }, [el("b", {}, m(f.SubArtifact ?? "-")), el("span", { class: "c-3 t-footnote" }, m(names.get(f.ModuleId) ?? f.ModuleId ?? "")), f.Severity ? sevPill(f) : null, tOf(f) != null ? el("span", { class: "c-3 t-footnote num", style: "margin-left:auto" }, day(tOf(f))) : null]),
        el("div", { class: "sr-fields" }, [...hits, ...rest].flatMap(([k, v]) => [el("span", {}, lbl(k)), el("span", {}, m(win(v.startsWith("data:") ? `Embedded data, ${fmt(v.length)} characters` : v)))])),
      ]);
    }
    const sumBy = (arr, keyFn) => { const mp = new Map(); for (const f of arr) { const k = keyFn(f); if (k != null) mp.set(k, (mp.get(k) ?? 0) + 1); } return [...mp].sort((a, b) => b[1] - a[1]); };
    // insight rail: severity mix (click to filter) and the time span of whatever set is on screen
    function insights(set, label, total = set.length) {
      const sev = { critical: 0, high: 0, medium: 0, low: 0 }; let unscored = 0, lo = Infinity, hi = -Infinity;
      for (const f of set) { if (f.Severity) sev[severityTier(f)]++; else unscored++; const t = tOf(f); if (t != null && t > 631152000000) { lo = Math.min(lo, t); hi = Math.max(hi, t); } }   // dates before 1990 are placeholders
      const scored = set.length - unscored, tiers = ["critical", "high", "medium", "low"].filter((k) => sev[k]);
      side.replaceChildren(el("h3", {}, label), el("div", { class: "dz-ent", style: "padding:0 var(--s4) var(--s4)" }, [
        el("p", { class: "dz-tile", style: "margin:var(--s2) 0" }, [el("span", { class: "v" }, fmt(total)), el("span", { class: "k", style: "display:block" }, scored && !sevBase ? `artifacts, ${fmt(scored)} with a severity` : "artifacts")]),
        scored ? el("div", { class: "dz-bar", role: "img", "aria-label": "Severity mix" }, tiers.map((k) => el("i", { style: `width:${(sev[k] / scored) * 100}%;background:${SEV[k]}`, title: `${TIER_LABEL[k]}: ${fmt(sev[k])}` }))) : null,
        tiers.length ? el("div", { class: "filters", style: "margin:var(--s3) 0 0" }, tiers.map((k) => el("button", { type: "button", class: "chip", "aria-pressed": String(sevScope === k), onClick: () => { sevScope = sevScope === k ? null : k; refresh(); } }, [el("i", { class: `sevdot ${k}`, "aria-hidden": "true" }), TIER_LABEL[k], el("span", { class: "n c-3" }, fmt(sev[k]))]))) : null,
        lo <= hi ? [el("h4", { style: "margin:var(--s4) 0 var(--s1)", class: "t-footnote c-3" }, "Time Span"), el("p", { class: "t-subhead", style: "margin:0" }, `${day(lo)} to ${day(hi)}`)] : null].flat().filter(Boolean)));
    }
    // suggested hunts from this case: most-hit keyword lists, most active accounts, most common file extensions
    let caseTop = null;
    function caseSuggestions() {
      caseSugg.replaceChildren(); if (input.value.trim()) return;
      caseTop ??= (() => {
        const lists = sumBy(facts, (f) => f.Fields?.listName || null).slice(0, 5), users = sumBy(facts, (f) => f.Fields?.user ?? f.Fields?.username ?? f.Fields?.account_name ?? null).filter(([k]) => k && !/^(root|system|nobody|daemon|_)/i.test(k)).slice(0, 5);
        const exts = sumBy(facts, (f) => { const p = f.Fields?.path ?? f.Fields?.file_path ?? f.Fields?.target_path; const m = typeof p === "string" ? /\.([A-Za-z0-9]{2,5})$/.exec(p) : null; return m ? `.${m[1].toLowerCase()}` : null; }).slice(0, 5);
        return [["Keyword Lists with Matches", lists], ["Most Active Accounts", users], ["Common File Types", exts]].filter(([, l]) => l.length);
      })();
      for (const [label, list] of caseTop) caseSugg.append(el("p", { class: "t-footnote c-3", style: "margin:var(--s3) 0 var(--s2)" }, label), el("div", { class: "filters", style: "margin:0" }, list.map(([k, n]) => el("button", { type: "button", class: "chip", onClick: () => { input.value = k; run(); input.focus(); } }, [k, el("span", { class: "n c-3" }, fmt(n))]))));
    }
    // the results card and the module pane fill the screen down to 20 px from the bottom and scroll on their own
    const fit = () => { const top = results.getBoundingClientRect().top, h = `${Math.max(260, Math.round(innerHeight - top - 20))}px`; results.style.height = h; side.style.height = h; side.style.maxHeight = "none"; side.style.overflowY = "auto"; };   // both cards share one top line and one height
    window.addEventListener("resize", fit); onUnmount.push(() => window.removeEventListener("resize", fit));
    let runTok = 0, io = null, view = null;   // view: the current result set, grouped by module, ready to be drawn a page at a time
    const stopIO = () => { io?.disconnect(); io = null; }; onUnmount.push(stopIO);
    const shownList = () => { const base = scope ? view.groups.get(scope) ?? [] : view.flat; return sevScope ? base.filter((f) => f.Severity && severityTier(f) === sevScope) : base; };
    // every match, listed or not
    const total = () => (sevScope ? shownList().length : scope ? view.cnt.get(scope) ?? 0 : sumCounts(view.cnt));
    function refresh() {
      status(); renderCards();
    }
    function status() {
      renderChips(view.cnt); const list = shownList(), n = total(), all = sumCounts(view.cnt);
      say(!all && restN ? "" : sevBase && !input.value.trim() && !scope ? `${fmt(list.length)} ${TIER_LABEL[sevBase]} ${list.length === 1 ? "finding" : "findings"}.` : `${fmt(n)} of ${fmt(all)} ${sevBase ? `${TIER_LABEL[sevBase]} findings` : "matching artifacts"}${scope ? ` in ${names.get(scope) ?? scope}` : ""}.${n > list.length ? ` The first ${fmt(list.length)} are listed; a longer search term or a module above narrows them.` : ""}`);
      insights(list, sevScope || scope ? "Selection" : "Results", n);
    }
    // every match is listed: a page of cards now, the next page when the sentinel at the bottom scrolls near the screen
    function renderCards() {
      stopIO(); clear(results); results.scrollTop = 0; if (!view) { fit(); return; }
      let list = shownList(), n = 0;
      const wrap = el("div", { class: "stack gap3" }), foot = el("p", { class: "t-footnote c-3", style: "margin:var(--s3) 0", "aria-live": "polite" }), sentinel = el("div", { "aria-hidden": "true", style: "height:1px" });
      const moreBtn = el("button", { type: "button", class: "chip", onClick: () => { for (let i = 0; i < 4; i++) more(); } }, `Show ${PAGE * 4} More`);
      results.append(wrap, sentinel, foot);
      function more() {
        const end = Math.min(list.length, n + PAGE), frag = document.createDocumentFragment();
        for (; n < end; n++) frag.appendChild(card(list[n], view.hl));
        wrap.appendChild(frag); foot.textContent = n < list.length ? `Showing ${fmt(n)} of ${fmt(list.length)}.` : `All ${fmt(list.length)} shown.`;
        if (n >= list.length) { moreBtn.remove(); } else if (io) { io.unobserve(sentinel); io.observe(sentinel); }
      }
      if ("IntersectionObserver" in window) io = new IntersectionObserver((es) => { if (es.some((e) => e.isIntersecting)) more(); }, { root: results, rootMargin: "0px 0px 1200px 0px" });
      more();
      if (io) io.observe(sentinel); else if (n < list.length) foot.after(moreBtn);
      // later matches join the end of the list, so what is on screen does not move
      view.grow = () => { list = shownList(); if (n < PAGE) more(); else { foot.textContent = `Showing ${fmt(n)} of ${fmt(list.length)}.`; if (io) { io.unobserve(sentinel); io.observe(sentinel); } else foot.after(moreBtn); } };
      fit();
    }
    async function run() {
      smart = smartBox.checked; clearBtn.hidden = !input.value;
      const tok = ++runTok, tokens = input.value.trim().split(/\s+/).filter(Boolean), scopeName = scope ? names.get(scope) ?? scope : null;
      stopIO(); endRest(); view = null; sevScope = null; clear(results); clear(disclosure); disclosure.hidden = true; say(""); caseSuggestions();
      if (!tokens.length && !sevBase) { sugg.hidden = false; renderChips(counts); results.append(caseSugg, sugg); suggestions(); insights(scope ? facts.filter((f) => f.ModuleId === scope) : facts, scopeName ?? "This Case", scope ? counts.get(scope) ?? 0 : facts.length + restN); fit(); return; }
      sugg.hidden = true; sgTok++;
      const sets = tokens.map((t) => (smart ? expand(t) : { substring: [t.toLowerCase()], boundary: [] })), lit = tokens.map((t) => t.toLowerCase());
      if (smart) { const lines = []; tokens.forEach((t, i) => { const x = [...sets[i].substring, ...sets[i].boundary].filter((s2) => s2 !== t.toLowerCase()); if (x.length) lines.push(`${t} \u2192 ${x.join(", ")}`); }); if (lines.length) { disclosure.textContent = `Smart Match also matches: ${lines.join("  \u00b7  ")}`; disclosure.hidden = false; } }
      const expSub = smart ? [...new Set(sets.flatMap((s2) => s2.substring))].filter((t) => !lit.includes(t)) : [], expBound = smart ? [...new Set(sets.flatMap((s2) => s2.boundary))] : [];
      // a large pool is scanned in slices that yield to the page, and a newer keystroke cancels the older scan
      let hits;
      if (facts.length > 15000) { say("Searching all artifacts\u2026"); hits = []; let t = performance.now(); for (let i = 0; i < facts.length; i++) { const f = facts[i]; if (matchBlob(blobFor(f), sets)) hits.push(f); if ((i & 255) === 255 && performance.now() - t > 10) { await tick(); if (tok !== runTok || !alive) return; t = performance.now(); } } }
      else hits = facts.filter((f) => matchBlob(blobFor(f), sets));
      if (tok !== runTok || !alive) return;
      const none = () => { say(`No artifacts match "${input.value.trim()}".`); renderChips(new Map()); insights([], "Results"); fit(); };
      if (!hits.length && !restN) return none();
      const order = { critical: 3, high: 2, medium: 1, low: 0 }, groups = new Map();
      for (const f of hits) { const g = groups.get(f.ModuleId) ?? groups.set(f.ModuleId, []).get(f.ModuleId); g.push(f); }
      const ranked = [...groups].sort((a2, b2) => b2[1].length - a2[1].length);
      for (const [, list] of ranked) list.sort((a2, b2) => (b2.Severity ? order[severityTier(b2)] : -1) - (a2.Severity ? order[severityTier(a2)] : -1));
      view = { groups, flat: ranked.flatMap(([, list]) => list), hl: [lit, expSub, expBound], cnt: new Map(ranked.map(([id, l]) => [id, l.length])) };
      if (scope && !groups.has(scope) && !restN) scope = null;
      refresh();
      if (!restN || !tokens.length) return;
      // the zipped parts are read in the background while the first matches are already on screen
      const all = facts.length + restN, words = (n) => `Searched ${fmt(n)} of ${fmt(all)} artifacts`, ctl = (stopRest = new AbortController());
      summary.after(bar.node); bar.set(facts.length, all, words(facts.length));
      await new Promise((r) => setTimeout(r, 250)); if (ctl.signal.aborted) return;   // still typing: the next letter starts its own search
      let kept = 0;
      try {
        await app.searchRest(sets, 5000, ({ mod, n, hits: found }, done) => {
          if (tok !== runTok || !alive) return;
          bar.set(facts.length + done, all, words(facts.length + done));
          if (!n) return;
          const add = found.slice(0, Math.max(0, REST_LIST - kept)), g = groups.get(mod) ?? groups.set(mod, []).get(mod); kept += add.length;
          for (const f of add) { g.push(f); view.flat.push(f); }
          view.cnt.set(mod, (view.cnt.get(mod) ?? 0) + n); status(); view.grow?.();
        }, ctl.signal);
      } catch (e) { if (ctl.signal.aborted || !alive) return; endRest(); disclosure.hidden = false; disclosure.textContent = `Unable to search every artifact. The report data is damaged (${e?.message ?? e}). The full record is in facts.json.`; return; }
      if (tok !== runTok || !alive) return;
      endRest(); if (!sumCounts(view.cnt)) none(); else fit();
    }
    input.addEventListener("input", run);
    if (pendingTerm != null) { input.value = pendingTerm; smartBox.checked = false; pendingTerm = null; }
    drawSev(); renderChips(counts); run(); input.focus();
    if (sevBase) setTimeout(() => { window.scrollTo(0, 0); results.classList.remove("landed"); void results.offsetWidth; results.classList.add("landed"); setTimeout(() => results.classList.remove("landed"), 1000); }, 150);   // lands on the results, 1 s highlight
  }
  return { unmount() { alive = false; onUnmount.forEach((f) => f()); } };
}
