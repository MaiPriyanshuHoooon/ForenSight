// Correlated Findings: stat cards, findings grouped by what the person was doing, a row opens its steps in place. Rules sit in one panel opened from the cards.
import { moduleLabel, displayName } from "../shell/names.js";
import { ct, btn, el, clear, sevPill as pill, ico, emptyState, fmt, plural, TIER_RANK, TIER_LABEL, tipHide, tipBind } from "./evkit.js";
import { parseFinding, CORRELATION_MODULE } from "../../modules/correlation.js";
import { buildChain, timeOrder, verbOf, stepRows, NO_TIME } from "../../modules/correlation-flow.js";
import { buildActivity } from "../../modules/correlation-activity.js";
import { parseRules, NOT_EVALUABLE } from "../../modules/correlation-summary.js";
import { buildVerdict } from "../../modules/correlation-verdict.js";
import { toLocal, hourOf, shortWhen, leaf, onAccount } from "../../modules/correlation-ui.js";
import { GROUP_TITLE, groupTitle, describe, chainParts, accountsOf, sortMerge, tierCounts, ruleSections, matchStepTitle, mergedTitle, readable, stepName, ruleTitle } from "../../modules/correlation-display.js";
import { fmtInstant, displayParts, fmtN } from "../../modules/dom.js";
import { sheet, menu, landOn } from "../shell/kit.js";
import { bindPick } from "../shell/pick.js";
import { icon } from "../shell/icons.js";
import { flowCard } from "./correlation-flow-view.js";

const UNLINKED_RULE = "COR-UNLINKED-01";
const POSTURE_RULE = "COR-POSTURE-01";
const SHOW = 3;

export function mount(host, app, opts = {}) {
  let alive = true;
  clear(host);
  host.appendChild(el("div", { class: "card empty" }, "Loading correlated findings…"));
  app.allFacts().then((facts) => { if (alive) build(host, app, facts, opts.args?.[0]); }).catch((e) => { clear(host); host.appendChild(emptyState("Unable to load correlated findings.", `${String(e?.message ?? e)} The full record is in facts.json.`)); });
  return { unmount() { alive = false; host._offPrint?.(); tipHide(); sheet.close(true); } };
}

function build(host, app, facts, routeId) {
  clear(host);
  const mine = facts.filter((f) => f.ModuleId === CORRELATION_MODULE);
  const head = () => el("div", { class: "page-head" }, el("div", {}, el("h1", {}, "Correlated Findings")));
  if (mine.length === 0) {
    host.append(head(), emptyState("No correlated findings recorded.", "This report has no Correlation Coverage record."));
    return;
  }
  const all = mine.filter((f) => f.SubArtifact === "Correlated Finding").map(parseFinding);
  // free text out of seized data: control characters are dropped for display only
  all.forEach((f) => { f.title = ct(f.title); f.shortName = ct(f.shortName); f.evidence = f.evidence.map(ct); f.others = f.others.map(ct); f.steps.forEach((s) => { for (const k of ["step", "item", "process", "parent", "account", "join_value", "signal"]) if (s[k] != null) s[k] = ct(s[k]); }); });
  const unlinked = all.find((f) => f.rule === UNLINKED_RULE) ?? null;
  const merged = sortMerge(all), findings = merged.list;
  findings.forEach((f, i) => { f.index = i; buildChain(f); });
  if (unlinked) buildChain(unlinked);
  // an id the engine reported twice still resolves, to the one row kept
  const byId = new Map(findings.map((f) => [f.id, f]));
  merged.alias.forEach((to, from) => byId.set(from, byId.get(to)));
  const activityFacts = mine.filter((f) => f.SubArtifact === "Activity Day");
  const coverage = mine.find((f) => f.SubArtifact === "Correlation Coverage") ?? null;
  const moduleName = moduleLabel;
  const cited = new Map();
  for (const f of facts) { const refs = f.Fields?.finding_refs; if (!refs) continue; for (const r of String(refs).split(",")) { if (!cited.has(r)) cited.set(r, []); cited.get(r).push(f); } }
  const model = buildActivity(activityFacts);
  for (const f of [...findings, ...(unlinked ? [unlinked] : [])]) f.steps.forEach((s) => { s.lt = s.ms == null ? null : toLocal(s.ms); });
  const isQuiet = (s) => !!(model.quiet && s.lt != null && model.quiet[hourOf(s.lt)]);
  const accounts = [...new Set(findings.flatMap((f) => [...f.accounts, ...f.steps.map((s) => s.account).filter(Boolean)]))].sort();
  const noFindings = findings.length === 0;
  const rules = parseRules(coverage);

  // ---- records ----
  // the artefact a step cites, as stored in the report (null when the step has none)
  const citedOf = (f) => (f.ids ?? [f.id]).flatMap((id) => cited.get(id) ?? []);
  const realFact = (f, s) => {
    const rows = citedOf(f).filter((c) => c.ModuleId === s.module && c.SubArtifact === s.sub_artifact);
    const best = rows.filter((c) => Object.values(c.Fields ?? {}).some((v) => v != null && s.item && String(v).includes(leaf(s.item))));
    const pick = best.length ? best : rows;
    return pick.length ? { fact: pick[0], siblings: pick.slice(0, 12) } : null;
  };
  const ruleName = (id) => rules.find((r) => r.rule_id === id)?.name;
  findings.forEach((f) => { f.d = describe(f, ruleName, (g, s) => realFact(g, s)?.fact ?? null); f.who = accountsOf(f); });
  const stepTitle = (f, s) => {
    const m = f.d.match;
    if (m && m.step === s) { const F = realFact(f, s)?.fact.Fields; return F ? matchStepTitle(m.kind, F) : `${m.kind} Match`; }
    return mergedTitle(s) ?? stepName(s);
  };
  const stepFact = (f, s) => {
    const real = realFact(f, s);
    if (real) return real;
    const link = s.link_type ? verbOf(s, f.steps[f.steps.indexOf(s) - 1]) : null;
    const F = { "What happened": stepName(s), When: s.act_utc ? s.act_utc : NO_TIME, Item: s.item, Process: s.process, "Launched by": s.parent, Account: s.account, "Artefacts merged into this step": s.record_count > 1 ? s.record_count : null, Signal: s.signal, "Linked by": link, "Time Basis": s.time_kind, Source: `${moduleName(s.module)} › ${s.sub_artifact}`, Note: "The artefact for this step is not stored in this report. The fields shown are copied from the correlation output." };
    return { fact: { ModuleId: s.module, SubArtifact: s.sub_artifact, Severity: f === unlinked ? null : f.fact.Severity, Fields: Object.fromEntries(Object.entries(F).filter(([, v]) => v != null && v !== "" && v !== "-")) }, siblings: [] };
  };
  // an artefact opened from a step: Back returns to the finding, highlighted
  const backToFinding = (f) => () => cx.showFinding(f.id);
  const openStep = (f, s) => { const { fact, siblings } = stepFact(f, s); app.openRecord(fact, { title: stepTitle(f, s), siblings, onBack: backToFinding(f) }); };
  // a merged step opens every artefact it stands for
  const openMerged = (f, s) => { const rows = citedOf(f).filter((c) => c.ModuleId === s.module && c.SubArtifact === s.sub_artifact); if (rows.length > 1) app.openRecord(rows[0], { title: stepTitle(f, s), siblings: rows.slice(0, 200), onBack: backToFinding(f) }); else openStep(f, s); };

  const state = { sel: null, sev: "all", groups: new Set(), acct: "all", open: new Set(), from: "", to: "", printNow: false };
  const printing = () => state.printNow || !!document.documentElement.dataset.printMode;
  const acqDay = displayParts(Date.parse(app.meta.ScanStartUtc ?? "")).day;
  const dayOf = (s) => (s.ms == null ? acqDay : displayParts(s.ms).day);
  const dayOk = (s) => { const d = dayOf(s); return !!d && (!state.from || d >= state.from) && (!state.to || d <= state.to); };
  const allDays = findings.flatMap((f) => f.steps.map(dayOf)).filter((d) => /^\d{4}-/.test(d)).sort();
  const rangeOn = (f) => (!state.from && !state.to) || f.steps.some(dayOk);
  const findingOn = (f) => rangeOn(f) && (state.acct === "all" || f.steps.some((s) => onAccount(s.account, state.acct)) || f.accounts.includes(state.acct));
  const pass = (f, skip) => (skip === "sev" || state.sev === "all" || f.tier === state.sev) && (skip === "groups" || !state.groups.size || state.groups.has(f.group)) && findingOn(f);
  const visible = (f) => !!f && pass(f);
  const filtersActive = () => state.sev !== "all" || state.groups.size > 0 || state.acct !== "all" || !!state.from || !!state.to;
  const clearFilters = () => { state.sev = "all"; state.groups.clear(); state.acct = "all"; state.from = state.to = ""; refilter(); };

  // ---- finding panel: flow strip, then the steps list ----
  const when0 = (s) => (s.act_utc ? fmtInstant(s.act_utc) : NO_TIME);
  const critKind = (f) => (f.fact.Severity === "CriticalFde" ? "fde" : f.fact.Severity === "CriticalIoc" ? "ioc" : null);
  const fieldOf = (k, v) => el("span", { class: "cor-field" }, [el("span", { class: "c-3" }, `${k} `), v]);
  const stepsFound = (f) => { const m = /^(\d+) of (\d+) steps/.exec(f.completeness); return m ? `${m[1]} of ${m[2]} steps found` : f.rule === POSTURE_RULE ? plural(f.steps.length, "signal") : plural(f.steps.length, "step"); };
  function stepsList(f) {
    return el("ol", { class: "csteps" }, timeOrder(f.steps).map((s, i) => {
      const posture = f.rule === POSTURE_RULE, title = stepTitle(f, s), isMatch = f.d.match?.step === s, merged = !posture && mergedTitle(s) != null;
      const showAcct = s.account && s.account !== "-" && (f.who.length !== 1 || s.account.toLowerCase() !== f.who[0].toLowerCase());
      const item = posture ? readable(s.item) : s.item && s.item !== "-" ? s.item : null;
      const li = el("li", { class: s.signal && !isMatch ? "sig" : "" }, [
        el("span", { class: "cs-n num" }, String(i + 1)),
        merged ? el("button", { type: "button", class: "link t-body w6 cs-name", onClick: () => openMerged(f, s) }, title) : el("b", { class: "t-body w6 cs-name" }, title),
        el("span", { class: "t-subhead c-2 cs-item" }, [item, ...[showAcct ? `Account: ${s.account}` : null, isQuiet(s) ? "Outside usual active hours" : null].filter(Boolean).map((t, k) => el("span", { class: "c-3" }, `${item || k ? "  · " : ""}${t}`))]),
        el("button", { type: "button", class: "link t-footnote cs-src", onClick: () => openStep(f, s), "aria-label": `Open artefact for ${title}` }, `${moduleName(s.module)} › ${s.sub_artifact}`),
        el("span", { class: "t-subhead c-3 num cs-time" }, when0(s))]);
      // the link value, account and source sit in the hover, not on the row
      tipBind(li, () => (document.querySelector(".ev-tip")?.classList.add("wide"), [`${i + 1}. ${title}`, stepRows(f, s, isQuiet(s), moduleName)]));
      return li;
    }));
  }
  const othersList = (f) => (f.others.length ? [el("h4", { class: "sheet-h" }, "Other Explanations"), el("ul", { class: "cor-others t-subhead c-2" }, f.others.map((t) => el("li", {}, t.replace(/\bflagged\b/gi, "matched"))))] : []);
  function panelBody(f, withStrip) {
    const strip = withStrip && f.rule !== POSTURE_RULE ? flowCard(f, { findings, moduleName, stepOn: (s) => (!state.from && !state.to) || dayOk(s), isQuiet, stepTitle, openStep, title: f.d.title }) : null;
    const meta = el("div", { class: "cor-meta" }, [el("span", { class: "t-footnote c-3" }, stepsFound(f)), f.first ? fieldOf("First Activity", fmtInstant(f.first)) : null, fieldOf("Accounts", f.who.join(", ") || "Not recorded")]);
    const node = el("div", { class: "fpanel-body" }, [meta, strip?.node, el("h4", { class: "sheet-h" }, "Steps in Time Order"), stepsList(f), ...othersList(f),
      el("div", { class: "fpanel-foot no-print" }, [el("button", { type: "button", class: "btn primary", onClick: () => app.go(`#/story/${encodeURIComponent(f.id)}`) }, ["Show in Timeline", ico("chev", 14)]), el("span", { class: "t-footnote c-3" }, `Rule ${f.rule}${f.ruleSource ? ` · HQ pack ${f.ruleSource.replace(/^hq-pack:/, "")}` : ""}`)]),
      el("p", { class: "t-footnote c-3 print-only" }, `Rule ${f.rule}`)]);
    return { node, strip };
  }

  // ---- layout ----
  const cardsHost = el("div", {}), filtersHost = el("div", {}), mainHost = el("div", {});
  host.append(head(), cardsHost, filtersHost, mainHost);
  const cx = { showFinding: (id) => { const f = byId.get(id); if (!f) return; let r = mainHost.querySelector(`[data-fid="${CSS.escape(f.id)}"]`); if (!r) { if (!visible(f)) clearFilters(); state.open.add(f.group); renderMain(); r = mainHost.querySelector(`[data-fid="${CSS.escape(f.id)}"]`); } if (r) { if (openId !== f.id) expand(f, r); landOn(r.closest(".fitem")); } } };
  // one finding open at a time, in place under its row
  let openId = null, openPanel = null;
  function collapse() { if (!openPanel) return; tipHide(); openPanel.node.remove(); openPanel.row?.setAttribute("aria-expanded", "false"); openPanel = null; openId = null; }
  function expand(f, rowEl) {
    collapse(); openId = f.id; state.sel = f.id;
    const body = panelBody(f, true), node = el("div", { class: "fpanel" }, body.node);
    rowEl.closest(".fitem").appendChild(node); rowEl.setAttribute("aria-expanded", "true");
    openPanel = { node, row: rowEl }; requestAnimationFrame(() => body.strip?.draw());
  }
  const toggle = (f, rowEl) => (openId === f.id ? collapse() : expand(f, rowEl));
  document.addEventListener("keydown", escClose); host._offEsc = () => document.removeEventListener("keydown", escClose);
  function escClose(e) { if (e.key === "Escape" && openPanel && !e.defaultPrevented && !document.querySelector(".vw-sheet, .sheet")) { const r = openPanel.row; collapse(); r?.focus(); } }
  function refilter() { if (openId && !visible(byId.get(openId))) collapse(); renderCards(); renderFilters(); renderMain(); }

  // ---- stat cards: counts that filter or open the rules ----
  const byRule = new Map();
  findings.forEach((f) => byRule.set(f.rule, [...(byRule.get(f.rule) ?? []), f]));
  const sections = ruleSections(rules, byRule, NOT_EVALUABLE, moduleName);
  const unlinkedN = Number(coverage?.Fields?.unlinked_signals) || 0;
  function renderCards() {
    clear(cardsHost);
    const tc = tierCounts(findings), cards = [];
    const stat = (label, value, o = {}) => el("button", { type: "button", class: "card stat count-card cor-stat", "aria-pressed": o.pressed == null ? null : String(o.pressed), onClick: o.on }, [el("div", { class: "v" }, fmtN(value)), el("div", { class: "l" }, [o.dot ? el("i", { class: `sevdot ${o.dot}`, "aria-hidden": "true" }) : null, label])]);
    if (!noFindings) cards.push(stat("Correlated Findings", findings.length, { on: clearFilters }));
    for (const t of ["critical", "high", "medium", "low"]) if (tc[t]) cards.push(stat(TIER_LABEL[t], tc[t], { dot: t, pressed: state.sev === t, on: () => { state.sev = state.sev === t ? "all" : t; refilter(); } }));
    if (coverage) {
      cards.push(stat("Rules Checked", sections.matched.length + sections.none.length, { on: () => openRules("matched") }));
      if (sections.not.length) cards.push(stat("Not Checked", sections.not.length, { on: () => openRules("not") }));
      if (unlinked && unlinkedN) cards.push(stat("Single Signals", unlinkedN, { on: () => openRules("single") }));
    }
    cardsHost.appendChild(el("div", { class: "count-row cor-cards", style: `--n:${cards.length}` }, cards));
  }

  // ---- filters ----
  const keep = (sel) => requestAnimationFrame(() => filtersHost.querySelector(sel)?.focus());
  function renderFilters() {
    clear(filtersHost);
    if (noFindings) return;
    const shown = findings.filter(visible).length;
    const acct = el("button", { type: "button", class: "chip", "aria-haspopup": "menu", "aria-pressed": String(state.acct !== "all"), onClick: (e) => menu(e.currentTarget, [["Any account", () => { state.acct = "all"; refilter(); }, state.acct === "all"], ...accounts.map((a) => [a, () => { state.acct = a; refilter(); }, state.acct === a])]) }, [icon("user"), `Account: ${state.acct === "all" ? "any" : state.acct}`, icon("chevron")]);
    const groups = orderedGroups().filter((g) => findings.some((f) => f.group === g));
    const gchips = groups.map((g) => bindPick(el("button", { type: "button", class: "chip", "data-g": g, "aria-pressed": String(state.groups.has(g)) }, [groupTitle(g), el("span", { class: "n c-3" }, fmt(findings.filter((f) => pass(f, "groups") && f.group === g).length))]), state.groups, g, () => { refilter(); keep(`[data-g="${CSS.escape(g)}"]`); }));
    const dIn = (key, label) => el("input", { type: "date", class: "ev-input", "aria-label": label, title: label, value: state[key], min: allDays[0], max: allDays.at(-1), style: "width:auto;padding:4px 8px", onChange: (e) => { state[key] = e.target.value; refilter(); keep(`[aria-label="${label}"]`); } });
    const range = allDays.length ? el("span", { class: "flex gap2 no-print", style: "align-items:center" }, [dIn("from", "From date"), el("span", { class: "c-3 t-subhead" }, "to"), dIn("to", "To date")]) : null;
    filtersHost.append(el("div", { class: "filters", style: "margin:var(--s5) 0 var(--s3)" }, [accounts.length > 1 ? acct : null, range, filtersActive() ? el("button", { type: "button", class: "btn ghost", onClick: clearFilters }, "Clear Filters") : null, el("span", { style: "flex:1" }), filtersActive() ? el("span", { class: "t-subhead c-3 num", "aria-live": "polite" }, `Showing ${fmt(shown)} of ${fmt(findings.length)}`) : null]),
      el("div", { class: "filters" }, gchips));
  }
  const orderedGroups = () => [...Object.keys(GROUP_TITLE), ...new Set(findings.map((f) => f.group).filter((g) => g && !GROUP_TITLE[g]))];

  // ---- groups and rows ----
  function renderMain() {
    const reopen = openId; openPanel = null; openId = null; clear(mainHost);
    if (noFindings) { mainHost.appendChild(verdictCard()); return; }
    const shown = findings.filter(visible);
    if (!shown.length) { mainHost.appendChild(el("div", { class: "card empty" }, ["No correlated findings match these filters. ", el("button", { class: "link", onClick: clearFilters }, "Clear Filters")])); return; }
    const stack = el("div", { class: "stack gap5" });
    for (const g of orderedGroups()) {
      const list = shown.filter((f) => f.group === g);
      if (!list.length) continue;
      const more = !state.open.has(g) && list.length > SHOW && !filtersActive() && !printing();
      const vis = more ? list.slice(0, SHOW) : list, tc = tierCounts(list);
      stack.appendChild(el("section", { class: "card gcard", "aria-label": groupTitle(g) }, [
        el("div", { class: "ghead" }, [el("h3", { class: "t-title3", style: "margin:0" }, groupTitle(g)), el("span", { class: "c-3 t-subhead num" }, [plural(list.length, "finding"), tc.critical ? ` · ${tc.critical} Critical` : "", tc.high ? ` · ${tc.high} High` : ""].join(""))]),
        el("div", {}, vis.map((f) => el("div", { class: "fitem" }, printing() ? [row(f), panelBody(f, false).node] : [row(f)]))),
        more ? el("div", { style: "padding:4px 12px" }, el("button", { type: "button", class: "btn ghost", onClick: () => { state.open.add(g); renderMain(); } }, [`Show ${list.length - SHOW} More`, ico("chevD", 14)])) : null]));
    }
    mainHost.appendChild(stack);
    const again = reopen && mainHost.querySelector(`[data-fid="${CSS.escape(reopen)}"]`); if (again && !printing()) expand(byId.get(reopen), again);
  }
  function row(f) {
    const [day, ...tm] = f.first ? shortWhen(Date.parse(f.first)).split(" ") : [];
    const chain = f.d.posture ? null : chainParts(f).join(" → ");
    return el("button", { type: "button", class: "frow cor", "data-fid": f.id, "aria-expanded": "false", "aria-label": `${f.d.title}, ${TIER_LABEL[f.tier]}. Show its steps.`, onClick: (e) => toggle(f, e.currentTarget) }, [
      el("span", { class: "ftime" }, f.first ? [tm.at(-1), el("small", {}, `${day} ${tm.slice(0, -1).join(" ")}`)] : el("small", { style: "display:block" }, NO_TIME)),
      el("span", { class: "fsev" }, pill(critKind(f) ? f.fact : f.tier)),
      el("span", { class: "ftxt", style: "min-width:0" }, [el("span", { class: "ftitle" }, f.d.title), f.d.sub ? el("span", { class: "fsub" }, f.d.sub) : null, chain ? el("span", { class: "fchain" }, el("b", {}, chain)) : null]),
      el("span", { class: "fact" }, f.who.join(", ") || "Not recorded"),
      el("span", { class: "chev" }, ico("chev", 14))]);
  }

  // ---- rules panel: Matched, No Match, Not Checked, Single Signals ----
  function openRules(at) {
    const kv = (k, v, onClick, cls = "") => el(onClick ? "button" : "div", { type: onClick ? "button" : null, class: `kv ${cls}`, onClick },[el("span", { class: "k" }, k), v == null ? null : el("span", { class: "v" }, v)]);
    const sec = (key, title, n, rows) => { const h = el("h3", { class: "sheet-h", "data-sec": key }, `${title} (${fmt(n)})`); return rows.length ? [h, el("div", {}, rows)] : null; };
    const jump = (fn) => () => { sheet.close(true); fn(); };
    const single = unlinked ? unlinked.steps.map((s) => kv(s.item && s.item !== "-" ? s.item : s.step, s.step.includes(displayName(s.sub_artifact)) ? s.step : `${s.step} · ${displayName(s.sub_artifact)}`, jump(() => app.openRecord(stepFact(unlinked, s).fact, { title: s.step, siblings: [], onBack: () => openRules("single") })), "col")) : [];
    sheet.open({ title: "Rules Checked", body: !coverage ? el("p", { class: "t-subhead c-2" }, "This report has no Correlation Coverage record.") : [
      sec("matched", "Matched", sections.matched.length, sections.matched.map((r) => kv(r.name, fmt(r.n), r.first ? jump(() => cx.showFinding(r.first.id)) : null))),
      sec("none", "No Match", sections.none.length, sections.none.map((r) => kv(r.name))),
      sec("not", "Not Checked", sections.not.length, sections.not.map((r) => kv(r.name, r.reason))),
      unlinked ? [sec("single", "Single Signals", unlinkedN, single), single.length < unlinkedN ? el("p", { class: "t-footnote c-3" }, `The first ${fmt(single.length)} of ${fmt(unlinkedN)} are listed.`) : null] : null].flat().filter(Boolean) });
    setTimeout(() => landOn(document.querySelector(`.sheet [data-sec="${at}"]`)), 80);
  }

  // ---- empty state: verdict ----
  function verdictCard() {
    const v = buildVerdict(coverage, facts, activityFacts), clean = v.state === "clean", plur = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
    const list = (items) => el("ul", { class: "t-subhead c-2", style: "margin:6px 0 0;padding-left:20px" }, items.map((t) => el("li", {}, t)));
    const reason = (s) => String(s ?? "").replace(/^not evaluable:?\s*/i, "") || "No reason recorded";
    const folds = [[`${v.evaluated.length} checked`, [...v.evaluated.map((r) => `${ruleTitle(r.rule_id, r.name)}: ${r.checked || "found 0"}`), ...(v.sources ? [`Sources: ${v.sources}`] : [])]], [`${v.notEval.length + v.limits.length} not checked`, [...v.notEval.map((r) => `${ruleTitle(r.rule_id, r.name)}: ${reason(r.status)}`), ...v.limits]], [`${v.na.length} not applicable to a phone`, v.na.map((r) => ruleTitle(r.rule_id, r.name))]].filter(([, i]) => i.length);
    const bodies = folds.map(([label, items]) => { const b = el("div", { class: "cor-shut", style: "margin-top:var(--s3)" }, [el("p", { class: "t-subhead w6" }, label), list(items)]); return [label, b]; });
    const toggles = bodies.map(([label, b]) => { const t = el("button", { type: "button", class: "chip", "aria-pressed": "false", onClick: () => { const o = b.classList.toggle("cor-shut") === false; t.setAttribute("aria-pressed", String(o)); } }, label); return t; });
    return el("div", { class: "card cor-verdict", style: "flex-direction:column" }, [
      el("div", { style: "display:flex;gap:var(--s4);align-items:flex-start" }, [el("span", { class: `ic ${clean ? "ok" : "warn"}` }, ico(clean ? "check" : "warn", 20)), el("div", {}, [el("h2", { class: "t-title3", style: "margin:0" }, clean ? "No Correlated Findings" : "Not Assessed"),
        el("p", { class: "t-subhead c-2", style: "margin:6px 0 0" }, clean ? [`${plur(v.evaluated.length, "rule")} checked, none matched`, v.acts != null ? `${fmtN(v.acts)} dated artefacts` : null, v.span].filter(Boolean).join(" · ") : v.hasCoverage ? "No rule could be checked." : "This report has no Correlation Coverage record.")])]),
      toggles.length ? el("div", { class: "filters", style: "margin:var(--s4) 0 0" }, toggles) : null, ...bodies.map(([, b]) => b),
      v.pages.length ? el("div", { class: "filters no-print", style: "margin:var(--s4) 0 0" }, v.pages.map((p) => btn(`${p.label}`, "chev", () => app.go(`#/m/${encodeURIComponent(p.key.split("|")[0])}/${encodeURIComponent(p.label)}`)))) : null,
    ]);
  }

  // print: every finding with its steps inline, then restore the screen layout
  const pb = () => { state.printNow = true; collapse(); renderMain(); }, pa = () => { state.printNow = false; renderMain(); };
  host._offPrint?.(); window.addEventListener("beforeprint", pb); window.addEventListener("afterprint", pa);
  host._offPrint = () => { host._offEsc?.(); window.removeEventListener("beforeprint", pb); window.removeEventListener("afterprint", pa); };
  renderCards(); renderFilters(); renderMain();
  // a finding asked for as #/correlation/<id> (router args) or the older ?finding= form
  const want = routeId || new URLSearchParams(location.hash.split("?")[1] ?? "").get("finding");
  const w = want && byId.get(want);
  if (w) requestAnimationFrame(() => cx.showFinding(w.id));
}
