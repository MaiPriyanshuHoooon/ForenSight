// Correlated Findings: stat cards, findings grouped by what the person was doing, a row opens its steps in place.
import { moduleLabel } from "../shell/names.js";
import { ct, btn, el, clear, sevPill as pill, ico, emptyState, fmt, plural, TIER_RANK, TIER_LABEL, tipHide, tipBind } from "./evkit.js";
import { parseFinding, CORRELATION_MODULE } from "../../modules/correlation.js";
import { buildChain, verbOf, stepRows, NO_TIME } from "../../modules/correlation-flow.js";
import { buildActivity } from "../../modules/correlation-activity.js";
import { parseRules } from "../../modules/correlation-summary.js";
import { buildVerdict } from "../../modules/correlation-verdict.js";
import { toLocal, hourOf, shortWhen, leaf, onAccount } from "../../modules/correlation-ui.js";
import { GROUP_TITLE, groupTitle, describe, accountsOf, sortMerge, tierCounts, matchStepTitle, mergedTitle, readable, stepName } from "../../modules/correlation-display.js";
import { fmtInstant, displayParts, fmtN } from "../../modules/dom.js";
import { sheet, menu, landOn } from "../shell/kit.js";
import { bindPick } from "../shell/pick.js";
import { icon } from "../shell/icons.js";
import { flowCard } from "./correlation-flow-view.js";
import { groupActs, mechanism, listMechs, rangeText, canonAccount } from "../../modules/correlation-acts.js";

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
  all.forEach((f) => { f.accounts = f.accounts.map(canonAccount); f.title = ct(f.title); f.shortName = ct(f.shortName); f.evidence = f.evidence.map(ct); f.others = f.others.map(ct); f.steps.forEach((s) => { for (const k of ["step", "item", "process", "parent", "account", "join_value", "signal"]) if (s[k] != null) s[k] = ct(s[k]); s.account = canonAccount(s.account); }); });
  const merged = sortMerge(all), findings = merged.list;
  findings.forEach((f, i) => { f.index = i; buildChain(f); });
  // an id the engine reported twice still resolves, to the one row kept
  const byId = new Map(findings.map((f) => [f.id, f]));
  merged.alias.forEach((to, from) => byId.set(from, byId.get(to)));
  const activityFacts = mine.filter((f) => f.SubArtifact === "Activity Day");
  const coverage = mine.find((f) => f.SubArtifact === "Correlation Coverage") ?? null;
  const moduleName = moduleLabel;
  const cited = new Map();
  for (const f of facts) { const refs = f.Fields?.finding_refs; if (!refs) continue; for (const r of String(refs).split(",")) { if (!cited.has(r)) cited.set(r, []); cited.get(r).push(f); } }
  const model = buildActivity(activityFacts);
  for (const f of findings) f.steps.forEach((s) => { s.lt = s.ms == null ? null : toLocal(s.ms); });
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
  // the cited artefact's fields for one step, matched by position among the finding's steps from the same source (null when the counts differ)
  const mechFields = (f, s) => {
    const rows = citedOf(f).filter((c) => c.ModuleId === s.module && c.SubArtifact === s.sub_artifact), same = f.steps.filter((x) => x.module === s.module && x.sub_artifact === s.sub_artifact);
    return rows.length && rows.length === same.length ? rows[same.indexOf(s)]?.Fields ?? null : null;
  };
  const ruleName = (id) => rules.find((r) => r.rule_id === id)?.name;
  findings.forEach((f) => { f.d = describe(f, ruleName, (g, s) => realFact(g, s)?.fact ?? null, mechFields); f.who = accountsOf(f); });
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
    return { fact: { ModuleId: s.module, SubArtifact: s.sub_artifact, Severity: f.fact.Severity, Fields: Object.fromEntries(Object.entries(F).filter(([, v]) => v != null && v !== "" && v !== "-")) }, siblings: [] };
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
  // the engine's "N of M steps" when it reports one; otherwise the distinct steps and the records behind them
  const stepsFound = (f) => {
    const m = /^(\d+) of (\d+) steps/.exec(f.completeness); if (m) return `${m[1]} of ${m[2]} steps found`;
    if (f.rule === POSTURE_RULE) return plural(f.steps.length, "signal");
    const acts = actsOf(f), n = acts.reduce((t, x) => t + x.n, 0);
    return n > acts.length ? `${plural(acts.length, "step")}, ${plural(n, "record")}` : plural(acts.length, "step");
  };
  const actsOf = (f) => (f.acts ??= groupActs(f.steps, stepName, (s) => mechFields(f, s)));
  const detailOf = (f, s, posture) => {
    const item = posture ? readable(s.item) : s.item && s.item !== "-" ? s.item : null;
    const showAcct = s.account && s.account !== "-" && (f.who.length !== 1 || s.account.toLowerCase() !== f.who[0].toLowerCase());
    return [item, ...[showAcct ? `Account: ${s.account}` : null, isQuiet(s) ? "Outside usual active hours" : null].filter(Boolean).map((t, k) => el("span", { class: "c-3" }, `${item || k ? "  · " : ""}${t}`))];
  };
  // one row per distinct act; a repeated act expands to every occurrence, each with its own time and source
  function stepsList(f) {
    const posture = f.rule === POSTURE_RULE;
    return el("ol", { class: "csteps" }, actsOf(f).map((a, i) => {
      const one = a.steps.length === 1, s = a.steps[0], title = one ? stepTitle(f, s) : `${a.name}${a.n > 1 ? ` ×${a.n}` : ""}`;
      const merged = one && !posture && mergedTitle(s) != null;
      const subs = one ? null : el("ol", { class: "csub", hidden: "" }, a.steps.map((o) => el("li", {}, [
        el("span", { class: "t-subhead c-3 num cs-time" }, when0(o)),
        el("span", { class: "t-subhead c-2 cs-item" }, [f.d.match && a.match ? stepTitle(f, o) : mechanism(o, mechFields(f, o)), ...(o.item && o.item !== "-" && !a.match ? [el("span", { class: "c-3" }, `  · ${o.item}`)] : [])]),
        el("button", { type: "button", class: "link t-footnote cs-src", onClick: () => openStep(f, o), "aria-label": `Open artefact for ${title}` }, `${moduleName(o.module)} › ${o.sub_artifact}`)])));
      const toggle = one ? null : el("button", { type: "button", class: "link t-footnote cs-src", "aria-expanded": "false", onClick: (e) => { const on = subs.hidden; subs.hidden = !on; e.currentTarget.setAttribute("aria-expanded", String(on)); e.currentTarget.textContent = on ? "Hide Occurrences" : `Show ${a.steps.length} Occurrences`; } }, `Show ${a.steps.length} Occurrences`);
      const li = el("li", { "data-act": a.key }, [
        el("span", { class: "cs-n num" }, String(i + 1)),
        merged ? el("button", { type: "button", class: "link t-body w6 cs-name", onClick: () => openMerged(f, s) }, title) : el("b", { class: "t-body w6 cs-name" }, title),
        el("span", { class: "t-subhead c-2 cs-item" }, one ? detailOf(f, s, posture) : listMechs(a.mechs)),
        one ? el("button", { type: "button", class: "link t-footnote cs-src", onClick: () => openStep(f, s), "aria-label": `Open artefact for ${title}` }, `${moduleName(s.module)} › ${s.sub_artifact}`) : toggle,
        el("span", { class: "t-subhead c-3 num cs-time" }, one ? when0(s) : a.first == null ? NO_TIME : rangeText(a.first, a.last)), subs]);
      // the link value, account and source sit in the hover, not on the row
      if (one) tipBind(li, () => (document.querySelector(".ev-tip")?.classList.add("wide"), [`${i + 1}. ${title}`, stepRows(f, s, isQuiet(s), moduleName)]));
      li.showAll = () => { if (subs?.hidden) toggle.click(); };
      return li;
    }));
  }
  // a strip box with several occurrences: its row opens in the list below
  const focusAct = (f, a) => { const li = mainHost.querySelector(`[data-fid="${CSS.escape(f.id)}"]`)?.closest(".fitem")?.querySelector(`.csteps [data-act="${CSS.escape(a.key)}"]`); if (li) { li.showAll(); landOn(li); } };
  const othersCard = (f) => (f.others.length ? el("div", { class: "card flat cor-others-card" }, [el("h4", { class: "sheet-h" }, "Other Explanations"), el("ul", { class: "cor-others t-subhead c-2" }, f.others.map((t) => el("li", {}, t.replace(/\bflagged\b/gi, "matched"))))]) : null);
  function panelBody(f, withStrip) {
    const strip = withStrip && f.rule !== POSTURE_RULE ? flowCard(f, { findings, moduleName, stepOn: (s) => (!state.from && !state.to) || dayOk(s), isQuiet, stepTitle, openStep, title: f.d.title, focusAct, factOf: mechFields }) : null;
    const meta = el("div", { class: "cor-meta" }, [el("span", { class: "t-footnote c-3" }, stepsFound(f)), f.first ? fieldOf("First Activity", fmtInstant(f.first)) : null].filter(Boolean));
    const node = el("div", { class: "fpanel-body" }, [meta, othersCard(f), strip?.node, el("h4", { class: "sheet-h" }, "Steps"), stepsList(f)]);
    return { node, strip };
  }

  // ---- layout ----
  const cardsHost = el("div", {}), filtersHost = el("div", {}), mainHost = el("div", {});
  host.append(head(), cardsHost, filtersHost, mainHost);
  const cx = { showFinding: (id) => { const f = byId.get(id); if (!f) return; let r = mainHost.querySelector(`[data-fid="${CSS.escape(f.id)}"]`); if (!r) { if (!visible(f)) clearFilters(); state.open.add(f.group); renderMain(); r = mainHost.querySelector(`[data-fid="${CSS.escape(f.id)}"]`); } if (r) { if (openId !== f.id) expand(f, r); landOn(r.closest(".fitem")); } } };
  // one finding open at a time, in place under its row
  let openId = null, openPanel = null;
  function collapse() { if (!openPanel) return; tipHide(); openPanel.strip?.stop(); openPanel.node.remove(); openPanel.row?.setAttribute("aria-expanded", "false"); openPanel = null; openId = null; }
  function expand(f, rowEl) {
    collapse(); openId = f.id; state.sel = f.id;
    const body = panelBody(f, true), node = el("div", { class: "fpanel" }, body.node);
    rowEl.closest(".fitem").appendChild(node); rowEl.setAttribute("aria-expanded", "true");
    openPanel = { node, row: rowEl, strip: body.strip }; requestAnimationFrame(() => body.strip?.draw());
  }
  const toggle = (f, rowEl) => (openId === f.id ? collapse() : expand(f, rowEl));
  document.addEventListener("keydown", escClose); host._offEsc = () => document.removeEventListener("keydown", escClose);
  function escClose(e) { if (e.key === "Escape" && openPanel && !e.defaultPrevented && !document.querySelector(".vw-sheet, .sheet")) { const r = openPanel.row; collapse(); r?.focus(); } }
  function refilter() { if (openId && !visible(byId.get(openId))) collapse(); renderCards(); renderFilters(); renderMain(); }

  // ---- stat cards: counts that filter ----
  function renderCards() {
    clear(cardsHost);
    const tc = tierCounts(findings), cards = [];
    const stat = (label, value, o = {}) => el("button", { type: "button", class: "card stat count-card cor-stat", "aria-pressed": o.pressed == null ? null : String(o.pressed), onClick: o.on }, [el("div", { class: "v" }, fmtN(value)), el("div", { class: "l" }, [o.dot ? el("i", { class: `sevdot ${o.dot}`, "aria-hidden": "true" }) : null, label])]);
    if (!noFindings) cards.push(stat("Correlated Findings", findings.length, { on: clearFilters }));
    for (const t of ["critical", "high", "medium", "low"]) if (tc[t]) cards.push(stat(TIER_LABEL[t], tc[t], { dot: t, pressed: state.sev === t, on: () => { state.sev = state.sev === t ? "all" : t; refilter(); } }));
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
    const reopen = openId; openPanel?.strip?.stop(); openPanel = null; openId = null; clear(mainHost);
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
    const quiet = [f.d.path, f.who.length ? `Accounts: ${f.who.join(", ")}` : null].filter(Boolean).join("  ·  ");
    return el("button", { type: "button", class: "frow cor", "data-fid": f.id, "aria-expanded": "false", "aria-label": `${f.d.title}, ${TIER_LABEL[f.tier]}. Show its steps.`, onClick: (e) => toggle(f, e.currentTarget) }, [
      el("span", { class: "ftime" }, f.first ? [tm.at(-1), el("small", {}, `${day} ${tm.slice(0, -1).join(" ")}`)] : el("small", { style: "display:block" }, NO_TIME)),
      el("span", { class: "fsev" }, pill(critKind(f) ? f.fact : f.tier)),
      el("span", { class: "ftxt", style: "min-width:0" }, [el("span", { class: "ftitle" }, f.d.title), el("span", { class: "fsub" }, f.d.summary), quiet ? el("span", { class: "fchain" }, quiet) : null]),
      el("span", { class: "chev" }, ico("chev", 14))]);
  }

  // ---- empty state: verdict ----
  function verdictCard() {
    const v = buildVerdict(coverage, facts, activityFacts), clean = v.state === "clean";
    return el("div", { class: "card cor-verdict", style: "flex-direction:column" }, [
      el("div", { style: "display:flex;gap:var(--s4);align-items:flex-start" }, [el("span", { class: `ic ${clean ? "ok" : "warn"}` }, ico(clean ? "check" : "warn", 20)), el("div", {}, [el("h2", { class: "t-title3", style: "margin:0" }, clean ? "No Correlated Findings" : "Not Assessed"),
        el("p", { class: "t-subhead c-2", style: "margin:6px 0 0" }, clean ? [v.acts != null ? `${fmtN(v.acts)} dated artefacts` : null, v.span].filter(Boolean).join(" · ") : "Correlated findings could not be assessed for this report.")])]),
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
