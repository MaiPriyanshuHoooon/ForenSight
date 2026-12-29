// Correlated Findings: stat cards, findings grouped by what the person was doing, a row opens its steps in place.
import { loading } from "../shell/motion.js";
import { moduleLabel, displayName } from "../shell/names.js";
import { ct, btn, el, clear, sevPill as pill, ico, emptyState, fmt, plural, TIER_RANK, TIER_LABEL, tipHide, tipBind } from "./evkit.js";
import { parseFinding, CORRELATION_MODULE } from "../../modules/correlation.js";
import { buildChain, verbOf, stepRows, NO_TIME, kindOf, timeOrder } from "../../modules/correlation-flow.js";
import { buildActivity } from "../../modules/correlation-activity.js";
import { parseRules } from "../../modules/correlation-summary.js";
import { buildVerdict } from "../../modules/correlation-verdict.js";
import { toLocal, hourOf, shortWhen, leaf, onAccount } from "../../modules/correlation-ui.js";
import { GROUP_TITLE, groupTitle, describe, accountsOf, objectKey, sortMerge, tierCounts, matchStepTitle, mergedTitle, readable, stepName } from "../../modules/correlation-display.js";
import { fmtInstant, displayParts, fmtN } from "../../modules/dom.js";
import { sheet, menu, landOn } from "../shell/kit.js";
import { bindPick } from "../shell/pick.js";
import { icon } from "../shell/icons.js";
import { buildCards } from "./correlation-cards.js";
import { flowCard } from "./correlation-flow-view.js";
import { groupActs, mechanism, listMechs, rangeText, canonAccount, actSentence, gapText } from "../../modules/correlation-acts.js";

const POSTURE_RULE = "COR-POSTURE-01";
const SHOW = 3, PATH_RE = /[\\/]/, MATCH_SUB = /keyword|hash|yara|regex|pattern|c2 endpoint/i;

export function mount(host, app, opts = {}) {
  let alive = true;
  clear(host);
  host.appendChild(loading("Loading correlated findings…"));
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
  const { findings, byId, cited, citedOf, realFact, mechFields, rules } = buildCards(facts);
  const activityFacts = mine.filter((f) => f.SubArtifact === "Activity Day");
  const coverage = mine.find((f) => f.SubArtifact === "Correlation Coverage") ?? null;
  const moduleName = moduleLabel;
  const model = buildActivity(activityFacts);
  for (const f of findings) f.steps.forEach((s) => { s.lt = s.ms == null ? null : toLocal(s.ms); });
  const isQuiet = (s) => !!(model.quiet && s.lt != null && model.quiet[hourOf(s.lt)]);
  const accounts = [...new Set(findings.flatMap((f) => [...f.accounts, ...f.steps.map((s) => s.account).filter(Boolean)]))].sort();
  const noFindings = findings.length === 0;

  // ---- records ----
  // the graph: the item in the centre, and the real things that point to it, read from the cited artifacts
  const cap = (t) => t.replace(/^./, (c) => c.toUpperCase());
  const dirOf = (p) => String(p).replace(/[\\/][^\\/]*$/, "");
  const LINK_VERB = { name: "same name", hash: "same hash", folder: "same folder", source: "same download source", session: "same session" };
  const relations = (f) => {
    const cards = f.topic?.cards ?? [f], nodes = new Map(), links = [], centers = [];
    let ci0 = 0;
    const add = (cid, id, label, kind, verb, out, step) => {
      if (!nodes.has(id)) nodes.set(id, { id, label, kind, step, note: verb, members: [] });
      if (!nodes.get(id).members.includes(ci0)) nodes.get(id).members.push(ci0);
      const l = out ? { source: cid, target: id, verb } : { source: id, target: cid, verb };
      if (!links.some((x) => x.source === l.source && x.target === l.target && x.verb === l.verb)) links.push(l);
    };
    cards.forEach((c, ci) => {
      const key = objectKey(c.members?.[0] ?? c), name = key?.name ?? f.who[0] ?? "Item", sub = c.steps.find((s) => leaf(s.item ?? "").toLowerCase() === name.toLowerCase());
      ci0 = ci; const id = ci ? `@item:${ci}` : "@item", center = { id, label: name, kind: sub ? kindOf(sub) : "program" };
      centers.push(center);
      for (const s of timeOrder(c.steps)) {
        const F = mechFields(c, s) ?? {}, a = stepName(s), m = mechanism(s, F);
        if (/set to start|service installed|task points/i.test(a)) {
          const nm = F.name ?? F.data_ServiceName ?? F.task_name ?? (s.item && !PATH_RE.test(s.item) && s.item.toLowerCase() !== name.toLowerCase() ? s.item : null);
          if (nm) add(id, `start:${m}:${nm}`, `${cap(m)} '${String(nm).replace(/^\\/, "")}'`, m === "Run key" ? "registry" : m === "scheduled task" ? "log" : "program", "starts", false, s);
        } else if (/remote session/i.test(a)) {
          const who = F.user_account ?? s.account, at = F.data_Address;
          add(id, `rdp:${who}:${at}`, `Remote session${who ? ` by ${String(who).replace(/^.*\\/, "")}` : ""}${at ? ` from ${at}` : ""}`, "endpoint", "ran during", true, s);
        } else if (/^ran\b|program ran/i.test(a) && s.account && s.account !== "-") add(id, `@${String(s.account).toLowerCase()}`, s.account, "account", "ran as", true, s);
        else if (MATCH_SUB.test(s.sub_artifact ?? "")) add(id, `match:${m}:${F.listName ?? F.listOrSet ?? F.matchedValue ?? ""}`, `${cap(m)}${F.listName ?? F.listOrSet ? ` '${F.listName ?? F.listOrSet}'` : ""}`, "file", "matched", true, s);
        else if (/^downloads?$/i.test(s.sub_artifact ?? "") && s.item) add(id, `dl:${dirOf(s.item)}`, `${leaf(dirOf(s.item)) || "Downloads"} folder`, "file", "downloaded to", true, s);
        else if (/cloud-sync folder/i.test(a) && s.item) add(id, `cloud:${s.item}`, `${leaf(s.item) || "Cloud-sync"} folder`, "container", "copied to", true, s);
      }
    });
    // a topic's other members sit beside the lead, joined by an edge naming the link
    centers.slice(1).forEach((c, i) => nodes.set(c.id, { ...c, note: "Linked item", mc: i + 1, members: [i + 1] }));
    for (const l of f.topic?.links ?? []) { const x = { source: centers[l.a].id, target: centers[l.b].id, verb: LINK_VERB[l.kind] }; if (!links.some((y) => y.source === x.source && y.target === x.target && y.verb === x.verb)) links.push(x); }
    return { center: { ...centers[0], mc: 0, members: [0] }, centers, nodes: [...nodes.values()], links };
  };
  const stepTitle = (f, s) => {
    const m = f.d.match;
    if (m && m.step === s) { const F = realFact(f, s)?.fact.Fields; return F ? matchStepTitle(m.kind, F) : `${m.kind} Match`; }
    return mergedTitle(s) ?? stepName(s);
  };
  const stepFact = (f, s) => {
    const real = realFact(f, s);
    if (real) return real;
    const link = s.link_type ? verbOf(s, f.steps[f.steps.indexOf(s) - 1]) : null;
    const F = { "What happened": stepName(s), When: s.act_utc ? s.act_utc : NO_TIME, Item: s.item, Process: s.process, "Launched by": s.parent, Account: s.account, "Artifacts merged into this step": s.record_count > 1 ? s.record_count : null, Signal: s.signal, "Linked by": link, "Time Basis": s.time_kind, Source: `${moduleName(s.module)} › ${s.sub_artifact}`, Note: "The artifact for this step is not stored in this report. The fields shown are copied from the correlation output." };
    return { fact: { ModuleId: s.module, SubArtifact: s.sub_artifact, Severity: f.fact.Severity, Fields: Object.fromEntries(Object.entries(F).filter(([, v]) => v != null && v !== "" && v !== "-")) }, siblings: [] };
  };
  // an artifact opened from a step: Back returns to the finding, highlighted
  const backToFinding = (f) => () => cx.showFinding(f.id);
  const openStep = (f, s) => { const { fact, siblings } = stepFact(f, s); app.openRecord(fact, { title: stepTitle(f, s), siblings, onBack: backToFinding(f) }); };
  // a merged step opens every artifact it stands for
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
  // Evidence: one row per act naming where it was recorded; a row opens a table of every occurrence (When | Event | Recorded In)
  function stepsList(f) {
    const posture = f.rule === POSTURE_RULE;
    const rowsFor = (acts) => acts.map((a) => {
      const one = (o) => (a.match ? stepTitle(f, o) : actSentence({ name: stepName(o), n: Math.max(1, o.record_count || 1), match: false }));
      const table = el("div", { class: "cev-wrap", hidden: "" }, el("table", { class: "cev-tbl" }, [
        el("thead", {}, el("tr", {}, ["When", "Event", "Recorded In"].map((h) => el("th", { scope: "col" }, h)))),
        el("tbody", {}, a.steps.map((o) => el("tr", {}, [
          el("td", { class: "num" }, when0(o)),
          el("td", {}, [one(o), o.account && o.account !== "-" ? el("span", { class: "c-3" }, ` · ${o.account}`) : null, o.item && o.item !== "-" ? el("div", { class: "c-3 t-footnote" }, posture ? readable(o.item) : o.item) : null]),
          el("td", {}, el("button", { type: "button", class: "link", onClick: () => openStep(f, o), "aria-label": `Open artifact: ${one(o)}` }, cap(mechanism(o, mechFields(f, o)))))])))]));
      const act = actSentence({ ...a, n: 1 }), srcs = `${cap(listMechs(a.mechs))}${a.n > 1 ? ` (${a.n})` : ""}`;
      const btn = el("button", { type: "button", class: "cev-row", "aria-expanded": "false", onClick: (e) => { const on = table.hidden; table.hidden = !on; e.currentTarget.setAttribute("aria-expanded", String(on)); } }, [
        el("span", { class: "t-body" }, [act, posture ? null : el("span", { class: "c-3" }, ` · ${srcs}`)]), el("span", { class: "t-subhead c-3 num" }, a.first == null ? NO_TIME : rangeText(a.first, a.last)), el("span", { class: "chev" }, ico("chev", 14))]);
      const li = el("li", { "data-act": a.key }, [btn, table]);
      li.showAll = () => { if (table.hidden) btn.click(); };
      return li;
    });
    // a topic lists the evidence under a small header per member
    const parts = f.topic ? f.topic.cards.flatMap((c, i) => [el("li", { class: "cev-head" }, f.d.members[i]?.name ?? ""), ...rowsFor(groupActs(c.steps, stepName, (s) => mechFields(c, s)))]) : rowsFor(actsOf(f));
    return el("ol", { class: "cev" }, parts);
  }
  // a strip box with several occurrences: its row opens in the list below
  const focusAct = (f, a) => { const li = mainHost.querySelector(`[data-fid="${CSS.escape(f.id)}"]`)?.closest(".fitem")?.querySelector(`.cev [data-act="${CSS.escape(a.key)}"]`); if (li) { li.showAll(); landOn(li); } };
  const othersCard = (f) => (f.others.length ? el("div", { class: "card flat cor-others-card" }, [el("h4", { class: "sheet-h" }, "Other Explanations"), el("ul", { class: "cor-others t-subhead c-2" }, f.others.map((t) => el("li", {}, t.replace(/\bflagged\b/gi, "matched"))))]) : null);
  // print: the story as a numbered list (the strip and graph are screen-only)
  const storyList = (f) => { const acts = actsOf(f); return el("ol", { class: "print-only cor-story" }, acts.map((a, i) => el("li", {}, `${a.first == null ? NO_TIME : rangeText(a.first, a.last)}: ${actSentence(a)}${i < acts.length - 1 && gapText(a.last ?? a.first, acts[i + 1].first) ? ` (${gapText(a.last ?? a.first, acts[i + 1].first)})` : ""}`))); };
  function panelBody(f, withStrip) {
    const strip = withStrip && f.rule !== POSTURE_RULE ? flowCard(f, { findings, moduleName, stepOn: (s) => (!state.from && !state.to) || dayOk(s), isQuiet, stepTitle, openStep, title: f.d.title, focusAct, factOf: mechFields, relations }) : null;
    const meta = el("div", { class: "cor-meta" }, [el("span", { class: "t-footnote c-3" }, stepsFound(f)), f.first ? fieldOf("First Activity", rangeText(Date.parse(f.first))) : null, f.d.path && !f.topic ? fieldOf("Path", f.d.path) : null, f.who.length ? fieldOf("Accounts", f.who.join(", ")) : null].filter(Boolean));
    const members = f.d.members ? el("ul", { class: "cor-members t-subhead c-2" }, f.d.members.map((m) => el("li", {}, m.line))) : null;
    const node = el("div", { class: "fpanel-body" }, [members, meta, othersCard(f), strip?.node, ...(strip ? [] : [storyList(f)]), el("h4", { class: "sheet-h" }, "Evidence"), stepsList(f)]);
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
    return el("button", { type: "button", class: "frow cor", "data-fid": f.id, "aria-expanded": "false", "aria-label": `${f.d.summary} ${TIER_LABEL[f.tier]}. Show the evidence.`, onClick: (e) => toggle(f, e.currentTarget) }, [
      el("span", { class: "ftime" }, f.first ? [tm.at(-1), el("small", {}, `${day} ${tm.slice(0, -1).join(" ")}`)] : el("small", { style: "display:block" }, NO_TIME)),
      el("span", { class: "fsev" }, pill(critKind(f) ? f.fact : f.tier)),
      el("span", { class: "ftxt", style: "min-width:0" }, [el("span", { class: "ftitle" }, f.d.summary)]),
      el("span", { class: "chev" }, ico("chev", 14))]);
  }

  // ---- empty state: verdict ----
  function verdictCard() {
    const v = buildVerdict(coverage, facts, activityFacts), clean = v.state === "clean";
    return el("div", { class: "card cor-verdict", style: "flex-direction:column" }, [
      el("div", { style: "display:flex;gap:var(--s4);align-items:flex-start" }, [el("span", { class: `ic ${clean ? "ok" : "warn"}` }, ico(clean ? "check" : "warn", 20)), el("div", {}, [el("h2", { class: "t-title3", style: "margin:0" }, clean ? "No Correlated Findings" : "Not Assessed"),
        el("p", { class: "t-subhead c-2", style: "margin:6px 0 0" }, clean ? [v.acts != null ? `${fmtN(v.acts)} dated artifacts` : null, v.span].filter(Boolean).join(" · ") : "Correlated findings could not be assessed for this report.")])]),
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
