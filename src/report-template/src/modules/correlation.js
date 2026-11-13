import { reportModuleOf } from "./data.js";
import { el, clear, onDisplayTimezoneChange, isZoneTimeDisplay, displayZoneName, fmtInstant, fmtN } from "./dom.js";
import { severityBadge, severityTier } from "./theme.js";
import { onViewLifecycle } from "./view-lifecycle.js";
import { timezoneToggle } from "./facts-table.js";
import { openDrawer, closeDrawer, expandInDialog, closeExpanded, takePendingFinding, section, filterButton as sharedFilterButton, recordText, setFindingNavigator } from "./correlation-drawer.js";
import { add, hover, showTip, hideTip, SEV_VAR, TIER_RANK, DAY, toLocal, dayIndex, hourOf, dayLabel, dayLabelY, dayAtX, reducedMotion, cardHead, shortWhen, leaf, clip, openOverlay, closeOverlay, expandButton, zoomable, minOf, maxOf, onAccount } from "./correlation-ui.js";
import { buildActivity, renderActivity, activityBins } from "./correlation-activity.js";
import { buildChain, renderFlow, flowSize, stepRows } from "./correlation-flow.js";
import { buildVerdict, renderVerdict } from "./correlation-verdict.js";
import { mountPhoneCorrelation } from "./phone-correlation.js";
import { isPhone } from "./correlation-verdict.js";
import { renderCoverage, renderUnlinked, NOT_EVALUABLE, parseRules } from "./correlation-summary.js";
import { FONT_STACK } from "./font.js";

// The Correlation page (gateway correlation-engine.md §4 P4, ported from demo v3): findings list, Flow and Graph tabs,
// storyline, activity calendar and heatmap, Programs, Endpoints and Coverage — one page-wide date and account filter.

export const CORRELATION_MODULE = "analyzers.correlation";
const UNLINKED_RULE = "COR-UNLINKED-01";
export const GROUP_NAME = { Matches: "Scanner matches", Hiding: "Hiding", Accounts: "Accounts", Internet: "Internet", Crypto: "Crypto", Removable: "Removable media", Execution: "Programs run", Unlinked: "Unlinked" };
const splitLines = (v) => (v ? String(v).split("\n").filter(Boolean) : []);

/** "Checks: 19 rules · 7 found · 10 no match · 2 not evaluable · 200 unlinked signals", from the Coverage fact. */
export function checksLine(coverage) {
  if (!coverage) return "Checks: no Correlation Coverage record in this report";
  const rules = parseRules(coverage);
  // each rule lands in exactly one bucket, so the three add up to the rule count
  const found = rules.filter((r) => r.found > 0).length;
  const notEval = rules.filter((r) => !(r.found > 0) && NOT_EVALUABLE.test(r.status)).length;
  const noMatch = rules.length - found - notEval;
  const n = Number(coverage.Fields?.unlinked_signals) || 0;
  return `Checks: ${rules.length} rules · ${found} found · ${noMatch} no match · ${notEval} not evaluable · ${fmtN(n)} unlinked signal${n === 1 ? "" : "s"}`;
}

export function parseFinding(fact) {
  const F = fact.Fields ?? {};
  let steps = [];
  try { steps = JSON.parse(F.steps ?? "[]"); } catch { steps = []; }
  steps.forEach((s) => { s.module = reportModuleOf(s.module, s.sub_artifact) ?? s.module; s.ms = s.act_utc ? Date.parse(s.act_utc) : null; if (Number.isNaN(s.ms)) s.ms = null; });
  const title = F.title ?? "Untitled finding";
  return {
    fact, id: F.finding_id ?? "", rule: F.rule_id ?? "", title, shortName: title.split(":")[0], group: F.triage_group ?? "",
    tier: severityTier(fact), first: F.first_act_utc, last: F.last_act_utc, accounts: (F.accounts ?? "").split(/;\s*/).filter(Boolean),
    completeness: F.completeness ?? "", evidence: splitLines(F.evidence), others: splitLines(F.other_explanations), label: F.label ?? "", ruleSource: F.rule_source ?? "", steps,
  };
}

/** Widens the page filter back to every date and account. */
export function clearFilter(state) { state.r0 = state.minDay; state.r1 = state.maxDay; state.acct = "all"; }

export function renderCorrelation(container, { facts, modules, truncations, scanMetadata }) {
  const mine = facts.filter((f) => f.ModuleId === CORRELATION_MODULE);
  const all = mine.filter((f) => f.SubArtifact === "Correlated Finding").map(parseFinding);
  const unlinked = all.find((f) => f.rule === UNLINKED_RULE) ?? null;
  const findings = all.filter((f) => f !== unlinked).sort((a, b) => TIER_RANK[b.tier] - TIER_RANK[a.tier] || String(a.first ?? "~").localeCompare(String(b.first ?? "~")) || a.id.localeCompare(b.id));
  findings.forEach((f, i) => { f.index = i; buildChain(f); });
  if (unlinked) buildChain(unlinked);
  const findingById = new Map(findings.map((f) => [f.id, f]));
  const activityFacts = mine.filter((f) => f.SubArtifact === "Activity Day");
  const coverage = mine.find((f) => f.SubArtifact === "Correlation Coverage") ?? null;
  const moduleNames = new Map(modules.map((m) => [m.Id, m.DisplayName ?? m.Id]));
  const moduleName = (id) => moduleNames.get(id) ?? id;
  const acq = Date.parse(scanMetadata?.ScanStartUtc ?? "");

  // cited records per finding id, so the drawer can show the real rows a step stands for
  const cited = new Map();
  for (const f of facts) {
    const refs = f.Fields?.finding_refs;
    if (!refs) continue;
    for (const r of String(refs).split(",")) { if (!cited.has(r)) cited.set(r, []); cited.get(r).push(f); }
  }

  const state = { sel: 0, r0: 0, r1: 0, acct: "all", anchor: null, calEnd: null, minDay: 0, maxDay: 0, graph: false };
  let model;
  function localize() {
    // a zone switch keeps a narrowed range (day numbers are the ISO dates), clamped to the new span; a full range stays full
    const full = model == null || (state.r0 <= state.minDay && state.r1 >= state.maxDay), was = [state.r0, state.r1];
    state.anchor = state.calEnd = null;
    model = buildActivity(activityFacts);
    for (const f of [...findings, ...(unlinked ? [unlinked] : [])]) f.steps.forEach((s) => { s.lt = s.ms == null ? null : toLocal(s.ms); });
    const acqDay = Number.isNaN(acq) ? null : dayIndex(toLocal(acq));
    const days = findings.flatMap((f) => f.steps.filter((s) => s.lt != null).map((s) => dayIndex(s.lt)));
    if (model.minDay != null) days.push(model.minDay, model.maxDay);
    if (acqDay != null) days.push(acqDay);
    state.minDay = days.length ? minOf(days) : 0;
    state.maxDay = days.length ? maxOf(days) : 0;
    state.acqDay = acqDay;
    const clamp = (d) => Math.max(state.minDay, Math.min(state.maxDay, d));
    [state.r0, state.r1] = full ? [state.minDay, state.maxDay] : was.map(clamp);
    model.minDay = state.minDay; // the calendar and date inputs span the activity, every dated step and acquisition
    model.maxDay = state.maxDay;
  }
  localize();

  // undated (live) steps sit at acquisition, so they are in range when acquisition is
  const stepOn = (s) => onAccount(s.account, state.acct) && (s.lt == null ? state.acqDay == null || (state.acqDay >= state.r0 && state.acqDay <= state.r1) : dayIndex(s.lt) >= state.r0 && dayIndex(s.lt) <= state.r1);
  const findingOn = (f) => f.steps.some(stepOn);
  const isQuiet = (s) => !!(model.quiet && s.lt != null && model.quiet[hourOf(s.lt)]);

  // ---- skeleton -------------------------------------------------------------------------------
  clear(container);
  const subline = el("p", { class: "text-[14px] text-text-secondary mt-1" });
  container.appendChild(el("div", { class: "flex flex-wrap items-end justify-between gap-3 mb-4" }, [
    el("div", {}, [el("h1", { class: "text-[30px] font-semibold text-text-primary" }, "Correlation"), subline]),
    el("div", { class: "flex flex-wrap items-center gap-3" }, [timezoneToggle()]),
  ]));
  if (mine.length === 0) {
    container.appendChild(el("div", { class: "glass-card p-6 text-[13px] text-text-secondary" },
      "No correlation output is in this report. The engine writes a Correlation Coverage record on every scan that collected anything, so its absence means this report predates the engine, or nothing was collected."));
    return;
  }
  container.appendChild(el("p", { class: "text-[12px] text-text-muted mb-3" }, `Each finding is an investigative lead built from records that name the same file, program, account or address — not an evaluative opinion. ${findings.length} linked finding${findings.length === 1 ? "" : "s"}${unlinked ? ", plus unlinked signals listed below" : ""}.`));

  const list = el("div", { class: "cor-list", role: "list", "aria-label": "Findings" });
  const stage = el("div", { class: "glass-card cor-stage" });
  const tFlow = el("button", { type: "button", "aria-pressed": "true", onClick: () => tab(false) }, "Flow");
  const tGraph = el("button", { type: "button", "aria-pressed": "false", onClick: () => tab(true) }, "Graph");
  const zoomIn = () => (state.graph ? graph?.zoom(1.25) : zoomFlow(1.25));
  const zoomOut = () => (state.graph ? graph?.zoom(0.8) : zoomFlow(0.8));
  // one reset: back to the default (card) or fitted (expanded) zoom, for Flow and Graph alike
  const resetBtn = el("button", { type: "button", onClick: () => (state.graph ? (graph?.unpinAll(), expanded ? graph?.fitSelected() : graph?.fit()) : resetFlow()) }, "Reset zoom");
  const expandBtn = expandButton("Open the chain view full screen", () => expandStage());
  stage.appendChild(el("div", { class: "cor-stagebar no-print" }, [
    el("div", { class: "cor-seg", role: "group", "aria-label": "Chain view" }, [tFlow, tGraph]),
    el("div", { class: "cor-gtools" }, [
      el("button", { type: "button", "aria-label": "Zoom in", onClick: zoomIn }, "+"),
      el("button", { type: "button", "aria-label": "Zoom out", onClick: zoomOut }, "−"),
      resetBtn, expandBtn,
    ]),
  ]));
  const stageBody = el("div", { class: "cor-stagebody" });
  const flowWrap = el("div", { class: "cor-flowwrap", tabindex: "0", "aria-label": "Flow of the selected finding; pinch or use + and − to zoom, drag to pan" });
  const flowSvg = add(flowWrap, "svg", { class: "cor-flow" });
  const graphHost = el("div", { class: "cor-graph no-print", hidden: "hidden" });
  stageBody.append(flowWrap, graphHost);
  stage.appendChild(stageBody);
  const legend = el("div", { class: "cor-legend" }, [el("span", {}, "━ seen in a record, or the same identifier"), el("span", {}, "┅ matched on a shared value"), el("span", {}, "› chain, in order"), el("span", {}, "◌ amber: step in a quiet hour"), el("span", { class: "no-print" }, "pinch or + / − to zoom, drag to pan")]);
  stage.appendChild(legend);
  const listBox = el("div", { class: "glass-card cor-listbox" }, list); // the box owns the border; the list inside it scrolls
  const row = el("div", { class: "cor-row" }, [listBox, stage]);
  const noFindings = findings.length === 0;
  const verdictCard = el("div", { class: "glass-card p-5 cor-verdict" });
  const pointer = el("p", { class: "text-[12px] text-text-muted mt-4" }, "Storyline, Flow and Graph appear when there are linked findings; see the summary above.");
  container.appendChild(noFindings ? verdictCard : row);
  const phoneSlot = el("div", {}); // phone key visuals sit right under the verdict
  if (noFindings) container.appendChild(phoneSlot);
  if (noFindings) container.appendChild(pointer);
  const storyCard = el("div", { class: "glass-card p-5 mt-4 cor-story" });
  const actCard = el("div", { class: "glass-card p-5 mt-4" });
  container.appendChild(actCard);
  if (!noFindings) container.appendChild(storyCard);
  // Checks: one collapsed line at the bottom; it opens Coverage and the unlinked signals beneath it (print shows them open)
  const covCard = el("div", { class: "p-5 pt-2 cor-fixed" });
  const unlinkedCard = unlinked ? el("div", { class: "p-5 pt-2 cor-fixed" }) : null;
  // a class, not [hidden]: Tailwind's layered !important on [hidden] would beat the print rule that opens it
  const checksBody = el("div", { class: "cor-checks-body cor-shut" }, [covCard, unlinkedCard]);
  const checksBtn = el("button", { type: "button", class: "cor-checksum", "aria-expanded": "false", onClick: () => { const open = checksBody.classList.toggle("cor-shut") === false; checksBtn.setAttribute("aria-expanded", String(open)); } },
    [el("span", { class: "cor-chev", "aria-hidden": "true" }, "›"), checksLine(coverage)]);
  container.appendChild(el("div", { class: "glass-card mt-4 cor-checks" }, [checksBtn, checksBody]));

  // ---- record drawer: shared with Machine Summary (correlation-drawer.js) ----------------------
  const showFinding = (id) => {
    const i = findings.findIndex((f) => f.id === id);
    if (i < 0) return;
    location.hash = "#correlation";
    // a finding outside the date/account filter would make select() fall back to another one, so clear the filter first
    if (!findingOn(findings[i])) { clearFilter(state); renderList(); }
    select(i);
  };
  setFindingNavigator(showFinding);
  function openStep(f, s) {
    const grid = el("div", { class: "cor-dgrid" });
    for (const [k, v] of stepRows(f, s, isQuiet(s)).concat([["Joined on", s.join_key ? `${s.join_key} = ${s.join_value ?? ""}` : null], ["Signal", s.signal], ["Time kind", s.time_kind]]))
      if (v != null && v !== "") { grid.appendChild(el("span", {}, k)); grid.appendChild(el("code", {}, String(v))); }
    const rows = (cited.get(f.id) ?? []).filter((c) => c.ModuleId === s.module && c.SubArtifact === s.sub_artifact);
    const best = rows.filter((c) => Object.values(c.Fields ?? {}).some((v) => v != null && s.item && String(v).includes(leaf(s.item))));
    const show = (best.length ? best : rows).slice(0, 3);
    const citedBody = (full) => el("div", {}, show.length
      ? show.map((c) => el("pre", {}, recordText(c, full)))
      : [el("p", { class: "text-[12px] text-text-muted" }, "This step's own record is not in this report's islands (the volume budget keeps cited rows, so this usually means a derived step). The step below copies every field the engine used.")]);
    const stepJson = JSON.stringify(Object.fromEntries(Object.entries(s).filter(([k]) => !["ms", "lt", "node", "dashed"].includes(k))), null, 2);
    openDrawer(severityBadge(f.tier), f.id, [
      el("h3", { class: "text-[17px] font-semibold text-text-primary mt-3" }, s.step),
      el("p", { class: "text-[12px] text-text-muted" }, `${moduleName(s.module)} › ${s.sub_artifact} · ${s.act_utc ? fmtInstant(s.act_utc) : "no time recorded"}`),
      grid,
      section(show.length ? `Cited record${show.length > 1 ? "s" : ""} (${rows.length} from ${s.sub_artifact})` : "Cited records", `Cited records — ${s.step}`, citedBody),
      section("Step as recorded in the finding", `Step — ${s.step}`, () => el("pre", {}, stepJson)),
      ...stepSearch(f, s),
    ]);
  }
  const filterButton = (f) => sharedFilterButton(f.id);
  // an unlinked signal is no finding: nothing cites it, so search for the item it names
  const stepSearch = (f, s) => (f !== unlinked
    ? [el("div", { class: "mt-3" }, filterButton(f)), el("p", { class: "text-[12px] text-text-muted mt-2" }, `Filter Search lists every record whose finding_refs cites ${f.id}, and the finding itself.`)]
    : s.item ? [el("div", { class: "mt-3" }, sharedFilterButton(s.item)), el("p", { class: "text-[12px] text-text-muted mt-2" }, "Filter Search lists every record that mentions this signal's item.")] : []);
  // same button style as "Open in Filter Search", with the expand icon
  const evidenceButton = (f) => { const b = expandButton(`Open the evidence for ${f.shortName} as a flowchart`, () => openEvidence(f), "Evidence"); b.className = "cor-open cor-glow cor-expand-text"; return b; };
  /** Evidence as a flowchart: one block per step, in order, joined by arrows; a block opens its step. */
  function openEvidence(f) {
    const chart = el("ol", { class: "cor-chart" });
    f.evidence.forEach((line, k) => {
      const cut = line.indexOf(" — ");
      const head = cut > 0 ? line.slice(0, cut) : line, src = cut > 0 ? line.slice(cut + 3).split(";")[0] : "";
      const s = f.steps[k];
      if (k > 0) {
        // the arrow is its own centred box, so it sits on the blocks' centre line with equal gaps above and below
        const li = el("li", { class: "cor-arrow", "aria-hidden": "true" });
        add(add(li, "svg", { width: 14, height: 20, viewBox: "0 0 14 20", fill: "none" }), "path", { d: "M7 1V18 M2 13L7 18L12 13", stroke: "var(--color-glow-blue-light)", "stroke-width": 2, "stroke-linecap": "round", "stroke-linejoin": "round" });
        chart.appendChild(li);
      }
      chart.appendChild(el("li", {}, el("button", { type: "button", class: "cor-block cor-glow", title: line, onClick: s ? () => { closeOverlay(); openStep(f, s); } : null }, [
        el("span", { class: "cor-bnum" }, String(k + 1)),
        el("span", { class: "min-w-0" }, [el("span", { class: "block truncate text-[13px] text-text-primary" }, head), src ? el("span", { class: "block truncate text-[11px] text-text-muted" }, src) : null]),
      ])));
    });
    openOverlay(`Evidence — ${f.title}`, el("div", {}, [
      chart,
      el("div", { class: "mt-4" }, filterButton(f)),
    ]), `${f.completeness}. Hover a block for its full line; click it for the step's record.`);
  }

  // ---- hover focus across flow and list ----------------------------------------------------
  function focusStep(fi, k) {
    const s = fi == null ? null : findings[fi]?.steps[k];
    flowSvg.classList.toggle("cor-focus", !!s);
    flowSvg.querySelectorAll("[data-k]").forEach((e) => e.classList.toggle("cor-hot", !!s && +e.dataset.k === k));
    flowSvg.querySelectorAll("[data-n]").forEach((e) => e.classList.toggle("cor-hot", !!s && +e.dataset.n === s.node));
    list.querySelectorAll(".cor-evl").forEach((e) => e.classList.toggle("cor-hot", !!s && +e.dataset.k === k));
    state.hotId = s ? findings[fi].chain[s.node]?.id ?? null : null; // the graph draws this node and its edges with the accent glow
  }

  // ---- findings list: built when the filter changes, selection updated in place -------------
  const cards = [];
  function renderList() {
    const keep = list.scrollTop;
    clear(list);
    cards.length = 0;
    const hidden = findings.filter((f) => !findingOn(f)).length;
    findings.forEach((f, i) => {
      const card = el("div", { class: `glass-card cor-f ${findingOn(f) ? "" : "cor-off"}`, role: "listitem" });
      const head = el("button", { type: "button", class: "cor-fhead", onClick: () => (i === state.sel ? toggleOpen() : select(i, true)) }, [
        el("span", { class: "flex items-center gap-2 flex-wrap" }, [severityBadge(f.tier), el("span", { class: "cor-group" }, GROUP_NAME[f.group] ?? f.group)]),
        el("span", { class: "cor-ftitle" }, f.title),
        el("span", { class: "cor-when" }, `${f.first ? shortWhen(Date.parse(f.first)) : "undated"}${f.last && f.last !== f.first ? ` → ${shortWhen(Date.parse(f.last))}` : ""} · ${f.completeness}`),
      ]);
      card.appendChild(head);
      card.appendChild(el("ol", { class: "cor-ev" }, f.steps.map((s, k) => {
        const label = el("em", { class: "cor-evlabel" }, s.sub_artifact);
        const li = el("li", { class: "cor-evl", "data-k": String(k) }, [
          el("i", {}, String(k + 1)),
          el("span", {}, [s.step, isQuiet(s) ? el("b", { class: "cor-odd" }, "unusual hour") : null, stepOn(s) ? null : el("b", { class: "cor-out" }, "outside filter")]),
          label,
        ]);
        const live = () => state.sel === i;
        li.addEventListener("click", () => { if (live()) openStep(f, s); });
        li.addEventListener("keydown", (e) => { if (e.key === "Enter" && live()) openStep(f, s); });
        // only the blue step label highlights the step in Flow and Graph; the white text does not
        label.addEventListener("mousemove", (e) => { if (live()) showTip(e, `${k + 1}. ${s.step}`, stepRows(f, s, isQuiet(s)), null, { anchor: label, column: list }); });
        label.addEventListener("mouseenter", () => { if (live()) focusStep(i, k); });
        label.addEventListener("mouseleave", () => { hideTip(); focusStep(null); });
        return li;
      })));
      card.appendChild(el("div", { class: "cor-more" }, [
        el("div", { class: "no-print mt-1" }, evidenceButton(f)), // replaces the inline evidence paragraph on screen
        // print keeps every evidence line inline
        el("div", { class: "print-only" }, [el("p", { class: "cor-dlab" }, "Evidence"), ...f.evidence.map((line) => el("p", { class: "cor-evtext" }, line))]),
        ...(f.others.length ? [el("p", { class: "cor-dlab" }, "Other explanations"), ...f.others.map((o) => el("p", { class: "cor-evtext" }, o))] : []),
        el("p", { class: "text-[11px] text-text-muted mt-2" }, `${f.label} · ${f.id}`),
        f.ruleSource ? el("p", { class: "text-[11px] text-text-muted" }, `Rule source: HQ pack ${f.ruleSource.replace(/^hq-pack:/, "")}`) : null,
      ]));
      list.appendChild(card);
      cards.push({ card, head });
    });
    if (hidden) list.appendChild(el("p", { class: "text-[12px] text-text-muted px-1" }, `${hidden} finding${hidden > 1 ? "s" : ""} outside the selected dates or account (faded).`));
    const shown = findings.length - hidden;
    subline.textContent = `${shown} finding${shown === 1 ? "" : "s"} · ${dayLabelY(state.r0)} – ${dayLabelY(state.r1)}${state.acct === "all" ? "" : ` · account ${state.acct}`} · times in ${isZoneTimeDisplay() ? displayZoneName() : "UTC"}`;
    markSelected();
    list.scrollTop = keep;
  }
  /** Moves the selection without rebuilding: the clicked card keeps its place in the list's viewport. */
  function markSelected(anchor) {
    const before = anchor ? anchor.offsetTop - list.scrollTop : 0;
    cards.forEach(({ card, head }, i) => {
      const on = i === state.sel;
      card.classList.toggle("cor-sel", on);
      card.classList.toggle("cor-collapsed", on && state.collapsed);
      head.setAttribute("aria-expanded", String(on && !state.collapsed));
      card.querySelectorAll(".cor-evl").forEach((li) => (on ? li.setAttribute("tabindex", "0") : li.removeAttribute("tabindex")));
    });
    if (anchor) list.scrollTop = anchor.offsetTop - before;
  }
  /** A second click on the open finding folds it (and a third unfolds it); selection and list position stay. */
  function toggleOpen() {
    state.collapsed = !state.collapsed;
    markSelected(cards[state.sel]?.card);
  }
  /** Brings the selected card into the list's own viewport (never scrolls the page). */
  function revealSelected() {
    const c = cards[state.sel]?.card;
    if (!c) return;
    if (c.offsetTop < list.scrollTop || c.offsetTop + Math.min(c.offsetHeight, list.clientHeight) > list.scrollTop + list.clientHeight) list.scrollTop = c.offsetTop - 8;
  }

  // ---- flow: zoom by viewBox scaling, pan by dragging or scrolling the wrapper ----------------
  const width = (node, fallback) => node.clientWidth || fallback;
  const flowZ = zoomable(flowWrap, flowSvg, { min: 0.4, max: 3 });
  const zoomFlow = (f) => flowZ.zoom(f);
  function resetFlow() { if (expanded) return drawFlow(); flowZ.reset(); } // back to the fitted (or natural) view
  let expanded = false, cardZoom = 1, restoreZoom = null;
  function drawFlow() {
    if (state.graph) return; // a hidden wrapper has no size; tab(false) draws it once it shows
    const f = findings[state.sel];
    if (!f) { while (flowSvg.firstChild) flowSvg.removeChild(flowSvg.firstChild); return; }
    const fctx = { findings, moduleName, stepOn, isQuiet, openStep, focusStep };
    if (expanded) {
      // full screen shows the same strips scaled to fit the whole chain; small text on a long chain is the accepted price
      const aw = flowWrap.offsetWidth - 8, ah = flowWrap.offsetHeight - 8, nat = flowSize(f); // offset size: a zoomed-in scrollbar must not shrink the refit
      renderFlow(flowSvg, nat.w, f, state.sel, fctx, nat.h);
      flowZ.set(Math.min(1.25, aw / nat.w, ah / nat.h));
      flowWrap.scrollTo(0, 0);
      return;
    }
    // the card: a flow that fits stays at 1; one that overflows (a long chain) is fitted, like the expanded view
    const cw = flowWrap.clientWidth - 4, ch = flowWrap.clientHeight - 4; // client size: the card reserves its scrollbar gutter
    renderFlow(flowSvg, width(flowWrap, 900) - 4, f, state.sel, fctx, Math.max(360, ch));
    const cardFit = cw > 0 && ch > 0 ? Math.min(1, cw / +flowSvg.dataset.w, ch / +flowSvg.dataset.h) : 1;
    flowZ.set(restoreZoom ?? cardFit, cardFit);
    restoreZoom = null;
  }

  // ---- storyline ---------------------------------------------------------------------------
  function renderStory() {
    if (noFindings) return;
    clear(storyCard);
    storyCard.appendChild(cardHead("Storyline", "Each finding on its own line, steps in time order; click a line to select it. Drag across the timeline to set the page's dates."));
    const W = Math.max(480, width(storyCard, 1000) - 56), L = 220, R = W - 16, LH = 44, top = 56;
    const T0 = state.r0 * DAY, T1 = (state.r1 + 1) * DAY;
    const tx = (t) => L + ((t - T0) / (T1 - T0)) * (R - L);
    const acqLt = Number.isNaN(acq) ? null : toLocal(acq);
    const at = (s) => tx(s.lt ?? acqLt ?? T1);
    const lanes = findings.map((f, i) => [f, i]).filter(([f]) => findingOn(f));
    const H = top + Math.max(1, lanes.length) * LH + 30;
    const scroller = el("div", { class: "cor-scroll" });
    storyCard.appendChild(scroller);
    const svg = add(scroller, "svg", { width: W, height: H, "font-family": FONT_STACK, role: "img", "aria-label": "Storyline of findings over time" });
    const NB = 48, bins = activityBins(model, state.acct, T0, T1, NB), bmax = maxOf(bins, 1), bh = (T1 - T0) / NB / 36e5;
    add(svg, "text", { x: 0, y: 16, fill: "var(--color-text-secondary)", "font-size": 12 }, "Machine activity");
    add(svg, "text", { x: 0, y: 31, fill: "var(--color-text-muted)", "font-size": 10.5 }, `dated acts per ${bh < 24 ? `${Math.max(1, Math.round(bh))} h` : `${Math.round(bh / 24)} days`}`);
    bins.forEach((n, i) => {
      const h = n ? 3 + (n / bmax) * 30 : 0, x = L + (i * (R - L)) / NB;
      if (!h) return;
      const b = add(svg, "rect", { x, y: 40 - h, width: Math.max(1, (R - L) / NB - 2), height: h, rx: 2, fill: "var(--color-low-slate)", "fill-opacity": 0.6 });
      hover(b, (e) => showTip(e, `${fmtN(n)} act(s)`, [["From", `${dayLabel(Math.floor((T0 + (i * (T1 - T0)) / NB) / DAY))} ${String(new Date(T0 + (i * (T1 - T0)) / NB).getUTCHours()).padStart(2, "0")}:00`], ["What", "every dated act the engine counted, not only the findings"]]));
    });
    const yB = top + Math.max(1, lanes.length) * LH - 8, nd = state.r1 - state.r0 + 1, every = Math.max(1, Math.ceil(nd / 8));
    for (let d = state.r0; d <= state.r1; d += every) {
      const x = tx(d * DAY);
      add(svg, "line", { x1: x, x2: x, y1: 44, y2: yB, stroke: "var(--color-border-rest)" });
      add(svg, "text", { x, y: yB + 16, fill: "var(--color-text-muted)", "font-size": 11, "text-anchor": "middle" }, dayLabel(d));
    }
    if (acqLt != null && acqLt >= T0 && acqLt < T1) {
      const xa = tx(acqLt);
      add(svg, "line", { x1: xa, x2: xa, y1: 44, y2: yB, stroke: "var(--color-glow-blue-light)", "stroke-opacity": 0.6, "stroke-dasharray": "3 3" });
      add(svg, "text", { x: xa - 3, y: yB + 28, fill: "var(--color-glow-blue-light)", "font-size": 10, "text-anchor": "end" }, "acquired (undated steps drawn here)");
    }
    if (!lanes.length) add(svg, "text", { x: L, y: top + 20, fill: "var(--color-text-muted)", "font-size": 13 }, "No finding steps in the selected dates or account.");
    lanes.forEach(([f, li], row) => {
      const y = top + row * LH + LH / 2 - 8, on = li === state.sel, col = SEV_VAR[f.tier];
      const vis = f.steps.map((s, k) => [s, k]).filter(([s]) => stepOn(s)).sort((a, b) => at(a[0]) - at(b[0]));
      const g = add(svg, "g", { class: "cor-lane" });
      g.addEventListener("click", () => select(li));
      add(g, "rect", { x: 0, y: y - LH / 2 + 2, width: W, height: LH - 4, rx: 8, fill: on ? "var(--color-glow-blue)" : "transparent", "fill-opacity": on ? 0.08 : 0 });
      add(g, "line", { x1: L, x2: R, y1: y, y2: y, stroke: "var(--color-border-rest)" });
      add(g, "text", { x: 10, y: y + 4, fill: on ? "var(--color-text-primary)" : "var(--color-text-secondary)", "font-size": 12.5, "font-weight": on ? 600 : 400 }, clip(f.title, 34));
      const xs = vis.map(([s]) => Math.max(L, Math.min(R, at(s)))), gg = add(g, "g", { opacity: on ? 1 : 0.55 });
      if (xs.length > 1) add(gg, "line", { x1: xs[0], x2: xs.at(-1), y1: y, y2: y, stroke: on ? "var(--color-glow-blue-light)" : col, "stroke-width": 2 });
      xs.forEach((x, j) => {
        const [s, k] = vis[j];
        add(gg, "circle", { cx: x, cy: y, r: on ? 9 : 6, fill: "var(--color-bg-base)", stroke: col, "stroke-width": 2, "stroke-dasharray": s.lt == null ? "2 2" : null });
        if (isQuiet(s)) add(gg, "circle", { cx: x, cy: y, r: on ? 13 : 9, fill: "none", stroke: SEV_VAR.medium, "stroke-width": 1.2, "stroke-dasharray": "2 2" });
        if (on) add(gg, "text", { x, y: y + 3.5, fill: "var(--color-text-primary)", "font-size": 9.5, "text-anchor": "middle", "pointer-events": "none" }, k + 1);
        const dot = add(gg, "circle", { cx: x, cy: y, r: 11, fill: "transparent", "data-opens-step": "" });
        hover(dot, (e) => showTip(e, `${k + 1}. ${s.step}`, stepRows(f, s, isQuiet(s)), col));
        dot.addEventListener("click", (e) => { e.stopPropagation(); select(li); openStep(f, s); });
      });
    });
    // brush: drag across the time axis to set the page's dates
    const brush = add(svg, "rect", { x: 0, y: 44, width: 0, height: Math.max(0, yB - 44), fill: "var(--color-accent-cyan)", "fill-opacity": 0.12, stroke: "var(--color-accent-cyan)", "stroke-opacity": 0.5, "pointer-events": "none" });
    const xt = (e) => Math.max(L, Math.min(R, e.clientX - svg.getBoundingClientRect().left));
    const dayAt = (x) => dayAtX(x, L, R, state.r0, state.r1);
    let bx = null;
    svg.addEventListener("mousedown", (e) => { if (e.clientX - svg.getBoundingClientRect().left >= L) bx = xt(e); });
    svg.addEventListener("mousemove", (e) => {
      if (bx == null) return;
      if (!(e.buttons & 1)) { bx = null; brush.setAttribute("width", 0); return; } // released outside the storyline
      const x = xt(e);
      brush.setAttribute("x", Math.min(bx, x));
      brush.setAttribute("width", Math.abs(x - bx));
    });
    svg.addEventListener("mouseup", (e) => { if (bx == null) return; const x = xt(e), a = bx; bx = null; if (Math.abs(x - a) > 8) setRange(dayAt(Math.min(a, x)), dayAt(Math.max(a, x))); else brush.setAttribute("width", 0); });
  }

  // ---- graph tab ---------------------------------------------------------------------------
  let graph = null;
  async function tab(isGraph) {
    state.graph = isGraph;
    tFlow.setAttribute("aria-pressed", String(!isGraph));
    tGraph.setAttribute("aria-pressed", String(isGraph));
    flowWrap.hidden = isGraph;
    graphHost.hidden = !isGraph;
    if (!isGraph) { graph?.pause(); requestAnimationFrame(drawFlow); return; } // the flow was not redrawn while hidden
    if (!graph) {
      const { createGraph } = await import("./correlation-graph.js"); // lazy: force-graph starts a simulation timer when evaluated
      graph = createGraph(graphHost, { findings, state, select, findingOn });
      graph.fit();
    }
    graph.size(width(graphHost, 900), Math.max(360, graphHost.clientHeight));
    graph.resume();
  }

  // ---- full-screen chain view: the card itself moves into a near full-screen dialog and back --------
  const relayout = () => requestAnimationFrame(() => {
    drawFlow();
    if (state.graph && graph) { graph.size(width(graphHost, 900), Math.max(360, graphHost.clientHeight)); if (expanded) graph.fitSelected(); }
  });
  function expandStage() {
    expandBtn.hidden = true;
    cardZoom = flowZ.level();
    expanded = true;
    expandInDialog(stage, findings[state.sel]?.title ?? "Correlation", relayout, () => { expanded = false; restoreZoom = cardZoom; expandBtn.hidden = false; relayout(); });
  }

  // ---- page state --------------------------------------------------------------------------
  /** `fromList`: the click came from the list itself, so the clicked card holds its place instead of being revealed. */
  function select(i, fromList = false) {
    if (findings[i] && !findingOn(findings[i])) { const v = findings.findIndex(findingOn); if (v >= 0) i = v; }
    state.sel = Math.max(0, Math.min(findings.length - 1, i));
    state.collapsed = false;
    hideTip();
    markSelected(fromList ? cards[state.sel]?.card : null);
    if (!fromList) revealSelected();
    drawFlow();
    flowWrap.scrollTo(0, 0);
    renderStory();
    renderActivity(actCard, actCtx());
  }
  function refilter() { renderList(); select(state.sel); }
  function setRange(a, b) { state.r0 = Math.max(state.minDay, Math.min(a, b)); state.r1 = Math.min(state.maxDay, Math.max(a, b)); refilter(); }
  function setAcct(a) { state.acct = a; refilter(); }
  function renderAll() {
    renderList();
    drawFlow();
    renderStory();
    renderActivity(actCard, actCtx());
  }
  const actCtx = () => ({ model, state, findings, setRange, setAcct, select, setCalEnd: (d) => { state.calEnd = d; renderActivity(actCard, actCtx()); } });

  // once-only cards
  if (noFindings) { const v = buildVerdict(coverage, facts, activityFacts); renderVerdict(verdictCard, v, v.hasDays ? () => actCard.scrollIntoView?.({ behavior: reducedMotion() ? "auto" : "smooth" }) : null); }
  // a phone scan with nothing linked: key visuals under the verdict, drawn from the shared person-keyed dataset
  if (noFindings && isPhone(facts)) mountPhoneCorrelation(phoneSlot, facts);
  if (unlinkedCard) renderUnlinked(unlinkedCard, unlinked, openStep);
  renderCoverage(covCard, coverage);
  { const p = takePendingFinding(); if (p) setTimeout(() => showFinding(p), 0); } // a finding asked for from Machine Summary before this page existed
  renderAll();

  // a hidden view has no width, so draw again whenever it comes on screen, the zone flips or the window resizes
  let visible = false, frame = 0;
  const redraw = () => { cancelAnimationFrame(frame); frame = requestAnimationFrame(() => { if (visible) { renderAll(); if (state.graph) tab(true); } }); };
  onViewLifecycle(container, {
    enter: () => { visible = true; redraw(); },
    exit: () => { visible = false; closeDrawer(); closeOverlay(); closeExpanded(); hideTip(); graph?.pause(); },
  });
  onDisplayTimezoneChange(() => { localize(); renderAll(); });
  window.addEventListener("resize", redraw);
  if (reducedMotion()) container.classList.add("cor-still");
}
