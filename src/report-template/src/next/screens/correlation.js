// Correlation: findings grouped by what the person was doing, each with its flow strip; network, storyline, activity and checks below.
import { ct, el, clear, S, ico, sevPill, seg, chip, btn, vizCard, svgZoom, tipShow, tipHide, emptyState, fmt, plural, SEV, TIER_RANK, TIER_LABEL } from "./evkit.js";
import { parseFinding, GROUP_NAME, checksLine, CORRELATION_MODULE } from "../../modules/correlation.js";
import { buildChain, stepRows, itemRows, ICON_PATHS } from "../../modules/correlation-flow.js";
import { buildActivity } from "../../modules/correlation-activity.js";
import { parseRules, NOT_EVALUABLE } from "../../modules/correlation-summary.js";
import { buildVerdict } from "../../modules/correlation-verdict.js";
import { toLocal, dayIndex, hourOf, dayLabelY, dayIso, isoDay, shortWhen, leaf, clip, minOf, maxOf, onAccount, ABSENT } from "../../modules/correlation-ui.js";
import { isZoneTimeDisplay, displayZoneName, fmtInstant, fmtN } from "../../modules/dom.js";
import { storyCard, calendarCard, heatmapCard, quietLine } from "./correlation-time.js";
import { networkCard } from "./correlation-net.js";

const UNLINKED_RULE = "COR-UNLINKED-01";
const reduced = () => globalThis.matchMedia?.("(prefers-reduced-motion: reduce)").matches ?? false;
const GROUP_ORDER = Object.keys(GROUP_NAME);

export function mount(host, app) {
  let alive = true;
  clear(host);
  host.appendChild(el("div", { class: "card empty" }, "Reading the correlation records…"));
  app.allFacts().then((facts) => { if (alive) build(host, app, facts, () => alive); }).catch((e) => { clear(host); host.appendChild(emptyState("Correlation could not be built.", String(e?.message ?? e))); });
  return { unmount() { alive = false; tipHide(); } };
}

function build(host, app, facts, isAlive) {
  clear(host);
  const mine = facts.filter((f) => f.ModuleId === CORRELATION_MODULE);
  const head = (sub) => el("div", { class: "page-head" }, [el("div", {}, [el("h1", {}, "Correlation"), sub ? el("p", { class: "subline" }, sub) : null])]);
  if (mine.length === 0) {
    host.append(head(), emptyState("No correlation output is in this report.", "The engine writes a Correlation Coverage record on every scan that collected anything, so its absence means this report predates the engine, or nothing was collected."));
    return;
  }
  const all = mine.filter((f) => f.SubArtifact === "Correlated Finding").map(parseFinding);
  // free text out of seized data: control characters are dropped for display only
  all.forEach((f) => { f.title = ct(f.title); f.shortName = ct(f.shortName); f.evidence = f.evidence.map(ct); f.others = f.others.map(ct); f.steps.forEach((s) => { for (const k of ["step", "item", "process", "parent", "account", "join_value", "signal"]) if (s[k] != null) s[k] = ct(s[k]); }); });
  const unlinked = all.find((f) => f.rule === UNLINKED_RULE) ?? null;
  const findings = all.filter((f) => f !== unlinked).sort((a, b) => TIER_RANK[b.tier] - TIER_RANK[a.tier] || String(a.first ?? "~").localeCompare(String(b.first ?? "~")) || a.id.localeCompare(b.id));
  findings.forEach((f, i) => { f.index = i; buildChain(f); });
  if (unlinked) buildChain(unlinked);
  const byId = new Map(findings.map((f) => [f.id, f]));
  const activityFacts = mine.filter((f) => f.SubArtifact === "Activity Day");
  const coverage = mine.find((f) => f.SubArtifact === "Correlation Coverage") ?? null;
  const moduleName = (id) => app.modules.find((m) => m.Id === id)?.DisplayName ?? id;
  const acq = Date.parse(app.meta?.ScanStartUtc ?? "");
  const cited = new Map();
  for (const f of facts) { const refs = f.Fields?.finding_refs; if (!refs) continue; for (const r of String(refs).split(",")) { if (!cited.has(r)) cited.set(r, []); cited.get(r).push(f); } }

  const state = { sel: null, sev: "all", groups: new Set(), acct: "all", r0: 0, r1: 0, minDay: 0, maxDay: 0, anchor: null, calEnd: null, view: "findings", open: new Set(), acqDay: null };
  let model;
  function localize() {
    const full = model == null || (state.r0 <= state.minDay && state.r1 >= state.maxDay), was = [state.r0, state.r1];
    state.anchor = state.calEnd = null;
    model = buildActivity(activityFacts);
    for (const f of [...findings, ...(unlinked ? [unlinked] : [])]) f.steps.forEach((s) => { s.lt = s.ms == null ? null : toLocal(s.ms); });
    const acqDay = Number.isNaN(acq) ? null : dayIndex(toLocal(acq));
    const days = findings.flatMap((f) => f.steps.filter((s) => s.lt != null).map((s) => dayIndex(s.lt)));
    if (model.minDay != null) days.push(model.minDay, model.maxDay);
    if (acqDay != null) days.push(acqDay);
    state.minDay = days.length ? minOf(days) : 0; state.maxDay = days.length ? maxOf(days) : 0; state.acqDay = acqDay;
    const clamp = (d) => Math.max(state.minDay, Math.min(state.maxDay, d));
    [state.r0, state.r1] = full ? [state.minDay, state.maxDay] : was.map(clamp);
    model.minDay = state.minDay; model.maxDay = state.maxDay;
  }
  localize();
  const inRange = () => state.r0 <= state.minDay && state.r1 >= state.maxDay;
  // undated (live) steps sit at acquisition, so they are in range when acquisition is
  const stepOn = (s) => onAccount(s.account, state.acct) && (s.lt == null ? state.acqDay == null || (state.acqDay >= state.r0 && state.acqDay <= state.r1) : dayIndex(s.lt) >= state.r0 && dayIndex(s.lt) <= state.r1);
  const findingOn = (f) => f.steps.some(stepOn);
  const isQuiet = (s) => !!(model.quiet && s.lt != null && model.quiet[hourOf(s.lt)]);
  const pass = (f, skip) => (skip === "sev" || state.sev === "all" || f.tier === state.sev) && (skip === "groups" || !state.groups.size || state.groups.has(f.group)) && findingOn(f);
  const visible = (f) => !!f && pass(f);
  const filtersActive = () => state.sev !== "all" || state.groups.size > 0 || state.acct !== "all" || !inRange();
  const clearFilters = () => { state.sev = "all"; state.groups.clear(); state.acct = "all"; state.r0 = state.minDay; state.r1 = state.maxDay; refilter(); };

  // ---- drawers ----
  const stepFact = (f, s) => {
    const rows = (cited.get(f.id) ?? []).filter((c) => c.ModuleId === s.module && c.SubArtifact === s.sub_artifact);
    const best = rows.filter((c) => Object.values(c.Fields ?? {}).some((v) => v != null && s.item && String(v).includes(leaf(s.item))));
    const real = (best.length ? best : rows)[0];
    if (real) return { fact: real, siblings: (best.length ? best : rows).slice(0, 12) };
    const F = { "What happened": s.step, When: s.act_utc ? s.act_utc : "no time recorded", Item: s.item, Process: s.process, "Launched by": s.parent, Account: s.account, "Records merged into this step": s.record_count > 1 ? s.record_count : null, Signal: s.signal, "Joined on": s.join_key ? `${s.join_key} = ${s.join_value ?? ""}` : null, "Time kind": s.time_kind, Finding: f.title, "Source": `${moduleName(s.module)} › ${s.sub_artifact}`, Note: "This step's own record is not in this report's islands (the volume budget keeps cited rows, so this usually means a derived step); every field the engine used is copied here." };
    return { fact: { ModuleId: s.module, SubArtifact: s.sub_artifact, Classification: "ThreatAnomaly", Severity: f.fact.Severity, Fields: Object.fromEntries(Object.entries(F).filter(([, v]) => v != null && v !== "")) }, siblings: [] };
  };
  function openStep(f, s) { const { fact, siblings } = stepFact(f, s); app.openRecord(fact, { title: s.step, siblings }); }
  const openFinding = (f) => app.openRecord(f.fact, { title: f.title, siblings: [] });
  const searchFor = (term) => app.go(`#/search/${encodeURIComponent(term)}`);

  // ---- flow strip ----
  const reducedM = reduced();
  let pathSeq = 0;
  function chevrons(svg, d, n, speed) {
    if (reducedM) return;
    const id = `cor-mp${pathSeq++}`, p = S("path", { id, d, fill: "none", stroke: "none" });
    svg.appendChild(p);
    const dur = Math.max(1.2, (p.getTotalLength?.() ?? 100) / speed);
    for (let k = 0; k < n; k++) {
      const c = S("path", { d: "M-2 -3.5L1.5 0L-2 3.5", fill: "none", stroke: "var(--tint-strong)", "stroke-width": 1.7, "stroke-linecap": "round", "stroke-linejoin": "round", class: "no-print" });
      const a = S("animateMotion", { dur: `${dur}s`, repeatCount: "indefinite", rotate: "auto", begin: `${(-k * dur) / n}s` });
      a.appendChild(S("mpath", { href: `#${id}` }));
      c.appendChild(a); svg.appendChild(c);
    }
  }
  const nodeIcon = (g, kind, x, y, col) => g.appendChild(S("path", { d: ICON_PATHS[kind] ?? ICON_PATHS.file, transform: `translate(${x - 8.5} ${y - 8.5}) scale(${17 / 24})`, fill: "none", stroke: col, "stroke-width": 1.6, "stroke-linecap": "round", "stroke-linejoin": "round", "pointer-events": "none" }));
  /** One finding as module → record → chain of linked items; every block hovers and opens its record. */
  function drawFlow(f, W, minH) {
    const k = f.chain.length, n = f.steps.length, sp = 56;
    W = Math.max(W, 400 + (k - 1) * 120 + 70);
    const H = Math.max(minH, n * sp + 90), col = SEV[f.tier], r = 18, recX = 150, recW = 190, x0 = recX + recW + 60;
    const svg = S("svg", { class: "cor-flowsvg", style: "margin:0 auto", width: W, height: H, role: "img", "aria-label": `Flow of ${f.title}` });
    [["MODULE", 16], ["RECORD", recX], ["HOW IT CONNECTS", x0 - 20]].forEach(([t, x]) => svg.appendChild(S("text", { x, y: 28, fill: "var(--label-3)", "font-size": 10, "letter-spacing": 1 }, t)));
    const Y = 28 + (H - 28) / 2 + 2, recY = f.steps.map((_, i) => Y - ((n - 1) * sp) / 2 + i * sp);
    for (let i = 0; i < n;) {
      let j = i; while (j + 1 < n && f.steps[j + 1].module === f.steps[i].module) j++;
      svg.append(S("rect", { x: 16, y: recY[i] - 16, width: 116, height: recY[j] - recY[i] + 32, rx: 9, fill: "var(--fill-2)", stroke: "var(--hairline)" }), S("text", { x: 26, y: (recY[i] + recY[j]) / 2 + 4, fill: "var(--label-1)", "font-size": 12 }, clip(moduleName(f.steps[i].module), 15)));
      i = j + 1;
    }
    const x1 = W - 70, X = f.chain.map((_, i) => (k === 1 ? (x0 + x1) / 2 : x0 + (i * (x1 - x0)) / (k - 1)));
    const labelMax = k === 1 ? 40 : Math.max(8, Math.floor((((x1 - x0) / (k - 1)) * 2) / 9.5));
    const hotK = (kk) => { svg.querySelectorAll("[data-k]").forEach((e) => { e.style.opacity = kk == null || +e.dataset.k === kk ? "" : "0.3"; }); svg.querySelectorAll("[data-n]").forEach((e) => { e.style.opacity = kk == null || +e.dataset.n === f.steps[kk].node ? "" : "0.3"; }); };
    f.steps.forEach((s, i) => {
      const y = recY[i], dash = s.dashed ? "4 3" : null, on = stepOn(s), g = S("g", { opacity: on ? 1 : 0.25, "data-k": i });
      g.append(S("path", { d: `M132 ${y}L${recX} ${y}`, stroke: "var(--tint)", "stroke-opacity": 0.55, "stroke-width": 1.5 }),
        S("rect", { x: recX, y: y - 15, width: recW, height: 30, rx: 9, fill: "var(--fill-1)", stroke: "var(--tint)", "stroke-opacity": 0.6, "stroke-dasharray": dash }),
        S("text", { x: recX + 10, y: y + 4.5, fill: "var(--label-1)", "font-size": 12.5 }, [S("tspan", { fill: "var(--tint-strong)" }, `${i + 1}  `), S("tspan", {}, clip(s.sub_artifact, 22))]));
      if (isQuiet(s)) g.appendChild(S("circle", { cx: recX + recW - 10, cy: y, r: 4, fill: "none", stroke: SEV.medium, "stroke-width": 1.4, "stroke-dasharray": "2 2" }));
      if (!on) svg.appendChild(S("text", { x: recX, y: y + 26, fill: "var(--label-3)", "font-size": 10 }, "outside the filter"));
      const x = X[s.node], level = Math.abs(y - Y) < 6, ey = level ? Y : y < Y ? Y - r - 2 : Y + r + 2, ex = level ? x - r - 2 : x;
      const d = `M${recX + recW} ${y}C${(recX + recW + ex) / 2} ${y},${ex} ${y},${ex} ${ey}`;
      g.appendChild(S("path", { d, fill: "none", stroke: "var(--tint)", "stroke-opacity": 0.45, "stroke-width": 1.3, "stroke-dasharray": dash }));
      svg.appendChild(g);
      if (on) chevrons(g, d, 1, 60);
      const hit = S("rect", { x: recX, y: y - 15, width: recW, height: 30, fill: "transparent", tabindex: "0", role: "button", "data-hit": "", "aria-label": `Step ${i + 1}: ${s.step}. Open record`, style: "cursor:pointer" });
      hit.addEventListener("pointermove", (e) => { tipShow(e, `${i + 1}. ${s.step}`, stepRows(f, s, isQuiet(s))); });
      hit.addEventListener("pointerenter", () => hotK(i));
      hit.addEventListener("pointerleave", () => { tipHide(); hotK(null); });
      hit.addEventListener("click", () => openStep(f, s));
      hit.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); openStep(f, s); } });
      svg.appendChild(hit);
    });
    for (let i = 0; i < k - 1; i++) {
      const d = `M${X[i] + r + 5} ${Y}L${X[i + 1] - r - 5} ${Y}`, dashed = f.steps.find((s) => s.node === i + 1)?.dashed;
      svg.append(S("path", { d, stroke: "var(--tint)", "stroke-width": 9, "stroke-opacity": 0.14, "stroke-linecap": "round" }), S("path", { d, stroke: "var(--tint-strong)", "stroke-width": 2, "stroke-dasharray": dashed ? "5 4" : null }),
        S("text", { x: (X[i] + X[i + 1]) / 2, y: Y - 8, fill: "var(--label-2)", "font-size": 10.5, "text-anchor": "middle" }, clip(f.chain[i + 1].verb, labelMax + 4)));
      chevrons(svg, d, 2, 26);
    }
    X.forEach((x, i) => {
      const ng = S("g", { "data-n": i });
      ng.append(S("circle", { cx: x, cy: Y, r: r + 6, fill: col, opacity: 0.1 }), S("circle", { cx: x, cy: Y, r, fill: "var(--canvas)", stroke: col, "stroke-width": 2.4 }));
      nodeIcon(ng, f.chain[i].kind, x, Y, col);
      const hit = S("circle", { cx: x, cy: Y, r: r + 4, fill: "transparent", "data-hit": "", style: "cursor:pointer", tabindex: "0", role: "button", "aria-label": `${leaf(f.chain[i].id)}. Open first record` });
      hit.addEventListener("pointermove", (e) => tipShow(e, leaf(f.chain[i].id), itemRows(findings, f.chain[i].id), col));
      hit.addEventListener("pointerleave", tipHide);
      const first = f.steps.find((s) => s.node === i);
      hit.addEventListener("click", () => first && openStep(f, first));
      ng.append(hit, S("text", { x, y: i % 2 ? Y + r + 22 : Y - r - 26, fill: "var(--label-1)", "text-anchor": "middle", "font-size": 11, class: "mono" }, clip(leaf(f.chain[i].id), labelMax)));
      svg.appendChild(ng);
    });
    svg.dataset.w = W; svg.dataset.h = H; svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
    return svg;
  }
  function flowCard(f) {
    let z = null;
    const card = vizCard({ title: "How the artifacts connect", sub: "Module, record, then the items the records share. Hover for details, click a block or item to open its record; + / − zoom, drag to pan.", bodyCls: "panable", onZoom: (v) => z?.zoom(v), onReset: () => z?.reset(), onExpand: () => draw() });
    function draw() {
      if (!card.node.isConnected) return;
      clear(card.body);
      const ex = card.isOpen(), w = card.body.clientWidth - 4, h = card.body.clientHeight - 4;
      const nat = 400 + (f.chain.length - 1) * 120 + 70, svg = drawFlow(f, ex ? w : Math.min(w, Math.round(nat * 1.5)), ex ? h : 0);
      card.body.appendChild(svg);
      z = svgZoom(card.body, svg, { min: 0.3, max: 3 });
      z.refit(ex ? 1.25 : 1);
    }
    card.node.classList.add("cor-stage");
    requestAnimationFrame(draw);
    return card.node;
  }

  // ---- finding detail (inline under the selected row) ----
  function detail(f) {
    const evBody = el("div", { class: "cor-shut" }, f.evidence.map((l) => el("p", { class: "t-subhead c-2", style: "margin:4px 0" }, l)));
    const evBtn = el("button", { type: "button", class: "cor-fold", "aria-expanded": "false", onClick: () => { const o = evBody.classList.toggle("cor-shut") === false; evBtn.setAttribute("aria-expanded", String(o)); } }, [ico("chev", 12), `Evidence as the engine recorded it (${f.evidence.length} line${f.evidence.length === 1 ? "" : "s"})`]);
    return el("div", { class: "cor-detail" }, [
      flowCard(f),
      el("h4", {}, "What happened, in order"),
      el("ol", { class: "steps cor-steps" }, f.steps.map((s, k) => el("li", { class: s.signal ? "sig" : "" }, [el("span", { class: "node" }), el("div", {}, el("button", { type: "button", class: "cor-stepbtn", onClick: () => openStep(f, s), "aria-label": `Open record for ${s.step}` }, [
        el("div", { class: "step-top" }, [el("b", { class: "t-body w6" }, `${k + 1}. ${s.step}`), el("span", { class: "t-subhead c-3 num" }, s.act_utc ? fmtInstant(s.act_utc) : "no time recorded")]),
        el("div", { class: "t-subhead c-2", style: "word-break:break-word" }, [s.item && s.item !== "-" ? s.item : null, s.record_count > 1 ? `  (${s.record_count} records merged)` : null, isQuiet(s) ? "  · unusual hour for this machine" : null, stepOn(s) ? null : "  · outside the filter"]),
        el("div", { class: "step-src t-footnote" }, [el("span", { class: "link" }, `${moduleName(s.module)} › ${s.sub_artifact}`), s.account ? el("span", { class: "c-3" }, `Account: ${s.account}`) : null, s.signal ? el("span", { class: "chip chip-sm" }, s.signal) : null]),
      ]))]))),
      evBtn, evBody,
      f.others.length ? el("div", {}, [el("h4", {}, "Other explanations to rule out"), el("div", { class: "inset t-subhead c-2", style: "background:var(--fill-2);border-radius:var(--r-row);padding:var(--s3) var(--s4)" }, f.others.map((o) => el("div", { class: "inset-row" }, o)))]) : null,
      el("p", { class: "cor-note", style: "margin-top:var(--s4)" }, `${f.label} · ${f.id} · ${f.completeness}${f.ruleSource ? ` · Rule source: HQ pack ${f.ruleSource.replace(/^hq-pack:/, "")}` : ""}`),
      el("div", { class: "flex gap3", style: "margin-top:var(--s3);flex-wrap:wrap" }, [btn("Open details", "info", () => openFinding(f), "primary"), btn("Open in Filter Search", "search", () => searchFor(f.id))]),
    ]);
  }

  // ---- layout skeleton ----
  const filtersHost = el("div", {}), mainHost = el("div", {}), netHost = el("div", { hidden: "" }), timeHost = el("div", { class: "stack gap5", style: "margin-top:var(--s6)" }), checksHost = el("div", {});
  const subline = el("p", { class: "subline" });
  const pageHead = el("div", { class: "page-head" }, [el("div", {}, [el("h1", {}, "Correlation"), subline])]);
  const noFindings = findings.length === 0;
  host.append(pageHead, filtersHost, mainHost, netHost, timeHost, checksHost);
  // cards need the live model, so the shared context is mutable and read lazily
  const cx = { state, findings, get model() { return model; }, acq, byId, visible, stepOn, isQuiet, openStep, select, showFinding, setRange, setAcct };
  const sc = storyCard(cx), cc = calendarCard(cx), hc = heatmapCard(cx);
  let net = null;
  const redrawTime = () => { sc.draw(); cc.draw(); hc.draw(); };
  const noDays = el("p", { class: "t-subhead c-3", style: "padding:var(--s4)" }, "No dated acts were counted, so there is no activity to draw. This is not the same as an idle machine: the engine counts only acts it can date.");

  function select(id, o = {}) {
    state.sel = state.sel === id && !o.stay ? null : id;
    if (state.sel) { const f = byId.get(id); if (f) state.open.add(f.group); }
    renderMain(); redrawTime(); net?.refresh();
  }
  function showFinding(id) {
    const f = byId.get(id); if (!f) return;
    if (!visible(f)) { state.sev = "all"; state.groups.clear(); state.acct = "all"; state.r0 = state.minDay; state.r1 = state.maxDay; }
    state.view = "findings"; state.sel = id; state.open.add(f.group);
    renderFilters(); renderMain(); redrawTime(); applyView();
    requestAnimationFrame(() => mainHost.querySelector(`[data-fid="${CSS.escape(id)}"]`)?.scrollIntoView({ block: "start", behavior: reduced() ? "auto" : "smooth" }));
  }
  function setRange(a, b) { state.r0 = Math.max(state.minDay, Math.min(a, b)); state.r1 = Math.min(state.maxDay, Math.max(a, b)); refilter(); }
  function setAcct(a) { state.acct = a; refilter(); }
  function refilter() { if (state.sel && !visible(byId.get(state.sel))) state.sel = null; renderFilters(); renderMain(); redrawTime(); net?.refresh(); }

  // ---- filters ----
  function renderFilters() {
    const base = findings.filter((f) => pass(f, "sev"));
    const tiers = ["critical", "high", "medium", "low"].filter((t) => findings.some((f) => f.tier === t));
    const sevSeg = seg([{ key: "all", label: "All", n: base.length }, ...tiers.map((t) => ({ key: t, label: TIER_LABEL[t], dot: t, n: base.filter((f) => f.tier === t).length }))], state.sev, (k) => { state.sev = k; refilter(); }, "Severity");
    const groups = GROUP_ORDER.filter((g) => findings.some((f) => f.group === g));
    const gchips = groups.map((g) => chip(GROUP_NAME[g], state.groups.has(g), (on) => { on ? state.groups.add(g) : state.groups.delete(g); refilter(); }, findings.filter((f) => pass(f, "groups") && f.group === g).length));
    const accounts = [...new Set([...model.accounts, ...findings.flatMap((f) => f.steps.map((s) => s.account || "Unattributed"))])];
    const acctSel = accounts.length > 1 ? el("label", { class: "ev-date" }, ["Account", el("select", { class: "ev-select", "aria-label": "Account", onChange: (e) => setAcct(e.target.value) }, [["all", "All accounts"], ...accounts.map((a) => [a, a])].map(([v, l]) => el("option", { value: v, selected: v === state.acct ? "selected" : null }, l)))]) : null;
    const dated = state.maxDay > 0 && state.maxDay > state.minDay;
    const presets = [["All dates", state.minDay, state.maxDay], ["Last 7 days", state.maxDay - 6, state.maxDay], ["Last 30 days", state.maxDay - 29, state.maxDay]];
    const dateRow = dated ? [
      el("label", { class: "ev-date" }, ["From", el("input", { type: "date", min: dayIso(state.minDay), max: dayIso(state.maxDay), value: dayIso(state.r0), onChange: (e) => e.target.value && setRange(isoDay(e.target.value), state.r1) })]),
      el("label", { class: "ev-date" }, ["To", el("input", { type: "date", min: dayIso(state.minDay), max: dayIso(state.maxDay), value: dayIso(state.r1), onChange: (e) => e.target.value && setRange(state.r0, isoDay(e.target.value)) })]),
      ...presets.map(([l, a, b]) => chip(l, state.r0 === Math.max(a, state.minDay) && state.r1 === b, () => setRange(Math.max(a, state.minDay), b))),
    ] : [];
    const viewSeg = !noFindings ? seg([{ key: "findings", label: "Findings" }, { key: "network", label: "Network" }], state.view, (k) => { state.view = k; applyView(); }, "View") : null;
    const shown = findings.filter(visible).length;
    subline.textContent = noFindings ? "No rule linked two or more records into one act on this scan. What was checked, and what could not be, is below."
      : `Each finding is an investigative lead built from records that name the same file, program, account or address, not an evaluative opinion. ${shown} of ${findings.length} shown · ${dayLabelY(state.r0)} – ${dayLabelY(state.r1)}${state.acct === "all" ? "" : ` · account ${state.acct}`} · times in ${isZoneTimeDisplay() ? displayZoneName() : "UTC"}`;
    clear(filtersHost);
    if (!noFindings) filtersHost.append(el("div", { class: "filters", style: "margin-bottom:var(--s3)" }, [sevSeg.node, acctSel, el("span", { class: "tb-spacer", style: "flex:1" }), filtersActive() ? btn("Clear filters", null, clearFilters, "ghost") : null, viewSeg?.node]), el("div", { class: "filters", style: "margin-bottom:var(--s3)" }, gchips));
    if (dateRow.length) filtersHost.appendChild(el("div", { class: "filters", style: "margin-bottom:var(--s2)" }, dateRow));
    filtersHost.appendChild(el("p", { class: "cor-note", style: "margin-bottom:var(--s5)" }, quietLine(cx)));
  }
  function applyView() {
    const net_ = state.view === "network" && !noFindings;
    mainHost.hidden = net_; netHost.hidden = !net_;
    if (net_) { if (!net) { net = networkCard(cx); netHost.appendChild(net.node); } net.show(); } else net?.hide();
    renderFilters();
  }

  // ---- findings list ----
  function renderMain() {
    clear(mainHost);
    if (noFindings) { mainHost.appendChild(verdictCard()); return; }
    const shown = findings.filter(visible);
    if (!shown.length) { mainHost.appendChild(el("div", { class: "card empty" }, ["No findings match these filters. ", el("button", { class: "link", onClick: clearFilters }, "Clear filters")])); return; }
    const stack = el("div", { class: "stack gap5" });
    for (const g of GROUP_ORDER) {
      const list = shown.filter((f) => f.group === g);
      if (!list.length) continue;
      const more = !state.open.has(g) && list.length > 4 && !filtersActive();
      const vis = more ? list.slice(0, 4) : list, hi = list.filter((x) => x.tier === "high" || x.tier === "critical").length;
      const card = el("section", { class: "card gcard", "aria-label": GROUP_NAME[g] }, [
        el("div", { class: "ghead" }, [el("h3", { class: "t-title3", style: "margin:0" }, GROUP_NAME[g]), el("span", { class: "c-3 t-subhead num" }, `${plural(list.length, "finding")}${hi ? `, ${hi} High or Critical` : ""}`)]),
        el("div", {}, vis.map(row)),
        more ? el("div", { style: "padding:4px 12px" }, btn(`Show ${list.length - 4} more`, "chevD", () => { state.open.add(g); renderMain(); }, "ghost")) : null,
      ]);
      stack.appendChild(card);
    }
    const hidden = findings.length - shown.length;
    if (hidden) stack.appendChild(el("p", { class: "cor-note" }, `${hidden} finding${hidden > 1 ? "s" : ""} outside the selected filters.`));
    mainHost.appendChild(stack);
  }
  function row(f) {
    const on = f.id === state.sel;
    const chain = [...new Set(f.steps.map((s) => s.sub_artifact))].join(" → ");
    const b = el("button", { type: "button", class: `frow${on ? " selected" : ""}`, "data-fid": f.id, "aria-expanded": String(on), onClick: () => select(f.id) }, [
      el("span", { class: "ftime" }, [f.first ? shortWhen(Date.parse(f.first)) : "undated", f.last && f.last !== f.first ? el("small", {}, `→ ${shortWhen(Date.parse(f.last))}`) : null]),
      el("span", { class: "gly" }, el("i", { class: `sevdot ${f.tier}`, title: TIER_LABEL[f.tier] })),
      el("span", {}, [el("span", { class: "ftitle" }, f.title), el("span", { class: "fchain" }, [el("b", {}, chain), `  ·  ${f.completeness}`])]),
      el("span", { class: "fact" }, f.accounts.join(", ") || "not recorded"),
      el("span", { class: "chev", style: `transform:rotate(${on ? 90 : 0}deg)` }, ico("chev", 14)),
    ]);
    return on ? el("div", { class: "cor-sel", style: "border-radius:var(--r-row);margin:2px 0" }, [b, detail(f)]) : b;
  }

  // ---- empty state: verdict ----
  function verdictCard() {
    const v = buildVerdict(coverage, facts, activityFacts), clean = v.state === "clean", plur = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
    const list = (items) => el("ul", { class: "t-subhead c-2", style: "margin:6px 0 0;padding-left:20px" }, items.map((t) => el("li", {}, t)));
    const reason = (s) => String(s ?? "").replace(/^not evaluable:?\s*/i, "") || "no reason recorded";
    const folds = [[`${v.evaluated.length} checked`, [...v.evaluated.map((r) => `${r.name ?? r.rule_id}: ${r.checked || "found 0"}`), ...(v.sources ? [`Sources: ${v.sources}`] : [])]], [`${v.notEval.length + v.limits.length} not checked`, [...v.notEval.map((r) => `${r.name ?? r.rule_id}: ${reason(r.status)}`), ...v.limits]], [`${v.na.length} not applicable to a phone`, v.na.map((r) => r.name ?? r.rule_id)]].filter(([, i]) => i.length);
    const bodies = folds.map(([label, items]) => { const b = el("div", { class: "cor-shut", style: "margin-top:var(--s3)" }, [el("p", { class: "t-subhead w6" }, label), list(items)]); return [label, b]; });
    const toggles = bodies.map(([label, b]) => { const t = el("button", { type: "button", class: "chip", "aria-pressed": "false", onClick: () => { const o = b.classList.toggle("cor-shut") === false; t.setAttribute("aria-pressed", String(o)); } }, label); return t; });
    return el("div", { class: "card cor-verdict", style: "flex-direction:column" }, [
      el("div", { style: "display:flex;gap:var(--s4);align-items:flex-start" }, [el("span", { class: `ic ${clean ? "ok" : "warn"}` }, ico(clean ? "check" : "warn", 20)), el("div", {}, [el("h2", { class: "t-title3", style: "margin:0" }, clean ? "No linked findings" : "Not assessed"),
        el("p", { class: "t-subhead c-2", style: "margin:6px 0 0" }, clean ? [`${plur(v.evaluated.length, "rule")} checked, none matched`, v.acts != null ? `${fmtN(v.acts)} dated acts` : null, v.span].filter(Boolean).join(" · ") : v.hasCoverage ? "No rule could be checked, so nothing was ruled out." : "This report has no Correlation Coverage record, so nothing was ruled out.")])]),
      toggles.length ? el("div", { class: "filters", style: "margin:var(--s4) 0 0" }, toggles) : null, ...bodies.map(([, b]) => b),
      v.pages.length ? el("div", { class: "filters no-print", style: "margin:var(--s4) 0 0" }, v.pages.map((p) => btn(`${p.label}`, "chev", () => app.go(`#/m/${encodeURIComponent(p.key.split("|")[0])}/${encodeURIComponent(p.label)}`)))) : null,
    ]);
  }

  // ---- checks: coverage + unlinked signals, behind one summary line ----
  function renderChecks() {
    clear(checksHost);
    const F = coverage?.Fields ?? {}, rules = parseRules(coverage);
    const stat = (k, v, f = String) => (ABSENT(v) ? null : el("div", {}, [el("span", {}, k), el("b", {}, f(v))]));
    const num = (v) => fmtN(Number(v));
    const body = el("div", { class: "cor-shut", style: "margin-top:var(--s4)" });
    if (!coverage) body.appendChild(el("p", { class: "t-subhead tone-warn" }, "No Correlation Coverage record is in this report. The engine writes one on every scan that collected anything, so this report predates the engine or nothing was collected."));
    else {
      body.append(el("p", { class: "t-subhead c-3", style: "margin-bottom:var(--s3)" }, "What the engine looked for, and why a rule found nothing. A rule that could not be evaluated is not the same as a clean result."),
        el("div", { class: "cor-stats" }, [stat("Facts observed", F.facts_observed, num), stat("Dated acts counted", F.dated_acts_counted, num), stat("Linked findings", F.linked_findings), stat("Unlinked signals", F.unlinked_signals), stat("Bursts", F.bursts), stat("Sub-artifacts projected", F.subartifacts_projected), stat("Latest dated record", F.reference_time_utc, fmtInstant)]));
      for (const [label, v] of [["Quiet hours (engine, machine's own zone)", F.quiet_hours_note], ["Listing", F.listing_note], ["Sub-artifacts the engine does not know", F.unknown_subartifacts]]) if (!ABSENT(v)) body.appendChild(el("p", { class: "t-subhead c-2", style: "margin:2px 0" }, [el("span", { class: "c-3" }, `${label}: `), String(v)]));
      body.appendChild(el("div", { class: "cor-tscroll", style: "margin-top:var(--s3)" }, el("table", { class: "cor-tbl" }, [el("thead", {}, el("tr", {}, ["Rule", "Found", "Status"].map((h) => el("th", {}, h)))), el("tbody", {}, rules.map((r) => el("tr", {}, [el("td", {}, [el("div", {}, r.name), el("code", {}, r.rule_id)]), el("td", { class: "num" }, String(r.found ?? 0)), el("td", { class: NOT_EVALUABLE.test(r.status) ? "tone-warn" : "" }, r.status)])))])));
    }
    if (unlinked) body.append(el("h4", { class: "t-subhead w6", style: "margin:var(--s6) 0 var(--s2)" }, unlinked.title), el("p", { class: "t-footnote c-3" }, `${unlinked.completeness}. ${unlinked.others.join(" ")}`),
      el("div", { class: "cor-tscroll", style: "margin-top:var(--s2)" }, el("table", { class: "cor-tbl" }, [el("thead", {}, el("tr", {}, ["Signal", "Item", "Source", "When", "Account"].map((h) => el("th", {}, h)))), el("tbody", {}, unlinked.steps.map((s) => el("tr", { class: "click", tabindex: "0", onClick: () => openStep(unlinked, s), onKeydown: (e) => e.key === "Enter" && openStep(unlinked, s) }, [el("td", {}, s.step), el("td", {}, el("code", {}, s.item ?? "—")), el("td", {}, s.sub_artifact), el("td", { class: "num" }, s.act_utc ? fmtInstant(s.act_utc) : "undated"), el("td", {}, s.account ?? "—")])))])));
    const btnEl = el("button", { type: "button", class: "cor-fold", "aria-expanded": "false", onClick: () => { const o = body.classList.toggle("cor-shut") === false; btnEl.setAttribute("aria-expanded", String(o)); } }, [ico("chev", 12), checksLine(coverage)]);
    checksHost.appendChild(el("div", { class: "card flat", style: "margin-top:var(--s5)" }, [btnEl, body]));
  }

  renderFilters(); renderMain(); renderChecks();
  if (model.buckets.length === 0) timeHost.append(sc.node, el("div", { class: "card" }, noDays));
  else timeHost.append(sc.node, cc.node, hc.node);
  if (noFindings) sc.node.remove();
  const redraw = () => { if (isAlive() && host.isConnected) { redrawTime(); } };
  requestAnimationFrame(() => requestAnimationFrame(redraw));
  let t; window.addEventListener("resize", () => { clearTimeout(t); t = setTimeout(redraw, 120); });
  // a finding asked for from the dashboard or machine summary via ?finding=
  const want = new URLSearchParams(location.hash.split("?")[1] ?? "").get("finding");
  if (want) showFinding(want);
}
