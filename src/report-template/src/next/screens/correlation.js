// Correlation: findings grouped by what the person was doing; a row opens the finding sheet. Network graph and checks sit behind a toggle and a line.
import { ct, el, clear, sevPill as pill, ico, emptyState, fmt, plural, TIER_RANK, TIER_LABEL, tipHide } from "./evkit.js";
import { parseFinding, checksLine, CORRELATION_MODULE } from "../../modules/correlation.js";
import { buildChain } from "../../modules/correlation-flow.js";
import { buildActivity } from "../../modules/correlation-activity.js";
import { parseRules, NOT_EVALUABLE } from "../../modules/correlation-summary.js";
import { buildVerdict } from "../../modules/correlation-verdict.js";
import { toLocal, hourOf, shortWhen, leaf, onAccount, ABSENT } from "../../modules/correlation-ui.js";
import { fmtInstantUtc, fmtInstantZone, fmtInstant, displayParts, fmtN } from "../../modules/dom.js";
import { sheet, menu } from "../shell/kit.js";
import { icon } from "../shell/icons.js";
import { subRoute } from "../shell/sidebar.js";
import { networkCard } from "./correlation-net.js";

const UNLINKED_RULE = "COR-UNLINKED-01";
// real triage_group -> card title; a group missing here gets its own card under its own name
const GROUP_TITLE = { Execution: "Programs and persistence", Internet: "Internet and downloads", Accounts: "Accounts and sign-ins", Hiding: "Hiding and cleanup", Matches: "Flagged-file matches", Removable: "Removable media and cloud", Crypto: "Crypto wallets and addresses" };
const groupTitle = (g) => GROUP_TITLE[g] ?? g;
const SHOW = 3;

export function mount(host, app, opts = {}) {
  let alive = true;
  clear(host);
  host.appendChild(el("div", { class: "card empty" }, "Reading the correlation records…"));
  app.allFacts().then((facts) => { if (alive) build(host, app, facts, opts.args?.[0]); }).catch((e) => { clear(host); host.appendChild(emptyState("Correlation could not be built.", String(e?.message ?? e))); });
  return { unmount() { alive = false; host._offPrint?.(); tipHide(); sheet.close(true); } };
}

function build(host, app, facts, routeId) {
  clear(host);
  const mine = facts.filter((f) => f.ModuleId === CORRELATION_MODULE);
  const head = (lead, right) => el("div", { class: "page-head" }, [el("div", {}, [el("h1", {}, "Correlation"), lead ? el("p", {}, lead) : null]), right ?? null]);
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
  const cited = new Map();
  for (const f of facts) { const refs = f.Fields?.finding_refs; if (!refs) continue; for (const r of String(refs).split(",")) { if (!cited.has(r)) cited.set(r, []); cited.get(r).push(f); } }
  const model = buildActivity(activityFacts);
  for (const f of [...findings, ...(unlinked ? [unlinked] : [])]) f.steps.forEach((s) => { s.lt = s.ms == null ? null : toLocal(s.ms); });
  const isQuiet = (s) => !!(model.quiet && s.lt != null && model.quiet[hourOf(s.lt)]);
  const accounts = [...new Set(findings.flatMap((f) => [...f.accounts, ...f.steps.map((s) => s.account).filter(Boolean)]))].sort();
  const noFindings = findings.length === 0;

  const state = { sel: null, sev: "all", groups: new Set(), acct: "all", open: new Set(), view: "findings", from: "", to: "", printNow: false };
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

  // ---- records ----
  const stepFact = (f, s) => {
    const rows = (cited.get(f.id) ?? []).filter((c) => c.ModuleId === s.module && c.SubArtifact === s.sub_artifact);
    const best = rows.filter((c) => Object.values(c.Fields ?? {}).some((v) => v != null && s.item && String(v).includes(leaf(s.item))));
    const real = (best.length ? best : rows)[0];
    if (real) return { fact: real, siblings: (best.length ? best : rows).slice(0, 12) };
    const F = { "What happened": s.step, When: s.act_utc ? s.act_utc : "no time recorded", Item: s.item, Process: s.process, "Launched by": s.parent, Account: s.account, "Records merged into this step": s.record_count > 1 ? s.record_count : null, Signal: s.signal, "Joined on": s.join_key ? `${s.join_key} = ${s.join_value ?? ""}` : null, "Time kind": s.time_kind, Finding: f.title, "Source": `${moduleName(s.module)} › ${s.sub_artifact}`, Note: "This step's own record is not in this report's islands (the volume budget keeps cited rows, so this usually means a derived step); every field the engine used is copied here." };
    return { fact: { ModuleId: s.module, SubArtifact: s.sub_artifact, Classification: "ThreatAnomaly", Severity: f.fact.Severity, Fields: Object.fromEntries(Object.entries(F).filter(([, v]) => v != null && v !== "")) }, siblings: [] };
  };
  const openStep = (f, s) => { const { fact, siblings } = stepFact(f, s); app.openRecord(fact, { title: s.step, siblings }); };

  // ---- finding sheet ----
  const chainOf = (f) => [...new Set(f.steps.map((s) => s.sub_artifact))];
  const sourcesOf = (f) => new Set(f.steps.map((s) => s.sub_artifact)).size;
  const critKind = (f) => (f.fact.Severity === "CriticalFde" ? "fde" : f.fact.Severity === "CriticalIoc" ? "ioc" : null);
  const joins = (f) => [...new Set(f.steps.filter((s) => s.join_key).map((s) => s.join_key))].join(", ");
  // the records whose finding_refs cite this finding, one button per source artifact (as main's "Cited records")
  function citedBy(f) {
    const rows = cited.get(f.id) ?? [];
    if (!rows.length) return null;
    const by = new Map();
    for (const r of rows) { const k = `${r.ModuleId}|${r.SubArtifact}`; if (!by.has(k)) by.set(k, []); by.get(k).push(r); }
    return [el("h3", { class: "sheet-h" }, `Cited by ${fmt(rows.length)} record${rows.length === 1 ? "" : "s"}`),
      el("div", { class: "inset t-subhead" }, [...by].map(([, rs]) => el("div", { class: "inset-row" }, el("button", { type: "button", class: "link", onClick: () => app.openRecord(rs[0], { title: rs[0].SubArtifact, siblings: rs.slice(0, 50) }) }, `${moduleName(rs[0].ModuleId)} › ${rs[0].SubArtifact} (${fmt(rs.length)})`))))];
  }
  // print: the sheet body inline, so an exhibit carries steps, evidence and other explanations
  function printBody(f) {
    return el("div", { class: "print-only", style: "padding:0 12px 12px" }, [
      f.evidence.length ? el("p", { class: "t-subhead c-2" }, ["What the evidence says: ", f.evidence[0]]) : null,
      el("p", { class: "t-subhead" }, `Connects: ${chainOf(f).join(" → ")}${joins(f) ? `. Joined on ${joins(f)}` : ""}`),
      el("ol", {}, f.steps.map((s) => el("li", { class: "t-subhead" }, `${s.act_utc ? fmtInstant(s.act_utc) : "no time recorded"}  ${s.step}${s.item && s.item !== "-" ? `: ${s.item}` : ""}${s.record_count > 1 ? ` (${s.record_count} records merged)` : ""}  [${moduleName(s.module)} › ${s.sub_artifact}${s.account ? `, ${s.account}` : ""}]`))),
      f.others.length ? el("div", { class: "t-subhead" }, [el("b", {}, "Other explanations to rule out"), ...f.others.map((o) => el("div", {}, o))]) : null,
      el("p", { class: "t-footnote c-3" }, `${f.label} · ${f.id}`)].filter(Boolean));
  }
  function openFinding(f) {
    state.sel = f.id;
    const top = f.steps.find((s) => app.index.get(s.module)?.has(s.sub_artifact)) ?? null;
    const when = f.first ? `${fmtInstantUtc(f.first)}, ${fmtInstantZone(f.first)}` : "No time recorded";
    sheet.open({ label: f.title, title: niceTitle(f), sub: `${when}. Account: ${f.accounts.join(", ") || "not recorded"}`,
      body: [
        el("div", { class: "sheet-meta" }, [pill(critKind(f) ? f.fact : f.tier), el("span", { class: "t-footnote c-3" }, `${plural(f.steps.length, "step")}, ${plural(sourcesOf(f), "source")} · ${f.completeness}`)]),
        f.evidence.length ? [el("h3", { class: "sheet-h" }, "What the evidence says"), el("p", { class: "t-body c-2 sheet-p" }, f.evidence[0])] : null,
        el("h3", { class: "sheet-h" }, "How the artifacts connect"),
        el("div", { class: "inset t-subhead" }, [el("b", {}, chainOf(f).join(" → ")), joins(f) ? el("div", { class: "c-3" }, `Joined on ${joins(f)}`) : null]),
        el("h3", { class: "sheet-h" }, "What happened, in order"),
        el("ol", { class: "steps" }, f.steps.map((s) => el("li", { class: s.signal ? "sig" : "" }, [el("span", { class: "node" }), el("div", {}, [
          el("div", { class: "step-top" }, [el("b", { class: "t-body w6" }, s.step), el("span", { class: "t-subhead c-3 num" }, s.act_utc ? fmtInstant(s.act_utc) : "no time recorded")]),
          el("div", { class: "t-subhead c-2", style: "word-break:break-word" }, [s.item && s.item !== "-" ? s.item : null, s.record_count > 1 ? `  (${s.record_count} records merged)` : null, isQuiet(s) ? "  · unusual hour for this machine" : null]),
          el("div", { class: "step-src t-footnote" }, [el("button", { type: "button", class: "link", onClick: () => openStep(f, s), "aria-label": `Open record for ${s.step}` }, `${moduleName(s.module)} › ${s.sub_artifact}`), s.account ? el("span", { class: "c-3" }, `Account: ${s.account}`) : null, s.signal ? el("span", { class: "chip chip-sm" }, s.signal) : null])])]))),
        f.others.length ? [el("h3", { class: "sheet-h" }, "Other explanations to rule out"), el("div", { class: "inset t-subhead c-2" }, f.others.map((o) => el("div", { class: "inset-row" }, o)))] : null,
        citedBy(f),
        el("p", { class: "t-footnote c-3", style: "margin:var(--s6) 0 0" }, `${f.label} · ${f.id}${f.ruleSource ? ` · Rule source: HQ pack ${f.ruleSource.replace(/^hq-pack:/, "")}` : ""}`),
      ].flat().filter(Boolean),
      foot: [el("button", { type: "button", class: "btn grow", onClick: () => { sheet.close(true); app.go(`#/search/${encodeURIComponent(f.id)}`); } }, "Open in Filter Search"),
        el("button", { type: "button", class: "btn primary grow", onClick: () => { sheet.close(true); app.go(`#/story/${encodeURIComponent(f.id)}`); } }, ["Show in Story", ico("chev", 14)]),
        top ? el("button", { type: "button", class: "btn grow", onClick: () => { sheet.close(true); app.go(subRoute(top.module, top.sub_artifact)); } }, `Open ${top.sub_artifact}`) : null].filter(Boolean),
      onClose: () => { state.sel = null; } });
  }

  // ---- layout ----
  const filtersHost = el("div", {}), mainHost = el("div", {}), allHost = el("div", {}), checksHost = el("div", {});
  const headHost = el("div", {});
  const renderHead = () => { clear(headHost); headHost.append(head(noFindings ? "No rule linked two or more records into one act on this scan. With no linked findings there is no chain to draw." : `${fmt(findings.length)} findings link two or more artifacts into one thing a person did. Select one to see how its records connect.`)); };
  host.append(headHost, filtersHost, mainHost, allHost, checksHost);
  const cx = { state, findings, byId, visible, moduleName, openStep, isQuiet, stepOn: (s) => (!state.from && !state.to) || dayOk(s), select: () => {}, showFinding: (id) => { const r = mainHost.querySelector(`[data-fid="${CSS.escape(id)}"]`); if (r) { expand(byId.get(id), r); r.scrollIntoView({ block: "center" }); } } };
  // one finding open at a time, in place under its row: flow strip first, graph on the switch
  let openId = null, openPanel = null;
  function collapse() { if (!openPanel) return; tipHide(); openPanel.node.remove(); openPanel.row?.setAttribute("aria-expanded", "false"); openPanel = null; openId = null; }
  function expand(f, rowEl) {
    collapse(); openId = f.id;
    const one = { ...cx, state: { sel: f.id } }, card = networkCard(one, { single: true, id: f.id });
    const node = el("div", { class: "fpanel" }, [card.node, el("div", { class: "fpanel-foot no-print" }, [el("button", { type: "button", class: "btn", onClick: () => openFinding(f) }, ["Open details", ico("chev", 14)]), el("span", { class: "t-footnote c-3" }, "Esc closes this.")])]);
    rowEl.closest(".fitem").appendChild(node); rowEl.setAttribute("aria-expanded", "true");
    openPanel = { node, row: rowEl, card }; requestAnimationFrame(() => card.show());
  }
  const toggle = (f, rowEl) => (openId === f.id ? collapse() : expand(f, rowEl));
  document.addEventListener("keydown", escClose); host._offEsc = () => document.removeEventListener("keydown", escClose);
  function escClose(e) { if (e.key === "Escape" && openPanel && !e.defaultPrevented && !openPanel.node.querySelector(".ev-expanded")) { const r = openPanel.row; collapse(); r?.focus(); } }
  function refilter() { if (openId && !visible(byId.get(openId))) collapse(); renderFilters(); renderMain(); }

  // ---- filters ----
  const keep = (sel) => requestAnimationFrame(() => filtersHost.querySelector(sel)?.focus());
  function renderFilters() {
    clear(filtersHost);
    if (noFindings) return;
    const shown = findings.filter(visible).length, base = findings.filter((f) => pass(f, "sev"));
    const tiers = ["critical", "high", "medium", "low"].filter((t) => findings.some((f) => f.tier === t));
    const segBtn = (k, label, n, dot) => el("button", { type: "button", "data-sev": k, "aria-pressed": String(state.sev === k), onClick: () => { state.sev = k; refilter(); keep(`[data-sev="${k}"]`); } }, [dot ? el("i", { class: `sevdot ${dot}`, "aria-hidden": "true" }) : null, `${label} `, el("span", { class: "n" }, fmt(n))]);
    const sevSeg = el("div", { class: "seg", role: "group", "aria-label": "Severity" }, [segBtn("all", "All", base.length), ...tiers.map((t) => segBtn(t, TIER_LABEL[t], base.filter((f) => f.tier === t).length, t))]);
    const acct = el("button", { type: "button", class: "chip", "aria-haspopup": "menu", "aria-pressed": String(state.acct !== "all"), onClick: (e) => menu(e.currentTarget, [["Any account", () => { state.acct = "all"; refilter(); }, state.acct === "all"], ...accounts.map((a) => [a, () => { state.acct = a; refilter(); }, state.acct === a])]) }, [icon("user"), `Account: ${state.acct === "all" ? "any" : state.acct}`, icon("chevron")]);
    const groups = orderedGroups().filter((g) => findings.some((f) => f.group === g));
    const gchips = groups.map((g) => el("button", { type: "button", class: "chip", "data-g": g, "aria-pressed": String(state.groups.has(g)), onClick: () => { state.groups.has(g) ? state.groups.delete(g) : state.groups.add(g); refilter(); keep(`[data-g="${CSS.escape(g)}"]`); } }, [groupTitle(g), el("span", { class: "n c-3" }, fmt(findings.filter((f) => pass(f, "groups") && f.group === g).length))]));
    const dIn = (key, label) => el("input", { type: "date", class: "ev-input", "aria-label": label, title: label, value: state[key], min: allDays[0], max: allDays.at(-1), style: "width:auto;padding:4px 8px", onChange: (e) => { state[key] = e.target.value; refilter(); keep(`[aria-label="${label}"]`); } });
    const range = allDays.length ? el("span", { class: "flex gap2 no-print", style: "align-items:center" }, [dIn("from", "From date"), el("span", { class: "c-3 t-subhead" }, "to"), dIn("to", "To date")]) : null;
    filtersHost.append(el("div", { class: "filters", style: "margin-bottom:var(--s3)" }, [sevSeg, accounts.length > 1 ? acct : null, range, filtersActive() ? el("button", { type: "button", class: "btn ghost", onClick: clearFilters }, "Clear filters") : null, el("span", { style: "flex:1" }), el("span", { class: "t-subhead c-3 num", "aria-live": "polite" }, `Showing ${fmt(shown)} of ${fmt(findings.length)}, most severe first`)]),
      el("div", { class: "filters" }, gchips));
  }
  const orderedGroups = () => [...Object.keys(GROUP_TITLE), ...new Set(findings.map((f) => f.group).filter((g) => g && !GROUP_TITLE[g]))];

  // ---- cards ----
  function renderMain() {
    const keep = openId; openPanel = null; openId = null; clear(mainHost);
    if (noFindings) { mainHost.appendChild(verdictCard()); return; }
    const shown = findings.filter(visible);
    if (!shown.length) { mainHost.appendChild(el("div", { class: "card empty" }, ["No findings match these filters. ", el("button", { class: "link", onClick: clearFilters }, "Clear filters")])); return; }
    const stack = el("div", { class: "stack gap5" });
    for (const g of orderedGroups()) {
      const list = shown.filter((f) => f.group === g);
      if (!list.length) continue;
      const more = !state.open.has(g) && list.length > SHOW && !filtersActive() && !printing();
      const vis = more ? list.slice(0, SHOW) : list, hi = list.filter((x) => x.tier === "high" || x.tier === "critical").length;
      stack.appendChild(el("section", { class: "card gcard", "aria-label": groupTitle(g) }, [
        el("div", { class: "ghead" }, [el("h3", { class: "t-title3", style: "margin:0" }, groupTitle(g)), el("span", { class: "c-3 t-subhead num" }, `${plural(list.length, "finding")}${hi ? `, ${hi} High or Critical` : ""}`)]),
        el("div", {}, vis.map((f) => el("div", { class: "fitem" }, printing() ? [row(f), printBody(f)] : [row(f)]))),
        more ? el("div", { style: "padding:4px 12px" }, el("button", { type: "button", class: "btn ghost", onClick: () => { state.open.add(g); renderMain(); } }, [`Show ${list.length - SHOW} more`, ico("chevD", 14)])) : null]));
    }
    mainHost.appendChild(stack);
    const again = keep && mainHost.querySelector(`[data-fid="${CSS.escape(keep)}"]`); if (again && !printing()) expand(byId.get(keep), again);
  }
  const esc = (x) => x.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const niceTitle = (f) => { let t = f.title.replace(/^Linked activity:\s*/i, "").replace(/\s*\(account not recorded\)\s*$/i, ""); for (const a of f.accounts) t = t.replace(new RegExp(`\\s*\\(${esc(a)}\\)\\s*$`, "i"), ""); return t || f.title; };
  const acctText = (f) => (f.accounts.length ? f.accounts.slice(0, 2).join(", ") + (f.accounts.length > 2 ? ` +${f.accounts.length - 2}` : "") : "not recorded");
  function row(f) {
    const [day, ...tm] = f.first ? shortWhen(Date.parse(f.first)).split(" ") : [];
    const ch = chainOf(f), chain = ch.length > 4 ? `${ch.slice(0, 4).join(" → ")} → +${ch.length - 4} more` : ch.join(" → ");
    return el("button", { type: "button", class: "frow", "data-fid": f.id, "aria-expanded": "false", "aria-label": `${f.title}, ${TIER_LABEL[f.tier]}. Show how its records connect.`, onClick: (e) => toggle(f, e.currentTarget) }, [
      el("span", { class: "ftime" }, f.first ? [tm.at(-1), el("small", {}, `${day} ${tm.slice(0, -1).join(" ")}`)] : "No time"),
      el("span", { class: "gly" }, el("i", { class: `sevdot ${f.tier}`, title: TIER_LABEL[f.tier] })),
      el("span", { class: "ftxt", style: "min-width:0" }, [el("span", { class: "ftitle", title: f.title }, niceTitle(f)), el("span", { class: "fchain", title: ch.join(" → ") }, [el("b", {}, chain), ` · ${plural(f.steps.length, "step")}, ${plural(sourcesOf(f), "source")}`])]),
      el("span", { class: "fact", title: f.accounts.join(", ") }, acctText(f)),
      el("span", { class: "chev" }, ico("chev", 14))]);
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

  // ---- checks: one line that opens the full list ----
  function renderChecks() {
    clear(checksHost);
    const F = coverage?.Fields ?? {}, rules = parseRules(coverage);
    const kv = (k, v) => (ABSENT(v) ? null : el("div", { class: "kv" }, [el("span", { class: "k" }, k), el("span", { class: "v" }, String(v))]));
    const open = () => sheet.open({ title: "What the engine checked", sub: coverage ? checksLine(coverage) : "No Correlation Coverage record", body: !coverage ? el("p", { class: "t-subhead c-2" }, "This report has no Correlation Coverage record, so nothing was ruled out.") : [
      el("div", {}, [kv("Facts observed", F.facts_observed == null ? null : fmtN(Number(F.facts_observed))), kv("Dated acts counted", F.dated_acts_counted == null ? null : fmtN(Number(F.dated_acts_counted))), kv("Linked findings", F.linked_findings), kv("Unlinked signals", F.unlinked_signals), kv("Latest dated record", F.reference_time_utc ? fmtInstantZone(F.reference_time_utc) : null)]),
      el("h3", { class: "sheet-h" }, "Rules"),
      el("div", {}, rules.map((r) => el("div", { class: "kv" }, [el("span", { class: "k" }, r.name), el("span", { class: "v", style: NOT_EVALUABLE.test(r.status) ? "color:var(--sev-medium)" : "" }, [`${r.found ?? 0} found`, el("small", {}, r.status)])]))),
      unlinked ? [el("h3", { class: "sheet-h" }, unlinked.title), el("div", {}, unlinked.steps.slice(0, 60).map((s) => el("button", { type: "button", class: "kv", onClick: () => openStep(unlinked, s) }, [el("span", { class: "k" }, s.step), el("span", { class: "v" }, [s.item ?? "—", el("small", {}, `${s.sub_artifact} · ${s.act_utc ? fmtInstant(s.act_utc) : "undated"}`)])])))] : null].flat().filter(Boolean) });
    checksHost.appendChild(el("div", { class: "footline" }, el("button", { type: "button", class: "link", style: "display:inline-flex;align-items:center;gap:6px", onClick: open }, [el("span", { title: checksLine(coverage) }, checksLine(coverage)), ico("chev", 12)])));
  }

  // print: every finding with its steps inline, then restore the screen layout
  const pb = () => { state.printNow = true; collapse(); renderMain(); }, pa = () => { state.printNow = false; renderMain(); };
  host._offPrint?.(); window.addEventListener("beforeprint", pb); window.addEventListener("afterprint", pa);
  host._offPrint = () => { host._offEsc?.(); window.removeEventListener("beforeprint", pb); window.removeEventListener("afterprint", pa); };
  // main's Graph tab, kept as a secondary card: every finding's chain in one network, built on first open
  if (!noFindings) {
    let all = null;
    const t = el("button", { type: "button", class: "btn ghost", "aria-expanded": "false", onClick: () => {
      if (!all) { const cxa = { ...cx, state: { sel: null }, select: (id) => { cxa.state.sel = id; all.refresh(); } }; all = networkCard(cxa, { graphOnly: true }); allHost.appendChild(all.node); all.show(); t.setAttribute("aria-expanded", "true"); t.firstChild.textContent = "Hide the graph of all chains"; return; }
      const open = all.node.hidden; all.node.hidden = !open; t.setAttribute("aria-expanded", String(open)); t.firstChild.textContent = open ? "Hide the graph of all chains" : "Show all chains in one graph"; if (open) all.show(); else all.hide();
    } }, ["Show all chains in one graph"]);
    allHost.append(el("div", { class: "no-print", style: "margin-top:var(--s5)" }, t));
  }
  renderHead(); renderFilters(); renderMain(); renderChecks();
  // a finding asked for as #/correlation/<id> (router args) or the older ?finding= form
  const want = routeId || new URLSearchParams(location.hash.split("?")[1] ?? "").get("finding");
  const w = want && byId.get(want);
  if (w) requestAnimationFrame(() => { const r = mainHost.querySelector(`[data-fid="${CSS.escape(want)}"]`); if (r) { expand(w, r); r.scrollIntoView({ block: "center" }); } });
}
