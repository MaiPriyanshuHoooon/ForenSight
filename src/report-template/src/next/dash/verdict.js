// The Triage Assessment card: a hero (assessment word, counting score, Key Findings, assessment-area meters) and the panels behind them.
import { el, fmtN } from "../../modules/dom.js";
import { parseVerdict, reasonDetail, shortGap, shortNote, headingFor, indicatorHeading, cleanTitle, flagKind, hitDetail, groupCited, FLAG_SUBS } from "../../modules/verdict-hero.js";
import { sv } from "../shell/icons.js";
import { tip, sheet, landOn } from "../shell/kit.js";
import { cleanText } from "../shell/text.js";
import { countUp } from "../shell/motion.js";
import { matchText, objectName } from "../../modules/correlation-display.js";
import { moduleLabel, displayName } from "../shell/names.js";
import { subRoute } from "../shell/sidebar.js";
import { buildCards } from "../screens/correlation-cards.js";

const plural = (n, one, many = `${one}s`) => `${fmtN(n)} ${n === 1 ? one : many}`;
const TIER = { SEIZE: "Seize", REVIEW: "Review on scene", LOW: "Low priority", UNKNOWN: "Unrecognised" };
const KF_MAX = 6;
const tierVar = (V) => (V.tier === "SEIZE" ? "var(--sev-critical)" : V.tier === "REVIEW" ? "var(--sev-medium)" : V.tier === "LOW" ? "var(--sev-low)" : "var(--label-3)");
const h4 = (t) => el("h4", {}, t);
const fieldOf = (f, keys) => { for (const k of keys) { const v = f.Fields?.[k]; if (v != null && v !== "" && v !== "None") return String(v); } return ""; };
/** Finding id -> the finding's fields (title, rule_id, steps), from the Correlated Finding facts. */
export const findingMap = (facts) => new Map((facts ?? []).filter((f) => f.SubArtifact === "Correlated Finding" && f.Fields?.finding_id).map((f) => [f.Fields.finding_id, f.Fields]));
// the first "C2" a panel prints is spelled out once
const c2Once = () => { let done = false; return (t) => (done ? t : String(t).replace(/\bC2\b/, () => { done = true; return "Command-and-Control (C2)"; })); };

/** Everything the panels look up: findings by id, matched artifacts by finding, artifacts by module and type. */
export function makeCtx(app, V, facts) {
  const byId = findingMap(facts), hits = new Map(), idx = new Map();
  for (const f of facts ?? []) {
    const k = `${f.ModuleId}|${f.SubArtifact}`; (idx.get(k) ?? idx.set(k, []).get(k)).push(f);
    if (f.ModuleId === "analyzers.keywordhash" && FLAG_SUBS.has(f.SubArtifact)) { for (const id of String(f.Fields?.finding_refs ?? "").split(",")) if (id && !hits.has(id)) hits.set(id, f); if (!hits.has(`${f.SubArtifact}|${f.Fields?.path}`)) hits.set(`${f.SubArtifact}|${f.Fields?.path}`, f); }
  }
  const hitOf = (id, kind) => hits.get(id) ?? (kind ? hits.get(`${kind.sub}|${kind.path}`) : null) ?? null;
  // the artifact a cited text came from: a field equal to the text, or starting with it (cited texts are cut short)
  const findFact = (module, sub, text) => { const t = text.toLowerCase(); for (const f of idx.get(`${module}|${sub}`) ?? []) for (const v of Object.values(f.Fields ?? {})) if (typeof v === "string") { const x = v.trim().toLowerCase(); if (x === t || (t.length >= 8 && x.startsWith(t))) return f; } return null; };
  return { app, V, facts: facts ?? [], byId, hitOf, findFact };
}

const detailOf = (ctx, id, ids, rows) => reasonDetail(ctx.V, { reason_id: id, finding_ids: ids, rows }, ctx.byId, ctx.hitOf);
const headingOf = (ctx, id, fallback, ids) => headingFor(id, fallback, ids, ctx.byId);
// the merged Correlated Findings card an id belongs to; its summary is the page's own wording
const cardOf = (ctx, id) => buildCards(ctx.facts).byId.get(id) ?? null;
const findingLabel = (ctx, id) => { const c = cardOf(ctx, id); if (c?.d?.summary) return c.d.summary; const F = ctx.byId.get(id), k = flagKind(F); return k ? `${k.action} Matches ${k.list}: ${hitDetail(k, ctx.hitOf(id, k))}` : F?.title ? cleanText(cleanTitle(F.title)) : "Open Finding"; };
const findingBtn = (ctx, id) => el("button", { type: "button", class: "cited-row link-row", title: "Open this finding", onClick: () => { sheet.close(true); ctx.app.go(`#/correlation/${encodeURIComponent(cardOf(ctx, id)?.id ?? id)}`); } }, findingLabel(ctx, id));

// polls for a table row holding the text after a page change, then lands on it
function landRow(text) { let n = 0; const iv = setInterval(() => { const row = [...document.querySelectorAll("tbody tr")].find((r) => r.textContent.includes(text)); if (row) { clearInterval(iv); landOn(row); } else if (++n > 25) clearInterval(iv); }, 200); }
/** Opens an artifact from a panel: the panel closes and the artifact's Back reopens it at the same place. */
const openFrom = (ctx, f) => { const back = sheet.save(); sheet.close(true); ctx.app.openRecord(f, { title: f.SubArtifact, onBack: back }); };
/** What opening one cited value does (its artifact, or its page with the row landed on), or null when it cannot be opened. */
function citedGo(ctx, g, text) {
  const f = ctx.findFact(g.module, g.sub, text), page = !f && ctx.app.index?.get(g.module)?.has(g.sub);
  if (f) return () => openFrom(ctx, f);
  return page ? () => { sheet.close(true); ctx.app.go(subRoute(g.module, g.sub)); landRow(text); } : null;
}
/** Why an artifact was flagged, from the analyzer's own signals; the internal field name is dropped. */
const whyOf = (f) => { const s = String(f?.Fields?.signals ?? "").replace(/ \(field '[^']*'\)/g, ""); return s ? cleanText(`Reason: ${s}`) : ""; };
/** One cited value as a full-width row; a link when the artifact (or its page) can be opened. */
function citedRow(ctx, g, text) {
  const go = citedGo(ctx, g, text), cls = "cited-row", why = whyOf(ctx.findFact(g.module, g.sub, text));
  const body = why ? [el("span", { style: "display:block" }, cleanText(text)), el("span", { class: "c-3 t-footnote", style: "display:block" }, why)] : cleanText(text);
  return go ? el("button", { type: "button", class: `${cls} link-row`, title: "Open this artifact", onClick: go }, body) : el("div", { class: cls }, body);
}
/** Example Artifacts: the cited values grouped by module and artifact type, each value once. */
function citedBlocks(ctx, ind) {
  const g0 = groupCited(ind?.cited), seen = new Set();
  // one row per artifact across every group
  const groups = g0.groups.map((g) => ({ ...g, items: g.items.filter((t) => { const k = cleanText(t).toLowerCase(); return !seen.has(k) && seen.add(k); }) })).filter((g) => g.items.length), total = seen.size;
  return groups.length ? [h4(`Example Artifacts (${fmtN(total)})`), ...groups.map((g) => el("div", { class: "cited-g" }, [el("div", { class: "cited-h" }, `${moduleLabel(g.module)} \u203a ${displayName(g.sub)}`), ...g.items.map((t) => citedRow(ctx, g, t))]))] : [];
}

const MATCH_KIND = { "Keyword Hit": "Keyword", "Hash Match": "Hash", "YARA Hit": "YARA", "Regex Hit": "Pattern" };
/** The real fact behind a matched-file finding, read from the matched artifact's fields: "sync-notes.txt \u2014 matched keyword 'x' on list y". */
function evidenceOf(ctx, id) {
  const k = flagKind(ctx.byId.get(id)); if (!k) return null;
  const hit = ctx.hitOf(id, k), m = matchText(MATCH_KIND[k.sub], hit?.Fields);
  return { text: cleanText(`${objectName(hit?.Fields?.path ?? k.path)} \u2014 ${m.charAt(0).toLowerCase()}${m.slice(1)}`), hit };
}

/** The view behind one reason or one criterion: the evidence first, then each linked finding once, then the artifacts it was found in. */
function indicatorView(ctx, ind, { t = (x) => x } = {}) {
  const all = [...new Set(ind?.finding_ids ?? [])], seen = new Set(), ids = [], lead = new Map();
  for (const id of all) { const key = cardOf(ctx, id)?.id ?? findingLabel(ctx, id); if (seen.has(key)) continue; seen.add(key); ids.push(id); const e = evidenceOf(ctx, id); if (e && !lead.has(e.text)) lead.set(e.text, e); }
  const shown = ids.slice(0, 10), more = ids.length - shown.length;
  const evidence = [...lead.values()].map((e) => (e.hit ? el("button", { type: "button", class: "cited-row link-row ev-lead", title: "Open this artifact", onClick: () => openFrom(ctx, e.hit) }, e.text) : el("div", { class: "cited-row ev-lead" }, e.text)));
  return { title: t(headingOf(ctx, ind.id, ind.label, ind.finding_ids)), sub: evidence.length || ids.length ? null : detailOf(ctx, ind.id, ind.finding_ids, ind.rows) || null, body: [
    ...(evidence.length ? [el("div", { class: "cited-g" }, evidence)] : []),
    ...(shown.length ? [h4("Correlated Findings"), el("div", { class: "cited-g" }, shown.map((id) => findingBtn(ctx, id))), more > 0 ? el("p", { class: "t-subhead c-3" }, `+${fmtN(more)} more in Correlated Findings`) : null] : []),
    ...citedBlocks(ctx, ind)] };
}
const indOf = (V, id) => V.lenses.flatMap((l) => l.indicators.map((x) => ({ x, l }))).find((p) => p.x.id === id);

const underName = (x) => (x.superseded_by ? `0 (counted under ${indicatorHeading(x.superseded_by)})` : `+${x.pts}`);
/** An area's criteria: each indicator is a row that pushes its detail view (superseded ones too); notes and caps stay plain lines. */
function criteriaRows(ctx, l, t = (x) => x) {
  const note = shortNote(l.state_note, moduleLabel);
  const row = (a, b) => el("div", { class: "inset-row", style: "display:flex;justify-content:space-between;gap:16px" }, [el("span", { class: "c-2" }, a), b ? el("b", { class: "num w6" }, b) : null]);
  if (l.state === "unassessed") return el("div", { class: "inset t-subhead" }, row(t(`Not assessed${note ? `: ${note}` : ""}`)));
  const rows = l.indicators.length ? l.indicators.map((x) => { const d = detailOf(ctx, x.id, x.finding_ids, x.rows);
    return el("button", { type: "button", class: "inset-row crit-row", "data-ind": x.id, onClick: () => sheet.push(indicatorView(ctx, x, { t })) }, [el("span", { style: "min-width:0" }, [el("span", { class: "c-2", style: "display:block" }, t(headingOf(ctx, x.id, x.label, x.finding_ids))), d ? el("span", { class: "c-3 t-footnote", style: "display:block;word-break:break-word" }, d) : null]), el("b", { class: "num w6" }, underName(x))]); }) : [row("No indicators found", "0")];
  if (l.raw > l.score) rows.push(row("Capped", `Raw ${l.raw}, capped at 20`));
  if (l.state === "partial") rows.push(row(t(`Partly assessed${note ? `: ${note}` : ""}`)));
  return el("div", { class: "inset t-subhead" }, rows);
}
const lensTip = (l) => ({ title: l.state === "unassessed" ? `${l.name}: not assessed` : `${l.name}: ${l.score}`, rows: l.indicators.length ? l.indicators.map((x) => [x.label, x.superseded_by ? "0" : `+${x.pts}`]) : [[l.state === "unassessed" ? "Not assessed" : "No indicators found", ""]] });

function lensSheet(ctx, l) {
  sheet.open({ title: `${l.name}: ${l.state === "unassessed" ? "not assessed" : l.score}`, sub: shortNote(l.state_note, moduleLabel) || "Each area is capped at 20 points.", body: [h4("Criteria"), criteriaRows(ctx, l)] });
}

/** The ordered list shared by the card and the panel: Critical encryption and live-indicator facts first, then every reason by points. */
export function reasonItems(ctx) {
  const { app, V, facts } = ctx, out = [];
  for (const f of facts) {
    if (f.Severity === "CriticalFde") out.push({ tier: "critical", heading: "Full-Disk Encryption Active", detail: [fieldOf(f, ["os_provider"]) || "Encryption", fieldOf(f, ["volume"])].filter(Boolean).join(" on "), open: () => { const back = sheet.save(); sheet.close(true); app.openRecord(f, { title: f.SubArtifact, onBack: back }); } });
    else if (f.Severity === "CriticalIoc") { const a = fieldOf(f, ["remote_address"]), p = fieldOf(f, ["process_name"]); out.push({ tier: "critical", heading: cleanText(f.SubArtifact), detail: a ? `${a}${p ? ` (${p})` : ""}` : cleanText(fieldOf(f, ["process_name", "path", "matchedValue", "signature"]).replace(/^.*[\\/]/, "")), open: () => { const back = sheet.save(); sheet.close(true); app.openRecord(f, { title: f.SubArtifact, onBack: back }); } }); }
  }
  const ranked = V.reasons.map((r, i) => [r, i]).sort((a, b) => b[0].pts - a[0].pts || a[1] - b[1]);
  for (const [r] of ranked) {
    const p = indOf(V, r.reason_id), ind = p?.x ?? { id: r.reason_id, label: r.heading, finding_ids: r.finding_ids, rows: null, cited: [] };
    out.push({ id: r.reason_id, tier: r.class === "H" ? "critical" : r.class === "A" ? "high" : "medium", heading: headingOf(ctx, r.reason_id, r.heading, r.finding_ids), detail: detailOf(ctx, r.reason_id, r.finding_ids, ind.rows), pts: r.pts, view: (t) => indicatorView(ctx, { ...ind, finding_ids: ind.finding_ids?.length ? ind.finding_ids : r.finding_ids }, { t }), open: () => sheet.open(indicatorView(ctx, ind)) });
  }
  return out;
}

function decidedSheet(ctx, notExamined, focus) {
  const { V } = ctx, t = c2Once(), sub = [`Score ${V.score} of 100`, V.override ? "Live indicator match" : V.seizeMatch ? "Indicator match" : null].filter(Boolean).join(" · ");
  const areas = V.lenses.flatMap((l) => [el("div", { class: "sheet-area" }, [el("span", {}, t(l.name)), el("span", { class: "num c-3" }, l.state === "unassessed" ? "not assessed" : `${l.score} of 20${l.raw > l.score ? ", capped" : ""}`)]), criteriaRows(ctx, l, t)]);
  const gaps = el("div", { class: "inset t-subhead", "data-gaps": "" }, notExamined.map((x) => el("div", { class: "inset-row c-2" }, t(cleanText(x)))));
  const s = sheet.open({ title: "How the Assessment Was Reached", sub, body: [
    h4("Assessment Areas"), ...areas,
    notExamined.length ? h4("Not Examined") : null, notExamined.length ? gaps : null] });
  if (focus === "gaps" && notExamined.length) setTimeout(() => landOn(s.querySelector("[data-gaps]")), 380);
  if (focus?.ind) setTimeout(() => landOn(s.querySelector(`[data-ind="${CSS.escape(focus.ind)}"]`)), 380);
}

const scoreUp = (node, to, arc) => countUp(to, (v) => { node.textContent = String(Math.round(v)); arc.setAttribute("stroke-dasharray", `${Math.max(0, v)} 100`); arc.style.opacity = v > 0 ? "1" : "0"; });

/** A semicircle dial of the 0 to 100 score; the arc is the verdict colour, the number sits inside it. */
function gauge(score, col, num) {
  const d = "M 12 84 A 68 68 0 0 1 148 84", arc = sv("path", { d, pathLength: 100, fill: "none", stroke: col, "stroke-width": 11, "stroke-linecap": "round", "stroke-dasharray": `${score} 100`, class: "gauge-arc" });
  return { arc, node: el("div", { class: "gauge", role: "img", "aria-label": `Score ${score} of 100` }, [
    sv("svg", { viewBox: "0 0 160 92", "aria-hidden": "true" }, [sv("path", { d, pathLength: 100, fill: "none", class: "gauge-track", "stroke-width": 11, "stroke-linecap": "round" }), arc]),
    el("div", { class: "gauge-n" }, [num, el("span", { class: "c-3" }, "of 100")])]) };
}

/** A phone scan has no triage verdict (the analyzer does not score phones): the same hero, the verdict slot says so, the meters carry the analyzers' real counts. c: { device, critical, findings, meters: [{ name, n, of, tier, go }], line, check } */
function noVerdictHero(app, c) {
  const lenses = el("div", { class: "stack gap5" }, c.meters.map((m) => el("button", { type: "button", class: "lens", "aria-label": `${m.name}: ${fmtN(m.n)}`, onClick: () => app.go(m.go) }, [
    el("span", { class: "t-subhead w5" }, m.name),
    el("span", { class: "t-subhead num" }, [el("b", { class: "w6" }, fmtN(m.n)), el("span", { class: "c-3" }, ` of ${fmtN(m.of)}`)]),
    el("div", { class: "meter" }, el("i", { style: `width:${m.of ? Math.max(m.n ? 2 : 0, Math.min(100, (m.n / m.of) * 100)) : 0}%;background:var(--sev-${m.tier})` }))])));
  const tiers = [["Critical", c.critical], ...["high", "medium", "low"].map((t) => [t[0].toUpperCase() + t.slice(1), c.meters.find((m) => m.tier === t)?.n ?? 0])], top = tiers.map(([name, n]) => ({ name, n })).find((x) => x.n > 0);
  return el("section", { class: "card hero tiered", "aria-label": "Triage Assessment", style: "--hero-tier:var(--label-3)" }, el("div", { class: "hero-grid" }, [
    el("div", { class: "hero-left" }, [
      el("div", { class: "hero-eyebrow" }, [el("span", { class: "sevdot", style: "color:var(--label-3)", "aria-hidden": "true" }), el("span", { class: "t-subhead c-2 w5" }, `Findings for this ${c.device}`)]),
      el("div", { class: "verdict-row" }, el("h2", { style: "font-size:36px" }, top ? `${fmtN(top.n)} ${top.name} ${top.n === 1 ? "Finding" : "Findings"}` : "No Scored Findings")),
      (c.critical || c.findings) ? el("div", { class: "t-subhead c-2 hero-counts" }, el("b", { class: "w6" }, [c.critical ? plural(c.critical, "critical finding") : null, c.critical && c.findings ? " · " : null, c.findings ? plural(c.findings, "correlated finding") : null].filter(Boolean))) : null,
      c.line ? el("p", { class: "t-callout c-2", style: "margin-top:10px" }, c.line) : null,
      el("div", { class: "hero-actions" }, [c.findings ? el("button", { class: "btn primary", onClick: () => app.go("#/correlation") }, `Review ${plural(c.findings, "correlated finding")}`) : null, el("button", { class: "btn", onClick: () => app.go("#/critical") }, "Open Critical Findings")]),
      c.check ? el("p", { class: "t-subhead c-3 hero-note" }, c.check) : null]),
    lenses]));
}

/** Sub-artifacts whose rows were trimmed from the report: name -> { c: carried, n: total }. */
function trimmedOf(truncations) {
  const trimmed = new Map();
  for (const t of truncations ?? []) if (t.Total > t.Carried) { const x = trimmed.get(t.SubArtifact) ?? trimmed.set(t.SubArtifact, { c: 0, n: 0 }).get(t.SubArtifact); x.c += t.Carried; x.n += t.Total; }
  return trimmed;
}
const notExaminedOf = (V, trimmed) => [...V.notExamined, ...[...trimmed].map(([s, x]) => `${s}: ${fmtN(x.c)} of ${fmtN(x.n)} rows shown in this report; the rest are in facts.json`)];
/** Opens How the Assessment Was Reached from another screen and lands on one reason's row; a reason with no row in an area opens its own view. */
export function openReason(app, fact, facts, id) {
  const V = parseVerdict(fact), ctx = makeCtx(app, V, facts);
  if (indOf(V, id)) decidedSheet(ctx, notExaminedOf(V, trimmedOf(app.truncations)), { ind: id }); else reasonItems(ctx).find((x) => x.id === id)?.open?.();
}

/** counts: { critical, findings, os, facts }. Returns { hero, V }, or hero only (with a plain note) when the verdict did not complete. */
export function buildVerdict(app, fact, truncations, counts) {
  if (!fact && counts?.noVerdict) return { hero: noVerdictHero(app, counts.noVerdict) };
  if (!fact) return { hero: el("div", { class: "card flat" }, el("p", { class: "t-subhead c-2" }, "The Triage Assessment did not complete. Correlated findings are on the Correlated Findings page.")) };
  const V = parseVerdict(fact), col = tierVar(V), ctx = makeCtx(app, V, counts.facts);
  const trimmed = trimmedOf(truncations), notExamined = notExaminedOf(V, trimmed);
  const scoreNum = el("span", { class: "score-n num" }, String(V.score)), dial = gauge(V.score, col, scoreNum);
  const kf = reasonItems(ctx);
  const gapLine = [...new Set([...V.notExamined.map((x) => shortGap(x, moduleLabel)), trimmed.size ? `Rows trimmed in ${plural(trimmed.size, "artifact type")}` : null].filter(Boolean))].join(" \u00b7 ");
  const lenses = el("div", { class: "stack gap5" }, V.lenses.map((l) => {
    const un = l.state === "unassessed";
    return el("button", { type: "button", class: "lens", "data-l": V.lenses.indexOf(l), "aria-label": `${l.name}: ${un ? "not assessed" : l.score}`, onClick: () => lensSheet(ctx, l) }, [
      el("span", { class: "t-subhead w5" }, l.name),
      el("span", { class: "t-subhead num" }, un ? el("span", { class: "c-3" }, "not assessed") : [el("b", { class: "w6" }, String(l.score)), el("span", { class: "c-3" }, ` of 20${l.raw > l.score ? ", capped" : ""}`)]),
      el("div", { class: "meter", style: un ? "opacity:.45" : "" }, un ? null : el("i", { style: `width:${Math.min(100, l.score * 5)}%;${l.state === "partial" ? "opacity:.65" : ""}` }))]);
  }));
  tip.bind(lenses, ".lens", (t) => lensTip(V.lenses[+t.dataset.l]));
  const kfRows = kf.slice(0, KF_MAX).map((r) => el("button", { type: "button", class: "kf-row", role: "listitem", onClick: () => (r.view ? r.open() : r.open()) }, [el("i", { class: `sevdot ${r.tier}`, "aria-hidden": "true" }), el("span", { class: "kf-t" }, [el("b", { class: "w6" }, r.heading), r.detail ? el("span", { class: "c-2" }, r.detail) : null])]));
  if (kf.length > KF_MAX) kfRows.push(el("button", { type: "button", class: "kf-row kf-more", onClick: () => decidedSheet(ctx, notExamined) }, el("span", { class: "kf-t" }, el("b", { class: "w6 link" }, `+${fmtN(kf.length - KF_MAX)} more`))));
  const kfList = el("div", { class: "kf", role: "list", "aria-label": "Key Findings" }, kfRows.length ? kfRows : el("p", { class: "t-subhead c-3", style: "margin:0" }, "No key findings recorded."));
  const note = notExamined.length ? el("p", { class: "t-subhead c-3 hero-note" }, ["Not examined: ", gapLine, " ", el("button", { type: "button", class: "link", onClick: () => decidedSheet(ctx, notExamined, "gaps") }, "Details")]) : null;
  const actions = el("div", { class: "hero-actions" }, [
    el("button", { class: "btn primary", onClick: () => app.go("#/critical") }, "Critical Findings"),
    el("button", { class: "btn ghost", onClick: () => decidedSheet(ctx, notExamined) }, "How the Assessment Was Reached")]);
  const hero = el("section", { class: `card hero tiered${V.tier === "SEIZE" ? " seize" : ""}`, "aria-label": "Triage Assessment", style: `--hero-tier:${col}` }, el("div", { class: "hero-grid" }, [
    el("div", { class: "hero-left" }, [
      el("div", { class: "hero-eyebrow" }, [el("span", { class: "sevdot", style: `color:${col}`, "aria-hidden": "true" }), el("span", { class: "t-subhead c-2 w5" }, `Triage Assessment${counts.os ? ` for this ${counts.os} computer` : ""}`)]),
      el("div", { class: "verdict-row" }, [el("h2", {}, V.tier === "REVIEW" ? "Review" : TIER[V.tier]), dial.node]),
      el("div", { class: "kf-h t-subhead c-2 w5" }, "Key Findings"), kfList,
    ]),
    lenses, actions,
    note]));
  // the actions and the Not Examined note go under whichever column ends shorter, re-measured on resize
  if (typeof ResizeObserver === "function") {
    const grid = hero.querySelector(".hero-grid"), left = hero.querySelector(".hero-left"), H = (n) => (n ? n.offsetHeight : 0);
    new ResizeObserver(() => { const extra = H(actions) + H(note) + 16, L = H(left), R = H(lenses); const right = Math.max(L, R + extra) < Math.max(L + extra, R); if (grid.classList.contains("act-right") !== right) grid.classList.toggle("act-right", right); }).observe(hero);
  }
  scoreUp(scoreNum, V.score, dial.arc);
  return { hero, V };
}
