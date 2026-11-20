// The Triage Assessment card: a hero (assessment word, counting score, Key Findings, assessment-area meters) and the panels behind them.
import { el, fmtN } from "../../modules/dom.js";
import { parseVerdict, reasonDetail, shortGap, shortNote } from "../../modules/verdict-hero.js";
import { sv } from "../shell/icons.js";
import { tip, sheet, landOn } from "../shell/kit.js";
import { cleanText } from "../shell/text.js";
import { moduleLabel } from "../shell/names.js";

const CLASS_NAME = { H: "Indicator match", A: "Correlated finding", P: "Present, not linked", X: "Single signal" };
const plural = (n, one, many = `${one}s`) => `${fmtN(n)} ${n === 1 ? one : many}`;
const TIER = { SEIZE: "Seize", REVIEW: "Review on scene", LOW: "Low priority", UNKNOWN: "Unrecognised" };
const lensName = (V, key) => V.lenses.find((l) => l.key === key)?.name ?? key;
const tierVar = (V) => (V.tier === "SEIZE" ? "var(--sev-critical)" : V.tier === "REVIEW" ? "var(--sev-medium)" : V.tier === "LOW" ? "var(--sev-low)" : "var(--label-3)");
const reduced = () => globalThis.matchMedia?.("(prefers-reduced-motion: reduce)").matches ?? false;
const h4 = (t, right) => el("h4", right ? { style: "display:flex;justify-content:space-between" } : {}, right ? [el("span", {}, t), el("span", { class: "num c-3" }, right)] : t);
const kvRows = (rows) => el("dl", { class: "dl" }, rows.filter(([, v]) => v != null && v !== "").flatMap(([k, v]) => [el("dt", {}, k), el("dd", {}, String(v))]));
const fieldOf = (f, keys) => { for (const k of keys) { const v = f.Fields?.[k]; if (v != null && v !== "" && v !== "None") return String(v); } return ""; };
/** Finding id -> title, from the Correlated Finding facts. */
export const findingTitles = (facts) => new Map((facts ?? []).filter((f) => f.SubArtifact === "Correlated Finding" && f.Fields?.finding_id).map((f) => [f.Fields.finding_id, f.Fields.title ?? ""]));
// the first "C2" a panel prints is spelled out once
const c2Once = () => { let done = false; return (t) => (done ? t : String(t).replace(/\bC2\b/, () => { done = true; return "Command-and-Control (C2)"; })); };

function lensRows(l, t = (x) => x) {
  const note = shortNote(l.state_note, moduleLabel);
  if (l.state === "unassessed") return [[t(`Not assessed${note ? `: ${note}` : ""}`), ""]];
  const rows = l.indicators.length ? l.indicators.map((x) => [t(x.label), x.superseded_by ? `0 (counted under ${x.superseded_by})` : `+${x.pts}`]) : [["No indicators found", "0"]];
  if (l.raw > l.score) rows.push(["Capped", `Raw ${l.raw}, capped at 20`]);
  if (l.state === "partial") rows.push([t(`Partly assessed${note ? `: ${note}` : ""}`), ""]);
  return rows;
}
const lensTip = (l) => ({ title: l.state === "unassessed" ? `${l.name}: not assessed` : `${l.name}: ${l.score}`, rows: lensRows(l) });

const findingBtn = (app, id, title) => el("button", { class: "btn", style: "margin:4px 8px 4px 0;white-space:normal;height:auto;min-height:34px;text-align:left;justify-content:flex-start;padding-top:6px;padding-bottom:6px", onClick: () => { sheet.close(true); app.go(`#/correlation/${encodeURIComponent(id)}`); } }, title ? cleanText(title) : "Open Finding");

function lensSheet(app, l, titles) {
  sheet.open({ title: `${l.name}: ${l.state === "unassessed" ? "not assessed" : l.score}`, sub: shortNote(l.state_note, moduleLabel) || "Each area is capped at 20 points.", body: [
    h4("Indicators Scored"),
    l.indicators.length ? l.indicators.map((x) => el("div", { class: "inset", style: "margin-bottom:8px" }, [
      kvRows([["Indicator", x.label], ["Points", x.superseded_by ? `0 (counted under ${x.superseded_by})` : `+${x.pts}`], ["Kind", CLASS_NAME[x.class] ?? x.class], ["Artefacts Behind It", x.rows], ["Replaced By", x.superseded_by]]),
      ...(x.finding_ids ?? []).slice(0, 3).map((id) => findingBtn(app, id, titles?.get(id)))])) : el("p", { class: "t-subhead c-3" }, "No indicators recorded in this area."),
    l.raw > l.score ? el("p", { class: "t-subhead c-3" }, `Raw ${l.raw}, capped at 20.`) : null] });
}

/** The view for one reason: its area, points, linked findings, example artefacts and sources. nested pushes it above the panel (Back returns). */
function reasonView(app, V, r, titles, t = (x) => x) {
  const ind = V.lenses.flatMap((l) => l.indicators).find((x) => x.id === r.reason_id);
  const cited = (ind?.cited ?? []).map((c) => { if (typeof c === "string") return c; const tx = String(c.text ?? "").startsWith(`${c.sub_artifact}: `) ? c.text.slice(c.sub_artifact.length + 2) : c.text; return `${moduleLabel(c.module)} \u203a ${c.sub_artifact}${tx && tx !== c.sub_artifact ? `: ${tx}` : ""}`; });
  const ids = (r.finding_ids ?? []).slice(0, 10), more = (r.finding_ids ?? []).length - ids.length;
  return { title: t(r.heading), sub: reasonDetail(V, r, titles) || null, body: [
    kvRows([["Assessment Area", lensName(V, r.lens)], ["Points", `+${r.pts}`], ["Artefacts Behind It", ind?.rows]]),
    ...(ids.length ? [h4("Correlated Findings"), el("div", {}, ids.map((id) => findingBtn(app, id, titles?.get(id)))), more > 0 ? el("p", { class: "t-subhead c-3" }, `+${fmtN(more)} more in Correlated Findings`) : null] : []),
    ...(cited.length ? [h4("Example Artefacts"), el("pre", { class: "inset t-footnote", style: "white-space:pre-wrap;margin:0;font-family:inherit" }, cleanText(cited.join("\n")))] : []),
    (r.modules ?? []).length ? h4("Sources") : null,
    (r.modules ?? []).length ? el("div", { class: "flex gap2", style: "flex-wrap:wrap" }, r.modules.map((m) => el("span", { class: "chip" }, moduleLabel(m)))) : null] };
}

function decidedSheet(app, V, notExamined, titles, focusGaps) {
  const t = c2Once(), sub = [`Score ${V.score} of 100`, V.override ? "Live indicator match" : V.seizeMatch ? "Indicator match" : null].filter(Boolean).join(" \u00b7 ");
  const reasonRows = V.reasons.map((r) => { const d = reasonDetail(V, r, titles), hd = t(r.heading); return el("button", { type: "button", class: "inset-row", style: "display:flex;justify-content:space-between;align-items:baseline;gap:16px;width:100%;text-align:left", onClick: () => sheet.push(reasonView(app, V, r, titles, t)) }, [el("span", { style: "min-width:0" }, [el("b", { class: "w6", style: "display:block" }, hd), d ? el("span", { class: "c-3 t-footnote", style: "display:block;word-break:break-word" }, d) : null]), el("b", { class: "num w6" }, `+${r.pts}`)]); });
  const areas = V.lenses.flatMap((l) => [el("div", { style: "display:flex;justify-content:space-between;gap:16px;margin:14px 0 6px;font-weight:560" }, [el("span", {}, t(l.name)), el("span", { class: "num c-3" }, l.state === "unassessed" ? "not assessed" : `${l.score} of 20${l.raw > l.score ? ", capped" : ""}`)]),
    el("div", { class: "inset t-subhead" }, lensRows(l, t).map(([a, b]) => el("div", { class: "inset-row", style: "display:flex;justify-content:space-between;gap:16px" }, [el("span", { class: "c-2" }, a), b ? el("b", { class: "num w6" }, b) : null])))]);
  const gaps = el("div", { class: "inset t-subhead", "data-gaps": "" }, notExamined.map((x) => el("div", { class: "inset-row c-2" }, t(cleanText(x)))));
  const s = sheet.open({ title: "How the Assessment Was Reached", sub, body: [
    V.reasons.length ? h4("Reasons") : null, V.reasons.length ? el("div", { class: "inset t-subhead" }, reasonRows) : null,
    h4("Assessment Areas"), ...areas,
    V.confidence ? h4("Confidence") : null,
    V.confidence ? el("p", { class: "t-subhead c-2", style: "margin:0" }, [V.confidence, ...V.confMods.length ? [` \u00b7 ${V.confMods.map(moduleLabel).join(", ")}`] : []].join("")) : null,
    notExamined.length ? h4("Not Examined") : null, notExamined.length ? gaps : null] });
  if (focusGaps && notExamined.length) setTimeout(() => landOn(s.querySelector("[data-gaps]")), 380);
}

/** Up to four rows for the card: Critical encryption and live-indicator facts first, then the reasons by points. Each: { tier, heading, detail, open() }. */
export function keyFindings(app, V, facts, titles, hostOs) {
  const rows = [], ioc = (facts ?? []).some((f) => f.Severity === "CriticalIoc");
  for (const f of facts ?? []) {
    if (f.Severity === "CriticalFde") rows.push({ tier: "critical", heading: "Full-Disk Encryption Active", detail: [fieldOf(f, ["os_provider"]) || "Encryption", fieldOf(f, ["volume"])].filter(Boolean).join(" on "), open: () => app.openRecord(f, { title: f.SubArtifact }) });
    else if (f.Severity === "CriticalIoc") { const a = fieldOf(f, ["remote_address"]), p = fieldOf(f, ["process_name"]); rows.push({ tier: "critical", heading: cleanText(f.SubArtifact), detail: a ? `${a}${p ? ` (${p})` : ""}` : cleanText(fieldOf(f, ["process_name", "path", "matchedValue", "signature"]).replace(/^.*[\\/]/, "")), open: () => app.openRecord(f, { title: f.SubArtifact }) }); }
  }
  const skip = ioc ? new Set(["c2-established", "c2-attempt", "known-bad-image"]) : new Set();
  const ranked = V.reasons.filter((r) => !skip.has(r.reason_id)).map((r, i) => [r, i]).sort((a, b) => b[0].pts - a[0].pts || a[1] - b[1]);
  for (const [r] of ranked) rows.push({ tier: r.class === "H" ? "critical" : r.class === "A" ? "high" : "medium", heading: r.heading, detail: reasonDetail(V, r, titles), open: () => sheet.open(reasonView(app, V, r, titles)) });
  void hostOs;
  return rows.slice(0, 4);
}

function countUp(node, to, arc) {
  const paint = (v) => { node.textContent = String(Math.round(v)); arc?.setAttribute("stroke-dasharray", `${Math.max(0, v)} 100`); if (arc) arc.style.opacity = v > 0 ? "1" : "0"; };
  if (reduced() || to <= 0) { paint(to); return; }
  const t0 = performance.now(), D = 900;
  const step = (t) => { const k = Math.min(1, (t - t0) / D); paint(to * (1 - (1 - k) ** 3)); if (k < 1 && node.isConnected) requestAnimationFrame(step); };
  paint(0); requestAnimationFrame(step);
}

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
  return el("section", { class: "card hero tiered", "aria-label": "Triage Assessment", style: "--hero-tier:var(--label-3)" }, el("div", { class: "hero-grid" }, [
    el("div", { class: "hero-left" }, [
      el("div", { class: "hero-eyebrow" }, [el("span", { class: "sevdot", style: "color:var(--label-3)", "aria-hidden": "true" }), el("span", { class: "t-subhead c-2 w5" }, `Triage Assessment for this ${c.device}`)]),
      el("div", { class: "verdict-row" }, el("h2", { style: "font-size:36px" }, "No assessment computed")),
      el("div", { class: "t-subhead c-2 hero-counts" }, [el("b", { class: "w6" }, plural(c.critical, "critical finding")), " · ", el("b", { class: "w6" }, plural(c.findings, "correlated finding"))]),
      el("p", { class: "t-callout c-2", style: "margin-top:10px" }, c.line),
      el("div", { class: "hero-actions" }, [el("button", { class: "btn primary", onClick: () => app.go("#/correlation") }, `Review ${plural(c.findings, "correlated finding")}`), el("button", { class: "btn", onClick: () => app.go("#/critical") }, "Open Critical Findings")]),
      c.check ? el("p", { class: "t-subhead c-3 hero-note" }, c.check) : null]),
    lenses]));
}

/** counts: { critical, findings, os, facts }. Returns { hero, V }, or hero only (with a plain note) when the verdict did not complete. */
export function buildVerdict(app, fact, truncations, counts) {
  if (!fact && counts?.noVerdict) return { hero: noVerdictHero(app, counts.noVerdict) };
  if (!fact) return { hero: el("div", { class: "card flat" }, el("p", { class: "t-subhead c-2" }, "The Triage Assessment did not complete. Correlated findings are on the Correlated Findings page.")) };
  const V = parseVerdict(fact), col = tierVar(V), titles = findingTitles(counts.facts);
  const trimmed = new Map();
  for (const t of truncations ?? []) if (t.Total > t.Carried) { const x = trimmed.get(t.SubArtifact) ?? trimmed.set(t.SubArtifact, { c: 0, n: 0 }).get(t.SubArtifact); x.c += t.Carried; x.n += t.Total; }
  const notExamined = [...V.notExamined, ...[...trimmed].map(([s, x]) => `${s}: ${fmtN(x.c)} of ${fmtN(x.n)} rows shown in this report; the rest are in facts.json`)];
  const scoreNum = el("span", { class: "score-n num" }, String(V.score)), dial = gauge(V.score, col, scoreNum);
  const kf = keyFindings(app, V, counts.facts, titles, app.meta?.HostOs);
  const gapLine = [...new Set([...V.notExamined.map((x) => shortGap(x, moduleLabel)), trimmed.size ? `Rows trimmed in ${plural(trimmed.size, "artefact type")}` : null].filter(Boolean))].join(" \u00b7 ");
  const lenses = el("div", { class: "stack gap5" }, V.lenses.map((l) => {
    const un = l.state === "unassessed";
    return el("button", { type: "button", class: "lens", "data-l": V.lenses.indexOf(l), "aria-label": `${l.name}: ${un ? "not assessed" : l.score}`, onClick: () => lensSheet(app, l, titles) }, [
      el("span", { class: "t-subhead w5" }, l.name),
      el("span", { class: "t-subhead num" }, un ? el("span", { class: "c-3" }, "not assessed") : [el("b", { class: "w6" }, String(l.score)), el("span", { class: "c-3" }, ` of 20${l.raw > l.score ? ", capped" : ""}`)]),
      el("div", { class: "meter", style: un ? "opacity:.45" : "" }, un ? null : el("i", { style: `width:${Math.min(100, l.score * 5)}%;${l.state === "partial" ? "opacity:.65" : ""}` }))]);
  }));
  tip.bind(lenses, ".lens", (t) => lensTip(V.lenses[+t.dataset.l]));
  const kfList = el("div", { class: "kf", role: "list", "aria-label": "Key Findings" }, kf.length ? kf.map((r) => el("button", { type: "button", class: "kf-row", role: "listitem", onClick: r.open }, [el("i", { class: `sevdot ${r.tier}`, "aria-hidden": "true" }), el("span", { class: "kf-t" }, [el("b", { class: "w6" }, r.heading), r.detail ? el("span", { class: "c-2" }, r.detail) : null])])) : el("p", { class: "t-subhead c-3", style: "margin:0" }, "No key findings recorded."));
  const hero = el("section", { class: `card hero tiered${V.tier === "SEIZE" ? " seize" : ""}`, "aria-label": "Triage Assessment", style: `--hero-tier:${col}` }, el("div", { class: "hero-grid" }, [
    el("div", { class: "hero-left" }, [
      el("div", { class: "hero-eyebrow" }, [el("span", { class: "sevdot", style: `color:${col}`, "aria-hidden": "true" }), el("span", { class: "t-subhead c-2 w5" }, `Triage Assessment${counts.os ? ` for this ${counts.os} computer` : ""}`)]),
      el("div", { class: "verdict-row" }, [el("h2", { style: V.tier === "UNKNOWN" ? "font-size:44px" : V.tier === "REVIEW" ? "font-size:clamp(34px,4vw,48px)" : "" }, V.tier === "REVIEW" ? "Review" : TIER[V.tier]), dial.node]),
      el("div", { class: "kf-h t-subhead c-2 w5" }, "Key Findings"), kfList,
      el("div", { class: "hero-actions" }, [
        el("button", { class: "btn primary", onClick: () => app.go("#/critical") }, "Critical Findings"),
        el("button", { class: "btn ghost", onClick: () => decidedSheet(app, V, notExamined, titles) }, "How the Assessment Was Reached")]),
      notExamined.length ? el("p", { class: "t-subhead c-3 hero-note" }, ["Not examined: ", gapLine, " ", el("button", { type: "button", class: "link", onClick: () => decidedSheet(app, V, notExamined, titles, true) }, "Details")]) : null,
    ]),
    lenses]));
  countUp(scoreNum, V.score, dial.arc);
  return { hero, V };
}
