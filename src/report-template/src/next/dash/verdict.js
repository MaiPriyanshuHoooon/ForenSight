// The triage verdict in the mockup's shape: a hero (verdict word, counting score, lens meters), the order of work, and the sheets behind them.
import { el, fmtN } from "../../modules/dom.js";
import { parseVerdict } from "../../modules/verdict-hero.js";
import { icon, sv } from "../shell/icons.js";
import { tip, sheet } from "../shell/kit.js";
import { cleanText } from "../shell/text.js";
import { volumeLabel } from "../../modules/mac-volumes.js";

const CLASS_NAME = { H: "Match on a loaded list", A: "Linked act", P: "Present, no act linked", X: "Single signal" };
const plural = (n, one, many = `${one}s`) => `${fmtN(n)} ${n === 1 ? one : many}`;
const TIER = { SEIZE: "Seize", REVIEW: "Review on scene", LOW: "Low priority", UNKNOWN: "Unrecognised" };
const noteBody = (l) => (l.state_note || "").replace(/^(Not|Partly) assessed:\s*/, "");
const lensName = (V, key) => V.lenses.find((l) => l.key === key)?.name ?? key;
const tierVar = (V) => (V.tier === "SEIZE" ? "var(--sev-critical)" : V.tier === "REVIEW" ? "var(--sev-medium)" : V.tier === "LOW" ? "var(--sev-low)" : "var(--label-3)");
const reduced = () => globalThis.matchMedia?.("(prefers-reduced-motion: reduce)").matches ?? false;
const h4 = (t, right) => el("h4", right ? { style: "display:flex;justify-content:space-between" } : {}, right ? [el("span", {}, t), el("span", { class: "num c-3" }, right)] : t);
const kvRows = (rows) => el("dl", { class: "dl" }, rows.filter(([, v]) => v != null && v !== "").flatMap(([k, v]) => [el("dt", {}, k), el("dd", {}, String(v))]));
const IMPERATIVE = /^(do not|don't|capture|seize|request|image|cut|collect|look|check|preserve|photograph|isolate|keep|ask|obtain|disconnect|secure|review|open|power|run|avoid|acquire|take|find|hold|note|dump|export|bag)\b/i;

function lensRows(l) {
  if (l.state === "unassessed") return [["Not assessed", ""], [noteBody(l) || "The modules or lists this area needs were not available.", ""], ["It adds nothing to the score and is not a zero.", ""]];
  const rows = l.indicators.length ? l.indicators.map((x) => [x.label, x.superseded_by ? `0, counted under ${x.superseded_by}` : `+${x.pts}`]) : [["No indicator found", "0"]];
  if (l.raw > l.score) rows.push(["Capped", `raw ${l.raw}, capped at 20`]);
  if (l.state === "partial") rows.push(["Partly assessed", noteBody(l) || "Some inputs were missing."]);
  return rows;
}
const lensTip = (l) => ({ title: l.state === "unassessed" ? `${l.name}: not assessed` : `${l.name}: ${l.score}`, rows: lensRows(l) });

const findingBtn = (app, id) => el("button", { class: "btn", style: "margin:4px 8px 4px 0", onClick: () => { sheet.close(true); app.go(`#/correlation/${encodeURIComponent(id)}`); } }, "Open the finding");

function lensSheet(app, l) {
  sheet.open({ title: `${l.name}: ${l.state === "unassessed" ? "not assessed" : l.score}`, sub: l.state_note || "Each area is capped at 20 points.", body: [
    h4("Indicators that earned points"),
    l.indicators.length ? l.indicators.map((x) => el("div", { class: "inset", style: "margin-bottom:8px" }, [
      kvRows([["Indicator", x.label], ["Points", x.superseded_by ? `0, counted under ${x.superseded_by}` : `+${x.pts}`], ["Kind", CLASS_NAME[x.class] ?? x.class], ["Records behind it", x.rows], ["Replaced by", x.superseded_by]]),
      ...(x.finding_ids ?? []).slice(0, 3).map((id) => findingBtn(app, id))])) : el("p", { class: "t-subhead c-3" }, "No indicator found in this area."),
    l.raw > l.score ? el("p", { class: "t-subhead c-3" }, `Raw ${l.raw}, capped at 20.`) : null] });
}

function reasonSheet(app, V, r) {
  const ind = V.lenses.flatMap((l) => l.indicators).find((x) => x.id === r.reason_id);
  const cited = (ind?.cited ?? []).map((c) => (typeof c === "string" ? c : [c.sub_artifact, c.text].filter(Boolean).join(" · ")));
  sheet.open({ title: cleanText(r.text), sub: `${CLASS_NAME[r.class] ?? "Reason"} in ${lensName(V, r.lens)}`, body: [
    kvRows([["Area", lensName(V, r.lens)], ["Points", `+${r.pts}`], ["Kind", CLASS_NAME[r.class] ?? r.class], ["Records behind it", ind?.rows]]),
    h4("Independent sources"), el("div", { class: "flex gap2", style: "flex-wrap:wrap" }, (r.modules ?? []).map((m) => el("span", { class: "chip" }, m))),
    ...(cited.length ? [h4("Example records"), el("pre", { class: "inset mono t-footnote", style: "white-space:pre-wrap;margin:0" }, cleanText(cited.join("\n")))] : []),
    ...((r.finding_ids ?? []).length ? [h4("Evidence"), ...r.finding_ids.map((id) => findingBtn(app, id))] : [])] });
}

/** Sentences, split only where a stop is followed by a space and a capital (or the end) outside brackets, so addresses, paths and file names stay whole. */
function sentences(t) {
  const out = []; let d = 0, st = 0;
  for (let i = 0; i < t.length; i++) {
    const c = t[i];
    if (c === "(" || c === "[") d++; else if (c === ")" || c === "]") d = Math.max(0, d - 1);
    else if (d === 0 && /[.!?]/.test(c) && (i === t.length - 1 || (/\s/.test(t[i + 1]) && /[A-Z0-9"']/.test(t.slice(i + 1).trimStart()[0] ?? "A")))) { out.push(t.slice(st, i + 1).trim()); st = i + 1; }
  }
  if (st < t.length) out.push(t.slice(st).trim());
  return out.filter(Boolean);
}
const clamp = (s, n) => (s.length > n ? s.slice(0, n).replace(/\s+\S*$/, "") + "…" : s);
/** An action's text split into a short title and the rest: the first imperative sentence leads, the other sentences say why. */
function splitAction(text) {
  const t = cleanText(text), s = sentences(t);
  let i = s.findIndex((x) => IMPERATIVE.test(x));
  if (i < 0) i = 0;
  const strip = (x) => x.replace(/[.!]$/, "");
  return { title: strip(s[i] ?? t), why: clamp(s.filter((_, j) => j !== i).join(" "), 120) };
}
const STOP = /^(the|a|an|of|to|on|in|off|from|and|with|for|at|by)$/i;
/** A button label of three to four words, never ending on a joining word; the full text goes in the tooltip. */
function shortLabel(t) {
  const w = t.split(/\s+/); if (w.length <= 4) return t;
  let n = 4; while (n > 2 && STOP.test(w[n - 1])) n--;
  return w.slice(0, n).join(" ");
}

/** The numbered actions: handling flags first (never power off), then every `act` action in the verdict's own order. */
export function orderOfWork(V, hostOs) {
  const fde = V.handling?.fde_volumes ?? [], enc = V.handling?.running_encryptors ?? [], out = [];
  const acts = V.actions.filter((a) => a.level === "act");
  if ((fde.length || enc.length) && !acts.some((a) => /power off/i.test(a.text))) out.push({ title: "Do not power off", why: fde.length ? `Full-disk encryption is active on ${[...new Set(fde.map((v) => volumeLabel(v, hostOs)))].join(", ")}.` : `An encryption program is running: ${enc.join(", ")}.` });
  for (const a of acts) out.push({ ...splitAction(a.text), reason: a.reason_id ? V.reasons.find((r) => r.reason_id === a.reason_id) : null });
  return out;
}

function decidedSheet(app, V, notExamined) {
  const info = V.actions.filter((a) => a.level !== "act");
  sheet.open({ title: `How ${TIER[V.tier]} was decided`, sub: V.explain || "Five areas, each capped at 20 points.", body: [
    ...V.lenses.flatMap((l) => [h4(l.name, l.state === "unassessed" ? "not assessed" : `${l.score} of 20${l.raw > l.score ? ", capped" : ""}`),
      el("div", { class: "inset t-subhead" }, lensRows(l).map(([a, b]) => el("div", { class: "inset-row", style: "display:flex;justify-content:space-between;gap:16px" }, [el("span", { class: "c-2" }, a), b ? el("b", { class: "num w6" }, b) : null])))]),
    V.reasons.length ? h4("Reasons") : null,
    V.reasons.length ? el("div", { class: "inset t-subhead" }, V.reasons.map((r) => el("button", { type: "button", class: "inset-row", style: "display:flex;justify-content:space-between;gap:16px;width:100%;text-align:left", onClick: () => reasonSheet(app, V, r) }, [el("span", { class: "c-2" }, cleanText(r.text)), el("b", { class: "num w6" }, `+${r.pts}`)]))) : null,
    info.length ? h4("Also noted") : null,
    info.length ? el("div", { class: "inset t-subhead" }, info.map((a) => el("div", { class: "inset-row c-2" }, cleanText(a.text)))) : null,
    V.confidence ? h4("Confidence") : null,
    V.confidence ? el("p", { class: "t-subhead c-2", style: "margin:0" }, `${V.confidence}. ${plural(V.confMods.length, "independent module")}: ${V.confMods.join(", ") || "none"}. Analyzers do not count as independent sources.`) : null,
    notExamined.length ? h4("Not examined") : null,
    notExamined.length ? el("div", { class: "inset t-subhead" }, notExamined.map((x) => el("div", { class: "inset-row c-2" }, cleanText(x)))) : null,
    V.caveat ? el("p", { class: "t-subhead c-3" }, V.caveat) : null,
  ], foot: el("button", { class: "btn primary grow", onClick: () => { sheet.close(true); app.go("#/correlation"); } }, "Review the findings") });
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
  return el("section", { class: "card hero tiered", "aria-label": "Triage verdict", style: "--hero-tier:var(--label-3)" }, el("div", { class: "hero-grid" }, [
    el("div", { class: "hero-left" }, [
      el("div", { class: "hero-eyebrow" }, [el("span", { class: "sevdot", style: "color:var(--label-3)", "aria-hidden": "true" }), el("span", { class: "t-subhead c-2 w5" }, `Triage verdict for this ${c.device}`)]),
      el("div", { class: "verdict-row" }, el("h2", { style: "font-size:36px" }, "No verdict computed for this scan")),
      el("div", { class: "t-subhead c-2 hero-counts" }, [el("b", { class: "w6" }, plural(c.critical, "critical item")), " · ", el("b", { class: "w6" }, plural(c.findings, "finding"))]),
      el("p", { class: "t-callout c-2", style: "margin-top:10px" }, c.line),
      el("div", { class: "hero-actions" }, [el("button", { class: "btn primary", onClick: () => app.go("#/correlation") }, `Review ${plural(c.findings, "finding")}`), el("button", { class: "btn", onClick: () => app.go("#/critical") }, "Open Critical hits")]),
      c.check ? el("p", { class: "t-subhead c-3 hero-note" }, c.check) : null]),
    lenses]));
}

/** counts: { critical, findings }. Returns { hero, order, V }, or hero only (with a plain note) when the verdict did not complete. */
export function buildVerdict(app, fact, truncations, counts) {
  if (!fact && counts?.noVerdict) return { hero: noVerdictHero(app, counts.noVerdict) };
  if (!fact) return { hero: el("div", { class: "card flat" }, el("p", { class: "t-subhead c-2" }, "The triage verdict did not complete, so there is no recommendation to show. Findings are still on the Correlation page.")) };
  const V = parseVerdict(fact), col = tierVar(V), acts = orderOfWork(V, app.meta?.HostOs);
  const trimmed = new Map();
  for (const t of truncations ?? []) if (t.Total > t.Carried) { const x = trimmed.get(t.SubArtifact) ?? trimmed.set(t.SubArtifact, { c: 0, n: 0 }).get(t.SubArtifact); x.c += t.Carried; x.n += t.Total; }
  const notExamined = [...V.notExamined, ...[...trimmed].map(([s, x]) => `${s} table trimmed in this report (${fmtN(x.c)} of ${fmtN(x.n)} rows; the rest are in facts.json)`)];
  const sub = V.text.includes("—") ? V.text.split("—").slice(1).join("—").trim() : V.text;
  const callout = V.tier === "LOW" && V.score === 0 && !V.reasons.length ? "Nothing scored." : sub ? sub[0].toUpperCase() + sub.slice(1).replace(/\.$/, "") + "." : "";
  const scoreNum = el("span", { class: "score-n num" }, String(V.score)), dial = gauge(V.score, col, scoreNum);
  const primary = acts[0];
    const one = cleanText(notExamined[0] ?? "").replace(/\.$/, ""), short = (one.length > 60 ? one.slice(0, 59).trimEnd() + "…" : one) + (notExamined.length > 1 ? `, and ${notExamined.length - 1} more` : "");
  const lenses = el("div", { class: "stack gap5" }, V.lenses.map((l) => {
    const un = l.state === "unassessed";
    return el("button", { type: "button", class: "lens", "data-l": V.lenses.indexOf(l), "aria-label": `${l.name}: ${un ? "not assessed" : l.score}`, onClick: () => lensSheet(app, l) }, [
      el("span", { class: "t-subhead w5" }, l.name),
      el("span", { class: "t-subhead num" }, un ? el("span", { class: "c-3" }, "not assessed") : [el("b", { class: "w6" }, String(l.score)), el("span", { class: "c-3" }, ` of 20${l.raw > l.score ? ", capped" : ""}`)]),
      el("div", { class: "meter", style: un ? "opacity:.45" : "" }, un ? null : el("i", { style: `width:${Math.min(100, l.score * 5)}%;${l.state === "partial" ? "opacity:.65" : ""}` }))]);
  }));
  tip.bind(lenses, ".lens", (t) => lensTip(V.lenses[+t.dataset.l]));
  const hero = el("section", { class: `card hero tiered${V.tier === "SEIZE" ? " seize" : ""}`, "aria-label": "Triage verdict", style: `--hero-tier:${col}` }, el("div", { class: "hero-grid" }, [
    el("div", { class: "hero-left" }, [
      el("div", { class: "hero-eyebrow" }, [el("span", { class: "sevdot", style: `color:${col}`, "aria-hidden": "true" }), el("span", { class: "t-subhead c-2 w5" }, `Triage verdict${counts.os ? ` for this ${counts.os} computer` : ""}`)]),
      el("div", { class: "verdict-row" }, [el("h2", { style: V.tier === "UNKNOWN" ? "font-size:44px" : V.tier === "REVIEW" ? "font-size:clamp(34px,4vw,48px)" : "" }, V.tier === "REVIEW" ? "Review" : TIER[V.tier]), dial.node]),
      el("div", { class: "t-subhead c-2 hero-counts" }, [counts.critical != null ? el("b", { class: "w6" }, plural(counts.critical, "critical item")) : null, counts.critical != null ? " · " : null, el("b", { class: "w6" }, plural(counts.findings, "finding"))]),
      callout ? el("p", { class: "t-callout c-2", style: "margin-top:10px" }, callout) : null,
      el("div", { class: "hero-actions" }, [
        primary ? el("button", { class: "btn primary", title: primary.title, onClick: () => (primary.reason ? reasonSheet(app, V, primary.reason) : document.querySelector(".order")?.scrollIntoView({ behavior: reduced() ? "auto" : "smooth", block: "center" })) }, [shortLabel(primary.title), icon("chevron")]) : null,
        el("button", { class: primary ? "btn" : "btn primary", onClick: () => app.go("#/correlation") }, `Review ${plural(counts.findings, "finding")}`),
        el("button", { class: "btn ghost", onClick: () => decidedSheet(app, V, notExamined) }, "How this was decided")]),
      notExamined.length ? el("p", { class: "t-subhead c-3 hero-note" }, ["Not examined: ", short, ". ", el("a", { class: "link", href: "#/machine" }, "See coverage")]) : null,
    ]),
    lenses]));
  countUp(scoreNum, V.score, dial.arc);
  const order = acts.length ? el("ol", { class: "order", style: "margin:0;padding:0" }, acts.slice(0, 8).map((a, i) => el("li", {}, el(a.reason ? "button" : "div", { class: "otile", ...(a.reason ? { type: "button", onClick: () => reasonSheet(app, V, a.reason) } : {}) }, [el("span", { class: "n" }, String(i + 1)), el("b", {}, a.title), a.why ? el("span", { class: "d" }, a.why) : null])))) : null;
  return { hero, order, V };
}
