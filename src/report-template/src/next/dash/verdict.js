// The triage verdict hero, ported from modules/verdict-hero.js into the mockup look: tier word, score (stacked bar or gauge), lens bars,
// confidence, why-we-say-this with an area filter, what-to-do-now with reason sheets, and what was not examined.
import { el, fmtN } from "../../modules/dom.js";
import { parseVerdict } from "../../modules/verdict-hero.js";
import { icon, sv } from "../shell/icons.js";
import { tip, sheet, sevPill } from "../shell/kit.js";
import { cleanText } from "../shell/text.js";

const CLASS_NAME = { H: "Match on a loaded list", A: "Linked act", P: "Present, no act linked", X: "Single signal" };
const plural = (n, one, many = `${one}s`) => `${fmtN(n)} ${n === 1 ? one : many}`;
const TIER = { SEIZE: ["Seize", "high"], REVIEW: ["Review on scene", "medium"], LOW: ["Low priority", "low"], UNKNOWN: ["Unrecognised verdict", null] };
const noteBody = (l) => (l.state_note || "").replace(/^(Not|Partly) assessed:\s*/, "");
const lensName = (V, key) => V.lenses.find((l) => l.key === key)?.name ?? key;
const pol = (cx, cy, r, a) => [cx + r * Math.cos(a), cy + r * Math.sin(a)];
const arc = (cx, cy, r, a0, a1) => { const [x0, y0] = pol(cx, cy, r, a0), [x1, y1] = pol(cx, cy, r, a1); return `M${x0.toFixed(2)} ${y0.toFixed(2)}A${r} ${r} 0 ${a1 - a0 > Math.PI ? 1 : 0} 1 ${x1.toFixed(2)} ${y1.toFixed(2)}`; };

const h4 = (t) => el("h4", {}, t);
const kvRows = (rows) => el("dl", { class: "dl" }, rows.filter(([, v]) => v != null && v !== "").flatMap(([k, v]) => [el("dt", {}, k), el("dd", {}, String(v))]));

function lensRows(V, l) {
  if (l.state === "unassessed") return [["Not assessed", ""], [noteBody(l) || "The modules or lists this area needs were not available.", ""], ["It adds nothing to the score and is not a zero.", ""]];
  const rows = l.indicators.length ? l.indicators.map((x) => x.superseded_by ? [x.label, `0, counted under ${x.superseded_by}`] : [x.label, `+${x.pts}`]) : [["No indicator found", "0"]];
  if (l.raw > l.score) rows.push(["Capped", `raw ${l.raw}, capped at 20`]);
  if (l.state === "partial") rows.push(["Partly assessed", noteBody(l) || "Some inputs were missing."]);
  return rows;
}
const lensTip = (V, l) => ({ title: l.state === "unassessed" ? `${l.name}: not assessed` : `${l.name}: ${l.score}`, rows: lensRows(V, l) });

function openFinding(app, id) { sheet.close(true); app.go(`#/correlation/${encodeURIComponent(id)}`); }
const findingBtn = (app, id) => el("button", { class: "btn", style: "margin:4px 8px 4px 0", onClick: () => openFinding(app, id) }, "Open the finding");

function lensSheet(app, V, l) {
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
    ...((r.finding_ids ?? []).length ? [h4("Evidence"), ...r.finding_ids.map((id) => findingBtn(app, id))] : []) ] });
}

function decidedSheet(app, V) {
  sheet.open({ title: `How ${TIER[V.tier][0]} was decided`, sub: V.explain || "Five areas, each capped at 20 points.", body: [
    ...V.lenses.flatMap((l) => [el("h4", { style: "display:flex;justify-content:space-between" }, [el("span", {}, l.name), el("span", { class: "num c-3" }, l.state === "unassessed" ? "not assessed" : `${l.score} of 20${l.raw > l.score ? ", capped" : ""}`)]),
      el("div", { class: "inset t-subhead" }, lensRows(V, l).map(([a, b]) => el("div", { class: "inset-row", style: "display:flex;justify-content:space-between;gap:16px" }, [el("span", { class: "c-2" }, a), b ? el("b", { class: "num w6" }, b) : null])))]),
    V.confidence ? h4("Confidence") : null,
    V.confidence ? el("p", { class: "t-subhead c-2", style: "margin:0" }, `${V.confidence}. ${plural(V.confMods.length, "independent module")}: ${V.confMods.join(", ") || "none"}. Analyzers do not count as independent sources.`) : null,
    V.caveat ? el("p", { class: "t-subhead c-3" }, V.caveat) : null,
  ], foot: el("button", { class: "btn primary grow", onClick: () => { sheet.close(true); app.go("#/correlation"); } }, "Review the findings") });
}

const tierVar = (V) => (V.tier === "SEIZE" ? (V.override ? "var(--sev-critical)" : "var(--sev-high)") : V.tier === "REVIEW" ? "var(--sev-medium)" : V.tier === "LOW" ? "var(--sev-low)" : "var(--label-3)");

function stacked(V) {
  const W = 460, sc = W / 100;
  let x = 0;
  const kids = [sv("rect", { x: 0, y: 34, width: W, height: 14, rx: 7, fill: "var(--fill-1)" })];
  V.lenses.forEach((l, i) => {
    if (l.state === "unassessed" || !l.score) return;
    const w = l.score * sc;
    kids.push(sv("rect", { x, y: 34, width: w, height: 14, fill: tierVar(V), opacity: String(1 - i * 0.14), stroke: "var(--canvas)", "stroke-width": 1.5, "data-lens": i, tabindex: "0", class: "lens-seg" }));
    x += w;
  });
  [[20, "review at 20"], [50, "seize at 50"]].forEach(([v, t]) => kids.push(sv("line", { x1: v * sc, y1: 28, x2: v * sc, y2: 54, class: "axis-line", "stroke-dasharray": "2 2" }), sv("text", { x: v * sc, y: 68, "text-anchor": "middle" }, t)));
  kids.push(sv("text", { x: 0, y: 20, style: `font-size:20px;font-weight:650;fill:${tierVar(V)}` }, String(V.score)), sv("text", { x: W, y: 20, "text-anchor": "end" }, "triage score, out of 100"));
  return sv("svg", { class: "chart", viewBox: "0 0 460 76", role: "img", "aria-label": `Triage score ${V.score} out of 100, stacked by area` }, kids);
}
function gauge(V) {
  const cx = 160, cy = 150, R = 110, col = tierVar(V);
  const kids = [sv("path", { d: arc(cx, cy, R, Math.PI, 2 * Math.PI), fill: "none", stroke: "var(--fill-1)", "stroke-width": 16, "stroke-linecap": "round" })];
  if (V.score > 0) kids.push(sv("path", { d: arc(cx, cy, R, Math.PI, Math.PI + (Math.PI * Math.min(V.score, 100)) / 100), fill: "none", stroke: col, "stroke-width": 16, "stroke-linecap": "round" }));
  [[20, "20 review"], [50, "50 seize"]].forEach(([v, t]) => {
    const a = Math.PI + (Math.PI * v) / 100, [x0, y0] = pol(cx, cy, R - 14, a), [x1, y1] = pol(cx, cy, R + 14, a), [tx, ty] = pol(cx, cy, R + 26, a);
    kids.push(sv("line", { x1: x0, y1: y0, x2: x1, y2: y1, class: "axis-line", "stroke-dasharray": "2 2" }), sv("text", { x: tx, y: ty, "text-anchor": v < 50 ? "end" : "start" }, t));
  });
  kids.push(sv("text", { x: cx, y: 132, "text-anchor": "middle", style: "font-size:44px;font-weight:700;fill:var(--label-1)" }, String(V.score)), sv("text", { x: cx, y: 152, "text-anchor": "middle" }, "triage score, out of 100"));
  return sv("svg", { class: "chart", viewBox: "0 0 320 170", role: "img", style: "max-width:320px", "aria-label": `Triage score ${V.score} out of 100` }, kids);
}

function lensBars(app, V) {
  return el("div", { class: "stack gap5" }, V.lenses.map((l) => {
    const un = l.state === "unassessed";
    const b = el("button", { type: "button", class: "lens", "aria-label": `${l.name}: ${un ? "not assessed" : l.score}`, onClick: () => lensSheet(app, V, l) }, [
      el("span", { class: "t-subhead w5" }, l.name),
      el("span", { class: "t-subhead num" }, un ? el("span", { class: "c-3" }, "not assessed") : [el("b", { class: "w6" }, String(l.score)), el("span", { class: "c-3" }, ` of 20${l.raw > l.score ? ", capped" : ""}`)]),
      el("div", { class: "meter", style: un ? "opacity:.5" : "" }, un ? null : el("i", { style: `width:${Math.min(100, l.score * 5)}%;${l.state === "partial" ? "opacity:.65" : ""}` })),
      un || l.state === "partial" ? el("span", { class: "t-footnote c-3", style: "grid-column:1/3" }, `${un ? "Not assessed" : "Partly assessed"}${noteBody(l) ? `: ${noteBody(l)}` : ""}`) : null]);
    return b;
  }));
}

function reasonRows(app, V, list) {
  return el("div", { class: "rows" }, list.map((r) => el("button", { type: "button", class: "row", style: "text-align:left;width:100%", onClick: () => reasonSheet(app, V, r) }, [
    el("span", { class: "grow" }, [el("span", { class: "tag", style: "display:block" }, CLASS_NAME[r.class] ?? r.class), el("span", { class: "title", style: "white-space:normal;display:block" }, cleanText(r.text)), el("span", { class: "meta", style: "white-space:normal;display:block" }, `${lensName(V, r.lens)} · +${r.pts} · ${plural((r.modules ?? []).length, "source")}`)]),
    icon("chevron", "chev")])));
}

export function mountVerdict(host, app, fact, truncations = []) {
  if (!fact) { host.appendChild(el("div", { class: "card flat" }, el("p", { class: "t-subhead c-2" }, "The triage verdict did not complete, so there is no recommendation to show. Findings are still on the Correlation page."))); return; }
  const V = parseVerdict(fact), [word, tier] = TIER[V.tier], col = tierVar(V);
  const trimmed = new Map();
  for (const t of truncations) if (t.Total > t.Carried) { const x = trimmed.get(t.SubArtifact) ?? trimmed.set(t.SubArtifact, { c: 0, n: 0 }).get(t.SubArtifact); x.c += t.Carried; x.n += t.Total; }
  const notExamined = [...V.notExamined, ...[...trimmed].map(([s, x]) => `${s} table trimmed in this report (${fmtN(x.c)} of ${fmtN(x.n)} rows; the rest are in facts.json)`)];
  const sub = V.text.includes("—") ? V.text.split("—").slice(1).join("—").trim() : V.text;
  const conf = V.tier === "LOW" ? null : V.confidence;
  let mode = "bar";
  const scoreHost = el("div", { class: "score-host" });
  const drawScore = () => { scoreHost.replaceChildren(mode === "bar" ? stacked(V) : gauge(V)); };
  const seg = el("div", { class: "seg", role: "group", "aria-label": "Score view" }, [["bar", "Stacked bar"], ["gauge", "Gauge"]].map(([k, t]) => el("button", { type: "button", "aria-pressed": String(k === mode), onClick: (e) => { mode = k; seg.querySelectorAll("button").forEach((b) => b.setAttribute("aria-pressed", String(b === e.currentTarget))); drawScore(); } }, t)));
  drawScore();
  tip.bind(scoreHost, ".lens-seg", (t) => lensTip(V, V.lenses[+t.dataset.lens]));
  scoreHost.addEventListener("click", (e) => { const t = e.target.closest(".lens-seg"); if (t) lensSheet(app, V, V.lenses[+t.dataset.lens]); });

  const whyOn = V.tier !== "LOW" && V.reasons.length > 0;
  const hero = el("section", { class: "card hero", style: `--hero-glow: color-mix(in srgb, ${col} 20%, transparent)` }, el("div", { class: "hero-grid" }, [
    el("div", {}, [
      el("div", { class: "hero-eyebrow" }, [el("span", { class: "sevdot", style: `color:${col}`, "aria-hidden": "true" }), el("span", { class: "t-subhead c-2 w5" }, "Triage verdict")]),
      el("h2", { style: tier ? "" : "font-size:44px" }, word),
      el("p", { class: "t-callout c-2" }, `Score ${V.score} of 100${sub ? `: ${sub}` : ""}.`),
      el("div", { class: "hero-actions" }, [
        el("button", { class: "btn primary", onClick: () => app.go("#/correlation") }, ["Review findings", icon("chevron")]),
        el("button", { class: "btn ghost", onClick: () => decidedSheet(app, V) }, "How this was decided")]),
      conf ? el("p", { class: "t-subhead c-3 hero-note", tabindex: "0", id: "conf-note" }, [`Confidence `, el("b", { class: "c-2" }, conf.toUpperCase()), ` · ${plural(V.confMods.length, "independent module")}`]) : el("p", { class: "t-subhead c-3 hero-note" }, `Areas assessed: ${V.lenses.filter((l) => l.state !== "unassessed").map((l) => l.name).join(", ") || "none"}`),
      V.override ? el("p", { class: "t-subhead c-2 hero-note", style: "margin-top:6px" }, "A live Critical indicator sets this recommendation.") : null,
      V.seizeMatch ? el("p", { class: "t-subhead c-2 hero-note", style: "margin-top:6px" }, `Matched a seize-on-match list${V.reasons[0]?.text ? `: ${cleanText(V.reasons[0].text)}` : ""}`) : null,
      V.explain ? el("p", { class: "t-subhead c-3 hero-note", style: "margin-top:6px" }, V.explain) : null,
      V.tier === "LOW" && V.caveat ? el("p", { class: "t-subhead c-3 hero-note" }, V.caveat) : null,
      V.label ? el("p", { class: "t-footnote c-3 hero-note" }, V.label) : null,
    ]),
    el("div", { class: "stack gap5" }, [el("div", { class: "flex between" }, [el("span", { class: "t-subhead c-3" }, "Five areas, each capped at 20"), seg]), scoreHost, lensBars(app, V),
      V.tier === "LOW" && V.reasons.length ? el("div", {}, [h4("Why we say this"), reasonRows(app, V, V.reasons)]) : null]),
  ]));
  const confEl = hero.querySelector("#conf-note");
  if (confEl) tip.bind(confEl.parentElement, "#conf-note", () => ({ title: `Confidence: ${conf}`, rows: [["Independent modules", String(V.confMods.length)], ...V.confMods.map((m) => [m, ""])], note: "Analyzers do not count as independent sources." }));

  const out = [hero];
  // what to do now
  const fde = V.handling?.fde_volumes ?? [], enc = V.handling?.running_encryptors ?? [];
  const acts = [];
  if ((fde.length || enc.length) && !V.actions.some((a) => /power off/i.test(a.text))) acts.push({ lead: sevPill("critical", fde.length ? "fde" : "ioc", fde.length ? "Encryption" : "Encryptor running"), text: fde.length ? `Do not power off: full-disk encryption is active on ${fde.join(", ")}.` : `Do not power off: an encryption program is running (${enc.join(", ")}).` });
  V.actions.forEach((a) => { const r = a.reason_id && V.reasons.find((x) => x.reason_id === a.reason_id); acts.push({ lead: el("span", { class: a.level === "act" ? "tag" : "tag", style: `color:${a.level === "act" ? "var(--tint-strong)" : "var(--label-3)"}` }, a.level === "act" ? "Do now" : "Note"), text: a.text, reason: r }); });
  const doNow = el("section", { class: "card", "aria-label": "What to do now" }, [
    el("div", { class: "card-head" }, el("div", {}, [el("h3", {}, "What to do now"), el("p", { class: "sub" }, "Select an action to see the evidence behind it")])),
    acts.length ? el("div", { class: "rows" }, acts.map((a) => el(a.reason ? "button" : "div", { class: "row", style: "text-align:left;width:100%", ...(a.reason ? { type: "button", onClick: () => reasonSheet(app, V, a.reason) } : {}) }, [el("span", { style: "min-width:64px;flex:none" }, a.lead), el("span", { class: "grow title", style: "white-space:normal" }, cleanText(a.text)), a.reason ? icon("chevron", "chev") : null])))
      : el("p", { class: "t-subhead c-3" }, "No on-scene action needed from what was checked."),
    notExamined.length ? el("div", { class: "inset", style: "margin-top:16px;background:var(--fill-2);border-radius:var(--r-row);padding:12px 16px" }, [el("b", { class: "t-subhead" }, "Not examined: "), el("span", { class: "t-subhead c-2" }, cleanText(notExamined.join("; ")))]) : null,
  ]);
  if (!whyOn) { out.push(doNow); host.append(...out); return; }

  // why we say this, with the area filter
  let area = "all";
  const list = el("div", {});
  const chips = el("div", { class: "filters", style: "margin:0 0 12px" });
  const draw = () => {
    chips.replaceChildren(...[["all", "All areas"], ...V.lenses.map((l) => [l.key, l.name])].map(([k, t]) => el("button", { class: "chip", type: "button", "aria-pressed": String(area === k), onClick: () => { area = k; draw(); } }, t)));
    const rs = V.reasons.filter((r) => area === "all" || r.lens === area);
    list.replaceChildren(rs.length ? reasonRows(app, V, rs) : el("p", { class: "t-subhead c-3" }, "No reason in this area."));
  };
  draw();
  const why = el("section", { class: "card", "aria-label": "Why we say this" }, [el("div", { class: "card-head" }, el("div", {}, [el("h3", {}, "Why we say this"), el("p", { class: "sub" }, `${plural(V.reasons.length, "reason")}. Select one for its sources and records.`)])), chips, list]);
  out.push(el("div", { class: "grid", style: "margin-top:20px" }, [el("div", { class: "span-7" }, why), el("div", { class: "span-5" }, doNow)]));
  host.append(...out);
}
