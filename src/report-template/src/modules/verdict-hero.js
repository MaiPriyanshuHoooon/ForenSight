// The Triage Verdict hero (gateway triage-verdict.md section 6): gauge + five lens bars, the reasons, what to do now, and what was not examined.
// Mounted only at the top of the Dashboard on computer scans. The fact is read as transport: it is not a correlation finding.
import { fmtN } from "./dom.js";
import { h, sv, tip, Card } from "./phone-viz-kit.js";
import { onViewLifecycle } from "./view-lifecycle.js";
import { goToFinding, closeDrawer } from "./correlation-drawer.js";
import { SER, parseJ, num, none, kv, dlab, drawer, btn, structTool, plural } from "./insight-kit.js";

const CLASS_NAME = { H: "Match on a loaded list", A: "Linked act", P: "Present, no act linked", X: "Single signal" };
const WORDS = { SEIZE: "SEIZE", REVIEW: "REVIEW ON SCENE", LOW: "LOW PRIORITY", UNKNOWN: "Unrecognised verdict" };

export function parseVerdict(fact) {
  const F = fact.Fields ?? {};
  const tier = ["SEIZE", "REVIEW", "LOW"].includes(F.verdict) ? F.verdict : "UNKNOWN";
  const lenses = parseJ(F.lenses, []).map((l) => ({ ...l, score: num(l.score), raw: num(l.raw), indicators: l.indicators ?? [], state: l.state ?? "assessed" }));
  return {
    id: F.finding_id ?? "TRIAGE-VERDICT-01#1", tier, word: WORDS[tier], text: F.verdict_text ?? "", override: F.override === "critical_ioc", seizeMatch: F.override === "seize_on_match", score: num(F.score), lenses,
    reasons: parseJ(F.reasons, []), explain: F.tier_explanation ?? "", actions: parseJ(F.actions, []), handling: parseJ(F.handling_flags, {}) ?? {},
    confidence: F.confidence ?? "", confMods: String(F.confidence_modules ?? "").split(",").map((s) => s.trim()).filter(Boolean),
    notExamined: parseJ(F.not_examined, []), caveat: F.caveat ?? "", label: F.label ?? "",
  };
}

/** Rose for SEIZE (red only when a Critical forced it), amber for REVIEW ON SCENE, emerald for LOW PRIORITY (operator ruling 2026-11-05). */
export const tierColor = (V) => (V.tier === "SEIZE" ? (V.override ? "var(--color-critical-red)" : "var(--color-high-rose)") : V.tier === "REVIEW" ? "var(--color-warning-amber)" : V.tier === "LOW" ? "var(--color-success-emerald)" : "var(--color-low-slate)");
const lensName = (V, key) => V.lenses.find((l) => l.key === key)?.name ?? key;
const lensCol = (V, key) => SER[Math.max(0, V.lenses.findIndex((l) => l.key === key)) % SER.length];

const pol = (cx, cy, r, a) => [cx + r * Math.cos(a), cy + r * Math.sin(a)];
const arc = (cx, cy, r, a0, a1) => { const [x0, y0] = pol(cx, cy, r, a0), [x1, y1] = pol(cx, cy, r, a1); return `M${x0.toFixed(2)} ${y0.toFixed(2)}A${r} ${r} 0 ${a1 - a0 > Math.PI ? 1 : 0} 1 ${x1.toFixed(2)} ${y1.toFixed(2)}`; };

// the analyzer already prefixes state_note with "Not/Partly assessed:"; show the body once
const noteBody = (l) => (l.state_note || "").replace(/^(Not|Partly) assessed:\s*/, "");

function lensRows(V, l) {
  if (l.state === "unassessed") return [["Not assessed", noteBody(l) || "The modules or lists this area needs were not available."], ["", "It adds nothing to the score and is not a zero."]];
  const rows = l.indicators.length ? l.indicators.map((x) => x.superseded_by ? [x.label, `0, counted under ${x.superseded_by}`] : [x.label, `+${x.pts}`]) : [["No indicator found", "0"]];
  if (l.raw > l.score) rows.push(["Capped", `raw ${l.raw}, capped at 20`]);
  if (l.state === "partial") rows.push(["Partly assessed", noteBody(l) || "Some inputs were missing."]);
  return rows;
}
const scoreTip = (V) => tip(`Score ${V.score} out of 100`, V.lenses.flatMap((l) => [[l.name, l.state === "unassessed" ? "not assessed" : String(l.score)], ...(l.state === "unassessed" ? [] : l.indicators.map((x) => [`  + ${x.label}`, x.superseded_by ? `0, counted under ${x.superseded_by}` : String(x.pts)]))]));
const lensTip = (V, l) => tip(l.state === "unassessed" ? `${l.name}: not assessed` : `${l.name}: ${l.score}`, lensRows(V, l));

function lensDrawer(V, l) {
  drawer("Area", l.name, [
    h("h3", { class: "text-[17px] font-semibold text-text-primary mt-3" }, `${l.name}: ${l.state === "unassessed" ? "not assessed" : l.score}`),
    l.state_note ? h("p", { class: "iv-note" }, l.state_note) : null,
    dlab("Indicators that earned points"),
    l.indicators.length ? l.indicators.map((x) => h("div", { class: "iv-ind" }, [
      kv([["Indicator", x.label], ["Points", x.superseded_by ? `0, counted under ${x.superseded_by}` : `+${x.pts}`], ["Kind", CLASS_NAME[x.class] ?? x.class], ["Records behind it", x.rows], ["Replaced by", x.superseded_by]]),
      ...(x.finding_ids ?? []).slice(0, 3).map((id) => btn("Open the finding ›", () => { closeDrawer(); goToFinding(id); })),
    ])) : none("No indicator found in this area"),
    l.raw > l.score ? h("p", { class: "iv-note" }, `Raw ${l.raw}, capped at 20.`) : null,
  ].flat());
}

function reasonDrawer(V, r) {
  const ind = V.lenses.flatMap((l) => l.indicators).find((x) => x.id === r.reason_id);
  const cited = (ind?.cited ?? []).map((c) => (typeof c === "string" ? c : [c.sub_artifact, c.text].filter(Boolean).join(" · ")));
  drawer(CLASS_NAME[r.class] ?? "Reason", lensName(V, r.lens), [
    h("h3", { class: "text-[17px] font-semibold text-text-primary mt-3" }, r.text),
    kv([["Area", lensName(V, r.lens)], ["Points", `+${r.pts}`], ["Kind", CLASS_NAME[r.class] ?? r.class], ["Records behind it", ind?.rows]]),
    dlab("Independent sources"),
    h("div", { class: "iv-chips" }, (r.modules ?? []).map((m) => h("span", { class: "chip sm" }, m))),
    ...(cited.length ? [dlab("Example records"), h("pre", { class: "iv-pre" }, cited.join("\n"))] : []),
    ...((r.finding_ids ?? []).length ? [dlab("Evidence"), ...r.finding_ids.map((id) => btn("Open the finding ›", () => { closeDrawer(); goToFinding(id); }))] : []),
  ]);
}

// ---- gauge (default) and stacked bar ---------------------------------------------------------------
function gauge(V) {
  const col = tierColor(V), cx = 160, cy = 160, R = 120;
  const kids = [sv("path", { d: arc(cx, cy, R, Math.PI, 2 * Math.PI), fill: "none", stroke: "var(--color-border-rest)", "stroke-width": 20, "stroke-linecap": "round" })];
  if (V.score > 0) kids.push(sv("path", { class: "iv-fill", d: arc(cx, cy, R, Math.PI, Math.PI + (Math.PI * Math.min(V.score, 100)) / 100), fill: "none", stroke: col, "stroke-width": 20, "stroke-linecap": "round" }));
  [[20, "20 review"], [50, "50 seize"]].forEach(([v, t]) => {
    const a = Math.PI + (Math.PI * v) / 100, [x0, y0] = pol(cx, cy, R - 15, a), [x1, y1] = pol(cx, cy, R + 15, a), [tx, ty] = pol(cx, cy, R + 27, a);
    kids.push(sv("line", { x1: x0, y1: y0, x2: x1, y2: y1, class: "ax", "stroke-dasharray": "2 2" }), sv("text", { x: tx, y: ty, "text-anchor": v < 50 ? "end" : "start", style: "font-size:10px" }, t));
  });
  kids.push(sv("g", { ...scoreTip(V), tabindex: "0", class: "iv-score", "aria-label": `Triage score ${V.score} out of 100. Hover for every point.` }, [
    sv("rect", { x: 90, y: 92, width: 140, height: 80, fill: "transparent" }),
    sv("text", { x: cx, y: 150, "text-anchor": "middle", class: "iv-num" }, String(V.score)),
    sv("text", { x: cx, y: 172, "text-anchor": "middle", style: "font-size:12px" }, "triage score, out of 100"),
  ]));
  return sv("svg", { class: "ch iv-gauge", viewBox: "0 0 320 200", role: "img", "aria-label": `Triage score ${V.score} out of 100` }, kids);
}
function stacked(V) {
  const W = 460, sc = W / 100, col = tierColor(V);
  let x = 0;
  const kids = [sv("rect", { x: 0, y: 34, width: W, height: 26, rx: 6, fill: "var(--color-border-rest)" })];
  V.lenses.forEach((l, i) => {
    if (l.state === "unassessed" || !l.score) return;
    const w = l.score * sc;
    kids.push(sv("rect", { x, y: 34, width: w, height: 26, fill: SER[i % SER.length], stroke: "var(--color-bg-base)", "stroke-width": 1.5, ...lensTip(V, l), tabindex: "0", class: "iv-seg-bar", onClick: () => lensDrawer(V, l) }));
    x += w;
  });
  [[20, "review 20"], [50, "seize 50"]].forEach(([v, t]) => kids.push(sv("line", { x1: v * sc, y1: 26, x2: v * sc, y2: 68, class: "ax", "stroke-dasharray": "2 2" }), sv("text", { x: v * sc, y: 82, "text-anchor": "middle", style: "font-size:10px" }, t)));
  kids.push(sv("text", { x: 0, y: 20, class: "iv-num2", style: `fill:${col}` }, `${V.score}`), sv("text", { x: W, y: 20, "text-anchor": "end", style: "font-size:11px" }, "out of 100"));
  return sv("svg", { class: "ch", viewBox: "0 0 460 90", role: "img", "aria-label": `Triage score ${V.score} out of 100, stacked by area` }, kids);
}

function lensBars(V) {
  return h("div", { class: "iv-lenses" }, V.lenses.map((l, i) => {
    const un = l.state === "unassessed", col = SER[i % SER.length];
    return h("button", { type: "button", class: "iv-lens", ...lensTip(V, l), "aria-label": `${l.name}: ${un ? "not assessed" : l.score}`, onClick: () => lensDrawer(V, l) }, [
      h("span", { class: "iv-lname" }, [h("i", { class: "dot", style: `background:${col}` }), l.name]),
      h("span", { class: `iv-track ${un ? "un" : l.state === "partial" ? "part" : ""}` }, un ? null : h("i", { style: `width:${Math.min(100, l.score * 5)}%;background:${col}` })),
      h("span", { class: "mono iv-val" }, un ? "—" : String(l.score)),
      un || l.state === "partial" ? h("span", { class: "iv-lnote" }, `${un ? "Not assessed" : "Partly assessed"}${noteBody(l) ? `: ${noteBody(l)}` : ""}`) : null,
    ]);
  }));
}

const reasonList = (V, list) => h("div", { class: "iv-reasons" }, list.map((r) => h("button", { type: "button", class: "iv-reason", ...tip(r.text, [["Area", lensName(V, r.lens)], ["Kind", CLASS_NAME[r.class] ?? r.class], ["Points", `+${r.pts}`], ["Sources", plural((r.modules ?? []).length, "module")], ["", "Click for the evidence"]]), onClick: () => reasonDrawer(V, r) }, [
  h("span", { class: "iv-kind", style: `color:${lensCol(V, r.lens)}` }, CLASS_NAME[r.class] ?? r.class),
  h("span", { class: "iv-rtext" }, r.text),
  h("span", { class: "iv-rmeta" }, `${lensName(V, r.lens)} · +${r.pts}`),
])));

/** Mounts the hero cards into `host`. `fact` is null when this scan produced no verdict. */
export function mountVerdictHero(host, fact, truncations = []) {
  host.classList.add("pv");
  if (!fact) { host.appendChild(h("div", { class: "iv-quiet" }, "The triage verdict did not complete.")); return { show() {} }; }
  const V = parseVerdict(fact), col = tierColor(V), cards = [];
  const trimmed = new Map();
  for (const t of truncations) if (t.Total > t.Carried) { const x = trimmed.get(t.SubArtifact) ?? trimmed.set(t.SubArtifact, { c: 0, n: 0 }).get(t.SubArtifact); x.c += t.Carried; x.n += t.Total; }
  const notExamined = [...V.notExamined, ...[...trimmed].map(([s, x]) => `${s} table trimmed in this report (${fmtN(x.c)} of ${fmtN(x.n)} rows; the rest are in facts.json)`)];
  const grid = h("div", { class: "iv-flow" });
  host.append(grid);

  // LOW PRIORITY folds the reasons into the hero; otherwise the card exists only when there is something to say
  const foldReasons = V.tier === "LOW" && V.reasons.length > 0;
  const sw = structTool([["gauge", "Gauge"], ["bar", "Number and stacked bar"]], "gauge", () => cards[0].draw());
  cards.push(Card(grid, { title: "Triage verdict", mode: "dom", cls: "iv iv-hero", tools: [sw.node], draw(zi) {
    const conf = V.tier === "LOW" ? null : V.confidence;
    zi.replaceChildren(...[
      h("div", { class: "iv-head" }, [
        h("div", { class: "iv-word", style: `color:${col}` }, [h("i", { class: "dot big", style: `background:${col}` }), V.word]),
        h("div", { class: "iv-sub" }, V.text.includes("—") ? V.text.split("—").slice(1).join("—").trim() : V.text),
        conf ? h("div", { class: "iv-conf", ...tip(`Confidence: ${conf}`, [["Independent modules", String(V.confMods.length)], ...V.confMods.map((m) => ["", m]), ["", "Analyzers do not count as independent sources."]]) }, [`Confidence `, h("b", {}, conf.toUpperCase()), ` · ${plural(V.confMods.length, "independent module")}`]) : h("div", { class: "iv-conf" }, `Areas assessed: ${V.lenses.filter((l) => l.state !== "unassessed").map((l) => l.name).join(", ") || "none"}`),
        V.override ? h("div", { class: "iv-note" }, "A live Critical indicator sets this recommendation.") : null,
        V.seizeMatch ? h("div", { class: "iv-note" }, `Matched a seize-on-match list${V.reasons[0]?.text ? `: ${V.reasons[0].text}` : ""}`) : null,
        V.explain ? h("div", { class: "iv-note", ...tip("Why this tier", [["", V.explain]]) }, V.explain) : null,
      ]),
      sw.get() === "bar" ? stacked(V) : gauge(V),
      lensBars(V),
      foldReasons ? h("div", { class: "iv-fold-why" }, [dlab("Why we say this"), reasonList(V, V.reasons)]) : null,
      V.tier === "LOW" && V.caveat ? h("p", { class: "iv-caveat" }, V.caveat) : null,
      V.label ? h("p", { class: "iv-label" }, V.label) : null,
    ].filter(Boolean));
  } }));

  const hasWhy = V.tier !== "LOW" && V.reasons.length > 0;
  if (hasWhy) cards.push(Card(grid, { title: "Why we say this", mode: "dom", cls: "iv iv-side", flt: { groups: [{ key: "lens", label: "Area", opts: [["all", "All"], ...V.lenses.map((l) => [l.key, l.name])] }] }, draw(zi, F) {
    const list = V.reasons.filter((r) => F.g.lens === "all" || r.lens === F.g.lens);
    zi.replaceChildren(list.length ? reasonList(V, list) : none("No reason in this area"));
  } }));

  cards.push(Card(grid, { title: "What to do now", mode: "dom", cls: hasWhy ? "iv iv-wide" : "iv", draw(zi) {
    const fde = V.handling?.fde_volumes ?? [], enc = V.handling?.running_encryptors ?? [];
    const kids = [];
    if ((fde.length || enc.length) && !V.actions.some((a) => /power off/i.test(a.text))) kids.push(h("div", { class: "iv-act act" }, [h("span", { class: "ic" }, "!"), h("span", {}, fde.length ? `Do not power off: full-disk encryption is active on ${fde.join(", ")}.` : `Do not power off: an encryption program is running (${enc.join(", ")}).`)]));
    V.actions.forEach((a) => {
      const r = a.reason_id && V.reasons.find((x) => x.reason_id === a.reason_id);
      kids.push(h(r ? "button" : "div", { ...(r ? { type: "button", onClick: () => reasonDrawer(V, r), ...tip("Why this action", [["", "Click for the evidence behind it"]]) } : {}), class: `iv-act ${a.level === "act" ? "act" : "info"}` }, [h("span", { class: "ic" }, a.level === "act" ? "!" : "i"), h("span", {}, a.text)]));
    });
    if (!kids.length) kids.push(none("No on-scene action needed from what was checked"));
    if (notExamined.length) kids.push(h("div", { class: "iv-notex", ...tip("Not examined", notExamined.map((t) => ["", t])) }, [h("b", {}, "Not examined: "), notExamined.join("; ")]));
    zi.replaceChildren(h("div", { class: "iv-acts" }, kids));
  } }));

  const show = () => cards.forEach((c) => c.layout());
  onViewLifecycle(host, { enter: () => requestAnimationFrame(show) });
  return { show };
}
