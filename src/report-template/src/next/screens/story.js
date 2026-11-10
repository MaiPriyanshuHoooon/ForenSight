// Story: what happened on the machine in order, folded by day and stage, from the correlation findings; then where files went (data movement).
import { el, fmtN } from "../../modules/dom.js";
import { buildStory, STAGES } from "../../modules/insight-story.js";
import { buildFlow } from "../../modules/data-movement.js";
import { parseVerdict } from "../../modules/verdict-hero.js";
import { GROUP_NAME } from "../../modules/correlation.js";
import { toLocal, dayIndex } from "../../modules/correlation-ui.js";
import { SYSTEM_ACCT, SEV_NAME, hm, dkey, dlabel, when } from "../../modules/insight-kit.js";
import { sheet, sevPill, tip, vizTools } from "../shell/kit.js";
import { icon, sv } from "../shell/icons.js";
import { pageHead, sectionH, empty, card, seg, chipRow, plural, h4, kvRows, preBox } from "../shell/ui.js";

const RANK = { low: 0, medium: 1, high: 2, critical: 3 };
const lineTip = (f) => ({ title: f.line, rows: [["Severity", SEV_NAME[f.tier], f.tier], ["When", f.t0 == null ? "no time recorded" : when(f.t0)], ["Accounts", f.accounts.join(", ") || "not recorded"], ["Steps", plural(f.steps.length, "step")]], note: "Click for the details" });

function findingSheet(app, f) {
  sheet.open({ title: f.title, sub: `${SEV_NAME[f.tier]} · ${f.rule}`, body: [
    kvRows([["When", f.t0 == null ? "no time recorded" : `${when(f.t0)}${f.t1 && f.t1 !== f.t0 ? ` to ${when(f.t1)}` : ""}`], ["Accounts", f.accounts.join(", ") || "not recorded"], ["How complete", f.completeness], ["Kind", GROUP_NAME[f.group] ?? f.group]]),
    h4("Steps"),
    el("ol", { class: "steps" }, f.steps.map((s) => el("li", { class: "sig" }, [el("span", { class: "node" }), el("div", {}, [el("div", { class: "step-top" }, [el("b", { class: "t-body w6" }, `${s.step}${s.record_count > 1 ? ` ×${s.record_count}` : ""}`), el("span", { class: "t-footnote c-3 num" }, s.ms == null ? "no time" : hm(s.ms))]),
      s.item ? el("div", { class: "t-subhead c-2 mono", style: "word-break:break-all" }, s.item) : null, s.sub_artifact ? el("div", { class: "t-footnote c-3" }, s.sub_artifact) : null])]))),
    ...(f.evidence.length ? [h4("Evidence"), preBox(f.evidence)] : []), ...(f.others.length ? [h4("Other explanations"), preBox(f.others)] : []),
  ], foot: el("button", { class: "btn primary grow", onClick: () => { sheet.close(true); app.go(`#/correlation/${encodeURIComponent(f.id)}`); } }, "Open on the Correlation page") });
}

const stageChip = (s) => el("span", { class: "tag", style: "color:var(--tint-strong);min-width:92px;display:inline-flex;gap:6px" }, [el("span", { "aria-hidden": "true" }, STAGES[s][0]), s]);
const line = (app, f) => el("button", { type: "button", class: `frow story${f.low ? " dim" : ""}`, "data-i": "", onClick: () => findingSheet(app, f), style: f.low ? "opacity:.7" : "" }, [
  el("span", { class: "ftime" }, f.t0 == null ? "--:--" : hm(f.t0)), el("span", { class: "gly" }, stageGlyph(f)), el("span", {}, [el("span", { class: "ftitle" }, f.line), el("span", { class: "fchain" }, [stageChip(f.stage), f.accounts.length ? el("b", {}, f.accounts.slice(0, 2).join(", ")) : null])]), el("span", { class: "fact" }, sevPill(f.tier)), icon("chevron", "chev")]);
const stageGlyph = (f) => el("span", { class: `sevdot ${f.tier}`, role: "img", "aria-label": f.tier });

function narrative(app, list, st, lowAll) {
  if (!list.length) return empty("No linked activity found for these filters. Findings are on the Correlation page.");
  const days = new Map();
  list.forEach((f) => { const k = f.t0 == null ? "none" : dkey(f.t0); (days.get(k) ?? days.set(k, []).get(k)).push(f); });
  const keys = [...days.keys()].sort((a, b) => (a === "none" ? 1 : b === "none" ? -1 : a.localeCompare(b)));
  const out = keys.map((k) => {
    const byStage = new Map();
    days.get(k).forEach((f) => (byStage.get(f.stage) ?? byStage.set(f.stage, []).get(f.stage)).push(f));
    return el("section", { class: "gcard card flat", style: "margin-bottom:14px" }, [el("div", { class: "ghead" }, [el("h3", { class: "t-headline" }, k === "none" ? "No time recorded" : dlabel(k)), el("span", { class: "t-footnote c-3" }, plural(days.get(k).length, "event"))]),
      ...[...byStage].map(([stage, items]) => {
        if (items.length === 1) return line(app, items[0]);
        const worst = items.reduce((t, x) => (RANK[x.tier] > RANK[t] ? x.tier : t), "low");
        return el("details", { class: "iv-fold" }, [el("summary", { class: "frow story", style: "cursor:pointer;list-style:none" }, [el("span", { class: "ftime" }, "▸"), el("span", { class: "gly" }, stageGlyph({ tier: worst })), el("span", {}, [el("span", { class: "ftitle" }, `${items.length} ${STAGES[stage][2]}`), el("span", { class: "fchain" }, [stageChip(stage), "Open to list them"])]), el("span", { class: "fact" }, sevPill(worst)), icon("chevron", "chev")]), ...items.map((f) => line(app, f))]);
      })]);
  });
  if (lowAll.length) out.push(el("button", { type: "button", class: "chip", "aria-pressed": String(st.showLow), onClick: () => { st.showLow = !st.showLow; st.redraw(); } }, `${st.showLow ? "Hide" : "Show"} ${plural(lowAll.length, "weak link")} (joined by program name only)`));
  return el("div", {}, out);
}

function swimlane(app, list, zoomRef) {
  if (!list.length) return empty("No linked activity found for these filters.");
  const stages = Object.keys(STAGES).filter((s) => list.some((f) => f.stage === s)), W = Math.max(600, document.querySelector(".page")?.clientWidth - 90 || 1000), LH = 54, L = 110, T = 30, R = W - 24;
  const dated = list.filter((f) => f.t0 != null), noT = list.filter((f) => f.t0 == null);
  const lo0 = dated.length ? Math.min(...dated.map((f) => f.t0)) : 0, hi0 = dated.length ? Math.max(...dated.map((f) => f.t1 ?? f.t0)) : 1, pad = (hi0 - lo0) * 0.04 || 6e4;
  const a = zoomRef.a ?? lo0 - pad, b = zoomRef.b ?? hi0 + pad, NT = noT.length ? 90 : 0, X = (t) => L + ((t - a) / (b - a)) * (R - L - NT);
  const kids = [];
  stages.forEach((s, i) => kids.push(sv("rect", { x: 0, y: T + i * LH, width: W, height: LH, fill: i % 2 ? "var(--fill-3)" : "transparent" }), sv("text", { x: 8, y: T + i * LH + LH / 2 + 4, style: "fill:var(--label-2);font-size:12px" }, s)));
  if (dated.length) for (let i = 0; i <= 5; i++) { const t = a + ((b - a) * i) / 5, x = X(t); kids.push(sv("line", { class: "grid-line", x1: x, y1: T, x2: x, y2: T + stages.length * LH }), sv("text", { x, y: T - 10, "text-anchor": "middle" }, `${dkey(t).slice(5)} ${hm(t)}`)); }
  if (noT.length) kids.push(sv("text", { x: R - 30, y: T - 10, "text-anchor": "middle" }, "no time"));
  const slots = new Map(); let nt = 0;
  list.forEach((f, idx) => {
    const li = stages.indexOf(f.stage); let x, y;
    if (f.t0 != null) { if (f.t0 < a || f.t0 > b) return; x = X(f.t0); const used = slots.get(li) ?? slots.set(li, []).get(li); const slot = used.filter((q) => Math.abs(q - x) < 16).length; used.push(x); y = T + li * LH + 15 + (slot % 3) * 14; }
    else { x = R - 30 + ((nt % 3) - 1) * 18; y = T + li * LH + 15 + (Math.floor(nt / 3) % 3) * 14; nt++; }
    kids.push(sv("g", { tabindex: "0", role: "button", "data-i": idx, style: "cursor:pointer" }, [sv("circle", { cx: x, cy: y, r: 13, fill: "transparent" }), sv("rect", { x: x - 6, y: y - 6, width: 12, height: 12, rx: 2, transform: `rotate(45 ${x} ${y})`, fill: `var(--sev-${f.tier})`, stroke: "var(--canvas)" })]));
  });
  const svg = sv("svg", { class: "chart", viewBox: `0 0 ${W} ${T + stages.length * LH + 10}`, role: "group", "aria-label": "Findings by stage over time" }, kids);
  svg.addEventListener("click", (e) => { const g = e.target.closest("[data-i]"); if (g) findingSheet(zoomRef.app, list[+g.dataset.i]); });
  tip.bind(svg, "[data-i]", (g) => lineTip(list[+g.dataset.i]));
  return el("div", {}, [svg, el("p", { class: "note" }, "Diamond colour is the severity; the row is the stage. Zoom narrows the time span.")]);
}

// ---- data movement ---------------------------------------------------------------------------------
function movement(app, facts) {
  const D = buildFlow(facts);
  if (!D.sources.length && !D.exits.length) return null;
  let folder = "all", exitK = "all", gap = false;
  const body = el("div", {});
  const sh = (title, sub, rows, note) => sheet.open({ title, sub, body: [rows ? kvRows(rows) : null, note ? preBox(note) : null] });
  function draw() {
    const srcs = D.sources.filter((x) => folder === "all" || x.name === folder);
    const archs = Object.entries(D.archBy).filter(([k]) => folder === "all" || k === folder);
    const exits = D.exits.filter((e) => exitK === "all" || (exitK === "usb" ? e.usb.length > 0 : exitK === "fixed" ? e.usb.length === 0 : false));
    const showCloud = (exitK === "all" || exitK === "cloud") && D.onedrive > 0;
    const col = (title, items) => el("div", { class: "stack gap3", style: "min-width:0" }, [el("div", { class: "t-caption c-3", style: "letter-spacing:.4px;text-transform:uppercase" }, title), ...(items.length ? items : [el("div", { class: "t-footnote c-3" }, "None")])]);
    const node = (label, v, subl, onClick, max) => el("button", { type: "button", class: "row", style: "text-align:left;width:100%;padding:10px 14px;background:var(--fill-2)", onClick }, [el("span", { class: "grow" }, [el("span", { class: "title", style: "display:block" }, label), subl ? el("span", { class: "meta", style: "display:block" }, subl) : null, el("span", { class: "meter", style: "display:block;margin-top:6px" }, el("i", { style: `width:${Math.max(6, (v / max) * 100)}%` }))]), el("b", { class: "num" }, fmtN(v))]);
    const mx = Math.max(1, ...srcs.map((s) => s.files), ...archs.map(([, n]) => n), ...exits.map((e) => e.files), D.onedrive);
    body.replaceChildren(
      el("div", { class: "grid", style: "gap:var(--s5)" }, [
        el("div", { class: "span-4" }, col("Your folders", srcs.map((s) => node(s.name, s.files, "files seen opened", () => sh(s.name, "Your folder", [["Files seen opened", s.files]], s.ex), mx)))),
        el("div", { class: "span-4" }, col("Archives opened", archs.map(([k, n]) => node(`Archives in ${k}`, n, "their contents were not read", () => sh(`Archives in ${k}`, "Archives", [["Archives seen", n]], D.arch.filter((x) => x.folder === k).map((x) => x.t)), mx)))),
        el("div", { class: "span-4" }, col("Exits: volumes and cloud", [...exits.map((e) => node(`${e.drive} ${e.vol || "unnamed volume"}`, e.files, e.usb.length ? e.usb[0].dev.replace(/ \(serial.*/, "") : "no matching USB history", () => sh(`${e.drive} ${e.vol || "unnamed volume"}`, "Volume", [["Drive", e.drive], ["Volume name", e.vol], ["Files seen opened from it", e.files], ["Last access", e.last ? when(e.last) : "no time recorded"], ["USB device", e.usb.map((u) => u.dev).join(", ")]], e.ex), mx)), ...(showCloud ? [node("Cloud-sync folder", D.onedrive, "account not shown here", () => sh("Cloud-sync folder", "Cloud", [["Files seen opened inside it", D.onedrive]], D.cloud.map((c) => `${c.app ?? c.provider ?? "Cloud"}: ${c.path ?? c.cloud_root ?? ""}`)), mx)] : [])]))]),
      el("p", { class: "note", style: "margin-top:12px" }, gap ? "No copy from these archives to those places was recorded; none is implied." : "A bar is how many opened files lived there. Recorded links are the files themselves; nothing here claims a copy happened."),
      D.rules.length ? el("p", { class: "note" }, D.rules.join(" · ")) : null);
  }
  const ctrls = el("div", { class: "filters", style: "margin:0 0 16px" }, [
    chipRow([["all", "All folders"], ...D.sources.map((x) => [x.name, x.name])], () => folder, (v) => { folder = v; draw(); }),
    chipRow([["all", "All exits"], ["usb", "USB match"], ["fixed", "No USB match"], ["cloud", "Cloud"]], () => exitK, (v) => { exitK = v; draw(); })]);
  draw();
  return card("Data movement", "Files seen opened, by where they lived and where they went.", el("div", {}, [ctrls, body]));
}

export async function mount(host, app) {
  const state = { showLow: false, redraw: () => {} };
  host.append(pageHead("Story", "What happened on this machine, in order, then where files went."), el("div", { class: "card flat" }, el("p", { class: "t-subhead c-3" }, "Reading the findings.")));
  let facts, vf;
  try { [facts, vf] = await Promise.all([app.allFacts(), app.verdict()]); } catch (e) { host.lastChild.replaceChildren(el("p", { class: "t-subhead c-2" }, `The findings could not be read: ${e?.message ?? e}`)); return {}; }
  host.lastChild.remove();
  const all = buildStory(facts);
  if (vf) { const V = parseVerdict(vf); host.appendChild(el("a", { class: "chip", href: "#/dashboard", style: "margin-bottom:20px" }, [el("span", { class: "sevdot", style: "color:var(--sev-high)" }), `${V.word}, score ${V.score}. See it on the Dashboard`])); }
  const f = { sev: "all", acct: "all", day: null, mode: "narr" };
  const accts = [...new Set(all.flatMap((x) => x.accounts))].filter((a) => !SYSTEM_ACCT.test(a)).sort().slice(0, 6);
  const dayCounts = new Map();
  all.filter((x) => x.t0 != null).forEach((x) => dayCounts.set(dkey(x.t0), (dayCounts.get(dkey(x.t0)) ?? 0) + 1));
  const dayKeys = [...dayCounts.keys()].sort();
  const zoomRef = { app, a: null, b: null };
  const out = el("div", {}), strip = el("div", { class: "strip", style: "margin-bottom:16px;overflow-x:auto" });
  const filtered = () => all.filter((x) => (f.sev === "all" || (f.sev === "high" ? RANK[x.tier] >= 2 : x.tier === f.sev)) && (f.acct === "all" || x.accounts.includes(f.acct)) && (f.day == null || (x.t0 != null && dkey(x.t0) === f.day)));
  const drawStrip = () => { const mx = Math.max(1, ...dayCounts.values()); strip.replaceChildren(...dayKeys.map((k) => el("button", { type: "button", class: "day", "aria-pressed": String(f.day === k), title: `${dlabel(k)}: ${plural(dayCounts.get(k), "event")}`, onClick: () => { f.day = f.day === k ? null : k; drawStrip(); draw(); } }, [el("b", {}, String(dayCounts.get(k))), el("i", { style: `height:${Math.max(6, (dayCounts.get(k) / mx) * 54)}px` }), el("span", {}, dlabel(k).slice(4, 10))]))); };
  function draw() {
    const list = filtered(), lowAll = list.filter((x) => x.low);
    state.redraw = draw;
    out.replaceChildren(f.mode === "lane" ? swimlane(app, list, zoomRef) : narrative(app, list.filter((x) => !x.low || state.showLow), state, lowAll));
    sub.textContent = `${plural(list.length, "event")} shown of ${fmtN(all.length)}.`;
  }
  const sub = el("span", { class: "t-subhead c-3" });
  const lanes = () => { const dated = filtered().filter((x) => x.t0 != null); return { lo: dated.length ? Math.min(...dated.map((x) => x.t0)) : 0, hi: dated.length ? Math.max(...dated.map((x) => x.t1 ?? x.t0)) : 1 }; };
  const tools = vizTools({
    zin: () => { const { lo, hi } = lanes(), a = zoomRef.a ?? lo, b = zoomRef.b ?? hi, c = (a + b) / 2, hw = (b - a) / 4; zoomRef.a = c - hw; zoomRef.b = c + hw; if (f.mode === "lane") draw(); },
    zout: () => { const { lo, hi } = lanes(), a = zoomRef.a ?? lo, b = zoomRef.b ?? hi, c = (a + b) / 2, hw = b - a; zoomRef.a = Math.max(lo - 1e5, c - hw); zoomRef.b = Math.min(hi + 1e5, c + hw); if (f.mode === "lane") draw(); },
    reset: () => { zoomRef.a = zoomRef.b = null; f.day = null; drawStrip(); draw(); },
    expand: () => { const c = tools.node.closest(".card"); c.classList.toggle("viz-expanded"); draw(); },
  });
  if (!all.length) host.appendChild(card("Story", null, empty("The correlation engine found no linked activity on this machine. An empty story is a result, not a failure; see Correlation coverage for what it checked.")));
  else host.appendChild(card("Story", "Select a line for its details.", el("div", {}, [
    el("div", { class: "flex between", style: "flex-wrap:wrap;gap:12px;margin-bottom:12px" }, [el("div", { class: "filters", style: "margin:0" }, [chipRow([["all", "All"], ["high", "High and above"], ["medium", "Medium"], ["low", "Low"]], () => f.sev, (v) => { f.sev = v; draw(); }),
      accts.length > 1 ? el("select", { class: "theme-pick", "aria-label": "Account", onChange: (e) => { f.acct = e.target.value; draw(); } }, [["all", "All accounts"], ...accts.map((a) => [a, a])].map(([v, t]) => el("option", { value: v }, t))) : null]), seg([["narr", "Narrative"], ["lane", "Swimlane"]], () => f.mode, (v) => { f.mode = v; draw(); })]),
    dayKeys.length > 1 ? strip : null, sub, el("div", { style: "margin-top:12px" }, out)]), tools.node));
  drawStrip(); draw();
  const dm = movement(app, facts);
  host.append(sectionH("Where files went"), dm ?? card("Data movement", null, empty("No opened-file records to follow in this scan.")));
  return {};
}
void toLocal; void dayIndex;
