// Constellation: the landing universe. Canvas for beams/glow/stars, DOM for nodes and panels; semantic zoom device -> module -> sub-artifact rows with no page switch.
import { el, fmtN, fmtInstant, isInstant } from "../../modules/dom.js";
import { fieldLabelFor, fieldValueFor } from "../../modules/field-labels.js";
import briefs from "../../modules/sub-artifact-briefs.json";
import { parseVerdict } from "../../modules/verdict-hero.js";
import { parseFinding, CORRELATION_MODULE } from "../../modules/correlation.js";
import { expand } from "../../modules/smart-match.js";
import { icon } from "../shell/icons.js";
import { cleanText } from "../shell/text.js";
import { sevPill } from "../shell/kit.js";
import { subRoute } from "../shell/sidebar.js";
import { W as SW, blobFor, matchBlob } from "./search.js";
import brandUrl from "../../assets/forensight-icon-64.png";
import { buildModel, layout, factTitle, rankFacts, rankByTime, factTime, tierOf, RANK, GROUPS } from "./constellation-model.js";
import { factStory, humanWhen, rowLabel } from "./constellation-detail.js";
import { buildTimeIndex, keyOf, sumRange, periodLabel, weekRangeLabel, weekMs, WEEK } from "./constellation-time.js";
import "./constellation.css";

const reduced = () => matchMedia("(prefers-reduced-motion: reduce)").matches;
const outCubic = (t) => 1 - (1 - t) ** 3;
const outBack = (t) => 1 + 2.2 * (t - 1) ** 3 + 1.2 * (t - 1) ** 2;
const clamp = (v, a, b) => Math.max(a, Math.min(b, v));
const SEV = { low: "--sev-low", medium: "--sev-medium", high: "--sev-high", critical: "--sev-critical" };
const SERIES = ["#3aa99f", "#a98bef", "#e0b85c", "#7d8784", "#e87e9f", "#5fb6e8"];
const NS = "http://www.w3.org/2000/svg";
const svg = (tag, a = {}) => { const n = document.createElementNS(NS, tag); for (const [k, v] of Object.entries(a)) n.setAttribute(k, v); return n; };
const verdictCol = (V) => (V?.tier === "SEIZE" ? "--sev-critical" : V?.tier === "REVIEW" ? "--sev-medium" : V?.tier === "LOW" ? "--sev-low" : "--tint");

export function mount(host, app) {
  const model = layout(buildModel(app));
  const root = el("div", { class: "cn", "data-scene": "overview" });
  const cv = el("canvas", { class: "cn-cv", "aria-hidden": "true" });
  const ov = el("div", { class: "cn-ov" });
  const mod = el("div", { class: "cn-mod" });
  root.append(cv, ov, mod);
  document.body.append(root); document.documentElement.classList.add("cn-on");
  const ctx = cv.getContext("2d");
  let W = 1, H = 1, dpr = 1, alive = true, V = null, pal = {};
  const tweens = new Set(); let sceneTw = [];
  const tween = (delay, dur, fn, ease = outCubic, scene = false) => { const t = reduced() ? { t0: 0, dur: 1, fn, ease: (x) => x } : { t0: performance.now() + delay, dur, fn, ease }; tweens.add(t); if (scene) sceneTw.push(t); return t; };
  const killScene = () => { sceneTw.forEach((t) => tweens.delete(t)); sceneTw = []; };

  // ---- camera: critically damped spring toward a target, interruptible, velocity-inheriting
  const cam = { x: 0, y: 0, k: 0.8, vx: 0, vy: 0, vk: 0 }, tgt = { x: 0, y: 0, k: 0.8 };
  const area = () => ({ cy: H * 0.47, top: 70, bot: 205 });
  let fitK = 0.8;
  function fit(instant) {
    let x0 = 1e9, x1 = -1e9, y0 = 1e9, y1 = -1e9;
    for (const n of [...model.modules, ...model.modules.flatMap((m) => [...m.orbs, ...m.sats])]) { const m = n.sub ? 20 : 90; x0 = Math.min(x0, n.x - m); x1 = Math.max(x1, n.x + m); y0 = Math.min(y0, n.y - m); y1 = Math.max(y1, n.y + m); }
    x0 = Math.min(x0, -170); x1 = Math.max(x1, 170); y0 = Math.min(y0, -170); y1 = Math.max(y1, 170);
    const a = area(), k = clamp(Math.min(W / (x1 - x0), (H - a.top - a.bot) / (y1 - y0)) * 0.96, 0.3, 1.6);
    fitK = k; Object.assign(tgt, { k, x: (x0 + x1) / 2 - 0, y: (y0 + y1) / 2 - ((H - a.top - a.bot) / 2 + a.top - H / 2) / k });
    if (instant) Object.assign(cam, tgt, { vx: 0, vy: 0, vk: 0 });
  }
  const toScreen = (wx, wy) => [(wx - cam.x) * cam.k + W / 2, (wy - cam.y) * cam.k + H / 2];
  function stepCam(dt) {
    if (reduced()) { Object.assign(cam, tgt, { vx: 0, vy: 0, vk: 0 }); return; }
    const w = 8.5;
    const sp = (x, v, t, lg) => { const xx = lg ? Math.log(x) : x, tt = lg ? Math.log(t) : t, a = -w * w * (xx - tt) - 2 * w * v; v += a * dt; const nx = xx + v * dt; return [lg ? Math.exp(nx) : nx, v]; };
    [cam.x, cam.vx] = sp(cam.x, cam.vx, tgt.x, false); [cam.y, cam.vy] = sp(cam.y, cam.vy, tgt.y, false); [cam.k, cam.vk] = sp(cam.k, cam.vk, tgt.k, true);
  }

  // ---- overview nodes (DOM): hubs, modules, core
  const nodes = [];
  const coreLabel = el("div", { class: "cn-core-l" }, [el("div", { class: "t" }, app.meta.EvidenceSource?.Model ?? app.meta.EvidenceSource?.Identifier ?? "This device"), el("div", { class: "v" }, "Reading verdict"), el("div", { class: "c" }, app.meta.CaseNumber ?? "")]);
  const coreBtn = el("button", { type: "button", class: "cn-node core", "aria-label": "Device and verdict. Opens the analysis", onClick: () => toggleAnalysis() }, [el("span", { class: "hit" }), coreLabel]);
  ov.append(coreBtn);
  const sevCol = (t) => (t ? `var(${SEV[t]})` : "var(--cn-lilac)");
  model.modules.forEach((m) => {
    let bd, pc;
    const n = { d: m, kind: "mod", btn: el("button", { type: "button", class: "cn-node mod", style: `--s:${sevCol(m.worst)}`, "aria-label": `${m.name}, ${m.hub?.name ?? "module"}: ${fmtN(m.total)} facts. Zoom in`, onClick: () => openModule(m) }, [el("span", { class: "orb" }), el("span", { class: "lbl" }, [el("span", { class: "nm" }, m.name), (pc = el("span", { class: "pc" }, "")), el("small", {}, m.hub?.short ?? m.hub?.name ?? "")])]), bd, pc };
    nodes.push(n); ov.append(n.btn);
  });
  let hovered = null;
  for (const n of nodes) { const on = () => { hovered = n; }, off = () => { if (hovered === n) hovered = null; }; n.btn.addEventListener("pointerenter", on); n.btn.addEventListener("focus", on); n.btn.addEventListener("pointerleave", off); n.btn.addEventListener("blur", off); }
  function compact(n) { return n >= 1e6 ? `${(n / 1e6).toFixed(1)}M` : n >= 1e4 ? `${Math.round(n / 1e3)}k` : n >= 1e3 ? `${(n / 1e3).toFixed(1)}k` : String(n); }

  // ---- chrome
  const sevFilter = { min: 0 };
  const btn = (ic, label, fn, cls = "") => el("button", { type: "button", class: `cn-b ${cls}`, "aria-label": label, title: label, onClick: fn }, icon(ic));
  const backBtn = btn("chevron", "Back out one level (Esc)", () => back(), "back");
  const zin = btn("zoomIn", "Zoom in", () => zoomBy(1.4)), zout = btn("zoomOut", "Zoom out", () => zoomBy(1 / 1.4)), zfit = btn("reset", "Fit everything", () => { focus = null; fit(); refreshDim(); });
  const filt = el("div", { class: "cn-seg", role: "group", "aria-label": "Show modules by strongest severity" }, [["All", 0], ["Medium+", 2], ["High+", 3]].map(([t, v]) => el("button", { type: "button", "aria-pressed": String(v === 0), onClick: (e) => { sevFilter.min = v; [...e.currentTarget.parentNode.children].forEach((b) => b.setAttribute("aria-pressed", String(b === e.currentTarget))); refreshDim(); } }, t)));
  const tools = el("div", { class: "cn-glass cn-tools" }, [backBtn, el("i", { class: "sp" }), zout, zin, zfit, el("i", { class: "sp" }), icon("filter"), filt]);
  const menuItems = [["#/dashboard", "Dashboard"], ["#/story", "Story"], ["#/machine", "Machine summary"], ["#/activity", "Activity"], ["#/network", "Network"], ["#/correlation", "Correlation"], ["#/gallery", "Gallery"], ["#/critical", "Critical hits"], ["#/malware", "Malware detection"], ["#/search", "Filter search"], ["#/integrity", "Scan integrity"]].filter(([h]) => !app.isPhone || !["#/story", "#/machine", "#/activity", "#/network"].includes(h)).concat(app.isPhone ? [["#/device", "Device summary"]] : []);
  const menu = el("div", { class: "cn-glass cn-menu", hidden: "" }, menuItems.map(([h, t]) => el("button", { type: "button", onClick: () => app.go(h) }, [el("span", {}, t), icon("chevron")])));
  const menuBtn = el("button", { type: "button", class: "cn-b", "aria-haspopup": "menu", "aria-expanded": "false", "aria-label": "Open another screen", onClick: () => { menu.hidden = !menu.hidden; menuBtn.setAttribute("aria-expanded", String(!menu.hidden)); } }, icon("layers"));
  const tl = el("div", { class: "cn-glass cn-tl" }, [el("img", { src: brandUrl, alt: "", width: 28, height: 28 }), el("div", { class: "id" }, [el("b", {}, "ForenSight"), el("span", {}, app.meta.CaseNumber ?? "No case number")]), menuBtn]);
  const tr = el("div", { class: "cn-tr" }, [el("a", { class: "cn-pill", href: "#/dashboard" }, ["Classic report", icon("chevron")]), el("button", { type: "button", class: "cn-b cn-glass", "aria-label": "Search every record", onClick: () => input.focus() }, icon("search"))]);
  const crumb = el("div", { class: "cn-crumb cn-glass", hidden: "" });
  const panel = el("aside", { class: "cn-panel cn-glass", "aria-label": "Details", hidden: "" });

  // legend card: node types and counts
  const nOrb = model.modules.reduce((n, m) => n + m.orbs.length, 0), nSat = model.modules.reduce((n, m) => n + m.sats.length, 0);
  const lr = (cls, label, n) => el("div", { class: "lr" }, [el("i", { class: `sw ${cls}` }), el("span", {}, label), n == null ? null : el("b", { class: "num" }, fmtN(n))]);
  const legend = el("div", { class: "cn-glass cn-legend", "aria-label": "Legend" }, [el("div", { class: "lh" }, "Legend"), lr("core", "Device", 1), lr("mod", "Module", model.modules.length), lr("orb", "Sub-artifact", nOrb), lr("sat", "Smaller sub-artifact", nSat),
    el("div", { class: "lh" }, "Connections"), lr("ln grp", "Same investigator group"), lr("ln crs", "Tied by a finding"),
    el("div", { class: "lh" }, "Strongest finding"), ...["critical", "high", "medium", "low"].map((t) => el("div", { class: "lr" }, [el("i", { class: "sw sev", style: `--s:var(${SEV[t]})` }), el("span", {}, t[0].toUpperCase() + t.slice(1)), el("b", { class: "num" }, fmtN(model.modules.filter((m) => m.worst === t).length))]))]);
  // time scrubber: histogram of dated rows by week, drag for a period
  const scrubCv = el("canvas", { class: "cn-scrub-cv", "aria-hidden": "true" }), scrubTxt = el("span", {});
  const scrubPill = el("div", { class: "cn-spill", hidden: "" }, [scrubTxt, el("button", { type: "button", "aria-label": "Clear the period", onClick: () => setPeriod(null) }, icon("x"))]);
  const scrub = el("div", { class: "cn-scrub", role: "group", "aria-label": "Time scrubber. Drag to show only one period; click a year to select it", hidden: "" }, [scrubCv, scrubPill]);
  // lens reticle shown on the focused node before the zoom
  const lens = svg("svg", { class: "cn-lens", viewBox: "-50 -50 100 100", "aria-hidden": "true" }), lensG = svg("g", { class: "spin" });
  lensG.append(svg("circle", { r: 34, class: "ring" }), svg("circle", { r: 42, class: "ring thin" }));
  for (let i = 0; i < 72; i++) { const a = (i / 72) * Math.PI * 2, L = i % 6 === 0 ? 7 : 3.4; lensG.append(svg("line", { x1: Math.cos(a) * 42, y1: Math.sin(a) * 42, x2: Math.cos(a) * (42 + L), y2: Math.sin(a) * (42 + L), class: "tk" })); }
  lens.append(lensG); for (const [x, y, x2, y2] of [[-30, 0, -22, 0], [30, 0, 22, 0], [0, -30, 0, -22], [0, 30, 0, 22]]) lens.append(svg("line", { x1: x, y1: y, x2, y2, class: "tk x" }));
  ov.append(lens);
  // KPIs
  const S = app.summary, idxAll = [...app.index].filter(([id]) => id !== CORRELATION_MODULE);
  const hiPlus = idxAll.reduce((n, [, s]) => n + [...s.values()].reduce((m, b) => m + b.high + b.critical, 0), 0);
  const hits = [...(app.index.get("analyzers.keywordhash") ?? [])].reduce((n, [, b]) => n + b.count, 0);
  const nFind = app.index.get(CORRELATION_MODULE)?.get("Correlated Finding")?.count ?? 0;
  const kpiVerdict = el("b", { class: "num" }, "-"), kpiFacts = el("b", { class: "num" }, fmtN(S.totalFacts));
  const kpi = (ic, lab, val, unit) => el("div", { class: "cn-kpi" }, [el("span", { class: "l" }, [icon(ic), lab]), el("span", { class: "v" }, [val, el("small", {}, unit)])]);
  const input = el("input", { type: "search", class: "cn-q", placeholder: "Search every record, for example a name, a path or an app", "aria-label": "Search every collected record", autocomplete: "off" });
  const results = el("div", { class: "cn-glass cn-results", hidden: "", role: "listbox" });
  const aBtn = el("button", { type: "button", class: "cn-chip", "aria-pressed": "false", onClick: () => toggleAnalysis() }, [icon("pulse"), "Analysis"]);
  const dock = el("div", { class: "cn-glass cn-dock" }, [
    el("div", { class: "kpis" }, [kpi("layers", "Facts", kpiFacts, "records"), kpi("alert", "High or worse", el("b", { class: "num" }, fmtN(hiPlus)), "rows"), kpi("target", "Hits", el("b", { class: "num" }, fmtN(hits)), "matches"), kpi("shield", "Verdict", kpiVerdict, `${fmtN(nFind)} findings`)]),
    el("div", { class: "ask" }, [input, el("button", { type: "button", class: "send", "aria-label": "Search", onClick: () => runSearch(true) }, icon("search"))]),
    el("div", { class: "chips" }, [aBtn, el("a", { class: "cn-chip", href: "#/critical" }, [icon("alert"), "Critical hits"]), el("a", { class: "cn-chip", href: "#/correlation" }, [icon("link"), `Correlation ${nFind ? fmtN(nFind) : ""}`])]),
  ]);
  const analysis = el("div", { class: "cn-glass cn-analysis", hidden: "" });
  root.append(tl, tools, tr, crumb, panel, results, analysis, dock, menu, scrub, legend);

  // ---- search: the report's own smart match over every fact, in place
  let sTok = 0, hitMods = null, st;
  const names = new Map(app.modules.map((m) => [m.Id, m.DisplayName ?? m.Id]));
  input.addEventListener("input", () => { clearTimeout(st); st = setTimeout(() => runSearch(false), 220); });
  input.addEventListener("keydown", (e) => { if (e.key === "Enter") runSearch(true); if (e.key === "Escape") { input.value = ""; runSearch(false); input.blur(); e.stopPropagation(); } });
  async function runSearch(go) {
    const q = input.value.trim(), tok = ++sTok;
    if (!q) { results.hidden = true; hitMods = null; refreshDim(); return; }
    if (go && q) { /* Enter keeps the in-place list open; the footer link opens the full page */ }
    const tokens = q.split(/\s+/).filter(Boolean), sets = tokens.map((t) => expand(t));
    results.replaceChildren(el("p", { class: "c-3 t-footnote", style: "padding:14px" }, "Searching every record"));
    results.hidden = false;
    const facts = SW.facts ?? (SW.facts = await app.allFacts());
    if (tok !== sTok) return;
    const hit = []; let n = 0; const by = new Map();
    let t0 = performance.now();
    for (let i = 0; i < facts.length; i++) {
      const f = facts[i];
      if (matchBlob(blobFor(f), sets)) { n++; by.set(f.ModuleId, (by.get(f.ModuleId) ?? 0) + 1); if (hit.length < 400) hit.push(f); }
      if (performance.now() - t0 > 12) { await new Promise((r) => setTimeout(r, 0)); if (tok !== sTok) return; t0 = performance.now(); }
    }
    hitMods = by; refreshDim();
    const top = rankFacts(hit).slice(0, 7);
    results.replaceChildren(
      el("div", { class: "rh" }, `${fmtN(n)} record${n === 1 ? "" : "s"} match "${q}"`),
      ...top.map((f) => el("button", { type: "button", role: "option", onClick: () => app.openRecord(f, { title: f.SubArtifact, siblings: top }) }, [el("span", { class: "g" }, [el("b", {}, cleanText(factTitle(f))), el("small", {}, `${names.get(f.ModuleId) ?? f.ModuleId} · ${f.SubArtifact}`)]), tierOf(f) ? sevPill(tierOf(f)) : null])),
      n ? el("button", { type: "button", class: "rf", onClick: () => app.go(`#/search/${encodeURIComponent(q)}`) }, ["Open all in Filter search", icon("chevron")]) : null);
  }

  // ---- analysis panel risen from the dock
  let aBuilt = false, aOpen = false;
  function toggleAnalysis(force) {
    aOpen = force ?? !aOpen; aBtn.setAttribute("aria-pressed", String(aOpen));
    if (aOpen && !aBuilt) buildAnalysis();
    analysis.hidden = false;
    const from = aOpen ? 0 : 1;
    tween(0, 380, (t) => { const p = aOpen ? t : 1 - t; analysis.style.opacity = p; analysis.style.transform = `translate(-50%,${(1 - p) * 26}px) scale(${0.97 + 0.03 * p})`; if (t === 1 && !aOpen) analysis.hidden = true; }, aOpen ? outBack : outCubic);
  }
  async function buildAnalysis() {
    aBuilt = true;
    analysis.replaceChildren(el("p", { class: "c-3 t-footnote", style: "padding:18px" }, "Reading the verdict and findings"));
    let fs = [];
    try { fs = (await app.subFacts(CORRELATION_MODULE, "Correlated Finding")).map(parseFinding).filter((f) => f.rule !== "COR-UNLINKED-01"); } catch { /* the finding island may be absent */ }
    fs.sort((a, b) => (RANK[b.tier] ?? 0) - (RANK[a.tier] ?? 0));
    const crit = model.modules.flatMap((m) => m.subs.filter((s) => s.bucket.critical).map((s) => ({ m, s }))).sort((a, b) => b.s.bucket.critical - a.s.bucket.critical).slice(0, 4);
    const cards = [];
    const nCrit = model.modules.reduce((n, m) => n + m.bucket.critical, 0);
    cards.push(el("section", { class: `cn-ins hot${nCrit ? "" : " calm"}` }, [el("h3", {}, nCrit ? "Critical concerns" : "No critical items"), el("p", {}, nCrit ? `${fmtN(nCrit)} critical row${nCrit === 1 ? "" : "s"} across ${model.modules.filter((m) => m.bucket.critical).length} module${model.modules.filter((m) => m.bucket.critical).length === 1 ? "" : "s"}. Strongest first.` : "Nothing in this scan reached the Critical tier."),
      ...crit.map(({ m, s }) => el("a", { class: "lk", href: subRoute(m.id, s.sub) }, [el("span", {}, `${s.sub} · ${m.name}`), el("b", { class: "num" }, fmtN(s.bucket.critical)), icon("external")]))]));
    if (V?.reasons?.length) cards.push(el("section", { class: "cn-ins" }, [el("h3", {}, "Why this verdict"), el("p", {}, V.text ? cleanText(V.text) : `${V.tier} scored ${V.score} out of 100.`), ...V.reasons.slice(0, 4).map((r) => el("a", { class: "lk", href: "#/correlation" }, [el("span", {}, cleanText(r.text)), el("b", { class: "num" }, `+${r.pts}`), icon("external")]))]));
    if (fs.length) cards.push(el("section", { class: "cn-ins" }, [el("h3", {}, "Top linked findings"), el("p", {}, `${fmtN(fs.length)} finding${fs.length === 1 ? "" : "s"} tie separate records into one act.`), ...fs.slice(0, 4).map((f) => el("a", { class: "lk", href: `#/correlation/${encodeURIComponent(f.id)}` }, [el("span", {}, cleanText(f.title)), sevPill(f.tier), icon("external")]))]));
    analysis.replaceChildren(el("div", { class: "ah" }, [el("b", {}, "Analysis"), el("button", { type: "button", class: "cn-b", "aria-label": "Close the analysis", onClick: () => toggleAnalysis(false) }, icon("x"))]), el("div", { class: "ag" }, cards));
  }

  // ---- verdict
  app.verdict().then((f) => {
    if (!alive || !f) { coreLabel.querySelector(".v").textContent = "No verdict"; return; }
    V = parseVerdict(f); kpiVerdict.textContent = `${V.score}`; kpiVerdict.nextSibling.textContent = `${V.tier === "REVIEW" ? "Review" : V.tier} · ${fmtN(nFind)} findings`;
    const v = coreLabel.querySelector(".v"); v.textContent = `${V.word} · ${V.score}`; v.style.setProperty("--c", `var(${verdictCol(V)})`); pal.core = null;
  }).catch(() => { coreLabel.querySelector(".v").textContent = "Verdict unreadable"; });

  // ---- findings: cross-module links come from the steps each correlated finding already spans
  let findings = [], cross = [];
  app.subFacts(CORRELATION_MODULE, "Correlated Finding").then((fs) => {
    findings = fs.map(parseFinding).filter((f) => f.rule !== "COR-UNLINKED-01");
    const ids = new Set(model.modules.map((m) => m.id)), by = new Map();
    for (const f of findings) { const ms = [...new Set(f.steps.map((x) => x.module).filter((x) => ids.has(x)))]; for (let i = 0; i < ms.length; i++) for (let j = i + 1; j < ms.length; j++) { const k = ms[i] < ms[j] ? `${ms[i]}\u0001${ms[j]}` : `${ms[j]}\u0001${ms[i]}`, o = by.get(k) ?? { a: ms[i], b: ms[j], n: 0, tier: null }; o.n++; o.tier = (RANK[f.tier] ?? 0) > (RANK[o.tier] ?? 0) ? f.tier : o.tier; by.set(k, o); } }
    const mm = new Map(model.modules.map((m) => [m.id, m])); cross = [...by.values()].map((o) => ({ ...o, a: mm.get(o.a), b: mm.get(o.b) }));
  }).catch(() => {});

  // ---- scene state
  let scene = "overview", focus = null, cur = null, selSub = null, saved = null;
  let ovA = 1, modA = 0;
  const setScene = (s) => { scene = s; root.dataset.scene = s; legend.hidden = s !== "overview"; scrub.hidden = s !== "overview" || !T?.dated; if (!scrub.hidden) drawScrub(); crumbRender(); };
  function zoomBy(f) { if (scene !== "overview") return; tgt.k = clamp(tgt.k * f, fitK * 0.5, 6); }
  function refreshDim() {
    const tot = model.modules.reduce((a, m) => a + modCount(m), 0);
    for (const n of nodes) {
      const d = n.d, cnt = modCount(d); let on = true;
      if (period) on = cnt > 0;
      if (sevFilter.min) on = on && (RANK[d.worst] ?? 0) >= sevFilter.min;
      if (on && hitMods) on = hitMods.has(d.id);
      n.dim = !on; n.btn.classList.toggle("dim", !on); n.btn.tabIndex = on ? 0 : -1;
      n.pc.textContent = `${cnt && tot ? Math.max(1, Math.round((cnt / tot) * 100)) : 0}%`;
    }
  }
  // ---- time index, scrubber and the period filter
  let T = null, period = null, sd = null, scrubGeom = null;
  const modCount = (m) => { if (!period) return m.total; const a = T?.mod.get(m.id); return a ? sumRange(a, period.a, period.b) : 0; };
  const subCount = (m, x) => { if (!period) return x.count; const a = T?.series.get(keyOf(m.id, x.sub)); return a ? sumRange(a.all, period.a, period.b) : 0; };
  app.allFacts().then((fs) => buildTimeIndex(fs)).then((t) => { if (!alive) return; T = t; if (t.dated > 0) { scrub.hidden = false; drawScrub(); } if (panelKind === "module" && scene === "module") showPanel("module"); }).catch(() => {});
  function drawScrub() {
    if (!T || scrub.hidden) return;
    const h = scrub.clientHeight, w = scrub.clientWidth; if (!h) return;
    scrubCv.width = w * dpr; scrubCv.height = h * dpr; scrubCv.style.width = `${w}px`; scrubCv.style.height = `${h}px`;
    const c = scrubCv.getContext("2d"); c.setTransform(dpr, 0, 0, dpr, 0, 0); c.clearRect(0, 0, w, h);
    const span = T.w1 - T.w0 + 1, y = (wk) => ((wk - T.w0) / span) * h, bins = Math.max(10, Math.floor(h / 2)), arr = new Float64Array(bins);
    for (let k = T.w0; k <= T.w1; k++) arr[Math.min(bins - 1, Math.floor(((k - T.w0) / span) * bins))] += T.total[k];
    const mx = Math.max(...arr, 1), bh = h / bins;
    if (period) { const gb = c.createLinearGradient(0, 0, w, 0); gb.addColorStop(0, "rgba(232,190,100,.18)"); gb.addColorStop(1, "rgba(232,190,100,0)"); c.fillStyle = gb; c.fillRect(0, y(period.a), w, Math.max(3, y(period.b + 1) - y(period.a))); }
    for (let b = 0; b < bins; b++) { const wk = T.w0 + Math.floor((b / bins) * span), sel = period && wk >= period.a && wk <= period.b; c.fillStyle = sel ? "rgba(236,196,108,.95)" : "rgba(190,226,218,.42)"; const len = 62 * Math.log1p(arr[b]) / Math.log1p(mx); c.fillRect(0, b * bh, len, Math.max(1, bh - 0.6)); }
    c.fillStyle = "rgba(222,240,236,.6)"; c.font = `300 13px ${getComputedStyle(root).fontFamily}`; c.textBaseline = "middle";
    let lastY = -99; const y0 = new Date(weekMs(T.w0)).getUTCFullYear(), y1 = new Date(weekMs(T.w1)).getUTCFullYear();
    for (let yr = y0 + 1; yr <= y1; yr++) { const yy = y(Math.floor((Date.UTC(yr, 0, 1) - weekMs(0)) / WEEK)); if (yy - lastY < 22 || yy > h - 8 || yy < 8) continue; lastY = yy; c.fillText(String(yr), 84, yy); c.fillRect(70, yy, 9, 1); }
    scrubGeom = { h, span };
    scrubPill.hidden = !period;
    if (period) { scrubTxt.textContent = periodLabel(period.a, period.b); scrubPill.style.top = `${clamp((y(period.a) + y(period.b + 1)) / 2, 14, h - 14)}px`; }
  }
  function setPeriod(p, live) {
    period = p; refreshDim();
    kpiFacts.textContent = fmtN(p ? model.modules.reduce((a, m) => a + modCount(m), 0) : S.totalFacts); kpiFacts.nextSibling.textContent = p ? "in period" : "records";
    drawScrub(); scrub.classList.toggle("on", !!p);
    if (!live && cur) { const keep = selSub, was = tlOpen; buildModule(cur); if (keep) selectSub(keep); else if (was) openTimeline(true); }
    else if (tlOpen) drawTl(1);
  }
  const wAt = (e) => { const r = scrubCv.getBoundingClientRect(); return T.w0 + Math.round(clamp((e.clientY - r.top) / r.height, 0, 1) * (T.w1 - T.w0)); };
  scrubCv.addEventListener("pointerdown", (e) => { if (!T) return; try { scrubCv.setPointerCapture(e.pointerId); } catch { /* synthetic pointers have no capture */ } sd = { w: wAt(e), y: e.clientY, moved: false }; });
  scrubCv.addEventListener("pointermove", (e) => { if (!sd) return; if (!sd.moved && Math.abs(e.clientY - sd.y) > 4) sd.moved = true; if (sd.moved) { const w = wAt(e); setPeriod({ a: Math.min(w, sd.w), b: Math.max(w, sd.w) }, true); } });
  scrubCv.addEventListener("pointerup", () => {
    if (!sd) return; const g = sd; sd = null;
    if (g.moved) return setPeriod(period, false);
    const yr = new Date(weekMs(g.w)).getUTCFullYear(), a = Math.max(T.w0, Math.floor((Date.UTC(yr, 0, 1) - weekMs(0)) / WEEK)), b = Math.min(T.w1, Math.floor((Date.UTC(yr, 11, 31) - weekMs(0)) / WEEK));
    setPeriod(period && period.a === a && period.b === b ? null : { a, b }, false);
  });
  scrubCv.addEventListener("keydown", () => {});

  // ---- stacked activity timeline for the zoomed module: weekly bars stacked by sub-artifact, KPI tabs switch the series
  let tlOpen = false, tlCard = null, tlKind = "all", tlHover = -1, tlGrow = 1, tlG = null;
  const TL_KINDS = [["all", "Facts"], ["med", "Medium or worse"], ["high", "High or worse"]];
  function tlData() {
    const m = cur, rows = m.subs.map((x) => ({ x, ser: T.series.get(keyOf(m.id, x.sub)) })).filter((o) => o.ser);
    let a = T.w1 + 1, b = T.w0 - 1;
    for (const { ser } of rows) for (let k = T.w0; k <= T.w1; k++) if (ser.all[k]) { a = Math.min(a, k); b = Math.max(b, k); }
    if (period) { a = Math.max(a, period.a); b = Math.min(b, period.b); if (a > b) { a = period.a; b = period.b; } }
    if (a > b) return null;
    const tot = new Map(rows.map((o) => [o, sumRange(o.ser.all, a, b)])); rows.sort((p, q) => tot.get(q) - tot.get(p));
    const top = rows.slice(0, 5), other = rows.slice(5);
    return { a, b, top, other, tabs: TL_KINDS.map(([k, l]) => [k, l, rows.reduce((n, o) => n + sumRange(o.ser[k], a, b), 0)]) };
  }
  function openTimeline(quiet) {
    if (!cur || !T || tlOpen && !quiet) return;
    tlOpen = true; tlHover = -1; panel.hidden = true; clearFan();
    cards.forEach((c) => c.el.classList.remove("sel")); selSub = null; crumbRender();
    const data = tlData(), a = modMetrics(), left = a.colX + a.cardW + 70;
    tlCard?.remove();
    tlCard = el("section", { class: "cn-glass cn-tlc", style: `left:${left}px;right:28px;top:96px;bottom:220px`, "aria-label": "Activity timeline" });
    mod.append(tlCard);
    if (!data) { tlCard.append(el("p", { class: "c-3", style: "padding:24px" }, "None of this module's rows fall in the selected period, or carry a timestamp.")); return; }
    tlG = { data, cv: el("canvas", { class: "tlcv" }), tip: el("div", { class: "cn-tip", hidden: "" }) };
    const tabs = el("div", { class: "tabs", role: "tablist" }, data.tabs.map(([k, l, n]) => el("button", { type: "button", role: "tab", "aria-selected": String(k === tlKind), onClick: (e) => { tlKind = k; [...e.currentTarget.parentNode.children].forEach((b) => b.setAttribute("aria-selected", String(b === e.currentTarget))); tlGrow = 0; tween(0, 520, (t) => { tlGrow = t; drawTl(t); }); } }, [el("small", {}, l), el("b", { class: "num" }, fmtN(n))])));
    const names = [...data.top.map((o) => o.x.sub), ...(data.other.length ? ["Other sub-artifacts"] : [])];
    const key = el("div", { class: "key" }, names.map((n, i) => el("span", {}, [el("i", { style: `--s:${seriesCol(i, names.length)}` }), n])));
    tlCard.append(el("div", { class: "th" }, [el("b", {}, "Activity timeline"), el("span", { class: "c-3 t-footnote" }, `${periodLabel(data.a, data.b)} \u00b7 weekly, stacked by sub-artifact \u00b7 ${fmtN(T.undated)} rows in the report carry no timestamp and are left out`), el("button", { type: "button", class: "cn-b", "aria-label": "Close the timeline", onClick: () => closeTimeline() }, icon("x"))]), tabs, el("div", { class: "plot" }, [tlG.cv, tlG.tip]), key);
    tlG.cv.addEventListener("pointermove", (e) => { const r = tlG.cv.getBoundingClientRect(), g = tlG.geo; if (!g) return; const i = Math.floor(((e.clientX - r.left) - g.l) / g.bw); tlHover = i >= 0 && i < g.nb ? i : -1; drawTl(1); showTip(e, r); });
    tlG.cv.addEventListener("pointerleave", () => { tlHover = -1; tlG.tip.hidden = true; drawTl(1); });
    requestAnimationFrame(() => { sizeTl(); tween(80, 800, (t) => { tlGrow = t; drawTl(t); }, outCubic, true); });
  }
  function closeTimeline() { if (!tlOpen) return; tlOpen = false; tlCard?.remove(); tlCard = null; tlG = null; showPanel("module"); crumbRender(); }
  const seriesCol = (i, n) => (i === n - 1 && tlG?.data.other.length ? "#5c6663" : SERIES[i % SERIES.length]);
  function sizeTl() { const p = tlG?.cv.parentNode; if (!p) return; const w = p.clientWidth, h = p.clientHeight; tlG.cv.width = w * dpr; tlG.cv.height = h * dpr; tlG.cv.style.width = `${w}px`; tlG.cv.style.height = `${h}px`; drawTl(1); }
  function bins() {
    const { a, b, top, other } = tlG.data, g = tlG.geo, n = b - a + 1, nb = Math.max(1, Math.min(n, Math.floor(g.pw / 3))), per = n / nb, out = [];
    for (let i = 0; i < nb; i++) {
      const w0 = a + Math.floor(i * per), w1 = Math.max(w0, a + Math.floor((i + 1) * per) - 1), vals = top.map((o) => sumRange(o.ser[tlKind], w0, w1));
      if (other.length) vals.push(other.reduce((x, o) => x + sumRange(o.ser[tlKind], w0, w1), 0));
      out.push({ w0, w1, vals, tot: vals.reduce((x, y) => x + y, 0) });
    }
    return out;
  }
  const niceMax = (v) => { const q = Math.max(v, 4) / 4, p = 10 ** Math.floor(Math.log10(q)), f = q / p; return (f <= 1 ? 1 : f <= 2 ? 2 : f <= 2.5 ? 2.5 : f <= 5 ? 5 : 10) * p * 4; };
  function drawTl(grow) {
    if (!tlG || !tlG.cv.width) return;
    const cv2 = tlG.cv, w = cv2.width / dpr, h = cv2.height / dpr, c = cv2.getContext("2d"); c.setTransform(dpr, 0, 0, dpr, 0, 0); c.clearRect(0, 0, w, h);
    const geo = { l: 52, r: 8, t: 10, b: 26 }; geo.pw = w - geo.l - geo.r; geo.ph = h - geo.t - geo.b; tlG.geo = geo;
    const bs = bins(); geo.nb = bs.length; geo.bw = geo.pw / bs.length;
    const max = niceMax(Math.max(...bs.map((x) => x.tot), 1)), ff = getComputedStyle(root).fontFamily, names = tlG.data.top.length + (tlG.data.other.length ? 1 : 0);
    c.font = `500 11px ${ff}`; c.textBaseline = "middle"; c.textAlign = "right";
    for (let i = 0; i <= 4; i++) { const v = (max * i) / 4, y = geo.t + geo.ph - (i / 4) * geo.ph; c.strokeStyle = "rgba(170,230,220,.1)"; c.lineWidth = 1; c.beginPath(); c.moveTo(geo.l, y + 0.5); c.lineTo(w - geo.r, y + 0.5); c.stroke(); c.fillStyle = "rgba(222,240,236,.55)"; c.fillText(compact(Math.round(v)), geo.l - 8, y); }
    const cols = Array.from({ length: names }, (_, i) => seriesCol(i, names));
    bs.forEach((x, bi) => {
      const g2 = clamp(grow * 1.6 - (bi / bs.length) * 0.6, 0, 1), eg = 1 - (1 - g2) ** 3; let y = geo.t + geo.ph; const bw = Math.max(1, geo.bw - (geo.bw > 4 ? 1 : 0)), xx = geo.l + bi * geo.bw;
      x.vals.forEach((v, si) => { const hh = (v / max) * geo.ph * eg; if (hh <= 0) return; y -= hh; c.fillStyle = rgba(cols[si], bi === tlHover ? 1 : 0.86); c.fillRect(xx, y, bw, Math.max(0.6, hh - (hh > 3 ? 0.6 : 0))); if (hh > 2) { c.fillStyle = "rgba(255,255,255,.22)"; c.fillRect(xx, y, bw, 1); } });
    });
    c.fillStyle = col("--label-3") || "#9aa"; c.textAlign = "left"; c.textBaseline = "alphabetic";
    let lastX = -99, pm = -1; const MN = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    for (let i = 0; i < bs.length; i++) { const d = new Date(weekMs(bs[i].w0)), mo = d.getUTCFullYear() * 12 + d.getUTCMonth(), x = geo.l + i * geo.bw; if (mo !== pm) { pm = mo; if (x - lastX > 52) { c.fillText(`${MN[d.getUTCMonth()]}${d.getUTCMonth() === 0 ? ` ${d.getUTCFullYear()}` : ""}`, x, h - 8); lastX = x; } } }
    tlG.bins = bs; tlG.cols = cols;
  }
  function showTip(e, r) {
    const g = tlG; if (!g || tlHover < 0) { g && (g.tip.hidden = true); return; }
    const b = g.bins[tlHover], names = [...g.data.top.map((o) => o.x.sub), ...(g.data.other.length ? ["Other sub-artifacts"] : [])];
    const per = b.w0 === b.w1 ? weekRangeLabel(b.w0) : `${weekRangeLabel(b.w0).split(" to ")[0]} to ${weekRangeLabel(b.w1).split(" to ")[1]}`;
    g.tip.replaceChildren(el("b", {}, per), ...b.vals.map((v, i) => el("div", { class: "tr" }, [el("i", { style: `--s:${g.cols[i]}` }), el("span", {}, names[i]), el("b", { class: "num" }, fmtN(v))])), el("div", { class: "tr tot" }, [el("span", {}, "All series"), el("b", { class: "num" }, fmtN(b.tot))]));
    g.tip.hidden = false; const x = e.clientX - r.left, flip = x > r.width * 0.62; g.tip.style.left = `${flip ? x - 12 : x + 14}px`; g.tip.style.transform = flip ? "translateX(-100%)" : ""; g.tip.style.top = `${clamp(e.clientY - r.top - 20, 0, r.height - 140)}px`;
  }
  function openModule(m) {
    if (scene !== "overview") return;
    saved = { ...tgt, focus }; cur = m; selSub = null; menu.hidden = true;
    setScene("module");
    const a = modMetrics(), k = clamp(3.1, 2, 4);
    tgt.k = k; tgt.x = m.x - (a.orbX - W / 2) / k; tgt.y = m.y - (a.orbY - H / 2) / k;
    buildModule(m);
  }
  function back() {
    if (tlOpen) { closeTimeline(); return; }
    if (scene === "rows") { selectSub(null); return; }
    if (scene === "module") {
      killScene(); setScene("overview"); Object.assign(tgt, saved ?? {}); focus = saved?.focus ?? null; refreshDim();
      tween(0, 320, (t) => { mod.style.opacity = 1 - t; if (t === 1) { mod.replaceChildren(); panel.hidden = true; } });
      cur = null; return;
    }
    if (focus) { focus = null; fit(); refreshDim(); }
  }
  document.addEventListener("keydown", onDocKey);
  function onDocKey(e) {
    if (scene === "rows" && fan && !e.defaultPrevented && !/^(INPUT|TEXTAREA)$/.test(e.target.tagName) && !e.metaKey && !e.ctrlKey) { const k = { ArrowDown: 1, ArrowUp: -1, PageDown: 6, PageUp: -6, j: 1, k: -1 }[e.key]; if (k || e.key === "Home" || e.key === "End") { e.preventDefault(); fan.goTo(e.key === "Home" ? 0 : e.key === "End" ? fan.N - 1 : Math.round(fan.tpos) + k); return; } }
    if (e.key !== "Escape" || e.defaultPrevented || !root.isConnected || document.querySelector(".vw-sheet")) return; if (!results.hidden) results.hidden = true; else if (aOpen) toggleAnalysis(false); else back(); }
  const crumbRender = () => {
    crumb.hidden = scene === "overview";
    if (scene === "overview") { backBtn.disabled = !focus; return; }
    backBtn.disabled = false;
    const seg = (t, fn) => el("button", { type: "button", onClick: fn }, t);
    crumb.replaceChildren(seg("Device", () => { while (scene !== "overview") back(); }), icon("chevron"), seg(cur?.name ?? "", () => { if (scene === "rows") selectSub(null); }), ...(selSub ? [icon("chevron"), el("span", {}, selSub)] : []));
  };

  // ---- module scene: orb + count cards, curved links grow with a travelling spark
  const modMetrics = () => { const nar = W < 1050; return { orbX: W * (nar ? 0.13 : 0.15), orbY: H / 2 - 52, colX: W * (nar ? 0.24 : 0.275), cardW: nar ? 170 : 220 }; };
  const iconFor = (g) => GROUPS.find((x) => x.id === g)?.icon ?? "doc";
  let cards = [], linkSvg = null, fanSvg = null, items = [], orbEl = null;
  function buildModule(m) {
    mod.replaceChildren(); cards = []; items = []; fanSvg = null; mod.style.opacity = 1; modA = 0;
    const a = modMetrics(), subs = m.subs, MAXC = 7, shown = subs.slice(0, MAXC), more = subs.length - shown.length;
    const n = shown.length + (more > 0 ? 1 : 0), avail = H - 330, cardH = clamp(avail / n - 12, 50, 78), gap = 12, tot = n * cardH + (n - 1) * gap, top = 96 + (H - 96 - 220 - tot) / 2;
    const arcs = svg("svg", { class: "cn-arcs", width: W, height: H });
    [300, 440, 600].forEach((r, i) => arcs.append(svg("circle", { cx: a.orbX, cy: a.orbY, r, class: "arc" })));
    linkSvg = svg("svg", { class: "cn-links", width: W, height: H });
    const defs = svg("defs"); linkSvg.append(defs);
    orbEl = el("div", { class: "cn-orb big", style: `left:${a.orbX}px;top:${a.orbY}px;--s:${sevCol(m.worst)}` }, [el("span", { class: "core" }), el("span", { class: "fur" })]);
    const title = el("div", { class: "cn-mt", style: `left:${a.orbX}px;top:${a.orbY - 150}px` }, [el("small", {}, m.hub?.short ?? m.hub?.name ?? ""), el("h2", {}, m.name)]);
    const chips = el("div", { class: "cn-mc", style: `left:${a.orbX}px;top:${a.orbY + 128}px` }, [el("span", { class: "chip" }, `${fmtN(m.subs.length)} sub-artifacts`), el("span", { class: "chip" }, `${fmtN(m.total)} facts`), m.worst ? sevPill(m.worst) : null, period ? el("span", { class: "chip" }, `Period: ${periodLabel(period.a, period.b)}`) : null, m.incomplete ? el("span", { class: "chip", title: m.incomplete }, "Incomplete") : null]);
    mod.append(arcs, linkSvg, orbEl, title, chips);
    shown.forEach((s, i) => {
      const y = top + i * (cardH + gap);
      const c = el("button", { type: "button", class: "cn-card", style: `left:${a.colX}px;top:${y}px;width:${a.cardW}px;height:${cardH}px`, "aria-label": `${s.sub}: ${fmtN(s.count)} rows. Fan out the strongest rows`, onClick: () => selectSub(s.sub) }, [
        el("span", { class: "ic", style: `--s:${sevCol(s.worst)}` }, icon(iconFor(m.group))), el("span", { class: "tx" }, [el("b", { class: "num" }, fmtN(subCount(m, s))), el("small", {}, s.sub)]), s.worst ? el("i", { class: `sevdot ${s.worst}`, role: "img", "aria-label": `Strongest finding: ${s.worst}` }) : null]);
      c.dataset.sub = s.sub; cards.push({ el: c, y: y + cardH / 2, s, h: cardH }); mod.append(c);
    });
    if (more > 0) {
      const y = top + shown.length * (cardH + gap), c = el("a", { class: "cn-card more", href: `#/m/${encodeURIComponent(m.id)}`, style: `left:${a.colX}px;top:${y}px;width:${a.cardW}px;height:${cardH}px` }, [el("span", { class: "ic" }, icon("layers")), el("span", { class: "tx" }, [el("b", { class: "num" }, `+${fmtN(more)}`), el("small", {}, "more sub-artifacts")]), icon("chevron")]);
      cards.push({ el: c, y: y + cardH / 2, s: null, h: cardH }); mod.append(c);
    }
    // entrance: orb glides in, links grow one by one with a spark, cards slide in staggered
    orbEl.style.opacity = 0; title.style.opacity = chips.style.opacity = 0; arcs.style.opacity = 0;
    tween(260, 520, (t) => { orbEl.style.opacity = t; orbEl.style.transform = `translate(-50%,-50%) scale(${0.85 + 0.15 * t})`; arcs.style.opacity = t; title.style.opacity = chips.style.opacity = t; }, outCubic, true);
    cards.forEach((c, i) => {
      c.el.style.opacity = 0;
      const x0 = a.orbX + 96, x1 = a.colX, dx = x1 - x0, d = `M${x0} ${a.orbY} C${x0 + dx * 0.55} ${a.orbY}, ${x1 - dx * 0.45} ${c.y}, ${x1} ${c.y}`;
      const col = c.s?.worst ? `var(${SEV[c.s.worst]})` : "var(--tint-strong)";
      const glow = svg("path", { d, class: "lnk glow", style: `stroke:${col}` }), line = svg("path", { d, class: "lnk", style: `stroke:${col}` }), spark = svg("circle", { r: 3.2, class: "spark", style: `fill:${col}` });
      linkSvg.append(glow, line, spark);
      const len = line.getTotalLength() || 400; [glow, line].forEach((p) => { p.style.strokeDasharray = len; p.style.strokeDashoffset = len; }); spark.style.opacity = 0;
      const t0 = 460 + i * 110;
      tween(t0, 700, (t) => { [glow, line].forEach((p) => { p.style.strokeDashoffset = len * (1 - t); }); const pt = line.getPointAtLength(len * t); spark.setAttribute("cx", pt.x); spark.setAttribute("cy", pt.y); spark.style.opacity = t < 1 ? 1 : 0; }, outCubic, true);
      tween(t0 + 480, 420, (t) => { c.el.style.opacity = t; c.el.style.transform = `translateX(${(1 - t) * -26}px)`; }, outCubic, true);
    });
    showPanel("module");
  }

  // ---- rows scene: a fan of curved lines to an arc of the strongest rows
  let fan = null;
  function clearFan() { fanSvg?.remove(); items.forEach((i) => i.el.remove()); items = []; fanSvg = null; fan = null; mod.onpointerdown = mod.onpointermove = mod.onpointerup = null; }
  async function selectSub(sub) {
    if (scene === "overview" || !cur) return;
    if (tlOpen) { tlOpen = false; tlCard?.remove(); tlCard = null; tlG = null; }
    // fade the previous fan
    clearFan();
    cards.forEach((c) => c.el.classList.toggle("sel", !!sub && c.s?.sub === sub));
    selSub = sub; crumbRender();
    if (!sub) { setScene("module"); showPanel("module"); return; }
    setScene("rows");
    const my = sub, a = modMetrics(), card = cards.find((c) => c.s?.sub === sub);
    showPanel("loading");
    let facts;
    try { facts = await app.subFacts(cur.id, sub); } catch (e) { if (selSub === my) showPanel("error", String(e?.message ?? e)); return; }
    if (selSub !== my || !alive) return;
    const fld = T?.fieldOf.get(keyOf(cur.id, sub)), inP = (f) => { if (!period) return true; const v = fld ? f.Fields?.[fld] : null, t = typeof v === "string" ? Date.parse(v) : NaN; return t >= weekMs(period.a) && t < weekMs(period.b + 1); };
    facts = period ? facts.filter(inP) : facts;
    const ranked = rankByTime(facts), N = ranked.length;
    if (!N) { showPanel("sub", { sub, facts, empty: true }); return; }
    const panelW = clamp(W * 0.3, 340, 480), panelL = W - panelW - 24, itemW = clamp(W * 0.17, 190, 270), bulge = 46, VIS = 6;
    const x0 = a.colX + a.cardW, fanX = Math.min(x0 + W * 0.1, panelL - 28 - itemW - bulge - 26), y0 = 134, y1 = H - 250, cyc = (y0 + y1) / 2, step = clamp((y1 - y0) / (2 * VIS) * 1.05, 34, 54), rowH = clamp(step - 6, 28, 42);
    fanSvg = svg("svg", { class: "cn-links fan", width: W, height: H }); mod.append(fanSvg);
    const slots = 2 * VIS + 3, paths = [];
    for (let j = 0; j < slots; j++) {
      const it = el("button", { type: "button", class: "cn-item", style: `width:${itemW}px;height:${rowH}px`, onClick: () => { if (!fan.moved) goTo(+it.dataset.i); } }, [el("span", { class: "t" }), el("small", {}), el("i", { class: "sevdot" })]);
      it.hidden = true; mod.append(it); items.push({ el: it });
      const ln = svg("path", { class: "lnk thin" }); fanSvg.append(ln); paths.push(ln);
    }
    const posEl = el("div", { class: "cn-pos cn-glass" }, [el("b", { class: "num" }), el("small", {}, "strongest first, then newest")]), track = el("div", { class: "cn-trk" }, el("i")), trkX = fanX + itemW + bulge + 16;
    posEl.style.cssText = `left:${fanX}px;top:${y0 - 40}px`; track.style.cssText = `left:${trkX}px;top:${y0}px;height:${y1 - y0}px`; mod.append(posEl, track);
    fan = { ranked, N, pos: 0, tpos: 0, shown: -1, moved: false, dirty: true, snapT: 0 };
    const clampI = (v) => clamp(v, 0, N - 1);
    function render() {
      const base = Math.floor(fan.pos), tc = Math.round(fan.tpos);
      for (let j = 0; j < slots; j++) {
        const idx = base - VIS - 1 + j, sl = items[j], ln = paths[j], f = ranked[idx], u = (idx - fan.pos) / VIS;
        if (!f || Math.abs(u) > 1.08) { sl.el.hidden = true; ln.style.display = "none"; continue; }
        const e = sl.el, tier = tierOf(f), edge = clamp(1 - Math.abs(u) ** 2.4, 0, 1), y = cyc + VIS * step * Math.tanh(u * 1.25) / Math.tanh(1.25), x = fanX + bulge * u * u, sc = 1 - 0.3 * Math.min(1, Math.abs(u)) ** 1.4;
        if (e.dataset.i !== String(idx)) { e.dataset.i = idx; e.children[0].textContent = rowLabel(f, sub); const t = factTime(f); e.children[1].textContent = t != null ? humanWhen(t).slice(0, -6) : ""; e.children[2].className = `sevdot ${tier ?? ""}`; e.children[2].style.visibility = tier ? "visible" : "hidden"; }
        e.hidden = false; e.style.left = `${x}px`; e.style.top = `${y - rowH / 2}px`; e.style.opacity = edge; e.style.transform = `scale(${sc})`; e.classList.toggle("sel", idx === tc);
        const sx = x0, sy = card.y, ex = x - 2, ey = y, dx = ex - sx; ln.style.display = ""; ln.setAttribute("d", `M${sx} ${sy} C${sx + dx * 0.5} ${sy}, ${ex - dx * 0.4} ${ey}, ${ex} ${ey}`); ln.style.stroke = tier ? `var(${SEV[tier]})` : "var(--cn-teal)"; ln.style.opacity = (idx === tc ? 0.95 : 0.12 + 0.5 * edge); ln.style.strokeWidth = idx === tc ? 1.8 : 1;
      }
      posEl.firstChild.textContent = `${fmtN(tc + 1)} / ${fmtN(N)}`; track.firstChild.style.top = `${N > 1 ? (fan.pos / (N - 1)) * 100 : 0}%`;
    }
    function selectAt(i) { if (fan.shown === i) return; fan.shown = i; selectRow(i); }
    function goTo(i) { fan.tpos = clampI(i); fan.dirty = true; }
    fan.render = render; fan.goTo = goTo; fan.step = (dt) => {
      const d = fan.tpos - fan.pos; if (Math.abs(d) > 0.0005 || fan.dirty) { fan.pos = reduced() || Math.abs(d) < 0.003 ? fan.tpos : fan.pos + d * Math.min(1, dt * 13); fan.dirty = false; render(); }
      else if (fan.shown !== Math.round(fan.tpos)) selectAt(Math.round(fan.tpos));
    };
    fan.scroll = (dy) => { fan.tpos = clampI(fan.tpos + dy / step); fan.dirty = true; clearTimeout(fan.snapT); fan.snapT = setTimeout(() => { fan.tpos = Math.round(fan.tpos); fan.dirty = true; }, 110); };
    const trk = (e) => { const r = track.getBoundingClientRect(); goTo(Math.round(clamp((e.clientY - r.top) / r.height, 0, 1) * (N - 1))); };
    track.addEventListener("pointerdown", (e) => { try { track.setPointerCapture(e.pointerId); } catch { /* synthetic */ } track.dataset.d = "1"; trk(e); });
    track.addEventListener("pointermove", (e) => { if (track.dataset.d) trk(e); }); track.addEventListener("pointerup", () => { delete track.dataset.d; });
    // drag the arc itself: vertical travel scrolls, a tap on a row picks it
    let g = null;
    mod.onpointerdown = (e) => { if (scene !== "rows" || e.button || !e.target.closest(".cn-item, .cn-fanhit")) return; g = { y: e.clientY, p: fan.tpos }; fan.moved = false; };
    mod.onpointermove = (e) => { if (!g) return; const dy = e.clientY - g.y; if (!fan.moved && Math.abs(dy) > 5) fan.moved = true; if (fan.moved) { fan.tpos = clampI(g.p - dy / step); fan.pos = fan.tpos; fan.dirty = true; } };
    mod.onpointerup = () => { if (!g) return; g = null; if (fan.moved) { fan.tpos = Math.round(fan.tpos); fan.dirty = true; setTimeout(() => { fan.moved = false; }, 0); } };
    const hit = el("div", { class: "cn-fanhit", style: `left:${fanX - 20}px;top:${y0 - 30}px;width:${itemW + bulge + 40}px;height:${y1 - y0 + 60}px` }); mod.append(hit);
    items.push({ el: posEl }, { el: track }, { el: hit });
    render(); selectAt(0);
  }
  function selectRow(i) {
    const f = fan?.ranked[i]; if (!f) return;
    showPanel("row", { f, sub: selSub, siblings: fan.ranked.slice(Math.max(0, i - 12), i + 13) });
  }

  // ---- right detail panel
  let panelKind = null;
  function showPanel(kind, d) {
    const first = panel.hidden;
    const body = kind === "module" ? modPanel(cur) : kind === "loading" ? [el("p", { class: "c-3", style: "padding:20px" }, "Loading rows")] : kind === "error" ? [el("p", { class: "c-3", style: "padding:20px" }, `These rows could not be read: ${d}`)] : kind === "sub" ? [el("p", { class: "c-3", style: "padding:20px" }, "This sub-artifact holds no rows.")] : rowPanel(d);
    panel.replaceChildren(...body); panelKind = kind;
    panel.hidden = false;
    const cr = panel.querySelector(".pb"); if (cr) cr.scrollTop = 0;
    tween(first ? 700 : 0, first ? 520 : 240, (t) => { panel.style.opacity = t; panel.style.transform = `translateX(${(1 - t) * (first ? 36 : 8)}px)`; }, outCubic, true);
  }
  const statTile = (ic, v, l) => el("div", { class: "st" }, [icon(ic), el("b", { class: "num" }, v), el("small", {}, l)]);
  const miniBars = (b) => el("div", { class: "mb", role: "img", "aria-label": `Low ${b.low}, Medium ${b.medium}, High ${b.high}, Critical ${b.critical}` }, ["low", "medium", "high", "critical"].map((t) => el("i", { style: `--s:var(${SEV[t]});height:${6 + 34 * (Math.log10(1 + b[t]) / Math.log10(1 + Math.max(b.low, b.medium, b.high, b.critical, 1)))}px;opacity:${b[t] ? 1 : 0.25}` })));
  function modPanel(m) {
    const w = m.worst;
    return [el("div", { class: "ph" }, [el("span", { class: "chip" }, m.hub?.name ?? "Module"), m.incomplete ? el("span", { class: "chip", title: m.incomplete }, "Incomplete") : null]),
      el("div", { class: "pb" }, [el("h2", {}, m.name), el("div", { class: "row" }, [w ? sevPill(w) : el("span", { class: "chip" }, "Nothing scored"), el("span", { class: "c-3 t-footnote" }, `${fmtN(m.subs.length)} sub-artifacts`), el("a", { class: "cn-pill", href: `#/m/${encodeURIComponent(m.id)}` }, ["Open module page", icon("chevron")])]),
        el("button", { type: "button", class: "cn-pill tl", disabled: !(T && [...T.series.keys()].some((k) => k.startsWith(`${m.id}\u0001`))), title: T ? "Weekly activity stacked by sub-artifact" : "Reading timestamps", onClick: () => openTimeline() }, ["Activity timeline", icon("pulse")]),
        el("div", { class: "hl" }, [el("div", {}, [el("small", {}, "Strongest finding in this module"), el("b", { class: "big num" }, w ? w[0].toUpperCase() + w.slice(1) : "None"), el("small", {}, `${fmtN(m.bucket.high + m.bucket.critical)} High or Critical rows`)]), miniBars(m.bucket)]),
        el("div", { class: "grid" }, [statTile("layers", fmtN(m.total), "Facts"), statTile("alert", fmtN(m.bucket.high + m.bucket.critical), "High or worse"), statTile("folder", fmtN(m.subs.length), "Sub-artifacts")]),
        el("p", { class: "hint" }, "Select a count on the left to fan out its strongest rows."), m.incomplete ? el("p", { class: "hint warn" }, cleanText(m.incomplete)) : null])];
  }
  function rowPanel({ f, sub, siblings }) {
    const b = cur.subs.find((x) => x.sub === sub), tier = tierOf(f);
    return [el("div", { class: "ph" }, [el("span", { class: "chip" }, sub), tier ? sevPill(tier, f.Severity === "CriticalFde" ? "fde" : f.Severity === "CriticalIoc" ? "ioc" : null) : el("span", { class: "chip" }, "Not scored")]),
      el("div", { class: "pb" }, [...factStory(f, { sub, brief: briefs[sub], findings, moduleName: cur.name }).filter(Boolean),
        el("div", { class: "grid" }, [statTile("layers", fmtN(b?.count ?? 0), "Rows here"), statTile("alert", fmtN((b?.bucket.high ?? 0) + (b?.bucket.critical ?? 0)), "High or worse"), statTile("folder", `${cur.total ? Math.max(1, Math.round(((b?.count ?? 0) / cur.total) * 100)) : 0}%`, "Of this module")]),
        el("button", { type: "button", class: "cn-pill", onClick: () => app.openRecord(f, { title: sub, siblings }) }, ["Open full record", icon("chevron")])])];
  }

  // ---- input: wheel zoom about the cursor, drag pan with momentum
  let drag = null, moved = false, hist = [];
  const inOverview = () => scene === "overview";
  root.addEventListener("wheel", (e) => {
    if (scene === "rows" && fan && !e.target.closest(".cn-panel, .cn-tlc, .cn-dock, .cn-results, .cn-analysis")) { e.preventDefault(); fan.scroll(e.deltaY * (e.deltaMode === 1 ? 16 : 1) * 0.9); return; }
    if (!inOverview() || e.target.closest(".cn-glass")) return;
    e.preventDefault();
    const k0 = tgt.k, k1 = clamp(k0 * Math.exp(-e.deltaY * (e.ctrlKey ? 0.01 : 0.0016)), fitK * 0.5, 6), wx = tgt.x + (e.clientX - W / 2) / k0, wy = tgt.y + (e.clientY - H / 2) / k0;
    tgt.k = k1; tgt.x = wx - (e.clientX - W / 2) / k1; tgt.y = wy - (e.clientY - H / 2) / k1;
  }, { passive: false });
  cv.addEventListener("pointerdown", pdown); ov.addEventListener("pointerdown", pdown);
  function pdown(e) { if (!inOverview() || e.button) return; drag = { x: e.clientX, y: e.clientY, tx: tgt.x, ty: tgt.y, id: e.pointerId }; moved = false; hist = [[performance.now(), e.clientX, e.clientY]]; }
  window.addEventListener("pointermove", pmove); window.addEventListener("pointerup", pup);
  function pmove(e) {
    if (!drag) return;
    const dx = e.clientX - drag.x, dy = e.clientY - drag.y;
    if (!moved && Math.hypot(dx, dy) > 5) { moved = true; root.classList.add("grab"); }
    if (!moved) return;
    tgt.x = drag.tx - dx / cam.k; tgt.y = drag.ty - dy / cam.k; cam.x = tgt.x; cam.y = tgt.y; cam.vx = cam.vy = 0;
    hist.push([performance.now(), e.clientX, e.clientY]); if (hist.length > 5) hist.shift();
  }
  function pup() {
    if (!drag) return;
    if (moved && hist.length > 1) { const a = hist[0], b = hist[hist.length - 1], dt = Math.max(16, b[0] - a[0]); tgt.x -= ((b[1] - a[1]) / dt) * 160 / cam.k; tgt.y -= ((b[2] - a[2]) / dt) * 160 / cam.k; }
    drag = null; root.classList.remove("grab");
    if (moved) { const stop = (e) => { e.stopPropagation(); e.preventDefault(); }; ov.addEventListener("click", stop, { capture: true, once: true }); setTimeout(() => ov.removeEventListener("click", stop, true), 0); }
  }
  document.addEventListener("pointerdown", (e) => { if (!results.contains(e.target) && e.target !== input) results.hidden = true; if (!menu.contains(e.target) && !menuBtn.contains(e.target)) { menu.hidden = true; menuBtn.setAttribute("aria-expanded", "false"); } });

  // ---- canvas drawing
  const col = (name) => getComputedStyle(root).getPropertyValue(name).trim();
  const LILAC = "#b9a4f5", ROSE = "#ff6f94", GREEN = "#74e0a0", GOLD = "#f2c46b";
  function readPal() {
    pal = { neutral: LILAC };
    for (const k of Object.keys(SEV)) pal[k] = col(SEV[k]) || "#888";
    const g = document.createElement("canvas"); g.width = g.height = 128; const gc = g.getContext("2d"), im = gc.createImageData(128, 128);
    for (let i = 0; i < im.data.length; i += 4) { const v = Math.random() * 255; im.data[i] = im.data[i + 1] = im.data[i + 2] = v; im.data[i + 3] = 255; }
    gc.putImageData(im, 0, 0); try { root.style.setProperty("--cn-grain", `url(${g.toDataURL()})`); } catch { /* canvas readback may be blocked */ }
  }
  const rgba = (hex, a) => { const m = /^#?([0-9a-f]{6})$/i.exec(hex.trim()); if (!m) return hex; const n = parseInt(m[1], 16); return `rgba(${n >> 16},${(n >> 8) & 255},${n & 255},${a})`; };
  const stars = Array.from({ length: 320 }, (_, i) => { let s = i * 7919 + 13; const r = () => ((s = (s * 1664525 + 1013904223) >>> 0) / 4294967296); return { x: (r() - 0.5) * 2600, y: (r() - 0.5) * 1800, z: 0.15 + r() * 0.6, r: 0.4 + r() * 1.1, p: r() * 6.28 }; });
  const colorOf = (t) => (t ? pal[t] : pal.neutral);
  const satCol = (t) => (t === "critical" ? ROSE : t === "high" ? "#ffb347" : t === "medium" ? "#58d9f2" : GREEN);
  function drawBeam(x0, y0, x1, y1, w0, w1, color, a, ray) {
    const dx = x1 - x0, dy = y1 - y0, L = Math.hypot(dx, dy) || 1, ux = dx / L, uy = dy / L, nx = -uy, ny = ux, ex = x1 + ux * ray, ey = y1 + uy * ray;
    for (const [mul, am] of [[3.6, 0.1], [1.9, 0.2], [0.9, 0.5], [0.32, 1]]) {
      const g = ctx.createLinearGradient(x0, y0, ex, ey);
      g.addColorStop(0, rgba(color, a * am)); g.addColorStop(L / (L + ray), rgba(color, a * am * 0.8)); g.addColorStop(1, rgba(color, 0));
      ctx.fillStyle = g; ctx.beginPath();
      ctx.moveTo(x0 + nx * w0 * mul, y0 + ny * w0 * mul); ctx.lineTo(x1 + nx * w1 * mul, y1 + ny * w1 * mul); ctx.lineTo(ex, ey); ctx.lineTo(x1 - nx * w1 * mul, y1 - ny * w1 * mul); ctx.lineTo(x0 - nx * w0 * mul, y0 - ny * w0 * mul); ctx.closePath(); ctx.fill();
    }
  }
  const glowDot = (x, y, r, c, a) => { const g = ctx.createRadialGradient(x, y, 0, x, y, r * 3.4); g.addColorStop(0, rgba(c, 0.5 * a)); g.addColorStop(1, rgba(c, 0)); ctx.fillStyle = g; ctx.beginPath(); ctx.arc(x, y, r * 3.4, 0, 7); ctx.fill(); };
  function sphere(x, y, r, c, a, light) {
    glowDot(x, y, r, c, a);
    const g = ctx.createRadialGradient(x - r * 0.38, y - r * 0.42, r * 0.04, x, y, r); g.addColorStop(0, rgba(light, a)); g.addColorStop(0.35, rgba(c, a)); g.addColorStop(1, rgba(c, a * 0.5));
    ctx.fillStyle = g; ctx.beginPath(); ctx.arc(x, y, r, 0, 7); ctx.fill();
    ctx.strokeStyle = rgba(c, 0.32 * a); ctx.lineWidth = 0.8; ctx.beginPath(); ctx.arc(x, y, r * 1.7, 0, 7); ctx.stroke();
  }
  function badge(x, y, txt, fs, a) {
    ctx.font = `400 ${fs}px ${getComputedStyle(root).fontFamily}`; const w = ctx.measureText(txt).width + fs * 0.9, h = fs * 1.45;
    ctx.fillStyle = `rgba(2,6,6,${0.82 * a})`; ctx.beginPath(); ctx.roundRect(x, y - h / 2, w, h, h / 2); ctx.fill();
    ctx.fillStyle = `rgba(236,248,244,${a})`; ctx.textBaseline = "middle"; ctx.textAlign = "left"; ctx.fillText(txt, x + fs * 0.45, y + 0.5);
  }
  function drawCore(cx, cy, r, tm) {
    let g = ctx.createRadialGradient(cx, cy, r * 0.3, cx, cy, r * 6); g.addColorStop(0, "rgba(255,170,70,.42)"); g.addColorStop(0.35, "rgba(230,140,50,.13)"); g.addColorStop(1, "rgba(230,140,50,0)"); ctx.globalCompositeOperation = "lighter"; ctx.fillStyle = g; ctx.beginPath(); ctx.arc(cx, cy, r * 6, 0, 7); ctx.fill(); ctx.globalCompositeOperation = "source-over";
    const N = 220; ctx.lineWidth = Math.max(0.6, r * 0.014); ctx.strokeStyle = "rgba(255,226,168,.75)"; ctx.beginPath();
    for (let i = 0; i < N; i++) { const a = (i / N) * 6.283 + tm * 0.00003, n = 0.5 + 0.5 * Math.sin(i * 12.9898 + Math.sin(i * 3.1) * 4 + tm * 0.0005), l = r * (1.06 + 0.26 * n * n); ctx.moveTo(cx + Math.cos(a) * r * 0.96, cy + Math.sin(a) * r * 0.96); ctx.lineTo(cx + Math.cos(a) * l, cy + Math.sin(a) * l); }
    ctx.stroke();
    ctx.strokeStyle = "rgba(255,214,140,.28)"; ctx.lineWidth = 1; ctx.beginPath(); ctx.arc(cx, cy, r * 1.62, 0, 7); ctx.stroke();
    g = ctx.createRadialGradient(cx - r * 0.3, cy - r * 0.36, r * 0.04, cx, cy, r); g.addColorStop(0, "#fff1c8"); g.addColorStop(0.22, "#ffc95a"); g.addColorStop(0.65, "#d58a1e"); g.addColorStop(1, "#6e3a08");
    ctx.fillStyle = g; ctx.beginPath(); ctx.arc(cx, cy, r, 0, 7); ctx.fill();
  }
  function draw(tm) {
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0); ctx.clearRect(0, 0, W, H);
    const kk = cam.k, [cx, cy] = toScreen(0, 0), vg = Math.max(W, H);
    let g = ctx.createRadialGradient(W * 0.5, H * 0.46, 0, W * 0.5, H * 0.46, vg * 0.78); g.addColorStop(0, "rgba(38,82,80,.98)"); g.addColorStop(0.3, "rgba(29,60,59,.8)"); g.addColorStop(0.62, "rgba(10,24,24,.5)"); g.addColorStop(1, "rgba(2,4,4,0)"); ctx.fillStyle = g; ctx.fillRect(0, 0, W, H);
    const A = ovA; if (A <= 0.01) return;
    ctx.globalAlpha = A;
    for (const s of stars) { const x = (s.x - cam.x * s.z) * kk * 0.55 + W / 2, y = (s.y - cam.y * s.z) * kk * 0.55 + H / 2; if (x < 0 || y < 0 || x > W || y > H) continue; ctx.fillStyle = `rgba(190,235,225,${0.1 + 0.28 * (0.5 + 0.5 * Math.sin(tm * 0.0012 + s.p))})`; ctx.fillRect(x, y, s.r, s.r); }
    ctx.strokeStyle = "rgba(170,230,220,.07)"; ctx.lineWidth = 1;
    for (const R of [300, 480, 700]) { ctx.beginPath(); ctx.ellipse(cx, cy, R * kk, R * kk * 0.84, 0, 0, 7); ctx.stroke(); }
    const nd = new Map(nodes.map((n) => [n.d, n])), dimA = (m) => (nd.get(m)?.dim ? 0.14 : 1), hv = hovered?.d ?? null, P = new Map(model.modules.map((m) => [m, toScreen(m.x, m.y)]));
    const mx = Math.max(...model.modules.map((m) => Math.log10(1 + m.total)), 1);
    // group links: modules answering the same investigator question
    ctx.lineWidth = Math.max(0.7, 0.9 * kk);
    for (const [p, q] of model.groupLinks) { const [x0, y0] = P.get(p), [x1, y1] = P.get(q), a = Math.min(dimA(p), dimA(q)); ctx.strokeStyle = `rgba(200,240,230,${0.2 * a})`; ctx.beginPath(); ctx.moveTo(x0, y0); ctx.lineTo(x1, y1); ctx.stroke(); }
    ctx.globalCompositeOperation = "lighter";
    // cross-module links the case itself draws (findings spanning two modules)
    for (const c of cross) { if (!c.a || !c.b) continue; const [x0, y0] = P.get(c.a), [x1, y1] = P.get(c.b), a = Math.min(dimA(c.a), dimA(c.b)), mxp = (x0 + x1) / 2 + (cx - (x0 + x1) / 2) * 0.35, myp = (y0 + y1) / 2 + (cy - (y0 + y1) / 2) * 0.35, cl = colorOf(c.tier); for (const [w, al] of [[5, 0.1], [1.4 + Math.log2(1 + c.n) * 0.7, 0.7]]) { ctx.strokeStyle = rgba(cl, al * a); ctx.lineWidth = w * Math.max(0.6, kk * 0.8); ctx.beginPath(); ctx.moveTo(x0, y0); ctx.quadraticCurveTo(mxp, myp, x1, y1); ctx.stroke(); } }
    for (const m of model.modules) {
      const [hx, hy] = P.get(m), a = dimA(m), c = colorOf(m.worst), w = (2.2 + 6 * Math.log10(1 + m.total) / mx) * kk * 0.6, em = hv ? (hv === m ? 1.25 : 0.6) : 1;
      drawBeam(cx, cy, hx, hy, w * 1.2, w * 0.4, c, (m.worst === "low" ? 0.6 : m.worst ? 0.95 : 0.5) * a * em, 230 * kk);
      glowDot(hx, hy, m.r * kk * 1.4, "#ff7fb0", 0.55 * a);
      ctx.lineWidth = 0.9; ctx.setLineDash([2, 5]);
      for (const s of m.sats) { const [sx, sy] = toScreen(s.x, s.y), o = s.to >= 0 ? m.orbs[s.to] : null, [px, py] = o ? toScreen(o.x, o.y) : [hx, hy]; ctx.strokeStyle = `rgba(190,235,225,${0.3 * a})`; ctx.beginPath(); ctx.moveTo(px, py); ctx.lineTo(sx, sy); ctx.stroke(); }
      ctx.setLineDash([]); ctx.lineWidth = Math.max(0.8, 1.1 * kk);
      for (const o of m.orbs) { const [ox, oy] = toScreen(o.x, o.y); ctx.strokeStyle = rgba(colorOf(o.worst), 0.42 * a); ctx.beginPath(); ctx.moveTo(hx, hy); ctx.lineTo(ox, oy); ctx.stroke(); }
    }
    ctx.globalCompositeOperation = "source-over";
    const fs = clamp(10 * kk + 3, 9, 12);
    for (const m of model.modules) {
      const a = dimA(m), [hx, hy] = P.get(m);
      for (const s of m.sats) { const [sx, sy] = toScreen(s.x, s.y), r = s.r * Math.max(0.8, kk); sphere(sx, sy, r, satCol(s.worst), a, "#f4fff8"); if (kk >= 0.8 && s.r > 3.6) badge(sx + r * 0.6, sy - r * 1.3, compact(s.count), fs - 2, a); }
      for (const o of m.orbs) {
        const [ox, oy] = toScreen(o.x, o.y), r = o.r * Math.max(0.8, kk); sphere(ox, oy, r, "#9b7be8", a, "#efe6ff");
        if (kk >= 0.5) badge(ox + r * 0.55, oy - r * 1.25, compact(o.count), fs, a);
        if (kk >= 0.78) { ctx.font = `400 ${fs + 1}px ${getComputedStyle(root).fontFamily}`; ctx.fillStyle = `rgba(214,236,230,${0.66 * a})`; ctx.textAlign = "center"; ctx.textBaseline = "top"; ctx.fillText(clip(o.sub, 22), ox, oy + r * 1.8); }
      }
    }
    drawCore(cx, cy, 54 * kk, tm);
    ctx.globalAlpha = 1;
  }
  const clip = (t, n) => (t.length > n ? `${t.slice(0, n - 1)}…` : t);

  // ---- frame loop: camera, tweens, DOM positions
  let last = performance.now(), lensN = null, lensA = 0;
  function frame(tm) {
    if (!alive) return;
    const dt = Math.min(0.05, (tm - last) / 1000); last = tm;
    for (const t of [...tweens]) { const p = (tm - t.t0) / t.dur; if (p < 0) continue; if (p >= 1) { t.fn(1); tweens.delete(t); } else t.fn(t.ease(p)); }
    stepCam(dt); fan?.step(dt);
    const goOv = scene === "overview" ? 1 : 0;
    ovA += (goOv - ovA) * (reduced() ? 1 : Math.min(1, dt * (goOv ? 7 : 9)));
    if (Math.abs(goOv - ovA) < 0.005) ovA = goOv;
    ov.style.opacity = ovA; ov.style.visibility = ovA < 0.01 ? "hidden" : "visible";
    draw(tm);
    lensN = hovered ?? lensN; lensA += ((hovered && scene === "overview" ? 1 : 0) - lensA) * (reduced() ? 1 : Math.min(1, dt * 14));
    if (lensN) { const [lx, ly] = toScreen(lensN.d.x, lensN.d.y), sz = 2 * lensN.d.r * cam.k + 62; lens.style.opacity = lensA; lens.style.width = lens.style.height = `${sz}px`; lens.style.transform = `translate(${lx - sz / 2}px,${ly - sz / 2}px) scale(${1.3 - 0.3 * lensA})`; }
    if (ovA > 0.01) {
      const k = cam.k, [cx, cy] = toScreen(0, 0);
      coreBtn.style.transform = `translate(${cx}px,${cy}px)`; coreBtn.firstChild.style.transform = `translate(-50%,-50%) scale(${Math.max(0.5, k)})`; coreLabel.style.top = `${54 * k * 1.7 + 12}px`;
      for (const n of nodes) {
        const d = n.d, [x, y] = toScreen(d.x, d.y), r = d.r * k, hub = true, ob = n.btn.firstChild;
        n.btn.style.transform = `translate(${x}px,${y}px)`; ob.style.width = ob.style.height = `${2.2 * r}px`; n.btn.style.setProperty("--rk", `${r}px`);
      }
    }
    requestAnimationFrame(frame);
  }

  function resize() {
    const r = root.getBoundingClientRect(); W = Math.max(320, r.width); H = Math.max(360, r.height); dpr = Math.min(2, window.devicePixelRatio || 1);
    cv.width = W * dpr; cv.height = H * dpr; cv.style.width = `${W}px`; cv.style.height = `${H}px`;
    if (scene === "overview") fit(true);
    else if (cur) { const m = cur, s = selSub; const a = modMetrics(); tgt.x = m.x - (a.orbX - W / 2) / tgt.k; tgt.y = m.y - (a.orbY - H / 2) / tgt.k; Object.assign(cam, tgt); buildModule(m); if (s) selectSub(s); }
  }
  const ro = new ResizeObserver(() => { if (alive) { clearTimeout(ro.t); ro.t = setTimeout(resize, 60); } }); ro.observe(root);
  const onTheme = () => readPal();
  window.addEventListener("fs-theme", onTheme); onTheme();
  const r0 = root.getBoundingClientRect(); W = r0.width || innerWidth; H = r0.height || innerHeight; resize(); refreshDim(); crumbRender();
  requestAnimationFrame(frame);

  return {
    unmount() { alive = false; ro.disconnect(); window.removeEventListener("pointermove", pmove); window.removeEventListener("pointerup", pup); window.removeEventListener("fs-theme", onTheme); document.removeEventListener("keydown", onDocKey); root.remove(); document.documentElement.classList.remove("cn-on"); },
    redraw: onTheme,
  };
}
