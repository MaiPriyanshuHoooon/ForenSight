// Constellation v3: the landing universe. Canvas for links/halos/labels, DOM for nodes, lists and panels; semantic zoom device -> module -> sub-artifact rows. Every colour comes from the active theme's tokens.
import { el, fmtN } from "../../modules/dom.js";
import briefs from "../../modules/sub-artifact-briefs.json";
import { parseVerdict } from "../../modules/verdict-hero.js";
import { parseFinding, CORRELATION_MODULE } from "../../modules/correlation.js";
import { expand } from "../../modules/smart-match.js";
import { icon } from "../shell/icons.js";
import { cleanText } from "../shell/text.js";
import { sevPill } from "../shell/kit.js";
import { subRoute } from "../shell/sidebar.js";
import { getTheme } from "../shell/theme.js";
import { W as SW, blobFor, matchBlob } from "./search.js";
import brandUrl from "../../assets/forensight-icon-64.png";
import { buildModel, layout, factTitle, rankByTime, factTime, tierOf, RANK, iconForModule, GROUPS, SEV_STEPS, atLeast, passesMin, suggestions, searchCatalog, INTENTS } from "./constellation-model.js";
import { thumbSrc } from "../views/ui.js";
import { factStory, humanWhen, rowLabel, photoBlock, factPictures } from "./constellation-detail.js";
import { buildTimeIndex, keyOf, sumRange, periodLabel, weekRangeLabel, weekMs, WEEK, SERIES_KEY, yearStartWeek } from "./constellation-time.js";
import "./constellation.css";

const reduced = () => matchMedia("(prefers-reduced-motion: reduce)").matches;
const outCubic = (t) => 1 - (1 - t) ** 3;
const outBack = (t) => 1 + 2.2 * (t - 1) ** 3 + 1.2 * (t - 1) ** 2;
const clamp = (v, a, b) => Math.max(a, Math.min(b, v));
const SEV = { low: "--sev-low", medium: "--sev-medium", high: "--sev-high", critical: "--sev-critical" };
const NS = "http://www.w3.org/2000/svg";
const svg = (tag, a = {}) => { const n = document.createElementNS(NS, tag); for (const [k, v] of Object.entries(a)) n.setAttribute(k, v); return n; };
const verdictCol = (V) => (V?.tier === "SEIZE" ? "--sev-critical" : V?.tier === "REVIEW" ? "--sev-medium" : V?.tier === "LOW" ? "--sev-low" : "--tint");
const clip = (t, n) => (t.length > n ? `${t.slice(0, n - 1)}…` : t);
const compact = (n) => (n >= 1e6 ? `${(n / 1e6).toFixed(1)}M` : n >= 1e4 ? `${Math.round(n / 1e3)}k` : n >= 1e3 ? `${(n / 1e3).toFixed(1)}k` : String(n));
const cap1 = (t) => t[0].toUpperCase() + t.slice(1);
const RAIL = 212, SIDE = 296;

export function mount(host, app) {
  const model = buildModel(app); layout(model);
  const root = el("div", { class: "cn", "data-scene": "overview" });
  const cv = el("canvas", { class: "cn-cv", "aria-hidden": "true" });
  const ov = el("div", { class: "cn-ov" });
  const mod = el("div", { class: "cn-mod" });
  root.append(cv, ov, mod);
  document.body.append(root); document.documentElement.classList.add("cn-on");
  const ctx = cv.getContext("2d");
  let W = 1, H = 1, dpr = 1, alive = true, V = null;
  const tweens = new Set(); let sceneTw = [];
  const tween = (delay, dur, fn, ease = outCubic, scene = false) => { const t = reduced() ? { t0: 0, dur: 1, fn, ease: (x) => x } : { t0: performance.now() + delay, dur, fn, ease }; tweens.add(t); if (scene) sceneTw.push(t); return t; };
  const killScene = () => { sceneTw.forEach((t) => tweens.delete(t)); sceneTw = []; };

  // ---- theme colours: resolve any token (or css colour) to rgba through one cached probe canvas
  const probe = document.createElement("canvas"); probe.width = probe.height = 1; const pctx = probe.getContext("2d", { willReadFrequently: true });
  let rgbCache = new Map(), light = false;
  const tok = (name) => getComputedStyle(root).getPropertyValue(name).trim();
  const rgbOf = (c) => { let v = rgbCache.get(c); if (v) return v; const css = c.startsWith("--") ? tok(c) : c; pctx.clearRect(0, 0, 1, 1); pctx.fillStyle = "#000"; try { pctx.fillStyle = css; } catch { /* keep black */ } pctx.fillRect(0, 0, 1, 1); const d = pctx.getImageData(0, 0, 1, 1).data; v = [d[0], d[1], d[2], d[3] / 255]; rgbCache.set(c, v); return v; };
  const cc = (c, a = 1) => { const [r, g, b, al] = rgbOf(c); return `rgba(${r},${g},${b},${+(al * a).toFixed(3)})`; };
  function readPal() { rgbCache = new Map(); light = getTheme() === "paper"; }

  // ---- geometry shared by chrome, camera and scenes
  let railOn = false, scene = "overview", groupFocus = null, peek = null;
  const railW = () => (railOn && scene === "overview" ? RAIL : 0);
  const panelW = () => clamp(W * 0.3, 340, 480);
  const rightW = () => (scene === "overview" ? SIDE : panelW());
  const dockH = () => 190;
  const areaRect = () => ({ l: railW() + 16, r: W - SIDE - 20, t: 84, b: H - 190 });
  function chrome() {
    root.style.setProperty("--rail", `${railW()}px`); root.style.setProperty("--rightw", `${rightW()}px`); root.style.setProperty("--dockh", `${dockH()}px`);
    root.style.setProperty("--panelw", `${panelW()}px`);
  }

  // ---- camera: critically damped spring toward a target, interruptible, velocity-inheriting
  const cam = { x: 0, y: 0, k: 0.8, vx: 0, vy: 0, vk: 0 }, tgt = { x: 0, y: 0, k: 0.8 };
  let fitK = 0.8;
  function boundsOf(mods) {
    let x0 = 1e9, x1 = -1e9, y0 = 1e9, y1 = -1e9;
    const add = (x, y, m) => { x0 = Math.min(x0, x - m); x1 = Math.max(x1, x + m); y0 = Math.min(y0, y - m); y1 = Math.max(y1, y + m); };
    for (const m of mods) { add(m.x, m.y, 34); for (const o of [...m.orbs, ...m.sats]) add(o.x, o.y, 12); }
    return { x0, x1, y0, y1 };
  }
  function aim(b, maxK) {
    const A = areaRect(), padX = 78, padY = 56;
    const k = clamp(Math.min((A.r - A.l - 2 * padX) / Math.max(1, b.x1 - b.x0), (A.b - A.t - 2 * padY) / Math.max(1, b.y1 - b.y0)), 0.2, maxK);
    Object.assign(tgt, { k, x: (b.x0 + b.x1) / 2 - ((A.l + A.r) / 2 - W / 2) / k, y: (b.y0 + b.y1) / 2 - ((A.t + A.b) / 2 - H / 2) / k });
    return k;
  }
  function fit(instant) {
    if (!model.modules.length) return;
    const b = boundsOf(model.modules); b.x0 = Math.min(b.x0, -80); b.x1 = Math.max(b.x1, 80); b.y0 = Math.min(b.y0, -80); b.y1 = Math.max(b.y1, 80);
    fitK = aim(b, 1.6);
    if (instant) Object.assign(cam, tgt, { vx: 0, vy: 0, vk: 0 });
  }
  function relayout(instant) { const A = areaRect(); layout(model, (A.r - A.l) / Math.max(1, A.b - A.t)); if (scene === "overview") { groupFocus ? aim(boundsOf(groupFocus.modules), fitK * 2.6) : fit(instant); } else fit(true); }
  const toScreen = (wx, wy) => [(wx - cam.x) * cam.k + W / 2, (wy - cam.y) * cam.k + H / 2];
  function stepCam(dt) {
    if (reduced()) { Object.assign(cam, tgt, { vx: 0, vy: 0, vk: 0 }); return; }
    const w = 8.5;
    const sp = (x, v, t, lg) => { const xx = lg ? Math.log(x) : x, tt = lg ? Math.log(t) : t, a = -w * w * (xx - tt) - 2 * w * v; v += a * dt; const nx = xx + v * dt; return [lg ? Math.exp(nx) : nx, v]; };
    [cam.x, cam.vx] = sp(cam.x, cam.vx, tgt.x, false); [cam.y, cam.vy] = sp(cam.y, cam.vy, tgt.y, false); [cam.k, cam.vk] = sp(cam.k, cam.vk, tgt.k, true);
  }

  // ---- severity filter and time period: one state shared by every level
  const sevFilter = { min: 0 };
  let T = null, period = null;
  const subCount = (m, x) => { const k = SERIES_KEY[sevFilter.min]; if (period) { const a = T?.series.get(keyOf(m.id, x.sub)); if (a) return sumRange(a[k], period.a, period.b); } return atLeast(x.bucket, sevFilter.min); };   // a sub-artifact with no dated rows has no time evidence: it stays, undimmed
  const modCount = (m) => (period || sevFilter.min ? m.subs.reduce((n, x) => n + subCount(m, x), 0) : m.total);
  let hitMods = null;
  const undatedMod = (m) => !!T && !(T.mod.get(m.id)?.some((v) => v > 0));
  const modOk = (m) => (!groupFocus || m.hub === groupFocus) && m.cnt > 0 && (!hitMods || hitMods.has(m.id));

  // ---- overview nodes (DOM): the device core and one icon node per module
  const nodes = [];
  const coreLabel = el("div", { class: "cn-core-l" }, [el("div", { class: "t" }, app.meta.EvidenceSource?.Model ?? app.meta.EvidenceSource?.Identifier ?? "This device"), el("div", { class: "v" }, "Reading verdict"), el("div", { class: "c" }, app.meta.CaseNumber ?? "")]);
  const coreBtn = el("button", { type: "button", class: "cn-node core", "aria-label": "Device and verdict. Opens the analysis", onClick: () => toggleAnalysis() }, [el("span", { class: "orb" }, icon("laptop")), coreLabel]);
  ov.append(coreBtn);
  let hovered = null;
  model.modules.forEach((m) => {
    m.ic = iconForModule(m.id, m.name, m.group); m.cnt = m.total;
    const btn = el("button", { type: "button", class: "cn-node mod", "aria-label": `${m.name}, ${m.hub?.name ?? "module"}: ${fmtN(m.total)} facts${m.worst ? `, strongest finding ${m.worst}` : ""}. Open`, onClick: () => openModule(m) }, [el("span", { class: "orb" }, [icon(m.ic), m.worst ? el("i", { class: `sv ${m.worst}`, "aria-hidden": "true" }) : null])]);
    const n = { d: m, btn }; nodes.push(n); ov.append(btn);
    const on = () => { hovered = n; if (scene === "overview" && peek !== m) { peek = m; renderSide(); } }, off = () => { if (hovered === n) hovered = null; };
    btn.addEventListener("pointerenter", on); btn.addEventListener("focus", on); btn.addEventListener("pointerleave", off); btn.addEventListener("blur", off);
  });

  // ---- chrome: brand (home), crumbs, tools, filter
  const btn = (ic, label, fn, cls = "") => el("button", { type: "button", class: `cn-b ${cls}`, "aria-label": label, title: label, onClick: fn }, icon(ic));
  const backBtn = btn("chevron", "Back one level (Esc)", () => back(), "back");
  const zin = btn("zoomIn", "Zoom in", () => zoomBy(1.4)), zout = btn("zoomOut", "Zoom out", () => zoomBy(1 / 1.4));
  const zfit = btn("scan", "Re-centre and fit every module", () => { groupFocus = null; peek = null; renderSide(); fit(); refreshDim(); crumbRender(); });
  const segBtns = SEV_STEPS.map(([t, v]) => el("button", { type: "button", "aria-pressed": String(v === 0), "data-min": String(v), onClick: () => setMin(v) }, [v ? el("i", { class: `sevdot ${["", "low", "medium", "high", "critical"][v]}`, "aria-hidden": "true" }) : null, t]));
  const filt = el("div", { class: "cn-seg", role: "group", "aria-label": "Show rows at or above a severity, at every level" }, segBtns);
  const tools = el("div", { class: "cn-glass cn-tools" }, [backBtn, el("i", { class: "sp" }), icon("filter"), filt, el("span", { class: "zoomg" }, [el("i", { class: "sp" }), zout, zin, zfit])]);
  const menuItems = [["#/dashboard", "Dashboard"], ["#/story", "Story"], ["#/machine", "Machine summary"], ["#/activity", "Activity"], ["#/network", "Network"], ["#/correlation", "Correlation"], ["#/gallery", "Gallery"], ["#/critical", "Critical hits"], ["#/malware", "Malware detection"], ["#/search", "Filter search"], ["#/integrity", "Scan integrity"]].filter(([h]) => !app.isPhone || !["#/story", "#/machine", "#/activity", "#/network"].includes(h)).concat(app.isPhone ? [["#/device", "Device summary"]] : []);
  const menu = el("div", { class: "cn-glass cn-menu", hidden: "" }, menuItems.map(([h, t]) => el("button", { type: "button", onClick: () => app.go(h) }, [el("span", {}, t), icon("chevron")])));
  const menuBtn = el("button", { type: "button", class: "cn-b", "aria-haspopup": "menu", "aria-expanded": "false", "aria-label": "Open another screen", onClick: () => { menu.hidden = !menu.hidden; menuBtn.setAttribute("aria-expanded", String(!menu.hidden)); } }, icon("layers"));
  const brand = el("button", { type: "button", class: "cn-brand", "aria-label": "ForenSight. Back to the overview", title: "Back to the overview", onClick: () => goHome() }, [el("img", { src: brandUrl, alt: "", width: 28, height: 28 }), el("span", { class: "id" }, [el("b", {}, "ForenSight"), el("span", {}, app.meta.CaseNumber ?? "No case number")])]);
  const tl = el("div", { class: "cn-glass cn-tl" }, [brand, menuBtn]);
  const tr = el("div", { class: "cn-tr" }, [el("a", { class: "cn-pill", href: "#/dashboard" }, ["Classic report", icon("chevron")])]);
  const topw = el("div", { class: "cn-topw" }, [tools]);
  const crumb = el("nav", { class: "cn-crumb", "aria-label": "Where you are", hidden: "" });
  const panel = el("aside", { class: "cn-panel cn-glass", "aria-label": "Details", hidden: "" });
  const side = el("aside", { class: "cn-side", "aria-label": "Overview information" });

  // ---- right column at the overview: groups or the hovered module, then the legend
  const nOrb = model.modules.reduce((n, m) => n + m.orbs.length, 0), nSat = model.modules.reduce((n, m) => n + m.sats.length, 0);
  const lr = (sw, label, n) => el("div", { class: "lr" }, [sw, el("span", {}, label), n == null ? null : el("b", { class: "num" }, fmtN(n))]);
  const legend = el("section", { class: "cn-glass cn-card2", "aria-label": "Legend" }, [el("h3", {}, "Legend"), lr(el("i", { class: "sw mod" }), "Module", model.modules.length), lr(el("i", { class: "sw orb" }), "Sub-artifact", nOrb), lr(el("i", { class: "sw sat" }), "Smaller sub-artifact", nSat), lr(el("i", { class: "sw ln grp" }), "Same investigator group"), lr(el("i", { class: "sw ln crs" }), "Tied by a finding"),
    el("h3", { class: "sub" }, "Strongest finding in a module"), ...["critical", "high", "medium", "low"].map((t) => lr(el("i", { class: "sw sev", style: `--s:var(${SEV[t]})` }), cap1(t), model.modules.filter((m) => m.worst === t).length))]);
  function renderSide() {
    let first;
    if (peek) {
      const m = peek, top = m.subs.slice(0, 6);
      first = el("section", { class: "cn-glass cn-card2 peek", "aria-label": `${m.name} summary` }, [el("div", { class: "ph2" }, [el("span", { class: "tile" }, icon(m.ic)), el("div", {}, [el("small", {}, m.hub?.name ?? "Module"), el("h3", {}, m.name)])]),
        el("p", { class: "meta" }, [`${fmtN(m.cnt)} facts · ${fmtN(m.subs.length)} sub-artifacts`, m.worst ? sevPill(m.worst) : null]), undatedMod(m) ? el("p", { class: "hint" }, "No dates recorded for this module, so a time period never hides it.") : null,
        el("div", { class: "pl" }, top.map((s) => el("button", { type: "button", onClick: () => flyTo(m, s.sub) }, [el("span", {}, s.sub), el("b", { class: "num" }, fmtN(subCount(m, s))), s.worst ? el("i", { class: `sevdot ${s.worst}` }) : null]))),
        el("button", { type: "button", class: "cn-pill", onClick: () => openModule(m) }, ["Open module", icon("chevron")])]);
    } else {
      first = el("section", { class: "cn-glass cn-card2", "aria-label": "Investigator groups" }, [el("h3", {}, "Investigator groups"), el("div", { class: "pl" }, model.hubs.map((h) => el("button", { type: "button", "aria-pressed": String(groupFocus === h), onClick: () => (groupFocus === h ? toOverview() : focusGroup(h)) }, [el("span", { class: "tile sm" }, icon(h.icon)), el("span", { class: "gn" }, h.name), el("b", { class: "num" }, fmtN(h.modules.length)), h.worst ? el("i", { class: `sevdot ${h.worst}` }) : null])))]);
    }
    side.replaceChildren(first, legend);
  }
  function focusGroup(h) { groupFocus = h; peek = null; renderSide(); refreshDim(); aim(boundsOf(h.modules), fitK * 2.6); crumbRender(); }

  // ---- dock: KPIs, search, shortcuts
  const S = app.summary;
  const idxAll = [...app.index].filter(([id]) => id !== CORRELATION_MODULE);
  const hiPlus = idxAll.reduce((n, [, s]) => n + [...s.values()].reduce((m, b) => m + b.high + b.critical, 0), 0);
  const hits = [...(app.index.get("analyzers.keywordhash") ?? [])].reduce((n, [, b]) => n + b.count, 0);
  const nFind = app.index.get(CORRELATION_MODULE)?.get("Correlated Finding")?.count ?? 0;
  const kpiVerdict = el("b", { class: "num" }, "-"), kpiFacts = el("b", { class: "num" }, fmtN(S.totalFacts));
  const kpi = (ic, lab, val, unit) => el("div", { class: "cn-kpi" }, [el("span", { class: "l" }, [icon(ic), lab]), el("span", { class: "v" }, [val, el("small", {}, unit)])]);
  const input = el("input", { type: "search", class: "cn-q", placeholder: "Search by what you are looking for: downloads, USB, logins, a name or a path", "aria-label": "Search modules, artifacts and every record", autocomplete: "off" });
  const results = el("div", { class: "cn-glass cn-results", hidden: "", role: "listbox", "aria-label": "Search suggestions and results" });
  const aBtn = el("button", { type: "button", class: "cn-chip", "aria-pressed": "false", onClick: () => toggleAnalysis() }, [icon("pulse"), "Analysis"]);
  const dock = el("div", { class: "cn-glass cn-dock" }, [
    el("div", { class: "kpis" }, [kpi("layers", "Facts", kpiFacts, "records"), kpi("alert", "High or worse", el("b", { class: "num" }, fmtN(hiPlus)), "rows"), kpi("target", "Hits", el("b", { class: "num" }, fmtN(hits)), "matches"), kpi("shield", "Verdict", kpiVerdict, `${fmtN(nFind)} findings`)]),
    el("div", { class: "ask" }, [icon("search"), input, el("button", { type: "button", class: "send", "aria-label": "Search", onClick: () => runSearch() }, icon("chevron"))]),
    el("div", { class: "chips" }, [aBtn, el("a", { class: "cn-chip", href: "#/critical" }, [icon("alert"), "Critical hits"]), el("a", { class: "cn-chip", href: "#/correlation" }, [icon("link"), `Correlation ${nFind ? fmtN(nFind) : ""}`])]),
  ]);
  const analysis = el("div", { class: "cn-glass cn-analysis", hidden: "" });
  const dockw = el("div", { class: "cn-dockw" }, [results, analysis, dock]);

  // ---- time ruler: vertical years, severity density, brush
  const rcv = el("canvas", { class: "cn-rcv", tabindex: "0", role: "img", "aria-label": "Time ruler. Drag to select a period, scroll to zoom, double click for all time" });
  const rlab = el("div", { class: "cn-rlab", "aria-hidden": "true" }), rtip = el("div", { class: "cn-rtip", hidden: "" });
  const rbody = el("div", { class: "rbody" }, [rcv, rlab, rtip]);
  const rAll = el("button", { type: "button", class: "cn-pill sm", "aria-pressed": "true", onClick: () => resetTime() }, "All time");
  let panMode = false;
  const rHand = el("button", { type: "button", class: "cn-b sm", "aria-pressed": "false", "aria-label": "Pan tool: when on, any drag moves the visible years", title: "Pan tool", onClick: () => { panMode = !panMode; rHand.setAttribute("aria-pressed", String(panMode)); rcv.classList.toggle("pan", panMode); } }, icon("hand"));
  const rSel = el("div", { class: "rsel" }, "");
  const rFoot = el("div", { class: "rf" }, "");
  const ruler = el("aside", { class: "cn-glass cn-ruler", "aria-label": "Time ruler", hidden: "" }, [el("div", { class: "rh" }, [el("b", {}, "Timeline"), rHand, rAll]), rSel, rbody, rFoot]);
  let rv = null, rt = { years: [], months: [] }, rHover = null, sd = null;
  const MON3 = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  const yOfW = (wk, h) => ((wk - rv.a) / (rv.b - rv.a + 1)) * h;
  function ticksOf(h) {
    const span = rv.b - rv.a + 1, ppw = h / span, years = [], months = [];
    const y0 = new Date(weekMs(rv.a)).getUTCFullYear(), y1 = new Date(weekMs(rv.b)).getUTCFullYear(), step = Math.max(1, Math.ceil(24 / (ppw * 52.18)));
    for (let yr = y0; yr <= y1 + 1; yr++) { const wk = yearStartWeek(yr); if (wk < rv.a || wk > rv.b) continue; if (yr % step === 0) years.push({ yr, y: yOfW(wk, h) }); }
    if (ppw * 4.35 >= 11) for (let yr = y0; yr <= y1; yr++) for (let mo = 1; mo < 12; mo++) { const wk = Math.floor((Date.UTC(yr, mo, 1) - weekMs(0)) / WEEK); if (wk >= rv.a && wk <= rv.b) months.push({ y: yOfW(wk, h), label: ppw * 4.35 >= 17 ? MON3[mo] : "" }); }
    return { years, months };
  }
  function sizeRuler() { const w = rbody.clientWidth, h = rbody.clientHeight; if (!w || !h) return null; if (rcv.width !== w * dpr || rcv.height !== h * dpr) { rcv.width = w * dpr; rcv.height = h * dpr; rcv.style.width = `${w}px`; rcv.style.height = `${h}px`; } return { w, h }; }
  function paintRuler() {
    if (!T || !railOn || !rv) return; const sz = sizeRuler(); if (!sz) return; const { w, h } = sz, c = rcv.getContext("2d");
    c.setTransform(dpr, 0, 0, dpr, 0, 0); c.clearRect(0, 0, w, h);
    const span = rv.b - rv.a + 1, bins = Math.max(8, Math.floor(h / 2.5)), per = span / bins, bh = h / bins, x0 = 56, barW = w - x0 - 6;
    const tot = [], med = [], hi = [], cr = []; let mx = 1;
    for (let b = 0; b < bins; b++) { const wa = rv.a + Math.floor(b * per), wb = Math.max(wa, rv.a + Math.floor((b + 1) * per) - 1); tot.push(sumRange(T.total, wa, wb)); med.push(sumRange(T.sev.med, wa, wb)); hi.push(sumRange(T.sev.high, wa, wb)); cr.push(sumRange(T.sev.crit, wa, wb)); mx = Math.max(mx, tot[b]); }
    c.fillStyle = cc("--hairline"); c.fillRect(x0 - 3, 0, 1, h);
    for (const m of rt.months) c.fillRect(x0 - 9, Math.round(m.y), 6, 1);
    c.fillStyle = cc("--label-3", 0.9); for (const y of rt.years) c.fillRect(x0 - 14, Math.round(y.y), 11, 1.5);
    for (let b = 0; b < bins; b++) {
      const wa = rv.a + Math.floor(b * per), inP = !period || (wa >= period.a && wa <= period.b), al = inP ? 1 : 0.38;
      for (const [arr, col, a0] of [[tot, "--label-3", 0.42], [med, "--sev-medium", 0.95], [hi, "--sev-high", 0.95], [cr, "--sev-critical", 0.95]]) { if (!arr[b]) continue; c.fillStyle = cc(col, a0 * al); c.fillRect(x0, b * bh, Math.max(2, Math.sqrt(arr[b] / mx) * barW), Math.max(1, bh - 0.5)); }
    }
    if (period) {
      const ya = yOfW(period.a, h), yb = yOfW(period.b + 1, h), hgt = Math.max(4, yb - ya);
      c.fillStyle = cc("--tint", 0.14); c.fillRect(0, ya, w, hgt); c.fillStyle = cc("--tint", 0.85); c.fillRect(0, ya, w, 1.5); c.fillRect(0, ya + hgt - 1.5, w, 1.5);
      c.fillStyle = cc("--label-1", 0.8); for (const gy of [ya, ya + hgt]) { c.beginPath(); c.roundRect(w - 26, gy - 2.5, 20, 5, 2.5); c.fill(); }
    }
    if (rHover) { c.fillStyle = cc("--label-2", 0.55); c.fillRect(0, rHover.y, w, 1); }
  }
  function labelRuler() {
    if (!T || !railOn || !rv) return; const sz = sizeRuler(); if (!sz) return; rt = ticksOf(sz.h);
    const kids = rt.years.map((y) => el("div", { class: "y", style: `top:${y.y}px` }, String(y.yr)));
    for (const m of rt.months) if (m.label) kids.push(el("div", { class: "mo", style: `top:${m.y}px` }, m.label));
    rlab.replaceChildren(...kids);
  }
  const drawRuler = () => { labelRuler(); paintRuler(); rSel.textContent = ""; updateRulerText(); };
  function updateRulerText() {
    if (!T) return; const dated = T.dated;
    rAll.setAttribute("aria-pressed", String(!period)); rSel.replaceChildren(el("b", {}, period ? periodLabel(period.a, period.b) : "All time"), el("small", {}, period ? `${fmtN(model.modules.reduce((a, m) => a + m.cnt, 0))} rows in this period` : `${fmtN(dated)} dated rows`));
    rFoot.textContent = `${fmtN(T.undated)} rows carry no date and are never hidden by a period. Drag to pan, shift-drag to select, pinch to zoom.`;
  }
  function resetTime() { rv = { a: T.w0, b: T.w1 }; setPeriod(null); }
  const wAt = (e) => { const r = rcv.getBoundingClientRect(); return clamp(Math.floor(rv.a + clamp((e.clientY - r.top) / r.height, 0, 0.9999) * (rv.b - rv.a + 1)), T.w0, T.w1); };
  function rTip(e) {
    const r = rcv.getBoundingClientRect(), w = wAt(e), span = rv.b - rv.a + 1, year = span > 150;
    let a = w, b = w, lab = weekRangeLabel(w);
    if (year) { const yr = new Date(weekMs(w)).getUTCFullYear(); a = Math.max(T.w0, yearStartWeek(yr)); b = Math.min(T.w1, yearStartWeek(yr + 1) - 1); lab = String(yr); }
    const n = sumRange(T.total, a, b), md = sumRange(T.sev.med, a, b), hg = sumRange(T.sev.high, a, b);
    rHover = { y: e.clientY - r.top }; rtip.replaceChildren(el("b", {}, lab), el("div", { class: "tr" }, [el("span", {}, "Rows"), el("b", { class: "num" }, fmtN(n))]), el("div", { class: "tr" }, [el("i", { class: "sevdot medium" }), el("span", {}, "Medium or worse"), el("b", { class: "num" }, fmtN(md))]), el("div", { class: "tr" }, [el("i", { class: "sevdot high" }), el("span", {}, "High or worse"), el("b", { class: "num" }, fmtN(hg))]));
    rtip.hidden = false; rtip.style.top = `${clamp(e.clientY - r.top - 30, 0, r.height - 96)}px`; paintRuler();
  }
  const yrSel = (w) => { const yr = new Date(weekMs(w)).getUTCFullYear(), a = Math.max(T.w0, yearStartWeek(yr)), b = Math.min(T.w1, yearStartWeek(yr + 1) - 1); setPeriod(period && period.a === a && period.b === b ? null : { a, b }, false); };
  const modeAt = (e) => { const r = rcv.getBoundingClientRect(), py = e.clientY - r.top; if (panMode) return "pan"; if (period) { const ya = yOfW(period.a, r.height), yb = yOfW(period.b + 1, r.height); if (Math.abs(py - ya) <= 7) return "a"; if (Math.abs(py - yb) <= 7) return "b"; if (py > ya && py < yb) return "move"; } return e.shiftKey ? "new" : "pan"; };
  rcv.addEventListener("pointerdown", (e) => {
    if (!T || !rv) return; try { rcv.setPointerCapture(e.pointerId); } catch { /* synthetic pointers have no capture */ }
    sd = { w: wAt(e), y: e.clientY, mode: modeAt(e), p0: period ? { ...period } : null, rv0: { ...rv }, moved: false };
  });
  rcv.addEventListener("pointermove", (e) => {
    if (!T || !rv) return;
    if (!sd) { rcv.style.cursor = { pan: "", a: "ns-resize", b: "ns-resize", move: "move", new: "crosshair" }[modeAt(e)]; rTip(e); return; }
    if (!sd.moved && Math.abs(e.clientY - sd.y) > 4) { sd.moved = true; if (sd.mode === "pan") rcv.classList.add("grabbing"); } if (!sd.moved) return;
    if (sd.mode === "pan") { const span = sd.rv0.b - sd.rv0.a, dw = ((e.clientY - sd.y) / rcv.clientHeight) * (span + 1); let a = sd.rv0.a - dw; a = clamp(a, T.w0, Math.max(T.w0, T.w1 - span)); rv = { a, b: a + span }; drawRuler(); return; }
    const w = wAt(e); let p;
    if (sd.mode === "new") p = { a: Math.min(w, sd.w), b: Math.max(w, sd.w) };
    else if (sd.mode === "a") p = { a: Math.min(w, sd.p0.b), b: sd.p0.b };
    else if (sd.mode === "b") p = { a: sd.p0.a, b: Math.max(w, sd.p0.a) };
    else { const len = sd.p0.b - sd.p0.a, a = clamp(sd.p0.a + (w - sd.w), T.w0, T.w1 - len); p = { a, b: a + len }; }
    setPeriod(p, true); rTip(e);
  });
  const rUp = () => { rcv.classList.remove("grabbing"); if (!sd) return; const g = sd; sd = null; if (g.moved) { if (g.mode !== "pan") setPeriod(period, false); return; } if (g.mode === "pan" || g.mode === "new") yrSel(g.w); };
  rcv.addEventListener("pointerup", rUp); rcv.addEventListener("pointercancel", () => { sd = null; rcv.classList.remove("grabbing"); });
  rcv.addEventListener("pointerleave", () => { if (sd) return; rHover = null; rtip.hidden = true; paintRuler(); });
  rcv.addEventListener("dblclick", () => { if (T) resetTime(); });
  rcv.addEventListener("keydown", (e) => { if (e.key === "Escape" && period) { e.stopPropagation(); resetTime(); } });
  // pinch (ctrl wheel) zooms about the cursor; a two-finger scroll pans
  rcv.addEventListener("wheel", (e) => {
    if (!T || !rv) return; e.preventDefault(); const r = rcv.getBoundingClientRect(), span = rv.b - rv.a;
    if (!e.ctrlKey) { const dy = e.deltaY * (e.deltaMode === 1 ? 16 : 1); let a = clamp(rv.a + (dy / r.height) * (span + 1), T.w0, Math.max(T.w0, T.w1 - span)); rv = { a, b: a + span }; drawRuler(); return; }
    const f = clamp((e.clientY - r.top) / r.height, 0, 1), ns = clamp(span * Math.exp(e.deltaY * 0.01), 8, T.w1 - T.w0), c = rv.a + span * f;
    let a = c - ns * f, b = a + ns; if (a < T.w0) { b += T.w0 - a; a = T.w0; } if (b > T.w1) { a -= b - T.w1; b = T.w1; } rv = { a: Math.max(T.w0, a), b: Math.min(T.w1, b) }; drawRuler();
  }, { passive: false });
  function setPeriod(p, live) {
    if (!live && p && T && p.a <= T.w0 && p.b >= T.w1) p = null;   // a brush over the whole extent is All time
    period = p; refreshDim();
    kpiFacts.textContent = fmtN(p ? model.modules.reduce((a, m) => a + m.cnt, 0) : S.totalFacts); kpiFacts.nextSibling.textContent = p ? "in period, undated included" : "records";
    paintRuler(); updateRulerText();
    if (!live) { reapply(); labelRuler(); }
    else if (tlOpen) drawTl(1);
  }
  app.allFacts().then((fs) => buildTimeIndex(fs)).then((t) => {
    if (!alive) return; T = t;
    if (t.dated > 0) { railOn = true; ruler.hidden = scene !== "overview"; chrome(); rv = { a: t.w0, b: t.w1 }; relayout(false); requestAnimationFrame(() => { drawRuler(); }); refreshDim(); for (const n of nodes) if (undatedMod(n.d)) n.btn.title = "No dates recorded for this module"; }
    if (scene === "module") showPanel("module");
  }).catch(() => {});

  // ---- search: groups, sizes, severities and intents on focus; typeahead over names and plain-language briefs; records below
  let sTok = 0, st;
  const names = new Map(app.modules.map((m) => [m.Id, m.DisplayName ?? m.Id]));
  const chipB = (label, fn, ic, n) => el("button", { type: "button", class: "sg", onClick: fn }, [ic ? icon(ic) : null, label, n != null ? el("b", { class: "num" }, fmtN(n)) : null]);
  function renderSuggest() {
    const sg = suggestions(model, 8), sec = (h, kids) => el("div", { class: "sgs" }, [el("small", {}, h), el("div", { class: "sgr" }, kids)]);
    results.replaceChildren(
      sec("Investigator groups", sg.groups.map((g) => chipB(g.name, () => { closeResults(); focusGroup(model.hubs.find((h) => h.id === g.id)); }, model.hubs.find((h) => h.id === g.id)?.icon))),
      sec("Biggest artifacts", sg.subs.map((s) => chipB(s.sub, () => flyTo(s.mod, s.sub), null, s.count))),
      sec("By severity", sg.severities.map((s) => chipB(s.label, () => { closeResults(); setMin(s.min); }, "alert"))),
      sec("Common questions", sg.intents.map((i) => chipB(i.label, () => { input.value = i.label; runSearch(); }))));
    results.hidden = false;
  }
  const closeResults = () => { results.hidden = true; };
  input.addEventListener("focus", () => { if (!input.value.trim()) renderSuggest(); else runSearch(); });
  input.addEventListener("input", () => { clearTimeout(st); if (!input.value.trim()) { hitMods = null; refreshDim(); renderSuggest(); return; } st = setTimeout(runSearch, 160); });
  input.addEventListener("keydown", (e) => { if (e.key === "Enter") runSearch(); if (e.key === "Escape") { if (input.value || !results.hidden) { input.value = ""; hitMods = null; refreshDim(); closeResults(); input.blur(); e.stopPropagation(); } } });
  async function runSearch() {
    const q = input.value.trim(), tok = ++sTok;
    if (!q) { renderSuggest(); return; }
    const cat = searchCatalog(model, briefs, q, expand), intent = INTENTS.find((i) => i.label.toLowerCase() === q.toLowerCase());
    const catEl = cat.length ? [el("div", { class: "rh" }, "Modules and artifacts"), ...cat.map((c) => el("button", { type: "button", role: "option", class: "cat", onClick: () => flyTo(c.mod, c.sub) }, [el("span", { class: "tile" }, icon(c.kind === "mod" ? c.mod.ic : iconForModule(c.sub, "", c.mod.group))), el("span", { class: "g" }, [el("b", {}, c.name), el("small", {}, c.kind === "sub" ? `${c.mod.name}` : "Module"), el("em", {}, clip(cleanText(c.desc), 150))]), el("b", { class: "num" }, fmtN(c.count))]))] : [];
    const recHead = el("div", { class: "rh" }, "Searching every record"); results.replaceChildren(...catEl, recHead); results.hidden = false;
    const sets = intent ? [{ substring: intent.words, boundary: [] }] : q.split(/\s+/).filter(Boolean).map((t) => expand(t));
    const facts = SW.facts ?? (SW.facts = await app.allFacts());
    if (tok !== sTok) return;
    const hit = []; let n = 0; const by = new Map(); let t0 = performance.now();
    for (let i = 0; i < facts.length; i++) {
      const f = facts[i];
      if (matchBlob(blobFor(f), sets)) { n++; by.set(f.ModuleId, (by.get(f.ModuleId) ?? 0) + 1); if (hit.length < 400) hit.push(f); }
      if (performance.now() - t0 > 12) { await new Promise((r) => setTimeout(r, 0)); if (tok !== sTok) return; t0 = performance.now(); }
    }
    hitMods = by; refreshDim();
    const top = hit.map((f, i) => ({ f, i, r: RANK[tierOf(f)] ?? 0 })).sort((a, b) => b.r - a.r || a.i - b.i).slice(0, 5).map((x) => x.f);
    results.replaceChildren(...catEl, el("div", { class: "rh" }, `${fmtN(n)} record${n === 1 ? "" : "s"} match "${q}"`),
      ...top.map((f) => el("button", { type: "button", role: "option", onClick: () => app.openRecord(f, { title: f.SubArtifact, siblings: top }) }, [el("span", { class: "g" }, [el("b", {}, cleanText(factTitle(f))), el("small", {}, `${names.get(f.ModuleId) ?? f.ModuleId} · ${f.SubArtifact}`)]), tierOf(f) ? sevPill(tierOf(f)) : null])),
      n ? el("button", { type: "button", class: "rf", onClick: () => app.go(`#/search/${encodeURIComponent(q)}`) }, ["Open all in Filter search", icon("chevron")]) : null);
  }

  // ---- analysis panel risen from the dock
  let aBuilt = false, aOpen = false;
  function toggleAnalysis(force) {
    aOpen = force ?? !aOpen; aBtn.setAttribute("aria-pressed", String(aOpen));
    if (aOpen && !aBuilt) buildAnalysis();
    analysis.hidden = false;
    tween(0, 380, (t) => { const p = aOpen ? t : 1 - t; analysis.style.opacity = p; analysis.style.transform = `translateY(${(1 - p) * 22}px) scale(${0.97 + 0.03 * p})`; if (t === 1 && !aOpen) analysis.hidden = true; }, aOpen ? outBack : outCubic);
  }
  async function buildAnalysis() {
    aBuilt = true;
    analysis.replaceChildren(el("p", { class: "c-3 t-footnote", style: "padding:18px" }, "Reading the verdict and findings"));
    let fs = [];
    try { fs = (await app.subFacts(CORRELATION_MODULE, "Correlated Finding")).map(parseFinding).filter((f) => f.rule !== "COR-UNLINKED-01"); } catch { /* the finding island may be absent */ }
    fs.sort((a, b) => (RANK[b.tier] ?? 0) - (RANK[a.tier] ?? 0));
    const crit = model.modules.flatMap((m) => m.subs.filter((s) => s.bucket.critical).map((s) => ({ m, s }))).sort((a, b) => b.s.bucket.critical - a.s.bucket.critical).slice(0, 4);
    const nCrit = model.modules.reduce((n, m) => n + m.bucket.critical, 0), nCritMods = model.modules.filter((m) => m.bucket.critical).length, cards = [];
    cards.push(el("section", { class: `cn-ins${nCrit ? " hot" : ""}` }, [el("h3", {}, nCrit ? "Critical concerns" : "No critical items"), el("p", {}, nCrit ? `${fmtN(nCrit)} critical row${nCrit === 1 ? "" : "s"} across ${nCritMods} module${nCritMods === 1 ? "" : "s"}. Strongest first.` : "Nothing in this scan reached the Critical tier."),
      ...crit.map(({ m, s }) => el("a", { class: "lk", href: subRoute(m.id, s.sub) }, [el("span", {}, `${s.sub} · ${m.name}`), el("b", { class: "num" }, fmtN(s.bucket.critical)), icon("external")]))]));
    if (V?.reasons?.length) cards.push(el("section", { class: "cn-ins" }, [el("h3", {}, "Why this verdict"), el("p", {}, V.text ? cleanText(V.text) : `${V.tier} scored ${V.score} out of 100.`), ...V.reasons.slice(0, 4).map((r) => el("a", { class: "lk", href: "#/correlation" }, [el("span", {}, cleanText(r.text)), el("b", { class: "num" }, `+${r.pts}`), icon("external")]))]));
    if (fs.length) cards.push(el("section", { class: "cn-ins" }, [el("h3", {}, "Top linked findings"), el("p", {}, `${fmtN(fs.length)} finding${fs.length === 1 ? "" : "s"} tie separate records into one act.`), ...fs.slice(0, 4).map((f) => el("a", { class: "lk", href: `#/correlation/${encodeURIComponent(f.id)}` }, [el("span", {}, cleanText(f.title)), sevPill(f.tier), icon("external")]))]));
    analysis.replaceChildren(el("div", { class: "ah" }, [el("b", {}, "Analysis"), el("button", { type: "button", class: "cn-b", "aria-label": "Close the analysis", onClick: () => toggleAnalysis(false) }, icon("x"))]), el("div", { class: "ag" }, cards));
  }

  // ---- verdict and cross-module findings
  app.verdict().then((f) => {
    if (!alive || !f) { coreLabel.querySelector(".v").textContent = "No verdict"; return; }
    V = parseVerdict(f); kpiVerdict.textContent = `${V.score}`; kpiVerdict.nextSibling.textContent = `${V.tier === "REVIEW" ? "Review" : V.tier} · ${fmtN(nFind)} findings`;
    const v = coreLabel.querySelector(".v"); v.textContent = `${V.word} · ${V.score}`; v.style.setProperty("--c", `var(${verdictCol(V)})`);
  }).catch(() => { coreLabel.querySelector(".v").textContent = "Verdict unreadable"; });
  let findings = [], cross = [];
  app.subFacts(CORRELATION_MODULE, "Correlated Finding").then((fs) => {
    findings = fs.map(parseFinding).filter((f) => f.rule !== "COR-UNLINKED-01");
    const ids = new Set(model.modules.map((m) => m.id)), by = new Map();
    for (const f of findings) { const ms = [...new Set(f.steps.map((x) => x.module).filter((x) => ids.has(x)))]; for (let i = 0; i < ms.length; i++) for (let j = i + 1; j < ms.length; j++) { const k = ms[i] < ms[j] ? `${ms[i]}\u0001${ms[j]}` : `${ms[j]}\u0001${ms[i]}`, o = by.get(k) ?? { a: ms[i], b: ms[j], n: 0, tier: null }; o.n++; o.tier = (RANK[f.tier] ?? 0) > (RANK[o.tier] ?? 0) ? f.tier : o.tier; by.set(k, o); } }
    const mm = new Map(model.modules.map((m) => [m.id, m])); cross = [...by.values()].map((o) => ({ ...o, a: mm.get(o.a), b: mm.get(o.b) }));
  }).catch(() => {});

  root.append(tl, topw, tr, crumb, side, panel, ruler, dockw, menu);

  // ---- scene state and navigation
  let cur = null, selSub = null, tlOpen = false;
  function setScene(s) {
    scene = s; root.dataset.scene = s; chrome(); crumbRender(); side.hidden = s !== "overview"; ruler.hidden = s !== "overview" || !railOn;
    if (s === "overview") requestAnimationFrame(() => drawRuler());
  }
  function zoomBy(f) { if (scene !== "overview") return; tgt.k = clamp(tgt.k * f, fitK * 0.5, 6); }
  function refreshDim() {
    for (const m of model.modules) m.cnt = modCount(m);
    for (const n of nodes) { const on = modOk(n.d); n.dim = !on; n.btn.classList.toggle("dim", !on); n.btn.tabIndex = on ? 0 : -1; }
    if (scene === "overview" && peek) renderSide();
  }
  function setMin(v) {
    sevFilter.min = v; segBtns.forEach((b) => b.setAttribute("aria-pressed", String(+b.dataset.min === v)));
    reapply();
  }
  function reapply() {
    refreshDim();
    if (cur && scene !== "overview") { const keep = selSub, was = tlOpen; buildModule(cur, true); if (keep) selectSub(keep); else if (was) openTimeline(true); }
    else if (tlOpen) drawTl(1);
  }
  function goHome() { closeResults(); if (aOpen) toggleAnalysis(false); menu.hidden = true; menuBtn.setAttribute("aria-expanded", "false"); toOverview(); }
  function toOverview() {
    if (scene === "overview") { if (groupFocus || peek) { groupFocus = null; peek = null; renderSide(); refreshDim(); fit(); crumbRender(); } return; }
    clearFan(); tlOpen = false; tlCard?.remove(); tlCard = null; tlG = null; killScene();
    selSub = null; cur = null; setScene("overview"); if (saved) Object.assign(tgt, saved); else fit(); refreshDim();
    tween(0, 320, (t) => { mod.style.opacity = 1 - t; if (t === 1) { mod.replaceChildren(); panel.hidden = true; mod.style.opacity = 1; } }, outCubic, true);
  }
  function back() {
    if (tlOpen) { closeTimeline(); return; }
    if (scene === "rows") { selectSub(null); return; }
    if (scene === "module") { toOverview(); return; }
    if (groupFocus || peek) toOverview();
  }
  function flyTo(m, sub) {
    if (!m) return; closeResults(); input.blur();
    if (sub && sevFilter.min && atLeast(m.subs.find((s) => s.sub === sub)?.bucket ?? { count: 0 }, sevFilter.min) === 0) { sevFilter.min = 0; segBtns.forEach((b) => b.setAttribute("aria-pressed", String(+b.dataset.min === 0))); refreshDim(); }
    if (scene !== "overview" && cur === m) { selectSub(sub); return; }
    if (scene !== "overview") toOverview();
    groupFocus = null; openModule(m); if (sub) selectSub(sub);
  }
  document.addEventListener("keydown", onDocKey);
  function onDocKey(e) {
    if (e.defaultPrevented || !root.isConnected || document.querySelector(".vw-sheet, .vw-lb")) return;
    if (scene === "rows" && fan && !/^(INPUT|TEXTAREA)$/.test(e.target.tagName) && !e.metaKey && !e.ctrlKey) { const k = { ArrowDown: 1, ArrowUp: -1, PageDown: 6, PageUp: -6, j: 1, k: -1 }[e.key]; if (k || e.key === "Home" || e.key === "End") { e.preventDefault(); fan.goTo(e.key === "Home" ? 0 : e.key === "End" ? fan.N - 1 : Math.round(fan.tpos) + k); return; } }
    if (e.key !== "Escape") return;
    if (!menu.hidden) { menu.hidden = true; return; }
    if (!results.hidden) closeResults(); else if (aOpen) toggleAnalysis(false); else back();
  }
  function crumbRender() {
    const seg = (t, fn, ic) => el("button", { type: "button", onClick: fn }, [ic ? icon(ic) : null, t]), sep = () => el("i", { class: "sep", "aria-hidden": "true" }, icon("chevron"));
    const cur1 = (t) => el("span", { "aria-current": "page" }, t);
    crumb.hidden = scene === "overview" && !groupFocus; backBtn.disabled = scene === "overview" && !groupFocus && !peek;
    if (crumb.hidden) return;
    if (scene === "overview") { crumb.replaceChildren(seg("Device", () => toOverview(), "home"), sep(), cur1(groupFocus.name)); return; }
    crumb.replaceChildren(seg("Device", () => toOverview(), "home"), sep(), ...(selSub ? [seg(cur?.name ?? "", () => (tlOpen ? closeTimeline() : selectSub(null))), sep(), cur1(selSub)] : [cur1(cur?.name ?? "")]));
  }

  // ---- stacked activity timeline for the zoomed module: weekly bars stacked by sub-artifact
  let tlCard = null, tlKind = "all", tlHover = -1, tlGrow = 1, tlG = null;
  const TL_KINDS = [["all", "Facts"], ["med", "Medium or worse"], ["high", "High or worse"]];
  function tlData() {
    const m = cur, rows = m.subs.map((x) => ({ x, ser: T.series.get(keyOf(m.id, x.sub)) })).filter((o) => o.ser);
    let a = T.w1 + 1, b = T.w0 - 1;
    for (const { ser } of rows) for (let k = T.w0; k <= T.w1; k++) if (ser.all[k]) { a = Math.min(a, k); b = Math.max(b, k); }
    if (period) { a = Math.max(a, period.a); b = Math.min(b, period.b); if (a > b) { a = period.a; b = period.b; } }
    if (a > b) return null;
    const tot = new Map(rows.map((o) => [o, sumRange(o.ser.all, a, b)])); rows.sort((p, q) => tot.get(q) - tot.get(p));
    return { a, b, top: rows.slice(0, 5), other: rows.slice(5), tabs: TL_KINDS.map(([k, l]) => [k, l, rows.reduce((n, o) => n + sumRange(o.ser[k], a, b), 0)]) };
  }
  function openTimeline(quiet) {
    if (!cur || !T || (tlOpen && !quiet)) return;
    tlOpen = true; tlHover = -1; panel.hidden = true; clearFan();
    cards.forEach((c) => c.el.classList.remove("sel")); selSub = null; crumbRender();
    const data = tlData(); tlCard?.remove();
    const am = modMetrics(); tlCard = el("section", { class: "cn-glass cn-tlc", style: `left:${am.colX + am.cardW + 70}px;right:28px;top:96px;bottom:220px`, "aria-label": "Activity timeline" });
    mod.append(tlCard);
    if (!data) { tlCard.append(el("p", { class: "c-3", style: "padding:24px" }, "None of this module's rows fall in the selected period, or carry a timestamp.")); return; }
    tlG = { data, cv: el("canvas", { class: "tlcv" }), tip: el("div", { class: "cn-tip", hidden: "" }) };
    const tabs = el("div", { class: "tabs", role: "tablist" }, data.tabs.map(([k, l, n]) => el("button", { type: "button", role: "tab", "aria-selected": String(k === tlKind), onClick: (e) => { tlKind = k; [...e.currentTarget.parentNode.children].forEach((b) => b.setAttribute("aria-selected", String(b === e.currentTarget))); tlGrow = 0; tween(0, 520, (t) => { tlGrow = t; drawTl(t); }); } }, [el("small", {}, l), el("b", { class: "num" }, fmtN(n))])));
    const nm = [...data.top.map((o) => o.x.sub), ...(data.other.length ? ["Other sub-artifacts"] : [])];
    const key = el("div", { class: "key" }, nm.map((n, i) => el("span", {}, [el("i", { style: `--s:var(${seriesCol(i, nm.length)})` }), n])));
    tlCard.append(el("div", { class: "th" }, [el("b", {}, "Activity timeline"), el("span", { class: "c-3 t-footnote" }, `${periodLabel(data.a, data.b)} · weekly, stacked by sub-artifact · ${fmtN(T.undated)} rows in the report carry no timestamp and are left out`), el("button", { type: "button", class: "cn-b", "aria-label": "Close the timeline", onClick: () => closeTimeline() }, icon("x"))]), tabs, el("div", { class: "plot" }, [tlG.cv, tlG.tip]), key);
    tlG.cv.addEventListener("pointermove", (e) => { const r = tlG.cv.getBoundingClientRect(), g = tlG.geo; if (!g) return; const i = Math.floor(((e.clientX - r.left) - g.l) / g.bw); tlHover = i >= 0 && i < g.nb ? i : -1; drawTl(1); showTip(e, r); });
    tlG.cv.addEventListener("pointerleave", () => { tlHover = -1; tlG.tip.hidden = true; drawTl(1); });
    requestAnimationFrame(() => { sizeTl(); tween(80, 800, (t) => { tlGrow = t; drawTl(t); }, outCubic, true); });
  }
  function closeTimeline() { if (!tlOpen) return; tlOpen = false; tlCard?.remove(); tlCard = null; tlG = null; showPanel("module"); crumbRender(); }
  const seriesCol = (i, n) => (i === n - 1 && tlG?.data.other.length ? "--label-4" : `--cat-${(i % 5) + 1}`);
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
    const max = niceMax(Math.max(...bs.map((x) => x.tot), 1)), ff = getComputedStyle(root).fontFamily, nn = tlG.data.top.length + (tlG.data.other.length ? 1 : 0);
    c.font = `500 12px ${ff}`; c.textBaseline = "middle"; c.textAlign = "right";
    for (let i = 0; i <= 4; i++) { const v = (max * i) / 4, y = geo.t + geo.ph - (i / 4) * geo.ph; c.strokeStyle = cc("--hairline"); c.lineWidth = 1; c.beginPath(); c.moveTo(geo.l, y + 0.5); c.lineTo(w - geo.r, y + 0.5); c.stroke(); c.fillStyle = cc("--label-3"); c.fillText(compact(Math.round(v)), geo.l - 8, y); }
    const cols = Array.from({ length: nn }, (_, i) => seriesCol(i, nn));
    bs.forEach((x, bi) => {
      const g2 = clamp(grow * 1.6 - (bi / bs.length) * 0.6, 0, 1), eg = 1 - (1 - g2) ** 3; let y = geo.t + geo.ph; const bw = Math.max(1, geo.bw - (geo.bw > 4 ? 1 : 0)), xx = geo.l + bi * geo.bw;
      x.vals.forEach((v, si) => { const hh = (v / max) * geo.ph * eg; if (hh <= 0) return; y -= hh; c.fillStyle = cc(cols[si], bi === tlHover ? 1 : 0.86); c.fillRect(xx, y, bw, Math.max(0.6, hh - (hh > 3 ? 0.6 : 0))); });
    });
    c.fillStyle = cc("--label-3"); c.textAlign = "left"; c.textBaseline = "alphabetic";
    let lastX = -99, pm = -1;
    for (let i = 0; i < bs.length; i++) { const d = new Date(weekMs(bs[i].w0)), mo = d.getUTCFullYear() * 12 + d.getUTCMonth(), x = geo.l + i * geo.bw; if (mo !== pm) { pm = mo; if (x - lastX > 56) { c.fillText(`${MON3[d.getUTCMonth()]}${d.getUTCMonth() === 0 ? ` ${d.getUTCFullYear()}` : ""}`, x, h - 8); lastX = x; } } }
    tlG.bins = bs; tlG.cols = cols;
  }
  function showTip(e, r) {
    const g = tlG; if (!g || tlHover < 0) { g && (g.tip.hidden = true); return; }
    const b = g.bins[tlHover], nm = [...g.data.top.map((o) => o.x.sub), ...(g.data.other.length ? ["Other sub-artifacts"] : [])];
    const per = b.w0 === b.w1 ? weekRangeLabel(b.w0) : `${weekRangeLabel(b.w0).split(" to ")[0]} to ${weekRangeLabel(b.w1).split(" to ")[1]}`;
    g.tip.replaceChildren(el("b", {}, per), ...b.vals.map((v, i) => el("div", { class: "tr" }, [el("i", { style: `--s:var(${g.cols[i]})` }), el("span", {}, nm[i]), el("b", { class: "num" }, fmtN(v))])), el("div", { class: "tr tot" }, [el("span", {}, "All series"), el("b", { class: "num" }, fmtN(b.tot))]));
    g.tip.hidden = false; const x = e.clientX - r.left, flip = x > r.width * 0.62; g.tip.style.left = `${flip ? x - 12 : x + 14}px`; g.tip.style.transform = flip ? "translateX(-100%)" : ""; g.tip.style.top = `${clamp(e.clientY - r.top - 20, 0, r.height - 140)}px`;
  }

  // ---- module scene, ported from v2: orb, curved links with a travelling spark, count cards
  const modMetrics = () => { const nar = W < 1050; return { orbX: W * (nar ? 0.13 : 0.15), orbY: H / 2 - 52, colX: W * (nar ? 0.24 : 0.275), cardW: nar ? 170 : 220 }; };
  const iconFor = (g) => GROUPS.find((x) => x.id === g)?.icon ?? "doc";
  const sevCol = (t) => (t ? `var(${SEV[t]})` : "var(--tint)");
  let cards = [], linkSvg = null, fanSvg = null, items = [], orbEl = null, saved = null, fan = null, previewing = false, hvT = 0;
  function openModule(m) {
    if (scene !== "overview") return;
    killScene(); saved = { ...tgt }; cur = m; selSub = null; peek = null; menu.hidden = true; hovered = null;
    setScene("module");
    const a = modMetrics(), k = clamp(3.1, 2, 4);
    tgt.k = k; tgt.x = m.x - (a.orbX - W / 2) / k; tgt.y = m.y - (a.orbY - H / 2) / k;
    buildModule(m);
  }
  function buildModule(m, quiet) {
    mod.replaceChildren(); cards = []; items = []; fanSvg = null; mod.style.opacity = 1; tlCard = null; tlG = null; if (!quiet) tlOpen = false;
    const a = modMetrics(), subs = m.subs.filter((s) => subCount(m, s) > 0), MAXC = 7, shown = subs.slice(0, MAXC), more = subs.length - shown.length;
    const n = shown.length + (more > 0 ? 1 : 0), avail = H - 330, cardH = clamp(avail / Math.max(1, n) - 12, 50, 78), gap = 12, tot = n * cardH + (n - 1) * gap, top = 96 + (H - 96 - 220 - tot) / 2;
    const arcs = svg("svg", { class: "cn-arcs", width: W, height: H });
    [300, 440, 600].forEach((r) => arcs.append(svg("circle", { cx: a.orbX, cy: a.orbY, r, class: "arc" })));
    linkSvg = svg("svg", { class: "cn-links", width: W, height: H });
    linkSvg.append(svg("defs"));
    orbEl = el("div", { class: "cn-orb big", style: `left:${a.orbX}px;top:${a.orbY}px;--s:${sevCol(m.worst)}` }, [el("span", { class: "core" }), el("span", { class: "fur" })]);
    const title = el("div", { class: "cn-mt", style: `left:${a.orbX}px;top:${a.orbY - 150}px` }, [el("small", {}, m.hub?.short ?? m.hub?.name ?? ""), el("h2", {}, m.name)]);
    const chips = el("div", { class: "cn-mc", style: `left:${a.orbX}px;top:${a.orbY + 128}px` }, [el("span", { class: "chip" }, `${fmtN(m.subs.length)} sub-artifacts`), el("span", { class: "chip" }, `${fmtN(modCount(m))} facts`), m.worst ? sevPill(m.worst) : null, period ? el("span", { class: "chip" }, `Period: ${periodLabel(period.a, period.b)}`) : null, sevFilter.min ? el("span", { class: "chip" }, `${SEV_STEPS[sevFilter.min][0]} only`) : null, m.incomplete ? el("span", { class: "chip", title: m.incomplete }, "Incomplete") : null]);
    mod.append(arcs, linkSvg, orbEl, title, chips);
    shown.forEach((s, i) => {
      const y = top + i * (cardH + gap);
      const c = el("button", { type: "button", class: "cn-card", style: `left:${a.colX}px;top:${y}px;width:${a.cardW}px;height:${cardH}px`, "aria-label": `${s.sub}: ${fmtN(subCount(m, s))} rows. Fan out the strongest rows`, title: T && !T.series.has(keyOf(m.id, s.sub)) ? "No dates recorded for this sub-artifact" : "", onClick: () => selectSub(s.sub) }, [
        el("span", { class: "ic", style: `--s:${sevCol(s.worst)}` }, icon(iconFor(m.group))), el("span", { class: "tx" }, [el("b", { class: "num" }, fmtN(subCount(m, s))), el("small", {}, s.sub)]), s.worst ? el("i", { class: `sevdot ${s.worst}`, role: "img", "aria-label": `Strongest finding: ${s.worst}` }) : null]);
      c.dataset.sub = s.sub; cards.push({ el: c, y: y + cardH / 2, s, h: cardH }); mod.append(c);
    });
    if (more > 0) {
      const y = top + shown.length * (cardH + gap), c = el("a", { class: "cn-card more", href: `#/m/${encodeURIComponent(m.id)}`, style: `left:${a.colX}px;top:${y}px;width:${a.cardW}px;height:${cardH}px` }, [el("span", { class: "ic" }, icon("layers")), el("span", { class: "tx" }, [el("b", { class: "num" }, `+${fmtN(more)}`), el("small", {}, "more sub-artifacts")]), icon("chevron")]);
      cards.push({ el: c, y: y + cardH / 2, s: null, h: cardH }); mod.append(c);
    }
    if (!subs.length) mod.append(el("p", { class: "cn-empty", style: `left:${a.colX}px;top:${top}px;width:${a.cardW + 80}px` }, "No sub-artifact has rows at this severity in the selected period. Clear the filter or choose All time."));
    const linkD = (c) => { const x0 = a.orbX + 96, x1 = a.colX, dx = x1 - x0; return `M${x0} ${a.orbY} C${x0 + dx * 0.55} ${a.orbY}, ${x1 - dx * 0.45} ${c.y}, ${x1} ${c.y}`; };
    if (quiet) { for (const c of cards) { const d = linkD(c), col = c.s?.worst ? `var(${SEV[c.s.worst]})` : "var(--tint-strong)"; linkSvg.append(svg("path", { d, class: "lnk glow", style: `stroke:${col}` }), svg("path", { d, class: "lnk", style: `stroke:${col}` })); } showPanel("module"); return; }
    // entrance: orb glides in, links grow one by one with a spark, cards slide in staggered
    orbEl.style.opacity = 0; title.style.opacity = chips.style.opacity = 0; arcs.style.opacity = 0;
    tween(260, 520, (t) => { orbEl.style.opacity = t; orbEl.style.transform = `translate(-50%,-50%) scale(${0.85 + 0.15 * t})`; arcs.style.opacity = t; title.style.opacity = chips.style.opacity = t; }, outCubic, true);
    cards.forEach((c, i) => {
      c.el.style.opacity = 0;
      const d = linkD(c), col = c.s?.worst ? `var(${SEV[c.s.worst]})` : "var(--tint-strong)";
      const glow = svg("path", { d, class: "lnk glow", style: `stroke:${col}` }), line = svg("path", { d, class: "lnk", style: `stroke:${col}` }), spark = svg("circle", { r: 3.2, class: "spark", style: `fill:${col}` });
      linkSvg.append(glow, line, spark);
      const len = line.getTotalLength() || 400; [glow, line].forEach((p) => { p.style.strokeDasharray = len; p.style.strokeDashoffset = len; }); spark.style.opacity = 0;
      const t0 = 460 + i * 110;
      tween(t0, 700, (t) => { [glow, line].forEach((p) => { p.style.strokeDashoffset = len * (1 - t); }); const pt = line.getPointAtLength(len * t); spark.setAttribute("cx", pt.x); spark.setAttribute("cy", pt.y); spark.style.opacity = t < 1 ? 1 : 0; }, outCubic, true);
      tween(t0 + 480, 420, (t) => { c.el.style.opacity = t; c.el.style.transform = `translateX(${(1 - t) * -26}px)`; }, outCubic, true);
    });
    showPanel("module");
  }

  // ---- rows scene (v2 fan): curved lines to an arc of the strongest rows; the lines now draw in when the rows appear
  function clearFan() { fanSvg?.remove(); items.forEach((i) => i.el.remove()); items = []; fanSvg = null; fan = null; previewing = false; clearTimeout(hvT); mod.onpointerdown = mod.onpointermove = mod.onpointerup = null; }
  async function selectSub(sub) {
    if (scene === "overview" || !cur) return;
    if (tlOpen) { tlOpen = false; tlCard?.remove(); tlCard = null; tlG = null; }
    clearFan();
    cards.forEach((c) => c.el.classList.toggle("sel", !!sub && c.s?.sub === sub));
    selSub = sub; crumbRender();
    if (!sub) { setScene("module"); showPanel("module"); return; }
    setScene("rows");
    const my = sub, a = modMetrics(), card = cards.find((c) => c.s?.sub === sub), cardY = card?.y ?? a.orbY;
    showPanel("loading");
    let facts;
    try { facts = await app.subFacts(cur.id, sub); } catch (e) { if (selSub === my) showPanel("error", String(e?.message ?? e)); return; }
    if (selSub !== my || !alive) return;
    const fld = T?.fieldOf.get(keyOf(cur.id, sub)), inP = (f) => { if (!period || !fld) return true; const v = f.Fields?.[fld], t = typeof v === "string" ? Date.parse(v) : NaN; return t >= weekMs(period.a) && t < weekMs(period.b + 1); };
    facts = facts.filter((f) => passesMin(f, sevFilter.min) && inP(f));
    const ranked = rankByTime(facts), N = ranked.length;
    if (!N) { showPanel("sub", { sub, facts, empty: true }); return; }
    const panelWd = clamp(W * 0.3, 340, 480), panelL = W - panelWd - 24, itemW = clamp(W * 0.17, 190, 270), bulge = 46, VIS = 6;
    const x0 = a.colX + a.cardW, fanX = Math.min(x0 + W * 0.1, panelL - 28 - itemW - bulge - 26), y0 = 134, y1 = H - 250, cyc = (y0 + y1) / 2, step = clamp((y1 - y0) / (2 * VIS) * 1.05, 34, 54), rowH = clamp(step - 6, 28, 42);
    fanSvg = svg("svg", { class: "cn-links fan", width: W, height: H }); mod.append(fanSvg);
    const slots = 2 * VIS + 3, paths = [];
    for (let j = 0; j < slots; j++) {
      const it = el("button", { type: "button", class: "cn-item", style: `width:${itemW}px;height:${rowH}px`, onClick: () => { if (!fan.moved) goTo(+it.dataset.i); } }, [el("span", { class: "rth" }), el("span", { class: "t" }), el("small", {}), el("i", { class: "sevdot" })]);
      it.hidden = true; mod.append(it); items.push({ el: it });
      it.addEventListener("pointerenter", () => hoverRow(+it.dataset.i)); it.addEventListener("pointerleave", () => unhover()); it.addEventListener("focus", () => hoverRow(+it.dataset.i));
      const ln = svg("path", { class: "lnk thin" }); fanSvg.append(ln); paths.push(ln);
    }
    const posEl = el("div", { class: "cn-pos cn-glass" }, [el("b", { class: "num" }), el("small", {}, "strongest first, then newest")]), track = el("div", { class: "cn-trk" }, el("i")), trkX = fanX + itemW + bulge + 16;
    posEl.style.cssText = `left:${fanX}px;top:${y0 - 40}px`; track.style.cssText = `left:${trkX}px;top:${y0}px;height:${y1 - y0}px`; mod.append(posEl, track);
    fan = { ranked, N, pos: 0, tpos: 0, shown: -1, moved: false, dirty: true, snapT: 0, intro: reduced() ? 1 : 0 };
    const clampI = (v) => clamp(v, 0, N - 1);
    function render() {
      const base = Math.floor(fan.pos), tc = Math.round(fan.tpos), I = fan.intro;
      for (let j = 0; j < slots; j++) {
        const idx = base - VIS - 1 + j, sl = items[j], ln = paths[j], f = ranked[idx], u = (idx - fan.pos) / VIS;
        if (!f || Math.abs(u) > 1.08) { sl.el.hidden = true; ln.style.display = "none"; continue; }
        const e = sl.el, tier = tierOf(f), edge = clamp(1 - Math.abs(u) ** 2.4, 0, 1), y = cyc + VIS * step * Math.tanh(u * 1.25) / Math.tanh(1.25), x = fanX + bulge * u * u, sc = 1 - 0.3 * Math.min(1, Math.abs(u)) ** 1.4;
        if (e.dataset.i !== String(idx)) { e.dataset.i = idx; e.children[1].textContent = rowLabel(f, sub); const t = factTime(f); e.children[2].textContent = t != null ? humanWhen(t).slice(0, -6) : ""; e.children[3].className = `sevdot ${tier ?? ""}`; e.children[3].style.visibility = tier ? "visible" : "hidden"; const th = factPictures(f)[0], tb = e.children[0]; tb.replaceChildren(); e.classList.toggle("pic", !!th); if (th) { const im = el("img", { alt: "", src: thumbSrc(th.F), draggable: "false" }); im.addEventListener("error", () => { im.remove(); e.classList.remove("pic"); }, { once: true }); tb.append(im); } }
        const ig = I < 1 ? clamp(I * 1.7 - (Math.abs(u) * VIS / (VIS + 1)) * 0.7, 0, 1) : 1;
        e.hidden = false; e.style.left = `${x}px`; e.style.top = `${y - rowH / 2}px`; e.style.opacity = edge * outCubic(ig); e.style.transform = `scale(${sc})`; e.classList.toggle("sel", idx === tc);
        const sx = x0, sy = cardY, ex = x - 2, ey = y, dx = ex - sx; ln.style.display = ""; ln.setAttribute("d", `M${sx} ${sy} C${sx + dx * 0.5} ${sy}, ${ex - dx * 0.4} ${ey}, ${ex} ${ey}`); ln.style.stroke = tier ? `var(${SEV[tier]})` : "var(--tint-strong)"; ln.style.opacity = (idx === tc ? 0.95 : 0.12 + 0.5 * edge); ln.style.strokeWidth = idx === tc ? 1.8 : 1;
        if (I < 1) { const L = ln.getTotalLength(); ln.style.strokeDasharray = L; ln.style.strokeDashoffset = L * (1 - outCubic(ig)); } else if (ln.style.strokeDasharray) { ln.style.strokeDasharray = ""; ln.style.strokeDashoffset = ""; }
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
    let g = null;
    mod.onpointerdown = (e) => { if (scene !== "rows" || e.button || !e.target.closest(".cn-item, .cn-fanhit")) return; g = { y: e.clientY, p: fan.tpos }; fan.moved = false; };
    mod.onpointermove = (e) => { if (!g) return; const dy = e.clientY - g.y; if (!fan.moved && Math.abs(dy) > 5) fan.moved = true; if (fan.moved) { fan.tpos = clampI(g.p - dy / step); fan.pos = fan.tpos; fan.dirty = true; } };
    mod.onpointerup = () => { if (!g) return; g = null; if (fan.moved) { fan.tpos = Math.round(fan.tpos); fan.dirty = true; setTimeout(() => { fan.moved = false; }, 0); } };
    const hit = el("div", { class: "cn-fanhit", style: `left:${fanX - 20}px;top:${y0 - 30}px;width:${itemW + bulge + 40}px;height:${y1 - y0 + 60}px` }); mod.append(hit);
    items.push({ el: posEl }, { el: track }, { el: hit });
    render(); selectAt(0);
    if (!reduced()) tween(60, 1000, (t) => { if (fan) { fan.intro = t; fan.dirty = true; } }, outCubic, true);
  }
  function selectRow(i, quiet) {
    const f = fan?.ranked[i]; if (!f) return; previewing = false;
    showPanel("row", { f, sub: selSub, siblings: fan.ranked.slice(Math.max(0, i - 12), i + 13) }, quiet);
  }
  // hover opens a row's detail after a short delay; the click-pinned row returns when the pointer leaves
  function hoverRow(i) {
    clearTimeout(hvT);
    hvT = setTimeout(() => {
      if (!fan || scene !== "rows" || fan.moved || Math.abs(fan.pos - fan.tpos) > 0.05) return;
      if (i === fan.shown) { if (previewing) selectRow(fan.shown, true); return; }
      previewing = true; showPanel("row", { f: fan.ranked[i], sub: selSub, siblings: fan.ranked.slice(Math.max(0, i - 12), i + 13), preview: true }, true);
    }, 150);
  }
  function unhover() { clearTimeout(hvT); hvT = setTimeout(() => { if (previewing && fan) selectRow(fan.shown, true); }, 100); }

  // ---- right detail panel
  let panelKind = null;
  function showPanel(kind, d, quiet) {
    const first = panel.hidden && !quiet;
    const body = kind === "module" ? modPanel(cur) : kind === "loading" ? [el("p", { class: "c-3", style: "padding:20px" }, "Loading rows")] : kind === "error" ? [el("p", { class: "c-3", style: "padding:20px" }, `These rows could not be read: ${d}`)] : kind === "sub" ? [el("p", { class: "c-3", style: "padding:20px" }, "No rows here at this severity in the selected period.")] : rowPanel(d);
    panel.replaceChildren(...body); panelKind = kind; panel.hidden = false;
    const pb = panel.querySelector(".pb"); if (pb) pb.scrollTop = 0;
    if (quiet) { panel.style.opacity = 1; panel.style.transform = ""; return; }
    tween(first ? 500 : 0, first ? 520 : 240, (t) => { panel.style.opacity = t; panel.style.transform = `translateX(${(1 - t) * (first ? 36 : 8)}px)`; }, outCubic, true);
  }
  const statTile = (ic, v, l) => el("div", { class: "st" }, [icon(ic), el("b", { class: "num" }, v), el("small", {}, l)]);
  const miniBars = (b) => el("div", { class: "mb", role: "img", "aria-label": `Low ${b.low}, Medium ${b.medium}, High ${b.high}, Critical ${b.critical}` }, ["low", "medium", "high", "critical"].map((t) => el("i", { style: `--s:var(${SEV[t]});height:${6 + 34 * (Math.log10(1 + b[t]) / Math.log10(1 + Math.max(b.low, b.medium, b.high, b.critical, 1)))}px;opacity:${b[t] ? 1 : 0.25}` })));
  function modPanel(m) {
    const w = m.worst;
    return [el("div", { class: "ph" }, [el("span", { class: "chip" }, m.hub?.name ?? "Module"), m.incomplete ? el("span", { class: "chip", title: m.incomplete }, "Incomplete") : null]),
      el("div", { class: "pb" }, [el("h2", {}, m.name), el("div", { class: "row" }, [w ? sevPill(w) : el("span", { class: "chip" }, "Nothing scored"), el("span", { class: "c-3 t-footnote" }, `${fmtN(m.subs.length)} sub-artifacts`), el("a", { class: "cn-pill", href: `#/m/${encodeURIComponent(m.id)}` }, ["Open module page", icon("chevron")])]),
        el("button", { type: "button", class: "cn-pill tl", disabled: !(T && [...T.series.keys()].some((k) => k.startsWith(`${m.id}\u0001`))), title: T ? "Weekly activity stacked by sub-artifact" : "Reading timestamps", onClick: () => openTimeline() }, ["Activity timeline", icon("pulse")]),
        el("div", { class: "hl" }, [el("div", {}, [el("small", {}, "Strongest finding in this module"), el("b", { class: "big num" }, w ? cap1(w) : "None"), el("small", {}, `${fmtN(m.bucket.high + m.bucket.critical)} High or Critical rows`)]), miniBars(m.bucket)]),
        el("div", { class: "grid" }, [statTile("layers", fmtN(modCount(m)), "Facts"), statTile("alert", fmtN(m.bucket.high + m.bucket.critical), "High or worse"), statTile("folder", fmtN(m.subs.length), "Sub-artifacts")]),
        el("p", { class: "hint" }, "Choose a sub-artifact to fan out its strongest rows. Hover a row to preview it, click to keep it."), m.incomplete ? el("p", { class: "hint warn" }, cleanText(m.incomplete)) : null])];
  }
  function rowPanel({ f, sub, siblings, preview }) {
    const b = cur.subs.find((x) => x.sub === sub), tier = tierOf(f), story = factStory(f, { sub, brief: briefs[sub], findings, moduleName: cur.name }).filter(Boolean), pic = photoBlock(f, sub);
    if (pic) story.splice(1, 0, pic);
    return [el("div", { class: "ph" }, [el("span", { class: "chip" }, preview ? `${sub} · preview, click to keep` : sub), tier ? sevPill(tier, f.Severity === "CriticalFde" ? "fde" : f.Severity === "CriticalIoc" ? "ioc" : null) : el("span", { class: "chip" }, "Not scored")]),
      el("div", { class: "pb" }, [...story,
        el("div", { class: "grid" }, [statTile("layers", fmtN(b?.count ?? 0), "Rows here"), statTile("alert", fmtN((b?.bucket.high ?? 0) + (b?.bucket.critical ?? 0)), "High or worse"), statTile("folder", `${cur.total ? Math.max(1, Math.round(((b?.count ?? 0) / cur.total) * 100)) : 0}%`, "Of this module")]),
        el("button", { type: "button", class: "cn-pill", onClick: () => app.openRecord(f, { title: sub, siblings }) }, ["Open full record", icon("chevron")])])];
  }

  // ---- input: wheel zoom about the cursor, drag pan with momentum
  let drag = null, moved = false, hist = [];
  root.addEventListener("wheel", (e) => {
    if (e.target.closest(".cn-panel, .cn-tlc, .cn-dockw, .cn-list, .cn-ruler, .cn-side, .cn-menu")) return;
    if (scene === "rows" && fan) { e.preventDefault(); fan.scroll(e.deltaY * (e.deltaMode === 1 ? 16 : 1) * 0.9); return; }
    if (scene !== "overview") return;
    e.preventDefault();
    const k0 = tgt.k, k1 = clamp(k0 * Math.exp(-e.deltaY * (e.ctrlKey ? 0.01 : 0.0016)), fitK * 0.5, 6), wx = tgt.x + (e.clientX - W / 2) / k0, wy = tgt.y + (e.clientY - H / 2) / k0;
    tgt.k = k1; tgt.x = wx - (e.clientX - W / 2) / k1; tgt.y = wy - (e.clientY - H / 2) / k1;
  }, { passive: false });
  cv.addEventListener("pointerdown", pdown); ov.addEventListener("pointerdown", pdown);
  function pdown(e) { if (scene !== "overview" || e.button) return; drag = { x: e.clientX, y: e.clientY, tx: tgt.x, ty: tgt.y }; moved = false; hist = [[performance.now(), e.clientX, e.clientY]]; }
  window.addEventListener("pointermove", pmove); window.addEventListener("pointerup", pup);
  function pmove(e) {
    if (drag) {
      const dx = e.clientX - drag.x, dy = e.clientY - drag.y;
      if (!moved && Math.hypot(dx, dy) > 5) { moved = true; root.classList.add("grab"); }
      if (moved) { tgt.x = drag.tx - dx / cam.k; tgt.y = drag.ty - dy / cam.k; cam.x = tgt.x; cam.y = tgt.y; cam.vx = cam.vy = 0; hist.push([performance.now(), e.clientX, e.clientY]); if (hist.length > 5) hist.shift(); }
      return;
    }
    if (scene === "overview" && e.target === cv) { const h = hitAt(e.clientX, e.clientY); hoverOrb = h; cv.style.cursor = h ? "pointer" : ""; } else if (hoverOrb && e.target !== cv) { hoverOrb = null; cv.style.cursor = ""; }
  }
  function pup() {
    if (!drag) return;
    if (moved && hist.length > 1) { const a = hist[0], b = hist[hist.length - 1], dt = Math.max(16, b[0] - a[0]); tgt.x -= ((b[1] - a[1]) / dt) * 160 / cam.k; tgt.y -= ((b[2] - a[2]) / dt) * 160 / cam.k; }
    drag = null; root.classList.remove("grab");
  }
  cv.addEventListener("click", (e) => {
    if (moved || scene !== "overview") return;
    const h = hitAt(e.clientX, e.clientY);
    if (h) flyTo(h.m, h.o.sub);
    else if (peek || groupFocus) toOverview();
  });
  document.addEventListener("pointerdown", (e) => { if (!dockw.contains(e.target)) closeResults(); if (!menu.contains(e.target) && !menuBtn.contains(e.target)) { menu.hidden = true; menuBtn.setAttribute("aria-expanded", "false"); } });

  // ---- canvas drawing: v2's glow (beams, glowing links, spheres) in the theme's own colours; light themes get soft tinted lines instead of additive glow
  const stars = Array.from({ length: 260 }, (_, i) => { let s = i * 7919 + 13; const r = () => ((s = (s * 1664525 + 1013904223) >>> 0) / 4294967296); return { x: (r() - 0.5) * 2600, y: (r() - 0.5) * 1800, z: 0.15 + r() * 0.6, r: 0.5 + r() * 1.1, p: r() * 6.28 }; });
  let hitL = [], hoverOrb = null;
  const hitAt = (px, py) => { const r = cv.getBoundingClientRect(), x = px - r.left, y = py - r.top; let best = null, bd = 1e9; for (const h of hitL) { const d = Math.hypot(h.x - x, h.y - y); if (d <= h.r + 5 && d < bd) { bd = d; best = h; } } return best; };
  const wcache = new Map();
  const tw = (font, text) => { const k = `${font}|${text}`; let w = wcache.get(k); if (w == null) { ctx.font = font; w = ctx.measureText(text).width; wcache.set(k, w); } return w; };
  function glowDot(x, y, r, c, a) { const g = ctx.createRadialGradient(x, y, 0, x, y, r); g.addColorStop(0, cc(c, a)); g.addColorStop(1, cc(c, 0)); ctx.fillStyle = g; ctx.beginPath(); ctx.arc(x, y, r, 0, 7); ctx.fill(); }
  // a light cone from the core to a module (v2's beam); light themes draw one soft tinted band
  function beam(x0, y0, x1, y1, w0, w1, c, a, ray) {
    const dx = x1 - x0, dy = y1 - y0, L = Math.hypot(dx, dy) || 1, ux = dx / L, uy = dy / L, nx = -uy, ny = ux, ex = x1 + ux * ray, ey = y1 + uy * ray;
    for (const [mul, am] of (light ? [[1.6, 0.12], [0.5, 0.3]] : [[3.6, 0.1], [1.9, 0.2], [0.9, 0.5], [0.32, 1]])) {
      const g = ctx.createLinearGradient(x0, y0, ex, ey); g.addColorStop(0, cc(c, a * am)); g.addColorStop(L / (L + ray), cc(c, a * am * 0.8)); g.addColorStop(1, cc(c, 0));
      ctx.fillStyle = g; ctx.beginPath(); ctx.moveTo(x0 + nx * w0 * mul, y0 + ny * w0 * mul); ctx.lineTo(x1 + nx * w1 * mul, y1 + ny * w1 * mul); ctx.lineTo(ex, ey); ctx.lineTo(x1 - nx * w1 * mul, y1 - ny * w1 * mul); ctx.lineTo(x0 - nx * w0 * mul, y0 - ny * w0 * mul); ctx.closePath(); ctx.fill();
    }
  }
  function sphere(x, y, r, c, a, badge) {
    glowDot(x, y, r * 3.4, c, (light ? 0.3 : 0.5) * a);
    const g = ctx.createRadialGradient(x - r * 0.38, y - r * 0.42, r * 0.04, x, y, r); g.addColorStop(0, `rgba(255,255,255,${0.85 * a})`); g.addColorStop(0.3, cc(c, a)); g.addColorStop(1, cc(c, a * 0.55));
    ctx.fillStyle = g; ctx.beginPath(); ctx.arc(x, y, r, 0, 7); ctx.fill();
    ctx.strokeStyle = cc(c, 0.32 * a); ctx.lineWidth = 0.8; ctx.beginPath(); ctx.arc(x, y, r * 1.7, 0, 7); ctx.stroke();
    if (badge) { ctx.fillStyle = cc(badge, a); ctx.beginPath(); ctx.arc(x + r * 0.85, y - r * 0.85, 3.2, 0, 7); ctx.fill(); }
  }
  function drawCore(cx, cy, r, tm) {
    let g = ctx.createRadialGradient(cx, cy, r * 0.3, cx, cy, r * 6); g.addColorStop(0, cc("--tint", light ? 0.3 : 0.5)); g.addColorStop(0.35, cc("--tint", light ? 0.1 : 0.16)); g.addColorStop(1, cc("--tint", 0)); ctx.fillStyle = g; ctx.beginPath(); ctx.arc(cx, cy, r * 6, 0, 7); ctx.fill();
    const N = 220; ctx.lineWidth = Math.max(0.6, r * 0.014); ctx.strokeStyle = cc("--tint-strong", 0.75); ctx.beginPath();
    for (let i = 0; i < N; i++) { const a = (i / N) * 6.283 + tm * 0.00003, n = 0.5 + 0.5 * Math.sin(i * 12.9898 + Math.sin(i * 3.1) * 4 + tm * 0.0005), l = r * (1.06 + 0.26 * n * n); ctx.moveTo(cx + Math.cos(a) * r * 0.96, cy + Math.sin(a) * r * 0.96); ctx.lineTo(cx + Math.cos(a) * l, cy + Math.sin(a) * l); }
    ctx.stroke();
    ctx.strokeStyle = cc("--tint-strong", 0.3); ctx.lineWidth = 1; ctx.beginPath(); ctx.arc(cx, cy, r * 1.62, 0, 7); ctx.stroke();
    g = ctx.createRadialGradient(cx - r * 0.3, cy - r * 0.36, r * 0.04, cx, cy, r); g.addColorStop(0, "rgba(255,255,255,.9)"); g.addColorStop(0.22, cc("--tint-strong")); g.addColorStop(0.7, cc("--tint")); g.addColorStop(1, light ? cc("--tint-strong") : cc("--canvas"));
    ctx.fillStyle = g; ctx.beginPath(); ctx.arc(cx, cy, r, 0, 7); ctx.fill();
  }
  function draw(tm) {
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0); ctx.clearRect(0, 0, W, H); hitL = [];
    // v2's soft, wide background wash, at every level, from the theme's own tint
    const vg = Math.max(W, H); let bg = ctx.createRadialGradient(W * 0.5, H * 0.46, 0, W * 0.5, H * 0.46, vg * 0.78);
    const k0 = light ? 2.2 : 1.3; bg.addColorStop(0, cc("--hero-glow", k0)); bg.addColorStop(0.3, cc("--hero-glow", k0 * 0.5)); bg.addColorStop(0.62, cc("--hero-glow", k0 * 0.17)); bg.addColorStop(1, cc("--hero-glow", 0)); ctx.fillStyle = bg; ctx.fillRect(0, 0, W, H);
    const A = ovA; if (A <= 0.01) return; ctx.globalAlpha = A;
    const kk = cam.k, [cx, cy] = toScreen(0, 0), ff = getComputedStyle(root).fontFamily, ar = areaRect(), placed = [];
    for (const s of stars) { const x = (s.x - cam.x * s.z) * kk * 0.55 + W / 2, y = (s.y - cam.y * s.z) * kk * 0.55 + H / 2; if (x < 0 || y < 0 || x > W || y > H) continue; ctx.fillStyle = cc("--label-2", 0.1 + 0.28 * (0.5 + 0.5 * Math.sin(tm * 0.0012 + s.p)) * (light ? 0.5 : 1)); ctx.fillRect(x, y, s.r, s.r); }
    ctx.strokeStyle = cc("--hairline", 0.8); ctx.lineWidth = 1;
    for (const R of [300, 480, 700]) { ctx.beginPath(); ctx.ellipse(cx, cy, R * kk, R * kk * 0.84, 0, 0, 7); ctx.stroke(); }
    const dimA = (m) => (modOk(m) ? 1 : 0.14), hv = hovered?.d ?? peek ?? null, P = new Map(model.modules.map((m) => [m, toScreen(m.x, m.y)]));
    const rs = (m) => clamp(m.r * kk, 19, 34), mx = Math.max(...model.modules.map((m) => Math.log10(1 + m.total)), 1);
    const gcent = [];
    for (const h of model.hubs) {
      const pts = h.modules.map((m) => P.get(m)), gx = pts.reduce((a, p) => a + p[0], 0) / pts.length, gy = pts.reduce((a, p) => a + p[1], 0) / pts.length, rad = Math.max(...pts.map((p) => Math.hypot(p[0] - gx, p[1] - gy))) + 70 * Math.max(0.6, kk);
      glowDot(gx, gy, rad, "--tint", (light ? 0.08 : 0.07) * (groupFocus ? (groupFocus === h ? 1.5 : 0.3) : 1)); gcent.push({ h, gx, gy, rad });
    }
    // group links: modules answering the same investigator question
    ctx.lineWidth = Math.max(0.7, 0.9 * kk);
    for (const [p, q] of model.groupLinks) { const [x0, y0] = P.get(p), [x1, y1] = P.get(q), a = Math.min(dimA(p), dimA(q)); ctx.strokeStyle = cc("--label-2", (light ? 0.22 : 0.2) * a); ctx.beginPath(); ctx.moveTo(x0, y0); ctx.lineTo(x1, y1); ctx.stroke(); }
    if (!light) ctx.globalCompositeOperation = "lighter";
    // cross-module links the case itself draws (findings spanning two modules), in the fixed severity colour
    for (const c of cross) { if (!c.a || !c.b) continue; const [x0, y0] = P.get(c.a), [x1, y1] = P.get(c.b), a = Math.min(dimA(c.a), dimA(c.b)), mxp = (x0 + x1) / 2 + (cx - (x0 + x1) / 2) * 0.35, myp = (y0 + y1) / 2 + (cy - (y0 + y1) / 2) * 0.35, cl = c.tier ? SEV[c.tier] : "--tint"; for (const [w, al] of [[5, light ? 0.06 : 0.1], [1.4 + Math.log2(1 + c.n) * 0.7, light ? 0.55 : 0.7]]) { ctx.strokeStyle = cc(cl, al * a); ctx.lineWidth = w * Math.max(0.6, kk * 0.8); ctx.beginPath(); ctx.moveTo(x0, y0); ctx.quadraticCurveTo(mxp, myp, x1, y1); ctx.stroke(); } }
    for (const m of model.modules) {
      const [hx, hy] = P.get(m), a = dimA(m), w = (2.2 + 6 * Math.log10(1 + m.total) / mx) * kk * 0.6, em = hv ? (hv === m ? 1.25 : 0.6) : 1;
      beam(cx, cy, hx, hy, w * 1.2, w * 0.4, "--tint", (m.worst === "low" ? 0.6 : m.worst ? 0.9 : 0.5) * a * em * (light ? 0.7 : 1), 230 * kk);
      glowDot(hx, hy, rs(m) * 3.2, "--tint", (light ? 0.3 : 0.5) * a * em);
      ctx.lineWidth = 0.9; ctx.setLineDash([2, 5]);
      for (const s of m.sats) { const [sx, sy] = toScreen(s.x, s.y), o = s.to >= 0 ? m.orbs[s.to] : null, [px, py] = o ? toScreen(o.x, o.y) : [hx, hy]; ctx.strokeStyle = cc("--label-2", 0.3 * a); ctx.beginPath(); ctx.moveTo(px, py); ctx.lineTo(sx, sy); ctx.stroke(); }
      ctx.setLineDash([]); ctx.lineWidth = Math.max(0.8, 1.1 * kk);
      for (const o of m.orbs) { const [ox, oy] = toScreen(o.x, o.y); ctx.strokeStyle = cc("--tint", 0.42 * a); ctx.beginPath(); ctx.moveTo(hx, hy); ctx.lineTo(ox, oy); ctx.stroke(); }
    }
    ctx.globalCompositeOperation = "source-over";
    // sub-artifacts: v2's glowing spheres, clickable; labels below are placed without collisions
    const cand = [];
    for (const m of model.modules) {
      const a = dimA(m), [hx, hy] = P.get(m);
      const subOn = (o) => a > 0.5 && ((!sevFilter.min && !period) || subCount(m, m.subs.find((s) => s.sub === o.sub) ?? { bucket: o.bucket, sub: o.sub }) > 0);
      for (const s of m.sats) {
        const [sx, sy] = toScreen(s.x, s.y), r = s.r * Math.max(0.8, kk), ok = subOn(s), al = a * (ok ? 1 : 0.2), isH = hoverOrb?.o === s;
        sphere(sx, sy, r + (isH ? 1.5 : 0), s.worst ? SEV[s.worst] : "--tint", al, null);
        if (ok) hitL.push({ x: sx, y: sy, r: Math.max(r, 8), m, o: s });
        if (kk >= fitK * 2.2 || isH) cand.push({ text: s.sub, sub: "", x: sx, y: sy, r: r * 1.3, a: al, pri: 10 + (isH ? 100 : 0), fs: 12, w: 400, col: "--label-3", force: isH });
        placed.push({ x: sx - r, y: sy - r, w: 2 * r, h: 2 * r });
      }
      for (const o of m.orbs) {
        const [ox, oy] = toScreen(o.x, o.y), r = o.r * Math.max(0.8, kk) * 1.15, ok = subOn(o), al = a * (ok ? 1 : 0.2), isH = hoverOrb?.o === o;
        sphere(ox, oy, r + (isH ? 1.5 : 0), "--tint", al, o.worst && o.worst !== "low" ? SEV[o.worst] : null);
        if (ok) hitL.push({ x: ox, y: oy, r: Math.max(r, 10), m, o });
        cand.push({ text: o.sub, sub: compact(subCount(m, m.subs.find((s) => s.sub === o.sub) ?? { bucket: o.bucket, sub: o.sub })), x: ox, y: oy, r: r * 1.3, a: al, pri: 40 + Math.log10(1 + o.count) + (isH ? 100 : 0), fs: 12.5, w: 500, col: "--label-2", force: isH });
        placed.push({ x: ox - r, y: oy - r, w: 2 * r, h: 2 * r });
      }
      const r = rs(m); placed.push({ x: hx - r - 3, y: hy - r - 3, w: 2 * r + 6, h: 2 * r + 6 });
    }
    const cr = clamp(46 * kk, 34, 62); drawCore(cx, cy, cr, tm); placed.push({ x: cx - cr - 4, y: cy - cr - 4, w: 2 * cr + 8, h: 2 * cr + 8 });
    // labels: group names first, then modules, then sub-artifacts; each tries below, right, left, above and is skipped on collision
    const lx0 = ar.l + 4, lx1 = W - SIDE - 24, ly0 = 72, ly1 = H - 196, free = (x, y, w, h) => x >= lx0 && x + w <= lx1 && y >= ly0 && y + h <= ly1 && !placed.some((q) => x < q.x + q.w && x + w > q.x && y < q.y + q.h && y + h > q.y);
    ctx.textBaseline = "alphabetic"; ctx.lineJoin = "round";
    const text = (t, x, y, font, col, al, halo) => { ctx.font = font; ctx.textAlign = "left"; if (halo) { ctx.strokeStyle = cc("--canvas", 0.85 * al); ctx.lineWidth = 4; ctx.strokeText(t, x, y); } ctx.fillStyle = cc(col, al); ctx.fillText(t, x, y); };
    for (const g of gcent) {
      const ux = g.gx - cx, uy = g.gy - cy, L = Math.hypot(ux, uy) || 1, name = g.h.short ?? g.h.name, font = `600 12px ${ff}`, w = tw(font, name.toUpperCase()) + name.length * 1.1;
      const x = clamp(g.gx + (ux / L) * g.rad * 0.55 - w / 2, lx0, lx1 - w), y = clamp(g.gy + (uy / L) * g.rad * 0.78, ly0 + 12, ly1 - 4);
      ctx.save(); if ("letterSpacing" in ctx) ctx.letterSpacing = "1.1px"; text(name.toUpperCase(), x, y, font, "--label-3", (groupFocus && groupFocus !== g.h ? 0.35 : 1) * A, true); ctx.restore(); placed.push({ x: x - 2, y: y - 13, w: w + 4, h: 18 });
    }
    for (const m of model.modules) cand.push({ text: m.name, sub: `${compact(m.cnt)} facts`, x: P.get(m)[0], y: P.get(m)[1], r: rs(m) + 2, a: dimA(m), pri: 200 + Math.log10(1 + m.total) + (hv === m ? 100 : 0), fs: 13, w: 600, col: "--label-1", force: hv === m, mod: true });
    cand.sort((p, q) => q.pri - p.pri);
    for (const c of cand) {
      const t = clip(c.text, c.mod ? 26 : 30), f1 = `${c.w} ${c.fs}px ${ff}`, f2 = `400 12px ${ff}`, w1 = tw(f1, t), w2 = c.sub ? tw(f2, c.sub) : 0, w = Math.max(w1, w2) + 6, h = c.sub ? c.fs + 16 : c.fs + 6;
      const spots = [[c.x - w / 2, c.y + c.r + 4], [c.x + c.r + 5, c.y - h / 2], [c.x - c.r - 5 - w, c.y - h / 2], [c.x - w / 2, c.y - c.r - 4 - h]];
      let at = spots.find(([x, y]) => free(x, y, w, h)); if (!at && c.force) at = spots[0]; if (!at) continue;
      const [x, y] = at, centered = at === spots[0] || at === spots[3], tx = centered ? x + (w - w1) / 2 : x + (at === spots[2] ? w - w1 - 3 : 3);
      text(t, tx, y + c.fs, f1, c.col, c.a * A, true); if (c.sub) text(c.sub, centered ? x + (w - w2) / 2 : x + (at === spots[2] ? w - w2 - 3 : 3), y + c.fs + 14, f2, "--label-3", c.a * A, true);
      placed.push({ x, y, w, h });
    }
    ctx.globalAlpha = 1;
  }

  // ---- frame loop: camera, tweens, DOM positions
  let last = performance.now(), ovA = 1;
  function frame(tm) {
    if (!alive) return;
    const dt = clamp((tm - last) / 1000, 1 / 120, 0.05); last = tm;
    for (const t of [...tweens]) { const p = (tm - t.t0) / t.dur; if (p < 0) continue; if (p >= 1) { t.fn(1); tweens.delete(t); } else t.fn(t.ease(p)); }
    stepCam(dt); fan?.step(dt);
    const goOv = scene === "overview" ? 1 : 0;
    ovA += (goOv - ovA) * (reduced() ? 1 : Math.min(1, dt * (goOv ? 7 : 9)));
    if (Math.abs(goOv - ovA) < 0.005) ovA = goOv;
    ov.style.opacity = ovA; ov.style.visibility = ovA < 0.01 ? "hidden" : "visible";
    draw(tm);
    if (ovA > 0.01) {
      const k = cam.k, [cx, cy] = toScreen(0, 0), cr = clamp(46 * k, 34, 62);
      coreBtn.style.transform = `translate(${cx}px,${cy}px)`; coreBtn.firstChild.style.width = coreBtn.firstChild.style.height = `${2 * cr}px`; coreLabel.style.top = `${cr + 14}px`;
      for (const n of nodes) { const d = n.d, [x, y] = toScreen(d.x, d.y), r = clamp(d.r * k, 19, 34); n.btn.style.transform = `translate(${x}px,${y}px)`; n.btn.style.setProperty("--rs", `${r}px`); }
    }
    requestAnimationFrame(frame);
  }

  function resize() {
    const r = root.getBoundingClientRect(); W = Math.max(320, r.width); H = Math.max(360, r.height); dpr = Math.min(2, window.devicePixelRatio || 1);
    cv.width = W * dpr; cv.height = H * dpr; cv.style.width = `${W}px`; cv.style.height = `${H}px`;
    chrome(); relayout(true);
    if (scene !== "overview" && cur) { const m = cur, s = selSub; buildModule(m, true); if (s) selectSub(s); }
    drawRuler();
  }
  const ro = new ResizeObserver(() => { if (alive) { clearTimeout(ro.t); ro.t = setTimeout(resize, 60); } }); ro.observe(root);
  const onTheme = () => { readPal(); drawRuler(); if (tlG) drawTl(1); };
  window.addEventListener("fs-theme", onTheme); readPal();
  const r0 = root.getBoundingClientRect(); W = r0.width || innerWidth; H = r0.height || innerHeight; resize(); refreshDim(); renderSide(); crumbRender();
  requestAnimationFrame(frame);

  return {
    unmount() { alive = false; ro.disconnect(); window.removeEventListener("pointermove", pmove); window.removeEventListener("pointerup", pup); window.removeEventListener("fs-theme", onTheme); document.removeEventListener("keydown", onDocKey); root.remove(); document.documentElement.classList.remove("cn-on"); },
    redraw: onTheme,
  };
}
