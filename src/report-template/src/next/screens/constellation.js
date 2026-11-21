// Constellation v3: the landing universe. Canvas for links/halos/labels, DOM for nodes, lists and panels; semantic zoom device -> module -> sub-artifact rows. Every colour comes from the active theme's tokens.
import { moduleLabel } from "../shell/names.js";
import { el, fmtN } from "../../modules/dom.js";
import briefs from "../../modules/sub-artifact-briefs.json";
import { parseVerdict } from "../../modules/verdict-hero.js";
import { parseFinding, CORRELATION_MODULE } from "../../modules/correlation.js";
import { expand } from "../../modules/smart-match.js";
import { icon } from "../shell/icons.js";
import { cleanText } from "../shell/text.js";
import { sevPill, landOn } from "../shell/kit.js";
import { subRoute, screenList } from "../shell/sidebar.js";
import { getTheme, themePicker } from "../shell/theme.js";
import { W as SW, blobFor, matchBlob } from "./search.js";
import brandUrl from "../../assets/forensight-icon-64.png";
import { buildModel, layout, factTitle, rankByTime, factTime, tierOf, RANK, iconForModule, iconForSub, GROUPS, SEV_STEPS, atLeast, passesMin, suggestions, searchCatalog, INTENTS } from "./constellation-model.js";
import { thumbSrc } from "../views/ui.js";
import { factStory, humanWhen, rowLabel, photoBlock, factPictures } from "./constellation-detail.js";
import { buildTimeIndex, keyOf, sumRange, periodLabel, weekRangeLabel, weekMs, SERIES_KEY, findFirstUse, yearSpans, yearSpan, monthSpan, monthGrid, weekBins, rangeOf, extendPeriod, normalizePeriod, describePeriod, dayMs, MONTHS } from "./constellation-time.js";
import { refTime, localOffset } from "./story-model.js";
import { createSim } from "./constellation-sim.js";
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
const RAIL = 256, SIDE = 296;

// state kept across mounts, keyed by the payload: model, layout, time index, sim, camera and filters, so returning restores the screen instantly
const CACHE = new WeakMap();
const layoutAspect = (w, h) => (w - SIDE - RAIL - 40) / Math.max(1, h - 274);

export function mount(host, app, { args = [] } = {}) {
  const C = CACHE.get(app) ?? (CACHE.set(app, {}), CACHE.get(app));
  const model = (C.model ??= buildModel(app));
  if (!C.laid) { C.aspect = layoutAspect(innerWidth, innerHeight); layout(model, C.aspect); C.laid = true; }
  const root = el("div", { class: "cn", "data-scene": "overview" });
  const cv = el("canvas", { class: "cn-cv", "aria-hidden": "true" });
  const ov = el("div", { class: "cn-ov" });
  const mod = el("div", { class: "cn-mod" });
  const modRail = el("nav", { class: "cn-glass cn-modrail", "aria-label": "Modules", hidden: "" });
  root.append(cv, ov, mod, modRail);
  document.body.append(root); document.documentElement.classList.add("cn-on");
  const ctx = cv.getContext("2d");
  let W = 1, H = 1, dpr = 1, alive = true, V = null;
  let viewRestored = false, dirty = true, asleep = false, lastIn = performance.now(); const IDLE = 20000;   // the frame loop stops after IDLE ms with no input and restarts on the next wake
  const rouse = () => { if (asleep) { asleep = false; requestAnimationFrame(frame); } }, wake = () => { dirty = true; rouse(); };
  const tweens = new Set(); let sceneTw = [];
  const tween = (delay, dur, fn, ease = outCubic, scene = false) => { const t = reduced() ? { t0: 0, dur: 1, fn, ease: (x) => x } : { t0: performance.now() + delay, dur, fn, ease }; tweens.add(t); if (scene) sceneTw.push(t); return t; };
  const killScene = () => { sceneTw.forEach((t) => tweens.delete(t)); sceneTw = []; };

  // ---- theme colours: resolve any token (or css colour) to rgba through one cached probe canvas
  const probe = document.createElement("canvas"); probe.width = probe.height = 1; const pctx = probe.getContext("2d", { willReadFrequently: true });
  let rgbCache = new Map(), light = false;
  const tok = (name) => getComputedStyle(root).getPropertyValue(name).trim();
  const rgbOf = (c) => { let v = rgbCache.get(c); if (v) return v; const css = c.startsWith("--") ? tok(c) : c; pctx.clearRect(0, 0, 1, 1); pctx.fillStyle = "transparent"; try { pctx.fillStyle = css; } catch { /* keep black */ } pctx.fillRect(0, 0, 1, 1); const d = pctx.getImageData(0, 0, 1, 1).data; v = [d[0], d[1], d[2], d[3] / 255]; rgbCache.set(c, v); return v; };
  const cc = (c, a = 1) => { const [r, g, b, al] = rgbOf(c); return `rgba(${r},${g},${b},${+(al * a).toFixed(3)})`; };
  let themeVer = 0;
  function readPal() { rgbCache = new Map(); light = getTheme() === "paper"; themeVer++; FONT = getComputedStyle(root).fontFamily; }

  // ---- geometry shared by chrome, camera and scenes
  let railOn = false, scene = "overview", groupFocus = C.groupFocus ?? null, peek = null, grpK = C.view?.grpK ?? 0;
  const railW = () => (railOn && scene === "overview" ? RAIL : 0);
  const panelW = () => clamp(W * 0.3, 340, 480);
  const rightW = () => (scene === "overview" ? SIDE : panelW());
  const dockH = () => 190;
  const areaRect = () => (focusMode ? { l: 16, r: W - 16, t: 16, b: H - 16 } : { l: railW() + 16, r: W - SIDE - 20, t: 84, b: H - 190 });
  function chrome() {
    root.style.setProperty("--rail", `${railW()}px`); root.style.setProperty("--rightw", `${rightW()}px`); root.style.setProperty("--dockh", `${dockH()}px`);
    root.style.setProperty("--panelw", `${panelW()}px`);
  }

  // ---- camera: critically damped spring toward a target, interruptible, velocity-inheriting
  const cam = { x: 0, y: 0, k: 0.8, vx: 0, vy: 0, vk: 0 }, tgt = { x: 0, y: 0, k: 0.8 };
  let fitK = 0.8;
  function boundsOf(mods, subs = true) {
    let x0 = 1e9, x1 = -1e9, y0 = 1e9, y1 = -1e9;
    const add = (x, y, m) => { x0 = Math.min(x0, x - m); x1 = Math.max(x1, x + m); y0 = Math.min(y0, y - m); y1 = Math.max(y1, y + m); };
    for (const m of mods) { add(m.x, m.y, 34); if (subs) for (const o of [...m.orbs, ...m.sats]) add(o.x, o.y, 46); }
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
    const b = boundsOf(model.modules, false); b.x0 = Math.min(b.x0, -80); b.x1 = Math.max(b.x1, 80); b.y0 = Math.min(b.y0, -80); b.y1 = Math.max(b.y1, 80);
    fitK = aim(b, 1.6);
    if (instant) Object.assign(cam, tgt, { vx: 0, vy: 0, vk: 0 });
    wake();
  }
  // layout is computed once per payload and shape; a resize only re-lays-out when the screen's shape really changed, and the sim and sub badges live with it
  function relayout(instant) {
    const asp = layoutAspect(W, H), fresh = Math.abs(asp / (C.aspect || asp) - 1) > 0.15;
    if (fresh) { layout(model, asp); C.aspect = asp; rebuildSubs(); C.sim = sim = createSim(model); } else { if (!subNodes.length) rebuildSubs(); sim = C.sim ??= createSim(model); }
    refreshDim();
    if (scene !== "overview") { fit(true); return; }
    if (C.view && !fresh && !viewRestored) { viewRestored = true; Object.assign(cam, C.view.cam); Object.assign(tgt, C.view.tgt); fitK = C.view.fitK; grpK = C.view.grpK; wake(); return; }
    groupFocus ? (grpK = aim(boundsOf(groupFocus.modules, true), 1.6)) : fit(instant);
  }
  const toScreen = (wx, wy) => [(wx - cam.x) * cam.k + W / 2, (wy - cam.y) * cam.k + H / 2];
  function stepCam(dt) {
    const moving = () => Math.abs(cam.x - tgt.x) > 0.05 || Math.abs(cam.y - tgt.y) > 0.05 || Math.abs(Math.log(cam.k / tgt.k)) > 0.0004 || Math.abs(cam.vx) > 0.05 || Math.abs(cam.vy) > 0.05 || Math.abs(cam.vk) > 0.0004;
    if (reduced()) { const mv = moving(); Object.assign(cam, tgt, { vx: 0, vy: 0, vk: 0 }); return mv; }
    if (!moving()) { Object.assign(cam, tgt, { vx: 0, vy: 0, vk: 0 }); return false; }
    const w = 8.5;
    const sp = (x, v, t, lg) => { const xx = lg ? Math.log(x) : x, tt = lg ? Math.log(t) : t, a = -w * w * (xx - tt) - 2 * w * v; v += a * dt; const nx = xx + v * dt; return [lg ? Math.exp(nx) : nx, v]; };
    [cam.x, cam.vx] = sp(cam.x, cam.vx, tgt.x, false); [cam.y, cam.vy] = sp(cam.y, cam.vy, tgt.y, false); [cam.k, cam.vk] = sp(cam.k, cam.vk, tgt.k, true);
    return true;
  }

  // ---- severity filter and time period: one state shared by every level
  const sevFilter = { min: C.min ?? 0 };
  let T = C.T ?? null, period = C.period ?? null;
  const subCount = (m, x) => { const k = SERIES_KEY[sevFilter.min], key = keyOf(m.id, x.sub); if (period && T) { const a = T.dser.get(key); if (a) return sumRange(a[k], period.d0, period.d1); if (T.pre.series.has(key)) return 0; } return atLeast(x.bucket, sevFilter.min); };   // a sub-artifact with no dated rows has no time evidence: it stays, undimmed
  const modCount = (m) => (period || sevFilter.min ? m.subs.reduce((n, x) => n + subCount(m, x), 0) : m.total);
  let hitMods = null;
  const undatedMod = (m) => !!T && !(T.mod.get(m.id)?.some((v) => v > 0)) && !T.pre.mod.get(m.id);
  const modOk = (m) => (!groupFocus || m.hub === groupFocus) && m.cnt > 0 && (!hitMods || hitMods.has(m.id));

  // ---- overview nodes (DOM): the device core and one icon node per module
  const nodes = [];
  let subNodes = [], sim = null, hoverOrb = null, nd = null, focusMode = false;
  const coreLabel = el("div", { class: "cn-core-l" }, [el("div", { class: "t" }, app.meta.EvidenceSource?.Model ?? app.meta.EvidenceSource?.Identifier ?? "This device"), el("div", { class: "v" }, "Loading assessment"), el("div", { class: "c" }, app.meta.CaseNumber ?? "")]);
  const coreBtn = el("button", { type: "button", class: "cn-node core", "aria-label": "Device and Triage Assessment. Opens the analysis. Drag to move it.", onClick: (e) => { if (e.detail === 0) toggleAnalysis(); } }, [el("span", { class: "orb" }, icon("laptop")), coreLabel]);
  ov.append(coreBtn); coreBtn.addEventListener("pointerdown", (e) => { if (sim) startNodeDrag(e, sim.core, () => toggleAnalysis()); });
  let hovered = null;
  model.modules.forEach((m) => {
    m.ic = iconForModule(m.id, m.name, m.group); m.cnt = m.total;
    const btn = el("button", { type: "button", class: "cn-node mod", "aria-label": `${m.name}, ${m.hub?.name ?? "module"}: ${fmtN(m.total)} artefacts${m.worst ? `, strongest finding ${m.worst}` : ""}. Open`, onClick: (e) => { if (e.detail === 0) openModule(m); } }, [el("span", { class: "orb" }, [icon(m.ic), m.worst ? el("i", { class: `sv ${m.worst}`, "aria-hidden": "true" }) : null])]);
    const n = { d: m, btn }; nodes.push(n); ov.append(btn); btn.addEventListener("pointerdown", (e) => startNodeDrag(e, m, () => openModule(m)));
    const on = () => { hovered = n; wake(); if (scene === "overview" && peek !== m) { peek = m; renderSide(); } }, off = () => { if (hovered === n) hovered = null; wake(); };
    btn.addEventListener("pointerenter", on); btn.addEventListener("focus", on); btn.addEventListener("pointerleave", off); btn.addEventListener("blur", off);
  });
  // sub-artifact badges: a small icon badge per orb or satellite, rebuilt whenever the layout is
  const subOn = (n) => modOk(n.m) && ((!sevFilter.min && !period) || subCount(n.m, n.s) > 0);
  function refreshSubDim() { for (const n of subNodes) n.btn.classList.toggle("dim", !subOn(n)); }
  function rebuildSubs() {
    subNodes.forEach((n) => n.btn.remove()); subNodes = [];
    for (const m of model.modules) for (const [list, kind] of [[m.orbs, "orb"], [m.sats, "sat"]]) for (const o of list) {
      o.ic = iconForSub(o.sub, m.ic);
      const btn = el("button", { type: "button", class: `cn-node sub ${kind}`, "aria-label": `${o.sub}, ${m.name}: ${fmtN(o.count)} artefacts. Open`, onClick: (e) => { if (e.detail === 0) flyTo(m, o.sub); } }, [el("span", { class: "orb" }, [icon(o.ic), o.worst && o.worst !== "low" ? el("i", { class: `sv ${o.worst}`, "aria-hidden": "true" }) : null])]);
      btn.addEventListener("pointerdown", (e) => startNodeDrag(e, o, () => flyTo(m, o.sub)));
      btn.addEventListener("pointerenter", () => { hoverOrb = { o, m }; wake(); }); btn.addEventListener("pointerleave", () => { if (hoverOrb?.o === o) hoverOrb = null; wake(); });
      subNodes.push({ o, m, s: m.subs.find((x) => x.sub === o.sub) ?? { bucket: o.bucket, sub: o.sub }, btn, kind, r: kind === "orb" ? 14 : 10 }); ov.append(btn);
    }
    refreshSubDim();
  }

  // ---- chrome: brand (home), crumbs, tools, filter
  const btn = (ic, label, fn, cls = "") => el("button", { type: "button", class: `cn-b ${cls}`, "aria-label": label, title: label, onClick: fn }, icon(ic));
  const backBtn = btn("chevron", "Back one level (Esc)", () => back(), "back");
  const zin = btn("zoomIn", "Zoom in", () => zoomBy(1.4)), zout = btn("zoomOut", "Zoom out", () => zoomBy(1 / 1.4));
  const zfit = btn("scan", "Re-centre: release moved nodes and fit all modules", () => { groupFocus = null; peek = null; sim?.reset(); renderSide(); fit(); refreshDim(); crumbRender(); });
  const segBtns = SEV_STEPS.map(([t, v]) => el("button", { type: "button", "aria-pressed": String(v === 0), "data-min": String(v), onClick: () => setMin(v) }, [v ? el("i", { class: `sevdot ${["", "low", "medium", "high", "critical"][v]}`, "aria-hidden": "true" }) : null, t]));
  const filt = el("div", { class: "cn-seg", role: "group", "aria-label": "Show artefacts at or above a severity" }, segBtns);
  const tools = el("div", { class: "cn-glass cn-tools" }, [backBtn, el("i", { class: "sp" }), icon("filter"), filt, el("span", { class: "zoomg" }, [el("i", { class: "sp" }), zout, zin, zfit])]);
  const menuItems = (() => { const { top, findings } = screenList(app, null); return [...top, ...findings].filter(([h]) => h !== "#/constellation").map(([h, t, , , hid]) => [h, t, hid]).concat([["#/integrity", "Scan Integrity"]]); })();
  const menu = el("div", { class: "cn-glass cn-menu", hidden: "" }, menuItems.map(([h, t, hid]) => el("button", { type: "button", "data-route": h, hidden: hid ? "" : null, onClick: () => app.go(h) }, [el("span", {}, t), icon("chevron")])));
  // Gallery stays out of the menu until the facts show a picture, as in the sidebar
  app.pictures?.().then(({ tiles }) => { if (tiles.length) menu.querySelector('[data-route="#/gallery"]')?.removeAttribute("hidden"); }).catch(() => {});
  const menuBtn = el("button", { type: "button", class: "cn-b", "aria-haspopup": "menu", "aria-expanded": "false", "aria-label": "Open another screen", onClick: () => { menu.hidden = !menu.hidden; menuBtn.setAttribute("aria-expanded", String(!menu.hidden)); } }, icon("layers"));
  const brand = el("button", { type: "button", class: "cn-brand", "aria-label": "ForenSight. Back to the overview", title: "Back to the overview", onClick: () => goHome() }, [el("img", { src: brandUrl, alt: "", width: 28, height: 28 }), el("span", { class: "id" }, [el("b", {}, "ForenSight"), el("span", {}, app.meta.CaseNumber ?? "No case number")])]);
  const tl = el("div", { class: "cn-glass cn-tl" }, [brand, menuBtn]);
  // theme picker: the report's own select, built by the same function the toolbar uses
  const themeSel = themePicker("cn-theme");
  const tr = el("div", { class: "cn-tr" }, [themeSel, el("a", { class: "cn-pill", href: "#/dashboard" }, ["Dashboard", icon("chevron")])]);
  const focusBtn = el("button", { type: "button", class: "cn-b cn-focusbtn cn-glass", "aria-label": "Focus on the graph: hide everything else", "aria-pressed": "false", title: "Focus on the graph", onClick: () => setFocus(!focusMode) }, icon("expand"));
  const topw = el("div", { class: "cn-topw" }, [tools]);
  const crumb = el("nav", { class: "cn-crumb", "aria-label": "Location", hidden: "" });
  const panel = el("aside", { class: "cn-panel cn-glass", "aria-label": "Details", hidden: "" });
  const side = el("aside", { class: "cn-side", "aria-label": "Overview information" });

  // ---- right column at the overview: groups or the hovered module, then the legend
  const nOrb = model.modules.reduce((n, m) => n + m.orbs.length, 0), nSat = model.modules.reduce((n, m) => n + m.sats.length, 0);
  const lr = (sw, label, n) => el("div", { class: "lr" }, [sw, el("span", {}, label), n == null ? null : el("b", { class: "num" }, fmtN(n))]);
  const legend = el("section", { class: "cn-glass cn-card2", "aria-label": "Legend" }, [el("h3", {}, "Legend"), lr(el("i", { class: "sw mod" }), "Module", model.modules.length), lr(el("i", { class: "sw orb" }), "Artefact type", nOrb), lr(el("i", { class: "sw sat" }), "Smaller artefact type", nSat), lr(el("i", { class: "sw ln grp" }), "Same investigator group"),
    el("h3", { class: "sub" }, "Highest severity in a module"), ...["critical", "high", "medium", "low"].map((t) => lr(el("i", { class: "sw sev", style: `--s:var(${SEV[t]})` }), cap1(t), model.modules.filter((m) => m.worst === t).length))]);
  function renderSide() {
    let first;
    if (peek) {
      const m = peek, top = m.subs.slice(0, 6);
      first = el("section", { class: "cn-glass cn-card2 peek", "aria-label": `${m.name} summary` }, [el("div", { class: "ph2" }, [el("span", { class: "tile" }, icon(m.ic)), el("div", {}, [el("small", {}, m.hub?.name ?? "Module"), el("h3", {}, m.name)])]),
        el("p", { class: "meta" }, [`${fmtN(m.cnt)} artefacts · ${fmtN(m.subs.length)} artefact types`, m.worst ? sevPill(m.worst) : null]), undatedMod(m) ? el("p", { class: "hint" }, "No dates recorded for this module. A time period does not hide it.") : null,
        el("div", { class: "pl" }, top.map((s) => el("button", { type: "button", onClick: () => flyTo(m, s.sub) }, [el("span", {}, s.sub), el("b", { class: "num" }, fmtN(subCount(m, s))), s.worst ? el("i", { class: `sevdot ${s.worst}` }) : null]))),
        el("button", { type: "button", class: "cn-pill", onClick: () => openModule(m) }, ["Open Module", icon("chevron")])]);
    } else {
      first = el("section", { class: "cn-glass cn-card2", "aria-label": "Investigator Groups" }, [el("h3", {}, "Investigator Groups"), el("div", { class: "pl" }, model.hubs.map((h) => el("button", { type: "button", "aria-pressed": String(groupFocus === h), onClick: () => (groupFocus === h ? toOverview() : focusGroup(h)) }, [el("span", { class: "tile sm" }, icon(h.icon)), el("span", { class: "gn" }, h.name), el("b", { class: "num" }, fmtN(h.modules.length)), h.worst ? el("i", { class: `sevdot ${h.worst}` }) : null])))]);
    }
    side.replaceChildren(first, legend);
  }
  function focusGroup(h) { groupFocus = h; peek = null; renderSide(); refreshDim(); grpK = aim(boundsOf(h.modules, true), 1.6); crumbRender(); wake(); }

  // ---- dock: KPIs, search, shortcuts
  const S = app.summary;
  const idxAll = [...app.index].filter(([id]) => id !== CORRELATION_MODULE);
  const hiPlus = idxAll.reduce((n, [, s]) => n + [...s.values()].reduce((m, b) => m + b.high + b.critical, 0), 0);
  const hits = [...(app.index.get("analyzers.keywordhash") ?? [])].reduce((n, [, b]) => n + b.count, 0);
  const nFind = app.index.get(CORRELATION_MODULE)?.get("Correlated Finding")?.count ?? 0;
  const kpiVerdict = el("b", { class: "num" }, "-"), kpiFacts = el("b", { class: "num" }, fmtN(S.totalFacts));
  const kpi = (ic, lab, val, unit) => el("div", { class: "cn-kpi" }, [el("span", { class: "l" }, [icon(ic), lab]), el("span", { class: "v" }, [val, el("small", {}, unit)])]);
  const input = el("input", { type: "search", class: "cn-q", placeholder: "Search downloads, USB, logins, a name or a path", "aria-label": "Search modules, artefact types and all artefacts", autocomplete: "off" });
  const results = el("div", { class: "cn-glass cn-results", hidden: "", role: "listbox", "aria-label": "Search suggestions and results" });
  const aBtn = el("button", { type: "button", class: "cn-chip", "aria-pressed": "false", onClick: () => toggleAnalysis() }, [icon("pulse"), "Analysis"]);
  const dock = el("div", { class: "cn-glass cn-dock" }, [
    el("div", { class: "kpis" }, [kpi("layers", "Artefacts", kpiFacts, "artefacts"), kpi("alert", "High or Critical", el("b", { class: "num" }, fmtN(hiPlus)), "artefacts"), kpi("target", "Matches", el("b", { class: "num" }, fmtN(hits)), "artefacts"), kpi("shield", "Triage Assessment", kpiVerdict, `${fmtN(nFind)} correlated findings`)]),
    el("div", { class: "ask" }, [icon("search"), input, el("button", { type: "button", class: "send", "aria-label": "Search", onClick: () => runSearch() }, icon("chevron"))]),
    el("div", { class: "chips" }, [aBtn, el("a", { class: "cn-chip", href: "#/critical" }, [icon("alert"), "Critical Findings"]), el("a", { class: "cn-chip", href: "#/correlation" }, [icon("link"), `Correlated Findings ${nFind ? fmtN(nFind) : ""}`])]),
  ]);
  const analysis = el("div", { class: "cn-glass cn-analysis", hidden: "" });
  const dockw = el("div", { class: "cn-dockw" }, [results, analysis, dock]);

  // ---- calendar rail: a fixed-height button per year with a heat strip of its weeks; a year opens as a vertical calendar of day grids
  const rBody = el("div", { class: "cal", role: "group", "aria-label": "Years" });
  const rAll = el("button", { type: "button", class: "cn-pill sm", "aria-pressed": "true", onClick: () => resetTime() }, "All Time");
  const rSel = el("div", { class: "rsel" }, ""), rFoot = el("div", { class: "rf" }, "");
  const rtip = el("div", { class: "cn-rtip", hidden: "" });
  const ruler = el("aside", { class: "cn-glass cn-ruler", "aria-label": "Time period", hidden: "" }, [el("div", { class: "rh" }, [el("b", {}, "Time Period"), rAll]), rSel, rBody, rFoot]);
  let calYear = C.calYear ?? null, anchorP = null, dragSel = null;
  const sameP = (a, b) => !!a && !!b && a.d0 === b.d0 && a.d1 === b.d1;
  const periodText = () => describePeriod(T, period);
  const isoDay = (d) => new Date(dayMs(d)).toISOString().slice(0, 10), storyHref = (p) => `#/story/${isoDay(p.d0)}..${isoDay(p.d1)}`;
  const heatT = (v, max) => (v ? Math.min(1, Math.log1p(v) / Math.log1p(Math.max(1, max))) : 0);
  const tone = (r) => (r.crit ? " s4" : r.high ? " s3" : r.med ? " s2" : "") + (r.tot ? "" : " z");
  const inP = (d) => !!period && d >= period.d0 && d <= period.d1;
  const railTip = (e, lines) => { rtip.replaceChildren(...lines.map((t, i) => (i ? el("div", {}, t) : el("b", {}, t)))); rtip.hidden = false; rtip.style.left = `${e.clientX + 16}px`; rtip.style.top = `${Math.max(8, e.clientY - 24)}px`; };
  const hideRailTip = () => { rtip.hidden = true; };
  function swap(render) {
    if (reduced() || !rBody.animate) { render(); return; }
    rBody.animate([{ opacity: 1 }, { opacity: 0 }], { duration: 110 }).onfinish = () => { render(); rBody.animate([{ opacity: 0, transform: "scale(.96)" }, { opacity: 1, transform: "none" }], { duration: 300, easing: "cubic-bezier(.32,.72,0,1)" }); };
  }
  // a smooth activity line for one year (time runs left to right inside its box), scaled by square root against the year's own busiest week so no year looks empty
  function sparkOf(bins) {
    const n = bins.length, mx = Math.max(1, ...bins.map((b) => b.tot)), pts = bins.map((b, i) => [((i + 0.5) / Math.max(1, n)) * 100, 94 - Math.sqrt(b.tot / mx) * 74]);
    if (pts.length === 1) pts.push([pts[0][0] + 0.01, pts[0][1]]);
    let d = `M${pts[0][0].toFixed(2)} ${pts[0][1].toFixed(2)}`;   // straight segments with sharp vertices, a flat line where nothing happened
    for (let i = 1; i < pts.length; i++) d += ` L${pts[i][0].toFixed(2)} ${pts[i][1].toFixed(2)}`;
    const sv = svg("svg", { class: "act", viewBox: "0 0 100 100", preserveAspectRatio: "none", "aria-hidden": "true" }); sv.append(svg("path", { class: "sl", d }));
    const marks = bins.map((b, i) => ({ b, i })).filter((x) => x.b.med).sort((p, q) => (q.b.crit - p.b.crit) || (q.b.high - p.b.high) || (q.b.med - p.b.med)).slice(0, 14).map(({ b, i }) => el("i", { class: `mk ${b.crit ? "s4" : b.high ? "s3" : "s2"}`, style: `left:${pts[i][0].toFixed(1)}%;top:${pts[i][1].toFixed(1)}%` }));
    return [sv, ...marks];
  }
  function renderYears() {
    const spans = yearSpans(T).reverse(), bins = spans.map((sp) => weekBins(T, sp));   // newest year on top
    rBody.classList.remove("incal");
    rBody.replaceChildren(...spans.map((sp, i) => {
      const tot = sumRange(T.dtot, sp.d0, sp.d1), on = !!period && sp.d0 >= period.d0 && sp.d1 <= period.d1, part = !on && !!period && sp.d0 <= period.d1 && sp.d1 >= period.d0;
      const ch = el("span", { class: "ch" }, sparkOf(bins[i]));
      ch.addEventListener("pointermove", (e) => { const r = ch.getBoundingClientRect(), b = bins[i][clamp(Math.floor(((e.clientX - r.left) / r.width) * bins[i].length), 0, bins[i].length - 1)]; railTip(e, [describePeriod(T, { d0: b.d0, d1: b.d1 }), `${fmtN(b.tot)} artefacts`, ...(b.med ? [`${fmtN(b.med)} Medium or above`] : []), ...(b.high ? [`${fmtN(b.high)} High or Critical`] : [])]); });
      ch.addEventListener("pointerleave", hideRailTip);
      return el("button", { type: "button", class: `yr${on ? " on" : part ? " part" : ""}`, style: "flex:0 0 100px", "aria-pressed": String(on), "aria-label": `${sp.yr}: ${fmtN(tot)} artefacts. Open the calendar for the year. Shift-click selects without opening`, onClick: (e) => (e.shiftKey ? pickSpan(yearSpan(T, sp.yr), true) : openYear(sp.yr)) }, [el("span", { class: "yl" }, [el("b", {}, String(sp.yr)), el("small", {}, fmtN(tot))]), ch]);
    }));
  }
  function renderCal(yr) {
    const grids = []; for (let m = 0; m < 12; m++) if (monthSpan(T, yr, m)) grids.push(monthGrid(T, yr, m));
    const ys = yearSpan(T, yr), dmax = ys ? Math.max(1, ...Array.from({ length: ys.d1 - ys.d0 + 1 }, (_, i) => T.dtot[ys.d0 + i])) : 1, rowsTot = grids.reduce((a, g) => a + g.rows, 0), yrs = yearSpans(T).map((s) => s.yr);
    const head = el("div", { class: "calh" }, [el("button", { type: "button", class: "cn-pill sm back", onClick: () => closeYear() }, [icon("chevron"), "All Years"]), el("button", { type: "button", class: `yt${period && ys && sameP(period, ys) ? " on" : ""}`, title: "Select the whole year", onClick: (e) => pickSpan(ys, e.shiftKey) }, String(yr)),
      el("span", { class: "nav" }, [el("button", { type: "button", class: "cn-b sm prev", "aria-label": "Previous year", disabled: yr <= yrs[0], onClick: () => stepYear(-1) }, icon("chevron")), el("button", { type: "button", class: "cn-b sm", "aria-label": "Next year", disabled: yr >= yrs[yrs.length - 1], onClick: () => stepYear(1) }, icon("chevron"))])]);
    const body = el("div", { class: "calb", style: `--rows:${rowsTot}` }, grids.map((g) => {
      const ms = monthSpan(T, g.y, g.m), mon = !!period && sameP(period, ms), part = !mon && !!period && ms.d0 <= period.d1 && ms.d1 >= period.d0;
      const cells = [...Array.from({ length: g.offset }, () => el("i", { class: "blank" })), ...g.days.map((c) => (c.ok ? el("button", { type: "button", tabindex: "-1", class: `d${tone(c)}${inP(c.d) ? " sel" : ""}`, "data-day": String(c.d), style: `--t:${heatT(c.tot, dmax).toFixed(2)}`, "aria-label": `${describePeriod(T, { d0: c.d, d1: c.d })}, ${fmtN(c.tot)} rows` }) : el("i", { class: "blank" })))];
      return el("div", { class: "mb", style: `flex:${g.rows} 1 0;--n:${g.rows}` }, [el("button", { type: "button", class: `mn${mon ? " on" : part ? " part" : ""}`, onClick: (e) => pickSpan(ms, e.shiftKey) }, g.name), el("div", { class: "g" }, cells)]);
    }));
    body.addEventListener("pointerdown", (e) => { const c = e.target.closest(".d"); if (!c || e.button) return; e.preventDefault(); try { body.setPointerCapture(e.pointerId); } catch { /* synthetic pointers have no capture */ } const d = +c.dataset.day; dragSel = { a: d, b: d, shift: e.shiftKey }; paintSel(rangeOf(d, d)); });
    body.addEventListener("pointermove", (e) => {
      const c = dragSel ? document.elementFromPoint(e.clientX, e.clientY)?.closest?.(".d") : e.target.closest?.(".d");   // a drag holds pointer capture, so only then look up by point
      if (dragSel) { if (c && +c.dataset.day !== dragSel.b) { dragSel.b = +c.dataset.day; paintSel(rangeOf(dragSel.a, dragSel.b)); } hideRailTip(); return; }
      if (c) { const d = +c.dataset.day; railTip(e, [describePeriod(T, { d0: d, d1: d }), `${fmtN(T.dtot[d])} artefacts`, ...(T.dsev.high[d] ? [`${fmtN(T.dsev.high[d])} High or Critical`] : [])]); } else hideRailTip();
    });
    body.addEventListener("pointerup", () => { if (!dragSel) return; const g = dragSel; dragSel = null; pickSpan(rangeOf(g.a, g.b), g.shift); });
    body.addEventListener("pointerleave", hideRailTip);
    rBody.classList.add("incal"); rBody.replaceChildren(head, body);
    const dayCell = new Map(); body.querySelectorAll(".d").forEach((c) => dayCell.set(+c.dataset.day, c)); let shown = period ? { d0: period.d0, d1: period.d1 } : null;
    const paintSel = (r) => { const sw = (a, b, on) => { for (let d = a; d <= b; d++) dayCell.get(d)?.classList.toggle("sel", on); }; if (shown) { sw(shown.d0, Math.min(shown.d1, r.d0 - 1), false); sw(Math.max(shown.d0, r.d1 + 1), shown.d1, false); } sw(r.d0, r.d1, true); shown = r; };   // only the cells whose state changes
  }
  let rulerKey = null;
  function renderRuler() {
    if (!T) return;
    const key = `${calYear}|${period?.d0}|${period?.d1}|${T.dated}`; if (key === rulerKey && rBody.firstChild) return; rulerKey = key;   // rebuilt only when the year or the period changes
    const keep = rBody.scrollTop; calYear != null ? renderCal(calYear) : renderYears(); rBody.scrollTop = keep;
    rAll.setAttribute("aria-pressed", String(!period));
    rSel.replaceChildren(el("b", {}, periodText()), el("small", {}, period ? `${fmtN(model.modules.reduce((a, m) => a + m.cnt, 0))} artefacts, undated modules included` : `${fmtN(T.dated)} dated artefacts`), ...(period ? [el("a", { class: "cn-pill sm story", href: storyHref(period), title: "Timeline for this period" }, ["Open This Period in Timeline", icon("chevron")])] : []));
    rFoot.textContent = `${fmtN(T.undated)} artefacts have no date and are not hidden by a period.${T.firstUse == null ? " No install date recorded." : ""}${T.pre.total ? ` ${fmtN(T.pre.total)} artefacts are dated before first use and not drawn.` : ""}`;
  }
  // a click on a day or a month, a drag across days, or a shift-click that extends the last pick
  function pickSpan(p, shift) { if (!p) return; const q = shift && anchorP ? extendPeriod(anchorP, p) : p; if (!shift || !anchorP) anchorP = p; setPeriod(q, false); }
  const openYear = (yr) => { anchorP = yearSpan(T, yr); swap(() => { calYear = yr; setPeriod(anchorP, false); }); };   // a plain click opens the year's calendar and selects the whole year
  const closeYear = () => { calYear = null; swap(renderRuler); };
  const stepYear = (n) => { const yrs = yearSpans(T).map((s) => s.yr), i = yrs.indexOf(calYear) + n; if (i >= 0 && i < yrs.length) { calYear = yrs[i]; swap(renderRuler); } };
  function resetTime() { anchorP = null; setPeriod(null); }
  function setPeriod(p, live) {
    if (!live && p && T) p = normalizePeriod(T, p);   // covering the whole span is All time
    period = p; refreshDim();
    kpiFacts.textContent = fmtN(p ? model.modules.reduce((a, m) => a + m.cnt, 0) : S.totalFacts); kpiFacts.nextSibling.textContent = p ? "artefacts in period, undated included" : "artefacts";
    renderRuler();
    if (!live) reapply(); else if (tlOpen) drawTl(1);
  }
  const onTime = (t) => {
    if (!alive) return; T = t;
    if (t.dated > 0) { railOn = true; ruler.hidden = scene !== "overview"; chrome(); renderRuler(); refreshDim(); for (const n of nodes) if (undatedMod(n.d)) n.btn.title = "No dates recorded for this module"; if (scene === "overview" && !groupFocus && !viewRestored) fit(); }
    if (scene === "module") showPanel("module");
  };
  C.tp ??= app.allFacts().then((fs) => { C.firstUse = findFirstUse(fs); return (C.T = null, buildTimeIndex(fs, { firstUse: C.firstUse?.ms ?? null, off: localOffset(refTime(fs)) })); }).then((t) => (C.T = t));
  if (C.T) { T = C.T; railOn = T.dated > 0; if (railOn) { ruler.hidden = false; renderRuler(); for (const n of nodes) if (undatedMod(n.d)) n.btn.title = "No dates recorded for this module"; } } else C.tp.then(onTime).catch(() => {});

  // ---- search: groups, sizes, severities and intents on focus; typeahead over names and plain-language briefs; records below
  let sTok = 0, st;
  const names = { get: moduleLabel };
  const chipB = (label, fn, ic, n) => el("button", { type: "button", class: "sg", onClick: fn }, [ic ? icon(ic) : null, label, n != null ? el("b", { class: "num" }, fmtN(n)) : null]);
  function renderSuggest() {
    const sg = suggestions(model, 8), sec = (h, kids) => el("div", { class: "sgs" }, [el("small", {}, h), el("div", { class: "sgr" }, kids)]);
    results.replaceChildren(
      sec("Investigator Groups", sg.groups.map((g) => chipB(g.name, () => { closeResults(); focusGroup(model.hubs.find((h) => h.id === g.id)); }, model.hubs.find((h) => h.id === g.id)?.icon))),
      sec("Largest Artefact Types", sg.subs.map((s) => chipB(s.sub, () => flyTo(s.mod, s.sub), null, s.count))),
      sec("By severity", sg.severities.map((s) => chipB(s.label, () => { closeResults(); setMin(s.min); }, "alert"))),
      sec("Common Searches", sg.intents.map((i) => chipB(i.label, () => { input.value = i.label; runSearch(); }))));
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
    const catEl = cat.length ? [el("div", { class: "rh" }, "Modules and Artefact Types"), ...cat.map((c) => el("button", { type: "button", role: "option", class: "cat", onClick: () => flyTo(c.mod, c.sub) }, [el("span", { class: "tile" }, icon(c.kind === "mod" ? c.mod.ic : iconForModule(c.sub, "", c.mod.group))), el("span", { class: "g" }, [el("b", {}, c.name), el("small", {}, c.kind === "sub" ? `${c.mod.name}` : "Module"), el("em", {}, clip(cleanText(c.desc), 150))]), el("b", { class: "num" }, fmtN(c.count))]))] : [];
    const recHead = el("div", { class: "rh" }, "Searching all artefacts"); results.replaceChildren(...catEl, recHead); results.hidden = false;
    const sets = intent ? [{ substring: intent.words, boundary: [] }] : q.split(/\s+/).filter(Boolean).map((t) => expand(t));
    const facts = SW.facts ?? (SW.facts = await app.allFacts());
    if (tok !== sTok || !alive) return;
    const hit = []; let n = 0; const by = new Map(); let t0 = performance.now();
    for (let i = 0; i < facts.length; i++) {
      const f = facts[i];
      if (matchBlob(blobFor(f), sets)) { n++; by.set(f.ModuleId, (by.get(f.ModuleId) ?? 0) + 1); if (hit.length < 400) hit.push(f); }
      if (performance.now() - t0 > 12) { await new Promise((r) => setTimeout(r, 0)); if (tok !== sTok || !alive) return; t0 = performance.now(); }
    }
    hitMods = by; refreshDim();
    const top = hit.map((f, i) => ({ f, i, r: RANK[tierOf(f)] ?? 0 })).sort((a, b) => b.r - a.r || a.i - b.i).slice(0, 5).map((x) => x.f);
    results.replaceChildren(...catEl, el("div", { class: "rh" }, `${fmtN(n)} record${n === 1 ? "" : "s"} match "${q}"`),
      ...top.map((f) => el("button", { type: "button", role: "option", onClick: () => app.openRecord(f, { title: f.SubArtifact, siblings: top }) }, [el("span", { class: "g" }, [el("b", {}, cleanText(factTitle(f))), el("small", {}, `${names.get(f.ModuleId) ?? f.ModuleId} · ${f.SubArtifact}`)]), tierOf(f) ? sevPill(tierOf(f)) : null])),
      n ? el("button", { type: "button", class: "rf", onClick: () => app.go(`#/search/${encodeURIComponent(q)}`) }, ["Open All in Search", icon("chevron")]) : null);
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
    analysis.replaceChildren(el("p", { class: "c-3 t-footnote", style: "padding:18px" }, "Loading assessment and correlated findings…"));
    let fs = [];
    try { fs = (await app.subFacts(CORRELATION_MODULE, "Correlated Finding")).map(parseFinding).filter((f) => f.rule !== "COR-UNLINKED-01"); } catch { /* the finding island may be absent */ }
    fs.sort((a, b) => (RANK[b.tier] ?? 0) - (RANK[a.tier] ?? 0));
    const crit = model.modules.flatMap((m) => m.subs.filter((s) => s.bucket.critical).map((s) => ({ m, s }))).sort((a, b) => b.s.bucket.critical - a.s.bucket.critical).slice(0, 4);
    const nCrit = model.modules.reduce((n, m) => n + m.bucket.critical, 0), nCritMods = model.modules.filter((m) => m.bucket.critical).length, cards = [];
    cards.push(el("section", { class: `cn-ins${nCrit ? " hot" : ""}` }, [el("h3", {}, nCrit ? "Critical Findings" : "No Critical Findings"), el("p", {}, nCrit ? `${fmtN(nCrit)} critical artefact${nCrit === 1 ? "" : "s"} across ${nCritMods} module${nCritMods === 1 ? "" : "s"}. Strongest first.` : "No artefacts rated Critical."),
      ...crit.map(({ m, s }) => el("a", { class: "lk", href: subRoute(m.id, s.sub) }, [el("span", {}, `${s.sub} · ${m.name}`), el("b", { class: "num" }, fmtN(s.bucket.critical)), icon("external")]))]));
    if (V?.reasons?.length) cards.push(el("section", { class: "cn-ins" }, [el("h3", {}, "Triage Assessment Reasons"), el("p", {}, V.text ? cleanText(V.text) : `${V.tier} scored ${V.score} out of 100.`), ...V.reasons.slice(0, 4).map((r) => el("a", { class: "lk", href: "#/correlation" }, [el("span", {}, cleanText(r.text)), el("b", { class: "num" }, `+${r.pts}`), icon("external")]))]));
    if (fs.length) cards.push(el("section", { class: "cn-ins" }, [el("h3", {}, "Top Correlated Findings"), el("p", {}, `${fmtN(fs.length)} correlated finding${fs.length === 1 ? "" : "s"}.`), ...fs.slice(0, 4).map((f) => el("a", { class: "lk", href: `#/correlation/${encodeURIComponent(f.id)}` }, [el("span", {}, cleanText(f.title)), sevPill(f.tier), icon("external")]))]));
    analysis.replaceChildren(el("div", { class: "ah" }, [el("b", {}, "Analysis"), el("button", { type: "button", class: "cn-b", "aria-label": "Close the analysis", onClick: () => toggleAnalysis(false) }, icon("x"))]), el("div", { class: "ag" }, cards));
  }

  // ---- verdict and cross-module findings
  app.verdict().then((f) => {
    if (!alive || !f) { coreLabel.querySelector(".v").textContent = "No Triage Assessment"; return; }
    V = parseVerdict(f); kpiVerdict.textContent = `${V.score}`; kpiVerdict.nextSibling.textContent = `${V.tier === "REVIEW" ? "Review" : V.tier} · ${fmtN(nFind)} correlated findings`;
    const v = coreLabel.querySelector(".v"); v.textContent = `${V.word} · ${V.score}`; v.style.setProperty("--c", `var(${verdictCol(V)})`);
  }).catch(() => { coreLabel.querySelector(".v").textContent = "Unable to load assessment"; });
  let findings = [], cross = [];
  app.subFacts(CORRELATION_MODULE, "Correlated Finding").then((fs) => {
    findings = fs.map(parseFinding).filter((f) => f.rule !== "COR-UNLINKED-01");
    const ids = new Set(model.modules.map((m) => m.id)), by = new Map();
    for (const f of findings) { const ms = [...new Set(f.steps.map((x) => x.module).filter((x) => ids.has(x)))]; for (let i = 0; i < ms.length; i++) for (let j = i + 1; j < ms.length; j++) { const k = ms[i] < ms[j] ? `${ms[i]}\u0001${ms[j]}` : `${ms[j]}\u0001${ms[i]}`, o = by.get(k) ?? { a: ms[i], b: ms[j], n: 0, tier: null }; o.n++; o.tier = (RANK[f.tier] ?? 0) > (RANK[o.tier] ?? 0) ? f.tier : o.tier; by.set(k, o); } }
    const mm = new Map(model.modules.map((m) => [m.id, m])); cross = [...by.values()].map((o) => ({ ...o, a: mm.get(o.a), b: mm.get(o.b) })); wake();
  }).catch(() => {});

  root.append(tl, topw, tr, crumb, side, panel, ruler, dockw, menu, focusBtn, rtip);

  // ---- scene state and navigation
  let cur = null, selSub = null, tlOpen = false;
  function setScene(s) {
    wake(); scene = s; root.dataset.scene = s; chrome(); crumbRender(); side.hidden = s !== "overview"; modRail.hidden = s === "overview" || W < 1050; ruler.hidden = s !== "overview" || !railOn;
  }
  function setFocus(on, quiet) {
    if (focusMode === on) return; focusMode = on; wake(); root.classList.toggle("focus", on); focusBtn.setAttribute("aria-pressed", String(on)); focusBtn.setAttribute("aria-label", on ? "Leave focus" : "Focus on the graph"); focusBtn.title = on ? "Leave focus (Esc)" : "Focus on the graph"; focusBtn.replaceChildren(icon(on ? "collapse" : "expand"));
    if (scene === "overview" && !quiet) { groupFocus ? aim(boundsOf(groupFocus.modules), fitK * 2.6) : fit(); }
  }
  function zoomBy(f) { if (scene !== "overview") return; if (groupFocus && f < 1 && tgt.k * f < grpK * 0.8) { toOverview(); return; } tgt.k = clamp(tgt.k * f, fitK * 0.5, 6); wake(); }
  function refreshDim() {
    for (const m of model.modules) m.cnt = modCount(m);
    for (const n of nodes) { const on = modOk(n.d); n.dim = !on; n.btn.classList.toggle("dim", !on); n.btn.classList.toggle("off", !!groupFocus && n.d.hub !== groupFocus); n.btn.tabIndex = on ? 0 : -1; }
    wake();
    refreshSubDim(); if (scene === "overview" && peek) renderSide();
  }
  function setMin(v) {
    sevFilter.min = v; segBtns.forEach((b) => b.setAttribute("aria-pressed", String(+b.dataset.min === v)));
    reapply();
  }
  function reapply() {
    refreshDim();
    if (cur && scene !== "overview") { const keep = selSub, was = tlOpen; buildRail(); buildModule(cur, true); if (keep) selectSub(keep); else if (was) openTimeline(true); }
    else if (tlOpen) drawTl(1);
  }
  function goHome() { closeResults(); if (aOpen) toggleAnalysis(false); menu.hidden = true; menuBtn.setAttribute("aria-expanded", "false"); toAll(); }
  // back to the category-free overview from any depth: clear the category, then refit (animated)
  function toAll() { groupFocus = null; peek = null; saved = null; if (scene === "overview") { renderSide(); refreshDim(); fit(); crumbRender(); } else toOverview(); }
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
    if (focusMode) { setFocus(false); return; }
    if (!menu.hidden) { menu.hidden = true; return; }
    if (!results.hidden) closeResults(); else if (aOpen) toggleAnalysis(false); else back();
  }
  function crumbRender() {
    const seg = (t, fn, ic) => el("button", { type: "button", onClick: fn }, [ic ? icon(ic) : null, t]), sep = () => el("i", { class: "sep", "aria-hidden": "true" }, icon("chevron"));
    const cur1 = (t) => el("span", { "aria-current": "page" }, t);
    crumb.hidden = scene === "overview" && !groupFocus; backBtn.disabled = scene === "overview" && !groupFocus && !peek;
    if (crumb.hidden) return;
    const home = seg("Overview", () => toAll(), "home");
    if (scene === "overview") { crumb.replaceChildren(home, sep(), cur1(groupFocus.name)); return; }
    const hub = cur?.hub, cat = hub ? [seg(hub.short ?? hub.name, () => { groupFocus = null; saved = null; if (scene !== "overview") toOverview(); focusGroup(hub); }), sep()] : [];
    crumb.replaceChildren(home, sep(), ...cat, ...(selSub ? [seg(cur?.name ?? "", () => (tlOpen ? closeTimeline() : selectSub(null))), sep(), cur1(selSub)] : [cur1(cur?.name ?? "")]));
  }

  // ---- stacked activity timeline for the zoomed module: weekly bars stacked by sub-artifact
  let tlCard = null, tlKind = "all", tlHover = -1, tlGrow = 1, tlG = null;
  const TL_KINDS = [["all", "Artefacts"], ["med", "Medium or above"], ["high", "High or Critical"]];
  function tlData() {
    const m = cur, rows = m.subs.map((x) => ({ x, ser: T.series.get(keyOf(m.id, x.sub)) })).filter((o) => o.ser);
    let a = T.w1 + 1, b = T.w0 - 1;
    for (const { ser } of rows) for (let k = T.w0; k <= T.w1; k++) if (ser.all[k]) { a = Math.min(a, k); b = Math.max(b, k); }
    if (period) { const pa = Math.floor(period.d0 / 7), pb = Math.floor(period.d1 / 7); a = Math.max(a, pa); b = Math.min(b, pb); if (a > b) { a = pa; b = pb; } }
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
    if (!data) { tlCard.append(el("p", { class: "c-3", style: "padding:24px" }, "No artefacts from this module fall in the selected period or carry a time.")); return; }
    tlG = { data, cv: el("canvas", { class: "tlcv" }), tip: el("div", { class: "cn-tip", hidden: "" }) };
    const tabs = el("div", { class: "tabs", role: "tablist" }, data.tabs.map(([k, l, n]) => el("button", { type: "button", role: "tab", "aria-selected": String(k === tlKind), onClick: (e) => { tlKind = k; [...e.currentTarget.parentNode.children].forEach((b) => b.setAttribute("aria-selected", String(b === e.currentTarget))); tlGrow = 0; tween(0, 520, (t) => { tlGrow = t; drawTl(t); }); } }, [el("small", {}, l), el("b", { class: "num" }, fmtN(n))])));
    const nm = [...data.top.map((o) => o.x.sub), ...(data.other.length ? ["Other artefact types"] : [])];
    const key = el("div", { class: "key" }, nm.map((n, i) => el("span", {}, [el("i", { style: `--s:var(${seriesCol(i, nm.length)})` }), n])));
    tlCard.append(el("div", { class: "th" }, [el("b", {}, "Activity timeline"), el("span", { class: "c-3 t-footnote" }, `${periodLabel(data.a, data.b)} · weekly, stacked by artefact type · ${fmtN(T.undated)} artefacts have no time and are not shown`), el("button", { type: "button", class: "cn-b", "aria-label": "Close the timeline", onClick: () => closeTimeline() }, icon("x"))]), tabs, el("div", { class: "plot" }, [tlG.cv, tlG.tip]), key);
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
    for (let i = 0; i < bs.length; i++) { const d = new Date(weekMs(bs[i].w0)), mo = d.getUTCFullYear() * 12 + d.getUTCMonth(), x = geo.l + i * geo.bw; if (mo !== pm) { pm = mo; if (x - lastX > 56) { c.fillText(`${MONTHS[d.getUTCMonth()]}${d.getUTCMonth() === 0 ? ` ${d.getUTCFullYear()}` : ""}`, x, h - 8); lastX = x; } } }
    tlG.bins = bs; tlG.cols = cols;
  }
  function showTip(e, r) {
    const g = tlG; if (!g || tlHover < 0) { g && (g.tip.hidden = true); return; }
    const b = g.bins[tlHover], nm = [...g.data.top.map((o) => o.x.sub), ...(g.data.other.length ? ["Other artefact types"] : [])];
    const per = b.w0 === b.w1 ? weekRangeLabel(b.w0) : `${weekRangeLabel(b.w0).split(" to ")[0]} to ${weekRangeLabel(b.w1).split(" to ")[1]}`;
    g.tip.replaceChildren(el("b", {}, per), ...b.vals.map((v, i) => el("div", { class: "tr" }, [el("i", { style: `--s:var(${g.cols[i]})` }), el("span", {}, nm[i]), el("b", { class: "num" }, fmtN(v))])), el("div", { class: "tr tot" }, [el("span", {}, "All series"), el("b", { class: "num" }, fmtN(b.tot))]));
    g.tip.hidden = false; const x = e.clientX - r.left, flip = x > r.width * 0.62; g.tip.style.left = `${flip ? x - 12 : x + 14}px`; g.tip.style.transform = flip ? "translateX(-100%)" : ""; g.tip.style.top = `${clamp(e.clientY - r.top - 20, 0, r.height - 140)}px`;
  }

  // ---- module scene, ported from v2: orb, curved links with a travelling spark, count cards
  const modMetrics = () => { const nar = W < 1050, sh = nar ? 0 : 160; return { orbX: W * (nar ? 0.13 : 0.15) + sh, orbY: H / 2 - 52, colX: W * (nar ? 0.24 : 0.275) + sh, cardW: nar ? 170 : 220 }; };
  // ---- modules rail: a scrollable list with a hidden bar; the module at its top is the open one, applied after the scrolling settles
  const RAIL_ITEM = 50; let railList = [], railLock = false, railT = 0, railIdx = -1;
  const railTop = (m) => railList.indexOf(m) * RAIL_ITEM;
  function railMark(i) { if (i === railIdx) return; railIdx = i; [...modRail.children].forEach((b, j) => b.classList?.toggle("on", j === i)); }
  function buildRail() {
    railList = model.modules.filter(modOk); if (cur && !railList.includes(cur)) railList.push(cur);
    modRail.replaceChildren(...railList.map((m) => el("button", { type: "button", class: "mr", "aria-label": `${m.name}: ${fmtN(modCount(m))} artefacts`, "aria-current": String(m === cur), onClick: () => { railTo(m, true); switchModule(m); } }, [el("span", { class: "ic", style: `--s:${sevCol(m.worst)}` }, icon(m.ic)), el("span", { class: "tx" }, [el("b", {}, m.name), el("small", { class: "num" }, fmtN(modCount(m)))])])), el("div", { class: "pad", "aria-hidden": "true" }));
    railIdx = -1; railMark(railList.indexOf(cur));
    modRail.lastChild.style.height = `${Math.max(0, (modRail.clientHeight || 400) - RAIL_ITEM)}px`; railTo(cur, false);
  }
  function railTo(m, smooth) { const y = railTop(m); if (y < 0) return; railLock = true; railMark(railList.indexOf(m)); modRail.scrollTo({ top: y, behavior: smooth && !reduced() ? "smooth" : "auto" }); clearTimeout(railT); railT = setTimeout(() => { railLock = false; }, smooth ? 450 : 80); }
  modRail.addEventListener("scroll", () => {
    if (railLock) return; const i = clamp(Math.round(modRail.scrollTop / RAIL_ITEM), 0, railList.length - 1); railMark(i);
    clearTimeout(railT); railT = setTimeout(() => switchModule(railList[i]), 160);
  });
  // swap the open module without leaving the scene; an open artefact type moves to the new module's first one so the artefacts follow
  function switchModule(m) {
    if (!m || m === cur || scene === "overview") return;
    const hadSub = !!selSub; clearFan(); if (tlOpen) { tlOpen = false; tlCard?.remove(); tlCard = null; tlG = null; }
    selSub = null; cur = m; const a = modMetrics(), k = tgt.k; tgt.x = m.x - (a.orbX - W / 2) / k; tgt.y = m.y - (a.orbY - H / 2) / k;
    setScene("module"); buildModule(m, true); railMark(railList.indexOf(m));
    const first = m.subs.find((x) => subCount(m, x) > 0); if (hadSub && first) selectSub(first.sub);
  }
  const iconFor = (g) => GROUPS.find((x) => x.id === g)?.icon ?? "doc";
  const sevCol = (t) => (t ? `var(${SEV[t]})` : "var(--tint)");
  let cards = [], linkSvg = null, fanSvg = null, items = [], orbEl = null, saved = null, fan = null, previewing = false, hvT = 0;
  function openModule(m) {
    if (scene !== "overview") return;
    if (focusMode) setFocus(false, true), fit();
    killScene(); saved = { ...tgt }; cur = m; selSub = null; peek = null; menu.hidden = true; hovered = null;
    setScene("module"); buildRail();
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
    orbEl = el("div", { class: "cn-orb big", style: `left:${a.orbX}px;top:${a.orbY}px;--s:${sevCol(m.worst)}` }, [el("span", { class: "core" }), el("span", { class: "fur" }), icon(m.ic, "oic")]);
    const title = el("div", { class: "cn-mt", style: `left:${a.orbX}px;top:${a.orbY - 150}px` }, [el("small", {}, m.hub?.short ?? m.hub?.name ?? ""), el("h2", {}, m.name)]);
    const chips = el("div", { class: "cn-mc", style: `left:${a.orbX}px;top:${a.orbY + 128}px` }, [el("span", { class: "chip" }, `${fmtN(m.subs.length)} artefact types`), el("span", { class: "chip" }, `${fmtN(modCount(m))} artefacts`), m.worst ? sevPill(m.worst) : null, period ? el("span", { class: "chip" }, `Period: ${periodText()}`) : null, sevFilter.min ? el("span", { class: "chip" }, `${SEV_STEPS[sevFilter.min][0]} only`) : null, m.incomplete ? el("span", { class: "chip", title: m.incomplete }, "Incomplete") : null]);
    mod.append(arcs, linkSvg, orbEl, title, chips);
    shown.forEach((s, i) => {
      const y = top + i * (cardH + gap);
      const c = el("button", { type: "button", class: "cn-card", style: `left:${a.colX}px;top:${y}px;width:${a.cardW}px;height:${cardH}px`, "aria-label": `${s.sub}: ${fmtN(subCount(m, s))} artefacts. Show the highest-severity artefacts`, title: T && !T.series.has(keyOf(m.id, s.sub)) ? "No dates recorded for this artefact type" : "", onClick: () => selectSub(s.sub) }, [
        el("span", { class: "ic", style: `--s:${sevCol(s.worst)}` }, icon(iconForSub(s.sub, m.ic))), el("span", { class: "tx" }, [el("b", { class: "num" }, fmtN(subCount(m, s))), el("small", {}, s.sub)]), s.worst ? el("i", { class: `sevdot ${s.worst}`, role: "img", "aria-label": `Strongest finding: ${s.worst}` }) : null]);
      c.dataset.sub = s.sub; cards.push({ el: c, y: y + cardH / 2, s, h: cardH }); mod.append(c);
    });
    if (more > 0) {
      const y = top + shown.length * (cardH + gap), c = el("a", { class: "cn-card more", href: `#/m/${encodeURIComponent(m.id)}`, style: `left:${a.colX}px;top:${y}px;width:${a.cardW}px;height:${cardH}px` }, [el("span", { class: "ic" }, icon("layers")), el("span", { class: "tx" }, [el("b", { class: "num" }, `+${fmtN(more)}`), el("small", {}, "more artefact types")]), icon("chevron")]);
      cards.push({ el: c, y: y + cardH / 2, s: null, h: cardH }); mod.append(c);
    }
    if (!subs.length) mod.append(el("p", { class: "cn-empty", style: `left:${a.colX}px;top:${top}px;width:${a.cardW + 80}px` }, "No artefact types have artefacts at this severity in the selected period."));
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
    const fld = T?.fieldOf.get(keyOf(cur.id, sub)), inP = (f) => { if (!period || !fld) return true; const v = f.Fields?.[fld], t = typeof v === "string" ? Date.parse(v) + T.off : NaN; return t >= dayMs(period.d0) && t < dayMs(period.d1 + 1); };
    facts = facts.filter((f) => passesMin(f, sevFilter.min) && inP(f));
    const ranked = rankByTime(facts), N = ranked.length;
    if (!N) { showPanel("sub", { sub, facts, empty: true }); return; }
    const panelWd = clamp(W * 0.3, 340, 480), panelL = W - panelWd - 24, itemW = clamp(W * 0.17, 190, 270), bulge = 46, VIS = 6;
    const x0 = a.colX + a.cardW, fanX = Math.min(x0 + W * 0.1, panelL - 28 - itemW - bulge - 26), y0 = 134, y1 = H - 250, cyc = (y0 + y1) / 2, step = clamp((y1 - y0) / (2 * VIS) * 1.05, 34, 54), rowH = clamp(step - 6, 28, 42);
    fanSvg = svg("svg", { class: "cn-links fan", width: W, height: H }); mod.append(fanSvg);
    const slots = 2 * VIS + 3, paths = [];
    for (let j = 0; j < slots; j++) {
      const it = el("button", { type: "button", class: "cn-item", style: `width:${itemW}px;height:${rowH}px`, onClick: () => { if (!fan.moved) { goTo(+it.dataset.i); selectAt(+it.dataset.i); } } }, [el("span", { class: "rth" }), el("span", { class: "t" }), el("small", {}), el("i", { class: "sevdot" })]);
      it.hidden = true; mod.append(it); items.push({ el: it });
      it.addEventListener("pointerenter", () => hoverRow(+it.dataset.i)); it.addEventListener("pointerleave", () => unhover()); it.addEventListener("focus", () => hoverRow(+it.dataset.i));
      const ln = svg("path", { class: "lnk thin" }); fanSvg.append(ln); paths.push(ln);
    }
    const posEl = el("div", { class: "cn-pos cn-glass" }, [el("b", { class: "num" }), el("small", {}, "highest severity first, then newest")]), track = el("div", { class: "cn-trk" }, el("i")), trkX = fanX + itemW + bulge + 16;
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
    const body = kind === "module" ? modPanel(cur) : kind === "loading" ? [el("p", { class: "c-3", style: "padding:20px" }, "Loading artefacts…")] : kind === "error" ? [el("p", { class: "c-3", style: "padding:20px" }, `Unable to load artefacts. ${d}`)] : kind === "sub" ? [el("p", { class: "c-3", style: "padding:20px" }, "No artefacts at this severity in the selected period.")] : rowPanel(d);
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
      el("div", { class: "pb" }, [el("h2", {}, m.name), el("div", { class: "row" }, [w ? sevPill(w) : el("span", { class: "chip" }, "Not scored"), el("span", { class: "c-3 t-footnote" }, `${fmtN(m.subs.length)} artefact types`), el("a", { class: "cn-pill", href: `#/m/${encodeURIComponent(m.id)}` }, ["Open Module Page", icon("chevron")])]),
        el("button", { type: "button", class: "cn-pill tl", disabled: !(T && [...T.series.keys()].some((k) => k.startsWith(`${m.id}\u0001`))), title: T ? "Weekly activity stacked by artefact type" : "Loading times…", onClick: () => openTimeline() }, ["Activity Timeline", icon("pulse")]),
        el("div", { class: "hl" }, [el("div", {}, [el("small", {}, "Highest severity in this module"), el("b", { class: "big num" }, w ? cap1(w) : "None"), el("small", {}, `${fmtN(m.bucket.high + m.bucket.critical)} High or Critical artefacts`)]), miniBars(m.bucket)]),
        el("div", { class: "grid" }, [statTile("layers", fmtN(modCount(m)), "Artefacts"), statTile("alert", fmtN(m.bucket.high + m.bucket.critical), "High or Critical"), statTile("folder", fmtN(m.subs.length), "Artefact types")]),
        el("p", { class: "hint" }, "Select an artefact type to list its highest-severity artefacts. Hover to preview; select to keep."), m.incomplete ? el("p", { class: "hint warn" }, cleanText(m.incomplete)) : null])];
  }
  function rowPanel({ f, sub, siblings, preview }) {
    const b = cur.subs.find((x) => x.sub === sub), tier = tierOf(f), story = factStory(f, { sub, brief: briefs[sub], findings, moduleName: cur.name }).filter(Boolean), pic = photoBlock(f, sub);
    if (pic) story.splice(1, 0, pic);
    return [el("div", { class: "ph" }, [el("span", { class: "chip" }, preview ? `${sub} · preview` : sub), tier ? sevPill(tier, f.Severity === "CriticalFde" ? "fde" : f.Severity === "CriticalIoc" ? "ioc" : null) : el("span", { class: "chip" }, "Not scored")]),
      el("div", { class: "pb" }, [...story,
        el("div", { class: "grid" }, [statTile("layers", fmtN(b?.count ?? 0), "Artefacts here"), statTile("alert", fmtN((b?.bucket.high ?? 0) + (b?.bucket.critical ?? 0)), "High or Critical"), statTile("folder", `${cur.total ? Math.max(1, Math.round(((b?.count ?? 0) / cur.total) * 100)) : 0}%`, "Of this module")]),
        el("div", { class: "row" }, [el("button", { type: "button", class: "cn-pill", onClick: () => app.openRecord(f, { title: sub, siblings }) }, ["Open Full Artefact", icon("chevron")]), el("a", { class: "cn-pill", href: subRoute(cur.id, sub), title: "The full table of this artefact type" }, ["Open in Table", icon("external")])])])];
  }

  // ---- input: wheel zoom about the cursor, drag pan with momentum
  let drag = null, moved = false, hist = [];
  root.addEventListener("wheel", (e) => {
    if (e.target.closest(".cn-panel, .cn-tlc, .cn-dockw, .cn-list, .cn-ruler, .cn-side, .cn-menu")) return;
    if (scene === "rows" && fan) { e.preventDefault(); fan.scroll(e.deltaY * (e.deltaMode === 1 ? 16 : 1) * 0.9); return; }
    if (scene !== "overview") return;
    e.preventDefault();
    const k0 = tgt.k, k1 = clamp(k0 * Math.exp(-e.deltaY * (e.ctrlKey ? 0.01 : 0.0016)), fitK * 0.5, 6); if (groupFocus && k1 < k0 && k1 < grpK * 0.8) { toOverview(); return; }
    const wx = tgt.x + (e.clientX - W / 2) / k0, wy = tgt.y + (e.clientY - H / 2) / k0;
    tgt.k = k1; tgt.x = wx - (e.clientX - W / 2) / k1; tgt.y = wy - (e.clientY - H / 2) / k1;
  }, { passive: false });
  cv.addEventListener("pointerdown", pdown); ov.addEventListener("pointerdown", pdown);
  function pdown(e) { if (scene !== "overview" || e.button) return; drag = { x: e.clientX, y: e.clientY, tx: tgt.x, ty: tgt.y }; moved = false; hist = [[performance.now(), e.clientX, e.clientY]]; }
  window.addEventListener("pointermove", pmove); window.addEventListener("pointerup", pup);
  const toWorld = (px, py) => [(px - W / 2) / cam.k + cam.x, (py - H / 2) / cam.k + cam.y];
  function startNodeDrag(e, n, open) {
    if (e.button || scene !== "overview") return; e.stopPropagation();
    wake(); const [wx, wy] = toWorld(e.clientX, e.clientY); nd = { n, ox: n.x - wx, oy: n.y - wy, sx: e.clientX, sy: e.clientY, moved: false, open };
  }
  function pmove(e) {
    if (nd) {
      if (!nd.moved && Math.hypot(e.clientX - nd.sx, e.clientY - nd.sy) > 5) { nd.moved = true; root.classList.add("grab"); sim?.boost(); }
      if (nd.moved && sim) { const [wx, wy] = toWorld(e.clientX, e.clientY); sim.pin(nd.n, wx + nd.ox, wy + nd.oy, reduced()); }
      return;
    }
    if (!nd && !drag && scene === "overview") { const r = e.target === cv ? regionAt(e.clientX, e.clientY) : null, h = r && r.h !== groupFocus ? r.h : null; if (h !== regionHover) { regionHover = h; cv.style.cursor = h ? "pointer" : ""; wake(); } }
    if (drag) {
      const dx = e.clientX - drag.x, dy = e.clientY - drag.y;
      if (!moved && Math.hypot(dx, dy) > 5) { moved = true; root.classList.add("grab"); }
      if (moved) { tgt.x = drag.tx - dx / cam.k; tgt.y = drag.ty - dy / cam.k; cam.x = tgt.x; cam.y = tgt.y; cam.vx = cam.vy = 0; hist.push([performance.now(), e.clientX, e.clientY]); if (hist.length > 5) hist.shift(); }
      return;
    }
  }
  function pup() {
    if (nd) { const g = nd; nd = null; root.classList.remove("grab"); sim?.endDrag(); if (!g.moved) g.open(); return; }
    if (!drag) return;
    if (moved && hist.length > 1) { const a = hist[0], b = hist[hist.length - 1], dt = Math.max(16, b[0] - a[0]); tgt.x -= ((b[1] - a[1]) / dt) * 160 / cam.k; tgt.y -= ((b[2] - a[2]) / dt) * 160 / cam.k; }
    drag = null; root.classList.remove("grab");
  }
  cv.addEventListener("click", (e) => {
    if (moved || scene !== "overview") return;
    const r = regionAt(e.clientX, e.clientY);
    if (r && r.h !== groupFocus) { focusGroup(r.h); return; }
    if (!r && (peek || groupFocus)) toOverview();
  });
  const onDocDown = (e) => { if (!dockw.contains(e.target)) closeResults(); if (!menu.contains(e.target) && !menuBtn.contains(e.target)) { menu.hidden = true; menuBtn.setAttribute("aria-expanded", "false"); } };
  document.addEventListener("pointerdown", onDocDown);

  // ---- canvas drawing: the cached background, group regions, links with glow, label placement with hysteresis; all colours come from the theme's tokens (cached on fs-theme only)
  const stars = Array.from({ length: 220 }, (_, i) => { let s = i * 7919 + 13; const r = () => ((s = (s * 1664525 + 1013904223) >>> 0) / 4294967296); return { x: (r() - 0.5) * 2600, y: (r() - 0.5) * 1800, z: 0.15 + r() * 0.6, r: 0.5 + r() * 1.1 }; });
  let bgCv = null, bgKey = "", FONT = "sans-serif", regions = [], regionHover = null, satsOn = false;
  const labelOn = new Map();
  const wcache = new Map();
  const tw = (font, text) => { const k = `${font}|${text}`; let w = wcache.get(k); if (w == null) { ctx.font = font; w = ctx.measureText(text).width; wcache.set(k, w); } return w; };
  function glowDot(x, y, r, c, a) { const g = ctx.createRadialGradient(x, y, 0, x, y, r); g.addColorStop(0, cc(c, a)); g.addColorStop(1, cc(c, 0)); ctx.fillStyle = g; ctx.beginPath(); ctx.arc(x, y, r, 0, 7); ctx.fill(); }
  // the page behind everything, painted once per size and theme: Horizon keeps its horizon band falling from the top edge, every other theme a wide aurora rising from the bottom
  function bgImage() {
    const key = `${W}x${H}@${dpr}/${getTheme()}/${themeVer}`; if (bgCv && bgKey === key) return bgCv;
    bgCv = document.createElement("canvas"); bgCv.width = Math.round(W * dpr); bgCv.height = Math.round(H * dpr); bgKey = key;
    const g = bgCv.getContext("2d"); g.setTransform(dpr, 0, 0, dpr, 0, 0);
    const blob = (x, y, rx, ry, c, a) => { g.save(); g.translate(x, y); g.scale(rx, ry); const gr = g.createRadialGradient(0, 0, 0, 0, 0, 1); gr.addColorStop(0, cc(c, a)); gr.addColorStop(0.4, cc(c, a * 0.45)); gr.addColorStop(0.75, cc(c, a * 0.12)); gr.addColorStop(1, cc(c, 0)); g.fillStyle = gr; g.beginPath(); g.arc(0, 0, 1, 0, 7); g.fill(); g.restore(); };
    const th = getTheme(), lk = light ? 1.6 : 1;
    if (th === "horizon") {
      const band = g.createLinearGradient(0, 0, 0, Math.min(760, H)); band.addColorStop(0, cc("--hero-glow", 1.9)); band.addColorStop(0.47, cc("--hero-glow", 0.72)); band.addColorStop(1, cc("--hero-glow", 0)); g.fillStyle = band; g.fillRect(0, 0, W, H);
      blob(W * 0.5, -H * 0.1, W * 0.6, H * 0.5, "--cat-3", 0.16);
    } else {
      const hues = th === "blue" ? ["--hero-glow", "--tint", "--cat-3", "--cat-1"] : ["--hero-glow", "--tint", "--cat-2", "--cat-4"];
      blob(W * 0.12, H * 1.02, W * 0.52, H * 0.56, hues[0], 1.5 * lk); blob(W * 0.38, H * 1.02, W * 0.5, H * 0.6, hues[1], 0.15 * lk); blob(W * 0.64, H * 1.02, W * 0.5, H * 0.6, hues[2], 0.14 * lk); blob(W * 0.9, H * 1.02, W * 0.45, H * 0.5, hues[3], 0.1 * lk);
    }
    return bgCv;
  }
  // a light cone from the core to a module (v2's beam); light themes draw one soft tinted band
  function beam(x0, y0, x1, y1, w0, w1, c, a, ray) {
    const dx = x1 - x0, dy = y1 - y0, L = Math.hypot(dx, dy) || 1, ux = dx / L, uy = dy / L, nx = -uy, ny = ux, ex = x1 + ux * ray, ey = y1 + uy * ray;
    for (const [mul, am] of (light ? [[1.6, 0.12], [0.5, 0.3]] : [[3.6, 0.1], [1.9, 0.2], [0.9, 0.5], [0.32, 1]])) {
      const g = ctx.createLinearGradient(x0, y0, ex, ey); g.addColorStop(0, cc(c, a * am)); g.addColorStop(L / (L + ray), cc(c, a * am * 0.8)); g.addColorStop(1, cc(c, 0));
      ctx.fillStyle = g; ctx.beginPath(); ctx.moveTo(x0 + nx * w0 * mul, y0 + ny * w0 * mul); ctx.lineTo(x1 + nx * w1 * mul, y1 + ny * w1 * mul); ctx.lineTo(ex, ey); ctx.lineTo(x1 - nx * w1 * mul, y1 - ny * w1 * mul); ctx.lineTo(x0 - nx * w0 * mul, y0 - ny * w0 * mul); ctx.closePath(); ctx.fill();
    }
  }
  function drawCore(cx, cy, r, tm) {
    let g = ctx.createRadialGradient(cx, cy, r * 0.3, cx, cy, r * 6); g.addColorStop(0, cc("--tint", light ? 0.3 : 0.5)); g.addColorStop(0.35, cc("--tint", light ? 0.1 : 0.16)); g.addColorStop(1, cc("--tint", 0)); ctx.fillStyle = g; ctx.beginPath(); ctx.arc(cx, cy, r * 6, 0, 7); ctx.fill();
    const N = 220; ctx.lineWidth = Math.max(0.6, r * 0.014); ctx.strokeStyle = cc("--tint-strong", 0.75); ctx.beginPath();
    for (let i = 0; i < N; i++) { const a = (i / N) * 6.283, n = 0.5 + 0.5 * Math.sin(i * 12.9898 + Math.sin(i * 3.1) * 4), l = r * (1.06 + 0.26 * n * n); ctx.moveTo(cx + Math.cos(a) * r * 0.96, cy + Math.sin(a) * r * 0.96); ctx.lineTo(cx + Math.cos(a) * l, cy + Math.sin(a) * l); }
    ctx.stroke();
    ctx.strokeStyle = cc("--tint-strong", 0.3); ctx.lineWidth = 1; ctx.beginPath(); ctx.arc(cx, cy, r * 1.62, 0, 7); ctx.stroke();
    g = ctx.createRadialGradient(cx - r * 0.3, cy - r * 0.36, r * 0.04, cx, cy, r); g.addColorStop(0, cc(light ? "--canvas" : "--label-1", 0.9)); g.addColorStop(0.22, cc("--tint-strong")); g.addColorStop(0.7, cc("--tint")); g.addColorStop(1, light ? cc("--tint-strong") : cc("--canvas"));
    ctx.fillStyle = g; ctx.beginPath(); ctx.arc(cx, cy, r, 0, 7); ctx.fill();
  }
  const inFocus = (m) => !!groupFocus && m.hub === groupFocus;
  let cvRect = null;   // canvas rect, refreshed on resize and scroll
  function regionAt(px, py) {
    const r = cvRect ??= cv.getBoundingClientRect(), x = px - r.left, y = py - r.top; let best = null;
    for (const g of regions) { const d = Math.hypot(g.gx - x, g.gy - y); if (d <= g.rad && (!best || g.rad < best.rad)) best = g; }
    return best;
  }
  function draw() {
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0); ctx.clearRect(0, 0, W, H); ctx.drawImage(bgImage(), 0, 0, W, H);
    const A = ovA; if (A <= 0.01) return; ctx.globalAlpha = A;
    const kk = cam.k, [cx, cy] = toScreen(sim?.core.x ?? 0, sim?.core.y ?? 0), ff = FONT, ar = areaRect(), placed = [];
    ctx.fillStyle = cc("--label-2", light ? 0.1 : 0.2);
    for (const s of stars) { const x = (s.x - cam.x * s.z) * kk * 0.55 + W / 2, y = (s.y - cam.y * s.z) * kk * 0.55 + H / 2; if (x < 0 || y < 0 || x > W || y > H) continue; ctx.fillRect(x, y, s.r, s.r); }
    const dimA = (m) => (modOk(m) ? 1 : 0.14), hv = hovered?.d ?? peek ?? null, P = new Map(model.modules.map((m) => [m, toScreen(m.x, m.y)]));
    const rs = (m) => m.sz ?? clamp(m.r * kk, 19, 34), mx = Math.max(...model.modules.map((m) => Math.log10(1 + m.total)), 1);
    if (groupFocus) { const base = grpK || fitK; if (!satsOn && kk >= base * 1.55) satsOn = true; else if (satsOn && kk < base * 1.35) satsOn = false; } else satsOn = false;
    // group regions: one clearly separated area per investigator category, named at its top
    regions = [];
    for (const h of model.hubs) {
      const pts = h.modules.flatMap((m) => [P.get(m), ...(inFocus(m) ? m.orbs.map((o) => toScreen(o.x, o.y)) : [])]), gx = pts.reduce((a, p) => a + p[0], 0) / pts.length, gy = pts.reduce((a, p) => a + p[1], 0) / pts.length, rad = Math.max(...pts.map((p) => Math.hypot(p[0] - gx, p[1] - gy))) + 58 + 40 * Math.min(1, kk);
      const ga = groupFocus ? (groupFocus === h ? 1 : 0.25) : 1, hot = regionHover === h && groupFocus !== h;
      ctx.fillStyle = cc("--tint", (hot ? 0.11 : 0.05) * (light ? 1.3 : 1) * ga); ctx.beginPath(); ctx.arc(gx, gy, rad, 0, 7); ctx.fill();
      ctx.strokeStyle = cc("--hairline-strong", (hot ? 1 : 0.7) * ga); ctx.lineWidth = 1; ctx.stroke();
      regions.push({ h, gx, gy, rad, ga });
    }
    // group links: modules answering the same investigator question
    ctx.lineWidth = Math.max(0.7, 0.9 * kk);
    for (const [p, q] of model.groupLinks) { const [x0, y0] = P.get(p), [x1, y1] = P.get(q), a = Math.min(dimA(p), dimA(q)); ctx.strokeStyle = cc("--label-2", (light ? 0.22 : 0.2) * a); ctx.beginPath(); ctx.moveTo(x0, y0); ctx.lineTo(x1, y1); ctx.stroke(); }
    if (!light) ctx.globalCompositeOperation = "lighter";
    for (const m of model.modules) {
      const [hx, hy] = P.get(m), a = dimA(m), w = (2.2 + 6 * Math.log10(1 + m.total) / mx) * kk * 0.6, em = hv ? (hv === m ? 1.25 : 0.6) : 1;
      beam(cx, cy, hx, hy, w * 1.2, w * 0.4, "--tint", (m.worst === "low" ? 0.6 : m.worst ? 0.9 : 0.5) * a * em * (light ? 0.7 : 1), 230 * kk);
    }
    ctx.globalCompositeOperation = "source-over";
    // sub-artifacts show only inside the zoomed category: links here, badges are DOM
    const cand = [];
    for (const m of model.modules) {
      const a = dimA(m), [hx, hy] = P.get(m), r = rs(m); placed.push({ x: hx - r - 3, y: hy - r - 3, w: 2 * r + 6, h: 2 * r + 6 });
      if (!inFocus(m)) continue;
      ctx.lineWidth = Math.max(0.8, 1.1 * kk);
      for (const o of m.orbs) { const [ox, oy] = toScreen(o.x, o.y); ctx.strokeStyle = cc("--tint", 0.42 * a); ctx.beginPath(); ctx.moveTo(hx, hy); ctx.lineTo(ox, oy); ctx.stroke(); }
      if (satsOn) { ctx.setLineDash([2, 5]); ctx.lineWidth = 0.9; ctx.strokeStyle = cc("--label-2", 0.3 * a); for (const s of m.sats) { const [sx, sy] = toScreen(s.x, s.y), o = s.to >= 0 ? m.orbs[s.to] : null, [px, py] = o ? toScreen(o.x, o.y) : [hx, hy]; ctx.beginPath(); ctx.moveTo(px, py); ctx.lineTo(sx, sy); ctx.stroke(); } ctx.setLineDash([]); }
    }
    for (const n of subNodes) {
      if (!inFocus(n.m) || (n.kind === "sat" && !satsOn)) continue;
      const [sx, sy] = toScreen(n.o.x, n.o.y), al = dimA(n.m) * (n.btn.classList.contains("dim") ? 0.2 : 1), isH = hoverOrb?.o === n.o;
      placed.push({ x: sx - n.r, y: sy - n.r, w: 2 * n.r, h: 2 * n.r });
      if (n.kind === "orb") cand.push({ key: `s:${n.m.id}/${n.o.sub}`, text: n.o.sub, sub: `${compact(subCount(n.m, n.s))} rows`, x: sx, y: sy, r: n.r + 3, a: al, pri: 40 + Math.log10(1 + n.o.count) + (isH ? 100 : 0), fs: 13, w: isH ? 700 : 560, col: "--label-1", force: isH, must: true });
      else if (isH || kk >= (grpK || fitK) * 2.2) cand.push({ key: `t:${n.m.id}/${n.o.sub}`, text: n.o.sub, sub: `${compact(subCount(n.m, n.s))} rows`, x: sx, y: sy, r: n.r + 3, a: al, pri: 10 + (isH ? 100 : 0), fs: 12, w: 400, col: "--label-3", force: isH });
    }
    const cr = clamp(46 * kk, 34, 62); drawCore(cx, cy, cr, 0); placed.push({ x: cx - cr - 4, y: cy - cr - 4, w: 2 * cr + 8, h: 2 * cr + 8 });
    // labels: group names first, then modules, then sub-artifacts; a label that was shown stays unless it truly collides, a hidden one needs clearance to appear (no flicker)
    const lx0 = ar.l + 4, lx1 = focusMode ? W - 24 : W - SIDE - 24, ly0 = focusMode ? 20 : 72, ly1 = focusMode ? H - 20 : H - 196, free = (x, y, w, h) => x >= lx0 && x + w <= lx1 && y >= ly0 && y + h <= ly1 && !placed.some((q) => x < q.x + q.w && x + w > q.x && y < q.y + q.h && y + h > q.y);
    ctx.textBaseline = "alphabetic"; ctx.lineJoin = "round";
    const text = (t, x, y, font, col, al, halo) => { ctx.font = font; ctx.textAlign = "left"; if (halo) { ctx.strokeStyle = cc("--canvas", 0.85 * al); ctx.lineWidth = 4; ctx.strokeText(t, x, y); } ctx.fillStyle = cc(col, al); ctx.fillText(t, x, y); };
    for (const g of regions) {
      const name = (g.h.short ?? g.h.name).toUpperCase(), font = `600 12.5px ${ff}`, w = tw(font, name) + name.length * 1.1, x = clamp(g.gx - w / 2, lx0, lx1 - w), y = clamp(g.gy - g.rad + 26, ly0 + 12, ly1 - 4);
      ctx.save(); if ("letterSpacing" in ctx) ctx.letterSpacing = "1.1px"; text(name, x, y, font, groupFocus === g.h ? "--label-2" : "--label-1", g.ga * A, true); ctx.restore(); placed.push({ x: x - 2, y: y - 14, w: w + 4, h: 20 });
    }
    for (const m of model.modules) cand.push({ key: `m:${m.id}`, text: m.name, sub: `${compact(m.cnt)} facts`, x: P.get(m)[0], y: P.get(m)[1], r: rs(m) + 2, a: dimA(m), pri: 200 + Math.log10(1 + m.total) + (hv === m ? 100 : 0), fs: 13, w: hv === m ? 700 : 600, col: "--label-1", force: hv === m, must: true, mod: true });
    cand.sort((p, q) => q.pri - p.pri);
    const drawn = [0, 0];
    const overlap = (x, y, w, h) => { let a = 0; for (const q of placed) { const ox = Math.min(x + w, q.x + q.w) - Math.max(x, q.x), oy = Math.min(y + h, q.y + q.h) - Math.max(y, q.y); if (ox > 0 && oy > 0) a += ox * oy; } return a; };
    for (const c of cand) {
      const t = clip(c.text, c.mod ? 26 : 30), f1 = `${c.w} ${c.fs}px ${ff}`, f2 = `400 12px ${ff}`, w1 = tw(f1, t), w2 = c.sub ? tw(f2, c.sub) : 0, w = Math.max(w1, w2) + 6, h = c.sub ? c.fs + 16 : c.fs + 6, pad = labelOn.get(c.key) || c.must ? 0 : 10;
      // below, right, left, above, then further around; a label that must show takes the least-crowded spot when none is free
      const spots = [[c.x - w / 2, c.y + c.r + 4, "c"], [c.x + c.r + 5, c.y - h / 2, "l"], [c.x - c.r - 5 - w, c.y - h / 2, "r"], [c.x - w / 2, c.y - c.r - 4 - h, "c"], [c.x + c.r + 5, c.y + c.r * 0.4, "l"], [c.x - c.r - 5 - w, c.y + c.r * 0.4, "r"], [c.x - w / 2, c.y + c.r + 6 + h, "c"], [c.x - w / 2, c.y - c.r - 6 - 2 * h, "c"]];
      let at = spots.find(([x, y]) => free(x - pad, y - pad, w + 2 * pad, h + 2 * pad));
      if (!at && (c.must || c.force)) { const ok = spots.filter(([x, y]) => x >= lx0 && x + w <= lx1 && y >= ly0 && y + h <= ly1), pool = ok.length ? ok : spots; at = pool.reduce((b2, s2) => (overlap(s2[0], s2[1], w, h) < overlap(b2[0], b2[1], w, h) ? s2 : b2)); at = [clamp(at[0], lx0, Math.max(lx0, lx1 - w)), clamp(at[1], ly0, Math.max(ly0, ly1 - h)), at[2]]; }
      labelOn.set(c.key, !!at); if (!at) continue;
      const [x, y, al] = at, ax = (ww) => (al === "c" ? x + (w - ww) / 2 : al === "l" ? x + 3 : x + w - ww - 3);
      text(t, ax(w1), y + c.fs, f1, c.col, c.a * A, true); if (c.sub) text(c.sub, ax(w2), y + c.fs + 14, f2, "--label-3", c.a * A, true);
      placed.push({ x, y, w, h }); drawn[c.mod ? 0 : 1]++;
    }
    const lc = `${drawn[0]}/${drawn[1]}`; if (root.dataset.labels !== lc) root.dataset.labels = lc;   // module and sub-artifact labels drawn, readable by tests
    ctx.globalAlpha = 1;
  }

  // ---- frame loop: it renders only while something moves (camera, tweens, the settling sim, a drag, a scene fade) or something asked for a repaint; otherwise it idles
  let last = performance.now(), ovA = 1, frameNo = 0, lastSim = performance.now();
  const setT = (b, tx) => { if (b._t !== tx) { b._t = tx; b.style.transform = tx; } };
  const setRs = (b, v) => { if (b._rs !== v) { b._rs = v; b.style.setProperty("--rs", `${v}px`); } };
  function frame(tm) {
    if (!alive) return;
    const dt = clamp((tm - last) / 1000, 1 / 120, 0.05); last = tm;
    const hadTw = tweens.size > 0;
    for (const t of [...tweens]) { const p = (tm - t.t0) / t.dur; if (p < 0) continue; if (p >= 1) { t.fn(1); tweens.delete(t); } else t.fn(t.ease(p)); }
    const camMoving = stepCam(dt), fanBusy = !!fan && (fan.dirty || Math.abs(fan.tpos - fan.pos) > 0.0005);
    fan?.step(dt);
    const goOv = scene === "overview" ? 1 : 0, ovMoving = Math.abs(goOv - ovA) > 0.005;
    if (ovMoving) { ovA += (goOv - ovA) * (reduced() ? 1 : Math.min(1, dt * (goOv ? 7 : 9))); if (Math.abs(goOv - ovA) < 0.005) ovA = goOv; ov.style.opacity = ovA; ov.style.visibility = ovA < 0.01 ? "hidden" : "visible"; }
    // the sim settles and stops; then it only floats, ticking about every other frame (about 30 fps), and never under reduced motion
    const live = scene === "overview" && !!sim && !reduced() && ovA > 0.05 && !document.hidden && tm - lastIn < IDLE;
    frameNo++; let simOn = false;
    if (live && !sim.hot && !nd && (camMoving || (drag && moved))) lastSim = tm;   // panning or zooming moves only the camera: no drift tick
    else if (live && (sim.hot || (frameNo & 1) === 0)) { simOn = sim.step(tm - lastSim, true); lastSim = tm; }
    if (!(dirty || hadTw || camMoving || simOn || ovMoving || fanBusy || nd || drag)) { if (tm - lastIn > IDLE) { asleep = true; last = performance.now(); return; } requestAnimationFrame(frame); return; }
    dirty = false;
    draw();
    if (ovA > 0.01) {
      const k = cam.k, [cx, cy] = toScreen(sim?.core.x ?? 0, sim?.core.y ?? 0), cr = clamp(46 * k, 34, 62), tcore = `translate(${cx.toFixed(1)}px,${cy.toFixed(1)}px)`;
      setT(coreBtn, tcore); if (coreBtn._cr !== cr) { coreBtn._cr = cr; coreBtn.firstChild.style.width = coreBtn.firstChild.style.height = `${2 * cr}px`; coreLabel.style.top = `${cr + 14}px`; }
      // inside the zoomed category the module badge is the big one (about 60 px) and its sub-artifacts about 38 px; on the overview the sizes stay as they were
      let moving = false;
      for (const n of nodes) { const d = n.d, [x, y] = toScreen(d.x, d.y), tgt = inFocus(d) ? clamp(d.r * k, 29, 32) : clamp(d.r * k, 19, 34); d.sz = d.sz == null ? tgt : d.sz + (tgt - d.sz) * Math.min(1, dt * 10); if (Math.abs(tgt - d.sz) > 0.3) moving = true; setT(n.btn, `translate(${x.toFixed(1)}px,${y.toFixed(1)}px)`); setRs(n.btn, Math.round(d.sz * 2) / 2); }
      // sub-artifact badges ease to their size inside the zoomed category and shrink back (with a fade) on the way out
      for (const n of subNodes) {
        const want = inFocus(n.m) && (n.kind === "orb" || satsOn);
        if (n.want !== want) { n.want = want; n.tw = tm; n.btn.classList.toggle("show", want); }
        const vis = want || tm - (n.tw ?? -1e9) < 450; n.vis = vis; if (!vis) { n.sz = null; continue; }
        const tgt = n.kind === "orb" ? (inFocus(n.m) ? clamp(n.o.r * k * 2, 18, 20) : clamp(n.o.r * k * 1.25, 13, 18)) : inFocus(n.m) ? clamp(n.o.r * k * 2.4, 12, 14) : clamp(n.o.r * k * 1.7, 9, 12);
        n.sz = n.sz == null ? tgt : n.sz + (tgt - n.sz) * Math.min(1, dt * 10); if (Math.abs(tgt - n.sz) > 0.3 || !want) moving = true;
        const [x, y] = toScreen(n.o.x, n.o.y); n.r = Math.round(n.sz * 2) / 2; setT(n.btn, `translate(${x.toFixed(1)}px,${y.toFixed(1)}px)`); setRs(n.btn, n.r);
      }
      if (moving) dirty = true;
    }
    requestAnimationFrame(frame);
  }

  function resize() {
    cvRect = null; const r = root.getBoundingClientRect(), w = Math.max(320, r.width), h = Math.max(360, r.height);
    if (w === W && h === H && cv.width) return;
    W = w; H = h; dpr = Math.min(2, window.devicePixelRatio || 1);
    cv.width = W * dpr; cv.height = H * dpr; cv.style.width = `${W}px`; cv.style.height = `${H}px`;
    chrome(); relayout(true);
    if (scene !== "overview" && cur) { const m = cur, s = selSub; buildModule(m, true); if (s) selectSub(s); }
    wake();
  }
  for (const ev of ["pointerdown", "pointermove", "wheel", "keydown"]) root.addEventListener(ev, () => { lastIn = performance.now(); rouse(); }, { passive: true });
  const ro = new ResizeObserver(() => { if (alive) { clearTimeout(ro.t); ro.t = setTimeout(resize, 60); } }); ro.observe(root);
  const onTheme = () => { readPal(); themeSel.value = getTheme(); if (tlG) drawTl(1); wake(); };
  window.addEventListener("fs-theme", onTheme); readPal();
  W = 0; H = 0; resize(); refreshDim(); renderSide(); crumbRender();
  requestAnimationFrame(frame);
  // #/constellation/<hubId> opens that hub and tints its row in the Investigator Groups card
  const want = model.hubs.find((h) => h.id === args[0]);
  if (want) { focusGroup(want); setTimeout(() => landOn(side.querySelector('[aria-pressed="true"]')), 450); }

  return {
    unmount() { alive = false; C.view = { cam: { ...cam }, tgt: { ...tgt }, fitK, grpK }; C.groupFocus = groupFocus; C.period = period; C.min = sevFilter.min; C.calYear = calYear; ro.disconnect(); window.removeEventListener("pointermove", pmove); window.removeEventListener("pointerup", pup); window.removeEventListener("fs-theme", onTheme); document.removeEventListener("keydown", onDocKey); document.removeEventListener("pointerdown", onDocDown); clearTimeout(st); sTok++; root.remove(); document.documentElement.classList.remove("cn-on"); },
    redraw: onTheme,
  };
}
