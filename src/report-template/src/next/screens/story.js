// Story: how a machine was used, as chapters of use separated by quiet gaps, with the recent weeks day by day.
import { monthYear } from "./first-use.js";
import { el, fmtN } from "../../modules/dom.js";
import { flowCard } from "../dash/flow.js";
import { GROUP_NAME } from "../../modules/correlation.js";
import { SEV_NAME, SYSTEM_ACCT, base, hm, when, dkey, ms } from "../../modules/insight-kit.js";
import { cleanText } from "../shell/text.js";
import { sheet, tip } from "../shell/kit.js";
import { icon, sv } from "../shell/icons.js";
import { pageHead, sectionH, empty, card, seg, plural, h4, kvRows, preBox } from "../shell/ui.js";
import { buildModel, range, span, oneDate, weekdayDate, daysBetween, addDays, monthName, monthTotals, episodes, MONTH_LADDER_DAYS } from "./story-model.js";
import "./top.css";
import { STAGES } from "../../modules/insight-story.js";
import { sevPill } from "./evkit.js";
import { subRoute } from "../shell/sidebar.js";
import "./story.css";
import "./dossier.css";

const KC = { Downloaded: "var(--cat-prod)", Deleted: "var(--cat-soc)", Installed: "var(--cat-dev)", USB: "var(--cat-brow)", FirstUse: "var(--cat-ent)" };
const KN = { Downloaded: "Downloaded", Deleted: "Moved to Trash", Installed: "App installed or updated", USB: "USB drive connected", FirstUse: "First use in the record", Finding: "Finding" };
const KORDER = { Finding: 0, FirstUse: 1, Deleted: 2, USB: 3, Installed: 4, Downloaded: 5 };
const fmtD = (s) => { const h = Math.floor(s / 3600), m = Math.round((s % 3600) / 60); return h ? `${h}h ${m}m` : `${m}m`; };
const hhmm = (m) => `${String(Math.floor(m / 60) % 24).padStart(2, "0")}:${String(Math.round(m) % 60).padStart(2, "0")}`;
const stamp = (t) => `${oneDate(dkey(t))}, ${hm(t)}`;
const ACT_STAGE = { Downloaded: "Arrived", Installed: "Arrived", FirstUse: "Ran", USB: "Moved", Deleted: "Hid" }; // our own mapping: each act kind to the stage it evidences
const STAGE_ORDER = ["Arrived", "Opened", "Ran", "Persisted", "Account", "Connected", "Moved", "Hid"], STAGE_NAME = { Arrived: "Arrived", Opened: "Opened", Ran: "Ran", Persisted: "Persisted", Account: "Accounts", Connected: "Connected", Moved: "Data moved", Hid: "Covered tracks" };
const IP = /^\d{1,3}(\.\d{1,3}){3}(:\d+)?$/, HOST = /^(https?:\/\/|[\w-]+(\.[\w-]+)+(\/|:|$))/i, DEV = /usb|removable|volume|mount|disk/i, pathy = (x) => /[\\/]/.test(x);
const tierOf = (a) => a.f?.tier ?? "medium";
const mark = (a) => a.kind === "Finding" ? el("span", { class: "dia", style: `background:var(--sev-${tierOf(a)})`, "aria-hidden": "true" }) : el("span", { class: "dot", style: `background:${KC[a.kind]}`, "aria-hidden": "true" });

function findingSheet(app, f) {
  sheet.open({ title: cleanText(f.title), sub: `${SEV_NAME[f.tier]} · ${f.rule}`, body: [
    kvRows([["When", f.t0 == null ? "no time recorded" : `${when(f.t0)}${f.t1 && f.t1 !== f.t0 ? ` to ${when(f.t1)}` : ""}`], ["Accounts", f.accounts.join(", ") || "not recorded"], ["How complete", f.completeness], ["Kind", GROUP_NAME[f.group] ?? f.group]]),
    h4("Steps"),
    el("ol", { class: "steps" }, f.steps.map((s) => el("li", { class: "sig" }, [el("span", { class: "node" }), el("div", {}, [el("div", { class: "step-top" }, [el("b", { class: "t-body w6" }, `${s.step}${s.record_count > 1 ? ` ×${s.record_count}` : ""}`), el("span", { class: "t-footnote c-3 num" }, s.ms == null ? "no time" : hm(s.ms))]),
      s.item ? el("div", { class: "t-subhead c-2 mono", style: "word-break:break-all" }, cleanText(s.item)) : null, s.sub_artifact ? el("div", { class: "t-footnote c-3" }, s.sub_artifact) : null])]))),
    ...(f.evidence.length ? [h4("Evidence"), preBox(f.evidence.map(cleanText))] : []), ...(f.others.length ? [h4("Other explanations"), preBox(f.others.map(cleanText))] : []),
  ], foot: el("button", { class: "btn primary grow", onClick: () => { sheet.close(true); app.go(`#/correlation/${encodeURIComponent(f.id)}`); } }, "Open on the Correlation page") });
}

export async function mount(host, app, { args = [] } = {}) {
  host.append(pageHead("Story"), el("div", { class: "card flat" }, el("p", { class: "t-subhead c-3" }, "Reading the records.")));
  let facts;
  try { facts = await app.allFacts(); } catch (e) { host.lastChild.replaceChildren(el("p", { class: "t-subhead c-2" }, `The records could not be read: ${e?.message ?? e}`)); return {}; }
  host.replaceChildren();
  const cov = facts.find((f) => f.SubArtifact === "Correlation Coverage" && f.ModuleId === "analyzers.correlation");
  const ref = ms(cov?.Fields?.reference_time_utc) ?? Date.now();
  const M = buildModel(facts, ref), st = { order: "new", open: new Set(), sparse: new Set(), allDays: false, view: "inv", sel: null, stage: null };
  if (M.chapters.length) st.open.add(M.chapters[M.chapters.length - 1].a); // only the current chapter starts open
  const seq = el("div", { class: "story-seq" }), und = M.undated, chapView = el("div", {}), invView = el("div", {});
  const orderSeg = seg([["new", "Newest first"], ["old", "Oldest first"]], () => st.order, (v) => { st.order = v; draw(); drawInv(); });
  const viewSeg = seg([["inv", "Investigation"], ["chap", "Chapters"]], () => st.view, (v) => { st.view = v; invView.hidden = v !== "inv"; chapView.hidden = v !== "chap"; });
  host.appendChild(pageHead("Story", M.activeDays ? "The events worth knowing about, newest first, with where each sits in the sequence of an intrusion or misuse. Chapters shows how the machine was used over time." : "Dated acts and findings, placed on a timeline.", el("div", { class: "flex gap3", style: "align-items:center;flex-wrap:wrap" }, [viewSeg, orderSeg])));
  host.append(invView, chapView); chapView.hidden = true;

  if (!M.activeDays && !M.dated.length) chapView.appendChild(card("Story", null, empty("The scan holds no dated activity for this machine. An empty story is a result, not a failure; see Correlation coverage for what was checked.")));
  else {
    if (M.activeDays) chapView.append(strip(), ribbon(), el("h2", { class: "story-h" }, "Chapters"), seq);
    draw();
  }
  if (und.length) chapView.append(el("h2", { class: "story-h" }, "Not placed in time"), unplaced());
  const flow = flowCard(app, facts);
  if (flow) chapView.append(el("div", { style: "height:var(--s6)" }), flow);
  drawInv();

  const fid = args[0] === "f" ? args[1] : args[0], hit = fid && !/^\d{4}-\d\d-\d\d$/.test(fid) ? M.dated.find((d) => d.f.id === fid)?.f ?? und.find((f) => f.id === fid) : null;
  if (hit) setTimeout(() => findingSheet(app, hit), 60);
  else if (/^\d{4}-\d\d-\d\d$/.test(args[0] ?? "")) { const c = M.chapters.find((x) => args[0] >= x.a && args[0] <= x.b); if (c) { st.open.add(c.a); draw(); setTimeout(() => seq.querySelector(`[data-ch="${c.a}"]`)?.scrollIntoView({ block: "start" }), 60); } }
  return {};

  function strip() {
    const total = M.first ? daysBetween(M.first, M.last) + 1 : 0, ch = M.blocks.filter((b) => !b.sparse).length, light = M.blocks.length - ch;
    const cells = [["Record spans", span(total), range(M.first, M.last)], ["Active days", fmtN(M.activeDays), `${Math.round(M.activeDays / total * 100)}% of the days in that span`], ["Chapters", String(ch), light ? `plus ${plural(light, "stretch", "stretches")} of light use` : "no stretches of light use"], ["Findings", `${fmtN(M.dated.length)} dated`, und.length ? `${fmtN(und.length)} more with no time, listed below` : "all of them carry a time"]];
    return el("div", { class: "story-strip" }, cells.map(([k, v, n]) => el("div", {}, [el("div", { class: "k" }, k), el("div", { class: "v" }, v), el("div", { class: "n" }, n)])));
  }

  function ribbon() {
    const mt = monthTotals(M.counts), ks = [...mt.keys()].sort(), cols = M.pre ? [{ pre: true, v: M.pre.acts }] : [], last = M.chapters[M.chapters.length - 1];
    let y = +ks[0].slice(0, 4), m = +ks[0].slice(5) - 1, gap = [];
    const flush = (k, v) => { if (gap.length >= 2) cols.push({ brk: gap.slice() }); else gap.forEach((g) => cols.push({ k: g, v: 0 })); gap = []; cols.push({ k, v }); };
    for (; `${y}-${String(m + 1).padStart(2, "0")}` <= ks[ks.length - 1]; m++) { if (m === 12) { m = 0; y++; } const k = `${y}-${String(m + 1).padStart(2, "0")}`, v = mt.get(k) ?? 0; v ? flush(k, v) : gap.push(k); }
    const W = 1060, H = 150, base = 112, unit = (W - 20) / cols.reduce((a, c) => a + (c.brk || c.pre ? 1.6 : 1), 0), mx = Math.max(...cols.map((c) => c.v || 0));
    const findM = new Map(); M.dated.forEach((d) => { const k = d.day.slice(0, 7); findM.set(k, [...(findM.get(k) ?? []), d]); });
    const now = last ? last.a.slice(0, 7) : "9999", kids = [];
    let x = 10, lastY = "";
    for (const c of cols) {
      const w = (c.brk || c.pre ? 1.6 : 1) * unit;
      if (c.pre) {
        const h = Math.max(2, Math.sqrt(c.v / mx) * (base - 30));
        kids.push(sv("rect", { x: x + 1, y: base - h, width: Math.max(2, w - 2), height: h, rx: 2, class: "rb-pre" }), sv("rect", { x, y: 20, width: w, height: base - 18, fill: "transparent", class: "hit", "data-t": `Before first use (${monthYear(M.firstUse.ms)})`, "data-r": JSON.stringify([[`${fmtN(c.v)} recorded acts on ${plural(M.pre.days, "day")}`, `${range(M.pre.first, M.pre.last)}`], ["First use taken from", M.firstUse.source]]) }));
      } else if (c.brk) {
        kids.push(sv("line", { x1: x + w / 2 - 3, x2: x + w / 2 - 7, y1: base - 14, y2: base + 2, class: "rb-break" }), sv("line", { x1: x + w / 2 + 5, x2: x + w / 2 + 1, y1: base - 14, y2: base + 2, class: "rb-break" }), sv("text", { x: x + w / 2, y: base - 20, "text-anchor": "middle", class: "rb-t" }, `${c.brk.length}mo`),
          sv("rect", { x, y: 20, width: w, height: base - 18, fill: "transparent", class: "hit", "data-t": `Quiet for ${c.brk.length} months`, "data-r": JSON.stringify([[`${monthName(c.brk[0])} – ${monthName(c.brk[c.brk.length - 1])}`, "nothing recorded"]]) }));
      } else {
        const h = c.v ? Math.max(2, Math.sqrt(c.v / mx) * (base - 30)) : 0, yr = c.k.slice(0, 4), fs = findM.get(c.k) ?? [];
        if (h) kids.push(sv("rect", { x: x + 1, y: base - h, width: Math.max(2, w - 2), height: h, rx: Math.min(2, w / 3), class: c.k >= now ? "rb-now" : "rb-old" }));
        fs.slice(0, 1).forEach((d) => kids.push(sv("rect", { x: x + w / 2 - 4, y: base - h - 12, width: 8, height: 8, rx: 1.5, transform: `rotate(45 ${x + w / 2} ${base - h - 8})`, style: `fill:var(--sev-${tierOf(d)})` })));
        kids.push(sv("rect", { x, y: 20, width: w, height: base - 18, fill: "transparent", class: "hit", "data-t": monthName(c.k), "data-r": JSON.stringify([[c.v ? `${fmtN(c.v)} recorded acts` : "nothing recorded", ""], ...(fs.length ? [[plural(fs.length, "dated finding"), ""]] : [])]) }));
        if (yr !== lastY) { kids.push(sv("line", { x1: x, x2: x, y1: base + 4, y2: base + 12, class: "rb-tick" }), sv("text", { x: x + 2, y: base + 26, class: "rb-yr" }, yr)); lastY = yr; }
      }
      x += w;
    }
    kids.push(sv("line", { x1: 10, x2: W - 10, y1: base + .5, y2: base + .5, class: "rb-axis" }));
    const svg = sv("svg", { viewBox: `0 0 ${W} ${H}`, width: "100%", role: "img", "aria-label": "Recorded activity per month" }, kids);
    tip.bind(svg, ".hit", (t) => ({ title: t.dataset.t, rows: JSON.parse(t.dataset.r) }));
    return el("div", { class: "card story-card" }, [el("h3", { class: "story-h3" }, "When this machine was in use"), el("div", { class: "cs" }, "Recorded acts per month, on a square-root scale so quiet months stay visible. Runs of two or more empty months fold into a break."), el("div", { style: "margin-top:10px" }, svg),
      el("div", { class: "story-legend" }, [el("span", {}, [el("i", { class: "sw now" }), "current chapter"]), el("span", {}, [el("i", { class: "sw old" }), "earlier"]), ...(M.pre ? [el("span", {}, [el("i", { class: "sw pre" }), `dated before first use (${fmtN(M.pre.acts)} acts)`])] : []), el("span", {}, [el("i", { class: "dia", style: "background:var(--label-3)" }), "dated finding, in its severity colour"]), el("span", {}, "// quiet months folded")])]);
  }

  function draw() {
    const bl = st.order === "new" ? [...M.blocks].reverse() : M.blocks, nowA = M.chapters[M.chapters.length - 1]?.a, parts = [];
    bl.forEach((b, i) => {
      if (i) { const p = bl[i - 1], [lo, hi] = st.order === "new" ? [b.b, p.a] : [p.b, b.a], n = daysBetween(addDays(lo, 1), addDays(hi, -1)) + 1; if (n > 0) parts.push(el("div", { class: "story-gap" }, [el("span", {}, [el("b", {}, `Quiet for ${span(n)}`), ` · ${range(addDays(lo, 1), addDays(hi, -1))}`])])); }
      parts.push(b.sparse ? sparse(b) : chapter(b, b.a === nowA));
    });
    if (M.pre) { const row = el("div", { class: "story-sparse story-pre" }, [el("span", {}, [el("b", {}, `Before first use (${monthYear(M.firstUse.ms)})`), ` · ${plural(M.pre.days, "active day")}, ${plural(M.pre.acts, "act")}, ${range(M.pre.first, M.pre.last)}. Dated earlier than the ${M.firstUse.source}: copied-in files, build dates or altered timestamps.`])]); st.order === "new" ? parts.push(row) : parts.unshift(row); }
    seq.replaceChildren(...parts);
  }

  function sparse(b) {
    const open = st.sparse.has(b.a);
    return el("div", {}, [el("div", { class: "story-sparse" }, [el("span", {}, [el("b", {}, range(b.a, b.b)), ` · light use: ${plural(b.items.length, "short stretch", "short stretches")}, ${plural(b.days, "active day")}, ${plural(b.acts, "act")}`]),
      b.items.length > 1 ? el("button", { class: "btn ghost", "aria-expanded": String(open), onClick: () => { open ? st.sparse.delete(b.a) : st.sparse.add(b.a); draw(); } }, open ? "Hide the dates" : "Show the dates") : null]),
      open ? el("div", { class: "story-sparse-list" }, b.items.map((c) => `${range(c.a, c.b)} (${plural(c.acts, "act")})`).join(" · ")) : null]);
  }

  function chapter(c, isNow) {
    const open = st.open.has(c.a), line = `${plural(c.days, "active day")} of ${c.len} · ${plural(c.acts, "recorded act")} · busiest ${oneDate(c.busiest[0])} (${fmtN(c.busiest[1])})${c.web || c.search ? ` · ${fmtN(c.web)} sites visited, ${fmtN(c.search)} searches` : ""}`;
    const body = el("div", { class: "ch-body" });
    if (open) {
      body.append(c.key.length ? keyList(c.key) : el("div", { class: "cline dim" }, "No key acts. Browsing and file activity only."));
      if (isNow && M.days.size) body.append(...dayRows(c));
      if (c.len > MONTH_LADDER_DAYS) body.append(...ladder(c));
    }
    const head = el("button", { type: "button", class: "ch-head", "aria-expanded": String(open), onClick: () => { open ? st.open.delete(c.a) : st.open.add(c.a); draw(); } }, [
      el("div", { class: "ch-t" }, [el("span", { class: "d" }, range(c.a, c.b)), el("span", { class: "badge" }, isNow ? "ongoing at the scan" : span(c.len))]), el("div", { class: "cline" }, line), icon("chevron", "chev")]);
    return el("section", { class: `card story-card chap${open ? " open" : ""}`, "data-ch": c.a, "aria-label": range(c.a, c.b) }, [head, open ? body : null]);
  }

  function keyList(keys) {
    return el("ul", { class: "keys" }, keys.map((k) => {
      const inner = [el("span", { class: "t" }, stamp(k.t)), mark(k), el("span", { class: "x" }, [`${KN[k.kind]}: `, el("b", {}, cleanText(k.name)), k.n > 1 ? ` ×${k.n}` : ""]), el("span", { class: "src" }, k.src)];
      return el("li", {}, k.f ? el("button", { type: "button", class: "krow", onClick: () => findingSheet(app, k.f), "aria-label": `${cleanText(k.name)}. Open details.` }, inner) : el("div", { class: "krow" }, inner));
    }));
  }

  function ladder(c) {
    const by = new Map(); c.list.forEach(([k, n]) => { const mk = k.slice(0, 7), e = by.get(mk) ?? { mk, acts: 0, days: 0 }; e.acts += n; e.days++; by.set(mk, e); });
    const ms2 = [...by.values()].sort((a, b) => (st.order === "new" ? b.mk.localeCompare(a.mk) : a.mk.localeCompare(b.mk))), mx = Math.max(...ms2.map((m) => m.acts));
    const best = (mk) => M.all.filter((a) => a.day.startsWith(mk)).sort((a, b) => KORDER[a.kind] - KORDER[b.kind] || b.score - a.score || b.t - a.t)[0];
    return [el("div", { class: "sec" }, ["Month by month", el("small", {}, "Bar: recorded acts. Text: the month's most telling act.")]),
      el("div", { class: "months scroll" }, ms2.flatMap((m) => { const k = best(m.mk); return [el("div", { class: "ml" }, monthName(m.mk)), el("div", { class: "mbar" }, [el("i", { style: `width:${Math.max(3, Math.sqrt(m.acts / mx) * 100)}px` }), k ? el("span", {}, `${KN[k.kind]}: ${cleanText(k.name)}`) : null]), el("div", { class: "mv" }, `${fmtN(m.acts)} · ${m.days}d`)]; }))];
  }

  function dayRows(c) {
    const keys = [...M.days.keys()].sort(), lo = keys[0], hi = keys[keys.length - 1];
    const all = []; for (let k = hi; k >= lo; k = addDays(k, -1)) all.push(k);
    const shown = st.allDays ? all : all.slice(0, 14), W = 760, H = 26, out = [];
    shown.forEach((k) => {
      const r = M.days.get(k) ?? { s: [], tot: 0, top: "" }, marks = M.raw.filter((a) => a.day === k), g = sv("svg", { viewBox: `0 0 ${W} ${H}`, width: "100%", height: H, "aria-hidden": "true" });
      g.append(sv("rect", { x: 0, y: H / 2 - 1, width: W, height: 2, rx: 1, class: "dr-base" }), sv("rect", { x: 0, y: 3, width: 5 / 24 * W, height: H - 6, rx: 3, class: "dr-night" }));
      [0, 6, 12, 18, 24].forEach((h) => g.append(sv("line", { x1: h / 24 * W, x2: h / 24 * W, y1: 4, y2: H - 4, class: "dr-grid" })));
      r.s.forEach(([a, b]) => g.append(sv("rect", { x: a / 1440 * W, y: H / 2 - 5, width: Math.max(2, (b - a) / 1440 * W), height: 10, rx: 3, class: "dr-sess" })));
      marks.forEach((m) => g.append(sv("circle", { cx: m.m / 1440 * W, cy: H / 2, r: 4.5, class: "dr-mark hit", style: `fill:${KC[m.kind]}`, "data-t": `${hhmm(m.m)} · ${KN[m.kind]}`, "data-r": JSON.stringify([[cleanText(m.name), ""]]) })));
      tip.bind(g, ".hit", (t) => ({ title: t.dataset.t, rows: JSON.parse(t.dataset.r) }));
      out.push(el("div", { class: "dayrow" }, [el("div", { class: "dl" }, weekdayDate(k)), g, el("div", { class: "dr" }, r.tot ? [el("b", {}, fmtD(r.tot)), " on screen", el("br"), `mostly ${r.top || "unknown"}`] : [el("span", { class: "dim" }, "no screen use recorded")])]));
      episodes(marks).forEach((e) => out.push(el("div", { class: "dayrow ep" }, [el("span"), el("div", { class: "epl" }, [el("span", { class: "t" }, `${hhmm(e.m0)}–${hhmm(e.m1)}`), el("span", {}, [el("b", {}, cleanText(e.title)), ` · ${e.verbs.join(", ")}`])])])));
    });
    const axis = el("div", { class: "dayrow axis" }, [el("span"), el("div", {}, ["00:00", "06:00", "12:00", "18:00", "24:00"].map((t) => el("span", {}, t))), el("span")]);
    return [el("div", { class: "sec" }, ["Last four weeks, day by day", el("small", {}, "Grey: screen sessions. Dots: key acts. Shaded: 00:00 to 05:00.")]), axis, ...out,
      all.length > 14 ? el("button", { class: "btn ghost", style: "margin-top:8px", onClick: () => { st.allDays = !st.allDays; draw(); } }, st.allDays ? "Show fewer days" : `Show ${all.length - 14} earlier days (from ${oneDate(all[all.length - 1])})`) : null];
  }

  // ---- Investigation: chronology rail, selected event with stage stepper, entity rail ----
  function events() {
    const out = [], seenAct = new Set();
    for (const d of M.dated) out.push({ k: `f${d.f.id}`, t: d.t, kind: "Finding", title: cleanText(d.f.line), src: GROUP_NAME[d.f.group] ?? d.f.group, f: d.f, stage: d.f.stage });
    for (const f of und) out.push({ k: `f${f.id}`, t: null, kind: "Finding", title: cleanText(f.line), src: GROUP_NAME[f.group] ?? f.group, f, stage: f.stage });
    for (const c of M.chapters) for (const a of c.key) { if (a.kind === "Finding") continue; const k = `a${a.kind}|${a.t}|${a.name}`; if (seenAct.has(k)) continue; seenAct.add(k); out.push({ k, t: a.t, kind: a.kind, title: `${KN[a.kind]}: ${cleanText(a.name)}${a.n > 1 ? ` ×${a.n}` : ""}`, src: a.src, a, stage: ACT_STAGE[a.kind] }); }
    return out.sort((x, y) => (x.t == null) - (y.t == null) || (st.order === "new" ? (y.t ?? 0) - (x.t ?? 0) : (x.t ?? 0) - (y.t ?? 0)));
  }
  function srch(t) { app.go(`#/search/${encodeURIComponent(t)}`); }
  function entitiesOf(e, all) {
    const acct = [], files = [], hosts = [], devs = [], arts = new Map(), lk = [];
    if (e.f) {
      const f = e.f; f.accounts.filter((x) => !SYSTEM_ACCT.test(x)).forEach((x) => acct.push(x));
      for (const s of f.steps) {
        const it = cleanText(s.item ?? ""); if (s.module && s.sub_artifact) arts.set(`${s.module}|${s.sub_artifact}`, [s.module, s.sub_artifact]);
        if (!it) continue;
        if (IP.test(it) || (HOST.test(it) && !pathy(it.replace(/^https?:\/\//, "").split("/")[0]))) hosts.push(it); else if (DEV.test(s.sub_artifact ?? "")) devs.push(it); else if (pathy(it)) files.push(it);
      }
      const mine = new Set([...f.accounts.filter((x) => !SYSTEM_ACCT.test(x)), ...f.steps.map((s) => s.item).filter(Boolean)]);
      for (const o of all) if (o.f && o.f !== f && (o.f.accounts.some((x) => mine.has(x)) || o.f.steps.some((s) => s.item && mine.has(s.item)))) lk.push(o);
    } else if (e.a) { files.push(cleanText(e.a.name)); }
    const u = (x) => [...new Set(x)].slice(0, 8);
    return { acct: u(acct), files: u(files), hosts: u(hosts), devs: u(devs), arts: [...arts.values()].slice(0, 8), lk: lk.slice(0, 6) };
  }
  function drawInv() {
    const all = events(), grpCount = new Map(); all.forEach((e) => e.stage && grpCount.set(e.stage, (grpCount.get(e.stage) ?? 0) + 1));
    const list = st.stage ? all.filter((e) => e.stage === st.stage) : all;
    if (!all.length) { invView.replaceChildren(el("div", { class: "card flat" }, empty("No findings or key acts to chronicle. See the Chapters view for how the machine was used."))); return; }
    if (!st.sel || !all.some((e) => e.k === st.sel)) st.sel = (list[0] ?? all[0]).k;
    const cur = all.find((e) => e.k === st.sel);
    // left rail
    let lastDay = null;
    const rail = el("aside", { class: "dz-pane dz-rail", "aria-label": "Event chronology" }, [el("h3", {}, `Event chronology · ${fmtN(list.length)}`), ...list.flatMap((e) => {
      const dk = e.t == null ? "none" : dkey(e.t), head = dk !== lastDay ? (lastDay = dk, el("div", { class: "dz-day" }, e.t == null ? "No time recorded" : oneDate(dk))) : null;
      const mk = e.kind === "Finding" ? el("span", { class: `sevdot ${e.f.tier}`, role: "img", "aria-label": e.f.tier }) : el("span", { class: "dot", style: `background:${KC[e.kind]}`, "aria-hidden": "true" });
      return [head, el("button", { type: "button", class: "dz-ev", "aria-pressed": String(e.k === st.sel), onClick: () => { st.sel = e.k; drawInv(); } }, [el("span", { class: "m" }, mk), el("span", { class: "tt" }, e.title),
        el("span", { class: "ss" }, [e.t == null ? null : hm(e.t), e.stage ? STAGE_NAME[e.stage] : null, e.src].filter(Boolean).join(" · "))])];
    })]);
    // centre
    const step = (g) => el("button", { type: "button", class: `dz-step${grpCount.get(g) ? " has" : ""}${cur.stage === g ? " on" : ""}`, "aria-pressed": String(st.stage === g), title: grpCount.get(g) ? `Show only ${STAGE_NAME[g]} events` : "No events at this stage", onClick: () => { st.stage = st.stage === g ? null : g; drawInv(); } }, [el("i", {}, String(grpCount.get(g) ?? 0)), el("b", {}, STAGE_NAME[g])]);
    const f = cur.f, kv = (rows) => el("dl", { class: "dz-kv" }, rows.filter(([, v]) => v != null && v !== "").flatMap(([k, v]) => [el("dt", {}, k), el("dd", {}, v)]));
    const sub = [f ? sevPill(f.tier) : null, el("span", {}, cur.t == null ? "no time recorded" : stamp(cur.t)), f ? el("span", { class: "dz-pill" }, `${f.completeness || "completeness not stated"}`) : null, cur.stage ? el("span", { class: "dz-pill" }, STAGES[cur.stage]?.[2] ?? cur.stage) : null];
    const main = [el("div", {}, [el("h2", { class: "dz-title" }, cur.title), el("div", { class: "dz-sub" }, sub)]),
      el("div", {}, [el("p", { class: "dz-sec" }, ["Stage in the sequence", el("small", {}, "Number = events at that stage. Click a stage to filter the chronology.")]), el("div", { class: "dz-steps", role: "group", "aria-label": "Stage" }, STAGE_ORDER.map(step))]),
      el("div", {}, [el("p", { class: "dz-sec" }, "Event summary"), f ? kv([["When", cur.t == null ? "no time recorded" : `${when(f.t0)}${f.t1 && f.t1 !== f.t0 ? ` to ${when(f.t1)}` : ""}`], ["Accounts", f.accounts.join(", ")], ["Kind", GROUP_NAME[f.group] ?? f.group], ["Rule", f.rule], ["How complete", f.completeness]]) : kv([["When", stamp(cur.t)], ["Act", KN[cur.kind]], ["Name", cleanText(cur.a.name)], ["Seen in", cur.src], ["Occurrences", cur.a.n > 1 ? fmtN(cur.a.n) : ""]])])];
    if (f?.steps.length) main.push(el("div", {}, [el("p", { class: "dz-sec" }, ["Chain of evidence", el("small", {}, plural(f.steps.length, "step"))]), el("div", { class: "dz-scroll" }, el("table", { class: "dz-tbl" }, [el("thead", {}, el("tr", {}, ["Time", "Step", "Item", "Source"].map((h) => el("th", {}, h)))),
      el("tbody", {}, f.steps.map((s) => el("tr", { class: "rw", tabindex: "0", onClick: () => app.go(subRoute(s.module, s.sub_artifact)), onKeydown: (ev) => { if (ev.key === "Enter") app.go(subRoute(s.module, s.sub_artifact)); } }, [el("td", { class: "c-w" }, s.ms == null ? "no time" : hm(s.ms)), el("td", {}, `${s.step}${s.record_count > 1 ? ` ×${s.record_count}` : ""}`), el("td", { class: "dim" }, cleanText(s.item ?? "")), el("td", { class: "c-w" }, s.sub_artifact ?? "")])))]))]));
    if (f?.evidence.length) main.push(el("div", {}, [el("p", { class: "dz-sec" }, "Evidence"), preBox(f.evidence.map(cleanText))]));
    if (f?.others.length) main.push(el("div", {}, [el("p", { class: "dz-sec" }, "Other explanations"), preBox(f.others.map(cleanText))]));
    if (f) main.push(el("div", { class: "flex gap2" }, [el("button", { type: "button", class: "btn primary", onClick: () => findingSheet(app, f) }, "Open details"), el("button", { type: "button", class: "btn", onClick: () => app.go(`#/correlation/${encodeURIComponent(f.id)}`) }, "Open on the Correlation page")]));
    // right rail
    const E = entitiesOf(cur, all), lnk = (label, fn, small) => el("button", { type: "button", class: "dz-link", onClick: fn }, [label, small ? el("small", {}, small) : null]);
    const grp = (t, items) => items.length ? [el("h4", {}, t), ...items] : [];
    const side = el("aside", { class: "dz-pane" }, [el("h3", {}, "What it touches"), el("div", { class: "dz-ent" }, [
      ...grp("User accounts", E.acct.map((x) => lnk(x, () => srch(x), "search every record"))), ...grp("Files and paths", E.files.map((x) => lnk(base(x) || x, () => srch(base(x) || x), x))),
      ...grp("Devices", E.devs.map((x) => lnk(x, () => srch(x)))), ...grp("Hosts and addresses", E.hosts.map((x) => lnk(x, () => srch(x)))),
      ...grp("Source artifacts", E.arts.map(([m, s]) => lnk(s, () => app.go(subRoute(m, s)), app.index.get(m) ? "open the table" : ""))),
      ...grp("Linked findings", E.lk.map((o) => lnk(o.title, () => { st.sel = o.k; drawInv(); }, o.src))),
      !(E.acct.length + E.files.length + E.devs.length + E.hosts.length + E.arts.length + E.lk.length) ? el("p", { class: "dz-empty" }, "Nothing else is named by this event.") : null])]);
    invView.replaceChildren(el("div", { class: "dz-split" }, [rail, el("section", { class: "dz-pane dz-main", "aria-label": "Selected event" }, main), side]));
  }

  function unplaced() {
    const why = (f) => { const subs = [...new Set(f.steps.map((s) => s.sub_artifact).filter(Boolean))]; return subs.length ? `${subs.slice(0, 3).join(", ")}: no act time recorded` : "no act time recorded"; };
    return el("div", { class: "card story-card" }, [el("div", { class: "cs", style: "margin:0 0 6px" }, "Findings whose records carry no act time. They belong to the story but cannot be put on a date."),
      el("ul", { class: "keys und" }, und.map((f) => el("li", {}, el("button", { type: "button", class: "krow", onClick: () => findingSheet(app, f) }, [el("span", { class: "dia", style: `background:var(--sev-${f.tier})`, "aria-hidden": "true" }), el("span", { class: "x" }, cleanText(f.line)), el("span", { class: "src" }, why(f))]))))]);
  }
}
