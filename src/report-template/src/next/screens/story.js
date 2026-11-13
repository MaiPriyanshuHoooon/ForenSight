// Story: how a machine was used, as chapters of use separated by quiet gaps, with the recent weeks day by day.
import { el, fmtN } from "../../modules/dom.js";
import { flowCard } from "../dash/flow.js";
import { GROUP_NAME } from "../../modules/correlation.js";
import { SEV_NAME, hm, when, dkey, ms } from "../../modules/insight-kit.js";
import { cleanText } from "../shell/text.js";
import { sheet, tip } from "../shell/kit.js";
import { icon, sv } from "../shell/icons.js";
import { pageHead, sectionH, empty, card, seg, plural, h4, kvRows, preBox } from "../shell/ui.js";
import { buildModel, range, span, oneDate, weekdayDate, daysBetween, addDays, monthName, monthTotals, episodes, MONTH_LADDER_DAYS } from "./story-model.js";
import "./top.css";
import "./story.css";

const KC = { Downloaded: "var(--cat-prod)", Deleted: "var(--cat-soc)", Installed: "var(--cat-dev)", USB: "var(--cat-brow)", FirstUse: "var(--cat-ent)" };
const KN = { Downloaded: "Downloaded", Deleted: "Moved to Trash", Installed: "App installed or updated", USB: "USB drive connected", FirstUse: "First use in the record", Finding: "Finding" };
const KORDER = { Finding: 0, FirstUse: 1, Deleted: 2, USB: 3, Installed: 4, Downloaded: 5 };
const fmtD = (s) => { const h = Math.floor(s / 3600), m = Math.round((s % 3600) / 60); return h ? `${h}h ${m}m` : `${m}m`; };
const hhmm = (m) => `${String(Math.floor(m / 60) % 24).padStart(2, "0")}:${String(Math.round(m) % 60).padStart(2, "0")}`;
const stamp = (t) => `${oneDate(dkey(t))}, ${hm(t)}`;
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
  const M = buildModel(facts, ref), st = { order: "new", open: new Set(), sparse: new Set(), allDays: false };
  if (M.chapters.length) st.open.add(M.chapters[M.chapters.length - 1].a); // only the current chapter starts open
  const seq = el("div", { class: "story-seq" }), und = M.undated;
  const orderSeg = seg([["new", "Newest first"], ["old", "Oldest first"]], () => st.order, (v) => { st.order = v; draw(); });
  host.appendChild(pageHead("Story", M.activeDays ? "How this machine was used, from its oldest dated record to the scan. Chapters break wherever nothing was recorded for more than 14 days." : "Dated acts and findings, placed on a timeline.", M.activeDays ? orderSeg : null));

  if (!M.activeDays && !M.dated.length) host.appendChild(card("Story", null, empty("The scan holds no dated activity for this machine. An empty story is a result, not a failure; see Correlation coverage for what was checked.")));
  else {
    if (M.activeDays) host.append(strip(), ribbon(), el("h2", { class: "story-h" }, "Chapters"), seq);
    draw();
  }
  if (und.length) host.append(el("h2", { class: "story-h" }, "Not placed in time"), unplaced());
  const flow = flowCard(app, facts);
  if (flow) host.append(el("div", { style: "height:var(--s6)" }), flow);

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
    const mt = monthTotals(M.counts), ks = [...mt.keys()].sort(), cols = [], last = M.chapters[M.chapters.length - 1];
    let y = +ks[0].slice(0, 4), m = +ks[0].slice(5) - 1, gap = [];
    const flush = (k, v) => { if (gap.length >= 2) cols.push({ brk: gap.slice() }); else gap.forEach((g) => cols.push({ k: g, v: 0 })); gap = []; cols.push({ k, v }); };
    for (; `${y}-${String(m + 1).padStart(2, "0")}` <= ks[ks.length - 1]; m++) { if (m === 12) { m = 0; y++; } const k = `${y}-${String(m + 1).padStart(2, "0")}`, v = mt.get(k) ?? 0; v ? flush(k, v) : gap.push(k); }
    const W = 1060, H = 150, base = 112, unit = (W - 20) / cols.reduce((a, c) => a + (c.brk ? 1.6 : 1), 0), mx = Math.max(...cols.map((c) => c.v || 0));
    const findM = new Map(); M.dated.forEach((d) => { const k = d.day.slice(0, 7); findM.set(k, [...(findM.get(k) ?? []), d]); });
    const now = last ? last.a.slice(0, 7) : "9999", kids = [];
    let x = 10, lastY = "";
    for (const c of cols) {
      const w = (c.brk ? 1.6 : 1) * unit;
      if (c.brk) {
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
      el("div", { class: "story-legend" }, [el("span", {}, [el("i", { class: "sw now" }), "current chapter"]), el("span", {}, [el("i", { class: "sw old" }), "earlier"]), el("span", {}, [el("i", { class: "dia", style: "background:var(--label-3)" }), "dated finding, in its severity colour"]), el("span", {}, "// quiet months folded")])]);
  }

  function draw() {
    const bl = st.order === "new" ? [...M.blocks].reverse() : M.blocks, nowA = M.chapters[M.chapters.length - 1]?.a, parts = [];
    bl.forEach((b, i) => {
      if (i) { const p = bl[i - 1], [lo, hi] = st.order === "new" ? [b.b, p.a] : [p.b, b.a], n = daysBetween(addDays(lo, 1), addDays(hi, -1)) + 1; if (n > 0) parts.push(el("div", { class: "story-gap" }, [el("span", {}, [el("b", {}, `Quiet for ${span(n)}`), ` · ${range(addDays(lo, 1), addDays(hi, -1))}`])])); }
      parts.push(b.sparse ? sparse(b) : chapter(b, b.a === nowA));
    });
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

  function unplaced() {
    const why = (f) => { const subs = [...new Set(f.steps.map((s) => s.sub_artifact).filter(Boolean))]; return subs.length ? `${subs.slice(0, 3).join(", ")}: no act time recorded` : "no act time recorded"; };
    return el("div", { class: "card story-card" }, [el("div", { class: "cs", style: "margin:0 0 6px" }, "Findings whose records carry no act time. They belong to the story but cannot be put on a date."),
      el("ul", { class: "keys und" }, und.map((f) => el("li", {}, el("button", { type: "button", class: "krow", onClick: () => findingSheet(app, f) }, [el("span", { class: "dia", style: `background:var(--sev-${f.tier})`, "aria-hidden": "true" }), el("span", { class: "x" }, cleanText(f.line)), el("span", { class: "src" }, why(f))]))))]);
  }
}
