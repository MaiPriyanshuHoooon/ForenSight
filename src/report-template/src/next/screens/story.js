// Story: a strip of active days, a zoomable lane chart, and up to three computed chapters that frame it; then where files went.
import { el, fmtN, displayZoneName } from "../../modules/dom.js";
import { buildStory, STAGES } from "../../modules/insight-story.js";
import { buildPerson } from "../../modules/user-activity.js";
import { flowCard } from "../dash/flow.js";
import { vizCard } from "../dash/charts.js";
import { GROUP_NAME } from "../../modules/correlation.js";
import { toLocal } from "../../modules/correlation-ui.js";
import { SYSTEM_ACCT, SEV_NAME, hm, dkey, dlabel, when } from "../../modules/insight-kit.js";
import { cleanText } from "../shell/text.js";
import { sheet, tip } from "../shell/kit.js";
import { icon, sv } from "../shell/icons.js";
import { pageHead, sectionH, empty, card, seg, plural, h4, kvRows, preBox } from "../shell/ui.js";
import "./top.css";

const RANK = { low: 0, medium: 1, high: 2, critical: 3 }, DAY = 864e5, H = 3600e3;
const LANES = ["Arrived", "Opened", "Ran", "Persisted", "Connected", "Hid", "Account", "Moved"];
const NOUN = { Persisted: ["thing set to survive a reboot", "things set to survive a reboot"], Ran: ["program ran", "programs ran"], Arrived: ["file arrived", "files arrived"], Opened: ["flagged file opened", "flagged files opened"], Connected: ["connection of interest", "connections of interest"], Hid: ["attempt to hide or clear traces", "attempts to hide or clear traces"], Account: ["account event", "account events"], Moved: ["data move", "data moves"] };
const STEPS = [1e3, 5e3, 10e3, 30e3, 60e3, 120e3, 300e3, 600e3, 1800e3, H, 2 * H, 6 * H, 12 * H, DAY, 2 * DAY, 7 * DAY, 30 * DAY, 91 * DAY, 365 * DAY];
const dm = (t) => dlabel(dkey(t)).slice(4, 10), dmy = (t) => dlabel(dkey(t)).slice(4);
const stamp = (t) => `${dmy(t)} ${hm(t)}`;
const utc = (t) => new Date(t).toISOString().slice(11, 16);

/** A short gap is a thin spacer; a long one is a break marker that names the stretch in whole weeks, months or years, never a day count. */
function gapNode(d) {
  if (d < 1) return null;
  if (d < 7) return el("div", { class: "gapsm", title: `${plural(d, "day")} with nothing recorded`, "aria-hidden": "true" });
  const m = d / 30.44, y = d / 365.25;
  const txt = d < 60 ? plural(Math.round(d / 7), "week") : d < 730 ? plural(Math.round(m), "month") : `${(Math.round(y * 10) / 10).toString()} years`;
  return el("div", { class: "gapmark", role: "separator", title: `${plural(d, "day")} between these two days` }, [el("i", { "aria-hidden": "true" }), el("span", {}, `${txt} with nothing recorded`)]);
}

/** Splits dated findings at the largest quiet gaps into at most three chapters (fewer when there are few findings). */
export function chaptersOf(list, minSz = 1) {
  const ev = list.filter((f) => f.t0 != null).sort((a, b) => a.t0 - b.t0), n = ev.length;
  if (!n) return [];
  const want = n >= 12 ? 3 : n >= 6 ? 2 : 1;
  // a cut must leave every chapter at least minSz events long (set when acts are added), so one stray old event is not a chapter of its own
  const cand = ev.slice(1).map((f, i) => ({ i: i + 1, g: f.t0 - ev[i].t0 })).filter((x) => x.g >= 10 * 60e3).sort((a, b) => b.g - a.g || a.i - b.i), picked = [];
  for (const x of cand) { if (picked.length >= want - 1) break; const cs = [0, ...picked, n, x.i].sort((p, q) => p - q); if (cs.slice(1).every((c, k) => c - cs[k] >= minSz)) picked.push(x.i); }
  const gaps = picked.sort((a, b) => a - b);
  const cuts = [0, ...gaps, n];
  return cuts.slice(1).map((c, k) => ev.slice(cuts[k], c));
}

const ACT_NOUN = { Ran: ["program ran", "programs ran"], Opened: ["file opened", "files opened"], Web: ["download", "downloads"], USB: ["USB event", "USB events"], Login: ["sign-in", "sign-ins"], Deleted: ["file deleted", "files deleted"] };
const ACT_STAGE = { Ran: "Ran", Opened: "Opened", Web: "Arrived", USB: "Moved", Login: "Account", Deleted: "Hid" };
const ACT_CAP = { Ran: 20, Opened: 20, Web: 25, USB: 30, Login: 15, Deleted: 15 };
const ACT_VERB = { Ran: "Ran ", Opened: "Opened ", Deleted: "Deleted ", Web: "", USB: "", Login: "" };
const top1 = (m) => [...m].sort((a, b) => b[1] - a[1])[0];

/** Dated acts a person performed (downloads, runs, opens, USB, sign-ins, deletions), newest first per kind and capped, shaped like a finding so Story can lay them out. */
function actsOf(facts) {
  const n = {}, out = [];
  for (const e of buildPerson(facts).events) {
    if (!(e.kind in ACT_CAP) || e.t == null || (e.kind === "Web" && !/^Downloaded /.test(e.text))) continue;
    if ((n[e.kind] = (n[e.kind] ?? 0) + 1) > ACT_CAP[e.kind]) continue;
    const t = cleanText(e.text);
    out.push({ id: `act:${out.length}`, isAct: true, kind: e.kind, t0: e.t, t1: e.t, tier: "low", stage: ACT_STAGE[e.kind], line: `${ACT_VERB[e.kind]}${t}`.slice(0, 90), title: t, accounts: e.acct ? [e.acct] : [], steps: [], completeness: "", rule: "Recorded act", group: "Acts", evidence: [], others: [], low: false });
  }
  return out;
}

function chapterTitle(ev) {
  const fin = ev.filter((f) => !f.isAct), acts = ev.length - fin.length;
  if (!fin.length) { const by = new Map(); ev.forEach((f) => by.set(f.kind, (by.get(f.kind) ?? 0) + 1)); const [k, c] = top1(by); return `${fmtN(c)} ${ACT_NOUN[k][c === 1 ? 0 : 1]}${ev.length > c ? `, plus ${fmtN(ev.length - c)} more` : ""}`; }
  const by = new Map(); fin.forEach((f) => by.set(f.stage, (by.get(f.stage) ?? 0) + 1));
  const [stage, c] = top1(by), noun = NOUN[stage];
  const base = !noun ? `${plural(fin.length, "finding")} on ${dm(fin[0].t0)}` : c === fin.length ? `${fmtN(c)} ${noun[c === 1 ? 0 : 1]}` : `${fmtN(c)} ${noun[c === 1 ? 0 : 1]}, plus ${fmtN(fin.length - c)} more`;
  return acts ? `${base}, with ${plural(acts, "recorded act")}` : base;
}
function chapterLead(ev) {
  const top = [...ev].sort((a, b) => RANK[b.tier] - RANK[a.tier] || !!a.isAct - !!b.isAct || a.t0 - b.t0).slice(0, 2).map((f) => cleanText(f.line).replace(/\.$/, ""));
  return top.length > 1 ? `Includes ${top[0]} and ${top[1]}.` : `${top[0]}.`;
}

const lineTip = (f) => ({ title: f.line, rows: [f.isAct ? ["Kind", "Recorded act, not a finding"] : ["Severity", SEV_NAME[f.tier], f.tier], ["When", f.t0 == null ? "no time recorded" : `${when(f.t0)} (${utc(f.t0)} UTC)`], ["Accounts", f.accounts.join(", ") || "not recorded"], ...(f.isAct ? [] : [["Steps", plural(f.steps.length, "step")]])], note: "Click for the details" });

function actSheet(app, f) {
  sheet.open({ title: f.title, sub: `${f.kind}, a recorded act (not a finding)`, body: [kvRows([["When", when(f.t0)], ["What", f.title], ["Kind", f.kind], ["Account", f.accounts.join(", ")]]), el("p", { class: "t-subhead c-3" }, "A person did this. It is shown for context and carries no severity.")], foot: el("button", { class: "btn primary grow", onClick: () => { sheet.close(true); app.go("#/activity"); } }, "Open User activity") });
}
function findingSheet(app, f) {
  if (f.isAct) return actSheet(app, f);
  sheet.open({ title: cleanText(f.title), sub: `${SEV_NAME[f.tier]} · ${f.rule}`, body: [
    kvRows([["When", f.t0 == null ? "no time recorded" : `${when(f.t0)}${f.t1 && f.t1 !== f.t0 ? ` to ${when(f.t1)}` : ""}`], ["Accounts", f.accounts.join(", ") || "not recorded"], ["How complete", f.completeness], ["Kind", GROUP_NAME[f.group] ?? f.group]]),
    h4("Steps"),
    el("ol", { class: "steps" }, f.steps.map((s) => el("li", { class: "sig" }, [el("span", { class: "node" }), el("div", {}, [el("div", { class: "step-top" }, [el("b", { class: "t-body w6" }, `${s.step}${s.record_count > 1 ? ` ×${s.record_count}` : ""}`), el("span", { class: "t-footnote c-3 num" }, s.ms == null ? "no time" : hm(s.ms))]),
      s.item ? el("div", { class: "t-subhead c-2 mono", style: "word-break:break-all" }, cleanText(s.item)) : null, s.sub_artifact ? el("div", { class: "t-footnote c-3" }, s.sub_artifact) : null])]))),
    ...(f.evidence.length ? [h4("Evidence"), preBox(f.evidence.map(cleanText))] : []), ...(f.others.length ? [h4("Other explanations"), preBox(f.others.map(cleanText))] : []),
  ], foot: el("button", { class: "btn primary grow", onClick: () => { sheet.close(true); app.go(`#/correlation/${encodeURIComponent(f.id)}`); } }, "Open on the Correlation page") });
}

const row = (app, f, sel) => el("button", { type: "button", class: "frow story", "aria-label": `${cleanText(f.title)}, ${f.isAct ? "recorded act" : SEV_NAME[f.tier]}. Open details.`, onClick: () => { sel?.(); findingSheet(app, f); } }, [
  el("span", { class: "ftime", title: `${new Date(f.t0).toISOString().slice(0, 16).replace("T", " ")} UTC` }, [hm(f.t0), el("small", {}, dm(f.t0))]), el("span", { class: "gly" }, el("span", { class: `sevdot ${f.isAct ? "act" : f.tier}`, role: "img", "aria-label": f.isAct ? "recorded act" : f.tier })),
  el("span", { style: "min-width:0" }, [el("span", { class: "ftitle" }, cleanText(f.line)), el("span", { class: "fchain" }, f.isAct ? ["Recorded act · ", f.kind] : [f.stage, " · ", f.completeness || plural(f.steps.length, "step")])]),
  el("span", { class: "fact oneline" }, f.accounts.slice(0, 2).join(", ")), icon("chevron", "chev")]);

export async function mount(host, app, { args = [] } = {}) {
  host.append(pageHead("Story"), el("div", { class: "card flat" }, el("p", { class: "t-subhead c-3" }, "Reading the findings.")));
  let facts;
  try { facts = await app.allFacts(); } catch (e) { host.lastChild.replaceChildren(el("p", { class: "t-subhead c-2" }, `The findings could not be read: ${e?.message ?? e}`)); return {}; }
  host.replaceChildren();
  const allBuilt = buildStory(facts), fin = allBuilt.filter((f) => f.t0 != null);
  // few dated findings: add the dated acts a person performed, labelled as acts, so the timeline is never near-empty on a busy machine
  const acts = fin.length < 6 ? actsOf(facts) : [], all = [...fin, ...acts].sort((a, b) => a.t0 - b.t0);
  const undated = allBuilt.length - fin.length;
  const st = { actor: "all", r0: 0, r1: 0, chapter: null, more: new Set(), focus: null, only: false };
  const accts = [...all.reduce((m, f) => { f.accounts.filter((a) => !SYSTEM_ACCT.test(a)).forEach((a) => m.set(a, (m.get(a) ?? 0) + 1)); return m; }, new Map())].sort((a, b) => b[1] - a[1]).slice(0, 6);
  const vis = () => all.filter((f) => (st.actor === "all" || f.accounts.includes(st.actor)) && !(st.only && f.isAct));
  const head = pageHead("Story");
  host.appendChild(head);
  if (!all.length) { host.appendChild(card("Story", null, empty("The correlation engine found no dated linked activity on this machine. An empty story is a result, not a failure; see Correlation coverage for what it checked."))); }
  else build();
  const flow = flowCard(app, facts);
  if (flow) host.append(el("div", { style: "height:var(--s6)" }), flow);
  return {};

  function span(list, pad) { const a = Math.min(...list.map((f) => f.t0)), b = Math.max(...list.map((f) => f.t1 ?? f.t0)), p = Math.max(pad, (b - a) * 0.08); return [a - p, b + p]; }
  /** The tightest window that holds at least three events, so the first view shows something dense. */
  function busiest() {
    const t = all.map((f) => f.t0).sort((a, b) => a - b), need = Math.min(3, t.length);
    for (const w of [420e3, H, 6 * H, DAY]) {
      let best = [0, t[0]]; t.forEach((s) => { const n = t.filter((m) => m >= s && m < s + w).length; if (n > best[0]) best = [n, s]; });
      if (best[0] >= need) { const s0 = Math.floor(best[1] / 60e3) * 60e3; return [s0 - w * 0.02, s0 + w]; }
    }
    return span(all, 6 * H);
  }

  function build() {
    const def = busiest(); let W = 1100, expanded = false, sx = null, drag = false;
    st.r0 = def[0]; st.r1 = def[1];
    const stripHost = el("div", { class: "strip", role: "group", "aria-label": "Days with events" }), chapHost = el("div", { class: "stack gap5" }), actorHost = el("div", {}), count = el("span", { class: "aside" });
    const viz = vizCard({ title: "Timeline", sub: "", onZoom: (d) => { const c = (st.r0 + st.r1) / 2, h = d > 0 ? Math.max(5e3, (st.r1 - st.r0) / 4) : st.r1 - st.r0, e = span(all, 6 * H); let a = c - h, b = c + h; if (d < 0 && b - a > e[1] - e[0]) [a, b] = e; frame(a, b); },
      onReset: () => { st.chapter = null; frame(...def); chapHost.replaceChildren(...chapters()); }, onExpand: (on) => { expanded = on; lanes(); },
      legend: [el("span", {}, [el("i", { style: "width:9px;height:9px;background:var(--sev-critical);transform:rotate(45deg);border-radius:2px" }), "Critical"]), el("span", {}, [el("i", { class: "fill-high", style: "border-radius:50%" }), "High"]), el("span", {}, [el("i", { class: "fill-medium", style: "border-radius:50%" }), "Medium"]), el("span", {}, [el("i", { class: "fill-low", style: "border-radius:50%" }), "Low"]), acts.length ? el("span", {}, [sv("svg", { width: 12, height: 12, viewBox: "0 0 12 12", "aria-hidden": "true" }, sv("circle", { cx: 6, cy: 6, r: 4, fill: "none", stroke: "var(--tint)", "stroke-width": 2 })), "Act, not a finding"]) : null, el("span", { class: "c-3" }, "A number is several events close together. Drag across the lanes to zoom.")] });
    const svg = sv("svg", { class: "chart", role: "group", "aria-label": "Findings in lanes over time" });
    viz.body.appendChild(svg);
    const card1 = viz.card; card1.insertBefore(stripHost, viz.body);
    const frame = (a, b) => { st.r0 = a; st.r1 = b; lanes(); drawStrip(); };

    function lanes() {
      W = svg.clientWidth || W;
      const L0 = 100, R = 24, RH = expanded ? 58 : 46, TOPY = 54, list = vis().filter((f) => f.t0 >= st.r0 && f.t0 <= st.r1), X = (m) => L0 + (m - st.r0) / (st.r1 - st.r0) * (W - L0 - R);
      const shown = LANES.filter((l) => list.some((f) => f.stage === l)), none = LANES.filter((l) => !shown.includes(l) && vis().some((f) => f.stage === l));
      const step = STEPS.find((s) => (s / (st.r1 - st.r0)) * (W - L0 - R) >= 96) || STEPS[STEPS.length - 1], dayLabel = step >= 30 * DAY ? (m) => dmy(m).split(" ").slice(-2).join(" ") : dm, bodyH = Math.max(1, shown.length) * RH, off = toLocal(st.r0) - st.r0, kids = [];
      for (let lm = Math.ceil((st.r0 + off) / step) * step; lm - off <= st.r1; lm += step) { const m = lm - off, x = X(m); kids.push(sv("line", { class: "grid-line", x1: x, x2: x, y1: TOPY - 8, y2: TOPY + bodyH, "stroke-dasharray": "2 5" }), sv("text", { x, y: 16, "text-anchor": "middle", style: "fill:var(--label-2)" }, step >= DAY ? dayLabel(m) : hm(m))); }
      shown.forEach((ln, li) => {
        const y = TOPY + li * RH + RH / 2;
        kids.push(sv("line", { class: "grid-line", x1: L0, x2: W - R, y1: y, y2: y }), sv("text", { x: 0, y: y + 4, style: "fill:var(--label-2);font-size:12.5px" }, ln));
        const ev = list.filter((f) => f.stage === ln).sort((a, b) => a.t0 - b.t0), cl = [];
        ev.forEach((f) => { const c = cl[cl.length - 1]; if (c && X(f.t0) - X(c[c.length - 1].t0) <= 24) c.push(f); else cl.push([f]); });
        cl.forEach((c, k) => {
          const onlyActs = c.every((f) => f.isAct), x = X(c.reduce((a, f) => a + f.t0, 0) / c.length), top = c.reduce((t, f) => (!f.isAct && RANK[f.tier] > RANK[t] ? f.tier : t), "low"), col = onlyActs ? "var(--tint)" : `var(--sev-${top})`, selD = c.some((f) => f.id === st.focus), nextX = cl[k + 1] ? X(cl[k + 1][0].t0) : W;
          const txt = c.length === 1 ? cleanText(c[0].line) : "", fits = txt && nextX - x > txt.length * 6.4 + 30 && x + txt.length * 6.4 + 24 < W - 4;
          const shape = c.length > 1 ? [sv("circle", { cx: x, cy: y, r: 12, fill: onlyActs ? "var(--canvas)" : col, stroke: onlyActs ? col : "var(--canvas)", "stroke-width": onlyActs ? 2 : 2.5 }), sv("text", { x, y: y + 4, "text-anchor": "middle", style: `fill:${onlyActs ? "var(--label-1)" : "#1a1204"};font-weight:650;font-size:11.5px` }, String(c.length))]
            : onlyActs ? [sv("circle", { cx: x, cy: y, r: 6.5, fill: "var(--canvas)", stroke: col, "stroke-width": 2.5 })] : [top === "critical" ? sv("rect", { x: x - 7, y: y - 7, width: 14, height: 14, rx: 3, transform: `rotate(45 ${x} ${y})`, fill: col, stroke: "var(--canvas)", "stroke-width": 2 }) : sv("circle", { cx: x, cy: y, r: 7.5, fill: col, stroke: "var(--canvas)", "stroke-width": 2.5 })];
          kids.push(sv("g", { class: "ev", tabindex: "0", role: "button", "data-ids": c.map((f) => all.indexOf(f)).join(","), "aria-label": c.length > 1 ? `${c.length} events` : `${cleanText(c[0].title)}${c[0].isAct ? ", recorded act" : ""}`, style: "cursor:pointer" }, [selD ? sv("circle", { cx: x, cy: y, r: c.length > 1 ? 18 : 15, fill: "none", stroke: "var(--tint)", "stroke-width": 2 }) : null, sv("circle", { cx: x, cy: y, r: 20, fill: "transparent" }), ...shape, fits ? sv("text", { x: x + 14, y: y + 4, style: "fill:var(--label-1);font-size:12px" }, txt) : null]));
        });
      });
      const stubY = TOPY + bodyH + 20, outside = vis().length - list.length;
      if (none.length) kids.push(sv("text", { class: "lane-stub", x: 0, y: stubY }, `No events in this view: ${none.join(", ")}.`));
      kids.push(sv("text", { class: "lane-stub", x: W, y: stubY, "text-anchor": "end" }, `${plural(outside, "event")} outside this view`));
      const H2 = stubY + 12;
      svg.replaceChildren(...kids, sv("rect", { class: "sel-rect", id: "sel", y: TOPY - 8, height: bodyH + 8, width: 0, rx: 4 }));
      svg.setAttribute("viewBox", `0 0 ${W} ${H2}`); svg.setAttribute("height", H2); svg.dataset.l0 = L0; svg.dataset.r = R;
      viz.setSub(`${stamp(st.r0)} to ${stamp(st.r1)} (${displayZoneName()}). ${fmtN(list.length)} of ${fmtN(vis().length)} events in view.`);
      const ext = span(all, 6 * H);
      viz.tools.zin.disabled = st.r1 - st.r0 <= 10e3; viz.tools.zout.disabled = st.r1 - st.r0 >= ext[1] - ext[0]; viz.tools.reset.disabled = st.r0 === def[0] && st.r1 === def[1];
    }
    function drawStrip() {
      const days = new Map(); vis().forEach((f) => { const k = dkey(f.t0); (days.get(k) ?? days.set(k, []).get(k)).push(f); });
      const keys = [...days.keys()].sort(), mx = Math.max(1, ...keys.map((k) => days.get(k).length)), out = [];
      keys.forEach((k, i) => {
        if (i) out.push(gapNode(Math.round((Date.parse(k) - Date.parse(keys[i - 1])) / DAY) - 1));
        const n = days.get(k).length, ev = days.get(k), [a, b] = span(ev, 30e3), on = Math.abs(st.r0 - a) < 1 && Math.abs(st.r1 - b) < 1;
        out.push(el("button", { type: "button", class: "day", "data-day": k, "aria-pressed": String(on), "aria-label": `${dlabel(k).slice(4, 10)}, ${plural(n, "event")}. Show this day.`, onClick: () => { st.chapter = null; frame(a, b); chapHost.replaceChildren(...chapters()); } }, [el("b", {}, String(n)), el("i", { style: `height:${Math.max(6, n / mx * 48)}px` }), el("span", {}, dlabel(k).slice(4, 10))]));
      });
      stripHost.replaceChildren(...out.filter(Boolean));
    }
    function chapters() {
      const cs = chaptersOf(vis().filter((f) => !f.low).length ? vis().filter((f) => !f.low) : vis(), acts.length ? 3 : 1);
      count.textContent = `${fmtN(vis().length)} of ${fmtN(all.length)} events${acts.length ? ` (${plural(fin.length, "finding")}, ${plural(acts.length, "recorded act")})` : ""}${undated ? `. ${fmtN(undated)} more have no recorded time and are on Correlation` : ""}`;
      secTitle.textContent = cs.length ? `In ${["one", "two", "three"][cs.length - 1]} chapter${cs.length > 1 ? "s" : ""}` : "In chapters";
      return cs.map((ev, k) => {
        const a = ev[0].t0, b = ev[ev.length - 1].t0, when2 = dmy(a) === dmy(b) ? `${dmy(a)}, ${hm(a)} to ${hm(b)}` : `${dmy(a)} to ${dmy(b)}`, lim = st.more.has(k) ? ev.length : 5, shown = ev.slice(0, lim);
        return el("section", { class: `card chapter${st.chapter === k ? " on" : ""}`, "aria-label": chapterTitle(ev) }, [
          el("div", {}, [el("div", { class: "t-subhead c-3 num" }, when2), el("h3", { class: "t-title3", style: "margin:6px 0 10px" }, chapterTitle(ev)), el("p", { class: "t-subhead c-2 lead-p", style: "margin:0;line-height:20px" }, chapterLead(ev)),
            el("div", { class: "t-footnote c-3", style: "margin-top:14px" }, [`${plural(ev.length, "event")}. `, el("button", { class: "link", onClick: () => { st.chapter = k; frame(...span(ev, 20e3)); chapHost.replaceChildren(...chapters()); card1.scrollIntoView({ behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth", block: "start" }); } }, "Show on timeline")])]),
          el("div", {}, [...shown.map((f) => row(app, f, () => { st.focus = f.id; })), ev.length > lim ? el("div", { style: "padding:6px 8px" }, el("button", { class: "btn ghost", onClick: () => { st.more.add(k); chapHost.replaceChildren(...chapters()); } }, [`Show ${ev.length - lim} more`, icon("chevron")])) : null])]);
      });
    }
    function actors() {
      const opts = [["all", "Everyone", all.length], ...accts.map(([a, n]) => [a, a, n])];
      actorHost.replaceChildren(el("div", { class: "flex gap3", style: "flex-wrap:wrap;justify-content:flex-end" }, [
        accts.length >= 2 ? seg(opts.map(([v, t, n]) => [v, [t, " ", el("span", { class: "n" }, String(n))]]), () => st.actor, (v) => { st.actor = v; render(); }) : null,
        acts.length ? seg([["both", "Findings and acts"], ["f", "Findings only"]], () => (st.only ? "f" : "both"), (v) => { st.only = v === "f"; render(); }) : null].filter(Boolean)));
    }
    const secTitle = el("h2", {}, "In chapters");
    function render() { actors(); drawStrip(); lanes(); chapHost.replaceChildren(...chapters()); }

    head.appendChild(actorHost);
    host.append(card1, el("div", { class: "section-h" }, [secTitle, count]), chapHost);
    requestAnimationFrame(() => { render(); new ResizeObserver(() => { if (svg.clientWidth && Math.abs(svg.clientWidth - W) > 2) lanes(); }).observe(svg); });
    tip.bind(svg, ".ev", (t) => { const l = t.dataset.ids.split(",").map((i) => all[+i]); return l.length === 1 ? lineTip(l[0]) : { title: `${l.length} events close together`, rows: l.slice(0, 5).map((f) => [f.line, hm(f.t0), f.isAct ? undefined : f.tier]), note: "Click to expand" }; });
    svg.addEventListener("click", (e) => { const g = e.target.closest(".ev"); if (!g || drag) return; const l = g.dataset.ids.split(",").map((i) => all[+i]); if (l.length === 1) { st.focus = l[0].id; findingSheet(app, l[0]); } else frame(...span(l, 5e3)); });
    svg.addEventListener("keydown", (e) => { if (e.key === "Enter" && e.target.classList?.contains("ev")) e.target.dispatchEvent(new MouseEvent("click", { bubbles: true })); });
    const tx = (e) => { const r = svg.getBoundingClientRect(), L0 = +svg.dataset.l0, R = +svg.dataset.r; return Math.max(L0, Math.min(W - R, (e.clientX - r.left) / r.width * W)); };
    svg.addEventListener("pointerdown", (e) => { if (e.target.closest(".ev")) return; sx = tx(e); drag = false; svg.setPointerCapture(e.pointerId); });
    svg.addEventListener("pointermove", (e) => { if (sx == null) return; const x = tx(e); if (Math.abs(x - sx) > 6) drag = true; const s = svg.querySelector("#sel"); s.setAttribute("x", Math.min(sx, x)); s.setAttribute("width", Math.abs(x - sx)); tip.hide(); });
    svg.addEventListener("pointerup", () => { if (sx == null) return; const sel = svg.querySelector("#sel"), L0 = +svg.dataset.l0, R = +svg.dataset.r, px = +sel.getAttribute("x"), w = +sel.getAttribute("width"), t = (p) => st.r0 + (p - L0) / (W - L0 - R) * (st.r1 - st.r0); sx = null; if (w > 14) { st.chapter = null; frame(t(px), t(px + w)); chapHost.replaceChildren(...chapters()); } else sel.setAttribute("width", 0); setTimeout(() => (drag = false), 0); });
    // deep links: #/story/<YYYY-MM-DD> from the Dashboard chart, #/story/<finding id> (or #/story/f/<id>) from a drawer
    const fid = args[0] === "f" ? args[1] : args[0];
    const hit = fid && !/^\d{4}-\d\d-\d\d$/.test(fid) ? allBuilt.find((x) => x.id === fid) : null;
    if (hit) { st.focus = hit.id; if (hit.t0 != null) { st.r0 = hit.t0 - 3 * 60e3; st.r1 = hit.t0 + 3 * 60e3; } setTimeout(() => findingSheet(app, hit), 60); }
    else if (/^\d{4}-\d\d-\d\d$/.test(args[0] ?? "")) { const ev = all.filter((f) => dkey(f.t0) === args[0]); if (ev.length) [st.r0, st.r1] = span(ev, 30e3); }
  }
}
