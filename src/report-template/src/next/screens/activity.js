// Activity: what the person did, from the records only a person leaves (calendar, last 7 days, timeline, documents opened, programs run, USB sessions, cloud accounts).
import { el, fmtN } from "../../modules/dom.js";
import { buildPerson } from "../../modules/user-activity.js";
import { SYSTEM_ACCT, hm, dkey, dlabel, when, base } from "../../modules/insight-kit.js";
import { sheet, vizTools, tip as tipKit, sectionNav, activityCalendar } from "../shell/kit.js";
import { buildActivity } from "../../modules/correlation-activity.js";
import { buildStory } from "../../modules/insight-story.js";
import { CORRELATION_MODULE, parseFinding } from "../../modules/correlation.js";
import { buildProgramsPart } from "./parts/programs.js";
import "./top.css";
import { sv } from "../shell/icons.js";
import { cleanText } from "../shell/text.js";
import { inPlace, pageHead, sectionH, empty, card, chipRow, miniTable, plural, h4, kvRows, preBox } from "../shell/ui.js";

const DAY = 864e5;
const KINDS = ["Ran", "Opened", "Web", "USB", "Search", "Login", "Deleted"];
const RANGES = [["all", "All time", Infinity], ["d90", "Last 90 days", 90], ["d30", "Last 30 days", 30], ["d7", "Last 7 days", 7]];
// kind is told apart by a glyph and word, never by a categorical colour
const GLYPH = { Ran: "▶", Opened: "▤", Web: "◍", USB: "⏏", Search: "⌕", Login: "◉", Deleted: "✕" };
const kindTag = (k) => el("span", { class: "tag", style: "color:var(--tint-strong);min-width:78px;display:inline-flex;gap:6px" }, [el("span", { "aria-hidden": "true" }, GLYPH[k]), k]);

export async function mount(host, app, { args = [] } = {}) {
  host.append(pageHead("Activity", "What the person did on this machine."), el("div", { class: "card flat" }, el("p", { class: "t-subhead c-3" }, "Reading the records.")));
  let facts;
  try { facts = await app.allFacts(); } catch (e) { host.lastChild.replaceChildren(el("p", { class: "t-subhead c-2" }, `The records could not be read: ${e?.message ?? e}`)); return {}; }
  host.lastChild.remove();
  const P = buildPerson(facts);
  P.events.forEach((e) => { e.text = cleanText(e.text); });
  P.docs.forEach((d) => { d.path = cleanText(d.path); });
  if (P.empty) { host.appendChild(card("Activity", null, empty("No user-activity records are in this scan. That can mean the execution, browser and shortcut collectors did not run or found nothing; see Scan integrity for what ran."))); return {}; }
  const S = { acct: "all", kind: "all", range: "all", limit: 30 };
  const okA = (a) => S.acct === "all" || !a || a === S.acct;
  const inR = (t) => { const d = RANGES.find((r) => r[0] === S.range)[2]; return d === Infinity || (t != null && t <= P.ref && t >= P.ref - d * DAY); };
  const weekHost = el("div", {}), tlHost = el("div", {}), docHost = el("div", {}), usbHost = el("div", {}), cloudHost = el("div", {});
  const redraw = () => { S.limit = 30; week(); timeline(); docs(); usb(); calendar(); };

  const eventSheet = (e) => sheet.open({ title: e.text, sub: `${e.kind}, ${when(e.t)}`, body: [kvRows([["When", when(e.t)], ["What", e.text], ["Account", e.acct || "not recorded"]])] });
  function week() {
    const days = Array.from({ length: 7 }, (_, i) => dkey(P.ref - (6 - i) * DAY)), by = new Map(days.map((d) => [d, []]));
    P.events.filter((e) => okA(e.acct) && e.t <= P.ref).forEach((e) => by.get(dkey(e.t))?.push(e));
    const mx = Math.max(1, ...days.map((d) => by.get(d).length));
    weekHost.replaceChildren(el("div", { class: "strip", style: "height:120px;gap:10px" }, days.map((d) => { const ev = by.get(d);
      return el("button", { type: "button", class: "day", style: "width:auto;flex:1", "data-d": d, onClick: () => sheet.open({ title: dlabel(d), sub: plural(ev.length, "event"), body: ev.length ? el("div", { class: "rows" }, ev.slice(0, 120).map((e) => el("button", { class: "row", type: "button", style: "text-align:left;width:100%", onClick: () => eventSheet(e) }, [el("span", { class: "num t-footnote c-3", style: "width:44px" }, hm(e.t)), kindTag(e.kind), el("span", { class: "grow title", style: "font-weight:450" }, e.text)]))) : el("p", { class: "t-subhead c-3" }, "Nothing recorded on this day.") }) }, [el("b", {}, String(ev.length)), el("i", { style: `width:100%;max-width:56px;height:${Math.max(4, (ev.length / mx) * 56)}px` }), el("span", {}, dlabel(d).slice(0, 10))]); })));
  }
  tipKit.bind(weekHost, "[data-d]", (t) => { const d = t.dataset.d, ev = P.events.filter((e) => okA(e.acct) && dkey(e.t) === d); return { title: dlabel(d), rows: [["Events", String(ev.length)], ...KINDS.map((k) => [k, ev.filter((e) => e.kind === k).length || null])], note: "Click for the list" }; });

  function timeline() {
    const ev = P.events.filter((e) => (S.kind === "all" || e.kind === S.kind) && okA(e.acct) && inR(e.t) && e.t <= P.ref);
    if (!ev.length) return tlHost.replaceChildren(empty("No activity in this range."));
    let last = "";
    tlHost.replaceChildren(...ev.slice(0, S.limit).flatMap((e) => { const d = dkey(e.t), head = d !== last ? (last = d, [el("div", { class: "ghead", style: "margin-top:12px" }, el("h3", { class: "t-subhead w6" }, dlabel(d)))]) : [];
      return [...head, el("button", { type: "button", class: "row", style: "text-align:left;width:100%", onClick: () => eventSheet(e) }, [el("span", { class: "num t-footnote c-3", style: "width:44px;flex:none" }, hm(e.t)), kindTag(e.kind), el("span", { class: "grow title", style: "font-weight:450;white-space:normal" }, e.text), e.acct ? el("span", { class: "t-footnote c-3" }, e.acct) : null])]; }),
      el("p", { class: "note", style: "margin-top:10px" }, `${plural(ev.length, "event")}${ev.length > S.limit ? `; the newest ${fmtN(S.limit)} are shown` : ""}.`), ev.length > S.limit ? el("button", { class: "btn", onClick: () => { inPlace(() => { S.limit += 100; timeline(); }); } }, "Show 100 more") : null);
  }
  function docs() {
    const ds = P.docs.filter((d) => okA(d.acct) && inR(d.t));
    if (!P.docs.length) return docHost.replaceChildren(empty("No document-open records (shortcuts, Jump Lists, recent items) are in this scan."));
    const timed = ds.some((d) => d.t);
    const dirOf = (d) => d.path.slice(0, d.path.length - base(d.path).length).replace(/[\\/]+$/, "") || d.path;
    docHost.replaceChildren(!timed && ds.length ? el("p", { class: "note", style: "margin:0 0 12px" }, "None of these records carries a time, so there is no Last opened column.") : null, miniTable([
      { label: "Document", get: (d) => base(d.path).toLowerCase(), cell: (d) => el("b", { class: "w5", style: "word-break:break-word" }, base(d.path)) },
      ...(timed ? [{ label: "Last opened", get: (d) => d.t, cell: (d) => el("span", { style: "white-space:nowrap" }, d.t ? when(d.t) : "no time recorded") }] : []),
      { label: "Where", get: (d) => d.path, cell: (d) => el("span", { class: "mono t-footnote c-3 cellpath", title: d.path }, dirOf(d)) },
    ], ds, { page: 12, searchText: (d) => `${d.path} ${d.acct} ${d.src}`, empty: "No documents opened in this range.", onRow: (d) => sheet.open({ title: base(d.path), sub: "Document opened", body: [kvRows([["Path", d.path], ["Last opened", d.t ? when(d.t) : "no time recorded"], ["Account", d.acct], ["Source record", d.src], ["Volume", d.vol]])] }) }));
  }
  // USB time bars: one bar per device from first connection to last removal; zoom, reset and expand like every chart card
  let uz = null;
  function usbBars(list) {
    const timed = list.filter((u) => u.first);
    if (!timed.length) return null;
    const end = (u) => Math.max(u.removed ?? 0, u.last ?? 0, u.first), lo0 = Math.min(...timed.map((u) => u.first)) - 2 * DAY, hi0 = Math.max(...timed.map(end), lo0 + DAY) + 2 * DAY;
    const a = uz?.a ?? lo0, b = uz?.b ?? hi0, W = Math.max(600, (document.querySelector(".page")?.clientWidth ?? 1000) - 100), Lm = Math.min(220, W * 0.26), R = W - 14, rh = 30, X = (t) => Lm + ((t - a) / (b - a)) * (R - Lm);
    const kids = [];
    for (let i = 0; i <= 4; i++) { const t = a + ((b - a) * i) / 4; kids.push(sv("line", { class: "grid-line", x1: X(t), x2: X(t), y1: 18, y2: 24 + timed.length * rh }), sv("text", { x: X(t), y: 10, "text-anchor": "middle" }, dkey(t))); }
    timed.forEach((u, i) => { const y = 24 + i * rh, x0 = Math.max(Lm, X(u.first)), x1 = Math.min(R, Math.max(X(end(u)), x0 + 5));
      kids.push(sv("text", { x: 0, y: y + 15, style: "fill:var(--label-2);font-size:12px" }, u.dev.slice(0, Math.floor(Lm / 7))), sv("g", { "data-u": i, tabindex: "0", role: "button", style: "cursor:pointer" }, [sv("rect", { x: Lm, y: y + 2, width: R - Lm, height: 20, fill: "transparent" }), X(end(u)) >= Lm && X(u.first) <= R ? sv("rect", { x: x0, y: y + 5, width: Math.max(4, x1 - x0), height: 14, rx: 4, fill: "var(--cat-3)", "fill-opacity": ".85" }) : null,
        ...u.times.filter((t) => t >= a && t <= b).slice(0, 60).map((t) => sv("circle", { cx: X(t), cy: y + 12, r: 3, fill: "var(--label-1)" }))])); });
    const svg = sv("svg", { class: "chart", viewBox: `0 0 ${W} ${30 + timed.length * rh}`, role: "group", "aria-label": "USB connection sessions over time" }, kids);
    svg.addEventListener("click", (e) => { const u = timed[+e.target.closest("[data-u]")?.dataset.u]; if (u) usbSheet(u); });
    tipKit.bind(svg, "[data-u]", (g) => { const u = timed[+g.dataset.u]; return { title: u.dev, rows: [["Connections", u.count], ["First connected", when(u.first)], ["Last removed", u.removed ? when(u.removed) : "not recorded"], ["Capacity", u.cap]], note: "Click for the details. Dots are single connection times." }; });
    const lim = { lo: lo0, hi: hi0 };
    return { svg, lim };
  }
  const usbSheet = (u) => sheet.open({ title: u.dev, sub: "USB device", body: [kvRows([["Vendor", u.vendor], ["Product", u.product], ["Serial", u.serial], ["Capacity", u.cap], ["Mounted at", u.mount], ["Volume name", u.vol], ["Connections", u.count], ["First connected", u.first ? when(u.first) : "no time recorded"], ["Last removed", u.removed ? when(u.removed) : null]]), u.times.length ? h4("Every connection time") : null, u.times.length ? preBox(u.times.slice(0, 200).map((t) => when(t))) : null] });
  function usb() {
    if (!P.usb.length) return usbHost.replaceChildren(empty("No USB device history is in this scan."));
    const list = P.usb.filter((u) => !u.first || inR(u.last ?? u.first));
    const chart = usbBars(list);
    const tools = vizTools({
      zin: () => { if (!chart) return; const a = uz?.a ?? chart.lim.lo, b = uz?.b ?? chart.lim.hi, c = (a + b) / 2, hw = (b - a) / 4; uz = { a: c - hw, b: c + hw }; usb(); },
      zout: () => { if (!chart) return; const a = uz?.a ?? chart.lim.lo, b = uz?.b ?? chart.lim.hi, c = (a + b) / 2, hw = b - a; uz = { a: Math.max(chart.lim.lo, c - hw), b: Math.min(chart.lim.hi, c + hw) }; usb(); },
      reset: () => { uz = null; usb(); }, expand: () => tools.node.closest(".card-like").classList.toggle("viz-expanded") });
    const conn = list.some((u) => u.count), rem = list.some((u) => u.removed), dropped = [conn ? null : "Connections", rem ? null : "Last removed"].filter(Boolean);
    usbHost.replaceChildren(el("div", { class: "card card-like" }, [chart ? el("div", { style: "margin-bottom:16px" }, [el("div", { class: "flex between", style: "margin-bottom:8px" }, [el("span", { class: "t-subhead c-2" }, "When each device was connected"), tools.node]), chart.svg]) : el("p", { class: "note", style: "margin-bottom:12px" }, "None of these devices has a connection time."), miniTable([
      { label: "Device", get: (u) => u.dev.toLowerCase(), cell: (u) => el("b", { class: "w5" }, u.dev) },
      { label: "First connected", get: (u) => u.first, cell: (u) => (u.first ? when(u.first) : "no time recorded") },
      ...(rem ? [{ label: "Last removed", get: (u) => u.removed, cell: (u) => (u.removed ? when(u.removed) : "—") }] : []),
      ...(conn ? [{ label: "Connections", num: true, get: (u) => u.count, cell: (u) => fmtN(u.count) }] : []),
      { label: "Capacity", get: (u) => u.cap ?? "", cell: (u) => el("span", { style: "white-space:nowrap" }, u.cap ?? "—") },
    ], list, { page: 10, empty: "No USB device in this range.", onRow: (u) => sheet.open({ title: u.dev, sub: "USB device", body: [kvRows([["Vendor", u.vendor], ["Product", u.product], ["Serial", u.serial], ["Capacity", u.cap], ["Mounted at", u.mount], ["Volume name", u.vol], ["Connections", u.count], ["First connected", u.first ? when(u.first) : "no time recorded"], ["Last removed", u.removed ? when(u.removed) : null]]), P.usb.length && u.times.length ? h4("Every connection time") : null, u.times.length ? preBox(u.times.slice(0, 200).map((t) => when(t))) : null] }) }), dropped.length ? el("p", { class: "note", style: "margin:12px 0 0" }, `${dropped.join(" and ")} left out: ${dropped.length > 1 ? "they are" : "it is"} empty on every row.`) : null]));
  }
  cloudHost.replaceChildren(P.cloud.length ? el("div", { class: "rows" }, P.cloud.map((x) => el("button", { type: "button", class: "row", style: "text-align:left;width:100%", onClick: () => sheet.open({ title: x.app ?? x.provider ?? "Cloud", sub: "Cloud sync", body: [kvRows(Object.entries(x).filter(([, v]) => v != null && v !== "" && v !== "None").slice(0, 16))] }) }, [el("span", { class: "grow" }, [el("span", { class: "title", style: "display:block" }, x.app ?? x.provider ?? "Cloud service"), el("span", { class: "meta", style: "display:block" }, x.path ?? x.cloud_root ?? x.record_type ?? "")])]))) : empty("No cloud-sync records are in this scan."));

  const acctSel = P.accounts.length > 1 ? el("select", { class: "theme-pick", "aria-label": "Account", onChange: (e) => { S.acct = e.target.value; redraw(); } }, [["all", "All accounts"], ...P.accounts.map((a) => [a, a])].map(([v, t]) => el("option", { value: v }, t))) : null;
  // calendar counts per local day with the quarter-hour split, from the engine's Activity Day facts
  const cal = { model: buildActivity(facts.filter((f) => f.ModuleId === "analyzers.correlation" && f.SubArtifact === "Activity Day")) };
  const calData = () => {
    const days = new Map(), q = new Map();
    for (const b of cal.model.buckets) {
      if (S.acct !== "all" && b.acct.toLowerCase() !== S.acct.toLowerCase()) continue;
      const d = new Date(Math.floor(b.lt / DAY) * DAY).toISOString().slice(0, 10), i = Math.floor((((b.lt % DAY) + DAY) % DAY) / 9e5);
      days.set(d, (days.get(d) ?? 0) + b.n);
      if (!q.has(d)) q.set(d, new Array(96).fill(0));
      q.get(d)[i] += b.n;
    }
    return { days, q };
  };
  const calHost = el("div", {});
  // calendar extras: the worst finding tier per day, the acts of the day by kind, and a day panel that leads to Story
  const RANKT = { low: 0, medium: 1, high: 2, critical: 3 }, fins = buildStory(facts).filter((f) => f.t0 != null), finBy = new Map();
  fins.forEach((f) => { const k = dkey(f.t0); (finBy.get(k) ?? finBy.set(k, []).get(k)).push(f); });
  const calendar = () => {
    const { days, q } = calData(), evBy = new Map();
    P.events.filter((e) => okA(e.acct)).forEach((e) => { const k = dkey(e.t); (evBy.get(k) ?? evBy.set(k, []).get(k)).push(e); });
    const kinds = (d) => KINDS.map((k) => [k, (evBy.get(d) ?? []).filter((e) => e.kind === k).length]).filter(([, n]) => n);
    const ring = (d) => finBy.get(d)?.reduce((t, f) => (RANKT[f.tier] > RANKT[t] ? f.tier : t), "low") ?? null;
    const panel = (day) => {
      const ev = (evBy.get(day) ?? []).slice().sort((a, b) => a.t - b.t), fl = finBy.get(day) ?? [];
      if (!ev.length && !fl.length) return null;
      let lim = 8; const list = el("div", { class: "acal-acts rows" });
      const paint = () => list.replaceChildren(...ev.slice(0, lim).map((e) => el("button", { type: "button", class: "row", style: "text-align:left;width:100%", onClick: () => eventSheet(e) }, [el("span", { class: "num t-footnote c-3", style: "width:44px;flex:none" }, hm(e.t)), kindTag(e.kind), el("span", { class: "grow title oneline", style: "font-weight:450" }, e.text)])), ev.length > lim ? el("button", { type: "button", class: "btn ghost", onClick: () => { lim += 40; paint(); } }, `Show ${fmtN(Math.min(40, ev.length - lim))} more of ${fmtN(ev.length - lim)}`) : null);
      paint();
      return el("div", { class: "acal-day" }, [
        kinds(day).length ? el("div", { class: "acal-kinds" }, kinds(day).map(([k, n]) => el("span", { class: "chip" }, [el("span", { "aria-hidden": "true" }, GLYPH[k]), k, el("b", { class: "num" }, String(n))]))) : null,
        fl.length ? el("div", { class: "rows" }, fl.map((f) => el("button", { type: "button", class: "row", style: "text-align:left;width:100%", onClick: () => app.go(`#/correlation/${encodeURIComponent(f.id)}`) }, [el("span", { class: `sevdot ${f.tier}`, role: "img", "aria-label": f.tier }), el("span", { class: "grow title", style: "font-weight:560" }, cleanText(f.line)), el("span", { class: "num t-footnote c-3" }, hm(f.t0))]))) : null,
        list, fl.length ? el("div", {}, el("button", { type: "button", class: "btn", onClick: () => app.go(`#/story/${day}`) }, "Open this day in Story")) : null]);
    };
    const tip = (d, n) => [["Recorded acts", n ? fmtN(n) : "none"], ...kinds(d).map(([k, c]) => [k, String(c)]), ...(finBy.has(d) ? [[plural(finBy.get(d).length, "finding"), "", ring(d)]] : [])];
    calHost.replaceChildren(days.size ? activityCalendar(days, { label: "Dated acts per day", quarter: (d) => q.get(d) ?? null, ring, panel, tip }) : empty("No dated acts were counted, so there is no calendar. That is not the same as an idle machine."));
  };
  const sect = (id, title, lead, body) => ({ id, label: title, el: el("section", { class: "sect wide", "aria-label": title }, [el("div", {}, [el("h2", {}, title), lead ? el("p", { class: "lead" }, lead) : null]), el("div", {}, body)]) });
  const byId = new Map(facts.filter((f) => f.ModuleId === CORRELATION_MODULE && f.SubArtifact === "Correlated Finding").map(parseFinding).map((f) => [f.id, f]));
  const progPart = buildProgramsPart({ facts, app, byId });
  const sections = [
    cal.model.buckets.length ? sect("calendar", "Activity calendar", null, el("div", { class: "card" }, calHost), true) : null,
    sect("week", "Last 7 days", `Up to ${dlabel(dkey(P.ref))}.`, el("div", { class: "card" }, weekHost)),
    sect("timeline", "Timeline", "Newest first.", el("div", { class: "card" }, [el("div", { style: "margin-bottom:12px" }, chipRow([["all", "All kinds"], ...KINDS.filter((k) => P.events.some((e) => e.kind === k)).map((k) => [k, k, P.events.filter((e) => e.kind === k).length])], () => S.kind, (v) => { S.kind = v; timeline(); })), el("div", { class: "rows-scroll tl-scroll", tabindex: "0", "aria-label": "Timeline, scrollable" }, tlHost)])),
    P.docs.length ? sect("documents", "Documents", "Opened, from shortcuts and recent items.", el("div", { class: "card" }, docHost)) : null,
    progPart.count ? sect("programs", "Programs", "Seen running, or set to run.", el("div", { class: "card" }, progPart.node)) : null,
    P.usb.length ? sect("usb", "USB devices", "Every device with connection history.", usbHost) : null,
    P.cloud.length ? sect("cloud", "Cloud", "Sync services found.", el("div", { class: "card" }, cloudHost)) : null,
  ].filter(Boolean);
  host.append(el("div", { class: "filters" }, [chipRow(RANGES.map(([v, t]) => [v, t]), () => S.range, (v) => { S.range = v; redraw(); }), acctSel]), sectionNav(sections));
  redraw(); calendar();
  if (args[0]) setTimeout(() => document.getElementById(args[0])?.scrollIntoView(), 60);
  void SYSTEM_ACCT;
  return {};
}
