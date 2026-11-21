// User Activity: recorded user activity (calendar, last 7 days, timeline, documents opened, programs run, USB sessions, cloud accounts).
import { el, fmtN } from "../../modules/dom.js";
import { buildPerson } from "../../modules/user-activity.js";
import { SYSTEM_ACCT, hm, dkey, dlabel, when, base } from "../../modules/insight-kit.js";
import { sheet, vizTools, tip as tipKit, sectionNav, activityCalendar, landOn } from "../shell/kit.js";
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
  host.append(pageHead("User Activity", "Activity recorded on this machine."), el("div", { class: "card flat" }, el("p", { class: "t-subhead c-3" }, "Loading user activity…")));
  let facts;
  try { facts = await app.allFacts(); } catch (e) { host.lastChild.replaceChildren(el("p", { class: "t-subhead c-2" }, `Unable to load user activity. ${e?.message ?? e}`)); return {}; }
  host.lastChild.remove();
  const P = buildPerson(facts);
  P.events.forEach((e) => { e.text = cleanText(e.text); });
  P.docs.forEach((d) => { d.path = cleanText(d.path); });
  if (P.empty) { host.appendChild(card("User Activity", null, empty("No user activity recorded."))); return {}; }
  const ts = P.events.map((e) => e.t).filter((t) => t && t <= P.ref), t0 = ts.length ? Math.min(...ts) : null, t1 = ts.length ? Math.max(...ts) : null;
  if (t0) host.querySelector(".page-head p").textContent = `${plural(P.events.length, "recorded event")}, ${dlabel(dkey(t0))} to ${dlabel(dkey(t1))}`;
  const S = { acct: "all", range: "all" };
  const okA = (a) => S.acct === "all" || !a || a === S.acct;
  const inR = (t) => { const d = RANGES.find((r) => r[0] === S.range)[2]; return d === Infinity || (t != null && t <= P.ref && t >= P.ref - d * DAY); };
  const docHost = el("div", {}), usbHost = el("div", {}), cloudHost = el("div", {});
  const redraw = () => { docs(); usb(); calendar(); };

  const eventSheet = (e) => sheet.push({ title: e.text, sub: `${e.kind}, ${when(e.t)}`, body: [kvRows([["When", when(e.t)], ["What", e.text], ["Account", e.acct || "Not recorded"]])] });
  function docs() {
    const ds = P.docs.filter((d) => okA(d.acct) && inR(d.t));
    if (!P.docs.length) return docHost.replaceChildren(empty("No documents opened recorded."));
    const timed = ds.some((d) => d.t);
    const dirOf = (d) => d.path.slice(0, d.path.length - base(d.path).length).replace(/[\\/]+$/, "") || d.path;
    docHost.replaceChildren(miniTable([
      { label: "Document", get: (d) => base(d.path).toLowerCase(), cell: (d) => el("b", { class: "w5", style: "word-break:break-word" }, base(d.path)) },
      ...(timed ? [{ label: "Last opened", get: (d) => d.t, cell: (d) => el("span", { style: "white-space:nowrap" }, d.t ? when(d.t) : "No time recorded") }] : []),
      { label: "Where", get: (d) => d.path, cell: (d) => el("span", { class: "mono t-footnote c-3 cellpath", title: d.path }, dirOf(d)) },
    ], ds, { page: 12, searchText: (d) => `${d.path} ${d.acct} ${d.src}`, empty: "No documents opened in this range.", onRow: (d) => sheet.open({ title: base(d.path), sub: "Document opened", body: [kvRows([["Path", d.path], ["Last opened", d.t ? when(d.t) : "No time recorded"], ["Account", d.acct], ["Source", d.src], ["Volume", d.vol]])] }) }));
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
    const svg = sv("svg", { class: "chart", viewBox: `0 0 ${W} ${30 + timed.length * rh}`, role: "group", "aria-label": "USB connections over time" }, kids);
    svg.addEventListener("click", (e) => { const u = timed[+e.target.closest("[data-u]")?.dataset.u]; if (u) usbSheet(u); });
    tipKit.bind(svg, "[data-u]", (g) => { const u = timed[+g.dataset.u]; return { title: u.dev, rows: [["Connections", u.count], ["First connected", when(u.first)], ["Last removed", u.removed ? when(u.removed) : "Not recorded"], ["Capacity", u.cap]], note: "Select for details. Dots are single connection times." }; });
    const lim = { lo: lo0, hi: hi0 };
    return { svg, lim };
  }
  const usbSheet = (u) => sheet.open({ title: u.dev, sub: "USB device", body: [kvRows([["Vendor", u.vendor], ["Product", u.product], ["Serial", u.serial], ["Capacity", u.cap], ["Mounted at", u.mount], ["Volume name", u.vol], ["Connections", u.count], ["First connected", u.first ? when(u.first) : "No time recorded"], ["Last removed", u.removed ? when(u.removed) : null]]), u.times.length ? h4("Every Connection Time") : null, u.times.length ? preBox(u.times.slice(0, 200).map((t) => when(t))) : null] });
  let xs = null; const offX = () => { xs?.remove(); xs = null; };
  function usb() {
    offX();
    if (!P.usb.length) return usbHost.replaceChildren(empty("No USB device history recorded."));
    const list = P.usb.filter((u) => !u.first || inR(u.last ?? u.first));
    const chart = usbBars(list);
    const tools = vizTools({
      zin: () => { if (!chart) return; const a = uz?.a ?? chart.lim.lo, b = uz?.b ?? chart.lim.hi, c = (a + b) / 2, hw = (b - a) / 4; uz = { a: c - hw, b: c + hw }; usb(); },
      zout: () => { if (!chart) return; const a = uz?.a ?? chart.lim.lo, b = uz?.b ?? chart.lim.hi, c = (a + b) / 2, hw = b - a; uz = { a: Math.max(chart.lim.lo, c - hw), b: Math.min(chart.lim.hi, c + hw) }; usb(); },
      reset: () => { uz = null; usb(); }, expand: () => { const c = tools.node.closest(".card-like"), on = c.classList.toggle("viz-expanded"); offX(); if (on) { xs = el("div", { class: "scrim in", style: "z-index:49", onClick: () => { c.classList.remove("viz-expanded"); offX(); } }); document.body.append(xs); } } });   // a click outside the expanded card closes it
    const conn = list.some((u) => u.count), rem = list.some((u) => u.removed);
    usbHost.replaceChildren(el("div", { class: "card card-like" }, [chart ? el("div", { style: "margin-bottom:16px" }, [el("div", { class: "flex between", style: "margin-bottom:8px" }, [el("span", { class: "t-subhead c-2" }, "When Each Device Was Connected"), tools.node]), chart.svg]) : el("p", { class: "note", style: "margin-bottom:12px" }, "No connection time recorded for these devices."), miniTable([
      { label: "Device", get: (u) => u.dev.toLowerCase(), cell: (u) => el("b", { class: "w5" }, u.dev) },
      { label: "First connected", get: (u) => u.first, cell: (u) => (u.first ? when(u.first) : "No time recorded") },
      ...(rem ? [{ label: "Last removed", get: (u) => u.removed, cell: (u) => (u.removed ? when(u.removed) : "—") }] : []),
      ...(conn ? [{ label: "Connections", num: true, get: (u) => u.count, cell: (u) => fmtN(u.count) }] : []),
      { label: "Capacity", get: (u) => u.cap ?? "", cell: (u) => el("span", { style: "white-space:nowrap" }, u.cap ?? "—") },
    ], list, { page: 10, empty: "No USB devices in this range.", onRow: usbSheet })]));
  }
  const acctOf = (x) => (String(x.path ?? x.cloud_root ?? "").match(/[\\/]Users[\\/]([^\\/]+)|[\\/]home[\\/]([^\\/]+)/i) ?? []).slice(1).find(Boolean) ?? "";
  cloudHost.replaceChildren(P.cloud.length ? el("div", { class: "rows" }, P.cloud.map((x) => el("button", { type: "button", class: "row", style: "text-align:left;width:100%", onClick: () => sheet.open({ title: x.app ?? x.provider ?? "Cloud", sub: "Cloud sync", body: [kvRows(Object.entries(x).filter(([, v]) => v != null && v !== "" && v !== "None").slice(0, 16))] }) }, [el("span", { class: "grow" }, [el("span", { class: "title", style: "display:block" }, `${x.app ?? x.provider ?? "Cloud service"}${acctOf(x) ? ` — ${acctOf(x)}` : ""}`), el("span", { class: "meta", style: "display:block" }, x.path ?? x.cloud_root ?? x.record_type ?? "")])]))) : empty("No cloud-sync records recorded."));

  const acctSel = P.accounts.length > 1 ? el("select", { class: "theme-pick", "aria-label": "Account", onChange: (e) => { S.acct = e.target.value; redraw(); } }, [["all", "All Accounts"], ...P.accounts.map((a) => [a, a])].map(([v, t]) => el("option", { value: v }, t))) : null;
  // calendar counts per local day with the quarter-hour split, from the engine's Activity Day facts
  const cal = { model: buildActivity(facts.filter((f) => f.ModuleId === "analyzers.correlation" && f.SubArtifact === "Activity Day")) };
  const calData = () => {
    const days = new Map(), q = new Map();
    for (const e of P.events) {
      if (!okA(e.acct) || e.t > P.ref) continue;
      const d = dkey(e.t), [h, m] = hm(e.t).split(":").map(Number), i = h * 4 + Math.floor(m / 15);
      days.set(d, (days.get(d) ?? 0) + 1);
      if (!q.has(d)) q.set(d, new Array(96).fill(0));
      q.get(d)[i]++;
    }
    return { days, q };
  };
  const calHost = el("div", {});
  // calendar extras: the highest severity per day, the events of the day by kind, and a day panel that leads to the Timeline
  const RANKT = { low: 0, medium: 1, high: 2, critical: 3 }, fins = buildStory(facts).filter((f) => f.t0 != null), finBy = new Map();
  fins.forEach((f) => { const k = dkey(f.t0); (finBy.get(k) ?? finBy.set(k, []).get(k)).push(f); });
  // the shared calendar strip says "acts" and has no axis title or hour tips; one observer fixes the wording here
  const polish = () => {
    calHost.querySelectorAll(".acal-qh .c-3").forEach((x) => { if (/ acts$/.test(x.textContent)) x.textContent = x.textContent.replace(/ acts$/, " events"); });
    calHost.querySelectorAll(".acal-q i").forEach((b, i) => { const n = b.title.split(" · ")[1]; if (n != null && !b.title.includes("–")) { const h = String(i >> 2).padStart(2, "0"), m = (i & 3) * 15; b.title = `${h}:${String(m).padStart(2, "0")}–${h}:${String(m + 14).padStart(2, "0")} · ${plural(+n, "event")}`; } });
    calHost.querySelectorAll(".acal-qa").forEach((a) => { if (!a.nextElementSibling?.classList.contains("acal-axis")) a.after(el("div", { class: "acal-axis t-footnote c-3", style: "text-align:center;margin-top:2px" }, "Hour of Day")); });
  };
  new MutationObserver(polish).observe(calHost, { childList: true, subtree: true });
  const calendar = () => {
    const { days, q } = calData(), evBy = new Map();
    P.events.filter((e) => okA(e.acct)).forEach((e) => { const k = dkey(e.t); (evBy.get(k) ?? evBy.set(k, []).get(k)).push(e); });
    const kinds = (d) => KINDS.map((k) => [k, (evBy.get(d) ?? []).filter((e) => e.kind === k).length]).filter(([, n]) => n);
    const ring = (d) => finBy.get(d)?.reduce((t, f) => (RANKT[f.tier] > RANKT[t] ? f.tier : t), "low") ?? null;
    const panel = (day) => {
      const ev = (evBy.get(day) ?? []).slice().sort((a, b) => a.t - b.t), fl = finBy.get(day) ?? [];
      if (!ev.length && !fl.length) return null;
      let lim = 8, kind = "all"; const list = el("div", { class: "acal-acts rows" }), chips = el("div", {});
      const paint = () => { const vis = ev.filter((e) => kind === "all" || e.kind === kind); list.replaceChildren(...vis.slice(0, lim).map((e) => el("button", { type: "button", class: "row", style: "text-align:left;width:100%", onClick: () => eventSheet(e) }, [el("span", { class: "num t-footnote c-3", style: "width:44px;flex:none" }, hm(e.t)), kindTag(e.kind), el("span", { class: "grow title", style: "font-weight:450;white-space:normal;word-break:break-word" }, e.text)])), vis.length > lim ? el("button", { type: "button", class: "btn ghost", onClick: () => { lim += 40; paint(); } }, `Show ${fmtN(Math.min(40, vis.length - lim))} More`) : null); };
      const kc = kinds(day), drawChips = () => chips.replaceChildren(kc.length > 1 ? chipRow([["all", "All Kinds", ev.length], ...kc.map(([k, n]) => [k, k, n])], () => kind, (v) => { kind = v; lim = 8; drawChips(); paint(); }) : "");
      drawChips(); paint();
      return el("div", { class: "acal-day" }, [
        chips,
        fl.length ? el("div", { class: "rows" }, fl.map((f) => el("button", { type: "button", class: "row", style: "text-align:left;width:100%", onClick: () => app.go(`#/correlation/${encodeURIComponent(f.id)}`) }, [el("span", { class: `sevdot ${f.tier}`, role: "img", "aria-label": f.tier }), el("span", { class: "grow title", style: "font-weight:560" }, cleanText(f.line)), el("span", { class: "num t-footnote c-3" }, hm(f.t0))]))) : null,
        list, fl.length ? el("div", {}, el("button", { type: "button", class: "btn", onClick: () => app.go(`#/story/${day}`) }, "Open This Day in Timeline")) : null]);
    };
    const tip = (d, n) => [["Recorded events", n ? fmtN(n) : "None"], ...kinds(d).map(([k, c]) => [k, String(c)]), ...(finBy.has(d) ? [[plural(finBy.get(d).length, "correlated finding"), "", ring(d)]] : [])];
    calHost.replaceChildren(days.size ? activityCalendar(days, { label: "Dated events per day", quarter: (d) => q.get(d) ?? null, ring, panel, tip }) : empty("No dated events recorded."));
  };
  const sect = (id, title, lead, body) => ({ id, label: title, el: el("section", { class: "sect wide", "aria-label": title }, [el("div", {}, [el("h2", {}, title), lead ? el("p", { class: "lead" }, lead) : null]), el("div", {}, body)]) });
  const byId = new Map(facts.filter((f) => f.ModuleId === CORRELATION_MODULE && f.SubArtifact === "Correlated Finding").map(parseFinding).map((f) => [f.id, f]));
  const progPart = buildProgramsPart({ facts, app, byId });
  const sections = [
    cal.model.buckets.length ? sect("calendar", "Activity Calendar", null, el("div", { class: "card" }, calHost), true) : null,
    P.docs.length ? sect("documents", "Documents", null, el("div", { class: "card" }, docHost)) : null,
    progPart.count ? sect("programs", "Programs", null, el("div", { class: "card" }, progPart.node)) : null,
    P.usb.length ? sect("usb", "USB Devices", null, usbHost) : null,
    P.cloud.length ? sect("cloud", "Cloud", null, el("div", { class: "card" }, cloudHost)) : null,
  ].filter(Boolean);
  const nDays = new Set(P.events.map((e) => dkey(e.t))).size, nRan = P.events.filter((e) => e.kind === "Ran").length;
  const stat = (v, l, id) => el("button", { type: "button", class: "card stat", style: "text-align:left", onClick: () => landOn(document.getElementById(id)) }, [el("div", { class: "v" }, fmtN(v)), el("div", { class: "l" }, l)]);
  host.append(el("div", { class: "vw-grid", style: "--min:150px;margin-bottom:16px" }, [stat(nDays, "Active Days", "calendar"), stat(nRan, "Dated Program Runs", "programs"), P.docs.length ? stat(P.docs.length, "Documents Opened", "documents") : null, P.usb.length ? stat(P.usb.length, "USB Devices", "usb") : null, P.cloud.length ? stat(P.cloud.length, "Cloud Records", "cloud") : null]));
  host.append(el("div", { class: "filters" }, [chipRow(RANGES.map(([v, t]) => [v, t]), () => S.range, (v) => { S.range = v; redraw(); }), acctSel]), sectionNav(sections));
  redraw(); calendar();
  if (args[0]) setTimeout(() => landOn(document.getElementById(args[0])), 60);
  void SYSTEM_ACCT;
  return { unmount: offX };
}
