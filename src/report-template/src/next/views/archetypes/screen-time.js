// Screen Time: how long each app was in front of the person, by day or week, coloured by app category, with a per-app drill-down.
import "./screen-time.css";
import { el, svg, icon, seg, tipBind, tipLine, vizTools } from "../ui.js";
import { fmtN } from "../../../modules/dom.js";
import { toLocal } from "../../../modules/correlation-ui.js";
import { addDays, weekdayDate, oneDate, realApp, appName } from "../../screens/story-model.js";

const DAY = 864e5, SIT_GAP = 300e3, BRIEF = 10, AM_END = 5; // gap and brief limits follow the sitting rule; after-midnight window is fixed 00:00-05:00
const CATS = [["Productivity", "--cat-prod"], ["Social", "--cat-soc"], ["Entertainment", "--cat-ent"], ["Browsers", "--cat-brow"], ["Developer", "--cat-dev"], ["Other", "--cat-oth"]];
const CC = Object.fromEntries(CATS.map(([c, v]) => [c, `var(${v})`]));
const MON_LONG = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];
const MON = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], WD = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const ms = (iso) => { const t = iso ? Date.parse(iso) : NaN; return Number.isNaN(t) ? null : t; };
const dkey = (t) => new Date(toLocal(t)).toISOString().slice(0, 10), lhour = (t) => new Date(toLocal(t)).getUTCHours();
const hm = (t) => { const d = new Date(toLocal(t)); return `${String(d.getUTCHours()).padStart(2, "0")}:${String(d.getUTCMinutes()).padStart(2, "0")}`; };
const kd = (k) => new Date(`${k}T00:00:00Z`);
const monday = (k) => addDays(k, -((kd(k).getUTCDay() + 6) % 7));
const fmt = (s) => { s = Math.round(s); if (s < 60) return `${s}s`; const h = Math.floor(s / 3600), m = Math.round((s % 3600) / 60); return h ? `${h}h ${m}m` : `${m}m`; };
const wlabel = (m) => { const a = kd(m), b = kd(addDays(m, 6)); return a.getUTCMonth() === b.getUTCMonth() && a.getUTCFullYear() === b.getUTCFullYear() ? `${a.getUTCDate()} – ${b.getUTCDate()} ${MON[b.getUTCMonth()]} ${b.getUTCFullYear()}` : `${oneDate(m)} – ${oneDate(addDays(m, 6))}`; };
const parse = (v) => { try { return JSON.parse(v); } catch { return null; } };

/** Today's rows carry no category; the rebuilt ones do. Used only when the row has none. */
function catOf(F) {
  if (F.category) return CATS.some(([c]) => c === F.category) ? F.category : "Other";
  const id = `${F.bundle_id ?? ""} ${F.app ?? ""}`;
  if (/brave|google\.chrome|firefox|apple\.safari|edgemac|thebrowser|torbrowser|opera/i.test(id)) return "Browsers";
  if (/terminal|iterm|warp|ghostty|vscode|anthropic|xcode|jetbrains|sublime|forensight|docker/i.test(id)) return "Developer";
  if (/MobileSMS|whatsapp|telegram|slack|discord|signal|facebook|instagram/i.test(id)) return "Social";
  if (/spotify|netflix|vlc|apple\.music|apple\.tv|steam|quicktime/i.test(id)) return "Entertainment";
  if (/preview|finder|word|excel|powerpoint|vmware|notes|pages|numbers|textedit|systempreferences|activitymonitor|diskutility|archiveutility|installer|dictionary/i.test(id)) return "Productivity";
  return "Other";
}

export const viable = (facts) => facts.some((f) => f.ModuleId === "macos.artifacts" && (f.Fields?.focused_seconds != null || realApp(f.Fields ?? {}))) && facts.every((f) => f.ModuleId === "macos.artifacts");

/** Sittings, per-app stats and per-day hourly seconds from App Usage rows (rebuilt sittings or today's focus records) and optional App Usage Day facts. */
export function buildUsage(rows, dayFacts) {
  const apps = new Map(), hours = new Map(), fl = new Map(), rec = rows.filter((f) => realApp(f.Fields ?? {})).map((f) => ({ F: f.Fields, a: ms(f.Fields.start_utc), b: ms(f.Fields.end_utc) })).filter((r) => r.a != null && r.b != null && r.b >= r.a).sort((x, y) => x.a - y.a);
  const modern = rec.some((r) => r.F.focused_seconds != null);
  const app = (F) => { const id = F.bundle_id || appName(F); let e = apps.get(id); if (!e) apps.set(id, (e = { id, name: appName(F), cat: catOf(F), first: Infinity, last: 0, sit: [], raw: 0, brief: 0, am: 0 })); return e; };
  const addHours = (id, a, b) => { while (a < b) { const end = Math.min(b, a + 3600e3 - (toLocal(a) % 3600e3)), k = dkey(a), d = hours.get(k) ?? hours.set(k, {}).get(k), arr = d[id] ?? (d[id] = new Array(24).fill(0)); arr[lhour(a)] += (end - a) / 1e3; a = end; } };
  const open = new Map();
  const close = (e, s) => { if (s.focused >= BRIEF) e.sit.push(s); else e.brief++; };
  for (const r of rec) {
    const F = r.F, e = app(F); e.first = Math.min(e.first, r.a); e.last = Math.max(e.last, r.b);
    if (modern) {
      const n = Number(F.record_count) || 1, sec = Number(F.focused_seconds) || 0; e.raw += n;
      e.sit.push({ a: r.a, b: r.b, focused: sec, records: n, cross: F.crosses_midnight === "yes" });
      if (!dayFacts.length) { const raws = parse(F.raw_records); (raws?.length ? raws : [[F.start_utc, F.end_utc]]).forEach(([s, t]) => { const x = ms(s), y = ms(t); if (x != null && y != null) addHours(e.id, x, y); }); }
    } else {
      e.raw++;
      addHours(e.id, r.a, r.b);
      const o = open.get(e.id);
      if (o && r.a - o.b <= SIT_GAP) { o.b = Math.max(o.b, r.b); o.focused += (r.b - r.a) / 1e3; o.records++; } else { if (o) close(e, o); open.set(e.id, { a: r.a, b: r.b, focused: (r.b - r.a) / 1e3, records: 1 }); }
    }
  }
  for (const [id, o] of open) close(apps.get(id), o);
  for (const e of apps.values()) for (const s of e.sit) s.cross = s.cross || dkey(s.a) !== dkey(s.b);
  if (dayFacts.length) for (const f of dayFacts) { const F = f.Fields ?? {}, h = parse(F.hourly_seconds); if (F.local_day && h) hours.set(F.local_day, h); }
  for (const e of apps.values()) for (const s of e.sit) { const k = dkey(s.a), c = fl.get(k); fl.set(k, c ? [Math.min(c[0], s.a), Math.max(c[1], s.b), c[2] || s.cross] : [s.a, s.b, s.cross]); }
  for (const [k, d] of hours) for (const id in d) { if (!apps.has(id)) apps.set(id, { id, name: String(id).split(".").pop(), cat: "Other", first: Infinity, last: 0, sit: [], raw: 0, brief: 0, am: 0 }); apps.get(id).am += d[id].slice(0, AM_END).reduce((x, y) => x + y, 0); }
  // rows that are not focus time (siri signals, intents, sync windows): counted and described, never drawn as sittings
  const oth = new Map();
  for (const f of rows) { const F = f.Fields ?? {}; if (realApp(F)) continue; const id = String(F.bundle_id ?? ""), t = ms(F.start_utc ?? F.end_utc), label = /siri/i.test(id) ? "Siri dictation signals" : /^(Messages|Calls|Media)$/.test(id) ? "Messages, calls and media intents" : id === "Receive" ? "Notifications received" : "Device sync and screen-state records"; const e = oth.get(label) ?? oth.set(label, { label, n: 0, first: Infinity, last: 0 }).get(label); e.n++; if (t != null) { e.first = Math.min(e.first, t); e.last = Math.max(e.last, t); } }
  const keys = [...hours.keys()].filter((k) => Object.values(hours.get(k)).some((a) => a.some((v) => v > 0))).sort();
  return { other: [...oth.values()].sort((a, b) => b.n - a.n), apps, hours, fl, FIRST: keys[0], LAST: keys[keys.length - 1], nsit: [...apps.values()].reduce((s, e) => s + e.sit.length, 0), nraw: [...apps.values()].reduce((s, e) => s + e.raw, 0), nbrief: [...apps.values()].reduce((s, e) => s + e.brief, 0), modern };
}

export function mount(host, app, ctx) {
  host.classList.add("st-root");
  const U = buildUsage(ctx.facts, []);
  const S = { mode: "week", anchor: U.LAST, app: null, showAll: false };
  const recorded = (k) => k >= U.FIRST && k <= U.LAST, catOfApp = (id) => U.apps.get(id)?.cat ?? "Other";
  const MODES = [["day", "Day"], ["week", "Week"], ["month", "Month"], ["all", "All"]], WORD = { day: "day", week: "week", month: "month", all: "record" };
  const monthStart = (k) => `${k.slice(0, 7)}-01`, monthDays = (k) => { const out = [], m = k.slice(0, 7); for (let d = monthStart(k); d.startsWith(m); d = addDays(d, 1)) out.push(d); return out; };
  const spanKeys = (a, b) => { const out = []; for (let d = a; d <= b; d = addDays(d, 1)) out.push(d); return out; };
  const period = () => S.mode === "week" ? Array.from({ length: 7 }, (_, i) => addDays(monday(S.anchor), i)) : S.mode === "month" ? monthDays(S.anchor) : S.mode === "all" ? spanKeys(monday(U.FIRST), addDays(monday(U.LAST), 6)) : [S.anchor];
  const prevPeriod = (keys) => S.mode === "month" ? monthDays(addDays(monthStart(S.anchor), -1)) : S.mode === "all" ? [] : keys.map((k) => addDays(k, S.mode === "week" ? -7 : -1));
  const root = el("div", { class: "st" }); host.appendChild(root);
  // App Usage Day facts hold the exact hourly seconds, brief activations included
  app.subFacts?.(ctx.moduleId, "App Usage Day").then((d) => { if (d?.length) { Object.assign(U, buildUsage(ctx.facts, d)); render(); } }).catch(() => {});

  /** Seconds per bucket by category, per app and in total; hourly buckets for a day, else one per day (week, month) or per week (all). */
  function agg(keys, only, hourly) {
    const groups = hourly ? Array.from({ length: 24 }, () => []) : S.mode === "all" ? Array.from({ length: keys.length / 7 }, (_, i) => keys.slice(i * 7, i * 7 + 7)) : keys.map((k) => [k]);
    const b = groups.map(() => Object.fromEntries(CATS.map((c) => [c[0], 0]))), per = {}; let tot = 0;
    const days = hourly ? keys : groups.flat();
    days.forEach((k) => { const gi = hourly ? -1 : groups.findIndex((g) => g.includes(k)), m = U.hours.get(k) ?? {}; for (const id in m) { if (only && id !== only) continue; const c = catOfApp(id); m[id].forEach((s, h) => { if (!s) return; b[hourly ? h : gi][c] += s; per[id] = (per[id] ?? 0) + s; tot += s; }); } });
    return { b, per, tot, groups };
  }
  const step = (n) => {
    if (S.mode === "month") { const m = monthStart(S.anchor), t = n < 0 ? monthStart(addDays(m, -1)) : addDays(monthDays(m).at(-1), 1); S.anchor = t > U.LAST ? U.LAST : t < monthStart(U.FIRST) ? U.FIRST : t; }
    else S.anchor = addDays(S.mode === "week" ? monday(S.anchor) : S.anchor, n * (S.mode === "week" ? 7 : 1));
    if (S.anchor > U.LAST) S.anchor = U.LAST; render();
  };
  const niceStep = (maxv, per) => [1, 2, 3, 4, 6, 8, 12, 24, 48, 96].map((h) => h * 3600).find((v) => maxv / v <= per) ?? 96 * 3600;

  function chart(keys, only) {
    const hourly = S.mode === "day", A = agg(keys, only, hourly), W = 1020, H = 230, L = 8, R = 56, T = 14, B = 28, n = A.b.length, wide = n > 12;
    const totals = A.b.map((x) => Object.values(x).reduce((a, b) => a + b, 0)), maxv = Math.max(hourly ? 1800 : 3600, ...totals);
    const stepv = hourly ? (maxv > 2400 ? 1200 : 600) : niceStep(maxv, 5), top = Math.ceil(maxv / stepv) * stepv;
    const y = (v) => T + (H - T - B) * (1 - v / top), bw = (W - L - R) / n, g = svg("svg", { viewBox: `0 0 ${W} ${H}`, width: "100%", role: "img", "aria-label": `${hourly ? "Hourly" : S.mode === "all" ? "Weekly" : "Daily"} screen time chart`, class: "st-chart" });
    for (let v = 0; v <= top; v += stepv) g.append(svg("line", { x1: L, x2: W - R, y1: y(v), y2: y(v), class: "st-grid", "stroke-dasharray": v ? "2 4" : null }), svg("text", { x: W - R + 8, y: y(v) + 4, class: "st-ax" }, hourly ? (v ? `${v / 60}m` : "0") : (v ? `${v / 3600}h` : "0")));
    const live = keys.filter((k) => recorded(k)), avg = hourly || S.mode === "all" ? 0 : A.tot / Math.max(1, live.length);
    if (hourly) { const x5 = L + AM_END * bw; g.append(svg("rect", { x: L, y: T, width: x5 - L, height: H - T - B, class: "st-night" }), svg("text", { x: L + 6, y: T + 12, class: "st-nt" }, "after midnight")); }
    A.b.forEach((cats, i) => {
      const grp = A.groups[i] ?? [], k0 = hourly ? keys[0] : grp[0], k1 = hourly ? keys[0] : grp[grp.length - 1], hasRec = grp.some(recorded), one = grp.length === 1 ? grp[0] : null, x = L + i * bw;
      const go = !hourly && hasRec ? () => { if (S.mode === "all") { S.mode = "week"; S.anchor = k1 > U.LAST ? U.LAST : k0 < U.FIRST ? U.FIRST : k0; } else { S.mode = "day"; S.anchor = k0; } render(); } : null;
      const label = hourly ? `${String(i).padStart(2, "0")}:00` : one ? weekdayDate(one) : `${oneDate(k0)} – ${oneDate(k1)}`;
      const hit = svg("g", { class: "st-hit", tabindex: go ? "0" : null, role: go ? "button" : null, "aria-label": label });
      hit.append(svg("rect", { class: "bg", x: x + 1, y: T, width: bw - 2, height: H - T - B, rx: 6, fill: "transparent" }));
      let acc = 0; const order = CATS.map((c) => c[0]).filter((c) => cats[c] > 0), bwid = Math.min(hourly ? 26 : wide ? 22 : 58, bw * .66), bx = x + (bw - bwid) / 2;
      order.forEach((c, j) => { const h = (H - T - B) * cats[c] / top; if (h < .5) { acc += cats[c]; return; } const isTop = j === order.length - 1; g.append(svg("rect", { x: bx, y: y(acc + cats[c]), width: bwid, height: Math.max(1, h - (isTop ? 0 : 1)), rx: isTop ? Math.min(4, bwid / 3) : 1.5, style: `fill:${only ? CC[catOfApp(only)] : CC[c]}` })); acc += cats[c]; });
      if (!hourly && one && !recorded(one) && !wide) g.append(svg("text", { x: x + bw / 2, y: H - B - 8, "text-anchor": "middle", class: "st-nr" }, one > U.LAST ? "after scan" : "no record"));
      const xl = hourly ? (i % 3 === 0 ? String(i).padStart(2, "0") : "") : S.mode === "all" ? oneDate(k0).slice(0, -5) : wide ? (i % 5 === 0 || i === n - 1 ? String(+k0.slice(8)) : "") : WD[kd(k0).getUTCDay()];
      g.append(svg("text", { x: x + bw / 2, y: H - 8, "text-anchor": "middle", class: "st-xl" }, xl));
      const none = hourly || one ? (recorded(one ?? k0) || hourly ? "No use recorded" : one > U.LAST ? "After the scan" : "Before the record starts") : "No use recorded";
      tipBind(hit, () => [el("div", { class: "tt" }, hourly ? `${String(i).padStart(2, "0")}:00 – ${String(i + 1).padStart(2, "0")}:00` : label), ...(totals[i] ? [...order.map((c) => tipLine(only ? U.apps.get(only).name : c, fmt(cats[c]))), ...(order.length > 1 ? [tipLine("Total", fmt(totals[i]))] : [])] : [tipLine(none, "")])]);
      if (go) { hit.addEventListener("click", go); hit.addEventListener("keydown", (e) => e.key === "Enter" && go()); }
      g.append(hit);
    });
    if (avg) g.append(svg("line", { x1: L, x2: W - R, y1: y(avg), y2: y(avg), class: "st-avg", "stroke-dasharray": "4 4" }), svg("text", { x: W - R - 4, y: y(avg) - 6, "text-anchor": "end", class: "st-avgt" }, `daily average ${fmt(avg)}`));
    return { g, A };
  }

  function headline(keys, only) {
    const A = agg(keys, only, false), live = keys.filter(recorded), pk = prevPeriod(keys), P = agg(pk.length ? pk : [""], only, false), pl = pk.filter(recorded);
    const avg = A.tot / Math.max(1, live.length), pavg = P.tot / Math.max(1, pl.length);
    let delta;
    if (S.mode === "all") delta = [`Across the whole record: ${live.length} recorded day${live.length === 1 ? "" : "s"}.`];
    else if (pl.length && pavg > 0) { const pc = Math.round((avg - pavg) / pavg * 100); delta = [el("b", {}, `${pc >= 0 ? "↑" : "↓"} ${Math.abs(pc)}%`), ` ${S.mode === "day" ? "vs the day before" : `daily average vs the ${S.mode} before`} (${fmt(S.mode === "day" ? P.tot : pavg)})`]; }
    else delta = [`No record for the ${S.mode} before. macOS keeps about four weeks.`];
    return { A, avg, live, delta };
  }

  function navBar() {
    const keys = period(), last = keys[keys.length - 1];
    const lbl = S.mode === "week" ? wlabel(keys[0]) : S.mode === "month" ? `${MON_LONG[+keys[0].slice(5, 7) - 1]} ${keys[0].slice(0, 4)}` : S.mode === "all" ? `Whole record, ${oneDate(U.FIRST)} – ${oneDate(U.LAST)}` : weekdayDate(keys[0]);
    const prevOk = S.mode !== "all" && addDays(keys[0], -1) >= U.FIRST, nextOk = S.mode !== "all" && addDays(last, 1) <= U.LAST;
    const nb = (t, label, ok, fn) => el("button", { type: "button", class: "st-ib", "aria-label": label, disabled: ok ? null : "", onClick: fn }, t);
    const latest = { day: "Last recorded day", week: "Latest week", month: "Latest month" }[S.mode];
    return el("div", { class: "st-bar" }, [seg(MODES.map(([key, label]) => ({ key, label })), S.mode, (k) => { S.mode = k; if (k !== "all" && !(S.anchor >= U.FIRST && S.anchor <= U.LAST)) S.anchor = U.LAST; render(); }, "Period").node,
      el("div", { class: "st-nav" }, [...(S.mode === "all" ? [] : [nb("‹", "Previous", prevOk, () => step(-1))]), el("div", { class: `lbl${S.mode === "all" ? " wide" : ""}`, "aria-live": "polite" }, lbl), ...(S.mode === "all" ? [] : [nb("›", "Next", nextOk, () => step(1))])]),
      latest ? el("button", { type: "button", class: "st-link", onClick: () => { S.anchor = U.LAST; render(); } }, latest) : el("span")]);
  }

  const tile = (id) => { const a = U.apps.get(id); return el("div", { class: "st-ic", style: `background:${CC[a.cat]}`, "aria-hidden": "true" }, a.name.replace(/^Microsoft /, "")[0]?.toUpperCase() ?? "?"); };
  const heroCard = (keys, only, kLeft, vLeft, delta, kRight, vRight) => {
    const { g } = chart(keys, only), c = el("div", { class: "st-card" });
    c.append(el("div", { class: "st-hero" }, [el("div", {}, [el("div", { class: "k" }, kLeft), el("div", { class: "big" }, vLeft), el("div", { class: "delta" }, delta)]), el("div", { class: "right" }, [el("div", { class: "k" }, kRight), el("div", { class: "mid" }, vRight)])]), el("div", { class: "st-chartwrap" }, [g]));
    c.append(el("div", { class: "st-tools" }, vizTools({ expandTarget: c })));
    return c;
  };
  const legend = (A, only) => el("div", { class: "st-legend" }, (only ? [[catOfApp(only)]] : CATS).map(([c]) => { const v = Object.entries(A.per).filter(([id]) => catOfApp(id) === c).reduce((a, [, s]) => a + s, 0); return v ? el("span", {}, [el("i", { style: `background:${CC[c]}` }), c, el("b", {}, fmt(v))]) : null; }));
  const sideText = (live, A, avg) => S.mode === "day" ? ["Screen time", fmt(A.tot)] : ["Daily average", fmt(avg)];

  function main() {
    const keys = period(), { A, avg, live, delta } = headline(keys), fl1 = U.fl.get(keys[0]), [kl, vl] = sideText(live, A, avg);
    const hero = heroCard(keys, null, kl, vl, delta, S.mode === "day" ? "First and last use" : `Total, ${live.length} recorded day${live.length === 1 ? "" : "s"}`, S.mode === "day" ? (fl1 ? `${hm(fl1[0])} – ${fl1[2] ? "past midnight" : hm(fl1[1])}` : "no use recorded") : fmt(A.tot));
    hero.append(legend(A));
    const apps = Object.entries(A.per).sort((a, b) => b[1] - a[1]), mx = apps[0]?.[1] || 1, shown = S.showAll ? apps : apps.slice(0, 8);
    const list = el("div", { class: `st-card st-list${S.showAll ? " scroll" : ""}` }, [...shown.map(([id, s]) => el("button", { type: "button", class: "st-row", "aria-label": `${U.apps.get(id).name}, ${fmt(s)}. Open details.`, onClick: () => { S.app = id; S.showAll = false; render(); } }, [tile(id), el("div", { class: "nm" }, [U.apps.get(id).name, el("small", {}, U.apps.get(id).cat)]), el("div", { class: "track" }, el("i", { style: `width:${Math.max(1.5, s / mx * 100)}%;background:${CC[U.apps.get(id).cat]}` })), el("div", { class: "dur" }, fmt(s)), icon("chevR", 14)])),
      apps.length > 8 ? el("button", { type: "button", class: "st-more", onClick: () => { S.showAll = !S.showAll; render(); } }, S.showAll ? "Show fewer" : `Show all ${apps.length}`) : null]);
    const am = keys.map((k) => [k, Object.values(U.hours.get(k) ?? {}).reduce((a, h) => a + h.slice(0, AM_END).reduce((x, y) => x + y, 0), 0)]).filter((x) => x[1] > 0), amTot = am.reduce((a, x) => a + x[1], 0);
    const q1 = el("div", { class: "st-q" }, [el("h3", {}, "After midnight (00:00 – 05:00)"), el("div", { class: "v" }, amTot ? fmt(amTot) : "None"), el("div", {}, amTot ? `on ${am.length} of ${live.length} recorded day${live.length === 1 ? "" : "s"}` : "No use recorded in these hours"),
      amTot ? el("table", {}, am.sort((a, b) => b[1] - a[1]).slice(0, 4).map(([k, s]) => el("tr", {}, [el("td", {}, weekdayDate(k)), el("td", {}, fmt(s))]))) : null]);
    const withFl = keys.filter((k) => U.fl.get(k));
    const q2 = el("div", { class: "st-q" }, [el("h3", {}, "When each day started and ended"), withFl.length ? el("table", {}, withFl.slice(-7).map((k) => { const f = U.fl.get(k); return el("tr", {}, [el("td", {}, weekdayDate(k)), el("td", {}, `${hm(f[0])} – ${f[2] ? "past midnight" : hm(f[1])}`)]); })) : el("div", {}, "No use recorded in this period."), withFl.length > 7 ? el("div", { class: "note" }, `The last 7 of ${withFl.length} days.`) : null]);
    const q3 = el("div", { class: "st-q" }, [el("h3", {}, "What this record covers"), el("div", {}, `${weekdayDate(U.FIRST)} to ${weekdayDate(U.LAST)}. macOS keeps about four weeks, so no record before ${oneDate(U.FIRST)} is not evidence the Mac was unused.`),
      el("div", { class: "note" }, U.modern ? `${fmtN(U.nbrief)} brief activations under ${BRIEF}s are counted in the totals but not listed as sittings. Every focus record stays in the Table view.` : `Focus records under ${BRIEF}s are counted in the totals and left out of the sittings. Every record stays in the Table view.`)]);
    // older rows in the table that are not screen time (siri signals, intents, sync windows) are listed here instead of being drawn as sittings
    const q4 = U.other.length ? el("div", { class: "st-q" }, [el("h3", {}, "In the table, but not screen time"), el("div", { class: "v" }, fmtN(U.other.reduce((a, o) => a + o.n, 0))),
      el("table", {}, U.other.map((o) => el("tr", {}, [el("td", {}, o.label), el("td", {}, `${fmtN(o.n)}${Number.isFinite(o.first) && o.n > 0 ? `, ${o.first === o.last ? oneDate(dkey(o.first)) : `${oneDate(dkey(o.first))} – ${oneDate(dkey(o.last))}`}` : ""}`)]))),
      el("div", { class: "note" }, "These rows are events or background windows with no time in front of the screen, so they are not drawn here. They are why the Table reaches back further than the chart. Every row stays in the Table view.")]) : null;
    return [el("p", { class: "st-sub" }, `How long each app was in front of the person, from the Mac's own Screen Time store. Sittings join focus records of one app less than 5 minutes apart. ${fmtN(U.nsit)} sittings from ${fmtN(U.nraw)} focus records.`), navBar(), hero, el("h2", { class: "st-h2" }, ["Most used", el("small", {}, `${apps.length} apps`)]), list, el("h2", { class: "st-h2" }, "Also in this record"), el("div", { class: "st-quiet" }, (S.mode === "day" ? [q1, q3] : [q1, q2, q3]).concat(q4 ? [q4] : []))];
  }

  function detail(id) {
    const a = U.apps.get(id), keys = period(), { A, avg, delta } = headline(keys, id), kset = new Set(keys), inP = a.sit.filter((s) => kset.has(dkey(s.a))), W = WORD[S.mode];
    const longest = a.sit.reduce((m, s) => (s.focused > m.focused ? s : m), { focused: 0 }), amP = keys.reduce((s, k) => s + ((U.hours.get(k) ?? {})[id] ?? []).slice(0, AM_END).reduce((x, y) => x + y, 0), 0);
    const hero = heroCard(keys, id, S.mode === "day" ? "Time in front" : "Daily average", S.mode === "day" ? fmt(A.tot) : fmt(avg), delta, S.mode === "day" ? "Sittings" : `Total this ${W}`, S.mode === "day" ? String(inP.length) : fmt(A.tot));
    const when = (t) => `${weekdayDate(dkey(t))}, ${hm(t)}`;
    const cells = [["First use in the record", Number.isFinite(a.first) ? when(a.first) : "none", ""], ["Last use", a.last ? when(a.last) : "none", ""], [`Sittings this ${W}`, String(inP.length), `${a.sit.length} in the whole record`],
      ["Longest sitting", longest.focused ? fmt(longest.focused) : "none", longest.a ? `${weekdayDate(dkey(longest.a))}, ${hm(longest.a)} – ${hm(longest.b)}` : ""], [`After midnight this ${W}`, amP ? fmt(amP) : "None", `${fmt(a.am)} in the whole record`], ["Focus records", fmtN(a.raw), `${a.brief ? `${a.brief} brief activation${a.brief === 1 ? "" : "s"} under ${BRIEF}s` : "none under 10s listed apart"}`]];
    const stats = el("div", { class: "st-stats" }, cells.map(([k, v, n]) => el("div", {}, [el("div", { class: "k" }, k), el("div", { class: "v" }, v), n ? el("div", { class: "n" }, n) : null])));
    const rows = inP.slice().sort((x, y) => y.a - x.a), vis = S.showAll ? rows : rows.slice(0, 12);
    const tbl = el("table", { class: "st-sit" }, [el("thead", {}, el("tr", {}, ["Day", "From – to", "In front", "Focus records", ""].map((t) => el("th", {}, t)))), el("tbody", {}, vis.map((s) => el("tr", {}, [el("td", { class: "t" }, weekdayDate(dkey(s.a))), el("td", { class: "t" }, `${hm(s.a)} – ${hm(s.b)}${dkey(s.a) !== dkey(s.b) ? " +1" : ""}`), el("td", {}, fmt(s.focused)), el("td", {}, String(s.records)), el("td", {}, [lhour(s.a) < AM_END ? el("span", { class: "pill night" }, "after midnight") : null, s.cross ? el("span", { class: "pill" }, "crosses midnight") : null])])))]);
    return [el("button", { type: "button", class: "st-back", onClick: () => { S.app = null; S.showAll = false; render(); } }, [icon("chevL", 14), "App Usage"]),
      el("div", { class: "st-apph" }, [tile(id), el("div", {}, [el("h2", { class: "st-name" }, a.name), el("div", { class: "mono" }, `${id} · ${a.cat}`)])]), navBar(), (hero.append(legend(A, id)), hero), stats,
      el("h2", { class: "st-h2" }, ["Sittings", el("small", {}, `${rows.length} ${S.mode === "all" ? "in the record" : `this ${W}`}. Each joins focus records under 5 minutes apart.`)]),
      el("div", { class: `st-card st-sits${S.showAll ? " scroll" : ""}` }, [rows.length ? el("div", { class: "st-tw" }, tbl) : el("p", { class: "note" }, "No sittings in this period."), rows.length > 12 ? el("button", { type: "button", class: "st-more", onClick: () => { S.showAll = !S.showAll; render(); } }, S.showAll ? "Show fewer" : `Show all ${rows.length}`) : null])];
  }

  function render() {
    if (!U.FIRST) { root.replaceChildren(el("p", { class: "vw-status" }, "No focus records with times were recorded.")); return; }
    root.replaceChildren(...(S.app && U.apps.get(S.app) ? detail(S.app) : main()));
  }
  render();
  return { destroy() { host.classList.remove("st-root"); } };
}
