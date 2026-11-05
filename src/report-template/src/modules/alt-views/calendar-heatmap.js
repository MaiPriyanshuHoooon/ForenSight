// Calendar heatmap: month grids shaded by per-day count, hour-of-day strip for the selected day (UTC).
import { el, val, tsShort, clickable, num } from "./alt-views-batch-b-util.js";

const DAY_KEYS = ["day_utc", "timestamp_utc", "time_created_utc", "first_event_utc", "first_session_utc", "start_utc", "start", "date"];
const MAX_DAY_ROWS = 60;

const dayOf = (f) => { const v = val(f, ...DAY_KEYS); const m = v.match(/^\d{4}-\d{2}-\d{2}/); return m ? m[0] : ""; };
// Hour counts: Activity Day carries 96 quarter-hour counts; everything else is bucketed by its timestamp hour.
export function hoursOf(f) {
  const out = new Array(24).fill(0);
  const q = val(f, "quarter_hour_counts");
  if (q) { q.split(",").forEach((c, i) => { if (i < 96) out[Math.floor(i / 4)] += num(c); }); return out; }
  const m = val(f, "timestamp_utc", "time_created_utc", "first_event_utc", "first_session_utc", "start_utc", "start").match(/T(\d{2}):/);
  if (m) out[Number(m[1])] += 1;
  return out;
}
const weight = (f) => num(val(f, "total_acts")) || 1;

export const view = {
  id: "calendar-heatmap",
  label: "Calendar heatmap",
  subArtifacts: ["Activity Day", "Unusual-Hours Activity", "Calendar", "Logon Events"],
  render(container, ctx) {
    const days = new Map();
    for (const f of ctx.rows) {
      const d = dayOf(f);
      if (!d) continue;
      if (!days.has(d)) days.set(d, { n: 0, facts: [] });
      const e = days.get(d);
      e.n += weight(f);
      e.facts.push(f);
    }
    // Unusual-hours days: any day an Unusual-Hours fact starts or ends on, plus all of its own days when it is the current sub-artifact.
    const odd = new Set();
    for (const f of ctx.allFacts || ctx.rows) {
      if (f.SubArtifact !== "Unusual-Hours Activity") continue;
      for (const k of ["first_session_utc", "last_session_utc"]) { const m = val(f, k).match(/^\d{4}-\d{2}-\d{2}/); if (m) odd.add(m[0]); }
    }
    if (ctx.subArtifact === "Unusual-Hours Activity") for (const d of days.keys()) odd.add(d);

    const root = el("div", "abb");
    if (!days.size) { root.append(el("div", "abb-empty", "No dated rows.")); container.replaceChildren(root); return () => container.replaceChildren(); }
    const keys = [...days.keys()].sort();
    const max = Math.max(...[...days.values()].map((d) => d.n));
    const months = el("div", "abb-cal-months");
    const strip = el("div", "abb-hours");
    const lbl = el("div", "abb-hours-lbl");
    for (let h = 0; h < 24; h++) lbl.append(el("span", "", String(h)));
    const info = el("div", "abb-bar");
    const list = el("div", "abb-day-list");
    root.append(months, info, strip, lbl, list);
    container.replaceChildren(root);

    const btns = new Map();
    let cur = null;
    const select = (d) => {
      if (cur) btns.get(cur)?.setAttribute("aria-pressed", "false");
      cur = d;
      btns.get(d).setAttribute("aria-pressed", "true");
      const e = days.get(d);
      const hrs = new Array(24).fill(0);
      e.facts.forEach((f) => hoursOf(f).forEach((c, i) => { hrs[i] += c; }));
      const hm = Math.max(...hrs, 1);
      strip.replaceChildren(...hrs.map((c, i) => { const b = el("div", i < 6 ? "q" : ""); b.style.height = Math.max((c / hm) * 100, 2) + "%"; b.title = `${i}:00 UTC, ${c}`; return b; }));
      info.replaceChildren(el("b", "", d), el("span", "abb-muted", `${e.n} events, ${e.facts.length} rows${odd.has(d) ? ", unusual-hours activity" : ""}. Hours are UTC; rose bars are 00:00 to 05:59.`));
      list.replaceChildren();
      for (const f of e.facts.slice(0, MAX_DAY_ROWS)) {
        const r = el("div", "abb-day-row");
        r.append(el("span", "abb-muted", tsShort(val(f, ...DAY_KEYS))), el("span", "abb-trunc", val(f, "account", "app", "name", "title", "summary", "data_TargetUserName", "logon_type") || f.SubArtifact));
        list.append(clickable(r, f, ctx));
      }
      if (e.facts.length > MAX_DAY_ROWS) list.append(el("div", "abb-muted", `${e.facts.length - MAX_DAY_ROWS} more rows on this day; use the table view.`));
    };

    // One grid per month between first and last data day (capped to the most recent 36 months).
    const [y0, m0] = keys[0].split("-").map(Number);
    const [y1, m1] = keys[keys.length - 1].split("-").map(Number);
    let span = (y1 - y0) * 12 + (m1 - m0) + 1;
    let y = y0, m = m0;
    if (span > 36) { const skip = span - 36; m += skip; y += Math.floor((m - 1) / 12); m = ((m - 1) % 12) + 1; span = 36; }
    for (let i = 0; i < span; i++) {
      const box = el("div", "abb-cal-m");
      box.append(el("h5", "", `${y}-${String(m).padStart(2, "0")}`));
      const g = el("div", "abb-cal-g");
      const first = new Date(Date.UTC(y, m - 1, 1)).getUTCDay();
      for (let k = 0; k < first; k++) g.append(el("span"));
      const dim = new Date(Date.UTC(y, m, 0)).getUTCDate();
      for (let d = 1; d <= dim; d++) {
        const key = `${y}-${String(m).padStart(2, "0")}-${String(d).padStart(2, "0")}`;
        const b = el("button", "abb-cal-d" + (odd.has(key) ? " odd" : ""), String(d));
        const e = days.get(key);
        b.setAttribute("aria-pressed", "false");
        b.setAttribute("aria-label", `${key}, ${e ? e.n : 0} events`);
        if (e) { b.dataset.n = e.n; b.style.setProperty("--p", Math.round(15 + 85 * Math.sqrt(e.n / max)) + "%"); b.addEventListener("click", () => select(key)); btns.set(key, b); }
        g.append(b);
      }
      box.append(g);
      months.append(box);
      m++; if (m > 12) { m = 1; y++; }
    }
    select([...btns.keys()].sort((a, b) => days.get(b).n - days.get(a).n)[0]);
    return () => container.replaceChildren();
  },
};
