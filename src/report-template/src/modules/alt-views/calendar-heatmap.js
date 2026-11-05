// Calendar heatmap: month grids shaded by per-day count, hour-of-day strip for the selected day (display zone; Activity Day quarter counts are UTC).
import { displayParts, displayZoneName, isZoneTimeDisplay } from "../dom.js";
import { hiddenChip, el, val, num, parseT, tsOf, fmtV, bdi, clickable, famChips } from "./util.js";

const TIME_KEYS = ["timestamp_utc", "time_created_utc", "first_event_utc", "first_session_utc", "start_utc", "start", "date"];
const MAX_DAY_ROWS = 60;
const MAX_MONTHS = 36;
const ISO_DAY = /^\d{4}-\d{2}-\d{2}/;

// A date-only day_utc is already a day; instants are bucketed in the display zone.
const dayOf = (f) => {
  const d = val(f, "day_utc").match(ISO_DAY);
  if (d) return d[0];
  const t = tsOf(f.Fields, TIME_KEYS);
  return Number.isNaN(t) ? "" : displayParts(t).day;
};
// The ring must use the basis of the day buckets: UTC when they come from Activity Day's UTC day_utc, else the display zone.
export const dayOfInstant = (v, utc = false) => { const t = parseT(v); return Number.isNaN(t) ? "" : utc ? new Date(t).toISOString().slice(0, 10) : displayParts(t).day; };
// Hour counts: Activity Day carries 96 quarter-hour counts (UTC); everything else is bucketed by its timestamp hour in the display zone.
export function hoursOf(f) {
  const out = new Array(24).fill(0);
  const q = val(f, "quarter_hour_counts");
  if (q) { q.split(",").forEach((c, i) => { if (i < 96) out[Math.floor(i / 4)] += num(c); }); return out; }
  const t = tsOf(f.Fields, TIME_KEYS);
  if (!Number.isNaN(t)) out[displayParts(t).hour] += 1;
  return out;
}
const weight = (f) => num(val(f, "total_acts")) || 1;

export const view = {
  id: "calendar-heatmap",
  label: "Calendar heatmap",
  subArtifacts: ["Activity Day", "Unusual-Hours Activity", "Calendar", "Logon Events"],
  render(container, ctx) {
    const days = new Map();
    let undated = 0;
    const utcDays = ctx.rows.some((f) => ISO_DAY.test(val(f, "day_utc")));
    for (const f of ctx.rows) {
      const d = dayOf(f);
      if (!d) { undated++; continue; }
      if (!days.has(d)) days.set(d, { n: 0, facts: [] });
      const e = days.get(d);
      e.n += weight(f);
      e.facts.push(f);
    }
    // Unusual-hours days: any day an Unusual-Hours fact starts or ends on, plus all of its own days when it is the current sub-artifact.
    const odd = new Set();
    const uh = ctx.family(["Unusual-Hours Activity"]);
    for (const f of uh.rows) for (const k of ["first_session_utc", "last_session_utc"]) { const d = dayOfInstant(val(f, k), utcDays); if (d) odd.add(d); }
    if (ctx.subArtifact === "Unusual-Hours Activity") for (const d of days.keys()) odd.add(d);

    const root = el("div", { class: "abb" });
    const miss = hiddenChip(undated, "no date", "abb-pill");
    if (!days.size) { root.append(el("div", { class: "abb-empty" }, "No dated rows."), ...(miss ? [miss] : [])); container.replaceChildren(root); return () => container.replaceChildren(); }
    const keys = [...days.keys()].sort();
    const max = Math.max(...[...days.values()].map((d) => d.n));
    const months = el("div", { class: "abb-cal-months" });
    const strip = el("div", { class: "abb-hours" });
    const lbl = el("div", { class: "abb-hours-lbl" }, Array.from({ length: 24 }, (_, h) => el("span", {}, String(h))));
    const info = el("div", { class: "abb-bar" });
    const list = el("div", { class: "abb-day-list" });
    const zone = isZoneTimeDisplay() ? displayZoneName() : "UTC";
    root.append(...(miss ? [el("div", { class: "abb-miss" }, miss)] : []), months, info, strip, lbl, list);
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
      strip.replaceChildren(...hrs.map((c, i) => { const b = el("div", { class: i < 6 ? "q" : "", title: `${i}:00, ${c}` }); b.style.height = Math.max((c / hm) * 100, 2) + "%"; return b; }));
      const quarter = e.facts.some((f) => val(f, "quarter_hour_counts"));
      info.replaceChildren(el("b", {}, d), el("span", { class: "abb-muted" }, `${e.n} events, ${e.facts.length} rows${odd.has(d) ? ", unusual-hours activity" : ""}. Hours are ${quarter ? "UTC (quarter-hour counts)" : zone}; violet bars are 00:00 to 05:59.`), ...famChips(uh, "abb-pill"));
      list.replaceChildren();
      for (const f of e.facts.slice(0, MAX_DAY_ROWS)) {
        const t = tsOf(f.Fields, TIME_KEYS);
        list.append(clickable(el("div", { class: "abb-day-row" }, [el("span", { class: "abb-muted" }, Number.isNaN(t) ? d : fmtV(new Date(t).toISOString())), el("span", { class: "abb-trunc" }, bdi(val(f, "account", "app", "name", "title", "summary", "data_TargetUserName", "logon_type") || f.SubArtifact))]), ctx, f));
      }
      if (e.facts.length > MAX_DAY_ROWS) list.append(el("div", { class: "abb-muted" }, `${e.facts.length - MAX_DAY_ROWS} more rows on this day; use the table view.`));
    };

    // One grid per month between first and last data day (capped to the most recent 36 months, said on the page).
    const [y0, m0] = keys[0].split("-").map(Number);
    const [y1, m1] = keys[keys.length - 1].split("-").map(Number);
    const total = (y1 - y0) * 12 + (m1 - m0) + 1;
    let span = total, y = y0, m = m0;
    if (span > MAX_MONTHS) { const skip = span - MAX_MONTHS; m += skip; y += Math.floor((m - 1) / 12); m = ((m - 1) % 12) + 1; span = MAX_MONTHS; months.append(el("div", { class: "abb-muted" }, `Showing the latest ${MAX_MONTHS} of ${total} months; earlier days are in the table view.`)); }
    for (let i = 0; i < span; i++) {
      const g = el("div", { class: "abb-cal-g" });
      const first = new Date(Date.UTC(y, m - 1, 1)).getUTCDay();
      for (let k = 0; k < first; k++) g.append(el("span"));
      const dim = new Date(Date.UTC(y, m, 0)).getUTCDate();
      for (let d = 1; d <= dim; d++) {
        const key = `${y}-${String(m).padStart(2, "0")}-${String(d).padStart(2, "0")}`;
        const b = el("button", { class: "abb-cal-d" + (odd.has(key) ? " odd" : ""), "aria-pressed": "false" }, String(d));
        const e = days.get(key);
        b.setAttribute("aria-label", `${key}, ${e ? e.n : 0} events`);
        if (e) { b.dataset.n = e.n; b.style.setProperty("--p", Math.round(15 + 85 * Math.sqrt(e.n / max)) + "%"); b.addEventListener("click", () => select(key)); btns.set(key, b); }
        g.append(b);
      }
      months.append(el("div", { class: "abb-cal-m" }, [el("h5", {}, `${y}-${String(m).padStart(2, "0")}`), g]));
      m++; if (m > 12) { m = 1; y++; }
    }
    select([...btns.keys()].sort((a, b) => days.get(b).n - days.get(a).n)[0]);
    return () => container.replaceChildren();
  },
};
