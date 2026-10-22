import { el, clear, displayZoneName, isZoneTimeDisplay } from "./dom.js";
import { add, hover, showTip, heat, SEV_VAR, TIER_RANK, DAY, WD, toLocal, dayIndex, hourOf, dayLabel, dayLabelY, dayIso, isoDay, monthOf, weekdayOf, cardHead } from "./correlation-ui.js";

// Activity (gateway correlation-engine.md §3.9): the calendar and hour heatmap, built from the engine's Activity Day facts —
// one per (account, UTC day), 96 quarter-hour counts of projected acts. Zone conversion happens here, in the browser.

/** Mirrors OsArtifactRiskAnalyzer.MinimumSessionsForBaseline / QuietHourShare; tests/fixtures/quiet-hours/cases.json pins both sides. */
export const MIN_EVENTS = 200;
export const QUIET_SHARE = 0.05;

/** Quiet local hours: under 5% of the busiest hour, judged only once there are at least 200 events; null when not assessed. */
export function quietHours(hourCounts) {
  const total = hourCounts.reduce((a, b) => a + b, 0);
  if (total < MIN_EVENTS) return null;
  const busiest = Math.max(...hourCounts);
  return hourCounts.map((n) => n < busiest * QUIET_SHARE);
}

/** Runs of at least 3 zero-count days with an active day on both sides (display only, never a finding). */
export function silentStretches(dayTotals, from, to) {
  const out = [];
  let lastActive = null;
  for (let d = from; d <= to; d++) {
    if (!(dayTotals.get(d) > 0)) continue;
    if (lastActive != null && d - lastActive - 1 >= 3) out.push([lastActive + 1, d - 1]);
    lastActive = d;
  }
  return out;
}

export const SILENT_WORDING = "No records — the PC was off, or records were removed; this view alone cannot tell which";

/** Turns Activity Day facts into display-zone buckets. Rebuild after a zone switch. */
export function buildActivity(facts) {
  const buckets = [];
  const accounts = new Map();
  for (const f of facts) {
    const acct = f.Fields?.account || "Unattributed";
    const day = Date.parse(`${f.Fields?.day_utc}T00:00:00Z`);
    const counts = String(f.Fields?.quarter_hour_counts ?? "").split(",").map(Number);
    if (Number.isNaN(day) || counts.length !== 96) continue;
    counts.forEach((n, q) => {
      if (!(n > 0)) return;
      const lt = toLocal(day + q * 9e5);
      buckets.push({ acct, lt, n });
      accounts.set(acct, (accounts.get(acct) ?? 0) + n);
    });
  }
  let minDay = Infinity, maxDay = -Infinity;
  const allHours = new Array(24).fill(0);
  for (const b of buckets) {
    const d = dayIndex(b.lt);
    if (d < minDay) minDay = d;
    if (d > maxDay) maxDay = d;
    allHours[hourOf(b.lt)] += b.n;
  }
  return {
    buckets,
    accounts: [...accounts.entries()].sort((a, b) => b[1] - a[1]).map(([a]) => a),
    minDay: buckets.length ? minDay : null,
    maxDay: buckets.length ? maxDay : null,
    totalEvents: allHours.reduce((a, b) => a + b, 0),
    // Machine-relative, like the engine: every account counts towards what is normal for this PC.
    quiet: quietHours(allHours),
  };
}

/** day -> 24 hourly counts for one account (or every account). */
export function hoursByDay(model, acct) {
  const out = new Map();
  for (const b of model.buckets) {
    if (acct !== "all" && b.acct !== acct) continue;
    const d = dayIndex(b.lt);
    let row = out.get(d);
    if (!row) out.set(d, (row = new Array(24).fill(0)));
    row[hourOf(b.lt)] += b.n;
  }
  return out;
}

const quietList = (q) => {
  const hrs = q.map((v, h) => (v ? h : -1)).filter((h) => h >= 0);
  const runs = [];
  for (const h of hrs) {
    const last = runs.at(-1);
    if (last && last[1] === h - 1) last[1] = h;
    else runs.push([h, h]);
  }
  return runs.map(([a, b]) => (a === b ? `${String(a).padStart(2, "0")}:00` : `${String(a).padStart(2, "0")}:00–${String(b + 1).padStart(2, "0")}:00`)).join(", ");
};

/** The Activity card: filters, calendar, heatmap. `ctx` carries the page state and callbacks owned by correlation.js. */
export function renderActivity(card, ctx) {
  const { model, state, findings, setRange, setAcct, select } = ctx;
  clear(card);
  card.appendChild(cardHead("Activity", "How the machine was used, from every dated act the correlation engine counted. The dates and account here filter the whole page; click a day, shift-click to extend, or drag across the storyline."));
  if (model.buckets.length === 0) {
    card.appendChild(el("p", { class: "text-[13px] text-text-muted py-6" }, "No dated acts were counted, so there is no activity to draw. This is not the same as an idle machine: the engine counts only acts it can date."));
    return;
  }
  const zone = isZoneTimeDisplay() ? displayZoneName() : "UTC";

  // ---- filters ----------------------------------------------------------------------------
  const presets = [["All dates", model.minDay, model.maxDay], ["Last 7 days", model.maxDay - 6, model.maxDay], ["Last 30 days", model.maxDay - 29, model.maxDay], ["Last 90 days", model.maxDay - 89, model.maxDay]];
  const activePreset = presets.findIndex(([, a, b]) => state.r0 === Math.max(a, model.minDay) && state.r1 === b);
  const dateInput = (label, value, onPick) => el("label", { class: "inline-flex items-center gap-1.5" }, [label,
    el("input", { type: "date", class: "cor-input", min: dayIso(model.minDay), max: dayIso(model.maxDay), value: dayIso(value), onChange: (e) => { if (e.target.value) onPick(isoDay(e.target.value)); } })]);
  const acctSel = el("select", { class: "cor-input max-w-[220px]", "aria-label": "Account", onChange: (e) => setAcct(e.target.value) },
    [["all", "All accounts"], ...model.accounts.map((a) => [a, a])].map(([v, l]) => el("option", { value: v, selected: v === state.acct ? "selected" : null }, l)));
  card.appendChild(el("div", { class: "no-print flex flex-wrap items-center gap-3 mb-3 text-[12px] text-text-muted" }, [
    el("span", { class: "text-text-secondary font-medium" }, "Showing"),
    dateInput("From", state.r0, (d) => setRange(d, state.r1)),
    dateInput("To", state.r1, (d) => setRange(state.r0, d)),
    el("span", { class: "flex flex-wrap gap-1.5" }, presets.map(([l, a, b], i) => el("button", {
      type: "button", class: "filter-chip", "aria-pressed": String(i === activePreset), onClick: () => setRange(Math.max(a, model.minDay), b) }, l))),
    el("label", { class: "inline-flex items-center gap-1.5 ml-auto" }, ["Account", acctSel]),
  ]));
  card.appendChild(el("p", { class: "print-only text-[12px] mb-2" }, `Filter: ${dayLabelY(state.r0)} – ${dayLabelY(state.r1)}, ${state.acct === "all" ? "all accounts" : `account ${state.acct}`}. Times in ${zone}.`));

  const byDay = hoursByDay(model, state.acct);
  const dayTotal = new Map([...byDay].map(([d, row]) => [d, row.reduce((a, b) => a + b, 0)]));
  const silent = silentStretches(dayTotal, model.minDay, model.maxDay);
  const silentAt = (d) => silent.find(([a, b]) => d >= a && d <= b);
  // finding steps on each local day, after the account filter
  const stepsOn = new Map();
  findings.forEach((f, fi) => f.steps.forEach((s, k) => {
    if (s.lt == null || (state.acct !== "all" && s.account !== state.acct)) return;
    const d = dayIndex(s.lt);
    if (!stepsOn.has(d)) stepsOn.set(d, []);
    stepsOn.get(d).push({ f, fi, s, k });
  }));
  const topTier = (list) => list.reduce((t, x) => (TIER_RANK[x.f.tier] > TIER_RANK[t] ? x.f.tier : t), "low");

  // ---- flags --------------------------------------------------------------------------------
  const quiet = model.quiet;
  let oddCount = 0;
  for (let d = state.r0; d <= state.r1; d++) { const row = byDay.get(d); if (row && quiet) row.forEach((v, h) => { if (v > 0 && quiet[h]) oddCount++; }); }
  const silentIn = silent.filter(([a, b]) => b >= state.r0 && a <= state.r1);
  card.appendChild(el("div", { class: "flex flex-col gap-1 mb-3 text-[12px] text-text-secondary" }, [
    el("span", {}, quiet
      ? `Quiet hours for this machine (${zone}): ${quietList(quiet) || "none"} — each under 5% of the busiest hour, over ${model.totalEvents.toLocaleString()} acts. ${oddCount} active hour${oddCount === 1 ? "" : "s"} fall in them in this range.`
      : `Quiet hours: not assessed — ${model.totalEvents.toLocaleString()} dated act(s); at least ${MIN_EVENTS} are needed for a baseline.`),
    el("span", {}, silentIn.length
      ? `Silent stretch${silentIn.length > 1 ? "es" : ""}: ${silentIn.map(([a, b]) => `${dayLabel(a)} – ${dayLabelY(b)} (${b - a + 1} days)`).join(", ")}. ${SILENT_WORDING}.`
      : "No silent stretches (3 or more days with no records between active days) in this range."),
  ]));

  // ---- calendar: 53 weeks ending at the latest active day, paged by year ------------------
  const W = Math.max(320, card.clientWidth - 40);
  const calEnd = Math.min(model.maxDay, state.calEnd ?? model.maxDay), calStart = calEnd - 370;
  const off = weekdayOf(calStart), cols = Math.ceil((371 + off) / 7), cs = Math.max(6, Math.min(15, (W - 34) / cols - 3)), step = cs + 3;
  const nav = el("div", { class: "no-print flex items-center gap-2 mb-1 text-[12px] text-text-muted" }, [
    el("span", {}, `${dayLabelY(calStart)} – ${dayLabelY(calEnd)}`),
    calStart > model.minDay ? el("button", { type: "button", class: "filter-chip", onClick: () => ctx.setCalEnd(calEnd - 364) }, "‹ Earlier year") : null,
    calEnd < model.maxDay ? el("button", { type: "button", class: "filter-chip", onClick: () => ctx.setCalEnd(calEnd + 364) }, "Later year ›") : null,
  ]);
  card.appendChild(nav);
  const cal = add(card, "svg", { width: W, height: 7 * step + 22, "font-family": "IBM Plex Sans", role: "img", "aria-label": "Calendar of daily activity" });
  [1, 3, 5].forEach((r) => add(cal, "text", { x: 0, y: 18 + r * step + cs - 2, fill: "var(--color-text-muted)", "font-size": 10 }, WD[r]));
  let maxd = 1;
  for (let d = calStart; d <= calEnd; d++) maxd = Math.max(maxd, dayTotal.get(d) ?? 0);
  for (let d = calStart; d <= calEnd; d++) {
    const i = d - calStart, c = Math.floor((i + off) / 7), r = (i + off) % 7, x = 34 + c * step, y = 16 + r * step;
    if (new Date(d * DAY).getUTCDate() === 1) add(cal, "text", { x, y: 10, fill: "var(--color-text-muted)", "font-size": 10 }, monthOf(d));
    const n = dayTotal.get(d) ?? 0, st = stepsOn.get(d) ?? [], sil = silentAt(d), inR = d >= state.r0 && d <= state.r1;
    const ring = st.length ? SEV_VAR[topTier(st)] : sil ? SEV_VAR.medium : null;
    const sq = add(cal, "rect", { x, y, width: cs, height: cs, rx: 2.5, fill: n ? heat(0.12 + 0.78 * n / maxd) : "var(--color-bg-tertiary)", "fill-opacity": n ? null : 0.35,
      stroke: ring ?? "none", "stroke-width": 1.6, "stroke-dasharray": st.length ? null : "3 2", opacity: inR ? 1 : 0.3 });
    sq.addEventListener("click", (e) => { if (e.shiftKey && state.anchor != null) setRange(state.anchor, d); else { state.anchor = d; setRange(d, d); } });
    hover(sq, (e) => showTip(e, `${WD[weekdayOf(d)]} ${dayLabelY(d)}`, [
      ["Activity", n ? `${n.toLocaleString()} act(s)` : "no records"],
      ...(sil ? [["Silent", `${sil[1] - sil[0] + 1} days with no records. ${SILENT_WORDING}.`]] : []),
      ...st.slice(0, 6).map(({ f, s }) => [f.shortName, s.step]),
    ], ring));
  }
  card.appendChild(el("p", { class: "text-[11px] text-text-muted mt-1 mb-4" }, "Darker blue: busier day · dashed amber ring: silent stretch · solid ring: a finding step that day, in its severity colour · faded: outside the range."));

  // ---- hour heatmap for the range ---------------------------------------------------------
  const span = state.r1 - state.r0 + 1, perDay = span <= 14;
  const rows = [];
  if (perDay) for (let d = state.r0; d <= state.r1; d++) rows.push({ label: `${WD[weekdayOf(d)]} ${dayLabel(d)}`, days: [d] });
  else for (let k = 1; k <= 7; k++) { const dw = k % 7, days = []; for (let d = state.r0; d <= state.r1; d++) if (weekdayOf(d) === dw) days.push(d); rows.push({ label: WD[dw], days }); }
  card.appendChild(el("p", { class: "text-[13px] text-text-muted mb-2" }, [el("b", { class: "text-text-primary font-semibold" }, `${dayLabel(state.r0)} – ${dayLabelY(state.r1)}`), ` · ${span} day${span > 1 ? "s" : ""} · ${perDay ? "one row per day" : "average per weekday"} · hours in ${zone}`]));
  const L = 78, cw = (W - L) / 24, ch = 24;
  const hm = add(card, "svg", { width: W, height: rows.length * ch + 22, "font-family": "IBM Plex Sans", role: "img", "aria-label": "Activity by hour of day" });
  let vmax = 1;
  const cellVals = rows.map((row) => Array.from({ length: 24 }, (_, h) => row.days.reduce((s, d) => s + (byDay.get(d)?.[h] ?? 0), 0) / Math.max(1, row.days.length)));
  cellVals.forEach((r) => r.forEach((v) => { vmax = Math.max(vmax, v); }));
  rows.forEach((row, ri) => {
    const y = ri * ch;
    add(hm, "text", { x: 0, y: y + ch / 2 + 4, fill: "var(--color-text-secondary)", "font-size": 11 }, row.label);
    for (let h = 0; h < 24; h++) {
      const v = cellVals[ri][h], x = L + h * cw;
      const oddDays = quiet && quiet[h] ? row.days.filter((d) => (byDay.get(d)?.[h] ?? 0) > 0) : [];
      const here = row.days.flatMap((d) => stepsOn.get(d) ?? []).filter(({ s }) => hourOf(s.lt) === h);
      const mine = here.some((t) => t.fi === state.sel);
      const c = add(hm, "rect", { x: x + 1, y: y + 1, width: cw - 2, height: ch - 2, rx: 3, fill: v ? heat(0.08 + 0.85 * v / vmax) : "var(--color-bg-tertiary)", "fill-opacity": v ? null : 0.25,
        stroke: mine ? "var(--color-glow-blue-light)" : oddDays.length ? SEV_VAR.medium : "none", "stroke-width": 1.6, "stroke-dasharray": mine ? null : "3 2" });
      here.slice(0, 4).forEach(({ f, fi }, i) => add(hm, "circle", { cx: x + cw / 2 + (i - (Math.min(here.length, 4) - 1) / 2) * 7, cy: y + ch / 2, r: 3.2, fill: SEV_VAR[f.tier], opacity: fi === state.sel || !mine ? 1 : 0.5, "pointer-events": "none" }));
      hover(c, (e) => showTip(e, `${row.label} · ${String(h).padStart(2, "0")}:00–${String(h + 1).padStart(2, "0")}:00`, [
        ["Activity", `${Math.round(v * 10) / 10} act(s)${perDay ? "" : " (average)"}`],
        ...(oddDays.length ? [["Unusual", `activity in a quiet hour for this machine${perDay ? "" : ` on ${oddDays.map(dayLabel).join(", ")}`}`]] : []),
        ...here.slice(0, 6).map(({ f, s }) => [f.shortName, s.step]),
      ], here[0] ? SEV_VAR[here[0].f.tier] : oddDays.length ? SEV_VAR.medium : null));
      if (here.length) c.addEventListener("click", () => select(here[0].fi));
    }
  });
  [0, 3, 6, 9, 12, 15, 18, 21].forEach((h) => add(hm, "text", { x: L + h * cw + 2, y: rows.length * ch + 15, fill: "var(--color-text-muted)", "font-size": 10 }, `${String(h).padStart(2, "0")}:00`));
  card.appendChild(el("p", { class: "text-[11px] text-text-muted mt-1" }, "Darker blue: busier · dot: a finding step, in its severity colour · solid blue outline: the selected finding · dashed amber outline: activity in an hour this machine is normally quiet (judged per day, so averaging never hides one odd night)."));
}

/** Counts per bin for the storyline's machine-activity bars, from the same buckets as the heatmap. */
export function activityBins(model, acct, t0, t1, n) {
  const bins = new Array(n).fill(0);
  for (const b of model.buckets) {
    if ((acct !== "all" && b.acct !== acct) || b.lt < t0 || b.lt >= t1) continue;
    bins[Math.min(n - 1, Math.floor((b.lt - t0) / (t1 - t0) * n))] += b.n;
  }
  return bins;
}
