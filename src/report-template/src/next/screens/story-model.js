// Story model: re-buckets Activity Day facts to the target's local day, cuts chapters, ranks key acts, builds the recent day rows.
// Pure functions (no DOM) so the test suite can run them; the zone comes from correlation-ui's toLocal.
import { findFirstUse } from "./first-use.js";
import { toLocal } from "../../modules/correlation-ui.js";
import { buildPerson } from "../../modules/user-activity.js";
import { buildStory } from "../../modules/insight-story.js";

export const DAY = 864e5, GAP_DAYS = 14, SPARSE_ACTS = 10, SPARSE_DAYS = 3, MONTH_LADDER_DAYS = 62, EPISODE_MIN = 15, EPISODE_ACTS = 3, SESSION_GAP = 300e3;
const MON = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], WD = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const kd = (k) => new Date(`${k.slice(0, 10)}T00:00:00Z`);
export const addDays = (k, n) => new Date(kd(k).getTime() + n * DAY).toISOString().slice(0, 10);
export const daysBetween = (a, b) => Math.round((kd(b) - kd(a)) / DAY);
const parts = (k) => { const d = kd(k); return [d.getUTCDate(), MON[d.getUTCMonth()], d.getUTCFullYear()]; };

/** One date with its year; a single day is one date, never "X to X"; a range always carries its year(s). */
export const oneDate = (k) => parts(k).join(" ");
export const weekdayDate = (k) => `${WD[kd(k).getUTCDay()]} ${oneDate(k)}`;
export function range(a, b) {
  if (a === b) return oneDate(a);
  const [d1, m1, y1] = parts(a), [d2, m2, y2] = parts(b);
  if (y1 !== y2) return `${d1} ${m1} ${y1} – ${d2} ${m2} ${y2}`;
  return m1 !== m2 ? `${d1} ${m1} – ${d2} ${m2} ${y2}` : `${d1} – ${d2} ${m2} ${y2}`;
}
/** Length wording: days under 14, weeks under 60, months under 730, then years and months. */
export function span(n) {
  if (n < 14) return `${n} ${n === 1 ? "day" : "days"}`;
  if (n < 60) return `${Math.round(n / 7)} weeks`;
  if (n < 730) return `${Math.round(n / 30.44)} months`;
  const tm = Math.round(n / 30.44), y = Math.floor(tm / 12), m = tm % 12;
  return `${y} year${y > 1 ? "s" : ""}${m ? ` ${m} month${m > 1 ? "s" : ""}` : ""}`;
}
export const monthName = (mk) => `${MON[+mk.slice(5, 7) - 1]} ${mk.slice(0, 4)}`;

const ms = (iso) => { const t = iso ? Date.parse(iso) : NaN; return Number.isNaN(t) ? null : t; };
const localKey = (t) => new Date(toLocal(t)).toISOString().slice(0, 10);
const minuteOfDay = (t) => { const d = new Date(toLocal(t)); return d.getUTCHours() * 60 + d.getUTCMinutes(); };

/** Activity Day facts (UTC day, 96 quarter-hour buckets) re-bucketed to the local day: Map<localDay, acts>. */
export function localDayCounts(activityDays, offsetMs) {
  const out = new Map();
  for (const f of activityDays) {
    const F = f.Fields ?? {}, base = Date.parse(`${F.day_utc}T00:00:00Z`);
    if (Number.isNaN(base)) continue;
    String(F.quarter_hour_counts ?? "").split(",").forEach((c, i) => {
      const n = +c; if (!n) return;
      const k = new Date(base + i * 900e3 + offsetMs).toISOString().slice(0, 10);
      out.set(k, (out.get(k) ?? 0) + n);
    });
  }
  return out;
}

/** Cut chapters wherever nothing was recorded for more than gap days; light use = under 10 acts or under 3 active days. */
export function buildChapters(dayCounts, gap = GAP_DAYS) {
  const keys = [...dayCounts.keys()].sort(), out = [];
  let cur = null;
  for (const k of keys) {
    if (!cur || daysBetween(cur.b, k) > gap) out.push((cur = { a: k, b: k, list: [] }));
    cur.b = k; cur.list.push([k, dayCounts.get(k)]);
  }
  for (const c of out) {
    c.days = c.list.length; c.acts = c.list.reduce((s, [, n]) => s + n, 0);
    c.busiest = c.list.reduce((m, x) => (x[1] > m[1] ? x : m), c.list[0]);
    c.sparse = c.acts < SPARSE_ACTS || c.days < SPARSE_DAYS;
    c.len = daysBetween(c.a, c.b) + 1;
  }
  return out;
}
/** Runs of neighbouring light-use chapters fold into one block. */
export function foldBlocks(chapters) {
  const out = [];
  for (const c of chapters) {
    const last = out[out.length - 1];
    if (c.sparse && last?.sparse) last.items.push(c); else out.push(c.sparse ? { sparse: true, items: [c] } : c);
  }
  for (const b of out) if (b.sparse) { b.a = b.items[0].a; b.b = b.items[b.items.length - 1].b; b.acts = b.items.reduce((s, c) => s + c.acts, 0); b.days = b.items.reduce((s, c) => s + c.days, 0); }
  return out;
}
/** Splits day counts at first use: days from the first-use day on, and one counted group for acts dated earlier (evidence, never a quiet gap). */
export function anchorCounts(allCounts, firstUse, off = 0) {
  const fuKey = firstUse ? new Date(firstUse.ms + off).toISOString().slice(0, 10) : null, counts = new Map(), preCounts = new Map();
  for (const [k, n] of allCounts) (fuKey && k < fuKey ? preCounts : counts).set(k, n);
  const keys = [...preCounts.keys()].sort();
  return { counts, pre: preCounts.size ? { days: preCounts.size, acts: [...preCounts.values()].reduce((a, b) => a + b, 0), first: keys[0], last: keys[keys.length - 1] } : null };
}
export function monthTotals(dayCounts) {
  const m = new Map();
  for (const [k, n] of dayCounts) m.set(k.slice(0, 7), (m.get(k.slice(0, 7)) ?? 0) + n);
  return m;
}

const BIN = /\.(dmg|pkg|zip|app|exe|msi|crx|sig|tar|gz|tgz|7z|rar|iso|sh|command|jar|apk)$/i;
const stem = (n) => String(n).toLowerCase().replace(/[-_ ]?\d+(\.\d+)+.*$/, "").replace(/\.\w{1,5}$/, "").replace(/[_-]fuse-t$/i, "");
export const SCORE = { Finding: 100, FirstUse: 80, DownloadBin: 70, Deleted: 65, USB: 60, Installed: 55, Download: 35 };
/** Today's rows mix intents, notifications and sync records (null vendor); the rebuilt sittings carry focused_seconds and are all real focus. */
export const realApp = (F) => F.focused_seconds != null || (!!F.vendor && !/siri/i.test(F.bundle_id ?? ""));
export const appName = (F) => F.app || String(F.bundle_id ?? "").split(".").pop() || "Unknown";
const base = (p) => String(p ?? "").split(/[\\/]/).filter(Boolean).pop() ?? "";

/** Every dated act that can be a key act, one record each (browser and quarantine copies of one download are merged). */
export function collectActs(facts) {
  const acts = [], seen = new Set(), push = (a) => { if (!a) return; const k = `${a.kind}|${a.day}|${a.name}`; if (a.name && !seen.has(k)) { seen.add(k); acts.push(a); } };
  const mk = (t, kind, name, src, score, extra) => (t == null ? null : { t, day: localKey(t), m: minuteOfDay(t), kind, name, src, score, ...extra });
  for (const f of facts) {
    const F = f.Fields ?? {}, s = f.SubArtifact;
    if (s === "Downloads") { const n = base(F.target_path); push(mk(ms(F.start_utc), "Downloaded", n, F.browser ?? "Browser", BIN.test(n) ? SCORE.DownloadBin : SCORE.Download)); }
    else if (s === "Download Provenance (Quarantine)") { const n = F.file_name; push(mk(ms(F.quarantined_utc), "Downloaded", n, "Quarantine record", BIN.test(n ?? "") ? SCORE.DownloadBin : SCORE.Download)); }
    else if (s === "Trash") push(mk(ms(F.deletion_time_utc), "Deleted", base(F.original_path), "Trash", SCORE.Deleted));
    else if (s === "Installed Applications" && F.name && !/^apple$/i.test(F.obtained_from ?? "") && !/^\/System\//.test(F.install_location ?? "")) push(mk(ms(F.last_modified), "Installed", F.name, "App bundle modified", SCORE.Installed));
  }
  for (const e of buildPerson(facts).events) if (e.kind === "USB" && / connected$/.test(e.text)) push(mk(e.t, "USB", e.text.replace(/ connected$/, ""), "USB history", SCORE.USB));
  return acts;
}
/** First use in the App Usage record (never "first ever": macOS keeps about four weeks) of a non-Apple app, after the record's first day. */
export function firstUses(appRows) {
  const first = new Map(); let lo = Infinity;
  for (const f of appRows) {
    const F = f.Fields ?? {}, t = ms(F.start_utc); if (t == null || !realApp(F)) continue;
    lo = Math.min(lo, t);
    const id = F.bundle_id || F.app; if (!id || /^com\.apple\./i.test(id)) continue;
    if (!first.has(id) || t < first.get(id).t) first.set(id, { t, name: appName(F) });
  }
  const cut = lo + DAY;
  return [...first.values()].filter((x) => x.t >= cut).map((x) => ({ t: x.t, day: localKey(x.t), m: minuteOfDay(x.t), kind: "FirstUse", name: x.name, src: "first use recorded", score: SCORE.FirstUse }));
}
/** Same kind, same day, same name stem collapse to one line with a count. */
export function aggregate(acts) {
  const m = new Map();
  for (const a of acts) { const k = `${a.kind}|${a.day}|${stem(a.name)}`, e = m.get(k); if (e) { e.n++; e.t = Math.min(e.t, a.t); } else m.set(k, { ...a, n: 1 }); }
  return [...m.values()];
}
export const topActs = (acts, n = 6) => [...acts].sort((a, b) => b.score - a.score || b.t - a.t).slice(0, n).sort((a, b) => a.t - b.t);

/** Acts within 15 minutes of each other form an episode; only clusters of 3 or more get a line. */
export function episodes(marks, within = EPISODE_MIN, min = EPISODE_ACTS) {
  const out = [];
  for (const m of [...marks].sort((a, b) => a.m - b.m)) { const l = out[out.length - 1]; if (l && m.m - l.m1 <= within) { l.items.push(m); l.m1 = m.m; } else out.push({ m0: m.m, m1: m.m, items: [m] }); }
  const VERB = { Downloaded: "downloaded", Deleted: "moved to Trash", Installed: "installed", USB: "connected", FirstUse: "opened" };
  return out.filter((e) => e.items.length >= min).map((e) => {
    const by = {}; e.items.forEach((i) => (by[i.kind] ??= new Set()).add(i.name));
    const names = [...new Set(e.items.map((i) => (stem(i.name) || i.name)))].slice(0, 2);
    const verbs = Object.entries(by).map(([k, v]) => `${VERB[k] ?? k} ${v.size > 1 ? `${v.size} ${k === "Installed" ? "apps" : "files"}` : [...v][0]}`);
    return { ...e, title: names.join(", "), verbs };
  });
}

/** Screen sessions per local day (App Usage records joined within 5 minutes, split at midnight), on-screen time and the main app. */
export function recentDays(appRows) {
  const iv = [];
  for (const f of appRows) { const F = f.Fields ?? {}, a = ms(F.start_utc), b = ms(F.end_utc); if (a != null && b != null && b >= a && realApp(F)) iv.push({ a, b, app: appName(F), sec: Number(F.focused_seconds ?? F.duration_seconds) || 0 }); }
  iv.sort((x, y) => x.a - y.a);
  const merged = [];
  for (const r of iv) { const l = merged[merged.length - 1]; if (l && r.a - l.b <= SESSION_GAP) l.b = Math.max(l.b, r.b); else merged.push({ a: r.a, b: r.b }); }
  const days = new Map(), day = (k) => days.get(k) ?? days.set(k, { s: [], tot: 0, apps: new Map(), marks: [] }).get(k);
  for (const s of merged) {
    let a = s.a;
    while (a < s.b) {
      const k = localKey(a), end = Math.min(s.b, a + (DAY - (toLocal(a) % DAY)));
      const d = day(k); d.s.push([minuteOfDay(a), Math.max(minuteOfDay(a) + 1, minuteOfDay(a) + (end - a) / 60e3)]); d.tot += (end - a) / 1e3; a = end;
    }
  }
  for (const r of iv) { const d = day(localKey(r.a)); d.apps.set(r.app, (d.apps.get(r.app) ?? 0) + r.sec); }
  for (const d of days.values()) d.top = [...d.apps].sort((x, y) => y[1] - x[1])[0]?.[0] ?? "";
  return days;
}

/** "2025-02-10..2025-05-01" as { from, to } (earlier first); a single day or anything else is null. */
export function parseRange(s) {
  const m = /^(\d{4}-\d\d-\d\d)\.\.(\d{4}-\d\d-\d\d)$/.exec(String(s ?? "")); if (!m) return null;
  const [from, to] = [m[1], m[2]].sort(); return { from, to };
}
/** True when a local day key is inside the range (always true without one). */
export const inRange = (day, r) => !r || (day >= r.from && day <= r.to);
/** Day counts restricted to a range. */
export function scopeCounts(counts, r) { if (!r) return counts; const out = new Map(); for (const [k, n] of counts) if (inRange(k, r)) out.set(k, n); return out; }

/** The report's reference instant (the correlation coverage time, else now) and the target's local offset at it: the one definition of a day, shared with Constellation. */
export const refTime = (facts) => { const t = Date.parse(facts.find((f) => f.SubArtifact === "Correlation Coverage" && f.ModuleId === "analyzers.correlation")?.Fields?.reference_time_utc); return Number.isFinite(t) ? t : Date.now(); };
export const localOffset = (ref) => toLocal(ref) - ref;

/** Everything Story draws, from the facts; with a range, only its days, acts and findings. */
export function buildModel(facts, ref, rng = null) {
  const act = facts.filter((f) => f.SubArtifact === "Activity Day"), off = localOffset(ref);
  const firstUse = findFirstUse(facts), anch = anchorCounts(localDayCounts(act, off), firstUse, off), counts = scopeCounts(anch.counts, rng), pre = anch.pre;
  const chapters = buildChapters(counts), blocks = foldBlocks(chapters);
  const appRows = facts.filter((f) => f.SubArtifact === "App Usage" && f.ModuleId === "macos.artifacts");
  const findings = buildStory(facts), dated = findings.filter((f) => f.t0 != null).map((f) => ({ t: f.t0, day: localKey(f.t0), kind: "Finding", name: f.line, src: "Correlated finding", score: SCORE.Finding, f })).filter((d) => inRange(d.day, rng));
  const raw = [...collectActs(facts), ...firstUses(appRows)].filter((x) => inRange(x.day, rng)), all = aggregate([...raw, ...dated]);
  const web = new Map(), sea = new Map(), bump = (m, t) => { if (t != null) { const k = localKey(t); m.set(k, (m.get(k) ?? 0) + 1); } };
  for (const f of facts) { if (f.SubArtifact === "Browsing History") bump(web, ms(f.Fields?.visit_time_utc)); else if (f.SubArtifact === "Search Terms") bump(sea, ms(f.Fields?.searched_at_utc)); }
  const sum = (m, a, b) => { let n = 0; for (const [k, v] of m) if (k >= a && k <= b) n += v; return n; };
  for (const c of chapters) { c.key = topActs(all.filter((x) => x.day >= c.a && x.day <= c.b)); c.web = sum(web, c.a, c.b); c.search = sum(sea, c.a, c.b); }
  const undated = rng ? [] : findings.filter((f) => f.t0 == null), hiddenUndated = rng ? findings.filter((f) => f.t0 == null).length : 0;
  // the newest stretch is still running when the scan came within the quiet days that would have ended it
  const end = chapters[chapters.length - 1]?.b, ongoing = !rng && end != null && daysBetween(end, localKey(ref)) <= GAP_DAYS;
  return { ongoing, range: rng, hiddenUndated, counts, pre, firstUse, chapters, blocks, all, raw, dated, undated, appRows, off, first: [...counts.keys()].sort()[0], last: [...counts.keys()].sort().pop(), activeDays: counts.size, days: appRows.length && !rng ? recentDays(appRows) : new Map() };
}
