import { timeOrder } from "./correlation-flow.js";
import { displayParts } from "./dom.js";

// One finding's steps grouped into distinct acts (one row per act, with count, mechanisms and date range); shared by the steps list, the flow strip, the summary and print.

const MON = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
const MATCHED = "Matched an indicator", MATCH_SUB = /keyword|hash|yara|regex|pattern|c2 endpoint/i;
const MECH = [[/run keys?|registry run/i, "Run key"], [/service/i, "service"], [/scheduled task/i, "scheduled task"], [/task events?/i, "task event"], [/prefetch/i, "Prefetch"], [/process execution/i, "process record"], [/logon|auth/i, "sign-in log"], [/journald/i, "system journal"], [/auditd/i, "audit log"], [/downloads?$/i, "download record"], [/shell command history/i, "shell history"], [/recycle bin/i, "Recycle Bin"]];
const lower = (t) => t.replace(/\b([A-Z])([a-z]+)\b/g, (_, a, b) => a.toLowerCase() + b);

/** A sub-artifact name in plain words: "Run key", "service", "XDG autostart". */
export function mechanism(sub) {
  const s = String(sub ?? ""), hit = MECH.find(([re]) => re.test(s));
  if (hit) return hit[1];
  const p = /\(([^)]+)\)/.exec(s);
  return lower(p ? p[1] : s.replace(/\s*\(.*\)/, "")).replace(/^live snapshot$/, "live snapshot");
}
const uniq = (xs) => { const seen = new Set(); return xs.filter((x) => x && !seen.has(x.toLowerCase()) && seen.add(x.toLowerCase())); };
/** "Run key, service, scheduled task", at most four then "+n more". */
export const listMechs = (m) => (m.length > 4 ? `${m.slice(0, 4).join(", ")}, +${m.length - 4} more` : m.join(", "));

const dayLabel = (ms, year) => { const [y, m, d] = displayParts(ms).day.split("-"); return `${+d} ${MON[+m - 1]}${year ? ` ${y}` : ""}`; };
const dayKey = (ms) => displayParts(ms).day;
/** "31 Aug" or "31 Aug – 21 Oct" (years added when they differ); "" when undated. */
export function rangeText(first, last) {
  if (first == null) return "";
  const y = displayParts(first).day.slice(0, 4) !== displayParts(last ?? first).day.slice(0, 4);
  return dayKey(first) === dayKey(last ?? first) ? dayLabel(first, y) : `${dayLabel(first, y)} – ${dayLabel(last, y)}`;
}
/** "on 31 Aug" or "between 31 Aug and 21 Oct"; "" when undated. */
export function whenPhrase(first, last) {
  if (first == null) return "";
  const y = displayParts(first).day.slice(0, 4) !== displayParts(last ?? first).day.slice(0, 4);
  return dayKey(first) === dayKey(last ?? first) ? `on ${dayLabel(first, y)}` : `between ${dayLabel(first, y)} and ${dayLabel(last, y)}`;
}

/** Acts of a finding in time order of first occurrence, undated last; nameOf(step) is the display name. */
export function groupActs(steps, nameOf) {
  const by = new Map();
  for (const s of timeOrder(steps)) {
    const match = /flagged/i.test(s.step) || MATCH_SUB.test(s.sub_artifact ?? ""), key = match ? "matched" : String(s.step).replace(/\s*\([^)]*\)\s*$/, "").toLowerCase();
    if (!by.has(key)) by.set(key, { key, match, name: match ? MATCHED : nameOf(s), steps: [] });
    by.get(key).steps.push(s);
  }
  const acts = [...by.values()].map((a) => {
    const t = a.steps.map((s) => s.ms).filter((x) => x != null);
    return { ...a, n: a.steps.reduce((n, s) => n + Math.max(1, s.record_count || 1), 0), first: t.length ? Math.min(...t) : null, last: t.length ? Math.max(...t) : null, mechs: uniq(a.steps.map((s) => mechanism(s.sub_artifact))) };
  });
  return acts.map((a, i) => [a, i]).sort(([a, i], [b, j]) => (a.first == null) - (b.first == null) || (a.first ?? 0) - (b.first ?? 0) || i - j).map(([a]) => a);
}
