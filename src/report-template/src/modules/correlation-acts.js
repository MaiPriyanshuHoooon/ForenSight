import { timeOrder } from "./correlation-flow.js";
import { displayParts } from "./dom.js";

// One finding's steps grouped into distinct acts (one row per act, with count, mechanisms and date range); shared by the steps list, the flow strip, the summary and print.

const MON = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
const MATCHED = "Matched an indicator", MATCH_SUB = /keyword|hash|yara|regex|pattern|c2 endpoint/i;
// sub-artifact name -> the words an investigator would use for that source
const MECH = [[/persistence path evasion/i, "unusual startup location"], [/binary integrity heuristic/i, "unusual launch location"], [/binary integrity/i, "file type mismatch"], [/hash match/i, "hash list"], [/keyword hit/i, "keyword list"], [/yara/i, "YARA rule"], [/regex hit|pattern/i, "pattern match"], [/c2 endpoint/i, "indicator list"], [/pii hit/i, "personal data match"], [/run keys?|registry run/i, "Run key"], [/service installs?|^services?$/i, "service"], [/scheduled tasks?/i, "scheduled task"], [/task events?/i, "scheduled task run"], [/prefetch/i, "Prefetch"], [/process execution|process snapshot/i, "running process"], [/amcache/i, "Amcache"], [/shimcache/i, "Shimcache"], [/bam/i, "BAM"], [/logon|auth/i, "sign-in log"], [/account changes/i, "account change log"], [/journald/i, "system journal"], [/auditd/i, "audit log"], [/downloads?$/i, "download history"], [/shell command history/i, "shell history"], [/recycle bin/i, "Recycle Bin"], [/usnjrnl|file activity/i, "file-system journal"], [/lnk/i, "shortcut file"], [/network connections/i, "network connection"], [/log tampering/i, "log clearing"], [/cloud-sync/i, "cloud-sync folder"], [/persistence \(cron\)/i, "cron job"], [/xdg autostart/i, "autostart entry"], [/systemd/i, "systemd unit"]];
const TYPE = [[/run key/i, "Run key"], [/service/i, "service"], [/task/i, "scheduled task"], [/startup/i, "startup folder"], [/cron/i, "cron job"], [/autostart|xdg/i, "autostart entry"], [/systemd/i, "systemd unit"], [/launch/i, "launch agent"]];
const lower = (t) => t.replace(/\b([A-Z])([a-z]+)\b/g, (_, a, b) => a.toLowerCase() + b);
const SCRUB = /\b(live snapshot|heuristic|evasion)\b/gi;

/** A step's source in plain words: "Run key", "scheduled task run", "unusual startup location". F is the cited artefact's fields when known (a persistence row names its own type). */
export function mechanism(step, F) {
  const sub = typeof step === "string" ? step : step?.sub_artifact, s = String(sub ?? "");
  if (/persistence \(live snapshot\)/i.test(s)) { const t = String(F?.type ?? ""); return TYPE.find(([re]) => re.test(t))?.[1] ?? (t ? lower(t) : "startup entry"); }
  const hit = MECH.find(([re]) => re.test(s));
  if (hit) return hit[1];
  const p = /\(([^)]+)\)/.exec(s);
  return lower(p ? p[1] : s.replace(/\s*\(.*\)/, "")).replace(SCRUB, "").trim() || "source";
}
const ALIAS = /^(nt authority\\)?(local ?system|system)$/i;
/** SYSTEM, localsystem and NT AUTHORITY\SYSTEM are one account. */
export const canonAccount = (a) => (ALIAS.test(String(a ?? "").trim()) ? "SYSTEM" : a);
const uniq = (xs) => { const seen = new Set(); return xs.filter((x) => x && !seen.has(x.toLowerCase()) && seen.add(x.toLowerCase())); };
/** "Run key, service, scheduled task", at most four then "+n more". */
export const listMechs = (m0) => { const m = m0.length > 1 ? m0.filter((x) => x !== "startup entry") : m0; return m.length > 4 ? `${m.slice(0, 4).join(", ")}, +${m.length - 4} more` : m.join(", "); };

const p2 = (n) => String(n).padStart(2, "0");
const timeOf = (ms) => { const d = displayParts(ms); return `${p2(d.hour)}:${p2(d.minute)}`; };
const dayLabel = (ms, year) => { const [y, m, d] = displayParts(ms).day.split("-"); return `${+d} ${MON[+m - 1]}${year ? ` ${y}` : ""}`; };
const dayKey = (ms) => displayParts(ms).day;
/** "1 Sep 03:40", the one format for a single time. */
export const timeText = (ms) => (ms == null ? "" : `${dayLabel(ms, false)} ${timeOf(ms)}`);
/** One time as "1 Sep 03:40"; a range as "8 Sep – 21 Oct" (same day: "1 Sep 03:40 – 04:10"); years added when they differ; "" when undated. */
export function rangeText(first, last) {
  if (first == null) return "";
  last ??= first;
  if (first === last) return timeText(first);
  const y = displayParts(first).day.slice(0, 4) !== displayParts(last).day.slice(0, 4);
  return dayKey(first) === dayKey(last) ? `${timeText(first)} – ${timeOf(last)}` : `${dayLabel(first, y)} – ${dayLabel(last, y)}`;
}
/** "on 31 Aug" or "between 31 Aug and 21 Oct"; "" when undated. */
export function whenPhrase(first, last) {
  if (first == null) return "";
  const y = displayParts(first).day.slice(0, 4) !== displayParts(last ?? first).day.slice(0, 4);
  return dayKey(first) === dayKey(last ?? first) ? `on ${dayLabel(first, y)}` : `between ${dayLabel(first, y)} and ${dayLabel(last, y)}`;
}

/** Acts of a finding in time order of first occurrence, undated last; nameOf(step) is the display name. */
export function groupActs(steps, nameOf, factOf = null) {
  const by = new Map();
  for (const s of timeOrder(steps)) {
    const match = /flagged/i.test(s.step) || MATCH_SUB.test(s.sub_artifact ?? ""), key = match ? "matched" : String(s.step).replace(/\s*\([^)]*\)\s*$/, "").toLowerCase();
    if (!by.has(key)) by.set(key, { key, match, name: match ? MATCHED : nameOf(s), steps: [] });
    by.get(key).steps.push(s);
  }
  const acts = [...by.values()].map((a) => {
    const t = a.steps.flatMap((s) => [s.ms, s.last_act_utc ? Date.parse(s.last_act_utc) : null]).filter((x) => x != null && !Number.isNaN(x));
    return { ...a, n: a.steps.reduce((n, s) => n + Math.max(1, s.record_count || 1), 0), first: t.length ? Math.min(...t) : null, last: t.length ? Math.max(...t) : null, mechs: uniq(a.steps.map((s) => mechanism(s, factOf?.(s)))) };
  });
  return acts.map((a, i) => [a, i]).sort(([a, i], [b, j]) => (a.first == null) - (b.first == null) || (a.first ?? 0) - (b.first ?? 0) || i - j).map(([a]) => a);
}
