// Constellation model: investigator groups (hubs), modules (satellites) and sub-artifacts (micro dots) from the app's index. Pure, no DOM.
import archetypeMap from "../archetype-map.json";

// investigator question each hub answers (CLAUDE.md section 3.4 plus Findings and System); archetype -> group is the only table, module and sub-artifact names are never listed
export const GROUPS = [
  { id: "activity", name: "User Execution & Activity", icon: "pulse" },
  { id: "files", name: "User Files & Storage", icon: "folder" },
  { id: "comms", name: "Network & Communications", icon: "globe" },
  { id: "persist", name: "Persistence & Non-Standard Executables", icon: "repeat", short: "Persistence & Executables" },
  { id: "findings", name: "Findings & Hits", icon: "target" },
  { id: "system", name: "System & Device", icon: "cpu" },
];
const ARCH_GROUP = {
  "execution-ledger": "activity", "process-tree": "activity", "event-timeline": "activity", lifespan: "activity", console: "activity", calendar: "activity",
  "file-explorer": "files", content: "files",
  conversation: "comms", "web-journey": "comms", people: "comms", "connection-graph": "comms",
  "persistence-board": "persist", "permission-matrix": "persist", "app-shelf": "persist",
  "hits-in-context": "findings", "evidence-chain": "findings",
  "spec-sheet": "system",
};
export const RANK = { low: 1, medium: 2, high: 3, critical: 4 };
const NAMES = ["low", "medium", "high", "critical"];

/** Strongest tier in an index bucket, or null when nothing was scored. */
export function worstOfBucket(b) { return b.critical ? "critical" : b.high ? "high" : b.medium ? "medium" : b.low ? "low" : null; }
export const worstOfTiers = (a, b) => ((RANK[b] ?? 0) > (RANK[a] ?? 0) ? b : a ?? null);
/** A fact's explicit tier; unscored facts are null, never Low. */
export function tierOf(f) {
  switch (f?.Severity) { case "CriticalFde": case "CriticalIoc": return "critical"; case "High": return "high"; case "Medium": return "medium"; case "Low": return "low"; default: return null; }
}

const groupOfSub = (sub) => ARCH_GROUP[archetypeMap.map?.[sub]?.archetype] ?? null;

/** { hubs: [{id,name,total,worst,modules}], modules: [{id,name,group,total,worst,subs,incomplete}], total } from app.shown + app.index. */
export function buildModel(app) {
  const modules = [];
  for (const m of app.shown ?? []) {
    const idx = app.index.get(m.Id);
    if (!idx || idx.size === 0) continue;
    const subs = [...idx].map(([sub, b]) => ({ sub, count: b.count, bucket: b, worst: worstOfBucket(b) })).sort((a, b) => (RANK[b.worst] ?? 0) - (RANK[a.worst] ?? 0) || b.count - a.count);
    const votes = new Map();
    for (const s of subs) { const g = groupOfSub(s.sub); if (g) votes.set(g, (votes.get(g) ?? 0) + 1); }
    const group = m.Id.startsWith("analyzers.") ? "findings" : [...votes].sort((a, b) => b[1] - a[1])[0]?.[0] ?? "system";
    const bucket = { low: 0, medium: 0, high: 0, critical: 0 };
    for (const s of subs) for (const k of NAMES) bucket[k] += s.bucket[k] ?? 0;
    modules.push({ id: m.Id, name: m.DisplayName ?? m.Id, group, subs, total: subs.reduce((n, s) => n + s.count, 0), bucket, worst: worstOfBucket(bucket), incomplete: m.IncompleteReason ?? null });
  }
  const hubs = [];
  for (const g of GROUPS) {
    const mods = modules.filter((m) => m.group === g.id).sort((a, b) => b.total - a.total);
    if (!mods.length) continue;
    const bucket = { low: 0, medium: 0, high: 0, critical: 0 };
    for (const m of mods) for (const k of NAMES) bucket[k] += m.bucket[k];
    hubs.push({ ...g, name: g.name, total: mods.reduce((n, m) => n + m.total, 0), bucket, worst: worstOfBucket(bucket), modules: mods });
  }
  const total = hubs.reduce((n, h) => n + h.total, 0);
  hubs.forEach((h) => { h.share = total ? h.total / total : 0; });
  return { hubs, modules, total };
}

// deterministic pseudo-random so the universe looks the same on every open
const rng = (seed) => () => ((seed = (seed * 1664525 + 1013904223) >>> 0) / 4294967296);
export const nodeR = (total, lo, hi) => lo + (hi - lo) * Math.min(1, Math.log10(1 + total) / 5);

/** World x/y for every module (the primary hubs, clustered by investigator group), its sub-artifact orbs and satellites, and the group links; the device sits at 0,0. */
export function layout(model) {
  const mods = model.hubs.flatMap((h) => h.modules), n = mods.length || 1, rnd = rng(7 + n);
  let a0 = -Math.PI / 2, gap = 0.2;
  const span = (2 * Math.PI - gap * model.hubs.length) / n;
  model.hubs.forEach((h, hi) => {
    h.a0 = a0;
    h.modules.forEach((m, j) => {
      const a = a0 + (j + 0.5) * span + (rnd() - 0.5) * span * 0.35, R = 340 + (j % 3) * 90 + (hi % 2) * 30 + rnd() * 50;
      m.hub = h; m.a = a; m.r = nodeR(m.total, 22, 36); m.x = Math.cos(a) * R; m.y = Math.sin(a) * R * 0.84;
    });
    a0 += h.modules.length * span + gap;
  });
  for (let it = 0; it < 90; it++) for (let i = 0; i < mods.length; i++) {
    const A = mods[i], d0 = Math.hypot(A.x, A.y), need0 = 290;
    if (d0 < need0) { A.x += (A.x / (d0 || 1)) * (need0 - d0) * 0.5; A.y += (A.y / (d0 || 1)) * (need0 - d0) * 0.5; }
    for (let j = i + 1; j < mods.length; j++) {
      const B = mods[j], dx = B.x - A.x, dy = B.y - A.y, d = Math.hypot(dx, dy) || 0.01, min = 300;
      if (d < min) { const push = (min - d) / 2 / d; A.x -= dx * push; A.y -= dy * push; B.x += dx * push; B.y += dy * push; }
    }
  }
  for (const m of mods) {
    const r2 = rng(m.id.length * 977 + m.total), out = Math.atan2(m.y, m.x), orbs = [], sats = [];
    const no = Math.min(m.subs.length, 5), ns = Math.min(Math.max(0, m.subs.length - no), 11);
    for (let i = 0; i < no; i++) {
      const s = m.subs[i], th = out + (i - (no - 1) / 2) * 0.82 + (r2() - 0.5) * 0.4, d = m.r + 58 + r2() * 30;
      orbs.push({ x: m.x + Math.cos(th) * d, y: m.y + Math.sin(th) * d, r: 6 + Math.min(6, Math.log10(1 + s.count) * 1.5), worst: s.worst, count: s.count, sub: s.sub });
    }
    for (let i = 0; i < ns; i++) {
      const s = m.subs[no + i], par = orbs.length ? orbs[i % orbs.length] : m, th = Math.atan2(par.y - m.y, par.x - m.x) + (r2() - 0.5) * 2.1, d = 30 + r2() * 34;
      sats.push({ x: par.x + Math.cos(th) * d, y: par.y + Math.sin(th) * d, r: 2.2 + Math.min(2.8, Math.log10(1 + s.count) * 0.8), worst: s.worst, count: s.count, sub: s.sub, to: orbs.length ? i % orbs.length : -1 });
    }
    m.orbs = orbs; m.sats = sats;
  }
  model.groupLinks = [];
  for (const h of model.hubs) { const ms = [...h.modules].sort((p, q) => p.a - q.a); for (let i = 0; i + 1 < ms.length; i++) model.groupLinks.push([ms[i], ms[i + 1]]); if (ms.length > 2) model.groupLinks.push([ms[ms.length - 1], ms[0]]); }
  return model;
}

const TITLE_KEYS = ["title", "name", "display_name", "displayName", "path", "file_path", "filePath", "matchedValue", "matched_value", "process_name", "processName", "url", "host", "remote_address", "command", "cmdline", "description", "summary", "label", "bundle_id", "user", "username", "key", "value"];
const clip = (s, n) => (s.length > n ? `${s.slice(0, n - 1)}…` : s);
/** One readable headline for a fact row: the first descriptive field, a long path shortened to its tail. */
export function factTitle(f) {
  const F = f.Fields ?? {};
  let v = null;
  for (const k of TITLE_KEYS) { const x = F[k]; if (x != null && x !== "" && typeof x !== "object") { v = String(x); break; } }
  if (v == null) for (const x of Object.values(F)) if (typeof x === "string" && x.trim() && x.length < 400) { v = x; break; }
  v = (v ?? f.SubArtifact ?? "Record").replace(/[\u0000-\u001f]+/g, " ").trim();
  if (v.length > 60 && /[\\/]/.test(v)) { const tail = v.replace(/[\\/]+$/, "").split(/[\\/]/).pop(); if (tail) v = tail; }
  return clip(v, 90);
}

/** Strongest severity first, then original order; scored rows are never pushed behind unscored ones. */
export function rankFacts(facts) {
  return facts.map((f, i) => ({ f, i, r: RANK[tierOf(f)] ?? 0 })).sort((a, b) => b.r - a.r || a.i - b.i).map((x) => x.f);
}

const ISO = /^\d{4}-\d\d-\d\d[T ]\d\d:\d\d/;
/** The fact's own act time (first ISO field, preferring a key that says time/date), or null. */
export function factTime(f) {
  let best = null;
  for (const [k, v] of Object.entries(f.Fields ?? {})) { if (typeof v !== "string" || !ISO.test(v)) continue; const t = Date.parse(v); if (Number.isNaN(t)) continue; if (/time|date|utc|created|modified|start|seen/i.test(k)) return t; best ??= t; }
  return best;
}
/** Strongest severity first, then newest first, undated last; stable. */
export function rankByTime(facts) {
  return facts.map((f, i) => ({ f, i, r: RANK[tierOf(f)] ?? 0, t: factTime(f) ?? -Infinity })).sort((a, b) => b.r - a.r || b.t - a.t || a.i - b.i).map((x) => x.f);
}
