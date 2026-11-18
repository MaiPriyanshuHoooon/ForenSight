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

/** Assigns world x/y to hubs, modules and micro dots; the device sits at 0,0. */
export function layout(model) {
  const { hubs } = model, n = hubs.length || 1;
  const nodes = [];
  hubs.forEach((h, i) => {
    const a = -Math.PI / 2 + (i + 0.5) * (2 * Math.PI) / n + (i % 2 ? 0.08 : -0.06), R = 300 + ((i * 37) % 5) * 22;
    h.a = a; h.r = nodeR(h.total, 15, 24); h.x = Math.cos(a) * R; h.y = Math.sin(a) * R * 0.84; nodes.push(h);
    const per = [4, 7, 10];
    let idx = 0;
    for (let ring = 0; ring < 3 && idx < h.modules.length; ring++) {
      const cnt = Math.min(per[ring], h.modules.length - idx), dist = 118 + ring * 82, spread = 0.7 - ring * 0.08;
      for (let j = 0; j < cnt; j++, idx++) {
        const m = h.modules[idx], aa = a + (j - (cnt - 1) / 2) * spread + (ring % 2 ? 0.2 : 0);
        m.r = nodeR(m.total, 7, 13); m.x = h.x + Math.cos(aa) * dist; m.y = h.y + Math.sin(aa) * dist * 0.9; m.hub = h; nodes.push(m);
      }
    }
  });
  // relaxation: nodes keep clear of each other, the device and the labels' footprint
  for (let it = 0; it < 70; it++) {
    for (let i = 0; i < nodes.length; i++) {
      const A = nodes[i], d0 = Math.hypot(A.x, A.y), need0 = 150 + A.r;
      if (d0 < need0) { A.x += (A.x / (d0 || 1)) * (need0 - d0) * 0.5; A.y += (A.y / (d0 || 1)) * (need0 - d0) * 0.5; }
      for (let j = i + 1; j < nodes.length; j++) {
        const B = nodes[j], dx = B.x - A.x, dy = B.y - A.y, d = Math.hypot(dx, dy) || 0.01, min = A.r + B.r + (A.modules || B.modules ? 70 : 56);
        if (d < min) { const push = (min - d) / 2 / d; A.x -= dx * push; A.y -= dy * push; B.x += dx * push; B.y += dy * push; }
      }
    }
  }
  for (const m of model.modules) {
    const rnd = rng(m.id.length * 977 + m.total), dots = [], cap = Math.min(m.subs.length, 34);
    for (let i = 0; i < cap; i++) {
      const s = m.subs[i], th = i * 2.399963 + rnd() * 0.5, ring = Math.floor(i / 9), dist = m.r + 14 + ring * 11 + rnd() * 5;
      dots.push({ x: m.x + Math.cos(th) * dist, y: m.y + Math.sin(th) * dist, r: 1.6 + Math.min(2.4, Math.log10(1 + s.count) * 0.7), worst: s.worst, count: s.count, sub: s.sub });
    }
    m.dots = dots;
  }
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
