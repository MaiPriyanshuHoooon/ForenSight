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

/** Strongest tier in an index bucket, or null when nothing was scored. The index lumps unscored rows into its Low count, so `low` here is the scored-Low count (0 until the facts are read). */
export function worstOfBucket(b) { return b.critical ? "critical" : b.high ? "high" : b.medium ? "medium" : b.low ? "low" : null; }
export const worstOfTiers = (a, b) => ((RANK[b] ?? 0) > (RANK[a] ?? 0) ? b : a ?? null);
/** A fact's explicit tier; unscored facts are null, never Low. */
export function tierOf(f) {
  switch (f?.Severity) { case "CriticalFde": case "CriticalIoc": return "critical"; case "High": return "high"; case "Medium": return "medium"; case "Low": return "low"; default: return null; }
}

const RETIRED = new Set(["analyzers.posture"]);   // retired analyser: hidden on every screen
const groupOfSub = (sub) => ARCH_GROUP[archetypeMap.map?.[sub]?.archetype] ?? null;

/** { hubs: [{id,name,total,worst,modules}], modules: [{id,name,group,total,worst,subs,incomplete}], total } from app.shown + app.index. */
export function buildModel(app) {
  const modules = [];
  for (const m of app.shown ?? []) {
    if (RETIRED.has(m.Id)) continue;
    const idx = app.index.get(m.Id);
    if (!idx || idx.size === 0) continue;
    const subs = [...idx].map(([sub, b0]) => { const b = { ...b0, low: 0 }; return { sub, count: b.count, bucket: b, worst: worstOfBucket(b) }; }).sort((a, b) => (RANK[b.worst] ?? 0) - (RANK[a.worst] ?? 0) || b.count - a.count);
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

/** Replaces the index's Low (which counts unscored rows too) with the scored-Low count read from the facts, then re-derives every strongest tier. lowOf(moduleId, sub) -> number. */
export function refineLow(model, lowOf) {
  for (const m of model.modules) {
    m.bucket.low = 0;
    for (const s of m.subs) { s.bucket.low = lowOf(m.id, s.sub); m.bucket.low += s.bucket.low; s.worst = worstOfBucket(s.bucket); }
    m.worst = worstOfBucket(m.bucket);
    for (const o of [...(m.orbs ?? []), ...(m.sats ?? [])]) o.worst = worstOfBucket(o.bucket);
  }
  for (const h of model.hubs) { h.bucket.low = h.modules.reduce((n, m) => n + m.bucket.low, 0); h.worst = worstOfBucket(h.bucket); }
}

// deterministic pseudo-random so the universe looks the same on every open
const rng = (seed) => () => ((seed = (seed * 1664525 + 1013904223) >>> 0) / 4294967296);
const clampN = (v, a, b) => Math.max(a, Math.min(b, v));
export const nodeR = (total, lo, hi) => lo + (hi - lo) * Math.min(1, Math.log10(1 + total) / 5);

/** Pushes overlapping nodes apart; `core` keeps them clear of the device at 0,0. */
function relax(mods, min, core, iters) {
  for (let it = 0; it < iters; it++) for (let i = 0; i < mods.length; i++) {
    const A = mods[i], d0 = Math.hypot(A.x, A.y);
    if (d0 < core) { A.x += (A.x / (d0 || 1)) * (core - d0) * 0.5; A.y += (A.y / (d0 || 1)) * (core - d0) * 0.5; }
    for (let j = i + 1; j < mods.length; j++) {
      const B = mods[j], dx = B.x - A.x, dy = B.y - A.y, d = Math.hypot(dx, dy) || 0.01;
      if (d < min) { const push = (min - d) / 2 / d; A.x -= dx * push; A.y -= dy * push; B.x += dx * push; B.y += dy * push; }
    }
  }
}

/** World x/y for every module (the primary hubs, clustered by investigator group), its sub-artifact orbs and satellites, and the group links; the device sits at 0,0. `aspect` is the usable screen width over height, so the ring spreads to fill it. */
export function layout(model, aspect = 1.4) {
  const mods = model.hubs.flatMap((h) => h.modules), nH = model.hubs.length || 1;
  // one separated cluster per investigator group: cluster centres on a squarish ring stretched to the screen, each group's modules in a small ring of their own
  const sx = clampN(aspect, 0.8, 2.2) * 0.85, sy = 0.92, Rg = 780;
  model.hubs.forEach((h, hi) => {
    const ang = -Math.PI / 2 + ((hi + 0.5) / nH) * 2 * Math.PI, q = 1 / Math.cbrt(Math.abs(Math.cos(ang)) ** 3 + Math.abs(Math.sin(ang)) ** 3), n = h.modules.length, rr = n === 1 ? 0 : 110 + 30 * n;
    h.cx = Math.cos(ang) * Rg * q * sx; h.cy = Math.sin(ang) * Rg * q * sy; h.ang = ang;
    h.modules.forEach((m, j) => { const a = ang + Math.PI + (j / n) * 2 * Math.PI; m.hub = h; m.a = a; m.r = nodeR(m.total, 22, 36); m.x = h.cx + Math.cos(a) * rr; m.y = h.cy + Math.sin(a) * rr; });
  });
  relax(mods, 250, 0, 40);
  for (const m of mods) {
    const r2 = rng(m.id.length * 977 + m.total), out = m.hub.modules.length > 1 ? Math.atan2(m.y - m.hub.cy, m.x - m.hub.cx) : Math.atan2(m.y, m.x), orbs = [], sats = [];
    const no = Math.min(m.subs.length, 5), ns = Math.min(Math.max(0, m.subs.length - no), 11);
    for (let i = 0; i < no; i++) {
      const s = m.subs[i], th = out + (i - (no - 1) / 2) * 0.95 + (r2() - 0.5) * 0.3, d = m.r + 84 + r2() * 34;
      orbs.push({ x: m.x + Math.cos(th) * d, y: m.y + Math.sin(th) * d, r: 6 + Math.min(6, Math.log10(1 + s.count) * 1.5), worst: s.worst, count: s.count, sub: s.sub, bucket: s.bucket });
    }
    for (let i = 0; i < ns; i++) {
      const s = m.subs[no + i], par = orbs.length ? orbs[i % orbs.length] : m, th = Math.atan2(par.y - m.y, par.x - m.x) + (r2() - 0.5) * 2.1, d = 46 + r2() * 40;
      sats.push({ x: par.x + Math.cos(th) * d, y: par.y + Math.sin(th) * d, r: 2.2 + Math.min(2.8, Math.log10(1 + s.count) * 0.8), worst: s.worst, count: s.count, sub: s.sub, bucket: s.bucket, to: orbs.length ? i % orbs.length : -1 });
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

const ISO = /^\d{4}-\d\d-\d\d(?:[T ]\d\d:\d\d|$)/;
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


// ---- node icons: module id and display name decide the picture; the group is the fallback
const ICON_RULES = [
  [/download/, "download"], [/browser|web|safari|chrome|firefox/, "globe"], [/terminal|shell|console|zsh|bash|powershell|command/, "terminal"], [/usb|removable|peripheral|external/, "usb"],
  [/mail|messag|chat|conversation|sms|imessage/, "mail"], [/ios|android|mobile|phone|sysdiagnose/, "phone"], [/encrypt|bitlocker|filevault|vault|ram/, "lock"],
  [/cred|key|secret|ssh|password|keychain/, "key"], [/malware|yara|ioc|keyword|hash|hit/, "shield"], [/persist|launch|startup|cron|schedul|autorun/, "repeat"],
  [/network|wifi|dns|socket|connection|metrics/, "wifi"], [/cloud|sync|icloud|onedrive|dropbox/, "cloud"], [/delet|trash|recycle|carv/, "trash"],
  [/image|photo|picture|gallery|media|thumbnail/, "gallery"], [/event|log|timeline|activity|audit|journal/, "clock"], [/user|account|login|identity|profile/, "user"],
  [/container|docker|app|install|software/, "box"], [/database|sqlite|db/, "db"], [/content|document|extraction|file|mft|usn|fsevents|categor/, "doc"], [/folder|disk|volume|storage/, "folder"],
  [/process|memory|system|spec|hardware|osmetric|device|registry/, "cpu"],
];
const GROUP_ICON = Object.fromEntries(GROUPS.map((g) => [g.id, g.icon]));
/** Icon name (from shell/icons.js) for a module: the first rule its id or display name matches, else its group's icon. */
export function iconForModule(id, name = "", group = "system") {
  const hay = `${id} ${name}`.toLowerCase();
  for (const [re, ic] of ICON_RULES) if (re.test(hay)) return ic;
  return GROUP_ICON[group] ?? "cpu";
}

// ---- severity filter, shared by every level: a row counts when its tier is at or above the chosen minimum
export const SEV_STEPS = [["All", 0], ["Low", 1], ["Medium", 2], ["High", 3], ["Critical", 4]];
const TIER_KEYS = [null, "low", "medium", "high", "critical"];
/** Rows of exactly one tier in an index bucket {count,low,medium,high,critical}; tier 0 is every row. */
export function inTier(b, tier) { return tier ? b[TIER_KEYS[tier]] ?? 0 : b.count ?? 0; }
/** True when a fact is of exactly that tier (0 = every fact). */
export const isTier = (f, tier) => !tier || (RANK[tierOf(f)] ?? 0) === tier;

// ---- search: plain-language intents map to words the artifact names and briefs actually use
export const INTENTS = [
  { label: "Downloads", words: ["download", "quarantine", "downloaded"] },
  { label: "USB devices", words: ["usb", "removable", "external drive", "mounted", "volume"] },
  { label: "Logins", words: ["login", "logon", "sign in", "session", "authentication", "sudo", "ssh"] },
  { label: "Deleted files", words: ["deleted", "trash", "recycle", "carved", "recover"] },
  { label: "Emails", words: ["email", "mail", "mbox", "outlook", "message"] },
  { label: "Browser history", words: ["browser", "history", "visited", "url", "safari", "chrome", "firefox"] },
];
const norm = (t) => String(t ?? "").toLowerCase();
/** What the search box offers on focus: groups, the biggest sub-artifacts, severity filters and common intents. */
export function suggestions(model, limit = 8) {
  const subs = model.modules.flatMap((m) => m.subs.map((s) => ({ mod: m, sub: s.sub, count: s.count, worst: s.worst }))).sort((a, b) => b.count - a.count).slice(0, limit);
  return { groups: model.hubs.map((h) => ({ id: h.id, name: h.name, total: h.total })), subs, severities: [{ label: "High", min: 3 }, { label: "Critical", min: 4 }], intents: INTENTS };
}
/** Modules and sub-artifacts matching a query by name or plain-language brief; `expand(token)` is the smart-match synonym set. Name hits outrank brief hits. */
export function searchCatalog(model, briefs, q, expand = (t) => [t], limit = 8) {
  const toks = norm(q).split(/\s+/).filter(Boolean); if (!toks.length) return [];
  const intent = INTENTS.find((i) => norm(i.label) === norm(q).trim());
  const ex = (t) => { const e = expand(t); return Array.isArray(e) ? e : [...(e?.substring ?? []), ...(e?.boundary ?? [])]; };
  const sets = intent ? [intent.words] : toks.map((t) => [...new Set([t, ...ex(t)].map(norm))]);
  const score = (name, text) => { let tot = 0; for (const set of sets) { let best = 0; for (const w of set) { if (norm(name).includes(w)) best = Math.max(best, norm(name).startsWith(w) ? 6 : 4); else if (text.includes(w)) best = Math.max(best, 1.5); } if (!best) return 0; tot += best; } return tot; };
  const out = [];
  for (const m of model.modules) {
    const ms = score(m.name, norm(`${m.hub?.name ?? ""}`)); if (ms) out.push({ kind: "mod", mod: m, sub: null, name: m.name, desc: `${m.hub?.name ?? "Module"}, ${m.subs.length} sub-artifacts`, count: m.total, score: ms + 0.5 });
    for (const s of m.subs) { const b = briefs?.[s.sub], text = norm(`${b?.summary ?? ""} ${(b?.shows ?? []).join(" ")} ${m.name}`), sc = score(s.sub, text); if (sc) out.push({ kind: "sub", mod: m, sub: s.sub, name: s.sub, desc: b?.summary ?? `A ${m.name} artifact`, count: s.count, score: sc + Math.log10(1 + s.count) * 0.2 }); }
  }
  return out.sort((a, b) => b.score - a.score).slice(0, limit);
}

// ---- sub-artifact icons: the name decides first, then the artifact's archetype, then the module's own icon
const ARCH_ICON = { "execution-ledger": "play", "process-tree": "cpu", "event-timeline": "clock", lifespan: "clock", console: "terminal", calendar: "clock", "file-explorer": "folder", content: "doc", conversation: "mail", "web-journey": "globe", people: "user", "connection-graph": "wifi", "persistence-board": "repeat", "permission-matrix": "lock", "app-shelf": "box", "hits-in-context": "target", "evidence-chain": "link", "spec-sheet": "cpu" };
/** Icon name for a sub-artifact; `fallback` is its module's icon. */
export function iconForSub(sub, fallback = "doc") {
  const hay = String(sub).toLowerCase();
  for (const [re, ic] of ICON_RULES) if (re.test(hay)) return ic;
  return ARCH_ICON[archetypeMap.map?.[sub]?.archetype] ?? fallback;
}
