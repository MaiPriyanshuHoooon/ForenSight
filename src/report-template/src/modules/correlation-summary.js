import { ABSENT } from "./correlation-ui.js";

// Machine summary (gateway correlation-engine.md §3.10): Programs and Network endpoints, computed here from the module
// islands the report already carries, plus the Correlation Coverage record and the unlinked-signals listing.

/** A rule status that means the rule could not be judged (not a clean result); shared by the Checks line and Coverage. */
export const NOT_EVALUABLE = /not evaluable|did not run|\b0 rows/;
/** The Coverage fact's rules array; a missing or broken blob is no rules. */
export function parseRules(coverage) {
  try { const r = JSON.parse(coverage?.Fields?.rules ?? "[]"); return Array.isArray(r) ? r : []; } catch { return []; }
}
const PATH_FIELDS = ["path", "executable_path", "image", "data_NewProcessName", "executable", "target", "name_rot13_decoded"];
const ACCOUNT_FIELDS = ["user", "data_SubjectUserName", "account", "user_name"];



/** Every instant a fact carries (lists included), as epoch ms. */
function instantsOf(fields) {
  const out = [];
  for (const [k, v] of Object.entries(fields)) {
    if (ABSENT(v) || !/_utc$/.test(k)) continue;
    for (const part of String(v).split(/[,;]\s*/)) { const t = Date.parse(part); if (!Number.isNaN(t)) out.push(t); }
  }
  return out;
}

/** A program's display name: the .app bundle if the path is inside one, else the executable leaf; a bare version leaf ("2.1.209") takes its owning folder. */
export function programLabel(path) {
  const p = String(path).trim().replace(/^"|"$/g, "").replace(/\\/g, "/");
  const app = p.match(/([^/]+\.app)(?:\/|$)/i);
  if (app) return app[1];
  const parts = p.split("/").filter(Boolean);
  let i = parts.length - 1;
  if (i > 0 && /^v?\d+(\.\d+)+$/.test(parts[i])) { i--; if (i > 0 && /^versions?$/i.test(parts[i])) i--; }
  return parts[i] ?? "";
}
/** Apple- and distro-shipped executable locations: OS machinery, not a person's act (CLAUDE.md §2). */
const OS_SHIPPED = /^\s*"?\/(System|bin|sbin|usr\/(bin|sbin|libexec)|Library\/Apple)\//;
const SCORED = new Set(["Medium", "High", "Critical"]);
const POSIX_ABS = /^\s*"?\//;
/** Records that name a program without execution_sources (macOS execution evidence FrequencyStacker does not stack). */
function extraSource(f) {
  const F = f.Fields;
  if (f.SubArtifact === "App Usage" && !ABSENT(F.app)) return { name: String(F.app), path: null };
  if (f.SubArtifact === "Persistence (On-Disk Catalog)") { const t = !ABSENT(F.program) ? F.program : !ABSENT(F.name) ? F.name : null; return t && { name: programLabel(t), path: POSIX_ABS.test(t) ? t : null }; }
  if (f.SubArtifact === "Shell Command History" && !ABSENT(F.command)) {
    const tok = String(F.command).trim().split(/\s+/).filter((w) => !/^(sudo|env|nohup|time|exec)$/.test(w))[0];
    return tok && tok.includes("/") && !tok.startsWith("-") ? { name: programLabel(tok), path: tok } : null;
  }
  return null;
}

/** One row per program name, from every record carrying FrequencyStacker's execution_sources, plus UserAssist and the macOS App Usage / launch-item / shell-path records. */
export function buildPrograms(facts) {
  const progs = new Map(), pairs = new Set(), stock = new Set();
  const signing = signingIndex(facts);
  for (const f of facts) {
    const F = f.Fields;
    if (!F) continue;
    const stacked = !ABSENT(F.execution_sources) || f.SubArtifact === "UserAssist";
    const extra = stacked ? null : extraSource(f);
    if (!stacked && !extra) continue;
    let path = extra ? extra.path : PATH_FIELDS.map((k) => F[k]).find((v) => !ABSENT(v));
    if (!extra && ABSENT(path) && !ABSENT(F.name)) path = F.name; // a launch item with no target is named by its bundle id
    const label = extra ? extra.name : programLabel(path ?? "");
    const name = label.toLowerCase().replace(/\.app$/, ""); // Brave Browser.app and the App Usage name "Brave Browser" are one program
    // Windows names carry an extension; a macOS/Linux executable has none, so an absolute POSIX path also qualifies
    if (!name || (!extra && !/\.[a-z0-9]{2,4}$/.test(name) && !POSIX_ABS.test(path ?? ""))) continue;
    // a stock-path row is dropped unless an analyzer scored it Medium or above
    if (OS_SHIPPED.test(path ?? "") && !SCORED.has(f.Severity)) { stock.add(name); continue; }
    pairs.add(`${f.ModuleId}|${f.SubArtifact}`);
    let p = progs.get(name);
    if (p && /\.app$/i.test(label)) p.label = label;
    if (!p) progs.set(name, (p = { name, label, path, sources: new Set(), seen: 0, runs: null, sig: null, times: [], folders: new Set(), accounts: new Set(), refs: new Set() }));
    for (const s of String(F.execution_sources ?? f.SubArtifact).split(/,\s*/)) p.sources.add(s);
    p.seen = extra ? p.seen + 1 : Math.max(p.seen, Number(F.times_seen_in_scan) || 1);
    if (!ABSENT(F.run_count) && Number.isFinite(+F.run_count)) p.runs = Math.max(p.runs ?? 0, +F.run_count);
    // the record's own verdict, else any fact in the scan that checked the same path or hash; the worst one wins
    for (const v of [sigOf(F.signature_status), ...keysOf(F).map((k) => signing.get(k))]) if (v && (SIG_RANK[v] ?? 0) > (SIG_RANK[p.sig] ?? 0)) p.sig = v;
    for (const t of instantsOf(F)) p.times.push(t); // no spread: a Lab list can hold 100k+ instants
    const dir = String(path ?? "").replace(/[\\/][^\\/]*$/, "");
    if (dir && dir !== path) p.folders.add(dir);
    for (const k of ACCOUNT_FIELDS) if (!ABSENT(F[k])) p.accounts.add(String(F[k]));
    if (!ABSENT(F.finding_refs)) for (const r of String(F.finding_refs).split(",")) p.refs.add(r);
  }
  return { rows: [...progs.values()], pairs, osShipped: [...stock].filter((n) => !progs.has(n)).length };
}

/** AuthenticodeVerifier's verdict as a label; Unreadable and NotApplicable mean the question was not answered. */
const SIG_RANK = { signed: 1, unsigned: 2, "invalid signature": 3 };
const sigOf = (v) => ({ Trusted: "signed", Unsigned: "unsigned", Untrusted: "invalid signature" })[v] ?? null;
const normPath = (p) => String(p).trim().replace(/^"|"$/g, "").replace(/^\\\\\?\\/, "").replace(/^\\Device\\HarddiskVolume\d+/i, "").replace(/^[a-z]:/i, "").replace(/\\/g, "/").replace(/^\/+/, "").toLowerCase();
/** Join keys for a record: every full path it names (normalised, drive-less) and its SHA-1/SHA-256. */
function keysOf(F) {
  const out = [];
  for (const k of PATH_FIELDS) if (!ABSENT(F[k]) && /[\\/]/.test(F[k])) out.push(`p:${normPath(F[k])}`);
  if (!ABSENT(F.sha1)) out.push(`h:${String(F.sha1).toLowerCase()}`);
  if (!ABSENT(F.sha256)) out.push(`h:${String(F.sha256).toLowerCase()}`);
  return out;
}
/** Every signing verdict in the scan (Amcache, Shimcache, Run Keys, Scheduled Tasks, …), keyed by path and hash. */
function signingIndex(facts) {
  const idx = new Map();
  for (const f of facts) {
    const v = sigOf(f.Fields?.signature_status);
    if (!v) continue;
    for (const k of keysOf(f.Fields)) if ((SIG_RANK[v] ?? 0) > (SIG_RANK[idx.get(k)] ?? 0)) idx.set(k, v);
  }
  return idx;
}



// ---- coverage and unlinked signals ------------------------------------------------------------------



