import { el, clear, fmtInstant } from "./dom.js";
import { SEV_VAR, TIER_RANK, ABSENT, leaf, cardHead, dayIndex, toLocal, shortWhen, pager, maxOf, resizableTable } from "./correlation-ui.js";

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
const RISKY_DIR = /[\\/](downloads|temp|tmp|desktop|appdata[\\/]roaming|appdata[\\/]local[\\/]temp)([\\/]|$)/i;

/** Truncation records (shell `Truncations`) that touch any of the given (module, sub-artifact) pairs. */
export function truncationsFor(truncations, pairs) {
  return truncations.filter((t) => pairs.has(`${t.ModuleId}|${t.SubArtifact}`) && t.Total > t.Carried);
}

export function truncationNote(list) {
  if (list.length === 0) return null;
  return el("p", { class: "text-[12px] text-warning-amber mb-2" },
    `Built from the rows in this report, which the volume budget trimmed: ${list.map((t) => `${t.SubArtifact} ${t.Carried.toLocaleString()} of ${t.Total.toLocaleString()}`).join("; ")}. ` +
    "The rest are in facts.json beside this file, so a program or endpoint can be missing here and still be on the machine.");
}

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

let pgMode = "most", pgUnsigned = false;

export function renderPrograms(card, { programs, truncations, state, findingById, select, refresh }) {
  clear(card);
  card.appendChild(cardHead("Programs", "Every program the scan saw run or registered to run, how many records name it, whether it is signed, and the folder it ran from. Built from Prefetch, UserAssist, Amcache and every other record that carries an execution-source count." + (programs.osShipped ? ` ${programs.osShipped.toLocaleString()} OS-shipped programs not listed.` : "")));
  card.appendChild(truncationNote(truncationsFor(truncations, programs.pairs)) ?? el("span"));
  const inRange = (p) => (p.times.length === 0 ? state.r0 <= state.minDay && state.r1 >= state.maxDay : p.times.some((t) => { const d = dayIndex(toLocal(t)); return d >= state.r0 && d <= state.r1; }));
  const onAcct = (p) => state.acct === "all" || p.accounts.has(state.acct);
  const filtered = programs.rows.filter((p) => inRange(p) && onAcct(p));
  const isBad = (p) => p.sig === "unsigned" || p.sig === "invalid signature";
  const unsignedN = filtered.filter(isBad).length;
  const shown = filtered.filter((p) => !pgUnsigned || isBad(p)).sort((a, b) => (pgMode === "most" ? b.seen - a.seen : a.seen - b.seen) || a.name.localeCompare(b.name));

  card.appendChild(el("div", { class: "no-print flex flex-wrap items-center gap-3 mb-3" }, [
    el("div", { class: "flex gap-1.5" }, [["most", "Most seen"], ["rare", "Rarest"]].map(([k, l]) => el("button", { type: "button", class: "filter-chip", "aria-pressed": String(pgMode === k), onClick: () => { pgMode = k; refresh(); } }, l))),
    el("label", { class: "inline-flex items-center gap-1.5 text-[12px] text-text-secondary cursor-pointer" }, [
      el("input", { type: "checkbox", class: "accent-accent-cyan", checked: pgUnsigned ? "checked" : null, onChange: (e) => { pgUnsigned = e.target.checked; refresh(); } }),
      "Only unsigned or invalid ", el("b", { class: "text-warning-amber" }, String(unsignedN))]),
  ]));
  if (programs.rows.length === 0) {
    card.appendChild(el("p", { class: "text-[13px] text-text-muted py-4" }, "No execution records are in this report, so there is no program list. An empty list here is not proof nothing ran: the execution collectors may not have run on this scan."));
    return;
  }
  const max = Math.log10(maxOf(filtered.map((p) => p.seen), 1) + 1);
  const linked = (p) => [...p.refs].map((r) => findingById.get(r)).filter(Boolean).sort((a, b) => TIER_RANK[b.tier] - TIER_RANK[a.tier])[0];
  const body = shown.map((p) => {
    const f = linked(p), dir = [...p.folders][0] ?? "", last = p.times.length ? maxOf(p.times) : null;
    return el("tr", { class: f ? "cor-link" : "", onClick: f ? () => select(f.index) : null, title: f ? `In finding: ${f.title}` : null }, [
      el("td", {}, [f ? el("span", { class: "cor-dot", style: `background:${SEV_VAR[f.tier]}` }) : null, el("code", {}, p.label ?? p.name)]),
      el("td", { class: "tabular-nums" }, [el("span", { class: "cor-rbar" }, el("i", { style: `width:${Math.max(4, Math.log10(p.seen + 1) / max * 100)}%` })), p.seen.toLocaleString()]),
      el("td", { class: "tabular-nums" }, p.runs == null ? "—" : p.runs.toLocaleString()),
      el("td", { class: isBad(p) ? "text-warning-amber font-medium" : p.sig ? "text-text-secondary" : "text-text-muted" }, p.sig ?? "not checked"),
      el("td", { class: "tabular-nums" }, last ? shortWhen(last) : "—"),
      el("td", { title: dir }, el("code", { class: RISKY_DIR.test(dir) ? "text-warning-amber" : "text-text-muted" }, dir.length > 38 ? `…${dir.slice(-37)}` : dir || "—")),
      el("td", { class: "text-text-muted max-w-[260px] truncate", title: [...p.sources].join(", ") }, [...p.sources].join(", ")),
    ]);
  });
  const hidden = programs.rows.length - filtered.length;
  card.appendChild(el("p", { class: "text-[11px] text-text-muted mb-1" },
    `${shown.length} program${shown.length === 1 ? "" : "s"}${hidden ? `; ${hidden} hidden by the page filter (no record time in range, or no record naming the account)` : ""}. ` +
    "Records naming it is FrequencyStacker's count across the whole scan. Signed comes from the record itself or from any record in the scan that checked the same path or hash; \"not checked\" means none did. Amber folder: Downloads, Temp, Desktop or AppData. A dot links to a finding."));
  if (body.length) pagedTable(card, "cor-tbl", ["Program", "Records naming it", "Runs", "Signed", "Latest time", "Ran from", "Seen in"], body);
  else card.appendChild(el("p", { class: "text-[13px] text-text-muted py-4" }, "No program matches the current filters."));
}

// ---- coverage and unlinked signals ------------------------------------------------------------------

export function renderCoverage(card, coverage) {
  clear(card);
  card.appendChild(cardHead("Correlation coverage", "What the engine looked for, and why a rule found nothing. A rule that could not be evaluated is not the same as a clean result."));
  if (!coverage) {
    card.appendChild(el("p", { class: "text-[13px] text-warning-amber" }, "No Correlation Coverage record is in this report. The engine writes one on every scan that collected anything, so this report predates the engine or nothing was collected."));
    return;
  }
  const F = coverage.Fields ?? {};
  const rules = parseRules(coverage);
  // raw values in, formatted here, so a missing field is left out rather than shown as "NaN"
  const num = (v) => Number(v).toLocaleString();
  const stat = (k, v, fmt = String) => (ABSENT(v) ? null : el("div", { class: "cor-stat" }, [el("span", {}, k), el("b", {}, fmt(v))]));
  card.appendChild(el("div", { class: "flex flex-wrap gap-x-6 gap-y-2 mb-3" }, [
    stat("Facts observed", F.facts_observed, num),
    stat("Dated acts counted", F.dated_acts_counted, num),
    stat("Linked findings", F.linked_findings),
    stat("Unlinked signals", F.unlinked_signals),
    stat("Bursts", F.bursts),
    stat("Sub-artifacts projected", F.subartifacts_projected),
    stat("Latest dated record", F.reference_time_utc, fmtInstant),
  ]));
  for (const [label, v] of [["Quiet hours (engine, machine's own zone)", F.quiet_hours_note], ["Listing", F.listing_note], ["Sub-artifacts the engine does not know", F.unknown_subartifacts]])
    if (!ABSENT(v)) card.appendChild(el("p", { class: "text-[12px] text-text-secondary mb-1" }, [el("span", { class: "text-text-muted" }, `${label}: `), String(v)]));
  const rows = rules.map((r) => el("tr", {}, [
    el("td", { class: "min-w-[220px]" }, [el("span", { class: "block text-text-primary" }, r.name), el("code", { class: "text-[11px] text-text-muted whitespace-nowrap" }, r.rule_id)]),
    el("td", { class: `tabular-nums ${r.found ? "text-text-primary font-medium" : "text-text-muted"}` }, String(r.found ?? 0)),
    el("td", { class: NOT_EVALUABLE.test(r.status) ? "text-warning-amber" : "" }, r.status),
  ]));
  pagedTable(card, "cor-tbl cor-wrap", ["Rule", "Found", "Status"], rows);
}

/** A table as tall as its rows, 25 rows a page; print shows every row. */
export function pagedTable(card, cls, headers, rows) {
  const scroller = el("div", { class: "cor-tscroll" }, resizableTable(cls, el("tr", {}, headers.map((h) => el("th", {}, h))), rows));
  card.appendChild(scroller);
  const controls = pager(rows, scroller);
  if (controls) card.appendChild(controls);
}

export function renderUnlinked(card, finding, openStep) {
  clear(card);
  card.appendChild(cardHead(finding.title, `${finding.completeness}. ${finding.others.join(" ")}`));
  const rows = finding.steps.map((s) => el("tr", { class: "cor-link", tabindex: "0", "data-opens-step": "", onClick: () => openStep(finding, s), onKeydown: (e) => { if (e.key === "Enter") openStep(finding, s); } }, [
    el("td", { class: "cor-cell" }, s.step),
    el("td", { class: "cor-cell" }, el("code", {}, s.item ?? "—")),
    el("td", {}, s.sub_artifact),
    el("td", { class: "tabular-nums" }, s.act_utc ? fmtInstant(s.act_utc) : "undated"),
    el("td", {}, s.account ?? "—"),
  ]));
  pagedTable(card, "cor-tbl", ["Signal", "Item", "Source", "When", "Account"], rows);
}
