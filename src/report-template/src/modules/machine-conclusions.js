import { el, slug } from "./dom.js";
import { severityBadge, severityTier } from "./theme.js";
import { CORRELATION_MODULE, parseFinding, GROUP_NAME } from "./correlation.js";
import { parseRules, NOT_EVALUABLE } from "./correlation-summary.js";
import { goToFinding } from "./correlation-drawer.js";
import { openFilterSearch } from "./filter-search.js";
import { ABSENT, TIER_RANK } from "./correlation-ui.js";

// "What we concluded about this machine" (gateway correlation-engine.md §4c): six sections built from facts already in the payload.

const ENC = "analyzers.encryption", POSTURE = "COR-POSTURE-01", UNLINKED = "COR-UNLINKED-01";
const TOP_FINDINGS = 5, MAX_LINES = 12;
const KIND_NAME = { vm: "virtual machine", container: "container", cloud: "cloud storage" };
const plural = (n, one, many = `${one}s`) => `${n.toLocaleString()} ${n === 1 ? one : many}`;
const val = (v) => (ABSENT(v) ? null : String(v));
const worst = (tiers) => tiers.reduce((a, t) => (TIER_RANK[t] > TIER_RANK[a] ? t : a), "low");
/** Hash link to the sub-artifact view a record lives in (main.js view ids). */
const subHref = (f) => `#sub-${slug(f.ModuleId)}-${slug(f.SubArtifact)}`;
const withSub = (facts, mod, sub) => facts.filter((f) => f.ModuleId === mod && f.SubArtifact === sub);

/** A module counts as assessed when it left facts or was listed as run without a failure reason. */
function assessed(facts, modules, test) {
  return facts.some((f) => test(f.ModuleId)) || modules.some((m) => test(m.Id) && !m.NotRun && !m.IncompleteReason);
}
const section = (id, title, lines, state, note = null) => ({ id, title, note, state: lines.length ? "found" : state, lines });

function encryption(facts, modules) {
  const ok = assessed(facts, modules, (id) => id === ENC || id === "crossplatform.encryption");
  const lines = [], covered = new Set();
  for (const f of facts.filter((x) => x.ModuleId === ENC && x.Severity === "CriticalFde")) {
    const F = f.Fields ?? {}, where = val(F.volume) ?? val(F.path) ?? "this machine";
    covered.add(where);
    const text = f.SubArtifact === "Running Encryptor Process" ? `An encryption program is running (${val(F.process_name) ?? "unnamed"}). Data may be encrypting now; acquire RAM before powering off.`
      : f.SubArtifact === "On-Disk FDE Signature" ? `A full-disk-encryption signature was read from the disk header of ${where}. Seize the disk and expect it to be unreadable without the key.`
      : `Full-disk encryption is active on ${where}${val(F.os_provider) ? ` (${F.os_provider})` : ""}. If it is unlocked, acquire RAM now.`;
    lines.push({ text, tier: "critical", tag: "Full-disk encryption", href: subHref(f) });
  }
  const sub = (name) => facts.filter((f) => f.ModuleId === ENC && f.SubArtifact.startsWith(name));
  const containers = [...sub("Encrypted Container"), ...sub("Potential Encrypted Container")];
  if (containers.length) {
    const sure = containers.filter((f) => f.Severity === "High").length;
    lines.push({ text: `${plural(containers.length, "encrypted container")} found${sure ? `, ${sure.toLocaleString()} confirmed by the container tool's own history` : ""}; the rest are guesses from file contents. Contents stay unreadable without the key.`, tier: worst(containers.map(severityTier)), tag: "Container", href: subHref(containers[0]) });
  }
  const files = [...sub("EFS Encrypted File"), ...sub("Encrypted Archive")];
  if (files.length) lines.push({ text: `${plural(files.length, "encrypted file or archive", "encrypted files and archives")} found.`, tier: worst(files.map(severityTier)), tag: "Encrypted file", href: subHref(files[0]) });
  // OS volume state (BitLocker / FileVault / LUKS) that no Critical line above already reports
  const seen = new Set();
  for (const f of withSub(facts, "crossplatform.encryption", "FDE Volume State")) {
    const F = f.Fields ?? {}, where = val(F.volume) ?? "a volume", key = `${F.os_provider}|${where}`;
    if (seen.has(key) || (F.fde_active === "true" && covered.has(where))) continue;
    seen.add(key);
    lines.push({ text: `${val(F.os_provider) ?? "Disk encryption"} is ${F.fde_active === "true" ? "on" : "off"} for ${where}.`, tier: null, tag: "Disk encryption state", href: subHref(f) });
  }
  return section("encryption", "Encryption", lines, ok ? "none" : "unassessed");
}

/** Map of key -> items (the built-in needs Chrome 117, past the build targets). */
function groupBy(list, key) {
  const m = new Map();
  for (const x of list) { const k = key(x); if (m.has(k)) m.get(k).push(x); else m.set(k, [x]); }
  return m;
}

function liveThreats(facts, modules) {
  const ok = assessed(facts, modules, (id) => /liveioc|keywordhash|hash|yara/i.test(id));
  const lines = [];
  const ioc = facts.filter((f) => f.Severity === "CriticalIoc");
  const bySub = groupBy(ioc, (f) => f.SubArtifact);
  for (const [name, group] of bySub) {
    const F = group[0].Fields ?? {};
    const text = name.startsWith("Known-Bad") ? `${plural(group.length, "known-bad program")} running on this machine, for example ${val(F.path) ?? "an unnamed image"}.`
      : name === "C2 Endpoint Match" ? `${plural(group.length, "live connection")} to a known-bad endpoint, for example ${val(F.remote_address) ?? "an unnamed address"}${val(F.owner_command) ? ` from ${F.owner_command}` : ""}.`
      : `${plural(group.length, "live indicator")} (${name}).`;
    lines.push({ text, tier: "critical", tag: "Live indicator", href: subHref(group[0]) });
  }
  for (const [sub, one, many] of [["YARA Hit", "YARA rule match", "YARA rule matches"], ["Hash Match", "file matching the known-bad hash list", "files matching the known-bad hash list"], ["Hash Match (Conflict)", "hash match that conflicts with the known-good list", "hash matches that conflict with the known-good list"]]) {
    const group = facts.filter((f) => f.SubArtifact === sub && f.Severity !== "CriticalIoc");
    if (group.length) lines.push({ text: `${plural(group.length, one, many)} found.`, tier: worst(group.map(severityTier)), tag: "Scanner match", href: subHref(group[0]) });
  }
  return section("threats", "Live threats", lines, ok ? "none" : "unassessed");
}

/** Counts per triage group, then the top findings by severity; the posture finding is counted but shown in its own section. */
function correlated(findings, hasEngine) {
  const lines = [];
  const real = findings.filter((f) => f.rule !== UNLINKED);
  for (const [group, list] of groupBy(real, (f) => f.group)) {
    lines.push({ text: `${plural(list.length, "finding")} in ${GROUP_NAME[group] ?? (group || "other")}.`, tier: worst(list.map((f) => f.tier)), tag: "Group", href: "#correlation" });
  }
  lines.sort((a, b) => TIER_RANK[b.tier] - TIER_RANK[a.tier]);
  const top = real.filter((f) => f.rule !== POSTURE).sort((a, b) => TIER_RANK[b.tier] - TIER_RANK[a.tier] || a.id.localeCompare(b.id)).slice(0, TOP_FINDINGS);
  for (const f of top) lines.push({ text: f.title, tier: f.tier, tag: "Top finding", finding: f.id });
  return section("correlated", "Correlated findings", lines, hasEngine ? "none" : "unassessed");
}

function posture(findings, coverage, names) {
  const f = findings.find((x) => x.rule === POSTURE);
  if (!f) {
    const rule = parseRules(coverage).find((r) => r.rule_id === POSTURE);
    return section("posture", "Concealment posture", [], rule && !NOT_EVALUABLE.test(rule.status) ? "none" : "unassessed");
  }
  const F = f.fact.Fields ?? {};
  const lines = [{ text: `Concealment indicators across the machine add up to a score of ${val(F.posture_score) ?? "unknown"}. ${f.title}`, tier: f.tier, tag: "Posture", finding: f.id }];
  f.steps.forEach((s) => lines.push({ text: `${s.step}${s.item ? `: ${s.item}` : ""}`, tier: f.tier, tag: "Signal", finding: f.id, sub: true }));
  const missed = (val(F.not_examined) ?? "").split(",").map((s) => s.trim()).filter(Boolean).map(names);
  return section("posture", "Concealment posture", lines, "none", missed.length ? `Not examined for this score: ${missed.join(", ")}.` : null);
}

function offHost(facts, hasEngine) {
  const items = facts.filter((f) => f.ModuleId === CORRELATION_MODULE && f.SubArtifact === "Off-host Evidence");
  const lines = items.map((f) => {
    const F = f.Fields ?? {}, kind = KIND_NAME[F.item_kind] ?? val(F.item_kind) ?? "item";
    return { text: `A ${kind} named ${val(F.item) ?? "unnamed"}${val(F.location) ? ` at ${F.location}` : ""} is not on this disk${val(F.reason) ? `: ${F.reason.replace(/[.\s]+$/, "")}` : ""}.`, tier: null, tag: "Not scored", term: val(F.item) ?? val(F.source_path) ?? "Off-host Evidence", sourcePath: val(F.source_path) };
  });
  return section("offhost", "Evidence not on this disk", lines, hasEngine ? "none" : "unassessed", "Seize or request before leaving.");
}

function notExamined(modules, truncations, posture) {
  const lines = [];
  for (const m of modules.filter((x) => !x.IsAnalyzer && (x.NotRun || x.IncompleteReason))) {
    lines.push({ text: `${m.DisplayName ?? m.Id} ${m.NotRun ? "did not run" : "did not finish"}: ${String(m.IncompleteReason ?? "").replace(/^Not run: /, "")}`, tier: null, tag: m.NotRun ? "Did not run" : "Failed", href: `#module-${slug(m.Id)}` });
  }
  const cut = truncations.filter((t) => t.Total > t.Carried);
  if (cut.length) {
    const rows = cut.reduce((n, t) => n + t.Total - t.Carried, 0);
    lines.push({ text: `${plural(cut.length, "table")} trimmed by the report's volume budget, ${plural(rows, "row")} left out of this file (all are in facts.json): ${cut.slice(0, 4).map((t) => `${t.SubArtifact} ${t.Carried.toLocaleString()} of ${t.Total.toLocaleString()}`).join("; ")}${cut.length > 4 ? `; and ${cut.length - 4} more` : ""}.`, tier: null, tag: "Trimmed", href: "#scan-integrity" });
  }
  if (posture.note) lines.push({ text: posture.note, tier: null, tag: "Posture", href: "#correlation" });
  return section("notexamined", "Not examined", lines, "none");
}

/** The six sections in order, from the payload's facts, resolved modules and truncations. */
export function buildConclusions({ facts, modules, truncations = [] }) {
  const mine = facts.filter((f) => f.ModuleId === CORRELATION_MODULE);
  const findings = mine.filter((f) => f.SubArtifact === "Correlated Finding").map(parseFinding);
  const coverage = mine.find((f) => f.SubArtifact === "Correlation Coverage") ?? null;
  const hasEngine = mine.length > 0;
  const names = (id) => modules.find((m) => m.Id === id)?.DisplayName ?? id;
  const post = posture(findings, coverage, names);
  return [encryption(facts, modules), liveThreats(facts, modules), correlated(findings, hasEngine), post, offHost(facts, hasEngine), notExamined(modules, truncations, post)];
}

// ---- rendering (textContent only) -------------------------------------------------------------------

const EMPTY = { none: "None found" };

function lineNode(l) {
  const open = l.finding ? () => goToFinding(l.finding) : l.term ? () => openFilterSearch(l.term) : null;
  const text = el("span", { class: "mc-text" }, l.text);
  const body = l.href ? el("a", { class: "mc-link", href: l.href }, text) : open ? el("button", { type: "button", class: "mc-link", onClick: open }, text) : text;
  // Critical stays one tier; the tag names which finding class it is (CriticalFde vs CriticalIoc)
  const badge = l.tier ? severityBadge(l.tier) : el("span", { class: "mc-nosev" }, "No score");
  return el("li", { class: `mc-line ${l.sub ? "mc-sub" : ""}` }, [badge, el("span", { class: "mc-tag" }, l.tag), body]);
}

export function renderConclusions(host, conclusions) {
  // empty sections collapse into one line each, so the grid holds only cards that have something to say
  const full = conclusions.filter((s) => s.lines.length), quiet = conclusions.filter((s) => !s.lines.length && s.state !== "unassessed"), unassessed = conclusions.filter((s) => !s.lines.length && s.state === "unassessed");
  // short cards pair up first; an odd one out and the long narratives take full rows, so no row is left half empty
  const isWide = (s) => s.id === "notexamined" || s.lines.length > 5;
  const short = full.filter((s) => !isWide(s)), wide = full.filter(isWide);
  const loneShort = short.length > 1 && short.length % 2 === 1 ? short[short.length - 1] : null;
  const secs = [...short, ...wide].map((s, i) => {
    const shown = s.lines.slice(0, MAX_LINES), more = s.lines.length - shown.length;
    return el("section", { class: `mc-sec ${isWide(s) || s === loneShort ? "mc-wide" : ""}`, "aria-labelledby": `mc-h-${s.id}` }, [
      el("h3", { id: `mc-h-${s.id}`, class: "mc-title" }, [el("span", { class: "mc-num" }, String(i + 1)), s.title]),
      s.note ? el("p", { class: "mc-note" }, s.note) : null,
      el("ul", { class: "mc-list" }, [...shown.map(lineNode), more > 0 ? el("li", { class: "mc-more" }, `and ${more.toLocaleString()} more (see the records).`) : null]),
    ]);
  });
  const names = (list) => list.map((s) => s.title).join(", ");
  host.appendChild(el("div", { class: "glass-card p-5 mb-4 mc-panel" }, [
    el("h2", { class: "text-[18px] font-semibold text-text-primary" }, "What we concluded about this machine"),
    el("p", { class: "text-[12px] text-text-muted mb-3" }, "Built from the records in this report. \"Not assessed\" means the module that answers the question did not run; it is not a clean result."),
    secs.length ? el("div", { class: "mc-grid" }, secs) : null,
    quiet.length ? el("p", { class: "mc-empty mc-quiet" }, `✓ ${EMPTY.none}: ${names(quiet)}.`) : null,
    unassessed.length ? el("p", { class: "mc-empty mc-unassessed" }, `Not assessed: ${names(unassessed)}. The module that answers ${unassessed.length === 1 ? "this" : "these"} did not run.`) : null,
  ].filter(Boolean)));
}
