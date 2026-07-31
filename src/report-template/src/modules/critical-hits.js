import { el } from "./dom.js";
import { severityBadge, severityTier } from "./theme.js";

// Gateway #16 — Critical Hits UI (docs/gateways/critical-hits-thumbnails.md
// Option B). An always-on, automatic, severity-scoped surface — filters the
// report down to the highest-severity findings and renders a thumbnail for
// any qualifying fact that has one. Distinct from Filter Search (Gateway #13:
// ad-hoc, user-typed, every severity) — a sibling view, not a replacement;
// the two can share DOM/badge helpers (they do, via theme.js) without either
// one subsuming the other.
//
// Qualifying set is Severity ∈ {High, CriticalFde, CriticalIoc}, resolved via
// theme.js's severityTier (the SAME tier-resolution helper the A1 fix built,
// reused rather than duplicating the fallback chain a third time): tier
// "critical" already collapses CriticalCsam/CriticalFde/CriticalIoc onto one
// UI bucket (Fact.cs's own doc comment — three finding CLASSES on one tier),
// and since CriticalCsam is a reserved tier no analyzer ever emits (§0), that
// bucket IS exactly {CriticalFde, CriticalIoc} in practice. Tier "high" is
// real Severity:"High" facts, plus severityTier's own conservative fallback
// for a legacy ThreatAnomaly fact with no Severity at all — the same
// "surface it" behavior applied everywhere else that reads severity, not a
// new special case invented here.
const QUALIFYING_TIERS = new Set(["high", "critical"]);

/** Sniffs PNG vs JPEG straight from the base64 payload — the backend
 * re-encodes as JPEG unless the source had alpha (then PNG), and the wire
 * format carries no separate mime field (docs/gateways/critical-hits-thumbnails.md
 * §4.3/task brief). PNG's fixed magic bytes (0x89 0x50 0x4E 0x47 0x0D 0x0A
 * 0x1A 0x0A) always base64-encode to the fixed "iVBORw0KG" prefix regardless
 * of what follows, so this is a reliable sniff, not a guess. */
function thumbnailDataUri(base64) {
  const mime = base64.startsWith("iVBORw0KG") ? "image/png" : "image/jpeg";
  return `data:${mime};base64,${base64}`;
}

/** A short one-line triage description built from the fact's own Fields —
 * the full field list is already one click away via the sub-module table /
 * Filter Search, so this is a glance summary, not a duplicate detail view. */
function descriptionFromFields(fact) {
  const entries = Object.entries(fact.Fields ?? {}).filter(([k, v]) => v != null && v !== "" && k !== "ThumbnailBase64");
  if (entries.length === 0) return "—";
  return entries
    .slice(0, 3)
    .map(([k, v]) => `${k}: ${v}`)
    .join("  ·  ");
}

/** Only ever returns an <img> when a thumbnail field is actually present —
 * never a blindly-set `src`. A present-but-undecodable payload (corrupt
 * base64, truncated bytes) removes itself on the image element's own `error`
 * event rather than leaving a broken-image icon in place — same
 * fail-closed-per-item, badge-only-row-not-a-broken-<img> discipline the
 * gateway doc requires (§0.1/§4.6). */
function thumbnail(fact) {
  const b64 = fact.Fields?.ThumbnailBase64;
  if (!b64) return null;
  const img = el("img", {
    src: thumbnailDataUri(b64),
    alt: `Thumbnail preview — ${fact.SubArtifact}`,
    class: "w-20 h-20 object-cover rounded-lg border border-border-rest shrink-0 bg-bg-tertiary",
  });
  img.addEventListener("error", () => img.remove(), { once: true });
  return img;
}

function hitRow(fact) {
  return el("div", { class: "glass-card hover-glow ambient-glow p-3 flex items-center gap-4" }, [
    thumbnail(fact),
    el("div", { class: "min-w-0 flex-1 flex flex-col gap-1" }, [
      el("div", { class: "flex flex-wrap items-center gap-2" }, [
        severityBadge(severityTier(fact)),
        el("span", { class: "text-[13px] font-medium text-text-primary" }, fact.SubArtifact ?? "—"),
        el("span", { class: "text-[11px] text-text-muted" }, fact.ModuleId ?? ""),
      ]),
      el("p", { class: "text-[12px] mono text-text-secondary break-all" }, descriptionFromFields(fact)),
    ]),
  ]);
}

/** Critical Hits view — a filtered, thumbnail-augmented restyling of data
 * already on the page (gateway doc §4.1), reusing the fixed UI.md severity
 * badges; invents no new visual language. Same `(container, { facts })`
 * signature shape as renderFilterSearch. Available in both Live Triage and
 * Lab Mode reports with no mode-gating — it only reads whatever facts happen
 * to be in the payload. */
export function renderCriticalHits(container, { facts }) {
  const hits = facts.filter((f) => QUALIFYING_TIERS.has(severityTier(f)));

  container.appendChild(
    el("div", { class: "mb-1 flex flex-wrap items-center gap-2" }, [
      el("h1", { class: "text-[30px] font-semibold text-text-primary" }, "Critical Hits"),
      el("span", { class: "text-[13px] text-text-muted ml-auto" }, `${hits.length} of ${facts.length} fact(s)`),
    ])
  );
  container.appendChild(
    el(
      "p",
      { class: "mb-4 text-[13px] text-text-secondary max-w-2xl" },
      "Every High or Critical severity finding, surfaced automatically — hash/keyword matches, " +
        "active encryption/FDE, and live IoC hits. A thumbnail renders when the finding is file-backed " +
        "and the file decodes as an image; process/socket/volume-level findings and non-image or " +
        "undecodable files show as a badge-only row."
    )
  );

  if (hits.length === 0) {
    container.appendChild(
      el("div", { class: "glass-card p-5" }, [
        el("p", { class: "text-[13px] text-success-emerald" }, "✓ No High or Critical severity findings this scan."),
      ])
    );
    return;
  }

  container.appendChild(el("div", { class: "space-y-2" }, hits.map(hitRow)));
}
