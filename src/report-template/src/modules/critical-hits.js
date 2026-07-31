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

/** Backend ships `ThumbnailBase64` and `ThumbnailMime` together, always as a
 * pair (both absent — not null — on any non-qualifying/undecodable fact) —
 * `ThumbnailMime` is authoritative (`"image/jpeg"` or `"image/png"`), no
 * sniffing needed. */
function thumbnailDataUri(fact) {
  return `data:${fact.Fields.ThumbnailMime};base64,${fact.Fields.ThumbnailBase64}`;
}

/** A short one-line triage description built from the fact's own Fields —
 * the full field list is already one click away via the sub-module table /
 * Filter Search, so this is a glance summary, not a duplicate detail view. */
// A blind first-N slice hides the actually useful field on every real
// qualifying fact shape: every emitter (KeywordHashAnalyzerModule,
// EncryptionSeverityAnalyzer, LiveIocAnalyzer) puts provenance fields
// (sourceModuleId/sourceSubArtifact/matchKind/findingClass) FIRST and the
// triage-relevant value (path, matched excerpt, remote address) several
// fields later — so first-3 rendered "sourceModuleId: ... · matchKind: hash"
// instead of the file location OUTRIDER's own Critical Hits column requires.
// This priority list is checked before falling back to original-order fields.
// "volume" covers EncryptionSeverityAnalyzer's volume-level (no `path`) FDE
// finding — that field IS the finding's whole triage identity there.
const PRIORITY_FIELDS = ["path", "volume", "matchedValue", "excerpt", "remote_address", "note", "ruleName"];

// hitRow's own header already shows fact.ModuleId/fact.SubArtifact (below),
// so these two are near-redundant here — pushed to the very end rather than
// dropped outright, so they still show up if nothing else fills 3 slots.
const DEPRIORITIZED_FIELDS = ["sourceModuleId", "sourceSubArtifact"];

function descriptionFromFields(fact) {
  const entries = Object.entries(fact.Fields ?? {}).filter(([k, v]) => v != null && v !== "" && k !== "ThumbnailBase64" && k !== "ThumbnailMime");
  if (entries.length === 0) return "—";
  const byKey = new Map(entries);
  const prioritized = PRIORITY_FIELDS.filter((k) => byKey.has(k)).map((k) => [k, byKey.get(k)]);
  const rest = entries.filter(([k]) => !PRIORITY_FIELDS.includes(k) && !DEPRIORITIZED_FIELDS.includes(k));
  const deprioritized = entries.filter(([k]) => DEPRIORITIZED_FIELDS.includes(k));
  return [...prioritized, ...rest, ...deprioritized]
    .slice(0, 3)
    .map(([k, v]) => `${k}: ${v}`)
    .join("  ·  ");
}

// Thumbnails are embedded at ≤200px longest edge (docs/gateways/critical-hits-thumbnails.md
// §6.1.3) — there is no higher-resolution copy anywhere in this offline single-file report to
// fetch, so "full-size preview" means "the same embedded image, shown larger," not a re-fetch.
// One <dialog> is created lazily and reused for every row (a lightbox per thumbnail would be
// wasteful DOM, and native <dialog> already gives Escape-to-close + focus handling + a real
// backdrop for free — no hand-rolled overlay/keyboard-trap logic needed).
let lightbox = null;
function openLightbox(src, altText) {
  if (!lightbox) {
    const img = el("img", { class: "max-w-[85vw] max-h-[85vh] rounded-lg object-contain" });
    const closeBtn = el(
      "button",
      { type: "button", class: "kebab-btn absolute top-2 right-2", "aria-label": "Close preview", onClick: () => lightbox.close() },
      "✕"
    );
    // `lightbox` class only — NOT `.glass-card`: the dialog box itself stays
    // invisible (style.css's `dialog.lightbox` resets background/border/
    // padding to transparent/none/0, which wins the cascade over `.glass-card`
    // regardless of class order), so the visible content is just the image
    // and the close button floating on the dimmed backdrop, no card chrome.
    lightbox = el("dialog", { class: "lightbox" }, [closeBtn, img]);
    lightbox._img = img;
    // Native <dialog> backdrop click lands on the <dialog> element itself
    // (the content wrapper has no separate hit area covering it) — clicking
    // outside the image/close button closes, clicking the image doesn't.
    lightbox.addEventListener("click", (e) => {
      if (e.target === lightbox) lightbox.close();
    });
    document.body.appendChild(lightbox);
  }
  lightbox._img.src = src;
  lightbox._img.alt = altText;
  lightbox.showModal();
}

/** Only ever returns a thumbnail button when a thumbnail field is actually
 * present — never a blindly-set `src`. A present-but-undecodable payload
 * (corrupt base64, truncated bytes) removes itself on the image element's
 * own `error` event rather than leaving a broken-image icon in place — same
 * fail-closed-per-item, badge-only-row-not-a-broken-<img> discipline the
 * gateway doc requires (§0.1/§4.6). Wrapped in a real <button> (not a click
 * handler on the bare <img>) so it's keyboard-reachable and has a visible
 * focus/hover affordance like every other interactive control in this report. */
function thumbnail(fact) {
  if (!fact.Fields?.ThumbnailBase64 || !fact.Fields?.ThumbnailMime) return null;
  const src = thumbnailDataUri(fact);
  const altText = `Thumbnail preview — ${fact.SubArtifact}`;
  const img = el("img", { src, alt: altText, class: "w-20 h-20 object-cover rounded-lg" });
  const btn = el(
    "button",
    {
      type: "button",
      class: "hover-glow rounded-lg shrink-0 bg-bg-tertiary overflow-hidden",
      "aria-label": `Open full-size preview — ${fact.SubArtifact}`,
      onClick: () => openLightbox(src, altText),
    },
    [img]
  );
  img.addEventListener("error", () => btn.remove(), { once: true });
  return btn;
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
