// Gateway #16 A1 fix (docs/gateways/critical-hits-thumbnails.md §0.2) — pins
// theme.js's severityTier/highestSeverityTier fallback chain: Fact.Severity
// wins when present (all 6 enum values), the old Classification-based
// heuristic only applies when Severity is null/absent. Pure functions, no
// DOM involved, so this runs under plain `node --test` with zero fixtures
// and zero new dependencies.
import test from "node:test";
import assert from "node:assert/strict";
import { severityTier, highestSeverityTier } from "../src/modules/theme.js";

test("severityTier: each of the 6 Fact.Severity enum values resolves to its fixed UI tier", () => {
  assert.equal(severityTier({ Severity: "Low" }), "low");
  assert.equal(severityTier({ Severity: "Medium" }), "medium");
  assert.equal(severityTier({ Severity: "High" }), "high");
  // CriticalCsam/CriticalFde/CriticalIoc are three distinct finding classes
  // collapsed onto the ONE "critical" UI tier (Fact.cs's own doc comment) —
  // never split into extra tiers here.
  assert.equal(severityTier({ Severity: "CriticalCsam" }), "critical");
  assert.equal(severityTier({ Severity: "CriticalFde" }), "critical");
  assert.equal(severityTier({ Severity: "CriticalIoc" }), "critical");
});

test("severityTier: falls back to the Classification heuristic only when Severity is absent or null", () => {
  assert.equal(severityTier({ Classification: "ThreatAnomaly" }), "high");
  assert.equal(severityTier({ Classification: "SystemContextMetric" }), "low");
  assert.equal(severityTier({ Severity: null, Classification: "ThreatAnomaly" }), "high");
  assert.equal(severityTier({ Severity: null, Classification: "SystemContextMetric" }), "low");
  // No Classification either (or no fact at all) -> conservative "low", never throws.
  assert.equal(severityTier({}), "low");
  assert.equal(severityTier(undefined), "low");
});

test("severityTier: a present Severity always wins over Classification, even when they'd disagree", () => {
  // A real analyzer wouldn't emit this combination, but the resolution order
  // (Severity first, Classification only as fallback) must hold regardless.
  assert.equal(severityTier({ Severity: "Low", Classification: "ThreatAnomaly" }), "low");
  assert.equal(severityTier({ Severity: "CriticalIoc", Classification: "SystemContextMetric" }), "critical");
});

test("highestSeverityTier: returns the highest tier present, Low < Medium < High < Critical", () => {
  assert.equal(
    highestSeverityTier([{ Severity: "Low" }, { Severity: "Medium" }, { Severity: "High" }, { Severity: "CriticalFde" }]),
    "critical"
  );
  assert.equal(highestSeverityTier([{ Severity: "Low" }, { Severity: "Medium" }]), "medium");
  assert.equal(highestSeverityTier([]), "low");
});
