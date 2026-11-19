// Pins the report's quiet-hour and silent-stretch rules to the fixture the C# engine is tested against
// (tests/fixtures/quiet-hours/cases.json, CorrelationLayersTests). Pure functions, no DOM.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { quietHours, MIN_EVENTS, QUIET_SHARE } from "../src/modules/correlation-activity.js";

const fixture = JSON.parse(readFileSync(new URL("../../../tests/fixtures/quiet-hours/cases.json", import.meta.url), "utf8"));

test("thresholds equal the fixture's, which the C# test equates to OsArtifactRiskAnalyzer", () => {
  assert.equal(MIN_EVENTS, fixture.minimum_events);
  assert.equal(QUIET_SHARE, fixture.quiet_hour_share);
});

for (const c of fixture.cases) {
  test(`quiet hours: ${c.name}`, () => {
    const q = quietHours(c.local_hour_counts);
    const got = q == null ? null : q.map((v, h) => (v ? h : -1)).filter((h) => h >= 0);
    assert.deepEqual(got, c.expected_quiet_hours);
  });
}
