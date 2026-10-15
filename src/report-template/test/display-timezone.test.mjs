// Pins the display-timezone switch (dom.js): it re-RENDERS an instant, it never rewrites one,
// and it only ever touches values that carry their own UTC offset. Pure functions, no DOM.
import test from "node:test";
import assert from "node:assert/strict";
import { fmtInstant, fmtInstantZone, isInstant, isZoneTimeDisplay, setZoneTimeDisplay, setDisplayTimeZone, displayZoneName, instantSearchSpellings, isUtcDisplayZone } from "../src/modules/dom.js";

const UTC_STAMP = "2026-08-23T09:50:00.0000000Z";

test("UTC is the default before a zone is chosen, and renders the collected instant without moving it", () => {
  assert.equal(isZoneTimeDisplay(), false);
  assert.equal(fmtInstant(UTC_STAMP), "2026-08-23 09:50:00 UTC");
});

test("an unknown zone id is refused and changes nothing", () => {
  assert.equal(setDisplayTimeZone("Not/AZone", UTC_STAMP), false);
  assert.equal(isZoneTimeDisplay(), false);
});

test("the chosen zone opens the report in that zone, named with its offset", () => {
  assert.equal(setDisplayTimeZone("Asia/Kolkata", UTC_STAMP), true);
  try {
    assert.equal(isZoneTimeDisplay(), true);
    assert.equal(displayZoneName(), "Asia/Kolkata (UTC+05:30)");
    assert.equal(fmtInstant(UTC_STAMP), "2026-08-23 15:20:00 +05:30");
    // Same instant, re-spelled: parsing the rendering back must land on the original epoch.
    const shown = fmtInstant(UTC_STAMP);
    assert.equal(new Date(shown.replace(" ", "T").replace(" ", "")).getTime(), new Date(UTC_STAMP).getTime());
  } finally {
    setZoneTimeDisplay(false);
  }
});

test("a DST zone takes the offset in force at that instant, not today's", () => {
  setDisplayTimeZone("Europe/London", "2026-01-15T12:00:00Z");
  try {
    assert.equal(displayZoneName(), "Europe/London (UTC+00:00)");
    assert.equal(fmtInstant("2026-01-15T12:00:00Z"), "2026-01-15 12:00:00 +00:00");
    assert.equal(fmtInstant("2026-07-15T12:00:00Z"), "2026-07-15 13:00:00 +01:00");
  } finally {
    setZoneTimeDisplay(false);
  }
});

test("a value without its own offset is never re-rendered — it is not an unambiguous instant", () => {
  for (const v of ["2026-08-23 09:50:00", "Sun Aug 23 15:27", "ttys004", "", "4h 50m"]) {
    assert.equal(isInstant(v), false);
    assert.equal(fmtInstant(v), v);
  }
  assert.equal(fmtInstant(null), null);
  assert.equal(fmtInstant(undefined), undefined);
});

test("search indexes the chosen-zone spelling regardless of the active toggle", () => {
  setDisplayTimeZone("Asia/Kolkata", UTC_STAMP);
  setZoneTimeDisplay(false);
  assert.equal(fmtInstantZone(UTC_STAMP), "2026-08-23 15:20:00 +05:30");
  // ...and reading it did not leave the shared preference flipped.
  assert.equal(isZoneTimeDisplay(), false);
  assert.equal(fmtInstant(UTC_STAMP), "2026-08-23 09:50:00 UTC");
});

test("search indexes the UTC spelling even though the report opened in the chosen zone", () => {
  setDisplayTimeZone("Asia/Kolkata", UTC_STAMP); // boot order: the zone is applied before any table builds its index
  assert.equal(isZoneTimeDisplay(), true);
  const index = instantSearchSpellings(UTC_STAMP).join(" ").toLowerCase();
  assert.ok(index.includes("2026-08-23 09:50:00 utc"), index);
  assert.ok(index.includes("2026-08-23 15:20:00 +05:30"), index);
  assert.deepEqual(instantSearchSpellings("ttys004"), ["ttys004"]);
  setZoneTimeDisplay(false);
});

test("a UTC choice renders as UTC, never +00:00, with nothing to toggle", () => {
  assert.equal(setDisplayTimeZone("UTC", UTC_STAMP), true);
  assert.equal(isUtcDisplayZone(), true);
  assert.equal(displayZoneName(), "UTC");
  assert.equal(fmtInstant(UTC_STAMP), "2026-08-23 09:50:00 UTC");
  assert.equal(fmtInstantZone(UTC_STAMP), "2026-08-23 09:50:00 UTC");
  setDisplayTimeZone("Asia/Kolkata", UTC_STAMP);
  assert.equal(isUtcDisplayZone(), false);
  setZoneTimeDisplay(false);
});

test("an offset-bearing (non-Z) instant is accepted too — collectors emit both spellings", () => {
  assert.equal(isInstant("2022-05-13T05:09:47.9103750+00:00"), true);
  assert.equal(fmtInstant("2022-05-13T05:09:47.9103750+00:00"), "2022-05-13 05:09:47 UTC");
});
