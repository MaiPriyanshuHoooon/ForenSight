// Pins the display-timezone switch (dom.js): it re-RENDERS an instant, it never rewrites one,
// and it only ever touches values that carry their own UTC offset. Pure functions, no DOM.
import test from "node:test";
import assert from "node:assert/strict";
import { fmtInstant, fmtInstantLocal, isInstant, isLocalTimeDisplay, setLocalTimeDisplay } from "../src/modules/dom.js";

const UTC_STAMP = "2026-08-23T09:50:00.0000000Z";

test("UTC is the default, and renders the collected instant without moving it", () => {
  assert.equal(isLocalTimeDisplay(), false);
  assert.equal(fmtInstant(UTC_STAMP), "2026-08-23 09:50:00 UTC");
});

test("local display shifts by the host offset and names it", () => {
  setLocalTimeDisplay(true);
  try {
    const shown = fmtInstant(UTC_STAMP);
    assert.match(shown, /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} [+-]\d{2}:\d{2}$/);
    // Same instant, re-spelled: parsing the rendering back must land on the original epoch.
    assert.equal(new Date(shown.replace(" ", "T").replace(" ", "")).getTime(), new Date(UTC_STAMP).getTime());
  } finally {
    setLocalTimeDisplay(false);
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

test("search indexes the local spelling regardless of the active toggle", () => {
  assert.equal(isLocalTimeDisplay(), false);
  assert.notEqual(fmtInstantLocal(UTC_STAMP), fmtInstant(UTC_STAMP).replace(" UTC", ""));
  // ...and reading it did not leave the shared preference flipped.
  assert.equal(isLocalTimeDisplay(), false);
});

test("an offset-bearing (non-Z) instant is accepted too — collectors emit both spellings", () => {
  assert.equal(isInstant("2022-05-13T05:09:47.9103750+00:00"), true);
  assert.equal(fmtInstant("2022-05-13T05:09:47.9103750+00:00"), "2022-05-13 05:09:47 UTC");
});
