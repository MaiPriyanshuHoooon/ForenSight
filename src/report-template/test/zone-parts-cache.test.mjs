// The per-day offset cache must render byte-identically to the formatter, across DST edges and half-hour zones.
import test from "node:test";
import assert from "node:assert/strict";
import { setDisplayTimeZone, setZoneTimeDisplay, displayParts, fmtInstant } from "../src/modules/dom.js";

const ref = (zone, ms) => {
  const f = new Intl.DateTimeFormat("en-US", { timeZone: zone, hourCycle: "h23", year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit" });
  const p = Object.fromEntries(f.formatToParts(new Date(ms)).map(({ type, value }) => [type, value]));
  const off = Math.round((Date.UTC(+p.year, +p.month - 1, +p.day, +p.hour, +p.minute, +p.second) - Math.floor(ms / 1000) * 1000) / 60000);
  return { day: `${p.year}-${p.month}-${p.day}`, hour: +p.hour % 24, minute: +p.minute, offsetMinutes: off };
};
const zones = { "America/New_York": [Date.UTC(2026, 2, 8, 7), Date.UTC(2026, 10, 1, 6)], "Europe/London": [Date.UTC(2026, 2, 29, 1), Date.UTC(2026, 9, 25, 1)], "Australia/Lord_Howe": [Date.UTC(2026, 3, 4, 15), Date.UTC(2026, 9, 3, 15)], "Asia/Kolkata": [Date.UTC(2026, 5, 1)], "Antarctica/Casey": [Date.UTC(2021, 9, 2, 16)], "Pacific/Chatham": [Date.UTC(2026, 3, 4, 14), Date.UTC(2026, 8, 26, 14)] };

test("cached offsets equal the formatter around every DST edge, to the second", () => {
  for (const [zone, edges] of Object.entries(zones)) {
    assert.equal(setDisplayTimeZone(zone, "2026-06-01T00:00:00Z"), true);
    try {
      for (const e of edges) for (let s = -7200; s <= 7200; s += 37) { const ms = e + s * 1000 + (s % 1000); assert.deepEqual(displayParts(ms), ref(zone, ms), `${zone} ${new Date(ms).toISOString()}`); }
      for (let i = 0; i < 4000; i++) { const ms = Date.UTC(2025, 0, 1) + Math.floor(i * 7919 * 3600 * 13); assert.deepEqual(displayParts(ms), ref(zone, ms)); }
    } finally { setZoneTimeDisplay(false); }
  }
});

test("switching zone clears the cache", () => {
  const ms = Date.UTC(2026, 6, 1, 12);
  setDisplayTimeZone("America/New_York", "2026-07-01T00:00:00Z"); const a = displayParts(ms).hour;
  setDisplayTimeZone("Asia/Kolkata", "2026-07-01T00:00:00Z"); const b = displayParts(ms);
  setZoneTimeDisplay(false);
  assert.equal(a, 8); assert.deepEqual(b, ref("Asia/Kolkata", ms));
  assert.ok(fmtInstant("2026-07-01T12:00:00Z").endsWith("UTC"));
});
