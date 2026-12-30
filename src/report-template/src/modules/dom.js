// Minimal safe DOM builder. Every data-derived value that reaches here goes
// through `textContent` (via the `children` string path below) — NEVER
// `innerHTML`. Every fact field is attacker-controlled (seized-device data:
// app names, SSIDs, raw `last` lines, cleartext Wi-Fi keys) so this is the
// one chokepoint that keeps the whole report XSS-safe.
export function el(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs)) {
    if (value == null || value === false) continue;
    if (key === "class") node.className = value;
    else if (key === "dataset") {
      for (const [dk, dv] of Object.entries(value)) node.dataset[dk] = dv;
    } else if (key.startsWith("on") && typeof value === "function") {
      node.addEventListener(key.slice(2).toLowerCase(), value);
    } else if (key.startsWith("on")) {
      continue;
    } else if (key === "style") {
      node.setAttribute("style", value);
    } else {
      node.setAttribute(key, value);
    }
  }
  const list = Array.isArray(children) ? children : [children];
  for (const child of list) {
    if (child == null || child === false) continue;
    if (typeof child === "string" || typeof child === "number") {
      node.appendChild(document.createTextNode(String(child)));
    } else {
      node.appendChild(child);
    }
  }
  return node;
}

export function clear(node) {
  while (node.firstChild) node.removeChild(node.firstChild);
}

export function fmtDateTimeUtc(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso);
  return d.toISOString().replace("T", " ").replace(/\.\d+Z$/, " UTC");
}

export function fmtDuration(startIso, endIso) {
  const s = new Date(startIso).getTime();
  const e = new Date(endIso).getTime();
  if (Number.isNaN(s) || Number.isNaN(e) || e < s) return "—";
  const totalSeconds = Math.round((e - s) / 1000);
  const m = Math.floor(totalSeconds / 60);
  const sec = totalSeconds % 60;
  return m > 0 ? `${m}m ${sec}s` : `${sec}s`;
}

/** Slugify a label into a stable id-safe anchor fragment. */
export function slug(str) {
  return String(str)
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/(^-|-$)/g, "");
}

// ---- Display timezone ---------------------------------------------------------------
// Facts carry instants as ISO-8601 UTC. The investigator picks the zone the report reads in
// (ScanMetadata.DisplayTimeZone, an IANA id chosen at scan time, defaulting to the scanned
// machine's own zone), and every sub-module table offers a chosen-zone ↔ UTC switch. This is a
// DISPLAY preference and nothing else: `fact.Fields` is never rewritten, so CSV/JSON export, the
// raw string shown beside each expanded value, and facts.json all stay the collected UTC value.
// One shared state behind every toggle — flipping it in one view keeps the whole report
// consistent rather than leaving each table on its own setting.

/** Only a value that names its own offset (…Z or …±HH:MM) is an unambiguous instant and is safe
 * to re-render in another zone. Anything else is passed through untouched. */
const ISO_INSTANT = /^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(:\d{2})?(\.\d+)?(Z|[+-]\d{2}:?\d{2})$/;

const VIEWER_TZ = (() => {
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC";
  } catch {
    return "UTC";
  }
})();

let displayZone = VIEWER_TZ; // a payload without DisplayTimeZone (older report) falls back to the viewer's zone
let displayZoneLabel = VIEWER_TZ;
let zoneFormatter = null;
let showZoneTime = false;
let zoneApplied = false; // true only once a payload's DisplayTimeZone was accepted by this browser
let zoneIsUtc = false;
const tzSubscribers = new Set();

const pad = (n) => String(n).padStart(2, "0");

function formatterFor(zone) {
  return new Intl.DateTimeFormat("en-US", {
    timeZone: zone, hourCycle: "h23", year: "numeric", month: "2-digit", day: "2-digit",
    hour: "2-digit", minute: "2-digit", second: "2-digit",
  });
}

const slowOffsetMs = (tSec) => { // exact offset at one second, from the zone's own formatter
  zoneFormatter ??= formatterFor(displayZone);
  const p = Object.fromEntries(zoneFormatter.formatToParts(new Date(tSec * 1000)).map(({ type, value }) => [type, value]));
  return Date.UTC(+p.year, +p.month - 1, +p.day, +p.hour, +p.minute, +p.second) - tSec * 1000;
};
const offCache = new Map(); // UTC day -> offset in ms, or null where the zone changes inside the day (exact path); two formatter calls per day, shared by every row on it
function offsetMsAt(ms) {
  const b = Math.floor(ms / 864e5); let v = offCache.get(b);
  if (v === undefined) { const o1 = slowOffsetMs(b * 86400), o2 = slowOffsetMs(b * 86400 + 86399); v = o1 === o2 ? o1 : null; offCache.set(b, v); }
  return v;
}
const p2 = (n) => String(n).padStart(2, "0");

/** Wall-clock fields of `d` in the display zone plus that zone's offset from UTC, in whole minutes. */
function zoneParts(d) {
  const ms = d.getTime(), tSec = Math.floor(ms / 1000), off = offsetMsAt(ms);
  if (off !== null) { // fast path: shift by the cached offset and read UTC fields
    const w = new Date(tSec * 1000 + off), y = w.getUTCFullYear();
    if (y >= 1000 && y <= 9999) return { p: { year: String(y), month: p2(w.getUTCMonth() + 1), day: p2(w.getUTCDate()), hour: p2(w.getUTCHours()), minute: p2(w.getUTCMinutes()), second: p2(w.getUTCSeconds()) }, offsetMinutes: Math.round(off / 60000) };
  }
  zoneFormatter ??= formatterFor(displayZone);
  const p = Object.fromEntries(zoneFormatter.formatToParts(d).map(({ type, value }) => [type, value]));
  const wall = Date.UTC(+p.year, +p.month - 1, +p.day, +p.hour, +p.minute, +p.second);
  const offsetMinutes = Math.round((wall - tSec * 1000) / 60000);
  return { p, offsetMinutes };
}

function fmtOffset(offsetMinutes) {
  const abs = Math.abs(offsetMinutes);
  return `${offsetMinutes < 0 ? "-" : "+"}${pad(Math.floor(abs / 60))}:${pad(abs % 60)}`;
}

/** Sets the zone the report reads in and switches the report to it. Returns false (and changes
 * nothing) for an id this browser's tz database does not know. `atIso` picks which offset the label
 * names, since a DST zone has two. */
export function setDisplayTimeZone(zone, atIso) {
  try {
    formatterFor(zone);
  } catch {
    return false;
  }
  displayZone = zone;
  zoneFormatter = null; offCache.clear();
  zoneApplied = true;
  // A UTC choice is rendered as plain UTC ("… UTC", never "+00:00") with no second toggle state.
  zoneIsUtc = /^(Etc\/)?(UTC|UCT|Universal|Zulu)$/i.test(zone);
  const at = new Date(atIso ?? Date.now());
  displayZoneLabel = zoneIsUtc ? "UTC" : `${zone} (UTC${fmtOffset(zoneParts(Number.isNaN(at.getTime()) ? new Date() : at).offsetMinutes)})`;
  showZoneTime = !zoneIsUtc;
  for (const fn of tzSubscribers) fn();
  return true;
}

/** "Asia/Kolkata (UTC+05:30)" — the chosen zone and its offset, for toggle and notes. */
export function displayZoneName() {
  return displayZoneLabel;
}

/** True once the payload's chosen zone was accepted; false means the report is in UTC/viewer time. */
export function hasDisplayZone() {
  return zoneApplied;
}

/** True when the chosen zone is UTC itself, so there is nothing to toggle between. */
export function isUtcDisplayZone() {
  return zoneIsUtc;
}

export function isZoneTimeDisplay() {
  return showZoneTime;
}

export function setZoneTimeDisplay(next) {
  if (showZoneTime === next) return;
  showZoneTime = next;
  for (const fn of tzSubscribers) fn();
}

/** Registers a re-render callback; returns nothing — views live for the report's lifetime. */
export function onDisplayTimezoneChange(fn) {
  tzSubscribers.add(fn);
}

/** Renders an ISO instant in the active display zone. Non-instants are returned unchanged. */
export function fmtInstant(value) {
  if (typeof value !== "string" || !ISO_INSTANT.test(value)) return value;
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return value;
  if (!showZoneTime)
    return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())} ` +
      `${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())} UTC`;
  const { p, offsetMinutes } = zoneParts(d);
  return `${p.year}-${p.month}-${p.day} ${p.hour}:${p.minute}:${p.second} ${fmtOffset(offsetMinutes)}`;
}

/** Wall-clock parts of epoch `ms` in whatever the report is showing (chosen zone or UTC); `day` is "YYYY-MM-DD". */
export function displayParts(ms) {
  const d = new Date(ms);
  if (!showZoneTime) return { day: d.toISOString().slice(0, 10), hour: d.getUTCHours(), minute: d.getUTCMinutes(), offsetMinutes: 0 };
  const { p, offsetMinutes } = zoneParts(d);
  return { day: `${p.year}-${p.month}-${p.day}`, hour: +p.hour % 24, minute: +p.minute, offsetMinutes };
}

/** True when `value` is an instant this module would re-render — lets callers index both
 * spellings for search without duplicating the regex. */
export function isInstant(value) {
  return typeof value === "string" && ISO_INSTANT.test(value);
}

/** The chosen-zone spelling of an instant regardless of the active toggle — search indexes both
 * so a query typed in the chosen zone finds a row displayed in UTC and vice versa. */
export function fmtInstantZone(value) {
  return fmtWith(!zoneIsUtc, value);
}

/** The UTC spelling regardless of the active toggle. */
export function fmtInstantUtc(value) {
  return fmtWith(false, value);
}

function fmtWith(zoneTime, value) {
  const was = showZoneTime;
  showZoneTime = zoneTime;
  const out = fmtInstant(value);
  showZoneTime = was;
  return out;
}

/** Every spelling table search indexes for a value: raw, UTC and chosen-zone, independent of the toggle. */
export function instantSearchSpellings(value) {
  return isInstant(value) ? [value, fmtInstantUtc(value), fmtInstantZone(value)] : [value];
}

/** Highlight `value`, marking literal-term hits and expanded-term hits in different colours. Per-char
 * cover map keeps overlaps correct and literal always winning; text-only output (no innerHTML). Boundary
 * terms are painted only where they match as whole words, so a colour can't leak into "ethernet". */
export function highlight(value, literalTerms, expandedSubstring, expandedBoundary) {
  const text = String(value ?? "");
  if (literalTerms.length === 0 && expandedSubstring.length === 0 && expandedBoundary.length === 0)
    return [document.createTextNode(text)];
  const lower = text.toLowerCase();

  const isAlnum = (c) => (c >= 48 && c <= 57) || (c >= 97 && c <= 122) || (c >= 65 && c <= 90);
  const cover = new Int8Array(text.length); // 0 none, 1 expanded, 2 literal
  const paint = (terms, kind, boundary) => {
    for (const t of terms) {
      if (!t) continue;
      let i = lower.indexOf(t);
      while (i !== -1) {
        const end = i + t.length;
        const ok = !boundary || ((i === 0 || !isAlnum(lower.charCodeAt(i - 1))) && (end === lower.length || !isAlnum(lower.charCodeAt(end))));
        if (ok) for (let j = i; j < end; j++) if (cover[j] < kind) cover[j] = kind;
        i = lower.indexOf(t, i + 1);
      }
    }
  };
  paint(expandedSubstring, 1, false);
  paint(expandedBoundary, 1, true);
  paint(literalTerms, 2, false); // literal wins on overlap

  const nodes = [];
  let run = 0;
  let runKind = cover[0] ?? 0;
  const flush = (end) => {
    const slice = text.slice(run, end);
    if (runKind === 0) nodes.push(document.createTextNode(slice));
    else nodes.push(el("mark", { class: runKind === 2 ? "rounded-sm px-0.5 bg-accent-cyan/30 text-text-primary" : "rounded-sm px-0.5 bg-warning-amber/25 text-text-primary" }, slice));
  };
  for (let i = 1; i < text.length; i++) {
    if (cover[i] !== runKind) {
      flush(i);
      run = i;
      runKind = cover[i];
    }
  }
  if (text.length > 0) flush(text.length);
  return nodes;
}

// Numbers print identically on every examiner's machine (never the browser locale).
export const fmtN = (n) => Number(n).toLocaleString("en-US");

/** Smallest and largest of a list of any length: Math.min(...list) fails past about 100,000 values. */
export const minOf = (l) => { let m = Infinity; for (const v of l) if (v < m) m = v; return m; };
export const maxOf = (l) => { let m = -Infinity; for (const v of l) if (v > m) m = v; return m; };
