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
// Facts carry instants as ISO-8601 UTC. Investigators read a scene in the machine's own
// wall-clock time, so every sub-module table offers a UTC ↔ local switch. This is a DISPLAY
// preference and nothing else: `fact.Fields` is never rewritten, so CSV/JSON export, the raw
// string shown beside each expanded value, and facts.json all stay the collected UTC value.
// One shared state behind every toggle — flipping it in one view keeps the whole report
// consistent rather than leaving each table on its own setting.

/** Only a value that names its own offset (…Z or …±HH:MM) is an unambiguous instant and is safe
 * to re-render in another zone. Anything else is passed through untouched. */
const ISO_INSTANT = /^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(:\d{2})?(\.\d+)?(Z|[+-]\d{2}:?\d{2})$/;

export const LOCAL_TZ_NAME = (() => {
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone || "local time";
  } catch {
    return "local time";
  }
})();

let showLocalTime = false;
const tzSubscribers = new Set();

export function isLocalTimeDisplay() {
  return showLocalTime;
}

export function setLocalTimeDisplay(next) {
  if (showLocalTime === next) return;
  showLocalTime = next;
  for (const fn of tzSubscribers) fn();
}

/** Registers a re-render callback; returns nothing — views live for the report's lifetime. */
export function onDisplayTimezoneChange(fn) {
  tzSubscribers.add(fn);
}

const pad = (n) => String(n).padStart(2, "0");

/** Renders an ISO instant in the active display zone. Non-instants are returned unchanged. */
export function fmtInstant(value) {
  if (typeof value !== "string" || !ISO_INSTANT.test(value)) return value;
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return value;
  if (!showLocalTime)
    return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())} ` +
      `${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())} UTC`;
  const offsetMinutes = -d.getTimezoneOffset();
  const sign = offsetMinutes < 0 ? "-" : "+";
  const abs = Math.abs(offsetMinutes);
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ` +
    `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())} ` +
    `${sign}${pad(Math.floor(abs / 60))}:${pad(abs % 60)}`;
}

/** True when `value` is an instant this module would re-render — lets callers index both
 * spellings for search without duplicating the regex. */
export function isInstant(value) {
  return typeof value === "string" && ISO_INSTANT.test(value);
}

/** The local-zone spelling of an instant regardless of the active toggle — search indexes both
 * so a query typed in local time finds a row displayed in UTC and vice versa. */
export function fmtInstantLocal(value) {
  const was = showLocalTime;
  showLocalTime = true;
  const out = fmtInstant(value);
  showLocalTime = was;
  return out;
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
