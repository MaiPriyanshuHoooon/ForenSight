import thesaurus from "./thesaurus.json";

// Gateway #13 smart matching (report side) — the EXACT mirror of C# SmartMatch, reading the SAME
// thesaurus.json (one source of truth). Offline, deterministic query expansion: light stemming +
// a curated DFIR synonym thesaurus. No model, no network. Keep stem() byte-identical to C#.

const GROUPS = new Map();
for (const group of thesaurus.groups ?? []) for (const term of group) GROUPS.set(term, group);

/** Representative concept term for each synonym group (its first entry) — the vocabulary the
 * empty-state suggestion chips are drawn from. */
export const CONCEPTS = (thesaurus.groups ?? []).map((g) => g[0]);

/** Display label for a suggestion chip; the term itself stays the match key. */
const LABELS = { wifi: "Wi-Fi", usb: "USB", vpn: "VPN", logtampering: "Log Clearing", scheduledtask: "Scheduled Task", searchterm: "Search Term", powershell: "PowerShell", adult: "Adult Content" };
export const conceptLabel = (c) => LABELS[c] ?? c.replace(/\b[a-z]/g, (m) => m.toUpperCase());

/** The investigative-signal concepts, surfaced first in suggestions as "high-value". */
export const HIGH_VALUE = new Set(["wallet", "password", "encryption", "remote", "vpn", "torrent", "deleted", "financial", "location", "usb", "cloud"]);

/** Light suffix stemmer — MUST stay identical to SmartMatch.Stem in C#. */
export function stem(term) {
  const t = term.toLowerCase();
  if (t.length > 4 && t.endsWith("ies")) return t.slice(0, -3) + "y";
  if (t.length > 5 && t.endsWith("ing")) return t.slice(0, -3);
  if (t.length > 4 && t.endsWith("ed")) return t.slice(0, -2);
  if (t.length > 4 && t.endsWith("es")) return t.slice(0, -2);
  if (t.length > 3 && t.endsWith("s") && !t.endsWith("ss")) return t.slice(0, -1);
  return t;
}

// Synonyms this short match on word boundaries, not substrings — mirrors SmartMatch.ShortTermMax.
const SHORT_TERM_MAX = 4;

/** Expand one query token. Returns { substring, boundary }: substring terms (literal token, stem, long
 * synonyms) match anywhere; boundary terms (short, ambiguous synonyms) match only as whole words.
 * MUST stay identical to SmartMatch.Expand in C#. */
export function expand(token) {
  const t = token.toLowerCase();
  const s = stem(t);
  const substring = [t];
  if (s !== t && s.length >= 3) substring.push(s);
  const boundary = [];
  for (const key of s !== t ? [t, s] : [t]) {
    const group = GROUPS.get(key);
    if (!group) continue;
    for (const g of group) {
      if (substring.includes(g) || boundary.includes(g)) continue;
      if (g.length <= SHORT_TERM_MAX) boundary.push(g);
      else substring.push(g);
    }
  }
  return { substring, boundary };
}

function isAlnum(code) {
  return (code >= 48 && code <= 57) || (code >= 97 && code <= 122) || (code >= 65 && code <= 90);
}

/** Whole-word match of `needle` in a lowercased `blob` — flanked by non-alphanumerics or edges.
 * Mirrors SmartMatch.BoundaryContains in C#. */
export function boundaryIncludes(blob, needle) {
  if (!needle) return false;
  let i = blob.indexOf(needle);
  while (i !== -1) {
    const end = i + needle.length;
    const leftOk = i === 0 || !isAlnum(blob.charCodeAt(i - 1));
    const rightOk = end === blob.length || !isAlnum(blob.charCodeAt(end));
    if (leftOk && rightOk) return true;
    i = blob.indexOf(needle, i + 1);
  }
  return false;
}
