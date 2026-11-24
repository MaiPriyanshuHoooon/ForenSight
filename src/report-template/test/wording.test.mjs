// Wording guard (docs/manual/23-writing-and-design-standard.md, 23.8): briefs, field labels, screen names and user-visible literals in the live report source.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join, dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "../src");

const BANNED = ["suggests", "indicates", "consistent with", "supports", "malicious", "suspect", "possessed", "exfiltrated", "deliberately", "because", "in order to", "clean", "safe", "innocent", "guilty", "likely", "probability", "criminal"];
const RULES = [
  ...BANNED.map((w) => [`banned word '${w}'`, new RegExp(`\\b${w}\\b`, "i")]),
  ["intent phrase", /\b(chose|wanted|tried to|someone|out of sight)\b/i],
  ["jargon 'fact'", /\bfacts?\b(?!\.json)/i],
  ["jargon 'island'", /\bislands?\b/i],
  ["jargon 'footprint'", /\bfootprint\b(?!\.json)/i],
  ["jargon 'verdict'", /\bverdicts?\b/i],
  ["jargon 'noise'", /\bnoise\b/i],
  ["jargon 'hero'", /\bhero\b/i],
  ["jargon 'lens'", /\blens(es)?\b/i],
  ["second person", /\b(you|your)\b/i],
  ["'the tool'", /\bthe tool\b/i],
  ["developer reference", /Gateway #|§|CLAUDE\.md/],
  ["Spelling (artifact, British otherwise)", /\b(artefacts?|analyzers?|analyz(e[sd]?|ing)|color|behavior|organization|catalog)\b/i],
];

// Strings that are data keys, markers or code, not shown prose: exact string -> reason.
const ALLOW = new Map([
  ["Potential Encrypted Container (heuristic — not confirmable)", "artifact-type data key (alias source)"],
  ["Triage Verdict", "artifact-type data key"],
  ["Hardware Footprint", "artifact-type data key"],
  ["Persistence (On-Disk Catalog)", "artifact-type data key"],
  ["Encrypted Container (corroborated by the container tool's own history)", "artifact-type data key (alias source)"],
]);
// Allowed only where the pattern's own rule name matches: data-key comparisons and machine-read markers (docs/manual/23-writing-and-design-standard.md, 23.7).
const ALLOW_RE = [
  [/^System-noise drop:|System-noise drop|known-good suppression|Keyword\/Hash: loaded|Phone indicators/, "machine-read footprint marker (WRITING-STANDARD section 7)"],
];

// Tokenizer: returns static string/template parts of a JS source, skipping comments and regex literals.
function strings(src) {
  const out = [];
  let i = 0, prev = "";
  const n = src.length;
  const readStr = (q) => {
    let s = ""; i++;
    while (i < n && src[i] !== q) { if (src[i] === "\\") { s += src[i] + (src[i + 1] ?? ""); i += 2; } else s += src[i++]; }
    i++; return s;
  };
  const readTpl = () => {
    let s = ""; i++;
    while (i < n && src[i] !== "`") {
      if (src[i] === "\\") { s += src[i] + (src[i + 1] ?? ""); i += 2; }
      else if (src[i] === "$" && src[i + 1] === "{") { out.push(s); s = ""; i += 2; scan("}"); }
      else s += src[i++];
    }
    i++; out.push(s);
  };
  function scan(close) {
    let depth = 0;
    while (i < n) {
      const c = src[i];
      if (c === "/" && src[i + 1] === "/") { while (i < n && src[i] !== "\n") i++; continue; }
      if (c === "/" && src[i + 1] === "*") { i = src.indexOf("*/", i + 2); i = i < 0 ? n : i + 2; continue; }
      if (c === '"' || c === "'") { const q = c; const s = readStr(q); out.push({ s, import: /(from|import)\s*$/.test(prev) }); prev = '"'; continue; }
      if (c === "`") { readTpl(); prev = "`"; continue; }
      if (c === "/") {
        if (/[)\]\w$"'`]$/.test(prev) && !/(return|typeof|case)$/.test(prev)) { prev = "/"; i++; continue; }
        i++; let cls = false;
        while (i < n && (src[i] !== "/" || cls) && src[i] !== "\n") { if (src[i] === "\\") i++; else if (src[i] === "[") cls = true; else if (src[i] === "]") cls = false; i++; }
        i++; while (/[a-z]/.test(src[i] ?? "")) i++;
        prev = ")"; continue;
      }
      if (c === "{") depth++;
      if (c === "}") { if (close === "}" && depth === 0) { i++; return; } depth--; }
      if (!/\s/.test(c)) prev = (/\w/.test(c) ? (prev.match(/\w+$/)?.[0] ?? "") + c : c);
      i++;
    }
  }
  scan(null);
  return out.map((o) => (typeof o === "string" ? { s: o } : o)).filter((o) => !o.import).map((o) => o.s);
}

const prose = (s) => / /.test(s) && /[A-Za-z]/.test(s) && !/^[.#\[:>*~+\w-]*[.#\[][\w\s.#\[\]="'~>+:,*()-]*$/.test(s) && !/^[a-z-]+(\s+[a-z-]+)*$/.test(s) || /\s[A-Z][a-z]|[a-z]\s[a-z]/.test(s) && /^[A-Z]/.test(s);
// Class/CSS lists (all tokens contain - or digits, or are lowercase tailwind-like) are not prose.
const cssLike = (s) => /[a-z-]+\s*:\s*[^;]+;|color-mix\(|prefers-color-scheme/.test(s) || /^[a-z][a-z-]*( [a-z][a-z-]*){0,3}$/.test(s) || /^[\w\s\-:/.[\]()%#,!=>~*+@&'"]+$/.test(s) && s.split(/\s+/).every((t) => /[-:/\[\]#.=]|^\d|^(flex|grid|block|hidden|relative|absolute|fixed|italic|truncate|border|rounded|shadow|underline|inline|contents|static|sticky|table|transition|uppercase|lowercase|capitalize|container|visible|invisible|resize|outline|ring|blur|filter|ease|px|py|p|m|w|h|gap|top|left|right|bottom|z|text|bg|font)$/.test(t) && !/^[A-Z]/.test(t));

function offenders(label, texts) {
  const bad = [];
  for (const t of texts) {
    if (!/[A-Za-z]/.test(t) || !/ /.test(t.trim()) || ALLOW.has(t) || ALLOW_RE.some(([r]) => r.test(t)) || cssLike(t)) continue;
    for (const [name, re] of RULES) if (re.test(t)) bad.push(`${label}: ${name} in: ${t.slice(0, 160)}`);
  }
  return bad;
}
function report(bad) { if (bad.length) console.log(bad.join("\n")); assert.equal(bad.length, 0, `${bad.length} wording offender(s)`); }

const walk = (d) => readdirSync(d).flatMap((f) => { const p = join(d, f); return statSync(p).isDirectory() ? walk(p) : p.endsWith(".js") ? [p] : []; });

// Live modules: the src/modules files reachable from src/next imports.
function liveModules() {
  const seen = new Set(), todo = walk(join(ROOT, "next"));
  while (todo.length) {
    const f = todo.pop(); if (seen.has(f)) continue; seen.add(f);
    for (const m of readFileSync(f, "utf8").matchAll(/(?:from|import)\s*\(?\s*["'](\.[^"']+\.js)["']/g)) { const p = resolve(dirname(f), m[1]); try { statSync(p); todo.push(p); } catch {} }
  }
  return [...seen].filter((f) => f.startsWith(join(ROOT, "modules")));
}

test("sub-artifact-briefs.json wording", () => {
  const briefs = JSON.parse(readFileSync(join(ROOT, "modules/sub-artifact-briefs.json"), "utf8"));
  const texts = Object.values(briefs).flatMap((b) => [b.summary, b.matters, ...(b.shows ?? [])].filter(Boolean)).map((t) => t + " ");
  assert.ok(texts.length > 100);
  report(offenders("briefs", texts));
});

test("field-labels.js label values", () => {
  const src = readFileSync(join(ROOT, "modules/field-labels.js"), "utf8");
  const block = src.slice(src.indexOf("const FIELD_LABELS"), src.indexOf("};", src.indexOf("const FIELD_LABELS")));
  const vals = [...block.matchAll(/:\s*"([^"]+)"/g)].map((m) => m[1]);
  assert.ok(vals.length > 20);
  report(offenders("labels", vals.map((v) => v + " ")));
});

test("screen names", async () => {
  const names = readFileSync(join(ROOT, "next/shell/names.js"), "utf8");
  const m = /SCREEN_NAMES = \{([^}]*)\}/.exec(names);
  const vals = [...m[1].matchAll(/"([^"]+)"/g)].map((x) => x[1]).filter((_, i, a) => true);
  report(offenders("screens", vals.map((v) => v + " ")));
});

test("user-visible string literals in src/next and live src/modules", () => {
  const files = [...walk(join(ROOT, "next")), ...liveModules()];
  assert.ok(files.length > 30);
  const bad = [];
  for (const f of files) bad.push(...offenders(f.slice(ROOT.length + 1), strings(readFileSync(f, "utf8"))));
  report(bad);
});
