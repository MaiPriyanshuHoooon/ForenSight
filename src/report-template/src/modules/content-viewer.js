// Schema-driven viewers for an extracted document body, replacing the raw TEXT_CONTENT dump the
// generic detail row used to render. What the investigator gets when they expand a Document Text
// row depends on what the file actually IS:
//
//   * anything with entity/PII/keyword/regex hits  -> an Extracted Intelligence Summary FIRST,
//     before any raw content: what matched, the +/-80 character window around it, and how much the
//     match is worth believing;
//   * JSON / XML config                            -> a formatted, syntax-highlighted tree with
//     credential-shaped keys and their values called out;
//   * OCR or document text                         -> a sanitized plaintext viewer with a
//     confidence badge, never a wall of control characters;
//   * a binary / encrypted blob                    -> a 16-byte-aligned hex viewer (offset | hex |
//     ascii) plus the body's SHA-256, never "\0\0007~" printed as if it were a string.
//
// Everything here builds DOM through `el`, which only ever sets textContent — no innerHTML path
// exists for fact-derived data anywhere in the report, and extracted document bodies are the most
// attacker-controlled strings in it.

import { el } from "./dom.js";

/** Facts from this collector get the structured treatment; everything else falls through to the
 * generic field grid. */
const CONTENT_MODULE_ID = "crossplatform.contentextraction";

/** Fields the structured viewers render themselves — the generic field grid skips them so the
 * expanded row never shows the same body twice. */
export const CONTENT_VIEWER_FIELDS = new Set(["text_content", "hex_preview", "content_class_reason"]);

/** Key names whose VALUE is a credential, so the tree can put the eye on the pair that matters.
 * Widened from data.js's CREDENTIAL_KEY_PATTERN for the config-file vocabulary this viewer meets
 * (jwt, bearer, connection strings).
 *
 * "key" is matched as a whole word inside a snake/kebab/camel name rather than as a bare substring:
 * `\b` cannot do that job here because `_` is a word character, so `\bkey\b` missed
 * "aws_access_key_id" — the single most important key in the fixture — while a plain "key" substring
 * would light up "monkey", "keyboard" and "keywords" and defeat the point of highlighting at all. */
const SENSITIVE_KEY_PATTERN = /pass(wd|word|phrase)?|pwd|secret|token|credential|auth|jwt|bearer|(?:^|[^a-z])keys?(?:$|[^a-z])|(?:database|db|conn(?:ection)?)[_-]?(?:url|uri|string|dsn)/i;

// ---- findings index ---------------------------------------------------------------------------

/** path -> findings, built once from the whole fact set. A sub-module view only receives its own
 * sub-artifact's facts, so the analyzer findings that reference those files are not in scope there;
 * main.js seeds this at boot instead. */
let findingsByPath = new Map();

/** Indexes every analyzer finding (a fact carrying both `matchKind` and `path`) by the artifact path
 * it came from. Called once, from main.js, before any view renders. */
export function indexFindings(facts) {
  const index = new Map();
  for (const fact of facts) {
    const fields = fact.Fields ?? {};
    if (!fields.matchKind || !fields.path) continue;
    const list = index.get(fields.path);
    if (list) list.push(fact);
    else index.set(fields.path, [fact]);
  }
  findingsByPath = index;
}

/** Cap on how many hits one row's summary box renders. A file can carry hundreds; the box exists to
 * orient the investigator, and the full set is always in the Critical Hits and Filter Search views. */
const MAX_SUMMARY_HITS = 40;

// ---- entry point ------------------------------------------------------------------------------

/**
 * The structured view for one fact, or null when this fact is not an extracted document body (every
 * other module keeps the generic field grid unchanged).
 */
export function structuredContentView(fact) {
  if (fact.ModuleId !== CONTENT_MODULE_ID) return null;
  const f = fact.Fields ?? {};

  const blocks = [];
  const summary = intelligenceSummary(f.path);
  if (summary) blocks.push(summary);

  const body = contentBody(f);
  if (body) blocks.push(body);

  return blocks.length > 0 ? el("div", { class: "space-y-3 mb-3" }, blocks) : null;
}

// ---- 1. extracted intelligence summary ---------------------------------------------------------

function intelligenceSummary(path) {
  const hits = path ? findingsByPath.get(path) : null;
  if (!hits || hits.length === 0) return null;

  const shown = hits.slice(0, MAX_SUMMARY_HITS);
  const rows = shown.map((hit) => {
    const h = hit.Fields ?? {};
    // entityType is the published (Presidio) name for a PII hit; a keyword/regex/YARA hit has a
    // list or rule name instead. One of the two is always present.
    const label = h.entityType ?? h.listName ?? h.ruleName ?? h.matchKind ?? "match";
    return el("div", { class: "py-1.5 border-b border-border-rest/40 last:border-0" }, [
      el("div", { class: "flex flex-wrap items-center gap-2" }, [
        el("span", { class: "text-[10px] font-medium uppercase tracking-[0.5px] px-2 py-0.5 rounded-full bg-bg-tertiary/60 text-accent-cyan" }, label),
        el("span", { class: "mono text-[13px] text-text-primary break-all" }, h.matchedValue ?? "—"),
        h.confidenceTier
          ? el("span", { class: "text-[10px] uppercase tracking-[0.5px] text-text-muted ml-auto" }, h.confidenceTier)
          : null,
      ]),
      h.contextSnippet
        ? el("div", { class: "mt-1 text-[12px] text-text-secondary/90 break-words" }, h.contextSnippet)
        : null,
    ]);
  });

  if (hits.length > shown.length) {
    rows.push(el("div", { class: "pt-1.5 text-[11px] text-text-muted" },
      `${hits.length - shown.length} further hit(s) on this file are not listed here — see Critical Hits or Filter Search for the complete set.`));
  }

  return el("div", { class: "rounded-md border border-accent-cyan/40 bg-bg-tertiary/20 p-3" }, [
    el("div", { class: "flex items-center gap-2 mb-2" }, [
      el("span", { class: "w-1.5 h-1.5 rounded-full bg-accent-cyan" }),
      el("span", { class: "text-[11px] uppercase tracking-[0.5px] text-accent-cyan font-medium" }, "Extracted Intelligence Summary"),
      el("span", { class: "text-[11px] text-text-muted ml-auto" }, `${hits.length} hit(s) on this file`),
    ]),
    el("div", {}, rows),
  ]);
}

// ---- 2. body, dispatched by what the file is ----------------------------------------------------

function contentBody(f) {
  if (f.content_class) return hexViewer(f);

  const text = f.text_content;
  if (!text) return null;

  const tree = configTree(f, text);
  if (tree) return tree;

  return plaintextViewer(f, text);
}

function panel(title, badges, body) {
  return el("div", { class: "rounded-md border border-border-rest/60 bg-bg-base/40 overflow-hidden" }, [
    el("div", { class: "flex flex-wrap items-center gap-2 px-3 py-1.5 bg-bg-tertiary/25 border-b border-border-rest/60" }, [
      el("span", { class: "text-[11px] uppercase tracking-[0.5px] text-text-muted font-medium" }, title),
      ...badges,
    ]),
    body,
  ]);
}

function badge(text, extraClass = "text-text-muted") {
  return el("span", { class: `text-[10px] uppercase tracking-[0.5px] px-2 py-0.5 rounded-full bg-bg-tertiary/50 ${extraClass}` }, text);
}

// ---- 2a. binary / encrypted blob -> hex viewer ---------------------------------------------------

function hexViewer(f) {
  const badges = [badge(f.content_class, "text-warning-amber"), badge(f.format ?? "unknown")];
  const rows = [];

  if (f.content_class_reason) {
    rows.push(el("p", { class: "px-3 pt-2 text-[12px] text-text-secondary" }, f.content_class_reason));
  }
  if (f.sha256) {
    rows.push(el("div", { class: "px-3 pt-2 grid grid-cols-[70px_1fr] gap-2 items-baseline" }, [
      el("span", { class: "text-[11px] uppercase tracking-[0.5px] text-text-muted" }, "SHA-256"),
      el("span", { class: "mono text-[12px] text-text-secondary break-all" }, f.sha256),
    ]));
  }
  rows.push(el("div", { class: "px-3 py-2 overflow-x-auto" }, [
    el("pre", { class: "mono text-[12px] leading-[1.5] text-text-secondary whitespace-pre" },
      f.hex_preview ?? "(no preview available — the file could not be re-opened for a hex read)"),
  ]));
  if (f.hex_preview) {
    rows.push(el("p", { class: "px-3 pb-2 text-[11px] text-text-muted" },
      "First bytes only. The body is NOT rendered as text and NOT carried in this report — the SHA-256 above identifies it in full."));
  }

  return panel("Binary / Encrypted Blob — Hex View", badges, el("div", {}, rows));
}

// ---- 2b. JSON / XML config -> syntax-highlighted tree ---------------------------------------------

/** Returns a code-tree panel when the text really parses as JSON or XML, and null otherwise — a
 * `.json` file that is actually a log line falls through to the plaintext viewer rather than being
 * shown as a failed parse. */
function configTree(f, text) {
  const trimmed = text.trimStart();

  if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    let parsed;
    try {
      parsed = JSON.parse(text);
    } catch {
      return null;
    }
    return panel("Structured Configuration — JSON", [badge("json"), badge(f.extraction_method ?? "")], el("div", { class: "px-3 py-2 overflow-x-auto" }, [
      el("pre", { class: "mono text-[12px] leading-[1.6] whitespace-pre" }, jsonNodes(parsed, 0, false)),
    ]));
  }

  if (trimmed.startsWith("<")) {
    // DOMParser is the platform's own XML parser — no library, and it reports a parse failure as a
    // <parsererror> node rather than throwing, so a malformed body degrades to plaintext.
    const doc = new DOMParser().parseFromString(text, "application/xml");
    if (doc.getElementsByTagName("parsererror").length > 0) return null;
    return panel("Structured Configuration — XML", [badge("xml"), badge(f.extraction_method ?? "")], el("div", { class: "px-3 py-2 overflow-x-auto" }, [
      el("pre", { class: "mono text-[12px] leading-[1.6] whitespace-pre" }, xmlNodes(doc.documentElement, 0)),
    ]));
  }

  return null;
}

const SYNTAX = {
  key: "text-accent-cyan",
  sensitiveKey: "text-high-rose font-medium",
  sensitiveValue: "text-high-rose bg-high-rose/10 rounded px-1",
  string: "text-success-emerald",
  number: "text-secondary-violet",
  literal: "text-warning-amber",
  punct: "text-text-muted",
  tag: "text-accent-cyan",
  attr: "text-secondary-violet",
};

function tok(text, cls) {
  return el("span", { class: cls }, text);
}

const INDENT = "  ";

/** Renders a parsed JSON value as an array of highlighted nodes. `sensitive` propagates from a
 * credential-shaped KEY down onto its value, which is the pair an investigator is looking for. */
function jsonNodes(value, depth, sensitive) {
  const pad = INDENT.repeat(depth);
  const padInner = INDENT.repeat(depth + 1);

  if (value === null) return [tok("null", SYNTAX.literal)];
  if (typeof value === "boolean") return [tok(String(value), SYNTAX.literal)];
  if (typeof value === "number") return [tok(String(value), SYNTAX.number)];
  if (typeof value === "string") {
    return [tok(JSON.stringify(value), sensitive ? SYNTAX.sensitiveValue : SYNTAX.string)];
  }

  if (Array.isArray(value)) {
    if (value.length === 0) return [tok("[]", SYNTAX.punct)];
    const out = [tok("[\n", SYNTAX.punct)];
    value.forEach((item, i) => {
      out.push(padInner, ...jsonNodes(item, depth + 1, sensitive));
      out.push(tok(i < value.length - 1 ? ",\n" : "\n", SYNTAX.punct));
    });
    out.push(pad, tok("]", SYNTAX.punct));
    return out;
  }

  const entries = Object.entries(value);
  if (entries.length === 0) return [tok("{}", SYNTAX.punct)];
  const out = [tok("{\n", SYNTAX.punct)];
  entries.forEach(([k, v], i) => {
    const keySensitive = SENSITIVE_KEY_PATTERN.test(k);
    out.push(padInner, tok(JSON.stringify(k), keySensitive ? SYNTAX.sensitiveKey : SYNTAX.key), tok(": ", SYNTAX.punct));
    out.push(...jsonNodes(v, depth + 1, keySensitive));
    out.push(tok(i < entries.length - 1 ? ",\n" : "\n", SYNTAX.punct));
  });
  out.push(pad, tok("}", SYNTAX.punct));
  return out;
}

/** Depth ceiling for the XML walk — a hostile document must not be able to build an unbounded DOM
 * tree in the report, and a config file nested deeper than this is not being read by eye anyway. */
const MAX_XML_DEPTH = 24;

function xmlNodes(node, depth) {
  const pad = INDENT.repeat(depth);
  if (depth > MAX_XML_DEPTH) return [pad, tok("… (nesting depth limit reached)\n", SYNTAX.punct)];

  const out = [pad, tok("<", SYNTAX.punct), tok(node.tagName, SYNTAX.tag)];
  for (const attr of node.attributes ?? []) {
    const attrSensitive = SENSITIVE_KEY_PATTERN.test(attr.name);
    out.push(" ", tok(attr.name, attrSensitive ? SYNTAX.sensitiveKey : SYNTAX.attr), tok("=", SYNTAX.punct));
    out.push(tok(`"${attr.value}"`, attrSensitive ? SYNTAX.sensitiveValue : SYNTAX.string));
  }

  const children = [...node.children];
  const text = children.length === 0 ? (node.textContent ?? "").trim() : "";

  if (children.length === 0 && text.length === 0) {
    out.push(tok("/>\n", SYNTAX.punct));
    return out;
  }

  out.push(tok(">", SYNTAX.punct));
  if (children.length === 0) {
    const nameSensitive = SENSITIVE_KEY_PATTERN.test(node.tagName)
      || [...(node.attributes ?? [])].some((a) => SENSITIVE_KEY_PATTERN.test(a.value));
    out.push(tok(text, nameSensitive ? SYNTAX.sensitiveValue : SYNTAX.string));
  } else {
    out.push("\n");
    for (const child of children) out.push(...xmlNodes(child, depth + 1));
    out.push(pad);
  }
  out.push(tok("</", SYNTAX.punct), tok(node.tagName, SYNTAX.tag), tok(">\n", SYNTAX.punct));
  return out;
}

// ---- 2c. OCR / document text -> sanitized plaintext viewer ----------------------------------------

/** Control characters that survived into the extracted text. The backend sanitizes on the way in;
 * this is the render-side backstop, because a single stray 0x07 in a <pre> is invisible but corrupts
 * a copy-paste into a case note. */
const CONTROL_CHARS = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g;

function ocrConfidenceBadge(confidenceText) {
  const value = Number.parseFloat(confidenceText);
  if (!Number.isFinite(value)) return null;
  // The same 60% line the noise classifier uses, so the badge and the hidden-by-default rule agree.
  const cls = value >= 80 ? "text-success-emerald" : value >= 60 ? "text-warning-amber" : "text-high-rose";
  return badge(`OCR confidence ${value.toFixed(1)}%`, cls);
}

function plaintextViewer(f, text) {
  const isOcr = (f.extraction_method ?? "").toLowerCase().startsWith("ocr");
  const badges = [badge(f.format ?? "unknown"), badge(f.extraction_method ?? "")];

  const confidence = ocrConfidenceBadge(f.ocr_confidence);
  if (confidence) badges.push(confidence);
  if (f.truncated === "True") badges.push(badge("truncated", "text-warning-amber"));
  if (f.probabilistic_transcription === "true") badges.push(badge("probabilistic", "text-warning-amber"));
  if (f.heuristic_extraction === "true") badges.push(badge("heuristic", "text-warning-amber"));

  const clean = text.replace(CONTROL_CHARS, "");
  const notes = [];
  if (isOcr) {
    notes.push("Machine transcription. Characters may be misread; treat the text as an investigative lead, not a verbatim quotation.");
  }
  if (f.truncated === "True") {
    notes.push("This body was capped at extraction. The remainder of the file was not read into the report.");
  }

  return panel(isOcr ? "OCR Transcription" : "Document Text", badges, el("div", {}, [
    el("div", { class: "px-3 py-2 max-h-[420px] overflow-auto" }, [
      el("pre", { class: "mono text-[12.5px] leading-[1.65] text-text-secondary whitespace-pre-wrap break-words" }, clean),
    ]),
    notes.length > 0
      ? el("p", { class: "px-3 pb-2 text-[11px] text-text-muted" }, notes.join(" "))
      : null,
  ]));
}
