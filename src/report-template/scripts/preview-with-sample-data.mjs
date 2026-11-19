#!/usr/bin/env node
// Dev-only verification helper — NOT part of the shipped build. Simulates
// the C# generator's injection step (a plain string-replace of the
// __FORENSIGHT_DATA_JSON__ token in dist-next/template.html) using a synthetic
// scan payload, so `dist-next/preview.html` can be opened directly in a browser
// to sanity-check the built report renders, fonts load, and charts draw —
// without needing the .NET side wired up yet.
//
// Usage: node scripts/preview-with-sample-data.mjs [path/to/data.json]

import { readFileSync, writeFileSync, existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const here = dirname(fileURLToPath(import.meta.url));
const templatePath = join(here, "..", "dist-next", "template.html");
const outPath = join(here, "..", "dist-next", "preview.html");
const dataPath = process.argv[2] ?? join(here, "sample-data.json");

if (!existsSync(templatePath)) {
  console.error(`Missing ${templatePath} — run "npm run build" first.`);
  process.exit(1);
}
if (!existsSync(dataPath)) {
  console.error(`Missing sample data file: ${dataPath}`);
  process.exit(1);
}

const template = readFileSync(templatePath, "utf8");
const payload = JSON.parse(readFileSync(dataPath, "utf8"));

// Mirror System.Text.Json's default encoder: escape the handful of
// HTML-sensitive characters as \uXXXX so a fact value containing a literal
// "</script>" can never break out of the data-island tag. JSON.stringify
// alone (like C#'s default) does NOT do this, so this step is required for
// the preview to faithfully match what the real generator produces.
function htmlSafeJsonStringify(value) {
  return JSON.stringify(value, null, 2).replace(/[<>&']/g, (ch) => {
    return "\\u" + ch.charCodeAt(0).toString(16).padStart(4, "0");
  });
}

const json = htmlSafeJsonStringify(payload);
const token = "__FORENSIGHT_DATA_JSON__";
const occurrences = (template.match(new RegExp(token, "g")) ?? []).length;
if (occurrences !== 1) {
  console.error(`Expected exactly 1 occurrence of ${token} in template.html, found ${occurrences}. ` + "A naive string-replace would corrupt the bundle — fix before shipping.");
  process.exit(1);
}

writeFileSync(outPath, template.replace(token, json), "utf8");
console.log(`Wrote ${outPath} (${(json.length / 1024).toFixed(1)} KB of injected data). Open it in a browser to verify.`);
