// Banned words over every user-visible string in next/dash/verdict.js (and the WORDS table in modules/verdict-hero.js); mirrors CorrelationLayersTests.Banned plus the verdict-only extension (gateway triage-verdict.md section 6.8).
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const BANNED = ["suggests", "indicates", "consistent with", "supports", "malicious", "suspect", "possessed", "exfiltrated", "deliberately", "because", "in order to"];
const VERDICT_ONLY = ["clean", "safe", "innocent", "guilty", "likely", "probability", "criminal"];

test("verdict.js user-visible strings carry no banned word", () => {
  const src = readFileSync(new URL("../src/next/dash/verdict.js", import.meta.url), "utf8").replace(/^\s*\/\/.*$/gm, "");
  const strings = [...src.matchAll(/"((?:[^"\\\n]|\\.)*)"|`((?:[^`\\]|\\.)*)`/g)].map((m) => m[1] ?? m[2]).filter((s) => /[A-Za-z]{3,} [A-Za-z]{2,}/.test(s));
  assert.ok(strings.length > 20, "string extraction found the file's text");
  for (const s of strings) for (const w of [...BANNED, ...VERDICT_ONLY]) assert.ok(!new RegExp(`\\b${w}\\b`, "i").test(s), `banned word '${w}' in: ${s}`);
});
