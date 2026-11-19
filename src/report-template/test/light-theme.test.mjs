// UI.md §1a Light Glass: static checks on next.html / theme.js (no browser needed).
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const read = (p) => readFileSync(new URL(p, import.meta.url), "utf8");
const html = read("../next.html");
const themeJs = read("../src/modules/theme.js");
const template = read("../../ForenSight.Core/Resources/template.html");

test("head script applies the saved theme before first paint, inside try/catch", () => {
  for (const [src, key] of [[html, "fs-next-theme"], [template, "fs-next-theme"]]) {
    const m = src.match(new RegExp(`<script>([^<]*${key}[^<]*)</script>`));
    assert.ok(m, "no-flash script missing");
    assert.match(m[1], /try\s*\{[\s\S]*localStorage[\s\S]*\}\s*catch/);
    assert.match(m[1], /dataset\.theme/);
  }
});

test("every localStorage access in theme.js is inside try/catch", () => {
  const lines = themeJs.split("\n");
  lines.forEach((line, i) => {
    if (!line.includes("localStorage.")) return;
    const before = lines.slice(0, i).join("\n");
    assert.ok(before.lastIndexOf("try {") > before.lastIndexOf("catch"), `unguarded localStorage at theme.js:${i + 1}`);
  });
});
