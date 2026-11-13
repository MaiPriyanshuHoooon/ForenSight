// UI.md §1a Light Glass: static checks on index.html / style.css / theme.js (no browser needed).
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const read = (p) => readFileSync(new URL(p, import.meta.url), "utf8");
const html = read("../index.html");
const css = read("../src/style.css");
const themeJs = read("../src/modules/theme.js");
const template = read("../../ForenSight.Core/Resources/template.html");

test("head script applies the saved theme before first paint, inside try/catch", () => {
  // Shipped template is the next shell (fs-next-theme); index.html keeps the classic key.
  for (const [src, key] of [[html, "forensight-theme"], [template, "fs-next-theme"]]) {
    const m = src.match(new RegExp(`<script>([^<]*${key}[^<]*)</script>`));
    assert.ok(m, "no-flash script missing");
    assert.match(m[1], /try\s*\{[\s\S]*localStorage[\s\S]*\}\s*catch/);
    assert.match(m[1], /dataset\.theme/);
  }
});

test("both light token blocks exist and carry the same declarations", () => {
  const media = css.match(/@media \(prefers-color-scheme: light\) \{\s*:root:not\(\[data-theme="dark"\]\) \{([\s\S]*?)\n  \}\n\}/);
  const explicit = css.match(/:root\[data-theme="light"\] \{([\s\S]*?)\n\}/);
  assert.ok(media && explicit, "light blocks missing");
  const decls = (b) => b.split("\n").map((l) => l.trim()).filter(Boolean).sort();
  assert.deepEqual(decls(media[1]), decls(explicit[1]));
  assert.match(explicit[1], /--color-bg-base:\s*#f1f5f9/);
});

test("print remap outranks both light overrides", () => {
  const print = css.slice(css.indexOf("@media print {"));
  assert.match(print, /:root:root:root\s*\{[\s\S]*?--color-bg-base:\s*var\(--print-color-bg-base\)/);
  // specificity (0,3,0) > :root[data-theme] and :root:not([data-theme]) (0,2,0)
  assert.ok(css.indexOf("@media print {") > css.indexOf(':root[data-theme="light"]'), "print must come after the light blocks");
});

test("every localStorage access in theme.js is inside try/catch", () => {
  const lines = themeJs.split("\n");
  lines.forEach((line, i) => {
    if (!line.includes("localStorage.")) return;
    const before = lines.slice(0, i).join("\n");
    assert.ok(before.lastIndexOf("try {") > before.lastIndexOf("catch"), `unguarded localStorage at theme.js:${i + 1}`);
  });
});
