import { test } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";

// Build targets are chrome111/safari15; these APIs need newer browsers and Vite does not polyfill.
test("src avoids APIs newer than the build targets", () => {
  const dir = new URL("../src/modules/", import.meta.url);
  for (const f of readdirSync(dir).filter((n) => n.endsWith(".js"))) {
    const src = readFileSync(new URL(f, dir), "utf8");
    assert.doesNotMatch(src, /\b(Map|Object)\.groupBy\b|\.toSorted\(|\.toReversed\(|\.toSpliced\(|\.findLast(Index)?\(/, f);
  }
});
