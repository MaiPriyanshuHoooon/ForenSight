// Gateway #16 (docs/gateways/critical-hits-thumbnails.md §0.1/§4.6) —
// critical-hits.js's `thumbnail()` must only ever emit an <img> when BOTH
// Fields.ThumbnailBase64 and Fields.ThumbnailMime are present; a
// qualifying-severity fact with no thumbnail (or only half the pair) must
// degrade to a badge-only row, never a broken <img src="undefined">.
// Uses the minimal dom-stub (no jsdom/browser — see dom-stub.mjs's doc
// comment for why) so this runs under plain `node --test`.
import test from "node:test";
import assert from "node:assert/strict";
import { installDomStub, findAll } from "./dom-stub.mjs";

installDomStub();
const { renderCriticalHits } = await import("../src/modules/critical-hits.js");

/** Every descendant (any tag) matching a predicate — for locating the hit-row
 * cards, which sit one level deeper than `container`'s direct children (inside
 * the `space-y-2` wrapper `renderCriticalHits` appends). */
function findAllMatching(node, predicate) {
  const out = [];
  const walk = (n) => {
    for (const child of n.children ?? []) {
      if (predicate(child)) out.push(child);
      walk(child);
    }
  };
  walk(node);
  return out;
}

function fact(overrides = {}) {
  return {
    ModuleId: "test.module",
    SubArtifact: "Hash Set Match",
    Classification: "ThreatAnomaly",
    Severity: "High",
    Fields: { path: "/evidence/hit.jpg" },
    ...overrides,
  };
}

function render(facts) {
  const container = document.createElement("div");
  renderCriticalHits(container, { facts });
  return container;
}

test("a qualifying fact with both thumbnail fields renders exactly one <img> with a data: src", () => {
  const container = render([
    fact({ Fields: { path: "/a.jpg", ThumbnailBase64: "QUJD", ThumbnailMime: "image/jpeg" } }),
  ]);
  const imgs = findAll(container, "img");
  assert.equal(imgs.length, 1);
  assert.equal(imgs[0].getAttribute("src"), "data:image/jpeg;base64,QUJD");
});

test("a qualifying-severity fact with NO thumbnail fields never renders an <img>", () => {
  const container = render([fact({ Fields: { path: "/a.jpg" } })]);
  assert.equal(findAll(container, "img").length, 0);
});

test("a qualifying-severity fact with only HALF the thumbnail pair never renders an <img>", () => {
  const mimeOnly = fact({ Fields: { path: "/a.jpg", ThumbnailMime: "image/jpeg" } });
  const base64Only = fact({ Fields: { path: "/a.jpg", ThumbnailBase64: "QUJD" } });
  const container = render([mimeOnly, base64Only]);
  assert.equal(findAll(container, "img").length, 0);
});

test("CriticalFde/CriticalIoc facts with no path (no thumbnail possible) still surface as a badge-only row, no <img>", () => {
  const container = render([
    fact({ Severity: "CriticalFde", Fields: { volume: "/dev/disk1" } }),
    fact({ Severity: "CriticalIoc", Fields: { remote: "203.0.113.7:443" } }),
  ]);
  assert.equal(findAll(container, "img").length, 0);
  // Both still show up as rows (the view's whole point: surfaced, badge-only).
  assert.equal(findAllMatching(container, (c) => c.className?.includes("glass-card")).length, 2);
});

test("Low/Medium severity facts are excluded from Critical Hits entirely, even with a thumbnail present", () => {
  const container = render([
    fact({ Severity: "Low", Fields: { path: "/a.jpg", ThumbnailBase64: "QUJD", ThumbnailMime: "image/jpeg" } }),
    fact({ Severity: "Medium", Fields: { path: "/b.jpg", ThumbnailBase64: "QUJD", ThumbnailMime: "image/jpeg" } }),
  ]);
  assert.equal(findAll(container, "img").length, 0);
  const paragraphTexts = findAll(container, "p").map((p) => p.children[0]?.textContent ?? "");
  assert.ok(paragraphTexts.some((t) => /No High or Critical/.test(t)));
});
