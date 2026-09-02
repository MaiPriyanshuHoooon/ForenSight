// The two properties the freeze fix depends on: hooks fire only on a REAL visibility transition,
// and a leave-then-return inside one task collapses to nothing (MutationObserver callbacks are
// coalesced microtasks, which is exactly what rapid sidebar clicking produces).
import test from "node:test";
import assert from "node:assert/strict";

// A three-node stand-in — section, child, grandchild — with the two DOM features the controller
// uses: `closest(".view")` and an attribute observer. Deliberately not the shared dom-stub: that
// one is scoped to what `el()` needs and its header says not to grow it into a general DOM.
const observersBySection = new Map();
class Node {
  constructor(cls, parent) {
    this.cls = cls;
    this.parent = parent ?? null;
    this.attrs = {};
  }
  closest(sel) {
    for (let n = this; n; n = n.parent) if (`.${n.cls}` === sel) return n;
    return null;
  }
  getAttribute(name) {
    return name in this.attrs ? this.attrs[name] : null;
  }
  setAttribute(name, value) {
    this.attrs[name] = String(value);
  }
}
globalThis.MutationObserver = class {
  constructor(cb) {
    this.cb = cb;
  }
  observe(target) {
    observersBySection.set(target, this.cb);
  }
};
/** One coalesced delivery, however many writes happened — the real microtask behaviour. */
const deliver = (section) => observersBySection.get(section)?.();

const { onViewLifecycle, isViewVisible } = await import("../src/modules/view-lifecycle.js");

function fixture(startHidden) {
  const section = new Node("view");
  section.setAttribute("aria-hidden", String(startHidden));
  const card = new Node("card", new Node("strip", section));
  const log = [];
  onViewLifecycle(card, { enter: () => log.push("enter"), exit: () => log.push("exit") });
  return { section, card, log };
}

test("enter fires immediately for a view already on screen, not for a hidden one", () => {
  assert.deepEqual(fixture(false).log, ["enter"]);
  assert.deepEqual(fixture(true).log, []);
});

test("a leave-and-return inside one delivery does nothing at all", () => {
  const { section, log } = fixture(false);
  section.setAttribute("aria-hidden", "true");
  section.setAttribute("aria-hidden", "false"); // router wrote twice before the callback ran
  deliver(section);
  assert.deepEqual(log, ["enter"], "no net transition must produce no work");
});

test("real transitions alternate, and repeated writes of the same value are ignored", () => {
  const { section, log } = fixture(false);
  section.setAttribute("aria-hidden", "true");
  deliver(section);
  deliver(section); // same value delivered again — e.g. a print-mode attribute write
  section.setAttribute("aria-hidden", "false");
  deliver(section);
  assert.deepEqual(log, ["enter", "exit", "enter"]);
});

test("every hook in one view shares the single observer", () => {
  const { section, card, log } = fixture(false);
  onViewLifecycle(card, { exit: () => log.push("exit-2") });
  section.setAttribute("aria-hidden", "true");
  deliver(section);
  assert.deepEqual(log, ["enter", "exit", "exit-2"]);
});

test("a node outside any view counts as visible and is permanently entered", () => {
  const orphan = new Node("card");
  const log = [];
  onViewLifecycle(orphan, { enter: () => log.push("enter"), exit: () => log.push("exit") });
  assert.deepEqual(log, ["enter"]);
  assert.equal(isViewVisible(orphan), true);
});
