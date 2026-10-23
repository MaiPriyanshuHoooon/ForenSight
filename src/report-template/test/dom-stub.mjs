// Minimal `document` stand-in for testing report-frontend modules under plain
// Node (no jsdom/browser — see the "no JS test tooling in this repo yet"
// finding in Gateway #16's test pass; the ladder says stdlib/native first,
// and Node's own `node:test` plus a ~40-line stub covers everything
// dom.js's `el()` helper actually calls). Only implements what `el()` and
// the modules under test touch: createElement/createTextNode,
// className/setAttribute/getAttribute, appendChild/removeChild/remove,
// dataset, addEventListener. Not a general DOM — do not grow this into one.
class FakeNode {
  constructor(tagName) {
    this.tagName = tagName.toUpperCase();
    this.attributes = {};
    this.children = [];
    this.className = "";
    this.dataset = {};
    this._listeners = {};
    this.classList = { toggle: () => {}, add: () => {}, remove: () => {} };
  }

  // Row cells and recursive text, for the resizable-table helper.
  get cells() { return this.children; }
  get textContent() { return this.children.map((c) => c.textContent ?? "").join(""); }
  set textContent(v) { this.children = [new FakeTextNode(String(v))]; }

  setAttribute(name, value) {
    this.attributes[name] = String(value);
  }

  getAttribute(name) {
    return Object.prototype.hasOwnProperty.call(this.attributes, name) ? this.attributes[name] : null;
  }

  appendChild(child) {
    this.children.push(child);
    child.parent = this;
    return child;
  }

  removeChild(child) {
    this.children = this.children.filter((c) => c !== child);
  }

  remove() {
    this.parent?.removeChild(this);
  }

  addEventListener(type, fn) {
    (this._listeners[type] ??= []).push(fn);
  }

  dispatch(type) {
    for (const fn of this._listeners[type] ?? []) fn();
  }
}

class FakeTextNode {
  constructor(text) {
    this.nodeType = 3;
    this.textContent = text;
  }
}

/** Installs `globalThis.document` for the duration of the test process. Call once,
 * before importing any module that calls `el()`/`document.createElement` at runtime
 * (import-time top-level DOM calls are NOT supported by this stub — none of the
 * report-frontend modules do that, only their exported render functions do). */
export function installDomStub() {
  globalThis.document = {
    createElement: (tag) => new FakeNode(tag),
    createElementNS: (_ns, tag) => new FakeNode(tag),
    createTextNode: (text) => new FakeTextNode(text),
    // menu.js registers global click/keydown listeners at import time; no
    // test dispatches through them, so a no-op is enough.
    addEventListener: () => {},
    // theme.js reads/writes the active theme on <html>.
    documentElement: { dataset: {} },
  };
}

/** Recursively collects every descendant element with the given tag name
 * (case-insensitive), e.g. `findAll(container, "img")`. */
export function findAll(node, tag) {
  const upper = tag.toUpperCase();
  const out = [];
  const walk = (n) => {
    for (const child of n.children ?? []) {
      if (child.tagName === upper) out.push(child);
      walk(child);
    }
  };
  walk(node);
  return out;
}
