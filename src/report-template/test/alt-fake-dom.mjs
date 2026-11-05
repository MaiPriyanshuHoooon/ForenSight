// Wider DOM stand-in for the alternate views (they use append/replaceChildren/querySelectorAll/classList.contains, which dom-stub.mjs omits). innerHTML-style sinks THROW so any use of them fails a test.
const sink = (name) => () => { throw new Error(`${name} used: views must write text via textContent`); };

export class FNode {
  constructor(tag, nodeType = 1) {
    this.nodeType = nodeType; this.tagName = String(tag).toUpperCase(); this.children = []; this.attributes = {};
    this.dataset = {}; this.className = ""; this.value = ""; this._l = {}; this.parent = null; this.scrollTop = 0; this.clientHeight = 0; this.clientWidth = 0; this.offsetHeight = 0;
    const cls = () => new Set(this.className.split(/\s+/).filter(Boolean)); const put = (s) => { this.className = [...s].join(" "); };
    this.classList = {
      add: (...c) => { const s = cls(); c.forEach((x) => s.add(x)); put(s); }, remove: (...c) => { const s = cls(); c.forEach((x) => s.delete(x)); put(s); },
      toggle: (c, on) => { const s = cls(); (on ?? !s.has(c)) ? s.add(c) : s.delete(c); put(s); }, contains: (c) => cls().has(c),
    };
    const st = {}; this.style = new Proxy(st, { get: (t, k) => (k === "setProperty" ? (a, b) => { t[a] = b; } : t[k]), set: (t, k, v) => { t[k] = v; return true; } });
  }
  get textContent() { return this.nodeType === 3 ? this._t : this.children.map((c) => c.textContent).join(""); }
  set textContent(v) { if (this.nodeType === 3) this._t = String(v); else this.children = [new FNode("#text", 3)].map((t) => { t._t = String(v); t.parent = this; return t; }); }
  get firstChild() { return this.children[0] ?? null; }
  get childElementCount() { return this.children.filter((c) => c.nodeType === 1).length; }
  get innerHTML() { return ""; } set innerHTML(v) { sink("innerHTML")(); }
  set outerHTML(v) { sink("outerHTML")(); }
  insertAdjacentHTML() { sink("insertAdjacentHTML")(); }
  setAttribute(k, v) { this.attributes[k] = String(v); }
  getAttribute(k) { return k in this.attributes ? this.attributes[k] : null; }
  _add(c) { const n = typeof c === "object" && c !== null ? c : textNode(c); n.parent?.removeChild?.(n); n.parent = this; this.children.push(n); return n; }
  appendChild(c) { return this._add(c); }
  append(...cs) { cs.forEach((c) => this._add(c)); }
  replaceChildren(...cs) { this.children.forEach((c) => { c.parent = null; }); this.children = []; cs.forEach((c) => this._add(c)); }
  removeChild(c) { this.children = this.children.filter((x) => x !== c); c.parent = null; }
  remove() { this.parent?.removeChild(this); }
  addEventListener(t, fn) { (this._l[t] ??= []).push(fn); }
  removeEventListener(t, fn) { this._l[t] = (this._l[t] ?? []).filter((f) => f !== fn); }
  dispatch(t, ev = {}) { for (const fn of this._l[t] ?? []) fn({ type: t, target: this, key: "", preventDefault() {}, stopPropagation() {}, ...ev }); }
  click() { this.dispatch("click"); }
  closest() { return null; }
  getBoundingClientRect() { return { left: 0, width: 1000 }; }
  getContext() { return new Proxy({}, { get: (t, k) => (k in t ? t[k] : () => {}), set: (t, k, v) => { t[k] = v; return true; } }); }
  querySelectorAll(sel) {
    const want = sel.split(",").map((s) => s.trim().replace(/^\./, "")); const out = [];
    const walk = (n) => n.children.forEach((c) => { if (c.nodeType === 1) { if (want.some((w) => c.classList.contains(w))) out.push(c); walk(c); } });
    walk(this); return out;
  }
}
const textNode = (s) => { const t = new FNode("#text", 3); t._t = String(s); return t; };

export function installAltDom() {
  globalThis.document = {
    createElement: (t) => new FNode(t), createElementNS: (_n, t) => new FNode(t), createTextNode: textNode,
    addEventListener() {}, documentElement: { dataset: {} },
  };
  globalThis.getComputedStyle = () => ({ getPropertyValue: () => "" });
  globalThis.window = { getSelection: () => ({ toString: () => "" }) };
  globalThis.requestAnimationFrame = (fn) => setTimeout(fn, 0);
  globalThis.cancelAnimationFrame = (id) => clearTimeout(id);
  globalThis.ResizeObserver = class { observe() {} disconnect() {} };
}
export const settle = (ms = 60) => new Promise((r) => setTimeout(r, ms));
export function walk(node, fn) { for (const c of node.children ?? []) { fn(c); walk(c, fn); } }
