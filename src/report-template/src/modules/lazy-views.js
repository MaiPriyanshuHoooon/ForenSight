// Lazy view construction. A scan with tens of thousands of facts used to build every view's full
// DOM — every sub-artifact table, every row, every hidden detail row — synchronously before the
// page could even paint, freezing the tab long enough for the browser to offer to kill it. Print
// needs every view fully built (UI.md §7 print-completeness — the printed exhibit must include
// every section regardless of what was open on screen), which is why it was eager in the first
// place; this keeps that guarantee while no longer paying its cost on ordinary browsing.
//
// The fix: register a builder closure per non-default view instead of running it immediately.
// The router (main.js) calls `ensureBuilt` for whichever view it is about to show, so navigating
// there builds it on demand. Idle time between clicks drains the rest in the background. Printing
// (the export button's `window.print()`, or a native Ctrl+P) fires `beforeprint`, which flushes
// anything still unbuilt synchronously — so the structural completeness invariant never breaks,
// it just stops being paid for up front on the 99% of views nobody opens in a given sitting.

/** Builds up to a few views per idle slot rather than one huge batch, so a long idle callback
 * doesn't itself become a jank spike on a slower machine. */
const BUILDS_PER_IDLE_SLOT = 3;

export function createLazyViewBuilder() {
  const pending = new Map();

  function register(viewId, build) {
    pending.set(viewId, build);
  }

  /** Builds one view now if it hasn't been built yet. Idempotent — safe to call on every
   * navigation, including one that lands on an already-built view. */
  function ensureBuilt(viewId) {
    const build = pending.get(viewId);
    if (!build) return;
    pending.delete(viewId);
    build();
  }

  /** Builds everything still outstanding, synchronously. The print-completeness escape hatch. */
  function flushAll() {
    for (const viewId of [...pending.keys()]) ensureBuilt(viewId);
  }

  /** requestIdleCallback isn't in Safari — the setTimeout fallback still yields to the event
   * loop between batches, which is the property that actually matters here (not the precise
   * idle-time budgeting requestIdleCallback offers on top). */
  const scheduleIdle =
    typeof window !== "undefined" && window.requestIdleCallback
      ? window.requestIdleCallback
      : (cb) => setTimeout(() => cb({ timeRemaining: () => 0, didTimeout: true }), 120);

  function idleFill() {
    if (pending.size === 0) return;
    scheduleIdle((deadline) => {
      let budget = BUILDS_PER_IDLE_SLOT;
      while (pending.size > 0 && budget > 0 && (deadline.didTimeout || deadline.timeRemaining() > 0)) {
        ensureBuilt(pending.keys().next().value);
        budget--;
      }
      idleFill();
    });
  }

  return { register, ensureBuilt, flushAll, idleFill };
}
