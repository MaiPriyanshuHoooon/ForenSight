import { el, clear } from "./dom.js";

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

/** ONE view per idle slot. This was 3, which made the background fill itself the thing that
 * blocked clicks: a slot could spend a few hundred ms building three views back to back, and a
 * sidebar click landing mid-batch could not be handled until the whole batch finished — the user
 * saw a dead sidebar while the page was, from its own point of view, idle. The `didTimeout ||`
 * guard below compounded it, because the non-requestIdleCallback fallback path always reports
 * `didTimeout: true` and so ignored the remaining-time budget entirely. Filling one view per slot
 * takes longer to warm the whole report but never holds the main thread long enough to be felt,
 * and on-demand builds (router.js) already cover whatever the user reaches first. */
const BUILDS_PER_IDLE_SLOT = 1;

/** How long the background filler stands down after a navigation. Long enough to cover a burst of
 * rapid sidebar clicks — every one of those resets the clock — so background building never lands
 * in the middle of a click the operator is waiting on. `requestIdleCallback` alone is not enough
 * protection: the browser considers a frame idle the instant the click's own work is done, so the
 * next view's build would start between two clicks and the second click would queue behind it. */
const NAVIGATION_QUIET_MS = 400;

/** A view that could not be built must SAY SO on screen. This is the one hazard the per-module
 * island split introduces: a view whose facts island fails to decode, or has not decoded yet when
 * a print starts, would otherwise render as an empty section — which reads exactly like a module
 * that legitimately collected nothing. That is the invisible-failure class this codebase's
 * real-host verification gate exists to catch, and an evidence document is the worst possible
 * place to ship it. */
function renderNotice(viewId, heading, body, detail) {
  const section = document.getElementById(`view-${viewId}`);
  if (!section) return;
  clear(section);
  section.dataset.notice = "true";
  section.appendChild(
    el("div", { class: "glass-card p-6 space-y-3" }, [
      el("h1", { class: "text-[18px] font-semibold text-high-rose" }, heading),
      el("p", { class: "text-[13px] text-text-secondary leading-relaxed" }, body),
      ...(detail ? [el("p", { class: "mono text-[12px] text-text-muted break-all" }, detail)] : []),
    ])
  );
}

export function createLazyViewBuilder() {
  const pending = new Map();
  let lastNavigationAt = 0;

  /** @param {() => true | Promise<unknown>} [ready] resolves this view's data dependency —
   * returns `true` when it is already resident, so `flushAll` (a `beforeprint` handler, which
   * cannot await anything) can still build the view synchronously. Omit for a view whose data is
   * resident from boot. */
  function register(viewId, build, ready) {
    pending.set(viewId, { build, ready });
  }

  /** Builds synchronously. Returns false without consuming the registration when the view's data
   * is not resident yet — the caller decides whether to wait or to say so. */
  function buildNow(viewId) {
    const entry = pending.get(viewId);
    if (!entry) return true;
    if (entry.ready && entry.ready() !== true) return false;
    pending.delete(viewId);
    const section = document.getElementById(`view-${viewId}`);
    if (section?.dataset.notice) {
      clear(section);
      delete section.dataset.notice;
    }
    try {
      entry.build();
    } catch (error) {
      renderNotice(viewId, "This section could not be built",
        "Its data did not render. This view is NOT empty — it is unread, so do not read the absence " +
        "of rows here as a finding. The complete record is in facts.json beside this report.",
        String(error?.message ?? error));
    }
    return true;
  }

  /** Awaits a view's data island, then builds it. Renders a loud notice if the island will not
   * decode — never leaves the section blank, which would read as a legitimately empty module. */
  async function buildAwaiting(viewId) {
    const entry = pending.get(viewId);
    if (!entry) return;
    if (entry.ready) {
      const ready = entry.ready();
      if (ready !== true) {
        try {
          await ready;
        } catch (error) {
          pending.delete(viewId);
          renderNotice(viewId, "This section could not be loaded",
            "Its data island did not decode. This view is NOT empty — it is unread, so do not read " +
            "the absence of rows here as a finding. The complete record is in facts.json beside this " +
            "report.",
            String(error?.message ?? error));
          return;
        }
      }
    }
    buildNow(viewId);
  }

  /** Builds one view if it hasn't been built yet, awaiting its data island first. Idempotent —
   * safe to call on every navigation, including one that lands on an already-built view. Stamps
   * the navigation clock (before AND after, since awaiting an island is still time the operator
   * spends waiting on this click) so the background filler backs off while they are clicking. */
  async function ensureBuilt(viewId) {
    lastNavigationAt = Date.now();
    await buildAwaiting(viewId);
    lastNavigationAt = Date.now();
  }

  /** Builds everything still outstanding, synchronously. The print-completeness escape hatch.
   * A view whose island has not decoded yet cannot be built from inside a `beforeprint` handler —
   * the page is already frozen for printing and there is nothing to await with — so it gets a
   * printed notice instead of a blank page. The readiness check buildNow already made starts that
   * island decoding, so a reprint finds it there. */
  function flushAll() {
    for (const viewId of [...pending.keys()]) {
      if (buildNow(viewId)) continue;
      renderNotice(viewId, "This section was still loading when the print started",
        "It is NOT empty — its data had not finished decoding. Reprint once the report has finished " +
        "loading, or read facts.json beside this report for the complete record.");
    }
  }

  /** Builds everything still outstanding, decoding any island it needs first. The Export menu's
   * own print path can afford this because it starts from a click; `beforeprint` cannot, which is
   * why the synchronous best-effort version above exists beside it. */
  async function flushAllAsync() {
    for (const viewId of [...pending.keys()]) await buildAwaiting(viewId);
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
      const sinceNav = Date.now() - lastNavigationAt;
      if (sinceNav < NAVIGATION_QUIET_MS) {
        setTimeout(idleFill, NAVIGATION_QUIET_MS - sinceNav);
        return;
      }
      let budget = BUILDS_PER_IDLE_SLOT;
      while (pending.size > 0 && budget > 0 && (deadline.didTimeout || deadline.timeRemaining() > 0)) {
        const next = pending.keys().next().value;
        // Awaits the island if it is not resident yet, then resumes filling — so the background
        // pass also warms every island, which is what keeps `flushAll` able to stay synchronous.
        if (!buildNow(next)) {
          buildAwaiting(next).then(idleFill, idleFill);
          return;
        }
        budget--;
      }
      idleFill();
    });
  }

  return { register, ensureBuilt, flushAll, flushAllAsync, idleFill };
}
