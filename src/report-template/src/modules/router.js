// Hash-based view router (UI.md §4 v2.1 — view-switching master-detail, not
// scroll anchors). Exactly one `.view` section is unhidden at a time; sidebar
// clicks are plain `<a href="#id">` links, so `#hash` deep links load
// straight into the right view and the browser back/forward buttons work for
// free — no extra JS needed for either (Web Interface Guidelines: prefer the
// platform).

/**
 * @param {object} opts
 * @param {Set<string>} opts.viewIds - valid view ids (without the leading '#').
 * @param {string} opts.defaultViewId - fallback when the hash is empty/unknown.
 * @param {(activeId: string) => void} opts.onChange - called after each switch.
 * @param {(viewId: string) => void} [opts.ensureBuilt] - called with the about-to-be-shown view's
 *   id before it is unhidden, so a view whose content is still lazily deferred (lazy-views.js)
 *   gets built on demand instead of showing an empty section. Optional so this module has no hard
 *   dependency on the lazy-build scheme — omitting it just means views are assumed pre-built.
 */
export function initRouter({ viewIds, defaultViewId, onChange, ensureBuilt }) {
  function resolveId() {
    let raw;
    try {
      raw = decodeURIComponent(location.hash.replace(/^#/, ""));
    } catch {
      // A mangled percent-escape (e.g. a lone "%" or "%zz") makes
      // decodeURIComponent throw URIError — fall back to the default view
      // instead of blanking the whole report.
      raw = "";
    }
    return viewIds.has(raw) ? raw : defaultViewId;
  }

  // The build scheduled by the PREVIOUS navigation, if it has not run yet. A burst of sidebar
  // clicks used to queue one deferred build per click, and every one of them ran: clicking through
  // ten views in a second built all ten, back to back, synchronously, on the main thread — so the
  // tenth view (the only one the operator was waiting for) painted last, after nine full DOM builds
  // for views already navigated away from. Only the view actually landed on needs building; the
  // superseded ones stay pending and the idle filler picks them up later, or never.
  let pendingFrame = 0;
  let pendingTimer = 0;

  function apply() {
    const activeId = resolveId();

    // Selection feedback is painted BEFORE the view is built, never after. `ensureBuilt` is a
    // synchronous DOM build, and the browser cannot paint anything until the whole event handler
    // returns — so building first meant a sidebar click sat with no visible response at all for
    // the duration of the build, then the highlight and the content appeared together. The nav
    // highlight itself is trivial (a few class toggles); it was only ever late because it queued
    // behind the build. Moving it first costs nothing and makes the click feel instant.
    onChange(activeId);
    for (const id of viewIds) {
      const section = document.getElementById(`view-${id}`);
      if (!section) continue;
      const isActive = id === activeId;
      // Deliberately a plain class, not the native `hidden` attribute/
      // property: Tailwind Preflight ships `[hidden]{display:none!important}`
      // inside its `base` @layer, and per the CSS cascade-layers spec a
      // LAYERED !important always beats an UNLAYERED !important regardless
      // of selector/specificity — so style.css's `@media print` override
      // (which must unhide every view for the printed exhibit, UI.md §7)
      // can never win against `[hidden]` no matter how it's written. Using a
      // class that Preflight has no opinion about sidesteps the conflict
      // entirely. `aria-hidden` keeps the same accessibility outcome the
      // native attribute would have given screen readers.
      section.classList.toggle("view-hidden", !isActive);
      // Written ONLY when it actually changes. `setAttribute` queues a MutationObserver record even
      // when the value is identical, and this loop touches EVERY view on EVERY navigation — so an
      // unconditional write fired the "view was navigated away from" observers of all the other
      // views on every single click. Those observers (facts-table.js, filter-search.js) reset their
      // filters and call applyFilters(), which re-filters that view's whole fact list and rebuilds a
      // 250-row page of DOM. On a 67-view report that was ~16,000 rows rebuilt in views nobody was
      // looking at, synchronously, before the clicked view could paint.
      const nextHidden = String(!isActive);
      if (section.getAttribute("aria-hidden") !== nextHidden) section.setAttribute("aria-hidden", nextHidden);
    }
    // A newly-shown view starts in normal document flow at its own top — but
    // the scroll container's scrollTop carries over from whatever view was
    // showing before (e.g. deep in a long table). Left alone, that stranded
    // scroll position renders as a "dead band" of empty content-pane
    // background above the new view's heading, sometimes pushing the
    // heading below the fold entirely. Every view swap resets to the top.
    document.getElementById("content-pane")?.scrollTo(0, 0);

    // Build the view's content only AFTER the browser has painted the new selection. A rAF
    // callback still runs before that frame's paint, so the build is handed to a macrotask from
    // inside it — that lands after the paint, which is the whole point. An unbuilt view is briefly
    // empty (one frame plus its build), which is far better than the click appearing to do nothing.
    // `ensureBuilt` is idempotent, so an already-built view just no-ops here.
    if (ensureBuilt) {
      cancelAnimationFrame(pendingFrame);
      clearTimeout(pendingTimer);
      pendingFrame = requestAnimationFrame(() => {
        pendingTimer = setTimeout(() => ensureBuilt(activeId), 0);
      });
    }
  }

  window.addEventListener("hashchange", apply);
  apply();
}
