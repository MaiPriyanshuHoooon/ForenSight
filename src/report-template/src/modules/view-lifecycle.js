// One shared view enter/exit controller.
//
// Every view is a `<section class="view">` that the router shows/hides by flipping `aria-hidden`
// (router.js). Before this module, two places watched that attribute with their OWN
// MutationObserver (facts-table.js, filter-search.js) and a third watched visibility with its own
// IntersectionObserver (kebab.js) — none of them ever released anything, so everything a view had
// ever built stayed live for the rest of the session: Chart.js instances with their canvas backing
// stores and their per-chart ResizeObserver, a page of table rows per table, an IntersectionObserver
// per chart card. Navigating around long enough grew the live set until every subsequent navigation
// had to be reconciled against all of it, which is the "gets slower the more you click, then
// freezes" behaviour.
//
// So: ONE observer per view section, shared by everything inside it, and an `exit` half that is
// actually used to give memory back. A view that is not on screen holds no chart, no canvas backing
// store, no observers and no table rows — only the descriptors needed to rebuild them.
//
// The `shown === state.shown` guard is what makes rapid switching safe. MutationObserver callbacks
// are microtasks and coalesce, so a burst of clicks that leaves and re-enters the same view in one
// task collapses to a single check that sees no net change and does nothing at all.

/** section -> { hooks, shown } */
const perView = new WeakMap();

function viewOf(node) {
  return typeof node?.closest === "function" ? node.closest(".view") : null;
}

/** True when `node` is inside a view that is currently on screen. A node outside any view (the
 * template-preview state, a test stub) counts as visible — it is never hidden by the router. */
export function isViewVisible(node) {
  const section = viewOf(node);
  return !section || section.getAttribute("aria-hidden") !== "true";
}

/**
 * Registers enter/exit callbacks for whichever view `node` lives in. `enter` fires immediately when
 * that view is already on screen, so a caller never needs its own "am I visible yet" check.
 *
 * `node` must already be attached to its section — callers build detached and append, so register
 * after the append (see modules-overview.js, which had to be reordered for exactly this).
 *
 * @param {Node} node
 * @param {{enter?: () => void, exit?: () => void}} hooks
 */
export function onViewLifecycle(node, hooks) {
  const section = viewOf(node);
  // Not inside a view: nothing will ever hide it, so it is permanently "entered".
  if (!section) {
    hooks.enter?.();
    return;
  }

  let state = perView.get(section);
  if (!state) {
    state = { hooks: new Set(), shown: section.getAttribute("aria-hidden") !== "true" };
    perView.set(section, state);
    new MutationObserver(() => {
      const shown = section.getAttribute("aria-hidden") !== "true";
      if (shown === state.shown) return; // no net transition — the whole point of the guard
      state.shown = shown;
      for (const hook of state.hooks) (shown ? hook.enter : hook.exit)?.();
    }).observe(section, { attributes: true, attributeFilter: ["aria-hidden"] });
  }

  state.hooks.add(hooks);
  if (state.shown) hooks.enter?.();
}
