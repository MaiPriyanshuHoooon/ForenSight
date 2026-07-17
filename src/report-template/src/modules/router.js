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
 */
export function initRouter({ viewIds, defaultViewId, onChange }) {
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

  function apply() {
    const activeId = resolveId();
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
      section.setAttribute("aria-hidden", String(!isActive));
    }
    onChange(activeId);
  }

  window.addEventListener("hashchange", apply);
  apply();
}
