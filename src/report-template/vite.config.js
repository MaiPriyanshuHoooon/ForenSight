
// Shared build plugin for vite.next.config.js (the one report build): vendor HTML-sink neutraliser and output tripwire.
// Output is ONE self-contained dist/template.html — no external CSS/JS/font/CDN
// references. vite-plugin-singlefile's recommended build config already forces
// assetsInlineLimit to inline everything (including the vendored woff2 fonts and
// Chart.js), disables CSS code-splitting, and inlines all JS — that's the whole
// mechanism, nothing extra to configure here.
// Vendored code (force-graph and its d3/preact deps) ships innerHTML writes the report never uses with markup; turning
// them into textContent keeps ReportGeneratorTests' no-HTML-sink tripwire true for the whole bundle, not just our code.
// Exact allowlist with pinned counts: a dependency upgrade that adds a sink, or a new file carrying one, fails the build.
const VENDOR_HTML_SINKS = {
  "force-graph/dist/force-graph.mjs": 1,
  "d3-selection/src/selection/html.js": 4,
  "preact/dist/preact.module.js": 3,
  "preact/dist/preact.mjs": 3,
};
const OUTPUT_HTML_SINK = /innerHTML|outerHTML|insertAdjacentHTML|createContextualFragment|srcdoc|document\.write/;
export const neutraliseVendorHtmlSinks = {
  name: "neutralise-vendor-html-sinks",
  transform(code, id) {
    if (!id.includes("node_modules")) return null;
    const n = code.split("innerHTML").length - 1;
    const key = Object.keys(VENDOR_HTML_SINKS).find((k) => id.split("?")[0].endsWith(`node_modules/${k}`));
    if (key == null) {
      if (n) this.error(`unexpected innerHTML in ${id}; review it and add it to VENDOR_HTML_SINKS`);
      return null;
    }
    if (n !== VENDOR_HTML_SINKS[key]) this.error(`${key}: expected ${VENDOR_HTML_SINKS[key]} innerHTML, found ${n}; review the dependency change`);
    return { code: code.replaceAll("innerHTML", "textContent"), map: null };
  },
  generateBundle(_, bundle) {
    for (const [name, out] of Object.entries(bundle)) {
      const text = out.type === "chunk" ? out.code : typeof out.source === "string" ? out.source : "";
      const hit = text.match(OUTPUT_HTML_SINK);
      if (hit) this.error(`HTML sink "${hit[0]}" in build output ${name}`);
    }
  },
};
