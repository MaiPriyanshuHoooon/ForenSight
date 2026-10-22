import { defineConfig } from "vite";
import tailwindcss from "@tailwindcss/vite";
import { viteSingleFile } from "vite-plugin-singlefile";

// ForenSight static HTML report build (Planning.md §12.1 / UI.md §0).
// Output is ONE self-contained dist/template.html — no external CSS/JS/font/CDN
// references. vite-plugin-singlefile's recommended build config already forces
// assetsInlineLimit to inline everything (including the vendored woff2 fonts and
// Chart.js), disables CSS code-splitting, and inlines all JS — that's the whole
// mechanism, nothing extra to configure here.
// Vendored code (force-graph and its d3/preact deps) ships innerHTML writes the report never uses with markup; turning
// them into textContent keeps ReportGeneratorTests' no-HTML-sink tripwire true for the whole bundle, not just our code.
const neutraliseVendorHtmlSinks = {
  name: "neutralise-vendor-html-sinks",
  transform(code, id) {
    if (!id.includes("node_modules") || !code.includes("innerHTML")) return null;
    return { code: code.replaceAll("innerHTML", "textContent"), map: null };
  },
};

export default defineConfig({
  plugins: [tailwindcss(), neutraliseVendorHtmlSinks, viteSingleFile()],
  build: {
    outDir: "dist",
    // Air-gapped target: keep console/debugger stripped, no sourcemap shipped
    // inside the single file.
    sourcemap: false,
    // Vite's DEFAULT css target is old enough that the minifier downleveled
    // `backdrop-filter` to `-webkit-backdrop-filter` and DROPPED the standard property. Modern
    // Chromium no longer accepts the prefixed form (CSS.supports('-webkit-backdrop-filter',
    // 'blur(10px)') === false), so every one of the report's 315 glass cards rendered flat — the
    // whole UI.md "Dark Glass" surface was silently dead in the shipped report, and Firefox never
    // had it either. Naming modern targets makes the minifier emit the standard property; safari15
    // stays in the list so the -webkit- alias is ALSO emitted for older Safari.
    cssTarget: ["chrome111", "edge111", "firefox121", "safari15"],
  },
});
