import { defineConfig } from "vite";
import tailwindcss from "@tailwindcss/vite";
import { viteSingleFile } from "vite-plugin-singlefile";

// ForenSight static HTML report build (Planning.md §12.1 / UI.md §0).
// Output is ONE self-contained dist/template.html — no external CSS/JS/font/CDN
// references. vite-plugin-singlefile's recommended build config already forces
// assetsInlineLimit to inline everything (including the vendored woff2 fonts and
// Chart.js), disables CSS code-splitting, and inlines all JS — that's the whole
// mechanism, nothing extra to configure here.
export default defineConfig({
  plugins: [tailwindcss(), viteSingleFile()],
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
