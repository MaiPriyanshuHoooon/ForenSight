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
  },
});
