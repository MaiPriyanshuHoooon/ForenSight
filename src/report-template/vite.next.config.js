import { existsSync } from "node:fs";
import { defineConfig } from "vite";
import tailwindcss from "@tailwindcss/vite";
import { viteSingleFile } from "vite-plugin-singlefile";
import { neutraliseVendorHtmlSinks } from "./vite.config.js";

// The redesigned report ("next"): same single-file, no-HTML-sink build as vite.config.js, entry next.html, output dist-next/template.html.
// NEXT_TOLERANT=1 stubs imports of files another agent has not written yet, so one screen can be built while its neighbours are mid-edit.
const tolerant = { name: "tolerate-missing", resolveId(src, importer) { if (process.env.NEXT_TOLERANT && importer && /\/next\/views\//.test(importer) && /^\.\/.+\.js$/.test(src) && !existsSync(new URL(src, "file://" + importer).pathname)) return "\0missing"; }, load(id) { if (id === "\0missing") return "export default {}; export const mount = () => {};"; } };

export default defineConfig({
  plugins: [tailwindcss(), neutraliseVendorHtmlSinks, tolerant, viteSingleFile()],
  build: {
    outDir: "dist-next",
    sourcemap: false,
    modulePreload: { polyfill: false },
    cssTarget: ["chrome111", "edge111", "firefox121", "safari15"],
    rollupOptions: { input: "next.html" },
  },
});
