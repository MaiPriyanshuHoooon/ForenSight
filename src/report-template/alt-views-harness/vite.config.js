// Harness-only build: one inlined HTML in the scratch outDir, separate from the report build.
import { defineConfig } from "vite";
import { viteSingleFile } from "vite-plugin-singlefile";
import { fileURLToPath } from "node:url";

export default defineConfig({
  root: fileURLToPath(new URL(".", import.meta.url)),
  plugins: [viteSingleFile()],
  build: { outDir: process.env.HARNESS_OUT || "dist-harness", emptyOutDir: true, rollupOptions: { input: fileURLToPath(new URL("./batch-b.html", import.meta.url)) } },
});
