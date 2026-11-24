import { fmtN } from "./dom.js";

/** Gateway #7 (docs/decisions/ram-acquisition.md) §6 Q5 — the RAM Capture
 * Manifest is a single structured record (fixed fields), not a bag of many
 * facts sharing a schema, so it gets a dedicated detail card here instead of
 * facts-table.js's generic column-table renderer. Wired in main.js's
 * buildViews: this sub-artifact's Level-3 view renders this card, everything
 * else (including the macOS logical volatile-state sub-artifacts this same
 * module also emits — Memory Statistics/Pressure/Swap/etc.) still goes
 * through the normal generic table. */

export function fmtBytes(byteCountStr) {
  const n = Number(byteCountStr);
  if (!Number.isFinite(n) || n < 0) return null;
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let v = n;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i += 1;
  }
  return `${i === 0 ? v : v.toFixed(2)} ${units[i]} (${fmtN(n)} bytes)`;
}

/** Relative paths from the C# side use `Path.GetRelativePath`, which emits
 * `\` segments on Windows — the browser needs `/`. Each segment is
 * percent-encoded independently (never the whole string, which would encode
 * the separators themselves) so a filename with spaces/unicode still forms a
 * valid href. `relative_path` is tool-generated, not attacker-controlled, but
 * this still goes through the same "never hand-build a URL by string-pasting
 * raw text" discipline export.js's Blob URLs follow. */
export function relativeHref(relativePath) {
  return "./" + relativePath.split(/[\\/]/).map(encodeURIComponent).join("/");
}

