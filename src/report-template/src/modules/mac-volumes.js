// macOS APFS volume folding: the System volume is labelled, Apple support volumes fold into one line; matched by mount point, mac reports only.
export const SUPPORT = {
  "/System/Volumes/Preboot": ["Preboot", "boot files and Cryptexes"],
  "/System/Volumes/VM": ["VM", "swap and sleep image; can hold fragments of RAM"],
  "/System/Volumes/Update": ["Update", "OS update staging"],
  "/System/Volumes/xarts": ["xarts", "Secure Enclave and boot firmware"],
  "/System/Volumes/iSCPreboot": ["iSCPreboot", "Secure Enclave and boot firmware"],
  "/System/Volumes/Hardware": ["Hardware", "Secure Enclave and boot firmware"],
};
export const isMac = (os) => /mac|darwin/i.test(String(os ?? ""));
const trim = (p) => (p.length > 1 ? p.replace(/\/+$/, "") : p);
/** True for an Apple support-volume mount point on a macOS report; anything else (including /Volumes/*) is false. */
export const isSupport = (path, os) => isMac(os) && typeof path === "string" && Object.hasOwn(SUPPORT, trim(path));
export const supportInfo = (path) => SUPPORT[trim(String(path))] ?? null;
/** fdesetup reports "/" (FileVault, system-wide); the label cannot collide with a diskutil volume named "Macintosh HD". Non-mac paths pass through. */
export const volumeLabel = (path, os) => (isMac(os) && path === "/" ? "Macintosh HD (FileVault, system-wide)" : path);
// the two per-volume filler lines the scan footprint writes for every volume it visits; wording is matched here, keep in sync with EncryptionScan.cs and MacSpotlightCollector.cs
const FILLER = [/could not resolve a raw block device for volume '([^']+)'/, /Spotlight Store: '([^']+?)\/\.Spotlight-V100\/Store-V2' not present/];
export const fillerMount = (detail) => { for (const re of FILLER) { const m = re.exec(detail ?? ""); if (m) return m[1]; } return null; };
/** Footprint entries with each CONTIGUOUS run of Apple-volume filler lines folded into one group, so the log's order is never changed: [{entry}|{group:[entries], mounts:[paths]}]. */
export function foldFootprint(entries, os) {
  if (!isMac(os)) return entries.map((entry) => ({ entry }));
  const out = []; let grp = null;
  for (const entry of entries) {
    const m = fillerMount(entry.Detail);
    if (m != null && isSupport(m, os)) {
      if (!grp) { grp = { group: [], mounts: [] }; out.push(grp); }
      grp.group.push(entry); if (!grp.mounts.includes(trim(m))) grp.mounts.push(trim(m));
    } else { grp = null; out.push({ entry }); }
  }
  return out;
}
