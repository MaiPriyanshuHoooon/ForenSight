import test from "node:test";
import assert from "node:assert/strict";
import { isSupport, foldFootprint, volumeLabel, supportInfo } from "../src/modules/mac-volumes.js";

// fixtures mirror what EncryptionDetectionModule really emits: fdesetup volume "/", diskutil names (never mount paths)
test("volumeLabel names only fdesetup's '/' on a Mac; diskutil names and other OSes pass through", () => {
  assert.equal(volumeLabel("/", "MacOS"), "Macintosh HD (FileVault, system-wide)");
  assert.equal(volumeLabel("Macintosh HD - Data", "MacOS"), "Macintosh HD - Data");
  assert.equal(volumeLabel("APFS", "MacOS"), "APFS");
  for (const os of ["Windows", "Linux", undefined]) assert.equal(volumeLabel("/", os), "/");
});
test("only /System/Volumes support mounts fold; user volumes, even one named Recovery, stay", () => {
  for (const n of ["Preboot", "VM", "Update", "xarts", "iSCPreboot", "Hardware"]) assert.equal(isSupport(`/System/Volumes/${n}`, "MacOS"), true);
  for (const p of ["/", "/System/Volumes/Data", "/Volumes/Sample", "/Volumes/exFAT", "/Volumes/Recovery"]) assert.equal(isSupport(p, "MacOS"), false);
  assert.equal(isSupport("/System/Volumes/VM", "Linux"), false);
  assert.match(supportInfo("/System/Volumes/VM")[1], /RAM/);
});
const d = (s) => ({ Detail: s });
const fde = (v) => d(`Encryption/FDE: could not resolve a raw block device for volume '${v}' on MacOS — skipped.`);
test("non-mac footprint is untouched", () => { const e = [fde("/System/Volumes/VM")]; assert.deepEqual(foldFootprint(e, "Linux"), [{ entry: e[0] }]); });
test("contiguous filler runs fold, a non-filler entry between two runs makes two groups, order is preserved", () => {
  const e = [d("a"), fde("/System/Volumes/xarts"), d("Spotlight Store: '/System/Volumes/iSCPreboot/.Spotlight-V100/Store-V2' not present — skipped."), fde("/Volumes/Sample"), fde("/System/Volumes/VM"), d("mid"), fde("/System/Volumes/Update")];
  const r = foldFootprint(e, "MacOS");
  assert.deepEqual(r.map((x) => (x.group ? `G${x.group.length}` : x.entry.Detail.slice(0, 3))), ["a", "G2", "Enc", "G1", "mid", "G1"]);
  assert.deepEqual(r[1].mounts, ["/System/Volumes/xarts", "/System/Volumes/iSCPreboot"]);
  assert.equal(r.flatMap((x) => x.group ?? [x.entry]).join() , e.join()); // concatenating groups gives back the original order
});
