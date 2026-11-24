# Gateway #11 — Deleted-File Recovery

> **Status:** ✅ APPROVED 2026-07-27 → 🔨 **BUILT** — **Option B** (Recycle Bin/Trash parser + NTFS `$MFT`
> deleted-entry recovery; carving deferred to a future Gateway #12). Shipped as `crossplatform.deletedfiles`
> (`DeletedFileRecoveryModule` → `RecycleTrashCollector` + `MftDeletedCollector`), registered STANDARD-tier,
> entitlements regenerated to include the id. Pure byte-parsers (`$I` record, NTFS FILE-record fixup +
> `$SI`/`$FN`/`$DATA`, data-run decode) unit-tested; the trash tier is demo-verified end-to-end through the
> licence gate on macOS; the Windows `$MFT` raw-read tier is runtime/elevation-gated and tested only as pure
> parsers (no Windows host here). **Code-review + security-audit + test-engineer gates are pending, batched
> with Gateway #12.**
>
> This review inherits the locked decisions of Gateways #1–#10 and does not re-argue them: the
> **collectors-emit-facts / analyzers-score** split, the **read-only + no-timestamp-mutation** pillar
> (Planning.md §3–4), **runtime-OS-gating** (empty result set on the wrong platform, never throw),
> **argument-array-only process spawn**, and **honest-footprint disclosure**. Where recovering *deleted*
> data changes the rules (raw volume reads, elevation, unbounded scans), it says so explicitly.

---

## 0. Why this needs its own gateway

`windows.mft` is a registered module **id placeholder with no collector behind it**, and there is today
**no deleted-file recovery anywhere in the tool**. Planning.md lists `$Recycle.Bin` and `$MFT`/`$UsnJrnl`
as Windows high-value targets (§host-targets) and names an "Artifact Carving" phase (§ progress UI), but
none of it is built. Deleted-file recovery touches the two highest-risk pillars head-on — **raw
volume/sector reads** (elevation, bypassing the OS file API) and, at the deep end, **unbounded full-disk
scans** that fight the "fast live triage" promise — so it gets its own §0.1 review rather than riding in
on another module.

---

## 1. How tier-one tools handle deleted files

| Tool | Recycle Bin / Trash | MFT deleted entries | Unallocated carving | Posture |
|---|---|---|---|---|
| **Magnet OUTRIDER** | ✅ parses `$Recycle.Bin` | ⚠️ limited / artifact-level | ❌ **defers to AXIOM** | *Triage* — quick artifacts on-scene; deep recovery is a lab job |
| **KAPE** | ✅ collects `$Recycle.Bin` target | ✅ collects `$MFT`+`$J`, parses via MFTECmd/RBCmd modules | ❌ collect-and-parse, no carve | Collect structured artifacts, parse them; no signature carving |
| **Velociraptor** | ✅ `$I` parsers | ✅ NTFS MFT VQL plugins | ❌ (Yara hits, not general carve) | Live-response, structured NTFS parsing |
| **FTK / EnCase** | ✅ | ✅ | ✅ **full deep carve + unallocated** | Heavyweight lab imaging tier |
| **The Sleuth Kit** | — | ✅ `fls -d`, `icat` | ✅ `tsk_recover`, PhotoRec/Scalpel | Reference OSS implementation of both tiers |

**The decisive pattern:** the *triage-class* tools (OUTRIDER, KAPE, Velociraptor) do **Recycle Bin + MFT
deleted entries** but **do not carve unallocated space on-scene** — carving is slow, metadata-free, and
high-false-positive, so it lives in the *imaging/lab* tier (AXIOM, FTK, EnCase, PhotoRec). Since OUTRIDER
is our closest analog and explicitly punts deep carving to AXIOM, that boundary is the one to copy.

## 2. Open-source baseline

- **Eric Zimmerman — RBCmd** (`$I`/`$R` Recycle Bin parser) and **MFTECmd** (`$MFT`, `$J` UsnJrnl parser):
  the canonical reference implementations. Both are the structures we'd re-implement natively in managed
  C# — no P/Invoke, no external binary, no Windows-only dependency to parse the bytes.
- **The Sleuth Kit** (`fls -d` = list deleted, `icat` = extract by inode, `tsk_recover`): reference for
  MFT-deleted recovery and carving semantics.
- **PhotoRec / Scalpel**: reference signature-carving engines (header/footer databases) — the model for
  Option C, and the reason it's deferred (unbounded scan, FP-heavy).
- **freedesktop.org Trash spec** (`~/.local/share/Trash/{files,info}`) for Linux; macOS `~/.Trash` +
  volume-level `/.Trashes/{uid}` structure. Both are plain files — no special access needed.

## 3. Magnet OUTRIDER cross-reference (weighted heaviest)

OUTRIDER surfaces Recycle Bin contents as part of its fast on-scene artifact sweep and leaves
unallocated-space carving to AXIOM. It does **not** stop to carve a 500 GB disk while an officer waits.
That is exactly our Live-Triage-vs-Lab split (`--lab`): the quick structured deleted-artifact wins belong
in Live Triage; any full-disk carve belongs behind `--lab` (or its own later gateway), never in the
default path.

## 4. Architectural options

### Option A — Recycle Bin / Trash parser only (cross-platform, Live-Triage-safe)
Parse only the OS trash structures: Windows `$Recycle.Bin\{SID}\$I*` (metadata) + `$R*` (content),
macOS `~/.Trash` + `/.Trashes/{uid}`, Linux XDG `Trash/{files,info}`. **Pure managed parsing**, no raw
volume read, no elevation for per-user trash. Emits facts: original path, deletion timestamp, size,
recoverable-content pointer. Trivially zero-footprint and cross-platform; highest reuse of the existing
collector pattern.
- ➕ Fast, deterministic, no elevation, no raw I/O, ships in days.
- ➖ Misses everything emptied from the bin — no true "deleted" recovery, only "in the trash."

### Option B — Option A **+ NTFS `$MFT` deleted-entry recovery** (Windows raw-read tier) — **RECOMMENDED**
Adds a native `$MFT` parser reading the raw volume (`\\.\C:` sector access, **runtime-gated to
Windows/NTFS**, **elevation-gated**, footprint-disclosed) that surfaces deleted FILE records: filename,
MACB timestamps (`$STANDARD_INFORMATION` + `$FILE_NAME`), size, **resident `$DATA` content inline**, and
the **non-resident data-run cluster list** (content recoverable when clusters aren't yet overwritten).
Raw read is *required* here anyway (`$MFT` is OS-locked) and conveniently satisfies the no-atime rule.
This is the KAPE + MFTECmd triage tier. Returns an empty set cleanly on non-Windows / non-NTFS.
- ➕ Real deleted-file recovery for the highest-value OS; matches OUTRIDER/KAPE triage scope; no external
  binary; the raw-read + elevation cost is disclosed, not hidden.
- ➖ Substantial bounded new code (FILE record + attribute + data-run + fixup-array parsing); Windows/NTFS
  only in v1 (ext4/APFS undelete is a later add); needs admin/root.

### Option C — Option B **+ signature carving of unallocated space** (Lab-mode deep tier)
Adds a carving engine over raw unallocated clusters (header/footer signatures — JPEG `FFD8…FFD9`, PNG,
PDF, ZIP/DOCX, …), **`--lab`-gated**, bounded, and disclosed-slow. The FTK/PhotoRec tier.
- ➕ Recovers files with no surviving metadata (emptied bin, formatted, overwritten MFT).
- ➖ Unbounded full-disk scan (fights the "500 GB in minutes" pillar), high false-positive, no filenames,
  needs its own bounded-scan discipline. **Fundamentally a different module** — belongs in its own §0.1
  gateway + Lab gating, not smuggled in here.

## 5. Recommendation

**Adopt Option B.** Ship the cross-platform Recycle Bin / Trash parser **and** the Windows `$MFT`
deleted-entry recovery tier — the exact scope OUTRIDER and KAPE treat as triage-appropriate — while
**explicitly deferring carving (Option C) to its own future Gateway #12**, Lab-mode-gated. This gives
investigators the high-value quick wins (what was trashed cross-platform; what was deleted-but-not-yet-
overwritten on NTFS, with recoverable resident content) without the slow, metadata-free, false-positive-
heavy full-disk carve that would violate the fast-live-triage pillar and deserves a separate risk review.

**Suggested split:** cross-platform Trash parser = a Live-Triage collector; `$MFT` recovery = an
elevation-gated, Windows-runtime-gated, footprint-disclosed collector that also lays the raw-NTFS-read
groundwork the rest of the unbuilt Windows filesystem suite (`$UsnJrnl`, registry hives, `$LogFile`) will
reuse.

---

## 6. AMENDMENT 2026-07-28 — per-OS native deleted-file recovery (macOS + Linux), not just Windows

> 🔍 DRAFT amendment — awaiting approval. Requested by the user: the module must **recover deleted files
> on macOS and Linux too**, using the OS-appropriate mechanism — not show "not a Windows host / unsupported"
> for anything but Trash. Windows keeps `$MFT`; each other OS gets its own real metadata-recovery tier, so
> the report's "Deleted File Recovery" section is populated on every platform. This lifts the v1 scope
> restriction ("ext4/APFS undelete is a later add") that the original Option B deferred.

### 6.1 How the field does non-Windows metadata recovery (research-grounded)

| OS / FS | What deletion does | Metadata recovery path | Reference OSS / tools |
|---|---|---|---|
| **Linux / ext4** | Unlinks the inode and **zeroes the extent tree** in the live inode (unlike ext3) → live-inode undelete mostly fails | The **jbd2 journal** retains recent copies of inode blocks incl. the pre-delete extents; parse it to recover **filename + owner + mode + atime/mtime + content** of recently-deleted files | `extundelete`, `ext4magic` (GPL — reference only, reimplemented in managed C#), TSK `fls -d`/`icat` |
| **macOS / APFS** | Copy-on-write + aggressive TRIM frees original blocks fast → classic undelete usually fails | **Snapshots** (local, ~24 h) are the path that actually works — a read-only prior volume state; plus **object-map checkpoint** diffing for records dropped from the live B-tree. **FileVault** (default on modern Macs) encrypts the metadata itself → hard ceiling, disclosed | `apfs-fuse`, TSK (APFS pool), Cellebrite/AXIOM/BlackLight (commercial) |
| **macOS / HFS+** (older) | Catalog record removed but often not yet overwritten | Parse the **Catalog B-tree** for deleted file records (name + MACB + extents) | TSK (HFS+) |
| **Windows / NTFS** | `$MFT` in-use flag cleared (BUILT, §4 Option B) | `$MFT` deleted FILE records (+ optional `$UsnJrnl`/`$J` deletion timeline as an advanced add) | MFTECmd (reimplemented) |

**Honesty pillar extends to capability, not just footprint:** on a FileVault-locked APFS volume the metadata
is encrypted and neither snapshot nor carving can read it without the key — the module must **say so** in
the report, not silently return empty. Same posture as the §4 footprint disclosures.

### 6.2 Options for the non-Windows tiers

- **Option A — Trash only on mac/Linux (status quo).** Rejected by the user — leaves real deleted-file
  recovery Windows-only.
- **Option B — managed per-OS metadata recovery (RECOMMENDED for #11).** Add `LinuxDeletedCollector`
  (jbd2-journal parse → deleted inodes/extents, `extundelete`/`ext4magic` technique, reimplemented managed)
  and `MacDeletedCollector` (APFS snapshot enumeration + object-map checkpoint recovery; HFS+ catalog
  B-tree). Both raw-read + elevation-gated + runtime-FS-gated, reusing the Gateway #11 raw-`\\.\`-style
  reader. Recovers **name + MACB + content** where the journal/snapshot still holds it — genuine parity
  with the Windows `$MFT` tier. Honest FileVault/TRIM ceilings disclosed. No external binary.
- **Option C — rely on carving (Gateway #12) for mac/Linux.** Carving is FS-agnostic and *does* recover
  deleted bodies on every OS, but with **no filenames, no timestamps, no paths** — strictly weaker than
  metadata recovery. Correct as the *fallback deep tier*, not the *primary* mac/Linux answer. So Option B
  (metadata) **and** #12 (carving) are complementary, not substitutes.

**Recommendation:** adopt **Option B** — a real per-OS metadata-recovery sub-collector for Linux (ext4
journal) and macOS (APFS snapshots + HFS+ catalog), matching the Windows `$MFT` tier, with carving (#12) as
the FS-agnostic fallback beneath all three. This is a sizeable build (jbd2 + APFS container/object-map + B-tree
parsers) — realistically its own implementation round after approval.

> **APPROVED + build status (2026-07-28):** Option B approved.
>
> **Round 1 (Linux ext4) BUILT** — `LinuxDeletedCollector` reimplements the extundelete/ext4magic
> jbd2-journal technique in managed C#: superblock → journal inode extents → walk descriptor transactions →
> recover deleted inodes (MACB incl. `i_dtime`, size, extent list) from journaled inode-table snapshots,
> re-linking filenames from journaled directory blocks. Linux+elevation+ext4-runtime gated; pure parsers
> unit-tested (7 tests). v1 ceilings (disclosed): htree dirs, legacy block maps, inline-data inodes, deep
> extent nesting deferred.
>
> **Round 2 (macOS APFS) BUILT** — `MacDeletedCollector` reads the raw APFS container → container object-map
> B-tree → volume superblock (recovery-surface summary + FileVault ceiling disclosure). macOS+elevation
> gated. **On-disk offsets empirically validated against a real `hdiutil` APFS image** (block_size@0x24,
> nx_omap_oid@0xA0, fs_oid[0]@0xB8, apfs_volname@0x2C0, snap_meta_tree_oid@0x98 all confirmed).
>
> **Round 3 (macOS APFS per-file snapshot recovery) BUILT** — the full traversal: container-omap (FIXED-KV)
> → volume superblock → volume-omap → resolve FS root tree → walk FS-records leaf (DIR_REC name→child +
> INODE metadata + FILE_EXTENT), reconstruct paths; enumerate snapshots (snap_meta tree) and **diff each
> snapshot's tree vs the live tree → emit individual deleted files** (path, name, inode, MACB, extents).
> **The entire traversal + FS-record decode was validated end-to-end against a real hdiutil APFS image**
> (recovered `alpha.txt`/`beta.txt`/`sub/gamma.txt` by name/inode); a bug was caught this way — object-map
> nodes are FIXED_KV_SIZE (4-byte TOC), not the variable `kvloc` layout, now handled by `ParseFixedKvLeaf`.
> Pure parsers + FS-leaf decode unit-tested (9 tests). Deferred (disclosed): **multi-LEVEL B-tree descent**
> (only single-LEAF trees resolved today → large volumes under-report until added), snapshot-diff e2e on a
> live image (macOS purges purgeable scratch-image snapshots, so validated via the traversal machinery +
> synthetic-node tests), GPT partition-walk for whole-disk images (point --target at the APFS container
> device), HFS+ Catalog B-tree, Fletcher-64 validation.
>
> **Still remaining on #11:** multi-level APFS B-tree descent (for large real volumes), optional Windows
> `$UsnJrnl` (Q8), HFS+.

**Q to lock:** (Q6) Linux ext4 first, macOS APFS-snapshot next, HFS+ last — acceptable build order? (Q7)
On FileVault-locked APFS, disclose-and-skip (recommended) vs. attempt nothing at all? (Q8) Is `$UsnJrnl`/`$J`
deletion-timeline worth adding to the Windows tier in the same round, or keep it to `$MFT`?

---

> Please review this structural gap analysis and blueprint comparison. Once you approve or modify these requirements, I will provide the step-by-step C# architecture plan and execution blocks to build this module from scratch.
