# Plan — extend `AllocationMap` beyond FAT (NTFS, ext4, APFS)

**Status: NOT STARTED. Scheduled after the Windows noise phase (W11) completes.** Recorded 2026-09-18.

Today `AllocationMap` (`src/ForenSight.Modules/common/AllocationMap.cs`) recognises **FAT16 / FAT32 /
exFAT only**, on a bare volume or an MBR partition. On anything else it returns
`FreeSpace.Unrecognised(reason)` and `CarvingModule` **fails open to the full surface** and discloses
that it did. So `--carve-free-space-only` is, today, a no-op on every filesystem any of our three
target OSes actually ships. That is the gap this plan closes.

Measured 2026-09-18 (phases file L11): on a purpose-built 64 MB FAT32 loopback the feature works
correctly — map read as FAT32, 8 free extents = 94.8% of the surface, and the restricted carve
recovered all 8 deleted PDFs byte-identical to the full-surface run. The machinery is sound; only the
filesystem coverage is missing.

## 1. Verdict on the proposed approach

The goal is right and the ext4/NTFS parsing outline is broadly correct. **Four things in it must
change before any code is written**, and one must be rejected outright.

### 1.1 REJECT — do not make free-space-only the default

The proposal is to default to free-space-only with an opt-out. **This is a recall regression and it
contradicts the principle that recall failures are worse than noise.** Restricting to free extents
does not scan:

- **file slack** — the tail of the last cluster of a live file, past its logical end. Classic,
  frequently decisive evidence, and it lives in *allocated* space by definition.
- **volume slack** — the tail of the volume past the last cluster.
- **partially-overwritten allocated regions** — a new file written over part of an old one leaves the
  remainder inside an allocated cluster.
- **allocated-but-unreferenced blocks**, and anything inside a live file (embedded/appended data).

`CarvingModule` already states all of this in its own footprint text. The FAT32 measurement above
shows *parity*, but it cannot be used to justify a default: that fixture had **no slack content, no
fragmentation, and no partial overwrites** — the three cases where the two modes diverge. It proves
the extents are computed correctly, nothing more.

**Keep full surface as the default. `--carve-free-space-only` stays opt-in**, as a speed/dedup mode
for when the operator accepts the stated ceiling. Revisit only with a fixture that deliberately plants
evidence in slack and in partially-overwritten clusters and measures what each mode recovers.

### 1.2 CHANGE — keep the extent interface; do not add `is_allocated(sector)`

The proposal suggests `bool is_allocated(uint64_t)` plus `get_next_unallocated_offset(uint64_t)`. That
is the wrong shape for this codebase and slower. `FreeSpace` already exposes exactly what the consumer
needs:

```csharp
internal sealed record FreeSpace(
    bool Recognised, string Reason,
    IReadOnlyList<(long Offset, long Length)> Extents,   // absolute BYTE ranges
    long ClusterBytes = 0);
```

`CarvingModule` passes `Extents` straight to `SignatureCarver` as the ranges to sweep. A per-sector
predicate called from the carver's inner loop would replace one range walk with hundreds of millions of
virtual calls. **Add two more parsers behind the existing `AllocationMap.Read`; change no public shape.**
Everything downstream — the footprint disclosure, the fail-open path, `ClusterBytes` feeding fragment
reassembly — then keeps working untouched.

### 1.3 CHANGE — the language is C# / .NET 8

The proposal is written against C++ (`uint64_t`, struct definitions, `libext2fs`). This is a C#/.NET 8
codebase with a **no-new-dependency** posture; `libext2fs` is not an option. Parse with
`BinaryPrimitives` over `Span<byte>`, matching the existing FAT/exFAT code in the same file.

### 1.4 ADD — APFS is missing, and macOS is one of the three targets

The proposal covers ext4 + NTFS. **macOS is APFS**, so as written this would still leave one of our
three OSes on the fail-open path. APFS is also much harder than the other two: free space lives in the
**space manager** reached through the current **checkpoint descriptor**, not a bitmap at a fixed
offset, and a container holds multiple volumes sharing one pool. On a live Mac the Data volume is
normally FileVault-encrypted at rest as well.

Sequence it honestly: **ext4 → NTFS → APFS**, ship each as it lands, and keep APFS disclosed as
fail-open until it is genuinely done. Do not let "three filesystems" become an all-or-nothing block.

### 1.5 ADD — the correctness traps the outline misses

**ext4:**
- **`BLOCK_UNINIT` is the big one.** If `bg_flags & 0x2` is set, the group's on-disk block bitmap is
  **meaningless** and must be synthesised (only the group's own metadata blocks are in use). Reading it
  raw yields garbage — which here means either scanning allocated data or, worse, **skipping real free
  space that holds deleted evidence**. Silent, and exactly the class this programme keeps catching.
- **BGDT stride is not fixed.** 32 bytes normally, `s_desc_size` (typically 64) when the `64BIT`
  incompat feature is set. Get this wrong and every descriptor after the first is misread. Read
  `s_desc_size` (superblock +0xFE) and `s_feature_incompat` (+0x60); only then is `bg_block_bitmap_hi`
  meaningful.
- Superblock at **byte 1024**; block size = `1024 << s_log_block_size` (+0x18); `s_blocks_per_group`
  (+0x20); `s_first_data_block` (+0x14) is 1 for 1 KB blocks and 0 otherwise. `FLEX_BG` clusters the
  bitmaps of several groups together — harmless to this parse, but do not assume locality.
- Verify `s_magic == 0xEF53` (+0x38) before trusting anything.

**NTFS:**
- `$Bitmap` is MFT record **6** and a **set bit means allocated** — but reaching it means: boot sector
  (bytes/sector, sectors/cluster, `$MFT` LCN) → parse record **0** (`$MFT`) → walk its `$DATA` runlist,
  because **the MFT itself is frequently fragmented** → only then seek record 6 → walk *its* runlist.
  An implementation that assumes the MFT is contiguous will read the wrong records on most real disks.
- Handle non-resident attributes, sparse and compressed runs, and a data run whose length is valid but
  whose LCN offset is a *signed* delta from the previous run.

**Both:** the existing `MaxTableBytes = 64 MB` cap will **refuse large real volumes** — an 8 TB NTFS at
4 KB clusters needs a 256 MB bitmap; ext4 at scale is comparable. Do not simply raise the cap and
materialise it. **Stream the bitmap and emit extents as they are found**, so peak memory is the extent
list, not the bitmap. `MaxExtents = 2,000,000` already bounds that list.

### 1.6 Keep — the fail-open behaviour, exactly as it is

The proposal's "log a warning, fall back to full scan" is already the shipped behaviour and is the
right one. Preserve it per filesystem: a corrupt ext4 superblock must fall open with a *named* reason,
never silently produce a partial map. **A partial map is worse than no map** — it scans less while
reporting success, which is indistinguishable from a clean result.

## 2. Verification this must carry (Real-Host Verification Gate)

A parser that returns "unrecognised" and a parser that is broken look identical. Each filesystem needs,
before it is reported as done:

1. A loopback fixture per filesystem, built the way the L11 FAT32 one was (`mkfs`, populate, delete
   half, unmount), carved **both ways**, with the two result sets compared row for row.
2. **A slack-content fixture** — evidence deliberately planted in file slack — proving the free-space
   mode *loses* it. That measurement is what §1.1 rests on, and it must exist rather than be assumed.
3. `BLOCK_UNINIT` exercised on ext4: a freshly-formatted large filesystem has many uninitialised
   groups, so a plain `mkfs.ext4 -b 4096` image of a few GB covers it.
4. A fragmented-MFT NTFS image, not just a clean one.
5. The disclosed extent count and percentage checked against the filesystem's own tooling
   (`dumpe2fs -h`, `ntfsinfo`) — not against our own parser.

## 3. Gateway

This extends an already-approved module's existing capability (`--carve-free-space-only` shipped with
the filesystem/carving gateway amendment) to more filesystems. It is **not a new artifact family**, so
per `CLAUDE.md` it does not need a fresh Gateway Review — confirm against
`docs/gateways/filesystem-system-artifacts-page-hibernation-amendment.md` before starting.
