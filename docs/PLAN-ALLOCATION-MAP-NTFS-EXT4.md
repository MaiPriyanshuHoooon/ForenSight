# Plan — `AllocationMap` for APFS, ext4 and NTFS (free-space-only carving)

**Status: PLANNED, NOT BUILT.** §1–§3 recorded 2026-09-18 (binding verdicts). §4 — APFS, the shared
streaming/GPT plumbing, and the single build order for all three — added 2026-09-29. Nothing in this
file is implemented yet: `AllocationMap.cs` still reads FAT16/FAT32/exFAT only.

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

## 4. APFS + build order (planned 2026-09-29)

Extends approved Gateway #12 Option D (`docs/gateways/unallocated-carving.md` names the APFS
space-manager map explicitly). **No new gateway review.** §1–§3 stand unchanged: full surface stays the
default, `--carve-free-space-only` stays opt-in and fails open, `FreeSpace` keeps its extent shape, no
per-sector predicate, bitmaps are streamed, C#/.NET 8 + `BinaryPrimitives`, no new dependency.
**§4.9 supersedes only the ORDER in §1.4** (it said ext4 → NTFS → APFS).

References: Apple File System Reference (developer.apple.com/support/downloads/Apple-File-System-Reference.pdf),
libyal libfsapfs `Apple File System (APFS).asciidoc`, apfsprogs `apfsck/spaceman.c` (traversal and the
invariants §4.3 checks).

### 4.0 Measured on this host, 2026-09-29 (the ground truth this section is built on)

**Every APFS offset below was checked against a real image, not only against the spec.** A scratch
Python probe walked the space manager of `hdiutil create -size 200m -fs APFS -layout NONE` (format UDRW,
partition-scheme none: **a bare container, `NXSB` at byte 32**, file is exactly 209,715,200 bytes with
no trailer), after writing 20 random files of ~1.5–2.2 MB and deleting 10:

| What | Measured |
|---|---|
| block size / block count / `nx_incompat_features` | 4096 / 51,200 / 0x2 (no Fusion) |
| checkpoint desc area / data area | base 1, 8 blocks / base 9, 320 blocks |
| latest checkpoint | desc index 1, xid 9 (block 0 also xid 9 here — it will not always be) |
| checkpoint map | 1 block, type 0x4000000C, `CHECKPOINT_MAP_LAST`, 4 mappings |
| spaceman | ephemeral oid 1024 → paddr 39, type 0x80000005, Fletcher-64 valid |
| `sm_blocks_per_chunk` / chunks / cibs / cabs | 32,768 / 2 / 1 / 0 |
| main-device `sm_free_count` | **45,097** |
| Σ zero bits in chunk bitmaps (+ bitmap-less chunks) | **45,097** — equal, and equal to Σ`ci_free_count` |
| chunk 1 | `ci_bitmap_addr = 0`, `ci_block_count = ci_free_count = 18,432` → wholly free (confirmed by the sums) |
| `sm_fq[SFQ_MAIN]` | `sfq_count` 1,079; one root+leaf fixed-KV node (flags 0x7), key 16 / val 8, tree flags 0xE |
| free-queue entries | xid 7 @7461 ×520, xid 8 @8510 ×538, plus small metadata runs — Σ = 1,079 exactly |
| **those 1,058 blocks in the bitmap** | **all marked ALLOCATED** |
| block 0, checkpoint areas, IP area (329–353) | all marked allocated in the main bitmap |
| a second image created WITHOUT `-layout NONE` | GUID partition scheme — `EFI PART` at byte 512, `NXSB` not at 32 |

The free-queue row is the decisive finding for §4.4: the two runs of ~2 MB are the bodies of the two
most recently deleted files, still marked allocated in the bitmap. **A bitmap-only map would have
excluded exactly the freshest deleted evidence.**

### 4.1 Q1 — which device, which offsets, does the surface move?

**The premise that the carve resolves `/` to a VOLUME node is not what the code does.**
`CarvingModule.ResolveDeviceAsync` → `MacDeletedCollector.ResolveTargetAsync` runs `stat -f %Sd`
(→ `disk3s5` for `/`) then `diskutil info /dev/disk3s5`, and `ParseDiskutilInfo` takes the
`APFS Container:` field (fallback `Part of Whole:`), returning `/dev/disk3` — the **synthesized
container** — which `ToCharacterDevice` turns into `/dev/rdisk3`. Verified without sudo on this host:
`diskutil info /` reports `APFS Container: disk3`, `APFS Physical Store: disk0s2`. So:

- **The map is read from the same stream the carve sweeps: the container node.** No switch is needed.
- **Extents are absolute byte offsets on that stream: `paddr × nx_block_size`.** Container byte 0 is
  the container superblock; the synthesized `/dev/rdiskN` and its physical store (`disk0s2`, `disk4s2`)
  are the same bytes, which operator command V3 below proves rather than assumes.
- **Whole-disk images** (`dd` of `/dev/rdisk4`, an `hdiutil` image without `-layout NONE`) start with
  GPT, so the container sits at the APFS partition's byte offset and every extent is
  `partitionStart + paddr × bs`. That needs the GPT support in §4.2 — today `MbrPartitions` returns
  null on a protective MBR and the map refuses.
- **An operator-typed volume node** (`--target /dev/rdisk5s1`) bypasses resolution (`IsRawDevicePath`).
  What a volume node returns on a raw read is **unmeasured** (V2 below). If block 0 of a `/dev/r?diskNsM`
  target is not `NXSB`, refuse with the named reason A15 and tell the operator to pass `/dev/rdiskN`.
  Do NOT parse the container name off the path; this codebase asks the OS.

Process spawning: AllocationMap itself spawns nothing (it is a pure stream parser); the only spawns stay
where they already are (`MacDeletedCollector.ResolveTargetAsync`), which is not a Gateway #15 module.

### 4.2 Step 0 — shared plumbing all three parsers need (build first)

File layout: make `AllocationMap` a `static partial class` and put each filesystem in its own file —
`AllocationMap.Apfs.cs`, `AllocationMap.Ext4.cs`, `AllocationMap.Ntfs.cs` — so two devs can work in
parallel without touching the same file. No new types beyond what is listed here.

1. **`FreeRunBuilder`** (private nested class). `Add(long byteOffset, long byteLength)` merges with the
   previous run when adjacent; counts toward `MaxExtents` (existing 2,000,000) and reports overflow;
   `Union(IEnumerable<(long,long)>)` + `Finish()` sorts and coalesces (needed for the APFS free queue,
   whose runs arrive out of order). Peak memory = the extent list, never a bitmap.
2. **`BitRuns(ReadOnlySpan<byte> bits, long firstUnit, long unitCount, Action<long,long> onFreeRun)`** —
   set bit = allocated for all three filesystems (NTFS `$Bitmap`, ext4 block bitmap, APFS chunk
   bitmap), LSB-first within each byte. Fast path: whole `ulong` words of `0` / `~0` skip 64 units at a
   time. Called once per bitmap block (APFS, ext4) or per 1 MiB read (NTFS). FAT/exFAT's `Collect`
   stays as it is — working code, not touched.
3. **GPT.** Replace `if (type == 0xEE) return null;` with a GPT branch: probe logical sector 512 then
   4096 for `"EFI PART"` at LBA 1; entry-array LBA @+0x48 (u64), entry count @+0x50 (u32, cap 256),
   entry size @+0x54 (u32, 128..4096); per entry: type GUID @0 (all-zero = unused), first LBA @+0x20,
   last LBA @+0x28 (inclusive). Each used entry goes through `ReadVolume` exactly like an MBR partition.
   Header CRC32 is not checked (the partitions are validated by their own magic/checksums).
4. **`ReadVolume` dispatch** (order matters, every probe is a magic check first):
   `"EXFAT   "` @3 → exFAT · `"NTFS    "` @3 → NTFS · `"NXSB"` @32 → APFS · `0xEF53` @1024+0x38 → ext4 ·
   otherwise FAT. A magic match that then fails validation returns that filesystem's named refusal;
   it never falls through to be misread as the next filesystem.
5. **`FreeSpace` gains one additive optional field, `string? Caveat = null`** — a statement about the
   *surface* that holds in both scopes (the APFS encryption statement, §4.5). `CarvingModule` records
   it as its own footprint line whenever non-null, full-surface or free-only. The extents shape and
   every existing consumer are unchanged.
6. **Docs in the same commit:** the `AllocationMap` class header ("Round scope"), the
   `docs/FEATURES-LAB-MODE.md` `--carve-free-space-only` paragraph ("Recognises FAT16/FAT32/exFAT …"),
   and the `CarvingModule` class doc, each updated only as filesystems actually land.

### 4.3 APFS traversal (`AllocationMap.Apfs.cs`)

Reuse `MacDeletedCollector.ParseObjPhys`, `ParseContainerSuperblock` (extend the record with the extra
fields below rather than writing a second NXSB parser), `ParseVolumeSuperblock` (add `FsFlags`
@0x108), and `ResolveViaOmap` (promote `private` → `internal`; single-leaf omap limit stays and is
disclosed). One new helper: `Fletcher64(ReadOnlySpan<byte> obj)` — checksum over bytes 8..end as
little-endian u32 words, `s1=(s1+w) mod 0xFFFFFFFF; s2=(s2+s1) mod 0xFFFFFFFF;
c1=0xFFFFFFFF-((s1+s2) mod 0xFFFFFFFF); c2=0xFFFFFFFF-((s1+c1) mod 0xFFFFFFFF); cksum=(c2<<32)|c1`,
compared to the u64 at 0. (Grep confirms there is none in the repo today.)

**Offsets (all verified in §4.0 unless marked):**

| Structure | Field @offset |
|---|---|
| `obj_phys_t` | cksum @0x00 · oid @0x08 · xid @0x10 · type u32 @0x18 (low 16 = type, 0x80000000 ephemeral, 0x40000000 physical) · subtype @0x1C |
| `nx_superblock_t` | magic @0x20 · block_size u32 @0x24 · block_count u64 @0x28 · incompat u64 @0x40 (FUSION 0x100) · next_xid @0x60 · xp_desc_blocks u32 @0x68 (high bit = non-contiguous) · xp_data_blocks u32 @0x6C · xp_desc_base @0x70 · xp_data_base @0x78 · xp_desc_index u32 @0x88 · xp_desc_len u32 @0x8C · spaceman_oid @0x98 · omap_oid @0xA0 · max_file_systems u32 @0xB4 · fs_oid[100] @0xB8 · keylocker prange (paddr u64, count u64) @0x610 |
| `checkpoint_map_phys_t` | flags u32 @0x20 (LAST = 1) · count u32 @0x24 · mappings @0x28, 40 bytes each: type u32, subtype u32, size u32, pad u32, fs_oid u64, oid u64 @+0x18, paddr u64 @+0x20 |
| `spaceman_phys_t` | block_size u32 @0x20 · blocks_per_chunk @0x24 · chunks_per_cib @0x28 · cibs_per_cab @0x2C · sm_dev[2] @0x30, 48 bytes each: block_count u64 +0, chunk_count u64 +8, cib_count u32 +16, cab_count u32 +20, free_count u64 +24, addr_offset u32 +32 · ip_block_count u64 @0x98 · ip_bm_base @0xA8 · ip_base @0xB0 · sm_fq[3] @0xC8, 40 bytes each: count u64 +0, tree_oid u64 +8, oldest_xid +16, node_limit u16 +24 |
| cab (type 0x40000006, unverified — needs a large container) | index u32 @0x20 · cib_count u32 @0x24 · cib paddrs u64[] @0x28 |
| cib (type 0x40000007) | index u32 @0x20 · chunk_info_count u32 @0x24 · chunk_info_t[] @0x28, 32 bytes each: xid u64, addr u64, block_count u32 (& 0xFFFFF), free_count u32 (& 0xFFFFF), bitmap_addr u64 |
| bitmap block | raw, no object header, no checksum; bit n = block `ci_addr + n`, set = allocated |
| free-queue node (ephemeral, subtype 0x9) | btree node, fixed-KV: key {xid u64, paddr u64}, value = length u64; a **ghost** entry (kvoff.v = 0xFFFF) has no value and means length 1; index-node values are child oids (ephemeral → checkpoint map) |
| `apfs_superblock_t` | `APSB` @0x20 · num_snapshots @0xD8 · fs_flags u64 @0x108 (APFS_FS_UNENCRYPTED = 0x1) · volname @0x2C0 |

**Traversal:**

```
nx0 = block 0; require NXSB, block_size ∈ {4096,8192,16384,32768,65536}, Fletcher OK else A1
require block_count*bs <= streamLength (relative to the volume offset)                        else A13
if xp_desc_blocks & 0x8000_0000 or xp_data_blocks & 0x8000_0000                               -> A2
best = max-xid block in [xp_desc_base, +xp_desc_blocks) with type NX_SUPERBLOCK(1), NXSB, Fletcher OK
                                                                                   none -> A3
if best.incompat & 0x100                                                                       -> A6
cpm blocks = desc ring indices best.xp_desc_index .. +xp_desc_len-2 (mod xp_desc_blocks)
  each: type 0x4000000C, Fletcher OK; last one must carry CHECKPOINT_MAP_LAST           else A4
eph = { oid -> (paddr,size) } from all mappings
sm = read eph[best.spaceman_oid], size/bs blocks, WRAPPING inside the data ring
     [xp_data_base, +xp_data_blocks); type 0x80000005; Fletcher over the whole size          else A5
require sm.block_size == bs and blocks_per_chunk == bs*8                                   else A7
if sm_dev[1].block_count > 0                                                                  -> A6
dev = sm_dev[0]; addrs = u64[] at sm + dev.addr_offset
cibs = dev.cab_count == 0 ? addrs[0..cib_count]
                          : for each cab addr: Fletcher, type 0x40000006, index == i, take cib_count paddrs
for each cib (in order): Fletcher, type 0x40000007, index == i                             else A8
  for each chunk_info: addr + block_count <= nx.block_count                                else A8
    bitmap_addr == 0: require free_count == block_count; emit whole chunk free               else A10
    else: read ONE bitmap block; BitRuns(bitmap, addr, block_count); zeros must == free_count else A9
Σ free == dev.free_count                                                                   else A9
fqRuns = walk sm_fq[SFQ_MAIN=1] tree (depth <= 8, nodes via eph, Fletcher each, ghost = 1 block);
         Σ lengths == sfq_count                                                            else A12
         (SFQ_IP=0 is internal-pool metadata churn — NOT unioned; SFQ_TIER2=2 is Fusion, already refused)
builder.Union(fqRuns); Finish()
reject if any extent touches block 0, the desc/data rings, or [ip_base, +ip_block_count)   -> A11
caveat = §4.5 volume scan (never fails the map)
label  = "APFS container (block {bs:N0} B, checkpoint xid {xid}; {bitmapFree:N0} free block(s) from the space-manager bitmap + {fqBlocks:N0} recently-freed block(s) from the free queue)"
```

A live, mounted container is read at its **last written checkpoint**. Blocks allocated since then show
as free (over-inclusion: scanned needlessly, harmless); blocks freed since then show as allocated and
are missed — unavoidable on a live read, disclosed in the label's footprint line (§4.7).

### 4.4 The free queue counts as free — the recall decision

`SFQ_MAIN` holds blocks freed within the last few transactions but not yet returned to the bitmap —
kept only so an older checkpoint stays mountable after a crash. They are not referenced by the live
tree or any snapshot. §4.0 measured it: the queue held the two most recently deleted files and the
bitmap still called them allocated. For a triage tool, "deleted in the last minutes before seizure" is
the highest-value deleted data there is, and excluding it would make free-space-only mode fail on
exactly that case while reporting success.

**Decision: union `SFQ_MAIN` into the free map, disclose its block count separately in the label, and
fail open (A12) if the queue cannot be walked to its full `sfq_count`.** A bitmap-only map is not
merely smaller — it is systematically missing the newest deletions, which is the §1.6 "partial map is
worse than no map" case. `SFQ_IP` is excluded: its blocks are the space manager's own bitmap churn.

### 4.5 Q2 — encryption: what the map buys on T2 / Apple Silicon, and the disclosure

Container-level objects (NXSB, checkpoint maps, spaceman, cib/cab, chunk bitmaps, volume superblocks)
are not volume-encrypted, so **the map itself still parses on an encrypted container** (confirm with
V4). What it cannot change: a block last written by an encrypted volume holds **ciphertext**, and APFS
records no owner for a freed block. On T2 and Apple Silicon the Data volume is encrypted at rest even
with FileVault off (this host's `Sample` volume: "FileVault: No (Encrypted at rest)"). So on the
internal container the map bounds the sweep and labels regions honestly; **it does not make carved
bodies readable**, and ForenSight does not decrypt raw blocks with or without the password.

Detection, from the container's own fields rather than hardware inference (the per-volume flag is the
fact that decides ciphertext; T2/Apple Silicon is only *why* it is clear with FileVault off):
for each non-zero `nx_fs_oid[i]` (i < `max_file_systems`) resolve via `ResolveViaOmap`, read
`apfs_superblock_t`, test `fs_flags & APFS_FS_UNENCRYPTED`. The caveat is computed in both scopes and
never refuses the map.

**Keylocker check DECLINED (code review N3, 2026-09-29):** an earlier draft also parsed the
`keylocker` prange (`KeylockerPaddr`/`KeylockerCount` on `ContainerSuperblock`) meaning to fold "has a
keylocker but reports unencrypted" into the caveat. `fs_flags & APFS_FS_UNENCRYPTED` already decides
ciphertext per volume on its own — a keylocker's presence adds no case that flag doesn't already cover,
and the plan never specified caveat wording for it. The fields were parsed and never read downstream;
removed rather than left as dead plumbing (A7, prior review round).

Exact caveat strings (`FreeSpace.Caveat`, recorded by `CarvingModule`):

- **all encrypted:** `APFS: every volume in this container ({n}: {names}) is encrypted (APFS_FS_UNENCRYPTED clear on all). Deleted data in its free space was written as ciphertext, and signature carving CANNOT recover plaintext from it — with or without the password; ForenSight does not decrypt raw blocks. On Apple Silicon and T2 Macs this holds even with FileVault OFF, because the Data volume is always encrypted at rest. The carve runs as requested; expect few or no validated objects, which here means "unreadable", not "nothing was deleted". Logical acquisition of the unlocked, mounted volume is the route to this machine's content.`
- **mixed:** `APFS: {k} of {n} volume(s) in this container are encrypted ({encryptedNames}); {plainNames} are not. Free space is pooled at CONTAINER level and APFS records no owner for a freed block, so any region carved here may be ciphertext left by an encrypted volume. A carved object that validates came from an unencrypted volume; unvalidated noise on this surface is expected, not a carving fault.`
- **unresolvable:** `APFS: the encryption state of {m} volume(s) could not be read (their superblocks are not reachable through a single-leaf container object map), so whether this container's free space holds plaintext is UNKNOWN — not established as plaintext.`
- **all unencrypted:** no caveat (external/unencrypted APFS, Intel non-T2 Macs, disk images — the cases where carving recovers real bodies). Keylocker presence is not checked (declined, above) — `fs_flags` alone decides this bullet.

The end-of-run footprint line already carries the carved and validated counts, which is the measured
half of this disclosure; no extra counter is added.

### 4.6 Q3 — snapshots

A block referenced only by a snapshot is **allocated** in the spaceman bitmap (the snapshot's
extent-reference tree holds it until the snapshot is deleted), and it is never in the free queue. The
map therefore correctly excludes it; free-space-only mode does not carve it, full-surface mode does.
Those blocks are better served by the existing snapshot-vs-live diff in `MacDeletedCollector`
(Gateway #11 + FileVault amendment), which recovers them **with names and timestamps**. Creating a
snapshot to preserve anything was proposed and DECLINED
(`docs/gateways/deleted-file-recovery-quicklook-thumbnails.md` §16) — this plan never creates one.
Disclosure appended to the APFS free-only footprint (Σ `num_snapshots` from the volume superblocks
read in §4.5, "unknown" when unresolved):
`Blocks held only by APFS snapshots ({s} snapshot(s) across this container's volumes) are ALLOCATED and were not scanned in free-space-only mode; deleted-file recovery's snapshot-vs-live diff covers them with names and timestamps.`

### 4.7 Q4 — named fail-open reasons (exact `Reason` strings)

Each returns `FreeSpace.Unrecognised(...)`, and `CarvingModule`'s existing text ("allocation map could
NOT be read (…), so the carve fell back to scanning everything") quotes it. A magic mismatch is not a
refusal — it is "not this filesystem" and dispatch moves on.

**APFS**
- A1 `APFS: the container superblock at block 0 fails its Fletcher-64 checksum or carries an unsupported block size ({bs})`
- A2 `APFS: the checkpoint {descriptor|data} area is non-contiguous (B-tree-mapped), which this reader does not follow`
- A3 `APFS: no checkpoint superblock in the descriptor area carries a valid checksum — no consistent checkpoint to read the space manager from`
- A4 `APFS: the checkpoint map for xid {xid} is damaged (bad checksum, wrong type, or no CHECKPOINT_MAP_LAST block)`
- A5 `APFS: the space manager (ephemeral oid {oid}) is not in the checkpoint map, or fails its checksum`
- A6 `APFS: Fusion container — free space spans a second (tier-2) device that is not on this surface; a one-device map would under-report free space`
- A7 `APFS: the space manager's geometry disagrees with the container (block size {a} vs {b}, or {c} blocks per chunk)`
- A8 `APFS: chunk-info/address block {i} is damaged (bad checksum, wrong type, out-of-order index, or a chunk outside the container)`
- A9 `APFS: the chunk bitmaps count {x:N0} free blocks but the space manager records {y:N0} — the bitmap cannot be trusted`
- A10 `APFS: chunk at block {addr} has no bitmap but is not recorded as wholly free`
- A11 `APFS: the derived free map overlaps the container's own fixed metadata (block 0, checkpoint areas or internal pool) — the map contradicts the container`
- A12 `APFS: the space-manager free queue could not be walked in full ({walked:N0} of {sfq_count:N0} blocks) — without it the most recently deleted blocks would be skipped`
- A13 `APFS: the container declares {n:N0} blocks but the surface ends first — a truncated image`
- A14 existing shapes: over `MaxExtents`; or `APFS: the container reports NO free blocks at all`
- A15 (only if V2 shows volume nodes do not return the container) `APFS: '{target}' is an APFS VOLUME node; free space exists only at container level. Re-run with --target /dev/rdiskN (the container) to use the allocation map`

**ext4** (additions to §1.5; reuse `LinuxDeletedCollector` offsets, but NOT `ParseSuperblock` — it
rejects non-extent filesystems, and bitmaps are identical on ext2/3). Unit = cluster:
`1024 << s_log_cluster_size` (@0x1C), units per group = `s_clusters_per_group` (@0x24) — equal to the
block values without bigalloc, so bigalloc is supported for free. Group count =
ceil((blocks_count − first_data_block) / blocks_per_group), blocks_count lo @0x04, hi @0x150 when 64BIT.
Descriptor: block_bitmap lo @0x00 / hi @0x20, free_blocks lo @0x0C / hi @0x2C, flags u16 @0x12.
- `BLOCK_UNINIT` group → emitted **wholly free** (its handful of metadata blocks get scanned too:
  over-inclusion, never omission). Resolves §1.5's first trap without synthesising layouts.
- An initialised group whose bitmap zero-count ≠ its descriptor's free count → **widened to wholly
  free** and counted, not refused. `INCOMPAT_RECOVER` (0x4) is set on every mounted ext4, and the
  on-disk bitmaps lag the page cache; refusing would make the feature useless on live hosts.
- E1 `ext4: the superblock geometry is out of range (block/cluster shift {s}, {g} blocks per group)`
- E2 `ext4: META_BG layout — group descriptors are scattered across meta-groups, which this reader does not follow`
- E3 `ext4: the group descriptor table could not be read in full ({read} of {groups} groups)`
- E4 `ext4: group {g}'s block bitmap address {a} lies outside the filesystem`
- E5 existing shapes (MaxExtents; no free clusters)
- Label: `ext4 ({groups:N0} groups, {unit:N0}-byte clusters; {uninit:N0} uninitialised group(s) and {widened:N0} group(s) whose on-disk bitmap disagreed with its descriptor were treated as wholly free — over-inclusion, never omission)`

**NTFS** (reuse `NtfsBootSector.TryParse`, `MftDeletedCollector.ParseRecord` and `DecodeDataRuns`;
add `TotalSectors` (i64 @0x28) to `NtfsBootSector`, range-checked against the volume length; add
`HasAttributeList` (type 0x20 seen) to `MftRecord`). Record 6's offset is mapped through record 0's
run list (§1.5). `$Bitmap` is streamed run by run in 1 MiB reads through `BitRuns`.
- N1 `NTFS: $MFT record {0|6} could not be read or fails its FILE/fixup check`
- N2 `NTFS: $Bitmap (record 6) has no non-resident unnamed $DATA, or carries an $ATTRIBUTE_LIST this reader does not follow`
- N3 `NTFS: $Bitmap's run list is sparse, reaches past the volume, or covers {x:N0} bytes where {y:N0} are needed for {clusters:N0} clusters`
- N4 existing shapes (MaxExtents; no free clusters)
- Label: `NTFS ({clusters:N0} clusters of {bpc:N0} bytes; $Bitmap read from the raw volume — on a MOUNTED volume it can lag clusters freed moments before, which are then not scanned)`

### 4.8 Q5 — tests and verification

**Step 0** (`AllocationMapTests`): `A_GPT_disk_with_no_recognised_partition_is_refused_with_a_reason`
(replaces `A_GPT_protective_MBR_is_refused_rather_than_parsed_as_four_primary_partitions`, whose
premise changes) · `Finds_a_FAT_volume_inside_a_GPT_partition` · `Finds_a_volume_inside_a_4Kn_GPT_disk`
· `FreeRunBuilder_merges_adjacent_runs_and_coalesces_an_unsorted_union` ·
`BitRuns_word_fast_path_matches_a_bit_by_bit_walk` (random bitmaps, compared to a naive loop) ·
`Magic_match_that_fails_validation_is_refused_not_misread_as_the_next_filesystem`.

**APFS unit** (`ApfsAllocationMapTests`, synthetic — a test-side `ApfsContainerBuilder` writes block 0,
a desc ring with two superblocks (xid 5 and 9, the higher one at the LOWER index), a checkpoint map, a
spaceman, one cib, one bitmap block, a bitmap-less chunk and a free-queue leaf with one ghost entry,
Fletcher-64 computed on every object):
`Fletcher64_matches_a_block_from_a_real_hdiutil_container` (hex vector captured with the §4.0 probe) ·
`Reads_free_blocks_from_the_spaceman_bitmap` · `A_bitmapless_chunk_is_wholly_free_only_when_its_free_count_says_so` ·
`Latest_checkpoint_is_the_highest_valid_xid_not_block_zero` · `A_checkpoint_with_a_bad_checksum_is_skipped` ·
`Spaceman_read_wraps_around_the_checkpoint_data_ring` · `Free_queue_runs_are_unioned_and_a_ghost_entry_is_one_block` ·
`Free_queue_shorter_than_sfq_count_fails_open` · `Bitmap_disagreeing_with_sm_free_count_fails_open` ·
`Free_extent_overlapping_checkpoint_or_internal_pool_fails_open` · `Fusion_container_fails_open` ·
`Noncontiguous_checkpoint_area_fails_open` · `Cab_indirection_is_followed_when_cab_count_is_nonzero` ·
`Truncated_image_fails_open` · `Hostile_counts_and_addresses_never_throw_or_overflow` ·
`All_volumes_encrypted_yields_the_no_plaintext_caveat` · `Mixed_encryption_yields_the_pooled_free_space_caveat` ·
`Unencrypted_container_carries_no_caveat` · `Carve_footprint_records_the_caveat_in_full_surface_mode_too`.

**APFS integration, macOS only (skip elsewhere)** — `ApfsHdiutilFixtureTests`, built at test time in
a temp dir: `hdiutil create -size 200m -fs APFS -volname FSAPFS -layout NONE x.dmg`,
`hdiutil attach -nobrowse -mountpoint <tmp>/mnt x.dmg` (no sudo needed — verified), copy the
`CarveFixtures` PDFs/JPEGs/PNGs in, plant a marker PNG in a live file's tail slack, delete half,
`sync`, `hdiutil detach`. Then, against the `.dmg` **file** (no elevation):
`Map_free_total_equals_the_container_space_manager` (bitmap Σ == `sm_free_count`) ·
`Free_queue_is_nonempty_after_a_fresh_delete` · `Free_only_carve_recovers_every_deleted_fixture_the_full_carve_does`
(row-for-row compare of the two runs, SHA-256 keyed) · `Slack_planted_marker_is_recovered_only_by_the_full_surface_carve`
(the §2.2 measurement, for APFS) · `Most_recent_delete_is_recovered_only_because_of_the_free_queue`
(same carve with the queue disabled via an internal test seam must miss it) · and a GPT variant
(same `create` without `-layout NONE`) asserting the extents are offset by the partition start.

**ext4 / NTFS:** §2's list stands (loopback per FS, slack fixture, `BLOCK_UNINIT` via a multi-GB
`mkfs.ext4 -b 4096`, fragmented-MFT NTFS, counts checked against `dumpe2fs` / `ntfsinfo`). Synthetic
units: `Ext4_reads_free_clusters_from_group_bitmaps` · `Ext4_block_uninit_group_is_wholly_free` ·
`Ext4_64bit_descriptor_reads_the_high_bitmap_address` · `Ext4_bigalloc_bitmap_units_are_clusters` ·
`Ext4_meta_bg_fails_open` · `Ext4_group_count_mismatch_widens_the_group` ·
`Ntfs_reads_free_clusters_from_record_6` · `Ntfs_bitmap_run_list_is_followed_across_fragments` ·
`Ntfs_record_6_located_through_a_fragmented_mft_run_list` · `Ntfs_sparse_bitmap_run_fails_open` ·
`Ntfs_attribute_list_on_bitmap_fails_open` · `Ntfs_short_run_list_fails_open`. Real-host gates on the
Linux and Windows VMs via `tools/vm-seed/verify-*-module.sh`, logged in the `*-VM-PROGRESS.md` files.

**Real-Host Verification Gate on this Mac (APFS).** A full 214 GB carve both ways is hours; the gate
is whether the map reached real data, and that is answered in seconds by a tripwire test that is
skipped unless `FORENSIGHT_REAL_APFS_DEVICE` is set: `Apfs_map_on_the_real_host_container_matches_its_space_manager`
— runs `AllocationMap.Read` on the device, asserts Σ bitmap free == `sm_free_count`, prints extent
count, bitmap bytes, free-queue blocks, each volume's name + UNENCRYPTED flag, and the caveat. The
operator compares the bitmap bytes to `diskutil apfs list` "Capacity Not Allocated" (disk5 today:
92,410,482,688 B — exact match expected on an idle container, near-match on a busy one). The both-ways
carve comparison is done on the `hdiutil` fixture, where it takes seconds.

**Operator commands (sudo; read-only; paste output back):**

```bash
# V1 container node: expect "NXSB" (4e58 5342)
sudo dd if=/dev/rdisk5 bs=4096 count=1 2>/dev/null | xxd -s 32 -l 4
# V2 volume node: what does a VOLUME return on a raw read? (decides whether A15 is needed)
sudo dd if=/dev/rdisk5s1 bs=4096 count=1 2>&1 | xxd -s 32 -l 4
# V3 container node == its physical store, byte for byte (first 64 MiB)
cmp <(sudo dd if=/dev/rdisk5 bs=1m count=64 2>/dev/null) <(sudo dd if=/dev/rdisk4s2 bs=1m count=64 2>/dev/null) && echo IDENTICAL
# V4 the internal Apple Silicon container: is container metadata plaintext? (expect NXSB)
sudo dd if=/dev/rdisk3 bs=4096 count=1 2>/dev/null | xxd -s 32 -l 4
sudo dd if=/dev/rdisk3s5 bs=4096 count=1 2>&1 | xxd -s 32 -l 4
# V5 after APFS lands: the tripwire, then diskutil's own number
cd "/Users/priyanshu/Desktop/Forensic Tool/ForenSight"
sudo FORENSIGHT_REAL_APFS_DEVICE=/dev/rdisk5 dotnet test tests/ForenSight.Tests -c Release --filter "FullyQualifiedName~Apfs_map_on_the_real_host"
sudo FORENSIGHT_REAL_APFS_DEVICE=/dev/rdisk3 dotnet test tests/ForenSight.Tests -c Release --filter "FullyQualifiedName~Apfs_map_on_the_real_host"
diskutil apfs list | grep -E "Container disk|Not Allocated"
```

`disk4`/`disk5` numbering changes across reboots and re-plugs — confirm with `diskutil apfs list`
first. Expected: disk5 caveat none (its only volume is `FileVault: No`); disk3 caveat "mixed" or
"all encrypted" depending on what the flags say for Preboot/Recovery/VM — the measured flags, not
`diskutil`'s "Encrypted:" column, are what the caveat reports.

### 4.9 Q6 — build order and work split (one order)

**Order: Step 0 (plumbing + GPT) → APFS → ext4 → NTFS**, with ext4/NTFS started in parallel as soon as
Step 0 is merged.

Why this order: APFS is the operator's priority **and** the only one of the three whose Real-Host Gate
can run today on this machine (disk5, `hdiutil`) — ext4 and NTFS need the Linux and Windows VMs. APFS
is also the first real consumer of `FreeRunBuilder.Union` and the GPT branch, so it proves Step 0 on
real data before two more parsers build on it. ext4 before NTFS because it is smaller and the Linux
VM pass is done; NTFS last because it carries the most reuse (`ParseRecord`, `DecodeDataRuns`) and
therefore the least new risk. Each filesystem ships on its own when its gates pass; none waits on the
others (§1.4's no-all-or-nothing rule stands).

| Step | Who | Deliverable | Gate before next |
|---|---|---|---|
| 0 | collector-dev A | partial-class split, `FreeRunBuilder`, `BitRuns`, GPT, dispatch, `FreeSpace.Caveat`, CarvingModule caveat line | test-engineer Step-0 tests green; code-reviewer |
| 1 | collector-dev A (branch `alloc-apfs`) | `AllocationMap.Apfs.cs`, the `MacDeletedCollector` promotions/extensions, docs | test-engineer (unit + hdiutil integration) → code-reviewer → security-auditor → **operator runs V1–V5** → main session logs the result in `docs/MODULE-INTELLIGENCE-PASS.md`'s carving notes |
| 2 | collector-dev B (branch `alloc-ext4-ntfs`, starts after Step 0 merges) | `AllocationMap.Ext4.cs` | test-engineer → code-reviewer → security-auditor → Linux VM gate |
| 3 | collector-dev B | `AllocationMap.Ntfs.cs`, `NtfsBootSector.TotalSectors`, `MftRecord.HasAttributeList` | test-engineer → code-reviewer → security-auditor → Windows VM gate |

Security-auditor focus for all three: every field is attacker-controlled (a seized image is hostile
input) — checked multiplication for `paddr × bs` and cluster × size, bounds on every count before it
sizes a loop or an allocation (cib/cab/chunk/descriptor/run counts, free-queue depth ≤ 8 and node
count ≤ `sfq_count`), no recursion without a depth cap, and no path where a short read is padded
rather than refused (`ReadExact`'s existing rule). Forensic-integrity: `AllocationMap` opens nothing
and writes nothing — it only reads the stream it is handed.

### 4.10 ext4 real-image measurement, 2026-09-29 (closes most of §2's real-fs gap without a VM)

e2fsprogs 1.47.4 (`mkfs.ext4`, `debugfs`, `dumpe2fs`, `e2freefrag`, `e2fsck`) installed keg-only via
Homebrew at `/opt/homebrew/opt/e2fsprogs/sbin`. Everything below is an **image FILE**, built and read
with no mount and no sudo — `tests/ForenSight.Tests/Functional/AllocationMapExt4RealFsTests.cs` is the
durable form (4 tests, each self-contained in its own `TempDirectory`, skipping cleanly — same posture
as the macOS-only APFS `hdiutil` tests — when e2fsprogs isn't found via a few Homebrew paths + `PATH`).
All 4 passed on this host; exact measured output:

1. **Real free-total + extent-count cross-check.** 256 MiB image, `-b 4096` (default features: 64bit,
   flex_bg, metadata_csum — a realistic modern ext4), 10 files written via `debugfs -w -R "write …"`
   (10–160 KiB each, `Random` content), 5 deleted via `debugfs -w -R "rm …"`, `e2fsck -fy` clean.
   `dumpe2fs -h`: **57,133 free blocks** (4,096 B each = 234,016,768 B). `e2freefrag`: **7** free
   extents. `AllocationMap.Read`: `Recognised=true`, `ClusterBytes=4096`, `TotalBytes=234,016,768`,
   `Extents.Count=7` — **exact match on both numbers**, against the filesystem's own tools, not our
   own parser.
2. **1 KiB blocks + 32-byte (non-64BIT) descriptors.** 16 MiB image, `-b 1024 -O ^64bit`, 4 files (one
   block each), 2 deleted. `dumpe2fs -h` confirms `First block: 1` (i.e. `s_first_data_block=1`, the
   §1.5 trap for sub-4K block sizes) and **14,155 free blocks** (1,024 B each = 14,494,720 B).
   `AllocationMap.Read`: `ClusterBytes=1024`, `TotalBytes=14,494,720` — exact match, proving the
   32-byte descriptor stride (the `is64=false` path) reads `bg_block_bitmap`/`bg_free_blocks_count`
   correctly, not just the 64-byte path exercised by every other fixture.
3. **BLOCK_UNINIT on a large sparse image.** `truncate`-equivalent (.NET `FileStream.SetLength` — a
   bare `ftruncate` on macOS/Linux, verified with `du` reporting 0 B before `mkfs`) to 4 GiB, default
   `mkfs.ext4`. Real disk consumed: ~67 MB (metadata only). Result: **32 groups, 21 with `BLOCK_UNINIT`**
   set. `dumpe2fs -h`: **1,011,378 free blocks** (4,096 B each = 4,142,604,288 B). `AllocationMap.Read`:
   reason string states `21 uninitialised group(s)`, `TotalBytes=4,142,604,288` — exact match, and the
   count of uninit groups it disclosed matches `dumpe2fs`'s own `BLOCK_UNINIT` tally exactly.
4. **Carve-both-ways + a genuine file-slack marker, through the real `CarvingModule`.** 8 MiB image.
   Built a one-block (4096 B) carrier: filler + a CRC-valid PNG (`CarveFixtures.Png`) at the tail,
   written via `debugfs write`, THEN its logical size shrunk to 100 bytes via `debugfs -w -R "sif
   live.bin size 100"` — the block stays **allocated** (unaffected: `sif` only touches the inode's
   `i_size` field) while its tail, now past EOF, still holds the PNG. This is genuine file slack, not
   a simulation of it: `e2fsck -fy` passed clean (a small file using more blocks than its size strictly
   needs is completely legal ext4, not corruption). Ran `CarvingModule.CollectAsync` twice against the
   same image, differing only in `CarveFreeSpaceOnly`: **full-surface found the PNG** (1 fact,
   `format=PNG image`); **free-space-only found nothing** (0 facts) — because the block holding it is
   allocated, and free-space-only never scans allocated space. This is the §1.1/§2.2 claim, measured
   rather than assumed, for ext4 specifically.

**What this does NOT close:** e2fsprogs runs fine on macOS as a *userspace image-file* tool, but there
is still no way to mount an ext4 image or run the collector against a live block device from this
host — so the Real-Host Verification Gate's actual target (`tools/vm-seed/verify-linux-module.sh`
against a live Linux VM) remains outstanding, and a fragmented/aged real-world ext4 (years of churn,
not a freshly-`mkfs`'d image) is still unmeasured. NTFS has no equivalent here — `mkntfs`/`ntfsinfo`
are not available on this macOS host and were not installed — so the NTFS real-image gap is entirely
unaddressed and stays for the Windows VM pass, as originally scoped.

### 4.11 Two real-device bugs the gate caught, 2026-09-29 (moved here from source comments per code review)

**Bug 1 — `DeviceLength`'s ioctl crashed on darwin-arm64.** V5 (real `/dev/rdisk5` and `/dev/rdisk3`)
crashed with `EXC_BAD_ACCESS`/SIGSEGV inside the coreclr unwinder. Root cause: `ioctl(int, unsigned
long, ...)` is variadic, and darwin-arm64 (unlike every other ABI this codebase targets — osx-x64,
Linux x64/arm64) always passes variadic arguments on the **stack**, never in a register, regardless of
type (Apple, "Writing ARM64 code for Apple platforms"). The original `DllImport` declared the pointer
as a normal third fixed argument, so it landed in `x2`; the kernel's `va_arg` read its first variadic
word from `[sp]` instead — garbage — and `ioctl`'s copyout wrote through it. A regular file's `ioctl`
fails with ENOTTY before ever touching the argument, which is exactly why a unit test against one
cannot catch this class of bug (`DeviceLengthTests` stayed green throughout).

Fix, proved on a real attached APFS container before trusting it (not just derived): pad the call with
six dummy 8-byte arguments so the pointer becomes the 9th integer-class argument. AAPCS64 places the
first 8 integer/pointer args in `x0..x7`; the 9th spills to `[sp+0]` — the exact slot darwin's variadic
`va_arg` reads its first argument from. A hand-written C probe with this exact padding, run against a
real `hdiutil`-attached `/dev/rdiskN`, matched the real (non-padded) variadic call byte-for-byte
(`blockSize=4096, blockCount=8192`) before the C# fix was written. `ApfsRealDeviceTests` is the
regression: a genuine raw character device, no sudo needed (`hdiutil attach -nomount`).

**Bug 2 — `AlignedDeviceStream.TryWrap` probed the wrong block size.** The end-to-end demo carve (a
real `hdiutil`-attached APFS container) carved every deleted file's body as 0 bytes or truncated, and
missed a JPEG (whose detection walks the stream structurally) entirely — while carving the identical
bytes through the image FILE worked perfectly. Root cause: `TryWrap` probed smallest-first (512 up to
4,096) and returned as soon as one size worked, always testing at offset 0 — trivially aligned to
every power of two, so it could never distinguish "this device needs 512-byte alignment" from "this
device needs 4,096-byte alignment and offset 0 happens to satisfy both by luck". Measured on the real
device: reads of 512..4,096 bytes succeeded at ANY 4,096-aligned offset, but a read at a
512-aligned-but-not-4,096-aligned offset failed outright (EINVAL) regardless of size, and even at a
4,096-aligned offset, a size that was a clean multiple of 512 but not of 4,096 (4,608 bytes, tested
directly; a real 434 KB JPEG's rounded read landed on exactly this shape) also failed. With the block
size wrongly probed as 512, `Read`'s own rounding produced exactly these "512-clean, 4096-dirty" sizes
for any carve-hit length that wasn't itself already a 4,096 multiple — which is most of them. Every
such read failed and was silently treated as "0 bytes = end of surface" (never threw), which is why
extraction produced empty bodies rather than a crash or an exception.

Fix: probe **largest-first** (4,096 down to 512). 4,096-alignment is a strict superset of
512-alignment, so this costs nothing when 512 would also have worked, and is the only way to avoid the
trap when it would not have. Verified both directions: reverting the fix made the new
`AlignedDeviceStreamTests` (a fake device encoding the exact measured rule) fail 3/3; the fix makes
them pass 3/3. End-to-end: the operator's own demo fixture (8 known files, 4 deleted) now carves all 8
byte-identical in full mode and all 4 deleted ones byte-identical in free-only mode, from the raw
device — up from every body being 0 bytes.

**Bug 3 (small) — PDF footer dropped the trailing newline.** A real `pdflatex`-produced PDF (74,061
bytes, ending `%%EOF\n`) carved one byte short at 74,060, because the carver stopped exactly at
`%%EOF` with no allowance for a writer's own trailing EOL. Fixed via `CarveSignature.IncludeTrailingEol`:
peeks up to 2 bytes after the footer and includes them only if they form a real EOL (`\r\n`, `\n` or
`\r`) — never guessed, never a fixed padding count, since a second stray newline past the first must
NOT be swallowed as if it were part of the file.

### 4.12 NTFS BLOCKING B2 — record 6 identity, and a real NTFS image without macFUSE (2026-09-29)

**Code review finding (BLOCKING).** Every check before this landed only proved record 6 FILE/fixup-parses
with a plausible non-resident, unnamed `$DATA` — nothing verified it IS `$Bitmap`. A mis-mapped `$MFT`
run list (or a crafted volume) landing record index 6 on an unrelated file would parse cleanly and
produce a plausible but WRONG map, still returned as `Recognised`.

**Fix, in `AllocationMap.Ntfs.cs`:**
- **Identity check**, right after the existing "has non-resident unnamed `$DATA`" gate: refuse unless
  `rec6.InUse`, `rec6.FileName == "$Bitmap"`, and `rec6.RealSize >= neededBitmapBytes` (the fields
  `MftDeletedCollector.MftRecord` already exposes — no new parsing). Note `$DATA`'s own real-size field
  is authoritative over `$FILE_NAME`'s (`ReadData` assigns it unconditionally, `ReadFileName`'s is
  `??=`), so the size check is really validating `$DATA`, and `$FILE_NAME` supplies only the name.
- **Post-streaming sanity check**, after the free map is built: refuse if the map marks cluster 0 (the
  boot sector) or the `$MFT`'s own start cluster (`geo.MftLcn`) as free — both are always-allocated fixed
  metadata on any real NTFS volume, so either being "free" means the bitmap cannot be trusted however
  plausible the rest of the map looks. `ClusterIsFree` binary-searches the sorted, coalesced extent list
  (`FreeRunBuilder.Finish()`'s output) rather than a linear scan.

Every pre-existing full-success test fixture needed a `$FILE_NAME("$Bitmap")` attribute and a
sufficient `$DATA` real-size added to its record-6 builder — their bitmap byte patterns already
happened to mark clusters 0 and `MftLcn` allocated, so no fixture's actual bit pattern needed to
change, only the identity metadata. Two new tests added: a record 6 that FILE/fixup-parses fine but is
named `$Volume` instead of `$Bitmap` (refused), and a genuinely-identified `$Bitmap` whose every bit is
zero, so cluster 0 reads free (refused). `tests/.../AllocationMapNtfsTests.cs`, 11/11 pass.

**A real NTFS image, without macFUSE or a kernel extension.** Homebrew's `ntfs-3g` formula carries
`depends_on :linux` unconditionally — confirmed by trying `brew install --build-from-source ntfs-3g` on
this Mac, which fails immediately with `ntfs-3g: Linux is required for this software` before any build
step runs. Every macOS NTFS *driver* (paragon-ntfs, tuxera-ntfs, the ntfstool cask) needs a closed-source
macFUSE kernel extension, explicitly out of bounds. What DOES build clean, with neither: the upstream
`ntfs-3g_ntfsprogs` source tree (`https://tuxera.com/opensource/`) configured
`--disable-ntfs-3g --enable-extras --disable-mount-helper` — `--disable-ntfs-3g` skips the FUSE mount
daemon entirely (the only piece that needs FUSE headers/macFUSE), while `mkntfs`, `ntfsinfo`, `ntfscp`,
`ntfscluster` etc. still build as plain command-line utilities that read/write an image FILE directly.
`./configure` (needing only `pkgconf`, installed via `brew install pkgconf` — a completely generic build
tool with no macFUSE/kernel involvement) and `make` succeeded outright on this host with zero patches.

Measured: `mkntfs -F -Q -L TESTVOL` on a 64 MiB image, then three real files (20–100 KiB, random
content) written in via `ntfscp` (a plain userspace copy-in tool — no mount needed). `ntfsinfo -m`
ground truth: `Cluster Size: 4096`, `Volume Size in Clusters: 16383`, `Free Clusters: 15691 (95.8%)`,
and — the fact the B2 fix now depends on — `FILE_Bitmap MFT Record Number: 6`, confirming record 6
really is `$Bitmap` on a genuine on-disk volume, not merely this reader's assumption. `AllocationMap.Read`
matched exactly: `TotalBytes` = 15,691 × 4,096 = 64,270,336, `ClusterBytes` = 4,096, `Recognised` = true.
Durable test: `tests/ForenSight.Tests/Functional/AllocationMapNtfsRealFsTests.cs` (class doc carries the
exact configure/make reproduction steps), skips cleanly when the toolchain isn't on `PATH`.

**What this does NOT close:** ntfsprogs (this build) ships no delete utility outside a FUSE-mounted
filesystem, so unlike the ext4 real-fs suite there is no populate-then-delete-half cross-check here —
only "format, then add files" is exercised. The actual Real-Host Verification Gate — a live or
Windows-VM NTFS volume, with a genuinely fragmented `$MFT` and years of real churn — remains outstanding
and is unaffected by any of the above.

### 4.13 ext4 A4 — geometry-consistency and bound hardening (2026-09-29)

Second code-review round, `AllocationMap.Ext4.cs`:
- **groupCount/clustersPerGroup consistency.** `groupCount` was computed from `blocksPerGroup`
  (block-space, matching the on-disk group descriptor table layout) while the per-group loop steps by
  `clustersPerGroup` (the unit the free map is built in). A superblock where the two disagree — not
  otherwise impossible, since both are independent attacker-controlled fields — would size the group
  table one way and walk it another. Fixed with an explicit check:
  `blocksPerGroup == clustersPerGroup << (logClusterSize - logBlockSize)`, refusing E1 otherwise. The
  `uint clustersPerGroup` is cast to `long` **before** the shift — a bare `uint << 16` truncates instead
  of producing the wide value bigalloc needs.
- **Off-by-one in the blocksCount bound.** `blocksCount > maxBlocks + 1` let a superblock declare
  exactly one block more than the surface holds, whose last group's byte range could then reach past
  `volumeOffset + volumeLength`. Changed to `blocksCount > maxBlocks` (no `+1`).
- **Bitmap block address bound.** `bitmapBlockU > maxBlocks` (the *physical surface*) was too loose —
  `maxBlocks` can exceed the filesystem's own `blocksCount` when the fs occupies only part of a larger
  image, and a bitmap pointer in that gap would reference blocks outside this filesystem entirely, even
  though they physically exist on the surface. Changed to bound against `blocksCount` instead.

All three checks verified against the real `mkfs.ext4` images in §4.10 (still pass — real-world
`blocksPerGroup`/`clustersPerGroup` ratios already satisfy the new consistency check) and the existing
hostile-geometry fixture, which per this round of review now also asserts `Recognised == false` for
every variant (not merely "did not throw"). `tests/.../AllocationMapExt4Tests.cs`, 8/8 pass.

**Known, separately-owned test failures at this snapshot (not caused by, or fixed by, this section):**
`AllocationMapTests.Finds_a_FAT_volume_inside_a_GPT_partition`,
`Finds_a_FAT_volume_inside_an_MBR_partition`, and `Finds_a_volume_inside_a_4Kn_GPT_disk` were failing
mid-session due to collector-dev A's concurrent, in-progress edit to the shared GPT/MBR dispatch in
`AllocationMap.cs` — confirmed unrelated by re-running the ext4/NTFS-only filters (23/23 green) with no
changes to that file. Left untouched per the review's explicit scope boundary; not this section's bug
to fix.
