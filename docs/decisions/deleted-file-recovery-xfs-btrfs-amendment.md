# Gateway #11 — AMENDMENT: XFS (and, next phase, Btrfs) Deleted-File Recovery

> **Status:** ✅ **APPROVED — Option B, XFS round BUILT and real-host verified.** Amends
> `docs/decisions/deleted-file-recovery.md` §6 (the Linux tier, previously ext4/jbd2-journal only).
> XFS is the default filesystem on RHEL, CentOS, Rocky and Alma — a large share of Linux servers — on
> which the ext4-only tier recovered nothing. This amendment adds `XfsDeletedCollector`, mirroring the
> proven ext4/jbd2 shape: raw block-device read → locate the internal log → walk log records → recover
> inode cores representing deletions, plus a second, independent source (the AGI unlinked-inode list) for
> files unlinked while still held open. Btrfs is the next phase and will append its own section below.
>
> **Inherits, does not re-argue:** collectors-emit-facts / analyzers-score, read-only + no-timestamp-
> mutation (Planning.md §3–4), runtime-OS-gating, elevation-gating, honest-footprint disclosure, and the
> shared `LinuxDeletedCollector` helpers (`ResolveBlockDevice`, `ReadAt`, `IsPlausibleName`, `UnixIso`,
> the footprint idiom, `WalkJournalChain`/`HasImpossibleIntermediate` for parent-chain path reconstruction).

---

## 1. Design

XFS's analogue of ext4's jbd2 journal is the **internal log** (`sb_logstart`): transactions that touch an
inode journal a native-endian copy of the kernel's in-core inode struct (the "inode core", 176 bytes for a
v3/CRC inode), so a deleted file's pre-unlink core (mode/size/timestamps/nlink=0) is recoverable the same
way the ext4 tier recovers pre-delete inode-table blocks. A second, independent recovery source is each
allocation group's **AGI unlinked-inode list** (`agi_unlinked[64]`) — inodes unlinked while still held open,
which never get their own "deletion" log record until the last reference closes.

- Superblock magic `XFSB` at device offset 0, **big-endian throughout** (unlike ext4). v5 (CRC) superblocks
  only; v4 degrades to disclosed-empty.
- Log record header magic `XLOG_HEADER_MAGIC_NUM` = `0xFEEDBABE`, framed in fixed 512-byte "log basic
  blocks" regardless of filesystem block size. Each record header saves the true first 4 bytes of up to its
  first 64 data BBs (the on-disk copy is overwritten with the record's cycle number); these must be
  restored (`UnmungeCycleData`) before interpreting the data.
- `h_fmt` (record header, always big-endian) says whether this record's **inode core log items** are a
  native-endian in-core copy (little-endian on every real host tested) or on-disk-formatted. Buffer-type
  log items (AGI/AGF/directory data blocks) are unaffected by this — they're already-disk-formatted bytes,
  always big-endian, copied verbatim.
- A deletion shows as `di_nlink == 0` with a structurally legal core; a bare `di_mode == 0` is only trusted
  alongside `nlink == 0` (verified: XFS's inode-free transaction zeroes `di_mode` to exactly 0 in the same
  transaction that zeroes nlink — never for a live inode).
- AGI unlinked list: `agi_unlinked[64]` buckets in each AG's AGI block (magic `XAGI`), cross-checked against
  the AG's own geometry (seqno/length/count/freecount) before any bucket is trusted — a bare 4-byte `XAGI`
  match without this cross-check produced a real false positive during development (wild bucket values into
  the billions).
- Directory name recovery: two on-disk layouts, both parsed. Content: XFS frees extents on unlink same as
  ext4, so this is a metadata-only tier for format-2 (extents) files; format-1 (local/inline) files may
  still carry content bytes in the captured inode blob, disclosed as a fact, not extracted.

---

## 2. Real-host findings that corrected the initial implementation

Three format facts were assumed from first principles, shipped, and then proven wrong by running against
`/dev/loop18` (a real `mkfs.xfs` v5 volume, seeded per `tools/vm-seed/seed-linux-fs-recovery.sh`) and
diffing the tool's own output against `xfs_db`'s independent decode of the same bytes. Each is exactly the
class of bug this repo has been bitten by before (a plausible-looking assumption that quietly produces
"nothing found" instead of an error) — logged here so the next filesystem tier doesn't repeat them.

### 2.1 Shortform directory entries are always big-endian, even inside a little-endian log record

The inode **core**'s scalar fields (mode/nlink/size/timestamps) are loaded into a differently-typed
in-core struct with real native-endian integer members, so when logged mid-transaction they reflect native
(little-endian, on every host tested) order — this part of the original assumption was correct and remains
unchanged. But a shortform directory's entries (`xfs_dir2_sf_entry`: namelen + offset + name + ftype +
child inode number, and the header's parent inode number) are accessed in the kernel via explicit
always-big-endian byte-array accessors, never decomposed into native integer fields. Verified against the
real volume: three consecutive shortform entries' 4-byte "inode number" fields (`00 0a 00 81`, `00 0a 00
82`, `00 0a 00 83`) only decode to the correct, real inode numbers (655489, 655490, 655491 — matching the
independently-recovered deleted inodes) when read big-endian; the little-endian reading of the same bytes
is a large, wrong number. `ParseShortformDir` has no little-endian variant as a result — it is always
big-endian, full stop.

### 2.2 The inode core and its data-fork literal area are logged as separate iovec regions

An inode log item does not log the 176-byte core immediately followed by its literal area (inline extents
or shortform directory bytes) as one contiguous blob — the data fork's literal area is a **separate xlog
iovec region**, wrapped in its own 12-byte `xlog_op_header` when written into the log. Verified on the real
host: the 12 bytes immediately after a directory inode's core decode as a plausible op_header every time
(`oh_len` equalled the inode's own `di_size`, rounded up to 4 bytes). `HarvestShortformDirNames` skips this
fixed 12-byte gap (`InodeDataForkOpHeaderGap`) before reading the literal area from a log capture. This is
a stable protocol-level constant, not an attacker-controlled length, so it is trusted the same way `Bb=512`
and the 176-byte core size already are — it is not re-validated per read.

*Not yet re-checked: `ParseInlineExtents`'s existing (pre-dating this amendment) log-capture read path
does not account for this same gap and may be misreading inline extents recovered from the log as a
result — this is a plausible explanation for why every format-2 fact recovered in the real-host run showed
`recoverable: false` with no extents. Flagged, not fixed here (out of scope for the name-recovery task this
round addressed); worth its own verification pass before extent/content recovery is trusted.*

### 2.3 Block-form directory data blocks: wrong header size, then a deeper "dirty region" caveat

Two successive bugs, both caught by diffing against `xfs_db`:

1. **Header size.** `xfs_dir3_data_hdr` (the structure that precedes entries in an `XDB3`/`XDD3`-tagged
   block) is `xfs_dir3_blk_hdr` (48 bytes: magic+crc+blkno+lsn+uuid+owner) **plus** a `bestfree[3]`
   free-space array (12 bytes) = 60, not 48. The `owner` field inside the 48-byte portion was independently
   cross-checked against the real volume: it decoded to inode 131 (`alpha`, the real owning directory) and
   the embedded UUID matched the volume's own UUID from `blkid` byte-for-byte — strong confirmation the
   struct layout itself is right.
2. **Even at the corrected offset, entries don't reliably start there.** A directory data block is a
   **buffer-type log item**, and buffer-type log items only capture a transaction's **dirty sub-regions**,
   not the whole block — the same property already documented for the AGI tier's own buffer reads
   (`WalkAgiUnlinkedLists`'s doc comment). On the real volume, the first real entry (`beta`, inode 262272)
   started 36 bytes past the corrected 60-byte header offset, with unrelated/stale bytes in between —
   because whatever transaction dirtied and logged this block didn't dirty every byte from the header
   onward. A single fixed-stride walk from a fixed header offset is therefore fundamentally unreliable for
   a log-captured (as opposed to a freshly-read, complete) data block. `ParseDataBlockEntries` was changed
   from "walk entries sequentially from offset 60" to "scan every byte position from offset 60 onward for
   a structurally plausible entry" (nonzero inode number, legal namelen, name passing `IsPlausibleName`) —
   slower, bounded to one 4 KiB block, and correct against real data where the fixed-stride version found
   nothing.

### 2.4 AGI-tier timing: a seeded "unlinked while open" case can resolve before the scan ever runs

`KEEP-10.txt` was seeded specifically to exercise the AGI unlinked-list path (unlinked via a shell subshell
holding an fd open). In practice the seed script's subshell exits (closing the fd) shortly after the
`rm -f`, so by the time a scan actually runs, the kernel has already run deferred inactivation and freed the
inode — `agi_unlinked` legitimately reads back empty (confirmed independently via
`xfs_db -c 'agi 0' -c 'print unlinked'`). This is a property of the test harness's timing, not a defect in
`WalkAgiUnlinkedLists`, which correctly reads whatever the on-disk AGI block actually contains. The file's
deletion was still recovered — coincidentally, via the ordinary internal-log inode-core scan, since the
specific journaled snapshot picked up still had its real mode/size intact (freeing hadn't overwritten it in
that particular capture).

---

## 3. Real-host verification (2026-08-23, `/dev/loop18`, 512 MB, freshly made, no background churn)

Ground truth: `/var/tmp/fsrecov/xfs-manifest.txt` — 10× `DEL-01.txt`…`DEL-10.txt` (nested 3 levels deep),
`BIG-DELETED.bin` (8 MB), a 180-character long filename, and `KEEP-10.txt` (unlinked while held open) — 13
deletions total. 9 live negative controls (`KEEP-01.txt`…`KEEP-09.txt`) never touched.

| Check | Result |
|---|---|
| Seeded deletions recovered as deleted-inode records (by count + inode-locality cross-check against `stat`) | **13 of 13** |
| Seeded deletions recovered **name-for-name** after the §2.1–2.3 fixes | **13 of 13**, including the full 180-character long name (not truncated) |
| Live negative controls (`KEEP-01`…`09`) reported as deleted | **0 of 9** |
| Structurally invalid survivors (mode 7777, negative size, 2106 timestamp) | **0** |
| Rejected candidate slots (failed mode/format/size/timestamp validation) | **0** this run (volume is small and freshly made; the validation predicate is exercised and covered by synthetic-fixture unit tests using the same fabricated-evidence shapes that bit the ext4 tier — 0xFF/0x00 fill, mode 0xF000, links_count 65535) |
| Name source breakdown | 13 via shortform (`xfs_dir2_sf`, including all 10 nested `DEL-*.txt`), 51 via block-form (`XDB3`/`XDD3`, including `BIG-DELETED.bin`, the long name, and `KEEP-10.txt` — plus incidental recovery of live files' names, harmless since only inodes already confirmed deleted get emitted as facts) |
| Path reconstruction (shortform-sourced names only) | 10 `complete_journal` (the nested `DEL-*.txt` files, full path to the superblock root inode); 3 `name_only` (block-form names carry no owning-directory reference in this build, disclosed as such) |
| `KEEP-10.txt` via the AGI unlinked list specifically | **Did not surface via AGI** (0 recovered there; independently confirmed the on-disk AGI bucket is genuinely empty — see §2.4). Recovered instead via the ordinary internal-log scan. |
| Content recovery | **Not demonstrated this round** — all 13 recovered facts show `recoverable: false` (no extents attached). Consistent with the disclosed metadata-only ceiling (XFS frees extents on unlink), but see the §2.2 open flag: the pre-existing extent-read path may share the same op-header-gap bug that was fixed for directory names, which would also explain zero extents recovered even where content might otherwise still be reachable. Unverified either way this round. |
| Verified via both `/dev/loop18` directly and the mountpoint `/var/tmp/fsrecov/mnt-xfs` (exercising `ResolveBlockDevice`) | Byte-identical `facts.json` both ways |

Full test suite: 1406/1406 passing (36 XFS-specific: superblock, inode-core validation incl. every
garbage-rejection shape that bit ext4, shortform directory parse incl. the 8-byte-inode-number width path
and truncation/embedded-NUL/zero-inode rejections, block-form directory parse, AGI plausibility, bigtime
timestamp conversion, runtime-OS/elevation gates).

---

## 4. Still open

- `ParseInlineExtents`'s log-capture path likely needs the same 12-byte op-header-gap fix as directory
  names got (§2.2) — unverified, flagged for its own pass before content/extent recovery is trusted.
- Leaf-form/node-form (B+tree-indexed) directories are not parsed — a directory that outgrew shortform
  falls back to these and its names are invisible to this build. Disclosed in the footprint log every run,
  never presented as "no name existed."
- Live-filesystem cross-reference completion for partial path chains (the ext4 tier's
  `complete_live_matched` tier) is not implemented for XFS — `name_only`/`partial` chains stop at journal
  evidence alone. Deferred, disclosed ceiling.
- External log devices (`sb_logstart == 0`) are unreachable by this single-block-device-target build; falls
  back to the AGI tier only, disclosed.

---

## btrfs — measured 2026-08-23

Built as `BtrfsDeletedCollector`, wired into `DeletedFileRecoveryModule`'s fstype dispatch. Recovery
runs off the superblock's `super_roots[4]` backup roots plus an orphaned-leaf scan for COW leftovers,
harvesting `INODE_ITEM` / `INODE_REF` / `DIR_ITEM` / `EXTENT_DATA` from generations the current tree
has moved past.

### Verified on a seeded 512 MB loop volume (ground truth in `tools/vm-seed/seed-linux-fs-recovery.sh`)

| Check | Result |
|---|---|
| Seeded deletions recovered **name-for-name** | **13 of 13**, including the 180-char long name |
| Full paths | **13 of 13**, all `complete_journal` — the INODE_REF parent chain reaches the subvolume root on tree evidence alone, with no inode-number guessing |
| Live negative controls falsely reported deleted | **0 of 9** |
| Structurally invalid survivors | **0** |
| **Content recoverable** | **12 of 13** |

### btrfs is the only Linux tier where contents actually come back

ext4 and XFS both free the extent map on unlink, so they are metadata-only. btrfs is copy-on-write:
an older generation's `EXTENT_DATA` still points at extents that are frequently still allocated.

**Proven, not asserted.** `DEL-05.txt`'s recovered extent published physical offset `105971712`;
reading the raw device there returns `FORENSIGHT-DELETED-PAYLOAD-05FORENSIGHT-DELETED-PAYLOAD-05` —
the deleted file's real bytes. `DEL-01.txt` likewise at `105906176`, matching an independent
`grep -abo` of the raw device exactly.

The one non-recoverable file is `BIG-DELETED.bin` (8 MB urandom): its chunk was reclaimed after
deletion, so `disk_bytenr` no longer translates. That is the honest outcome — reported
`recoverable: false` rather than pointing at bytes that are no longer the file's.

### Two defects found by running it, both invisible to the test suite

1. **`file_name` was never populated** — left `null` with a `// populated below` comment that was
   never written. The name was sitting in `full_path`'s leaf the whole time, so the tier looked like
   it recovered no names when it had recovered all 13. Exactly the XFS shortform lesson repeating.
2. **The published `disk_bytenr` was a raw LOGICAL address.** btrfs addresses metadata in a logical
   space; an examiner following the printed number read **zeros**. The chunk-translated physical
   offset is now published alongside it (`physical offset N`, or `physical UNRESOLVED`), and
   `recoverable` is true only when the translation actually resolves. On this volume the logical→
   physical delta was 41,943,040 (40 MiB) — no identity mapping, which is why this had to be measured.

### Verification note

An earlier btrfs run reported **0 facts and "no btrfs superblock (bad magic)"**. The collector was
correct; the loop devices had been detached between phases, so it was reading a device that no longer
existed. Re-attaching produced the 13/13 result above. A "bad magic" disclosure is worth checking
against `losetup -a` before concluding the parser is wrong.
