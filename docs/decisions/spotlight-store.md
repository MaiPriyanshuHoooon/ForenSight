# Gateway #22 — Spotlight store (`.Spotlight-V100`) — macOS (M3)

**Status:** APPROVED by the user 2026-08-23 (blanket gateway approval for the macOS priority-build
run). This document is therefore not a request for approval — it is the **format spec the parser is
built against**, derived from real bytes on a real host, plus the ceilings that must be disclosed.

**Scope:** `PRIORITY-BUILD.md` M3. Read Apple's metadata index and emit facts about files it has
records for — including `kMDItemWhereFroms` (download provenance) and **records of files that are no
longer on the volume**.

**Inherits, does not re-argue:** collectors-emit-facts-only, read-only + no-timestamp-mutation
(Planning.md §3–4), runtime OS gating, no hardcoded absolute paths, honest footprint disclosure,
`elevated-only` (memory: no unelevated tier is built), `no module redundancy`.

---

## 1. Where the store actually is — measured, not cited

Verified on the dev host (macOS **26.2**, build 25C56, SIP enabled, Apple Silicon) on 2026-08-23:

| Path | Result |
|---|---|
| `/.Spotlight-V100` | **`No such file or directory`** |
| `/System/Volumes/Data/.Spotlight-V100` | exists, `Permission denied` unelevated |

This is the CLAUDE.md System/Data-volume split again, and it is the exact failure mode
`FsEventsCollector` shipped with: a collector rooted at `/.Spotlight-V100` returns a permanent,
silent, *legitimate-looking* zero on every Catalina+ Mac. **The volume store is on the Data volume
and is not firmlinked to `/`.** The collector must resolve the volume holding the target rather than
assume `/`, the same way `MacDeletedCollector.ResolveTargetAsync` already does.

Per-volume layout:

```
<volume>/.Spotlight-V100/Store-V2/<store-UUID>/
    store.db  .store.db          the metadata records (this is the artifact)
    dbStr-1.map.{header,data,offsets,buckets}   attribute-name table
    dbStr-2.map.*                               category (UTI/string) table
    dbStr-3..6.map.*                            index side tables (not parsed)
    live.N.index*                               inverted term index (not parsed)
```

A second, **root-free** instance of the identical format exists per user at
`~/Library/Metadata/CoreSpotlight/<protection-class>/index.spotlightV3/`. It indexes app-donated
CoreSpotlight items rather than files, but it is byte-format identical, and it is what every format
claim below was derived against, since it needs no elevation to read.

## 2. Container format — derived from real bytes, 2026-08-23

Every number below was read out of a real 1,429,504-byte `store.db`, not from a published writeup.

**File header — `0x1000` bytes.**

```
0x00  '8tsd'   magic (ASCII, as stored)
0x24  uint32   header size          measured 0x1000
0x28  uint32   first block size     measured 0x4000
0x2C  uint32   block size           measured 0x4000
```

**Blocks** follow the header back to back. Two signatures occur:

- `1mbd` — one map block, holds the block directory. **Not required**: the blocks are contiguous and
  self-describing, so the parser walks them linearly and never depends on this table's layout.
- `2pbd` — a data block.

```
+0x00  '2pbd'
+0x04  uint32   physical block size (0x4000)
+0x08  uint32   bytes used in this block
+0x0C  uint32   block type/flags   (observed 0x1009, 0x5009)
+0x10  uint32   logical size
+0x14  4 bytes  compression magic
```

**Compression is Apple-framed LZ4, not LZVN.** This was the one live trap in this format: the frame
magic is `bv41`, which the DFIR literature routinely calls LZVN. It is not. Brute-forcing every
`libcompression` algorithm id against a real block settled it — `COMPRESSION_LZ4_RAW` (0x101)
decodes the payload to exactly the declared 8,296 bytes; the LZVN path returns 0. Had this been
taken on trust the parser would have produced *nothing* while looking like an empty index.

```
+0x14  'bv41'   -> +0x18 uint32 decompressed size, +0x1C uint32 compressed size,
                   +0x20 raw LZ4 block, then a 'bv4$' end marker
+0x14  'bv4-'   -> +0x18 uint32 size, then that many stored (uncompressed) bytes
```

**Consequence for the build:** decompression is `K4os.Compression.LZ4`, which this repo **already
depends on** (added for journald in L1). Pure managed, no native asset, no P/Invoke to
`libcompression`, works in NativeAOT, and keeps the parser testable off-macOS. No new dependency.

## 3. Record and table encoding

**Varints.** Spotlight's own big-endian variable-length integer: the count of leading 1-bits in the
first byte gives the number of *extra* bytes, and the remaining low bits of the first byte are the
high bits of the value. `0xFF` means 8 following bytes. Verified against real record ids.

**Records** are packed into the decompressed block: `uint32 length`, then `varint item id`, then a
flag byte, then `varint parent id`, then `varint last-updated date`, then a run of
`(varint property-id delta, value)` pairs.

**Attribute table — `dbStr-1.map.*`.** `offsets` is a `uint32[]` indexed by property id giving a
byte offset into `data`. Each entry is:

```
[uint8 entry length][uint8 value type][uint8 flags][NUL-terminated attribute name]
```

`next = offset + 1 + length`. Confirmed by walking it: id 1 → offset 0x02, id 2 → offset 0x16, and
each entry's declared length lands exactly on the next. Real names read out of the live table
include `kMDItemWhereFroms`, `_kMDItemFileName`, `kMDItemContentType`, `kMDItemDisplayName`,
`kMDItemKind`, `kMDItemAttributeChangeDate`, `_kMDItemBundleID`, `_kMDItemOwnerUserID`.

**Category table — `dbStr-2.map.*`.** Same offsets mechanism, simpler entry: `[uint8 length][NUL-
terminated string]`. Holds the interned strings (UTIs such as `public.message`,
`com.apple.mail.emlx`) that typed property values reference by index.

**Value types** observed on the attribute table's own type byte: `0x02` small int, `0x06`/`0x07`
varint numbers, `0x08`/`0x09` floats, `0x0B` string, `0x0C` date (Mac absolute, reuse
`BrowserSqliteAcquisition.FromMacAbsoluteTime`), `0x0E` binary/plist blob, `0x0F` index into the
category table. The `0x02` bit of the flags byte marks a multi-value property.

**Fault isolation:** an unknown value type, an out-of-range property id, or a short read skips that
one property; a malformed record skips that record; a block that fails to decompress skips that
block. None of the three aborts the collector. This matches every other byte parser here.

## 4. Path reconstruction

A record's item id is its **inode** and its parent id is its parent directory's inode, so a full
path is the parent chain plus each record's `_kMDItemFileName` — structurally identical to the ext4
reconstruction already built in `LinuxDeletedCollector`. A chain that does not terminate at the
volume root yields a **partial** path, reported as partial, never as a fabricated absolute path.

## 5. The forensic payload — and the honest ceiling on "deleted"

The store keeps records after a file is unlinked, so a record whose path no longer resolves is
evidence the file existed. That claim has to be made carefully:

- Liveness is decided with `MacDeletedCollector.CheckLiveness`, which distinguishes **provably
  absent** from **could not look** (`File.Exists` collapses `EACCES`/`ELOOP`/`EIO` into the same
  `false` — the fabrication bug already fixed once in this codebase). Only a proven absence may be
  called gone; anything undeterminable is counted and disclosed, never emitted as a deletion.
- The index is **not a deletion log**. A missing path can also mean the file moved, the volume it
  lived on is not mounted, or the record is stale. The fact carries the evidence, and the
  disclosure says what the index can and cannot support.
- Spotlight indexes only what it was allowed to index: `.noindex` trees, excluded volumes, and
  paths added to Spotlight Privacy never had a record, so **absence proves nothing**.

## 6. Where it slots — Lab tier, no new module id

`MacArtifactsLabModule` (`macos.artifacts.lab`) already names Spotlight as the slot a future tier
would take, beside `FsEventsCollector`. The Spotlight collector goes there as a second sub-collector.

This is deliberate and has two consequences worth stating. First, a whole-volume store parse is a
heavy deep-parse, exactly the class this codebase already keeps out of the default fast triage pass
(`--lab` only), so there is **no Live Triage Spotlight tier** — matching the established
module-id-level Live/Lab boundary rather than inventing a third shape. Second, reusing an existing
registered module id means **no new entitlement row**, which is the defect that made L4's first run
return zero facts: an unentitled module is indistinguishable from an empty one.

Bounded by a record cap and a wall-clock budget, both disclosed by number whenever either is hit.

## 7. Footprint

Normal file-API reads of `store.db`, `.store.db` and the `dbStr-*.map.*` files, which updates those
files' own `atime` — disclosed by path, exactly like every other Gateway #15 macOS read. Nothing is
written, no child process is spawned, and the indexed files themselves are never opened, so their
timestamps are untouched.

## 8. Ceilings to disclose by name

1. Unelevated, the volume store is unreadable — the run is disclosed as *denied*, never as empty.
2. The store is a **cache**: entries are evicted, and `mdutil -E` erases it outright.
3. Encrypted/locked volumes yield nothing; FileVault at rest is not defeated here.
4. `store.db` and `.store.db` are two generations of the same index; both are read and each fact
   records which file it came from.
