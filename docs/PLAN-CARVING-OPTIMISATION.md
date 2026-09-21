# PLAN — carving optimisation (NOT STARTED, deferred by the operator 2026-09-22)

**Read this whole file before writing carving code.** It exists because a proposal arrived that is
mostly right, and whose single load-bearing premise is **measurably false on our own host**. Acting
on the premise instead of the measurement would optimise the wrong thing.

Status: **planning only.** No code has been written for any item here. The operator deferred this to
do the macOS noise programme first.

---

## 0. The measurement everything here has to respect

Real Windows 11 host, 256,060,514,304-byte volume, run W24 (2026-09-21), **after** the
`W-CARVE-BUDGET` fix landed. `crossplatform.carving --carve-unallocated`, 8.9 minutes.

- **42,430 objects carved, 3.54 GiB total**
- **Surface swept: 3.16%** — the run ended on the carver's 5 GiB byte budget
- 7,584 unvalidated carves totalling **397,920,000,000 bytes** were dropped before a byte was written

### Size distribution of what was carved

| threshold | objects under it | share of objects | share of BYTES |
|---|---:|---:|---:|
| < 1 KB | 18,653 | 44.0% | **0.2%** |
| < 4 KB | 30,798 | 72.6% | **0.9%** |
| < 10 KB | 35,495 | 83.7% | 1.6% |
| < 20 KB | 37,770 | 89.0% | 2.5% |
| < 50 KB | 40,764 | **96.1%** | **5.0%** |
| < 100 KB | 41,471 | 97.7% | 6.3% |

### Where the BYTES actually are

| format | objects | median | total bytes |
|---|---:|---:|---:|
| PNG image | 34,831 | 1,050 B | 255 MB |
| JPEG image | 4,049 | 8,269 B | 170 MB |
| GIF image | 1,731 | 165 B | 3.9 MB |
| **Bitmap image** | **636** | 31,968 B | **1,385 MB** |
| **SQLite database** | **741** | 40,960 B | **1,151 MB** |
| **ZIP/OOXML archive** | **373** | 23,617 B | **735 MB** |
| PDF document | 26 | 222,308 B | 102 MB |

---

## 1. THE PREMISE CORRECTION — read this before anything else

> The proposal says: *"raw full-surface carving hits our 5 GiB safety budget at ~3% disk coverage
> **due to thousands of tiny browser cache files, thumbnails, and active OS assets filling the budget
> early**."*

**The first half is right and the causal claim is wrong.** Coverage really is 3.16%, and the budget
really is what ends the run. But the tiny files are **not** what spends it:

- The 30,798 objects under 4 KB hold **0.9% of the carved bytes**.
- **1,750 objects — Bitmap, SQLite and ZIP, 4.1% of the count — hold 3.27 GB, 92% of the total.**

So a minimum-size filter, which the proposal puts forward as the fix for budget exhaustion,
**removes 72.6% of the rows and recovers under 1% of the budget.** It would not move coverage from
3.16% in any meaningful way.

**What this means for sequencing:** the min-size filter is still worth building — it is the single
biggest *noise* win available on this artifact and it protects the 50,000-object cap — but it must be
justified as a **noise and object-cap** measure, not as the coverage fix. The coverage fix is item 2
or item 4 below.

### ~~Why BMP is the top byte consumer — "probably a defect"~~ — CHECKED, AND THAT HYPOTHESIS IS WRONG

An earlier draft of this file guessed that BMP's length was being guessed to the format cap, the way
GZIP's was in the `W-CARVE-BUDGET` bug, and called it the most valuable thing to check. **It was
checked. There is no defect.**

Read the signature table in `SignatureCarver.DefaultSignatures()`:

- **BMP already reads `bfSize`** — the `u32` file size at offset 2 of `BITMAPFILEHEADER` — via
  `LengthFromHeader`, with a `>= 54` validator.
- **SQLite already computes `page_size` (u16 @16 BE) × `page_count` (u32 @28 BE)** via `SqliteLength`.
- **ZIP already terminates on the EOCD footer**, including the 18-byte trailer fix from the 12-Sep
  real-host carve.

And the W24 data agrees, decisively:

| format | objects | **at the format cap** | validated | p50 | max |
|---|---:|---:|---|---:|---:|
| Bitmap image | 636 | **0** of 636 | 636 true | 31,968 | 18,958,352 |
| SQLite database | 741 | **0** of 741 | 741 true | 40,960 | 223,412,224 |
| ZIP/OOXML archive | 373 | **0** of 373 | 373 true | 23,617 | 114,245,182 |

**Not one object in any of the three hit its cap.** Their lengths are determined, not guessed. An
18.9 MB bitmap is what an uncompressed ~2800×2250×24bpp image actually weighs; a 223 MB SQLite file
is a real database. 190 BMPs over 1 MB hold 1.35 GB between them, and they are genuine.

**So 92% of the budget is spent on large, valid, correctly-measured objects. That is carving working,
not carving failing.** There is no bug here to fix, and building a "strict BMP boundary" parser would
be writing a second implementation of a correct one.

---

## 1a. WHAT THE 3.16% ACTUALLY MEANS, now that the defect hypothesis is dead

Two independent limits, and neither is a bug:

1. **The 5 GiB budget is small relative to the disk.** A 256 GB volume in ordinary use contains far
   more than 5 GiB of carvable objects. Stopping at 3.16% is the budget doing exactly its job.
2. **Throughput, which no budget change fixes.** W24 swept 8,092,292,720 bytes in 8.9 minutes —
   **~15 MB/s**, because the pass also writes 3.5 GiB of output and SHA-256s every object. At that
   rate a full 256 GB surface is **roughly 4.7 hours**, budget or no budget.

**Therefore full-surface carving of a modern disk is inherently an hours-long operation**, and no
amount of filtering changes that by an order of magnitude. This is the fact that should drive the
decision, and it is a POLICY question for the operator, not an engineering one:

| option | coverage | cost | note |
|---|---|---|---|
| **A. Raise `MaxTotalBytes`** | proportional | disk + hours | does not fix throughput; 256 GB ≈ 4.7 h |
| **B. `--carve-types`** | proportional and immediate | none | dropping Bitmap+ZIP frees 60% of the budget for 1,009 objects |
| **C. Unallocated-only** | large — skips allocated clusters entirely | blocked on the allocation map | conflicts with the recorded slack decision; see §2 |
| **D. Accept ~3% + disclose** | 3.16% | zero | **what ships today**, and the disclosure is now honest |

**Recommendation: B now, C after the map lands, and be explicit that carving is a Lab-mode-shaped
operation, not a Live Triage one.** On-scene, the `$MFT`-based deleted-file tier recovers named,
dated, path-resolved deletions in minutes; carving is the slow, name-less, last-resort tier. That
division is worth stating in the product, because an operator who expects full-surface carving to
finish on-scene will be disappointed by physics, not by a defect.

## 2. Unallocated-space prioritisation — RIGHT GOAL, BLOCKED, AND IT CONFLICTS WITH A RECORDED DECISION

This is the real coverage fix. It is also the largest piece of work here and it is **not a new idea**:

- `--carve-free-space-only` **already exists as a CLI flag**.
- It is a **NO-OP on NTFS, ext4 and APFS**: `AllocationMap` recognises FAT16/FAT32/exFAT only and
  fails open to the full surface. Logged as **R3-7**, still open — and R3-7's own point is that an
  operator who passes the flag is **not told their flag did nothing**. Fix that disclosure first; it
  is an hour of work and it is honest today rather than after the map lands.
- `docs/PLAN-ALLOCATION-MAP-NTFS-EXT4.md` is **NOT STARTED**. That is the prerequisite.

**The conflict, and it must go back to the operator rather than be resolved in code.** The proposal
asks for unallocated-only **by default**. `PLAN-ALLOCATION-MAP-NTFS-EXT4.md` explicitly **rejects**
that default, because restricting to free extents never scans:

- **file slack** — the tail of a live file's last cluster, allocated by definition, and frequently decisive
- **volume slack**
- **partially-overwritten allocated regions**

Both positions are defensible. They cannot both be the default. **Do not quietly flip it.** Measured
input for that decision, from L11 on the Linux VM: on a 64 MB FAT32 loopback, free-space-only read
94.8% of the surface as free, skipped the allocated 5.2%, and recovered **all 8 planted PDFs with
identical SHA-256** — zero recall loss *on a surface it recognises*. That is evidence the mode works;
it is not evidence that slack does not matter.

---

## 3. Configurable size thresholds — BUILD THIS, but for the right reason

Cheap, safe, and the biggest noise win on the artifact. **34,831 of 42,430 objects are PNGs with a
median of 1,050 bytes** — UI icons, sprites and tracking pixels out of browser caches. GIF's median
is 165 bytes.

Design notes:

- The filter must run **inside `SignatureCarver`, at the point the length is determined**, so a
  rejected candidate is never written, never hashed, and never billed — exactly the discipline
  `W-CARVE-BUDGET` established. A filter applied in `CarvingModule` after the hit is yielded would
  still pay the I/O.
- **Per-format, not global.** 50 KB is right for PNG/GIF/BMP and wrong for SQLite (a 4 KB page-1
  fragment can still identify a database) and for PDF.
- Suggested defaults from the table above: images 20 KB (removes 89% of objects, costs 2.5% of
  bytes), everything else unfiltered. `--carve-min-size` overrides globally.
- **Disclose the count and the threshold per format**, and state the ceiling in terms: a deliberately
  small planted file — a stub, a key, a note — is below the threshold and will not be recovered.
  That is a real cost and the operator must be able to turn it off.

---

## 4. Parser ordering and browser-cache exclusion — HALF OF THIS IS IMPOSSIBLE AS WRITTEN

**The ordering half is already true.** `ScanRunner` runs all collectors before any analyzer, and
Chrome cache + Firefox `cache2` are collector work (`ChromiumBrowserCollector.ReadCacheMetadata`,
`FirefoxBrowserCollector.ReadCache2Metadata` — the latter built 2026-09-21, W-FINDING-5). Nothing to
change.

**The exclusion half cannot be done without item 2.** Carving is **filesystem-blind by construction**
— it reads raw sectors off `\\?\Volume{…}` and has no notion of a path. "Exclude known browser cache
paths" therefore *requires* the allocation/extent map from item 2 first. It is not an independent
item; it is a consequence of one.

**And it should be resisted even then.** Deleted browser cache content is evidence — it is the
strongest remaining trace of browsing after a history wipe, which is the entire argument that
justified building the `cache2` reader. Excluding those clusters from carving would discard exactly
the material the recall track just spent a session recovering. If it is done at all, exclude only
**currently allocated** cache extents, never the free space those caches previously occupied.

---

## 5. Targeted signature selection — BUILD THIS, and it is the cheap coverage lever

`--carve-types jpg,pdf,docx,sqlite`. Small, obvious, no new concepts, and **measurably the fastest
route to more coverage**: dropping Bitmap alone removes 1,385 MB of the 3.54 GB budget, which is
roughly 39% of it, for 636 objects. Bitmap + ZIP is 2.1 GB — **60% of the budget for 1,009 objects.**

That is the honest trade the operator should be shown: restricting formats buys coverage directly and
proportionally, and costs exactly the formats that were excluded.

Implementation is a filter on `SignatureCarver.DefaultSignatures()` at the call site in
`CarvingModule`. Disclose the selected set **and the omitted set by name** in the footprint, so a
clean result is never read as "no such files existed".

---

## 6. Known-hash / NSRL filtering — DEPENDS ON UNMEASURED WORK, DO IT LAST

Sound in principle and the machinery exists (`HashMatcher`, `HashSetStore`, `BloomFilter`). Two
blockers:

1. **`M1` has never been measured on any OS** — "measure what the 2.33 GB NSRL known-good hashset
   actually suppresses" is still open in `NOISE-PROGRAMME-PHASES.md`. Building a filter on an input
   whose effect nobody has measured is how rules that remove zero get shipped.
2. **It saves report noise, not budget** — unless the hash is computed from the stream *before* the
   write, which is possible and is what should be built. If it is done after writing, it has no
   effect on the 3.16% coverage problem at all.

Also note the interaction with item 3: if the min-size filter lands first, most of what NSRL would
have caught (OS icons, app assets — small PNGs) is already gone, and NSRL's marginal value here drops
sharply. **Measure item 3's effect before sizing this one.**

---

## 7. Recommended order

| # | item | why here |
|---|---|---|
| 1 | ~~Check BMP/SQLite length determination~~ | **DONE — no defect. All three formats already determine length; 0 of 1,750 objects hit a cap.** |
| 2 | **R3-7 — disclose that `--carve-free-space-only` did nothing** | Honest today, an hour's work, no dependencies |
| 3 | **`--carve-types`** | Cheapest real coverage lever; 60% of the budget for 1,009 objects |
| 4 | **Per-format min-size, filtering inside the carver** | Biggest noise win; 89% of rows for 2.5% of bytes |
| 4a | **Say plainly that carving is Lab-shaped** | 15 MB/s measured; a 256 GB surface is ~4.7 h whatever the budget |
| 5 | **Allocation map for NTFS/ext4/APFS** | The real coverage fix — but settle the default-vs-slack question with the operator FIRST |
| 6 | **Browser-cache extent exclusion** | Only after 5, and only for ALLOCATED extents |
| 7 | **NSRL filtering** | After M1 measures it, and after 4 shows what is left |

## 7a. R3-6 — keep the analyzer, tighten the corroboration

Measured on W24: **217 names recovered, of which 198 were ForenSight's own previously-carved output**
from earlier runs' `carved/` folders, leaving **19 genuine** — and several of those share an
implausibly identical carved size (`Winter.jpg`, `Graffiti.jpg` and `oteljs.js` all at 36,011 bytes),
which means the four corroboration tests still admit wrong matches.

Keep it: it costs nothing at scan time and its 253 refusals are honest. But before it is ever cited
as a recall feature it needs (a) a **structural** corroboration step — confirm the carved bytes
actually parse as the format the record's name implies — and (b) a run on a host ForenSight has never
carved onto, so self-contamination cannot inflate the result. Both are open.

## 8. Non-negotiables for whoever builds this

- Every new filter is **disclosed with its count, per format, every run** — including zero
  (CLAUDE.md §2a). A rule that removes nothing on a real sweep is a release-gate item.
- Every threshold and format set gets its **ceiling stated in the footprint**: what a clean result
  does *not* prove.
- **Real-Host Verification Gate applies.** A carving change that returns fewer objects is
  indistinguishable from a broken carver. Re-run W24's shape and compare against
  `docs/ANALYSIS-WINDOWS-NOISE-R3.md`'s recorded numbers.
- Do not change what the budget is billed for without re-reading `W-CARVE-BUDGET` in
  `ANALYSIS-WINDOWS-NOISE-R3.md`. That bug cost the tool 99.94% of its carve surface and disclosed
  nothing.
