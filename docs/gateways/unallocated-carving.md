# Gateway #12 — Unallocated-Space Signature Carving (Lab Mode)

> **Status:** ✅ APPROVED (Option D, 2026-07-28) → 🔨 **Round 1 BUILT**. The deferred deep-recovery tier
> that Gateway #11 Option C punted to its own §0.1 review.
>
> **Round 1 BUILT** — separate Lab module `crossplatform.carving` (`CarvingModule` + `SignatureCarver`
> engine): validated header/footer + size-from-header signature carving over the target byte surface
> (~14 families: JPEG/PNG/GIF/BMP/PDF/ZIP-OOXML/GZIP/TIFF/SQLite/WAV/RAR/7z), carved bodies + SHA-256/MD5
> written only to `--output/carved/`, one neutral fact each. **Lab-Mode + opt-in (`--carve-unallocated`) +
> (raw-device) elevation gated.** Engine unit-tested (5 tests) + demo-verified end-to-end (carved an
> embedded JPEG+PNG out of a noise blob, exact sizes, through the licence gate). Entitled FULL tier; licence
> bundle regenerated. **Deferred to later rounds (the "most advanced" remainder, disclosed):**
> fragmentation-aware (bifragment gap) reconstruction, allocation-map-guided free-space-only scanning
> (NTFS `$Bitmap` / ext4 block bitmap / APFS space-manager), streaming/mmap carving of multi-hundred-GB raw
> devices (round 1 reads a capped in-memory window), and a broader signature set toward the PhotoRec ~80–120.
>
> **Amendment 2026-09-30 (operator decision):** `--carve-unallocated` now carves FREE SPACE ONLY by
> default (fails open to the full surface when the allocation map is unreadable); new `--carve-whole-disk`
> carves the whole surface and turns carving on by itself; `--carve-free-space-only` is removed.
>
> Inherits every locked pillar of Gateways #1–#11 and does not re-argue them: **collectors-emit-facts /
> analyzers-score**, **read-only + no-timestamp-mutation** (raw reads, §3–4), **runtime-OS gating** (empty
> set on the wrong platform, never throw), **elevation-gated raw volume access**, **argument-array-only
> process spawn**, **offline-first**, and **honest-footprint disclosure**. It reuses the raw-`\\.\C:`
> reader, `$Boot` geometry parsing, and data-run machinery already built in Gateway #11's
> `MftDeletedCollector`. Where carving breaks the rules that #11's triage tier honoured — **unbounded
> scan time** and **writing recovered file bodies to `--output`** — it says so explicitly and gates hard.

---

## 0. Why this is its own gateway (and not part of #11)

Gateway #11 (Option B, BUILT) recovers deleted files that still have **metadata**: a Recycle Bin/Trash
record, or an NTFS `$MFT` FILE record whose clusters aren't yet overwritten. Carving is the opposite
problem — recovering file **bodies that have no surviving metadata** (emptied bin, formatted volume,
overwritten `$MFT`) by scanning raw bytes for file **signatures** (header/footer magic). That difference
drives three properties #11 never had, each a direct tension with a locked pillar:

1. **Unbounded scan.** A signature sweep must read every unallocated byte — potentially the whole 500 GB
   disk. This fights the "500 GB in minutes" fast-triage pillar head-on. #11's `$MFT` walk is bounded by
   the MFT size (~files × 1 KB); a carve is bounded only by free-space size.
2. **It produces file bodies, not facts.** A carved JPEG is a reconstructed artifact that must be written
   somewhere. Per §3 that can ONLY be `--output`, never the target — but it means this module writes
   multi-MB/GB of recovered content, unlike every fact-only collector so far.
3. **High false-positive, filename-free, fragmentation-blind.** Header/footer carving mis-fires on
   embedded thumbnails, recovers no original names, and a fragmented file carves as garbage past its
   first fragment. This is metadata-free recovery's inherent ceiling, not a bug.

Those are exactly why Option C was deferred. Carving belongs in the **imaging/Lab tier**, `--lab`-gated,
never in the default triage path.

## 1. How tier-one tools handle unallocated carving

| Tool | On-scene triage carve? | Deep carve engine | Posture |
|---|---|---|---|
| **Magnet OUTRIDER** | ❌ **no** — defers to AXIOM | (AXIOM Process does it) | *Triage only*; carving is a lab job, deliberately not on-scene |
| **Magnet AXIOM** | — | ✅ full signature + validated carve, fragment recovery | Heavyweight lab tool |
| **KAPE** | ❌ collects artifacts, does not carve | (hand off to PhotoRec/X-Ways) | Collect-and-parse, never signature-carve |
| **FTK / EnCase / X-Ways** | ✅ (in the lab) | ✅ full unallocated + slack carve, validators | Imaging tier |
| **PhotoRec / Scalpel / Foremost** | — | ✅ reference OSS header/footer carvers (+ PhotoRec validators) | The carve engines everyone else wraps |
| **The Sleuth Kit** | — | `tsk_recover` = **metadata** recovery (that's #11), not signature carve | Reference for both tiers |

**Decisive pattern:** every *triage-class* tool (OUTRIDER, KAPE) **refuses to carve on-scene** and hands
off to a *lab-class* tool (AXIOM, FTK, X-Ways, PhotoRec). No respectable tool carves 500 GB while an
officer waits. So carving in ForenSight must be strictly `--lab`, bounded, and disclosed-slow — matching
the exact tier boundary the industry already draws.

## 2. Open-source baseline

- **PhotoRec** (GPL) — the canonical carver: ~480 signature families, header + optional footer, plus
  per-format **validators** that reject false headers (e.g. a JPEG that isn't a real JFIF/EXIF stream).
  Filesystem-agnostic; reads the raw device and ignores allocation. The gold-standard model — and the
  reason a *managed* re-implementation targets a curated subset, not all 480 formats.
- **Scalpel** (originally from Foremost) — header/footer + max-size database, indexed two-pass design for
  speed. The lean model: a flat config of `signature, header, footer, maxsize`.
- **Foremost** — the original header/footer carver; simplest reference.
- **bulk_extractor** — feature carving (emails, cards, URLs) rather than file carving; overlaps our PII
  analyzer, out of scope here.
- **NTFS `$Bitmap`** — the allocation bitmap (1 bit per cluster). Reading it lets a carver **skip
  allocated clusters** and scan only genuine free space — the single biggest way to make a carve bounded
  and fast on NTFS. `$Bitmap` is MFT record 6; we already parse MFT records and data runs in #11.

## 3. Magnet OUTRIDER cross-reference (weighted heaviest)

OUTRIDER **does not carve** — full stop. It surfaces Recycle Bin + live artifacts fast and hands deep
recovery to AXIOM. Our closest analog therefore tells us the single most important design decision here
is a **gating** decision, not an algorithm one: carving must live entirely behind `--lab`, must never run
in the default fast pass, and must be honest that it is the slow lab tier. The algorithm (header/footer +
validators) is well-trodden; the discipline (bounded, Lab-only, footprint-disclosed, writes bodies only
to `--output`) is what keeps it faithful to the ForenSight pillars OUTRIDER shares.

## 4. Architectural options

### Option A — Managed, allocation-aware, bounded carver (curated signature set) — **RECOMMENDED**
A pure-managed carver over the raw volume that:
- **Skips allocated clusters** by first reading NTFS `$Bitmap` (reusing #11's MFT/data-run reader), so it
  scans only true free space — bounding the work to free-space size, not disk size, on the highest-value OS.
- Carries a **curated built-in signature table** (~10–15 high-value families: JPEG, PNG, GIF, PDF, ZIP/
  DOCX/XLSX/PPTX, MP4/MOV, GZIP, SQLite, EML) with header + footer (or max-size cap where no footer).
- Applies a **cheap validator** per format (e.g. JPEG SOI/EOI + segment sanity; PNG IHDR/IEND; PDF
  `%PDF`/`%%EOF`; ZIP EOCD) to cut the worst false positives.
- Is **`--lab`-gated AND opt-in** (`--carve-unallocated`), **elevation-gated**, **Windows/NTFS v1 only**
  (empty set + honest disclosure elsewhere), with a **hard bound** (max total carved bytes / max files /
  optional time budget) that refuses-or-stops rather than running unbounded.
- Writes carved bodies **only to `--output`** (a `carved/` subfolder), hashes each (SHA-256/MD5), and
  emits one neutral **fact** per carved object (offset, format, size, hashes, validator result,
  `relative_path` for the report link). No scoring — the analyzer layer owns severity.
- ➕ Reuses #11 raw-read/`$Bitmap` groundwork; no new native dependency (keeps NativeAOT/offline/
  single-file pillars); allocation-aware = genuinely bounded on NTFS; matches the AXIOM/PhotoRec tier
  while honouring every pillar; validators keep FP tolerable.
- ➖ Curated signature subset (not PhotoRec's 480); NTFS-only in v1 (ext4/APFS/FAT free-space maps are a
  later add); fragmented files recover only their first fragment (documented ceiling).

### Option B — Option A **+ full-device sweep + fragmentation/validator depth** (PhotoRec-class)
Adds a whole-raw-device mode (ignore allocation — also hits slack space and partially-overwritten MFT
regions), richer validators, and first-fragment-gap fragmentation heuristics.
- ➕ Recovers more (slack, non-NTFS, some fragmented files); closer to AXIOM/PhotoRec completeness.
- ➖ Truly unbounded (full disk), much heavier, higher FP; fragmentation handling is a research-grade
  effort. Better as a **later rider on Option A** once the bounded core is proven, not the v1 scope.

### Option C — Vendor PhotoRec as a sidecar CLI (orchestration, like AVML/tesseract)
Embed/side-load the PhotoRec binary and drive it with an argument array, parsing its recovered output.
- ➕ Instant access to PhotoRec's 480 validated signatures + fragmentation maturity; no carve algorithm
  to write.
- ➖ **GPL** binary shipped alongside the product (licensing/distribution friction vs. our permissive
  stack); a large external native dep per-OS fighting the single-file/self-contained pillar; output-dir
  parsing + footprint disclosure of a spawned third-party process; less control over the bounded-scan
  discipline that is the whole point of gating this. Process-isolation precedent exists (YARA, tesseract,
  AVML), but those are small/permissive; PhotoRec is neither.

## 5. Recommendation — REVISED 2026-07-28 (user directive: final build, most advanced method)

The user has designated this the **final build** and rejected the bounded curated Option A as not the
best. So the recommendation is upgraded to the **most advanced achievable** carve — **Option D below**, a
superset of Option B that treats Option A's discipline (allocation-awareness, hashing, facts, `--output`
only) as the *baseline*, then adds the full deep-recovery capability the FTK/AXIOM/PhotoRec tier is known
for. Option C (vendor PhotoRec) remains rejected on GPL + single-file/offline friction, but its **feature
bar** (broad validated signatures, fragment recovery) is the target Option D must meet natively.

### Option D — Full managed deep carver (the flagship) — **RECOMMENDED**
Everything in Option A, plus:
- **Full recovery surface, not just free space:** unallocated clusters **and** file slack **and**
  volume slack. Allocation-awareness (NTFS `$Bitmap`, ext4 block bitmap, APFS space-manager) is used to
  *label* where a hit came from (allocated/unallocated/slack) and to *prioritise*, not to skip — so
  nothing is missed, but the fast free-space-first pass still comes first.
- **Broad validated signature set (PhotoRec-class, ~80–120+ families to start, extensible):** images
  (JPEG/PNG/GIF/BMP/TIFF/HEIC), video/audio (MP4/MOV/AVI/MKV/MP3/WAV), docs (PDF/OOXML/legacy-OLE/RTF),
  archives (ZIP/RAR/7z/GZIP/TAR), databases (SQLite/EDB), email (EML/PST/OST), each with a **format
  validator** (structural sanity, not just magic bytes) to keep false positives low.
- **Fragmentation-aware reconstruction:** validator-guided **bifragment gap carving** (SmartCarving-class)
  — when a header's validator fails at the naive contiguous end, search candidate gaps and re-validate,
  so fragmented files recover as more than their first fragment. This is the single biggest capability
  jump over header/footer carving and the reason Option A was "not the best."
- **Multi-filesystem + FS-agnostic fallback:** NTFS / ext4 / APFS / FAT/exFAT allocation maps where we can
  read them; a pure allocation-blind whole-device sweep everywhere else — so it **runs on Windows, macOS,
  and Linux** (directly complementing the §6 request: carving is how mac/Linux recover deleted bodies when
  metadata/journal/snapshot is gone). Encrypted-volume ceiling (FileVault/BitLocker-locked) disclosed, not
  faked.
- **Still Lab-gated + opt-in + elevation-gated + footprint-disclosed**, carved bodies + hashes to
  `--output/carved/` only, neutral facts per object (offset, source region, format, validator verdict,
  fragmentation state, size, hashes, relative path). "Advanced" changes the *capability*, never the
  read-only/Lab-only/disclosure pillars.
- ➕ The genuine AXIOM/PhotoRec-tier deep recovery, fully managed (no GPL binary, keeps NativeAOT/offline/
  single-file), works on all three OSes, recovers fragmented files, validated to control FP.
- ➖ **Large, multi-round build** — the validated-signature library and especially fragment reconstruction
  are the heavy parts; honest realism is this is the biggest single module in the tool and will land in
  staged rounds (signatures+validators first, fragmentation second, non-NTFS maps third), not one commit.

**Open questions to lock before code (Q1–Q5):**
1. **Signature breadth for round 1** — start with the ~80–120 PhotoRec-common families, or a specific
   casework-driven priority list (which formats matter most)?
2. **Fragmentation** — bifragment gap carving in the first build (heavier, more advanced) vs. header/footer
   +validators first with fragmentation as round 2? (User directive leans "most advanced" → round 1.)
3. **Scan surface** — free-space-first then slack then allocated (full, recommended for "most advanced"), or
   is any surface out of scope?
4. **Bound policy** — for a *final/advanced* build, prefer a full run with progress + resumability over a
   hard cap? Or still a configurable ceiling with an honest "truncated" disclosure?
5. **Filesystem order** — NTFS + ext4 + APFS allocation maps all in scope, with FAT/exFAT + allocation-blind
   fallback for the rest? Build order?

---

> Please review this structural gap analysis and blueprint comparison. Once you approve or modify these requirements, I will provide the step-by-step C# architecture plan and execution blocks to build this module from scratch.

---

## Amendment — precision overhaul (2026-10, no new artifact family)

Approved plan: `docs/PLAN-CARVING-PRECISION.md` §4. Changes filtering, validation and schema only. Signature hits are now
candidates that pass a full structural validator (TIFF/RAR/progressive JPEG dropped with disclosure); headers are probed at
cluster starts; output on the evidence device is REFUSED; relevance/known-good/duplicate drops happen before anything is
written; an encrypted or zeroed surface yields a disclosed verdict; a deleted NTFS record's name is merged onto the carve.
Output sub-artifacts: `Recovered Pictures|Documents|Archives|Databases|Media` + `Carving Summary`. The gzip rotated-log
relevance rule was NOT added: it is gated on a real-host measurement (plan §4.6 step 1) that has not been run.
