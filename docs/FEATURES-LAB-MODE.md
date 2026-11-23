# ForenSight — Lab Mode feature reference

**Lab Mode is the heavy tier.** It is meant to run later, at headquarters, against an image or a
seized machine that is no longer on-scene — not standing in a doorway with a warrant.

Enabled with `--lab` / `-l`, or the Lab template in the GUI.

For the on-scene tier, see [FEATURES-LIVE-TRIAGE.md](FEATURES-LIVE-TRIAGE.md). **This document
covers only what Lab Mode adds.** Every Live Triage module still runs, unchanged, underneath it.

---

## Table of contents

- [The Live/Lab boundary](#the-livelab-boundary)
- [Double-gating: why `--lab` alone is not enough](#double-gating-why---lab-alone-is-not-enough)
- **Lab-only modules**
  - [1. Document Text — `crossplatform.contentextraction`](#1-document-text--crossplatformcontentextraction)
  - [2. Carved Files — `crossplatform.carving`](#2-carved-files--crossplatformcarving)
  - [3. Windows Lab — `windows.artifacts.lab`](#3-windows-lab--windowsartifactslab)
  - [4. Event Lab — `windows.eventlogs.lab`](#4-event-lab--windowseventlogslab)
  - [5. macOS Lab — `macos.artifacts.lab`](#5-macos-lab--macosartifactslab)
  - [6. Linux Lab — `linux.artifacts.lab`](#6-linux-lab--linuxartifactslab)
- **Lab-gated tiers inside Live modules**
  - [7. Deleted History (Recovered) — `crossplatform.browser`](#7-deleted-history-recovered--crossplatformbrowser)
  - [8. Wallet deep parse — `crossplatform.filecategory`](#8-wallet-deep-parse--crossplatformfilecategory)
  - [9. YARA — `analyzers.keywordhash`](#9-yara--analyzerskeywordhash)
  - [10. Catalog override — `crossplatform.filecategory`](#10-catalog-override--crossplatformfilecategory)
- [11. Persistent search index — `--export-index`](#11-persistent-search-index----export-index)
- [How Lab modules combine](#how-lab-modules-combine)
- [Measured on the sample corpus](#measured-on-the-sample-corpus)

---

## The Live/Lab boundary

Lab Mode is not "the same scan, slower". It changes what the tool is *willing to touch*.

| | Live Triage | Lab Mode |
|---|---|---|
| **Where** | On-scene, machine in front of you | At HQ, image or seized machine |
| **Budget** | Minutes | Hours |
| **File bodies** | Metadata, headers, bounded samples | Full parsing, OCR, decompression |
| **Deleted data** | Surviving metadata (Trash, `$MFT` entries) | Carving raw bytes with no metadata at all |
| **Databases** | Live records | Freelists, WAL frames, rollback journals |
| **Persistence** | Report + facts only | Optional encrypted full-text index at rest |
| **Question** | "What kind of machine is this, and what is happening now?" | "What is actually in it?" |

Two design consequences follow, and both are deliberate:

**Lab Mode still runs everything Live Triage runs.** It is additive. A Lab report is a superset.

**Lab modules are separate registry entries, not Lab-gated tiers bolted onto Live modules** — hence
`windows.artifacts` *and* `windows.artifacts.lab` as two ids. This keeps the STANDARD-vs-FULL licence
boundary at the module-id level rather than behind per-fact tier checks scattered through the code.

---

## Double-gating: why `--lab` alone is not enough

The heaviest and most invasive capabilities require **two** switches:

| Capability | Gate 1 | Gate 2 |
|---|---|---|
| Document + OCR extraction | `--lab` | `--content-extraction` |
| Carving (free space) | `--lab` | `--carve-unallocated` |
| Carving (whole disk) | `--lab` | `--carve-whole-disk` (turns carving on by itself) |
| Persistent search index | `--lab` | `--export-index` + a key mode |
| FileVault snapshot mount | — | `--recover-filevault-snapshots` |
| RAM capture | — | `--capture-ram` |
| BitLocker recovery key | — | `--bitlocker-recovery-key` |

The reason is that `--lab` is a *mode*, and an operator sets it once for a whole class of work. It
must not silently imply "and also OCR every image on this disk", "and also write a database of
evidence content to disk", or "and also mount a snapshot". Each of those is a separate decision with
separate consequences, so each takes a separate, explicit flag.

---

## 1. Document Text — `crossplatform.contentextraction`

> Gateway Review #9 · `docs/gateways/doc-ocr-content-extraction.md` · **`--lab` + `--content-extraction`** · every OS

**Sub-artifact:** `Document Content`

### In plain language

Reads what documents actually *say*. Live Triage can tell you a file called `ledger.xlsx` exists;
this reads the numbers in it. It also runs OCR, so a photographed page or a scanned PDF — an image
with no text layer at all — becomes searchable text.

This is the module that turns "there are 40,000 files" into "three of them mention the account
number you are looking for".

### Technically

**The one module that genuinely walks `--target`.** File Category never reads `--target` (it walks
catalog locations), so this module does its own targeted, bounded-depth, extension-filtered walk.

It emits **facts only** — no scoring, no severity. That is what makes it powerful with zero
analyzer changes: `analyzers.keywordhash` already iterates every string field of every fact, so the
moment a `text_content` field exists, keyword, regex and PII matching reach document *contents* for
free.

### Formats

| Family | Extensions |
|---|---|
| PDF | `.pdf` |
| Office Open XML | `.docx .dotx .docm .xlsx .xlsm .xltx .pptx .pptm` |
| Legacy OLE2/CFB | `.doc .dot .xls .xlt .ppt .pps` |
| Rich text | `.rtf` |
| Plain text | `.txt .csv .log .ini .cfg .conf .json .xml .md` |
| Email | `.eml` (RFC 5322), `.msg` (Outlook CFB) |
| Images → OCR | `.png .jpg .jpeg .tif .tiff .bmp` |

### Logic and algorithm

1. **Bounded walk** of `--target`, filtered by extension before any file is opened.
2. **Format dispatch** by extension, then by container validation — a `.doc` that is not a valid
   OLE2 file is skipped with a footprint entry naming the exception, not a crash. *(Observed on the
   sample corpus: `eicar-inside-document.doc` is a text file with a `.doc` extension; it was skipped
   with `CFFileFormatException: Invalid OLE structured storage file` and the run continued.)*
3. **Tier 1 — managed parsers.** In-process for every text-bearing format. No shell-out.
4. **Tier 2 — native OCR sidecar.** Images and image-only PDFs go to a vendored `tesseract`/`pdfium`
   CLI, invoked with an **argument array**, never a shell string. An image-only PDF is rasterised
   first, then OCR'd.
5. **Attachments** are extracted to bounded depth — an `.eml` with a PDF attachment yields both.
6. **Cap and truncate.** Extracted text is capped per file; truncation is recorded.
7. **Emit** one `Document Content` fact per file with a `text_content` field.

### Data flow

```
--target → extension-filtered bounded walk
        → managed parser (Tier 1)  ─┐
        → OCR sidecar (Tier 2)     ─┼→ text_content → Fact → store
                                    │
                                    └→ analyzers.keywordhash scans text_content
                                       → PII / keyword / regex findings
                                    └→ ContentIndexExporter (if --export-index)
```

### Per-OS behaviour

**Cross-platform.** Identical everywhere. Tier-1 parsing is managed code; the walk is
`Directory.EnumerateFiles`.

**Per-OS difference is the OCR sidecar binary only** — `tesseract`/`pdfium` are vendored per
platform under the sidecar. If the binary for the running platform is absent, the OCR tier logs a
skip naming what was not provisioned and Tier-1 parsing continues unaffected. Missing OCR costs you
image text; it does not cost you the module.

**Disclosed OCR ceiling — JBIG-encoded TIFF is not decoded (Linux sidecar, from 2026-09-24).** The
Linux `tesseract` closure is built against `libtiff 4.7.2` compiled `--disable-jbig`, because the
JBIG-KIT library is GPL and could not be redistributed with this product (`THIRD-PARTY-NOTICES.md`
§2.1). Every other TIFF codec is intact and verified end to end — uncompressed, LZW, Deflate/zip,
JPEG, LZMA and Zstd all OCR correctly on both `linux-x64` and `linux-arm64`. A TIFF whose image data
is JBIG-encoded returns no transcription and is disclosed in the footprint rather than silently
skipped. JBIG-in-TIFF is rare in practice (it appears mainly in some fax-derived scans); JBIG2 inside
a PDF was already undecodable on every platform and is unchanged by this.

### Works with

- **`analyzers.keywordhash`** — the pairing that matters. Every PII, keyword and regex finding
  against document *contents* exists because this module ran.
- **`ContentIndexExporter`** — feeds `--export-index`. Note the ordering constraint: the index is
  built **before** thumbnails are attached, because the index body-builder indexes every non-empty
  field value and would otherwise swallow megabytes of base64 image data as "searchable text".

---

## 2. Carved Files — `crossplatform.carving`

> Gateway Review #12 · `docs/gateways/unallocated-carving.md` · **`--lab` + `--carve-unallocated` (free space) or `--carve-whole-disk`** · every OS

**Sub-artifacts:** `Recovered Pictures` · `Recovered Documents` · `Recovered Archives` · `Recovered Databases` · `Recovered Media` · `Carving Summary` (precision overhaul, 2026-10; was one `Carved File` group)

### In plain language

The last resort, and the only tier that works after everything else has been destroyed. When a file
is deleted and its filesystem record is gone — trash emptied, volume formatted, `$MFT` overwritten —
the file's **bytes are often still on the disk**, just unreferenced. Carving finds them by
recognising what file formats look like, with no filesystem involved at all.

The trade is real and worth stating plainly: **you get the content, you do not get the name, the
path, or any timestamp** — except on NTFS, where a deleted `$MFT` record whose data run starts exactly at
the carve offset lends its name, path and deleted time (rule 6 below). The report shows a thumbnail grid
of recovered pictures and lists the other groups; a run that recovers nothing says why in `Carving Summary`.

### Technically

FS-agnostic. It reads `--target` as a **raw surface** — a disk image, a block device, or an ordinary
file — and scans bytes for signatures. Nothing about NTFS, APFS or ext4 is used or needed.

### Signature set (precision overhaul)

Every format is accepted only on a **full structural parse** — a header match is a candidate, never a result.
Headers are probed only at cluster starts (512-byte steps when no allocation map exists).

| Format | Accepted only when |
|---|---|
| JPEG | Every Huffman symbol of every scan decodes with the file's own tables, restart markers in order, MCU count equals what SOF implies. Baseline/extended-sequential only |
| PNG | Every chunk CRC, valid IHDR, IDAT inflates to exactly the expected size, filter bytes ≤ 4. Bifragment reassembly kept (PNG only, CRC-confirmed) |
| GIF | Block walk from LSD to trailer, frames inside the canvas |
| BMP | PhotoRec header checks plus size consistent with offset + stride × height |
| PDF | A `%%EOF` whose preceding `startxref` points at a real xref / `/XRef` object (last-to-first walk) |
| ZIP / OOXML / ODF | Central directory agrees with every local header; every entry inflates to its CRC-32. Type named from entries (`docx`/`xlsx`/`pptx`/`odt`/`epub`) |
| GZIP | Whole deflate stream inflates, CRC-32 + ISIZE match, ≤ 64 members; bomb caps on size and ratio |
| SQLite | Header fields, page size, version-valid-for, b-tree page types over sampled pages |
| 7-Zip | Start-header CRC and next-header CRC |
| WAV | Chunk walk lands exactly on the RIFF end |

**Disclosed recall ceilings (precision over recall):**
- **SQLite:** a deleted database whose freelist pages have since been reused can fail the sampled page-type check and is then not carved; the check is deliberately not widened, because a looser one lets garbage through.
- **BMP:** compression types 1, 2, 4 and 5 (RLE, JPEG, PNG-in-BMP) are accepted on the header and declared sizes only — their pixel data is not decoded. Those rows say so in Contents ("compressed BMP type N: header checked, pixel data not decoded").
- **PDF:** at most 4,096 `%%EOF` markers are examined per candidate; if the cap is hit the row (or drop) says so.

**Not carved (disclosed in the footprint):** TIFF, RAR, progressive/arithmetic JPEG — no sound cheap structural validator.

### Logic and algorithm

1. **Guard.** If `--output` is on the carve surface's device, the WHOLE run is refused by a `ScanRunner` pre-flight before `--output` exists (and again inside the module, fail closed). `--target` is canonicalised first (`//dev/sda`, `/./dev/sda`, a symlink to a device all count) and every non-regular-file target is guarded; a loop device is followed to its backing file, swap on the surface blocks a tmpfs output, a macOS disk-image or Windows virtual-disk output is refused as unprovable. A tmpfs/ramfs output is otherwise allowed.
2. **Stride scan** of the free extents (or the whole target with `--carve-whole-disk`); after a validated object the scan resumes past it.
3. **Validate** with the format's full parser (above); truncated, corrupt, magic-only and bomb candidates are dropped and counted.
4. **Relevance** (by pixel size, never byte size): known-bad hash → keep; known-good hash → drop; duplicate SHA-256 → one row with `Copies Found`; pictures under 80 px and square icons (transparent, or a Windows icon size; JPEG exempt) → drop.
5. **Surface verdict.** All-zero blocks and byte entropy are sampled; ciphertext (BitLocker/FileVault/Apple-silicon APFS) stops the sweep early with an `encrypted` verdict and 0 carves; `mostly zeros` explains TRIM.
6. **Name merge (NTFS).** `CarvedNameAnalyzer.MergeIntoCarves` folds a corroborated deleted-`$MFT` name onto the carve row (Original Name/Path, Deleted, User Account, Naming Caveat). If that record is itself system noise the carve is removed with it — except a row standing for several copies or a known-bad hash, which is always kept. ext4/APFS: no block extents, so no merge.
7. **Validator budget.** Validators may read at most 4× the swept length in total (256 MiB floor); crafted headers at every stride cannot make the scan quadratic. Exhausting it stops the run with a disclosed reason, like a cancel or an output-write failure, and the summary, verdict and per-format lines are still published.
8. **Write** kept bodies to `--output/carved/` with create-new semantics (a planted link or stale file at the name is never followed or overwritten; the row is dropped as "output name already existed"), hash (SHA-256 + MD5), publish once at the end (dedupe updates the first row).
9. **Disclose** per format `found → validated → relevant → kept` with every drop reason; `found = Σ drops + kept`.

### Scope: free space (default) vs. `--carve-whole-disk`

**`--carve-unallocated` carves the filesystem's free extents only**, guided by the allocation map
(operator decision 2026-09-30 — it was previously the whole surface, with `--carve-free-space-only` to
narrow it; that flag is gone). Much faster, and free space is where deleted bodies live, but it scans
**less**: file slack, volume slack and partially-overwritten allocated regions are skipped.
**`--carve-whole-disk` carves everything** — allocated space too — and turns carving on by itself.
`--no-carve` vetoes both.

Recognises FAT16/FAT32/exFAT, ext4, NTFS and APFS, bare, MBR- or GPT-partitioned (4Kn GPT disks too).
APFS additionally unions the space manager's **free queue** — blocks freed within the last few
transactions but not yet folded into the bitmap — because that is exactly where the newest deletions
live; a bitmap-only map would systematically miss them. **On any volume whose map cannot be read (an
ext4 volume with META_BG group descriptors, an NTFS volume whose $Bitmap carries an $ATTRIBUTE_LIST or
a sparse run, or an APFS container with a Fusion device or a non-contiguous checkpoint area) the carve
falls back to the full surface and says so in the footprint log** — it never silently scans a subset
while implying it scanned everything. On an APFS container where any volume is encrypted, the
footprint additionally carries a disclosure that carved free space may be ciphertext (§4.5) — never a
refusal, since container-level metadata still parses. A container whose volume superblocks aren't all
reachable through a single-leaf object map does not refuse the map either; it makes that same
disclosure say the encryption state is **unresolvable** rather than known, which is a weaker claim, not
a failure.

**A partitioned disk (MBR or GPT) is all-or-nothing: if ANY used partition's filesystem is not one this
reader recognises (BitLocker, LUKS, HFS+, an APFS container this round refuses), the WHOLE map refuses,
naming that partition by number and offset** — a FAT ESP next to an unreadable main partition must
never report "free space ONLY" while silently never having looked at the partition the evidence is
actually on. An MBR carrying an extended/logical partition (type 0x05/0x0F/0x85) also refuses outright,
since this reader does not walk logical partitions and cannot vouch for what is inside one. When every
partition IS recognised, the space **between** partitions — before the first, between two, after the
last — is free too and is added as its own extent(s); a disk image is not obligated to have every byte
claimed by a partition table entry.

**NTFS verification status:** the reader cross-checks that MFT record 6 genuinely identifies itself as
`$Bitmap` (in-use, correctly named, correctly sized) and that the derived map does not mark cluster 0 or
the `$MFT`'s own start cluster as free, before trusting it — refusing by name otherwise. Validated
against synthetic fixtures AND a real `mkntfs`-built, `ntfscp`-populated image (free-cluster count and
the record-6 identity fields matched `ntfsinfo -m` exactly); Homebrew's `ntfs-3g` refuses to build on
macOS (`depends_on :linux`) and every macOS NTFS mount driver needs a closed-source macFUSE kernel
extension, so a populate-then-**delete** real-fs cross-check (ntfsprogs ships no delete utility outside
a FUSE-mounted filesystem) and the actual Real-Host Verification Gate — a live or Windows-VM volume —
remain outstanding.

**These real-filesystem cross-checks skip silently, not as a failure, when their toolchain is absent**
(`AllocationMapExt4RealFsTests` needs e2fsprogs — `mkfs.ext4`/`debugfs`/`dumpe2fs`/`e2freefrag`/`e2fsck`;
`AllocationMapNtfsRealFsTests` needs a self-built ntfsprogs — `mkntfs`/`ntfscp`/`ntfsinfo`). Neither
toolchain is installed on this project's CI runner, so **CI does not re-run the dumpe2fs/ntfsinfo
cross-check on every commit** — it ran once, on a dev host with the tools present, at the time each test
was written (results recorded in the class doc comments and `docs/PLAN-ALLOCATION-MAP-NTFS-EXT4.md`
§4). A change to `AllocationMap.Ext4.cs`/`.Ntfs.cs` that regresses the real-fs match will pass CI green;
it is only caught by re-running these tests by hand on a host with the toolchain installed.

### Elevation

A **file or image** target needs no elevation. A **raw block device** does.

### Data flow

```
--target (image | device | file) → cluster-stride signature scan → full validate → [confirmable? reassemble]
   → guard → relevance/dedupe → write body to --output/carved/ → SHA-256 + MD5 → Fact(SubArtifact = "Recovered <Group>") + Carving Summary
```

### Works with

Complements `crossplatform.deletedfiles`. That module recovers **metadata** — names, MACB times,
cluster lists — while metadata survives. This one recovers **bodies** once it does not. On NTFS they
compose directly: `$MFT` recovery yields the data-run cluster list, carving extracts what those
clusters still hold.

---

## 3. Windows Lab — `windows.artifacts.lab`

> Gateway #15 phase-1c · **Windows only** · `LabOnly = true`

| Sub-artifact | Source |
|---|---|
| `File Activity Timeline` | Every allocated FILE record |
| `NTFS $UsnJrnl` | `$Extend\$UsnJrnl:$J` alternate data stream |

### In plain language

A complete, minute-by-minute timeline of everything that happened to every file on the volume. This
is what you build when you need to prove *sequence* — that a document was created before an email
was sent, that a USB stick was attached in the ten minutes a file went missing.

It is Lab-only because a real volume has millions of records.

### `$MFT` super-timeline — and the timestomp signal

Walks **every allocated FILE record**, not just the path-resolvable subset, and emits one fact per
record carrying **both** timestamp sets side by side:

- `$STANDARD_INFORMATION` MACB times — what Windows shows, and what anti-forensic tools rewrite
- `$FILE_NAME` MACB times — a second copy, which most timestomping tools do **not** update

**A mismatch between the two is a documented timestomp-detection signal.** Deciding what a mismatch
*means* is the analyzer layer's job; this collector only emits both sets as neutral facts. That
separation is the point — the collector never accuses.

### `$UsnJrnl` change journal

Decodes every `USN_RECORD_V2`/`V3` entry: create, delete, rename, close-with-data-change — **including
for files that no longer exist**. Hand-rolled from Microsoft's own fixed-layout structs (documented
in `ntifs.h`), with fail-closed bounds checking:

- An unrecognised `MajorVersion` is **rejected outright, never guessed at**
- A declared `RecordLength` inconsistent with the buffer terminates the parse rather than
  over-reading

A journal is exactly the kind of artefact an attacker can corrupt deliberately. Guessing at a
malformed record produces confident, wrong evidence — which is worse than no evidence.

### Memory & swap file export — `--recover-memory-swap-files`

Streams `pagefile.sys`, `hiberfil.sys` and `swapfile.sys` off the raw volume into
`--output/memory-artifacts/`, each with a SHA-256 computed while writing. Double-gated: `--lab` AND
the explicit `--recover-memory-swap-files` opt-in, because this writes multi-gigabyte files (a real
host measured 1.4 GB + 1.6 GB + 16 MB) and no fast on-scene pass should do that by accident.

**Why it matters.** `pagefile.sys` holds paged-out virtual memory from any process that ever ran —
chat text, decrypted document buffers, credentials, URLs. `hiberfil.sys` is a full physical-memory
image written at hibernation. On a host where live RAM capture is blocked — which is the current
Windows reality, since WinPmem's driver sits on Microsoft's vulnerable-driver blocklist — these are
often the **only obtainable memory evidence**.

All three are locked while Windows runs: `Copy-Item` fails `Access is denied` even elevated. They are
reachable only through the raw-volume reader, which also satisfies the no-`atime`-mutation rule. The
Live tier (`windows.artifacts`) reports existence, size and MACB from the `$MFT` without reading a
byte of content; only this Lab tier reads the content.

**`hiberfil.sys` is exported still compressed.** It uses Xpress-Huffman (MS-XCA), and `Lznt1.cs`
implements LZNT1 — a different algorithm with no Huffman stage. Decoding one with the other yields
garbage, so ForenSight does not attempt it. Decompress downstream with `hibr2bin`, Volatility3's
`windows.hibernation` plugin, or by mounting via MemProcFS.

**Two disclosed ceilings, both measured on a real host:**

- **These files are not reproducible.** Across three consecutive exports with no reboot, `pagefile.sys`
  hashed differently every time and `hiberfil.sys` was stable twice then changed on the third run
  (Fast Startup rewrites the hibernation image). A differing SHA-256 across two acquisitions is
  expected live-acquisition behaviour, **not** evidence of tampering.
- **A string sweep of an exported pagefile will surface the victim machine's own antivirus
  definitions.** A 32 MB slice of a real export carried 322 Windows Defender engine markers plus
  Microsoft's threat taxonomy (`Backdoor:Win64/CobaltStrikeLoader.CT!dha`, `Behavior:Win32/Dexphot.F`)
  and the malicious URLs those definitions contain by design. Any keyword/YARA/IOC hit against a
  pagefile must be corroborated before being treated as evidence of user activity. ForenSight's own
  analyzers do not scan `--output`, so this affects downstream tooling, not the report.

Where `--output` sits on the same volume as the target, the footprint log records a warning: writing
gigabytes onto the seized volume consumes unallocated space and can overwrite deleted-file evidence.

### Requirements

Elevation, for the raw volume read. Raw sector reads are required anyway (`$MFT` is OS-locked) and
conveniently satisfy the no-`atime`-mutation rule.

### Works with

Reuses the same raw-volume bootstrap as `MftDeletedCollector` rather than re-deriving `$MFT`'s data
runs. `$MFT` and `$UsnJrnl` are complementary: `$MFT` is the current state of every record,
`$UsnJrnl` is the log of transitions between states.

---

## 4. Event Lab — `windows.eventlogs.lab`

> Gateway #20 · `docs/gateways/windows-event-logs.md` · **Windows only** · `LabOnly = true`

| Sub-artifact | Content |
|---|---|
| `Logon Events` | 4624/4625/4634/4647/4648/4672/4776 with logon type, account, source IP |
| `Account Changes` | 4720/4722/4726/4728/4732/4756 |
| `Service Installs` | 7045/7034/7036/4697 |
| `Process Execution` | 4688 (with command line where audited)/4104/4103 |
| `RDP Sessions` | 1149 + LocalSessionManager 21–25 |
| `Device Events` | 20001/2003–2102/Partition 1006 |
| `Log Tampering` | 1102 + 104 — audit log cleared, emitted as a neutral fact |
| `Task Events` | TaskScheduler 106/140/141/200/201 |
| `Event Record` | Every OTHER record, unclassified — the "everything else" catch-all Live never sees |
| `Log Integrity` | Per-channel: chunk count, CRC pass/fail (naming affected chunks), dirty/full flags, records parsed vs. malformed |

### In plain language

The Live sibling (`windows.eventlogs`, see the Live Triage document) reads 8 curated channels for a
curated set of event IDs. This reads **every `.evtx` file actually present** on the machine — not a
hardcoded 213-channel list (the exact channel set differs by Windows build/role, so "every file
under `winevt\Logs`" is what "all channels" actually means on a given host) — and **every record in
each one**, with no event-ID filter and no per-channel cap. Each record also carries a bounded raw-
XML field, so an analyst can eyeball the exact structure Windows wrote rather than trust only the
curated field extraction.

### Logic and algorithm

- **No hand-rolled EVTX library dependency.** Eric Zimmerman's `evtx` (the obvious first choice, MIT
  wrapper) hard-depends on ServiceStack.Text, which declares commercial licence terms — disqualified
  by §17's bundle-licence audit. The parser (`EvtxParser.cs`) is hand-rolled instead: file header +
  chunk header + BinXML fragment/template-instance/element/substitution decode, bounds-checked
  against the chunk's own 64KB window at every read (never the whole file array — an unchecked read
  past a chunk boundary would silently return the NEXT chunk's unrelated bytes).
- **Fail-closed on hostile input, isolated per record.** A record's magic/declared-size/trailing-
  size-copy framing is validated independently of its BinXML content, so the chunk walk always
  advances correctly regardless of whether the BinXML decode inside one record succeeds — one
  malformed record never stalls the walk or discards records already parsed.
- **Dirty/failed-CRC chunks are parsed and disclosed, never refused outright** — refusing would lose
  evidence from a log that was simply open at acquisition time (the normal case on a live box). Every
  affected chunk is named in the `Log Integrity` fact.
- **`Event Record` is the unclassified catch-all** — any record whose (channel, event ID) is not in
  the curated bucket table still gets a fact, just not a named sub-artifact bucket. Nothing is
  silently dropped for being uninteresting; only Live filters by curated ID, Lab never does.

### Requirements

Elevation, for the raw volume read — measured on the VM, a live `Security.evtx` refuses `[IO.File]
::Open` ("used by another process") while the Event Log service holds it open, so the raw route
(same `WindowsRawVolumeReader` every other Windows Live/Lab collector uses) is the only reliable path
in. Falls back to the disclosed standard-file-API route where the raw route is unavailable.

### Works with

Same channel-reading path as `windows.eventlogs` (Live) — `EventLogsCollector.cs` and
`EvtxParser.cs` are shared between both tiers; only the channel list, curated-ID filter, raw-XML
inclusion, and record cap differ. Feeds the analyzers like every other collector.

---

## 5. macOS Lab — `macos.artifacts.lab`

> Gateway #15 phase-2b · **macOS only** · `LabOnly = true`

**Sub-artifacts:** `macOS FSEvents` · `Spotlight Store` · `Unified Logs (Lab)`

### Unified Logs (Lab) — Gateway #25 §9

One read-only `log show --style ndjson --predicate <lab clauses>` child (10-minute timeout), started
before FSEvents and awaited after Spotlight so it overlaps them. It queries **only** the Lab clauses;
the Live clauses already run in `macos.artifacts`, so nothing is duplicated.

| Event | Source | Notes |
|---|---|---|
| AirDrop Transfer | `sharingd` `AirDrop.TransferResult` metric; `Successfully issued sandbox extension for` | Direction (Sent/Received), size bucket, success, source app; the sandbox line gives the file path (best-effort) |
| Bluetooth Device Activity | `bluetoothd` `Server.TimeLine.Device` | **One row per device per UTC day**: first/last seen, connect/disconnect counts. At most 20 raw messages kept per row, disclosed |
| System Sleep / System Wake | `powerd` `sleepWake` | Reason field. Maintenance, Sleep Service and Notification Wake rows are dropped as machinery |
| Screen Locked / User Logout | `loginwindow` | Pattern of life |
| Application Crash | `ReportCrash` `recordCrashEvent` | Application name from the report filename; file path is the `.ips` report. Rows with an empty `log:` are dropped |
| System Extension State | `sysextd` `now in state` | Deduplicated on extension + version + state: first/last seen, record count |
| Network Share Connection | `NetAuthSysAgent` `URL = ` | Remote address is the URL. Not seen on the dev host |
| USB Mass Storage Attached | `kernel` `USBMSC` | Best-effort serial / vendor / product parse. Not seen on the dev host |
| Browser Safe Storage Access | `securityd` | Prompted vs Denied. Not seen on the dev host |
| Firewall Blocked Connection | `socketfilterfw` `Deny` | Not seen on the dev host |

**Declined, and disclosed in the footprint:** Wi-Fi association (every SSID is redacted), volume mounts
(the volume name is `<private>`), app launches (knowledgeC App Usage covers them), TCC prompts
(`TCC.db` is collected). Account attribution follows the Live rule: a uid-0 writing daemon is never
reported as the user. Ceilings are the same as the Live tier: the ring-buffer's retained window,
`<private>` redaction, a possible tracev3 atime update, and a timeout returns empty.

### Spotlight Store — added 2026-08-23 (Gateway #22)

Reads Apple's own metadata index, `.Spotlight-V100/Store-V2/<uuid>/store.db` and `.store.db`. This
is the index behind Spotlight search, and it holds a record per file the OS indexed.

**What it gives you.** A file name for essentially every indexed record, the content type, the
indexing timestamps, and — the reason this module is worth having — `kMDItemWhereFroms`, which is
**where a downloaded file came from**. On the dev host that produced real provenance such as
`Polyverse-Wider-V2.0.0.dmg` from `polyversemusic.com` and `mern-crud-basic.zip` from `chatgpt.com`.

It also reads the **per-user CoreSpotlight index** (`~/Library/Metadata/CoreSpotlight`), which the
volume store does not cover and which is where the user's **contacts, calendar events, notes and
reminders** are indexed. Those come out as named columns — a contact's `title`,
`contact_phone_numbers` and `contact_alternate_names`; an event's `event_start_utc`, `event_end_utc`
and `event_calendar` — not as raw `kMDItem*` fields.

**Where it lives.** Not at `/`. Since Catalina the volume store is on the **Data** volume and is not
firmlinked, so `/.Spotlight-V100` does not exist on any modern Mac. Elevation is required for it; an
unelevated run is disclosed as *denied*, never as empty. The per-user CoreSpotlight index sits under
the home directory and is readable without elevation.

**Honest ceilings — read these before quoting the output.**

| Claim | Status |
|---|---|
| A file existed and was indexed | ✅ supported |
| Where a download came from | ✅ supported via `kMDItemWhereFroms` |
| The full path of the file | ✅ supported **where the parent chain resolves** — `path_complete` says which |
| The file was deleted | ⚠️ `liveness = ProvablyAbsent` where a path resolved and the file is now gone |

**⚠ The two ❌ rows above were corrected 2026-09-22 — they described a defect that was fixed on
2026-09-13 and this page had not caught up.** The earlier text said the gateway's premise was
"disproven on real data: not one of 100,006 parent ids matched any parsed record". That was a
**one-field parser defect**, not a property of the format: the record prefix holds FOUR varints, not
three, and the parser was reading the wrong one. Proved against byte-exact ground truth on a purpose-
built 300 MB APFS image — **125 of 125 chains resolved**, none to a path that does not exist. Liveness
depends on that chain and therefore works now too. Do not quote the old ceiling.

The real remaining limits:

- **A chain is still incomplete when an ancestor was not parsed** — evicted from the index, or beyond
  the per-file cap. That is reported as `path_complete = False` with an explicit "NOT RECONSTRUCTED"
  note, never as a path rooted at `/`, because "this file sat at the volume root" is a claim about
  where evidence lived that the data does not support.
- **Liveness is checked against the volume the store was found on**, not the examiner's boot disk, and
  a reconstructed name that escapes the volume root is never stat'ed at all — a recovered name is
  seized-media data and may contain `..`.
- **`Undeterminable` is never reported as a deletion.** A permissions error on a parent directory
  looks exactly like an absent file, and only `ProvablyAbsent` claims the file is gone.
- **The store is a cache** whose entries are evicted and which `mdutil -E` erases outright, and
  anything excluded from indexing (`.noindex`, Spotlight Privacy) never had a record at all — so
  **absence proves nothing**.
- **Records that do not decode to exactly their declared length are dropped and counted**, not
  reported: a garbled filename is a false statement about a suspect. Since the 2026-10-09 value-decoder
  fix that is the store's own plist record only on the stores measured; a dropped record still
  contributes its header and file name to the path map.
- **Record headers are walked past the fact cap** to build the path map, so only the facts are capped, unless the parse time budget, the path-map size cap or an impossible record length stops the walk, in which case the footprint says so and omits "every record was still walked". Past the cap a record is read for its name only, is not evaluated for ownership, and its name is trusted for path building only when it is the record's first property.
- **Kind** is the English translation of the localized list (or the dbStr-5 string); **usage history**
  (`last_opened_utc`, `open_count`, `opened_dates`) is the one field here that exists nowhere else on the file system.
- **Binary property values are reported as extracted printable text, not as hex.** The underlying
  preview is capped at 128 bytes upstream, so a longer value says so; a value with no readable text is
  labelled as undecoded with its true length rather than silently emptied.

**What is removed before you see it** (`CLAUDE.md` §2a — removed from both `facts.json` and
`report.html`, and disclosed with counts in the footprint):

- Records for files **owned by root or a system daemon** (`_kMDItemOwnerUserID` < 500). On a real boot
  volume that is 65% of the artifact, and it subsumes the entire Xcode-toolchain question. A record
  carrying no owner at all is KEPT — an absent field is not evidence of system ownership.
- **The OS's own catalogues** in the per-user index, keyed on content type: the stock System Settings
  pane list and Siri's suggested menu actions. Keyed on the content type and **not** on the
  `com.apple.*` bundle id, because that names the daemon that wrote the record — dropping on it would
  delete the user's own address book and diary.
- **Indexer bookkeeping** inside the property dump: derived date decompositions, embedding/keyphrase
  schema versions, text-index and thumbnail state, and fields measured to be exact duplicates of a
  column that survives.


### In plain language

macOS keeps a coarse log of filesystem changes per volume, and **it survives the files themselves
being deleted** — the log says a path was removed, which does not require the path to still exist.
It is the closest macOS equivalent to the Windows `$UsnJrnl`.

### Technically

Reads every per-volume `/.fseventsd/<hex>` gzip-compressed log file and decodes the DLS1/DLS2 page
format. Targeted enumeration only: the boot volume's `.fseventsd`, its Data-volume split, and every
other locally-mounted volume under `/Volumes/<name>`. Never a filesystem walk.

### The path trap this module exists to document

`.fseventsd` **does not exist at `/`** on any Catalina-or-later Mac. It lives on the Data volume and
is **not** firmlinked back onto `/`:

| Path | At `/` | On the Data volume |
|---|---|---|
| `.fseventsd`, `.Spotlight-V100`, `.DocumentRevisions-V100` | ❌ missing | ✅ exists |
| `/Users`, `/var/log/install.log`, `/Library/LaunchAgents`, TCC db, cron | ✅ firmlinked | ✅ |

A version of this collector that read `/.fseventsd` shipped and returned **zero facts on every
modern Mac for a week** — silently, with no exception and no failing test, because "empty" is a
legitimate forensic result. It is the reason this project requires every OS-specific collector to be
run against the real host before it is called done.

### Access requirements — Full Disk Access is **not** enough

`/System/Volumes/Data/.fseventsd` is mode `700`, owned by `root:wheel`.

**Full Disk Access does not help.** FDA grants TCC exemptions; it does not override POSIX
permissions. This artefact requires **root**, full stop.

*Verified on this host: with FDA granted, Safari's `History.db`, `TCC.db` and `~/Library/Mail` all
became readable, and `/System/Volumes/Data/.fseventsd` remained `DENIED`. The sample Lab report in
this repository therefore contains **no** FSEvents facts, and its footprint log says so explicitly.*

### Works with

`macos.artifacts` (Live) covers persistence, TCC, quarantine and usage. This adds the change
timeline underneath them.

---

## 6. Linux Lab — `linux.artifacts.lab`

> Gateway #15 phase-3b · **Linux only** · `LabOnly = true`

| Sub-artifact | Source |
|---|---|
| `System Journal (journald)` | `/var/log/journal/<machine-id>/*.journal` + `/run/log/journal/...` |
| `System Log (syslog/messages)` | `/var/log/syslog`, `/var/log/messages` |
| `Audit Log (auditd)` | `/var/log/audit/audit.log` |

### In plain language

The system's own diary. journald is systemd's binary log — every service start, every login, every
error. auditd, where enabled, records syscall-level activity: which process opened which file.

### Logic and algorithm

**journald** is a real binary format, decoded in-process. This build decodes the **uncompressed
object path**; compressed objects are a disclosed partial. Enumeration is targeted: the persistent
root plus the volatile runtime root (present where persistent logging is disabled), **one level** of
machine-id subdirectories, never recursive. `*.journal~` — a file journald marks dirty after an
unclean shutdown — is still the same valid on-disk format and **is** read, because an unclean
shutdown is exactly when the interesting entries are.

**syslog** is plain text: RFC3164 (classic BSD) and RFC5424 line formats, covering non-systemd
distros and systemd distros that also forward to a classic daemon.

**auditd** is plain text too — `type=TYPE msg=audit(unixtime.msec:serial): key=val …`. Several lines
commonly share one `msg=audit(...)` event id (SYSCALL/CWD/PATH/PROCTITLE records for a single
syscall). This collector emits **one fact per line** with the shared event id preserved as a field.
Correlating sibling records into one logical event is left to a future analyzer — collectors emit
facts, they do not correlate.

**Only the current file is read.** Rotated `.1`/`.gz` siblings are not walked, and that is disclosed.

### Works with

`linux.artifacts` (Live) covers logons, persistence, SSH and packages. This adds the system's own
narrative underneath them.

---

## 7. Deleted History (Recovered) — `crossplatform.browser`

> **Lab-gated tier inside a Live module.** Sub-artifact: `Deleted History (Recovered)`

### In plain language

Clearing browser history deletes the *rows*; SQLite does not immediately erase the *bytes*. Deleted
records survive in pages the database has marked reusable but not yet reused, and in the
write-ahead log. This tier reads those.

### Logic and algorithm

Three independent recovery surfaces per database:

1. **Rollback-journal pre-images** — `-journal` files hold the *original* page contents from before
   a transaction. A deletion's pre-image is the row as it was.
2. **WAL frame images** — `-wal` files hold page images from committed transactions not yet
   checkpointed into the main database.
3. **Main-database scanning** — freelist pages, freeblocks within pages, and unused gaps between the
   cell-pointer array and the cell content area. Record bodies are parsed directly out of these
   regions.

Recovered rows are emitted as a **distinct sub-artifact**, never merged into `Browsing History`.
A recovered record and a live record are different evidentiary claims and must stay separable.

### Why Lab-only

All three surfaces require reading and parsing the full page structure of every database, rather
than issuing a bounded SQL query. That is a deep-recovery pass, not a Live Triage lookup.

**When Lab Mode is off**, the module records a footprint entry stating that deleted-record recovery
was skipped for every browser and profile, and why.

---

## 8. Wallet deep parse — `crossplatform.filecategory`

> **Lab-gated tier.** Sub-artifacts: `Wallet Contents`, `Browser Wallet Extensions`

### In plain language

Live Triage records that `wallet.dat` exists. Lab Mode opens it and reads the addresses out.

### Logic and algorithm

- **Wallet file internals** — Bitcoin Core's `wallet.dat` is a Berkeley DB file (magic `0x00053162`
  at offset 12). Electrum wallets are JSON. Ethereum V3 keystores are JSON named
  `UTC--<iso8601>--<address>`. Addresses and metadata are extracted; **key material is not the
  objective**.
- **Browser-extension wallet storage** — MetaMask and its relatives store state in a **LevelDB**
  under the Chromium profile's `Local Extension Settings/<extension-id>/`. The extension id is the
  identifier (MetaMask is `nkbihfbeogaeaoehlefnkodbefgpgknn`). LevelDB is decoded in-process.

Extracted addresses become ordinary fact fields, so `analyzers.keywordhash` picks them up as
Bitcoin/Ethereum PII hits with full Stage-2 checksum validation — Base58Check, bech32 and EIP-55.

### Why Lab-only

Full structural parsing of a Berkeley DB file and a LevelDB store is beyond Live Triage's on-scene
budget. When Lab Mode is off the module says exactly that in the footprint, naming `--lab` as the
flag that would enable it.

---

## 9. YARA — `analyzers.keywordhash`

> **Lab-gated tier.** Sub-artifact: `YARA Hit` · Severity: **High**

### In plain language

Hash matching finds files you have seen before, byte for byte. YARA finds files that *look like*
something you have seen — a family of malware, a document with a particular structure, a tool with a
recognisable string. It catches the variant that hashing misses.

### Logic and algorithm

**Runs only on residue** — candidates that were neither known-good-suppressed nor known-bad-matched.
The gateway's rule is *"hash-first, YARA-last, never the bottleneck"*: hashing is an index lookup,
YARA is a full content scan, and running YARA first would make it the cost of every scan.

Candidates are further bounded by:

- **Extension** — `.exe .dll .so .dylib .scr .bat .cmd .ps1 .sh .py .js .vbs .jar .zip .7z .rar
  .doc .docx .xls .xlsx .pdf .rtf`
- **Size** — ≤ 64 MB

Invocation is the bundled per-OS **yara-x** CLI through an argument array — never a shell string.
The runner compiles the rules **once** to a `.yarc`, then invokes `yr` per file, because yara-x's
CLI takes exactly one target path (batching argv would be wrong).

**Output is parsed as NDJSON, not yara's default text lines.** This is not a preference: the text
format is genuinely ambiguous and cannot be parsed correctly at all. Rule metadata is echoed raw and
unescaped inside brackets, so a `]` in any metadata value ends the bracket group early and a comma in
a description splits a field. Verified against yara-x 1.19.0.

### Provisioning — the two things that silently disable this tier

| Requirement | Path | Note |
|---|---|---|
| Binary | `<sidecar>/yara/` | `yr`, `yara`, or `yara-macOS-arm64` / `yara-linux-aarch64` / `yr.exe` |
| Rules | `<sidecar>/yara-rules/rules.yar` | **The filename must be exactly `rules.yar`.** A rules file under any other name is not found. |

Absent binary or rules is a **normal, expected, footprint-logged skip** — the log states how many
candidates *would* have been scanned. It is never a throw and never a silent no-op.

*Verified on the sample corpus: with yara-x 1.19.0 and the yara-forge core rule set provisioned as
`rules.yar`, four EICAR test files were flagged by rule `TRELLIX_ARC_Malw_Eicar`. Two more did not
fire, correctly: a `.txt` is not in the candidate extension set, and the EICAR string inside a
deflated ZIP is not present in the container's bytes, which is what yara-x scans.*

---

## 10. Catalog override — `crossplatform.filecategory`

> **Lab-only.** Environment variable: `FORENSIGHT_FILECATEGORY_CATALOG_OVERRIDE`

Points at a JSON file in the same schema as the embedded catalog. Its rules are **unioned onto** the
embedded set — an addition, never a replacement, so the built-in categories always still apply.

- **Lab Mode only.** In Live Triage the variable is ignored entirely.
- **8 MB cap.** A larger file is refused with a footprint entry rather than read.
- **Degrades, never fails.** A malformed or unreadable override logs the exception and falls back to
  the embedded catalog. A bad rules file must not cost you the module.

This is the supported way to point File Category at a location the embedded catalog does not know
about — a mounted image, a custom application path, or a validation corpus.

---

## 11. Persistent search index — `--export-index`

> **`--lab` + `--export-index` + a key mode.** Output: `content-index.fts.db` beside `report.html`

### In plain language

The report is a snapshot. The index is a **queryable database** of everything the scan extracted,
which you can re-open weeks later and search without re-touching the evidence.

### Encryption is mandatory — and why

The index holds **extracted evidence content at rest**. That is a conscious, disclosed choice, and it
is why encryption cannot be turned off. Two mutually exclusive key modes:

| Mode | Flag | Derivation | Trade |
|---|---|---|---|
| **Passphrase** | `--index-passphrase <p>` | Argon2id | Portable — any reviewer with the passphrase opens it anywhere |
| **Licence-bound** | `--index-license-bound` | HKDF over the licence + the tool medium's controller serial | Stricter — unreadable off the creating stick |

### Ordering constraint

The index is exported **before** the thumbnail stage attaches base64 previews to facts. The index
body-builder indexes every non-empty field value; run in the other order it would swallow megabytes
of base64 image data as "searchable text", bloating the database and poisoning results.

### Re-opening

```
triage search --index <path>/content-index.fts.db --query "<terms>"
```

`--index-soft-cap-mb` (default 1024) sets a soft cap on total indexed text. Exceeding it emits a
footprint warning; indexing continues. There is no hard cap.

---

## How Lab modules combine

### The chain Lab Mode exists to enable

```
crossplatform.contentextraction      walks --target, parses/OCRs bodies
        │                            → Fact { text_content: "…9876543210… hawala …" }
        ▼
analyzers.keywordhash                iterates every string field of every fact
        ├─ PII engine  → "PII Hit"      (phone, email, UPI, card, BTC, ETH)
        ├─ keyword list→ "Keyword Hit"
        └─ regex list  → "Regex Hit"
        │
        ▼
ContentIndexExporter                 → encrypted content-index.fts.db
```

**This is why content extraction has zero analyzer changes.** The analyzer was already iterating
every string field of every fact. Adding a module that produces a `text_content` field made document
*contents* searchable without touching a line of analyzer code. That is the payoff of the strict
collector/analyzer split.

### The full file pipeline in Lab Mode

```
crossplatform.filecategory ──→ File Hash fact ──→ analyzers.keywordhash
        │                                              ├─ known-good → SUPPRESS
        │                                              ├─ known-bad  → "Hash Match"
        │                                              └─ residue    → YARA → "YARA Hit"
        ├──→ Lab: wallet deep parse → "Wallet Contents" → PII: BTC/ETH addresses
        └──→ encryption file triage → "Archive Encryption" / "Potential Encrypted Container"
                                              └──→ analyzers.encryption → severity
```

### Deleted-file recovery + carving

```
crossplatform.deletedfiles   →  $MFT record: name, MACB times, DATA-RUN CLUSTER LIST
                                      │
                                      └──→ crossplatform.carving extracts what those clusters hold
```

Metadata tier and body tier. Either alone is half an answer: recovery gives you a name with no
content, carving gives you content with no name. Together they give you a file.

---

## Measured on the sample corpus

Both scans ran against `~/Desktop/ForenSight-Test-Corpus` on this macOS host, with Full Disk Access
granted and **without** root.

| | Live Triage | Lab Mode |
|---|---|---|
| Facts | 42,592 | 43,251 |
| Findings | 78 | **483** |
| `Document Content` | 0 | 150 |
| File Category facts | 6 | 138 |
| `PII Hit` | 64 | **320** |
| `Keyword Hit` | 0 | 90 |
| `Regex Hit` | 6 | 56 |
| `Hash Match` | 0 | 6 |
| `YARA Hit` | 0 | 4 |

The shape of that difference is the whole argument for Lab Mode: the **fact** count barely moves,
while the **finding** count goes up 6×. Lab Mode does not find many more artefacts — it reads deeper
into the ones Live Triage already found.

### What these sample reports do not contain, and why

Stated explicitly rather than left as an inference:

- **No FSEvents.** `/System/Volumes/Data/.fseventsd` is `root:wheel` mode `700`; the scans ran
  unelevated. `macos.artifacts.lab` returned empty and disclosed the reason per volume.
- **No carved files.** `--target` was a directory, not a raw surface. Carving requires
  `--target <image|device|file>`; the corpus ships `unallocated-surface.raw` and a
  `_GROUND-TRUTH.json` listing every embedded object's offset, length and SHA-256 for that test.
- **No Windows or Linux artefacts.** The host is macOS. Those modules are runtime-gated and returned
  empty cleanly, which is the correct behaviour on the wrong platform.


## `--hash-all` (Lab Mode only)

Two effects, both opt-in:

1. **Widens the sweep from the high-value directories to every readable file, at full depth, on the
   fixed volume(s)** — stock system directories included, deliberately. This pipeline applies no
   path exclusions and shares nothing with the system-noise pipeline: `\Windows\System32` and the
   servicing store are the single most common place a real attacker plants a binary *because* they
   blend into noise. Only pseudo-filesystems, volume re-entry points and this scan's own output
   folder are skipped, none of which are files on the target.
2. Hands that sweep to **size-less** known-bad sets. A size-less list (a plain hash-per-line export)
   cannot prefilter on size, so every candidate handed to it is opened — measured at 3,688 files and
   6.12 GB across the three high-value directories on a real host. A **sized** set already receives
   the high-value sweep in Live Triage at no read cost, because it rejects non-candidates from
   directory metadata alone.

**The 500 MB per-file cap still applies**, on this run as on every other. `--hash-all` widens *where*
we look, never how big one file may be — an uncapped whole-volume pass would spend hours streaming
VM disk images, pagefiles and hibernation files whose hash answers no triage question. Anything
larger is named individually in the footprint log as not read and therefore not matched.

Files still reach a hash only after Stages 1–2 of the malware pipeline
(`docs/PLAN-MALWARE-DETECTION-PIPELINE.md`): a file whose extension claims a flat, non-container
format **and** whose 32-byte header confirms it is skipped without being hashed, and the count is
disclosed. Nothing executable, no archive/Office/PDF/LNK container and no `.tmp` is ever eligible for
that skip.

### `--hash-scope` — narrowing the sweep

Repeatable. Narrows the widened sweep to the named root(s) — a mounted volume **or** any directory:

```bash
triage scan -m crossplatform.filecategory --lab --hash-all \
  --hash-scope /Users --hash-scope /Applications \
  --target / --output ./report --case-number 2026-CF-0042 --license ./license.forensight
```

Omit it and every fixed volume is swept. This is a **cost control, never a relevance filter**: a root
left out is simply not examined. Every omitted fixed volume is named in the footprint log, in those
words, so a scoped run's silence about a volume is never read as a clean result.

When the sweep is withheld, the footprint names how many candidates were held back, why, and that
a non-match for them is **not** a clearance.

## Hash Collected Files (Lab Mode)

`--hash-collected` and the Case-screen switch behave identically in Lab Mode: see "Hash Collected Files — every module" in [FEATURES-LIVE-TRIAGE.md](FEATURES-LIVE-TRIAGE.md) for the algorithm, per-OS behaviour and ceilings. In Lab Mode the pass covers every artifact type that `FactFilePaths` resolves, including the Lab-tier types, and its stage time is added to the scan total. The 500 MB per-file limit applies to it as to every other read, and `--hash-all` does not lift it for this pass.

---

## Extension/content mismatch

Stage 2 produces a second result for free: a file whose name claims a flat format but whose header is
an executable or a container (`holiday.jpg` opening with `MZ`). Every tier-1 tool reports this —
X-Ways calls it file-type verification. It is a decoded **fact** about the artifact, carried as a
`Risk Indicator` on the file's own row, never a score; severity stays with the analyzers.
