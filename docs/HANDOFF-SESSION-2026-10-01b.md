# Handoff — 2026-10-01b: carving precision overhaul, chunk 2 next

Written for the next session picking this up cold. Read `CLAUDE.md`, then `docs/HANDOFF-SESSION-2026-10-01.md` §1–§2
(access + the operator's carving standard), then `docs/PLAN-CARVING-PRECISION.md` in full (§4 is the approved plan).

## 0. State

- **Branch `carving-precision`** (pushed). `main` untouched by the overhaul.
  - `ae703e9` chunk 1 — cluster-stride scan + 10 structural validators. Targeted carving tests 207/207 on the Mac;
    full suite NOT run; no real-host run.
- **On `main`:** `05e7a95` Windows `DeviceLength` fix — VERIFIED on the laptop (footprint: `254,620,467,200 bytes (length
  via Windows ioctl (IOCTL_DISK_GET_LENGTH_INFO))`, volume slack 3,584 B, was 1.44 GB). `b545647` research + plan doc.
- **Baseline "before" carve on the T7:** `E:\ForenSight-devlen-carve\VERIFY-DEVLEN-20260930\` — 6,641 facts from `C:` free
  space with the OLD carver. Use it for the NTFS icon-rule measurement (plan §4 real-host steps).
- `tools/apfs-v5.out` — never commit.

## 1. Operator decisions this session (don't re-litigate)

- Option B (cluster-stride carver) selected.
- **Planner model = Opus** (`model: opus`) — Fable credits are exhausted.
- **Code all three chunks first; test → review → audit runs ONCE at the end over the whole overhaul**, not per chunk.
- One chunk per chat is fine; commit each chunk to `carving-precision` + push before handing off.

## 2. Chunk 1 deviations from the plan (accepted)

Extra `Verdict` fields `OriginalName`, `ModifiedUtc`, `DropReason.None`; EXIF (ImageSharp `Identify`) deferred to chunk 2;
PDF last-`%%EOF` walk is forward-incremental, bounded at the next `%PDF-` (ceiling: an incremental update not starting with
an object/xref is missed); ZIP64/multi-disk → `Unsupported`; SQLite pointer-map pages only when auto-vacuum; GZIP ≤64 members;
BMP has no PhotoRec `size ≥ 65` rule (tiny images fall to the chunk 2 pixel floor); JPEG Huffman is bit-by-bit (9-bit LUT is the
upgrade); rule 6 counters filled but no early stop.

## 3. What chunk 2 must know (from the chunk 1 agent)

- Hits expose `hit.Verdict` (`Width`, `Height`, `Alpha`, `Detail`, `Extension`, `OriginalName`, `ModifiedUtc`); reassembled PNG
  verdicts are re-derived from the stitched body.
- `CarveStats`: engine fills `Found`, `Validated`, `Drops[reason]` per format (both GIF signatures share "GIF image"). The module
  must add relevance / known-good / duplicate drops + kept so `found = Σ drops + kept`. Zero-block + entropy counters are there
  for the encrypted verdict and early stop (`StoppedAsEncrypted` exists, never set).
- **Caps:** `MaxFiles` / `MaxTotalBytes` still bill every validated hit in the ENGINE — must move so only kept objects count.
- **Guard ordering:** `Directory.CreateDirectory(carvedDir)` still runs before any guard; the self-carve REFUSE is not built.
- **Schema:** module still emits old fields (`extension`, `validated`, `source`, `fragments`) and `Sub = "Carved File"`;
  `CarvedNameAnalyzer` keys on that Sub — rename to `Recovered *` in both together.
- Fixtures: `CarveFixtures.Jpeg/Png` take a pixel side length now, not bytes. PNG reassembly assumes single-IDAT.
- Perf: whole-disk scan probes every 512 B (~500 M probes on 256 GB) — untimed on a real surface.

## 3b. Chunk 2 (`20abc6e`) — what chunk 3 must know

- Deviations: guard is its own file `crossplatform/CarveGuard.cs`; GZIP embedded name key is `name_inside_file` (rule 5 owns
  `original_name`); EXIF time is `taken` ("… (camera clock, no timezone)"); known-bad never deduped; hash-read IOException →
  drop "unreadable when hashed"; EXIF reads first 1 MiB only; Windows guard falls back to drive letter when no volume GUID.
- Subs: `Recovered Pictures|Documents|Archives|Databases|Media`, `Carving Summary`. Picture keys: `format`, `relative_path`,
  `size_bytes`, `offset`, `sha256`, `md5`, `dimensions`, `camera`, `taken`, `contents`; optional `name_inside_file`,
  `compressed_on`, `occurrence_count`, `other_offsets` (≤100), `reassembled`, `fragment_offsets`, `hash_match`. Old
  `extension/validated/source/fragments` gone — `field-labels.js` needs the new keys.
- Summary: surface row (no `format`) `surface_verdict`, `zero_percent`, `high_entropy_percent`, `swept_percent`,
  `stride_bytes` (+`detail` on refusal); per-format rows `format`, `headers_found`, `failed_validation`, `not_relevant`,
  `duplicates`, `kept`, `why_dropped`.
- Rule 5: `CarvedNameAnalyzer` consumes `Recovered *`; `MergeIntoCarves` not built; dedupe rows carry `occurrence_count`, so
  never assume one fact per offset. Footprint prefix "Carved Files:", refusal "Carving REFUSED:".
- Test seams (static, xUnit collection "CarvingSeams"): `MaxFiles`, `MaxTotalBytes`, `EncryptedStopAfterBytes`,
  `EncryptedMinSamples`, `GuardOverride`.
- Unverified: per-OS guard resolvers on real devices (only the Mac tripwire ran); perf untimed; early stop needs 1 GiB non-zero.
- Targeted tests at commit: 228/228.

## 4. Remaining work, in order

1. ~~Chunk 2~~ done `20abc6e`.
2. **Chunk 3** (collector-dev; report part may go to report-frontend) — rule 5 NTFS deleted-record merge, report view
   (`Recovered *` groups + `Carving Summary`, relative `<img>` grid), gzip rotated-log rule only if measurement 1 supports it, docs.
3. **test-engineer → code-reviewer → security-auditor** over the whole overhaul; fixes go back to the collector-dev that wrote
   the code (SendMessage) — if that agent died with a chat, a fresh collector-dev with the diff + findings. Orchestrator runs the
   full suite once.
4. **Real-host gate** (plan §4): seed T7 APFS + exFAT/USB (create all, then delete), carve → seeds come back, nothing noisy;
   laptop `C:` with output on T7 (≥95 % of ≤256 px PNGs dropped; 256² JPEG avatar + 192² opaque PNG seeds kept); Linux VM ext4
   with output on `/dev/shm` (gzip-name measurement); Mac internal → "encrypted", 0 carves; output-on-target refused on every OS.
5. Update `docs/MODULE-INTELLIGENCE-PASS.md` + `docs/CROSS-OS-PARITY-CHECKLIST.md`; merge `carving-precision` → `main`, push, no tag.

## 5. Paste-ready briefs

**Chunk 2 (subagent_type: collector-dev):**
> Repo /Users/priyanshu/Desktop/Forensic Tool/ForenSight, branch `carving-precision`. Read CLAUDE.md,
> docs/HANDOFF-SESSION-2026-10-01.md §2, docs/HANDOFF-SESSION-2026-10-01b.md §2–§3, and docs/PLAN-CARVING-PRECISION.md in
> full (§4 is the approved plan). Chunk 1 is committed (`ae703e9`). Implement **Chunk 2 only** of §4: self-carve guard (REFUSE,
> fail closed, before any directory is created), relevance chain (pixel floor + icon heuristic, never by byte size), known-good
> hash drop + known-bad override via HashMatcher, hash dedupe, EXIF via ImageSharp Identify, encrypted/zeroed-surface verdict and
> early stop, caps that count kept objects only (move the budget out of the engine), buffered publish, per-format
> found → validated → relevant → kept footprint table with every drop reason (100 % disclosed), and the new schema/groups — rename
> `Carved File` and `CarvedNameAnalyzer`'s key together. Collectors keep Severity = null; read-only; one-line code comments;
> targeted tests only (carving + anything touched), no full suite; do not commit. Report files changed, tests run with counts,
> deviations, and what chunk 3 must know.

**Chunk 3 (subagent_type: collector-dev):** same preamble plus "and §3b", "Chunk 2 is committed (`20abc6e`)", implement **Chunk 3 only** of §4.

**Test / review / audit (after chunk 3):** test-engineer — synthetic fixtures only per plan §4 test list (valid / truncated /
corrupt / magic-only / non-aligned / icon / known-hash per format; random surface → encrypted disclosure + 0 carves;
output-on-target → refusal; forensic-integrity suite green). code-reviewer — correctness + over-engineering over
`git diff main...carving-precision`. security-auditor — zero footprint, no write to the target, bomb caps on every validator,
disclosure completeness.
