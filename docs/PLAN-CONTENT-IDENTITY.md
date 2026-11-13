# Plan — global content identity (hash once, skip repeat copies)

Opus plan, 2026-11-13, measured on the 12 Nov sweep. **Status: awaiting operator approval.** No gateway needed (perf/output change to approved modules #10, keyword-hash, file-category); add amendment notes to `docs/gateways/content-search-index.md` and `keyword-hash.md`.

## Measured baseline (12 Nov sweep)
- 3,967 `Document Content` facts, 2,604 distinct contents → **34% are byte-identical copies** (text 3,171→2,024, PDF 271→153, image 430→366, PPTX 38→18).
- Image OCR already reuses by SHA-256 (10,779 images hashed, 2,259 reused; 3,303 s hashing, 17,848 s tesseract, summed). Scanned-PDF OCR has NO reuse.
- Defects found: `ImageHasher.cs:32` uses plain `FileStream` (no `O_NOATIME` on Linux) and computes MD5+SHA-256 with 2×4 MiB buffers per file.

## Design
- `common/ContentIdentity` in `context.ScanMemo` (pattern: `HashMatcher.Load`). Per-path `Lazy<Task<Id>>` (sha256, size, mtime), sha → leader path. SHA-256 only, via `ReadOnlyOpen`, 80 KB buffer. `Record(path, sha)` lets File Hash / OCR deposit hashes they computed anyway.
- **Size gate**: only files sharing a size with another candidate are pre-hashed → zero extra reads for unique files.
- **Deterministic leader** = first copy in candidate order. If the leader's extraction degrades, copies extract themselves.
- **A repeat skips**: text extraction, OCR (image + scanned PDF), EML/MSG attachment recursion, keyword/regex/PII over text, YARA, known-hash lookup, thumbnail/page render.
- **Stays per path**: path/dir/source_root/timestamps, noise classification, path/filename keyword hits, xattrs/quarantine/ADS (other collectors), Content Index staleness baseline, correlation projections.
- `TextlessFilter.Keep` must keep copy facts.

## Output
- Copy fact: `Document Content` with path, directory, format, `source_doc_sha256`, `same_content_as` (leader), `extraction_method = "identical to an earlier file, not re-read"`, no text.
- Analyzer folds from copy facts → `pathCount` / `alsoFoundAt`; YARA scans one path per hash and fans out; known-hash folds the same.
- Labels: `source_doc_sha256` → "File SHA-256"; `sha256` → "SHA-256" (current "Extracted Content SHA-256" is wrong); `same_content_as` → "Same Content As". Briefs for Document Content + File Hash gain a SHA-256 line.
- Footprint line per module: files hashed, distinct contents, copies not re-extracted, bytes not re-read, OCR runs avoided, unique-size files skipped, hash seconds.
- `docs/report-data-contract.md` §Content identity.

## Standards
- New CLAUDE.md table row "Content identity". Back-fill rows in `MODULE-INTELLIGENCE-PASS.md` Phase 4: contentextraction, filecategory, keywordhash, thumbnails, liveioc (record), linux.containers.lab (record); carving already ✓; deleted/mobile/wallet N/A.

## Live Triage
Recommendation: **do not hash every file in Live** — no extraction runs there, and walk-wide reads advance atime on macOS/Windows (no `O_NOATIME`) and cost hours. Hash only files entering a heavy step; `--hash-all` stays the opt-in.

## Build order
1. `ContentIdentity` + SHA-256-only hasher on `ReadOnlyOpen` (tests: one read under concurrency, size/mtime invalidation, unreadable → null, deterministic leader).
2. Content Extraction pre-pass + copy facts (synthetic fixture ~200 files, half copies; per-path source_root/noise; leader-degrade fallback).
3. OCR uses the service hash (remove `ShaByPath`).
4. `FileHashProvider` records into the service.
5. Keyword/Hash analyzer: fold from copy facts, YARA by hash, known-hash fold.
6. Content Index export: copy rows resolve to leader text.
7. Report: labels, briefs, template, data contract, optional `Norm.Sha256` join.
8. Docs: CLAUDE.md row + back-fill.
9. Measure: synthetic, then the real-host Lab sweep vs `reports/lab-timing-3/TIMING.md`.

## Decisions (operator, 2026-11-14) — ALL AS RECOMMENDED
1. Live Triage: no walk-wide hashing. 2. Copy facts light (no text). 3. YES — add a SHA-256 correlation join so identical copies link in the graph. 4. Keep `source_doc_sha256`, relabel "File SHA-256". 5. Leader = first in sweep order.

## Open decisions (original wording, now answered above)
1. Live scope — no walk-wide hashing (recommended) or an opt-in?
2. Copy facts light (no text, recommended) or full?
3. Add a SHA-256 correlation join so identical copies link in the graph?
4. Keep field name `source_doc_sha256` and change only the label (recommended) vs rename?
5. Leader = first in sweep order (recommended) or oldest mtime?
