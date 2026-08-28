# Handoff — Document Text (Gateway #9) OCR repair

**Date:** 2026-08-29 · **Commit:** `9510b0d` · **Host verified on:** macOS 15 arm64, tesseract 5.5.1

## 1. The reported problem

"Document text module is not working." Two symptoms: OCR/PDF text extraction produced nothing,
and extracted text was clogged with framework noise (matplotlib, node_modules, Python scripts).

## 2. What was suggested (Gemini plan) — and what was wrong with it

The proposed plan was to bundle `pdfium.dylib` / `pdfium.dll` / `libpdfium.so` and dynamically
load the right one at runtime, add `TESSDATA_PREFIX` support, and add `ARTEFACT_CATEGORY` +
`IS_HIGH_VALUE_HIT` fields to the extraction schema.

Three parts of that conflict with this codebase and were **not** implemented as written:

- **Loading a native pdfium shared library is Option B in `docs/gateways/doc-ocr-content-extraction.md`
  §4, explicitly REJECTED** — it puts a hostile-file native parser in the evidence-handling process.
  The gateway locked CLI/process-isolation instead.
- **`ARTEFACT_CATEGORY` / `IS_HIGH_VALUE_HIT` on the extraction output violates the collector/analyzer
  split** (§0.1): collectors emit facts, analyzers judge. Categorisation belongs in the analyzer —
  and it was already there (see §4 below).
- **Excluding noise at ingestion** contradicts Gateway #19's deliberate design: a dependency directory
  is a known hiding place, so noise is *classified*, never dropped.

The plan was also written as if nothing existed. In fact the module was fully built; it was broken
in three specific ways that only a real-host run exposes.

## 3. Verification performed (real host, not unit tests)

Built the CLI, made a fixture (plain text + a PNG of text + an image-only PDF + `node_modules/` and
`site-packages/` copies), and ran:

```
triage scan --module crossplatform.contentextraction --target <fixture> \
  --lab --content-extraction --case-number ... --license dev-license/license.forensight --sidecar <sidecar>
```

**Before:** `scan_note.png` → `tesseract/tessdata not provisioned`; `scanned_contract.pdf` →
`pdfium rasterizer not provisioned`; `node_modules/readme.md` → extracted with `noise_class=None`.

Then provisioned tesseract from Homebrew and re-ran — this is what exposed the real bug:
`scan_note.png` came back **`extraction_error=None`, `text_content=""`, `ocr_confidence=None`**.
OCR "succeeded" and produced nothing. Reproducing the exact child invocation by hand gave the answer:

```
read_params_file: Can't open tsv
```

## 4. Root causes found and fixed

| # | Root cause | Fix |
|---|---|---|
| 1 | `OcrSidecarRunner` passed a bare `tsv` arg. Tesseract resolves that as a **config name** at `<tessdata>/configs/tsv`. A sidecar with only `eng.traineddata` has no `configs/`, so tesseract fell back to plain text **and still exited 0**. | Pass `-c tessedit_create_tsv=1` — same output, no config file needed. |
| 2 | `ParseTsv` returned an empty string for non-TSV input, with **no error** — a broken invocation was indistinguishable from "image has no text". | `ParseTsv` now reports whether output was TSV-shaped; non-TSV is surfaced as a fault, never an empty transcription. |
| 3 | The scanned-PDF path shelled out to **`pdfium_test`, which ships in no pdfium release on any OS** (the project publishes shared libraries only). Every image-only PDF degraded. | Removed the native rasterizer entirely. PdfPig (already referenced) extracts the embedded page image in managed code, with a raw passthrough for DCTDecode/JPX (those bytes are already a valid JPEG/JP2 that leptonica reads). **Tesseract is now the only native binary this module needs.** |
| 4 | `sidecar/ocr/` was never provisioned by anything. | `tools/provision-sidecar.py` gains `--only` and an `ocr` step (tessdata download + tesseract copy + a **run-check** that catches a non-portable binary at HQ). |
| 5 | Dependency trees were not classified as noise. | 13 cross-OS rules added to `noise-rules.json` (node_modules, site-packages, dist-packages, .venv, Python.framework, vendor, Pods, .git, cargo/gradle/nuget caches, macOS Frameworks). Classified, still collected. |

**Why this survived three review gates:** `ContentExtractionOcrProvisionedTests` was *compensating* for
root cause 1 — it copied `configs/` into its test sidecar and its own comment described the silent
plain-text fallback as "not really tesseract's fault". That copy is now removed and replaced with an
`ocr_confidence` assertion, which is the only signal separating real TSV parsing from silent fallback.

## 5. Phase 2 — no schema change was needed

The analyzer already emitted the requested fields under different names:

- **`ARTEFACT_CATEGORY`** = the `listName` field, which is the regex list's **file stem**.
- **`IS_HIGH_VALUE_HIT`** = `Severity`.

So the work was data, not schema: three versioned regex lists now ship from the provisioning script
(`sidecar/` is gitignored, so they previously existed only on this machine), and regex lists now honour
the **existing** `<name>.high.txt` severity convention already used by hashsets — reusing
`HashsetLoader.ParseSeveritySuffix` rather than adding a parallel mechanism.

Gaps closed: IFSC, Indian passport, private keys, AWS/GitHub/Slack/Google keys, labelled bank accounts.
Already covered by `PiiEngine` and left alone: cards (Luhn-validated), UPI (PSP-handle validated),
Bitcoin (Base58Check + Bech32), Ethereum (EIP-55), plus PAN/Aadhaar/SSN/NI/IBAN/SWIFT.

## 6. Final clean-room result

Sidecar built from scratch by `provision-sidecar.py --only ocr,lea-regex`, then one scan:

```
scanned_contract.pdf   ocr-tesseract+embedded-image   conf=37.2   noise=None
scan_note.png          ocr-tesseract                  conf=38.7   noise=None
ledger.txt             plaintext                                  noise=None
readme.md (node_modules) plaintext                                noise=system-churn

High    credentials-secrets  n=4     High    PII (Luhn card, BTC)  n=4
Medium  financial-accounts   n=4     Medium  PII (UPI, ETH)        n=4
Medium  identity-documents   n=8
```

Tests: **1638 passed**. 5 failures are **pre-existing** — confirmed by stashing all changes and
re-running on a clean tree (`ReleaseAnchorGuardPinTests` acquirer-manifest pin drift, two
`SpotlightStoreParserTests` real-host fixtures; two CLI-integrity tests pass in isolation and
only fail under parallel interference).

## 7. Still open

- **Windows and Linux are UNVERIFIED.** The code is OS-agnostic (`Path.Combine` +
  `OperatingSystem.IsWindows()`, no hardcoded separators) and the rasterizer removal makes the
  scanned-PDF path pure-managed and therefore identical on all three, but neither OCR path has been
  run on a real Windows or Linux host. `docs/CROSS-OS-VERIFICATION-QUEUE.md` is the right home.
- **Redistributable tesseract bundling is unsolved.** `provision-sidecar.py --only ocr` copies the
  local binary and *checks that it runs*, but a Homebrew tesseract links against
  `/opt/homebrew/**` dylibs and will not run on a target machine as-is. Needs either a static build
  or a dylib-closure bundling step per OS. The run-check surfaces this at HQ rather than on-scene.
- **`TESSDATA_PREFIX` was deliberately NOT added.** `--tessdata-dir` already points at the sidecar,
  and honouring a target machine's environment variable would read OCR language data off the
  evidence host — wrong for an offline USB-sidecar tool. `--sidecar` relocates the whole tree.
- **Masked hover-to-reveal document preview: NOT built — needs your decision.** It reverses a locked,
  user-decided policy. Gateway #9 §6 Q9 (decided 2026-07-27) states the on-screen report renders
  everything in cleartext and *explicitly supersedes* an earlier 2026-07-26 reveal-on-demand
  amendment; masking applies only to credential fields in CSV/JSON exports. Reintroducing masking in
  the report re-opens that. Say the word and it's a contained change to
  `src/report-template/src/modules/facts-table.js` + `data.js`.
