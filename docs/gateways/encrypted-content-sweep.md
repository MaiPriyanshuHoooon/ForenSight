# Gateway #14 — Encrypted-Content Sweep (reach + small-file extension of Gateway #5)

> **Status:** 🟡 GATEWAY DRAFTED — AWAITING APPROVAL (2026-07-29). Structural gap analysis + blueprint
> comparison below; no implementation code until this is approved or modified per Planning.md §0.1.
>
> Inherits and REUSES the locked decisions + built code of **Gateway #5** (`encryption-fde.md`,
> `EncryptionFileTriage` / `EncryptionScan.ShannonEntropy` / `EncryptionSeverityAnalyzer`) and the
> **Gateway #3** file-walk machinery. This gateway does **not** re-argue *how to detect* an encrypted
> file — that engine exists. It extends **where** that engine looks and **which sizes/formats** it catches.

---

## 0. What this is (and what it is NOT)

Gateway #5 already ships working encrypted-**file** detection, demonstrated 2026-07-29:

| Capability | Status |
|---|---|
| EFS bit · encrypted-archive bit · entropy "Potential Encrypted Container" heuristic | ✅ built (Gateway #5 §9.2 `EncryptionFileTriage`, opt-in `--encryption-file-triage`) |
| Whole-disk FDE (FileVault/BitLocker/LUKS) + encryptor-process scan | ✅ built (Gateway #5) |

The **two honest gaps** that keep us short of OUTRIDER / Passware "find *any* encrypted file anywhere":

1. **Reach.** The §9.2 triage rides the **file-category walk**, whose roots are catalog-driven
   (known high-value dirs + removable volumes). It does **not** sweep an arbitrary `--target` folder or
   the whole filesystem — verified 2026-07-29: synthetic encrypted files in `/tmp` were invisible until
   moved onto a walked removable volume.
2. **Small-file coverage.** Both the archive-bit and entropy body-reads are gated to files **≥ 5 MB**, so
   a 200 KB encrypted ZIP, a GPG'd document, or an encrypted Office/PDF slips through.

**This gateway = a target-rooted, small-file-aware encrypted-content pass that reuses the built detectors.**
It is NOT: a re-implementation of detection (Gateway #5 owns that); a decryption/cracking feature (we detect,
never crack — same detect-here/decrypt-elsewhere line as EnCase/Passware); or full-content indexing (that is
Gateway #10, Lab-only).

**Hard boundary (kept):** VeraCrypt/TrueCrypt *file* containers remain **heuristic-only** ("Potential
Encrypted Container — not confirmable", §5 Q4) because a headerless container is mathematically
indistinguishable from random data. Format-flagged files (encrypted ZIP/Office/PDF/GPG) are **confirmable**
and scored higher.

## 1. How tier-one tools handle it

| Tool | Encrypted-file discovery | Notes |
|---|---|---|
| **Magnet OUTRIDER** | ✅ scans a system/target and flags encrypted content on-scene | The triage analog; read-only, urgent-banner-first |
| **Magnet Encrypted Disk Detector (EDD)** | ✅ signatures + entropy for TrueCrypt/VeraCrypt/BitLocker/PGP/Safeboot | Free, the direct algorithm precedent — signature-first, entropy for the headerless case |
| **Passware Encryption Analyzer** (free) | ✅ **scans a computer/image and reports every password-protected & encrypted file** | The closest "find *any* encrypted file anywhere" analog — per-format detectors across the filesystem |
| **AXIOM / EnCase / FTK** | ✅ index + flag protected files; defer decryption to a keyed module | Detect-here / decrypt-elsewhere, same separation we keep |

**Pattern:** the discovery tier is **per-format signature/flag detection across the target**, with an
**entropy fallback** only for headerless containers. Nobody does a blind entropy sweep of every file
(compressed media would flood it) — the format-flag pass is the precise, low-false-positive workhorse.

## 2. Open-source baseline

- **Passware Encryption Analyzer / Magnet EDD** — the reference behaviour: walk the target, apply per-format
  encrypted-file recognisers, report protected files.
- **Per-format flags (all cheap header reads, no size gate needed):** ZIP general-purpose-bit-flag bit 0
  (+ WinZip-AES `0x9901` extra field); OOXML/legacy Office = CFBF (`D0 CF 11 E0`) with an `EncryptionInfo`
  stream; PDF `/Encrypt` in the trailer; RAR4 `0x04` / RAR5 encryption header; 7z header-encryption flag;
  OpenPGP packet tags / `-----BEGIN PGP MESSAGE-----`; age `age-encryption.org/v1` / `-----BEGIN AGE…`.
- **`libmagic`/`file`, `binwalk -E`, `ent`** — entropy + magic tooling; confirm the signature-first,
  entropy-second split.
- **Already in this repo (reuse, don't rebuild):** `EncryptionFileTriage` (EFS/archive-bit/entropy),
  `EncryptionScan.ShannonEntropy` + the `EncryptionThresholds` (7.7 / 5 MB), the Gateway #3 bounded parallel
  walk, and `EncryptionSeverityAnalyzer` (state→severity). This gateway adds detectors + a walk root, not a
  new dependency.

## 3. Magnet OUTRIDER cross-reference (weighted heaviest)

OUTRIDER + its sibling EDD do exactly signature-first-plus-entropy encrypted-content discovery on-scene,
read-only, banner-first. That confirms both the algorithm (per-format flags, entropy only for the headerless
container) and the scope line: **discover and flag protected files across the target; never crack them.**
Our residual gap vs OUTRIDER is purely *reach + small-file*, which is what this gateway closes.

## 4. Architectural options

### Option A — Widen the existing residue triage in place
Lower the 5 MB gate and add per-format signatures to `EncryptionFileTriage`, still riding the file-category
walk roots.
- ➕ Smallest diff; reuses everything.
- ➖ **Does not fix reach** — still only category roots + removable volumes; an arbitrary `--target` evidence
  folder or a full-disk sweep is still impossible. Fails the actual ask.

### Option B — Target-rooted encrypted-content pass (signature-first, entropy-second) — **RECOMMENDED**
Give encrypted-content detection its **own walk rooted at `context.TargetPath`** (decoupled from the category
catalog roots), plus an opt-in full-filesystem mode. Two tiers on each file:
1. **Per-format signature/flag check** — a small bounded header read on **every** walked file (no size gate),
   recognising encrypted ZIP/7z/RAR/Office/PDF/GPG/age. Confirmable → higher severity.
2. **Entropy container heuristic** — the existing `ShannonEntropy` path, kept **size-gated (÷512, ≥ min, no
   magic)** because it is the only false-positive-prone tier; headerless-container case only.
Live Triage = tier 1 only (fast, cheap). Lab = tier 1 + tier 2. Reuses `EncryptionFileTriage` detectors +
`EncryptionSeverityAnalyzer` scoring; adds the per-format recognisers + the target-rooted walk.
- ➕ Fixes reach **and** small-file coverage; CLI-first (headless `scan --target <dir> --encrypted-content`);
  low false-positive (signatures are exact); no new dependency; honours the confirmable-vs-heuristic split.
- ➖ More code than A — per-format recognisers + a second walk surface (bounded-depth, parallel, reusing the
  Gateway #3 walk pattern). PDF `/Encrypt` needs a minimal trailer parse.

### Option C — Blind entropy sweep of every file
Entropy-score every file regardless of format/size.
- ➕ Conceptually simplest "catch everything".
- ➖ **False-positive storm** — compressed media (JPEG/ZIP/MP4/PNG) are all high-entropy; slow full-body reads;
  the size+÷512+no-magic gate exists precisely to prevent this. Rejected (fights the "live = fast" + honest-
  reporting pillars).

## 5. Recommendation

**Adopt Option B.** A target-rooted, signature-first / entropy-second encrypted-content pass that reuses the
built Gateway #5 detectors and Gateway #3 walk. It closes the exact OUTRIDER/Passware gap (reach + small
files) without re-implementing detection, keeps false positives low (exact format flags do the heavy lifting;
entropy stays gated and honestly labelled), stays CLI-first, and adds no dependency. Option A is the fallback
if a second walk surface proves disproportionate; Option C is rejected.

**Open scope questions to lock at approval:**
1. **Formats in v1** — encrypted ZIP (+ WinZip-AES) · 7z · RAR4/5 · OOXML+legacy Office · PDF `/Encrypt` ·
   OpenPGP · age. All of these, or a subset (e.g. defer PDF trailer-parse / age)?
2. **Walk root** — arbitrary `--target` only, or also an opt-in **full-filesystem** mode
   (`--encrypted-content-sweep-all`) with bounded depth? Live-Triage-safe default vs Lab-only for full-fs?
3. **Mode split** — tier-1 signatures in Live Triage (fast, no size gate); tier-2 entropy Lab-only? (Recommend
   yes — signatures are cheap and confirmable, entropy is the slow/uncertain one.)
4. **Severity** — a **format-flagged** encrypted file is confirmable → **High** (like the EFS/archive bit);
   the entropy container stays **Medium** "heuristic — not confirmable". Confirm the two-tier scoring.
5. **False-positive controls** — keep the ÷512 + size + no-magic gate on the entropy tier; skip entropy on
   known-compressed extensions to cut noise; retain the verbatim honest-ceiling label. Confirm.

**Module shape (for the plan, post-approval):** the target-rooted pass lives in `crossplatform.encryption`
(which today does not walk files) reusing `EncryptionFileTriage`, OR extends the file-category walk to accept
`--target` as an additional root — decided at plan time. Parity: closes the encrypted-**file** half of the
"Crypto wallet / encrypted file detection" row and matches EDD/Passware reach.

---

> Please review this structural gap analysis and blueprint comparison. Once you approve or modify these requirements, I will provide the step-by-step C# architecture plan and execution blocks to build this module from scratch.
