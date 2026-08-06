# Biggest capability gaps — the build queue

**This is a sequenced queue, not a fourth ledger.** The full row-by-row inventory lives in
`DEFERRED-FEATURE-MATRIX.md` (79 rows), `DEFERRED-FEATURES.md` (the prose reasoning) and
`GATEWAY-TRACKER.md` (the checkbox view). This file answers one question only: **what do we build
next, and why that order.**

Every claim here was verified against source on 2026-08-06, not copied between docs. Re-verify
before starting an item — this repo's ledgers have drifted in both directions before.

Ordering principle: **correctness before capability.** A tool that reports a deletion that never
happened is worse than a tool that reports nothing, because an investigator will act on it. So the
two things that are actively wrong come before the things that are merely missing.

---

## P0 — Actively broken. Build these first.

These are not "High" rows. They are shipped code that produces wrong or empty output while looking
healthy, which is the failure mode CLAUDE.md's Real-Host Verification Gate exists to catch.

### P0.1 — FSEvents parses 0 records on any modern Mac
- **Gateway:** #15 · **State:** `[~]` code exists, does not work on a real host
- **Measured:** 174 log files read → **0 facts**, on the dev host, 2026-08-06.
- **Cause:** `FsEventsParser.cs:49-50` accepts only the `1SLD` / `2SLD` page magics. The first page
  signature of every real file on the host is unrecognized — a case `:115` already anticipated as
  "a future DLS3+ format". (A separate path bug — reading `/.fseventsd`, which exists on no
  Catalina+ Mac — was already fixed and committed.)
- **Why it matters:** FSEvents is macOS's own log of file deletions **with paths, needing no
  snapshot**. On a Mac with no local snapshots — the common case — it is the best available answer
  to "what did the suspect delete". It also blocks the drafted Live-tier amendment.
- **Next step:** run `dls-magic.sh` against the real store to identify the actual page format, then
  extend the parser. Do not guess the format.
- **Done when:** a real-host run produces a non-zero record count AND a tripwire test fails if the
  candidate paths stop resolving.

### P0.2 — FileVault RAW tier can fabricate deletions (B1) + symlinked `--output` escape (B2)
- **Gateway:** #11 · **Detail:** `GATEWAY-TRACKER.md` **Part D**
- **B1:** `live.Count == 0` (`MacDeletedCollector.cs:293,481`) is not the only fabricating
  condition. `ParseBTreeLeafEntries` silently drops out-of-bounds entries, those inodes all resolve
  to path `"/"`, and the dictionary overwrite collapses N losses into 1 — the guard passes and every
  unmatched snapshot path is emitted `recoverable=true`. Reachable **innocently** (a truncated `dd`
  image; `ReadAt` zero-pads short reads), not only adversarially.
  **Approved fix (user, 2026-08-06): prove-completeness-or-refuse** — run the diff ONLY when the
  live tree is provably complete. Not a fifth guard.
- **B2:** F7 (`:121-129`) resolves `--output`'s container with `stat -f %Sd`, which is **lstat**, and
  `Path.GetFullPath` does not resolve links — so a symlinked `--output` pointing into the target
  volume passes the container check and creates a directory **on the seized disk**. It also fails
  OPEN when resolution fails.
- **Note:** the MOUNT tier is sound (per-path `CheckLiveness`, under-reports rather than fabricates,
  real-host no-fabrication run passed). Only the RAW tier is affected.
- **Done when:** the hostile matrix is re-run on real hardware, not just re-read in source.

---

## P1 — NSRL known-good at scale (the H1 mmap store)

- **Gateway:** #4 · **Blocks:** §17 "Ship the databases" from ever completing
- **The wall, measured:** RDS 2026.06.1 Modern Minimal = **72,877,109 distinct SHA-256**, published
  only as multi-GB SQLite. `HashsetLoader` caps at **5,000,000 entries / 256 MB**, holds everything
  in memory, and has no SQLite reader. **14× over budget.** This is not a download problem — no
  amount of fetching fixes it.
- **Why it is P1:** known-good suppression is what makes triage *fast*. It is how an OUTRIDER-class
  tool turns 500 GB into something an officer can review on-scene. Today ForenSight has good
  known-bad matching (1,115,916 abuse.ch hashes, provisioned + verified) but **no noise reduction**.
- **Industry check:** FTK's KFF, X-Ways, Autopsy and EnCase all consume NSRL, and **none of them
  load it into RAM** — they all use an indexed on-disk format. The deferred USB-file-backed mmap
  store is the design the field already converged on, not a shortcut.
- **Scope:** mmap-backed hashset store + a SQLite→sorted-hash extractor for the RDSv3 format, with
  the existing 5M/256 MB caps kept as the backstop for the in-memory tier.
- **Done when:** a real RDS Modern Minimal set loads and suppresses on a real scan, disclosed with
  its currency stamp, without materializing in memory.

---

## P2 — EVTX (Windows event logs)

- **Gateway:** #15 · **State:** explicitly deferred, never built
- **Why:** logons, service installs, RDP sessions, USB insertions, PowerShell execution. A core DFIR
  source that every tier-1 tool reads and ForenSight currently cannot see at all. This is the single
  largest *missing evidence source*, as opposed to a depth gap.
- **Why it was deferred:** no offline-mirrorable parser library was found, and hand-rolling binary
  XML was judged too risky to do implicitly. That judgement still stands — **this likely wants its
  own Gateway Review** rather than being folded into #15.
- **Done when:** gateway approved, then a parser that fails closed on malformed chunks.

---

## P3 — Carving depth (#12) — step 1 of 3 DONE 2026-08-07

Round 1 shipped with three ceilings that together meant "recovers small, contiguous files from a
small image". **All three traced to one root cause**: `SignatureCarver.Carve` took a `byte[]`, and
`CarvingModule.ReadTarget` materialized up to `ReadCapBytes` = 2 GB into it.

**Forced dependency order — do NOT reorder:**

### 1. Streaming device carve — ✅ DONE 2026-08-07
`Carve` now takes a `Stream` + surface length (or `<= 0` for a device that reports none, scanning to
the first short read). `ReadCapBytes` is gone; no buffer of the target exists. Design as drafted:
sliding window with `maxHeader - 1` overlap for DETECTION, targeted forward stream with a
`footer - 1` carry for FOOTER SEARCH, and chunked copy-while-hashing for EXTRACTION, so a 500 MB
SQLite body never lands in RAM. `maxFiles` / `maxTotalBytes` still bound the run — and hitting either
is now disclosed in the footprint log ("the surface past the last carved offset was NOT scanned"),
which it silently wasn't before.

Two follow-on changes the rewrite forced:
- **Validators take `(prefix ≤ 64 B, length)`, not the whole body** — materializing a body to run
  `len >= 512` defeats the point. Every curated validator only ever needed those two things.
- **`SearchValues<byte>.IndexOfAny` for the header-byte skip.** Byte-at-a-time made the scan loop the
  whole cost at device scale; measured 23 s → 1 s on the 2 GiB test alone.

**Real-host verified 2026-08-07** (CLI, `Release`, real binary): 3 GiB sparse image, 4 objects planted
at deliberately hostile offsets — 12 bytes before the 8 MiB window boundary, at `0x80001000` (past
the old 2 GiB cap, i.e. invisible before this change), and near end-of-surface. All 4 recovered, all
4 SHA-256 byte-exact against the planted originals, 2.5 s wall including process start.

### 2. Free-space-only scan (second — biggest speed win)
Rides on streaming: read the filesystem allocation bitmap and stream ONLY the free extents instead of
the whole device. Same scan loop, different input ranges. Do not attempt before streaming exists.

### 3. Fragmented-file carve (last, hardest)
Needs both of the above plus per-format structural reassembly. Still recovers only a fragmented
file's first fragment.

**Remaining effort:** steps 2–3 only. Start each with a fresh context — this is evidence-recovery
code whose failure mode is silently truncated output.

---

## P4 — The rest, ranked within their gateway

Pull the full text from `DEFERRED-FEATURE-MATRIX.md`. Grouped here only so nothing gets lost.

| Gateway | High items left |
|---|---|
| **#2 Browser** | Password/cookie decryption (DPAPI/Keychain/NSS) · deleted + incognito history recovery |
| **#7 RAM** | Real RAM-size probe (`hw.memsize` / `/proc/meminfo` / `GlobalMemoryStatusEx`) · capture-manifest download link in the report · court-defensible driver load **and unload** fields |
| **#14 Encrypted sweep** | Sweep any folder · catch small encrypted files — **gateway still drafted, awaiting approval** |
| **#1 OS Artifacts** | macOS keychain secret parse (**gateway-worthy on its own**) · adopt the raw volume reader into existing collectors |
| **#8 Licensing** | Licence file picker + polished refusal banner · Win/Linux controller-serial readers unverified on real hardware |
| **#13 Filter** | Smart filter inside the Avalonia app (report-only today; its #17 facts-grid prerequisite is now built) |
| **#3 File Category** | Crypto-wallet deep parse · `$MFT` fast-path enumeration |
| **#6 Live IoC** | Windows process cmdline + owning user · active network sweep (flag exists, inert) |
| **#11 Deleted files** | Multi-level APFS B-tree descent (single-leaf only today → large volumes under-report) |
| **Report/GUI** | Mask `pin`/`token`/`credential`/`ssh_keys`, not just password-shaped keys · date-filter UTC/local skew · detail-row DOM still eager within a built view |
| **§17 Packaging** | NativeAOT single-file publish must extract no native libs to target temp |

---

---

## Design note — which database tiers belong in Live Triage vs Lab Mode

Asked 2026-08-06. Answered against the code, not preference. Three findings drive it:

1. **The abuse.ch export carries NO file size.** Its 14 columns are `first_seen_utc, sha256, md5,
   sha1, reporter, file_name, file_type_guess, mime_type, signature, clamav, vtpercent, imphash,
   ssdeep, tlsh`. No size field exists to extract. So `HasSizelessSet` is permanently true for this
   source, and `FileCategoryModule.cs:95` therefore **hashes every category-matched candidate** —
   the MAG24 size prefilter can never engage for abuse.ch data.
2. **YARA is NOT Lab-gated.** `KeywordHashAnalyzerModule.cs:154` runs it whenever the sidecar has
   both a binary and rules — bounded only by residue-only candidacy and `MaxYaraCandidatesPerBatch`.
   The rules are now provisioned; the moment the per-OS `yara` binary is compiled and dropped in,
   **YARA starts running on-scene by default**.
3. Known-good suppression is checked BEFORE known-bad can fire (`HashMatcher.cs:28`, FTK's
   Ignore-then-Alert discipline). Without NSRL, there is nothing suppressing the candidate set that
   finding 1 forces us to hash.

**Recommendation:**

| Tier | Mode | Reasoning |
|---|---|---|
| **OUI lookup** | **Live** | A dictionary lookup on data already collected. Free. |
| **Known-good (NSRL)** | **Live** — highest priority | It is the *noise reducer*. Running it later defeats its purpose; it exists to shrink what Live Triage has to touch. |
| **Known-bad (abuse.ch)** | **Live** | Matches what OUTRIDER does on-scene. But see finding 1 — it is materially more expensive than the design assumed, and stays so until NSRL suppression lands in front of it. |
| **YARA content rules** | **Lab** — change this | Full-content pattern matching over file bodies is exactly the "heavy analysis meant to run later at HQ" that CLAUDE.md reserves for Lab Mode. Its own gateway says "hash-first, YARA-last, never the bottleneck"; ungated in Live it *is* the bottleneck. |
| **Keyword lists** | **Both, split** | Filename/metadata matching is cheap → Live. Matching inside file *bodies* needs content extraction, which is already Lab-gated → Lab. |

**Action implied:** gate the YARA tier behind `LabMode` before the `yara` binary is provisioned,
otherwise compiling that binary silently makes every on-scene scan slower. Small change, but it must
land *before* the binary does, not after.

---

## Not on this queue, deliberately

- **Ship the databases (§17)** — 3 of 6 done and verified (abuse.ch 1,115,916 hashes · IEEE OUI
  39,903 · YARA Forge core). Of the rest: NSRL is **P1 above**, the per-OS `yara` binary is a
  compile chore (VirusTotal ships source only), and keyword lists are yours to author. Re-run
  `tools/provision-sidecar.py` to refresh. Licence review (abuse.ch ToS, YARA Forge per-rule, IEEE)
  is still outstanding before shipping.
- **Real signing keys** — cannot be done in this repo by design; the private half must be generated
  on an offline signing station. The release guard now makes shipping the dev key impossible, so
  this is a signing-station checklist item, not engineering.
- **CSAM detection** — permanently out of scope (user directive 2026-07-27).
- **Decryption / passphrase cracking, FVEK carving from RAM, VeraCrypt hidden-volume confirmation,
  live process-memory scanning** — permanent hard boundaries. Do not build.
