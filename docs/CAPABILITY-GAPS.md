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

## ⛔ PARKED by user directive, 2026-08-07 — do not start without an explicit go-ahead

These three keep their P-numbers and their reasoning below, but they are **out of the build order
until the user says otherwise.** Do not pick them up as "next" no matter how high they rank.

| Item | Where |
|---|---|
| FSEvents parses 0 records | **P0.1** |
| FileVault RAW tier fabrication (B1) + symlinked `--output` escape (B2) | **P0.2** |
| NSRL known-good at scale (the H1 mmap store) | **P1** |

The ordering principle above still holds for everything *not* on this list.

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

## P3 — Carving depth (#12) — ✅ ALL THREE STEPS DONE 2026-08-07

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

### 2. Free-space-only scan — ✅ DONE 2026-08-07
`common/AllocationMap.cs` resolves a volume's free extents; `SignatureCarver.Carve` gained an
extent-list overload. Opt-in via `--carve-free-space-only` (needs `--carve-unallocated`).

**Not the default, deliberately.** Free-space-only is faster but scans LESS — file slack, volume slack
and partially-overwritten allocated regions are skipped. Making it default would silently shrink the
recovery surface, so it is a flag and the scope is stated in the footprint log either way.

**Fails OPEN, never partial.** Any map that cannot be positively parsed — GPT, NTFS, ext4, APFS, a
corrupt BPB, a short read — falls back to the full surface and discloses the reason. There is no
"probably fine" branch: a misread map skips exactly the regions the evidence is in, and the run would
still print "N objects carved".

Coverage: FAT16 / FAT32 / exFAT, bare or MBR-partitioned. Deferred + disclosed: GPT partition tables,
NTFS `$Bitmap`, ext4 block-group bitmaps, APFS space-manager.

**Real-host verified 2026-08-07** on volumes built with `newfs_msdos` / `newfs_exfat`, files written
through the real macOS filesystem and then genuinely deleted:
- FAT32 (256 MB): deleted 400 KB JPEG recovered, SHA-256 byte-exact.
- exFAT (256 MB), one deleted + one still-allocated file: free-space run returned **only** the deleted
  one; the allocated file was correctly never scanned.
- The exFAT run *also came out cleaner than the full-surface run*: full-surface hit a false-positive
  JPEG header in allocated data whose distant footer swallowed the real deleted file, so the full scan
  **missed** evidence the free-space scan found. Skipping allocated space removes false-positive
  headers, so this is a precision win as well as a speed one.
- One real bug this caught that no synthetic test could: the exFAT sector/cluster shifts were being
  read at 0x68/0x69 (actually `FileSystemRevision`/`VolumeFlags`) instead of 0x6C/0x6D, so every real
  exFAT volume was refused. A fixture built from the same wrong constant agrees with the parser and
  passes; only a real volume disagrees. Pinned by
  `AllocationMapTests.ExFat_shift_fields_are_read_at_0x6C_not_0x68`.

### 3. Fragmented-file carve — ✅ DONE 2026-08-07 (for formats that can prove a join)

Two pieces. `FormatStructure` walks a format's own internal length fields — PNG chunk chain, JPEG
marker chain — which does double duty: it kills false-positive headers, and when the bytes stop
matching it reports the size the file itself DECLARED. `TryReassemble` then anchors on the end marker
(the only places a complete file can finish), steps fragment 1 over cluster boundaries, and derives
fragment 2's position from the declared total — one unknown instead of two.

**The governing rule: a join is emitted only when the format's own checksum verifies it.** PNG's
per-chunk CRC-32 means a wrong stitch survives with probability ~2⁻³². Formats with no payload
checksum — JPEG, GIF, PDF, ZIP, TIFF, SQLite, WAV — are **never stitched**, because a marker chain can
only say "parses", never "is the original". A plausible wrong join is not a missed recovery, it is a
file the tool invented and labelled evidence. Refusing is the correct behaviour, and the test suite
weights refusals accordingly.

Facts carry `reassembled` / `fragments` / `fragment_offsets` so a join can be re-derived independently
from the source image, and a reassembled body is never presented as the same class of evidence as a
contiguous one.

**Real-host verified 2026-08-07:** a FAT32 volume filled, holed, then handed a 1 MB PNG so the
allocator was forced to split it — fragment 1 of 512 KB and fragment 2 **22 MB away**, with the file
then deleted. No contiguous copy existed anywhere in the image, so reassembly was the only route.
Recovered SHA-256 byte-exact.

**Three real bugs this round, none of which a green test suite would have shown:**
- The JPEG marker loop required 4 readable bytes but EOI is 2, so any JPEG ending flush with its
  extent was dropped as truncated.
- The entropy scan advanced by `n - 1`, which is **zero** when one byte remains — an infinite loop
  reachable from any truncated JPEG on a seized image. A hang, not a wrong answer.
- Self-review caught the scan resuming past the LAST fragment after a reassembly, which silently
  skipped the entire gap between fragments — ordinary unallocated space that may hold other deleted
  files. Now resumes past the first fragment. Pinned by
  `FragmentedCarveTests.A_file_sitting_in_the_gap_between_two_fragments_is_still_found`.

**Still open:** three-or-more-fragment reassembly; structure walkers for the remaining formats (only
PNG and JPEG have one, the rest still use footer search + a length sanity check); a PhotoRec-scale
signature set.

---

## ▶ THE FEATURE-COMPLETION PASS — the active build list (user-ordered, 2026-08-07)

This is the list we are working through **one item at a time**, in order. It is the Big + Medium
capability tier; the parked block above and the correctness tier (C1–C4, below) are not in it.

### Strike discipline — when an item is BUILT, update all four files in the same commit

1. **`DEFERRED-FEATURES.md`** — strike the row (`~~…~~`), flip 🔴/🟡/⚫ → ✅, note the commit.
2. **`DEFERRED-FEATURE-MATRIX.md`** — same row, same glyph flip. These two are two views of one
   ledger and only drift when one is edited alone.
3. **`GATEWAY-TRACKER.md`** — tick `[ ]` → `[x]` in the relevant Part B/C/D section.
4. **This file** — tick the queue row below and add the one-line real-host verification result.

A row is only ticked after the Real-Host Verification Gate is satisfied *or* the row explicitly
records what could not be verified and why. Never tick on green tests alone.

### Track A — verifiable on this macOS host, no gateway needed. Build these first.

| # | Item | Gateway | Status |
|---|---|---|---|
| A1 | Carving step 2 — free-space-only scan (read the FS allocation bitmap, stream only free extents) | #12 | **[x] DONE 2026-08-07** |
| A2 | Carving step 3 — fragmented-file carve (per-format structural reassembly) | #12 | **[x] DONE 2026-08-07** |
| A3 | Crypto-wallet deep parse (wallet-file internals + browser-extension wallet LevelDB) | #3 | [ ] |
| A4 | Smart filter inside the Avalonia app (report-only today; #17 facts-grid prerequisite is built) | #13 | [ ] |
| A5 | Licence file picker + polished refusal banner | #8 | [ ] |
| A6 | RAM: real size probe (`hw.memsize` / `/proc/meminfo` / `GlobalMemoryStatusEx`) + capture-manifest download link in the report | #7 | [ ] |
| A7 | Browser deleted/incognito history recovery (WAL + unallocated) | #2 | [ ] |

**A8–A13 — OUTRIDER parity gaps**, found by reading a real Magnet OUTRIDER 4.2.0 report 2026-08-07
(scan of a live Win10 host; the file is gitignored, it holds real PII). Queued AFTER A7 by user call.

| # | Item | Gateway | Status |
|---|---|---|---|
| A8 | **Finish the active network sweep** — `--active-network-sweep` ships INERT today, and it is the only place we advertise a flag that does nothing. OUTRIDER returns IP + MAC + hostname + manufacturer; our OUI database (39,903 IEEE) is already provisioned, so only the sweep itself is missing | #6 | [ ] |
| A9 | **EXIF Make / Model / OwnerName** on image hits — device attribution. `exif` appears **nowhere** in our source | #3/#16 | [ ] |
| A10 | **LNK target "Deleted/Moved?" flag** — we parse `target_path` but never test whether the target still exists. OUTRIDER prints it as a column | #15 | [ ] |
| A11 | **Scan-settings table in the report** — OUTRIDER prints all 26 toggles. Answers "what did you NOT look for?", which our footprint log does not | report | [ ] |
| A12 | **Scan-stat header** — paths scanned / analyzed / elapsed. Their real run: 1,014,900 paths in 0:11:11 (~1,500/sec) — our perf target, now a real number | report | [ ] |
| A13 | **Whole-word keyword toggle** + **ZIP first-tier filename scan** + **Wi-Fi currently-visible networks** + **firewall info** + **Windows services** — smaller collector gaps read off their "Collected Files (14)" list | #4/#1/#6 | [ ] |

### Track B — needs a Gateway Review BEFORE any code (Planning.md §0.1)

| # | Item | Gateway | Status |
|---|---|---|---|
| B1 | **Encrypted-Content Sweep** — review already DRAFTED (`gateways/encrypted-content-sweep.md`), only needs the user's approve/modify | #14 | [ ] awaiting approval |
| B2 | **macOS keychain secret parse** — new secret-extraction surface (chainbreaker technique: `/var/db/SystemKey` + direct `System.keychain` parse) | #1 | [ ] review not started |
| B3 | **EVTX (Windows event logs)** — no offline-mirrorable parser found; hand-rolled binary XML judged too risky to fold into #15 implicitly | new | [ ] review not started |
| B4 | **Browser password/cookie/autofill decryption** (DPAPI / Keychain / NSS `key4.db`) — same weight class as B2 | #2 | [ ] review not started |

### Track C — Windows/Linux-only. CANNOT satisfy the Real-Host Verification Gate on this Mac.

Per CLAUDE.md these may be written here but **must not be reported as working** without a real
Windows/Linux host. Each row records what stays unverified.

| # | Item | Gateway | Status |
|---|---|---|---|
| C1 | `$MFT` fast-path enumeration — adopts the already-built `WindowsRawVolumeReader` (currently **zero callers**) | #3 | [ ] |
| C2 | Windows process cmdline + owning user | #6 | [ ] |
| C3 | RAM: court-defensible driver load **and unload** fields | #7 | [ ] |
| C4 | Win/Linux controller-serial readers — pure **verification** task, no code to write | #8 | [ ] |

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
2. ~~**YARA is NOT Lab-gated.**~~ **FIXED 2026-08-06** — `KeywordHashAnalyzerModule.cs:160` now guards
   the tier with `!context.LabMode` and discloses the skip on a Live run. Left here because the
   *reasoning* below still stands; the action item is done. (Verified against source 2026-08-07.)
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

**Action implied:** ~~gate the YARA tier behind `LabMode`~~ — **DONE 2026-08-06**, before the `yara`
binary was provisioned, as required. Nothing outstanding in this section.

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
