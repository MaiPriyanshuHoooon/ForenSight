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

## A3 — Crypto-wallet deep parse (#3) — ✅ DONE 2026-08-07

Lab-Mode-only stage inside `FileCategoryModule`, no new registry module and no new CLI flag — Gateway #3
§5 already authorised this depth. Ships `LevelDb.cs` (hand-rolled read-only `.log` WAL + `.ldb` SSTable
reader with a bounds-checked raw-Snappy decompressor, no new NuGet dep), `WalletFileParser.cs` (Bitcoin
Core BDB + SQLite descriptor, Electrum, Ethereum keystore, Exodus inventory) and
`BrowserWalletExtensions.cs` (10 Chromium extension wallets across every discovered profile).

**Real-host verified 2026-08-07** (real Release CLI, real machine): the LevelDB reader decodes real
Chrome-written `.ldb` bytes from `~/Library/Application Support/Google/Chrome/Default/Local Extension
Settings/` — proving Snappy decompression and restart-array block decode are both correct against real,
not synthetic, data. A tripwire test fails if those candidate paths stop resolving on macOS.
**Unverified, stated plainly:** no wallet extension is installed on this host, so the wallet-specific
extension branch is proven only against a real Chrome store renamed to MetaMask's extension id, plus
fixtures. Bitcoin Core / Electrum / Exodus / keystore formats are fixture-verified (the SQLite variant
does run through the real `Microsoft.Data.Sqlite` driver against the real on-disk schema).

**Four bugs no green test suite would have shown**, all found by running it rather than reading it:
- The reader returned the **oldest** version of every multi-version key — LevelDB sorts equal user keys
  by *descending* sequence number, so positional "later wins" dedupe kept the stale one. Measured on
  real stores: 19,999 clobbered records in one, and a higher-numbered `.ldb` was overwriting the live
  `.log` in 3 of 9. On MetaMask, which rewrites its vault on every unlock, this meant reporting a stale
  vault and a stale account list. Fixed by carrying the sequence number and resolving highest-wins.
- The MetaMask vault is stored as an **escaped JSON string**, so a detector matching the unescaped shape
  reported `vault_present=False` on every real profile.
- Two integer overflows (block-handle arithmetic, Snappy literal length) let a crafted `.ldb` throw
  *out of* the stage; because A3 runs last and returns concatenated, `ScanRunner` then discarded **the
  entire File Category module's evidence** — one planted file could silently delete an evidence category.
- A 258 KB crafted file took **88.3 s** and reported itself as a clean empty store. Now 86 ms with the
  truncation disclosed.

**A3 crypto-wallet deep parse — accepted with known gaps (security audit round 4, final).**
The secret-shape guard `JsonHelpers.LooksLikeSecret` is a disclosed safety-net backstop, not the primary
control. The primary control is the field allowlist: A3 reads only named public structural fields, so
secret material reaches the guard at all only when a malformed or planted wallet file places it under a
harvested key name (`address`, `version`, `id`, `xpub`, `name`, `algorithm`, `kdf`, `cipher`,
`wallet_type`, `seed_type`, `label`). Known shapes the guard does **not** catch, verified by audit:
1. **SLIP-132 capitalised extended-private-key prefixes** — `Yprv`, `Zprv` (mainnet multisig), `Uprv`,
   `Vprv` (testnet multisig). `ExtendedKeyPrefixRe` at `JsonHelpers.cs:31` is case-sensitive. These are
   real, documented prefixes and are inside the control's stated scope. **Fix: add
   `RegexOptions.IgnoreCase`** — safe, since the pattern matches `prv` not `pub`.
2. **Mnemonics separated by `.` `/` `;` `|`, or written as a numbered list** (`1 abandon 2 abandon…` /
   `1. abandon…`). `MnemonicSeparators` at `JsonHelpers.cs:34` covers space/tab/hyphen/underscore/comma/
   CR/LF. Numbered transcription is a common way people record a seed phrase. **Fix: split on any
   non-alphanumeric run.**
3. **WIF base58 keys** (`5…`/`K…`/`L…`) and base64-encoded keys — deliberately not chased; genuinely
   ambiguous without decoding. Already documented at `docs/gateways/file-category.md`.
4. **Hex keys with internal whitespace grouping** (`deadbeef deadbeef …`) — contrived, not chased.
5. **Accepted false positive:** a 62–64-hex SHA-256 digest or Ethereum tx hash is indistinguishable by
   shape from a raw private key and will be redacted. Redaction is disclosed per-field in the footprint
   log, so this is recoverable by re-reading the source; erring toward redaction is the correct direction.

**Risk rating: LOW.** Requires a planted/malformed file AND a secret placed under a harvested key name
AND an unusual encoding. Consequence is a suspect's own key material appearing in the examiner's report
— an evidence-handling issue, not a compromise of the tool or examiner. Items 1 and 2 are one-line fixes;
take them the next time `JsonHelpers.cs` is touched.

**Other tracked follow-ups from the A3 gates** (none blocking, all disclosed):
- **T2** `WalletFileParser.cs` per-file catch is filtered, so an unexpected exception type escapes the
  per-file loop to the stage-level catch, dropping every wallet Fact collected so far rather than just
  the bad file. Containment belongs in the per-file loop.
- **T3** `LevelDb.cs` applies the retained-bytes delta when *replacing* an existing key without
  re-checking the budget; only new-key insertion is gated. Traced as bounded (~96 MB worst case).
- **T4** *(pre-existing, not A3)* `BrowserSqliteAcquisition.cs` builds `new Uri(dbPath).AbsoluteUri` then
  appends `?mode=ro&immutable=1`; a `?` or `#` in any directory component (legal on macOS/Linux) parses
  the query boundary wrong and drops `mode=ro`. A3 newly routes attacker-influenced paths through it.
- **Design note, not scheduled:** the four free-form fields (`version`, `id`, `address`, `xpub_values`)
  currently *blocklist* bad shapes. *Allowlisting* good ones instead — `version` must be an integer, `id`
  a uuid, `address` a known address format — is bounded and provable, and would make the shape detector
  redundant as anything but a backstop. Considered and deliberately deferred by the user 2026-08-07.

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
| A3 | Crypto-wallet deep parse (wallet-file internals + browser-extension wallet LevelDB) | #3 | **[x] DONE 2026-08-07** |
| A4 | ~~Smart filter inside the Avalonia app (report-only today; #17 facts-grid prerequisite is built)~~ | #13 | **[x] SKIPPED 2026-08-07 (user decision)** — see note below |
| A5 | Licence file picker + polished refusal banner | #8 | **[x] DONE 2026-08-07** |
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

**A5 — built, code-reviewed, fixed, real-host verified 2026-08-07/10.** Ran the built GUI
(`ForenSight.Gui` Debug binary) through all three licence states: (1) no `license.forensight` present
→ Live Scan shows the refusal banner "No licence found" with the exact checked default path, Licensing
tab shows the "Unlicensed" pill; (2) `dev-license/license.forensight` (a real Ed25519-signed,
host-bound licence) picked via the native `OpenFilePickerAsync` dialog from a non-default path →
Licensing tab flips to "Licensed", FULL tier, LE-verified True, matching fingerprints, and the SAME path
is what the scan gate re-checks; (3) a freshly-minted expired licence picked from `~/Desktop` → banner
headline correctly reads "Licence refused" (not "No licence found", since `LicenseStatus.Expired !=
Missing`) with the real `FailureReason` text and the newly-picked path.

**Code review (2026-08-10) found and fixed two blocking bugs the manual run above didn't exercise:**
(1) `LiveScanViewModel.RetryWithLicensePath` wrote `ScanSession.LicensePath` directly, bypassing
`LicensingViewModel`'s own cached copy — after a banner retry, the Licensing tab kept showing the
PREVIOUS licence's status while the scan gate used the new one. Fixed by making `ScanSession` the sole
owner of the path (private setter, `SetLicensePath` + a `LicensePathChanged` event `LicensingViewModel`
subscribes to) — no cached copies anywhere. (2) An unreadable licence file (permission-denied, deleted
between pick and check) threw an unhandled exception out of `LicenseGate.CreateAsync` instead of
resolving to a refusal, dead-ending the operator since the re-pick button lives inside the refusal
banner. Fixed with a try/catch in the gate resolving to `LicenseStatus.Malformed` — verified on the real
host with a `chmod 000` licence file, producing a clean structured refusal instead of a crash. **Also
corrected the severity color:** the banner initially used the Critical/CSAM red token, which UI.md
reserves for CSAM-tier findings only — switched to `HighRoseBrush`, the same token the Search screen's
"INDEX REFUSED" banner already uses. No divergence observed between the Licensing tab and the Live Scan
gate after the fix, in any of the three states, including a retry sequence.

**A4 — deliberately skipped, user decision 2026-08-07.** Live Triage is designed to be fast (fast
hash/metadata/high-value-dirs only), and the report already ships the smart filter — the matching
engine (`FactFilter`/`SmartMatch`) is OS-agnostic, shared, and already doing the work there.

**Corrected against source (the matrix/tracker rows below were stale):** a per-fact live grid WAS built
(Gateway #17, 2026-07-31) but was then DELIBERATELY REMOVED by Gateway #18 (2026-08-01) — binding
~40k individual facts into the UI was the single largest cause of a scan-time freeze. It was replaced
with an aggregate "`<Module> — <sub-artifact> · N collected`" readout (`LiveScanViewModel.Activity`,
`LiveScanView.axaml`), which has no per-row surface to attach a filter box to. So A4 isn't "the grid
exists, wire a filter in" — it's "re-introduce the per-row grid a prior gate-cleared performance fix
removed, or design a filtered view of an aggregate, neither of which is a small addition." Given the
report is available the moment the scan ends and already covers the need, that investment isn't worth
it. Caveat for the record: this holds best for Live Triage's fast metadata pass — a Lab-Mode sweep
(carving/RAM/content extraction on a large volume) can run much longer, and during that window the GUI
is still just the aggregate readout. Not judged sufficient to change the call, but worth revisiting if
slow Lab-Mode passes become a common on-scene path. Nothing is lost if this is revisited later — the
filter engine itself is unaffected.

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
