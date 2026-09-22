# CAPABILITY-GAPS — the evidence archive + build order

> **Re-scoped 2026-08-12. This file is NO LONGER a status file.** The three ledgers it used to point
> at (`DEFERRED-FEATURE-MATRIX.md`, `DEFERRED-FEATURES.md`, `GATEWAY-TRACKER.md`) have been merged
> into **`WHATS-LEFT.md`** — one row per item, ticked there and nowhere else. `WHATS-LEFT.md` is the
> plain-English view of the same list.
>
> What stays here, and why it is worth keeping: the **real-host verification records and defect
> write-ups** for work already done (A1–A13, B1, P0–P3). Every one of those records exists because a
> green test suite could not have caught the bug it describes. Do not condense them into `WHATS-LEFT.md`
> — that file is a checklist; this one is the proof.
>
> **When an item ships:** tick it in `WHATS-LEFT.md`, update its line in `WHATS-LEFT.md`, and append the
> verification record here.

This file answers one question: **what do we build next, and why that order.**

Every claim here was verified against source on 2026-08-06, not copied between docs. Re-verify
before starting an item — this repo's ledgers have drifted in both directions before.

Ordering principle: **correctness before capability.** A tool that reports a deletion that never
happened is worse than a tool that reports nothing, because an investigator will act on it. So the
two things that are actively wrong come before the things that are merely missing.

---

## ⛔ PARKED by user directive, 2026-08-07 — do not start without an explicit go-ahead

These keep their P-numbers and their reasoning below, but they are **out of the build order
until the user says otherwise.** Do not pick them up as "next" no matter how high they rank.

| Item | Where |
|---|---|
| FSEvents parses 0 records | **P0.1** |
| FileVault RAW tier fabrication (B1) + symlinked `--output` escape (B2) | **P0.2** |

**UNPARKED 2026-08-19 by user directive: P1 — NSRL known-good at scale.** Go-ahead granted; build
order and phases live in `docs/gateways/nsrl-yara-scale-plan.md`. It is inside approved Gateway #4's
remit, so it needs no new Gateway Review.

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

## P1 — NSRL known-good at scale (the H1 mmap store) — ✅ UNPARKED 2026-08-19, building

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

## P2 — EVTX (Windows event logs) — ✅ DONE 2026-08-21

- **Gateway:** #20 (`docs/gateways/windows-event-logs.md`), Option C · **State:** built, real-host verified
- **What:** logons/failed-logons, account changes, service installs, RDP sessions, PowerShell
  execution, device events, log tampering (1102/104), task events — `windows.eventlogs` (Live, 8
  curated channels) + `windows.eventlogs.lab` (Lab, all 213 channels present, every record).
- **Why #15 deferred it, and why that judgement changed:** no offline-mirrorable parser library —
  still true (Eric Zimmerman's `evtx` hard-depends on ServiceStack.Text's commercial-terms licence,
  disqualifying). Hand-rolling binary XML was judged "too risky to do implicitly" — re-tested with a
  dedicated Gateway #20 review (not folded into #15) plus real-byte validation against the VM before
  any parser code was written, and shipped: 213/213 real channels parsed, 0 malformed record spans,
  per-channel counts reconcile exactly against `Get-WinEvent` on 5/6 checked channels (the 6th off by
  2 from live log growth during the scan-then-query gap).
- **Done when:** gateway approved, then a parser that fails closed on malformed chunks. Both met —
  see `docs/gateways/windows-event-logs.md` §7 for the fail-closed hardening and the full real-host
  evidence, including a real bug the verification pass caught and fixed (Live's disclosed record cap
  was wired into the raw parse instead of the post-filter selection, silently zeroing an entire
  sub-artifact bucket on one real channel).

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

### Strike discipline — when an item is BUILT, update all three files in the same commit

1. **`WHATS-LEFT.md`** — tick `[ ]` → `[x]`, move the row into the ✅ BUILT section, note the commit.
2. **`WHATS-LEFT.md`** — tick the matching plain-English line and fix the counts at the top.
3. **This file** — append the real-host verification record and the defect log for the round.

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
| A6 | RAM: real size probe (`hw.memsize` / `/proc/meminfo` / `GlobalMemoryStatusEx`) + capture-manifest download link in the report | #7 | **[x] DONE 2026-08-10** |
| A7 | Browser deleted/incognito history recovery (WAL + unallocated) | #2 | **[x] DONE 2026-08-11** |

**A7 — built + real-host verified 2026-08-11.** The row as written was based on a false premise, and probing the host before writing code is what caught it: **Chromium and WebKit both run `PRAGMA secure_delete`**, so the textbook "recover deleted rows from the SQLite freelist" pass returns exactly zero on every modern browser — measured 512/512 (Chrome `Default`) and 6,326/6,326 (Safari `History.db`) freelist leaf pages with fully zeroed bodies. A freelist-only implementation would have been a silent-zero collector of exactly the class the Real-Host Verification Gate exists to catch. Scope was re-cut with the user to **rollback-journal pre-image pages + WAL frame images + in-DB free space (freelist, freeblock chains, cell-pointer/content gaps)**, schema-decoded rows only (no regex/string salvage), Lab-Mode gate with no new CLI flag.

*Real-host result* (`triage scan --module crossplatform.browser --lab`, this Mac, 3.7s): **3 genuine deleted-history rows recovered** — Brave ×1 and Safari ×2, all from the cell-pointer/content gap, one of them via the resync path with its rowid destroyed. Safari reports `rows_matched_page_gap = 9`, `rows_matched_but_still_live = 7`, so the emitted count reconciles. Every zero elsewhere now carries its reason (`deleted_data_erased_by_browser` true/false/**unknown**, never asserted from absent evidence).

*Honest limits, disclosed per profile rather than asserted:* **incognito is unrecoverable by construction** (in-memory DB — nothing reaches these stores, and A7 does not change that); the freeblock chain proper contributes nothing measurable (its 4-byte header destroys the freed cell's boundary — every real hit came from the page gap); free-space DISK carving (Gateway #12 output) is not wired into this path; and the Windows/Linux paths have no execution coverage on this host.

**Three gates run, and each found real defects that green tests could not see.** Code review: 4 blocking — the disclosure vanished entirely in Lab Mode when a store could not be opened (the common no-Full-Disk-Access case), `ScanWal` threw on a truncated WAL and took the disclosure with it, the shared record cap let the freelist starve journal/WAL while reporting them "present, 0 decoded", and Chromium was the one matcher with no timestamp filter feeding a helper that wrapped silently. Security audit: 3 high — an **integer overflow in the serial-type bounds check** (5 planted bytes silently discard every already-recovered row for a profile; also fired on 10 of 400,000 random pages, reachable at scale only because the resync scan probes every offset), an **uncancellable CPU burn** (8.1s for one crafted page → ~4.6 hours over a 128 MB WAL, since a page that never decodes never increments the record cap), and the **process-wide `System.IO.DisableFileLocking` switch**, which fixed the target read but also stripped advisory serialization from ForenSight's own writes — two runs sharing an `--output` could interleave into a torn `report.html`. Plus 4 medium on evidentiary soundness: rowids recovered from free space were presented as authoritative, Safari joined a resync row's decoded integer to a real live URL, the Firefox matcher accepted a row with no timestamp at all, and the keyword analyzer dropped the provenance so a Critical hit from a resync guess looked identical to one from a live row.

**All of them fixed**, plus the review's N1–N4 and the audit's L1–L4. Two fixes worth naming: the locking fix is now **scoped** — `UnlockedFileReader` takes the descriptor from `open(2)` on Unix so only that handle skips the lock, and every write path keeps its serialization (the global switch is gone and a test pins that it stays gone); and the whole-table `SELECT id, url FROM urls` dedup slurp (100+ MB on a heavy profile) is now a batched parameterised IN-list over only the ≤2,000 recovered candidates. **981/981 tests pass**, 52 of them new for A7.

**A8–A13 — OUTRIDER parity gaps**, found by reading a real Magnet OUTRIDER 4.2.0 report 2026-08-07
(scan of a live Win10 host; the file is gitignored, it holds real PII). Queued AFTER A7 by user call.

| # | Item | Gateway | Status |
|---|---|---|---|
| A8 | **Finish the active network sweep** — `--active-network-sweep` ships INERT today, and it is the only place we advertise a flag that does nothing. OUTRIDER returns IP + MAC + hostname + manufacturer; our OUI database (39,903 IEEE) is already provisioned, so only the sweep itself is missing | #6 | **[x] DONE 2026-08-12** |
| A9 | **EXIF Make / Model / OwnerName** on image hits — device attribution. `exif` appears **nowhere** in our source | #3/#16 | [ ] |
| A10 | **LNK target "Deleted/Moved?" flag** — we parse `target_path` but never test whether the target still exists. OUTRIDER prints it as a column | #15 | [ ] |
| A11 | **Scan-settings table in the report** — OUTRIDER prints all 26 toggles. Answers "what did you NOT look for?", which our footprint log does not | report | [ ] |
| A12 | **Scan-stat header** — paths scanned / analyzed / elapsed. Their real run: 1,014,900 paths in 0:11:11 (~1,500/sec) — our perf target, now a real number | report | [ ] |
| A13 | **Whole-word keyword toggle** + **ZIP first-tier filename scan** + **Wi-Fi currently-visible networks** + **firewall info** + **Windows services** — smaller collector gaps read off their "Collected Files (14)" list | #4/#1/#6 | [ ] |

**A9–A13 — built 2026-08-12/13, three gates run, tests 1010 → 1092.** All nine rows closed (A13a
turned out to be already built — see below). Five real-host verified on this Mac; A10, A13c-Win/Linux
and A13e are **Windows/Linux-only and have never executed**, tracked in `WINDOWS-VM-PROGRESS.md` / `LINUX-VM-PROGRESS.md`.

*Two findings from probing before writing code — the discipline that caught A7's false premise:*
**A13a was already built.** `KeywordMatcher.cs:167` makes whole-word the *default* with
`<name>.substr.txt` as the opt-out ("IRS" should not fire on "SHIRT") — the row had been read off the
OUTRIDER report without checking source. **A13c is impossible on macOS**: on macOS 26.2 the `airport`
binary is removed, `system_profiler SPAirPortDataType` returns the interface + *current* network only
(no neighbour list), and CoreWLAN `scanForNetworks` requires Location Services — a GUI prompt and a
TCC record written **on the seized machine**. macOS therefore ships a disclosed unsupported result
rather than a footprint-leaving scan.

*Real-host results, this Mac:* **A9** — `Apple`/`iPhone 15 Pro` and `OnePlus`/`OnePlus Nord CE 2`,
byte-matching independent `mdls` ground truth. **A13b** — 3 real host archives, 75/75, 66/66, 1/1
central-directory entries, no extraction. **A13d** — `state=disabled, stealth_mode=off,
block_all=disabled` + 9 allowed-app rows, matching live `socketfilterfw`. **A11/A12** — rendered in
headless Chromium, settings table in `#scan-integrity` with its OFF rows, 1,617 items / 39 hits, **zero
page errors** in both.

**Built under unusual conditions, which is itself part of the record.** All three build agents were
killed mid-work by a session limit and commits swept up partial work. The Linux Wi-Fi/firewall parsers
were left **orphaned** — written, tested, zero callers — and were wired in afterwards. A9 and A13b
reached the gates with **zero test coverage** (`grep -rn "Exif" tests/` returned 0).

**Nine blocking defects across three gates, not one of which a green suite could see.**

*Gate 1 (test-engineer), 1010 → 1075.* Found that four pure functions were trapped inside a
`[SupportedOSPlatform("windows")]` class — which is precisely *why* they had no coverage — and moved
them to the sibling parsers class the codebase already uses for this.

*Gate 2 (code review): 6 blocking, → 1083.* **The disclosure and the behaviour were inverses, twice.**
`nmcli dev wifi list` defaults to `--rescan auto`, which triggers a fresh radio scan whenever the last
is >30s old — always true on a seized host — so **the tool was emitting probe frames while the
footprint log stated verbatim that it had not** (fixed with `--rescan no`; NetworkManager <1.12
rejects the flag and falls through to the emission-free `iw scan dump`). `IsOutsideSystemDirs` used a
bare `StartsWith` with no separator boundary against paths that are usually `\SystemRoot\System32\…`
rather than `C:\Windows\…`, so **every driver service on a normal Windows host** was flagged as
outside the system dirs — hundreds of fabricated suspicious rows per scan. Localized (non-English)
Windows made both new `netsh` parsers return **a silent zero with exit 0** — the `FsEventsCollector`
class exactly. LNK `target_status: "missing"` was computed against the **examiner's** filesystem, so a
file present on the evidence volume read as "the suspect deleted this." A13b's new `Archive Contents`
facts carry `path` but no `category`, and two downstream tiers derive their work from "any fact with a
path" — silently widening encryption triage to every walked `.zip` and, with a size-less hashset,
forcing a **full-content MD5+SHA256 read of every archive, some twice**. And five settings rows
asserted *outcomes* ("a physical memory image **was acquired**") that are false whenever the operation
failed — in the one table meant to be the court-facing record of what the tool did.

*Gate 3 (security audit): 3 blocking + 4 medium, → 1092.* **The worst finding of the round was an
outbound credential leak.** Gate 2 had fixed the misattribution half of the LNK probe and stopped;
when the target *is* the boot volume — i.e. exactly when the probe runs — an attacker-controlled
`TargetPath` from a `.lnk` on the seized machine went straight into `File.GetAttributes`. A planted
shortcut pointing at `\\attacker.example.com\share\x.docx` makes the **evidence machine** open an SMB
connection to a destination the evidence chose and hand over an NTLMv2 challenge-response for the
examiner's (typically elevated) account. And it was invisible: the host-rooted disclosure *returned
early* on that exact path. Probing is now restricted to rooted local drive-letter paths, every refusal
yields `undeterminable` with a reason, and the boot-volume branch discloses what it touches. The LNK
probe also had **no aggregate budget**: 20,000 LNKs × 3s = ~16.6 hours, each timeout abandoning a
thread-pool thread blocked in an uninterruptible syscall — enough to starve the pool every
`Parallel.ForEachAsync` in the codebase depends on (now 2,000 probes / 2 minutes per scan). And the
ZIP entry cap was enforced *after* the allocation it existed to prevent: `.Entries` forces .NET to
materialise the entire central directory first, so a 200 MB archive of ~4.4M minimal records allocates
>1 GB, several opened concurrently. The directory is now walked allocation-free before `ZipArchive` is
constructed. Medium: `iptables -L -n` **autoloads kernel modules** on a host with no netfilter backend
registered — now pre-checked against `/proc/net/ip_tables_names` and `/sys/module/nf_tables` and
skipped rather than merely disclosed, since an unloaded backend means there are no rules to read
anyway; a `..` segment in a service `ImagePath` defeated the outside-system-dirs test in the
false-*negative* direction (now returns undeterminable rather than guessing); the settings table
claimed an exhaustiveness it lacks; and untrusted command output was reaching facts without the
codebase's own sanitizer.

**Both escalated decisions resolved by the audit, and it was right on both.** The A9 EXIF gate *is*
misleading — a blank camera field reads as "this file had no EXIF" — but the footprint log was the
wrong instrument (it would have broken `NonQualifyingFacts_AreNeverTouched`, a deliberate invariant).
It belongs in the A11 settings table this round introduced, as an always-On row stating the gate and
that absence of attribution is not evidence about the file. The invariant is untouched. The LNK
budget was escalated as "minutes of wall clock"; the real ceiling was ~16.6 hours plus pool
starvation — blocking, not deferrable, and chasing it is what surfaced the credential leak at the same
call site.

**Left open deliberately, now tracked in `WHATS-LEFT.md`:** `ExternalIpProbe`'s ungated HTTPS GET to
`api.ipify.org` from the examined machine (`net-1`), the EXIF capability gap itself (`rpt-5`), the two
missing settings rows (`rpt-6`), the three divergent `Sanitize` copies where the weakest has the most
callers (`core-4`), ZIP64 now skipped-and-disclosed (`#3-4`), and four smaller rows.

**A8 — built + real-host verified 2026-08-12.** Gateway #6 §6 Q2 was already LOCKED in A8's favour (active sweep permitted as an explicit opt-in, never default-on, fully disclosed; the lock itself said "v1 may ship passive-only… if the sweep needs its own careful round"), so no new gateway was required — this was that round.

*Mechanism, chosen for being both the laziest and the correct one:* **no raw ARP crafting** (needs root, a per-OS socket surface, and effectively a packet library). Instead one UDP datagram per candidate host to port 9 (discard), reply never read, so the host's **own IP stack performs the ARP resolution as a side effect**; then re-read the SAME passive ARP path each collector already owned and diff pre vs post. Zero privilege, no new dependency, no child-process storm, and the parser/OUI lookup are reused verbatim. Lives in ONE OS-agnostic helper (`common/ActiveNetworkSweep.cs`) called by all three per-OS collectors — no forked copies, no per-OS divergence.

*Real-host result* (`triage scan -m crossplatform.liveioc --active-network-sweep`, this Mac): swept `172.20.10.0/28 on en0`, **13 addresses probed**, 1 accepted / 12 refused. Independently corroborated by `arp -an` showing 13 tool-created entries (`.3`–`.14` left `(incomplete)`) that were absent beforehand — the sweep's own residue on the host, which is *stronger* evidence than any counter. `en0` confirmed `Wireless80211`; `utun0`–`utun5` all confirmed `Unknown`.

*Honest limits, disclosed rather than glossed:* **hostname is deliberately NOT collected** — OUTRIDER returns it, but reverse-DNS of an RFC1918 address against a public resolver would leak subnet enumeration off the evidence machine to a third party, so the LAN-local lock wins over parity on one cosmetic column (audit confirmed the lock holds *structurally*: zero `Dns.`/`GetHostEntry`/`Ping` hits anywhere in `src/`, the IP-only `SendAsync` overload is used rather than the hostname one that resolves implicitly, and `arp -an`'s `-n` is load-bearing since bare `arp -a` reverse-resolves every entry). The **`active_sweep` tag has never fired non-zero on a real host** — this Mac is on an iPhone hotspot /28 whose single other device was already cached, so the zero delta is verifiably legitimate rather than a broken collector, but the non-zero tagging path is unit-covered only. `EnumerateTargets`'s interface-*filter* predicates have no synthetic coverage (sealed BCL types); the accept path and loopback exclusion are host-proven, `Ppp`/not-`Up` are not. `UdpClient` is unbound, so on a multi-NIC host with overlapping subnets or split-tunnel policy routing a probe could egress the wrong interface — untestable on this single-NIC host, and why H3 put the interface name in the disclosure. Windows/Linux have no execution coverage here.

**Ten defects across three gates, every one invisible to a green test suite.** Pre-gate real-host inspection found 4: the sweep **mutates the seized host's own ARP cache** (12 `(incomplete)` entries) and disclosed only the LAN packets; the RAN disclosure was written *after* the settle delay so cancellation could leave packets emitted with no record; `/31`–`/32` were reported as *"prefix too wide"* — the narrowest possible prefix described as the widest, a false statement in a forensic log; and comments throughout. **Code review found 1 blocking: the disclosed datagram count was wrong by 12×.** macOS/BSD returns `EHOSTUNREACH` from `sendto` when an unresolved neighbour entry already exists; those `SocketException`s were swallowed uncounted while **the kernel had already broadcast the ARP solicitation** — so the log claimed 1 datagram while the host's cache held 12 the tool created, and the number was unstable across runs (13 on a cold cache, 1 on every repeat). Now reports attempted/accepted/refused separately. Review also found the HIGH that a **failed pre-read tags every device `active_sweep`** — all three collectors degraded a read *failure* to the same empty list they return for a genuinely empty cache, so a failed pre-read + successful post-read recasts every real target contact as tool-generated noise; fixed properly via `IReadOnlyList<Fact>?` (`null` = read failed) rather than a heuristic. **Security audit found 3 more blocking/HIGH:** zero datagrams sent yet devices still tagged `active_sweep` (socket refused by a sandbox profile → `Ran: true` with "0 addresses probed", and background traffic in the window inherits the tag); any non-`SocketException` escape between the first probe and the disclosure write losing the entire record; and **the "strictly LAN-local" lock had a hole** — WireGuard's `wg0` reports `NetworkInterfaceType.Unknown`, matching neither the type exclusion nor the `utun`/`tun` name prefixes, so a seized laptop on a live corporate VPN handing out `10.8.0.0/24` would have had 253 datagrams pushed **into the tunnel**, routed to the employer's internal network, potentially another jurisdiction, certainly outside the warrant. Fixed by **inverting the filter to an allowlist** (`Ethernet`/`Wireless80211` only) — fails closed on `Unknown` by construction instead of naming each overlay driver, and verified not to be a silent no-op by confirming `en0` still sweeps. Plus: the interface name now travels with every CIDR (`172.20.10.0/28 on en0`), two categorical claims that are false off-BSD were softened, `active_sweep` now states it is temporal correlation with the ~1.5s window rather than proof of causation, and two stale `// passive read only (§6 Q2)` comments in the Linux/Windows collectors — asserting the opposite of what the code now does — were deleted.

**One audit finding declined, deliberately:** it wanted the XML doc comment restored on `CollectionContext.ActiveNetworkSweepOptIn`, arguing the one property authorising packet emission should not be the only undocumented one. The no-comments rule stands; that contract is carried by the CLI `--help` text and the footprint disclosure, which is where an operator actually reads it.

**Tests: 981 → 1001**, all green (two consecutive clean full runs). One flaky failure was observed once in `OsArtifactsCliIntegrityTests.Nothing_is_emitted_outside_the_declared_output_directory` and did not reproduce in two subsequent runs — it snapshots the shared system temp dir before/after its own CLI run, so any concurrently-executing test creating a temp entry in that window trips it. Logged as C9; unrelated to A8.

**B1 — cancelled scans no longer discard the footprint log (built + real-host verified 2026-08-12).** The audit's third blocking finding was not in A8's code at all: `ScanRunner` wrote `footprint.json` only *after* the collector loop, and the cancellation rethrow skipped straight past it, so **a Ctrl-C left the output folder completely empty** — meaning up to 253 probes could reach third-party machines with the court-defensibility record existing nowhere. The whole run body is now wrapped so **every** terminal path (cancellation, unhandled exception, fatal collector failure) records a termination disclosure and flushes `footprint.json` before rethrowing, written with `CancellationToken.None` so a cancelled token cannot abort the disclosure write itself; a failed flush now throws an `AggregateException` carrying both causes rather than masking the original. The partial log's final entry names the phase and states that *"the absence of an entry here is NOT evidence that the tool did nothing of that kind"*, so it can never be mistaken for a finished scan's footprint. The GUI cancel path carries the same disclosure. *Real-host proof:* `SIGTERM` at 5s into a 15s `-m all --active-network-sweep` run → cancelled in 0.29s, exit 143, `footprint.json` written with 29 entries and the `SCAN CANCELLED BEFORE COMPLETION` marker naming phase `Artifact Carving`, and **no** `facts.json`/`report.html`. Before the fix that folder was empty. **Caveat, stated rather than implied:** this was proven with `SIGTERM`, not an interactive Ctrl-C — a non-interactive shell sets `SIGINT` to `SIG_IGN` in background children, so `SIGINT` could not be delivered from the test harness. The mechanism is proven; the operator's actual gesture is not. See C10.

**A6 — built + real-host verified 2026-08-10.** Two halves, both now verified rather than assumed:

*(1) The RAM-size probe.* `RamCapacityCheck.ProbePhysicalRam()` returns `(Bytes, Source)` — `GlobalMemoryStatusEx.ullTotalPhys` (Windows), `sysctlbyname hw.memsize` (macOS), `/proc/meminfo MemTotal` (Linux), with `GC.GetGCMemoryInfo()` kept ONLY as a fallback that labels itself as possibly under-reporting under a cgroup limit. Never throws — a missing libc/kernel32 entry point degrades to that fallback. The source travels with the number everywhere it is used: the pre-flight footprint line now reads `RAM≈8.00 GiB (size probe: sysctlbyname hw.memsize)`, and two new manifest fields (`physical_ram_bytes`, `physical_ram_source`) put it in the report on EVERY path — including macOS, where no physical image is possible and this is the only record of how much volatile memory was out of reach, and on a hard refusal, where it is the number that drove the refusal. **Real-host run** (`triage scan --module crossplatform.ramacquisition --capture-ram`, macOS arm64): manifest reports `physical_ram_bytes=8589934592`, `physical_ram_source=sysctlbyname hw.memsize` — byte-exact against `sysctl -n hw.memsize` (8589934592), and demonstrably NOT the fallback. A tripwire test (`ProbePhysicalRam_uses_the_authoritative_os_probe_not_the_gc_fallback`) asserts the source is never the fallback string on Windows/macOS/Linux and that the value is in a physical-machine range, so a broken P/Invoke fails loudly instead of silently returning a plausible number.

*(2) The capture-manifest download link.* Already built in `2999911` but never rendered — exactly the invisible-by-construction class the verification gate exists for. Rendered `report.html` in a real headless Chromium: on the honest macOS degraded path the card shows the DEGRADED/UNSUPPORTED pill, the "no full physical RAM image was produced" banner and the new RAM-size rows; on a success-shaped manifest the `<a download>` button appears with `href="./memory-….lime"` and `download="memory-….lime"`, and navigating that resolved href returns HTTP 200 serving the sibling file's exact bytes. Zero page errors in both. (`fetch()` of the href fails under `file://` CORS in Chromium — a browser sandbox rule, not a link defect; the navigation check is the valid one.)

**One latent test-helper bug surfaced by the probe.** `MemoryAcquirerRunnerTests.PredictCapacity` hardcoded `compressionAvailable: true` while every fixture spec was `SupportsCompression: false`, so it mispredicted the runner's verdict — silently harmless while the GC estimate happened to be small, and immediately wrong once the real 8 GiB probe landed on a host with 6.4 GiB free. See the review round below: `PredictCapacity` is now gone entirely.

**Code review + security audit, 2026-08-10 — 5 blocking + 1 Medium found and all applied.** Both gates were run at full depth (A6 is 🟠 High). Every fix below is in the same change set:

- **Capacity gate had no plausibility bound (audit F1, Medium — the one real security defect).** `ParseMemTotalBytes` validated only `kb <= 0`, and `ProbePhysicalRam` accepted any positive result, so on Linux a crafted `/proc/meminfo` (bind-mount, lxcfs-style fake procfs, prepared namespace — prior root required, i.e. the anti-forensics-aware target this tool exists for) controlled the §6 Q5 verdict in BOTH directions. `MemTotal: 1 kB` → `required` 1044 bytes → every destination passes → AVML extracted, run, and failing mid-write, which is exactly the start-and-fail §6 Q5 LOCKED forbids, on a one-shot artifact. `MemTotal: 9007199254740 kB` (~8.4 PiB, no overflow, passed every check) → every capture hard-refuses while the message tells the operator to *"use larger external media"*, actively misdirecting them away from suspecting tampering. Fixed with `IsPlausible` (64 MiB … 256 TiB, deliberately wide enough not to reject a small embedded target) applied to all three probes; an out-of-range reading now falls through to the self-labelling fallback. Notably the correct bound already existed **in the A6 tripwire test** while production accepted `> 0`.
- **Manifest could contradict the footprint log (review B1 = audit F2).** `ManifestFact` re-probed instead of reporting the number that drove the decision, so a transient `/proc` failure on one of the two samples could put "64 GiB physical RAM" in the report next to a refusal arithmetically derived from 2.04 GiB — unexplainable on the stand, and on this module's *governing* pillar. Fixed by memoizing the probe (`Lazy`, boot-constant value): one sample per process, shared by construction, no plumbing. Also fixes the macOS path, which never reaches the runner at all.
- **New fields had zero test coverage and failed invisibly (review B2).** `ManifestFact_carries_the_full_report_contract_field_set…` claimed to assert "every field the report contract reads" — a claim A6 had made false. A rename would make `fmtBytes(undefined)` → null → `row()` null → `el()` skips the child, so the row **vanishes from the report** with no console error and a green suite. Now asserted, plus a new `Embedded_template_is_not_stale_relative_to_the_ram_manifest_field_contract` guard on the manually-regenerated `template.html` (following the `Embedded_template_still_contains_…` precedent) — nothing previously caught a stale template.
- **WinPmem extract→integrity→purge coverage had been silently lost (review B3/B4).** With 8 GiB RAM and 6.4 GiB free, WinPmem's real non-compressing spec hard-refuses *always*, so the branch asserting "a real ~5 MB PE is written to disk then purged" never ran; and its Linux sibling asserted unconditionally, so it would **fail outright** on a host with under ~0.51× RAM free. Whichever way free space moved, one of the pair was wrong. Fixed with the injection seam the method already invited: `AcquireAsync` takes an optional `forcedCapacity` (same precedent as `integrityVerifier`, null in production). `PredictCapacity` and ~50 lines of host-dependent branching are deleted; the fixture specs revert to WinPmem's real `SupportsCompression: false`; `RamAcquisitionModule.LinuxSpec()`/`WindowsSpec()` are now internal factories so a new `Real_acquirer_spec_extracts_verifies_and_purges_regardless_of_this_host_free_space` theory drives the **real** AVML and WinPmem specs through extract → Ed25519 manifest verify → exec-fail → purge on every host, without drifting from production. A new `Hard_refuse_verdict_never_extracts_or_runs_the_acquirer…` covers the LOCKED refuse path, which had **no** deterministic test before.
- **Tripwire strengthened (review B5).** Its `InRange(1 GiB, 64 TiB)` window is 16 doublings wide: changing `kb * 1024` to `kb * 1024 * 1024` would report 16 TiB for a 16 GiB box, stay in range, keep an authoritative source label, and hard-refuse every capture. Now cross-checks scale against the GC view (`bytes` ∈ `[gcView, gcView*4]`), since physical RAM is always ≥ `min(physical, cgroup)` and never 1024× it. Also skips cleanly off the three supported OSes instead of failing with a misleading message.
- **Advisories applied:** bare `catch` in `ProbePhysicalRam` (the three-type filter missed `BadImageFormatException` — a wrong-arch `libc`/`kernel32` would escape `AcquireAsync` *outside* the blanket catch and cost the manifest fact, where the contract is degrade-and-disclose); `kb > long.MaxValue / 1024` overflow clause so `ParseMemTotalBytes` honours its documented "0 when unparsable" instead of returning a negative; `InvariantCulture` on the parse (matching `MacOsVolatileStateParsers`, the nearest precedent); `SetLastError` dropped from both imports (never read); bounded 64 KiB `/proc/meminfo` read (audit F3 — an attacker-sized FUSE procfs would `OutOfMemoryException` past both filters and lose the manifest fact).
- **Dead code deleted (review O1 = audit F5):** `EstimatePhysicalRamBytes()` had zero production callers — a `public` surface kept alive only for tests. Gone, along with its now-subsumed test.
- **Report over-claim fixed (audit F4, part 1).** The row rendered exact-byte precision under the label "Physical RAM on host" even on the fallback, where the value may be a cgroup ceiling; the caveat lived only in the *next* row. It now reads "RAM size on host (lower-bound estimate)" when the source is the fallback. Verified both ways in headless Chromium: real probe → `PHYSICAL RAM ON HOST / 8.00 GiB`, forced fallback → `RAM SIZE ON HOST (LOWER-BOUND ESTIMATE) / 4.00 GiB`, zero page errors in both.

**Independently confirmed clean by both gates:** the `sysctlbyname` signature (reviewer compiled and ran the exact declaration standalone: `rc=0 size=8 value=8589934592`, and a bogus key → `rc=-1`, no throw, fallback fires), `MEMORYSTATUSEX` layout/`dwLength`, no memory-safety or uninitialized-stack exposure, no handle leaks, CA1416 gating (0 warnings), and **NativeAOT: `DisableRuntimeMarshalling` and `PublishAot` appear nowhere in the repo, and a Release build with `IsAotCompatible=true` + AOT/trim/single-file analyzers produced zero interop warnings** — verified as a real signal by confirming the analyzers do fire on `Marshal.SizeOf(Type)`. Read-only/zero-footprint, elevation handling, macOS TCC, report info-disclosure, and the download-link half (no `innerHTML`, values inserted via `createTextNode`; A6 does not change reachability of the already-deferred `relativeHref` `..` item) all came back clean. On the macOS footprint question the audit's verdict was **no §4 breach**: the footprint log's contract is *traces left on the target*, and `sysctlbyname` leaves none — logging it would flood the log with non-events and degrade the artifact whose value is that every line is a real trace.

**Test-count correction.** The earlier "924/924" was a real run, but the suite is **non-deterministically flaky, pre-existing and unrelated to A6**: `HeadlessAvaloniaBoot` (`LicensePickerAndRefusalTests`, from A5) crashes the test host with `PlatformNotSupportedException` out of `Avalonia.Threading.Dispatcher.MainLoop`, aborting the run at a different count each time. Confirmed by `git stash`-ing A6 and reproducing it twice on clean `282cbaf` (aborted at 253 and 686). Reliable split result: **928/928 pass** excluding that class, plus **8/8** for the class in isolation. Logged as a new correctness-tier item below.

**Still deferred, deliberately, with reasons:** (a) audit F4 part 2 — the module gates on `SupportedOs` + `CaptureRamOptIn` only, ignoring `LabMode`/`TargetPath`, so `--capture-ram --lab` against a mounted image reports the *examiner's workstation* RAM in a report about the seized device. Pre-existing for the whole capture path, not introduced by A6, and fixing it properly means deciding what the capture path should even do in Lab Mode — its own item. (b) No per-module timeout in `ScanRunner`, so a hung FUSE `/proc` blocks the scan indefinitely (operator-visible and cancellable). (c) The Windows `GlobalMemoryStatusEx` branch and the Linux `/proc/meminfo` branch have **no execution coverage on this host** — only macOS was really run; the Linux parser is covered as a pure function, and the Windows interop is unexercised anywhere. Per the Real-Host Verification Gate, stated plainly rather than implied. (d) Also worth its own look, surfaced by the audit and out of A6's scope: `OpenMcdf 2.3.0` carries two advisories and parses untrusted OLE compound files from seized media.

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
corrected the severity color:** the banner initially used the Critical red token, which UI.md
reserves for Critical-tier findings only — switched to `HighRoseBrush`, the same token the Search screen's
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
| ~~B3~~ | ✅ **DONE 2026-08-21 — EVTX (Windows event logs)**, hand-rolled binary XML (Option C), built as its own Gateway #20 rather than folded into #15 | #20 | [x] built, real-host verified |
| B4 | **Browser password/cookie/autofill decryption** (DPAPI / Keychain / NSS `key4.db`) — same weight class as B2 | #2 | [ ] review not started |

### Track C — MERGED INTO `WHATS-LEFT.md` (2026-08-12)

The old C1–C11 rows are now ordinary backlog items under their owning gateway, so they stop living
in a separate list that only this file knew about. Their new IDs:

| Old | New | What it was |
|---|---|---|
| C1 | `#3-2` | `$MFT` fast-path enumeration ⚠️ |
| C2 | `#6-1` | Windows process cmdline + owning user ⚠️ |
| C3 | `#7-1` | RAM driver load **and unload** fields ⚠️ |
| C4 | `#8-2` | Win/Linux controller-serial readers — pure verification, no code ⚠️ |
| C5 | `test-1` | `HeadlessAvaloniaBoot` aborts the whole test run |
| C6 | `#7-2` | RAM manifest reports the examiner's host in Lab Mode |
| C7 | `core-2` | No per-module timeout in `ScanRunner` |
| C8 | `core-1` | Live/IoC modules read the live host regardless of `--target` |
| C9 | `test-2` | `Nothing_is_emitted_outside_the_declared_output_directory` is flaky |
| C10 | `core-3` | Interactive Ctrl-C cancellation unverified |
| C11 | `#6-2` | ARP collector reports broadcast/multicast as devices |

⚠️ = per CLAUDE.md, may be written on this Mac but **must not be reported as working** without a
real Windows/Linux host. The original full text of each row is below, retained as the record.

<details><summary>Original Track C rows (2026-08-12, superseded by the IDs above)</summary>

| # | Item | Gateway | Status |
|---|---|---|---|
| C1 | `$MFT` fast-path enumeration — adopts the already-built `WindowsRawVolumeReader` (currently **zero callers**) | #3 | [ ] |
| C2 | Windows process cmdline + owning user | #6 | [ ] |
| C3 | RAM: court-defensible driver load **and unload** fields | #7 | [ ] |
| C4 | Win/Linux controller-serial readers — pure **verification** task, no code to write | #8 | [ ] |
| C5 | **Flaky test host — `HeadlessAvaloniaBoot` aborts the whole run.** `Avalonia.Threading.Dispatcher.MainLoop` throws `PlatformNotSupportedException` on its background thread in `LicensePickerAndRefusalTests`, crashing the test host mid-run at a nondeterministic count (reproduced on clean `282cbaf`: aborted at 253 and 686; other runs complete). Passes reliably when that class runs alone. Until fixed, a trustworthy full-suite result needs the two-part split (`--filter "FullyQualifiedName!~LicensePickerAndRefusalTests"`, then the class alone) — a single green number from one `dotnet test` run cannot be trusted to have run everything | GUI/A5 | [ ] |
| C6 | **RAM manifest reports the examiner's host in Lab Mode.** `RamAcquisitionModule` gates on `SupportedOs` + `CaptureRamOptIn` only, ignoring `LabMode`/`TargetPath`, so `--capture-ram --lab` against a mounted image puts the *workstation's* RAM size in a report about the seized device. Pre-existing for the whole capture path; A6 added the field that makes it explicit. Needs a decision on what capture should do in Lab Mode at all | #7 | [ ] |
| C7 | **No per-module timeout in `ScanRunner`.** A hung read (e.g. a FUSE-backed `/proc/meminfo` that never returns) blocks the scan indefinitely. Operator-visible and cancellable, so a nuisance rather than a compromise | core | [ ] |
| C8 | **Live/IoC modules read the live host regardless of `--target`, and A8 now makes that emit packets.** `LiveIocModule` is registered for all three OSes with no live-vs-offline gate, so `--target /Volumes/SUSPECT_DISK` without `--lab` reports the *examiner's* processes/sockets/ARP in a case about the seized device — and with `--active-network-sweep` it sweeps the **forensic lab's own /24**, writing every examiner workstation, the evidence NAS and the printer into the case file. The sweep's guard keys on `context.LabMode`, but `--lab` and "the target is the live host" are independent signals. **Same root cause as C6** (RAM manifest reporting the examiner's host in Lab Mode) — the honest fix is one live-host determination in the registry/context layer that both inherit, NOT a patch in the sweep, which would fix the one path the audit named and leave every sibling broken. Found by the A8 security audit (H1) | #6/#7/core | [ ] |
| C9 | **`Nothing_is_emitted_outside_the_declared_output_directory` is flaky.** It snapshots the shared `Path.GetTempPath()` before/after its own CLI run and asserts zero new entries, but xUnit runs collections in parallel — so any *other* test creating a temp entry inside that window fails it. Observed failing once during A8, then two consecutive clean full runs. A forensic-integrity test that cries wolf is worse than none: it trains the reader to dismiss exactly the signal it exists to raise. Needs isolation (own collection, or scope the snapshot to entries the run itself could plausibly create) | tests | [ ] |
| C10 | **Interactive Ctrl-C cancellation is unverified.** B1's footprint flush is proven on the real host with `SIGTERM` (0.29s, partial log written, marker present), but **not** with an interactive `SIGINT`: a non-interactive shell sets `SIGINT` to `SIG_IGN` in background children, so the test harness cannot deliver the operator's actual gesture. `System.CommandLine` documents `ProcessTerminationTimeout` as defaulting to 2s and handling Ctrl-C/SIGINT/SIGTERM, and `SIGTERM` demonstrably cancels, so the wiring is very likely correct for both — but "very likely" is not the standard for the one gesture an operator will actually use to stop a sweep mid-emission. Verify in a real terminal | core | [ ] |
| C11 | **The passive ARP collector reports broadcast and multicast addresses as "connected devices".** On this host `172.20.10.15` (subnet broadcast), `255.255.255.255` and `224.0.0.251` (mDNS multicast) all appear as devices with MAC `ff:ff:ff:ff:ff:ff`, inflating the device count in every report the tool has produced. Pre-existing, predates A8 and unaffected by it; surfaced by the A8 code review and confirmed by the audit | #6 | [ ] |

</details>

---

## P4 — everything else

**Merged into `WHATS-LEFT.md` (2026-08-12).** It was a hand-maintained summary of a list that already
existed, which is exactly how the four files drifted apart. Read `WHATS-LEFT.md` — it is grouped by
gateway and priority, which is what this table was trying to be.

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
- **Decryption / passphrase cracking, FVEK carving from RAM, VeraCrypt hidden-volume confirmation,
  live process-memory scanning** — permanent hard boundaries. Do not build.

---

## P1 verification record — NSRL known-good at scale (2026-08-19)

Real-host verified on all three OSes per CLAUDE.md's Real-Host Verification Gate. The gate matters
here more than usual: a broken index and an index that legitimately matched nothing both produce
"0 suppressed", so every run below either suppressed a **known** set of files or is explained.

**The index.** RDS 2026.03.1 Modern Minimal (183.8 GB SQLite, NIST README: 432,866,777 files /
72,015,285 distinct SHA-256) merged with the 2026.06.1 Modern Minimal delta →
**72,877,109 entries, 2,332,329,664 bytes**, `FSHIDX02`,
sha256 `7f4f7cc064300963b5d4707d6ea00969a94880718bcbbbbe805850487bf75342`.
Built in **~66 min at ~66 MB RSS** (was 8-12 GB and swap-thrashing before the streaming rewrite).

**Independent checks on the finished file** (outside the tool, Python over the same mmap):
0 ordering violations in 200,000 random adjacent pairs; 500/500 sampled NSRL rows found;
0 false positives on 2,000 random hashes.

| Host | Suppressed | Basis |
|---|---|---|
| macOS 26 (arm64) | **3 / 3** | Unseeded. VMware Fusion's shipped `.vmdk` resources — the only NSRL-known files on the host in a walked category. Cross-verified independently. |
| Windows 11 ARM64 (26200) | **25 / 25** | Seeded: 25 stock Windows wallpapers, each confirmed in the index by independent binary search, staged into `AppData/Roaming/Electrum/wallets`. |
| Ubuntu 26.04 (aarch64) | **25 / 25** | Seeded: 25 macOS files confirmed NSRL-known, staged into `~/.electrum/wallets`. |

**Why seeding was necessary, and why it is not cheating.** The category catalog has **no media or
executable category** — its 11 categories are behavioural (crypto wallets, VPN, P2P, Tor, cloud-sync,
VM disks). Only category-matched files are ever hashed, so on a sterile VM nothing NSRL knows is in
scope and "0 suppressed" is the *correct* answer. Both seed sets are files whose NSRL membership was
proven independently first; the seed places them in scope, it does not manufacture a match. The
`.electrum/wallets` rule (`mask: *`, no signature) is the one root that accepts arbitrary files.

**NSRL COVERAGE measured on a real Windows host** (independent probe, not the tool):
`C:\Windows\System32` 264/799 (**33.0%**), `Program Files (x86)` 245/800 (30.6%),
`Program Files` 107/800 (13.4%). Caveat: Windows 11 **ARM64** Insider 26200 — NSRL Modern is
overwhelmingly x86/x64 and this build postdates the RDS 2026.03 snapshot, so treat 33% as a floor.
macOS for comparison: `/usr/lib` 61.4%, `/Applications` 48.1%.

**⚠ COVERAGE IS NOT SUPPRESSION.** The figures above say what share of a directory NSRL *recognises*.
They say nothing about how many rows it removes from a report, and nothing above used to say so —
which invited a reader to take 33–61% for the tool's effect. **Measured for the first time on any OS
(M1, whole-disk macOS sweep, 2026-09-22): 2.33 GB of NSRL suppresses 163 facts — 0.37% of the
exhibit.** The two differ by roughly two orders of magnitude — 61.4% vs 0.37% is 166x, 33.0% vs 0.37% is 89x. (An earlier draft of this line said "~150x", a single multiplier that is not derivable from any one pair of figures; the two ratios are given instead.)

The set is not underperforming; it is **under-fed**. Only 748 of 43,685 facts (1.71%) carry a hash at
all — 91.8% of a macOS exhibit is event/log records with no file to hash — and NSRL hit 21.8% of
those that do. Architecturally it is a PASSIVE consumer: `HashsetLoader.KnownBadSizeIndexResult` is
known-BAD only, so nothing is hashed *because* the known-good set exists. And both of its
best-covered trees (`System32`, `/usr/lib`) are already hard-excluded by `SystemPathExclusions`
before NSRL sees them, so the 2.33 GB is largely clearing what a string prefix removed for free.
`/Applications` (48.1%) is NOT excluded, and is where its real value sits. **Ruling: keep as shipped,
disclose the 163** — feeding it the 5,072 high-value candidates trades on-scene speed for 0.37%.

**Incidental verification:** L5 (licence binding on real Linux hardware) now confirmed — the sysfs
ancestor walk resolved a real fingerprint via `/sys/block/nvme0n1/device/serial`, and a minted
licence validated. Previously fixture-tested only.

**Row accounting — RESOLVED 2026-08-19.** The provisioner consumed 442,725,747 rows (72,877,109
written + 369,848,638 deduped), which overshot NIST's stated 432,866,777 files + the delta's
4,929,485 rows by exactly the delta's row count — close enough to a double-read to be worth
settling. `SELECT COUNT(*) FROM FILE` on the base set returns **437,796,262**, exactly the figure
the arithmetic implies, so the base table really does hold 437,796,262 rows: the FILE primary key
includes `file_name` and `package_id`, so one file shipped in several packages is several rows,
and NIST's "files" figure counts something narrower. No double-read; the exact match with the delta
count was coincidence.

---

## macOS M3 + M4 — built 2026-08-23, with two capabilities explicitly NOT delivered

**Spotlight metadata store** (`macos.artifacts.lab`, Gateway #22) and **QuickLook thumbnail cache**
(`crossplatform.deletedfiles`) are both built, reviewed, audited and run elevated on a real host.

**Delivered.** 100,004 Spotlight records with a clean file name, and `kMDItemWhereFroms` recovering
genuine download provenance. QuickLook's mount → read → unmount sequence proven end to end: the
DataVault seal really is bypassed by a read-only snapshot mount.

**NOT delivered, and neither is a bug to be patched — both premises were disproven by running the
code:**

1. ~~**Spotlight cannot reconstruct a path or state that a file was deleted.**~~ **CLOSED
   2026-09-13, and this entry was stale until 2026-09-22.** The reading — "not one of 100,006 parent
   ids matched any parsed record's item id", measured twice on two hosts — was real, but it was the
   symptom of a **one-field parser defect**, not a property of the format: the record prefix holds
   FOUR varints and the parser was reading the wrong one, so the `parent_id` column being compared was
   never `parent_id`. Fixed and ground-truthed against a purpose-built 300 MB APFS image with
   byte-exact expected paths: **125 of 125 chains resolved, none to a path that does not exist.**
   Liveness depends on that chain and works with it.
   - **The lesson, and why this entry is kept rather than deleted:** two independent measurements on
     two real hosts agreed, and the conclusion drawn from them was still wrong. Agreement between
     measurements of the same *derived* field is not corroboration — both were reading the same
     mis-parsed bytes. The premise check that finally settled it compared against **external ground
     truth** (a filesystem whose paths were known before the tool ran), not against another sweep.
   - What remains is narrower and disclosed per row: a chain whose ancestor was never parsed reports
     `path_complete = False` with an explicit "NOT RECONSTRUCTED" note, and only `ProvablyAbsent`
     claims a deletion — `Undeterminable` (e.g. a permissions error on a parent) never does.
2. **QuickLook cannot identify a thumbnail's source file by path.** The real `index.sqlite` carries
   no path and no filename — only `fsid`, an inode. The paths live in `cloudthumbnails.db`, which is
   detected and disclosed but not parsed.

Both artifacts are **inode-keyed**, which is the promising thread: a Spotlight record's item id and a
QuickLook row's `fsid` are the same kind of identifier, so the two modules could resolve each other's
identities. Not attempted.

**Method note worth keeping.** Four gates (unit tests, a real-bytes fixture, code review, security
audit) all passed a Spotlight parser that recovered **95 filenames out of 38,127** — 0.25% where the
correct answer is near-total. What caught it was running the binary elevated against the real
machine. The defect: a prefix field consumed as a fixed 1 byte is a varint, which reads as a single
`0x00` on the per-user store used to verify it. **Verifying on one instance of an artifact and
generalising is the failure mode**, and it is invisible to every gate that is not the real host.
