# Handoff — session of 2026-09-21 (second session of the day)

Supersedes `docs/HANDOFF-SESSION-2026-09-21.md` for everything Windows. Read that one only for the
VM connection details and the W11/W12 history.

## Read first, in this order

1. **This file.**
2. `docs/ANALYSIS-WINDOWS-NOISE-R3.md` — round three. Every number in it was computed by the main
   session with `python3` over a real `facts.json`; nothing is estimated.
3. `docs/NOISE-PROGRAMME-PHASES.md` — the live task list.
4. `CLAUDE.md` §1a, §1b, §2a, §2b, §2c, §4 — the Forensic Relevance Standard.

## Where the Windows programme stands

| # | Workstream | State | Done |
|---|---|---|---:|
| 1 | Access, RAM x64, OCR + YARA provisioning | verified on host | **100%** |
| 2 | Noise on Timeline + `$UsnJrnl` (rounds 1–2, W12, W13) | survival gate passed, −41.7% | **100%** |
| 3 | Round 3 — every other module | built; Document Content verified on host, rest awaits W17 | **85%** |
| 4 | **D** — USN parent resolution | built + 16 tests; counters await a sweep | **80%** |
| 5 | **Recall track** — W-FINDING-2, W-FINDING-5 | not started | **0%** |
| 6 | **R3-6** — carve↔MFT offset correlation (operator-approved) | not started | **0%** |
| 7 | `W-CLEANUP` | not started | **0%** |

**Windows overall: ~75%.**

## Commits this session — all pushed to `main`

```
c34d276 fix(macos): tell the System volume apart from an evidence drive under /Volumes
4dffccd perf(content): stop OCR-ing the application-payload tree we then delete
ed6f3ad fix(windows): make the noise rules on Amcache, Shimcache and event logs actually work
913994c fix(content): filter before publishing, so the Document Content rules stop being inert
afae127 feat(windows): resolve $UsnJrnl parents against deleted directories, by incarnation
05660f2 feat(windows): drop vendor-root and Appx update churn from $UsnJrnl, sparing deletes
```

Suite: **3,301 passed, 0 failed.** Front-end 54 passed. `template.html` rebuilt and committed.

## The theme of this session, and it is worth carrying

**Four separate features were correctly implemented and had never once run.** Not bugs in the logic —
the logic was right. Something upstream meant it never saw real data, and because this codebase's rule
is *degrade to empty, never throw*, every one of them looked exactly like "nothing to report".

| Feature | Why it never ran |
|---|---|
| `W-VENDORROOT` on Document Content | the module published facts BEFORE filtering; `ScanRunner` de-dups by reference, so the stamped copy was dropped and the unstamped original shipped |
| D-RDP actor extraction (`user_account`) | the EVTX parser never followed a nested BinXML fragment, so `EventData` was empty |
| §2c session episode merge (796 → ~207) | same cause — it keys on `data_SessionID`, which was never populated |
| Amcache/Shimcache signer filter | the fields were built as a "measurement prerequisite" and no rule was ever written on top |

**How each was found: by reading the actual output, not the counts.** The operator spotted vendor
packages in the report; the PII rescue was caught by reading the hits rather than the rescue count;
the EVTX gap by noticing `user_sid` was `S-1-5-18` on all 796 rows. **A green suite said nothing about
any of them.**

## What is NOT yet verified on a real host

W17 (`C:\ForenSight\out\W17-VERIFY`, modules `contentextraction,artifacts,artifacts.lab,eventlogs.lab`)
was launched to close all four at once. If it did not finish, these are what to look for:

- [ ] **Vendor-payload walk scope** — the `Content Extraction: N file(s) under the operating system's
  own APPLICATION-PAYLOAD tree were NOT read` footprint line, and the elapsed time. Baseline to beat:
  W14 projected **eleven hours** at 29,390 candidates; with the scope on, W16 enumerated **21,945**.
- [ ] **R3-1 Interactive Sessions** — `user_account`, `session_id` and `address` must now be populated,
  and 796 rows should collapse to roughly **207** episodes.
- [ ] **R3-2 on Shimcache** — Amcache is confirmed at **1,215 dropped**; Shimcache's projected 64 needs
  a run where the hive is read.
- [ ] **D — USN parent resolution** — the new footprint line reporting parents recovered from deleted
  directory records, chains refused as reused slots, and how many were the next incarnation. Also the
  `Raw-volume reader: N ... name a parent directory whose record now holds a DIFFERENT incarnation`
  line: **if that count is non-zero, the sequence fix has to widen past `$UsnJrnl`** to the timeline
  and every OS-locked read.
- [ ] **Survival gate** — JumpList / LNK / ShellBags. W15 showed 882 / 617 / 384 against W11's
  877 / 617 / 381, consistent with ordinary use and no rule touching them.

## Next, in order

1. **R3-6 — correlate carved offsets against deleted `$MFT` cluster runs.** Operator-approved this
   session. A deleted record whose data runs cover the offset an object was carved from NAMES that
   object — the one route by which a carved body regains a filename. Shares its read with W-FINDING-2
   item 1 (hash the addressable deleted content), so do them together. **The trap this repo has already
   paid for twice:** a reused record names a different object, so a match needs run overlap AND
   plausible size AND a sequence check, and an uncorroborated match stays unnamed rather than guessed.
   Measure how many of the 281 carved objects any deleted record actually covers before deciding it
   earns its complexity.
2. **Recall track** — W-FINDING-2 (hash deleted content so the Medium+ survival clause stops being
   empty for that artifact) and W-FINDING-5 (Firefox `cache2` still unparsed).
3. **W-CLEANUP** — remove `C:\ForenSight`, **keeping `out\ram\RAM-X64-002`** for the operator's
   Volatility work. Also now present and disposable: `out\W11-VERIFY` (incl. an 11 GB `memory-*.raw`),
   `out\W13-USN`, `out\W14-VERIFY`, `out\W15-DOCFIX`, `out\W16-SCOPE` (partial, killed mid-run),
   `out\W17-VERIFY`, `bin-w12`, and the `run-w1*.ps1` scripts this session left. **The volume is the
   constraint** — it sat at 66–68 GB free.

## Operator decisions recorded this session — do not re-propose without new evidence

- **`$UsnJrnl` update churn: deletions and renames are SPARED.** The operator reversed their own
  earlier call the same day. Measured result: every surviving row under both rules is a delete/rename;
  non-delete churn went to zero in both buckets.
- **`--include-system-deletions` stays OFF.** USER-DELETED-ONLY remains the default for
  `crossplatform.deletedfiles`. Considered and kept as-is.
- **Carving stays FULL SURFACE.** `docs/PLAN-ALLOCATION-MAP-NTFS-EXT4.md` is NOT STARTED and explicitly
  rejects free-space-only as a default (it never scans file slack). On NTFS the
  `--carve-free-space-only` flag is a **no-op** — `AllocationMap` reads FAT16/FAT32/exFAT only and
  fails open. **R3-7 is open: an operator who passes that flag is not told THEIR FLAG did nothing.**

## Traps this session hit, so the next one does not

- **`scp` CANNOT PULL with a spaced username** — `manisha malik: invalid user name`, in that direction
  only (pushing works). Use `ssh -l "manisha malik" <host> 'type C:\path\file' > local`. Byte-faithful,
  26 MB in 6.7 s.
- **A full-volume `--content-extraction` sweep is OCR-bound and takes HOURS.** Verify a content rule
  against a targeted subtree instead (`--target 'C:\Program Files\Git'` proved the Document Content fix
  in minutes). Naming a tree with `--target` overrides the walk exclusions, deliberately — and the
  vendor-payload rule now honours that too, which it did not at first.
- **`FilterOperations`, not the record loop, is where a `$UsnJrnl` rule that spares deletions must
  live.** NTFS writes a record per reason-mask change, so one record of a deletion may carry only
  `Close`. A per-record test shreds the very acts the exemption protects.
- **Do not fold a new rule into `SystemPathExclusions.IsStockSystemPath`.** It is shared with
  `PrefetchCollector`, where a Program Files reference is real signal. Same path, different meaning to
  two consumers — the M-FINDING-2 trap. The vendor-payload rule is a second predicate for that reason.

## Still open, not OS-specific

- **Release blocker:** `license-pubkey.bin` is the committed DEV placeholder, so `dotnet publish
  -c Release` refuses (FSG8001). Nothing ships until it is regenerated on the offline signing station.
- **macOS M1** — measure what the 2.33 GB NSRL known-good hashset suppresses. Never measured on any OS.
  Parked by the operator until Windows is finished.
- **macOS M0 should be re-run** now that M-FINDING-1 is fixed: the old baseline was measured against
  the home directory precisely to sidestep it, so a `--target /` sweep is measurable for the first time.
- **Seeded YARA fixture** — only 3 files reached the tier on Linux, so "YARA found nothing" is still
  barely exercised.
