# Handoff — 2026-09-22. macOS noise programme, Phase M.

Everything is committed and pushed (`fd94dd7`, `2730264`, `4eb57ed`, `cb2903d`). Working tree is
clean apart from four untracked `.docx` proposals that predate this session.

**Read `docs/NOISE-PROGRAMME-PHASES.md` §"Phase M" first — it is the live state.**
The full working for this session is `docs/ANALYSIS-MACOS-NOISE-M2.md`.

---

## Where the programme is

Linux and Windows are DONE and host-verified. macOS is the last OS, and Phase M is at **M5 complete,
M6 partially verified, M7 outstanding.**

| phase | state |
|---|---|
| M0-R | ✅ first whole-disk baseline (`--target /`), elevated, exit 0 |
| M1 | ✅ NSRL measured — first time on any OS |
| M2 / M3 / M4 | ✅ reasoned, proposed, FP-checked |
| M5 | ✅ **all four items built** |
| M6 | ⚠️ **three of four host-verified — see "What is NOT verified"** |
| M7 | ❌ doc pass outstanding |

---

## What was built this session — four defects, all measured

### 1. M-FINDING-4 — the Solana "checksum" was a length test (`fd94dd7`)

`PiiPatterns.cs` used `Base58Is32Bytes` in BOTH the admission and promotion slots, so **all 314
Solana-kind hits shipped at High**, most of them Google `ved=`/OAuth URL fragments. Its own comment
claimed the 32-byte decode prevented that. **Measured: 95.06% of RANDOM 43-char base58 strings pass
it** (43 × log58/log256 ≈ 31.5 bytes).

Fixed with `Checksums.Ed25519IsOnCurve` — a Solana address IS a compressed ed25519 public key, so it
must decompress to a real curve point (RFC 8032 §5.1.3, Euler's criterion, one modexp).

**The operator's call, and it overrode the first proposal: junk is EXCLUDED, not downgraded, and a
genuine Solana address is HIGH even though Solana has no checksum.**

**And the obvious application of the curve test was wrong — it cost a round.** Using it as the
*admission* gate deletes real evidence, because **a PDA is off-curve by construction and every
Wormhole-wrapped token mint is a PDA**. The measured 2×2:

| | on-curve | off-curve |
|---|---:|---:|
| in URL context | 5 | 9 |
| **not in URL** | **224** | **76** |

Read by ROW: all 14 URL-context hits are junk; all 300 non-URL hits are real. So:
- **admission** = length AND not in URL text
- **promotion** = real curve point → High
- off-curve + non-URL → reported at **Medium** (real, unprovable)

### 2. M2-1 — FSEvents reported ForenSight's own output as evidence (`2730264`, `4eb57ed`)

`SystemPathExclusions.IsOwnReportOutput` existed, had two call sites, and `FsEventsCollector` named
it in a comment without ever calling it. **Sixth "built correctly, never ran" this programme has
found.**

It could not simply be reused: **FSEvents paths are VOLUME-RELATIVE** (`Users/x/…`, no leading
slash), so the helper resolved them against the process working directory and silently never fired.

**FP check, measured: all 37 directories on this Mac holding both `facts.json` and `report.html` are
ForenSight output. Zero false positives.**

Then M6 showed the disclosed ceiling was the *dominant* case — filesystem route removed 1,805 rows
while **3,493 belonged to seven DELETED output directories**. Closed by also reading the markers
from the **artifact itself**: a directory where FSEvents recorded both files WAS an output folder,
whatever the disk says now.

### 3. M2-2 — Office `SolutionPackages` (`2730264`)

`mac-office-solution-packages` in `noise-rules.json`, data only. 4,588 rows of Microsoft's own
web-addin payload. **Scoped to `SolutionPackages`, not the Office container** — Office AutoRecovery
under a group container IS a user document. Probed first: AutoRecovery 0, OfficeFileCache 0.

### 4. M2-4 — Spotlight OS catalogue (`cb2903d`)

CoreSpotlight contributed 1,870 rows M0 never reached, and **100% carry a `com.apple.*` bundle id**.
Dropping on that would delete **353 contacts, 204 calendar events, 35 notes** — §1b exactly: the
bundle id names the WRITER, the content type names the OBJECT.

Keyed on `kMDItemContentType`: `com.apple.systempreference.prefpane` (715) and `public.item` (598,
duetexpertd's menu-item suggestions). `public.item` is a generic UTI and was **checked for
exclusivity first** — all 598 are duetexpertd.

**Verified: Spotlight 1,984 → 671 (−66.2%). Survival gate exact: contacts 353/353, calendar 204/204,
notes 17/17.**

---

## M1 — what the 2.33 GB NSRL hashset actually suppresses (never measured before)

**163 facts. 0.37% of the exhibit.**

It is not underperforming, it is **under-fed**: only **748 of 43,685 facts (1.71%) carry a hash at
all**, and NSRL hit **21.8%** of those. 91.8% of a macOS exhibit is event/log records with no file
to hash.

- **Architectural:** NSRL is a PASSIVE consumer. `HashsetLoader.KnownBadSizeIndexResult` is
  known-BAD only, so nothing is hashed *because* the known-good set exists.
- **The overlap nobody had put side by side:** NSRL's best coverage is macOS `/usr/lib` **61.4%** and
  `C:\Windows\System32` **33.0%** — and **both are already hard-excluded by `SystemPathExclusions`**.
  `/Applications` (48.1%) is not, which is where its real value sits.
- **RECOMMENDED: keep as shipped, disclose the 163.** Feeding it the 5,072 high-value candidates
  trades on-scene speed for 0.37%.

---

## ⚠️ What is NOT verified — do not report these as done

1. **M2-2 has NEVER been host-verified.** Built and unit-tested only.
2. **M2-1's full magnitude is unverified.** The mechanism is proven (a real run excluded 6 rows and
   printed its disclosure), but that run was UNELEVATED so only 121 FSEvents rows were reachable.
   The log-derived half (`4eb57ed`) has had **no** host run at all.
3. **M-FINDING-4's two M6 gap-fixes** (the URL field-name guard) are unit-tested, not swept.
4. **M-FINDING-1 has never been exercised.** `/Volumes/Macintosh HD` is a SYMLINK to `/` on this host
   today, and the content walk skips reparse points, so the double-walk cannot occur. The fix
   (`c34d276`) is correct; no run has tested it.

**One elevated sweep closes all four.** The script no longer clobbers previous runs:

```bash
RUN=M6B CASE=2026-MAC-M6B sudo -E "/Users/priyanshu/Desktop/Forensic Tool/ForenSight/tools/run-m0r.sh"
```

Then compare against `/Volumes/APFS/forensight-m0/M0R-TARGET-ROOT/2026-MAC-M0R` (the post-fix M6
exhibit, 51,299 facts) and check, by name:
- `vm-results` FSEvents rows → expect **~0** (was 3,507)
- `UBF8T346G9.Office/SolutionPackages` → expect **~4** container records
- `ARY3BdwAXgAkAEAmAHAAaABmA6qAQQwLjEyuAEDyAEA` → expect **GONE**
- Survival: contacts 353, calendar 204, notes 17, Solana `EPjFWdd5…` and `A9mUU4qv…` present

---

## Measured trajectory

| | facts |
|---|---:|
| M0 (home dir only, 2026-09-21) | 43,685 |
| M0-R (whole disk, pre-fix) | 57,326 |
| after Solana + M2-1 + M2-2 | **51,299** |
| Spotlight (measured in isolation) | −1,313 |
| log-derived own-output (measured, not swept) | −3,493 |
| **projected** | **~46,500** |

---

## Still open, not macOS

- `license-pubkey.bin` is the DEV placeholder — **nothing publishes** until that is resolved.
- `docs/PLAN-CARVING-OPTIMISATION.md` is planned and **deliberately deferred — do not touch carving.**
- Do **not** clean `C:\ForenSight` on the Windows laptop.

## Next candidates, in the order I would take them

1. **M6B sweep** — closes all four unverified items in one run. Cheapest high-value step.
2. **M2-5** — Spotlight `other_properties` is a **4.96 MB raw dump** across 1,870 rows (mean 2,653
   chars, 42 rows carrying undecoded `0x62706C697374…` hex bplists). Raw `kMDItem*` names violate
   §4A, undecoded blobs §4B — same ruling as auditd's `PROCTITLE`. Decode `kMDItemTitle`,
   `kMDItemDisplayName`, `kMDItemKeywords` into columns and drop the rest. **Proposed, not costed.**
3. **M7 doc pass** — `MODULE-INTELLIGENCE-PASS.md`, and fix `PRIORITY-BUILD.md:71-73` /
   `CAPABILITY-GAPS.md:650`, which report NSRL **coverage** where a reader will take it for
   **suppression** (61.4% vs 0.37%).

## Open question recorded, not answered

**MAC_ADDRESS went 23 → 1,386** on the whole-disk sweep. All from `text_content`, all
`checksumValid=False` so correctly Medium. `43-40-38-34-32-30` is a DAW preset list;
`3c:21:9c:17:70:96` is a real MAC quoted in a shell transcript the user wrote — arguably correct.
**Should `text_content` be eligible for network-identifier patterns at all?** Not decided.

## Working style this session (worth carrying)

- Every rule shipped with a measured non-zero count from a real sweep, a false-positive check, and a
  named survival list.
- **Two proposals were wrong and were caught by measuring, not by review** — the Solana downgrade,
  and the curve-test-as-admission. Both are recorded in the docs as results rather than quietly fixed.
- One claim was overstated 7× (`entityType=CRYPTO` collapses four chains) and corrected in code
  comments, tests and docs before anything was built on it.
