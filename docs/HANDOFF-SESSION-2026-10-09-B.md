# Handoff: session 2026-10-09 B (Spotlight round 4 merged; three open defects)

Background agents from the old chat are **gone**. Relaunch them from the briefs in §4; they cannot be
resumed.

## 1. Done, verified and on `main`

| Commit | What |
|---|---|
| `824cd78` | Spotlight round 4 gate fixes: 21 first-pass + 13 second-pass findings from review, audit and tests |
| `695b1de` | S9 Spotlight-scoped build-output rules (`bin/Debug`, `bin/Release`, `obj`, `matplotlib`, `_rels`, `[Content_Types].xml`); round-4 results in the progress docs |
| `32e7202` | Merge of `spotlight-round4` into `main` |

**Gates:**
- **test-engineer:** 467 synthetic tests (hostile store bytes, survival matrix, integrity).
- **Review and audit:** code-reviewer and security-auditor, each run twice. Every finding fixed, except the accepted TOCTOU noted below.
- **Tests:** filtered suite 1,347/1,347. After S9, `Spotlight|Noise` 1,130/1,130.

**Real host:** elevated sweep `reports/spotlight-r4/2026-CF-0910`, against baseline `reports/lab-timing-2/2026-CF-0907`.
- **Paths:** 84.2% of Spotlight file rows carry a complete path (was 12 rows). `where_froms` went 33 → 303. `facts.json` went 500 → 268 MB.
- **Survival gate PASSED**, keyed on `item_id`. Replay it with `python3 tools/spotlight-survival-replay.py` (edit the `NEW`/`OLD` paths at the top). The method is in `docs/MACOS-VM-PROGRESS.md` "Round four".
- **P5:** content type 300/300 and last-used 104/104 against `mdls`; size 1,993/1,995 against `lstat`.
- **Full write-up:** `docs/MODULE-INTELLIGENCE-PASS.md` (Phase 3 round four) and `docs/MACOS-VM-PROGRESS.md` (Round four).

**Accepted, documented:** a TOCTOU race in `MacDeletedCollector.CheckLiveness`. A live process can swap a directory for a link between path components. It has a `ponytail:` comment and a footprint clause.

## 2. Waiting on the user

- **P1 store-layout probe output** (`sudo ls -la` + `cmp` on `/System/Volumes/Data/.Spotlight-V100/Store-V2/*/`). The user ran it; paste the result into `docs/MACOS-VM-PROGRESS.md` "Round four → Decisions".

## 3. Next, in order

1. **Kind defect.** 6,446 Spotlight rows (~6%) show Kind `NSStringPboardType` / `NSRTFPboardType` instead of "Plain Text Document". By content type: public.json 5,752, plain-text 543, C++ 80, shell 40. This needs the raw dbStr-5 Kind list for one such record, read as root.
   - **Approach:** collector-dev adds a test that is SKIPPED unless `FORENSIGHT_REALHOST_PROBE=1`. It parses the real Data-volume store and dumps the raw Kind list elements, with their `\x16\x02` markers, for a few rows whose content type is `public.json`. The user runs that one test with sudo; collector-dev then fixes the pick rule in `SpotlightStoreParser.DecodeLocalizedStringRegion` / `TryDecodeCategory`.
   - **Same probe:** report whether the 92 per-generation "block walk ended on a zero or oversized record length" cases are padding (all-zero tails) or real records.
2. **+3 min scan-time regression** (7m00s → 10m12s). Spotlight tier 60 → 146 s, fact read-back 87.7 → 121 s, Keyword Hits 49.7 → 211 s. Cause: 278k Spotlight rows are classified noise but dropped only AFTER every analyzer has scanned them.
   - **Brief perf-engineer** to measure and propose; do not build blind.
   - **The trade-off is the user's call:** classify-before-analyze was declined earlier because it weakens the scored-hit safety net. Options include hard-excluding the zero-suspect-surface S2/S3/S5/S6/S7 trees at collection. Present the options with measurements and ask.
3. **Re-sweep after 1–2** (same elevated command as the old handoff, with a new case number and output folder). Measure:
   - the S9 count (projected ~6.5k);
   - the Kind fix;
   - timing.

   Then re-run the survival replay.
4. **Older follow-ups, still open:**
   - `contact_alternate_names` duplicates the file name on file rows. It was seen again in round-4 output.
   - Two GUI test failures: `LiveScanRunningNowTests`, `LiveScanStreamingTests` ("Call from invalid thread").
   - Spotlight now exempts `Library/Logs/DiagnosticReports`, but the FSEvents `crash-diagnostic-report` rule still removes it. This divergence is recorded in §12.8a.

## 4. Paste-ready agent briefs

**collector-dev (Kind + block-cut probe, then fix)**
> On `main` in /Users/priyanshu/Desktop/Forensic Tool/ForenSight. Read `docs/HANDOFF-SESSION-2026-10-09-B.md`
> §3 item 1 and `docs/PLAN-SYSTEM-NOISE-FILTERING.md` §12.
>
> **Step 1, the probe.** Add a real-host probe test, skipped unless env `FORENSIGHT_REALHOST_PROBE=1`, that:
> - parses `/System/Volumes/Data/.Spotlight-V100/Store-V2/*/store.db` with `SpotlightStoreParser`;
> - for up to 10 records whose content type is `public.json` or `public.plain-text`, prints:
>   - the raw Kind attribute's flags and type;
>   - the dbStr-5 index list;
>   - every resolved category string, with its `\x16\x02` marker and language suffix shown escaped;
> - for 5 of the "block walk ended on a zero or oversized record length" cases, prints the byte offset and whether the rest of the block is all zero.
>
> It must be read-only, write nothing, and print to the test output only. Stop and report the exact command for the user to run it with sudo.
>
> **Step 2, the fix.** After the user pastes the output, fix the Kind pick so that "Plain Text Document" wins over pasteboard types. Add a synthetic test built from the observed shape.
>
> **Rules:**
> - One-line comments.
> - `Severity = null`.
> - No child process.
> - Build as the normal user.
> - Don't commit.
>
> Run `dotnet test tests/ForenSight.Tests -c Release --filter "FullyQualifiedName~Spotlight|FullyQualifiedName~Noise"`.

**perf-engineer (scan-time regression)**
> On `main` in /Users/priyanshu/Desktop/Forensic Tool/ForenSight. The elevated `macos.artifacts.lab` scan
> regressed from 7m00s to 10m12s after Spotlight round 4. Timings are in the `footprint.json` of
> `reports/spotlight-r4/2026-CF-0910` and `reports/lab-timing-2/2026-CF-0907`:
> - Spotlight tier: 60 → 146 s
> - fact read-back: 87.7 → 121 s
> - Keyword Hits: 49.7 → 211 s
>
> 278,286 Spotlight rows are classified noise and dropped only after the analyzers have run.
>
> **Measure first**, using the existing Keyword Hits benchmark and synthetic Spotlight-shaped facts:
> - where the Keyword Hits time goes (which Spotlight fields: `other_properties`? `reconstructed_path`?);
> - what the Spotlight tier spends on decode vs path building vs liveness.
>
> **Then propose 2–3 options** with projected savings, among them:
> - skip analyzer scanning of fields with no evidentiary text;
> - hard-exclude the zero-suspect-surface S2/S3/S5/S6/S7 trees at collection (CLAUDE.md §2a trade-off);
> - cheaper liveness.
>
> Don't build anything until the main session and the user pick one. Don't commit.

## 5. What to tell the user first

- **Spotlight round 4 is on `main`.** It is verified on their Mac, and the survival check passed.
- **Ask for the P1 `ls`/`cmp` output** if it wasn't pasted.
- **Next is the Kind probe**, which needs one sudo command from the user. After that, the perf options.
