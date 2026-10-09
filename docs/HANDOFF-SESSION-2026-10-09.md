# Handoff: session 2026-10-09 (Unified Logs, analyzer perf, Spotlight round 4)

Background agents from the old chat are **gone**. They have to be relaunched from the briefs in §4;
they cannot be resumed.

## 1. Done, verified and on `main`

| Commit | What | Verified |
|---|---|---|
| `74d716e` | **macOS Unified Logs**, Gateway #25 (`docs/gateways/macos-unified-logs.md` + §9 amendment) | see below |
| `b6e8a42` | `reports/` added to `.gitignore` (real-host output) | — |
| `fae18ad` | **Keyword/PII analyzer perf** | see below |

**Unified Logs (`74d716e`)**
- **Live tier**, inside `macos.artifacts`: curated `log show --style ndjson` predicates. It covers:
  - sudo, SSH, Screen Sharing and console logins
  - screen unlocks, with the Touch ID unlock method
  - wrong passwords and password changes
  - Gatekeeper and XProtect download opens
  - XProtect detections and manual configuration profiles
- **Lab tier**, inside `macos.artifacts.lab`:
  - AirDrop transfers, Bluetooth (one row per device per UTC day), sleep/wake, lock and logout
  - app crashes, system-extension state (deduplicated)
  - network shares, USB mass storage, browser Safe Storage, firewall denies
- **Both tiers start first and are awaited last**, so they overlap the other tiers.
- **Processing and integrity:**
  - **Trust rule:** a row is trusted only when its image path starts with `/System/`, `/usr/bin|sbin|libexec/` or `/Library/Apple/`. Anything else is emitted as "Log Entry From Non-System Binary".
  - **Parsing:** stdout is streamed line by line, so there is no 64 MB cap and a timeout keeps the partial window.
- **Verification:**
  - **Real host, unelevated and elevated:** Live 78 facts in ~73 s; Lab 102 facts in ~240 s. Elevated runs resolve the GUID to `priyanshu`, and 0 untrusted rows appeared.
  - **Tests:** 336/336 (filtered).
  - **Gates:** code review and security audit done, with all findings fixed.

**Keyword/PII analyzer perf (`fae18ad`)**
- **Real host:** elevated `macos.artifacts.lab` (826k facts) took Keyword Hits from **346.6 s to 49.7 s**, with the same 2,403 findings. The whole scan went from ~11 to 7 min.
- **What changed:**
  - PII regexes now run behind proven necessary-condition gates, pinned by `PiiGateInvariantTests`.
  - Server GC for CLI and GUI (GUI with DATAS).
  - The benchmark is excluded from release CI.
- **Not fixed:** the fact read-back is still 87.7 s. The cause is memory pressure on this 8 GB Mac, and the fix is fewer facts (Spotlight, below).

## 2. In progress, on branch `spotlight-round4` (`a9e142d`, pushed, NOT on main, NOT gated)

The Spotlight round implements `docs/PLAN-SYSTEM-NOISE-FILTERING.md` §12 (plan and build-status block are in that file).

**Defects fixed:**
- **D-A:** the value decoder dropped up to 99% of records. Fixes: the float64 type, the `0x08`/`0x09` widths, multi-valued dates, and the `0x0E`/flags-`0x80` blob length.
- **D-B:** paths. The ancestor map is now built from every record header.
- **D-C:** Kind and the content-type tree came from the wrong dbStr table. Kind also comes as a `0x0B` localized list, from which `en` is picked.
- **D-D:** the `\x16\x02` localization marker is stripped.

**Rules:**
- S1–S8 are added as `mac-sp-*` rules scoped to `sub: "Spotlight Store"`, classify only.
- `reconstructed_path` is added to `NoiseClassifier.PathFields`.
- **Operator decision:** unscoped rules do NOT match `reconstructed_path`. `dev-vendor` had already eaten a synthetic `Documents/.../vendor/contract.pdf`.

**Columns:** last-opened, open count, used dates and the other §12.7 columns.

**Builder-verified, without root:**
- **mds-indexed APFS image:** 9,678/9,678 paths complete and inode-exact. `mdls` agrees 264/264 on Kind, content type, tree and size.
- **Per-user CoreSpotlight stores:** dropped records fell from 86% to ~0. 2,667 rows now carry last-used, use count and used dates; there were 0 before.
- **Tests:** filtered suite (`Spotlight|Noise|MacArtifactsLab|Integrity`) **783/783**.

**Decisions taken (recommended option, user asleep):**
- `fsgetpath` fallback DEFERRED until probe P4.
- Package trees inside the user's own projects are CLASSIFIED.
- The 400k cap is lifted for the ancestor map only, and the emitted cap is kept.
- `mdls` is a test-only oracle, run by the main session.

## 3. Next, in order

1. `git switch spotlight-round4`.
2. **test-engineer**, then **code-reviewer**, then **security-auditor** (briefs in §4). Fixes go back to a relaunched `collector-dev` with the §4 brief plus the findings.
3. **Elevated real-host run (needs the user's sudo).** Build as the user first, so no root-owned build files are left behind:
   ```bash
   cd "/Users/priyanshu/Desktop/Forensic Tool/ForenSight" && dotnet build src/ForenSight.Cli -c Release
   time sudo ./src/ForenSight.Cli/bin/Release/net8.0/forensight scan -m macos.artifacts.lab --lab --target / \
     --output "$PWD/reports/spotlight-r4" --case-number 2026-CF-0910 --license "$PWD/dev-license/license.forensight"
   ```
   If `obj/.../ForenSight.Cli.genruntimeconfig.cache` is root-owned and blocks a build, run `sudo rm` on it.
4. **Main session, from that run's `facts.json` / `footprint.json`** (python3, statistics only). Compare against baseline `reports/lab-timing/2026-CF-0906` (pre-fix) and `reports/lab-timing-2/2026-CF-0907` (pre-fix, post-perf).
   - **P3/P4:** truncated and dropped counts from the footprint; `path_complete` ratio; whether the home folder and `~/Downloads` now resolve.
   - **P5:** run `mdls` on ~300 reconstructed paths owned by the user and compare Kind, content type, size and last-used date.
   - **Survival replay:** every rule S1–S8 by name and count on REAL paths. `lost: []` for Documents, Downloads, where_froms rows, Desktop, Music, Movies, Pictures, and user scripts outside package trees.
   - **The 27 unscoped rules:** count their hits on real Spotlight paths under user folders. Widen them to Spotlight only if that count is zero or every hit is genuine noise.
   - **Timing:** the Spotlight tier, the fact read-back (was 87.7 s) and total facts (was 826k).
   - **P1** (store layout, `store.db` vs `.store.db`) still needs `sudo ls -la` / `sudo cmp` on `/System/Volumes/Data/.Spotlight-V100/Store-V2/*/`.
5. If it passes: merge `spotlight-round4` into `main` and push. Then update `docs/MODULE-INTELLIGENCE-PASS.md` (Phase 3) and `docs/MACOS-VM-PROGRESS.md` with the before/after and the survival gate.
6. **Open follow-ups, not started:**
   - `contact_alternate_names` duplicates the file name on file rows.
   - Two pre-existing GUI test failures: `LiveScanRunningNowTests`, `LiveScanStreamingTests` ("Call from invalid thread").
   - Classify-before-analyze ordering: **declined** for now. The perf fix made it unnecessary, and it would weaken the scored-hit safety net.

## 4. Paste-ready agent briefs

**test-engineer**
> Extend synthetic xUnit coverage for the Spotlight round-4 work on branch `spotlight-round4` in
> /Users/priyanshu/Desktop/Forensic Tool/ForenSight. Spec: `docs/PLAN-SYSTEM-NOISE-FILTERING.md` §12 and
> its build-status block. Code: `SpotlightStoreParser.cs`, `MacSpotlightCollector.cs`,
> `NoiseClassifier.cs` (`reconstructed_path` + unscoped-rule skip), and `noise-rules.json` (`mac-sp-*`).
> Existing tests: `SpotlightRoundFourTests.cs`.
>
> Add the following, synthetic only (no real host values):
> - Hostile store bytes: truncated varints, oversized lengths, multi-value count overflow, a `0x0E`
>   blob at end of buffer, cyclic parent chains, a self-parent, very deep chains, and missing dbStr
>   tables. Nothing may throw or hang, and disclosure counts must stay exact.
> - The localized-list Kind pick order (`en`, then `en_*`, then the first element).
> - A survival matrix: every S1–S8 rule against near-miss user paths.
> - Forensic integrity: no writes, no atime change on the parsed store copy, and no child process.
>
> Don't change production code. Report bugs as file:line + input + wrong output. Run
> `dotnet test tests/ForenSight.Tests -c Release --filter "FullyQualifiedName~Spotlight|FullyQualifiedName~Noise|FullyQualifiedName~Integrity"`.
> Don't commit.

**code-reviewer**
> Review branch `spotlight-round4` against `main` (`git diff main...spotlight-round4`) in
> /Users/priyanshu/Desktop/Forensic Tool/ForenSight. Spec: `docs/PLAN-SYSTEM-NOISE-FILTERING.md` §12 and
> CLAUDE.md (Forensic Relevance Standard §1a, §1b, §2a, §2c, §4).
>
> Focus:
> - decoder correctness against Khatri `spotlight_parser` and libyal dtformats (types, widths,
>   multi-value framing, the `0x80` blob rule, dbStr-4/5 lookup, the `0xFEFFFFFF` sentinel)
> - ancestor-map memory and cycle safety
> - the cap accounting, and whether the disclosure is truthful
> - noise rules that could eat user evidence
> - the unscoped-rule skip being exactly scoped
> - over-engineering and reuse of `common/`
>
> Report findings with file:line, a failing input and a fix, ranked. Do not edit.

**security-auditor**
> Run a security and forensic-footprint audit of branch `spotlight-round4`
> (`git diff main...spotlight-round4`) in /Users/priyanshu/Desktop/Forensic Tool/ForenSight. The
> Spotlight store is attacker-influenceable input (names, xattrs, crafted records).
>
> Check:
> - parser DoS (allocation from attacker lengths, quadratic chain walks, unbounded ancestor map)
> - path injection or traversal through `reconstructed_path` into any consumer that opens a path
>   (e.g. liveness `stat`)
> - read-only access and timestamp preservation on the store files
> - no child process
> - footprint honesty for dropped, truncated and capped records
>
> Report ranked findings with file:line and a scenario. Do not edit.

**collector-dev** (fixes only; give it the findings)
> You are fixing review, audit and test findings on branch `spotlight-round4` in
> /Users/priyanshu/Desktop/Forensic Tool/ForenSight (macOS Spotlight round 4,
> `docs/PLAN-SYSTEM-NOISE-FILTERING.md` §12 + build-status block). Read §12 and the files it names first.
>
> Rules:
> - One-line comments.
> - `Severity = null`, read-only, no child process.
> - Synthetic tests only.
> - Build as the normal user.
> - Don't commit.
>
> Findings to fix: <paste>. Run the filtered suite
> (`Spotlight|Noise|MacArtifactsLab|Integrity`) and report the counts.

## 5. What to tell the user first
- **Unified Logs and the perf fix are done and on `main`.**
- **Spotlight is built and passes its tests, but it is waiting on review and on one elevated run.** Give them the §3 step 3 command.
- **The session limit (resets 05:30 IST)** stopped the last agent right after it finished. Nothing was lost.
