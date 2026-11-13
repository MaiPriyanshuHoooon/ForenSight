# Handoff: release of feature/mobile-triage

Written on 2026-11-06 for the next chat. The branch is `feature/mobile-triage` at `920821a`. The working tree is clean and pushed.

Read `CLAUDE.md` first. This document supersedes the "left to do" lists in `docs/HANDOFF-ALT-VIEWS.md` and `docs/HANDOFF-TRIAGE-VERDICT.md`.

## Operator decisions this session

The operator made these calls this session. Do not reopen them.

- **Terminal-replay stays.** It now drops the "no time" gutter when a history has no timestamps.
- **Dashboard layout.** The Triage verdict and Why we say this cards sit side by side. What to do now spans the full width below them. The code reviewer suggested moving What to do now first; that is declined.
- **Planted data.** The planted test data includes the operator's list, plus `1A1zP…` (`demo-sanctions`) and `Desktop/ForenSight-Test-Corpus`.
  - The clean-Mac replay is REVIEW 21. It stays REVIEW on real signal (financial-crime keywords in the operator's own documents). Nothing is tuned to force LOW.
  - The operator was asked whether they cleared Chrome history on this Mac. That would explain the "history removed" reason. There is no answer yet.
- **WhatsApp "hidden characters" warning.** It now fires only on a bidi override (U+202D/202E), and deleted messages still show. On the iPhone report this took the warnings from 3,898 to 0.
- **OCR on/off.** Added as `--no-ocr` plus a GUI checkbox, on by default.
- **Merge and tag are pre-authorised.** After the review/audit is green and the cross-OS suite has passed, Claude may merge `feature/mobile-triage` into `main` itself, tag it, and push.
  - Commits carry Priyanshu Malik only, with no Co-Authored-By trailer.
  - The tag push is the one paid CI run (`.github/workflows` runs on `v*` tags only).
- **Big outputs go on `/Volumes/exFAT`.**
- **Commit and push after every finished piece, without asking.**

## Done this session (all pushed)

| Area | What changed | Commits |
|---|---|---|
| Alt-view tests | The suite is green: 245/245 at the last run. `check-phone-report.mjs` was updated too. | `04e2141` |
| Drawer | Esc closes it. A click anywhere outside it closes it, including the sidebar and header. One module-level listener pair handles both. | `cebb2f6`, `3451b1f` |
| App shelf | Tiles wrap instead of clipping. App Install History shows one tile per app, with real names and its events inside. A null facet reads "not recorded". | `66aa1d7` |
| Dashboard | Verdict and Why we say this side by side; What to do now full width below. | `66aa1d7`, `57b9440` |
| Verdict false positives | Fixed the 6 from §4 of `HANDOFF-ALT-VIEWS.md`, the doubled "Partly assessed", and the social-handles pattern ("by" now needs `@`). Stock shell `eval` init is no longer flagged. | `d2f045d`, `02577ef`, `da81dc4`, `e3a10ec` |
| iOS decryptor | It trusts valid PKCS#7 padding over a stale `Manifest.db` Size. In case 0113, `sms.db` was one page short because the phone was receiving SMS during the backup. 0113 now has 1,326 SMS and 27 correlation findings (was 0 and 3). Invalid padding and size mismatches are disclosed in the footprint. | `c626895`, `f5bd4a9` |
| Self identity (audit High) | "Self" comes from the running scan (`src/ForenSight.Core/RunIdentity.cs`: pid, binary, absolute output), never from target facts. A footprint line records "Run identity". Self-excluded rows are disclosed. `--output` is refused when it is a root, `/Users`, `/home` or a home folder. | `16ec9df` (swept in), `ac3c39b`, `8f7f461` |
| Verdict scoring of hiding places | iCloud Drive, CloudStorage, Trash, `$RECYCLE.BIN`, hidden folders and UNC paths now score. A named tool-cache list is excluded instead. Unscored hits are disclosed. | `8f7f461` |
| `--no-ocr` + GUI checkbox | OCR off means no tesseract spawn. Skipped images and scanned PDFs are counted in the footprint. Verified with the real CLI on this Mac. | `16ec9df` |
| Report | Numbers are formatted `en-US` everywhere (`fmtN`). Views show "N rows not shown" chips instead of skipping rows silently. Fixed the calendar day basis, and connection-map no longer prints "null". | `3451b1f` |
| CLI failure handler | Searches only this run's footprint, at most 2 levels deep. A refused output exits 1 cleanly. | `920821a` |

Commit `16ec9df` ("--no-ocr") also swept in two other agents' half-done edits: RunIdentity, analyzers and report files. Their follow-up commits completed them. The final state builds and its tests pass, but the commit boundaries are not clean. Do not rewrite history.

## Final regenerated reports

All three were built from HEAD `920821a`, before the hits-view work below.

- iPhone 0105: `/Volumes/exFAT/forensight-phone-runs/2026-CF-0105-regen18/2026-CF-0105/report.html`
- iPhone 0113 (re-parsed from its own backup): `/Volumes/exFAT/forensight-phone-runs/2026-CF-0113-regen3/2026-CF-0113/report.html`
- Mac 1105 (replay, with the run identity given): `/Volumes/exFAT/ForenSight-runs/2026-11-05-final-sweep/2026-CF-1105-regen4/report.html`

The headless check of these three passed in both themes: 0 errors, every view mounts, the drawer opens, and Esc closes it. Reader opens no drawer, by design.

The regen probes are local only, excluded through `.git/info/exclude`:
- `tests/ForenSight.Tests/Functional/ZzRegenReport.cs` (`FS_REGEN=1`; the next output folder is `-regen19`)
- `tests/ForenSight.Tests/Functional/ZzRealRegen.cs`: `Phone0113Reparse` (next is `-regen4`) and `Mac1105` (next is `-regen5`)

Bump the folder names before each run; the probes assert that the output folder does not exist.

The headless checker scripts were in the session scratchpad and are gone. Recreate them from `src/report-template/scripts/check-all-views.mjs`:
- discover every `section.view` that has an `.alt-seg`;
- for each view: mount it, open the drawer, press Esc, and use `Emulation.setEmulatedMedia` for the theme;
- for click bugs, use real CDP `Input.dispatchMouseEvent` (press and release with no move afterwards).

## LEFT TO DO, in order

### 1. Hits view (PII Hit, Regex Hit, Keyword Hit, all hit sub-artifacts): the operator's request is still NOT met

File: `src/report-template/src/modules/alt-views/hits-in-context.js`, with CSS in `alt-views-batch-b.css` and `alt-views.css`. The operator asked twice. These were seen in the regen4 Mac report, Keyword Hit:

1. **No grey highlight anywhere in any hit view.** The previous fix only made the matched word plain (`.abb-mark.plain`). The grey still shown is on the rows themselves:
   - `.abb-hc-head { background: var(--color-bg-tertiary) }` (line ~99)
   - `.abb .abb-item:hover { background: var(--nav-hover-bg) }` (line ~21)
   - the expanded/selected head shows a blue-grey fill
   - the clicked occurrence row shows a fill

   Remove every fill and keep only hairline row dividers. Also check that the table/drawer `highlight()` in `dom.js:250` (`bg-accent-cyan/30`, `bg-warning-amber/25`) is not what the operator sees on hit tables. Ask, or make hits plain there too.
2. **"N places" must list those N places in a scrollable box.**
   - **Today:** a head says "20 places" and expanding inserts the records into the main virtual list. The head count `g.places` sums `occurrenceCount`, so one head reads "1,381 places" while only 3 records exist.
   - **Recommended design:** the head pill shows the number of distinct places (records). Occurrences show as a separate pill. Selecting a head shows ALL its places in a dedicated scrollable panel: beside the head list on wide screens, below it on narrow ones. Use `ctx.virtualList` when there are many. Clicking a place opens the record drawer.
   - The analyzer keeps one snippet per record. Showing every occurrence inside a file would need an analyzer change; the operator has not asked for it yet.
3. **Content vanishes on row click until the mouse moves.** It does not reproduce in headless Chrome.
   - **Likely cause:** a GPU repaint bug. The scrolling virtual list sits inside `.glass-card` (`style.css:200`, `backdrop-filter: blur(10px)`), and the drawer slides over it (transform).
   - **Fix:** when an alt view is showing, the containing card gets no backdrop-filter and a solid fill, e.g. `.glass-card:has(.alt-host:not(.alt-off)) { backdrop-filter:none; -webkit-backdrop-filter:none; background: var(--color-bg-surface) }`. UI.md already says blur is for static chrome only. Also make the drawer fully opaque; it is at 97% now and text bleeds through.
4. **The drawer shows raw field names** (`SOURCEMODULEID`, `MATCHKIND`, `CONTEXTSNIPPET`), which breaks CLAUDE.md §4A.
   - The drawer uses `factDetailBody` (`facts-table.js:201`) with the raw keys.
   - Route its labels through `fieldLabelFor` (`field-labels.js:149`). Add explicit labels for the camelCase analyzer keys, for example:
     - `sourceModuleId` → Source Module
     - `sourceSubArtifact` → Found In
     - `matchKind` → Match Type
     - `listName` → List
     - `fieldName` → Field
     - `matchedValue` → Matched Value
     - `contextSnippet` → Context
     - `offset` → Offset
     - `occurrenceCount` → Occurrences
   - Check the table headers for the same keys.

Then:
- rebuild the template: `npm run build`, then copy `dist/template.html` to `src/ForenSight.Core/Resources/template.html`;
- run `dotnet build ForenSight.sln -c Release`;
- regenerate ONE report, the Mac regen5, and show the operator screenshots of PII Hit, Regex Hit and Keyword Hit in both themes, before and after.

### 2. Delta audit findings to fix (audit over `e3a10ec..HEAD`, done)

- **M1, must-fix before release (footprint).** A refused `--output` (e.g. `~`) still lists 2 levels of the user's home in the CLI catch (`Program.cs` ~1036). That can raise a TCC prompt on macOS or update atimes on Linux, and it is undisclosed.
  - Fix: skip the search when `RunIdentity.RefuseOutput(outputRoot) is not null`. Better: search only `Path.Combine(outputRoot, caseNumber)` with `MaxRecursionDepth = 1`.
- **L1.** The refusal message (`ScanRunner.cs:260`) suggests `~/Desktop/ForenSight-Reports`. On live triage that is the suspect's disk. Suggest "a folder on the collection/evidence drive" only.
- **L2.** `RefuseOutput`:
  - compare case-insensitively on macOS too;
  - resolve symlinks;
  - also refuse outputs that are, or contain, `/Volumes`, `/mnt`, `/media` or `/System/Volumes/Data`. `--output /Volumes` would otherwise mark every external drive as "self". That is disclosed, but wrong.
- **L3.** The `BehaviourRules.cs:64` eval allow-list accepts any path before `brew` (e.g. `eval "$(/tmp/.x/brew shellenv)"`). Allow only the known install directories.
- **L4.** `CorrelationVerdict.cs:186-205`:
  - Treat `Library` and the tool-cache folders as app data only when they sit directly under the home folder. A `~/Documents/Library` folder must still score.
  - Count the disclosure per reason.
- **Nit.** In `BackupDecryptor.cs`, the `CanSeek` check (`:152`) comes after `encrypted.Length` (`:145`); move it first.
- The delta CODE REVIEW (`code-reviewer` over `e3a10ec..HEAD`) was stopped before it reported. Re-run it.

### 3. Then

1. **One review and one audit, read-only, over everything since `920821a`.** That covers items 1–2, plus the full delta review that never finished. Fixes go to the same agent types. Commit.
2. **The real-host check:**
   - Run the CLI with `--no-ocr` and a refused output again.
   - Open the GUI once and look at the OCR checkbox. Nobody has seen it rendered; only the viewmodel and view-render tests cover it.
   - A licence for the dev Mac is at `/Volumes/exFAT/ForenSight-runs/ocr-toggle-check/dev.forensight`. It expires 2026-12-05.
3. **The cross-OS test suite, required before tagging** (memory `pre-tag-cross-os-suite`). Run CI's test filter on the Windows laptop and the Linux VM. The operator must have both machines on. Walk memory `ci-failure-patterns` before tagging.
4. **Merge `feature/mobile-triage` into `main`, tag, push.** This is pre-authorised (see the operator decisions above).
   - The operator's GitHub graph shows no green squares because only commits on `main` count, and the repo is private. They need to turn on "Private contributions" in their profile settings.
5. **Optional, after the release:**
   - every occurrence per file in hits (an analyzer change);
   - a template field for OCR off;
   - delete `phone-viz.css` timeline leftovers;
   - delete `/Volumes/exFAT/ForenSight-runs/{ocr-toggle-check,self-id-check,wip-2026-11-05,replay-out,replay-r3}` once they are no longer needed;
   - the real-host sweeps from `HANDOFF-TRIAGE-VERDICT.md` (Windows VM, laptop, Linux VM).

## Paste-ready agent briefs

**A — report-frontend, hits view (item 1)**
> In ForenSight (repo /Users/priyanshu/Desktop/Forensic Tool/ForenSight, branch feature/mobile-triage), read docs/HANDOFF-RELEASE.md §LEFT TO DO 1, UI.md, the contract at the top of src/report-template/src/modules/alt-views/registry.js, and memory alt-view-must-earn-its-place.
>
> Fix the hits-in-context view for every hit sub-artifact:
> 1. No grey or any background fill on heads, rows, hover, selection or matched words. Use dividers only.
> 2. Each head's "N places" = the number of distinct records. Selecting a head shows ALL its places in a dedicated scrollable panel. Occurrences get their own pill.
> 3. When an alt view is shown, its containing card loses backdrop-filter and gets a solid fill. The drawer is fully opaque. This fixes content that vanishes on click until the mouse moves.
> 4. The drawer and the table use plain-language labels for the analyzer camelCase keys, via `fieldLabelFor`.
>
> Verify with real CDP mouse clicks (press and release, no move) on COPIES of /Volumes/exFAT/ForenSight-runs/2026-11-05-final-sweep/2026-CF-1105-regen4/report.html in scratch. Take screenshots in both themes. Never open the operator's browser.
>
> Keep `npm test` green, including the XSS tripwires. Rebuild template.html, copy it to Resources, and run `dotnet build ForenSight.sln -c Release`. Stage only src/report-template plus the Resources template.html. One-line comments. Commit and push, author Priyanshu Malik only, no Co-Authored-By.

**B — core-backend, audit M1 + L1–L4 + nit (item 2)**
> In ForenSight (same repo and branch), read docs/HANDOFF-RELEASE.md §LEFT TO DO 2 and fix M1, L1, L2, L3, L4 and the CanSeek nit, at the root, with synthetic tests.
>
> For M1, prove on the real CLI that `--output ~` produces no directory listing. Run `fs_usage` on the CLI's PID, or check that the catch path never enumerates. Use the licence at /Volumes/exFAT/ForenSight-runs/ocr-toggle-check/dev.forensight.
>
> Run only the relevant test classes. Stage only your own files. Commit and push, author Priyanshu Malik only, no Co-Authored-By.

**C — after A and B:** one code-reviewer pass and one security-auditor pass, read-only, over `git diff e3a10ec..HEAD`. Report must-fix items before release.
