# Handoff: Laptop Triage Verdict + Insight Layer

Written 2026-11-05, for the next chat. Branch: `feature/mobile-triage`.

## What it is

The laptop report no longer just shows data. It answers **"is this machine worth seizing, and why?"**

- **Spec, approved.** `docs/gateways/triage-verdict.md` is approved with Option C. §10 holds the operator rulings and §6.12 the sidecar flags.
- **Design picks.** The operator chose the designs from the mockups in `reports/insight-mockups/final.html` (gitignored).

| Piece | Where | Commit |
|---|---|---|
| Verdict analyzer: score, lenses, tier gate, reasons, actions | `src/ForenSight.Modules/analyzers/CorrelationVerdict.cs`, hooked into `CorrelationEngine.cs`. It emits one `Triage Verdict` fact in the `analyzers.correlation` island. No new module id, so no reseal. | `b0f297a` |
| Seize-on-match lists (a `.seize` token in the file name, e.g. `csam.seize.txt`); YARA `meta: forensight_lens` | `HashsetLoader`, `CryptoWatchlist`, `KeywordMatcher`, `SidecarPaths` | `b0f297a` |
| COR-CHAIN-01 hub fix: parent edges to stock-tree launchers are no longer added | `CorrelationEngine.cs` | `b0f297a` |
| Calibration test (trait `Calibration`) | `tests/.../TriageVerdictCalibrationTests.cs` | `b0f297a` |
| Report: Dashboard verdict hero (Dashboard only, never on Correlation); "Story" page; "User Activity" page; data movement (Sankey ⇄ graph); Win/mac/Linux source mapping | `src/report-template/src/modules/{verdict-hero,insight-story,user-activity,data-movement,insight-views,insight-kit}.js`, `insight.css` | `89e81d3`, `34484cf`, `a620e9e` |
| GUI verdict card above "Open report" | `ResultHandoffView.axaml`, `ResultHandoffViewModel.cs` | `9bd3c31` |
| Preview generator: replays saved facts.json into a real `report.html` | `tests/.../VerdictPreviewTests.cs`, writing to `reports/verdict-preview/{vm-windows,laptop,mac-lab}/` | `3add4d6` |

## Calibration (replay over saved sweeps, nothing tuned)

| Sweep | Score | Tier |
|---|---|---|
| Seeded Windows VM | 77 | SEIZE (Strong) |
| Real laptop (3 sweeps) | 0 | LOW PRIORITY |
| Mac live / Mac lab | 26 / 43 | REVIEW ON SCENE |
| Mac final sweep 1105, as saved (planted data present) | 48 | SEIZE (before the six false-positive fixes) |
| Mac 1105, replayed after the fixes, as-is | 42 | REVIEW ON SCENE (watchlist 10 + flagged-act 6 are the two strong areas; SEIZE needs 50) |
| Mac 1105, clean-Mac replay (c): planted data plus ForenSight-Test-Corpus and demo-sanctions facts removed (operator confirmed planted) | 21 | REVIEW ON SCENE, one strong area. After the social-handles fix (277 prose hits no longer match) still 21; the stock `eval "$(brew shellenv)"` heuristic (+2) is no longer flagged on a re-run, which the replay cannot do. What is left is real keyword hits in user documents (Downloads/Dropbox/iCloud: "laundering", "Encrypted Container"), repo docs PII, and one recovered-deleted-history chain. |
| Mac 1105, planted Tor/BleachBit/watchlist/Electrum/Trezor/qBittorrent/VeraCrypt/VPN facts filtered out (250 facts for 13 sub-artifacts plus 106 Document Content, 65 Spotlight) | 31 | REVIEW ON SCENE, not LOW. Residual: a second watchlist address in the operator's ForenSight-Test-Corpus (demo-sanctions list), Test-Corpus PII and keyword hits, ~420 regex/keyword hits in Desktop and Dropbox user files (including the `social-handles` list matching plain prose in the saved facts), and the Dropbox flagged-file chain built on them. With the Test-Corpus facts also removed: 21 REVIEW (one strong area). Replay: `VerdictSweepReplayTests` (env FS_REPLAY_FACTS, FS_REPLAY_OUT). |
| Linux VM | — | the saved sweep predates correlation, so it needs the final sweep |

## Operator rules to carry (all of them apply to every viz card)

- **Verdict:** wording SEIZE / REVIEW ON SCENE / LOW PRIORITY. Colours: rose; red only when `override=critical_ioc`; amber; **emerald**. The verdict appears on the **Dashboard only**.
- **Viz rules:** see memory `viz-interaction-standard.md` and `docs/mobile/HANDOFF.md`.
  - zoom, reset (which also clears filters) and full screen on every card;
  - dragged nodes stay where dropped;
  - hover details on every name and number, and click opens details;
  - filters on every chart;
  - names first;
  - plain counts;
  - nothing-found is one green line;
  - flows run left to right;
  - a ⋮ structure switcher on every chart.
- **Design:** professional and uncongested. Apply the `apple-design` skill (`~/.claude/skills/apple-design/`). **UI.md wins every conflict.**
- **No empty holes.** Empty cards collapse or become a one-line state. Use an auto-fit grid with `align-items:start`.
- **No duplication.** User Activity carries nothing that Correlation or Machine Summary already shows: hours, sites, programs.
- **Phones: parked by the operator.** A phone scan emits no verdict, and the GUI card stays hidden.
- **Commits:** commit and push after every finished feature, without asking. No Co-Authored-By.

## Update 2026-11-05 (later session)

**Done since the first handoff:**
- **UI round 1:** `7934333`.
- **Synthetic verdict tests:** `7b69e96`, 101 tests.
- **One test → review → audit batch** over `9bd3c31^..HEAD`, with every finding fixed in `e286947`:
  - The seize flag is now stamped on hits by the loaders. The verdict no longer works it out from list names.
  - Hits score only from `text_content` and `term`. URLs and file names no longer score, and regex hits now score in typed searches.
  - "Not examined" is now built from the ModuleRun credits through the 7th `NoiseClassifierDelegate` parameter. Trimmed tables are shown on the report side.
  - Phone scans no longer get a verdict, because the analyzer uses `PhoneOnlyScan()`.
  - The `sv()` click fix.

**Still open for the operator:** gateway §10 (LOW wording "nothing notable") conflicts with §6.8 and the code ("no strong indicators"). The code keeps "no strong indicators" until the operator rules.

**Next is the final session:** the one real-host sweep, then the cross-OS suite. The mac-lab preview and the Mac calibration rows need `/Volumes/exFAT` mounted. Preview regeneration now needs `FORENSIGHT_VERDICT_PREVIEW=1`.

## State at handoff

- **UI fix round 1 is NOT done.** The operator stopped it before any edit landed; the tree was clean at `3add4d6`. **Start the next session with it.** Use the report-frontend brief below. The operator's own feedback on the preview reports (2026-11-05):
  1. **Dashboard.** "What to do now" and the SEIZE card have no padding between them. Add the gap.
  2. **User Activity.** Remove the redundant activity hours, sites and programs. Correlation and Machine Summary already show them.
  3. **Machine Summary.** The UI is not good: cards leave empty space when they are not filled.
  4. **Dashboard.** The "Why we say this" card stays empty and keeps its space when it has nothing. Fix it.
  5. **Card placement.** Research on the web how to size and place cards. The research done so far:
     - `repeat(auto-fit, minmax(..,1fr))` collapses empty tracks, while auto-fill leaves holes;
     - `align-items:start` makes cards size to their content;
     - wide charts get an explicit `span`;
     - `grid-auto-flow: dense` where order allows;
     - important cards go top-left, and narratives get their own full-width row.
- **Preview reports.** The pre-fix previews are in `reports/verdict-preview/`. Regenerate them after the fix with `VerdictPreviewTests` (rebuild first so the new template is embedded), then show the operator.
- **Known ceiling.** The Not-examined list omits failed or trimmed modules. That is a small analyzer follow-up.
- **Known flake.** The full suite showed 4 timing failures under load: Linux USB, Linux log target, Apple bookmark budget, catastrophic-regex. All four pass when run alone.

## Sessions left: about 2

1. **Next session.** Operator review of the regenerated previews, and one more UI round if needed. Then **one batch** of test-engineer → code-reviewer → security-auditor over the whole diff (`9bd3c31..HEAD`). Fixes go back to the same dev agent type. Commit.
2. **Final session.** The one final real-host sweep: Windows VM, real laptop, Mac, and the Linux VM re-run. Check each verdict against the calibration table, then run the cross-OS test suite before any tag.
   - **+1 session** if a fresh sweep misses calibration, for example the Mac reaching SEIZE.

## Paste-ready agent briefs

**report-frontend (UI round 1 — START HERE):**
> Read docs/HANDOFF-TRIAGE-VERDICT.md. In src/report-template, make these fixes:
> 1. Add the standard grid gap between the Dashboard "What to do now" card and the verdict card.
> 2. Remove the hours heatmap, sites/searches and programs from user-activity.js. They are redundant with Correlation and Machine Summary.
> 3. Leave no empty card holes on Dashboard, Machine Summary or the new pages. Empty cards hide, or become a one-line state. On LOW PRIORITY, fold "Why we say this" into the hero. Use `repeat(auto-fit,minmax(..,1fr))` and `align-items:start`, wide cards span, important cards top-left.
>
> Apply the apple-design skill, with UI.md winning. Rebuild template.html and copy it to Resources. Rebuild the solution, regenerate the previews with VerdictPreviewTests, and verify headless (never drive the operator's browser). Do not commit.

**test-engineer:**
> Read docs/gateways/triage-verdict.md §6, §7 and §10. Write xUnit tests with SYNTHETIC facts for CorrelationVerdict. Cover:
> - each tier;
> - the CriticalIoc override;
> - seize_on_match;
> - FDE as a handling flag that earns no points;
> - Not assessed vs partly assessed, and that neither is 0;
> - presence-only facts never reaching SEIZE;
> - one lens per indicator;
> - PII limited to card/IBAN/crypto in user files;
> - keyword hits in URLs not scoring;
> - the YARA `forensight_lens` meta;
> - the COR-CHAIN-01 stock-launcher bridge regression.
>
> Add a forensic-integrity check that the verdict path opens no socket and writes nothing.

**code-reviewer / security-auditor:** review or audit `git diff 9bd3c31^..HEAD`. Focus areas:
- verdict determinism and point traceability;
- the `.seize` file-name parsing in the sidecar (path traversal, odd names);
- report rendering that uses textContent only, never innerHTML on fact text.
