# Handoff — Apple redesign: GUI done, report next

> **Superseded for the report work by [`HANDOFF-REPORT-NEXT.md`](./HANDOFF-REPORT-NEXT.md) (2026-11-12). §2 rules below still apply.**

Branch: `ui/apple-redesign`. Design branch rules apply: **no code-reviewer / security-auditor /
critique rounds**. Build, render, hand over; the operator checks by hand. Review only when merging to `main`.
Every UI build applies the `apple-design` skill (`~/.claude/skills/apple-design/SKILL.md`).

## 1. Where the GUI landed (2026-11-11)

Viewer: `/Volumes/exFAT/ForenSight-runs/2026-11-10-ui-next/gui/v2-gui.html` (five themes, ←/→, tall views).
Renders: `gui/v2/{horizon,blue,spruce,ember,light}/*.png`. Re-render:

```bash
cd tools/ui-next/gui-shots && dotnet build -c Release
dotnet bin/Release/net8.0/GuiShots.dll <outDir> Horizon   # or Dark Light Spruce Ember
```

The renders get a `-<theme>` suffix; the v2 folders hold them renamed without it.

What the operator asked for, and what was done:

| Ask | Result |
|---|---|
| The setup-mockup font | System font chain (`System Font` → SF Pro on macOS, Segoe UI on Windows). Mono: SF Mono → Menlo / Cascadia / Consolas. Plex is no longer used. |
| Remove the Search index feature | `ContentSearchView`/`ContentSearchViewModel`/`SnippetHighlighter` deleted from the GUI. Backend search is untouched. |
| Updates as its own sidebar item | APP section: Licence, Updates, Settings. |
| Modules | **One card per module** (the operator chose this over category cards). Two columns balanced by content. Options and the folder picker sit behind a one-line disclosure ("4 options · 3 use the network"). The three status rows stay on top: Reference data and performance, administrator, Full Disk Access. |
| ForenSight icon | `Assets/Brand/forensight-256.png` in the sidebar and as the window icon. |
| Card symmetry | See the rule in §2. |
| Real controls | Time zone is a ComboBox over every zone; "Scan now with defaults" works. |
| Default theme | Horizon. |
| SEIZE colour | Same critical red, with a red wash, in all five themes (`VerdictWash*Brush`, `verdictWord.seize`). |
| Scope like the mockup | Live/Lab segmented control at top right. The real scan templates are the preset cards (`ScanTemplateCardViewModel.Blurb/Chip`). This computer / Connected phone segmented control. One target card holds the volume rows. |
| Only real disks on Scope | macOS: only `/` and `/Volumes/*` are primary. Finder-hidden mounts and quarantined read-only disk images (installer .dmg) go behind "Show all". Mount flags come from `statfs`, not a spawned process. `/` is labelled with the boot volume name ("Macintosh HD"). |
| Licence like the mockup | Hero card (Valid badge, tier, licensed to, issued→expiry bar, bound to, fingerprint, signed with) next to "Checked at launch" (only the 3 real checks). Licence file and request below. The operator removed the "What this protects" and "Modules in this licence" cards. |
| Report screen | One wide verdict card with Order of work inside it. "Saved to" is full width, with the files in a 2×2 grid. |

## 2. Standing design rules the operator set this round (apply to the report too)

1. **Never stretch a card to match its neighbour.** Equal-height-by-stretching leaves empty space inside the
   shorter card, and the operator called that "bad UI". Instead:
   - **Balance content across columns.** Use masonry columns that end level.
   - **Use a full-width card** when two blocks can't be balanced.
   - **Use progressive disclosure** so similar items share a height.
   - **Move a block** to where it evens the columns.

   Check every screen for this.
2. **Don't invent data to fill space.** There is no Examiner field, because the backend has no examiner. There
   is no "This copy is unmodified" check, because the GUI does not run a self-integrity check.
3. **SEIZE is red in every theme**, with the same gradient idea as the light theme.
4. The setup-mockup typography is the system font, not IBM Plex.

## 3. NEXT: report changes (operator's words, 2026-11-10)

Source: the new report shell is `src/report-template/src/next/`, built with `npm run build:next`. The old UI is
`src/report-template/src/modules/` (`npm run build`). Compare both with real data:

```bash
tools/ui-next/build-compare.sh          # DATASET=windows-vm etc. for other scans
# old: /Volumes/exFAT/ForenSight-runs/2026-11-10-ui-next/old/mac-lab.html
# new: /Volumes/exFAT/ForenSight-runs/2026-11-10-ui-next/new/mac-lab.html
swift tools/ui-next/shot.swift <in.html> "#/dashboard" dark <out.png> 1440 6   # screenshot
```

To do:
1. **Bring back the previous module classification in the sidebar.** The old report listed each module by its own name with a
   count: OS Artifacts, Browser Data, File Types, Encryption, Live System, Live Memory, Document Text, Deleted Files, Carved
   Files, macOS Live, macOS Lab, then the analyzers (Keyword Hits, Encryption Risk, Threat Signals, Artifact Risk).
   The new shell regroups everything into "User activity / Files and content / Web and communications / Execution and
   persistence / Device and system" (`src/next/shell/groups.js`, `shell/sidebar.js`). The operator does not want that grouping.
   Restore the per-module list, matching the GUI's one-card-per-module choice.
2. **ForenSight icon in the report.** The sidebar brand mark is a generic `icon("scan")` at `src/next/shell/sidebar.js:42`.
   Use the real app icon (`assets/brand/forensight-1024.png`, inlined as a data URI because the report must stay offline).
3. **SEIZE in critical red in every report theme**, with a red wash on the verdict card. The dark/Blue dashboard currently
   shows "Seize" in amber (`src/next/screens/dashboard.js`, theme tokens in `src/next/shell/theme.js`).
4. **Card symmetry everywhere in the report.** Apply rule §2.1, not stretching.
5. Match the GUI font: system font stack (check `src/next/styles`).
6. Then rebuild `template.html`, and copy it to `src/ForenSight.Core/Resources/template.html` only when the operator approves
   merging. Regenerate the comparison files and open them for the operator.

The operator said more **backend** changes and further report changes will follow. Ask for them after shipping these.

## 4. Paste-ready brief for the report agent (`report-frontend`)

> You are on branch `ui/apple-redesign` of ForenSight (`/Users/priyanshu/Desktop/Forensic Tool/ForenSight`). Read
> `docs/HANDOFF-APPLE-REDESIGN-REPORT.md` §2 and §3 first. The `apple-design` skill governs. Implement §3 items 1–5 in the
> new report shell `src/report-template/src/next/`. Then run `tools/ui-next/build-compare.sh` for `mac-lab` and `windows-vm`,
> screenshot the dashboard and two module pages in every theme with `tools/ui-next/shot.swift`, read your own screenshots, and
> fix misalignment or stretched cards before finishing. No review rounds. No commit. No network, CDN or external fonts; the
> report must stay a single offline file. One-line code comments. Final message: files changed, what each item became,
> and the output paths.
