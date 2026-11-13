# Handoff — round 6 (2026-11-13), finishing round 5 + dedupe/noise planning

Branch `ui/apple-redesign`. Read `docs/HANDOFF-ROUND5.md` first (standing rules §1, briefs §5 still apply), then this file. **Keep this file updated after every piece of work.**

> **START HERE (new chat, 2026-11-14):** resume §2a's "Next, in order" list. Nothing in §2a/§3/§4 moved since the stop — the 2026-11-13 follow-up session only did the iPhone issuer (§4b), which the operator has **PARKED for later**: don't touch it unless asked.

> **2026-11-14 session:** r11 report-frontend relaunched with §6 brief; full `dotnet test` DONE: 6734 passed, 0 failed, 2 skipped (12m45s), log `/Volumes/exFAT/ForenSight-runs/2026-11-14-round6/dotnet-test.log`. r11 DONE + committed `6d60767`; review+audit of it done (advisories forwarded). Real-host CLI: dedupe hit collapse OK, PDF page preview OK (Medium card-number fixture `2026-11-14-round6/preview-target`), App Usage 833 sessions OK. `._` AppleDouble skip in content extraction committed `9ec8792` (removes 708 rows on 12 Nov sweep). DONE: 900px squeeze, review items, Apple-volume fold (+B1-B3), parity ports (RAM Capture Manifest card in next shell; contract tests renamed to next equivalents). Captured-image RAM card verified on real Linux LiME (`p5/vmout/FINAL-20261023T174324Z/2026-CF-0042/report-next.html`). Full dotnet test 6735/0/2, npm 257/0. MERGED to main 2026-11-14. Next: §4a questions; operator option: rename Mac 'Live Memory' to say no image on Apple Silicon.

## 1. New standing operator rules (this session)

| Rule | Detail |
|---|---|
| **Review + audit ARE required for this merge** | Operator reversed the round-5 "skip" — run both over the whole `main...HEAD` diff, fix, then merge. |
| **Investigator's-chair noise test** | Every noise rule, every OS, is reasoned as a forensic examiner would: (a) what an examiner asks of this artifact on scene, (b) rows that answer it → keep, (c) rows that can never answer → remove, with why, (d) the edge case where a "boring" row is the key evidence (deleted traces, anti-forensics, encrypted containers, removable media, cloud-sync of deleted files) and how the rule keeps it. Rule tables carry an "investigator's view" column. A standing CLAUDE.md rule will be drafted with the macOS noise plan for approval. |
| **Keep the handoff updated** | Update this file with every completed piece of work, not only at session end. |
| **dotnet wait-loop** | Use `ps ax \| grep -E "[d]otnet (build\|test\|publish)\|[v]stest\|[t]esthost"`, NOT plain `pgrep -f` — it matches its own loop and deadlocks. |

## 2. Done this session (uncommitted unless noted)

- **GUI font** — finished: build clean, 67/67 Gui tests, no mono/Plex in GUI source, Inter proven to load on the Win/Linux path (headless). Shots: `/Volumes/exFAT/ForenSight-runs/2026-11-13-round5/gui-font/`.
- **Report font** — finished: 0 mono/Plex hits in `src/report-template/src`, 252/252 npm tests, THIRD-PARTY-NOTICES fixed. `fonts.check('16px Inter')` false on Mac is expected (SF Pro resolves first).
- **Repeated hits → one fact** — WIP was correct; real host: 2×50-page identical PDFs → 1 hit, `occurrenceCount` 50, pages 1–50, `pathCount` 2, `alsoFoundAt`. 12 Nov modelled: 15,580 → ~11,221 hit facts. Decision (default, operator may flip): byte-identical copies collapse into one fact listing every path.
- **Correlation drag** — `G.d3AlphaTarget` didn't exist (old drop path threw); centering force removed during drag (it moved all free nodes equally); per-hop link strength. Measured: hop-2 ≈ 12% of hop-1, unconnected 0 px, velocity 0 at 2 s/4 s. `report-next-r10b.html`.
- `restored-anchors/` and `ceremony-acquirers` — deleted by the operator, verified gone.

## 2a. STOPPED here (operator: "stop everything for now", 2026-11-13) — resume from this list

State at stop, committed as one WIP commit so nothing is lost:
- **Backend review/audit fixes: DONE** (item 3.1 below) — not yet covered by a full `dotnet test`.
- **GUI font + size match + preview: DONE** (3.3, 3.6).
- **Report r11 agent was STOPPED MID-TASK.** Its edits are partial and unverified: `fonts.css`, `foundation.css`, `hits-in-context.js`, `correlation-flow-view.js`, `correlation-net.js`, `graph-calm.js`. Before/after drawer shots exist in `/Volumes/exFAT/ForenSight-runs/2026-11-13-round5/r11/` and a `report-next-r11.html` was written mid-run (may be stale). Unknown which of these got finished: drawer buttons, label collision, B2 re-drag, B3 charge NaN, L3 `places`, Inter `size-adjust`, verdict gradient. **Relaunch with the brief in §6 and have it check each item first (diff + screenshot) before changing anything.**
- **Full `dotnet test` was started and stopped** — never completed.

**Next, in order:** relaunch report-frontend (§6) → full `dotnet test --blame-hang-timeout 5m` → `npm run build:next` + copy `dist-next/template.html` → `src/ForenSight.Core/Resources/template.html` → quick real-host CLI check (content extraction over `/Volumes/exFAT/ForenSight-runs/2026-11-13-round5/dedupe/` with PDF preview; `macos.artifacts` App Usage) → give operator: report in SF Pro, report forced to Inter, GUI preview → commit, merge to `main`, push → then ask the 10 questions in §4a.

## 3. In flight (at stop)

1. **Backend review/audit fixes** — DONE (uncommitted): 11 fixes, 11 new tests, 961/961 on the filtered suites. New wiring: `ScanRunner.RunAsync(volumeRule)` ← `MountBoundary.PathRule` from CLI + GUI (previews fail closed without it); `MountBoundary` now public. Unverified: Windows-only paths (network drive, UNC on old code, Prefetch line) and a real-host CLI run. Original list: audit V1 preview path lockdown (UNC/foreign volume), V2 pdf-render Windows Prefetch/Amcache/Shimcache/BAM disclosure, V3/M1 wide hash target-only on mac/linux; review B1 pathless hits collapsing scan-wide, B4 relative `--target`, M2 UNC target, L4 case-insensitive compare, M3 App Usage overlap double-count, M4 knowledgeC row-cap/streams, L2 `alsoFoundAt` truncation notice, simplifications.
2. **Report fixes** (report-frontend) — correlation drawer "Open in Filter Search"/Browse buttons (defect to be found, fixed on every route), graph label collision, review B2 (re-drag within 1.5 s breaks forces), B3 (charge NaN → off during drag), L3 `places` ignores `pathCount`. Output `report-next-r11.html`.
3. **GUI preview** — DONE: 8 screens × Inter/SF Pro, `/Volumes/exFAT/ForenSight-runs/2026-11-13-round5/gui-font/gui-preview.html` (4.5 MB, offline). Env-gated test `Render_every_screen_in_both_fonts_when_requested` (`FORENSIGHT_GUI_SHOTS=<dir>`).
4. **Plan: global content-hash dedupe** — PLAN DONE, saved as `docs/PLAN-CONTENT-IDENTITY.md` (34% of Document Content facts are copies on the 12 Nov sweep). Awaiting operator answers to its 5 open decisions before build.
7. **Verdict card gradient** (report-frontend, in r11) — operator loves the strong reddish Seize wash in the older build `/Volumes/exFAT/ForenSight-runs/2026-11-10-ui-next/new/windows-vm.html#/dashboard`; port that strength to every tier (Seize red, Review amber/yellow, Low its tier hue), fill only — no coloured borders.
6. **Inter ↔ SF Pro size match** — GUI DONE: measured Inter 13.4% wider (width ratio 0.8818, x-height 0.9636); `UiFont.InterSizeScale = 0.88` scales every `Fs*` DynamicResource on the Inter path; test `Inter_scaled_width_matches_the_macos_system_font_within_2_percent`; 16/16 tests; gui-preview rebuilt. Trade-off: Inter x-height ends ~8.5% smaller than SF (0.93 would split the difference). Report: in progress. Operator asked: Inter renders slightly larger/wider at the same size. Report: measured `size-adjust` on Inter @font-face (report-frontend, in r11). GUI: measured scale on Inter font sizes + width test, re-render gui-preview (desktop-gui).
5. **Plan: macOS FSEvents/Spotlight + "normal files" noise round** — PLAN DONE, appended as `docs/PLAN-SYSTEM-NOISE-FILTERING.md` §14. Total 213,014 → ≈97,085 rows; FSEvents cap defect B1 found. Awaiting operator answers to its 5 decisions.

## 4. Then (merge sequence)

Full `dotnet test --blame-hang-timeout 5m` (known flakes: `SqliteHardeningTests.Time_spent…`, `AppleBookmarkItemsBudgetTests.Shared_array…` — re-run alone) → `npm run build:next` → copy `dist-next/template.html` → `src/ForenSight.Core/Resources/template.html` → deliver to operator: report in SF Pro, report forced to Inter (incl. canvas), GUI preview html → commit, merge `ui/apple-redesign` → `main`, push.

## 4a. Operator decisions pending — ask AFTER the merge (operator: "finish and merge first, then come back to these")

**Global dedupe** (`docs/PLAN-CONTENT-IDENTITY.md`):
1. Live Triage scope — no walk-wide hashing (recommended; atime + hours) or an opt-in?
2. Copy facts light (no text, recommended) or full text?
3. Add a SHA-256 correlation join so identical copies link in the graph?
4. Keep field name `source_doc_sha256`, relabel "File SHA-256" (recommended) vs rename to `sha256`?
5. Leader copy = first in sweep order (recommended, deterministic) or oldest mtime?

**macOS noise round** (`docs/PLAN-SYSTEM-NOISE-FILTERING.md` §14):
1. S10 Spotlight `~/Library` scope — interaction-gated ~50.7k (recommended) vs per-vendor ~34k?
2. Unpathed Spotlight 14,592 — keep (recommended, possible deleted folders) vs classify?
3. D1 machinery document rows — all 1,400 vs only the 755 with no hit?
4. `.claude/skills/synced` (481) + `.agents/skills` (344) — exclude vs keep?
5. Adopt §1c "investigator's chair" rule into CLAUDE.md (wording in §14.8)?

## 4b. iPhone offline licence issuer — PARKED, partly built (commit aa55637; operator: "we will do this later")

Gateway waived by operator. Answers: seed is `dev-provisioning.json` in the iPhone Files app; **free Apple ID** (re-sign every 7 days); operator is installing full Xcode (not present at stop — only CommandLineTools).

**Done + green:** `tools/ios-license-issuer/LicenseCore` (Swift package: request validation = `LicenseRequestCodec.TryParse`, issuance = `DevProvisioning.IssueLicense`, ledger row = `IssuanceLedger`, strict STJ-compatible JSON reader). 7 Swift tests pass; `IosIssuerGoldenTests` (xUnit) pass — the real `LicenseGate` accepts Swift-signed licences (incl. entitlement unwrap) and rejects them on another serial; Swift reproduces a C#-issued payload byte-for-byte. Fixtures: `tests/ForenSight.Tests/Resources/ios-issuer/` (DEV key only; regen with `FORENSIGHT_REGEN_IOS_GOLDEN=1`, C# first, then Swift). Run Swift tests with `swift test --scratch-path <dir without spaces>` — the Testing macro plugin flakes when the build dir path contains "Forensic Tool".

Facts learned: CryptoKit Ed25519 signatures are randomised, so only the payload/envelope are byte-identical, never the signature (both verify). STJ escapes `+` in strings (`\u002B`, incl. base64) but writes DateTimeOffset unescaped. There is **no LE flag** in `LicensePayload` or the CLI — the app offers tier/days/licensee only; adding an LE flag is a licence-format change (C# verifier first).

**Not done:** `tools/ios-license-issuer/ForenSightIssuer.swiftpm` (SwiftUI app: Keychain `WhenUnlockedThisDeviceOnly` + `.biometryAny`, import-then-offer-delete, request picker, confirm dialog, self-verify, share sheet/AirDrop out, append-only ledger + export) is WRITTEN BUT NEVER COMPILED — needs Xcode. Next: open the .swiftpm in Xcode, fix compile errors, set Signing team (free Apple ID), run on the phone; then write the install steps (README) and do review + audit. Note for the operator: iOS has no "network entitlement" to remove — the guarantee is that the app contains no networking code.

## 5. Queue (NOT started — operator said queue only)

1. **Windows + Linux stricter noise rounds** with the investigator's-chair test, after the macOS round — re-walk every Windows and Linux artifact for stricter global rules, same playbook (`docs/NOISE-REDUCTION-PLAYBOOK.md`), Opus plans, measured on real VM sweeps.
2. Build global content-hash dedupe (after plan approval).
3. Build macOS noise round (after plan approval), then one final elevated sweep.
4. Carried from round 5: Windows real-scan PDF preview check (SSD on laptop), Linux/arm64 pdf-render slots, `/opt/homebrew` `/Library` content-scan noise, Gallery timestamps + OCR region boxes, Story print collapse question, AOT JSON warnings.
5. Audit low items: `MacExecutionUsageCollector` Info.plist reads undisclosed + follows symlinked `.app`; Linux MountBoundary treats `/data` USB mounts as system (disclosed ceiling).
6. knowledgeC person-act streams (`/app/webUsage`, `/media/nowPlaying`, `/safari/history`) — currently excluded; consider collecting.

## 6. Paste-ready brief — relaunch report-frontend (r11)

Repo `/Users/priyanshu/Desktop/Forensic Tool/ForenSight`, branch `ui/apple-redesign`, do NOT commit, one-line comments, read CLAUDE.md + `docs/HANDOFF-ROUND6.md` + `docs/HANDOFF-REPORT-NEXT.md` §1/§4/§5. npm only. A previous agent was stopped mid-task on this list; first diff `src/report-template` against HEAD and screenshot to see what is already done, then finish the rest:
1. **Correlation drawer buttons** ("Open in Filter Search", "Show in Story", "Open <sub>", and the Browse "open" buttons) — find the defect (route, filtering, truncation/overflow in the 680px drawer, widths, chevron), fix on every route that has drawer-footer / open-in buttons. Before shots exist in `/Volumes/exFAT/ForenSight-runs/2026-11-13-round5/r11/`.
2. **Graph label collision** in `correlation-net.js`/`graph-calm.js` (Electrum/OpenVPN/hash overlap) — cheap, only while the engine runs; don't break drag tuning.
3. **Review B2** — re-drag within 1.5 s of a drop saves already-modified forces as base (center null forever): `if (hot) cool();` at drag start or capture base only when null. **B3** — `baseCharge * 0.3` is NaN (strength() returns accessor) → `const f = ch.strength(); ch.strength((n,i,a)=>f(n,i,a)*0.3)`. Drop the dead `nodes().find` fallback in `hops()`. Re-measure: hop-2 < half of hop-1, unconnected 0 px, velocity 0 at 2 s/4 s.
4. **L3** `src/modules/alt-views/hits-in-context.js:20` — `places` must sum `pathCount` (default 1). Also `alsoFoundAt` may now end with "; and N more".
5. **Inter size match** — measure SF Pro vs Inter (width + x-height, 13/15/17 px); GUI measured width ratio 0.8818, x-height 0.9636, chose 0.88 to match width. Use the same rule via `size-adjust` on the Inter @font-face; canvas follows. Report the numbers.
6. **Verdict gradient** — port the strong wash from `/Volumes/exFAT/ForenSight-runs/2026-11-10-ui-next/new/windows-vm.html#/dashboard` (Seize: deep wine/red top-left fading to navy) to every tier: Seize red, Review amber/yellow, Low its tier hue; the "module did not finish cleanly" notice gets the yellowish wash. **NO border at all** — not even a neutral hairline; fill only. Paper: lighter tint; print: flat.
Then `npm run build:next`, `npm test`, reinject to `/Volumes/exFAT/ForenSight-runs/2026-11-12-mac-sweep/2026-CF-1112/report-next-r11.html`, screenshots (dark + paper, each tier, Inter vs SF side by side, old-vs-new gradient) under `.../2026-11-13-round5/r11/`; LOOK at every one.
