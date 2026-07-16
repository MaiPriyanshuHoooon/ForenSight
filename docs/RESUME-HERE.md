# RESUME HERE — ForenSight progress checkpoint

> Last updated: 2026-07-16 (GUI verification pass COMPLETE — build clean, 17/17 tests, real scan + report verified, fonts/theme/§10 checklist pass, in-process Core call confirmed; one new GUI fix on disk. Awaiting user design verdict before Phase 4 review pipeline). Read this first when resuming, then the linked docs.

## How to resume
- **Same conversation:** terminal `claude --continue` (or `--resume` to pick), or the VSCode extension's history/resume control.
- **Fresh session:** read this file → `CLAUDE.md` → the plan (`~/.claude/plans/i-have-made-a-partitioned-rossum.md`) → `docs/gateways/`. All state lives on disk; nothing is lost by starting fresh.

## Operating model (unchanged)
Main session = **planner/orchestrator only**; all coding is delegated to the 12 named subagents in `.claude/agents/` (roster + models in `docs/agent-map.md`). No module gets coded until its **Gateway Review** (Planning.md §0.1) is user-approved. Per-task pipeline: dev agent → `test-engineer` → `code-reviewer` → `security-auditor` → report to user → `git-ops` (commits ONLY on explicit user command; nothing has been committed yet).

## Done
- **Phase 0 — scaffolding:** 12 agent files in `.claude/agents/`, `.gitignore`, `docs/agent-map.md`, `CLAUDE.md`. (Agents load at Claude Code startup — after any config change, reload the window to register them.)
- **Phase 1 — Gateway Review #1 (OS Artifacts/Metrics): APPROVED.** Blueprint: `docs/gateways/os-artifacts-metrics.md` (Option C — hybrid artifact-typed routing). Locked decisions in its §5: raw-volume NTFS hive read (never VSS); external-IP attempt-if-online-else-skip; normal-vs-admin elevation split; macOS CLI shell-out for v1.
- **Phase 2 part 1 — Core skeleton (built, verified):** `ForenSight.sln` at repo root, `net8.0`. Projects: `src/ForenSight.Core/` (ICollectorModule contract, Fact model w/ §6.1 classification, in-memory SQLite EphemeralFactStore, real-telemetry ProgressBroadcaster, FootprintLog), `src/ForenSight.Cli/` (`triage` CLI: `scan`, `list-modules`). Built by `core-backend` (opus).
- **Phase 2 part 2 — OS Metrics module (built, ran, NOT yet reviewed):** `src/ForenSight.Modules/` with parent `crossplatform.osmetrics` → per-OS sub-collectors. **macOS fully implemented** (9 sub-artifacts, 587 real facts on test run, footprint log correct, timestamp integrity spot-checked). **Windows/Linux are compile-verified stubs** with planned-mechanism comments. Built by `collector-dev` (sonnet).
- **Phase 2 part 3 — full quality pipeline: COMPLETE (2026-07-15).**
  - `test-engineer` (sonnet): `tests/ForenSight.Tests/` — 14 xUnit tests, all passing. Functional (store round-trip/wipe, registry OS-filtering, ProcessRunner argv integrity) + forensic-integrity (real out-of-process CLI scan: zero target writes, zero atime/mtime/ctime mutation, no stray files). Dev runs need `DOTNET_ROLL_FORWARD=LatestMajor`.
  - `code-reviewer` (opus): **accept-with-fixes** — no non-negotiables violated; found latent ProcessRunner read-timeout gap + cleanups.
  - `security-auditor` (**Fable 5**, per user's critical-path model override — recorded in `docs/agent-map.md`): **pass-with-fixes** — crash-report-on-target risk (M1), unbounded child-stdout OOM (M2), SQLite temp spill (M3), disclosure gaps (L1/L2), cancellation swallow (L3), unlogged kill (L4). Verified footprint accounting honest, offline path clean, injection posture solid.
  - `core-backend` (opus): **all 12 agreed fixes applied**, build clean, 14/14 tests still pass. Includes: top-level CLI catch, 64 MB capped child-output reads + timeout-token fix + kill footprint entry, `PRAGMA temp_store=MEMORY`, privilege logged at scan start, enriched `last`/SPApplications disclosure, Ctrl-C propagation, NoOpModule removed from prod registry, dead FootprintKind members deleted, stub doc-comments collapsed to gateway pointer, `InternalsVisibleTo`, injectable `CollectionContext.HostOs`.

- **Phase 2 committed & pushed by user.**
- **Phase 3 part 1 — report template: BUILT & VERIFIED (2026-07-15).** `src/report-template/` — Vite 8 + vite-plugin-singlefile, Tailwind v4, Chart.js 4 (selective imports), @fontsource woff2 inlined; vanilla JS. Output `dist/template.html` (364 KB, gitignored). Contract doc: `docs/report-data-contract.md` (single token `__FORENSIGHT_DATA_JSON__` in a `<script id="forensight-data" type="application/json">` island; exactly-one-occurrence build check; un-injected state detected via JSON.parse failure, NOT literal token match). Verified headless-Chromium: zero external requests, all 5 fonts loaded, charts paint, @media print flattens glass, a11y pass. Wi-Fi passwords masked + "Sensitive" badge; all data rendering via textContent (XSS carry-over honored). Contract action item for backend: `HostOs` enum needs JsonStringEnumConverter.

- **Phase 3 part 2 — C# report wiring: BUILT & VERIFIED (2026-07-15).** `src/ForenSight.Core/ReportGenerator.cs` (static, DTOs ModuleRun/ScanMetadata/ReportPayload), template checked in at `src/ForenSight.Core/Resources/template.html` as EmbeddedResource (regen step in `Resources/README.md`: npm run build + cp — dotnet build has NO npm dependency), `HostOs` now string-enum-serialized, CLI scan emits report.html into --output. 16/16 tests incl. XSS round-trip (`</script>` from fact data serializes `<`-escaped, default STJ encoder). Real scan verified: 599 KB report, 0 leftover tokens, data island parses.

- **Phase 3 part 3 — review gates + fix round: COMPLETE (2026-07-15).** Reviews ran on commit `393575b` (user committed Phase 3 before the gates ran).
  - `code-reviewer` (opus): **accept-with-fixes** — three-way contract check clean field-by-field, XSS closed, offline verified. Advisory: HostOs/Classification string-serialization not locked by test; no exactly-once token guard; dead `text()` export.
  - `security-auditor` (fable): **pass-with-fixes** — hostile-payload e2e test held; STJ default encoder confirmed; offline byte-verified; writes only to --output; npm chain clean (82 pkgs, all registry.npmjs.org). Findings: (M) masked Wi-Fi passwords cleartext in `data-search` → search box = substring oracle; (L) mask leaks length; (L) `el()` would execute string `on*` attrs; (L) unguarded `KIND_LABEL[kind]` lookup; (L) unused @fontsource deps; (L) token count unguarded.
  - Fix round applied: `report-frontend` (6 fixes: sensitive columns excluded from search text, constant 8-dot mask, `on*` string-attr guard, dead export deleted, `Object.hasOwn` guard, @fontsource deps removed; template rebuilt 368,999 B, token count 1, copied to Resources) + `core-backend` (WriteAsync throws if token count != 1; tests assert HostOs=="MacOS" & Classification string form; new embedded-resource token-count test). **17/17 tests pass, build clean.**
  - Code-reviewer process caveat: no Gateway Review record exists for the report pipeline itself (docs/gateways/ has only os-artifacts-metrics.md). The Vite/Tailwind/Chart.js report stack is a settled Planning.md §12/§14 decision, but flag to user for final sign-off.

## Mid-flight / NEXT STEP
**Phase 4 GUI VERIFICATION PASS COMPLETE (2026-07-16, fresh `desktop-gui` agent).** Results:

- **Build clean (0 warn/0 err), 17/17 tests pass** (`DOTNET_ROLL_FORWARD=LatestMajor`).
- **Prior uncommitted XAML fixes confirmed correct** (App.axaml/Theme.axaml `--`-comment rewording, Button BoxShadow removal + hover-lift kept, mono selector split).
- **NEW FIX on disk, uncommitted — `src/ForenSight.Gui/Views/MainWindow.axaml`:** LicensingView had `DataContext` + `IsVisible` on the same element → `IsVisible` bound against LicensingViewModel (no `IsLicensingSectionActive` there) → silent binding failure → defaulted visible → **Licensing screen rendered on top of every wizard step** (this overlap is what made the user's demo look broken/bad). Fixed by wrapping in `<Panel IsVisible=...>` bound to the outer MainWindowViewModel. Verified visually; rebuild + 17/17 after.
- **Real e2e scan from GUI:** 590 facts, live log streaming from real ProgressBroadcaster telemetry, report.html (593 KB) self-contained/offline (only network: gateway-approved external-IP lookup, footprint-logged). Output left at `~/Desktop/ForenSight-Reports/` (user to keep/delete).
- **Fonts verified rendering** (Inter + JetBrains Mono, screenshots in session scratchpad), Dark Glass cyan theme correct. **§10 checklist pass:** blur only static chrome, live surfaces solid, progress genuinely indeterminate, severity tiers defined once. **In-process confirmed:** GUI calls `ScanRunner.RunAsync` + `ModuleRegistry.CreateDefault()` directly, no CLI shell-out.
- ⚠️ Side effect: agent's `brew install cliclick` autoremoved user's `node` + `mongosh` — user must reinstall.

**NEXT:** user was shown before/after screenshots (their "demo looked bad" complaint = the LicensingView overlap bug, now fixed). **Awaiting user verdict on the fixed design** (GUI screenshot + report.html on Desktop): if design OK → run standard pipeline on Phase 4 diff: `test-engineer` → `code-reviewer` → `security-auditor` → report → user decides commit. If not OK → UI.md design revision first, then reskin.
- Open user sign-off (carried from Phase 3 review): no gateway record exists for the report pipeline stack (settled §12/§14 decision; retroactive gateway doc optional — user hasn't answered yet).
- Release-packaging gate (audit M4, later): verify single-file publish extracts no native libs to target temp — NativeAOT static linking avoids it.
- Analyzer-phase follow-up (from audit): `SENSITIVE_KEY_PATTERN` masks "password"-shaped keys only — `pin`/`token`/`credential` won't mask; revisit when analyzers land.

## Session-ops notes (user-directed)
- Orchestrator session runs on **Fable 5** = planner only; ALL coding in subagents (models per `docs/agent-map.md`, incl. the Fable-override rule for critical paths).
- Update THIS file after every completed milestone (user can't be warned at exactly 95% usage — keep the checkpoint ≤1 step stale).
- Committed through `33b625d feat: avalonia gui` (Phase 3 fix round went in via `108bcb5`). Uncommitted working tree right now: this file + the three XAML compile fixes in `src/ForenSight.Gui/` (App.axaml `--`-comment, Theme.axaml `--`-comment + BoxShadow removal + mono-selector split) + the LicensingView visibility fix in `src/ForenSight.Gui/Views/MainWindow.axaml`. Commit only on the user's explicit command, after verification passes.

## Then (later phases)
- Phase 4: `desktop-gui` builds Avalonia screens (UI.md v2 Dark Glass, cyan/blue).
- Phase 5+: remaining modules, **one gateway each** → Browser → File Category → Keyword/Hash → Encryption → Live/IoC → per-OS RAM (§8) → CSAM (§7) → Licensing (§15).

## Env facts
- Host: macOS (only macOS collector is runtime-testable here). .NET SDK 9.0.203 installed (builds net8.0 fine).
- Git: history through `33b625d feat: avalonia gui`; only uncommitted changes are the Phase 4 XAML compile fixes + this checkpoint (see Session-ops note above).
- NuGet: packages fully restored and cached locally — `dotnet restore` is instant/offline now; the NU1301 stall saga is over unless the cache is cleared.
- Gotcha: `grep` is aliased to ugrep here and misparses `--include`; use `find ... -exec grep -Hn -F -e '<pattern>'` for literal searches.
