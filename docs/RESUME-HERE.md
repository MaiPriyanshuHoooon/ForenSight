# RESUME HERE — ForenSight progress checkpoint

> Last updated: 2026-07-15. Read this first when resuming (this session or a fresh one), then the linked docs.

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
  - ⚠️ NOTE: module files were found already present on disk (untracked) in a built state; verified/built/ran, not written from scratch — so this code still needs the independent review gates below.

## Mid-flight / NEXT STEP
**`test-engineer` was about to run and was paused.** Resume Phase 2 by:
1. Launch **`test-engineer`** — xUnit tests in `tests/ForenSight.Tests/`: functional (store round-trip/wipe, registry OS-filtering, ProcessRunner argument-array) + forensic-integrity (no writes to target, no atime/mtime mutation, no logs, no shell-string spawns). Dev runs need `DOTNET_ROLL_FORWARD=LatestMajor` (only .NET 9 runtime installed; product ships self-contained).
2. Then **`code-reviewer`** + **`security-auditor`** in parallel on the module diff (they'll scrutinize the "already present" code).
3. Report results to user. Commit only if user says so (`git-ops`, one-line message).

## Then (later phases)
- Phase 3: `report-frontend` builds the Vite single-file HTML report; `core-backend` wires JSON injection.
- Phase 4: `desktop-gui` builds Avalonia screens (UI.md v2 Dark Glass, cyan/blue).
- Phase 5+: remaining modules, **one gateway each** → Browser → File Category → Keyword/Hash → Encryption → Live/IoC → per-OS RAM (§8) → CSAM (§7) → Licensing (§15).

## Env facts
- Host: macOS (only macOS collector is runtime-testable here). .NET SDK 9.0.203 installed (builds net8.0 fine).
- Nothing committed to git yet — `git status` shows all work as untracked.
