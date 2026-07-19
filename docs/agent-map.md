# ForenSight — Agent Map

The main Claude Code session acts as **planner/orchestrator only**. All coding is delegated to the subagents below (defined in `.claude/agents/`). Models are chosen by task difficulty; each agent is wired to the skills/MCPs that fit its job.

Governance: no module is coded until its **Gateway Review** (`Planning.md` §0.1) is user-approved. The non-negotiables from `Planning.md` §3–4 (read-only target, no logs, no timestamp mutation, argument-array process spawns, offline-first, ephemeral state) are hard-coded into every agent's prompt.

| Agent | Model | Role | Skills / MCPs |
|-------|-------|------|---------------|
| `gateway-researcher` | opus | §0.1 Gateway Reviews (industry → open-source → OUTRIDER cross-ref → options → stop). Owns §18 Outrider parity checklist. | WebSearch, WebFetch, Context7, Eraser |
| `core-backend` | opus | Module registry + OS detection, scan template engine, ephemeral SQLite store, progress broadcaster, CLI. | Context7, ponytail |
| `collector-dev` | sonnet | Per-OS + cross-platform collectors (facts only). Approved gateway required. | Context7, ponytail |
| `analyzer-dev` | sonnet | Correlation/scoring, regex/PII engine, keyword + hash matching. | Context7, ponytail |
| `heavy-modules` | opus | Gated high-risk: RAM acquisition (§8), encryption (§9), CSAM (§7), licensing (§15). Own gateway each. | Context7, WebSearch, security-review |
| `desktop-gui` | sonnet | Avalonia XAML/MVVM screens (UI.md §9). | frontend-design, Context7, Figma |
| `report-frontend` | sonnet | Static HTML report (Vite single-file, Tailwind, vendored Chart.js). | frontend-design, dataviz, web-design-guidelines, Context7 |
| `test-engineer` | sonnet | xUnit + forensic-integrity tests (no writes / no timestamp change). | verify, Context7 |
| `code-reviewer` | opus | Correctness + over-engineering review of each diff. | code-review, ponytail-review |
| `security-auditor` | opus | Footprint/injection/leak audit per module. | security-review |
| `perf-engineer` | sonnet | 500 GB-in-minutes benchmarking & parallelism tuning. | Context7, ponytail |
| `git-ops` | haiku | Commit/push ONLY on explicit user command; one-line messages. | git via Bash |

**Session-level (not an agent):** claude-mem plugin (cross-session orchestrator memory); ponytail (session-wide laziness discipline).

**Fable 5 override (user-directed, 2026-07-15):** when the orchestrator session runs on Fable 5, pass `model: fable` on Agent calls for critical-logic work — `heavy-modules` (all §7/§8/§9/§15 gated modules), `security-auditor`, and `core-backend` architectural changes. Other agents keep the models above.

**Opus substitution (user-directed, 2026-07-18):** ~~Fable 5 over usage limit → use Opus everywhere Fable was used.~~ **REVERTED 2026-07-18 — Fable 5 access is back.** Now: **planning (`gateway-researcher`) and `security-auditor` run on `model: fable`** per user direction; the standing Fable override (above) also covers `heavy-modules` and `core-backend` architectural changes on `model: fable`. All other agents keep their assigned models. **Orchestrator session: Fable 5 (2026-07-19)** — briefly switched to Sonnet 5 via `/model default`, then back to Fable 5 (`/model claude-fable-5`) same day since Fable access is available. Subagent model assignments above are unaffected, this only changes the main planner session's own model.

## Per-task pipeline
dev agent → `test-engineer` → `code-reviewer` → `security-auditor` → report to user → `git-ops` (only when the user says commit/push).

## Delegation phases
0. **Scaffolding** (done) — agent files, `.gitignore`, this map.
1. **Gateway Review #1: OS Artifacts/Metrics** → `gateway-researcher` → ⛔ user approval.
2. **Core skeleton + OS Metrics module** → `core-backend` + `collector-dev` + tests/review/audit.
3. **Report pipeline MVP** → `report-frontend` + `core-backend` (JSON injection).
4. **Desktop GUI shell** → `desktop-gui`.
5. **Remaining modules, one gateway each** ⛔ — Browser → File Category → Keyword/Hash → Encryption → Live/IoC → per-OS RAM → CSAM → Licensing.
