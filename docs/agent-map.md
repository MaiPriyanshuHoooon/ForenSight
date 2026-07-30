# ForenSight — Agent Map

The main Claude Code session acts as **orchestrator only** — it coordinates and relays, but the design/planning decisions are delegated to the **Fable 5 planner** and all coding/testing/review/audit to the subagents below (defined in `.claude/agents/`). See the **CURRENT AUTHORITATIVE DIRECTIVE (2026-07-30)** after the table. Models are chosen by task difficulty; each agent is wired to the skills/MCPs that fit its job.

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

**▶ CURRENT AUTHORITATIVE DIRECTIVE (user, 2026-07-30) — supersedes the Fable notes below.** The main
session ORCHESTRATES only and delegates by default (it must not do design/coding/testing/review/audit
inline):
- **Design & planning is Fable 5's job.** Every gateway/feature draft — the gap analysis, the 2–3
  options, the *how-to-build* decisions, and the approval questions posed to the user — is produced by
  the **planner on `model: fable`** (spawn `gateway-researcher` with `model: fable`), then relayed to the
  user. Fable 5 decides how the design should be built.
- **Execution & gates use the assigned agents at their table models above** (`collector-dev`/`analyzer-
  dev`/`report-frontend`/`desktop-gui`/`test-engineer`/`perf-engineer` = sonnet; `core-backend`/
  `heavy-modules`/`code-reviewer`/`security-auditor` = opus; `git-ops` = haiku). Only the **planner** is
  routed to Fable; the earlier blanket "Fable override" (heavy-modules/security-auditor/core-backend on
  fable) is **retired** unless the user re-requests it.
- **Orchestrator session model: Opus 4.8** (`claude-opus-4-8`) as of 2026-07-30 — NOT Fable 5. So Fable
  is reached only via the planner-agent spawn above, not the main session.

_History (kept for context, no longer authoritative): 2026-07-15 — when orchestrator ran on Fable 5,
`heavy-modules`/`security-auditor`/`core-backend` architectural work was routed to `model: fable`.
2026-07-18/19 — orchestrator was Fable 5; `gateway-researcher` + `security-auditor` on `model: fable`.
Both superseded by the 2026-07-30 directive above._

## Per-task pipeline
dev agent → `test-engineer` → `code-reviewer` → `security-auditor` → report to user → `git-ops` (only when the user says commit/push).

## Delegation phases
0. **Scaffolding** (done) — agent files, `.gitignore`, this map.
1. **Gateway Review #1: OS Artifacts/Metrics** → `gateway-researcher` → ⛔ user approval.
2. **Core skeleton + OS Metrics module** → `core-backend` + `collector-dev` + tests/review/audit.
3. **Report pipeline MVP** → `report-frontend` + `core-backend` (JSON injection).
4. **Desktop GUI shell** → `desktop-gui`.
5. **Remaining modules, one gateway each** ⛔ — Browser → File Category → Keyword/Hash → Encryption → Live/IoC → per-OS RAM → CSAM → Licensing.
