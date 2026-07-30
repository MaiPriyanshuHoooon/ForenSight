# ForenSight — Agent Map

The main Claude Code session acts as **orchestrator only** — it coordinates and relays, but the design/planning decisions are delegated to the **Fable 5 planner** and all coding/testing/review/audit to the subagents below (defined in `.claude/agents/`). See the **CURRENT AUTHORITATIVE DIRECTIVE (2026-07-30)** after the table. Models are chosen by task difficulty; each agent is wired to the skills/MCPs that fit its job.

Governance: no module is coded until its **Gateway Review** (`Planning.md` §0.1) is user-approved. The non-negotiables from `Planning.md` §3–4 (read-only target, no logs, no timestamp mutation, argument-array process spawns, offline-first, ephemeral state) are hard-coded into every agent's prompt.

| Agent | Model | Role | Skills / MCPs |
|-------|-------|------|---------------|
| `gateway-researcher` | **fable** | §0.1 Gateway Reviews + all design/planning (industry → open-source → OUTRIDER cross-ref → options → stop). Owns §18 Outrider parity checklist. | WebSearch, WebFetch, Context7, Eraser |
| `core-backend` | **sonnet** | Module registry + OS detection, scan template engine, ephemeral SQLite store, progress broadcaster, CLI. | Context7, ponytail |
| `collector-dev` | sonnet | Per-OS + cross-platform collectors (facts only). Approved gateway required. | Context7, ponytail |
| `analyzer-dev` | sonnet | Correlation/scoring, regex/PII engine, keyword + hash matching. | Context7, ponytail |
| `heavy-modules` | **sonnet** | Gated high-risk: RAM acquisition (§8), encryption (§9), CSAM (§7), licensing (§15). Own gateway each. | Context7, WebSearch, security-review |
| `desktop-gui` | sonnet | Avalonia XAML/MVVM screens (UI.md §9). | frontend-design, Context7, Figma |
| `report-frontend` | sonnet | Static HTML report (Vite single-file, Tailwind, vendored Chart.js). | frontend-design, dataviz, web-design-guidelines, Context7 |
| `test-engineer` | sonnet | xUnit + forensic-integrity tests (no writes / no timestamp change). | verify, Context7 |
| `code-reviewer` | opus | Correctness + over-engineering review of each diff. | code-review, ponytail-review |
| `security-auditor` | opus | Footprint/injection/leak audit per module. | security-review |
| `perf-engineer` | sonnet | 500 GB-in-minutes benchmarking & parallelism tuning. | Context7, ponytail |
| `git-ops` | haiku | Commit/push ONLY on explicit user command; one-line messages. | git via Bash |

**Session-level (not an agent):** claude-mem plugin (cross-session orchestrator memory); ponytail (session-wide laziness discipline).

**▶ CURRENT AUTHORITATIVE DIRECTIVE (user, 2026-07-30, REVISED — cost-driven).** The main session
ORCHESTRATES only and delegates by default (it must not do design/coding/testing/review/audit inline).
The model split is now **by task class**, for token cost — Opus is reserved for judgment work:

| Task class | Model | Agents |
|---|---|---|
| **Design & planning** | **fable** | `gateway-researcher` (gap analysis, options, how-to-build decisions, approval questions) |
| **ALL coding** | **sonnet** | `core-backend`, `collector-dev`, `analyzer-dev`, `heavy-modules`, `desktop-gui`, `report-frontend`, `perf-engineer` |
| **Testing · review · audit ONLY** | **opus** | `test-engineer`, `code-reviewer`, `security-auditor` |
| **Git** | haiku | `git-ops` |

- **Coding is Sonnet's job, always** — including `core-backend` and `heavy-modules`, which were
  previously Opus. Changed 2026-07-30 after the Gateway #15 phase-0 round: Opus coding burned
  disproportionate session tokens for work Sonnet handles, and the Opus *gates* are where the real value
  landed (they caught 5 blocking defects Sonnet-class coding would have shipped).
- **Opus is reserved for the three gates** — this is where it earns its cost. Do not route coding to it.
- **Orchestrator session model: Opus** (set by the user via `/model`, 2026-07-30). The orchestrator
  cannot change its own model; only the user can, via `/model` or the picker. Subagent models ARE
  controlled by the orchestrator via the `model:` parameter on each spawn.

_History (kept for context, no longer authoritative): 2026-07-15 — when orchestrator ran on Fable 5,
`heavy-modules`/`security-auditor`/`core-backend` architectural work was routed to `model: fable`.
2026-07-18/19 — orchestrator was Fable 5; `gateway-researcher` + `security-auditor` on `model: fable`.
Both superseded by the 2026-07-30 directive above._

## Per-task pipeline
dev agent → `test-engineer` → `code-reviewer` → `security-auditor` → report to user → `git-ops` (only when the user says commit/push).

**Gate batching (user, 2026-07-30):** for a multi-OS suite (e.g. Gateway #15), **build all three OS
tiers first, then run one batched test/review/audit round over all three together** rather than gating
each tier separately. Precedent: Gateways #11 + #12 were batch-gated. Saves repeated full-context reads
by the three Opus gate agents.

_Known tradeoff, accepted by the user:_ later tiers get built on an ungated foundation, so a defect in
the shared base (e.g. the raw-volume reader) propagates into all three tiers before any gate sees it.
Mitigation: the dev agent must leave a runnable check behind per tier, and the orchestrator verifies
`build` + full `dotnet test` numbers itself after every tier.

## Delegation phases
0. **Scaffolding** (done) — agent files, `.gitignore`, this map.
1. **Gateway Review #1: OS Artifacts/Metrics** → `gateway-researcher` → ⛔ user approval.
2. **Core skeleton + OS Metrics module** → `core-backend` + `collector-dev` + tests/review/audit.
3. **Report pipeline MVP** → `report-frontend` + `core-backend` (JSON injection).
4. **Desktop GUI shell** → `desktop-gui`.
5. **Remaining modules, one gateway each** ⛔ — Browser → File Category → Keyword/Hash → Encryption → Live/IoC → per-OS RAM → CSAM → Licensing.
