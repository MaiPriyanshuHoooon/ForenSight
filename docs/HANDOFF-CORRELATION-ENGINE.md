# Handoff: correlation engine + activity heatmap (2026-10-17)

**Read this first in a new chat.** Then read the approved gateway in full: `docs/gateways/correlation-engine.md`.

## Where things stand

- **Gateway approved (2026-10-17).** It covers the research, the design, 31 named playbooks plus 4 generic layers, the activity heatmap, the build phases, verification, and a plain-English summary (§7).
- **No code written yet.** Next step: **P1**.
- **The demo visuals** live on branch `demo/correlation-findings` (`demos/correlation-dashboard/v3-findings`). Read them with `git show`. Never merge that branch. The real page gets built in `src/report-template` in P4.

## Decisions made (do not re-ask)

1. **Severity** is rule-based, with no numeric score.
   - Medium by default.
   - High only when a step is already High, or when every link is a SHA-1 or SID identity.
   - Correlation never emits Critical.
2. **Unusual hour** reuses the App Usage quiet-hour rule (`OsArtifactRiskAnalyzer.cs:240-244`).
3. **Correlation is built first.** The speed work (parallel analyzers, the 88 s read-back, the analysis tail) is P6.
4. **The first wave is Windows**: the 5 demo findings plus 12 more playbooks plus every generic layer. macOS and Linux follow in W2.
5. **Correlate anything suspicious**, not just the 5 demo findings: the full 31-playbook catalogue, and generic layers for patterns no playbook names.

## Paste-ready brief for the new chat

> Read `docs/HANDOFF-CORRELATION-ENGINE.md` and `docs/gateways/correlation-engine.md` (approved 2026-10-17) in full, then CLAUDE.md. Build P1 from the gateway's §4 phase table:
> - **Pipeline:** analyzer-dev (core-backend for the two Core predicates: `ScanRunner.cs:1599` and `ReportBudget.cs:359`), then test-engineer, then code-reviewer, then security-auditor.
> - **Branch:** work on a feature branch and merge to main when green.
> - **Decisions:** respect every decision listed in this handoff. Do not re-ask them.
> - **Global standards:** add the "Correlation projection" row to CLAUDE.md, and the four missing sub-artifact briefs, in the same session.
> - **Real host:** P2 ends with ONE elevated Windows VM sweep that verifies every seeded scenario.
