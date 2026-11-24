# Gateway Review — Machine Posture Analyzer

> **SUPERSEDED 2026-10-24 by `docs/decisions/correlation-engine.md` §4c.** `analyzers.posture` is retired. Its machine-wide concealment count is the correlation rule `COR-POSTURE-01`, and its off-host list is the unscored `Off-host Evidence` fact. This review is kept as the history of the weights and the calibration.

> **Type:** Planning.md §0.1 Mandatory Gateway Architectural Gate
> **Module:** `analyzers.posture` (Machine Posture)
> **Status:** ✅ APPROVED by user 2026-08-27.
> **Nature:** OS-agnostic analyzer. Consumes collector facts from the ephemeral store, emits one
> scored finding. Zero target access by construction (`IAnalyzerModule`).

## 0. The problem it exists to solve

Gateway #3 §0 states the rule this analyzer implements: *"Co-presence correlation ('Tor + a wallet
+ a VPN + an eraser = elevated risk') is **analyzer territory, not this collector's**."* Until now
nothing occupied that territory.

The failure mode it addresses is specific. Every File Category sub-module answers a narrow question,
and each answer is individually unremarkable — plenty of people run a VPN, plenty run Tor. A report
of individually true, individually innocuous facts can therefore never state the obvious conclusion,
and a reader who takes them one at a time will not reach it either. Six together is a finding.

## 1. Industry standard

Magnet OUTRIDER's value is its one-screen summary — the operator reads a verdict, not a fact table.
FTK and EnCase both surface case-level scoring above the artifact list. The consistent design across
tier-one tools is: **a verdict is shown with the evidence that produced it**, never as a bare number.

## 2. Decisions

1. **Weighted indicator count, not a probability.** A score is a triage aid. Presenting it as a
   likelihood would invite a reader to treat it as statistical evidence, which it is not.
2. **Every contributing indicator is listed with its evidence** so the verdict can be checked
   against the underlying facts rather than trusted.
3. **Concealment and off-host location are separate classes, and only concealment scores.** This is
   the load-bearing decision. An ordinary machine with cloud storage and a VM on an external disk
   is not concealing anything; an early build scored those and rated a clean developer Mac
   "ELEVATED POSTURE". A false elevated verdict is wrong in the most damaging possible direction
   for an evidential tool. Off-host items are reported in full, under their own heading, unscored.
4. **Indicators are de-duplicated** so one artifact cannot score twice through a weak and a strong
   form (Tor-with-bridges supersedes Tor-present).
5. **Severity ceiling is High.** The Critical tiers mean FDE / live-IoC specifically and
   drive report and licence behaviour; posture is not one of those.
6. **A low score is never evidence of innocence, and this is stated in the fact itself.** A module
   that did not run contributes nothing and cannot lower the score, so the verdict describes only
   what was examined.

## 3. Known limitation

`ScanRunner` hands every analyzer the same immutable snapshot of **collector** facts and never
another analyzer's findings, by deliberate contract. Any indicator needing an analyzer's output
must therefore recompute it — the crypto-watchlist indicator does exactly that. An earlier build
matched on the other analyzer's finding and silently scored zero on every run.
