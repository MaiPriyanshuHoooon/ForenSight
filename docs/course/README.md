# The ForenSight Course

Everything this project taught, from the problem to the shipped product, written as a course you can
study chapter by chapter. Each chapter goes from basic theory to advanced detail, then shows the
real story and the real code from this repository, explains every technical term, and ends with
self-check questions, exercises and further reading.

## How to use it

- Read in order the first time — later chapters build on earlier ones.
- Keep the repo open: every "In the code" section points at real files and lines you can read.
- Do the self-check before moving on. If you can't answer a question, re-read that section.
- The [Glossary](99-glossary.md) collects every term from every chapter.

## Chapters

| # | Chapter | What you'll learn |
|---|---|---|
| 00 | [Orientation](00-orientation.md) | The whole project in one picture; how the pieces fit; a timeline of how it was built |
| 01 | [The problem: digital forensics & on-site triage](01-the-problem-digital-forensics-triage.md) | What triage is, forensic soundness, order of volatility, chain of custody, the tools we measured ourselves against |
| 02 | [Architecture](02-architecture.md) | Modular monolith, collectors → store → analyzers → report, the fact model, registry, CLI-first, Live vs Lab, tech-stack choices |
| 03 | [Windows internals for forensics](03-windows-internals-ntfs-registry.md) | NTFS ($MFT, attributes, fixups, $I30 B+-trees, attribute lists), raw volume reads, registry hives, EVTX, execution artifacts |
| 04 | [macOS & Linux internals for forensics](04-macos-linux-internals.md) | APFS and the System/Data split, firmlinks, FSEvents, Spotlight, TCC; ext4 and jbd2, journald, auditd, atime/relatime/O_NOATIME |
| 05 | [Signal vs noise: the Forensic Relevance Standard](05-signal-vs-noise.md) | Deciding what is evidence, classify-then-drop, measured noise programmes, object/actor/writer fields, aggregating multi-record events |
| 06 | [Analyzers: scoring, PII and hashes](06-analyzers-pii-hashes-yara.md) | Regex PII engines, checksums (Luhn, Base58Check, bech32, EIP-55), hashsets/NSRL, YARA, severity tiers |
| 07 | [The HTML report (frontend)](07-report-frontend.md) | Vite + Tailwind + Chart.js into one offline file, data islands, scaling to huge reports, print CSS |
| 08 | [The desktop GUI](08-desktop-gui-avalonia.md) | Avalonia + MVVM, the Dark Glass design system, live scan UI and threading, elevation on each OS, headless UI tests |
| 09 | [Performance engineering](09-performance-engineering.md) | Measure first, I/O read shapes and alignment, the $I30 walk, parallel scheduling, critical paths, Amdahl's law |
| 10 | [Concurrency & correctness](10-concurrency-and-correctness.md) | Races, locks, immutability, cancellation, killing process trees, determinism, flaky tests |
| 11 | [Forensic integrity & security](11-forensic-integrity-and-security.md) | Read-only by design, timestamps, footprint disclosure, injection-safe process spawns, hostile input, the network ban |
| 12 | [Testing & verification](12-testing-and-verification.md) | xUnit, synthetic fixtures, the forensic-integrity suite, the Real-Host Verification Gate, VMs, CI on ARM and x64 |
| 13 | [Licensing & cryptography](13-licensing-and-cryptography.md) | Ed25519 signatures, device fingerprints, offline licences, sealed entitlements, trust anchors, honest limitations |
| 14 | [Build, packaging & release](14-build-packaging-release.md) | .NET publishing (single-file, self-contained, NativeAOT), runtime IDs, GitHub Actions, tags, DMG, signing, CI cost |
| 15 | [Working with AI agents & engineering process](15-process-and-ai-agents.md) | Gateway reviews, planning → build → review → audit → real-host loops, handoffs, what worked, what didn't |
| 99 | [Glossary](99-glossary.md) | Every term, A to Z |

Writers: see [STYLE-GUIDE.md](STYLE-GUIDE.md).

Note: chapters cite working notes (handoffs, `*-PROGRESS.md`, `PLAN-*.md`, noise-programme analyses, the cross-OS checklist) as the source of their numbers. Those files were removed when the project closed; they remain in git history.
