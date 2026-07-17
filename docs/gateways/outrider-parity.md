# Magnet OUTRIDER Feature-Parity Checklist

> Owner: `gateway-researcher` agent. Source of truth: Planning.md §18.
> Status vocabulary: `☐ unstarted` · `gateway drafted — awaiting approval` · `gateway approved` · `in progress` · `built` · `verified`.
> One row moves to `gateway drafted` only when its §0.1 Gateway Review exists in `docs/gateways/`.

| Outrider Feature | Our Module | Status | Gateway Doc |
|---|---|---|---|
| Illicit content / CSAM detection (hash, keyword, known apps) | CSAM / Illicit Content Detection (§7) | ☐ | — |
| Fuzzy/altered-image matching | CSAM fuzzy block-hashing (§7) | ☐ | — |
| Ultra-fast scan (500 GB in minutes) | Targeted enumeration + parallelism (§7.1) | ☐ | — |
| Critical Hits UI + thumbnail previews | Report dashboard + ImageSharp thumbnails | ☐ | — |
| Encrypted volume detection (BitLocker/FileVault/VeraCrypt/PGP) | Encryption Detection (§9) | ☐ | — |
| BitLocker recovery-key extraction (Win-only) | Encryption Detection (§7.1) | ☐ | — |
| Predefined user templates | Scan Templates (§13.1) | ☐ | — |
| Memory-card / external-media intake | DriveInfo external-media detection (§7.1) | ☐ | — |
| Filter search utility | Avalonia + LINQ reactive filtering (§7.1) | ☐ | — |
| Keyword hits | Keyword Hits module (§7) | ☐ | — |
| Hash matching | Hash Matching module (§7) | ☐ | — |
| Live system artifacts | Live System Artifacts & IoC Radar (§7) | ☐ | — |
| OS metrics / hardware footprint | OS Artifacts / OS Metrics (§7) | **gateway approved** (2026-07-15) | [`os-artifacts-metrics.md`](./os-artifacts-metrics.md) |
| Browser artifacts (history, downloads, cookies, logins) | Browser Artifacts (§7) | **gateway drafted — awaiting approval** (2026-07-17) | [`browser-artifacts.md`](./browser-artifacts.md) |
| RAM capture | Per-OS memory modules (§8) | ☐ | — |
| Desktop screenshot / live capture | Live System Artifacts (§7) | ☐ | — |
| Crypto wallet / encrypted file detection | File Category Scanner + Encryption (§7, §9) | ☐ | — |
