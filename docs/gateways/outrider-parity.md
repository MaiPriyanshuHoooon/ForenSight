# Magnet OUTRIDER Feature-Parity Checklist

> Owner: `gateway-researcher` agent. Source of truth: Planning.md §18.
> Status vocabulary: `☐ unstarted` · `gateway drafted — awaiting approval` · `gateway approved` · `in progress` · `built` · `verified`.
> One row moves to `gateway drafted` only when its §0.1 Gateway Review exists in `docs/gateways/`.

| Outrider Feature | Our Module | Status | Gateway Doc |
|---|---|---|---|
| Illicit content / CSAM detection (hash, keyword, known apps) | CSAM / Illicit Content Detection (§7) | ☐ | — |
| Fuzzy/altered-image matching | CSAM fuzzy block-hashing (§7) | ☐ | — |
| Ultra-fast scan (500 GB in minutes) | Targeted enumeration + parallelism (§7.1) | gateway approved (2026-07-17) — *single-pass targeted parallel walk first architected here; shared §7.1 capability* | [`file-category.md`](./file-category.md) |
| Critical Hits UI + thumbnail previews | Report dashboard + ImageSharp thumbnails | ☐ | — |
| Encrypted volume detection (BitLocker/FileVault/VeraCrypt/PGP) | Encryption Detection (§9) — FDE state-query + raw-header signatures + encryptor-process dict + entropy container heuristic (Gateway #5) | gateway approved (2026-07-19, Option C — Q1–Q5 decided & locked) | [`encryption-fde.md`](./encryption-fde.md) |
| BitLocker recovery-key extraction (Win-only) | Encryption Detection (§7.1) — opt-in read-only `manage-bde`/WMI protector read (Gateway #5) | gateway approved (2026-07-19, Option C — Q1–Q5 decided & locked) | [`encryption-fde.md`](./encryption-fde.md) |
| Predefined user templates | Scan Templates (§13.1) | ☐ | — |
| Memory-card / external-media intake | DriveInfo external-media detection (§7.1) | gateway approved (2026-07-17) — *`DriveInfo` removable/external intake first architected here; shared §7.1 capability* | [`file-category.md`](./file-category.md) |
| Filter search utility | Avalonia + LINQ reactive filtering (§7.1) | ☐ | — |
| Keyword hits | Keyword Hits module (§7) — analyzer engine + YARA content tier + vendored default lists (Gateway #4) | **gateway approved** (2026-07-18, Option C + YARA/pre-packaged-DB rider) | [`keyword-hash.md`](./keyword-hash.md) |
| Hash matching | Hash Matching module (§7) — analyzer engine + collection-time size-prefiltered hash provider + NSRL/abuse.ch sidecar DBs (Gateway #4) | **gateway approved** (2026-07-18, Option C + YARA/pre-packaged-DB rider) | [`keyword-hash.md`](./keyword-hash.md) |
| Live system artifacts | Live System Artifacts & IoC Radar (§7) — per-OS live process/socket(+PID)/ARP + persistence enumeration, path-evasion/binary-integrity heuristics, IoC-list match reusing Gateway #4 engine (Gateway #6) | **gateway APPROVED (2026-07-19, Option C; Q1–Q7 locked in doc §6)** — build in progress | [`live-ioc.md`](./live-ioc.md) |
| OS metrics / hardware footprint | OS Artifacts / OS Metrics (§7) | **gateway approved** (2026-07-15) | [`os-artifacts-metrics.md`](./os-artifacts-metrics.md) |
| Browser artifacts (history, downloads, cookies, logins) | Browser Artifacts (§7) | **verified** (2026-07-17 — module built, all gates passed, committed f8eafd2) | [`browser-artifacts.md`](./browser-artifacts.md) |
| RAM capture | Per-OS memory modules (§8) — vendored-acquirer orchestration (AVML userspace-first on Linux, WinPmem/Magnet-class signed-driver on Windows, macOS unsupported-disclosed), capture-to-external-file + hash-on-write (Gateway #7) | **module BUILT (2026-07-24, Option C; opt-in `--capture-ram`)** — macOS §8.2 logical path real+verified; Win/Linux physical paths honest-degraded pending §17 acquirer-binary provisioning; test-engineer 285/285 + code-reviewer (Opus) passed | [`ram-acquisition.md`](./ram-acquisition.md) |
| Desktop screenshot / live capture | Live System Artifacts (§7) — desktop screenshot to output folder only (Gateway #6, pending Q5) | **gateway APPROVED (2026-07-19; Q5 locked: included in Gateway #6)** — build in progress | [`live-ioc.md`](./live-ioc.md) |
| Crypto wallet / encrypted file detection | File Category Scanner + Encryption (§7, §9) | gateway approved (2026-07-17) — *File-Category half (wallet/app/cloud/dark-web/AF by name·path·signature); encryption/entropy/FDE half deferred to §9 gateway* | [`file-category.md`](./file-category.md) |
| Licensed-USB deployment / offline activation | USB-Bound Offline Licensing + Binary Self-Integrity (§15) — controller-serial fingerprint (salted SHA-256), Ed25519-signed offline licence + embedded public key, OS code-signing tamper layer, signed sidecar manifest (folds in Gateway #7 M1 acquirer-digest deferral); tier/LE flag feeds the Module Registry gate (Gateway #8) | **gateway ✅ APPROVED** (2026-07-25, Option B; Q1–Q9 locked in doc §7 — Q7 hard-refuse/zero features, Q8 amended to crypto-load-bearing entitlements) | [`licensing.md`](./licensing.md) |
