# Handoff — 2026-09-28 session → next chat

Read `CLAUDE.md` first, then this file. Earlier context: `docs/HANDOFF-SESSION-2026-09-27.md`.

## 1. Where things stand

| | State |
|---|---|
| Latest release | **v0.9.5** — tag on `3a08807`, CI green on all 6 RIDs, GitHub Release published. The operator's SSD `/Volumes/exFAT/ForenSight/` is on 0.9.5 (all 6 OS folders byte-identical to the release; licence/hwm/sidecar/cases 229 files hash-identical before/after; stick CLI `license status` = Valid, LAB). |
| `main` | 0.9.5 + `e566143` (Taproot bech32m fix, **unreleased**) + docs (this file, `docs/course/`, parity results). |
| Branches | Local: only `main` and the older unmerged `fix/d3-unguarded-epoch-conversions`. Remote `wip/*` branches from this session are all merged — safe to delete. |
| CI budget | Private repo, operator set a **$10** Actions budget; ~$3 used on the two v0.9.5 tag runs. **No branch check runs — the version tag build is the only CI run** (memory: ci-budget-tag-only). |

## 2. What 0.9.5 shipped (all real-host verified — numbers in `docs/CROSS-OS-PARITY-CHECKLIST.md`, last sections)
- NTFS `$I30` directory walk for single-path lookups (+ `$BITMAP`, parent verification, 512-byte fixup via `common/NtfsFixup.cs`, `$ATTRIBUTE_LIST` directories). Real-host equivalence test now runs on the Windows CI runners.
- `$MFT` bulk reads (RunStream no longer stops at run boundaries), 4 MiB chunked deleted-record walk, parallel parse, cluster-aligned bounded-parallel content hashing, walk-stats footprint line.
- `PageHibernationFilesCollector` no longer forces the full `$MFT` index.
- Parallel collectors: cap 4, RAM first and alone at every cap, rotational-media auto-detect → 1, `--parallel-modules N`; GUI "Running now" strip with per-module Skip; `--hide-unknown-deleted`.
- Parallel `vmmap` (macOS RAM module 19 s → 2.5 s).
- Integrity: child process trees killed on any cancel/skip; Linux reads use O_NOATIME (`common/ReadOnlyOpen.cs`); macOS atime disclosure corrected; own scratch dirs and `--output` excluded from walks (`common/OwnRunPaths.cs`).

## 3. Open items (next release)
1. **Scan-wide "opens no socket" test** — CLAUDE.md requires it in the forensic-integrity suite; none exists (course ch. 12).
2. **Doc drift** found while writing the course — operator to decide docs-vs-code for each:
   - CLAUDE.md: fonts (says Inter/JetBrains Mono; code ships IBM Plex), progress (says marquee bar; code uses a ring), analyzer count (says 5; there are 6).
   - UI.md §6 claims Avalonia BlurEffect = backdrop-filter (it isn't; Theme.axaml works around it); §5 hover glow timings differ from code.
   - `docs/manual/09-licensing.md` §9.1 says the binary self-hashes — it doesn't (replaced by deferred OS code-signing).
   - `docs/manual/08-architecture.md` §8.7 / `12-forensic-soundness.md` §12.3 say noise classification drops nothing — it drops since 2026-09-11.
   - `docs/manual/14-release-packaging.md`: guard described as denylist (allowlist since `4df6e33`); lists 4 RIDs (6 now).
   - `docs/report-data-contract.md`: on-screen password masking (only CSV/JSON exports mask).
   - `docs/PLAN-REPORT-SCALE.md` still "PLANNED, NOT APPROVED" though options A+B are built.
   - `docs/LINUX-VM-PROGRESS.md`: "relatime reads generally do not advance atime" — wrong.
   - Stale comments: `MachinePostureAnalyzer` (says it sees other analyzers' findings — it doesn't), `ModuleRegistry.CreateDefault` (composition root is `ModuleRegistration.RegisterDefaults()`).
   - `LinuxAuditCollector` keys on millisecond timestamp while its doc and CLAUDE.md say (timestamp, serial) — check which is right.
3. **Hardening suggestions** (course ch. 7/8): Content-Security-Policy in report.html; Avalonia compiled bindings.
4. **Latent, harmless-today races** (course ch. 10): non-volatile `_factPollInFlight` in LiveScanViewModel; `cts.Cancel()` under a lock in ModuleSkipControl.
5. **Production signing seed** still plaintext in `production-anchors/` on the networked dev Mac — operator's call.
6. Carried over: Spotlight/Launchpad listing of the /Applications install; Finder icon check of `osx-arm64/ForenSight.app` on the SSD (operator was re-plugging to test the cache).
7. `native/winram/build.cmd` always shows modified (committed blob violates its own `eol=crlf`) — fix with `git add --renormalize` in a dedicated commit.

## 4. Real-host access (unchanged from the 2026-09-27 handoff §5), plus:
- Dev builds on a VM need a dev licence: run `license request --out req.json` ON the VM, copy the request to the Mac, sign with `license issue --request … --provisioning tests/ForenSight.Tests/Resources/dev-provisioning.json --ledger <scratch>` and copy only the licence back. **Never copy the provisioning file to a VM.**
- The operator can run only one VM at a time (the Mac lags); macOS elevated scans need the operator to run a `sudo` script.
- The GNOME indexer updates atime on new files in `~/Documents` within a minute — use a hidden-folder file for atime tests.

## 5. The course
`docs/course/` — 16 chapters + glossary (~134k words), written for the operator's self-study. `STYLE-GUIDE.md` holds the chapter template; the glossary is generated from each chapter's Terms table (re-run the script in the git history of this file's commit if chapters change).
