# DEFERRED / SKIPPED FEATURES — build-later ledger

> **Purpose (user-ordered, 2026-07-23):** every feature that was scoped OUT, deferred to "Lab Mode", marked a "known ceiling", or shipped inert during a completed module round is recorded here. The user's directive is that **this is the FINAL version — all of these are to be built**, in a dedicated feature-completion pass AFTER every gateway review is done. Nothing here is cancelled; it is queued.
>
> Source of truth: the per-gateway docs in `docs/gateways/` (their "Deferred / Known Ceilings" sections) + `docs/RESUME-HERE.md`. When a deferred item is finally built, strike it here and note the commit.
>
> **Legend:** 🔴 = whole capability not built · 🟡 = built but with a disclosed ceiling/degradation · ⚫ = shipped inert (flag exists, behaviour stubbed).

---

## Gateway #1 — OS Artifacts / Metrics
- 🟡 **macOS collection is CLI shell-out, not native.** `system_profiler`/`scutil`/`dscl` via arg-arrays instead of native IOKit/SystemConfiguration reads. Native low-footprint reads deferred. (`os-artifacts-metrics.md` §5.4)
- 🔴 **Windows raw-volume NTFS reader.** Gateway #1 approved a raw-volume/`$MFT` reader (never VSS); it was **never built**. Every later module that wanted no-`atime` Windows reads (Browser, File Category `$MFT` fast path) falls back to standard file APIs and honestly footprint-logs the `atime` caveat until this lands. **This is the single most-referenced missing piece across modules.**

## Gateway #2 — Browser Artifacts
- 🔴 **Cookie/login/autofill decryption (Lab Mode).** On-scene collects encrypted secrets as metadata only ("value present: y/n"). Actual DPAPI (Windows `Local State` AES key) / Keychain / Firefox NSS `key4.db` decryption is a separately-gated Lab-Mode option, unbuilt. (`browser-artifacts.md` §4, §140)
- 🔴 **Deleted/incognito history recovery from WAL + unallocated space.** Currently flagged as "generally unrecoverable / not collected on-scene", never silently omitted. AXIOM-tier carving deferred to Lab Mode. (§161)
- 🔴 **Cache-object carving, LevelDB / Local Storage / sync-data deep parse, cross-artifact timeline correlation.** All Lab-Mode AXIOM-tier depth. (§140)
- 🔴 **SNSS session URL parsing** — metadata-only for now (deferred from Browser round, RESUME-HERE item 3).
- 🟡 **macOS/Linux acquisition uses read-only `FileStream`, not raw volume** (no Unix raw-volume machinery); `atime` touch on `strictatime` mounts accepted + logged rather than prevented. Ties to the missing Windows/Unix raw-volume reader.

## Gateway #3 — File Category
- 🔴 **Lab-Mode depth:** external catalog override/merge, wider/deeper roots, deep structural parse of wallet-file internals + browser-extension wallet LevelDB (e.g. MetaMask), bulk collect-to-export. (`file-category.md` §160)
- 🟡 **Windows `$MFT` fast-path enumeration** falls back to standard enumeration until the Gateway #1 raw-volume reader exists.
- 🟡 **Elevated all-users home discovery uses directory enumeration, not the OS user list** (`ponytail:` upgrade path marked in code). (RESUME-HERE item 3)

## Gateway #4 — Keyword Hits + Hash Matching
- 🔴 **True NSRL-scale USB-file-backed mmap hashset store.** Shipped loader materializes all entries in RAM first (capped 256 MB / 5 M entries per file), then maps. The real pre-sorted binary index read straight off USB **without full materialization** (needed for ~14 GB / ~879 M-hash NSRL) is deferred. (`keyword-hash.md` §6, items #7/#13)
- 🔴 **In-process YARA (`libyara yr_rules_scan_mem`).** Shipped YARA tier is a **CLI shell-out** that re-opens each candidate by path = one extra promoted read per candidate. In-process scan of already-in-memory bytes (zero second read) deferred; needs its own gateway amendment. (§4A, §6 "B2")
- 🔴 **`--hash-all` sizeless-hash-all flag** — deferred (hash every candidate under a scope cap when hashset carries no sizes).
- 🟡 **Hostile `\n`-in-filename YARA finding-path allowlist** (M1) — spoof surface, deferred to YARA-provisioning round.
- 🟡 **Per-pattern ReDoS circuit breaker** for user regex lists (L1) — today `MatchTimeout` bounds one call, not aggregate `N × timeout` across a list. Deferred as "not cheap this round". (§6 L1)
- 🟡 **`--` end-of-options CLI guard** (L2) — deferred.

## Gateway #5 — Encryption / FDE Detection
- 🔴 **Chi-squared second-discriminator High-promotion (Lab Mode).** VeraCrypt/container entropy hits stay **Medium "heuristic — not confirmable"**; the chi-squared test that would promote to High is unimplemented. (`encryption-fde.md` §6 Q3)
- 🔴 **macOS raw `/dev/rdiskN` resolution** — OS-query (`fdesetup`/`diskutil`) is the only macOS FDE signal; raw-device header read deferred (skip disclosed).
- 🟡 **RAR/7z encrypted-bit decoding** — only ZIP encryption bit is decoded; RAR/7z rely on magic-suppression to avoid entropy FP, not true enc-bit read.
- ⚫ **Non-Windows `--bitlocker-recovery-key`** — flag inert on macOS/Linux by design (disclosed).
- ➖ **Hard boundary (NOT queued — permanent out-of-scope):** decryption / passphrase-cracking (Elcomsoft/Passware), FVEK carving from RAM (that's §8), VeraCrypt hidden-volume confirmation (mathematically undecidable).

## Gateway #6 — Live System Artifacts & IoC Radar
- 🟡 **macOS live collection is CLI-based (`lsof`/`ps`/`arp`), not libproc P/Invoke.** Q6 "where feasible" clause invoked — disclosed fallback used as primary (struct-layout risk). (RESUME-HERE item 5 ceilings)
- 🟡 **Windows live IoC:** process cmdline + owning-user fields unpopulated; socket tables IPv4-only; screenshot inert.
- ⚫ **Screenshot on Windows & Linux is inert** — only macOS actually captures the desktop PNG. (Q5)
- ⚫ **`--active-network-sweep`** — flag exists, sweep **unimplemented** (passive ARP only). Active subnet discovery (emits packets, disclosed) deferred to its own round. (`live-ioc.md` §6 Q2)
- 🟡 **macOS login-items persistence unenumerated** (NSKeyedArchiver-encoded — not parsed).
- 🟡 **Linux `USER_HZ=100` assumed** for process CPU-time math (not read from the system).
- ➖ **Hard boundary (permanent out-of-scope):** live process-memory scanning (Loki/osquery-style YARA over another process's address space — that's §8-adjacent); RAM capture itself (§8); deep malware classification / sandboxing / unpacking.

## Gateway #7 — Per-OS RAM Acquisition (§8)
> Built 2026-07-24 (Option C, opt-in `--capture-ram`). Uncommitted. The macOS logical volatile-state path (§8.2) is real + hardware-verified; **both physical paths (Windows/Linux) currently land on the honest "acquirer not provisioned" degraded fact** because no vendored binary is checked in. Gates: test-engineer 285/285, code-reviewer (Opus) passed w/ fixes applied, security-auditor pending.
- 🔴 **Vendored acquirer binaries not shipped.** AVML (Linux, MIT) and WinPmem/Magnet-class (Windows, Apache-2.0) are **not embedded/sidecar-provisioned** and can't be fetched offline. Until §17 provisioning, every physical capture returns a disclosed "acquirer not provisioned" degraded manifest — the embed-extract-run-purge + capacity + hash-on-write machinery is built but its real-run leg is unexercised by construction.
- 🔴 **AVML positional-file-output vs stdout-streaming reconciliation** (code-review deferral D). `RunAndHashAsync` streams child stdout into the image and passes `-` as a stdout sentinel, but AVML treats positional `-` as a filename (→ empty stdout → 0-byte image); WinPmem `-o -`=stdout is unverified [TK]. Real reconciliation (FIFO vs capture-to-off-target-file + disclosed second-pass hash) needs the real binaries in hand. **Interim safety net shipped:** a 0-byte capture degrades (never a bogus success) + CWD is pinned off-target, so the deferral can't cause silent evidence loss or a target write meanwhile.
- 🔴 **Authoritative per-OS RAM-size probe** (deferral E). Pre-flight sizing uses `GC.GetGCMemoryInfo().TotalAvailableMemoryBytes` (can under-report under a cgroup limit, drives HardRefuse). Real path should probe `hw.memsize` / `/proc/meminfo` / `GlobalMemoryStatusEx` — deferred to provisioning.
- 🔴 **LiME `.ko` module-load fallback** (Linux, when AVML's `/proc/kcore→/dev/crash→/dev/mem` all restricted) — disclosed as opt-in in the footprint note, **not built**; AVML-first only (per-kernel-build burden, §6 Q1).
- 🔴 **Windows `MiniDumpWriteDump` degraded consolation** — HVCI/VBS driver-block path emits a degraded fact but does **not** produce a selective-process minidump.
- 🔴 **AFF4 + Microsoft crash-dump `.dmp` output formats** — deferred; raw/`.mem` (Windows) + LiME (Linux, AVML-native) only. (§6 Q2)
- 🔴 **Dump parsing (Volatility-style) + live process-memory scanning** — Q7 capture-only in v1; all dump analysis is Lab Mode / a future §8-analysis gateway. (Live process-memory scan was deferred *into* §8 by Gateway #6 Q4; stays deferred.)
- 🔴 **macOS physical RAM image** — permanently unsupported on Apple Silicon (SIP/Secure Boot; OSXPmem dead); honest "unsupported" fact emitted, never a fake image. Intel-with-SIP-off signed-kext path = its own future high-risk kext gateway. (§6 Q3) — this is closer to ➖ hard-boundary on Apple Silicon than a queued item.
- 🔴 **Report capture-manifest + relative-path `<a download>` link** (Q5 correction) — module emits the manifest facts; rendering the manifest + sibling-file download link in report.html is a later report-frontend round. Multi-GB images can't be embedded in the single-file HTML.
- 🟡 **FAT32 4 GB single-file limit** on `--output` media not pre-checked — capacity check verifies free *space*, not max file size; a raw image >4 GB on FAT would fail mid-write on the never-run physical path. Note for provisioning.
- 🟡 **GB-scale plausibility floor** on capture size — only a hard 0-byte floor ships (the AVML-misfire mode); a "too small to be a real RAM image" floor needs the real binary's minimum-size behaviour. (`ponytail:` note in `ExtractRunPurgeAsync`)
- 🟡 **`relativeHref` `..`-segment guard** (security-audit L2) — `ram-manifest.js` builds the `<a download>` href with per-segment `encodeURIComponent`, which doesn't encode `.`, so a `..` segment would survive into the href. **Not attacker-reachable** (`relative_path` is a tool-generated bare timestamped filename via `Path.GetRelativePath` under `--output`; no scheme smuggling since `:`→`%3A`) — defensive-only; the fix (reject `.`/`..` segments to match the function's stated full-URL-safety comment) batches into the next report-template round.
- 🟡 **`SeDebugPrivilege` for lsass minidump** (security-audit L3) — `WindowsMinidumpFallback` calls `MiniDumpWriteDump` on lsass without enabling `SeDebugPrivilege` (admins have it present-but-disabled). Functional degradation only (dump call fails → caught → logged as skip, never a crash or fake dump); lsass dumps may silently no-op until the privilege is enabled. §17 Windows-hardware provisioning round.
- 🟡 **Real Linux/Windows capture unverified on-host** — embedded `avml` (Linux x64) + `winpmem.exe` (Windows x64) can't exec on the macOS-arm64 dev host (extract-then-fail-to-exec, degrades honestly). Real AVML/WinPmem flag-acceptance + file-output + the `dbghelp!MiniDumpWriteDump` mechanics are §17 hardware-verification items. Also: binaries are **x64-only** — ARM64 Linux targets need an aarch64 AVML (multi-arch provisioning).
- 🟡 **Concrete driver-load/unload footprint fields (§17 provisioning)** — security-audit Medium. Kernel-code loading is disclosed in *prose* only ("kernel code was loaded … service/module registration + load/unload"); the court-defensible structured fields the gateway §3/§6 Q1 promise — observed **service name, driver load AND unload timestamps, `HKLM\...\Services` / `/proc/modules` delta**, and a post-capture "driver unloaded" entry — are **not wired** (only the load side, generically). Not hidden on this build (no driver ever loads — acquirer always absent-skips); the provisioning round must wire these when real WinPmem/LiME land. Owner: heavy-modules at §17.
- 🟡 **tmpfs fallback misses `noexec` non-FAT media** — security-audit Low. `ChooseWorkDir` diverts extraction to `/dev/shm` only when the drive format contains "FAT"; a USB mounted `noexec` but formatted ext4/exFAT extracts to that media, `chmod +x` succeeds, exec fails `EACCES/ENOEXEC` → **degrades cleanly** (caught, logged, image purged). No security impact; authoritative `noexec` detection needs an exec-attempt probe. (code comment already flags it)
- 🟡 **`--output`-must-be-external operator note** — security-audit Low. For every other module a mis-pointed `--output` only writes report artifacts to the target; for THIS module it means extracting + `chmod +x`-ing + executing an acquirer on the target's own disk. Not a code defect (consistent with the whole-codebase "`--output` is the only writable location" contract) — but the report/operator docs should state that `--output` must be external media specifically for the RAM module.

## Report / GUI (cross-cutting, from review advisories)
- 🔴 **A1 — severity render bug (real, owner = future report-frontend round):** the report severity chart reads `Classification`, not `Fact.Severity`, so `Critical-FDE` / `Critical-IoC` / Critical / Medium render as generic High/Low. Both `CriticalFde` and `CriticalIoc` currently ride this ceiling with no dedicated frontend branch. **This is the one confirmed product-facing render defect.**
- 🟡 **`SENSITIVE_KEY_PATTERN` masks only "password"-shaped keys** — `pin` / `token` / `credential` / `ssh_keys` (plurals) won't mask. Revisit in analyzer/report round.
- 🟡 **Partial-run "N of M collectors completed" disclosure** (audit Low-1) — `ModulesRun` lists only successful collectors, so a partial run reads like a narrower scan unless the footprint section is read. Consider a distinct FootprintKind / summary flag.
- 🟡 Report perf/UX advisories: eager detail-row DOM at ~18k+ facts (lazy-build if jank), date-filter local-vs-UTC midnight skew (untimed rows silently dropped), `router.js` `decodeURIComponent` throws on malformed `#%` hash → blank report (cheap try/catch).

## Whole modules / features not yet gatewayed (parity checklist ☐ rows)
- 🔴 **Predefined scan templates** (§13.1) — no gateway yet.
- 🔴 **Filter search utility** (Avalonia + LINQ reactive filtering, §7.1) — no gateway yet.
- 🔴 **Critical Hits UI + thumbnail previews** (ImageSharp thumbnails) — no gateway yet; overlaps CSAM.
- 🔴 **CSAM / Illicit Content Detection (§7)** + **fuzzy/altered-image block-hashing** — **user-deferred: decision on whether to build at all is being made AFTER each gateway.** Not scheduled.
- 🟡 **Per-OS RAM capture (§8)** — gateway APPROVED + module BUILT 2026-07-24 (opt-in `--capture-ram`); macOS logical path real; physical paths honest-degraded pending §17 binary provisioning. See the Gateway #7 section above for the full deferral ledger.
- 🔴 **USB-bound offline licensing + binary self-integrity (§15)** — gateway not yet started.

## Provisioning / packaging (§17) — not a code round yet
- 🔴 **Bundled offline sidecar DBs** actually shipped: NSRL known-good, abuse.ch known-bad, default keyword lists, curated YARA rules, OUI table, per-OS `yara` binary. Loaders are built + tested against synthetic fixtures only; **no real data is embedded** (lab-side §17 provisioning). License verification (NSRL public-domain, abuse.ch terms, per-YARA-rule source) is a bundle-time task.
- 🔴 **Release-packaging gate:** verify single-file NativeAOT publish extracts no native libs to target temp.
