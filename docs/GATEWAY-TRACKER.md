# Gateway Tracker — build status + deferred-feature checklist

Companion to `docs/DEFERRED-FEATURES.md` (the full-prose ledger, source of truth for *why* each item
was deferred) and `docs/RESUME-HERE.md` (the short "where we are right now" pointer). **This file is
the scannable checkbox version** — tick items here as they get built; when you tick something, also
strike it in `DEFERRED-FEATURES.md` per that file's own rule. Don't re-litigate *why* something was
deferred here — that reasoning lives in the per-gateway doc under `docs/gateways/` and in
`DEFERRED-FEATURES.md`. This file only tracks *what's left*.

Legend: `[x]` built · `[~]` code exists but does NOT work on a real host · `[ ]` not built/left ·
🔴 whole capability missing · 🟡 built with a disclosed ceiling · ⚫ shipped inert · ➖ permanent hard
boundary (not queued, don't build) · ❌ out of scope

> **Last verified against code: 2026-08-06** (full sweep, every corrected row re-read in the source,
> not copied from the other ledgers). The sweep found this file drifting in BOTH directions:
> stale-pessimistic rows still listing built work as open (Gateway #7's acquirers, #8's release guard,
> #11's folder→device resolve, the A1 chart bug), and one stale-OPTIMISTIC row — the dangerous kind —
> ticking FSEvents as built when it returns zero facts on every modern Mac. `[~]` exists for exactly
> that case. Re-verify a row against current code before planning work against it.

---

## Part A — Gateway status (all 18)

- [x] **#1 — OS Artifacts / Metrics** — built, approved 2026-07-15
- [x] **#2 — Browser Artifacts** — built
- [x] **#3 — File Category** — built
- [x] **#4 — Keyword Hits + Hash Matching** — built
- [x] **#5 — Encryption / FDE Detection** — built
- [x] **#6 — Live System Artifacts & IoC Radar** — built
- [x] **#7 — Per-OS RAM Acquisition (§8)** — built 2026-07-24, opt-in `--capture-ram`. **Acquirers now vendored** (AVML + WinPmem embedded, SHA-256s match the signed manifest) and the output mode is reconciled — both were verified 2026-08-05 after sitting stale as 🔴. Still no *successful* real capture: neither x64 binary execs on the macOS-arm64 dev host.
- [x] **#8 — Licensing (§15)** — built 2026-07-25. **Release guard built 2026-08-06** — `Directory.Build.targets` fails `publish -c Release` (`error FSG8001`) while any embedded trust anchor still hashes to a committed dev placeholder.
- [x] **#9 — Document + OCR Content Extraction (Lab)** — built 2026-07-25, no deferrals recorded
- [x] **#10 — Persistent Content Search Index (Lab)** — built, committed `cfca289`
- [x] **#11 — Deleted-File Recovery** — built + gate-cleared 2026-07-29. **FileVault snapshot mount-and-diff tier added + committed 2026-08-06** (`e608d10`…`9ed61d7`), which also closed the folder→device resolve gap. The MOUNT tier is sound (per-path `CheckLiveness`, under-reports rather than fabricates, real-host no-fabrication run passed). **Open blockers live in the RAW tier — see Part D.**
- [x] **#12 — Unallocated-Space Carving (Lab)** — built round 1 + gate-cleared 2026-07-29
- [x] **#13 — Filter Search (Live Triage)** — built 2026-07-30
- [ ] **#14 — Encrypted-Content Sweep** — 🟡 DRAFTED, awaiting user approval (`gateways/encrypted-content-sweep.md`). **Deferred by user request (2026-07-31)** — do after #16/#17/#18.
- [x] **#15 — OS Filesystem & System-Artifacts Suite (Win·mac·Linux)** — BUILT + FULLY GATE-CLEARED 2026-07-31 (test-engineer → code-reviewer → security-auditor, all ACCEPTED). 624/625 tests. Deferred items in Part B below. **Committed** (verified 2026-08-06 — in `git log`, no longer working-tree).
- [x] **#16 — Critical Hits UI + Thumbnail Previews** — BUILT + FULLY GATE-CLEARED 2026-07-31 (Option B, `gateways/critical-hits-thumbnails.md` §6.1-6.2). A1 severity-badge fix + Dashboard chart-legibility fix (log-scale axis, module-level bar as DEFAULT, dynamic per-structure heading, print-safe) + new Critical Hits view (severity-scoped, real ImageSharp-rendered thumbnails, click-to-enlarge lightbox) all landed. Gates: test-engineer → code-reviewer (2 passes) → security-auditor, all findings fixed, including 2 blocking security findings from a verified PoC (multi-frame GIF/TIFF decompression-bomb bypass; a false "no timestamp mutation" footprint claim) plus a new per-scan aggregate thumbnail-bytes budget. 635/636 tests (1 pre-existing unrelated flake). **Committed** (verified 2026-08-06 — in `git log`, no longer working-tree).
- [x] **#17 — GUI Live-Scan Facts Grid** — BUILT + FULLY GATE-CLEARED 2026-07-31 (Option C, `gateways/gui-live-scan-facts-grid.md` §5.2). `ScanRunner.RunAsync` takes an optional caller-supplied `EphemeralFactStore` (CLI path unaffected, byte-identical `facts.json`); `EphemeralFactStore` gained a `lock`-based gate for concurrent read-while-write safety; `LiveScanViewModel` owns the store per scan and polls it every ~400ms via `DispatcherTimer`, bulk-replacing `ObservableCollection<Fact> LiveFacts`; new `DataGrid` in `LiveScanView.axaml` (module/sub-artifact/severity/key-fields, sortable by severity, reuses `SeverityTier.Map`, no backdrop-filter per UI.md's live-surface rule). Verified both functionally (direct `LiveScanViewModel` smoke test proving `LiveFacts` populates mid-scan) and visually (real running GUI, licensed scan, "Scan complete — 4 facts collected"). Gates: test-engineer (sonnet, found 2 real dispose-race gaps, added tests, 654/655) → code-reviewer (sonnet, found + fixed 1 blocking: `Shutdown()` wasn't cancelling `_cts` before disposing the store, orphaning the background scan task on window close) → security-auditor (sonnet, found + fixed 1 advisory: cross-scan stale-data race where a fast second `Start()` could let the prior scan's final background read clobber the new scan's grid; confirmed zero new target reads, zero footprint-log changes, no masking bypass, new `Avalonia.Controls.DataGrid` dep introduces no new advisories). Final: 654/655 (1 pre-existing unrelated flake). **Committed** (verified 2026-08-06 — in `git log`, no longer working-tree).
- [x] **#18 — Scan Templates (§13.1)** — BUILT + gate-cleared 2026-08-01, Option B (`gateways/scan-templates.md` §6.1). CLI backend: `TemplateResolver`/`ScanTemplate`, embedded 3-template catalog (`quick-triage`/`full-forensic-sweep`/`usb-device-focus`), `--template <id-or-path>` flag with skip+disclose degrade, `--case-number` chain-of-custody field threaded into `ScanMetadata`/report topbar. GUI (went through several user-driven redesign rounds, incl. an OUTRIDER-reference visual-mockup approval pass): Live Triage/Lab Mode is the wizard's first, sole mode decision (named template cards removed from the Template screen per user call — the catalog/`--template` flag still exists and is CLI-resolvable, just not surfaced as cards here); Module Selection is multi-select with tick-marks (no card-wide glow) and the 4 Lab-only opt-in flags gated to Lab mode; Live Scan screen is a single dominant genuinely-indeterminate circular spinner (artifact count centered — fixed a real bug where `RenderTransformOrigin="0.5,0.5"` was read as absolute pixels, not a fraction, causing a visible orbit; corrected to `"50%,50%"`) plus a collapsible plain-language "COLLECTING" activity readout. Fixed a real scan-time UI freeze: progress was posting a UI-thread dispatch per ITEM (~97k/scan) instead of per phase-transition, which beachballed the window and made the artifact counter keep climbing long after the scan (and its report) had actually finished — replaced with a coalesced ~400ms poll pulling `ProgressBroadcaster.Snapshot` + a new `EphemeralFactStore.GroupCounts()` SQL aggregate (never `.All()`) for live counts. Gates (deliberately lightweight per user call — this round is GUI/UX, not a new collector/analyzer): test-engineer (sonnet, 6 new tests on the 2 genuinely-testable pieces — `GroupCounts` + `caseNumber` threading — 660/661 full suite, 1 pre-existing unrelated flake) → code-reviewer (sonnet, found 1 blocking — "Start New Scan" was re-selecting the first catalog template instead of "custom", silently re-enabling 6 modules on a 2nd scan — + 1 moderate — `FinalHits` could read one poll-tick stale — both fixed). No security-auditor pass this round (GUI-only, no new target-read/footprint surface).

### Not-yet-gatewayed (no gateway review has even started)
- ❌ **CSAM / illicit-content detection** — permanently OUT OF SCOPE (user directive 2026-07-27). Not queued, don't build.
- Nothing else outstanding — #16/#17/#18 above cover what used to be listed here (scan templates, Critical Hits UI, GUI facts grid).

---

## Part B — Gateway #15 build detail (current work, kept in sync with `filesystem-system-artifacts.md` §7)

- [x] Phase 0 — Windows raw-volume/sector reader
- [x] Phase 1a — Windows Live: Prefetch, Amcache/Shimcache, USBSTOR/MountedDevices, Run-keys
- [x] Phase 1b — Windows Live rest: LNK/JumpLists, Scheduled Tasks
- [x] Phase 1c — Windows Lab: `$MFT` timeline, `$UsnJrnl`
- [ ] 🔴 Windows Lab — **EVTX** — explicitly deferred (no offline-mirrorable parser library; hand-rolling binary-XML judged too risky to do implicitly)
- [x] Phase 2a — macOS Live: persistence, knowledgeC/quarantine, TCC, recent/MRU, shell history, install/Gatekeeper
- [~] Phase 2b — macOS Lab: FSEvents — **CODE EXISTS, YIELDS ZERO FACTS ON A REAL MAC.** Two separate defects: (1) the collector read `/.fseventsd`, which does not exist on any Catalina+ Mac (store is on the Data volume, not firmlinked) — **fixed**, now `/System/Volumes/Data/.fseventsd`; (2) `FsEventsParser` accepts only the `1SLD`/`2SLD` page magics (`FsEventsParser.cs:49-50`) and the first page signature of every real file on the dev host is unrecognized → **174 files parsed to 0 records**. This is the exact bug class CLAUDE.md's Real-Host Verification Gate exists for: a green suite plus "degrade to empty" makes broken and legitimately-empty indistinguishable. Next step: run `dls-magic.sh` to identify the real page format. The Live-tier FSEvents amendment is BLOCKED on this.
- [ ] 🔴 macOS Lab — **Spotlight** — deferred (no official spec, fragile reverse-engineered format only)
- [ ] 🔴 macOS Lab — **Unified Logs** — deferred (chunked/compressed/cross-referenced, bigger lift than Spotlight)
- [x] Phase 3a — Linux Live: auth/logons, shell history, persistence, SSH, package history, recent/mount
- [x] Phase 3b — Linux Lab: journald (uncompressed-object path), syslog/messages, audit.log
- [ ] 🟡 journald — **compressed objects (XZ/LZ4/ZSTD)** not decoded — no offline codec available; disclosed/skipped, not guessed at
- [x] Licence bundle regenerated (all 6 module ids entitled)
- [x] **Gate 1/3 — test-engineer** — found 1 blocking (macOS Live undisclosed atime), fixed, verified
- [x] **Gate 2/3 — code-reviewer** — found 5 blocking + 5 medium + reuse duplication; all fixed; **re-verified ACCEPT** 2026-07-31
- [x] **Gate 3/3 — security-auditor** — found 3 blocking (host/target volume mixing, backwards disclosure logic, unmitigable CFB DoS) + 2 medium; all fixed; **re-verified ACCEPT** 2026-07-31. Final: 624/625.
- [x] Commit — done (`0745ea5` and predecessors)

### Gateway #15 deferred items (once gate-cleared, these fold into `DEFERRED-FEATURES.md`)
- [ ] 🔴 EVTX parsing (all of Security/System/Application event logs — logons, service installs, RDP, USB, PowerShell)
- [ ] 🔴 Spotlight parsing
- [ ] 🔴 Unified Logs parsing
- [ ] 🟡 journald compressed-object decode (XZ/LZ4/ZSTD)
- [ ] 🟡 macOS/Linux single-user-home scope — disclosed-only fix shipped (option b); full multi-profile enumeration (mirroring Windows' `RunKeysCollector`) still open
- [ ] 🟡 Windows Live collectors' directory ENUMERATION is host-rooted, not target-volume-rooted — fixed with a disclosure (security-auditor S1), but the deeper fix (raw `$MFT`-index-backed target-volume directory listing) was scoped out as materially larger
- [ ] 🟡 `WindowsHiveAccess`'s host-vs-target disclosure is a **drive-letter comparison** (security-auditor S2 fix) — correctly fixed the `--target C:` false-positive, but a target mounted as a *directory* on the same drive as the host still won't trigger the disclosure even though the read is host data; a real path-containment check is the upgrade path
- [ ] 🟡 `OpenMcdf` 2.3.0 stays pinned (3.1.4 confirmed NOT a drop-in — removed `CompoundFile`/`CFSUpdateMode`/`CFSConfiguration`) — the CFB infinite-loop DoS is mitigated with a 5s wall-clock watchdog, not eliminated by a version upgrade
- [ ] 🟡 macOS text-log regexes (`MacInstallLogCollector`, `MacShellHistoryCollector`) have a `matchTimeout` backstop but no per-line length cap (unlike the Linux tier's `LinuxTextLogReader`) — a giant single line relies on the timeout alone
- [ ] 🟡 `LnkParser`'s offset-clamping fix (M4) covers the two null-terminated STRING offsets only — `volumeIdOffset`/`netRelLinkOffset` (the two SUB-STRUCTURE offsets) are still whole-buffer-bounded, not `linkInfoSize`-bounded (low impact — no OOB/throw, just an accuracy gap; code-reviewer re-verify advisory 2)
- [ ] 🟡 `MacShellHistoryCollector`'s line cap (`.Take(MaxLinesPerFile)`) keeps the OLDEST lines with no truncation disclosure — same class of bug as the fixed M2, but pre-dates this fix round and was never in scope for it (code-reviewer re-verify advisory 3)
- [ ] 🟡 No regression test added for `LinuxTextLogReader`'s `TakeLast` (newest-lines) behavior specifically (code-reviewer re-verify advisory 3)
- [ ] 🟡 Legacy pre-modern Amcache numbered-field IDs beyond the 6 high-confidence ones
- [ ] 🟡 Login items / `*.sfl2` — NSKeyedArchiver, string-only recovery (no full keyed-archiver unpack)
- [ ] 🟡 `.DS_Store`, `recentitems.plist`, disk-arbitration log, Gatekeeper `SystemPolicy` DB — deferred/reduced (macOS)
- [ ] 🟡 GVFS metadata, legacy BerkeleyDB-format RPM db — deferred (Linux)
- [ ] 🟡 `LnkParser`'s `LinkTargetIDList` shell items not decoded (presence/size only)
- [ ] 🟡 Rotated log siblings (`.1`/`.gz`) not walked — current file only, across all OSes
- [ ] 🟡 `OpenMcdf` 2.3.0 carries 2 moderate NuGet advisories (NU1902) — flagged for security-auditor

---

## Part C — Deferred features in ALREADY-BUILT gateways (#1–#13)

Condensed from `DEFERRED-FEATURES.md` — read that file for the full reasoning behind any item. This
project's own rule: **nothing here is cancelled, all of it is queued** for a future feature-completion
pass after every gateway is reviewed.

### #1 — OS Artifacts / Metrics
- [ ] 🟡 macOS collection is CLI shell-out (`system_profiler`/`scutil`/`dscl`), not native IOKit/SystemConfiguration
- [ ] 🔴 Non-interactive Wi-Fi/keychain secret extraction (macOS keychain ACL forces a GUI prompt per item today) — **gateway-worthy**, own review needed
- [x] Windows raw-volume NTFS reader — built under #15 phase-0 (adoption into #1/#2/#3 collectors still pending)

### #2 — Browser Artifacts
- [ ] 🔴 Cookie/login/autofill decryption (Lab Mode) — DPAPI/Keychain/NSS `key4.db`
- [x] 🔴 Deleted history recovery from journal/WAL page images + in-DB free space — **BUILT 2026-08-11 (A7)**, Lab-Mode only, real-host verified (3 rows recovered). Incognito remains unrecoverable by construction and is disclosed as such; free-space DISK carving not wired in
- [ ] 🔴 Cache-object carving, LevelDB/Local-Storage deep parse, cross-artifact timeline correlation
- [ ] 🔴 SNSS session URL parsing (metadata-only today)
- [ ] 🟡 macOS/Linux uses read-only `FileStream`, not raw volume (atime touch logged, not prevented)

### #3 — File Category
- [~] 🟡 Lab-Mode depth: external catalog override/merge, wider roots, ~~wallet-file internals~~ **[x] BUILT 2026-08-07 (A3)**, bulk export
- [ ] 🟡 Windows `$MFT` fast-path enumeration (falls back to standard enumeration)
- [ ] 🟡 Elevated all-users home discovery via directory enumeration, not the OS user list

### #4 — Keyword Hits + Hash Matching
- [ ] 🔴 True NSRL-scale USB-file-backed mmap hashset (no full materialization)
- [ ] 🔴 In-process YARA (`libyara`) — shipped tier is a CLI shell-out
- [ ] 🔴 `--hash-all` sizeless-hash-all flag
- [ ] 🟡 Hostile `\n`-in-filename YARA finding-path allowlist
- [ ] 🟡 Per-pattern ReDoS circuit breaker (aggregate timeout across a regex list)
- [ ] 🟡 `--` end-of-options CLI guard

### #5 — Encryption / FDE Detection
- [ ] 🔴 Chi-squared second-discriminator High-promotion (Lab Mode)
- [ ] 🔴 macOS raw `/dev/rdiskN` resolution
- [ ] 🟡 RAR/7z encrypted-bit decoding (ZIP only today)
- ⚫ Non-Windows `--bitlocker-recovery-key` (inert by design)
- ➖ Decryption/cracking, FVEK carving from RAM, VeraCrypt hidden-volume confirmation — **permanent hard boundary, not queued**

### #6 — Live System Artifacts & IoC Radar
- [ ] 🟡 macOS live collection is CLI-based (`lsof`/`ps`/`arp`), not libproc P/Invoke
- [ ] 🟡 Windows: process cmdline/owning-user unpopulated; sockets IPv4-only
- ⚫ Screenshot inert on Windows & Linux
- ✅ `--active-network-sweep` implemented (A8, 2026-08-12) — §6 Q2 opt-in active subnet discovery, real-host verified, three gates run
- [ ] 🟡 macOS login-items persistence unenumerated (NSKeyedArchiver)
- [ ] 🟡 Linux `USER_HZ=100` assumed, not read from system
- ➖ Live process-memory scanning, deep malware classification/sandboxing — **permanent hard boundary**

### #7 — Per-OS RAM Acquisition
- [x] Vendored acquirer binaries (AVML 7.5 MB / WinPmem 5.3 MB) embedded + SHA-256s match the signed manifest — verified 2026-08-05
- [x] AVML positional-output vs. stdout-streaming reconciliation — `avml [--compress] <dest>` / `winpmem --format raw -o <dest>`, runner hashes the persisted file (`MemoryAcquirerRunner.cs:225`)
- [x] Authoritative per-OS RAM-size probe (`hw.memsize`/`/proc/meminfo`/`GlobalMemoryStatusEx`) — A6, 2026-08-10; `RamCapacityCheck.ProbePhysicalRam()`, source disclosed in the footprint + `physical_ram_source`. Real-host verified on macOS (8,589,934,592 B, byte-exact vs `sysctl -n hw.memsize`)
- [ ] 🔴 LiME `.ko` module-load fallback (Linux)
- [ ] 🔴 Windows `MiniDumpWriteDump` degraded consolation (no selective-process minidump)
- [ ] 🔴 AFF4 + Microsoft crash-dump `.dmp` output formats
- [ ] 🔴 Dump parsing (Volatility-style) + live process-memory scanning — Lab-Mode/future gateway
- [ ] 🔴 macOS physical RAM image — Apple Silicon: near-permanent boundary (SIP/Secure Boot)
- [x] Report capture-manifest download link in report.html — built `2999911`, first render-verified 2026-08-10 (A6): href resolves to the sibling image (200, exact bytes), no page errors
- [ ] 🟡 FAT32 4GB single-file limit not pre-checked
- [ ] 🟡 GB-scale plausibility floor on capture size
- [ ] 🟡 `relativeHref` `..`-segment guard (defensive-only, not attacker-reachable today)
- [ ] 🟡 `SeDebugPrivilege` not enabled for lsass minidump
- [ ] 🟡 Real Linux/Windows capture unverified on-host (x64-only binaries; ARM64 Linux needs separate binary)
- [ ] 🟡 Concrete driver-load/unload footprint fields not wired (prose disclosure only)
- [ ] 🟡 tmpfs fallback misses `noexec` non-FAT media
- [ ] 🟡 `--output`-must-be-external operator note not documented

### #8 — Licensing (§15)
- [ ] 🟡 Win/Linux controller-serial readers unverified on real hardware (dev host is macOS-arm64)
- [ ] 🟡 macOS mount→controller-serial mapping approximate for internal APFS
- [ ] 🟡 Fingerprint cached at launch, entitlement re-decrypted per dispatch (perf ceiling, documented)
- ⚫ In-process self-hash (Q3) not implemented — OS code-signing is primary tamper layer
- [ ] 🔴 §17 packaging homework: real Ed25519 keypair on offline signing station, Authenticode/codesign, key-rotation path — **now enforced by the release guard**, so this can no longer be forgotten silently
- [x] Release guard — `Directory.Build.targets` → `ForenSightReleaseAnchorGuard` aborts `publish -c Release` on any dev placeholder; `ReleaseAnchorGuardPinTests` guards the pins against drift (2026-08-06)
- [x] ✅ GUI scan-launch gate enforced; polished refusal banner + in-wizard licence picker — **DONE 2026-08-07 (A5)**, real-host verified (missing / non-default-path valid / expired)
- [ ] 🟡 Valid licence + zero-entitlement tier reports as a plain empty scan (should report distinctly)
- ❌ CSAM (§7) — out of scope, latent gate placeholder kept harmless

### #9 — Document + OCR Content Extraction
- [x] No deferrals recorded — full v1 build, no known ceilings

### #10 — Persistent Content Search Index
- [x] Built + committed; no open deferrals tracked here (check `content-search-index.md` if any surface later)

### #11 — Deleted-File Recovery
- [x] APFS deleted-file recovery on FileVault-encrypted volumes — snapshot mount-and-diff tier, committed 2026-08-06. **Requires external `--output` media** (refuses when `--output` shares an APFS container with `--target`)
- [x] Folder `--target` → device resolve — `MacDeletedCollector.ResolveTargetAsync` resolves a directory via `stat -f %Sd` → `diskutil info` (the firmlink-correct route; the old walk-up landed on the System volume)
- [ ] 🟡 Multi-level APFS B-tree descent (single-leaf trees only today — under-reports on large volumes)
- [ ] 🟡 MFT/ext4-inode parser OOB hardening on hostile structures (contained by catch+disclosure today)
- [ ] 🔴 Windows `$UsnJrnl` + HFS+ deleted-file tiers (note: `$UsnJrnl` itself now built under #15 phase-1c, but not wired back into #11's deleted-file recovery)

### #12 — Unallocated-Space Carving (Lab)
- [x] ✅ **Streaming raw-device carve — BUILT 2026-08-07** (real-host: 3 GiB image, 4/4 objects byte-exact incl. one past the old 2 GB cap)
- [x] ✅ **Allocation-map free-space-only scan — BUILT 2026-08-07**, opt-in `--carve-free-space-only`. FAT16/FAT32/exFAT, bare or MBR. Fails OPEN to a full scan + disclosure on any unreadable map (real-host: FAT32 + exFAT volumes with genuinely deleted files; allocated file correctly skipped). GPT/NTFS/ext4/APFS deferred
- [x] ✅ **Fragmentation-aware (bifragment) carve — BUILT 2026-08-07** for CRC-bearing formats only (PNG). Join must be confirmed by the format's own CRC-32; checksum-less formats are deliberately never stitched (fabrication refusal). Real-host: fragmented+deleted PNG on FAT32, fragments 22 MB apart, recovered byte-exact
- [x] ✅ **Per-format structure walkers — BUILT 2026-08-07** (`FormatStructure`): PNG chunk chain + CRC-32, JPEG marker chain. Replaced the `len >= N` stub validators, so false-positive headers no longer swallow real files
- [ ] 🔴 Three-or-more-fragment reassembly, structure walkers for the remaining formats, PhotoRec-scale signatures
- [ ] 🟡 Headerless-format over-carve tightening (bounded by caps today)

### #13 — Filter Search (Live Triage)
- [x] ⚫ Smart filter not wired into the Avalonia GUI — **SKIPPED by user decision 2026-08-07 (A4)**. Not "prerequisite now built" (that claim was stale) — Gateway #17's live facts grid was removed by #18 for a scan-freeze fix and replaced with an aggregate readout with no per-row surface. Report already covers the need.
- [ ] 🟡 Smart-match thesaurus recall bounded by the curated `thesaurus.json` map (~24 concept groups)
- [ ] 🟡 CLI `filter` output uncapped + unmasked (report caps at 500; CLI doesn't)

### Report / GUI cross-cutting (not tied to one gateway)
- [x] **A1 render bug — FIXED** under #16: `theme.js:165 severityTier()` resolves the real `Fact.Severity` 4-tier enum (Classification only as a fallback for collector-only facts), and `data.js:238 severityMixCounts` buckets through it. One helper, three call sites (facts-table / filter-search / critical-hits)
- [ ] 🟡 `SENSITIVE_KEY_PATTERN` masks only "password"-shaped keys (misses pin/token/credential/plurals)
- [ ] 🟡 Partial-run "N of M collectors completed" disclosure needs a distinct flag, not just footprint text
- [x] Report freeze at ~18k+ facts — FIXED (`0c23ccf`): `lazy-views.js` registers a builder per non-default view, router builds on demand, idle time drains the rest, `beforeprint` flushes so print-completeness still holds
- [x] `router.js` malformed-hash crash — guarded: `decodeURIComponent` in a try/catch falling back to the default view (`router.js:20-28`)
- [ ] 🟡 Detail-row DOM is still eager *within* a view once that view is built (`facts-table.js:314-325` builds every row + its hidden detail row) — only the cross-view cost was removed
- [ ] 🟡 Date-filter UTC/local skew — still open

### Provisioning / packaging (§17 — not a code round yet)
- [ ] 🔴 Bundled offline sidecar DBs (NSRL, abuse.ch, keyword lists, YARA rules, OUI table, per-OS `yara` binary) — none embedded yet
- [ ] 🔴 Release-packaging gate: verify NativeAOT single-file publish extracts no native libs to target temp
- [x] **Licensing release-guard — BUILT 2026-08-06.** `Directory.Build.targets` → `ForenSightReleaseAnchorGuard`, hooked `BeforeTargets="PrepareForPublish"` (not `Publish` — that fires after `CopyFilesToPublishDirectory` and leaves the binary on disk). SHA-256s all four anchors against pinned dev hashes; `error FSG8001` and nothing written to `-o`. Debug publish and plain `build -c Release` unaffected. Ceiling: denylist of the *committed* dev hashes, so a locally regenerated dev key swapped into `Resources/` still slips through

---

## Part D — Open blockers on the #11 FileVault mount tier (added 2026-08-06)

The mount tier itself is sound and committed. These are the items the 2026-08-06 session flagged;
read against committed code, **not** re-run against the hostile matrix — re-verify before closing.

- [ ] 🔴 **B1 — the RAW tier can still fabricate.** `live.Count == 0` (`MacDeletedCollector.cs:293,481`) is not the only fabricating condition: `ParseBTreeLeafEntries` silently drops out-of-bounds entries, those inodes all resolve to path `"/"`, and the dictionary overwrite collapses N losses into 1 — so the guard passes and every unmatched snapshot path is emitted `recoverable=true`. Reachable innocently (a truncated `dd` image; `ReadAt` zero-pads short reads) as well as adversarially. **User-approved fix (2026-08-06): prove-completeness-or-refuse** — run the diff ONLY when the live tree is provably complete. Not a fifth guard. **Not present in committed code.**
- [ ] 🔴 **B2 — a symlinked `--output` defeats the F7 container check.** F7 (`:121-129`) resolves `--output`'s container via `stat -f %Sd`, which is lstat, and `Path.GetFullPath` does not resolve links — so a symlinked `--output` pointing into the target volume passes the check and creates a directory **on the seized disk**. Also fails OPEN when resolution fails. **No link-resolution found in committed code.**
- [ ] 🟡 **B3 — unmount resilience.** Root-caused as *not our handle* (lsof = 0 at every exit path; likely Spotlight — `nobrowse` is Finder-visibility only, not an indexing exclusion). Single `umount` attempt, no retry, no `diskutil unmount force` fallback. **Partially addressed:** the recovery text now names `diskutil unmount force` (`:971`, `:1022`) instead of recommending only the command that just failed — but the retry itself is still not implemented.
- [ ] 🟡 **Operator hazard, undocumented:** a surviving mount inside `report/` means the operator's `zip -r`/drag-copy of the report folder silently pulls in the ENTIRE target volume. Belongs in the CLI help + operator docs.
- [ ] 🟡 **The mount tier REQUIRES external `--output` media** — on a Mac everything internal is one APFS container, so an internal `--output` genuinely would write to the target volume. Also belongs in CLI help.
