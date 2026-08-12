# BACKLOG — the single ledger

**This file replaces `DEFERRED-FEATURES.md`, `DEFERRED-FEATURE-MATRIX.md` and `GATEWAY-TRACKER.md`**
(merged 2026-08-12). Those three were one ledger in three views and drifted whenever one was edited
alone. There is now one row per item, here.

Two companion files, and nothing else:

| File | What it is |
|---|---|
| **`WHATS-LEFT.md`** | The same list in plain English, one short line per item. For reading, not for working. |
| **`CAPABILITY-GAPS.md`** | The **evidence archive** — real-host verification records and defect write-ups for work already done (A1–A13, P0–P3 reasoning). Not a status file. |

---

## Counts

| | Count |
|---|---|
| Gateways approved + built | **17 of 18** (#14 drafted, awaiting approval) |
| Tracked items **built + verified** | **22** |
| Tracked items **closed by decision** (built nothing, deliberately) | **1** |
| Tracked items **open** | **100** |
| Permanent boundaries (never build) | **5** |

Open items by priority:

| Priority | Count | Meaning |
|---|---|---|
| 🔥 Critical | **7** | Ships broken, or blocks a headline claim. Do first. |
| 🟠 High | **23** | A real capability a tier-1 tool has and we don't. |
| 🟡 Medium | **43** | Depth, hardening, native-read work. |
| 🔵 Low | **27** | Polish, defensive-only, convenience. |

3 of the 7 🔥 are **PARKED by user directive (2026-08-07)** — do not start without an explicit
go-ahead: FSEvents parser (#15-1), FileVault RAW fabrication B1/B2 (#11-1, #11-2), plus NSRL at
scale (#4-1, 🟠). 2 more 🔥 are **not coding work**: real signing keys and shipping the databases are
provisioning/signing-station tasks.

---

## How to use this file

- **Tick `[ ]` → `[x]` in the same commit that ships the item.** Then update the matching line in
  `WHATS-LEFT.md`, and append the real-host verification record to `CAPABILITY-GAPS.md`.
- **A row is only ticked after the Real-Host Verification Gate is satisfied** (CLAUDE.md), *or* the
  row itself records what could not be verified and why. **Never tick on green tests alone** — this
  codebase's degrade-to-empty rule makes a broken collector and a legitimately-empty one
  indistinguishable to a test suite.
- **Verify a row against current source before planning work against it.** This ledger has drifted
  in both directions: rows sat at "missing" after being built (#7's acquirers), and one sat at
  "built" while returning zero facts on every real Mac (FSEvents). That second kind is the dangerous
  one.
- **`⛔` = parked**, `⚠️` = cannot be real-host verified on this macOS dev machine, `➖` = permanent
  boundary, do not build.

### Priority scale

🔥 Critical · 🟠 High · 🟡 Medium · 🔵 Low · ➖ Boundary

---

# OPEN ITEMS

## Gateway #1 — OS Artifacts / Metrics

- [ ] 🟠 **#1-1 Adopt the raw volume reader.** `WindowsRawVolumeReader` was built under #15 phase-0 and has **zero callers**. Wire Browser Data and File Category to it so they stop using the disclosed standard-API `atime` fallback. ⚠️ Windows-only.
- [ ] 🟠 **#1-2 macOS keychain secret parse.** `security find-generic-password` is forced interactive by the keychain ACL even as root — 63 networks → 63 GUI prompts → 0 passwords recovered (measured 2026-07-29). Fix is the chainbreaker technique: read `/var/db/SystemKey`, parse `/Library/Keychains/System.keychain` directly. **Needs its own Gateway Review** — new secret-extraction surface.
- [ ] 🟡 **#1-3 Native macOS reads.** Replace `system_profiler`/`scutil`/`dscl` arg-array shell-outs with IOKit / SystemConfiguration. Removes N child-process footprint entries per scan.

## Gateway #2 — Browser Artifacts

- [ ] 🟠 **#2-1 Password / cookie / autofill decryption.** Lab-gated DPAPI (`Local State` AES key), macOS Keychain, Firefox NSS `key4.db`. Today only presence/absence is recorded. **Needs its own Gateway Review** — same weight class as #1-2.
- [ ] 🟡 **#2-2 Deep browser parse.** Cache-object carving, LevelDB / Local Storage, cross-artifact timeline correlation.
- [ ] 🟡 **#2-3 Unix raw reads.** No Unix raw-volume machinery exists; acquisition uses read-only `FileStream` and accepts a logged `atime` touch on `strictatime` mounts.
- [ ] 🔵 **#2-4 SNSS session URLs.** Which tabs were open, not just that a session file exists. Metadata-only today.

## Gateway #3 — File Category

- [ ] 🟡 **#3-1 Catalog override + wider roots + bulk export.** External catalog file merging over the embedded one. (A3 shipped only the wallet half of this row.)
- [ ] 🟡 **#3-2 `$MFT` fast-path enumeration.** Adopts #1-1's reader instead of standard directory enumeration. ⚠️ Windows-only.
- [ ] 🔵 **#3-3 Real user list.** Read the OS user list instead of enumerating home directories (`ponytail:` upgrade path already marked in code).

## Gateway #4 — Keyword Hits + Hash Matching

- [ ] 🟠 ⛔ **#4-1 NSRL known-good at scale.** RDS 2026.06.1 Modern Minimal = **72,877,109 distinct SHA-256**, published only as multi-GB SQLite. `HashsetLoader` caps at 5M entries / 256 MB and materialises everything in RAM — **14× over budget**, and no SQLite reader. Needs an mmap-backed store + a SQLite→sorted-hash extractor. Blocks §17 "ship the databases" from ever completing. FTK/X-Ways/Autopsy/EnCase all use an indexed on-disk format; none load NSRL into RAM. **PARKED.**
- [ ] 🟡 **#4-2 In-process YARA.** Link `libyara`, call `yr_rules_scan_mem` on already-in-memory bytes. Today's CLI shell-out re-opens every candidate by path — one extra promoted read each. **Needs a gateway amendment.**
- [ ] 🟡 **#4-3 Regex time budget.** Aggregate ReDoS circuit breaker. `MatchTimeout` bounds one call, not `N × timeout` across a whole list.
- [ ] 🔵 **#4-4 `--hash-all` flag** with a scope cap, for when the hashset carries no sizes.
- [ ] 🔵 **#4-5 YARA path allowlist** — `\n`-in-filename spoofing in YARA finding paths.
- [ ] 🔵 **#4-6 `--` end-of-options guard** so a filename starting with `-` isn't read as a flag.

## Gateway #5 — Encryption / FDE Detection

- [ ] 🟡 **#5-1 Chi-squared promotion.** Second discriminator to promote entropy hits Medium → High. VeraCrypt-style hits stay "heuristic — not confirmable" today.
- [ ] 🟡 **#5-2 macOS raw device.** Resolve a mount to `/dev/rdiskN` and read the FDE header directly. `fdesetup`/`diskutil` queries are the only macOS FDE signal today.
- [ ] 🔵 **#5-3 RAR/7z encryption bit.** Only ZIP's is decoded; RAR/7z rely on magic-suppression to avoid entropy false positives.

## Gateway #6 — Live System Artifacts & IoC Radar

- [ ] 🟠 **#6-1 Windows process detail.** Command line + owning user are unpopulated; socket tables are IPv4-only. ⚠️ Windows-only.
- [ ] 🟠 **#6-2 ARP collector reports broadcast + multicast as "connected devices".** On this host `172.20.10.15` (subnet broadcast), `255.255.255.255` and `224.0.0.251` (mDNS) all appear as devices with MAC `ff:ff:ff:ff:ff:ff`, inflating the device count in **every report the tool has ever produced**. Pre-dates A8; surfaced by the A8 review, confirmed by the audit. *(was C11)*
- [ ] 🟡 **#6-3 Windows/Linux screenshot.** Only macOS captures. The other two accept the flag and disclose it as inert.
- [ ] 🟡 **#6-4 macOS native live reads.** libproc P/Invoke instead of `lsof`/`ps`/`arp` shell-outs (struct-layout risk is why it was deferred).
- [ ] 🔵 **#6-5 macOS login items** — NSKeyedArchiver-encoded entries not parsed.
- [ ] 🔵 **#6-6 Linux `USER_HZ`** read from the system instead of assuming 100.

## Gateway #7 — Per-OS RAM Acquisition

> The whole capture pipeline is built. Its real-run leg has **never executed successfully** — neither
> embedded x64 binary execs on this macOS-arm64 host.

- [ ] 🟠 **#7-1 Driver footprint fields.** Structured service name, driver load **and unload** timestamps, `HKLM\...\Services` / `/proc/modules` delta, post-capture "driver unloaded" entry. Only the load side is disclosed today, in prose. The gateway promises these as court-defensible. ⚠️ Win/Linux-only. *(was C3)*
- [ ] 🟠 **#7-2 RAM manifest reports the examiner's host in Lab Mode.** `RamAcquisitionModule` gates on `SupportedOs` + `CaptureRamOptIn` only, ignoring `LabMode`/`TargetPath`, so `--capture-ram --lab` against a mounted image puts the **workstation's** RAM size in a report about the seized device. **Same root cause as core-2** — fix once, in the registry/context layer. *(was C6)*
- [ ] 🟡 **#7-3 LiME `.ko` fallback** for when AVML's `/proc/kcore` → `/dev/crash` → `/dev/mem` are all restricted. Per-kernel-build burden is why it was deferred.
- [ ] 🟡 **#7-4 Windows minidump.** Real selective-process `MiniDumpWriteDump` on the HVCI/VBS driver-block path. Today it emits a degraded fact and no dump.
- [ ] 🟡 **#7-5 Dump analysis.** Volatility-style parsing. v1 is capture-only; analysis is a future gateway.
- [ ] 🟡 **#7-6 ARM64 Linux acquirer.** Embedded binaries are x64-only; needs an aarch64 AVML.
- [ ] 🟡 **#7-7 Real Win/Linux capture unverified on-host.** Extract-then-fail-to-exec degrades honestly, but no successful physical capture has ever run. §17 hardware task. ⚠️
- [ ] 🔵 **#7-8 AFF4 / `.dmp` output formats.** Raw `.mem` (Win) and LiME (Linux) only.
- [ ] 🔵 **#7-9 FAT32 4 GB pre-check** — capacity check verifies free *space*, not max **file** size.
- [ ] 🔵 **#7-10 GB-scale plausibility floor** on capture size. Only a hard 0-byte floor ships.
- [ ] 🔵 **#7-11 `SeDebugPrivilege`** enabled before `MiniDumpWriteDump` — admins have it present but disabled, so lsass dumps silently no-op.
- [ ] 🔵 **#7-12 `relativeHref` `..` guard** in `ram-manifest.js`. Defensive only — not attacker-reachable (tool-generated filenames).
- [ ] 🔵 **#7-13 `noexec` detection.** Only FAT-formatted media diverts to `/dev/shm`; an ext4/exFAT `noexec` USB degrades cleanly but isn't detected.
- [ ] 🔵 **#7-14 `--output` must be external** — operator note. For this module a mis-pointed `--output` means extracting + `chmod +x`-ing + executing an acquirer **on the target's own disk**.

## Gateway #8 — Licensing

- [ ] 🔥 **#8-1 Real signing keys.** Generate the real Ed25519 keypair + content key + fingerprint salt on an **offline signing station**; swap the committed dev placeholders (`license-pubkey.bin`, `entitlements.bin`, `forensight-acquirers.manifest(.sig)`); define key rotation; apply Authenticode + macOS codesign/notarization. **Cannot be done in this repo by design.** Now *enforced* by the release guard (`error FSG8001`), so it can't be forgotten silently. **Not coding work.**
- [ ] 🟠 **#8-2 Win/Linux controller-serial readers unverified.** `SerialReaderWindows` (WMI `Win32_DiskDrive.SerialNumber`) and `SerialReaderLinux` (`/sys/block/<disk>/device/serial`) are **parser-tested against fixtures only** — never run on real hardware. They degrade cleanly on the wrong OS. Pure verification task, no code to write. ⚠️ *(was C4)*
- [ ] 🟡 **#8-3 Exact cross-bus serial mapping.** Internal APFS resolves to a synthesised container disk matching no physical `bsd_name` and falls back (disclosed) to the host's sole storage serial. USB whole-disk maps exactly.
- [ ] 🟡 **#8-4 Zero-entitlement licence reports as a plain empty scan.** A valid licence with a tier the entitlement table doesn't list resolves to zero modules and completes as ordinary success. Fails closed (nothing leaks) but should report distinctly.
- [ ] 🔵 **#8-5 In-process self-hash.** Signature-region-excluding self-hash at launch. OS code-signing is the primary tamper layer; this is documented defence-in-depth.

## Gateway #11 — Deleted-File Recovery

- [ ] 🔥 ⛔ **#11-1 RAW tier can fabricate deletions (B1).** `live.Count == 0` (`MacDeletedCollector.cs:293,481`) is not the only fabricating condition: `ParseBTreeLeafEntries` silently drops out-of-bounds entries, those inodes all resolve to path `"/"`, and the dictionary overwrite collapses N losses into 1 — so the guard passes and every unmatched snapshot path is emitted `recoverable=true`. Reachable **innocently** (a truncated `dd` image; `ReadAt` zero-pads short reads). **User-approved fix: prove-completeness-or-refuse** — run the diff only when the live tree is provably complete. Not a fifth guard. **PARKED.**
- [ ] 🔥 ⛔ **#11-2 Symlinked `--output` defeats the container check (B2).** F7 (`:121-129`) resolves `--output`'s container with `stat -f %Sd`, which is **lstat**, and `Path.GetFullPath` doesn't resolve links — so a symlinked `--output` into the target volume passes and **creates a directory on the seized disk**. Also fails OPEN when resolution fails. **PARKED.**
- [ ] 🔥 **#11-3 QuickLook thumbnails.** Parse the per-user QuickLook cache (`index.sqlite` + `thumbnails.data`) and flag entries whose source path no longer exists. **The highest-yield deleted-file evidence on a Mac with no snapshots** — needs no snapshot, no mount, no target mutation. Spec drafted (`gateways/deleted-file-recovery-quicklook-thumbnails.md`) as a #11 feature, not its own gateway.
- [ ] 🟠 **#11-4 Multi-level APFS B-tree descent.** Single-leaf trees resolve today; large real volumes under-report (disclosed).
- [ ] 🟡 **#11-5 `$UsnJrnl` + HFS+ tiers.** `$UsnJrnl` itself is built under #15 phase-1c but **not wired back** into deleted-file recovery. ⚠️ Windows-only for the UsnJrnl half.
- [ ] 🟡 **#11-6 Parser OOB hardening** in the MFT / ext4-inode parsers against hostile on-disk structures. Contained today by the per-collector catch + footprint disclosure.
- [ ] 🟡 **#11-7 Unmount resilience (B3).** Single `umount` attempt, no retry, no `diskutil unmount force` fallback. Root-caused as *not our handle* (lsof = 0 at every exit; likely Spotlight — `nobrowse` is Finder-visibility only, not an indexing exclusion). Recovery text now *names* the force command; the retry itself is still unimplemented.
- [ ] 🔵 **#11-8 Two operator hazards, undocumented.** (a) A surviving mount inside `report/` means a `zip -r` of the report folder silently pulls in the **entire target volume**. (b) The mount tier **requires external `--output` media** — on a Mac everything internal is one APFS container. Both belong in CLI `--help` + operator docs.

## Gateway #12 — Unallocated-Space Carving (Lab)

- [ ] 🟡 **#12-1 Carving depth, remaining third.** Three-or-more-fragment reassembly; structure walkers for the formats that lack one (only PNG + JPEG have one); a PhotoRec-scale signature set.
- [ ] 🔵 **#12-2 Headerless over-carve tightening.** Signatures with no footer/length carve to the max window, bounded by the 5 GB / max-files caps and disclosed.

## Gateway #13 — Filter Search

- [ ] 🔵 **#13-1 Thesaurus recall.** Extend `thesaurus.json` (~24 DFIR concept groups) as new modules add vocabulary. Data-only, no code change. Deliberately curated, not an embedding model.
- [ ] 🔵 **#13-2 CLI filter limits.** `--limit` / `--json` on the `filter` verb; report caps at 500 rows, CLI doesn't.

## Gateway #14 — Encrypted-Content Sweep  ⟵ the only ungated gateway

> **Review is DRAFTED (`gateways/encrypted-content-sweep.md`) and awaiting your approve/modify.**
> No code may be written until then (Planning.md §0.1).

- [ ] 🟠 **#14-1 Sweep any folder.** Today's triage rides the **catalog-driven** file-category walk, so it only looks in known high-value dirs and removable volumes. Verified: encrypted files in `/tmp` were invisible. Needs arbitrary-`--target` reach.
- [ ] 🟠 **#14-2 Small encrypted files.** Archive-bit and entropy body-reads are gated to files **≥ 5 MB**, so a 200 KB encrypted ZIP, a GPG'd document or an encrypted Office/PDF slips straight through.

## Gateway #15 — OS Filesystem & System Artifacts

- [ ] 🔥 ⛔ **#15-1 FSEvents parses ZERO records on any modern Mac.** Measured on the real host 2026-08-06: **174 log files read → 0 facts.** The path bug (`/.fseventsd`, which exists on no Catalina+ Mac) is fixed; the parser is not — `FsEventsParser.cs:49-50` accepts only `1SLD`/`2SLD` page magics and the first page signature of every real file is unrecognized, a case `:115` already anticipated as "a future DLS3+ format". **Everything FSEvents-related is blocked on this.** Next step: run `dls-magic.sh` against the real store to identify the format. **Do not guess it.** This is the Real-Host Verification Gate's founding case. **PARKED.**
- [ ] 🔥 **#15-2 Audit every remaining hardcoded root-level macOS path.** `.Spotlight-V100` and `.DocumentRevisions-V100` are both confirmed **MISSING at `/`** and present on the Data volume — same firmlink class as the FSEvents path bug — and have **not** been swept. Also verified: `DriveInfo.GetDrives()` on macOS omits `/System/Volumes/Data` *and* reports an unmounted `/Volumes/Macintosh HD` — never enumerate macOS volumes through it.
- [ ] 🟠 **#15-3 FSEvents as deleted-file evidence.** The parser already decodes `Removed` (0x02) / `Renamed` (0x08) — macOS's own log of deletions **with paths, needing no snapshot** — but it runs only in `MacArtifactsLabModule` and emits `event_flags_raw: 0x00000002` into a generic artifact list. Mostly re-wiring. **Blocked on #15-1.**
- [ ] 🟠 **#15-4 EVTX (Windows event logs).** Logons, service installs, RDP, USB insertions, PowerShell. The single largest *missing evidence source* — every tier-1 tool reads it and we can't see it at all. Deferred because no offline-mirrorable parser library exists and hand-rolling binary XML was judged too risky to fold into #15 implicitly. **Likely wants its own Gateway Review.** ⚠️ Windows-only.
- [ ] 🟡 **#15-5 Spotlight metadata parser.** No official spec — fragile reverse-engineered format only.
- [ ] 🟡 **#15-6 macOS unified logs.** Chunked, compressed, cross-referenced — a bigger lift than Spotlight.
- [ ] 🟡 **#15-7 journald compressed objects.** XZ/LZ4/ZSTD decode. No offline codec available, so compressed objects are disclosed and skipped, never guessed at.
- [ ] 🟡 **#15-8 Multi-profile home enumeration on macOS/Linux.** Disclosed-only fix shipped; full enumeration (mirroring Windows' `RunKeysCollector`) still open.
- [ ] 🟡 **#15-9 Windows Live collectors enumerate host-rooted, not target-volume-rooted.** Fixed with a disclosure (audit S1); the deeper fix is raw `$MFT`-index-backed target-volume directory listing. ⚠️
- [ ] 🟡 **#15-10 `WindowsHiveAccess` host-vs-target check is a drive-letter comparison** (audit S2). Correctly fixed the `--target C:` false positive, but a target mounted as a *directory* on the host's drive still won't trigger the disclosure. Needs a real path-containment check. ⚠️
- [ ] 🟡 **#15-11 `OpenMcdf` 2.3.0 pinned** with 2 moderate NuGet advisories (NU1902), parsing untrusted OLE compound files from seized media. 3.1.4 confirmed **not** a drop-in (removed `CompoundFile`/`CFSUpdateMode`/`CFSConfiguration`). The CFB infinite-loop DoS is mitigated by a 5s watchdog, not eliminated.
- [ ] 🟡 **#15-12 macOS text-log regexes have no per-line length cap.** `MacInstallLogCollector` / `MacShellHistoryCollector` have a `matchTimeout` backstop only, unlike the Linux tier's `LinuxTextLogReader`.
- [ ] 🟡 **#15-13 `LnkParser` sub-structure offsets are whole-buffer-bounded**, not `linkInfoSize`-bounded (`volumeIdOffset`/`netRelLinkOffset`). The M4 clamping fix covered the two null-terminated STRING offsets only. No OOB/throw — an accuracy gap.
- [ ] 🟡 **#15-14 `MacShellHistoryCollector` keeps the OLDEST lines** (`.Take(MaxLinesPerFile)`) with **no truncation disclosure** — same class as the fixed M2, pre-dates that round.
- [ ] 🔵 **#15-15 No regression test for `LinuxTextLogReader`'s `TakeLast`** (newest-lines) behaviour.
- [ ] 🔵 **#15-16 Legacy pre-modern Amcache numbered-field IDs** beyond the 6 high-confidence ones.
- [ ] 🔵 **#15-17 Login items / `*.sfl2`** — string-only recovery today, no full NSKeyedArchiver unpack.
- [ ] 🔵 **#15-18 `.DS_Store`, `recentitems.plist`, disk-arbitration log, Gatekeeper `SystemPolicy` DB** — deferred/reduced (macOS).
- [ ] 🔵 **#15-19 GVFS metadata + legacy BerkeleyDB-format RPM db** — deferred (Linux).
- [ ] 🔵 **#15-20 `LnkParser` `LinkTargetIDList` shell items** not decoded (presence/size only).
- [ ] 🔵 **#15-21 Rotated log siblings (`.1`/`.gz`) not walked** — current file only, all OSes.

## OUTRIDER parity gaps (A9–A13)

> Found 2026-08-07 by reading a real Magnet OUTRIDER 4.2.0 report (live Win10 host; the file is
> gitignored, it holds real PII). A8 shipped 2026-08-12. **These are the active build list.**

- [ ] 🟠 **A9 EXIF Make / Model / OwnerName** on image hits — device attribution. `exif` appears **nowhere** in our source. SixLabors.ImageSharp 2.1.11 is already referenced (Core + Modules) and exposes `ExifProfile` — no new dependency. Gateway #3/#16.
- [ ] 🟠 **A10 LNK target "Deleted/Moved?" flag.** We parse `target_path` but never test whether the target still exists. OUTRIDER prints it as a column. Gateway #15. ⚠️ Windows-only.
- [ ] 🟠 **A11 Scan-settings table in the report.** OUTRIDER prints all 26 toggles. Answers *"what did you NOT look for?"*, which the footprint log does not.
- [ ] 🟠 **A12 Scan-stat header** — paths scanned / analyzed / elapsed. Their real run: 1,014,900 paths in 0:11:11 (~1,500/sec) — our perf target, now a real number.
- [ ] 🟠 **A13a Whole-word keyword toggle.** Gateway #4.
- [ ] 🟡 **A13b ZIP first-tier filename scan** — read the central directory's filenames without extracting. Gateway #3.
- [ ] 🟡 **A13c Wi-Fi currently-visible networks** (not just saved ones). Gateway #6.
- [ ] 🟡 **A13d Firewall configuration.** Gateway #6.
- [ ] 🟡 **A13e Windows services list.** Gateway #6. ⚠️ Windows-only.

## Report & Desktop GUI (cross-cutting)

- [ ] 🟠 **rpt-1 Secret-key masking is too narrow.** `SENSITIVE_KEY_PATTERN` masks only "password"-shaped keys — `pin`, `token`, `credential`, `ssh_keys` (and plurals) don't mask. On-screen masks nothing by locked product policy, so this affects **CSV/JSON export only**.
- [ ] 🟡 **rpt-2 Partial-run disclosure.** `ModulesRun` lists only *successful* collectors, so a partial run reads like a deliberately narrow scan unless the footprint section is read. Needs a distinct FootprintKind or summary flag.
- [ ] 🟡 **rpt-3 Detail-row DOM is still eager *within* a view** (`facts-table.js:314-325` builds every row + its hidden detail row). Only the cross-view cost was removed by the lazy-views fix.
- [ ] 🟡 **rpt-4 Date-filter UTC/local skew** — untimed rows silently dropped at the local-vs-UTC midnight boundary.

## Core / test infrastructure

- [ ] 🟠 **core-1 Live/IoC modules read the live host regardless of `--target`, and A8 made that emit packets.** `LiveIocModule` is registered for all three OSes with **no live-vs-offline gate**, so `--target /Volumes/SUSPECT_DISK` without `--lab` reports the *examiner's* processes/sockets/ARP in a case about the seized device — and with `--active-network-sweep` it sweeps the **forensic lab's own subnet**, writing every examiner workstation, the evidence NAS and the printer into the case file. **Same root cause as #7-2.** The honest fix is one live-host determination in the registry/context layer that both inherit — **not** a patch in the sweep, which would fix the one path the audit named and leave every sibling broken. *(was C8)*
- [ ] 🟡 **core-2 No per-module timeout in `ScanRunner`.** A hung read (e.g. a FUSE-backed `/proc/meminfo` that never returns) blocks the scan indefinitely. Operator-visible and cancellable — a nuisance, not a compromise. *(was C7)*
- [ ] 🟡 **core-3 Interactive Ctrl-C cancellation is unverified.** The footprint flush is proven with `SIGTERM` (0.29s, partial log written, marker present) but **not** with an interactive `SIGINT` — a non-interactive shell sets `SIGINT` to `SIG_IGN` in background children, so the harness cannot deliver the operator's actual gesture. Verify in a real terminal. *(was C10)*
- [ ] 🟡 **test-1 `HeadlessAvaloniaBoot` aborts the whole run.** `Avalonia.Threading.Dispatcher.MainLoop` throws `PlatformNotSupportedException` on its background thread in `LicensePickerAndRefusalTests`, crashing the test host at a **nondeterministic count** (reproduced on clean `282cbaf`: aborted at 253 and 686). Passes reliably alone. Until fixed, a trustworthy full-suite result needs the two-part split (`--filter "FullyQualifiedName!~LicensePickerAndRefusalTests"`, then that class alone) — **a single green number from one `dotnet test` run cannot be trusted to have run everything.** *(was C5)*
- [ ] 🟡 **test-2 `Nothing_is_emitted_outside_the_declared_output_directory` is flaky.** It snapshots the shared `Path.GetTempPath()` before/after its own CLI run and asserts zero new entries, but xUnit runs collections in parallel — any *other* test creating a temp entry in that window fails it. A forensic-integrity test that cries wolf trains the reader to dismiss exactly the signal it exists to raise. Needs isolation, or a snapshot scoped to entries the run itself could create. *(was C9)*

## Provisioning & Packaging (§17)

- [ ] 🔥 **pkg-1 Ship the databases.** 3 of 6 done and verified (abuse.ch 1,115,916 hashes · IEEE OUI 39,903 · YARA Forge core). Remaining: **NSRL** (blocked on #4-1 — it physically cannot load today), the per-OS `yara` binary (a compile chore; VirusTotal ships source only), and keyword lists (yours to author). Licence review (abuse.ch ToS, YARA Forge per-rule, IEEE) outstanding before shipping. Re-run `tools/provision-sidecar.py` to refresh. **Not coding work.**
- [ ] 🟠 **pkg-2 NativeAOT publish must extract no native libs to the target's temp.** Verify the single-file publish leaves nothing behind — this is a §3 zero-footprint claim we make and have not proven.
- [ ] 🟠 **pkg-3 Final packaging & branding round.** App icon, splash screen, cross-OS signed packaging, EDR compatibility (**sign, don't evade**). Explicitly the last phase.

---

# ➖ PERMANENT BOUNDARIES — do not build

- ➖ **Decryption / passphrase cracking, FVEK carving from RAM, VeraCrypt hidden-volume confirmation** (mathematically undecidable).
- ➖ **Live process-memory scanning, deep malware classification, sandboxing, unpacking.**
- ➖ **CSAM / illicit-content detection** (user directive 2026-07-27). No CSAM code was ever written; the `Severity.CriticalCsam` tier stays, tripwire-tested so no analyzer can emit it, and `le_only_modules` keeps `crossplatform.csam` as a latent placeholder because removing it would mean re-sealing the committed `entitlements.bin` for zero functional gain.
- ➖ **macOS physical RAM image** on Apple Silicon (SIP/Secure Boot; OSXPmem dead). An honest "unsupported" fact is emitted, never a fake image.
- ➖ **`--bitlocker-recovery-key` on macOS/Linux** — inert by design, disclosed. Nothing to build.

---

# ✅ BUILT — closed rows, kept for history

Full verification records live in `CAPABILITY-GAPS.md`.

## Gateways

- [x] **#1** OS Artifacts / Metrics · **#2** Browser · **#3** File Category · **#4** Keyword + Hash · **#5** Encryption/FDE · **#6** Live IoC · **#7** RAM Acquisition · **#8** Licensing · **#9** Document + OCR · **#10** Content Search Index · **#11** Deleted-File Recovery · **#12** Carving · **#13** Filter Search · **#15** Filesystem & System Artifacts · **#16** Critical Hits UI + Thumbnails · **#17** GUI Live-Scan Facts Grid · **#18** Scan Templates
- [ ] **#14** Encrypted-Content Sweep — **drafted, awaiting approval.** The only one left.

## Items

- [x] **#1** Windows raw-volume NTFS reader (`WindowsRawVolumeReader` + `NtfsBootSector` + `RawVolume`) — built 2026-07-30 under #15 phase-0. *Adoption is still open as #1-1.*
- [x] **#2** Deleted-history recovery — **A7, 2026-08-11.** Real-host: 3 genuine deleted rows (Brave ×1, Safari ×2). Incognito is unrecoverable **by construction** and disclosed as such.
- [x] **#3** Crypto-wallet deep parse — **A3, 2026-08-07.** Bitcoin Core BDB+SQLite, Electrum, Ethereum keystore, Exodus, 10 Chromium extension wallets via a hand-rolled LevelDB reader.
- [x] **#4** YARA tier gated behind Lab Mode — 2026-08-06, before the `yara` binary was provisioned, as required.
- [x] **#6** Active network sweep — **A8, 2026-08-12.** UDP-probe-then-re-read-ARP, interface-type **allowlist** (fails closed on VPN/overlay NICs), full footprint disclosure including the tool's own ARP-cache mutation. Real-host verified.
- [x] **#7** Vendored acquirer binaries (AVML 7.5 MB, WinPmem 5.2 MB), SHA-256s match the signed manifest — 2026-08-05.
- [x] **#7** Acquirer output mode reconciled — positional/`-o` dest, runner hashes the persisted file — 2026-08-05.
- [x] **#7** Authoritative RAM-size probe — **A6, 2026-08-10.** Real-host: 8,589,934,592 B, byte-exact vs `sysctl -n hw.memsize`, with a tripwire test that fails if it ever falls back.
- [x] **#7** Capture-manifest `<a download>` link — built `2999911`, **render-verified** in headless Chromium 2026-08-10 (href resolves to the sibling image, HTTP 200, exact bytes).
- [x] **#8** Release guard — `Directory.Build.targets` → `ForenSightReleaseAnchorGuard`, `error FSG8001` on any dev placeholder, hooked before `CopyFilesToPublishDirectory` so nothing lands in `-o`. Ceiling: doesn't catch a *locally regenerated* dev key.
- [x] **#8** Licence file picker + refusal banner — **A5, 2026-08-07/10.** Real-host verified across missing / valid-at-non-default-path / expired, including a retry sequence.
- [x] **#11** FileVault snapshot mount-and-diff tier — 2026-08-06. Under-reports rather than fabricates; real-host no-fabrication run passed. *RAW tier blockers remain as #11-1/#11-2.*
- [x] **#11** Folder `--target` → device resolve via `stat -f %Sd` → `diskutil info` — 2026-08-06. The `stat` route is load-bearing: walking up lands on the System volume while `/Users` is physically on Data.
- [x] **#12** Streaming raw-device carve — 2026-08-07. Real-host: 3 GiB image, 4/4 objects byte-exact including one past the old 2 GB cap.
- [x] **#12** Allocation-map free-space-only scan (`--carve-free-space-only`) — 2026-08-07. FAT16/32/exFAT, **fails OPEN** to a full scan + disclosure.
- [x] **#12** Fragmentation-aware (bifragment) carve — 2026-08-07, **only for formats that can prove a join** (CRC-32). Checksum-less formats are deliberately never stitched: a plausible wrong join is fabricated evidence.
- [x] **#12** Per-format structure walkers (`FormatStructure`) — PNG chunk chain + CRC-32, JPEG marker chain. Replaced the `len >= N` stub validators.
- [x] **#15** FSEvents **path** bug fixed — no longer hardcodes `/.fseventsd`, resolves the Data volume. *(The parser half is still open as #15-1.)*
- [x] **#16** A1 severity render bug — `theme.js:165 severityTier()` is now the single place a Fact resolves to one of the four UI.md tiers; three call sites route through it.
- [x] **rpt** Report freeze at ~18k+ facts — `lazy-views.js` builds per-view on demand, idle time drains the rest, `beforeprint` flushes so print completeness holds (`0c23ccf`).
- [x] **rpt** `router.js` malformed-hash crash — `decodeURIComponent` guarded, falls back to the default view.
- [x] **core** Cancelled scans no longer discard the footprint log — 2026-08-12. Every terminal path (cancel, unhandled exception, fatal collector failure) records a termination disclosure and flushes `footprint.json` before rethrowing, written with `CancellationToken.None`. Real-host proven with `SIGTERM`; **interactive Ctrl-C is still unverified — core-3.**

## Closed by decision (nothing was built, deliberately)

- [x] **#13 Smart filter inside the Avalonia app — SKIPPED, user decision 2026-08-07 (A4).** Not "the grid exists, wire a filter in": #17's live facts grid (2026-07-31) was **deliberately removed** by #18 (2026-08-01) because binding ~40k facts was the single largest cause of a scan-time window freeze, and replaced with an aggregate readout that has no per-row surface. The report already ships the filter and is available the moment the scan ends. Caveat for the record: this holds best for fast Live Triage; a long Lab-Mode sweep leaves the GUI as just the aggregate readout. Revisit if slow on-scene Lab passes become common — the filter engine itself is unaffected.
