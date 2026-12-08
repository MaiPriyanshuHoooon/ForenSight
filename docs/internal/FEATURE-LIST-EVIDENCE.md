# ForenSight: Feature List Evidence Appendix

Internal. Backs every reference in `docs/manual/09-feature-list.md`. Not for customer distribution.

Each entry gives the code location(s) that implement the line (`file:line`, as of the commit this file was added in) and the real-host verification record. Code references are to the working tree. The per-VM progress logs named below (`docs/WINDOWS-VM-PROGRESS.md`, `LINUX-VM-PROGRESS.md`, `MACOS-VM-PROGRESS.md`, `MOBILE-DEVICE-PROGRESS.md`) were removed from the working tree by a documentation clean-up and remain in git history at commit `e16eae81` (`git show e16eae81:docs/<name>`).

Verification values: **Real host** means a log entry shows the artifact reached real data on a real or VM host. **Fixture / unlogged** means the code is complete and wired but no real-host entry was located; those items are listed in the hand-off report for owner decision.

Hosts in the logs: macOS 26.2 on an Apple Silicon MacBook Air (not a VM); Windows 11 ARM64 VM (rebuilt 2026-09-01) and the operator's physical Windows laptop; Ubuntu ARM64 VM (26.04); iPhone 15 Pro (iOS 26.3.1); Samsung Galaxy M21 (Android 12).


## 1. Deployment and Operating Modes

### B1
- Claim: - **Live Triage (default).** On-scene collection in minutes: metadata, file headers and bounded samples of the artifacts that record a person's activity. 
- Code: `src/ForenSight.Cli/Program.cs:135 (--lab)`; `src/ForenSight.Modules/crossplatform/FileCategoryModule.cs:24 (Live vs Lab load)`; `src/ForenSight.Modules/crossplatform/CarvingModule.cs:54 (LabOnly)`
- Real-host record: Live default; Lab modules flagged LabOnly. All three OS logs ran both modes.

### B2
- Claim: - **Lab Mode (`--lab`).** Deeper analysis for headquarters: full event-log and file-system timelines, deleted-database-record recovery, journal and system-log decoding, YARA content scanning, and (with their own options) document extraction with OCR and carvin...
- Code: `src/ForenSight.Cli/Program.cs:135`; `src/ForenSight.Modules/licensing/DevProvisioning.cs:56-60`
- Real-host record: Lab modules are separate ids (windows.artifacts.lab etc.). Logs: Windows/Linux/macOS Lab sweeps.

### B3
- Claim: - **Heavy operations need their own switch.** Document extraction, carving, the searchable index export, RAM capture, the BitLocker recovery key, the FileVault snapshot mount and the memory and swap file export are each a separate, explicit option. Choosing La...
- Code: `src/ForenSight.Cli/Program.cs:177 (--capture-ram)`; `Program.cs:181 (--content-extraction)`; `Program.cs:240 (--carve-unallocated)`; `Program.cs:252 (--recover-filevault-snapshots)`; `Program.cs:256 (--recover-memory-swap-files)`; `Program.cs:144 (--bitlocker-recovery-key)`; `Program.cs:291 (--export-index)`
- Real-host record: Option text states each is off by default. docs/manual/10-module-reference.md double-gating table.

### B4
- Claim: - **Command-line tool.** Commands: `scan`, `list-modules`, `devices`, `filter`, `search`, `license` (`status`, `request`) and `update` (`apply`, `rollback`, `status`). Every scan option is available from the command line. 
- Code: `src/ForenSight.Cli/Program.cs:13,44,308,801,805,923,1146,1263`; `src/ForenSight.Cli/UpdateCommand.cs:20,38,62,76`
- Real-host record: Commands exist. CLI used for every real-host run in all logs.

### B5
- Claim: - **Desktop application.** A guided interface for the same scan engine: choose a template, choose the scope, choose modules, watch a live scan, open the result. It also has Licensing, Settings and Updates screens. On Windows it asks for Administrator rights at...
- Code: `src/ForenSight.Gui/ViewModels/MainWindowViewModel.cs:22-26`; `src/ForenSight.Gui/Views/ (Licensing, Settings, Updates views)`; `src/ForenSight.Gui/app.manifest:11 (requireAdministrator)`; `src/ForenSight.Gui/SelfElevation.cs:54-56,65,112 (macOS osascript, Linux pkexec)`
- Real-host record: GUI ran on Linux VM (licence/GUI fixes logged, LINUX-VM-PROGRESS follow-up defects). macOS/Windows relaunch elevation: no explicit log entry; flagged.

### B6
- Claim: - **Scan templates.** Quick Triage, Full Forensic Sweep and USB / Device Focus. An agency can supply its own templates on the tool medium. A template that names a module the licence does not cover is skipped and disclosed. Full Forensic Sweep switches on RAM c...
- Code: `src/ForenSight.Modules/Resources/scan-templates.json (quick-triage, full-forensic-sweep, usb-device-focus)`; `src/ForenSight.Cli/Program.cs:113 (--template, sidecar override)`
- Real-host record: Full sweep run on all three OS (logs). Full Forensic Sweep flags captureRam/carveUnallocated/encryptionFileTriage/bitlockerRecoveryKey: scan-templates.json "flags".

### B7
- Claim: - **Portable and self-contained.** Each operating system has its own self-contained build. No runtime is installed on the target. The tool, licence and operator-supplied reference data (keyword lists, hash sets, YARA rules) travel on one USB drive or external ...
- Code: `.github/workflows/release.yml:76-81,198-199`; `src/ForenSight.Modules/common/SidecarPaths (analyzers/SidecarPaths.cs:9)`
- Real-host record: Release workflow builds self-contained per-RID archives (whole publish folder ships). Runs from USB: Windows laptop run from D: (WINDOWS-VM-PROGRESS 2026-10-18).

### B8
- Claim: - **Offline by design.** A scan opens no network connection except the four operator-chosen options in Section 14. Licence checks, report generation and every analysis run offline. The report contains no external links, web fonts or scripts. 
- Code: `src/ForenSight.Modules/common/ExternalIpProbe.cs:29,46 (the only HttpClient in src)`; `src/ForenSight.Modules/common/LiveNetworkEnrichment.cs:21`; `src/ForenSight.Modules/common/ActiveNetworkSweep.cs:9`; `src/ForenSight.Modules/mobile/android/CollectorSession.cs (loopback)`
- Real-host record: grep for HttpClient across src returns only ExternalIpProbe. External IP opt-in proven on Windows VM (net-1, 16 Aug).

### B9
- Claim: - **USB-bound licensing.** A licence is signed (Ed25519), verified offline against a public key built into the product, and bound to the storage controller serial of the medium that carries the tool. Two tiers: LIVE (on-scene modules, including RAM capture and...
- Code: `src/ForenSight.Modules/licensing/LicenseGate.cs:134,173,199`; `src/ForenSight.Modules/licensing/DevProvisioning.cs:38,56-65`; `src/ForenSight.Modules/licensing/DeviceFingerprint.cs:38`; `src/ForenSight.Core/ScanRunner.cs:279-290 (two gate sites; CLI Program.cs:512)`
- Real-host record: Windows P4 licensing section (positive, 3 negative paths, rollback, medium binding); Linux "Licensing on real Linux hardware". Real USB stick: only VHDX proxy on Windows VM; physical T7/laptop later used.

### B10
- Claim: - **Offline updates.** A signed update bundle is verified against a release key built into the product, installed side by side on the medium, and can be rolled back. Case folders on the medium survive an update or rollback. The product contains no online updat...
- Code: `src/ForenSight.Modules/licensing/ToolUpdater.cs:34,168,237`; `src/ForenSight.Cli/UpdateCommand.cs:20-76`; `src/ForenSight.Gui/ViewModels/UpdatesViewModel.cs:173`; `No HttpClient outside ExternalIpProbe`
- Real-host record: Offline update/rollback: no real-host log entry found. Flagged.

### B11
- Claim: - **Case discipline.** Every scan requires a case number. Reports are written to `<output>/<case number>/`. Re-running a case writes into a new time-stamped run folder instead of overwriting the earlier report. Output is refused if it points at a user profile ...
- Code: `src/ForenSight.Core/CaseNumber.cs:49`; `src/ForenSight.Core/ScanRunner.cs:340-360 (run-stamp nesting)`; `src/ForenSight.Core/RunIdentity.cs:24 (RefuseOutput)`; `src/ForenSight.Cli/Program.cs:268`
- Real-host record: Used on every logged run.

### B12
- Claim: - **Parallel scanning.** Modules run concurrently (`--parallel-modules`, default 4; one at a time on a spinning disk) and inner work is spread over worker threads (`--workers`). Both are recorded in the report. 
- Code: `src/ForenSight.Cli/Program.cs:260,264`; `docs/manual/13-architecture.md` §13.7a
- Real-host record: Timing logged on Windows laptop 2026-10-18 (scan 300.6 s).

### B13
- Claim: - **Time zone control.** The report opens in the computer's time zone or one named with `--timezone`, with a switch to UTC. The stored record always keeps UTC. 
- Code: `src/ForenSight.Cli/Program.cs:274`; `src/ForenSight.Core/DisplayTimeZone.cs`
- Real-host record: Fixture/test only for the report switch; Asia/Kolkata host used in Linux log.


## 2. Supported Targets

### C1
- Claim: - **Host OS detection is at run time.** A module for another operating system returns nothing and says so. The desktop application and CLI show only the modules that apply to the host. 
- Code: `src/ForenSight.Modules/ModuleRegistration.cs:22-57`; `src/ForenSight.Core/ModuleRegistry.cs (ForHost)`; `each module SupportedOs`
- Real-host record: Tripwire: Windows module run on Mac returns empty (module tests).

### C2
- Claim: - **Volume scope.** A scan reads only the volume the examiner selected. Fixed OS locations are read from the host; where the requested target and the examined location differ, the footprint log names both. 
- Code: `src/ForenSight.Modules/common/MountBoundary.cs`; `src/ForenSight.Modules/windows/WindowsVolumeIdentity.cs`
- Real-host record: Windows: mount-as-directory bug found and fixed on real host (host-rooted disclosure). Memory: scan-only-selected-volume.

### C3
- Claim: - **Carving and deleted-file modules** accept a raw device, a disk image file or a mounted volume as the surface to read. 
- Code: `src/ForenSight.Modules/crossplatform/CarvingModule.cs:47-86`; `src/ForenSight.Modules/common/RawVolume.cs`; `src/ForenSight.Modules/crossplatform/DeletedFileRecoveryModule.cs`
- Real-host record: T7 exFAT carving; Windows laptop C: deleted run (WINDOWS-VM-PROGRESS 2026-10-01).

### C4
- Claim: - **Per-user data.** On Windows, all user profiles are read when elevated. On macOS and Linux, browser and file-type collectors cover every home folder when elevated; see Section 14 for the macOS per-user artifacts that cover only the account running the tool....
- Code: `src/ForenSight.Modules/common/BrowserHomes.cs:31-60`; `src/ForenSight.Modules/macos/MacRecentItemsCollector.cs:49 (current user only)`; `MacPersistenceCollector.cs:39, MacShellHistoryCollector.cs:58, MacExecutionUsageCollector.cs:56, MacTccCollector.cs:35`
- Real-host record: Linux: two homes reconciled (LINUX-VM-PROGRESS elevated home discovery fix).


## 3. User Execution and Activity

### D1
- Claim: Programs that ran, run counts, up to eight last-run times, files each loaded  (table row: Prefetch)
- Code: `src/ForenSight.Modules/windows/WindowsArtifactsModule.cs:81`; `src/ForenSight.Modules/windows/PrefetchCollector.cs`
- Real-host record: Windows VM (ARM64) + physical Windows laptop: docs/WINDOWS-VM-PROGRESS.md (P1: Prefetch 397=397; Amcache 524 reconciled; Shimcache 460; Run keys 6; LNK/JumpLists; Tasks 249=249; ShellBags 33=33, BAM 45=45, UserAssist 29=29)

### D2
- Claim: Programs recorded as present or run, with SHA-1 where the hive holds it  (table row: Amcache)
- Code: `src/ForenSight.Modules/windows/WindowsArtifactsModule.cs:74`; `src/ForenSight.Modules/windows/AmcacheShimcacheCollector.cs`
- Real-host record: Windows VM (ARM64) + physical Windows laptop: docs/WINDOWS-VM-PROGRESS.md (P1: Prefetch 397=397; Amcache 524 reconciled; Shimcache 460; Run keys 6; LNK/JumpLists; Tasks 249=249; ShellBags 33=33, BAM 45=45, UserAssist 29=29)

### D3
- Claim: Programs the compatibility cache recorded  (table row: Shimcache)
- Code: `src/ForenSight.Modules/windows/WindowsArtifactsModule.cs:76`; `src/ForenSight.Modules/windows/ShimcacheParser.cs`
- Real-host record: Windows VM (ARM64) + physical Windows laptop: docs/WINDOWS-VM-PROGRESS.md (P1: Prefetch 397=397; Amcache 524 reconciled; Shimcache 460; Run keys 6; LNK/JumpLists; Tasks 249=249; ShellBags 33=33, BAM 45=45, UserAssist 29=29)

### D4
- Claim: Last-run times of programs, per user account  (table row: BAM / DAM)
- Code: `src/ForenSight.Modules/windows/WindowsArtifactsModule.cs:88`; `src/ForenSight.Modules/windows/BamCollector.cs`
- Real-host record: Windows VM (ARM64) + physical Windows laptop: docs/WINDOWS-VM-PROGRESS.md (P1: Prefetch 397=397; Amcache 524 reconciled; Shimcache 460; Run keys 6; LNK/JumpLists; Tasks 249=249; ShellBags 33=33, BAM 45=45, UserAssist 29=29)

### D5
- Claim: Programs launched from the desktop or Start menu, with counts  (table row: UserAssist)
- Code: `src/ForenSight.Modules/windows/WindowsArtifactsModule.cs:90`; `src/ForenSight.Modules/windows/UserAssistCollector.cs`
- Real-host record: Windows VM (ARM64) + physical Windows laptop: docs/WINDOWS-VM-PROGRESS.md (P1: Prefetch 397=397; Amcache 524 reconciled; Shimcache 460; Run keys 6; LNK/JumpLists; Tasks 249=249; ShellBags 33=33, BAM 45=45, UserAssist 29=29)

### D6
- Claim: Folders browsed in File Explorer, including folders and removable media that no longer exist  (table row: ShellBags)
- Code: `src/ForenSight.Modules/windows/WindowsArtifactsModule.cs:91`; `src/ForenSight.Modules/windows/ShellBagsCollector.cs:18`
- Real-host record: Windows VM (ARM64) + physical Windows laptop: docs/WINDOWS-VM-PROGRESS.md (P1: Prefetch 397=397; Amcache 524 reconciled; Shimcache 460; Run keys 6; LNK/JumpLists; Tasks 249=249; ShellBags 33=33, BAM 45=45, UserAssist 29=29)

### D7
- Claim: Files opened, with target status (exists, missing, cannot be determined) and removable-media volume serial and label  (table row: LNK shortcuts and Jump Lists)
- Code: `src/ForenSight.Modules/windows/LnkJumpListCollector.cs:25-27`
- Real-host record: Windows VM (ARM64) + physical Windows laptop: docs/WINDOWS-VM-PROGRESS.md (P1: Prefetch 397=397; Amcache 524 reconciled; Shimcache 460; Run keys 6; LNK/JumpLists; Tasks 249=249; ShellBags 33=33, BAM 45=45, UserAssist 29=29) (exists 9/missing 1/undeterminable 4; budget cap test)

### D8
- Claim: - Registry artifacts are read from the on-disk hive files, so locked hives and every user's hive are reached. Elevation is required. 
- Code: `src/ForenSight.Modules/windows/WindowsHiveAccess.cs`; `src/ForenSight.Modules/windows/WindowsRawVolumeReader.cs`
- Real-host record: Windows VM (ARM64) + physical Windows laptop: docs/WINDOWS-VM-PROGRESS.md (raw reader: 399,262 paths resolved; raw fallbacks 383->3)

### D9
- Claim: - **Windows Event Logs (Live).** Eight curated channels (Security, System, Application, both PowerShell logs, Remote Desktop session logs, Task Scheduler), read directly from the log files and sorted into: Logon Events, Interactive Sessions, Remote Desktop Ses...
- Code: `src/ForenSight.Modules/windows/WindowsEventLogsModule.cs:28`; `src/ForenSight.Modules/windows/EventLogChannels.cs:19-28 (8 channels)`; `src/ForenSight.Modules/windows/EventLogsCollector.cs:32,233-236,276,887-909`; `src/ForenSight.Modules/windows/EvtxParser.cs`
- Real-host record: Windows VM (ARM64) + physical Windows laptop: docs/WINDOWS-VM-PROGRESS.md (gw20-1: 10,524 facts Live; reconciled against Get-WinEvent)

### D10
- Claim: - **Windows Event Logs (Lab).** Every `.evtx` file present on the machine. By default the investigative event set only; `--all-event-ids` keeps every record. Damaged or dirty log chunks are read and disclosed rather than refused. 
- Code: `src/ForenSight.Modules/windows/WindowsEventLogsLabModule.cs:31`; `src/ForenSight.Modules/windows/EventLogChannels.cs:45-60`; `src/ForenSight.Cli/Program.cs:189`
- Real-host record: Windows VM (ARM64) + physical Windows laptop: docs/WINDOWS-VM-PROGRESS.md (gw20-1: all 213 .evtx present, reconciled)

### D11
- Claim: - **File Activity Timeline (Lab, Windows).** Every file record in the NTFS Master File Table with both timestamp sets recorded side by side, so mismatched timestamps can be seen. A default scope keeps the walk to folders that record a person's actions; `--all-...
- Code: `src/ForenSight.Modules/windows/MftTimelineCollector.cs:39`; `src/ForenSight.Modules/common/NtfsCollectionScope.cs`; `src/ForenSight.Cli/Program.cs:207`
- Real-host record: Windows VM (ARM64) + physical Windows laptop: docs/WINDOWS-VM-PROGRESS.md (267,722 records; SI+FN sets)

### D12
- Claim: - **NTFS change journal (Lab, Windows).** Create, rename, change and delete records, including for files that no longer exist. Elevated. 
- Code: `src/ForenSight.Modules/windows/UsnJrnlCollector.cs:31`
- Real-host record: Windows VM (ARM64) + physical Windows laptop: docs/WINDOWS-VM-PROGRESS.md (126,425 records, reconciled to fsutil)

### D13
- Claim: - **App Usage.** Periods when each application was in the foreground (from the system's activity database), with a per-day roll-up. 
- Code: `src/ForenSight.Modules/macos/MacExecutionUsageCollector.cs:25-26`
- Real-host record: macOS 26 Apple Silicon Mac: docs/MACOS-VM-PROGRESS.md (all 11 macOS modules ran in baseline sweep; App Usage schema round)

### D14
- Claim: - **Recent Items.** Recently opened files, folders, applications and servers. 
- Code: `src/ForenSight.Modules/macos/MacRecentItemsCollector.cs:41`
- Real-host record: macOS 26 Apple Silicon Mac: docs/MACOS-VM-PROGRESS.md

### D15
- Claim: - **Shell Command History.** Terminal commands from the shell history files. 
- Code: `src/ForenSight.Modules/macos/MacShellHistoryCollector.cs:41`
- Real-host record: macOS 26 Apple Silicon Mac: docs/MACOS-VM-PROGRESS.md (Shell Command History 1,128 rows)

### D16
- Claim: - **Download Provenance.** The web address and application behind each downloaded file, from the quarantine database; downloads recorded without a source address are listed separately. 
- Code: `src/ForenSight.Modules/macos/MacExecutionUsageCollector.cs:27,33`
- Real-host record: macOS 26 Apple Silicon Mac: docs/MACOS-VM-PROGRESS.md (Quarantine sender_name prune step 3)

### D17
- Claim: - **Privacy Grants.** Which applications hold camera, microphone, Full Disk Access and similar permissions. 
- Code: `src/ForenSight.Modules/macos/MacTccCollector.cs:24`
- Real-host record: macOS 26 Apple Silicon Mac: docs/MACOS-VM-PROGRESS.md (Privacy Grants 304 survival gate)

### D18
- Claim: - **Gatekeeper configuration and OS Install Log.** Software-security posture and installed-update history. 
- Code: `src/ForenSight.Modules/macos/MacInstallLogCollector.cs:53-54`
- Real-host record: macOS 26 Apple Silicon Mac: docs/MACOS-VM-PROGRESS.md (Install Log 5,000 -> 257)

### D19
- Claim: - **Unified Logs.** Security events from the system log (Live); further user-activity events (Lab). 
- Code: `src/ForenSight.Modules/macos/MacUnifiedLogCollector.cs:18,35`; `src/ForenSight.Modules/macos/MacArtifactsLabModule.cs:74`
- Real-host record: macOS unified logs shipped after the Spotlight/FSEvents rounds; MACOS-VM-PROGRESS records no dedicated Unified Logs verification. Flagged.

### D20
- Claim: - **App Intents.** Messages sent, calls placed and media or alarm actions taken on the Mac, as recorded by the system's intents service. Incoming messages and calls are not listed. 
- Code: `src/ForenSight.Modules/macos/MacExecutionUsageCollector.cs:26`
- Real-host record: Brief text in sub-artifact-briefs.json; no dedicated real-host entry found. Flagged.

### D21
- Claim: - **Authentication and sudo.** `auth.log` or `secure`; `wtmp`, `btmp`, `utmp` (both 384- and 400-byte layouts); `lastlog`; `wtmpdb`/`lastlog2`; journald authentication events. 
- Code: `src/ForenSight.Modules/linux/LinuxAuthCollector.cs:32-36`; `src/ForenSight.Modules/linux/JournaldParser.cs`
- Real-host record: Ubuntu ARM64 VM: docs/LINUX-VM-PROGRESS.md (wtmp fixed; journald+wtmpdb added; reconciled)

### D22
- Claim: - **Shell Command History.** `.bash_history`, `.zsh_history` and similar, for every user when elevated. 
- Code: `src/ForenSight.Modules/linux/LinuxShellHistoryCollector.cs:23`
- Real-host record: Ubuntu ARM64 VM: docs/LINUX-VM-PROGRESS.md (shell history 0->22, both homes)

### D23
- Claim: - **Package History.** dpkg/apt, dnf/yum and RPM database install, update and removal history. 
- Code: `src/ForenSight.Modules/linux/LinuxPackageHistoryCollector.cs:26-28`
- Real-host record: Ubuntu ARM64 VM: docs/LINUX-VM-PROGRESS.md (13,780 reconciled exactly)

### D24
- Claim: - **Recent Files, Accounts and Mount Configuration.** 
- Code: `src/ForenSight.Modules/linux/LinuxRecentMountCollector.cs:25-27`
- Real-host record: Ubuntu ARM64 VM: docs/LINUX-VM-PROGRESS.md (fstab 4; xbel per-user)

### D25
- Claim: - **System Journal, System Log and Audit Log (Lab).** journald (including compressed entries), syslog and auditd, by default limited to records of a person's or account's actions; `--all-log-records` keeps everything. Multi-line audit events are merged into on...
- Code: `src/ForenSight.Modules/linux/JournaldCollector.cs:25`; `src/ForenSight.Modules/linux/LinuxSyslogCollector.cs:23`; `src/ForenSight.Modules/linux/LinuxAuditCollector.cs:32`; `src/ForenSight.Cli/Program.cs:193 (--all-log-records)`
- Real-host record: Ubuntu ARM64 VM: docs/LINUX-VM-PROGRESS.md (journald 9,605 facts; compressed objects decode L1; syslog 7,328 vs wc 7,333; auditd installed 2026-09-01 sweep)

### D26
- Claim: - **Containers.** Docker and Podman containers, volumes and registry sign-ins, with selected security lines from container logs (Live); image-layer changes, deleted-file markers and volume contents (Lab). 
- Code: `src/ForenSight.Modules/linux/LinuxDockerCollector.cs:11-14`; `src/ForenSight.Modules/linux/LinuxPodmanCollector.cs:18-21`; `src/ForenSight.Modules/linux/LinuxPodmanLabCollector.cs:17-32`; `src/ForenSight.Modules/linux/ContainerLogRules.cs:293`
- Real-host record: Ubuntu ARM64 VM: docs/LINUX-VM-PROGRESS.md (containers 20=20 reconciled)


## 4. User Files and Storage

### E1
- Claim: - **Cloud sync.** Services present, signed-in account identity where the service records it, and how many files are cloud-only placeholders not held on the disk. 
- Code: `src/ForenSight.Modules/common/CloudSyncCollector.cs:24`
- Real-host record: Windows VM (ARM64) + physical Windows laptop: docs/WINDOWS-VM-PROGRESS.md / macOS 26 Apple Silicon Mac: docs/MACOS-VM-PROGRESS.md (File Types ran in sweeps; Windows seeded)

### E2
- Claim: - **File sharing.** Torrent clients with name, hash, save path, completion time and share ratio. 
- Code: `src/ForenSight.Modules/common/TorrentResumeCollector.cs:18`
- Real-host record: Windows VM (ARM64) + physical Windows laptop: docs/WINDOWS-VM-PROGRESS.md (qBittorrent 22 visible facts, noise-8to11)

### E3
- Claim: - **Anonymity software.** The Tor Browser, with its last-run time and bridge configuration. 
- Code: `src/ForenSight.Modules/common/TorStateCollector.cs:16`
- Real-host record: Windows VM (ARM64) + physical Windows laptop: docs/WINDOWS-VM-PROGRESS.md (Tor 4,004 raw facts reduced, noise round)

### E4
- Claim: - **VPN software.** Endpoint, provider and DNS from configuration files; key material is counted and never read. 
- Code: `src/ForenSight.Modules/common/VpnConfigCollector.cs:18`
- Real-host record: Fixture + sweeps; no dedicated count in logs. Flagged.

### E5
- Claim: - **Messaging applications.** Which stores exist, their size, last-modified time and whether they are encrypted at rest. Contents are not read. 
- Code: `src/ForenSight.Modules/common/MessagingStoreCollector.cs:22`
- Real-host record: Ran in full sweeps (File Types); no dedicated count. Flagged.

### E6
- Claim: - **Encryption and anti-forensics tools.** Encryption tools and wiping tools, with recorded encrypted-container history and whether each container is present on the host. 
- Code: `src/ForenSight.Modules/common/AntiForensicsCollector.cs:19`
- Real-host record: Ran in sweeps; no dedicated count. Flagged.

### E7
- Claim: - **Gaming accounts.** Steam account identifiers and last login. 
- Code: `src/ForenSight.Modules/common/GamingAccountCollector.cs:18`
- Real-host record: Ran in sweeps; no dedicated count. Flagged.

### E8
- Claim: - **Virtual machines.** Registered VMs and virtual disk files (format and declared size). The inside of a disk file is not examined, and the report says so. 
- Code: `src/ForenSight.Modules/common/VirtualMachineCollector.cs:22-23,59`
- Real-host record: Ran in sweeps; no dedicated count. Flagged.

### E9
- Claim: - **Cryptocurrency wallet applications and wallet files.** Detected by location and file signature. 
- Code: `src/ForenSight.Modules/common/WalletFileParser.cs:18`; `src/ForenSight.Modules/crossplatform/FileCategoryModule.cs:12`; `src/ForenSight.Modules/common/BrowserWalletExtensions.cs:18`
- Real-host record: Windows VM (ARM64) + physical Windows laptop: docs/WINDOWS-VM-PROGRESS.md (crypto wallet 113 visible facts; Electrum fixture under AppData)

### E14
- Claim: - **Wallet Contents.** Opens the wallet files it finds and reads out the recovery seed phrase and private keys. An Electrum wallet with no password gives up its seed phrase and master private key. An Ethereum keystore gives up its private key when a password the operator supplied unlocks it. Bitcoin Core `wallet.dat` is identified and its key records are counted; its private keys are not read on scene. An Exodus wallet and a password-protected Electrum wallet are listed but not opened. Runs in Live Triage and Lab Mode.
- Code: `src/ForenSight.Modules/common/WalletFileParser.cs:314` (Electrum, plaintext `seed_phrase` / `master_private_key`, `decryption_source = plaintext` at :388, `use_encryption` at :347); `:415-470` (Ethereum V3 keystore, `private_keys`, `decryption_source = operator-password` at :449); `:157` and `:260` (Bitcoin Core SQLite and Berkeley DB, key records counted, ceiling disclosed at :232-235); `:115` (Exodus inventory, `seed.seco` noted "on-scene recovery not supported"); `src/ForenSight.Modules/common/WalletCrypto.cs:101-146` (keystore decrypt: scrypt or PBKDF2, Keccak-256 MAC check, AES-CTR); `src/ForenSight.Modules/crossplatform/FileCategoryModule.cs:12`
- Real-host record: none for the decryption paths. Fixture and test vectors only (wallet decrypt vectors, 16-byte GCM IV, hostile keystore parameters in `tests/ForenSight.Tests`). The older cleartext deep parse ran on the Windows VM (Electrum fixture under AppData). Flagged: no real wallet on a real host has been decrypted.

### E15
- Claim: - **Browser Wallet Extensions.** Finds wallet add-ons in Chromium-family browser profiles (MetaMask, Phantom, Coinbase Wallet, Binance, Trust, Rabby, Keplr, TronLink, Exodus Web3, OKX) and reads the stored vault. A vault with a matching supplied password gives up its seed phrase and private keys.
- Code: `src/ForenSight.Modules/common/BrowserWalletExtensions.cs:21-31` (extension id list), `:123` (decrypt with supplied passwords, `recovery phrase` recorded in full at :140); `src/ForenSight.Modules/common/WalletCrypto.cs:62-93` (vault read, PBKDF2 then AES-GCM with BouncyCastle for the 16-byte IV)
- Real-host record: fixture only (real MetaMask store shape reproduced in `WalletDeepParseTests`); no real browser vault decrypted. Flagged.

### E16
- Claim: - **Wallet passwords (`--wallet-password-file`).** The operator names a file of passwords already held, one per line. Each is tried against every encrypted MetaMask-style vault and Ethereum keystore found. This is a list of known passwords, not a password-guessing tool: at most 10,000 are read. The passwords are held in memory only and are not recorded.
- Code: `src/ForenSight.Cli/Program.cs:122` (option), `:515-528` (blank lines dropped, duplicates removed, unreadable or empty file refused); `src/ForenSight.Core/CollectionContext.cs:160` (`WalletPasswords`); `src/ForenSight.Modules/common/WalletCrypto.cs:21` (`MaxDecryptPasswords = 10_000`), `:79` and `:134` (`Take(MaxDecryptPasswords)`)
- Real-host record: CLI parse path unit-tested; no live run recorded. Flagged. Note: the option's own help text still names Electrum and Exodus among the wallets it opens; the code does not open them (see E14). The manual states the code's behaviour.

### E17
- Claim: - **Crack hash for the lab.** A vault or keystore that no supplied password opens stays locked. A hash for Hashcat is written to `wallet-hashes/` in the case folder (MetaMask `-m 26600`, Ethereum keystore `-m 15700` for scrypt or `-m 15600` for PBKDF2), and the Scan Activity Log names the file and the mode. A MetaMask vault with a newer, higher iteration count may not crack from that hash; the log says so.
- Code: `src/ForenSight.Modules/common/WalletHashExport.cs:10-41` (folder, footprint line with mode); `src/ForenSight.Modules/common/WalletCrypto.cs:96` (`MetaMaskHash`, `$metamask$`), `:149-163` (`KeystoreHash`, `-m 15600` PBKDF2 and `-m 15700` scrypt); `src/ForenSight.Modules/common/BrowserWalletExtensions.cs:131-136` (iteration-count warning); `src/ForenSight.Modules/common/WalletFileParser.cs:457`
- Real-host record: fixture only; hash format not run through Hashcat. Flagged. Bitcoin Core `-m 11300` export is not implemented.

### E18
- Claim: - **Seed Phrases.** A recovery phrase of 12 to 24 words found written in a file, a note or a screenshot text is reported with every place it was found. The phrase is shown in full.
- Code: `src/ForenSight.Modules/analyzers/KeywordHashAnalyzerModule.cs:1203-1240` (`FoldSeedPhrases`, one row per distinct phrase, `alsoFoundAt`); `src/report-template/src/next/screens/keys.js:159,170` (phrase shown in full, with Copy)
- Real-host record: fixture and seeded test files (Windows VM seeded corpus carries seed-phrase files). No dedicated count logged.

### E19
- Claim: - **Keys & Secrets screen.** One screen gathers what unlocks something: drives and containers, wallets, network and device passwords, and private keys. Wallet items, seed phrases and keys are shown in full with a Copy control, because they can move funds and the report must be handled as a secret.
- Code: `src/report-template/src/next/shell/sidebar.js:31` (screen entry); `src/report-template/src/next/screens/keys.js:123` (tiles "Wallet Items", "Saved Passwords", "Private Keys"), `:157-165` (wallet rows: Seed Phrase, Private Key, Encrypted Wallet with Hashcat mode and file), `:188` (group "Wallets" and its handling note), `:187-191` (other groups); `src/ForenSight.Core/Resources/template.html` (built copy)
- Real-host record: rendered from seeded reports; wallet rows are fixture-driven. Flagged.

### E10
- Claim: - **Archive Contents.** File names inside ZIP archives, flagging double extensions and nested archives. 
- Code: `src/ForenSight.Modules/common/ZipEntryScanner.cs:92`
- Real-host record: Windows VM (ARM64) + physical Windows laptop: docs/WINDOWS-VM-PROGRESS.md (ZIP declared=listed=3) / Ubuntu ARM64 VM: docs/LINUX-VM-PROGRESS.md (entry counts reconciled)

### E11
- Claim: - **File hashing.** MD5 and SHA-256 of files of interest (Downloads, Desktop and removable media) when a known-bad hash set is loaded. `--hash-all` (Lab, opt-in) widens this to every readable file on the fixed volumes, up to 500 MB per file. 
- Code: `src/ForenSight.Modules/common/HighValueHashTargets.cs:94-95`; `src/ForenSight.Modules/common/FileHashProvider.cs:33,184`; `src/ForenSight.Cli/Program.cs:217 (--hash-all)`
- Real-host record: Ubuntu ARM64 VM: docs/LINUX-VM-PROGRESS.md (EXIF/known-bad promotion to High Hash Match on seeded SHA-256); Windows (Hash Match with ExifMake NIKON)

### E12
- Claim: - **Hash Collected Files (`--hash-collected`, opt-in).** After collection, records MD5 and SHA-256 of every regular file the results name. Off by default because it adds reading time and, on Windows and macOS, can move access times. A file without a digest is ...
- Code: `src/ForenSight.Modules/common/NamedFileHasher.cs:15`; `src/ForenSight.Core/HashExport.cs:15`; `src/ForenSight.Cli/Program.cs:278`; `src/ForenSight.Core/ScanRunner.cs:149 (SHA256SUMS)`
- Real-host record: New feature (docs/manual/13-architecture.md §13.7a); no real-host log entry. Flagged.

### E13
- Claim: - **Mismatched file types.** A program or container carrying a harmless extension is flagged. 
- Code: `src/ForenSight.Modules/common/FileSignatures.cs`; `src/ForenSight.Modules/common/BinaryIntegrityScan.cs:12-30`; `src/ForenSight.Modules/analyzers/LiveIocAnalyzer.cs:162`
- Real-host record: Binary Integrity runs in Live System on all OS (Windows live IoC sampled).

### F1
- Claim: Original path, deletion time and size (Windows, Linux); names, sizes and times (macOS, which does not record original paths)  (table row: Recycle Bin / Trash)
- Code: `src/ForenSight.Modules/crossplatform/RecycleTrashCollector.cs:21-22`
- Real-host record: Windows VM (ARM64) + physical Windows laptop: docs/WINDOWS-VM-PROGRESS.md (Recycle Bin 12/12 fields) / Ubuntu ARM64 VM: docs/LINUX-VM-PROGRESS.md (Trash 2 facts reconciled; local-time fix)

### F2
- Claim: Names, timestamps, size and cluster list of deleted files, with file contents hashed where the clusters still hold them. By default user-deleted files only; `--include-system-deletions` widens it.  (table row: NTFS Master File Table, deleted records)
- Code: `src/ForenSight.Modules/crossplatform/MftDeletedCollector.cs:31`; `src/ForenSight.Cli/Program.cs:202`
- Real-host record: Windows VM (ARM64) + physical Windows laptop: docs/WINDOWS-VM-PROGRESS.md (2026-10-01: 100/100 deleted seeds; TRIM-zeroed bodies state)

### F3
- Claim: Names and metadata only; the journal does not keep file contents  (table row: ext4 journal)
- Code: `src/ForenSight.Modules/crossplatform/LinuxDeletedCollector.cs:50`
- Real-host record: Ubuntu ARM64 VM: docs/LINUX-VM-PROGRESS.md (jbd2 fix: 1,527 recovered/8,160 rejected; 0 of 1,527 content-recoverable)

### F4
- Claim: Names of deleted files  (table row: XFS log and Btrfs structures)
- Code: `src/ForenSight.Modules/crossplatform/XfsDeletedCollector.cs:32`; `src/ForenSight.Modules/crossplatform/BtrfsDeletedCollector.cs:41`
- Real-host record: Linux log mentions XFS/Btrfs (6 each); live-FS cross-reference not implemented (XfsDeletedCollector.cs:167, BtrfsDeletedCollector.cs:317). Per-collector counts not located. Flagged.


## 5. Network and Communications

### F5
- Claim: - **Deleted History (Lab).** See Section 4.2. 
- Code: `src/ForenSight.Modules/common/SqliteDeletedRecords.cs`; `src/ForenSight.Modules/crossplatform/ChromiumBrowserCollector.cs:35`; `src/ForenSight.Modules/macos/SafariBrowserCollector.cs:36`
- Real-host record: Fixture + Lab sweeps; no count in logs located. Flagged.


## 4. User Files and Storage

### F6
- Claim: - **Carving (Lab, opt-in: `--carve-unallocated` or `--carve-whole-disk`).** Recovers files by signature with no file system record: JPEG (baseline), PNG, GIF, BMP, PDF, ZIP/Office, GZIP, SQLite, WAV and 7-Zip. Each candidate is validated structurally; fragment...
- Code: `src/ForenSight.Modules/crossplatform/CarvingModule.cs:29,549-553`; `src/ForenSight.Modules/common/SignatureCarver.cs:130-154 (10 signatures; TIFF/RAR/progressive JPEG dropped)`; `src/ForenSight.Modules/common/AllocationMap.cs`; `src/ForenSight.Modules/crossplatform/CarveGuard.cs`; `src/ForenSight.Cli/Program.cs:240,244`
- Real-host record: Windows VM (ARM64) + physical Windows laptop: docs/WINDOWS-VM-PROGRESS.md (2026-10-01 carving gate: T7 exFAT PNG/JPEG/PDF/docx exact hashes; output guard refused same-disk runs)

### F7
- Claim: - **Memory and swap files (Lab, Windows, opt-in `--recover-memory-swap-files`).** Exports `pagefile.sys`, `hiberfil.sys` and `swapfile.sys` through the raw volume with a SHA-256. The hibernation file is exported still compressed. 
- Code: `src/ForenSight.Modules/windows/PageHibernationExportCollector.cs:31`; `src/ForenSight.Cli/Program.cs:256`
- Real-host record: Windows VM (ARM64) + physical Windows laptop: docs/WINDOWS-VM-PROGRESS.md (w8: three files reconciled exactly; exported SHA-256 = Get-FileHash)

### G1
- Claim: - **Text extraction** from PDF, Word, Excel and PowerPoint (current and legacy formats), RTF, plain text and similar (`.txt .csv .log .ini .cfg .conf .json .xml .md`), `.eml` and `.msg`, including attachments to a limited depth. 
- Code: `src/ForenSight.Modules/common/ContentExtraction.cs:95-117`; `src/ForenSight.Modules/crossplatform/ContentExtractionModule.cs:39-46`
- Real-host record: Windows VM (ARM64) + physical Windows laptop: docs/WINDOWS-VM-PROGRESS.md (ocr-2, documents) / macOS corpus sweep

### G2
- Claim: - **OCR** of images (PNG, JPEG, TIFF, BMP, WebP) and scanned PDFs with the bundled OCR engine. OCR can be turned off (`--no-ocr`). 
- Code: `src/ForenSight.Modules/common/OcrSidecarRunner.cs`; `src/ForenSight.Modules/common/ContentExtraction.cs:109-117 (WebP yes; HEIC explicitly not)`; `src/ForenSight.Cli/Program.cs:185`
- Real-host record: Windows VM (ARM64) + physical Windows laptop: docs/WINDOWS-VM-PROGRESS.md (ocr-2: "FORENSIGHT OCR 12345" at 94.6%; card text at 87.8%, misreads shown)

### G3
- Claim: - **Scope control.** `--content-scope` limits reading to named folders. 
- Code: `src/ForenSight.Cli/Program.cs:235`
- Real-host record: Option text; scope disclosure in footprint. No separate log entry. Flagged.

### G4
- Claim: - **Persistent search index (Lab, opt-in).** `--export-index` writes an encrypted full-text index beside the report, protected by a passphrase or by a key bound to the licence and the tool medium. `triage search` queries it later with no re-scan. 
- Code: `src/ForenSight.Modules/search/ContentIndexExporter.cs:36`; `src/ForenSight.Modules/search/ContentIndexSearch.cs`; `src/ForenSight.Cli/Program.cs:291-303,1146`
- Real-host record: No real-host log entry for export/search round trip found. Flagged.


## 5. Network and Communications

### H1
- Claim: - **Browsers covered.** Chrome, Edge, Brave, Opera, Opera GX, Vivaldi and other Chromium-based browsers (including Linux snap installs); Firefox; Safari (macOS). 
- Code: `src/ForenSight.Modules/crossplatform/ChromiumBrowserCollector.cs:10,135-168`; `src/ForenSight.Modules/crossplatform/FirefoxBrowserCollector.cs`; `src/ForenSight.Modules/macos/SafariBrowserCollector.cs`; `src/ForenSight.Modules/crossplatform/BrowserArtifactsModule.cs:112-115`
- Real-host record: Ubuntu ARM64 VM: docs/LINUX-VM-PROGRESS.md (browser 0->54 reconciled exactly) / macOS 26 Apple Silicon Mac: docs/MACOS-VM-PROGRESS.md (Safari 7,131 of 15,261 browser rows) / Windows VM (ARM64) + physical Windows laptop: docs/WINDOWS-VM-PROGRESS.md (Edge/Firefox in sweeps)

### H2
- Claim: - **Artifacts.** Browsing History, Downloads, Search Terms, Bookmarks, Top Sites, Open Tabs and Sessions, Extensions, Cookies, Autofill and Saved Logins (metadata only: names, sites and usernames, never passwords or cookie values), Cache (counts and sizes by s...
- Code: `src/ForenSight.Modules/macos/SafariBrowserCollector.cs:24`; `src/ForenSight.Modules/crossplatform/ChromiumBrowserCollector.cs:23`; `src/ForenSight.Modules/macos/SafariBrowserCollector.cs:25`; `src/ForenSight.Modules/macos/SafariBrowserCollector.cs:26`; `src/ForenSight.Modules/crossplatform/ChromiumBrowserCollector.cs:26`; `src/ForenSight.Modules/macos/SafariBrowserCollector.cs:34`; `src/ForenSight.Modules/crossplatform/ChromiumBrowserCollector.cs:33`; `src/ForenSight.Modules/macos/SafariBrowserCollector.cs:31`; `src/ForenSight.Modules/crossplatform/ChromiumBrowserCollector.cs:31`; `src/ForenSight.Modules/analyzers/PiiEngine.cs:226`; `src/ForenSight.Modules/macos/SafariBrowserCollector.cs:33`; `src/ForenSight.Modules/macos/SafariBrowserCollector.cs:27`; `src/ForenSight.Modules/crossplatform/ChromiumBrowserCollector.cs:27`; `src/ForenSight.Modules/macos/SafariBrowserCollector.cs:29`; `src/ForenSight.Modules/crossplatform/ChromiumBrowserCollector.cs:28`; `src/ForenSight.Modules/macos/SafariBrowserCollector.cs:30`; `src/ForenSight.Modules/crossplatform/ChromiumBrowserCollector.cs:29`; `src/ForenSight.Modules/macos/SafariBrowserCollector.cs:32`; `src/ForenSight.Modules/crossplatform/ChromiumBrowserCollector.cs:32`; `src/ForenSight.Modules/crossplatform/ChromiumBrowserCollector.cs:39`
- Real-host record: Windows laptop Browser Downloads target_path 5/6, source_url 6/6 (2026-10-18); Linux/macOS counts above.

### H3
- Claim: - **Running browsers are read without altering the databases.** Live databases are copied to scratch space outside the target, never opened for writing. 
- Code: `src/ForenSight.Modules/common/BrowserSqliteAcquisition.cs`; `src/ForenSight.Modules/common/SqliteGuard.cs`
- Real-host record: Linux/macOS/Windows browser runs.

### H4
- Claim: - **History grouping.** Repeat visits are grouped, with every URL and visit time kept in the row. 
- Code: `src/ForenSight.Modules/common/BrowsingHistoryGrouping.cs`
- Real-host record: macOS 26 Apple Silicon Mac: docs/MACOS-VM-PROGRESS.md (Browsing History 6,372 -> 6,250 host drift)

### I1
- Claim: Yes  (table row: Network Connections with owning process)
- Code: `src/ForenSight.Modules/windows/WindowsLiveIocCollector.cs:53,182`; `src/ForenSight.Modules/windows/WindowsLiveIocInterop.cs:23 (AfInet IPv4 only)`; `src/ForenSight.Modules/macos/MacOsLiveIocCollector.cs:47`; `src/ForenSight.Modules/linux/LinuxLiveIocCollector.cs`
- Real-host record: Windows VM (ARM64) + physical Windows laptop: docs/WINDOWS-VM-PROGRESS.md (TCP 15=15) / Ubuntu ARM64 VM: docs/LINUX-VM-PROGRESS.md (Network Connections 0->23)

### I2
- Claim: Yes  (table row: Process Snapshot (image path, parent, start time))
- Code: `src/ForenSight.Modules/windows/WindowsLiveIocCollector.cs:51,109`; `src/ForenSight.Modules/macos/MacOsLiveIocCollector.cs:120-122`; `src/ForenSight.Modules/linux/LinuxLiveIocCollector.cs:121-148`
- Real-host record: Windows VM (ARM64) + physical Windows laptop: docs/WINDOWS-VM-PROGRESS.md (140 vs 139; 137/141 full image path)

### I3
- Claim: Yes  (table row: Process command line and user)
- Code: `src/ForenSight.Modules/windows/WindowsLiveIocCollector.cs:118-119 (cmdline/user = null)`; `src/ForenSight.Modules/macos/MacOsLiveIocCollector.cs:120-122`; `src/ForenSight.Modules/linux/LinuxLiveIocCollector.cs:147-148`
- Real-host record: Windows null disclosed as ceiling in WindowsLiveIocCollector.cs:21-26.

### I4
- Claim: Yes  (table row: Connected Devices (ARP cache))
- Code: `src/ForenSight.Modules/macos/MacOsLiveIocCollector.cs:49`
- Real-host record: Windows VM (ARM64) + physical Windows laptop: docs/WINDOWS-VM-PROGRESS.md (ARP 9 of 11 native neighbours)

### I5
- Claim: Yes  (table row: Firewall configuration)
- Code: `src/ForenSight.Modules/windows/WindowsLiveIocCollector.cs:64,500-518`; `src/ForenSight.Modules/macos/MacOsLiveIocCollector.cs:58,240`; `src/ForenSight.Modules/linux/LinuxLiveIocCollector.cs`
- Real-host record: Windows VM (ARM64) + physical Windows laptop: docs/WINDOWS-VM-PROGRESS.md (3/3) / Ubuntu ARM64 VM: docs/LINUX-VM-PROGRESS.md (wifi+firewall halves)

### I6
- Claim: Yes  (table row: Visible Wi-Fi networks)
- Code: `src/ForenSight.Modules/windows/WindowsLiveIocCollector.cs:435-455`; `src/ForenSight.Modules/macos/MacOsLiveIocCollector.cs:56`; `src/ForenSight.Modules/linux/LinuxLiveIocCollector.cs:76`
- Real-host record: Ubuntu ARM64 VM: docs/LINUX-VM-PROGRESS.md / Windows VM had no radio: disclosed degraded result (not a verification of scan results)

### I7
- Claim: - **Binary Integrity.** Checks that running programs and start-up targets are what their file name claims. 
- Code: `src/ForenSight.Modules/common/BinaryIntegrityScan.cs`; `src/ForenSight.Modules/analyzers/LiveIocAnalyzer.cs:162`
- Real-host record: Windows VM (ARM64) + physical Windows laptop: docs/WINDOWS-VM-PROGRESS.md (live IoC sweep); Linux/macOS in sweeps

### I8
- Claim: - **Connection enrichment.** Each connection is joined to its owning process. Country, network owner and vendor names appear when the operator supplies the lookup tables on the tool medium. 
- Code: `src/ForenSight.Modules/common/LiveNetworkEnrichment.cs:1-25`; `src/ForenSight.Modules/common/GeoIpLookup.cs:1-18`; `src/ForenSight.Modules/common/OuiLookup.cs`
- Real-host record: Joins with process table: logged in Linux Network Connections fix. Geo table is operator-supplied (none shipped in sidecar/).

### I9
- Claim: - **Opt-in network actions** (Section 14): `--external-ip` (public address, one outbound HTTPS request), `--reverse-dns` (host names for remote addresses) and `--active-network-sweep` (UDP probes of the local subnet). Each is off by default and disclosed in th...
- Code: `src/ForenSight.Modules/common/ExternalIpProbe.cs:29,46`; `src/ForenSight.Modules/common/ActiveNetworkSweep.cs:9`; `src/ForenSight.Modules/common/LiveNetworkEnrichment.cs:21`; `src/ForenSight.Cli/Program.cs:152,156,160`
- Real-host record: Windows VM (ARM64) + physical Windows laptop: docs/WINDOWS-VM-PROGRESS.md (net-1: default run 0 External IP facts; --external-ip returned a real IP). Active sweep and reverse DNS: no log entry. Flagged.

### I10
- Claim: - **Saved Wi-Fi Networks, Mapped Network Drives and USB Device History** under Host Context (Section 11). 
- Code: `src/ForenSight.Modules/windows/WindowsOsMetricsCollector.cs:70-90`; `src/ForenSight.Modules/macos/MacOsMetricsCollector.cs:40-54`; `src/ForenSight.Modules/linux/LinuxOsMetricsCollector.cs:44-54`; `windows/WindowsOsMetricsCollector.cs:489` (reads the key of every saved profile; the former 10-profile cap was removed in commit 268775e3)
- Real-host record: Windows VM (ARM64) + physical Windows laptop: docs/WINDOWS-VM-PROGRESS.md (osm-1: Installed 39 reconciled; Accounts 4; Wi-Fi 2; Mapped 0 proven) / Ubuntu ARM64 VM: docs/LINUX-VM-PROGRESS.md (93 facts) / macOS 26 Apple Silicon Mac: docs/MACOS-VM-PROGRESS.md


## 6. Persistence and Non-Standard Executables

### J1
- Claim: - **Windows:** Run Keys (every user's hive plus machine hives), Scheduled Tasks, and Live Snapshot of start-up entries. 
- Code: `src/ForenSight.Modules/windows/RunKeysCollector.cs:19`; `src/ForenSight.Modules/windows/ScheduledTasksCollector.cs`; `src/ForenSight.Modules/windows/WindowsLiveIocCollector.cs:60`
- Real-host record: Windows VM (ARM64) + physical Windows laptop: docs/WINDOWS-VM-PROGRESS.md

### J2
- Claim: - **macOS:** Launch agents and daemons (user, global and system), login items, cron, from their settings files. 
- Code: `src/ForenSight.Modules/macos/MacPersistenceCollector.cs:30`; `src/ForenSight.Modules/macos/MacOsLiveIocCollector.cs`
- Real-host record: macOS 26 Apple Silicon Mac: docs/MACOS-VM-PROGRESS.md (emond absent on macOS 14+: disclosed)

### J3
- Claim: - **Linux:** systemd units (system and user), cron, `rc.local`, desktop autostart entries. 
- Code: `src/ForenSight.Modules/linux/LinuxPersistenceCollector.cs:24-26`
- Real-host record: Ubuntu ARM64 VM: docs/LINUX-VM-PROGRESS.md (persistence reconciled EXACTLY after two fixes)

### J4
- Claim: - **Threat Signals.** Start-up entries that launch from temporary or shared folders; command lines that match known attack techniques. 
- Code: `src/ForenSight.Modules/analyzers/LiveIocAnalyzer.cs:369 (Persistence Path Evasion)`; `src/ForenSight.Modules/analyzers/LiveIocAnalyzer.cs:450 (Suspicious Command Behaviour)`
- Real-host record: Windows VM P2 sweep: persistence rules fired as seeded; Linux P5 (ROOTCRON).

### J5
- Claim: - **Executable Download (macOS).** Programs, installers and scripts downloaded to the Mac. 
- Code: `src/ForenSight.Modules/analyzers/OsArtifactRiskAnalyzer.cs:199`
- Real-host record: macOS analyzer; no dedicated real-host entry. Flagged.

### J6
- Claim: - **SSH trust (Linux).** Authorised keys and known hosts; private keys are noted by presence only and never opened. 
- Code: `src/ForenSight.Modules/linux/LinuxSshCollector.cs:28`
- Real-host record: Ubuntu ARM64 VM: docs/LINUX-VM-PROGRESS.md (SSH keys/config 10 facts)


## 7. Encryption and Volatile Data

### K1
- Claim: - **Full-disk encryption state.** BitLocker (W), FileVault (M), LUKS (L): whether each volume is protected and unlocked, from the operating system's own query. 
- Code: `src/ForenSight.Modules/crossplatform/EncryptionDetectionModule.cs:68-113`; `src/ForenSight.Modules/crossplatform/FdeStateParsers.cs`
- Real-host record: Ubuntu ARM64 VM: docs/LINUX-VM-PROGRESS.md (reconciled against /proc/mounts and dd); Windows FDE Volume State in sweep; macOS fdesetup path in sweep

### K2
- Claim: - **Volume header signature.** Raw first-sector check for BitLocker and LUKS markers on dismounted volumes (elevated). 
- Code: `src/ForenSight.Modules/common/EncryptionScan.cs:114`
- Real-host record: Ubuntu ARM64 VM: docs/LINUX-VM-PROGRESS.md (raw first-sector tier needs root)

### K3
- Claim: - **Running encryptor.** Encryption programs running at scan time. 
- Code: `src/ForenSight.Modules/analyzers/EncryptionSeverityAnalyzer.cs:81`; `src/ForenSight.Modules/common/EncryptionScan.cs`
- Real-host record: Fixture; no real-host encryptor run located. Flagged.

### K4
- Claim: - **Encrypted-file triage (opt-in: `--encryption-file-triage`).** Windows EFS-encrypted files, password-protected ZIP archives, and large high-entropy files that may be encrypted containers. The last is a heuristic and is labelled "heuristic, not confirmable"....
- Code: `src/ForenSight.Modules/common/EncryptionFileTriage.cs:16`; `src/ForenSight.Modules/analyzers/EncryptionSeverityAnalyzer.cs:17,85,89,94-101`; `src/ForenSight.Cli/Program.cs:140`
- Real-host record: Ubuntu ARM64 VM: docs/LINUX-VM-PROGRESS.md (zip -P encrypted archive High; /dev/urandom container Medium; four negative controls silent). EFS (Windows): no real-host entry. Flagged.

### K5
- Claim: - **BitLocker recovery key (opt-in, Windows, elevated).** Reads the recovery key and protectors that Windows already holds. It reads a real secret and is recorded in the scan log. 
- Code: `src/ForenSight.Modules/crossplatform/EncryptionDetectionModule.cs:277-285`; `src/ForenSight.Cli/Program.cs:144`
- Real-host record: No real-host entry located. Flagged.

### K6
- Claim: - **Live memory image (opt-in: `--capture-ram`).** Windows: ForenSight's own signed kernel driver (ForenRam), loaded for the capture and unloaded afterwards. Linux: a bundled userspace acquirer (AVML) producing a LiME-format image. The image is written only to...
- Code: `src/ForenSight.Modules/crossplatform/RamAcquisitionModule.cs:22-30,133-190,194-300`; `src/ForenSight.Modules/common/MemoryAcquirerRunner.cs`; `src/ForenSight.Modules/licensing/AcquirerManifest.cs:54`; `src/ForenSight.Modules/common/RamCapacityCheck.cs`
- Real-host record: Ubuntu ARM64 VM: docs/LINUX-VM-PROGRESS.md (P3: 4,237,025,304-byte LiME image, EMiL magic; MemTotal reconciled; re-verified 3.7 GB, SHA-256 recomputed). Windows: "~28 min incl. 6 GB RAM capture" (VM run 2, 2026-10-21); earlier WinPmem rows unchecked; ForenRam driver acceptance on hardware with HVCI/Secure Boot not logged. Flagged.

### K7
- Claim: - **macOS volatile state.** Memory statistics, pressure, swap and per-process memory use. A physical memory image is not available on Apple Silicon, and the report states that. 
- Code: `src/ForenSight.Modules/macos/MacOsVolatileStateCollector.cs:43-60,71-198`; `src/ForenSight.Modules/crossplatform/RamAcquisitionModule.cs:51`
- Real-host record: macOS 26 Apple Silicon Mac: docs/MACOS-VM-PROGRESS.md (11 modules ran in baseline)


## 8. Phone Triage

### L1
- Claim: - Device identity and settings, installed applications, crash reports. 
- Code: `src/ForenSight.Modules/mobile/ios/IosPhoneModule.cs:14-17,562`; `src/ForenSight.Modules/mobile/PhoneFacts.cs:22-34`
- Real-host record: iPhone 15 Pro / Galaxy M21: docs/MOBILE-DEVICE-PROGRESS.md (Run 5: Device 1, Apps 75, Crash Logs 244; operator-checked MATCH)

### L2
- Claim: - Through an encrypted backup: Messages (SMS), Call Log (including WhatsApp and FaceTime calls where the system logged them), Contacts and Safari history, with names matched from the address book. 
- Code: `src/ForenSight.Modules/mobile/ios/IosBackup.cs:23,64`; `src/ForenSight.Modules/mobile/ios/BackupDecryptor.cs`; `src/ForenSight.Modules/mobile/ios/IosParsers.cs`
- Real-host record: iPhone 15 Pro / Galaxy M21: docs/MOBILE-DEVICE-PROGRESS.md (Messages 1,327 SMS; Call Log 2,009; Contacts 362; Safari 235; compared with the phone). iMessage rows fixture only.

### L3
- Claim: - WhatsApp chats, group rosters and notices, broadcast lists and calls. 
- Code: `src/ForenSight.Modules/mobile/ios/IosWhatsApp.cs:12`
- Real-host record: iPhone 15 Pro / Galaxy M21: docs/MOBILE-DEVICE-PROGRESS.md (WhatsApp group summary round 2026-11-04: real backup, 342,815 WhatsApp messages)

### L4
- Claim: - Choose categories with `--phone-data`. An existing backup password can be supplied from a file. 
- Code: `src/ForenSight.Cli/Program.cs:118,122`; `src/ForenSight.Core/PhoneDataCategories.cs`
- Real-host record: iPhone 15 Pro / Galaxy M21: docs/MOBILE-DEVICE-PROGRESS.md (iPhone run 5 and Android runs used categories)

### L5
- Claim: - Device identity, SMS, MMS, Call Log, Contacts, Calendar, installed applications, App Usage, Media list (names and metadata; files are not copied), Accounts, paired Bluetooth devices and takeover-access settings (accessibility services, notification listeners...
- Code: `src/ForenSight.Modules/mobile/android/AndroidPhoneModule.cs:22-25,318,407`; `src/ForenSight.Modules/mobile/android/CollectorSession.cs`; `src/ForenSight.Modules/mobile/android/AdbSystemCollectors.cs`
- Real-host record: iPhone 15 Pro / Galaxy M21: docs/MOBILE-DEVICE-PROGRESS.md (Galaxy M21: SMS 273=273, Call Log 2,000, Contacts 322, Calendar 5, Media 1,215, Accounts 10, Bluetooth 10)

### L6
- Claim: - **Syslogs.** From a bugreport and system log: Crash History, Permission Use, Trusted ADB Keys, Android Log Events, Logged Process Starts and Running Processes. 
- Code: `src/ForenSight.Modules/mobile/android/AndroidSyslogs.cs`; `src/ForenSight.Modules/mobile/android/AndroidSyslogsParsers.cs:16-17`; `src/ForenSight.Modules/mobile/android/AndroidSyslogsModule.cs:21`
- Real-host record: iPhone 15 Pro / Galaxy M21: docs/MOBILE-DEVICE-PROGRESS.md (case 2026-CF-0112: Crash History 34, Permission Use 274, ADB keys 1, Log Events 21, Process Starts 79, Running 162)

### L7
- Claim: - **Spyware indicator check.** Phone data is matched against indicator lists on the tool medium (several STIX2 bundles are shipped). A match is evidence of a match to a list, not proof of compromise. 
- Code: `src/ForenSight.Modules/analyzers/PhoneIndicators.cs:15,246-290`; `src/ForenSight.Modules/analyzers/PhoneChecks.cs:224`; `sidecar/mobile/indicators/*.stix2`
- Real-host record: iPhone 15 Pro / Galaxy M21: docs/MOBILE-DEVICE-PROGRESS.md (Android: 19 bundles loaded, 0 hits on clean phone). A positive match is fixture-tested only. Flagged.

### L11
- Claim: - **Phone Documents.** The text of documents saved in the Files app (iPhone, from the backup) and in Download and Documents (Android, `adb find` and `pull`).
- Code: `src/ForenSight.Modules/mobile/PhoneDocuments.cs`; `src/ForenSight.Modules/mobile/ios/IosPhoneModule.cs` (`ReadDocuments`); `src/ForenSight.Modules/mobile/android/AndroidPhoneModule.cs` (`ReadDocumentsAsync`, `ParseStatLine`); `src/ForenSight.Core/PhoneDataCategories.cs` (`files`); tests `tests/ForenSight.Tests/Functional/PhoneDocumentsTests.cs`
- Real-host record: none yet. Synthetic candidates and a fake adb script only; not run against a real phone. Step 0 on the kept backup `ios_test2` found the Files storage domain present (4 files, media only) and `Documents/` in about 100 app domains (Gateway Review 30 section 9a). Flagged.

### L12
- Claim: - **Keeping files with a find.** Only files whose rows fed a Keys & Secrets item or an operator keyword or regex hit are kept: copied to `files-with-finds/` on a computer, kept in `phone/documents/` and `phone/screenshots/` on a phone.
- Code: `src/ForenSight.Modules/common/FindRetention.cs`; `src/ForenSight.Core/FindRetention.cs`; `src/ForenSight.Core/ScanRunner.cs` (the "Keeping files with a find" stage); `src/ForenSight.Cli/Program.cs` (`findRetention:`); tests `tests/ForenSight.Tests/Functional/FindRetentionTests.cs`
- Real-host record: none yet. Synthetic files only (caps, links, volume rule, manifest, `export_file`, footprint wording). The Mac, Windows VM and Linux VM copy-out runs are not done. Flagged.


## 9. Search and Detection

### L8
- Claim: - Wi-Fi networks with each saved password, decrypted from the encrypted backup's keychain. Passwords stored for this device only cannot be read from a backup and are counted.
- Code: `src/ForenSight.Modules/mobile/ios/IosKeychainWifi.cs`; `src/ForenSight.Modules/mobile/ios/IosWifi.cs`; `src/ForenSight.Modules/mobile/ios/BackupDecryptor.cs` (`TryUnwrapForClass`)
- Real-host record: offline re-parse of a real iPhone backup (case ios_test2): 3,289 keychain items, 1,459 decrypted, 1,830 device-only; 2 networks matched a password. Not yet run against a live iPhone. Flagged.

### L13
- Claim: - **Wallet apps in the iPhone keychain.** Recovery phrases and private keys that wallet apps (MetaMask, Trust Wallet, Coinbase Wallet, Exodus, Phantom, Rainbow, Mycelium, Blockchain.com) keep in the iPhone keychain are read from the encrypted backup. An item stored for this device only cannot be read from a backup.
- Code: `src/ForenSight.Modules/mobile/ios/IosKeychainWifi.cs:31-60` (app list, `MatchWalletApp`, `LooksLikeMnemonic`), `:122` (wallet item read); `src/ForenSight.Modules/mobile/ios/IosWifi.cs:272-300` (disclosure line), `:309-325` (`WalletFact`, sub-artifact `Wallet Contents`)
- Real-host record: none. The real backup `ios_test2` was re-parsed for Wi-Fi only; no wallet app was installed on it. Flagged. Known gap: the phone Keys & Secrets screen keeps only Seed Phrases and Wi-Fi rows (`keys.js:30`), so iPhone keychain wallet rows appear under Wallet Contents and not on that screen.

### L14
- Claim: - **Wallet apps are not opened.** A wallet app keeps its phrase and keys in its own private storage, which Android does not open to a computer over USB without root. A phrase is found only where the person left it outside that storage: a screenshot read with `--ocr-screenshots`, a note or a file in Download.
- Code: absence of any wallet reader under `src/ForenSight.Modules/mobile/android/`; the Android private-storage ceiling is stated in `docs/manual/10-module-reference.md` (Android section, "Cryptocurrency wallets on Android")
- Real-host record: n/a (a stated limit, not a feature).

### L9
- Claim: - **IMEI** where the phone allows it, accepted only with a valid check digit. Android 10 and later withhold it without root; the Device row then tells the examiner to dial `*#06#`.
- Code: `src/ForenSight.Modules/mobile/android/AndroidImei.cs`; `src/ForenSight.Modules/mobile/android/AndroidPhoneModule.cs`
- Real-host record: two real bugreports (Android 14 and 16) carry no IMEI, consistent with the withholding path. The `service call` and property routes are fixture-tested only. Flagged.

### L10
- Claim: - **App Usage sessions** record how each one ended: the app left or closed, the screen turned off or the phone shut down.
- Code: `android-collector/app/src/main/java/app/forensight/collector/Readers.kt` (`usage`); `src/ForenSight.Modules/mobile/android/AgentStreamParser.cs` (`Usage`, `CloseUnpairedSessions`)
- Real-host record: the host-side overlap rule was re-run on a real stream (case android_testi: 266 of 9,960 sessions cut; longest 36.8 h to 1.4 h). The rebuilt Collector app is not yet run on a phone. Flagged.

### M1
- Claim: - **Keyword and regex lists.** Plain-text word lists (whole word by default, substring by naming convention) and regular-expression lists, each with its own severity and a time limit per match. 
- Code: `src/ForenSight.Modules/analyzers/KeywordMatcher.cs`; `src/ForenSight.Modules/analyzers/KeywordHashAnalyzerModule.cs:974`
- Real-host record: Windows VM (ARM64) + physical Windows laptop: docs/WINDOWS-VM-PROGRESS.md (Keyword Hits analysis; laptop 470 findings) / macOS sample corpus (Keyword 90, Regex 56)

### M2
- Claim: - **Personal and financial data.** Email addresses, phone numbers, UPI payment IDs, payment card numbers (issuer prefix plus Luhn check), Bitcoin and Ethereum addresses (checksum-validated), IMEI numbers and credential-like secrets such as private keys. Each h...
- Code: `src/ForenSight.Modules/analyzers/PiiPatterns.cs:45`; `src/ForenSight.Modules/analyzers/Checksums.cs:14-57`; `src/ForenSight.Modules/analyzers/HitRater.cs:18`; `src/ForenSight.Modules/analyzers/PiiEngine.cs`
- Real-host record: Windows VM (ARM64) + physical Windows laptop: docs/WINDOWS-VM-PROGRESS.md (54,587 build-number phone false positives fixed; real hits verified) / macOS sample corpus

### M3
- Claim: - **Hit grouping.** One value found in many places is one hit that lists every place. 
- Code: `docs/manual/13-architecture.md` §13.7a; `src/ForenSight.Modules/analyzers/KeywordHashAnalyzerModule.cs:1216`
- Real-host record: Design doc; no separate real-host entry. Flagged.

### M4
- Claim: - **Hash sets.** Known-bad and known-good sets (the folder decides which), MD5 and SHA-256. Large sets load through a compact index. A file matching both a known-good and a known-bad set is reported as a conflict, never silently suppressed. 
- Code: `src/ForenSight.Modules/analyzers/HashsetLoader.cs:14-81`; `src/ForenSight.Modules/analyzers/HashSetStore.cs:35-44`; `src/ForenSight.Modules/analyzers/KeywordHashAnalyzerModule.cs:1279`
- Real-host record: Ubuntu ARM64 VM: docs/LINUX-VM-PROGRESS.md (seeded known-bad SHA-256 -> High Hash Match); Windows

### M5
- Claim: - **YARA (Lab).** Rules from the tool medium are applied by a bundled YARA engine. The engine and rules must both be present; if not, the scan log says how many files would have been scanned. 
- Code: `src/ForenSight.Modules/analyzers/YaraRunner.cs:42,125,234`; `src/ForenSight.Modules/analyzers/KeywordHashAnalyzerModule.cs:338,1323-1337`
- Real-host record: Windows VM (ARM64) + physical Windows laptop: docs/WINDOWS-VM-PROGRESS.md (laptop: YARA ~27 s, 5,069-rule compile; VM P2 sweep). Positive YARA hit on real host: macOS sample corpus (4 YARA hits).

### M6
- Claim: - **Cryptocurrency watchlist.** Addresses found on the machine are matched to a supplied list. 
- Code: `src/ForenSight.Modules/analyzers/CryptoWatchlist.cs:19`; `src/ForenSight.Modules/analyzers/KeywordHashAnalyzerModule.cs:661`
- Real-host record: Linux P5 WALLET fired; watchlist hit on real host not located. Flagged.

### M7
- Claim: - **Malware Detection view.** Hash, known-bad, YARA and file-type results in one place, with the scan's own coverage notes. 
- Code: `src/report-template/src/next/screens/malware.js`; `src/report-template/src/next/screens/malware-coverage.js`
- Real-host record: Report screen; viewed in browser in redesign rounds.

### M8
- Claim: - **Search and filter.** Search inside the report across all collected fields, with a smart-match option that expands to related terms and discloses every expansion. `triage filter` re-opens a finished scan's record and filters it with no re-scan. 
- Code: `src/report-template/src/next/screens/search.js`; `src/report-template/src/modules/smart-match.js`; `src/ForenSight.Core/SmartMatch.cs`; `src/ForenSight.Cli/Program.cs:1263`
- Real-host record: Report checks recorded in Linux log "Report frontend"; filter command: no log entry. Flagged.


## 10. Correlation and Triage Assessment

### N1
- Claim: - **Correlated Findings.** The product joins artifacts from different parts of the scan that name the same file, account, device or address, using built-in rules for named patterns (for example a downloaded program that then ran, an event log cleared, failed s...
- Code: `src/ForenSight.Modules/analyzers/CorrelationTable.cs:285-808 (38 named rules)`; `src/ForenSight.Modules/analyzers/CorrelationEngine.cs:937-999,1579`
- Real-host record: Windows VM (ARM64) + physical Windows laptop: docs/WINDOWS-VM-PROGRESS.md (VM run 2: 15 of 17 Windows rules fired as seeded; laptop baseline: 0 Medium/High) / Ubuntu ARM64 VM: docs/LINUX-VM-PROGRESS.md (P5: SHELLDLRUN, ROOTCRON, SSHKEY, HIDDENVM, CLOUDHIT, WALLET, PWGUESS, P2PSHARE fired). COR-GATEKEEPER and COR-PH* phone rules NOT verified on real data: described only generically.

### N2
- Claim: - **Linked Activity and Several Signals on One Item.** Catch-all layers for patterns no named rule covers. 
- Code: `src/ForenSight.Modules/analyzers/CorrelationEngine.cs:951-952,1892,1990,2322`
- Real-host record: Windows VM (ARM64) + physical Windows laptop: docs/WINDOWS-VM-PROGRESS.md (2 chains, 1 Unlinked on laptop)

### N3
- Claim: - **HQ rule packs.** Additional rules can be supplied on the tool medium as data files. 
- Code: `src/ForenSight.Modules/analyzers/CorrelationPack.cs:9-20 (sidecar/correlation/*.json)`
- Real-host record: docs/manual/07-sidecar-provisioning.md; pack loading exercised in P2 sweep? Not confirmed. sidecar/correlation is empty in the repo. Flagged.

### N4
- Claim: - **Activity Day.** One row per account per day with activity counts in 15-minute blocks, and a view of hours outside the machine's usual quiet period. 
- Code: `src/ForenSight.Modules/analyzers/CorrelationTable.cs:1480 (Activity Day)`; `src/ForenSight.Modules/analyzers/OsArtifactRiskAnalyzer.cs:292`
- Real-host record: Windows VM (ARM64) + physical Windows laptop: docs/WINDOWS-VM-PROGRESS.md (610 Activity Day rows on laptop)

### N5
- Claim: - **Concealment signals.** A single finding that weighs several concealment indicators together (an anonymity tool with bridges, a wiper set to overwrite free space, a container on absent media, and similar). Capped at High. It is not a probability or a measur...
- Code: `src/ForenSight.Modules/analyzers/CorrelationPosture.cs:8`
- Real-host record: Calibrated on VM and Mac per memory notes; no log row quoted here. Flagged.

### N6
- Claim: - **Off-host Evidence.** Virtual machines, encrypted containers and cloud-only content whose files are not on this computer are listed as a pointer to where more evidence lies. They are never scored. 
- Code: `src/ForenSight.Modules/analyzers/CorrelationPosture.cs`
- Real-host record: Same.

### N7
- Claim: - **Triage Assessment.** A handling recommendation for the device: SEIZE, REVIEW ON SCENE or LOW PRIORITY, with its reasons and with the lists and modules that were and were not available. SEIZE needs strong reasons in two areas, or a live indicator match, or ...
- Code: `src/ForenSight.Modules/analyzers/CorrelationVerdict.cs:34-37,395-413`
- Real-host record: Triage Assessment on real host: Windows/Linux sweeps (verdict fact); calibrate VM=SEIZE per memory. Flagged for explicit log.


## 11. Host and System Context (Live)

### O1
- Claim: | Mapped Network Drives | Yes | Yes | Yes |   USB history on Windows recovers vendor, product, serial and connection times, including for
- Code: `src/ForenSight.Modules/windows/UsbRegistryCollector.cs`; `src/ForenSight.Modules/windows/UsbDeviceCorrelator.cs`; `src/ForenSight.Modules/macos/MacOsMetricsCollector.cs:40,71`; `src/ForenSight.Modules/linux/LinuxUsbHistory.cs:1-30`; `src/ForenSight.Modules/windows/WindowsOsMetricsCollector.cs:70-90`
- Real-host record: Windows VM (ARM64) + physical Windows laptop: docs/WINDOWS-VM-PROGRESS.md (2026-10-07: laptop 12 USB rows incl. Samsung T7 serial) / Ubuntu ARM64 VM: docs/LINUX-VM-PROGRESS.md (L-USB 93 facts; review fixes re-run not done) / macOS 26 Apple Silicon Mac: docs/MACOS-VM-PROGRESS.md (113->8 rows)


## 12. Reporting and Export

### P1
- Claim: - **Self-contained HTML report.** One file that opens in any browser with no network connection. 
- Code: `src/ForenSight.Core/ReportGenerator.cs:233`; `src/report-template/ (no external requests)`
- Real-host record: Opened offline in Edge (Windows) and browsers (Linux log).

### P2
- Claim: - **Screens.** Dashboard, Evidence Map, Timeline, System Summary, Correlated Findings, Media Gallery, Critical Findings, Malware Detection, Search and Scan Integrity, plus a page for every artifact type with a plain-language note on what it shows and why it ma...
- Code: `src/report-template/src/next/shell/sidebar.js:22-33`; `src/report-template/src/next/screens/*.js`
- Real-host record: Report checks on three OS reports (redesign rounds).

### P3
- Claim: - **Complete record.** `facts.json` holds every collected artifact and is never capped. `case.sqlite` holds the same artifacts (disable with `--no-db`). 
- Code: `src/ForenSight.Core/ScanRunner.cs:146,787-788`; `src/ForenSight.Cli/Program.cs:282`
- Real-host record: Every run.

### P4
- Claim: - **Scan Activity Log.** `footprint.json` and the Scan Integrity page list every child program run (with its arguments), every elevation, every network action, every skipped step and why, every option deliberately not used, and unavoidable traces such as the W...
- Code: `src/ForenSight.Core/FootprintLog.cs`; `src/ForenSight.Core/ScanRunner.cs:787-788,1624`; `src/report-template/src/next/screens/integrity.js:1-89`
- Real-host record: Windows VM (ARM64) + physical Windows laptop: docs/WINDOWS-VM-PROGRESS.md / Ubuntu ARM64 VM: docs/LINUX-VM-PROGRESS.md (Ctrl-C partial footprint verified on both)

### P5
- Claim: - **Integrity hashes.** `SHA256SUMS.txt` covers every file in the case folder. The SHA-256 of `facts.json` is taken over the bytes written and stored in the report metadata. 
- Code: `src/ForenSight.Core/ScanRunner.cs:149,833,1513,1532`
- Real-host record: Parallel SHA256SUMS over 246,146 files verified on Mac (phone run); case-folder pass is recent.

### P6
- Claim: - **Report size budget.** `--report-fact-cap` (default 5,000 per artifact type) keeps the report openable. Medium and above findings are kept first. Every cut is recorded; `facts.json` is not cut. 
- Code: `src/ForenSight.Core/ReportBudget.cs:59`; `src/ForenSight.Cli/Program.cs:169`
- Real-host record: Ubuntu ARM64 VM: docs/LINUX-VM-PROGRESS.md (261 MB -> fixed) / Windows VM (ARM64) + physical Windows laptop: docs/WINDOWS-VM-PROGRESS.md (177 MB -> 7.58 MB)

### P7
- Claim: - **System activity is removed, not hidden.** Operating-system background records are classified and removed from the report and `facts.json`, counted per artifact type in the Scan Activity Log. A record that an analyser rated Medium or above, and every Critic...
- Code: `src/ForenSight.Core/ScanRunner.cs:726`; `src/ForenSight.Modules/analyzers/NoiseClassifier.cs`; `src/ForenSight.Modules/Resources/noise-rules.json`; `src/ForenSight.Cli/Program.cs:189,193,197,202,207,212`
- Real-host record: Noise rounds with before/after counts and survival gates on all three OS (docs/MODULE-INTELLIGENCE-PASS.md).

### P8
- Claim: - **Age filter (opt-in).** `--since <days>` removes older artifacts from the outputs unless an analyser rated them Medium or above or a correlated finding cites them. Off by default. 
- Code: `src/ForenSight.Cli/Program.cs:165`
- Real-host record: Option text only; no log entry. Flagged.

### P9
- Claim: - **Export.** CSV, JSON (credentials masked) and PDF from the report, generated in the browser with no network. A print layout summarises and cites the complete record. 
- Code: `src/report-template/src/modules/export.js:54,63-97`; `src/report-template/src/modules/print-modes.js`
- Real-host record: Ubuntu ARM64 VM: docs/LINUX-VM-PROGRESS.md (three print modes; Complete record print never produced a PDF there: open item) / Windows VM (ARM64) + physical Windows laptop: docs/WINDOWS-VM-PROGRESS.md (print theme confirmed in real browser)

### P10
- Claim: - **Severity.** Four fixed tiers: Low, Medium, High, Critical. Critical covers two classes: active full-disk encryption or a running encryptor, and a live indicator (a known-bad program running or a connection to a known-bad address). 
- Code: `src/ForenSight.Modules/analyzers/HitRater.cs:18`; `src/ForenSight.Modules/analyzers/EncryptionSeverityAnalyzer.cs`; `src/ForenSight.Modules/analyzers/LiveIocAnalyzer.cs`; `docs/manual/11-findings-and-severity.md`
- Real-host record: All sweeps.


## 13. Forensic Soundness and Integrity

### Q1
- Claim: - **Read-only collection.** No module creates, modifies or deletes anything on the target. Output goes only to the report folder. 
- Code: `src/ForenSight.Core/ScanRunner.cs:279-300`; `src/ForenSight.Core/RunIdentity.cs:24`; `docs/manual/14-forensic-soundness.md`
- Real-host record: Windows VM (ARM64) + physical Windows laptop: docs/WINDOWS-VM-PROGRESS.md (NTFS change-journal census 16 Aug: no writes outside output) / Ubuntu ARM64 VM: docs/LINUX-VM-PROGRESS.md (rootfs census CLEAN)

### Q2
- Claim: - **Access times.** On Linux, reads use `O_NOATIME`. On Windows, protected artifacts are read through the raw volume, which does not open files. On macOS, and for some Windows files, standard file reads can move access times; the scan log states this for the r...
- Code: `src/ForenSight.Modules/common/ReadOnlyOpen.cs:11-15`; `src/ForenSight.Modules/windows/WindowsRawVolumeReader.cs`; `src/ForenSight.Modules/macos/MacArtifactsModule.cs:44-52`
- Real-host record: Windows VM (ARM64) + physical Windows laptop: docs/WINDOWS-VM-PROGRESS.md (0 mutations of 51 artifacts) / Ubuntu ARM64 VM: docs/LINUX-VM-PROGRESS.md (atime/mtime/ctime sampled across 14 artifacts)

### Q3
- Claim: - **Safe process use.** Every external program is started with an argument list, never a shell string. 
- Code: `src/ForenSight.Modules/common/ProcessRunner.cs`
- Real-host record: Enforced by test (CLAUDE.md); Gateway-15 no-child-process test.

### Q4
- Claim: - **Fault isolation.** A failure in one artifact is recorded with its reason and costs only that artifact. A module that cannot examine something says so rather than returning an unexplained empty result. 
- Code: `src/ForenSight.Modules/common/SubArtifactRunner.cs`; `src/ForenSight.Modules/common/ArtifactTierRunner.cs`
- Real-host record: Demonstrated repeatedly: e.g. Windows hive failure disclosed; Linux L3.

### Q5
- Claim: - **No hidden side effects.** The scan log records every change the scan causes on the machine, including the RAM driver load, mounted snapshots and (for phones) the temporary backup password or Collector app. 
- Code: `src/ForenSight.Modules/crossplatform/RamAcquisitionModule.cs:194-230`; `src/ForenSight.Modules/mobile/ios/IosPhoneModule.cs`; `src/ForenSight.Modules/mobile/android/AndroidPhoneModule.cs:55-58`
- Real-host record: iPhone 15 Pro / Galaxy M21: docs/MOBILE-DEVICE-PROGRESS.md (temporary password left on phone once by early build; fixed; cleanup verified)

### Q6
- Claim: - **No crash dumps or telemetry** are written to the target. A cancelled scan still persists its disclosure log. 
- Code: `src/ForenSight.Core/ScanRunner.cs (partial footprint on cancel)`
- Real-host record: Windows VM (ARM64) + physical Windows laptop: docs/WINDOWS-VM-PROGRESS.md / Ubuntu ARM64 VM: docs/LINUX-VM-PROGRESS.md (real Ctrl-C mid-scan)

### Q7
- Claim: - **Output placement.** Output is refused if it points at a user profile area or a file system root. The carving module refuses to write carved files to the disk being carved. A RAM image destination on the target volume is disclosed. 
- Code: `src/ForenSight.Core/RunIdentity.cs:24-36`; `src/ForenSight.Modules/crossplatform/CarveGuard.cs`; `src/ForenSight.Modules/common/RamCapacityCheck.cs`
- Real-host record: Windows VM (ARM64) + physical Windows laptop: docs/WINDOWS-VM-PROGRESS.md (2026-10-01: output guard refused same-disk carves on Ubuntu VM and Mac)

### Q8
- Claim: - **Licence limits are stated, not hidden.** See Section 14. 
- Code: `src/ForenSight.Modules/licensing/LicenseGate.cs:172-206`
- Real-host record: Wording from CLAUDE.md; clock-rollback detection verified on Windows real hardware.

## Items deliberately left out of the feature list

| Item | Reason | Code location |
|---|---|---|
| Binary self-integrity (self-hash at launch) | Described in project instructions; no implementation found in src | none (searched Cli, Core, licensing) |
| Volume Shadow Copies enumeration | Catalog file is an empty placeholder on real hosts; collector returns nothing; store-file fallback not built | `src/ForenSight.Modules/windows/VssEnumerationCollector.cs:1-38` |
| Desktop screenshot on Windows and Linux | Option accepted, no image written | `windows/WindowsLiveIocCollector.cs:78-81`, `linux/LinuxLiveIocCollector.cs:92` |
| Saved Wi-Fi passwords in clear text (always on when elevated; `--wifi-passwords` is a compatibility no-op) | Credential decryption; no real-host entry | `src/ForenSight.Cli/Program.cs:148`, `macos/MacKeychainDecryptor.cs` |
| QuickLook Thumbnail Cache | Never verified on real hardware | `macos/QuickLookThumbnailCollector.cs:37` |
| APFS Snapshot (Deleted) recovery | No recovery verification logged | `crossplatform/MacDeletedCollector.cs:128` |
| Carved-file name restoration from deleted MFT records | No real-host entry | `analyzers/CarvedNameAnalyzer.cs:46-197` |
| Phone correlation rules (COR-PH*), COR-GATEKEEPER | Not verified on real data | `analyzers/CorrelationTable.cs:739-828,654` |
| Android Wi-Fi Networks | Logged "UNVERIFIED ON HARDWARE" | `mobile/android/AndroidWifi.cs:17` |
| iPhone Photos, Notes, Wi-Fi, Contact Interactions; iPhone Sysdiagnose module outputs | No hardware entry | `mobile/ios/*`, `PhoneFacts.cs:22-34` |
| Phone watchlist matching | No hardware entry | `analyzers/PhoneChecks.cs:139` |
| Online update check | Does not exist (offline bundle only) | no HttpClient outside `ExternalIpProbe.cs` |
