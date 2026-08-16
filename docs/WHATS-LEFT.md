# What's left — the single ledger

One short line per item, no jargon. This is now the **only** status file; the separate technical
`BACKLOG.md` ledger was folded in here and deleted on 2026-08-15, so the IDs below are the ones cited
from `VM-TEST-PLAN.md`, `CLAUDE.md` and a few source comments. Updated 2026-08-16.

**Tick a box in the same commit that ships the item.** A row is only ticked once it has been run on
a real machine of that OS — see the rule at the bottom of this file.

## Where we are

| | |
|---|---|
| Gateways designed + built | **17 of 18** — only "Encrypted-Content Sweep" is still waiting on your approval |
| Features **finished** | **33** |
| Features **deliberately skipped** | **1** |
| Features **still to build** | **99** |  <!-- net-1/core-5/test-2/lic-2 closed; pkg-4/lic-1 opened -->
| Things we will **never** build | **5** |

Of the 99 left:

| | How many | What it means |
|---|---|---|
| 🔥 Must fix | **7** | Either broken today, or blocking something we claim the tool does |
| 🟠 Important | **16** | A real thing a top-tier tool does and we don't |
| 🟡 Nice to have | **48** | Makes existing features deeper or tougher |
| 🔵 Polish | **30** | Small, cosmetic, or defensive-only |

**Latest: the OUTRIDER catch-up list (A9–A13) is done, 13 Aug.** Nine features closed — but the
review and audit opened nine new smaller items, which is why the total didn't drop. That's normal
and it's the process working: the gates found **9 serious bugs that all the tests passed straight
over.**

> ⚠️ **The biggest gap isn't in this list.** Nearly all the Windows and Linux code has **never once
> been run on Windows or Linux** — everything so far was built on a Mac. That's what the VM testing
> is for: see **`VM-TEST-PLAN.md`**.

Three of the 🔥 are **paused on your instruction** and won't be picked up without you saying so.
Two more aren't coding at all — they're the signing keys and the databases, which have to be done
outside this repo.

---

## 🔥 Must fix (7)

- [ ] **#15-1** ⛔ The Mac file-activity log (FSEvents) reads 174 files and finds **nothing**. The format changed and our reader doesn't know the new one. *Paused.*
- [ ] **#15-2** ⛔-adjacent Other Mac folders may have the same "we're looking in the wrong place" bug. Two are already confirmed wrong. Nobody has checked the rest.
- [ ] **#11-1** ⛔ On a truncated or damaged disk image, deleted-file recovery can report a file as deleted **when it wasn't**. *Paused.*
- [ ] **#11-2** ⛔ If someone points `--output` at a shortcut, the tool can write onto the seized disk. *Paused.*
- [x] **rpt-7** ✅ **FIXED 16 Aug, measured on the Windows VM. 177 MB → 8.06 MB, and the report opens.** Gateway #19 built as approved: (1) a **NoiseClassifier** that TAGS high-churn OS paths and (with opt-in `--since`) stale facts, never drops them — rules are an embedded JSON file overridable from the sidecar, each carrying a printed reason; (2) a **report volume budget** of 5,000 facts per sub-artifact with an absolute **evidentiary floor** — anything scored Medium or above, and every Critical CSAM/FDE/IoC finding, is carried regardless of the cap, so only unflagged facts can ever be omitted; (3) **pagination** (250 rows/page) plus a noise toggle in every fact table. `facts.json` is written BEFORE the budget is applied and stays complete at 168 MB. Re-run of the same `-m all -t C:` scan: 203,438 facts in **2m 34s** (1,320 items/sec), `report.html` **8,057,440 bytes**, footprint discloses *"195000 fact(s) across 1 sub-artifact(s) are NOT inlined … (NTFS $MFT (Deleted) 5000 of 200000)"* and the table itself carries the banner *"Showing 5,000 of 2,00,000 facts."* Verified in Edge on the VM: the page renders (screenshot captured, 10.6s wall-clock for a cold headless load), 5,000 `fact-row` elements exist in the DOM for print-completeness while **9,504 carry `page-hidden`, i.e. exactly 250 rows visible on page 1**. ⚠️ Two honest limits found while building it: path rules can only match a fact carrying a FULL path, and the `$MFT` deleted walk emits `file_name` alone — so those 200k records are unreachable by any path rule (only 41 facts host-wide matched a churn rule); `--since` is the control that reaches them, which is why its field list had to be widened to the walk's own `si_modified_utc` naming — without that the recency filter would have silently skipped the exact records it exists to thin. Both are disclosed in the footprint on every run. **Print verified by the user interactively, 16 Aug** — the regenerated 7.58 MB full-system report opens without the browser's not-responding prompt, and Ctrl+P renders the light print theme. Headless print-to-PDF of a report this size still wedges THIS VM (it ran out of memory mid-render, `8007 05af` commit limit, Edge processes stuck), so the automated print check remains VM-capacity-bound, not code-bound.
- [ ] **#11-3** Mac thumbnail cache — shows you a **picture** of a deleted file even when the file is gone forever. Best deleted-file evidence on a Mac. Not built.
- [x] **lic-2** ✅ **FIXED 16 Aug, proven on both real machines. One licence = one physical medium, whatever its bus.** A licence now binds to the disk the tool binary actually sits on — USB stick, external SSD or internal disk, all the same rule — so it travels with the kit to any seized machine and dies the moment it is copied to a different medium. Proof on the Mac, with a real external Samsung PSSD T7 over USB: the tool run from the T7 fingerprints `1740636e…` (independently reconciled as `SHA-256(S6XPNS0T722830R ‖ salt)`, the T7's own serial), the tool run from the internal disk fingerprints `3169bd4e…` — **unchanged**, so existing licences keep working; a licence minted on the T7 ran a scan from the T7 (542 facts) and was **refused with `SerialMismatch`** the moment the same licence was used with the tool on the internal disk. Both volumes on the T7 (exFAT `disk5` and the APFS container `disk6`) give the **same** fingerprint — it binds to the device, not the volume. Proof on the Windows VM: from `C:` it resolves `PHYSICALDRIVE0` and the fingerprint is unchanged (`vm.lic` still valid), and from `E:` — a genuinely different physical disk — it now identifies `PHYSICALDRIVE1` as the tool's disk and **hard-fails** rather than silently borrowing `C:`'s serial. Three readers, three root causes, all closed: Windows never looked at the tool volume at all; macOS looked, missed (because `system_profiler SPUSBDataType` returns an **empty array** on modern macOS, so no USB storage is discoverable there) and then **fell back to "the host's sole storage serial"** — the fallback WAS the bug, and it is deleted; Linux looked correctly but only ever read `/sys/block/<disk>/device/serial`, a SCSI attribute a USB bridge does not publish, so it could never bind to a stick — it now walks the real sysfs ancestor chain to the usb_device's own `serial`. ⚠️ **Linux remains UNVERIFIED** — no Linux VM exists, so only the pure path logic is fixture-tested; do not report Linux binding as working until it runs on real hardware with a real stick.
- [ ] **#8-1** The real signing keys still need making on an offline machine. *Not coding — the build already refuses to ship without them.*
- [ ] **pkg-1** Half the offline databases aren't bundled yet. *Not coding — downloading, licence-checking and packaging.*

## 🟠 Important (23)

**The OUTRIDER catch-up list — ALL DONE, 13 Aug:**

- [x] **A9** Camera make/model/owner from photos ✅ *proved on two real photos — iPhone 15 Pro and OnePlus Nord CE 2, and now on Windows too (Nikon D7500, 15 Aug).* One limit: shown only on already-flagged images, and the report now says so out loud.
- [x] **A10** Mark a shortcut whose real file has been deleted or moved ✅ *proved on the Windows VM, 15 Aug — exists/missing on the boot volume, and every status `undeterminable` when the target is a separate mounted volume.* Fixed there: shortcuts with no readable target used to show a blank status instead of saying why.
- [x] **A11** A "what we looked for" table ✅ *including what we did NOT look for, which is the whole point of it.*
- [x] **A12** A header showing how much was scanned and how long it took ✅
- [x] **A13a** Whole-word-only keyword matching — **was already built.** It's the default; a list named `something.substr.txt` opts back into loose matching. The row was wrong, not the code.
- [x] **A13b** List filenames inside ZIPs without opening them ✅ *read 3 real archives on this Mac, and one on the Windows VM, 15 Aug — counts matched Windows' own reader.*
- [x] **A13c** Wi-Fi networks in range ⚠️ *impossible on modern macOS without popping a permission box on the seized machine — so Windows/Linux only, and the report explains why.*
- [x] **A13d** Firewall settings ✅ *matches what this Mac actually reports.*
- [x] **A13e** Windows services, including dodgy-looking install paths ⚠️ *Windows-only — needs the VM.*

**New, small items the review and audit turned up:**

- [x] **net-1** 🟠 **Done 16 Aug — and it is opt-IN, not opt-out.** The tool used to ask an internet server for your public IP on every live scan with no way to turn it off. On a seized machine that is an outbound connection the operator never authorised and cannot recall. Opt-out was the wrong shape: offline-first means the default pass emits **nothing**, so the lookup now runs only under an explicit `--external-ip`. **Proven on the Windows VM, 16 Aug:** the default `crossplatform.liveioc` run emits **0** External IP facts and discloses *"NOT sought — the external-IP lookup is opt-in (`--external-ip`) and was not enabled for this run. No outbound request was made and no packet left this host … NOT a finding that the target has no internet connectivity."*; the same scan with `--external-ip` returns a real public IP (`106.192.203.69`) and logs *"GET https://api.ipify.org succeeded."* Gated once inside `ExternalIpProbe`, before any `HttpClient` is constructed, so all three OS collectors are covered by one guard and there is structurally no path to a request when it is off. The report's scan-settings table carries its own row saying a blank external IP is a deliberate choice. Earlier, 15 Aug: macOS was firing the probe **twice** per scan (OS Artifacts and Live/IoC both collected it); OS Artifacts now delegates, so one module owns it.
- [ ] **rpt-5 / rpt-6** Camera info only appears on flagged images; the settings table is missing two options. 🟡
- [ ] **core-4** Three near-identical text-cleaning functions, and the weakest one is the most used. 🟡
- [ ] Four smaller ones — very large ZIPs now skipped, Linux multi-antenna Wi-Fi, two silent-empty edge cases. 🟡🔵
- [x] **seed-1** The camera photo built into both VM seed scripts was corrupt and had never once been written — the scripts carried on regardless, so a missing photo looked like a failing EXIF feature. Fixed 15 Aug, with a test that decodes the blob. 🟠
- [x] **#15-10** 🔥 Attaching seized media as a *folder* (instead of giving it a drive letter) made the tool read the **examiner's own disk** and report it as the evidence — including saying a file the suspect "deleted" was missing, when nothing of the sort had happened. It asked which drive letter the path had; it now asks the operating system which disk actually holds it. Found and fixed on the VM, 15 Aug.
- [ ] **usn-1** 🔥 The Windows change-journal reader **cannot work on any live Windows machine.** The journal's data lives behind a structure our disk reader deliberately refuses to follow, and Windows blocks the ordinary way in. Confirmed on the VM 15 Aug with the journal enabled and full. It says so honestly, but it has never returned a single record and won't until the reader learns to follow that structure.
- [x] **osm-1** 🟠 "OS Artifacts" (installed apps, users, network config) was **not built for Windows or Linux** — only macOS, so it returned an empty section that read like a finding about the machine. **Windows is now built and proven on the VM, 15 Aug: 48 facts, every count reconciled against the machine's own registry** — 39 installed applications (33 HKLM 64-bit + 5 WOW6432Node + 1 HKCU, exact), 4 user accounts (exact match to ProfileList), 2 saved networks (exact), last-logged-on user, OS install info, hardware/BIOS. Mapped drives 0, confirmed genuinely empty (`HKCU:\Network` has no entries). Everything reads off raw sectors — no atime touched, no file lock applies. **Two bugs the Mac test suite could never have caught, both found by the real run and fixed:** the time zone was reported as `4294966966` because a *signed* registry value was read unsigned (India is `-330` / UTC+05:30), and the whole hardware/BIOS row came back blank because those firmware values are published at boot to the *live* registry and are never flushed to the on-disk hive — `reg query` on the same host showed `VMware, Inc.` all along. **Linux is written but UNVERIFIED — deferred by agreement (16 Aug) until a Linux VM is available to test on; do not mark it done before then.** Sub-artifacts another module already collects (USB history, scheduled tasks, live network, services, firewall, external IP) are deliberately not duplicated here; the report says so rather than leaving a blank that reads as absence.
- [x] **pii-1** 🟠 In Lab mode, 54,587 of the run's findings were phone-number "hits" — every one a Windows build number (`26100.8972`) inside a component filename. Fixed 15 Aug by teaching the phone rule that a dot-separated build number is not a phone number; the same scan now reports **377**. Real dotted phone numbers still match.
- [x] **core-5** 🔥 **Ctrl-C destroyed the disclosure record — found and fixed 16 Aug.** A real Ctrl-C keypress on the Windows VM left `--output` **created but completely empty**: no `footprint.json`, so every side effect already caused on the seized machine was recorded nowhere. Cause: System.CommandLine's `ProcessTerminationTimeout` defaults to **2 seconds** — it cancels the token, waits 2s, then force-kills (exit 130), so any cancellation that takes longer than 2s to unwind is killed mid-write. macOS hid it because a small scan unwinds in ~1s. Isolated repro against the same package: 8s of cleanup is LOST at the 2s default and COMPLETES at 30s. Fixed by setting the timeout to 30s at the single `InvokeAsync` site. **Re-proven by keypress on the VM:** the folder now holds `footprint.json` ONLY, carrying the `SCAN CANCELLED BEFORE COMPLETION` marker and the execution-trace disclosure, with no half-finished report.
- [ ] **lnk-2** Nothing has yet exercised the shortcut prober's overall time/count budget — it needs a machine with a network drive that never answers. 🔵

**Everything else in this tier:**

- [x] **#1-1** Windows disk reader — it *was* wired in, but it had never resolved a single file: two defects (a missing directory map, and unaligned volume reads) meant it served nothing and every locked artifact was quietly lost. Fixed and proven on the VM, 15 Aug — 399,262 paths resolved, every phase-1a/1b artifact now reads off raw sectors.
- [ ] **amc-1** On a freshly built machine most Amcache entries hold only a program ID and a hash — no path, publisher or version. Confirmed to be the hive's own content, not our parsing, so there is nothing to fix here; noted so a thin Amcache table is not mistaken for a bug. 🔵
- [ ] **#1-2** Mac keychain passwords — the OS pops a prompt per item, so we currently get none.
- [ ] **#2-1** Saved browser passwords/cookies are recorded as "present" but never decrypted.
- [ ] **#4-1** ⛔ The national known-good hash database is 14× too big for how we load it. *Paused.*
- [ ] **#6-1** Windows: we don't show what command a running program was started with, or who runs it.
- [ ] **#6-2** Network broadcast addresses are being listed as if they were real devices. Inflates the device count in every report so far.
- [ ] **#7-1** 🔥 **Worse than previously recorded — confirmed on the Windows VM 15 Aug.** The driver is not merely un-recorded on unload, the **service is never removed at all**. After a failed capture, `winpmem` remains registered in SCM (`HKLM\SYSTEM\CurrentControlSet\Services\winpmem`, StartType Manual) pointing at an already-deleted `%TEMP%\*.sys`. That is a permanent, undisclosed modification to the seized machine, and it showed up in our own service listing as a phantom entry. Must uninstall the service in a `finally`, and disclose it.
- [ ] **#7-15** 🔥 **Windows full RAM capture is impossible with the shipped acquirer.** WinPmem's driver is on Microsoft's vulnerable-driver blocklist (on by default in Win11): `could not start service: This driver has been blocked from loading`. Not HVCI — VBS is off on the test VM. Needs a Gateway Review to select a non-blocklisted acquirer. Two contributing bugs already fixed 15 Aug: wrong CLI args (`--format raw -o` → `acquire <dest>`) and an unevidenced "blocked by HVCI/VBS" claim hardcoded onto every non-zero exit.
- [ ] **#7-2** In Lab Mode the report shows **your** computer's RAM size, not the seized machine's.
- [x] **#8-2** ✅ USB licence-binding — **run on real Windows and real external USB hardware, 16 Aug.** The Windows serial reader was hardware-verified for the first time (fingerprint reconciled byte-for-byte against `Win32_DiskDrive`), and the whole scheme was found bound to the wrong thing and fixed — see **lic-2**. Linux hardware is still untouched.
- [ ] **#11-4** Deleted-file recovery under-reports on large Mac drives.
- [ ] **#14-1** Encrypted-file detection only looks in known folders — miss anything in `/tmp`. *Needs your gateway approval.*
- [ ] **#14-2** Encrypted files under 5 MB are skipped entirely. *Needs your gateway approval.*
- [ ] **#15-3** macOS already logs its own deletions with full paths — we collect it but don't surface it as deleted-file evidence.
- [ ] **#15-4** Windows Event Logs aren't read at all. Biggest missing evidence source we have.
- [ ] **rpt-1** Exported CSV/JSON hides passwords but not PINs, tokens or SSH keys.
- [ ] **core-1** Pointing at a seized disk still reads **your** machine's processes and network — and now can send packets on your lab's network. Same root cause as #7-2.
- [~] **pkg-2** We claim the tool leaves nothing behind. **Half-proven 16 Aug:** an NTFS change-journal census on Windows shows **no collector writes anything outside `--output`**, and the writes that do happen (our own Prefetch/Amcache trace, and the litter from the licence gate's PowerShell child) are now **disclosed on every run** instead of being silently absent from the report. Still to prove: the same census against the **NativeAOT single-file** build, which may extract native libraries to the target's temp.
- [ ] **pkg-3** Final round: app icon, splash screen, signed installers, antivirus compatibility.
- [ ] **pkg-4** 🟠 **The publish story isn't set up yet — its own session.** `ForenSight.Cli.csproj` sets
  `IsAotCompatible` (so AOT warnings are *analysed*) but never `PublishAot`, and carries no
  `RuntimeIdentifiers`, no `PublishSingleFile`, no `SelfContained`, and no product/version/icon metadata —
  every publish flag is typed by hand on the command line today. So the shipped artifact is a
  self-extracting single-file bundle, **not** the NativeAOT build CLAUDE.md §12 settles on. What IS verified
  (16 Aug): that bundle extracts nothing to the target's `%TEMP%` — no `.net*` dir, nothing matching
  `*triage*`, and the NTFS change-journal census of a full scan saw no such write either. **Blocked before
  it can even be attempted:** the VM has no MSVC toolchain, no Visual Studio, no Windows SDK and no cached
  ILCompiler, all required for an AOT win-x64 publish, and cross-publishing from the Mac is ruled out
  (NuGet times out fetching the Windows runtime packs). Prerequisite: install VS Build Tools + Windows SDK
  on the VM. Then walk AOT's reflection limits — the JSON layer is already source-generated via
  `ForenSightJsonContext`, which is normally the hard part. Pairs naturally with **pkg-3**, since icon,
  version metadata and signing all land in the same csproj work.
- [ ] **lic-1** 🟠 **The licence gate shells out to PowerShell on every single run, and that is now the
  largest remaining source of on-target writes.** `SerialReaderWindows` runs `powershell -NoProfile
  -NonInteractive -Command Get-CimInstance Win32_DiskDrive` to read the controller serial. Measured cost on
  the seized machine per run (NTFS change-journal census, 16 Aug): AMSI probe files
  `%LOCALAPPDATA%\Temp\__PSScriptPolicyTest_<random>.ps1/.psm1` created then deleted (deletion is itself
  journaled and lands in `$Extend\$Deleted`), `…\PowerShell\StartupProfileData-NonInteractive` rewritten,
  a `POWERSHELL.EXE` prefetch entry, and a PowerShell Operational EVTX write. All of it is now **disclosed**
  (16 Aug) rather than hidden, but disclosure is not removal. A native WMI/SetupAPI read would delete the
  whole category at once. It also happens *before any module is selected*, so it is unavoidable on every
  run including a refused one — and NativeAOT will force the question anyway, since a child-process
  shell-out is exactly what **pkg-4** wants gone. Do it with pkg-4, not before.

## 🟡 Nice to have (43)

Depth and hardening. Nothing here is broken — it's existing features going further.

- [x] **A13b–A13e** — all built 13 Aug, listed above.
- [ ] **#1-3, #6-4** Mac facts are gathered by running small system commands; doing it natively would leave fewer traces.
- [ ] **#2-2, #2-3** Browser cache/local-storage depth; Mac/Linux reads still touch file timestamps.
- [ ] **#3-1** Let a lab supply its own file-category rules.
- [ ] **#3-2** Much faster file listing on Windows.
- [ ] **#4-2, #4-3** Malware rules re-read every file (should scan in memory); a bad keyword list can still slow a scan.
- [ ] **#5-1, #5-2** Stronger proof a file really is encrypted; read Mac disk-encryption headers directly.
- [ ] **#6-3** Screenshot at seizure works on Mac only.
- [ ] **#7-3 – #7-7** Memory capture: Linux fallback, Windows partial dump, reading dumps, ARM Linux, and no successful real capture yet.
- [ ] **#8-3, #8-4** Licence binding is approximate for internal drives; a licence that allows nothing looks like a successful empty scan.
- [ ] **#11-5 – #11-7** More deleted-file sources (Windows journal, HFS+), tougher parsers, retry when unmounting fails.
- [ ] **#12-1** Carving: files split into 3+ pieces, and many more file types.
- [ ] **#15-5 – #15-14** Spotlight, Mac unified logs, compressed Linux logs, multi-user coverage, and several parser accuracy limits.
- [ ] **rpt-2 – rpt-4** Say clearly when part of a scan failed; big reports still build every row; date filter can drop untimed rows.
- [ ] **core-2** No per-module timeout. 🟡
- [~] **core-3** Ctrl-C cancel — **proven end-to-end on macOS 16 Aug** with a real `SIGINT`: the scan stops in 1s, writes **only** `footprint.json` (no half-finished report), carries the `SCAN CANCELLED BEFORE COMPLETION` marker, and tells the operator to keep the partial log with the case. **Windows half still unproven** — three ways of delivering a console Ctrl-C over SSH all failed to reach the process; see `WINDOWS-VM-PROGRESS.md` for what to try next. 🟡
- [x] **test-1** Fixed 15 Aug — the headless-GUI boot threw on a background thread and killed the whole run. Root cause: the `try` ended before the dispatcher loop started. Full suite now completes 1100/1100 on Windows.
- [x] **test-2** **The `LicensePickerAndRefusalTests` flake is fixed, 16 Aug.** Six tests failed in roughly half of all full-suite runs while passing 8/8 in isolation — and it was **not macOS-only**, it hit the Windows VM too once enough runs were observed. Single root cause: the headless boot called `Dispatcher.UIThread.MainLoop()`, which is unsupported on Avalonia's headless platform and throws `PlatformNotSupportedException`; the loop died instantly and every UI-thread wait afterwards failed as collateral. Replaced with a `Dispatcher.UIThread.RunJobs()` pump on the dispatcher's own thread — the supported headless equivalent. **1143/1143 on three consecutive full-suite runs.** The remaining known flake is `Nothing_is_emitted_outside_the_declared_output_directory`. 🟡

## 🔵 Polish (31)

Small stuff — file-type odds and ends, CLI conveniences, defensive guards for things nobody can
currently reach, and a handful of low-value artifact parsers.

- [ ] **#2-4** Say which browser tabs were open, not just that a session file exists.
- [ ] **#3-3** Read the real OS user list instead of guessing from home-folder names.
- [ ] **#3-5** The 500-archives-per-scan ZIP cap has never been tested.
- [ ] **#4-4** A `--hash-all` flag for when the hash list carries no file sizes.
- [ ] **#4-5** A filename with a newline in it could smuggle a fake path into malware findings.
- [ ] **#4-6** A file whose name starts with `-` can still be misread as a command flag.
- [ ] **#5-3** Only ZIP's "is it encrypted" bit is read; RAR and 7z aren't.
- [ ] **#6-5** Mac login items — partial recovery only.
- [ ] **#6-6** Linux process start times assume a fixed clock tick that isn't always right.
- [ ] **#6-7** On a machine with two Wi-Fi adapters we silently use the first one.
- [ ] **#6-8** Mac firewall reports an all-blank result when it doesn't recognise the output.
- [ ] **#7-8** Memory images can't be written in the AFF4 or `.dmp` formats other tools expect.
- [ ] **#7-9** Writing a >4 GB memory image to a FAT32 stick will fail; we don't check first.
- [ ] **#7-10** No sanity floor on a suspiciously small memory image.
- [ ] **#7-11** Windows memory capture doesn't ask for the debug privilege it may need.
- [ ] **#7-12** A crafted path in a report link isn't guarded against `..` escapes.
- [ ] **#7-13** We don't detect when the output drive forbids running programs.
- [ ] **#7-14** Nothing stops you pointing memory capture's output at the seized disk itself.
- [ ] **#8-5** The tool's self-integrity check re-reads its own file instead of checking in memory.
- [ ] **#11-8** Two operator foot-guns in deleted-file recovery aren't written down anywhere.
- [ ] **#12-2** Carving without a file header sometimes grabs more than it should.
- [ ] **#13-1** The search thesaurus misses some obvious synonyms.
- [ ] **#13-2** A few CLI filter combinations aren't accepted that should be.
- [ ] **#15-15** No test guards a Linux log reader that keeps the wrong end of a long file.
- [ ] **#15-16** Only 6 old Amcache fields are decoded; older Windows installs lose detail.
- [ ] **#15-17** Mac login-item files are read as loose text, not properly unpacked.
- [ ] **#15-18** Four small Mac artifacts aren't read at all (`.DS_Store`, recent items, Gatekeeper DB, disk log).
- [ ] **#15-19** Linux GVFS metadata, and the old RPM database format, aren't read.
- [ ] **#15-20** Windows shortcut files: the embedded target-ID list isn't decoded.
- [ ] **#15-21** Rotated logs (`.1`, `.gz`) are never looked at, on any OS.
- [ ] **#15-22** A rare UNC service path (`\??\UNC\...`) is expanded wrongly.

---

## ❌ We will never build these (5)

- Breaking encryption or cracking passwords.
- Scanning the memory of running programs / malware sandboxing.
- CSAM detection — out of scope by your directive.
- Capturing physical RAM on Apple Silicon — the OS makes it impossible. We say so instead of faking it.
- BitLocker recovery on Mac/Linux — the flag exists and correctly does nothing.

---

**One rule worth repeating:** a feature is only ticked off after it has been **run on a real
machine** and shown to reach real data. A passing test suite proves nothing here — this tool is
built to return "nothing found" rather than crash, so a completely broken collector and a correctly
empty one look identical to a test. That exact bug shipped once already and went unnoticed for a
week.
