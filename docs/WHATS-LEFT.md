# What's left — the single ledger

One short line per item, no jargon. This is now the **only** status file; the separate technical
`BACKLOG.md` ledger was folded in here and deleted on 2026-08-15, so the IDs below are the ones cited
from `WINDOWS-VM-PROGRESS.md`, `LINUX-VM-PROGRESS.md`, `CLAUDE.md` and a few source comments. Updated 2026-08-17, after the Linux VM pass; the report redesign round (2026-11-22) is added below, and the August counts have not been re-checked since.

**Tick a box in the same commit that ships the item.** A row is only ticked once it has been run on
a real machine of that OS — see the rule at the bottom of this file.

## Where we are

| | |
|---|---|
| Gateways designed + built | **17 of 18** — only "Encrypted-Content Sweep" is still waiting on your approval. Two *more* gateways are still needed for the priority list — a Windows RAM acquirer and macOS Unified Logs (EVTX #20, Linux containers #21 and Spotlight #22 are built) — see `PRIORITY-BUILD.md`. |
| Features **finished** | **39** |
| Features **deliberately skipped** | **1** |
| Features **still to build** | **104** |  <!-- Linux pass closed: #3-3, 2 silent-empty Wi-Fi/firewall, 2 of #7-3..7-7, test-4. Opened: rpt-8, test-3, lnx-1, lnx-2. -->
| Things we will **never** build | **5** |

Of the 104 left (counted by **ID**, not by bullet — a row like "#15-5 – #15-14" is ten of them):

| | How many | What it means |
|---|---|---|
| 🔥 Must fix | **11** | Either broken today, or blocking something we claim the tool does |
| 🟠 Important | **18** | A real thing a top-tier tool does and we don't |
| 🟡 Nice to have | **40** | Makes existing features deeper or tougher |
| 🔵 Polish | **35** | Small, cosmetic, or defensive-only |

Seven of the 🔥 sit in the Must-fix section below; the other three (`usn-1`, `#7-1`, `#7-15`) are
filed with their own module in 🟠 Important and carry a 🔥 mark there. The four tier counts above are
by emoji and add to 104; the section headings count rows in that section, so they differ.

**Latest: the Linux VM pass, 16–17 Aug — the last of the three OSes has now been run on real
hardware.** Ubuntu 26.04 on ARM64. Nothing about it moved the total much, because it did what the
Windows pass did: it closed a handful of rows and opened a few new ones, and mostly it found
**eleven real bugs in code that had already passed every test** —

- `LinuxAuthCollector` hardcoded a 384-byte `utmp` record; aarch64's is **400**, so every login
  record on ARM was garbage (a timestamp field was being read as an IP address).
- Elevated home discovery resolved "all user homes" as **siblings of the current home** — and
  ForenSight is elevated-only, so under `sudo` that is `/root`, whose siblings are `/bin`, `/etc`,
  `/usr`. It scanned the filesystem root and reported *"scope = all resolved user homes"*. Browser,
  shell history, SSH keys, Trash, wallets, persistence and recent files all returned **nothing** on
  every Linux host, while the report actively said the ground had been covered.
- An IPv6 byte-index bug threw an uncaught exception that zeroed the **entire** Network Connections
  surface — including the IPv4 rows that had parsed fine. It had never once worked on Linux.
- The browser collector only knew `~/.config/<browser>`; Ubuntu ships Chromium and Firefox as
  **snaps**, so on the most common Linux desktop it found nothing at all.
- The ext4 deleted-file tier counted erased journal blocks as deleted files — **2,414 of 3,820
  reported deletions never existed.** That is fabricated evidence, and it is now the second time
  that class of bug has been caught (see `#11-1`).
- Trash deletion times were reported in the deleting machine's local zone as if they were UTC — a
  flat 5h30m error on this host.
- systemd units were **double-counted** (620 reported, 319 real) because `/lib` is a symlink to
  `/usr/lib` on every modern distro and only the final path component was being resolved.
- `cpu_type` was blank on **every ARM64 host in existence** — `model name` is an x86-only
  `/proc/cpuinfo` field.
- Linux RAM capture passed the wrong arguments to AVML and so **could never have worked on either
  architecture**; fixing it produced the first successful real memory capture anywhere in this
  project (3.95 GiB LiME image, hash-verified).
- File Category returned zero facts against a `--target` full of planted files and said **nothing**
  about not having searched it.
- Wi-Fi and firewall were all three correct and none of them said whether a surface was empty or
  never reached.

> ⚠️ **All three OSes have now been run on real hardware** — macOS throughout, Windows 15–16 Aug,
> Linux 16–17 Aug. The old "none of the Windows/Linux code has ever executed" warning is retired.
> What is *not* retired: every row below is still only ticked once it has produced real facts on a
> real machine of that OS, and several rows are explicitly marked as verified on one OS and not the
> others. See `WINDOWS-VM-PROGRESS.md`, `LINUX-VM-PROGRESS.md`.

Three of the 🔥 are **paused on your instruction** and won't be picked up without you saying so.
Two more aren't coding at all — they're the signing keys and the databases, which have to be done
outside this repo.

---

## Latest: report wording and redesign round (2026-11-19 to 2026-11-22)

Done and reviewed by the operator: every report screen on all five report kinds (Windows, macOS, Linux, iPhone, Android) was rewritten to `docs/WRITING-STANDARD.md` and restructured to `docs/REPORT-REDESIGN-PRINCIPLES.md` (61 rules). Closed with one code review, one security audit (no vulnerabilities), the Mac suites green (C# 6,824 passed, report 213 passed) and `template.html` rebuilt into `Resources/`.

Still open from this round:

- [ ] CI test filter on the Windows VM and the Linux VM for the round's final commit.
- [ ] Real-host check of the Chromium extension-name change (leftover entries show the id; unpacked extensions keep their name): needs a new Windows scan.
- [ ] Desktop GUI: apply the redesign principles and the writing standard to the Avalonia screens.
- [ ] Operator decisions: restore the Steps view on Correlated Finding artifact pages; reword the licence refusal "CLOCK ROLLBACK SUSPECTED"; the email-collapse trade-off (a real `abc1jane@x.com` beside `jane@x.com` still folds).
- [ ] Glued-email folding in tables learns addresses only from Keyword Hits; the Media Gallery learns from every module.
- [ ] Dashboard: Scan Activity, Integrity and Malware cards stretch with 30 to 66 px empty at the bottom.
- [ ] Device Summary timeline zooms on Ctrl+wheel only and has no double-click reset (shared chart helper in `evkit.js`).
- [ ] Calendar and Screen Time phone views are not reachable on either phone sample; checked on Mac data only.
- [ ] iPhone Contact Interactions show raw bundle ids (`com.airbnb.app`).
- [ ] Body and preview text in `doc-reader`, `content`, `evidence-chain`, `conversation`, `event-timeline` still cut with "…"; move them to the `summaryLine` helper.
- [ ] Malware Detection coverage readers are inline in `mount()`; pull them out as pure helpers so the old/new wording test covers them.
- [ ] Phone hero headline tier choice has no test.
- [ ] Report has no Content-Security-Policy meta tag (hardening, not a finding).

## 🔥 Must fix (8 open in this section)

- [ ] **#15-1** ⛔ The Mac file-activity log (FSEvents) reads 174 files and finds **nothing**. The format changed and our reader doesn't know the new one. *Paused.*
- [ ] **#15-2** ⛔-adjacent Other Mac folders may have the same "we're looking in the wrong place" bug. Two are already confirmed wrong. Nobody has checked the rest.
- [ ] **#11-1** ⛔ On a truncated or damaged disk image, deleted-file recovery can report a file as deleted **when it wasn't**. *Paused.*
- [ ] **#11-2** ⛔ If someone points `--output` at a shortcut, the tool can write onto the seized disk. *Paused.*
- [x] **rpt-7** ✅ **FIXED 16 Aug, measured on the Windows VM. 177 MB → 8.06 MB, and the report opens.** Gateway #19 built as approved: (1) a **NoiseClassifier** that TAGS high-churn OS paths and (with opt-in `--since`) stale facts, never drops them — rules are an embedded JSON file overridable from the sidecar, each carrying a printed reason; (2) a **report volume budget** of 5,000 facts per sub-artifact with an absolute **evidentiary floor** — anything scored Medium or above, and every Critical FDE/IoC finding, is carried regardless of the cap, so only unflagged facts can ever be omitted; (3) **pagination** (250 rows/page) plus a noise toggle in every fact table. `facts.json` is written BEFORE the budget is applied and stays complete at 168 MB. Re-run of the same `-m all -t C:` scan: 203,438 facts in **2m 34s** (1,320 items/sec), `report.html` **8,057,440 bytes**, footprint discloses *"195000 fact(s) across 1 sub-artifact(s) are NOT inlined … (NTFS $MFT (Deleted) 5000 of 200000)"* and the table itself carries the banner *"Showing 5,000 of 2,00,000 facts."* Verified in Edge on the VM: the page renders (screenshot captured, 10.6s wall-clock for a cold headless load), 5,000 `fact-row` elements exist in the DOM for print-completeness while **9,504 carry `page-hidden`, i.e. exactly 250 rows visible on page 1**. ⚠️ Two honest limits found while building it: path rules can only match a fact carrying a FULL path, and the `$MFT` deleted walk emits `file_name` alone — so those 200k records are unreachable by any path rule (only 41 facts host-wide matched a churn rule); `--since` is the control that reaches them, which is why its field list had to be widened to the walk's own `si_modified_utc` naming — without that the recency filter would have silently skipped the exact records it exists to thin. Both are disclosed in the footprint on every run. **Print verified by the user interactively, 16 Aug** — the regenerated 7.58 MB full-system report opens without the browser's not-responding prompt, and Ctrl+P renders the light print theme. Headless print-to-PDF of a report this size still wedges THIS VM (it ran out of memory mid-render, `8007 05af` commit limit, Edge processes stuck), so the automated print check remains VM-capacity-bound, not code-bound.
- [x] **#11-3** Mac thumbnail cache — **BUILT 2026-08-23.** Mount → read → unmount proven on real hardware. Two ceilings found by running it: the cache is a kernel-enforced DataVault that denies **root**, so it is reachable only inside an existing local snapshot (creating one was **declined** — it writes to evidence), and `index.sqlite` carries no path or filename, only an inode. Row-return after the `basic_files` schema fix is still unverified.
- [x] **lic-2** ✅ **FIXED 16 Aug, proven on both real machines. One licence = one physical medium, whatever its bus.** A licence now binds to the disk the tool binary actually sits on — USB stick, external SSD or internal disk, all the same rule — so it travels with the kit to any seized machine and dies the moment it is copied to a different medium. Proof on the Mac, with a real external Samsung PSSD T7 over USB: the tool run from the T7 fingerprints `1740636e…` (independently reconciled as `SHA-256(S6XPNS0T722830R ‖ salt)`, the T7's own serial), the tool run from the internal disk fingerprints `3169bd4e…` — **unchanged**, so existing licences keep working; a licence minted on the T7 ran a scan from the T7 (542 facts) and was **refused with `SerialMismatch`** the moment the same licence was used with the tool on the internal disk. Both volumes on the T7 (exFAT `disk5` and the APFS container `disk6`) give the **same** fingerprint — it binds to the device, not the volume. Proof on the Windows VM: from `C:` it resolves `PHYSICALDRIVE0` and the fingerprint is unchanged (`vm.lic` still valid), and from `E:` — a genuinely different physical disk — it now identifies `PHYSICALDRIVE1` as the tool's disk and **hard-fails** rather than silently borrowing `C:`'s serial. Three readers, three root causes, all closed: Windows never looked at the tool volume at all; macOS looked, missed (because `system_profiler SPUSBDataType` returns an **empty array** on modern macOS, so no USB storage is discoverable there) and then **fell back to "the host's sole storage serial"** — the fallback WAS the bug, and it is deleted; Linux looked correctly but only ever read `/sys/block/<disk>/device/serial`, a SCSI attribute a USB bridge does not publish, so it could never bind to a stick — it now walks the real sysfs ancestor chain to the usb_device's own `serial`. **Linux proven 17 Aug on the ARM64 VM (internal-disk case):** the tool path resolved to `nvme0n1` → `/sys/block/nvme0n1/device/serial` = `VMware NVME_0000`, fingerprint `79d3dd04…`, reconciled byte-for-byte by recomputing `SHA-256(serial ‖ salt)` independently, and a VM-bound licence ran a real scan. All five negative paths REFUSE with exit code 2 and **create no output directory at all** — missing licence → `Missing`; licensee rewritten inside the signed payload → `InvalidSignature`; expiry back-dated inside the payload → `InvalidSignature` (signature checked *before* expiry, the right order); one bit flipped in the signature → `InvalidSignature`; genuinely signed but expired → `Expired`. ⚠️ **Still unverified on Linux:** the USB-bridge branch (the sysfs ancestor walk to the `usb_device`'s own `serial`) — this host's tool volume is the internal NVMe, so a real stick never exercised it; and clock-rollback against the `.forensight-hwm` high-water mark, and a licence bound to a *different* device's fingerprint (`issue-dev` can only bind to the host it runs on).
- [x] **carve-1** ✅ **Fixed and proven on a real host, 12 Sep — unallocated carving has now run for the first time.** Every sweep passed `--target /` or `C:\`; the carver accepted only a disk image or a `/dev/`-style path, so a mount point made it skip before reading a byte (all 9 recorded sweeps, same footprint line). It now asks the OS which device holds the target, reusing the resolvers that already existed: `LinuxDeletedCollector.ResolveBlockDevice` on Linux, `MacDeletedCollector.ResolveTargetAsync` (→ the `/dev/rdiskN` character device, since the buffered block device is EBUSY while mounted) on macOS, and `WindowsVolumeIdentity.TryGetVolumeGuidPath` on Windows — the volume GUID, **not** the `C:\` → `\\.\C:` transform the ticket asked for, because a volume mounted as a *directory* spells `C:\…` and is a different disk (#15-10). **Real-host run (macOS, 48 MB HFS+ image attached at `/Volumes/CARVE1`):** `--target /Volumes/CARVE1` → `stat -f %Sd` → `/dev/disk6s1` → container `/dev/disk6` → `/dev/rdisk6`, streamed; a 5,617,703-byte JPEG carved at `0x888000` **byte-exact, SHA-256 `15aa9e84…` identical to the source file**, and a 136-byte ZIP carved whole and re-opened to read its entry back. A tripwire test fails if this host's own volume root stops resolving to a device.

  **Making it run exposed three more defects, all fixed in the same pass, none of them findable without a real device:**
  - 🔥 **A guessed end skipped the surface behind it.** A footer-less, structure-less family (GZIP, TIFF, RAR, 7z) has no knowable length, so the carver guesses its whole `MaxBytes` budget — and then advanced the scan past that guess. One *genuine* 3-byte GZIP header inside `.fseventsd` over-carved 41 MB of the 48 MB volume and hid **both** files actually on it; the run reported 1 object and looked successful. The scan now resumes just past the header for an unconfirmed end (as Scalpel does) and only skips a whole object when a footer, a size-from-header or a structure walk **confirmed** the end.
  - 🔥 **A raw device refused almost every read.** macOS `/dev/rdiskN` rejects any read whose offset *or* length is off a block boundary — verified directly: offset 3 → EINVAL, a 100-byte read at offset 512 → EINVAL. The scan resumes at natural offsets, so the first such read threw `IOException: Invalid argument` and the whole collector was dropped mid-scan. New `AlignedDeviceStream` (common/) probes the accepted block size (512…4,096, not assumed) and widens every read to block bounds — the general form of the fix `WindowsRawVolumeReader.RunStream.ReadSectorAligned` already carried privately for NTFS runs.
  - 🟠 **Every carved ZIP was 18 bytes short and unopenable.** The EOCD is a 22-byte *record*; `PK\x05\x06` is only its first 4 bytes. A 136-byte archive carved as 118. Fixed (`FooterTrailerBytes`); a trailing archive *comment* past the record is still excluded, which is disclosed rather than guessed at.

  **Still unproven on a real host:** recovery of a *deleted* file off a live device. The disk-image fixture defeats itself — macOS honours TRIM on an `hdiutil`-attached image, so deleting the planted JPEG **zeroed its blocks** (0 JPEG SOI markers left anywhere on the device afterwards, checked). The live-file carve proves the read path end to end; deleted-content recovery stays covered only by synthetic-image tests. Wants one run against a physical disk or a VM whose virtual disk does not discard.

- [ ] **#8-1** The real signing keys still need making on an offline machine. *Not coding — the build already refuses to ship without them.*
- [ ] **pkg-1** Half the offline databases aren't bundled yet. *Not coding — downloading, licence-checking and packaging.*

## 🟠 Important (28 open in this section)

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
- [ ] Two smaller ones — very large ZIPs now skipped 🟡, Linux multi-antenna Wi-Fi 🔵. *(The two silent-empty edge cases in this row were closed 17 Aug on the Linux VM: `nmcli` exits 0 with an empty list both when there is no wireless interface and when the cache is empty — now stated rather than left as a bare empty surface; and the saved-Wi-Fi collector had no line for "listed fine, held nothing", the one case that was actually true. `ufw inactive` returning before netfilter is read is now said plainly too, because "inactive" is a statement about ufw, not about whether the host filters.)*
- [ ] **rpt-8** 🟠 **"Complete record" print has never once produced a PDF.** Chromium was killed after 25 minutes on a ~1,159-page exhibit on the Linux VM (3.3 GB RAM, 2 cores; no OOM line in `dmesg`, so time-vs-memory is undetermined). Verified only as far as reaching `window.print()`. It may well complete on a real workstation — untested. Wants a warning above some page threshold, and one run on real hardware.
- [x] **seed-1** The camera photo built into both VM seed scripts was corrupt and had never once been written — the scripts carried on regardless, so a missing photo looked like a failing EXIF feature. Fixed 15 Aug, with a test that decodes the blob. 🟠
- [x] **#15-10** 🔥 Attaching seized media as a *folder* (instead of giving it a drive letter) made the tool read the **examiner's own disk** and report it as the evidence — including saying a file the suspect "deleted" was missing, when nothing of the sort had happened. It asked which drive letter the path had; it now asks the operating system which disk actually holds it. Found and fixed on the VM, 15 Aug.
- [ ] **usn-1** 🔥 The Windows change-journal reader **cannot work on any live Windows machine.** The journal's data lives behind a structure our disk reader deliberately refuses to follow, and Windows blocks the ordinary way in. Confirmed on the VM 15 Aug with the journal enabled and full. It says so honestly, but it has never returned a single record and won't until the reader learns to follow that structure.
- [x] **osm-1** 🟠 "OS Artifacts" (installed apps, users, network config) was **not built for Windows or Linux** — only macOS, so it returned an empty section that read like a finding about the machine. **Windows is now built and proven on the VM, 15 Aug: 48 facts, every count reconciled against the machine's own registry** — 39 installed applications (33 HKLM 64-bit + 5 WOW6432Node + 1 HKCU, exact), 4 user accounts (exact match to ProfileList), 2 saved networks (exact), last-logged-on user, OS install info, hardware/BIOS. Mapped drives 0, confirmed genuinely empty (`HKCU:\Network` has no entries). Everything reads off raw sectors — no atime touched, no file lock applies. **Two bugs the Mac test suite could never have caught, both found by the real run and fixed:** the time zone was reported as `4294966966` because a *signed* registry value was read unsigned (India is `-330` / UTC+05:30), and the whole hardware/BIOS row came back blank because those firmware values are published at boot to the *live* registry and are never flushed to the on-disk hive — `reg query` on the same host showed `VMware, Inc.` all along. **Linux is now built and proven on the ARM64 VM, 17 Aug — run for the first time anywhere, 3,041 facts, reconciled sub-artifact by sub-artifact:** Installed Applications **1,515 = `dpkg-query ii` 1,515 exactly** (+3 non-installed records correctly excluded and disclosed); USB Device History **8 = `lsusb` 8, device-for-device**; DMI UUID/serial read under root and byte-matched against `/sys/class/dmi/id/*`. Mapped Network Drives 0 and Saved Wi-Fi 0, both legitimately empty and both disclosed. One real defect found by the run: `cpu_type` was blank on **every ARM64 host** (`model name` is x86-only in `/proc/cpuinfo`) — now resolved per-architecture, verified as `Apple (ARM implementer 0x61, part 0x000)`, with a tripwire test that fails if a real Linux host yields a blank name. Sub-artifacts another module already collects (USB history, scheduled tasks, live network, services, firewall, external IP) are deliberately not duplicated here; the report says so rather than leaving a blank that reads as absence.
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
- [~] **pkg-2** We claim the tool leaves nothing behind. **Windows half-proven 16 Aug:** an NTFS change-journal census shows **no collector writes anything outside `--output`**, and the writes that do happen (our own Prefetch/Amcache trace, and the litter from the licence gate's PowerShell child) are now **disclosed on every run** instead of being silently absent from the report. **Linux proven CLEAN 17 Aug** by whole-rootfs census — marker file plus `sudo find / -xdev -newer` across a full elevated scan of the **published self-contained binary** run from off-target media (`/tmp/toolmedia`, a tmpfs USB analogue). The only files modified anywhere outside `--output` were the host's own session logs (`auth.log`, `syslog`, two journald files), attributed line-by-line to the OS recording my own SSH+sudo session — the mtime landed exactly on a `systemd-logind: Removed session 199` entry, which ForenSight cannot produce. **No write attributable to any collector.** Timestamps re-checked too: atime/mtime/ctime sampled before and after across 14 read artifacts, and only `auth.log` moved — its mtime *and* ctime, i.e. it was appended to by the host, not read-touched. Two things the census corrected: `.forensight-hwm` (the anti-clock-rollback high-water mark) is written **beside the licence file** by design and correctly landed on the tool media, not in a home; and `/root/.dotnet/TelemetryStorageService/*.trn` appears under `dotnet run` but is the **.NET SDK's** telemetry, absent from the published binary — a reminder that this must be verified with the shipped binary. Still to prove: the same census against the **NativeAOT single-file** build, which may extract native libraries to the target's temp.
- [~] **pkg-3** Final round: app icon, splash screen, signed installers, antivirus compatibility. **Icon + splash done 17–18 Aug, and the branding is verified on macOS only.** One source logo drives every surface via `tools/brand/generate-icons.py` — `.ico` (7 frames), `.icns`, the freedesktop hicolor PNG ladder, the Avalonia window icon, the report's top-bar mark and browser-tab icon. Splash is the artwork itself at 885×682 with a 5s floor. **Proven on this Mac by running the real binaries and capturing the screen:** Dock tile, splash, desktop top bar, report top bar. The Dock case needed real work — macOS reads the icon *only* from an `.app` bundle's Info.plist + `.icns`, ignoring both the executable and `Window.Icon`, so the raw build output showed a generic tile; `DesktopIcon.ApplyMacDockIcon` now calls `-[NSApplication setApplicationIconImage:]` through the Objective-C runtime so a plain `dotnet run` is branded too, and `tools/brand/make-macos-app.sh` assembles the bundle for packaging. ⚠️ **UNVERIFIED, and both need a VM run before this row is ticked:** (1) **Windows** — `<ApplicationIcon>` should put the icon in the PE where Explorer/taskbar/Alt-Tab read it, but that has never been looked at on the Windows VM; (2) **Linux** — `Window.Icon` should set `_NET_WM_ICON` for the running window, and `install-linux-icons.sh` plus `WmClass = "forensight"` should give it a menu entry the shell can match, none of which has run on the Linux VM. Still open regardless: signed installers and AV compatibility — the `.app` bundle is unsigned today, so Gatekeeper warns on any other Mac.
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

- [ ] **Masked hover-to-reveal document preview.** Not built, needs an operator decision — it reverses a locked policy (Gateway #9 §6 Q9, 2026-07-27: the report renders everything in cleartext; masking today applies only to credential fields in CSV/JSON exports). Reintroducing masking in the report re-opens that decision. Contained change if approved: `src/report-template/src/modules/facts-table.js` + `data.js`.
## 🟡 Nice to have (36 open in this section)

Depth and hardening. Nothing here is broken — it's existing features going further.

- [x] **A13b–A13e** — all built 13 Aug, listed above.
- [ ] **#1-3, #6-4** Mac facts are gathered by running small system commands; doing it natively would leave fewer traces.
- [ ] **#2-2, #2-3** Browser cache/local-storage depth; Mac/Linux reads still touch file timestamps.
- [ ] **#3-1** Let a lab supply its own file-category rules.
- [ ] **#3-2** Much faster file listing on Windows.
- [ ] **#4-2, #4-3** Malware rules re-read every file (should scan in memory); a bad keyword list can still slow a scan.
- [ ] **#5-1, #5-2** Stronger proof a file really is encrypted; read Mac disk-encryption headers directly.
- [ ] **#6-3** Screenshot at seizure works on Mac only.
- [ ] **#7-3 – #7-7** Memory capture — **two of the five closed 17 Aug.** ✅ *ARM Linux*: AVML v0.20.0 publishes an aarch64 build, now vendored beside the x86-64 one and picked by `RuntimeInformation.ProcessArchitecture`, both pinned in the Ed25519-signed acquirer manifest (re-signed with the **existing** dev key via a new `triage license resign-acquirers` — `keygen-dev` would have minted a new keypair and invalidated every issued licence). ✅ *A successful real capture*: the first anywhere in this project — a 3,700,153,369-byte LiME image on the ARM64 VM, header magic `EMiL`, first physical range `0x80000000`, SHA-256 **and** MD5 independently recomputed on the host and byte-identical to both the manifest fields and the sidecars, and `physical_ram_bytes` reconciled exactly against `/proc/meminfo` MemTotal. The pre-flight capacity check proved itself on the way: a first attempt at the 1.7 GB `/tmp` tmpfs **hard-refused before writing anything** and emitted a `degraded: true` manifest with a reason, rather than a truncated image. Still open: the Linux LiME `.ko` module-load fallback (a disclosed opt-in, never silently attempted, not built), Windows partial dump, and reading dumps back.
- [ ] **#8-3, #8-4** Licence binding is approximate for internal drives; a licence that allows nothing looks like a successful empty scan.
- [ ] **#11-5 – #11-7** More deleted-file sources (Windows journal, HFS+), tougher parsers, retry when unmounting fails. *Linux depth belongs here too: the ext4 jbd2 tier recovers **metadata only** — 0 of 1,527 recovered inodes carry extents, because ext4 zeroes the extent tree on unlink and the journal copy is the post-delete state. That is the known extundelete ceiling, not a bug, but the report must not be read as "these files can be carved back".*
- [ ] **#12-1** Carving: files split into 3+ pieces, and many more file types.
- [x] **#15-5** Spotlight metadata store — **BUILT 2026-08-23** (Gateway #22). 100,004 records with clean file names plus real `kMDItemWhereFroms` download provenance. ~~**Paths and deletion detection are NOT delivered**: the parent-chain premise is disproven on real data (0 of 100,006 parent ids matched any record), so liveness resolves for no record.~~ **Both DELIVERED 2026-09-13** — the "disproven premise" was a one-field parser defect (the record prefix holds four varints, not three), so the column being compared was never `parent_id`. Ground-truthed on a purpose-built APFS image: **125 of 125 chains resolved**, liveness with them. An unresolved chain is disclosed as `path_complete = False`, never guessed.
- [ ] **#15-6 – #15-14** Mac unified logs, compressed Linux logs, multi-user coverage, and several parser accuracy limits.
- [ ] **NEW, opened by #15-5:** re-derive what a Spotlight record's `parent_id` actually references. Until that is known, M3 cannot reconstruct a path or state that a file was deleted — the two capabilities that motivated it.
- [ ] **NEW, opened by #11-3:** parse `cloudthumbnails.db`. It is the only QuickLook table carrying `last_seen_path`, so it is where a thumbnail's source path actually lives. Both artifacts are inode-keyed, so M3 and M4 could resolve each other's identities.
- [ ] **rpt-2 – rpt-4** Say clearly when part of a scan failed; big reports still build every row; date filter can drop untimed rows.
- [ ] **core-2** No per-module timeout. 🟡
- [~] **core-3** Ctrl-C cancel — **proven end-to-end on macOS 16 Aug** with a real `SIGINT`, and **on Linux 17 Aug with a real `\x03` down an `ssh -tt` PTY**: the scan stops, exit code 1, writes **only** `footprint.json` (11 entries, no report, and the partial `.lime` cleaned up rather than left as a half image), whose final entry reads *"SCAN CANCELLED BEFORE COMPLETION — the operator interrupted this run during phase 'RAM Acquisition'"* and states `facts.json NOT written, report.html NOT written`. ⚠️ Four earlier Linux attempts via backgrounded SSH + `kill -INT` showed the scan completing normally and looked like cancellation being ignored — it wasn't; the scan simply finished first. **A backgrounded process with no controlling terminal is not a Ctrl-C test.** **Windows half still unproven** — three ways of delivering a console Ctrl-C over SSH all failed to reach the process; the PTY trick that worked on Linux is the thing to try next. See `WINDOWS-VM-PROGRESS.md`. 🟡
- [x] **test-1** Fixed 15 Aug — the headless-GUI boot threw on a background thread and killed the whole run. Root cause: the `try` ended before the dispatcher loop started. Full suite now completes 1100/1100 on Windows.
- [x] **test-2** **The `LicensePickerAndRefusalTests` flake is fixed, 16 Aug.** Six tests failed in roughly half of all full-suite runs while passing 8/8 in isolation — and it was **not macOS-only**, it hit the Windows VM too once enough runs were observed. Single root cause: the headless boot called `Dispatcher.UIThread.MainLoop()`, which is unsupported on Avalonia's headless platform and throws `PlatformNotSupportedException`; the loop died instantly and every UI-thread wait afterwards failed as collateral. Replaced with a `Dispatcher.UIThread.RunJobs()` pump on the dispatcher's own thread — the supported headless equivalent. **1143/1143 on three consecutive full-suite runs.** The remaining known flake is `Nothing_is_emitted_outside_the_declared_output_directory`. 🟡
- [x] **test-4** ✅ **The Linux suite is green: 1200 passed / 0 failed elevated (`sudo dotnet test`), 17 Aug.** The first ARM64 Linux run was 1159/4 (Windows' first was 1084/16) and **every one of the failures was test-side, not a module bug** — three fixtures hardcoded **macOS** wallet paths when `file-categories.json` is correctly per-OS (`~/.bitcoin`, `~/.config/Exodus`, `~/.ethereum/keystore` on Linux); one asserted a FileVault-shaped FDE fact on a host where `lsblk` only ever *lists* LUKS containers and there are none; and one was `ReleaseAnchorGuardPinTests` catching a stale `DevSha256` pin after `resign-acquirers` regenerated the acquirer manifest — **the guard doing exactly its job.** Two tests now skip as root for a legitimate reason (they construct a denied-permission subtree, and root's `CAP_DAC_OVERRIDE` walks straight through it, so their premise is false rather than violated), the same way they already skip on Windows.
- [ ] **test-3** One undiagnosed intermittent on Linux: `SqliteDeletedRecordsIntegrityTests.Full_lab_mode_collector_run_leaves_the_fixture_profile_untouched` failed once in a full elevated run and passed in isolation. It asserts byte-for-byte and mtime equality, which is not obviously timing-dependent, so it is **not** written off as the same VM-contention flake as the GIF timing test — it stays an open question. 🟡
- Not a defect, recorded so it is not "fixed" by accident: `ThumbnailStageTests.MultiFrameGif_…` asserts a wall-clock `< 3s` bound and fails intermittently on the 2-core ARM VM under parallel load. That assertion is a perf tripwire separating first-frame-only decoding from all-40-frames (the auditor's case took 12.5s); **widening it to suit an under-resourced test VM is how a genuine regression later slips through.** The VM is a sample, not the spec. If it keeps costing time: give the timing tripwires their own non-parallel xUnit collection, or give the VM more vCPUs.

## 🔵 Polish (32 open in this section)

Small stuff — file-type odds and ends, CLI conveniences, defensive guards for things nobody can
currently reach, and a handful of low-value artifact parsers.

- [ ] **#2-4** Say which browser tabs were open, not just that a session file exists.
- [x] **#3-3** ✅ **Done 17 Aug — and it was not polish, it was the elevated home-discovery bug above.** Unix now resolves user homes from `/etc/passwd`, read directly (Gateway #15 bars child processes, so no `getent`), plus a sweep of `/home` and `/Users` so a **deleted account's leftover home** is still found. The sibling walk survives on Windows only, where the elevated admin profile genuinely does sit under `C:\Users` beside the rest. Verified on the VM: *"resolved 3 home(s) — /root, /home/priyanshu, /home/evidence2"*, and the footprint now names the homes it actually resolved instead of asserting a scope it never had.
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
- [ ] **#15-21** Rotated logs (`.1`, `.gz`) are never looked at, on any OS. *Confirmed on the Linux VM 17 Aug and already disclosed in the footprint — inert on that host only because `dpkg.log` had not yet rotated.*
- [ ] **lnx-1** The `wtmpdb` and `lastlog2` readers added 17 Aug — the systemd-era SQLite successors to `utmp`, shipped by openSUSE, Fedora 41+ and Debian trixie — are proven **only against synthetic in-memory fixtures** carrying the upstream schemas. Neither database exists on the Ubuntu 26.04 test host, so neither reader has ever seen a real one. Watch the units when it is tested: wtmpdb stores **microseconds**, lastlog2 stores **seconds**.
- [ ] **lnx-2** The LUKS and BitLocker branches of encryption `Detect()` are covered by unit tests only. The Linux VM has no LUKS volume (`lsblk` shows no `crypto_LUKS`, no `/etc/crypttab`, `dmsetup ls` empty) and `cryptsetup` is not installed, so the real-header path is untested on Linux. *The rest of the Linux encryption surface IS proven: 19 `Volume Header Signature` facts = 20 block-backed mounts minus `/` (correctly excluded as the tool's own volume), and all 19 sectors were compared against `dd if=<dev> bs=512 count=1` — **byte-identical, 19/19**, so the raw read demonstrably reaches the device and the `signature: none` verdict is legitimate rather than a silently failed read.*
- [ ] **#15-22** A rare UNC service path (`\??\UNC\...`) is expanded wrongly.

---

## ❌ We will never build these (5)

- Breaking encryption or cracking passwords.
- Scanning the memory of running programs / malware sandboxing.
- Capturing physical RAM on Apple Silicon — the OS makes it impossible. We say so instead of faking it.
- BitLocker recovery on Mac/Linux — the flag exists and correctly does nothing.

---

**One rule worth repeating:** a feature is only ticked off after it has been **run on a real
machine** and shown to reach real data. A passing test suite proves nothing here — this tool is
built to return "nothing found" rather than crash, so a completely broken collector and a correctly
empty one look identical to a test. That exact bug shipped once already and went unnoticed for a
week.
