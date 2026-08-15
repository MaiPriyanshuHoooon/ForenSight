# VM TEST PLAN — everything built but never run on Windows or Linux

Written 2026-08-13, when the Windows and Linux VMs were being prepared.

**The situation in one line:** this project has been developed entirely on a macOS-arm64 host, so
**almost every Windows and Linux code path in ForenSight has never executed on its own operating
system even once.** It is fixture-tested against recorded output shapes and gated by runtime OS
checks, which means it *compiles*, it *degrades cleanly*, and it has *never been proven to find
anything*.

---

## Read this before running anything

This codebase's own rule is **degrade to empty and disclose, never throw**. That rule is correct for
forensics and it creates one specific, dangerous blind spot:

> **A broken collector and a correctly-empty collector look identical.**
> No exception. No failed test. Just "nothing found" — which is a legitimate forensic result.

This has already happened here. `FsEventsCollector` read `/.fseventsd`, a path that exists on no
modern Mac, and returned zero facts on every machine for a week — after passing test-engineer, code
review **and** security audit. It is still open (`WHATS-LEFT.md` #15-1).

It happened twice more in the A9–A13 round, both caught only by code review, not by tests:

- `IsOutsideSystemDirs` marked **every driver service on a normal Windows host** as living outside
  the system directories, because service paths are `\SystemRoot\System32\drivers\x.sys`, not
  `C:\Windows\...`. Hundreds of fabricated suspicious rows per scan.
- On a **non-English Windows**, `netsh` output is localized, so the new Wi-Fi and firewall parsers
  matched nothing, exited 0, and emitted zero facts with no disclosure — indistinguishable from
  "this machine has no firewall."

### So the pass criterion is not "it ran"

For **every** item below, a PASS requires all three:

1. **It produced real facts** — real service names, real event IDs, real registry values you can
   independently confirm on that VM with a native tool (`sc query`, `reg query`, `wevtutil`,
   `systemctl`, `journalctl`, `ufw status`).
2. **The numbers reconcile** — the count in `facts.json` matches what the native tool reports, or
   the difference is explained.
3. **An empty result is proven legitimate** — if a collector returns nothing, confirm the artifact
   genuinely does not exist on that VM. "It returned empty and empty is allowed" is **not** a pass;
   that is exactly what the bug looks like.

Record `FAIL` for anything that returns empty without explanation, even though the tool exits 0.

---

## VM setup

| | Windows VM | Linux VM |
|---|---|---|
| Suggested | Windows 10 or 11 x64 | Ubuntu 22.04+ **and** ideally one RPM distro (Fedora/RHEL) |
| Build | `dotnet publish -c Release -r win-x64 /p:PublishSingleFile=true` | `... -r linux-x64 ...` |
| Elevation | Run **both** unelevated and as Administrator — several collectors degrade by design and the disclosure must be correct in each | Same: normal user **and** `sudo` |
| Licence | `--license` is REQUIRED for every scan. The dev licence is **host-bound by USB controller serial** — it will likely refuse on a new VM. Issue a VM-specific dev licence with `triage license keygen-dev` + `issue-dev` first. | Same |
| Case number | `--case-number` is REQUIRED on every run | Same |

**Make the VM interesting before scanning.** A clean install has nothing to find. Plug in a USB
stick, run a few apps, connect to Wi-Fi, browse in Chrome/Firefox, create and delete files, install
a package, SSH somewhere. A collector that finds nothing on a sterile VM has proven nothing.

Also worth testing on a **non-English Windows** if you can — see the localization trap above.

---

# PRIORITY 0 — the A9–A13 round (newest code, highest risk)

Built 2026-08-12/13. Gate 2 found six blocking defects in it; four of the fixes below have **never
executed on any Windows or Linux machine.**

## P0.1 — A13e Windows services `windows.artifacts` / `crossplatform.liveioc`
```
triage scan -m crossplatform.liveioc -t C: -o C:\out --license <lic> --case-number VM-P0-1
```
- [ ] Services appear with `display_name`, decoded `start_type` (Boot/System/Automatic/Manual/Disabled), `run_as_account`.
- [ ] **THE CRITICAL CHECK:** `binary_path_outside_system_dirs` must be `False` for ordinary Microsoft driver services. If most services say `True`, Gate 2's `ExpandServiceImageRoot` fix did not work. Cross-check a handful against `sc qc <name>`.
- [ ] `binary_path_unquoted_with_spaces` `True` only for genuinely unquoted paths containing spaces.
- [ ] Count reconciles with `sc query type= service state= all | find /c "SERVICE_NAME"`.

## P0.2 — A13c Wi-Fi visible networks (Windows + Linux)
```
Windows: triage scan -m crossplatform.liveioc ...        # netsh wlan show networks mode=bssid
Linux:   triage scan -m crossplatform.liveioc ...        # nmcli / iw
```
- [ ] Windows: SSIDs match `netsh wlan show networks mode=bssid`.
- [ ] Linux: SSIDs match `nmcli dev wifi list`.
- [ ] **Emission check (forensically important):** the tool must NOT trigger a radio scan. Gate 2 found it was doing exactly that while the log claimed it wasn't. Verify `--rescan no` is honoured — on NetworkManager **< 1.12** the flag is rejected outright (exit ≠ 0) and it should fall back to `iw ... scan dump`. Test both if you can.
- [ ] **Verify `ResolveBinary` actually resolves.** Candidate lists are `/usr/bin/nmcli`, `/bin/nmcli`; `/usr/sbin/ufw`, `/sbin/ufw`, `/usr/bin/ufw`; `/usr/sbin/iptables`, `/sbin/iptables`; `/usr/sbin/iw`, `/sbin/iw`, `/usr/bin/iw`. Run `which nmcli iw ufw iptables` on the VM. **If a real path is missing from a list, the collector silently returns "tool not present" forever.**
- [ ] Empty list on a machine with visible networks = FAIL.

## P0.3 — A13d Firewall (Windows + Linux)
- [ ] Windows: profiles + state match `netsh advfirewall show allprofiles`.
- [ ] Linux: `ufw status` path, then the `iptables -L -n` fallback (test with ufw absent).
- [ ] **Kernel-module autoload:** `iptables -L` can cause the kernel to autoload `ip_tables`/`iptable_filter` on a host where they weren't loaded — a real change to the evidence machine. Run `lsmod > before.txt`, scan, `lsmod > after.txt`, diff. Confirm the footprint log discloses it.
- [ ] **Localization:** on non-English Windows, confirm you get the *degraded* disclosure and not a silent zero.

## P0.4 — A10 LNK target Deleted/Moved flag (Windows)
- [x] `target_status` is `exists` / `missing` / `undeterminable` — never blank. *(Win, 15 Aug — needed a fix; see the results log.)*
- [x] Make a shortcut, delete its target, rescan → `missing`. *(Win, 15 Aug.)*
- [x] **Anti-fabrication check** *(Win, 15 Aug — real 256MB NTFS VHDX mounted as E:, all 14 statuses `undeterminable`)*: scan a *mounted evidence volume* (not the boot volume). Every `target_status` must be `undeterminable` with a `target_status_note`, NOT `missing`. Gate 2 fixed a bug where a file present on the evidence disk was reported as deleted by the suspect. This fix has never run.
- [x] Point a shortcut at a dead UNC path → `undeterminable`, no hang. *(Win, 15 Aug. Note: a UNC target is never probed at all, so there is no 3s wait to observe. A shortcut made against a real, then-removed SMB share was needed — a shortcut to an unreachable UNC stores its target in an ExtraData block with no LinkInfo, which this parser does not decode.)*
- [!] **Watch total runtime** with many dead-target LNKs *(still unexercised — every dead local target on the VM answers instantly; needs a black-holing mapped network drive)* — there is a 3s per-LNK deadline but **no aggregate budget** (`WHATS-LEFT.md` M3). Time it.

## P0.5 — A9 EXIF + A13b ZIP (cross-platform, verified on macOS only)
- [x] Copy a real camera photo onto each VM *(Win, 15 Aug — Nikon D7500)*; confirm `ExifMake`/`ExifModel` appear (note: only on High/Critical-severity facts — see the A9 gate note in `WHATS-LEFT.md`).
- [x] Confirm ZIP `Archive Contents` facts list entry names with correct `declared_entry_count` / `listed_entry_count`. *(Win, 15 Aug — 3/3, names matched Windows' own reader.)*
- [x] Confirm no `.zip` gets a full-content hash read unless it was a genuine category match (Gate 2's B5 fix). *(Win, 15 Aug — the footprint promoted only the JPEG. Structurally unviolatable: only files inside a catalog rule's own directory are ever walked.)*

---

# PRIORITY 1 — the Windows collector surface (Gateway #15, NEVER RUN ON WINDOWS)

Every one of these was written on a Mac and has only ever seen synthetic fixtures.
Module: `windows.artifacts` (Live) and `--lab` (Lab tier).

```
triage scan -m windows.artifacts -t C: -o C:\out --license <lic> --case-number VM-P1
triage scan -m windows.artifacts -t C: -o C:\out --lab --license <lic> --case-number VM-P1-LAB
```

| # | Collector | Verify against | Done |
|---|---|---|---|
| 1.1 | **Prefetch** (`PrefetchCollector`) | `C:\Windows\Prefetch\*.pf` — count + run counts + last-run times | [ ] |
| 1.2 | **Amcache / Shimcache** (`AmcacheShimcacheCollector`, `ShimcacheParser`) | Known-executed programs. Note `WHATS-LEFT.md` #15-16: only 6 legacy Amcache field IDs are decoded | [ ] |
| 1.3 | **USB history** (`UsbRegistryCollector`) | Plug in a USB stick first. Compare with `reg query HKLM\SYSTEM\CurrentControlSet\Enum\USBSTOR` | [ ] |
| 1.4 | **Run keys** (`RunKeysCollector`) | `reg query HKLM\...\Run` + per-user hives. **Multi-user check:** create a 2nd user profile | [ ] |
| 1.5 | **LNK / JumpLists** (`LnkJumpListCollector`, `LnkParser`) | `%APPDATA%\Microsoft\Windows\Recent`. Also P0.4 above | [ ] |
| 1.6 | **Scheduled Tasks** (`ScheduledTasksCollector`) | `schtasks /query /fo LIST` | [ ] |
| 1.7 | **$MFT timeline** (`MftTimelineCollector`, Lab) | Needs elevation + raw volume access. Confirm it parses a real NTFS `$MFT` | [ ] |
| 1.8 | **$UsnJrnl** (`UsnJrnlCollector`, Lab) | `fsutil usn readjournal C:` | [ ] |
| 1.9 | **Raw volume reader** (`WindowsRawVolumeReader`) | **Has ZERO production callers** (`WHATS-LEFT.md` #1-1). Verify it can read `\\.\C:` at all — this is the prerequisite for #1-1 and #3-2 | [ ] |
| 1.10 | **Hive access** (`WindowsHiveAccess`) | Host-vs-target detection is a **drive-letter comparison** (#15-10) — test a target mounted as a *directory* on C: and confirm the disclosure is honest | [ ] |
| 1.11 | **Windows OS metrics** (`WindowsOsMetricsCollector`) | Installed apps, users, network config | [ ] |
| 1.12 | **Live IoC** (`WindowsLiveIocCollector`) | Processes/sockets. **#6-1 is a known gap**: cmdline + owning user unpopulated, sockets IPv4-only. Confirm the gap, don't be surprised by it | [ ] |
| 1.13 | **Directory enumeration rooting** (#15-9) | Windows Live collectors enumerate **host-rooted**, not target-volume-rooted. Scan with `--target` pointed at a second volume and confirm the disclosure fires | [ ] |

**Also confirm on Windows:** `--screenshot` is **inert by design** (#6-3) and must say so in the
footprint log rather than silently doing nothing.

---

# PRIORITY 2 — the Linux collector surface (NEVER RUN ON LINUX)

Module: `linux.artifacts`.

| # | Collector | Verify against | Done |
|---|---|---|---|
| 2.1 | **Auth / logons** (`LinuxAuthCollector`) | `/var/log/auth.log` or `/var/log/secure`. **Test on both Debian and RPM distros — the file name differs** | [ ] |
| 2.2 | **Shell history** (`LinuxShellHistoryCollector`) | `~/.bash_history`, `~/.zsh_history` for **every** user, not just the running one (#15-8) | [ ] |
| 2.3 | **Persistence** (`LinuxPersistenceCollector`) | `systemctl list-unit-files`, cron, `/etc/xdg/autostart` | [ ] |
| 2.4 | **SSH** (`LinuxSshCollector`) | `~/.ssh/` keys, `known_hosts`, `authorized_keys` | [ ] |
| 2.5 | **Package history** (`LinuxPackageHistoryCollector`, `RpmHeaderParser`) | `/var/log/dpkg.log` **and** the RPM DB. #15-19: legacy BerkeleyDB RPM format is NOT supported — confirm which your distro uses | [ ] |
| 2.6 | **Recent / mounts** (`LinuxRecentMountCollector`) | `/etc/fstab`, `/proc/mounts` | [ ] |
| 2.7 | **journald** (`JournaldCollector`, `JournaldParser`, Lab) | `journalctl`. **#15-7: compressed objects (XZ/LZ4/ZSTD) are NOT decoded** — most modern distros compress, so expect gaps and confirm they are *disclosed*, not silently dropped | [ ] |
| 2.8 | **syslog / messages** (`LinuxSyslogCollector`) | `/var/log/syslog`, `/var/log/messages` | [ ] |
| 2.9 | **audit.log** (`LinuxAuditCollector`) | `/var/log/audit/audit.log` (needs auditd + root) | [ ] |
| 2.10 | **Linux OS metrics** (`LinuxOsMetricsCollector`) | Users, network, installed packages | [ ] |
| 2.11 | **Live IoC** (`LinuxLiveIocCollector`) | `/proc` walk vs `ps aux`, `ss -tunap`. **#6-6: `USER_HZ` is assumed to be 100** — verify process start times against `ps -o lstart` | [ ] |
| 2.12 | **Rotated logs** (#15-21) | `.1` / `.gz` siblings are **not walked** on any OS — confirm the ceiling | [ ] |

**Also confirm on Linux:** `--screenshot` is inert and disclosed (#6-3).

---

# PRIORITY 3 — RAM acquisition (has NEVER succeeded on any machine)

`WHATS-LEFT.md` #7-7. AVML (Linux x64) and WinPmem (Windows x64) are embedded and their hashes match
the signed manifest, but **neither has ever executed** — they cannot run on macOS-arm64, so the
capture path has only ever been observed failing to exec.

```
triage scan -m crossplatform.ramacquisition --capture-ram -t C: -o E:\out ...
```

- [ ] **`--output` MUST be external media** (#7-14) — this module extracts and executes an acquirer, so a mis-pointed `--output` means running a binary on the evidence disk.
- [ ] Windows: WinPmem produces a real `.raw`, hash recorded, size ≈ physical RAM.
- [ ] Linux: AVML produces a real LiME image (x64 only — **#7-6: ARM64 Linux needs a separate binary**).
- [ ] **Driver load AND unload** (#7-1): only the load side is disclosed today, in prose. Capture `sc query` / `lsmod` before and after and confirm the driver is actually unloaded.
- [ ] Confirm `physical_ram_bytes` / `physical_ram_source` match `wmic memorychip` / `/proc/meminfo`.
- [ ] **HVCI/VBS block path** (#7-4): on a VBS-enabled Windows the driver load will be refused — confirm it degrades honestly and does not produce a fake image.
- [ ] FAT32 `--output` with >4 GB RAM (#7-9) — the 4 GB single-file limit is **not** pre-checked.

---

# PRIORITY 4 — licensing on real hardware

`WHATS-LEFT.md` #8-2. Pure verification, no code to write.

- [ ] Windows `SerialReaderWindows` (WMI `Win32_DiskDrive.SerialNumber`) returns a real serial.
- [ ] Linux `SerialReaderLinux` (`/sys/block/<disk>/device/serial`) returns a real serial.
- [ ] Both are **parser-tested against fixtures only** and have never touched real hardware.
- [ ] Test the tool running **from a USB stick** — that is the actual field deployment shape.
- [ ] Confirm a licence bound to one stick is refused on another.

---

# PRIORITY 5 — cross-cutting checks on both VMs

- [ ] **Zero-footprint:** run the scan, then confirm nothing was written outside `--output`. On Windows also check whether merely running the exe left Prefetch/USBSTOR traces — CLAUDE.md requires those be **disclosed honestly**, not hidden.
- [ ] **No timestamp mutation:** record `atime`/`mtime`/`ctime` of a sample of target files before and after.
- [ ] **Interactive Ctrl-C** (`WHATS-LEFT.md` core-3): proven with `SIGTERM` only, never with a real keypress. Press Ctrl-C mid-scan and confirm `footprint.json` is still written with the cancellation marker.
- [ ] **NativeAOT single-file publish** (#pkg-2): confirm it extracts **no native libraries** to the target's temp directory. This is a zero-footprint claim we make and have never proven.
- [ ] **`--target` vs live host** (core-1): point `--target` at a mounted evidence volume and confirm the Live/IoC module does not report the *examiner's* processes and network as if they were the suspect's. This is a known open bug — confirm its real-world impact.
- [ ] Report renders correctly in a browser on both OSes, no page errors, print stylesheet clean.

---

## Results log

Fill this in as you go. **"Empty, no explanation" is a FAIL, not a pass.**

| Item | OS | Result | Facts produced | Reconciled against | Notes |
|---|---|---|---|---|---|
| P0.1 services | Win | | | `sc query` | |
| P0.2 wifi | Win | | | `netsh wlan show networks` | |
| P0.2 wifi | Linux | | | `nmcli dev wifi list` | |
| P0.3 firewall | Win | | | `netsh advfirewall` | |
| P0.3 firewall | Linux | | | `ufw status` / `iptables -L` | |
| P0.4 LNK | Win | **PASS** (15 Aug) | 14 LNK/JumpList facts: exists 9 / missing 1 / undeterminable 4, zero blanks | shortcuts seeded by hand; `-t E:` = a real mounted NTFS VHDX | Fixed: no-LinkInfo LNKs emitted a blank `target_status`. `-t E:` → all 14 undeterminable. Dead UNC never probed, no hang. Aggregate probe budget still unexercised. |
| P0.5 EXIF/ZIP | Win | **PASS** (15 Aug) | `ExifMake=NIKON CORPORATION`, `ExifModel=NIKON D7500` + thumbnail on a High `Hash Match`; ZIP declared 3 / listed 3 | `[IO.Compression.ZipFile]::OpenRead` for the ZIP; the JPEG's own EXIF for the camera fields | Fixed first: the camera JPEG embedded in **both** seed scripts was invalid base64 and had never been written on any host. |
| P0.5 EXIF/ZIP | Linux | | | known photo + zip | |
| P1.x | Win | | | | |
| P2.x | Linux | | | | |
| P3 RAM | both | | | | |
| P4 licence | both | | | | |

---

## When something fails

Record it in `WHATS-LEFT.md` with the real observed output, not a description. A collector that returns
zero on real data is a **🔥 Critical** — it is shipped code that produces wrong output while looking
healthy, which is the single failure mode this project treats as worse than a crash.
