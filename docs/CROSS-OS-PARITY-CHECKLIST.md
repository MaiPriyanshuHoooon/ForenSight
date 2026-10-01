# Cross-OS parity checklist — Mac findings carried to Windows and Linux

Every issue the operator found running the macOS arm64 build, and whether the same fix holds on
Windows and Linux. Started 2026-09-27 at v0.9.4. **Verified** = run on a real host; **code** = shared
code path, covered by the suite that CI runs on all six RIDs; **open** = still needs a real host.

Real hosts available: Ubuntu 26.04 ARM VM (`linux-arm64`), Windows 11 ARM VM (`win-arm64`, encrypted —
needs the operator's password to start). No x64 Windows/Linux hardware.

| # | Found on Mac | Fix lives in | Windows | Linux |
|---|---|---|---|---|
| 1 | Licence defaulted beside the binary, not the ForenSight folder | `ToolBundle` (shared) | code — `ToolBundleRootTests` win layout | code |
| 2 | Reports defaulted to the Desktop of the machine under examination | `ToolBundle.DefaultOutputDirectory` (shared) | code | code |
| 3 | A denied licence read was reported as "Malformed" | `LicenseGate` → `Unreadable` (shared) | code (test skips Windows: no Unix mode) | **verified** 0.9.4, chmod 000 → `Unreadable` |
| 4 | Clock set before issue date must refuse | `LicenseGate` → `ClockBeforeIssue` (shared) | code — suite on win-x64/arm64 CI | **verified** 0.9.4, clock −5 d → `ClockBeforeIssue` |
| 5 | Licence status text clipped | `LicensingView.axaml` (shared) | code | code |
| 6 | Every file/folder picker showed root's Desktop/Documents/Downloads (0.9.5: NSOpenPanel as root ignores the start folder) | `OperatorPicker` (shared, all 4 pickers) — macOS elevated: picker shown as the operator via `sudo -u <user> osascript`; **verified** on the operator's Mac 2026-09-29, licence on Desktop visible and imported | code — UAC keeps the same account, so the platform Desktop is already right. Ceiling: a standard user typing ANOTHER admin's credentials gets that admin's Desktop; there is no SUDO_USER on Windows | code — pkexec relaunch passes `HOME` + `SUDO_USER` (`SelfElevation.cs`) |
| 7 | Browse + Import did nearly the same thing | one **Import licence…** (shared) | code | code |
| 8 | Local install had no sensible licence home | `ScanSession.LicenseHome` → `~/ForenSight` | code — `%USERPROFILE%\ForenSight` | code |
| 9 | Double-clicking the CLI flashed and closed | `cli/ForenSight-CLI.command` (mac) | `cli/ForenSight-CLI.cmd` added — **open**: ships in 0.9.5 | `cli/ForenSight-CLI.sh` added — **verified** in a terminal; double-click from Files **open** (no desktop session on the VM) |
| 10 | Package executables must keep +x | release.yml archives in-job | n/a | **verified** 0.9.4 tar: `ForenSight`, `cli/ForenSight-cli` are 0755 |
| 11 | "Damaged" / Open Anyway (ad-hoc signature) | macOS only | equivalent: SmartScreen + Mark-of-the-Web "Unblock" — README §2 | equivalent: exec bit / noexec mount — README §2 |
| 12 | TCC blocked the USB read | macOS only | no per-app volume consent exists | no per-app volume consent exists |
| 13 | Spotlight launched a stale dev build | macOS only | no equivalent | no equivalent |
| 14 | DMG window white on resize | macOS only | zip — no window | tar.gz — no window |
| 15 | GUI elevation | osascript (verified) | UAC | pkexec + `xhost +SI:localuser:root` — **open** on a real Wayland desktop |
| 16 | `--carve-free-space-only` fell back to the full surface on every real disk (FAT only; raw device length never known) | `AllocationMap` APFS/ext4/NTFS + GPT, `DeviceLength` ioctls (shared) — APFS **verified** on the operator's drives 2026-09-30 (V5, `tools/verify-apfs-v5.sh`): idle external container within 1 block of `diskutil`, busy internal within live churn | NTFS map + `IOCTL_DISK_GET_LENGTH_INFO` — **open** (real `mkntfs` image matched `ntfsinfo` 2026-09-29; slack path unverified on a real volume) | ext4 map + `BLKGETSIZE64` — code; real e2fsprogs images match `dumpe2fs`; **open** on the Ubuntu VM |
| 17 | Every carved body was 0 bytes on a 4Kn raw device | `AlignedDeviceStream` probes block size largest-first (shared) | code | code — Linux VM NVMe serves 512, was never affected |
| 18 | darwin-arm64 `ioctl` segfault (variadics on the stack) | padded overload gated on macOS + Arm64 | n/a — kernel32 `DeviceIoControl` is not variadic | n/a — direct call is correct on linux-arm64/x64 ABIs |
| 19 | **One USB stick, two licence fingerprints** — the same Samsung T7 hashed to `9ffae37b…` on macOS (USB iSerialNumber) and `7b6d92c3…` on Windows (`Win32_DiskDrive.SerialNumber`, the SCSI/UAS serial), so a stick licence minted on one OS is refused on the other (found 2026-09-30) | `SerialReader*` — fix in progress: bind USB media to the USB iSerialNumber on all three OSes | **open** — needs a real Windows host with the T7 attached | **open** — check `SerialReaderLinux` reads the USB parent's serial |
| 20 | Carving precision overhaul: self-carve guard, stride scan, validators, encrypted verdict, NTFS name merge | guard **verified** 2026-10-01: output on the internal disk REFUSED and output on a mounted DMG REFUSED, nothing written. T7 APFS seed round-trip **verified**: 7/7 after the JPEG pad fix. The internal Apple-silicon free space is **NOT ciphertext**: 148 validated objects by 10% of the disk, all deleted Siri dialogue catalogs → new drop rule "Siri asset catalog (macOS)", verified 144/144 on the real bytes. The "encrypted, 0 carves" expectation was wrong. | guard and name merge **verified** 2026-10-01 on a real laptop C: and T7 exFAT: avatar/192 PNG/camera JPEG/PDF/docx kept, RGBA icon dropped; exFAT on USB is not TRIMmed | guard **verified** 2026-10-01 on the Ubuntu VM: 6/6 refusals (mount point with a space, symlinked output, loop device backed on the surface, tmpfs with swap on the surface, plain, `//dev`). Seeds: 4/7 before the JPEG pad fix. Of the 3 misses, 2 were gone from disk (only partial copies inside `/swap.img`) and 1 was the JPEG bug. Gzip measurement #1: 17/19 kept = `dmesg.0` → "rotated system log / man page" drop |

## Still needs a person at a real desktop

- Windows VM: start it (password), run `win-arm64` GUI → Licensing: Import opens on your Desktop, a
  licence saved there is visible and imports; status text wraps; `cli\ForenSight-CLI.cmd` stays open.
- Linux VM: log into the desktop, run the GUI (items 6, 7, 15) and double-click `cli/ForenSight-CLI.sh`
  in Files (right-click → Run as a Program).

## Real-host results, 2026-09-27 (v0.9.4 release packages, both ARM64 VMs)

| Check | Windows 11 ARM64 | Ubuntu 26.04 ARM64 (Wayland) |
|---|---|---|
| GUI starts elevated | ✅ (scheduled task, highest) | ✅ (root via XWayland + `xhost +SI:localuser:root`, the pkexec route) |
| Reports default to `ForenSight/cases` | ✅ `C:\fs\ForenSight\cases` | ✅ `~/fs/ForenSight/cases` |
| Licence found at bundle root, Licensed | ✅ | ✅ |
| Denied read → `Unreadable`, message wraps | ✅ GUI + CLI | ✅ CLI |
| Clock before issue → `ClockBeforeIssue` | ✅ CLI | ✅ CLI |
| Import picker opens on the operator's Desktop | ✅ | ✅ — **but GTK-as-root shows every icon as a missing-icon placeholder** (root doesn't get the user's icon theme). Open. |
| Live Triage, all modules | 3 m 03 s — OS metrics ~90 s (!), Windows artifacts ~45 s, deleted files ~29 s | 65 s **incl. 3.7 GB RAM capture** (RAM 38 s, deleted files 12 s, artifacts 6 s) |

Open: why Windows OS metrics takes ~90 s (0 s on Linux); why a one-file Document Text run takes ~46 s on
the Windows CI runner (it is NOT the $MFT index — content extraction never calls the raw reader). Both need
the Windows VM to profile.

## Real-host results, 2026-09-28 (release/0.9.5, Debug builds, ARM64 hosts)

Parallel collectors (`--parallel-modules 1` vs default/auto vs `4`), quick-triage template. Per-sub-artifact
fact counts identical across caps except live-changing rows noted.

| Host | Cap 1 | Cap 4 | Auto-detected cap | Only differences |
|---|---|---|---|---|
| macOS (NVMe) | 20 s | 15 s | 4 — `diskutil … SolidState = True` | none (23,574 facts both) |
| Windows 11 ARM VM | 80 s | 63 s | 4 — `PhysicalDrive0: IncursSeekPenalty = False` | Prefetch/BAM (our own runs), 1 deleted $MFT record |
| Ubuntu ARM VM | 30 s | 22 s | 4 — `/sys/block/nvme0n1/queue/rotational = 0` | journald auth +2 per run (our own sudo) |

Per-module wins (Windows VM unless noted):

| Module | v0.9.4 | 0.9.5 | Change |
|---|---|---|---|
| crossplatform.osmetrics | 97 s | ~20 s | $I30 directory walk instead of full $MFT index |
| one-file Document Text (Lab) | 66 s | 12 s | same |
| crossplatform.deletedfiles | 49 s | ~9-13 s | 4 MiB $MFT reads (3 s for 908 MB), parallel parse, cluster-aligned parallel content hashing (18.4 s → 3.7 s); hashes identical (5,270 read back) |
| windows.artifacts.lab | 306 s | 173 s | RunStream no longer stops reads at run boundaries |
| windows.artifacts | 74 s | ~45 s | PageHibernationFilesCollector no longer forces the full $MFT index |
| macOS RAM module (vmmap ×5) | 19 s | 2.5 s | vmmap spawns in parallel |

Integrity checks: Linux O_NOATIME verified — `~/.bitcoin/wallet.dat` signature read, atime stayed at its
pre-scan value (ext4, relatime). A probe PDF in `~/Documents` had its atime changed with NO scan running
(GNOME indexer) — use a hidden-folder file for this test. macOS: reported accessed_utc is the pre-read value;
the target's atime does move (disclosed).

Raw volume read throughput on the Windows 11 ARM VM (`\\.\C:`, FileStream, 64 MiB per size, 2026-09-27) —
the measurement behind every read-shape fix above:

| Read size | Throughput |
|---|---|
| 1 KiB | 12.4 MB/s |
| 64 KiB | 193.7 MB/s |
| 1 MiB | 394.3 MB/s |
| 8 MiB | 308.1 MB/s |
