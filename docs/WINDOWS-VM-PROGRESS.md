# Windows VM — progress tracker

One line per task. Detail lives in `VM-TEST-PLAN.md`; bugs found go to `WHATS-LEFT.md`.
Updated 2026-08-15.

**Status marks:** `[ ]` not started · `[~]` in progress · `[x]` done and proven · `[!]` failed, logged in `WHATS-LEFT.md`

**A task is only `[x]` when it produced real facts on the real host and the count reconciled against a native tool.** Empty-with-no-explanation is `[!]`, not `[x]`.

## Setup

- [x] SSH key installed, Mac can run `dotnet test` on the VM unattended
- [x] Push script `tools/vm-seed/push-to-vm.sh` (tar-over-ssh, VM has no rsync)
- [x] Baseline test run captured — 1084 passed / 16 failed

## Test suite repair (16 failures)

- [x] Windows locked-file gap — false doc claim corrected, test pins the honest per-OS ceiling, 3/3 green on VM
- [x] 7 test-side OS assumptions — liveioc, ramacq manifest, browser scratch, manage-bde, 2x host-rooted disclosure, fde prescan
- [x] 3 fixture-locking failures — browser sqlite x2, sqlite deleted records
- [x] 5 RAM-acquisition tests that assumed the Windows minidump fallback was unreachable
- [x] Full suite green, 1100/1100, unfiltered — plus fixed test-1, the headless-GUI crash that aborted the whole run

## P0 — newest code, highest risk

- [x] Services — `binary_path_outside_system_dirs` False for 586/589; the 3 True are Defender's real `ProgramData\...\Platform` paths, genuinely outside system dirs. Gate 2's `ExpandServiceImageRoot` fix confirmed working: all 55 Boot + 24 System drivers resolve False.
- [x] Services — 589 vs `sc query` 577, difference fully explained: **+24** per-user service *templates* (`CDPUserSvc`, `OneSyncSvc`, …) which SCM lists only as per-session instances; **−11** core filesystem drivers (`Ntfs`, `Null`, `Beep`, `fastfat`, …) whose registry entries have an **empty ImagePath** (verified) and which our collector skips; **−1** `winpmem`, our own leftover — see the footprint finding below.
- [x] Services — `start_type` decodes all five values (Boot 55 / System 24 / Automatic 87 / Manual 407 / Disabled 16); `display_name`, `run_as_account` populated; `binary_path_unquoted_with_spaces` False for all 589
- [x] Wi-Fi — empty result **proven legitimate**: VM has 0 802.11 adapters and `wlansvc` is stopped. Critically it did NOT report "no networks" — it disclosed `netsh ... exited 1 (no Wi-Fi adapter, adapter disabled, or Wireless AutoConfig not running) — surface degraded/unknown, not silently 'no networks'`. Honest-degradation confirmed.
- [!] Wi-Fi — **cannot verify the no-radio-scan emission check on this VM** (no wireless hardware). Needs a Windows host with a real Wi-Fi adapter. Still open.
- [x] Firewall — Domain/Private/Public all `ON`, policy `BlockInbound,AllowOutbound`, exactly matching `netsh advfirewall show allprofiles state`; source string disclosed on every fact
- [ ] Firewall — non-English Windows gives a degraded disclosure, not a silent zero (needs a localized Windows install)
- [ ] LNK — `target_status` never blank; delete a target, rescan, expect `missing`
- [ ] LNK — on a mounted evidence volume every status is `undeterminable`, never `missing`
- [ ] LNK — dead UNC target resolves in ~3s, no hang
- [ ] EXIF — real camera photo yields `ExifMake` / `ExifModel`
- [ ] ZIP — entry names listed, `declared_entry_count` vs `listed_entry_count` correct

## P1 — Windows collector surface (never run on Windows)

- [ ] Prefetch — count, run counts, last-run times vs `C:\Windows\Prefetch`
- [ ] Amcache / Shimcache — known-executed programs appear
- [ ] USB history — plug a stick in first, compare with `reg query ...\USBSTOR`
- [ ] Run keys — `reg query` plus a second user profile
- [ ] LNK / JumpLists — vs `%APPDATA%\Microsoft\Windows\Recent`
- [ ] Scheduled tasks — vs `schtasks /query /fo LIST`
- [ ] $MFT timeline (Lab, needs elevation) — parses a real NTFS $MFT
- [ ] $UsnJrnl (Lab) — vs `fsutil usn readjournal C:`
- [ ] Raw volume reader — can it read `\\.\C:` at all (zero production callers today)
- [ ] Hive access — target mounted as a directory, disclosure is honest
- [ ] OS metrics — installed apps, users, network config
- [ ] Live IoC — processes/sockets; cmdline + owning user are a known gap, confirm don't be surprised
- [ ] Host-rooted enumeration disclosure fires when target is a second volume
- [ ] `--screenshot` is inert by design and says so in the footprint log

## P3 — RAM acquisition (has never succeeded anywhere)

- [ ] WinPmem produces a real `.raw`, hash recorded, size ≈ physical RAM
- [ ] Driver load **and** unload both disclosed, confirmed with `sc query` before/after
- [ ] `physical_ram_bytes` matches `wmic memorychip`
- [ ] HVCI/VBS refusal degrades honestly, never a fake image
- [ ] Minidump fallback writes only to `--output` on external media

## P4 — licensing on real hardware

- [ ] `SerialReaderWindows` returns a real disk serial via WMI
- [ ] Issue a VM-bound dev licence, confirm a scan runs with it
- [ ] Licence bound to one USB stick is refused on another

## P5 — cross-cutting

- [ ] Zero-footprint — nothing written outside `--output`
- [ ] Prefetch/USBSTOR traces from running the exe are disclosed, not hidden
- [ ] No timestamp mutation — atime/mtime/ctime sampled before and after
- [ ] Real Ctrl-C mid-scan still writes `footprint.json` with the cancellation marker
- [ ] NativeAOT single-file extracts no native libs to the target's temp
- [ ] Report opens in a browser with no errors, print stylesheet clean

## Still blocked on the Linux VM

These are `crossplatform.*` — a Windows tick only clears half. Not done until Linux too.

- [ ] Wi-Fi, firewall, live IoC, EXIF, ZIP, RAM acquisition, licensing — Linux half
