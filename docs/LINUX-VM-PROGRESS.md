# Linux VM — progress tracker

One line per task. Mirrors `WINDOWS-VM-PROGRESS.md`. Detail lives in `VM-TEST-PLAN.md`; bugs found go
to `WHATS-LEFT.md`. Started 2026-08-16.

**Status marks:** `[ ]` not started · `[~]` in progress · `[x]` done and proven · `[!]` failed, logged in `WHATS-LEFT.md`

**A task is only `[x]` when it produced real facts on the real host and the count reconciled against a
native tool.** Empty-with-no-explanation is `[!]`, not `[x]`.

## The host

| | |
|---|---|
| OS | **Ubuntu 26.04 LTS** |
| Arch | **aarch64 (ARM64)** — VMware Fusion on Apple Silicon |
| .NET | 8.0.424 SDK, installed to `/usr/local/dotnet`, symlinked to `/usr/local/bin/dotnet` |
| .NET under `sudo` | ⚠️ needs **`/etc/dotnet/install_location_arm64`** (the ARCH-SUFFIXED file) containing `/usr/local/dotnet`. The unsuffixed `install_location` is ignored on arm64, and without it every elevated run dies with "You must install .NET to run this application" — which looks like a broken build, not a missing env file. |
| sudo | **`sudo-rs` 0.2.13** — Ubuntu's Rust rewrite, not classic sudo |
| Access | `priyanshu@172.16.247.129`, key-based SSH, passwordless sudo via `/etc/sudoers.d/forensight-vm` |
| Push | `tools/vm-seed/push-to-linux-vm.sh` (rsync `--delete`; Linux has rsync, so none of the Windows tar-over-ssh workaround is needed) |
| Repo on VM | `/home/priyanshu/ForenSight` |

### Environment facts that will shape the results — checked before running anything

- ✅ **RESOLVED — the scanner is multi-architecture now.** AVML v0.20.0 upstream publishes both builds,
  so `avml-aarch64` (sha256 `d3fa9285…`) is vendored alongside the x86-64 `avml` and `LinuxSpec()`
  picks by `RuntimeInformation.ProcessArchitecture`. The vendored x86-64 copy was also verified
  byte-identical to upstream v0.20.0 (`a67010b0…`) while doing it. Both are pinned in the Ed25519
  **signed acquirer manifest**, re-signed with the EXISTING dev key via the new
  `triage license resign-acquirers` command — `keygen-dev` could not be used, it mints a new keypair
  and would invalidate every issued licence.
- ⚠️ **Ubuntu 26.04 dropped `utmp` and the `last` command.** Measured on this host: `/run/utmp`
  **MISSING**, `/var/log/lastlog` **0 bytes**, `last` and `auditctl` **not installed**;
  `/var/log/wtmp` (1200 bytes) and `/var/log/auth.log` (19,727 bytes) DO exist and are populated.
  `LinuxAuthCollector` reads wtmp/btmp/utmp/lastlog — so a partial result here is EXPECTED, and the
  thing to test is whether it **discloses** which sources were absent rather than silently returning
  a thin set. This is the exact broken-vs-legitimately-empty trap.
- `auditd` is not installed, so `LinuxAuditCollector` has nothing to read until it is.

## Setup

- [x] SSH key installed, Mac can run `dotnet` on the VM unattended
- [x] Passwordless sudo (`sudo-rs`) — required because ForenSight is elevated-only and an interactive
      password prompt would hang every unattended run
- [x] .NET 8 SDK on PATH for **non-interactive** shells (`/usr/local/bin` symlink — a `~/.bashrc`
      export would not be seen, since bashrc bails out early for non-interactive SSH)
- [x] Push script `tools/vm-seed/push-to-linux-vm.sh`
- [x] **First build on ARM64 Linux: clean, 0 errors, 1m 12s.** No arch-specific compile problems.
- [x] Baseline test run captured — **1159 passed / 4 failed** (Windows' first run was 1084/16)

## Test suite repair (4 failures)

All four are CLI-integrity tests — they spawn the real binary — so each is either a genuine Linux
defect or a test-side Linux assumption. None diagnosed yet.

- [ ] `EncryptionCliIntegrityTests.The_fde_prescan_actually_ran_and_produced_real_facts`
- [ ] `FileCategoryCliIntegrityTests.Genuine_signature_confirms_true_and_renamed_decoy_is_rejected`
- [ ] `FileCategoryCliIntegrityTests.Match_cap_stops_one_group_at_2000_and_footprint_notes_it_without_dropping_other_groups`
- [ ] `WalletDeepParseCliIntegrityTests.Lab_mode_emits_Wallet_Contents_facts_for_both_Bitcoin_Core_and_Electrum`
      — collection held only the **Electrum** wallet fact; the **Bitcoin Core** one is absent.

## Licensing on real Linux hardware

- [x] `SerialReaderLinux` returns a real serial from `/sys` — **`lic-2`'s Linux half is closed for the
      internal-disk case.** Resolved the tool path → `nvme0n1` → `/sys/block/nvme0n1/device/serial`
      = `VMware NVME_0000`, fingerprint `79d3dd04…`, **reconciled byte-for-byte** by recomputing
      `SHA-256(serial ‖ salt)` independently. The USB-bridge ancestor-walk branch still needs a real
      stick — this host's tool volume is the internal NVMe, so that path was not exercised.
- [x] Mint a VM-bound dev licence and confirm a scan runs with it — FULL tier, `linux-vm`, bound to
      `79d3dd04…`, and it ran the RAM capture below.
- [ ] Negative paths: no licence, tampered payload, expired

## Seeding

- [ ] `sudo tools/vm-seed/seed-linux.sh --yes` (10 artifact groups: accounts, user content, removable
      media, persistence, auth events, package history, mounts, live IoC, auditd, browser history)
- [ ] Snapshot taken first — the script deliberately weakens the machine

## Collectors — each needs real facts reconciled against a native tool

- [ ] `linux.artifacts` — auth/logons vs `journalctl _COMM=sshd` (⚠️ `last` is gone, see above)
- [ ] `linux.artifacts` — shell history
- [ ] `linux.artifacts` — persistence (systemd/cron/rc.local/autostart) vs `systemctl list-unit-files`
- [ ] `linux.artifacts` — SSH keys/config
- [ ] `linux.artifacts` — package history vs `dpkg -l | wc -l`
- [ ] `linux.artifacts` — recent/mount vs `/etc/fstab`, `findmnt`
- [ ] **`linux.osmetrics`** — ⚠️ `LinuxOsMetricsCollector` has **never executed anywhere**. Its path
      tripwire test skips off-Linux, so today it proves nothing. Treat as unverified, not working.
- [ ] `linux.artifacts.lab` — **journald**. ⚠️ `JournaldParser` decodes UNCOMPRESSED objects only and
      skips LZ4/ZSTD/XZ ones (no offline codec in .NET). journald compresses above a size threshold,
      so a large shortfall here is expected — the test is whether it is disclosed with counts.
- [ ] `linux.artifacts.lab` — syslog/messages + audit.log
- [ ] `crossplatform.deletedfiles` — Linux half
- [ ] `crossplatform.liveioc` — vs `ss -tunap`, `ps aux`
- [ ] `crossplatform.browser` — vs the seeded Firefox/Chromium profiles
- [ ] `crossplatform.encryption` / `filecategory` / EXIF / ZIP — Linux halves
- [ ] Wi-Fi + firewall — Linux halves (`nmcli dev wifi list`, `ufw status`)

## Cross-cutting

- [ ] Zero-footprint — nothing written outside `--output`
- [ ] No timestamp mutation — atime/mtime/ctime sampled before and after
- [ ] Real Ctrl-C mid-scan still writes `footprint.json` with the cancellation marker
- [ ] Report opens in a browser, print stylesheet clean
- [x] **P3 RAM acquisition — SUCCEEDED, the first time anywhere in this project** (`#7-3`–`#7-7` recorded
      "no successful real capture yet"). `crossplatform.ramacquisition --lab --capture-ram` on the ARM64
      VM produced **`memory-…​.lime`, 4,237,025,304 bytes**, with MD5 + SHA-256 sidecars. Verified as a
      real image, not just a file of the right size: header magic **`EMiL`** (LiME v1) and a first
      physical range at `0x80000000`. `/proc/meminfo` MemTotal is 3.30 GiB and the image is 3.95 GiB —
      expected, LiME captures physical address ranges including reserved regions MemTotal excludes.
      **Two bugs had to be fixed to get here:** the arch selection above, and the acquirer ARGS —
      `BuildArgs` passed `[--compress] <dest>` with no subcommand, which AVML v0.20.0 rejects
      (`unrecognized subcommand`, exit 2). **That second bug applied to x86-64 identically**, so Linux
      RAM capture could not have worked on either architecture; the arch work exposed it rather than
      causing it. Same class as the WinPmem args bug fixed 15 Aug — a vendored third-party CLI is a
      contract no test in this repo can police.
- [ ] Driver load/unload disclosure — N/A on Linux (AVML is userspace, loads no kernel code)
- [ ] `physical_ram_bytes` vs `/proc/meminfo` — probe reported RAM≈3.30 GiB matching MemTotal, but the
      full manifest-fact reconciliation is not done
