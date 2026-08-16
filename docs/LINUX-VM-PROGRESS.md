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
- ⚠️ **The systemd-era successors to utmp are NOT on this host either — measured, not assumed.**
  `wtmpdb` (`/var/lib/wtmpdb/wtmp.db`) and `lastlog2` (`/var/lib/lastlog/lastlog2.db`,
  `/var/lib/lastlog2/lastlog2.db`) are all **MISSING**, and neither package is installed
  (`dpkg -l | grep -Ei 'wtmpdb|lastlog2'` → empty; `wtmpdb`/`lastlog2`/`last`/`lastb` all absent from
  PATH). So on Ubuntu 26.04 the only surviving login-record sources are **journald** (`loginctl`,
  `systemd-logind` session events — 106 in 30 days) and **`/var/log/auth.log`** (47 sshd `Accepted`,
  matching `journalctl` exactly), plus the now-correctly-parsed but sparse `/var/log/wtmp`.
  Adding wtmpdb/lastlog2 paths is cheap and correct for the distros that DO ship them (openSUSE,
  Fedora 41+, Debian trixie with the package), but it **cannot be verified on this host** and would
  not recover the ~60 missing sessions here — only journald has those.

## Setup

- [x] SSH key installed, Mac can run `dotnet` on the VM unattended
- [x] Passwordless sudo (`sudo-rs`) — required because ForenSight is elevated-only and an interactive
      password prompt would hang every unattended run
- [x] .NET 8 SDK on PATH for **non-interactive** shells (`/usr/local/bin` symlink — a `~/.bashrc`
      export would not be seen, since bashrc bails out early for non-interactive SSH)
- [x] Push script `tools/vm-seed/push-to-linux-vm.sh`
- [x] **First build on ARM64 Linux: clean, 0 errors, 1m 12s.** No arch-specific compile problems.
- [x] Baseline test run captured — **1159 passed / 4 failed** (Windows' first run was 1084/16)

## Test suite repair — **DONE: 1172 passed / 0 failed** (was 1159/4, plus a 5th found on the way)

Every one turned out to be a **test-side** defect; no module bug among them. Diagnosed by running the
real binary on the host and comparing against native ground truth, not by reading the assertions.

- [x] `ReleaseAnchorGuardPinTests.Every_dev_anchor_pin_…` — **not in the original 4; surfaced once the
      suite was run in full.** `c1632db`'s `resign-acquirers` regenerated
      `forensight-acquirers.manifest` **and** its `.sig` without updating either `DevSha256` in
      `Directory.Build.targets`. Confirmed the old pin `8704aaeb…` was correct at `b2ec4bb` and stale
      after. Both pins updated. **The guard did exactly its job** — this is the failure mode it exists
      to catch.
- [x] `FileCategoryCliIntegrityTests.Genuine_signature_confirms_true_and_renamed_decoy_is_rejected`
- [x] `FileCategoryCliIntegrityTests.Match_cap_stops_one_group_at_2000_…`
- [x] `WalletDeepParseCliIntegrityTests.Lab_mode_emits_Wallet_Contents_…`
      — **one root cause behind all three.** The fixtures hardcoded **macOS** wallet paths
      (`~/Library/Application Support/Bitcoin`, `…/Exodus`, `~/Library/Ethereum/keystore`). The
      catalog in `file-categories.json` is correct and per-OS — Linux uses `~/.bitcoin`,
      `~/.config/Exodus`, `~/.ethereum/keystore` — so **the module was right and the fixtures were
      wrong**. Now resolved at runtime via the new `WalletFixturePaths` helper, which must stay in
      lockstep with the catalog. Electrum needed no change (`.electrum/wallets` on both macOS and
      Linux), which is exactly why it was the only wallet that matched and made the failure look like
      a Bitcoin-Core-specific parser bug.
- [x] `EncryptionCliIntegrityTests.The_fde_prescan_actually_ran_and_produced_real_facts`
      — asserted an `FDE Volume State` fact with `os_provider` containing `FileVault` on any
      non-Windows host. Linux differs **in kind**: `fdesetup`/`manage-bde` always report a volume
      state even when FDE is off, but `lsblk` only ever LISTS LUKS containers, and this host has none
      (`lsblk -rno NAME,FSTYPE` shows no `crypto_LUKS`, no `/etc/crypttab`). Unelevated it also emits
      no `Volume Header Signature` fact, since the raw first-sector tier needs root for `/dev/*`.
      **Verified both ways on the real host: the same scan yields 0 encryption facts unelevated and
      18 `Volume Header Signature` facts under sudo.** The test now proves the pre-scan ran from the
      footprint (the `lsblk` spawn + the per-volume raw-read disclosures) and additionally demands the
      real signature facts when running as root.

### Running the suite ELEVATED

ForenSight ships elevated-only, so the supported configuration is `sudo dotnet test`. Build as the
normal user first, then `sudo -E env "PATH=$PATH" "HOME=/home/priyanshu" dotnet test … --no-build`,
or root ends up owning `obj/`/`bin/` and the next rsync push breaks.

Two tests fail as root for a legitimate reason: they construct a **denied permission** (an
execute-without-read subtree; a scratch dir stripped of write+execute) and root's
`CAP_DAC_OVERRIDE`/`CAP_DAC_READ_SEARCH` walks straight through it, so their premise is false rather
than violated. Both now skip via `TestElevation.IsRoot`, the same way they already skip on Windows.

**Elevated result: 1171 passed / 1 failed — but a DIFFERENT test each run, and both pass in
isolation.** Run A failed `SqliteDeletedRecordsIntegrityTests.Full_lab_mode_collector_run_leaves_the
_fixture_profile_untouched`; run B failed `ThumbnailStageTests.MultiFrameGif_OnlyDecodesTheFirstFrame
_NotEveryDeclaredFrame`. The GIF one passed 3/3 in isolation under sudo, and it asserts a wall-clock
`< 3s` bound. The elevated full run takes 57 s vs 48 s unelevated, so this is **parallel contention
on a 2-core ARM VM, not a Linux or elevation defect** — no unelevated run has ever failed either.

⚠️ **Deliberately NOT "fixed" by loosening the bound.** That assertion is a perf-regression tripwire
separating first-frame-only decoding (near-instant) from all-40-frames (the auditor's case took
12.5 s); widening it to suit an under-resourced test VM is how a genuine regression later slips
through. The VM is a sample, not the spec. Options if it keeps costing time: give the timing
tripwires their own non-parallel xUnit collection, or give the VM more vCPUs.
The SQLite one has **no diagnosis yet** — it asserts byte-for-byte and mtime equality, which is not
obviously timing-dependent, so it stays an open question rather than being written off as the same
flake.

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

- [x] `linux.artifacts` — **auth/logons (wtmp) — FIXED and reconciled.** The "1 fact, `timestamp_utc:
      None`, malformed `remote_ip: 0:0:9ecb:800::`" lead was a **real parser bug, not a thin result**:
      `LinuxAuthCollector` hardcoded `RecordSize = 384`, but glibc's `struct utmp` is **400 bytes on
      aarch64**. Where glibc defines `__WORDSIZE_TIME64_COMPAT32 == 1` (x86-64, ppc64, s390x)
      `ut_session`/`ut_tv` stay 32-bit → 384; where it is 0 (aarch64, riscv64, loongarch64) they widen
      to 64-bit → 400, moving `ut_tv` (340→344) and `ut_addr_v6` (348→360). The class doc had asserted
      the opposite ("fixed on 64-bit Linux… the FILE FORMAT never changes across architectures").
      Proof: this host's `/var/log/wtmp` is **1,200 bytes = 3 × 400** (1200 % 384 = 48, so it never
      divided), and the bogus IPv6 `0:0:9ecb:800::` is literally `ut_tv.tv_usec` (`9e cb 08 00`) read
      at the wrong offset. Record size is now **detected from the data**, not the host arch — a Lab
      Mode wtmp may come from a different machine — by scoring each candidate on `ut_type` validity +
      timestamp plausibility, and the chosen layout is disclosed in `footprint.json`.
      **Reconciled vs journald `systemd-logind`:** 3 facts, all matching within 2 s —
      `USER_PROCESS tty2 2026-08-13T21:31:21Z` ↔ `New session '2' … 03:01:19+05:30`;
      `DEAD_PROCESS 2026-08-16T16:32:55Z`; `USER_PROCESS tty2 2026-08-16T16:34:22Z` ↔
      `New session '2' … 22:04:21+05:30`.
      ⚠️ **Coverage gap this exposed, separate from the bug:** wtmp holds ONLY the 2 graphical
      (tty2/wayland) logins. Every SSH/tty session appears **only in journald** — Ubuntu 26.04's utmp
      deprecation means sshd no longer writes them. **Closed below.**
- [x] `linux.artifacts` — **auth/logons via journald + wtmpdb/lastlog2 — ADDED and reconciled.**
      `LinuxAuthCollector` now reads three more sources so coverage does not depend on one distro's
      choices (see the standing rule: the VM is a sample, not the spec):
      **(1) journald**, reusing `JournaldCollector.ReadEntries` (extracted for this — one journald I/O
      path, not two) and filtering on `_COMM`/`SYSLOG_IDENTIFIER`/`_SYSTEMD_UNIT` for
      sshd/sshd-session/sudo/su/login/systemd-logind/gdm/polkitd. Runs in the **DEFAULT** module, not
      Lab — on systemd 258+ hosts leaving it to Lab would mean a live triage reports almost no logons.
      **(2) `wtmpdb`** (`/var/lib/wtmpdb/wtmp.db`) and **(3) `lastlog2`**
      (`/var/lib/lastlog/lastlog2.db`, `/var/lib/lastlog2/lastlog2.db`) — the systemd-era SQLite
      successors shipped by openSUSE, Fedora 41+ and Debian trixie. ⚠️ **Both are ABSENT on this VM,
      so those two readers are proven only against synthetic in-memory fixtures carrying the upstream
      schemas and remain UNVERIFIED on a real wtmpdb/lastlog2 host.** Watch the units: wtmpdb stores
      **microseconds**, lastlog2 stores **seconds**.
      One shared `ClassifyAuthMessage` now serves both the auth.log and journald readers so the two
      cannot drift, extended with the logind `New session`/`Removed session` patterns.
      **Result on the real host: 3 wtmp facts → 780 journald logon facts.** Reconciled against
      `journalctl`: `login_success` 65 vs 67 grepped after the scan, `session_opened` 218 =
      sudo 80 + logind 73 + sshd-session 65 against 75 `New session`, `session_closed` 211 =
      sudo 79 + logind 68 + sshd 64 against 69 `Removed session` — every delta is the 2 extra SSH
      sessions the verification commands themselves created between the scan and the count.
      SSH source IPs now resolve correctly (`172.16.247.1:65418` — the Mac).
      A **logon-source coverage** line in `footprint.json` lists every probed path as PRESENT/ABSENT
      and states that an absent source is a missing recording mechanism, not an absence of logons.
- [x] **CRITICAL FIX — elevated home discovery scanned the wrong directories entirely.**
      `BrowserHomes.ResolveHomeDirectories` derived "all user homes" by enumerating **siblings of the
      current user's home**. That holds only while the current home sits beside the others — and
      ForenSight is **elevated-only**, so in its ONLY supported mode `sudo` makes the current home
      `/root`, whose siblings are `/bin`, `/etc`, `/usr`, `/proc`, `/sys`. Measured on the real host:
      the resolved list contained every top-level filesystem directory and **never**
      `/home/priyanshu` or `/home/evidence2`, while the footprint still announced
      *"scope = all resolved user homes"*. Empty results plus a disclosure asserting full coverage is
      the worst form of the broken-vs-legitimately-empty trap — **worse than a silent empty, because
      it actively tells the investigator the ground was covered.**
      Affected every home-rooted caller: browser, File Category home rules, Trash/Recycle, wallet
      browser-extension scan. Unix now resolves homes from `/etc/passwd` (read directly — Gateway #15
      bars child processes, so no `getent`) plus a sweep of `/home` and `/Users` so a **deleted
      account's leftover home** is still found; the sibling walk is Windows-only, where the elevated
      admin profile genuinely does sit under `C:\Users` beside the rest. The footprint now names the
      homes it actually resolved. **Verified: `resolved 3 home(s) — /root, /home/priyanshu,
      /home/evidence2`.** The class doc had carried a `ponytail:` marker naming this exact upgrade
      path; the ceiling it predicted was reached.
- [x] `linux.artifacts` — **shell history — 0 → 22 facts**, reconciled across **both** user homes
      (`/home/priyanshu` 17, `/home/evidence2` 15 across shell+SSH). Was returning nothing purely
      because of the `/root` scoping bug above; `LinuxShellHistoryCollector` and `LinuxSshCollector`
      also each read only `SpecialFolder.UserProfile` and now iterate every resolved home.
- [ ] `linux.artifacts` — persistence (systemd/cron/rc.local/autostart) vs `systemctl list-unit-files`
- [ ] `linux.artifacts` — SSH keys/config
- [ ] `linux.artifacts` — package history vs `dpkg -l | wc -l`
- [ ] `linux.artifacts` — recent/mount vs `/etc/fstab`, `findmnt`
- [ ] **`linux.osmetrics`** — ⚠️ `LinuxOsMetricsCollector` has **never executed anywhere**. Its path
      tripwire test skips off-Linux, so today it proves nothing. Treat as unverified, not working.
- [x] `linux.artifacts.lab` — **journald: 9,605 facts, and the predicted "large shortfall" did NOT
      materialise.** Only **31** DATA objects were LZ4/ZSTD/XZ-compressed and skipped, disclosed with
      an exact count. **Reconciled: `journalctl -o export | grep -c '^__CURSOR='` = 9,635 vs 9,605
      collected — a 30-entry gap that the disclosed 31 skipped objects accounts for essentially
      one-for-one.** 35 MB across 5 journal files. Two further disclosures fired honestly: one file
      uses systemd's newer **compact** layout (detected and parsed as such, not misread), and one
      object walk stopped early on an untrustworthy declared size with earlier entries kept.
      The shortfall worry was right to have and wrong in magnitude — short syslog-style messages fall
      below journald's compression threshold, which is the common case.
- [x] `linux.artifacts.lab` — syslog/messages: **7,328 facts vs `wc -l /var/log/syslog` = 7,333**.
      The 5-line gap is the live file growing between the scan and the count (this session's own
      commands log to it). `audit.log` legitimately absent — auditd is not installed.
- [ ] `linux.artifacts.lab` — syslog/messages + audit.log
- [ ] `crossplatform.deletedfiles` — Linux half
- [x] `crossplatform.liveioc` — **Network Connections 0 → 23 facts. Another real bug, and the same
      invisible class.** `LinuxLiveIocParsers.ParseHexAddressPort` wrote
      `addrBytes[group + (3 - i)]`, but `group` steps in **hex characters** (0, 8, 16, 24) while
      `addrBytes` is indexed in **bytes**. IPv4 has a single group at 0, so it was always correct
      there and the bug never showed; IPv6's third group reaches index **19 of a 16-byte array** and
      throws `IndexOutOfRangeException`. That exception matched **no catch filter** in
      `CollectNetworkConnections`, so it escaped the row loop and zeroed the ENTIRE sub-artifact —
      including the IPv4 rows that had already parsed fine. Every modern Linux host has an IPv6
      socket, so **Network Connections had never once worked on Linux**; the only trace was a single
      footprint line reading `Network Connections: skipped — IndexOutOfRangeException`.
      Fixed the index (`group / 2 + (3 - i)`), added §4.3 per-row isolation so one bad row can never
      again discard the rest, and bracketed IPv6 as `[::1]:631` — `LiveIocAnalyzer.ParseEndpoint`
      already prefers the bracketed form, and bare `::1:631` cannot be split unambiguously.
      **There were NO tests for `LinuxLiveIocParsers` at all**, which is why it survived; added five,
      built from verbatim `/proc/net/tcp` and `/proc/net/tcp6` lines off the real host.
      **Reconciled exactly:** 23 facts = `/proc/net` data rows 6+4+8+5; TCP 10 = tcp 6 + tcp6 4;
      UDP 13 = udp 8 + udp6 5; **7 TCP listeners matching `ss -tln` address-for-address**, including
      the seeded `0.0.0.0:48080` with its PID resolved. Process Snapshot 297 vs `ps -e` 301 — drift
      from the scan and the count being separate moments on a live system.
- [x] `crossplatform.browser` — **0 → 54 facts, reconciled EXACTLY.** Two bugs stacked here: the
      `/root` home-scoping fix above, and a second real gap — **the Linux browser roots only knew the
      classic `~/.config/<browser>` and `~/.mozilla/firefox` paths.** Ubuntu ships Chromium and
      Firefox **only as snaps**, and Flatpak is the other mainstream desktop format; neither writes
      to those locations at all. On the single most common Linux desktop the collector therefore
      found nothing, indistinguishable from "this user never browsed". Verified: the real profiles
      were at `~/snap/chromium/common/chromium/Default` and
      `~/snap/firefox/common/.mozilla/firefox/sjdnjghb.default`. Added snap **and** Flatpak
      (`~/.var/app/<app-id>/...`) roots for Chromium/Chrome/Brave/Edge and Firefox, plus the plain
      `~/.config/chromium` root that was also missing.
      **Reconciled against the real databases:** Chromium history **1** ↔ 1 `urls` row; Firefox
      history **2** ↔ 2 `moz_places` with `visit_count>0`; Firefox bookmarks **4** ↔ 4 `moz_bookmarks`
      `type=1`. Chromium reported 0 bookmarks/extensions, correct — it has no `Bookmarks` file and an
      empty `Extensions` dir. Also recovered 12 extensions, 6 open tabs/sessions, cookie + cache
      metadata, and 24 PII hits.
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
