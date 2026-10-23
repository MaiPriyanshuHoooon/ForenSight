# Linux VM — progress tracker

One line per task. Mirrors `WINDOWS-VM-PROGRESS.md`. Bugs found go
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

**2026-08-17 — elevated result is now 1200 passed / 0 failed** (a clean full run, after the fixes
below). Two failures surfaced on the way and both were resolved:
• `FileCategoryCliIntegrityTests.Match_cap_stops_one_group_at_2000_…` failed 2002 vs 2000 — **stale
  test, correct module.** Since the elevated multi-home fix the walk resolves every real home on the
  box, so this seeded VM's own `~/.ethereum/keystore` files legitimately add to an unscoped count.
  The cap is per WalkTarget, so the assertion is now scoped to the fixture's own home.
• `ThumbnailStageTests.MultiFrameGif_…` failed with `No space left on device` — the 1.7 GB `/tmp`
  tmpfs, filled by leftover scan output from the day's manual runs. Environmental; cleared and passed.

Historical note from the first elevated runs: **1171 passed / 1 failed — but a DIFFERENT test each
run, and both passed in isolation.** Run A failed `SqliteDeletedRecordsIntegrityTests.Full_lab_mode_collector_run_leaves_the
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
- [x] **Negative paths — all five REFUSE, exit code 2, and NO output directory is created at all**
      (no `facts.json`, no `footprint.json`, no `report.html` — the strict no-degraded-tier posture
      holds on Linux). Verified 2026-08-17 with surgically tampered licences, not corrupted files:
      the payload is base64 JSON, so each tamper re-encoded a *valid* licence file and the refusal
      therefore comes from the signature check, not a parse failure.
      • **no `--license`** → `Missing` · • **licensee rewritten inside the signed payload**
      (`linux-vm` → `ATTACKER`) → `InvalidSignature` · • **expiry back-dated inside the signed
      payload** → `InvalidSignature` (signature is checked BEFORE expiry — the right order) ·
      • **one bit flipped in the signature, payload untouched** → `InvalidSignature` ·
      • **genuinely signed but expired** (minted with `issue-dev --days -1`) → `Expired`, naming the
      exact expiry and current time. `triage license status` reports the same verdict for each.
      ⚠️ NOT tested: clock-rollback against the `.forensight-hwm` high-water mark (needs moving the
      host clock backwards on an NTP-synced VM), and a licence bound to a DIFFERENT device's
      fingerprint (`issue-dev` can only bind to the host it runs on).

## Seeding

- [x] `sudo tools/vm-seed/seed-linux.sh --yes` (10 artifact groups: accounts, user content, removable
      media, persistence, auth events, package history, mounts, live IoC, auditd, browser history) —
      ran 2026-08-17 00:37; confirmed on the host by `/etc/cron.d/forensight-seed`, the `evidence2`
      account (uid 1001), the two XDG-trash items, the seeded `0.0.0.0:48080` listener and the
      `updater.desktop` autostart backdoor in both homes. Every collector result below rests on it.
- [ ] Snapshot taken first — the script deliberately weakens the machine. **NOT taken. The VM has been
      running seeded and weakened since 00:37 with no rollback point**; treat it as a scratch host, not
      something to restore.

### Fixtures created during testing — clean these before treating the host as pristine

- `/mnt/usbfix` (tmpfs, removable-volume fixture for the file-triage/ZIP run) — **unmounted + rmdir'd.**
- `/home/priyanshu/.electrum/wallets/photo-gps.jpg` (EXIF fixture) — **removed.**
- `/home/priyanshu/ram-out/memory-*.lime` (3.7 GB image) — **removed**; the manifest/report remain.
- Tampered + expired licences under `/tmp`, and all `/tmp/out-*` scan outputs — **removed.**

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
- [x] `linux.artifacts` — **persistence — reconciled EXACTLY, and it took two real fixes to get there.**
      **(1) Multi-user scope.** `LinuxPersistenceCollector` still resolved `SpecialFolder.UserProfile`
      for its two per-user roots (`~/.config/systemd/user`, `~/.config/autostart`) — the SAME `/root`
      bug `d9fea3b` fixed elsewhere, which built the shared `BrowserHomes` enumerator but only wired
      Shell-History and SSH to it. Per-user systemd units and XDG autostart entries are precisely the
      persistence a **non-root** attacker can plant, so scoping them to the elevated run's `/root` is
      exactly backwards. **Measured: two identical seeded `updater.desktop` backdoors (both
      → `/tmp/.systemd-helper`), one in each user home, and only ONE was ever reported** — whichever
      home `HOME` happened to point at. Under plain `sudo` (HOME=`/root`, the real-world invocation)
      it found **zero**. `LinuxRecentMountCollector` and `LinuxLiveIocCollector`'s persistence scan had
      the same defect. All three now loop the shared enumerator; the module-level footprint line that
      claimed single-home scope would now be FALSE and was rewritten.
      Result under plain `sudo`: XDG autostart **1 → 2**, Recent Files (XBEL) **2 → 4**.
      **(2) usr-merge double-count.** 620 systemd-unit facts where only **319** units exist. `/lib` is a
      symlink to `usr/lib` on every usr-merged distro (all mainstream ones since ~2019), and
      `ResolveLinkTarget` resolves only the **final** path component — so `/lib/systemd/system` is an
      ordinary directory, compares unequal to `/usr/lib/systemd/system`, and **both were scanned**.
      Every vendor unit appeared twice: a doubled headline count in an evidence report. The cron scan
      already had a `seenDirs` dedupe; the systemd scan had none, and the cron idiom would not have
      caught this case anyway. New `LinuxPaths.Canonicalize` resolves **intermediate** symlinked
      components; both scans now route through it.
      **Reconciled: systemd 319 = /etc 18 + /usr/lib 301** (`find -maxdepth 1 -name '*.service'`), 319
      unique `source_file` values; **cron 12 = /etc/crontab 5 + cron.d (anacron 2 + e2scrub_all 2 +
      forensight-seed 2) + evidence2's user crontab 1**. `rc.local` absent on this host → 0, legitimate.
- [x] `linux.artifacts` — SSH keys/config — 10 facts across both user homes (recovered by the same
      multi-home fix; was reading only the current user's `~/.ssh`).
- [x] `linux.artifacts` — **package history — 13,780 reconciled EXACTLY, no bug.** `= dpkg.log 13,699
      (zero blank lines) + apt/history.log 81 non-blank` (the collector skips empty lines; the file has
      99 lines, 18 of them blank block separators). The earlier "13,780 vs 13,699" was simply
      apt/history.log being forgotten in the comparison. ⚠️ Rotated `.1`/`.gz` siblings are NOT walked —
      already disclosed in the footprint, and inert on this host (dpkg.log has not yet rotated).
- [x] `linux.artifacts` — recent/mount — fstab 4 facts; `recently-used.xbel` now read per-user (2 → 4).
- [x] **`crossplatform.osmetrics`** (the id is `crossplatform.osmetrics`, not `linux.osmetrics`) —
      **RUN FOR THE FIRST TIME ANYWHERE, and it works.** 3,041 facts. Reconciled sub-artifact by
      sub-artifact: **Installed Applications 1,515 = `dpkg-query ii` 1,515 EXACTLY** (+3 non-installed
      records correctly excluded and disclosed, = 1,518 total dpkg records); **USB Device History 8 =
      `lsusb` 8, device-for-device** (2× `1d6b:0002` root hubs, `1d6b:0003`, VMware video/mouse/keyboard
      and 2 hubs); OS Install Info + Hardware Footprint 1 each, DMI UUID/serial read under root and
      byte-matched against `/sys/class/dmi/id/*`. Mapped Network Drives 0 (no network mounts in
      `/proc/mounts`) and Saved Wi-Fi 0 (`/etc/NetworkManager/system-connections` exists and is empty)
      — both legitimately empty, both disclosed.
      ⚠️ **One real defect found: `cpu_type` was blank.** `model name` is an **x86-only**
      `/proc/cpuinfo` field — aarch64 emits no CPU-name field at all (only numeric `CPU implementer` /
      `CPU part`), and ppc64 (`cpu`) / riscv (`uarch`) differ again. So `cpu_type` was null on **every
      ARM64 host in existence** — Raspberry Pi, AWS Graviton, Ampere, Apple-Silicon VMs — and a blank
      field in an evidence report is indistinguishable from an unreadable `/proc/cpuinfo`. Now resolves
      per-architecture and decodes the ARM implementer vendor, quoting the part ID raw (no per-vendor
      part table carried — disclosed as such). **Verified on the host: `Apple (ARM implementer 0x61,
      part 0x000)`.** Backed by a synthetic-layout test plus a tripwire that fails if a real Linux
      host's cpuinfo yields a blank name.
- [x] `linux.artifacts.lab` — **journald: 9,605 facts, and the predicted "large shortfall" did NOT
      materialise.** Only **31** DATA objects were LZ4/ZSTD/XZ-compressed and skipped, disclosed with
      an exact count. **Reconciled: `journalctl -o export | grep -c '^__CURSOR='` = 9,635 vs 9,605
      collected — a 30-entry gap that the disclosed 31 skipped objects accounts for essentially
      one-for-one.** 35 MB across 5 journal files. Two further disclosures fired honestly: one file
      uses systemd's newer **compact** layout (detected and parsed as such, not misread), and one
      object walk stopped early on an untrustworthy declared size with earlier entries kept.
      The shortfall worry was right to have and wrong in magnitude — short syslog-style messages fall
      below journald's compression threshold, which is the common case.
- [x] **L1 — journald compressed DATA objects now DECODE (2026-08-22).** The parser dropped every
      compressed DATA object; journald compresses payloads above a size threshold, so the substantial
      messages were exactly the ones being lost — the field went missing from its ENTRY while the ENTRY
      itself still became a fact. Decoding is now done with two pure-managed MIT libraries per Gateway #15
      §6.3 ("reuse vetted code, do not hand-roll a codec"): **ZstdSharp.Port** and
      **K4os.Compression.LZ4**, both verified `lib/`-only with no `runtimes/` native asset and no
      transitive dependencies, so the NativeAOT single-file pillar is intact.
      **A real defect was found by writing this:** the brief (and the file's old comment) assumed the
      per-object `flags` byte shared the header's `incompatible_flags` bit namespace, i.e. ZSTD = `0x08`.
      It does not — systemd's `journal-def.h` defines `OBJECT_COMPRESSED_ZSTD = 1<<2` (**`0x04`**) for
      the per-object byte, while `HEADER_INCOMPATIBLE_COMPRESSED_ZSTD = 1<<3` (`0x08`) is the file-wide
      flag. Using `0x08` would have classified **every real ZSTD object as unknown-flag-bits** and
      decoded none of them — a silent zero indistinguishable from "nothing was compressed". A separate
      `DataObjectFlags` enum now models the object namespace.
      **Real-host verified on the VM:** `38 ZSTD-compressed DATA object(s) ... successfully decoded`,
      and none of the xz-unsupported / over-cap / decode-failed / unknown-flag-bits disclosures fired.
      Independently byte-reconciled: the longest decoded message (**3,803 chars**, far above journald's
      compression threshold so it can only have come from a decoded object) is an **exact substring** of
      `journalctl -o cat -u snapd.apparmor.service`.
      ⚠️ **Correcting the earlier record:** the old 9,605-vs-9,635 gap was NOT caused by compression —
      a skipped compressed object loses a *field*, never an *entry*. Re-measured: 31,131 collected vs
      31,165 in `journalctl`, and consecutive `journalctl` counts taken seconds apart read 31,182 then
      31,185, so the delta is the live journal growing between the scan and the count. Both then and now.
      ⚠️ **XZ is deliberately not implemented** — journald picks XZ only when systemd was built without
      both lz4 and zstd (pre-v246, e.g. CentOS 7). It is counted and disclosed **by name**, not lumped.
      ⚠️ **LZ4 is library-and-fixture-verified only.** This host's `systemd-journald` links `libzstd`
      alone (no `liblz4`), so no LZ4 object exists here to decode. Not proven against real seized media.
      Hardening: 16 MiB decompression-bomb cap refused before any allocation, and a codec throw is
      isolated to its own object so one hostile record cannot zero the file.
- [x] `linux.artifacts.lab` — syslog/messages: **7,328 facts vs `wc -l /var/log/syslog` = 7,333**.
      The 5-line gap is the live file growing between the scan and the count (this session's own
      commands log to it). `audit.log` legitimately absent — auditd is not installed.
- [x] **`crossplatform.deletedfiles` — Linux half. Two real bugs, one of them fabricating evidence.**
      **(1) Trash tier reconciled exactly:** 2 facts ↔ the 2 files in
      `/home/priyanshu/.local/share/Trash/files`, original paths (`~/Desktop`, `~/Documents`) matching
      the `.trashinfo` sidecars. But `deletion_time_utc` carried the raw `DeletionDate` string, and the
      freedesktop Trash spec records that in the deleting machine's **LOCAL** time with no zone — so on
      this Asia/Kolkata host every deletion was mis-stated by **5h30m**, with the sign flipping per host
      zone, and it feeds the `--since` staleness filter. Now converted (`00:37:05` IST →
      `2026-08-16T19:07:05Z`), with the untouched on-disk string kept beside it as
      `deletion_time_recorded` and the conversion assumption disclosed.
      **(2) ext4 jbd2 tier — 2,414 of 3,820 reported "deleted files" never existed.** `IsDeleted` was
      `Dtime != 0 && (Mode & 0xF000) != 0`, and an erased or 0xFF-filled journaled inode-table block
      satisfies both: **S_IFMT 0xF000 is not a POSIX file type**. The tell was in the report the whole
      time — `mode_octal 7777`, `links_count 65535`, **negative** `size_bytes`, `deleted_time_utc` in
      **2106** (dtime 0xFFFFFFFF). Now requires a legal file type, `links_count 0` (ext4 zeroes it on
      unlink), a non-negative size, and a dtime that is neither 0 nor 0xFFFFFFFF; the reject count is
      disclosed. Re-run: **1,527 recovered / 8,160 rejected / 0 structurally invalid survivors**, and
      the survivors are obviously real (Chromium profile churn — `Account Web Data`, `Top Sites-journal`,
      `snapshot.baf`, 470 with recovered names). `mode_octal` now carries the file-type bits it masked off.
      ⚠️ **0 of 1,527 are content-recoverable** (no extents): ext4 zeroes the extent tree on unlink and
      the journal copy is the post-delete state. That is the known extundelete-on-ext4 ceiling, not a
      bug — but it means this tier recovers **metadata only** on ext4, and the report should not be read
      as "these files can be carved back".
- [x] **L3 — a non-ext4 Linux host no longer reads as a clean one (2026-08-22).** The jbd2 recovery
      tier itself was already built and reconciled (below); what was missing is what it says on a
      volume it cannot cover. On XFS (RHEL/Rocky/Alma default) or btrfs (Fedora/openSUSE default) the
      ENTIRE Linux deleted-file tier produced nothing behind the message *"not an ext4 superblock (bad
      magic) or extents feature absent"* — which an investigator reads as "no deleted files", not as
      "recovery was never possible here". `ResolveBlockDevice` was already parsing the **fstype** out
      of `/proc/self/mountinfo` and discarding it; it is now threaded into the disclosure, which names
      the filesystem, separates *not-ext4-at-all* from *ext4-without-extents* (legacy ext2/ext3
      block-map), and states plainly that this is a capability limit of the build. fstype stays
      optional — a raw `/dev/...` target has no mountinfo row and the message says so rather than
      asserting a type. Recovery behaviour is byte-identical; only the disclosure changed.
      **Real-host verified** by building loop-backed volumes on the VM (`xfsprogs` and `btrfs-progs`
      installed for this — note this nudges the dpkg package count off the 1,515 recorded above):
      a 400 MB XFS volume on `/dev/loop18` and a 200 MB btrfs volume on `/dev/loop19`, each mounted,
      written to, deleted from, and scanned. Both produced the correct named disclosure
      (`detected filesystem type is 'xfs'` / `'btrfs'`) after resolving and reading the volume's real
      superblock. Both loop volumes and mount points were removed afterwards.
      ⚠️ **ext4 re-run drifted: 847 recovered / 6,840 rejected**, against the 1,527 / 8,160 recorded
      2026-08-19. Not a regression — the recovery path is untouched by this change, and jbd2 is a **ring
      buffer**: the apt installs, dpkg updates and 600 MB of loop images written to the ext4 root during
      this very session are exactly the write volume that rotates older transactions out. It is worth
      remembering that this tier's yield is a function of how recently the volume was written to.
      ⚠️ **XFS and btrfs deleted-file RECOVERY is still not built** — only honestly disclosed. That is
      a real capability gap on the two most common non-Ubuntu Linux defaults, and it is a user decision,
      not something to build speculatively.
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
- [x] **`crossplatform.encryption` — Linux half, reconciled against `/proc/mounts` AND against `dd`.**
      **19 `Volume Header Signature` facts = 20 block-backed mounts − `/`**, which is correctly excluded
      as the tool's own volume and disclosed as such. Every pseudo-filesystem (`/proc`, `/sys`, `/run`,
      `/tmp`, …) is individually disclosed as device-unresolvable. No FDE on this host at all
      (`lsblk` shows no `crypto_LUKS`, no `/etc/crypttab`, `dmsetup ls` empty), so all 19 read
      `signature: none`.
      ⚠️ **`none` is also exactly what a raw read returning zeros would report** — the invisible class
      again. Closed by shipping the sector's opening 16 bytes as `first_bytes_hex`, then **comparing all
      19 against `dd if=<dev> bs=512 count=1`: byte-identical, 19/19** (`hsqs` squashfs magic on every
      loop device, `EB58906D6B66732E666174` = `mkfs.fat` on the ESP). The read reaches real data; the
      empty verdict is legitimate. The LUKS/BitLocker branch of `Detect()` stays covered by unit tests
      only — no LUKS volume exists here and `cryptsetup` is not installed (only `systemd-cryptsetup`).
- [x] **`crossplatform.filecategory` + EXIF + ZIP — Linux halves, reconciled against a purpose-built
      fixture with negative controls.** Fixture mounted as a removable volume at `/mnt/usbfix`:
      **positives** — `zip -P` encrypted archive → `Archive Encryption` (`encrypted=true`, analyzer
      **High**); 8 MiB `/dev/urandom` → `Potential Encrypted Container` (entropy **7.9498** > 7.70,
      analyzer **Medium**, honesty label intact). **All four negative controls stayed silent** — 8 MiB
      of zeros (low entropy), a gzip of random data (known magic disqualifies the heuristic), a
      5 MiB+1 file (`size%512` gate), and an unencrypted zip (GP bit 0 clear, listed but not flagged).
      **ZIP**: `declared_entry_count` 1 = `listed_entry_count` 1 on both archives, names correct.
      Read discipline held: exactly the six ≥5 MiB files were sampled once each at 4096 bytes, and the
      953-byte JPEG was never sampled.
      **EXIF end-to-end on Linux**: a seeded known-bad SHA-256 promoted a catalog-matched JPEG to a
      **High `Hash Match`**, which carried `ExifMake=Canon`, `ExifModel=EOS-FAKE` and a rendered
      thumbnail — matching the fixture's ground truth exactly. (A9's documented scope is
      Make/Model/OwnerName/SerialNumber only; **GPS tags are NOT extracted** even when present, which
      the fixture confirmed.)
      ⚠️ **Real defect found and fixed: the walk never says what it searched.** Pointing `--target` at a
      directory full of planted files returned **zero facts with nothing in the footprint saying the
      target had not been searched** — the walk is catalog-driven (homes + OS locations + mounted
      removable volumes) and deliberately never crawls `--target`, but an operator reads that silence as
      "nothing there". Same misleading-empty class as the `/root` home-scoping bug. A scope line now
      names every root actually searched (**30 of 80 resolved on this host**), the removable volumes
      intake contributed, and states plainly that `--target` is not walked.
- [x] **Wi-Fi + firewall — Linux halves. All three surfaces were CORRECT and none of them said so.**
      **Firewall**: `{backend: ufw, state: inactive}` ↔ `sudo ufw status` → `Status: inactive`, exact.
      **Visible Wi-Fi 0** ↔ this host has no wireless interface at all (`nmcli -t -f DEVICE,TYPE dev`
      → `enp2s0:ethernet`, `lo:loopback`). **Saved Wi-Fi 0** ↔ `/etc/NetworkManager/system-connections`
      exists, is readable under root, and is empty.
      Three disclosure gaps closed: (1) `nmcli` exits 0 with an empty list BOTH when there is no
      wireless interface and when the cache is empty — now stated rather than left as a bare empty
      surface; (2) the saved-Wi-Fi collector disclosed "does not exist" and "listing failed" but had no
      line for "listed fine, held nothing", the one case that was actually true; (3) `ufw inactive`
      returns before netfilter is read, so nftables/iptables/firewalld rules are out of scope — now
      said plainly, because "inactive" is a statement about ufw, not about whether the host filters.

## Container runtimes — the VM is no longer a container-free host (2026-08-22)

`tools/vm-seed/seed-linux-containers.sh` installed **Docker 29.1.3** and **podman 5.7.0** and seeded
four storage roots (docker rootful, podman rootful, podman rootless for `priyanshu` **and** for
`evidence2`), five containers each. **This permanently changes the VM's baseline** — package count,
process list, mount table and `/var/lib` contents all differ from the figures recorded earlier in this
file (e.g. the 1,515 dpkg packages, the 297-process snapshot). Re-measure rather than comparing against
those numbers. `xfsprogs` and `btrfs-progs` were also installed during the L3 work.

- [x] `linux.containers` / `linux.containers.lab` — **20 containers reconciled 20 = 20** against
      `docker ps -a` / `podman ps -a` across all four roots; exit code 42 recovered everywhere;
      dropped payload found in all 3 podman upper layers; **6 whiteout deletion facts**; log facts
      carry the tail marker, proving tail-not-head. Full record in
      `docs/gateways/linux-container-artifacts.md` §11.

## Cross-cutting

- [x] **Zero-footprint — CLEAN, by whole-rootfs census.** Marker file + `sudo find / -xdev -newer`
      across a full elevated scan of the **published self-contained binary** run from off-target media
      (`/tmp/toolmedia`, a tmpfs — a USB-stick analogue). **The only files modified anywhere outside
      `--output` were the host's own session logs**: `/var/log/auth.log`, `/var/log/syslog` and the two
      journald files. Attributed line-by-line and confirmed to be the OS recording *my* SSH+sudo
      session — the mtime landed exactly on a `systemd-logind: Removed session 199` entry, which
      ForenSight cannot produce. **No write attributable to any collector.**
      Two things this census corrected:
      • `/home/priyanshu/.forensight-hwm` appeared at first and looked like a target write — it is the
        licensing anti-clock-rollback high-water mark, written **beside the licence file** by design
        (there is already a test asserting it never lands on the target). It only appeared in a home
        directory because the test harness had put the licence there. With the licence on tool media it
        correctly wrote to `/tmp/toolmedia/.forensight-hwm` and nothing entered any home.
      • `/root/.dotnet/TelemetryStorageService/*.trn` appeared under `dotnet run` — that is the **.NET
        SDK's** telemetry, an artifact of the dev harness, **absent from the published binary**. A
        reminder that verification must use the shipped binary, per the Real-Host Verification Gate.
- [x] **No timestamp mutation.** atime/mtime/ctime sampled before and after across 14 read artifacts
      (dpkg.log, wtmp, auth.log, crontab, passwd/group, fstab, dpkg status, both users' autostart
      files, bash_history, user crontab): **only `/var/log/auth.log` moved, and its mtime AND ctime
      moved — i.e. it was appended to**, by the host's own session logging, not read-touched. Rootfs is
      mounted `relatime` (the mainstream default), under which reads generally do not advance atime at
      all. The `strictatime` caveat is disclosed per-collector already.
- [x] **Real Ctrl-C mid-scan — VERIFIED, with the correct marker.** ⚠️ Needed a genuine PTY: four
      attempts via backgrounded SSH + `kill -INT` all showed the scan completing normally, which looked
      like cancellation being ignored. It was not — a `linux.artifacts` scan finishes in **~10 s** and
      the full `-m all --lab` sweep in ~40 s, so every signal simply arrived after completion. (One
      carve run also self-terminated at its own disclosed 5 GiB/50,000-object cap, which I first
      misread as my signal truncating it — the footprint's `RUN STOPPED AT A CAP` entry corrected me.)
      Driving a real `\x03` down a `ssh -tt` PTY into a RAM capture gave the true result:
      `^Cscan cancelled before completion — no report was generated for this run.`, **exit code 1**,
      `footprint.json` written (11 entries) whose FINAL entry reads *"SCAN CANCELLED BEFORE COMPLETION
      — the operator interrupted this run during phase 'RAM Acquisition' at …"* and states
      `facts.json NOT written, report.html NOT written`. Confirmed on disk: the output folder holds
      **only** `footprint.json` — no report, and the partial `.lime` was cleaned up rather than left as
      a half image. **Lesson for future runs: a backgrounded process with no controlling terminal is
      not a Ctrl-C test.**
- [x] **Report renders offline, print stylesheet present.** Checked the 22 MB full-sweep report
      (36,803 facts inlined): **zero external references** (no `http(s)://` src/href, no `@import url()`,
      no Google Fonts/CDN host) — the offline-first pillar holds; **1 `@media print` block**; **6
      self-hosted `woff2` fonts as `data:` URIs**; injected JSON blob parses cleanly
      (`ScanMetadata`/`Facts`/`FootprintEntries`/`Truncations`). Note `<canvas>`/`<table>` counts are 0
      in the raw HTML **by design** — the report builds its charts and tables client-side from the data
      blob, so a static grep is not a rendering check. Reports kept in `vm-results/linux/`.
      The RAM manifest renders its own card with filename/size/SHA-256/MD5 and a `⬇ Download memory
      image` link resolved **relative to the report's own folder** — it 404s if the report and the
      `.lime` are separated, which the card itself warns about in situ.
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
## Report frontend — done 2026-08-17, driven by real use of a 57,989-fact report

All verified by driving a real report in headless chromium on the VM (DOM counts and click paths),
not by reading the code. The earlier "verified" claim for print was **wrong** and is called out below.

- [x] **Table rows build PER PAGE, not per fact.** Pagination had only ever been a visibility pass:
      every row was constructed and the off-page ones hidden with `.page-hidden`. Measured on the
      heaviest view (PII Hit, 10,312 facts): **20,625 `<tr>` / 82,496 `<td>` → 501 / 2,000**, and the
      rendered document 59.0 MB → 24.5 MB.
- [x] **Chart.js animation disabled centrally** (`Chart.defaults`). v4 animates ~1s by default and
      nothing overrode it, so every first visit to a view left its charts visibly growing in.
- [x] **Sidebar selection paints BEFORE the view builds.** `router.js` called `ensureBuilt` first and
      `onChange` (the nav highlight) last, all in one handler — the browser cannot paint until the
      handler returns, so a click sat dead for the whole build. Build is now deferred to a macrotask
      scheduled from inside rAF. Also `BUILDS_PER_IDLE_SLOT` 3 → 1: a background batch could block a
      click for a few hundred ms, and the `didTimeout ||` guard made the non-rIC fallback ignore the
      time budget entirely.
- [x] Sidebar hover affordance added (nav-scale, not the card `.hover-glow`, which lifts 2px and
      would make a dense list jump); one wash per parent bar — chevron and label were each painting
      their own translucent background, so the label half read visibly darker.
- [x] **Three print modes** (`print-modes.js`) — summary / this view only / complete record — with
      `ScanMetadata.FactsFileSha256` + `FactsFileFactCount` as the completeness anchor, hashed from
      the bytes actually persisted. Reconciled on the host: 57,989 facts, independent SHA-256 matched.
      Summary **65 pages**, this-view **3 pages**.
- [x] Export dropdown rendered BEHIND the dashboard cards. `#topbar` is a `.glass-card` and
      `backdrop-filter` **creates a stacking context**, so the panel's own `z-index: 30` only ordered
      it within the topbar; the topbar had no z-index and lost to later-in-DOM content cards.
- [x] Two print items did nothing at all — `flushAllViews` was threaded `main.js → renderTopbar →
      exportDropdown` and `renderTopbar` never forwarded it (`TypeError` swallowed inside the click
      handler). ⚠️ **Lesson: the first "verified" claim tested the print CSS via `--print-to-pdf`
      with the mode pre-set in the HTML, which bypasses the click path entirely. Exercise the real
      control, not the state it is supposed to produce.**
- [ ] ⚠️ **`Complete record` print has NEVER produced a PDF.** Chromium was killed after 25 min on a
      ~1,159-page exhibit (VM: 3.3 GB RAM, 2 cores; no OOM line in `dmesg`, so time vs memory is
      undetermined). Verified only as far as reaching `window.print()`. May well complete on a real
      workstation — untested. Consider a warning above a page threshold.
- Decided (2026-08-17): **no "RAM Capture — not run" card.** Scan Integrity already states it; a card
  for something that did not happen is clutter.

- [x] Driver load/unload disclosure — N/A on Linux, and the manifest asserts it:
      `driver_or_module_loaded: false`, with the footprint stating that the LiME `.ko` module-load path
      is a disclosed opt-in fallback that is never silently attempted and is not built in this round.
- [x] **`physical_ram_bytes` vs `/proc/meminfo` — RECONCILED EXACTLY, and the whole manifest with it.**
      `physical_ram_bytes` **3,542,523,904 = MemTotal 3,459,496 kB × 1024**, zero difference,
      `physical_ram_source: /proc/meminfo MemTotal`. Full capture re-run to a destination with room:
      `byte_count` **3,700,153,369** = `stat` on disk; **SHA-256 and MD5 both independently recomputed
      on the host and byte-identical** to the manifest fields *and* to the `.sha256`/`.md5` sidecars;
      LiME header magic `EMiL`, version 1, first physical range `0x80000000`–`0x80FFFFFF`. Image
      (3.45 GiB) exceeds MemTotal (3.30 GiB) as expected — LiME captures physical ranges including
      reserved regions. `degraded: false`, `driver_or_module_loaded: false`.
      **The pre-flight capacity check also proved itself**: the first attempt targeted the 1.7 GB `/tmp`
      tmpfs and **hard-refused before writing anything** — "need ≈3.37 GiB raw / ≈1.68 GiB compressed,
      have 1.58 GiB … never start-and-fail. No kernel code was loaded" — emitting a `degraded: true`
      manifest with a reason rather than a truncated image.

---

## Session 2026-08-31 → 09-01 — reseed, full sweep, and seven follow-up defects

Re-seeded the VM for every collector added since 2026-08-17, ran a full Lab-Mode sweep, and worked
the defects it exposed. Host: same Ubuntu 26.04 / aarch64 VM.

### Seeding

- [x] `tools/vm-seed/seed-linux-extra.sh` — additive second script covering the typed entity engine,
      whole-home document sweep, torrent resume stores, deep browser artifacts and live-IoC
      enrichment. Identifiers are checksum-VALID (Verhoeff Aadhaar, base-36 GSTIN, Luhn cards/IMEI/
      ICCID, mod-97 IBAN), because a shape match alone stays Medium — seeding invalid ones would
      never exercise the Medium→High promotion path at all.
- [x] Base + extra + containers + fs-recovery + ext4-path all ran with **nothing skipped**.
- [x] **auditd installed** — it was absent on every prior run, so `LinuxAuditCollector` had never had
      anything to read. Now 1,349 real records.
- Ground truth captured for reconciliation: journald 181,624 entries / 8 files; auth.log 28 accepted
  + 7 failed; Chromium 14 URLs / 22 visits / 7 top sites **plus real SNSS `Session_*`/`Tabs_*`**;
  Firefox `places.sqlite` under the **snap** profile (collector covers snap + Flatpak — checked);
  3 qBittorrent + 2 Transmission resume records; duplicate MAC on two dummy interfaces.

### The full sweep, and the defect it exposed

- [!] **First sweep produced a 261 MB `report.html`** — past the size the `--report-fact-cap` comment
      already records as "no browser could open". Root cause was NOT the report generator: the PII
      engine read machine identifiers as personal data.

      | Source | Count |
      |---|---|
      | `Email` ← journald `source_file` (journal filenames, `system@…​.journal`) | 113,778 |
      | `Email` ← journald `systemd_unit` (`user@1000.service`) | 72,929 |
      | `Phone` ← journald `monotonic_usec` (a bare 10-digit counter) | 76,686 |
      | `Phone` ← auditd `4294967295` (UINT32_MAX "unset" sentinel) | 1,496 |

      The genuine document-corpus findings were a three-figure tail underneath: 35 cards, 29 PAN,
      29 Aadhaar, 27 UPI, 19 Bitcoin, 17 IFSC. **That is the real harm** — an examiner cannot find
      29 Aadhaar numbers inside a quarter of a million machine identifiers. The cap could not help:
      it exempts Medium-and-above, and every one of these was Medium.

- [x] **Fixed and re-measured on the host** (`4bdc62c`). On a *larger* fact set:

      | | Before | After |
      |---|---|---|
      | Facts | 443,092 | 466,019 |
      | Analyzer hits | 279,415 | **12,328** |
      | `report.html` | 261 MB | **41.6 MB** |

      41.6 MB is better, not good — the remaining bulk is legitimate journald volume. An explicit
      `--report-fact-cap` is the lever if a lighter report is wanted; `facts.json` is never capped.

- [x] RAM capture re-verified: 3,700,153,369 bytes, SHA-256 recomputed on the Mac after transfer and
      **byte-identical** to the VM-recorded hash.

### Follow-up defects, all fixed

- [x] **Full Forensic Sweep template was not full** (`009f222`) — listed 15 of 19 modules, silently
      omitting `windows.eventlogs{,.lab}` and `linux.containers{,.lab}`. On this VM, with Docker and
      Podman seeded and running, the most thorough template collected **no container evidence at all
      and said nothing about it**. Verified on the host after the fix: the template scan now reaches
      `[Collecting: Containers]` and `[Collecting: Containers Lab]`, 13/13 modules for a Linux host
      (the 6 Windows/macOS ones correctly filtered by `ForHost`). The guard test was itself verified
      by removing a module and confirming it named that exact id.
- [x] **GUI refused a valid licence** (`f45f122`) — not a gate bug. Default lookup was one hardcoded
      filename, `license.forensight`, while every licence this project issues is `*.lic`. **Verified
      on the host** with only `forensight.lic` present — the exact case that failed.
- [x] **GUI never showed which reference data loaded** (`fce5f74`) — a stick missing its keyword
      lists or hash sets scanned happily and disclosed it only in `footprint.json`. Hit for real:
      the GUI ran from `~/gui` while the sidecar sat in `~/sidecar`. **Verified on the host.**
- [x] **Two local opt-ins unreachable from the GUI** (`bf36aec`) — `hashAll` and `wifiPasswords`.
      The network opt-ins are withheld deliberately; that reasoning had been quietly covering these
      two, which emit nothing. **Verified on the host.**
- [x] **`entitlements.bin` still sealed the removed CSAM module** (`4b5a3a0`) — re-sealed with the
      existing content key. Verified on the host: zero `csam`, licence still `Valid`, 19 entitled.
- [x] **Stale acquirer-manifest trust-anchor pins** (`ac7747d`) — `f251a44` regenerated the manifest
      and `.sig` without updating either `DevSha256`, failing `ReleaseAnchorGuardPinTests` since.
- [x] **Spotlight real-host test asserted one day's block count** (`d3b2999`) — 87/86 hand-counted
      against a LIVE CoreSpotlight index that now reports 63/62. Now asserts format invariants
      (`BlocksDecoded == BlocksTotal - 1`, zero decompress failures) instead.

### OCR sidecar — one stick, three platforms

- [!] **The sidecar carried a macOS Mach-O `tesseract` while running on Linux.** OCR was silently
      dead: a wrong-ABI binary fails to spawn, which `OcrSidecarRunner` records as a disclosed skip —
      indistinguishable on the report from an image that genuinely held no text.
- [x] Per-platform slots `ocr/<os>-<arch>/` with the legacy flat path still honoured (`590d4fe`).
- [x] `tools/bundle-tesseract-linux.py` — ldd closure minus the glibc core, `RPATH=$ORIGIN`.
      **Verified: runs from a relocated copy with an empty environment**, sees eng+hin.
- [x] `tools/bundle-tesseract-windows.py` — assembles from conda-forge and runs on ANY host, so no
      Windows machine is needed. Honours declared version ranges (taking "newest" pairs libssh2 with
      OpenSSL 4 and drops `libcrypto-3-x64.dll`) and prunes to the real PE import graph.
- [ ] ⚠️ **The Windows bundle has never been executed.** A structural PE check proves its imports
      resolve, not that the process starts. Run `tesseract.exe --version` on the Windows VM before
      any stick ships.

## Session 2026-09-06 — Linux system-noise pass, round one (steps 1–7)

Built against `vm-results/linux/baseline-20260906T082740Z/facts.json` (real elevated
`full-forensic-sweep --lab`, Ubuntu 26.04 aarch64, 18,540 facts) per `docs/PLAN-SYSTEM-NOISE-
FILTERING.md` §8. **This session did NOT run the VM script** — per the build brief, the main
session owns the VM and one sweep at a time; the preserved baseline is `python3`-replayed instead.
**All 7 steps built; none rejected.** Every premise check (below) either confirmed the plan's
assumption or found a real defect that got fixed as part of the same step, not filed for later.

| Step | Sub-artifact | Change | Measured |
|---|---|---|---|
| 1 | Auth / Logons (journald) | `login_success`-anchored pid state machine | 6,298 → 3,082 |
| 2 | Audit Log (auditd) | Chained pid-gap (≤30s) login-phase merge | 6,400 → ~3,569 (projected/replayed, see below) |
| 3 | Audit Log (auditd) | Enriched AUID=/UID= parser fix, prefer over local passwd | 0 row-count change; 16/20 null-account rows recovered |
| 4 | Podman Image Baseline | Hard-exclude display fact, keep walk+hash | 1,335 → 0 |
| 5 | System Journal (journald) | Extended `LinuxLogTargets` message rules | 979 → 692 |
| 6 | Podman Upper Layer | Delegate to Lab tier via `ModuleIdsInRun` | 144 → 0 (combined sweeps only) |
| 7 | Persistence (Live Snapshot) | Delegate systemd-unit rows to `linux.artifacts` | 374 → 37 |

**Two corrections to the plan itself, found by the mandated premise checks and built, not just
reported:**

- **Step 2's own root-cause line was imprecise.** The plan attributed the observed U+FFFD in
  `raw_line` to "0x1D read back as UTF-8 replacement" — verified in Python that a lone ASCII 0x1D
  byte decodes CLEANLY to U+001D via UTF-8, never U+FFFD. The true separator byte on this host is
  something outside the ASCII range (unrecoverable from `raw_line` as currently decoded — a
  read-encoding question the session could not resolve without a real-host hexdump, disclosed as an
  open item rather than claimed fixed). This did not change the fix that mattered: regardless of the
  exact byte value, the parser was tokenizing the raw and enriched blocks in ONE pass and letting an
  unquoted value glued to the separator swallow the whole enriched block — fixed by splitting the
  line at the separator BEFORE the key=value scan, independent of what the byte's true identity is.
- **Step 6's delegation had the exact failure shape the build brief warned about, for real.**
  `LinuxPodmanLabCollector.ListLayerIds` reads `overlay-layers/layers.json` — a file SEPARATE from
  `containers.json` — and an empty/malformed read there emptied the Lab tier's ENTIRE per-layer walk
  (Podman Container Changes AND the image baseline), while the Live tier's `InventoryUpperLayer`
  resolves a container's layer straight from `containers.json` and never touches `layers.json` at
  all. `linux.containers.lab` being scheduled therefore did NOT guarantee it covered a given
  container's upper layer. Fixed at the root — `LinuxPodmanLabCollector.CollectAsync` now unions
  each container's own upper-layer id into the set it walks, so its coverage of upper layers never
  depends on `layers.json` succeeding — before building the delegation on top of it. Covered by a
  regression test with `layers.json` deliberately absent.

**Steps 1 and 7's premises held exactly as stated**, verified against the real baseline: `login_success`
never repeated within the 25 real pid-reuse pairs (each fired exactly twice, always two distinct
connections); `LinuxPersistenceCollector.ScanSystemdDir` and `LinuxLiveIocCollector.ScanUnitLikeFiles`
read byte-identical directory sets with byte-identical error handling, so "scheduled" and "covers this"
cannot come apart for that specific pair the way they could for Podman.

**Not independently verified this session (stated plainly, per the Real-Host Verification Gate):**
step 2's exact projected count (3,569) comes from replaying the rule in Python against the
Windows-round-style plan projection, corroborated by this session's own independent Python replay
landing at 3,558 — close but not identical, likely a difference in how "login-phase record" is
approximated from the already-consolidated `facts.json` versus the raw pre-merge audit lines the
real collector sees. **The next real VM sweep must re-measure all seven steps' actual output** before
this round is called verified rather than built. No step here depends on host-specific state that
would make that sweep surprising, but "the test suite is green" and "the real collector was run
against the real file" remain different claims, per this document's own founding lesson
(`FsEventsCollector`, `806e86d`).

### Real-host verification — DONE, main session, 2026-09-06

Two elevated `full-forensic-sweep --lab` sweeps on the real Ubuntu 26.04 aarch64 host, against
`vm-results/linux/baseline-20260906T082740Z/facts.json` (18,540 facts). The first sweep FAILED the
survival gate and is kept below because the failure is the most valuable thing this round produced.

**Final result — `vm-results/linux/round1-20260906T103015Z/facts.json`:**

| Sub-artifact | baseline | round one | Δ |
|---|---:|---:|---:|
| Audit Log (auditd) | 6,400 | 4,348 | −2,052 |
| Auth / Logons (journald) | 6,298 | 3,480 | −2,818 |
| Podman Image Baseline | 1,335 | 0 | −1,335 |
| System Journal (journald) | 979 | 716 | −263 |
| Persistence (Live Snapshot) | 374 | 37 | −337 |
| Podman Upper Layer | 144 | 0 | −144 |
| **Total facts** | **18,540** | **11,570** | **−6,970 (−37.6%)** |
| Visible | 18,429 | 11,459 | −6,970 |
| Hidden | 111 | 111 | 0 |

Steps 1 and 2 landed above their projections (3,480 vs 3,082; 4,348 vs 3,569) — the plan's Python
replay approximated "login-phase record" from already-consolidated facts rather than the raw pre-merge
audit lines the collector actually sees, exactly the discrepancy the build session flagged as
unverified. Steps 4–7 landed on their projections precisely. **Zero classify-and-hide rules were
added this round**: every reduction is lossless aggregation or hard-exclude of zero-suspect-surface
content, which is why the hidden count is unchanged at 111.

**Survival gate — PASSED:**

| Check | Result |
|---|---|
| User documents, set comparison | 83 → 83, **`lost: []`**, gained 0 |
| `Document Content` | 218 → 218 |
| `PII Hit` | 718 → 719 |
| Failed logons (`login_failure`) | 2 → 2, visible |
| Persistence (Live Snapshot) non-systemd rows | Autostart 19 / Cron 12 / Shell Profile Hook 6 — all survive |
| `Podman Container Changes` / Whiteout / Volume Content | 138 / 6 / 3 — untouched |
| Unlocated deleted records (no filename) | 333 of 337 kept — no rule keys on path resolution |
| auditd record preservation | 4,348 rows carrying `record_count` = 10,804 underlying records, `raw_line` present on 4,348/4,348 |
| Seeded attack artifacts | `forensight-seed.service`, `/etc/cron.d/forensight-seed`, `updater.desktop`, `evil.sh`, `payload.sh` — **all present, all visible, 0 hidden** |

`forensight-seed.service` correctly drops 2 → 1 row: step 7's delegation, reporting it once from
`Persistence (systemd units)` (which carries `description`/`exec_start`/`exec_stop`/`wanted_by`)
instead of twice.

Deltas NOT caused by this round, each chased to a cause rather than waved off: `Binary Integrity`
−13 and `Process Snapshot` +25 (different daemons running between sweeps), `System Log` −31 (the log
rotated, plus step 5 correctly dropping auditd lifecycle lines), `Package History` 0 → +92 (dpkg log
rotation), `ext4 Journal (Deleted)` −95 with **zero distinct filenames lost** (deleted-inode churn).

### The gate caught a pre-existing defect the test suite never could — `a6b041d`

**Sweep one lost 44 user documents.** The set comparison, not the count, is what found it:
`lost` contained `/home/priyanshu/Documents/kyc-pack/customers.csv`, `.../payout-ledger.xlsx`, the
same two under `/home/evidence2`, and every `~/.local/share/Trash/files/trash-me-*.txt` — seeded
case evidence and deleted user files. `Document Content` 218 → 57, distinct user-document paths
83 → 39, `PII Hit` 718 → 594 downstream of the same files.

**Not caused by any of the seven steps.** `ContentExtractionModule.EnumerateCandidates` wrapped a
*lazy* `Directory.EnumerateFiles(targetPath, "*", options)` with `RecurseSubdirectories = true`
inside ONE `try/catch`, so an `IOException` raised anywhere mid-traversal escaped the enumerator and
abandoned every file not yet yielded. `EnumerationOptions.IgnoreInaccessible` covers
`UnauthorizedAccessException`, **not** `IOException`. The trigger was in the footprint:

```
Content Extraction: could not enumerate '/' — IOException: Invalid argument : '/proc/1785/net'.
```

`/proc/<pid>/net` returns `EINVAL` when the owning process is exiting and its network namespace is
already gone — a routine race on any live system. The per-entry `IsStockSystemPath` filter runs on
entries the enumerator has **already yielded**, so it could never stop the walk descending into
`/proc` in the first place. Corroborating evidence in the footprint: stock-OS files skipped fell
**53,376 → 256**, i.e. the walk died early and kept only what it had.

**This is exactly the class of bug `CLAUDE.md`'s Real-Host Verification Gate exists to catch.** It is
non-deterministic, it degrades to a thin-but-legal result, and its only trace is one footprint line
whose wording ("could not enumerate") reads like a minor skip rather than "I abandoned the walk and
dropped most of the exhibit's user documents". Two sweeps 1.5 hours apart on an unchanged filesystem
are what exposed it; a green suite never would have.

Fixed in `a6b041d`: the walk now proceeds one directory at a time with its own `try/catch` per
listing, so a failing subtree costs that subtree and the footprint names which one and states the
walk continued; and `/proc`, `/sys`, `/dev`, `/run` are pruned **before** descent on Linux (runtime
OS-gated, honouring an explicit `--target` pointed at one of them). The other nine
`RecurseSubdirectories = true` sites were checked and share the shape, but each walks a small fixed
application directory rather than an operator-supplied `/`, so a failure there is bounded and cannot
reach procfs — reported, deliberately not changed.

**Suite: 2,514 → 2,551, 0 failures.**

## ext4 deleted-file naming — Phase 2 (directory-block slack carving), 2026-09-12

Plan: `docs/PLAN-EXT4-DELETED-RECOVERY.md` Phase 2. Four elevated real-host runs of
`crossplatform.deletedfiles` against the Ubuntu 26.04 aarch64 VM's real `/dev/nvme0n1p2`, seeded by
`tools/vm-seed/seed-linux-ext4-path-recovery.sh`. Final run:
`vm-results/linux/verify/crossplatform.deletedfiles-20260911T223055Z/`.

**Result against ground truth — the headline metric this phase existed to move:**

| Ground truth | Result |
|---|---|
| 5 nested DEL files (1–4 levels deep), exact filename | **5 / 5** |
| 5 nested DEL files, exact `full_path` | **5 / 5** |
| 200 files deleted from an htree-promoted directory, exact filename | **200 / 200** |
| 200 htree files, exact `full_path` | 0 / 200 — disclosed ceiling, see below |
| Wrong filename asserted anywhere | **0** |
| 404 live negative controls reported as deleted | **0** |

| `path_confidence` | facts |
|---|---:|
| `none` (inode only, no name) | 4,235 |
| `name_only` | 1,098 |
| `complete_live_matched` | 495 |
| `name_ambiguous` (collision reported, not guessed) | 6 |
| **filename fill rate** | **1,599 / 5,834 = 27.4%** (was 10% at the Phase 2 baseline) |

**Journal coverage is now disclosed per run** and was the first thing the gate exposed: the tag loop
recomputed its data-block base from a variable the loop body had just overwritten, so `dataIdx` grew
as `J + t(t+3)/2 + 1` — quadratically. Two silent consequences: every tag past the first was paired
with the *wrong* journal block, and one 250-tag descriptor advanced the walk ~31,000 blocks, leaving
**~0.1% of a 512 MB journal read** while every count downstream still looked plausible. Fixed by
hoisting the base out of the loop; coverage went to **84.6% (110,877 of 131,072 blocks)** and the
recovered-inode count from 335 to 5,917. The footprint now states walked/total/percent every run,
because a walk that abandons the journal early is indistinguishable from a quiet volume.

### The gate caught two defects a green suite could not

**1. Wrong directories mid-path — `alpha` reported as `l2`, `solo` as `merged`.** Both are *podman
overlay* directory names. The filenames were already correct; the *components* were not. Cause: a
slack sighting's transaction is only an **upper bound** on the dead dirent's age — the bytes were
carved out of a block podman had journaled seconds earlier, so ranked by sequence alone the stale
carve looked *newer* than the genuine live `alpha` dirent and won. Fixed by making the ranking
asymmetric (`NameSighting.Live`): a live chain sighting outranks any slack carve regardless of
sequence, and the post-delete sequence gate applies to live sightings only, since applying it to
slack would discard exactly the post-delete carve Phase 2 exists to recover. `beta` resolving
correctly while its sibling `alpha` did not is what made this findable at all.

**2. The seed script's own ground truth contradicted itself.** Step 3 recorded each DEL file's inode
number, deleted the files, and step 4 then created 600 htree files — which ext4 handed the inode
numbers just freed. `/home/priyanshu/fsrecov/htree` took inode 2362250, the number recorded as
ground truth for `FORENSIGHT-PATH-DEL-L1.txt`, so the join key pointed at a directory that did not
exist when it was written. Reconciliation read this as a collector bug ("recovered the wrong name for
inode 2362253") when the collector was right and the *fixture* was wrong. Fixed by creating
everything before deleting anything: nothing the script deletes may have its inode recycled by
something the script creates. Also finished a half-applied fix — the `GEN` per-run stamp was on the
htree names only, so the stable `DEL`/`LIVE` names collided with the previous generation the
script's own opening `rm -rf` had legitimately deleted.

**3. A metric that could not distinguish working from broken.** The first component-resolution
footprint read "563 of 563 chains left a component unresolved", which is true on *any* host — reaching
inode 2 needs `/home` and `/home/<user>`, which a recent journal window rarely holds — and it says
nothing about whether the resolver named anything, because the live-tree completion produces an
identical correct answer either way. Replaced with what is actually diagnostic: **171 of 171
directory inodes carrying a candidate name resolved to a corroborated one, naming 71 path components
across 562 chains from journal evidence alone.** Same class of trap as `FsEventsCollector`: the
measurement, not the code, was what made a silent failure invisible.

### Disclosed ceiling — htree children are named but not placed

All 200 htree deletions recover an exact filename and **0** recover a path, by design: ext4 stores
`.` and `..` only in an htree directory's **root** block, so a name carved from a **leaf** block
carries no self-reference identifying the directory that owned it. These are reported `name_only`
with a `path_note` stating the mechanism (previously `name_only` carried an empty note — a name with
no path and no explanation). The name is evidence and is reported; the location is not guessed.
Upgrade path, not built: map the journaled block number back to a live directory's extent map.

`complete_journal` is **0** on this host — every assembled path completes through the live-tree
inode-number cross-reference, which carries the inode-reuse caveat in its `path_note` and is never
called proven. Suite: 2,835 → 2,837, 0 failures.

## ext4 deleted-file noise filtering — Phase 3, 2026-09-12

Plan: `docs/PLAN-EXT4-DELETED-RECOVERY.md` Phase 3. Run:
`vm-results/linux/verify/crossplatform.deletedfiles-20260911T224146Z/`.

**The plan's rule list was stale and was not built as written.** It targeted a 124-row
`/var/lib/docker/overlay2/l/*` symlink cluster plus `/tmp`, `/var/tmp` and podman overlay churn,
measured back when this artifact produced 337 facts. Re-measured against the post-Phase-2 output
(5,834 facts, 495 of them carrying a resolved path), every one of those rules matches **0 rows**:

| Planned rule | Measured rows |
|---|---:|
| `/var/lib/docker/overlay2/l/*` | 0 |
| `/var/lib/docker/overlay2/*/diff|merged/**` | 0 |
| `/tmp/**`, `/var/tmp/**` | 0 |
| podman overlay `l/`, `diff/`, `tmp/` | 0 |
| `/var/lib/docker/containers/*` | 14 |

The actual noise is package and service churn: `/var/lib/dpkg` 112, `/usr/share` ~95 (70 of it
`/usr/share/doc`), `.dotnet` dependency/telemetry cache 60, `/usr/lib` 23, `/var/snap` 29,
`/usr/libexec` 15, NetworkManager/chrony/gdm3 29. Rules were written against **that**, not against
the plan's text — writing the planned rules would have added eleven entries matching nothing, which
is unverifiable filtering.

**Result:** 5,834 → 5,439 facts. Noise-classified rows across the run went 67 → 456 (+389 from these
rules). `complete_live_matched` fell 495 → 92, which is the intended effect: most rows that had a
resolved path were the OS churn now classified.

**Survival gate — PASSED:**

| Check | Result |
|---|---|
| 5 seeded nested DEL files, exact name and exact `full_path` | 5 / 5 |
| 200 htree deletions, exact filename | 200 / 200 |
| 404 live negative controls named as deleted | 0 |
| Rows matching a new rule that nonetheless survived | 0 |
| User-home rows surviving | 48, incl. all 5 seeded `fsrecov` files and `/home/evidence2` case evidence |
| `/var/lib/docker` container rows | 16, all surviving — a dropped payload lands in a container's upper layer |
| `/usr/bin`, `/opt`, `/usr/local`, `/tmp` | untouched by every new rule (unit-asserted) |

**Classified, never hard-excluded at collection — and the distinction is not cosmetic.** `/usr/lib`
and `/usr/share` are in the list, and those are exactly where an attacker plants a binary *because*
it blends into noise; `MalwarePipelineFormatTriageTests.The_malware_pipeline_never_imports_the_system_noise_pipeline`
exists to defend that reasoning. A row excluded at collection never reaches an analyzer and so can
never be scored; a classified row is dropped by `ScanRunner.DropSystemNoise` **only if no analyzer
scored it** — Medium and above, and every Critical, survive wherever they sat. That floor is the
whole basis for classifying a plantable directory, so no collection-time hard-exclude was added.

**Note a CLAUDE.md divergence found while doing this.** §2a describes `NoiseClassifier` as one that
"never removes a fact… the report hides those rows behind a one-click toggle". That is no longer what
the pipeline does: `ScanRunner.DropSystemNoise` removes classified facts from `facts.json` outright,
unconditionally, keeping only what an analyzer scored — and says so in its own comment ("facts.json
stops being a complete transcript of everything collected… stated plainly because it is a real
trade"). The code is deliberate and disclosed; **§2a's description of it is stale** and should be
reconciled. Rules were written to the behaviour that actually ships, not to §2a's text.

**Deliberately left unfiltered**, each a handful of rows, because a rule for them would be the
name-denylist rot this programme exists to remove rather than add: `/usr/include/python3.14` (4),
`/var/log/vmware-network.*` (4), `/var/log/sysstat` (2), `/var/lib/fwupd` (4), `/etc/*.dpkg-new` (2).
A deleted file under `/var/log` is potential anti-forensics and a modified `/etc` file is evidence.

Suite: 2,837 → 2,852, 0 failures.

## Carving precision + deleted-files $UsnJrnl — real-host gate, 2026-10-01

Branch `carving-precision`. Full numbers are in `docs/HANDOFF-SESSION-2026-10-01e.md` §1.

- **Windows laptop C: (`crossplatform.deletedfiles`, run C7).** 100/100 deleted seeds were returned, including all 45 JPG/PNG. All 100 resolved to their real folder via "MFT + $UsnJrnl" (the folder's own MFT record had already been reused). `deleted_utc` was within 0.1 s of the delete. Journal load was under 1 s. Content State, as measured on an NVMe with TRIM: most non-resident bodies were zeroed or partially zeroed. A re-hash from the raw disk equalled the collector's digest, so the read path is correct. That measurement produced the new state `partially zeroed (TRIM likely)`, which keeps its hash.
- **T7 exFAT (carving).** The avatar, 192 PNG, camera JPEG (Canon EOS 80D), PDF and docx were kept with exact hashes. The 256² RGBA PNG was dropped. Nothing was TRIMmed.
- **Ubuntu VM (carving).** The output guard refused all 6 cases and wrote nothing. Measurement #1: 89% of the kept gzips are rotated `dmesg.0` → rotated-log drop.
- **Mac.** The guard refused output on the internal disk and on a DMG. The T7 APFS seeds came back. The internal disk's free space is plaintext, not ciphertext; it held Siri catalogs, now dropped.
- **Bugs the gate caught:**
  - the JPEG validator rejected valid files with pad bytes before EOI;
  - the zeros footprint said "100.0%" and "absence expected" while objects were kept;
  - deleted-file paths were fed to YARA as live files (security);
  - the USN walker could crash on a hostile $J.

## USB Device History, L-USB (2026-10-07) - docs/PLAN-USB-DEVICE-HISTORY.md 4.3

- [~] `crossplatform.osmetrics` via `verify-linux-module.sh`: 93 facts, 1 USB row. Journald read natively (41 files, 4,720 kernel/udisks lines, 2026-08-13 to 2026-10-06), kern.log*/syslog* .gz read (0 lines before the journal start, so none kept). Per-boot kernel log shows 8 `New USB device found` (3 root hubs + 5 VMware virtual devices); the carve folded 37 boots into 7 distinct (VID,PID,serial) devices (the two VMware hubs share VID/PID with no serial, merged by design) and excluded 3 root hub, 1 webcam, 2 HID, 1 hub. Nothing is storage, so no log row is emitted; the single row is the sysfs-only fallback.
- Bug caught by the gate: the VMware video device (bDeviceClass `ef`) was excluded from the log history but resurfaced as a sysfs-only row. Fixed: `ef` is read via interface class, and sysfs-only rows skip log-excluded keys.
- Timestamps proven on real data with the tripwire test `Real_host_journal_resolves_usb_devices_with_iso_times_tripwire` (keepExcluded, run on the VM): e.g. `0e0f:0006 VMware Virtual USB Keyboard count=38 first=2026-08-13T21:30:54Z last=2026-10-06T23:10:53Z removed=2026-08-13T21:31:52Z`, connect_times ISO-8601 UTC.
- UNVERIFIED (manual, needs physical pass-through): a real stick giving mount_point, users via udisks uid, capacity, filesystem, connection_count=2 on reconnect; UAS port-less heuristic on real hardware; a volatile-journal host ("since boot only" text is code-path only, VM journal is persistent). Counts reconciled against `journalctl -k | grep "New USB device found"` (8 per boot).
- Device links (2026-10-07): `physical_device` (proven, real kernel SerialNumber, same format as macOS) and `possibly_same_device` (lead only: no-serial devices matched on VID+PID+product and capacity within 1%; `physical_device` is set on every row with a kernel serial incl. UAS; UAS storage is attached only when exactly one non-hub/HID device connected in the boot within 30 s before the SCSI host line, otherwise the storage is left unattached and disclosed with a count, no lead). Covered by unit tests only (proven, lead, negative). NOT run on the VM with a physical stick: the operator declined that pass, and the VM holds only virtual non-storage devices (no USB row emitted), so these two keys have not been seen on a real-host row.

### 2026-10-07 (evening) — L-USB review fixes (code only, not re-run on the VM)
- A duplicate sysfs key (two identical no-serial units) no longer crashes the snapshot join; text logs get a new boot id at each `Linux version` banner; the traditional-syslog year comes from the file's LOCAL mtime; the UAS join also requires an unbound candidate attached 0-30 s before; the CancellationToken reaches ReadLogs; ids are `0x0781` style; `device_type` dropped; dead Raw/Origins removed.
- UNVERIFIED on the VM: these changes have been built but not re-run through `verify-linux-module.sh`.

## P5 (W2) correlation playbooks, final Linux sweep — 2026-10-23

Output `/Volumes/exFAT/ForenSight-runs/p5/vmout/FINAL-20261023T174324Z/2026-CF-0042` (`--lab --no-carve`, Ubuntu 26.04 VM seeded with `seed-linux-p5.sh`): 15,582 facts, 1,030 hits, `deferred_w2_facts_seen=0`.

- **Fired as seeded:** SHELLDLRUN 1, ROOTCRON 5, SSHKEY 1 (`p5-planted@seed` only), HIDDENVM 1, CLOUDHIT 6, WALLET 2, PWGUESS 1 (loopback, 12 failed + 1 accepted), P2PSHARE 1.
- **Early-sweep bugs, now closed on real data:** SSHKEY no longer fires on the long-standing key; P2PSHARE went 14 -> 1; PWGUESS fires (loopback was dropped by `Norm.Endpoint`).
- **ROOTCRON note:** the `@reboot ~/Downloads/p5tool` crontab entry fires through the user-writable-folder (Downloads) staging rule, as the seeded implant. The `/tmp` cron, the `/tmp` XDG autostart and the systemd unit also fire. No `/home` autostart or `/root/bin` cron fired.
- **Unverified:** COR-GATEKEEPER and the macOS half of COR-SSHKEY (Mac sweep is the operator's). Follow-up: PathRel steps scan all candidates per anchor (security audit F3).
