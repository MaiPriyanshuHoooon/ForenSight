# Windows VM — progress tracker

One line per task. Bugs found go to `WHATS-LEFT.md`.
Updated 2026-08-16.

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
- [x] Two more test-side Mac assumptions, found while running P0.4/P0.5 — `FileCategoryModuleTests` asserted no fact path may contain `AppData` (correct on a Mac, wrong on Windows where a real Electrum/Exodus install lives exactly there; now asserts the invariant it actually meant — every path fully qualified and outside the test's own working directory), and `push-to-vm.sh` never shipped `tools/`, so a repo-file tripwire read a stale copy. **1103/1103 green on the VM.**

## P0 — newest code, highest risk

- [x] Services — `binary_path_outside_system_dirs` False for 586/589; the 3 True are Defender's real `ProgramData\...\Platform` paths, genuinely outside system dirs. Gate 2's `ExpandServiceImageRoot` fix confirmed working: all 55 Boot + 24 System drivers resolve False.
- [x] Services — 589 vs `sc query` 577, difference fully explained: **+24** per-user service *templates* (`CDPUserSvc`, `OneSyncSvc`, …) which SCM lists only as per-session instances; **−11** core filesystem drivers (`Ntfs`, `Null`, `Beep`, `fastfat`, …) whose registry entries have an **empty ImagePath** (verified) and which our collector skips; **−1** `winpmem`, our own leftover — see the footprint finding below.
- [x] Services — `start_type` decodes all five values (Boot 55 / System 24 / Automatic 87 / Manual 407 / Disabled 16); `display_name`, `run_as_account` populated; `binary_path_unquoted_with_spaces` False for all 589
- [x] Wi-Fi — empty result **proven legitimate**: VM has 0 802.11 adapters and `wlansvc` is stopped. Critically it did NOT report "no networks" — it disclosed `netsh ... exited 1 (no Wi-Fi adapter, adapter disabled, or Wireless AutoConfig not running) — surface degraded/unknown, not silently 'no networks'`. Honest-degradation confirmed.
- [!] Wi-Fi — **cannot verify the no-radio-scan emission check on this VM** (no wireless hardware). Needs a Windows host with a real Wi-Fi adapter. Still open.
- [x] Firewall — Domain/Private/Public all `ON`, policy `BlockInbound,AllowOutbound`, exactly matching `netsh advfirewall show allprofiles state`; source string disclosed on every fact
- [ ] Firewall — non-English Windows gives a degraded disclosure, not a silent zero (needs a localized Windows install)
- [x] LNK — `target_status` never blank. Seeded three shortcuts under `Recent\`; live target → `exists`, target deleted after the shortcut was made → `missing`. **Bug found and fixed:** 4 of the 6 real LNKs on this host carry no LinkInfo at all (Windows stores an unresolvable/UNC target in an ExtraData `EnvironmentVariableDataBlock`, and shell-namespace links like `ms-settings` carry only an ID list) — those emitted `target_status: null` with a `null` note, a blank cell indistinguishable from a broken collector. Now `undeterminable` + a note naming the parser-scope limit. Final counts on C:: **exists 9 / missing 1 / undeterminable 4, zero blanks.**
- [x] LNK — on a mounted evidence volume every status is `undeterminable`, never `missing`. Created a real 256 MB NTFS VHDX, mounted as `E:`, scanned `-t E:` — **all 14 LNK/JumpList facts `undeterminable`**, including the two whose targets provably exist on C:. Gate 2's anti-fabrication fix confirmed on a real host for the first time.
- [x] LNK — dead UNC target, no hang. A shortcut made against a live `\\WINDOWS_VM\p04share` (then the share was removed) parses to `network_share=\\WINDOWS_VM\P04SHARE`, `target_path=\\WINDOWS_VM\P04SHARE\unc-target.txt`, `undeterminable`, with the "no packet was emitted" note — the UNC branch is never probed at all, so there is no 3s wait to observe. Whole `windows.artifacts` run: 98s (vs 88s without the dead-UNC LNK).
- [x] LNK — the **aggregate** probe budget fires exactly at the cap, and never fabricates a deletion.
  Seeded **2100** shortcuts under `Recent\` pointing at local `C:\lnkprobe\*.txt` targets that were then
  deleted, and ran `windows.artifacts`: **4045 facts**, of which the LNK/JumpList set splits
  `exists 4 + missing 1996 = 2000` probed — **exactly `MaxTargetProbes`** — plus **127** reporting
  `undeterminable` with the budget-exhausted reason, 6 network/UNC and 7 with no recoverable target.
  2000 + 127 + 6 + 7 = **2140 = 2100 seeded + 40 pre-existing**, reconciled exactly. The property that
  matters held: **not one of the 127 unprobed shortcuts was reported as `missing`** — under budget
  exhaustion the collector degrades to `undeterminable` rather than asserting a deletion it never
  checked. ⚠️ A mapped network drive does **not** exercise this budget — `IsProbeableLocalPath` rejects
  `DriveType.Network` before the budget is consulted, so those LNKs take the network branch instead.
  Only probeable local drive-letter paths spend the cap. The 2-minute half of the budget is still
  unexercised (2000 local probes complete in seconds); it needs genuinely slow probes.
- [x] EXIF — real camera photo yields `ExifMake: NIKON CORPORATION` / `ExifModel: NIKON D7500`, plus a 4088-char base64 thumbnail, on the `Hash Match` fact (Severity High). **Bug found and fixed first:** the camera JPEG embedded in *both* seed scripts was 4605 base64 chars — one past a multiple of 4 — so `FromBase64String` / `base64 -d` threw and the photo had **never** been written on any VM. Both scripts repaired; a tripwire test now decodes the blob and asserts the EXIF strings survive.
- [x] ZIP — `Archive Contents` reports `declared_entry_count` 3 / `listed_entry_count` 3 with `docs\statement.txt`, `ledger.csv`, `readme.txt`, matching what `[IO.Compression.ZipFile]::OpenRead` reports for the same archive. The zip took **no** full-content hash read (footprint shows only the JPEG promoted, via the size prefilter) — Gate 2's B5 fix holds, and structurally cannot be violated: only files inside a catalog rule's own directory are ever walked.

## P1 — Windows collector surface (never run on Windows)

**The whole tier was gated behind one defect.** `WindowsRawVolumeReader` resolved **zero** paths from a
269k-record $MFT, so it served no read at all and every OS-locked hive fell back to a file API that
cannot open them — Shimcache, Run Keys and Mounted Devices returned nothing. Two bugs, both fixed and
committed: the MFT library's `GetFullParentPath` needs a directory map the stream constructor never
builds (so the parent chain is now walked directly), and a `\\.\C:` handle rejects any read that is
not sector-aligned (so reads are widened to sector bounds). Raw fallbacks went **383 → 3**, and those 3
are `C:\Users\{All Users,Default User,Public}\NTUSER.DAT`, which genuinely do not exist. Every
artifact below is now read off raw sectors: no atime touched, no file lock applies.

- [x] Prefetch — **397 facts = 397 `.pf` on disk**, zero parse errors. Every record carries 1–8 last-run
  timestamps (the Win8+ maximum) and `run_count` equals `min(run_count, 8)` timestamps for all 397.
  Cross-checked against an independent signal: median gap between the newest parsed run time and the
  `.pf` file's own mtime is **10.1s**, the documented prefetch flush delay; 352/385 within 60s. The one
  3-hour outlier (`DLLHOST.EXE-95797F8F`) resolves cleanly — that file's *creation* time matches our
  second parsed run to 5s, and its mtime matches the first to 6s.
- [x] Amcache — **524 facts, reconciled exactly against Windows itself.** Only 4 of 524 carry
  `LowerCaseLongPath`/publisher/version/size; the rest have just `ProgramId` + `FileId`. That is the
  hive, not the parser: `reg load` of a copy reports the same **524 subkeys, 4 with LowerCaseLongPath**,
  and the first subkey really does hold only those two values. Our own executed binaries
  (`forensight.exe`, `winpmem.exe`) appear with SHA-1s.
- [x] Shimcache — **460 facts**, containing our own executed binaries at their real paths
  (`...\out\ram2\.forensight-acquirer-*\winpmem.exe`, `...\bin\Debug\net8.0\forensight.exe`,
  `schtasks.exe`). Proven to reach real data, not just to parse.
- [x] USB history — **empty proven legitimate**: `HKLM\SYSTEM\CurrentControlSet\Enum\USBSTOR` does not
  exist on this VM (`Get-Item` confirms), and the collector said so —
  `'ControlSet001\Enum\USBSTOR' not found in this SYSTEM hive — skipped`. The positive case still needs
  a real stick. Mounted Devices **4 = 4** exactly (`C:`, the CD-ROM volume GUID, `D:`, `E:`).
- [x] Run keys — **6 facts**: the 2 HKLM entries plus Priyanshu's 2 HKCU entries, matching `reg query`
  exactly, plus 2 from the `Default`/`Default User` profile hives that a live HKCU query structurally
  cannot see. Needed a fix — see the commit; HKCU was returning nothing at all.
- [x] LNK / JumpLists — LNK covered by P0.4 above. AutomaticDestinations needed a fix (streams were read
  after their backing buffer was disposed) and now yields **9 facts** with real targets (Desktop,
  Downloads, Documents, Pictures) and correct statuses; CustomDestinations 8.
- [x] Scheduled tasks — **249 distinct tasks = `Get-ScheduledTask` 249**, set-identical apart from case
  (we read the on-disk directory name, the API reports the registered case). 251 facts, not 249, because
  `MareBackup` has three `<Exec>` actions and each gets its own fact with its own arguments — correct,
  not a duplicate.
- [x] $MFT timeline (Lab) — **267,722 records** parsed off a real NTFS $MFT with both SI and FN timestamp sets. Record 0 is `$MFT` itself, 405,798,912 bytes, matching the volume. 381s for the whole Lab run.
- [x] **$UsnJrnl (Lab) — FIXED 2026-08-21. 126,425 records, up from zero.** Reconciles exactly against
  `fsutil usn queryjournal C:`: our lowest parsed USN is `0x72e90000`, which **IS** the volume's
  `First Usn`, and our highest tracks `Next Usn` with only the growth that occurred during the scan.
  Content proven real: **16,996 `FileDelete` records WITH filenames**, 7,174 renames, 59,727 creates.
  205 corrupt/unrecognized spans skipped out of 126,425 (0.16%), each isolated without discarding
  neighbours. Three defects, each alone sufficient to guarantee empty — the `$ATTRIBUTE_LIST`
  refusal, sparse runs read as real LCNs (a leading sparse run would have served **boot-sector bytes
  as journal content**), and reading the head of a stream whose first 1.927 GB of 1.94 GB is a hole.
  Following the attribute list was not enough on its own: EZ's `MFT` decodes `AttributeInformations`
  to an **empty list** even for a genuine 136-byte RESIDENT one, so it is now hand-parsed off the raw
  FILE record. The enriched refusal disclosure (entry count / names seen / resident-vs-non-resident)
  is what turned an invisible empty result into a one-run diagnosis — it stays permanently.
- [x] **ShellBags / UserAssist / BAM-DAM (W3) — NEW 2026-08-21, all three reconciled.** ShellBags
  **33 = 33** BagMRU entries, and **22 of 22** resolvable MFT references match `fsutil file
  queryfileid` exactly; the 4 that cannot be cross-checked are folders that no longer exist, which is
  precisely the artifact's forensic value. BAM/DAM **45 = 45** across 5 SIDs (`dam` and the legacy
  `bam\UserSettings` are both absent on this host and are disclosed as such, not silently empty);
  ~29% of real entries are UWP package family names rather than `\Device\...` paths. UserAssist
  **29 = 29**, ROT13 decoded, 27 with run counts and 2 failing closed on a non-72-byte payload (the
  real `UEME_CTLSESSION` entry is **1612 bytes**) rather than guessing offsets. Running it found four
  defects the green test suite could not see: BEEF0004 offsets 12 bytes short (long names lost and
  **26 facts carrying plausible-but-wrong MFT numbers** — paths read `ADBLOC~1`, not `Ad Blocking`),
  type `0x74` undecoded (it roots 6 of this host's bags and poisoned every child path under them),
  the `0x00` users-property-view signature compared in the wrong byte order, and a doubled path
  separator. A thin known-folder GUID table also left 3 of the 4 real root items as raw GUIDs,
  making every path beneath them unreadable.
- [x] **Full VM suite after both: 1326/1326 + 8/8 = 1334/1334**, via the documented two-part split.
  `LicensePickerAndRefusalTests` remains a **pre-existing** headless-Avalonia flake — the same binary
  produced 1, then 0, then 5 failures across three consecutive runs, and it passes 8/8 in isolation.
  `docs/WHATS-LEFT.md` test-2 claims this was fixed on 16 Aug; **it is not fixed**, and a single
  unfiltered `dotnet test` number still cannot be trusted.
- [!] ~~$UsnJrnl (Lab) — **zero records, and it can never be otherwise as built.**~~ (superseded above) `$Extend\$UsnJrnl`'s record uses an `$ATTRIBUTE_LIST`, which the raw reader refuses (correctly — it would truncate), and the standard API denies `$Extend\$UsnJrnl:$J` outright. Every real NTFS volume looks like this, so the collector cannot run on any live Windows host. Honestly disclosed, but a real capability gap. `fsutil usn queryjournal C:` confirms the journal is enabled and populated (32 MB, active USN range), so the empty result is entirely ours. Fixing it means following `$ATTRIBUTE_LIST` into extension records to reassemble the `:$J` runs.
- [x] Raw volume reader — opens `\\.\C:` and now resolves **399,262 paths** from 269,569 FILE records, and every phase-1a/1b artifact reads through it. It had **zero** working reads before today; see the note above.
- [x] Hive access — target mounted as a directory. **This was the worst bug of the session and it is fixed.** Gate 2's anti-fabrication fix only ever compared DRIVE LETTERS, so a separate NTFS volume mounted as a directory (`mountvol C:\evidence-mnt\ ...` — the normal way to attach seized media without burning a letter) read as "the C: volume". Scanning it: the tool opened a raw handle on `\\.\C:`, **the examiner's own boot disk**, emitted **zero** host-rooted warnings, declared *"the target IS this machine's own boot volume"*, probed LNK targets against the examiner's live filesystem and returned `exists: 15 / missing: 1` — a **fabricated claim that the suspect deleted a file** — across 1,958 facts that all came from C:. Now the OS is asked which volume holds the path (`GetVolumePathNameW` → `GetVolumeNameForVolumeMountPointW`). After, on the same mount: raw handle `\\?\Volume{4d8075b1-…}` (the evidence volume, $MFT at LCN 21754), **5** host-rooted disclosures, **0** boot-volume claims, and all **24** LNK statuses `undeterminable`.
- [x] OS metrics — **was an unimplemented stub; built 15 Aug and verified, see the osm-1 section below
  (48 facts, reconciled against `Get-ChildItem`/`reg query`).** As found: The module is listed and selectable on Windows, ran, and returned 0 facts with **nothing at all in the footprint** — so the report showed an empty OS Artifacts section that reads as "this machine has no installed applications, users or network configuration". It disclosed that it was unbuilt (Linux stub too), pinned by a tripwire test, until the collector itself was written. **The Linux half is still a stub.**
- [x] Live IoC — sampled against native counters taken immediately either side of the scan. TCP IPv4 **15 = 15**; UDP IPv4 15 vs `Get-NetUDPEndpoint` 12 — 12 match exactly, one is a genuine duplicate row in the raw `GetExtendedUdpTable` (which `Get-NetUDPEndpoint` dedupes and we deliberately do not), two are ephemeral DNS-client sockets that came and went between samples. Processes 140 vs 139. **137 of 141 resolved a full image path** via `QueryFullProcessImageNameW`; the other 4 fall back to the Toolhelp32 short name with the reason stated. `cmdline`/`user` are null on every process — the disclosed v1 ceiling, confirmed as expected. ARP 9 of 11 native neighbours. Firewall 3/3. **`External IP` fired an outbound internet request on a live scan with no way to disable it — confirmed on the host (`net-1`). FIXED and re-proven on the VM 16 Aug, see the net-1 row below.**
- [x] Host-rooted enumeration disclosure — with `-t E:` (the real mounted NTFS volume) Prefetch, Run Keys, LNK+JumpLists and Scheduled Tasks each fire an explicit disclosure naming both the host path they actually enumerated and the target that was requested.
- [x] `--screenshot` — accepted, disclosed as *"Windows desktop-capture is NOT implemented in v1 ... no image written"*, and the output folder holds only `facts.json` / `footprint.json` / `report.html`. Inert and honest.

### Also found in the Lab run

- [x] **54,587 PII "hits" out of 322,309 Lab facts came from `$MFT` file *names*** — 54,457 of them
  phone matches, and every one a Windows build number (`26100.8972`, `1000.26100.8972`) inside a WinSxS
  component filename. **Fixed**: a dot-separated build number is not a phone number, checked by value
  shape rather than by adding `file_name` to the field deny list — `file_name` on a full $MFT timeline
  is exactly where a real phone-number filename would surface, so gating the field would have lost the
  lead. Re-run on the same volume: **377 hits**, and genuine dotted phone formats still match.

## P3 — RAM acquisition (has never succeeded anywhere)

- [ ] WinPmem produces a real `.raw`, hash recorded, size ≈ physical RAM
- [ ] Driver load **and** unload both disclosed, confirmed with `sc query` before/after
- [ ] `physical_ram_bytes` matches `wmic memorychip`
- [ ] HVCI/VBS refusal degrades honestly, never a fake image
- [ ] Minidump fallback writes only to `--output` on external media

## Report usability — Gateway #19 (16 Aug)

- [x] Full-system report opens in a browser — **177 MB → 7.58 MB** on the same `-m all -t C:` scan
  (203k facts, 3m 22s). Volume budget of 5,000 facts per sub-artifact with an absolute severity floor,
  noise classification, and 250-rows-per-page pagination. `facts.json` stays complete at 160 MB.
- [x] Light print theme — **confirmed by the user in the real browser**, not headlessly: Ctrl+P on the
  regenerated report renders the white/dark-text print stylesheet while the screen stays Dark Glass.
  ⚠️ Headless `--print-to-pdf` of a report this size exhausts THIS VM's memory (`8007 05af`); that is a
  VM-capacity limit, not a code one.

## P4 — licensing on real hardware (run 16 Aug)

- [x] `SerialReaderWindows` returns a real disk serial via WMI — and the fingerprint was reconciled
  **byte for byte**. `Get-CimInstance Win32_DiskDrive` gives `0092_BBCB_0963_2417_000C_2961_BB8B_C4D0.`;
  `SHA-256(serial ‖ DevSalt)` computed independently in Python = `72d60d08e8596994a038c445d2f57b4d6cf4
  ca74571b4717855727f589b0f239`, exactly what `triage license status` prints. So the fingerprint
  provably derives from real hardware, not from a fallback. First hardware verification of this reader.
- [x] Issue a VM-bound dev licence, confirm a scan runs with it — `license issue-dev` minted a STANDARD
  licence against the live fingerprint; `scan -m crossplatform.liveioc -t C:` ran to completion
  (1342 facts). Tier gate correct: the STANDARD entitlement set excludes `ramacquisition`, `carving`,
  `contentextraction` and all three `*.lab` modules.
- [x] Negative paths, all three exercised on the real host: **no `--license`** → `LICENCE REFUSED
  [Missing]`, nothing runs; **one flipped base64 char in `payload_b64`** → `InvalidSignature`;
  **`--days -1`** → `Expired` with both timestamps printed. Q7 strict rejection confirmed.
- [x] Unentitled module is disclosed, not silently empty — `windows.artifacts.lab` on a STANDARD licence
  produced 0 facts, and both `footprint.json` and `report.html` carry *"Licence gate: module
  'windows.artifacts.lab' is not entitled by the current licence … Its facts are absent from this
  report."* ⚠️ The **console** says nothing: an operator watching the terminal sees only `Done: 0
  fact(s)`. Disclosed in the artifact, invisible at the prompt.
- [x] Clock-rollback detection works on real hardware — licence placed on `E:` (off-target), scan wrote
  `E:\tool\.forensight-hwm` = `2026-08-16 08:36:17Z`; system clock then set back 2 days with `Set-Date`
  and `license status` returned `clock rollback : SUSPECTED` with the full detect-not-prevent
  disclosure. Clock restored + `w32tm /resync` in the same `finally`. Also confirmed the A1 guard: with
  the licence on `C:` and `-t C:` the HWM write is **skipped and disclosed** rather than landing on the
  target.
- [x] **Licence bound to one medium is refused on another — FIXED and re-proven the same day.** After the
  fix, from `C:` the reader resolves the tool's volume GUID → `PHYSICALDRIVE0` and the fingerprint is
  **unchanged** (`72d60d08…`, so `vm.lic` and every issued licence keep working), and from `E:` — the
  attached VHDX, a genuinely different physical disk — it now identifies `PHYSICALDRIVE1` as the tool's
  disk, finds it publishes no controller serial, and returns `SerialUnreadable` → `LICENCE REFUSED`.
  An hour earlier the same command silently borrowed `C:`'s serial and reported the licence Valid.
  The full field story was proven on the Mac against a real external USB SSD — see `lic-2` in
  `WHATS-LEFT.md`. Windows still has no real USB stick test; the VHDX proves the *selection*, not the
  stick-serial read.
- [!] ~~**Licence bound to one USB stick is refused on another — CANNOT PASS AS DESIGNED. The binding is
  to the HOST's first physical disk, not to the tool media.**~~ *(The original finding, kept for the
  method.)* Proved directly: attached the 256 MB
  evidence VHDX so the VM had two physical disks, copied `forensight.exe` + the licence onto `E:` (a
  genuinely different `\\.\PHYSICALDRIVE1`), ran `E:\tool\forensight.exe license status` — **identical
  fingerprint `72d60d08…`, licence Valid**. The tool's own volume is never consulted; `DeviceFingerprint`
  documents "the volume the tool binary runs from" and the gateway's Q8 promises "cloned licence on a
  different stick ⇒ different serial ⇒ hard fail", but `SerialReaderWindows` takes `toolDir` and ignores
  it, returning the first `Win32_DiskDrive` serial. Both directions of the design intent invert:
  a licence copied to a **second stick on the same machine still runs**, and the investigator's own
  licensed stick is **refused on every machine except the one it was issued on** — which is the field
  deployment shape the whole scheme exists to serve. It is disclosed, but the note ("exact
  tool-volume→disk binding is not yet resolved") reads as a precision caveat rather than "this is
  host-bound, not media-bound".
- [x] **`Win32_DiskDrive` enumeration is not disk-index ordered — no longer reachable.** The reader now
  selects the tool's own disk by volume identity rather than by position, so enumeration order cannot
  move the fingerprint. Kept because it is the evidence that 'first' was never a stable notion: — with the VHDX attached, WMI returned
  `PHYSICALDRIVE1` **before** `PHYSICALDRIVE0`. `ParseFirstSerial` takes the first *non-empty* serial, and
  virtual disks report an empty one, so this VM survived by luck. On a host where a second disk (a real
  USB stick) does report a serial, the fingerprint depends on WMI enumeration order — i.e. what is
  plugged in can silently change it and break a valid licence.
- [x] **CLI display fix (made this session):** on `SerialMismatch` the gate discarded the payload, so
  `bound fingerprint` printed `—`. That is the one field that separates "wrong stick" from "corrupt
  licence", and its absence is why the committed `dev-license\license.forensight` was re-minted rather
  than diagnosed last session. The signature is already verified at that point, so the payload is
  authentic and is now carried into the failure. Pinned in `Wrong_stick_serial_mismatch_hard_fails`;
  18/18 licensing tests green on the Mac. **Not re-run on the VM binary** — it is a display path over
  unit-tested decision data, and rebuilding `forensight.exe` there means the publish/clean dance below.
- [ ] `SerialReaderLinux` on real hardware — blocked, no Linux VM.
- [ ] A **real** USB stick (with a readable controller serial) has still never been used. The VHDX proxy
  proves the tool-media path is ignored; it cannot exercise the stick-serial read itself.

**VM left as found:** `C:\p4out`, `E:\tool`, `p4-expired.lic` and `p4-tampered.lic` removed; the VHDX is
detached again. `C:\Users\Priyanshu\p4-standard.lic` (STANDARD, `p4-test`) kept alongside `vm.lic`.
The committed `dev-license\license.forensight` is bound to the **Mac's** fingerprint — `SerialMismatch`
on the VM is correct behaviour, not a bug.

## P5 — cross-cutting

*(P5 deferred to its own session. One preliminary result was captured on 15 Aug and is worth keeping.)*

- [x] Zero-footprint — **NTFS change-journal census, 16 Aug: no collector writes anything outside
  `--output`.** Method upgraded from the mtime walk below to a USN-journal diff, which also catches
  files created *and deleted* inside the scan window (an mtime walk misses exactly those). Every
  off-output write on a full `windows.artifacts` run traces to one of three causes, none of them a
  collector: (1) **running the exe at all** — `C:\Windows\Prefetch\TRIAGE.EXE-<hash>.pf`, plus
  Amcache/Shimcache entries; (2) **the licence gate's PowerShell child** —
  `%LOCALAPPDATA%\Temp\__PSScriptPolicyTest_<random>.ps1/.psm1` created then deleted (leaving
  `$Extend\$Deleted` + journal records), `…\PowerShell\StartupProfileData-NonInteractive` rewritten,
  and `Microsoft-Windows-PowerShell%4Operational.evtx` (seen on 1 of 3 runs — EVTX flushing is
  periodic); (3) **OS background churn we did not cause** (TokenBroker cache, EBWebView Breadcrumbs,
  unrelated `.pf` files, scheduled-task caches). Both (1) and (2) were **entirely undisclosed** — 16
  footprint entries, zero mentioning an execution trace — and are now disclosed on every run.
  ⚠️ Two census bugs found and fixed mid-audit, both of which produced *plausible* wrong output:
  `fsutil file queryfilenamebyid` silently fails without a `0x` prefix on the 128-bit ID, and `Reason`
  precedes `Parent file ID` in a USN record, so emitting a row on `Reason` pairs every file with the
  **previous** row's directory (that version confidently reported `…\EBWebView\facts.json`).
- [x] Prefetch/USBSTOR traces from running the exe are disclosed, not hidden — added 16 Aug and
  confirmed in `footprint.json` on the real host, under module `scan` (execution trace) and module
  `licensing` (the PowerShell child's residue). Pinned by `SelfExecutionFootprintTests`.
- [x] No timestamp mutation — **0 mutations out of 51 artifacts** sampled before and after a full
  `windows.artifacts` scan: `SYSTEM`, `SOFTWARE`, `Amcache.hve`, `NTUSER.DAT`, 40 prefetch files and 20
  LNKs, comparing atime/mtime/ctime. This is what the raw-read fixes bought — before them every one of
  those artifacts was read through the file API, which is what touches atime.
- [x] Real Ctrl-C mid-scan still writes `footprint.json` with the cancellation marker — **and it did NOT,
  until 16 Aug.** A real keypress in the VM's own console (thank you, manual test) left the output folder
  **created but completely empty** — no `footprint.json`, so every side effect already caused on the seized
  machine was recorded nowhere. Cause: System.CommandLine's `ProcessTerminationTimeout` defaults to **2s** —
  it cancels the token, waits 2s, then force-kills with exit code 130, destroying any cancellation path that
  needs longer than 2s to unwind. Now set to 30s. **Re-proven by keypress:** folder holds `footprint.json`
  ONLY (7 entries), with the `SCAN CANCELLED BEFORE COMPLETION` marker and the execution-trace disclosure,
  and no half-finished report. macOS passes the same test because a small scan unwinds inside 2s — which is
  exactly why the Windows keypress was worth insisting on.
  ⚠️ **Ctrl-C cannot be delivered over SSH — do not try again.** It is a console control event, not a signal.
  Five headless attempts established this: attaching to the child's console wedges it; a separate helper
  reports success but CTRL_C is inert for the whole session (sshd creates it with `CREATE_NEW_PROCESS_GROUP`,
  where CTRL_C is disabled and inherited), while `CTRL_BREAK_EVENT` in the same setup *does* land. Use an
  interactive console and a human keypress.
  ⚠️ **Harness warning that cost three false findings.** A process launched as a background job (`&`) from a
  **non-interactive** shell inherits `SIGINT` as *ignored*, so `kill -INT` does nothing and the scan runs to
  completion — which looks exactly like "Ctrl-C is broken". Reset it first:
  `perl -e '$SIG{INT}="DEFAULT"; exec @ARGV' <cmd>`.
- [~] NativeAOT single-file extracts no native libs to the target's temp — **half-answered, and the other
  half is a gap between the docs and the build.** What ships today is NOT NativeAOT: `PublishAot` appears
  nowhere in any csproj, and the VM binary is built `-r win-x64 --self-contained -p:PublishSingleFile=true`,
  i.e. a self-extracting bundle. For THAT shape the answer is clean and confirmed twice: no extraction
  directory exists under the target's `%TEMP%` (no `.net*`, nothing matching `*triage*`,
  `DOTNET_BUNDLE_EXTRACT_BASE_DIR` unset), and the independent NTFS change-journal census of a full scan
  recorded no such writes either. **NativeAOT itself remains unverified because it has never been built** —
  CLAUDE.md §12 names it as the settled decision, so the shipped artifact does not currently match the
  documented tech stack. Enabling it is a real piece of work (needs the MSVC toolchain on the VM, and AOT's
  reflection limits must be walked — the JSON layer is already source-generated via `ForenSightJsonContext`,
  which is the encouraging part) and deserves its own session rather than being tacked onto P5.
  **Blocked on tooling, checked 16 Aug:** the VM has no MSVC toolchain (`link.exe` absent), no Visual Studio,
  no Windows SDK and no cached `runtime.win-x64.microsoft.dotnet.ilcompiler` — all required for an AOT
  win-x64 publish. Installing VS Build Tools + the Windows SDK on the VM is a prerequisite before this row
  can even be attempted, and it cannot be worked around by cross-publishing from the Mac.
- [x] Report opens in a browser with no errors, print stylesheet clean — **verified on the VM in Edge
  (`msedge --headless=new`), on the heaviest report produced so far (4045 facts).** Rendered DOM
  **4,972,741 bytes** with real content: 6 `<canvas>` chart elements, 8 `scan-integrity` hits, the case
  number, and all 127 budget disclosures. **Zero page errors** — the only `CONSOLE` line in 285 stderr
  lines comes from a bundled Edge *extension* (`chrome-extension://ndcpki…/background.rollup.js`), not
  from the report. **Zero external references**: `src="http`, `href="http`, `url(http` and `fetch("http`
  all count **0** in `report.html`, so the offline-first pillar holds statically. Print path:
  `--print-to-pdf` produced a **1,324-page, 5,049,322-byte** PDF; page 1 was rendered to PNG and
  inspected — headings, stat tiles and both bar charts are legible, cards are flat-filled with thin
  borders and no glow. The printed DOM carries every section (Dashboard, Prefetch 509, Amcache 569,
  Shimcache 571, Run Keys, Scheduled Tasks 253, LNK 2387, Mounted Devices, Scan Integrity, Footprint),
  so UI.md §7 v2.1's print-completeness rule holds. Note the printed page stays on the **dark** base —
  that is UI.md §7 as written (`@media print` sets `body{background:var(--color-bg-base)}` and only
  strips `backdrop-filter`, `box-shadow` and the glow/transform classes), not a defect. ⚠️ 1,324 pages
  for one report is a lot of toner; whether an evidence exhibit wants a light print theme is a design
  question for UI.md, not a bug against it.
  ⚠️ **Harness note:** headless Edge launched with the `&` call operator returns before it writes the
  PDF and leaves an empty file with no stderr — it looks exactly like a failure. Use
  `Start-Process -Wait`. `--host-resolver-rules="MAP * ~NOTFOUND"` also makes it exit silently with a
  0-byte dump; the static reference count above is the offline check that actually works.

## 2026-09-01 — the VM was rebuilt from scratch; everything below this line is the NEW host

The old VM is gone. This is a **fresh Windows 11 Pro ARM64 10.0.26100 install** at the same IP, so
every path, fixture and fingerprint recorded in the older sections above describes a machine that no
longer exists. Treat them as history, not as the current state.

| | |
|---|---|
| OS | **Windows 11 Pro ARM64 10.0.26100**, 4 logical CPUs, **4 GB RAM**, 84 GB free on `C:` |
| Access | `Priyanshu@172.16.247.128`, key-based SSH, member of Administrators (full token) |
| .NET | **none, and none is needed** — the VM runs the published self-contained binary only |
| Binary | `C:\forensight\forensight.exe`, **`win-arm64`**, cross-published from the Mac (PE32+ Aarch64, 120 MB) |
| Licence | `C:\forensight\vm.lic`, FULL tier, LE-verified, all 19 modules entitled |
| Sidecar | `C:\forensight\sidecar\` — the full repo sidecar including all four OCR slots |
| Volumes | `C:` NTFS 109 GB · `D:` 4.9 GB (the VMware tools CD, filesystem reads `Unknown`) |

### Setup notes that cost real time, so they are written down

- **`sshd` running is not the same as port 22 being reachable.** `Get-Service sshd` reported Running
  while every connection from the Mac timed out — Windows Firewall had no inbound allow rule. Also
  note **ICMP is blocked throughout**, so `ping` failing proves nothing about this host; use
  `nc -z <ip> 22`.
- **The host key changes when the VM is rebuilt.** `ssh-keygen -R 172.16.247.128` first, or every
  command dies on REMOTE HOST IDENTIFICATION HAS CHANGED.
- **An admin account's key goes in `%ProgramData%\ssh\administrators_authorized_keys`**, not
  `~/.ssh/authorized_keys`, and that file needs its inheritance stripped.
- **Send PowerShell as base64/UTF-16LE `-EncodedCommand`.** Anything else loses the fight with the
  ssh + cmd + PowerShell quoting layers; `tools/vm-seed/` has no helper for this, the session used a
  scratch `winps.sh`. Two separate probes in this session failed with `IfStatementMissingCondition`
  purely from quoting, and one of them was misreported as "VM unreachable".
- **`powershell -Command -` reading a script from ssh stdin silently runs nothing** — it exits 0 with
  no output, which looks exactly like a scan that produced no facts. Use `-EncodedCommand` or `-File`.
- **Do NOT run `license keygen-dev` on the VM.** It mints a NEW keypair that will not match the public
  key embedded in the binary. Ship `tests/ForenSight.Tests/Resources/dev-provisioning.json` to the VM
  and run `license issue-dev` against it — `issue-dev` binds to the host's live media fingerprint, so
  it must run on the VM, but the SIGNING key has to be the committed dev one.
- **Cross-publishing `win-arm64` from the Mac stalls ~15 min in `SYN_SENT` to NuGet over IPv6.** Only
  the `win-x64` runtime packs were cached, so `win-arm64` has to download. `DOTNET_SYSTEM_NET_DISABLEIPV6=1`
  takes the restore to **10.5 s**. Nothing about this is arm64-specific — it hits any uncached RID.

### ocr-1 — ARM64 Windows could never find its own tesseract bundle (FIXED, `046f9ae`)

`PlatformSidecarDirectories()` searched `windows-arm64` then `windows`, and the bundler
(`tools/bundle-tesseract-windows.py`) only ever produces `windows-x64`. So on ARM64 Windows OCR
degraded to "not provisioned" — which is indistinguishable from an image containing no text, the
exact broken-vs-legitimately-empty trap `OcrSidecarRunner`'s own remarks warn about.

There is nothing else to ship. Checked against the live channel rather than assumed: conda-forge's
`win-arm64` subdir carries **2,676 packages and neither `tesseract` nor `leptonica`**, against 500k
packages with both on `win-64`. No native ARM64 Windows tesseract is published by anyone.

Windows on ARM runs x64 **processes** under the OS's own emulation, and this module only ever spawns
tesseract as a child process, so the x64 build is the Windows build on both architectures. **Verified
on this host:** `tesseract 5.5.3`, `Found SSE4.1`, exit 0, and a `System.Drawing`-rendered probe image
transcribed **exactly** ("FORENSIGHT OCR 12345") at **94.6% mean confidence**. Search order is now
`windows-arm64` → `windows-x64` → `windows`, so a native bundle still wins if one ever exists.

### seed-1 — the Windows seed predated six months of collectors (FIXED, `4f8965d`)

`seed-windows.ps1` was last substantively changed before the typed-entity engine, the whole-home
document sweep, torrent resume stores, the deep browser artifacts and the live-IoC enrichment columns
— the same gap `seed-linux-extra.sh` closed on Linux. `tools/vm-seed/seed-windows-extra.ps1` is the
Windows mirror.

**It is pure PowerShell 5.1 on purpose:** the VM's `python.exe` is the 0-byte Microsoft Store stub and
exits 9009, so the Linux script's `python3` heredocs cannot be reused. OOXML is built through
`System.IO.Compression`, PDFs are written as raw latin-1 bytes, the OCR target is rendered with
`System.Drawing`. ⚠️ **Both compression assemblies must be loaded** — `ZipFile` lives in
`.FileSystem` but `ZipArchiveMode` does not, and PS 5.1 will not load it implicitly. Missing that
cost the entire document corpus on the first real run, and the only reason it was caught is that the
step reports its skips.

Results on this host: base script **nothing skipped**; supplement **one skip, and it is legitimate**
(`evidence2` has never run a browser, so there is no profile to seed).

Verified rather than assumed, because "the script exited 0" is not evidence: the docx unzips and its
`word/document.xml` carries `AAPFU0939F`, the xlsx `sharedStrings.xml` carries `4111111111111111`,
both PDFs open `%PDF-1.4` and close `%%EOF`, and the OCR-only phrase `SCANNED KYC RECORD` appears in
**zero** plaintext files on the host — so an OCR hit proves tesseract actually ran rather than some
other collector reading the same string off disk.

`sqlite3.exe` (3.53.4, from sqlite.org, x64 running emulated) is an optional `-Sqlite3` argument used
only for the browser DBs no headless run produces. Absent, those are skipped and said so.

⚠️ **A reboot is required for Shimcache, and it destroys part of the seed.** The ESTABLISHED loopback
sockets and the duplicate-MAC static ARP entries do not survive it. Re-run
`seed-windows-extra.ps1 -Yes` after the reboot and before the scan; it is idempotent.

### tgt-1 — `-t C:` walked the tool's working directory, not the volume (FIXED, `b7be6f6`)

**The single worst defect this VM has produced, and the full Lab sweep is what exposed it.**

A bare drive letter is **drive-RELATIVE** on Windows, not the volume root — Windows keeps a separate
current directory *per drive*. Measured on this host:

```
Path.GetFullPath("C:")        = C:\Users\Priyanshu     <- depends on how the tool was launched
Path.GetFullPath("C:\")       = C:\
Directory.EnumerateFiles("C:") -> C:NTUSER.DAT, ...   <- unrooted results
```

`--target` is only ever *walked* by `crossplatform.contentextraction` (and read as a raw surface by
`crossplatform.carving`), so that module scoped its entire sweep to the tool's own working directory.
**The first full Lab sweep produced 683,569 facts and content extraction emitted ZERO** — no document
text, no OCR, no error, nothing in the footprint beyond "opening bodies under 'C:'". No exception, no
failed test, because "no candidates found" is a legitimate forensic result. This is precisely the
broken-vs-legitimately-empty trap, and **`-t C:` is the invocation printed in `CLAUDE.md`, the README
and every progress doc including this one.**

Fixed in `ScanRunner.RunAsync` — the one composition point the CLI and GUI both route through, so it
cannot be fixed for one and left broken in the other. Safe for the volume-addressed consumers, which
read the drive from the first two characters (`RawVolume.DriveLetter`, `WindowsHiveAccess.DriveLetterOf`)
and ignore a trailing separator. Deliberately narrow: only the exact two-character `"X:"` shape is
rewritten — `"C:foo"` is left alone, since rooting it would invent a path the operator never named.

### ocr-2 — OCR proven end to end on the real host

Re-run of `crossplatform.contentextraction` after `tgt-1`: **470 facts, up from 0**, in 81 s.

The proof is not the fact count, it is the phrase. `SCANNED KYC RECORD` is rendered into the seeded
image and appears in **zero** plaintext files on the host (asserted before the scan), so a hit can
only have come from OCR:

- `C:\Users\Priyanshu\Pictures\scanned-kyc-card.png` → `Document Content`, `format=image`,
  **`ocr_confidence 87.8`**, `extraction_error None`, the whole card transcribed including
  `Aadhaar : 2345 6789 0124`, `Card : 4111 1111 1111 1111`, `IBAN : GB82WEST12345698765432`.
- Footprint shows the Gateway #7 M1 discipline holding: `sidecar tesseract binary
  'C:\forensight\sidecar\ocr\windows-x64\tesseract.exe' sha256=dbb075af… — hashed and logged
  BEFORE it was run`, then four real spawns with pids.
- **Language set resolved to `eng+hin`** from the two `.traineddata` files on the sidecar — the
  Gateway #9 §6 Q6 operator-override model working, not the old hardcoded `eng`.
- The `windows-x64` slot was used **on an ARM64 host**, confirming `ocr-1`'s fallback in a real scan.

⚠️ **Honest limit, visible in the output:** OCR misreads survive into the text —
`AAPFUQ939F` (0→Q), `HDFC@001234` (0→@), a garbled colon on the Wallet line. That is inherent to OCR,
not a defect, but it means **checksum-validated Medium→High promotion cannot fire on an OCR'd PAN,
wallet or card** — a misread identifier fails its checksum by construction. Read any OCR-sourced hit
with that in mind.

### Sweep 1 — full `-m all --lab`, before the `tgt-1` fix

`exit 0`, **1507 s (25 min)**, 683,569 facts, 24 MB report, 600 footprint entries across 21 module
ids. Kept as the pre-fix baseline; **its content-extraction result is void.**

| module | facts |  | module | facts |
|---|---|---|---|---|
| `windows.artifacts.lab` | 476,509 | | `analyzers.keywordhash` | 826 |
| `crossplatform.deletedfiles` | 200,000 | | `crossplatform.filecategory` | 81 |
| `windows.eventlogs.lab` | 3,542 | | `crossplatform.browser` | 42 |
| `crossplatform.liveioc` | 1,321 | | `crossplatform.osmetrics` | 16 |
| `windows.artifacts` | 1,222 | | **`crossplatform.contentextraction`** | **0 — the bug** |

**4 GB is genuinely tight for this workload.** At 15 min `forensight.exe` held 3.8 GB private with 190 MB
free and the pagefile in use; the box got slow enough that an 8-second SSH probe timed out and was
briefly misread as the VM being unreachable. It did complete. Note `Get-Content | ConvertFrom-Json`
on the 592 MB `facts.json` cannot complete on this VM — pull it to the Mac and analyse it there.

### mem-1 — the full Lab sweep does not fit in 4 GB once content extraction actually runs

Not a VM annoyance — a real, measured capability ceiling, and it only became visible after `tgt-1`
was fixed, because before that content extraction did no work at all.

| run | opt-ins | result |
|---|---|---|
| Sweep 1 (`-t C:`, pre-fix) | `--content-extraction` (no-op), `--hash-all`, `--export-index` | **completed**, 1507 s, peak ~4.8 GB private |
| Sweep 2 (`-t C:\`, post-fix) | same | killed at 40 min — walking the WHOLE volume, OCR'ing Windows' own icon PNGs |
| Sweep 3 (`-t C:\Users`, post-fix) | same | **STALLED at ~54 min** and never recovered |

The stall is unambiguous, and worth knowing how to recognise: the process stays ALIVE and its private
bytes plateau (4,149 MB), but **CPU advanced 10 s in 7 minutes and process I/O was measured at exactly
0 read ops / 0 write ops over 15 s**, with the pagefile at 1,140 MB and 163 MB of RAM free. An
alive-but-zero-I/O process is indistinguishable from a slow one unless you sample I/O — a liveness
probe alone will happily report "ALIVE" forever.

Root cause is additive, not any one flag: ~683k facts are held in the ephemeral store for the whole
run, content extraction adds its extracted text on top (207 MB in the sweep-1 index), and
`--export-index` then builds a 377 MB encrypted index out of all of it before the report is written.

**More RAM is not available here** — the host Mac has 8 GB total and the VM already has 4 GB. So the
supported shape on this hardware is a SPLIT run, and that is the documented workaround rather than a
fallback.

⚠️ **When killing a stalled run, kill the PowerShell host too.** Killing `forensight.exe` and `tesseract`
alone leaves the PowerShell that buffered the scan's stdout holding **2.6 GB of the VM's 4 GB**, which
then makes the *next* run fail in a completely unrelated-looking way — see `lic-1`.

### lic-1 — the licence gate is flaky on slow hardware (fails CLOSED, correctly)

Three consecutive runs died before starting with:

```
LICENCE REFUSED [SerialUnreadable]: The storage-media controller serial could not be read
(VM / cheap flash / USB bridge / wrong OS).
  - Serial read: Win32_DiskDrive query could not run (TimeoutException)
```

`SerialReaderWindows` spawns `powershell.exe` to query `Win32_DiskDrive` with a **30-second** budget.
On a loaded 4 GB box that spawn — including PowerShell's own first-use module loading — exceeds it.
Proven environmental, not a code fault: at the same moment `Get-CimInstance Win32_DiskDrive` answered
in **192 ms**, a nested `powershell.exe` returned the serial in **2 s**, and
`triage license status` reported **Valid** in 11 s. A later matrix confirmed the gate passes for
`-t C:` and `-t C:\` alike, so it was never target-dependent.

Failing closed is the correct posture and must not change. Two things are still worth weighing:
the 30 s budget is tight for a process spawn on constrained hardware, and the message names hardware
causes ("VM / cheap flash / USB bridge") when the actual cause here was **transient load** — which
sends the reader looking in the wrong place.

### Still open on this host

- [ ] RAM acquisition (`--capture-ram`) — never attempted on this host.
- [ ] `--carve-unallocated` — held back from both sweeps; on NTFS it falls back to a full-surface
      scan of a 109 GB volume.
- [ ] USB stick, real Wi-Fi adapter, real camera photo — the manual steps no script can fake.
- [ ] Test suite has NOT been run on this VM (no .NET SDK installed, and none is needed for scanning).

## What is currently on the VM (so a re-run reproduces)

- Binary: `C:\Users\Priyanshu\bin\forensight.exe` (`dotnet publish -c Debug -r win-x64`, built on the VM).
- Licence: `C:\Users\Priyanshu\vm.lic`. The committed-workflow `dev-license\license.forensight` on the
  VM is **refused (SerialMismatch, `bound fingerprint` reads empty)** and was re-minted rather than
  debugged — worth a look before P4.
- `E:` = a 256 MB NTFS VHDX at `C:\evidence.vhdx`, label `EVIDENCE`, mounted by `diskpart`. Detach with
  `diskpart` → `select vdisk file=C:\evidence.vhdx` → `detach vdisk`.
- LNK fixtures in `%APPDATA%\Microsoft\Windows\Recent\zz-p04-*.lnk`; targets `lnk-target-live.txt`
  (present) and `lnk-target-doomed.txt` (deleted) in the home directory.
- P0.5 fixtures in `%APPDATA%\Electrum\wallets\` (`DSC_0041.jpg`, `p05-archive.zip`) and the known-bad
  hashset `C:\Users\Priyanshu\bin\hashsets\known-bad\p05-photos.txt`.
- `push-to-vm.sh` now ships `tools/` as well as `src`/`tests` — a repo-file tripwire test reads it.
- ⚠️ **Re-publishing `forensight.exe` breaks the CLI integrity tests until you clean.** `dotnet publish
  -r win-x64 --self-contained -p:PublishSingleFile=true` leaves self-contained intermediates in
  `src\ForenSight.Cli\bin\Debug\net8.0\win-x64\`, and every test that SPAWNS the CLI then dies with
  `Failed to load [...\hostpolicy.dll], HRESULT: 0x800700C1` — ~15 failures that look like a real
  regression and are not. Fix: `Remove-Item -Recurse -Force src\ForenSight.Cli\bin`, then
  `dotnet build -c Debug`. Publish AFTER the suite, never before it.

## osm-1 — OS Artifacts, Windows sub-collector (built 15 Aug, was a stub)

- [x] Runs and produces real facts — **48**, elevated, `-t C:`, everything off raw sectors.
- [x] Installed Applications **39 = 33 + 5 + 1**, reconciled exactly against `Get-ChildItem` over
      HKLM 64-bit, `WOW6432Node` and HKCU Uninstall keys. Names/versions/publishers/uninstall
      strings all populated. `Win32_Product` never touched (it would rewrite MSI state on evidence).
- [x] User Accounts **4**, exactly the 4 SIDs in `ProfileList`: three well-known system SIDs typed
      as such, plus the one real user carrying an NTUSER.DAT-mtime last-use proxy.
- [x] Saved Wi-Fi Networks **2**, exactly the `NetworkList` profiles (`Network`, `Network 2`), both
      correctly typed `wired` — this VM has no radio. SYSTEMTIME blobs decode to sane local stamps.
- [x] OS Install Info — build `26200.9168`, 25H2, install date, owner, computer name; carries the
      note that ProductName still literally says "Windows 10 Pro" on a build-26200 Windows 11 box.
- [x] Mapped Network Drives **0** — proven legitimate, `HKCU:\Network` genuinely has no subkeys.
- [x] Saved Wi-Fi Passwords **0** — `netsh wlan show profiles` exits 1 and the run discloses
      "no Wi-Fi adapter … degraded/unknown, NOT a finding of 'no saved networks'". Honest degradation
      confirmed; the happy path is still unexercised (no radio on this VM, same gap as P0's Wi-Fi row).
- [!] **Bug found and fixed: time zone read as `4294966966`.** `TimeZoneInformation\Bias` is a SIGNED
      minute count in a REG_DWORD and was being read unsigned. India (UTC+5:30) stores `0xfffffeb6`
      = **-330**. Now reports `-330` plus a derived `UTC+05:30`, with a regression test pinning the
      exact bad value.
- [!] **Bug found and fixed: Hardware Footprint was an entirely blank row.** The firmware/SMBIOS
      values under `Control\SystemInformation` are published by the kernel at boot and are **never
      flushed to the on-disk SYSTEM hive**, so the hive-only read returned nothing while `reg query`
      on the same host showed `VMware, Inc.` / `VMware20,1` / a real BIOS version. This is precisely
      the broken-vs-legitimately-empty trap. Now reads the LIVE key read-only (which is what Gateway
      #1 §4 Option C routes volatile hardware state to anyway), hive as fallback, and the source is
      named on every fact. Verified: manufacturer, model, BIOS version/date and hardware ID all match
      `reg query` exactly. `SystemFamily`/`SystemSKU`/`BIOSVendor` stay blank — confirmed those values
      genuinely do not exist in that key on this host.
> **ForenSight runs elevated only** (product decision, 15 Aug). There is no unelevated pass to run:
> the licence check itself hard-fails without elevation (`SerialUnreadable` — the disk controller
> serial needs it), so no unelevated path in any collector is reachable at all. Gateway #1 locked
> decision #3 ("mirror OUTRIDER's normal-vs-admin split") is void in practice and should be amended
> in the gateway doc.

## net-1 — external-IP lookup is now opt-IN (fixed 16 Aug)

- [x] Default run makes no request — `crossplatform.liveioc -t C:` with no flag emits **0** `External IP`
      facts and one footprint line: *"External IP: NOT sought — the external-IP lookup is opt-in
      (--external-ip) and was not enabled for this run. No outbound request was made and no packet left
      this host. The absence of an external IP in this report is a deliberate choice, NOT a finding that
      the target has no internet connectivity."*
- [x] `--external-ip` still works — same scan with the flag returns a real public IP
      (`106.192.203.69`) and logs *"External IP: GET https://api.ipify.org succeeded."* So the OFF
      result is the guard firing, not a broken probe: both branches were exercised on the same host,
      back to back.
- [x] The report's scan-settings table carries an `External IP lookup (outbound internet request)` row —
      present in `report.html` on the OFF run, stating the blank is a choice rather than a finding.
- [x] Gated in `ExternalIpProbe` before any `HttpClient` is constructed, so there is no code path from
      a default run to a request, and all three OS collectors inherit the single guard.
- ⚠️ `Get-DnsClientCache` was tried as an independent negative signal and is **not** a usable one here:
      after `Clear-DnsClientCache` the OFF run left no `ipify` entry, but neither did the ON run that
      demonstrably reached the server. Not evidence either way; the fact/footprint difference above is
      the real proof.

## Still blocked on the Linux VM

These are `crossplatform.*` — a Windows tick only clears half. Not done until Linux too.

- [ ] Wi-Fi, firewall, live IoC, EXIF, ZIP, RAM acquisition, licensing — Linux half
- [ ] **osm-1 Linux half** — `LinuxOsMetricsCollector` is written (dpkg status, os-release,
      machine-id, DMI/sysfs, `/proc/mounts`, `/sys/bus/usb`, NetworkManager `.nmconnection`) but has
      **never executed on a Linux host**. Its path tripwire test exists and skips off-Linux, so today
      it proves nothing. Treat as unverified, not as working.

## gw20-1 — Windows Event Logs (EVTX), Gateway #20, built 21 Aug

- [x] Byte layout verified against real bytes BEFORE the parser was written — file header (4096B,
      CRC32 over first 120B), chunk header (512B, two CRC32s), record framing (`2A 2A 00 00` +
      trailing size copy), BinXML fragment/template-instance/element/substitution shapes — all
      checked with a throwaway Python decoder against `sample.evtx` (a genuinely empty single-chunk
      channel), `System.evtx`, `Security.evtx` pulled off the VM. Found and corrected one thing that
      would have been a silent-wrong-bytes bug: every on-disk offset field is **chunk-relative**, not
      an absolute file offset.
- [x] `windows.eventlogs` (Live, 8 curated channels): real elevated run, **10,524 facts**
      (9,523 event-log facts + 5,001 unrelated keyword-analyzer hits) after a real bug was found and
      fixed (see below). `Logon Events` 4,923, `Process Execution` 471, `Service Installs` 61,
      `RDP Sessions` 57, `Log Integrity` 7, `Device Events` 4.
- [x] `windows.eventlogs.lab` (Lab, all 213 `.evtx` files actually present — matches the gateway's
      §0 measurement exactly): real elevated run, **108,403 facts** (108,190 event records + 213
      `Log Integrity` facts). **Zero malformed record spans across all 213 real channels.** 50/213
      channels have unused preallocated chunk slots beyond their declared count (correctly disclosed,
      not misread as data); zero channels have a bad records-region CRC.
- [x] Reconciled against `Get-WinEvent` — the mandatory check. Back-to-back (scan then query, seconds
      apart): `Security` 24,661 vs 24,661 **exact**, `System` 3,087 vs 3,087 **exact**, `Application`
      1,645 vs 1,647 (−2, explained by 2 more events logging in the gap), PowerShell/Operational 382
      vs 382 **exact**, Windows PowerShell 9,628 vs 9,628 **exact**, LocalSessionManager 175 vs 175
      **exact**. 5 of 6 channels reconcile exactly.
- [!] **Bug found and fixed by the real-host verification pass itself**, the exact class CLAUDE.md's
      gate exists to catch: the FIRST real run of `windows.eventlogs` produced 0 `Logon Events`
      despite `Security` (thousands of matching events) being one of the resolved channels — every
      other sign looked healthy (exit 0, other sub-artifacts populated, no exception). Root cause:
      `EventLogsCollector.CollectChannel` passed the Live-tier disclosed cap (5,000, meant to apply
      AFTER curated-ID filtering, newest-first) straight into `EvtxParser.Parse`'s raw-parse cap,
      which walks chunks OLDEST-first — so only the oldest 5,000 of Security's ~24,600 records were
      ever read, and none of the curated Logon-Event IDs happened to fall in that oldest slice.
      Fixed by separating the raw-parse hostile-input backstop (2,000,000, never expected to trip)
      from the disclosed post-filter cap. Re-verified: `Logon Events` now populates correctly and the
      disclosed-cap footprint line fires against the FULL curated count (9,884 → capped to 5,000).
- [x] Windows-only tripwire test run directly ON the VM (not just skip-checked on the dev Mac):
      `EvtxParserTests.At_least_one_curated_live_channel_path_resolves_on_a_real_windows_host` passes.
- [x] Full `dotnet test` suite green on the VM both before and after the fix: 1297/1297.

## noise-3467 — system-noise filtering steps 3, 4, 6, 7, verified 5 Sep

One combined real-host sweep, `full-forensic-sweep --lab` on the Windows 11 arm64 VM →
`vm-results/windows/verify/full-forensic-sweep-20260905T215708Z`. **29,304 facts**, against 63,886 on
the 2026-09-03 baseline sweep of the same machine.

- [x] **Step 3 — logon type + principal classification.** 3,314 `Logon Events` rows. `logon_type`
      decoded on all 1,670 rows that carry one (1,076 type 3, 544 type 5, 50 type 2); `account_type`
      decoded on all 3,314. **598 classified `service-principal`** and hidden behind the report
      toggle: 538 sshd per-session virtual accounts (`S-1-5-111-*`), 28 DWM, 26 UMFD, 6 well-known
      service SIDs. All 2,716 human-account rows stay visible, including every type-3 SSH session —
      which is exactly what a logon-TYPE rule would have hidden.
- [x] **Step 4 — folder-churn burst collapse.** 6 burst rows absorbing 159 file operations. Small
      *because* steps 1-2 already cut `$UsnJrnl` from 31,568 rows to 2,990 — measured against the
      2026-09-03 sweep the same rule absorbed 4,151. Every burst row names each file it stands for.
      No deletion or rename burst was collapsed, by construction.
- [x] **Step 6 — process lineage.** 146 of 146 `Process Snapshot` rows carry `process_lineage`,
      including a seven-deep chain (`wininit.exe > services.exe > svchost.exe > backgroundTaskHost.exe
      > M365Copilot.exe > msedgewebview2.exe`) whose already-exited root is reported as
      `[pid 604, not in this snapshot]` rather than guessed at.
- [x] **Step 6 — temporal clustering.** Report-side only; the built `template.html` in this run's
      `report.html` carries the cluster-break renderer. Changes no fact.
- [x] **Step 7 — frequency stacking.** 2,154 execution/persistence rows stamped: 1,036 executables
      named by exactly ONE artifact, 1,118 by two or more, the deepest corroborated by six.
- [!] **Defect found while wiring step 7, unrelated to it:** the GUI never passed a
      `noiseClassifierDelegate` to `ScanRunner`, so every GUI-run scan produced a report with NO
      Gateway #19 noise classification at all — the CLI passed it and the GUI passed nothing. Both now
      call one `AnalysisPostPass.Apply`. This is the divergent-code-path class CLAUDE.md forbids, and
      no test caught it: the classifier is optional by signature, so its absence is silent.
- [x] Suite green before and after: 2,341/2,341.

---

## noise-8to11 — system-noise filtering steps 8-11, verified 6 Sep

One combined real-host sweep, `full-forensic-sweep --lab` on the Windows 11 arm64 VM →
`vm-results/windows/verify/full-forensic-sweep-20260905T225315Z`. **26,087 facts and 9,924 visible
rows**, against 29,304 facts / 22,376 visible rows on the 2026-09-05 sweep of the same machine
(kept as `vm-results/windows/baseline-20260905T215708Z` — the verify runner deletes
`verify/full-forensic-sweep-*` before it pulls, so the baseline had to be moved out of that path).

- [x] **Step 8a — application-state hard-exclude** (`NtfsCollectionScope.VendorPayloadTrees`).
      ZERO metadata-walk rows remain under `Windows\System32\winevt`, `Windows\System32\sru`,
      `ProgramData\USOPrivate`, or either service account's `AppData`. `\ServiceProfiles` itself
      stays in scope for the NTUSER hives above them — 29 rows, which is the check that the exclusion
      is a subtree and not the whole tree. The 14 remaining `ServiceProfiles\*\AppData` rows in
      `facts.json` come from `crossplatform.contentextraction` and `analyzers.keywordhash`, which walk
      `--target` themselves and are not governed by the NTFS scope; that is Phase 4's problem.
- [x] **Step 8b — application-state classify-and-hide.** `system-churn` 938 → 7,456.
      `File Activity Timeline` visible rows 9,830 → 1,982; `NTFS $UsnJrnl` 2,408 → 1,724 (the journal
      itself GREW, 2,990 → 3,185 rows, because it is live and the machine kept working between sweeps
      — comparing raw row counts across two sweeps of a running host would be misleading here).
- [x] **Step 9 — directory records.** 4,002 of 4,097 folder rows hidden. 95 of the 98 folders inside a
      user profile stay visible; the 3 that do not are the `Users\*\AppData` folder records themselves,
      which is the rule working as written.
- [x] **Step 10 — logon repetition stacking.** 3,314 → 1,066 rows. 124 stacks absorbed 2,356 rows; the
      largest holds 556 logons and carries all 556 timestamps in `occurrence_times_utc`. The design
      predicted ~30 stacks by counting only the two dominant shapes; the honest key finds 124.
- [x] **Step 11a — PowerShell script-block reassembly.** 866 fragment records became 204 rows carrying
      102 distinct scripts. Deepest reassembly: 50 fragments into 533,660 characters of readable
      PowerShell that previously could not be read at all. 2 scripts the log had wrapped are still
      reported, with `fragments_missing` naming exactly which numbers are gone. All 44 `4688` process-
      creation rows untouched.
- [x] **Step 11b — classic-channel lifecycle.** 1,087 event-400 rows hidden; all 9 event-800 rows,
      which carry what actually ran, stay visible.
- [x] **Survival checks.** All 48 `File Activity Timeline` user-document paths present and visible —
      a byte-identical set to the baseline, including the seeded
      `Users\Priyanshu\Documents\counterparty-agreement.docx` and `kyc-pack\payout-ledger.xlsx`. All 80
      `$UsnJrnl` Desktop operations visible. All 102 distinct `ScriptBlockId`s present.
- [!] **Two of the section's own verification targets were wrong, and are corrected in the plan.** The
      "227 user-document timeline rows" is 48 (the 227 was counted loosely); and this host has ZERO
      4625 failed logons, so "every 4625 failed logon survives" is proven by
      `EventVolumeAndAppStateNoiseTests.Failed_logons_are_never_stacked`, NOT by this sweep. A sweep
      cannot verify a constraint against data the host does not contain, and reading it as if it could
      is exactly the failure mode the Real-Host Verification Gate exists to stop.
- [!] **Defect found while verifying, NOT caused by this work:** `full-forensic-sweep` runs both
      `windows.eventlogs` and `windows.eventlogs.lab`, and each emits the same facts — 533 + 533
      `Logon Events`, 124 + 124 `Process Execution`. The 2026-09-05 baseline has it identically
      (1,657 + 1,657 and 440 + 440), so it predates steps 8-11. It doubles every event-log row in the
      report. The fix belongs to the template/registry, not to this pass.
- [x] Suite green before and after: 2,341 → 2,369 (28 new tests in
      `tests/ForenSight.Tests/Functional/EventVolumeAndAppStateNoiseTests.cs`).

---

## report-fixes — six defects found by reading the report, verified 6 Sep

`full-forensic-sweep --lab` → `vm-results/windows/verify/full-forensic-sweep-20260906T002414Z`.
**25,697 facts / 9,277 visible rows**, against 26,087 / 9,924 on the sweep two hours earlier
(kept as `vm-results/windows/baseline-20260905T225315Z`). All six were invisible to a green suite
and visible on the first real report an operator read.

- [x] **Event-log tier duplication.** Every event-log sub-artifact is now single-tier. Logon Events
      533 + 533 → 547 from `windows.eventlogs.lab` alone; RDP Sessions, Service Installs and Device
      Events likewise. `windows.eventlogs` is skipped and says so in the footprint. Deliberately NOT a
      blanket "Lab supersedes Live" rule: `windows.artifacts` and `windows.artifacts.lab` are DISJOINT
      on this host (Prefetch/Amcache/Shimcache vs. the $MFT walks), so a blanket rule would have
      silently dropped twelve artifacts. `SupersededBy` is declared per module, from measurement.
- [x] **OpenSSH virtual accounts (plan §7 step 12).** Logon Events 528 → **10 visible, every one of
      them `Priyanshu`**. All 522 `sshd_<pid>` rows classified, carrying the decoded account kind.
      Tightened past what §7.3 proposed: the name-based branch now fires ONLY when the record carries
      no SID, so an attacker who creates a real local account named `sshd_666` cannot name themselves
      into the hidden set — their S-1-5-21-* SID wins.
- [x] **Phone false positives.** 109 → 59 hits. Every dotted build version (40), every Windows Update
      log id range and GUID fragment (9) and the one match spanning a newline are gone. All 28
      international hits and the seeded `9876543210` survive untouched.
- [x] **Temporal-clustering break.** The File Activity Timeline now dates its rows from
      `si_modified_utc` (1,799 rows) instead of `si_created_utc`, and the break names the column it
      measured. A long gap can still appear — a file shipped in the OS image was genuinely last
      modified at build time — but it now reads "432 days gap in modified" instead of the false
      "no recorded activity for 431 days" on a machine one month old.
- [x] **Single-fact sub-artifacts.** 9 of them in this sweep (Machine Posture, FDE Volume State,
      Hardware Footprint, RAM Capture Manifest, Saved Wi-Fi Networks, OS Install Info, Recently
      Logged-On Users, Dark-Web Apps, Duplicate MAC Address). Every one rendered with NO columns
      before, because with a single row every column is constant and the §4C prune ate all of them.
- [x] **File-type filter facet.** 82 types on the deleted-record walk (`.exe` 894, `.xml` 809,
      `.json` 632), 229 on the timeline, 47 on the journal.
- [!] **Left open, and it is a decision rather than a bug:** 30 of the 59 surviving phone hits are
      bare unseparated 10-digit runs that are really HRESULTs and 32-bit integers out of Defender and
      telemetry logs (`2147519003`, `2684354572`). They CANNOT be separated by shape — `2147519003`
      parses as NANP area code 214 (Dallas), exchange 751, a structurally valid number — and every one
      of the 30 falls in the 2.09e9-4.25e9 band that NANP area codes 209-429 also occupy. Requiring a
      leading 6-9 (Indian mobile ranges, and the higher NANP area codes) kills all 30 and keeps the
      seeded `9876543210`, at the cost of US numbers in area codes 200-599 written with NO separator
      at all. Awaiting an operator decision; it is one character either way.
- [x] Suite green: 2,341 → 2,397 (28 new tests in `PhoneGroupingAndPrincipalTests`, every literal
      taken from this host's own report).

---

## noise-12to18 — system-noise filtering steps 12-18, verified 6 Sep

`full-forensic-sweep --lab` → `vm-results/windows/verify/full-forensic-sweep-20260906T011724Z`.
**24,566 facts / 6,091 visible rows**, against 25,697 / 9,277 on the sweep before it (kept as
`vm-results/windows/baseline-20260906T002414Z`). Across the whole Windows programme the report an
examiner reads has gone **22,376 → 6,091 visible rows** while `facts.json` still carries 24,566.

| Artifact | Before (visible) | After (visible) |
|---|---:|---:|
| File Activity Timeline | 1,982 | **1,146** |
| NTFS `$UsnJrnl` | 1,862 | **769** |
| Persistence (Live Snapshot) | 587 | **10** |
| Shimcache | 427 | **254** |
| Amcache | 410 | **163** |
| Scheduled Tasks | 238 | **12** |
| NTFS `$MFT` (Deleted) | 28 | **13** |

- [x] **Every projected figure landed on the real host.** New noise classes: `stock-service-binary`
      577, `stock-scheduled-task` 226, on top of the existing five.
- [x] **THE SURVIVAL GATE — nothing that matters was eaten.** The 10 Persistence rows still visible
      are exactly the ones that should be: BOTH seeded `C:\Users\Public\svchost-update.exe` rows, the
      seeded `AppData\Local\Temp\svchost-helper.exe`, the three Defender platform binaries, VMware
      Tools, OneDrive, Edge and SecurityHealthSystray. The 12 visible Scheduled Tasks include both
      seeded tasks (`\ForenSightSeedLogon`, `\ForenSightSeedTask`) and the four Defender tasks.
      `evidence2` 103 visible facts, `kyc-pack` 62, crypto wallet 113, qBittorrent 22, Tor 4,004.
- [x] **User documents: 48 timeline paths before, 48 after, none lost.** 45 visible; the 3 classified
      are `Users\Default\Documents\My {Music,Pictures,Videos}` — the OS profile TEMPLATE that is
      copied to stamp out a new account and that nobody logs into. All 10 `$UsnJrnl` and all 3
      `$MFT (Deleted)` user-document rows stay visible.
- [x] **Phone hits 59 → 36, and all six distinct values are real:** `+91 98765 43210`,
      `+91 91234 56780`, `+91 70123 45678`, `+1 (415) 555-0142`, `+1 415 555-0142`, `9876543210`.
      Every 32-bit integer and HRESULT is gone. PII Hit 517 → 494.
- [!] **Two of the plan's own proposals were WRONG and were corrected before being built**, which is
      the reason the premise checks existed:
      - Step 13 would have hidden 577 Persistence rows on `binary_path_outside_system_dirs == False`
        alone. That field only tests the WHOLE `\Windows` / `\Program Files` trees, so a service
        registered at `C:\Windows\Temp\evil.exe` reads `False` and would have been hidden with no
        further check. Now ANDed with `AuthenticodeVerifier.LooksUserWritable` — the same location
        test the masquerading signal already uses, not a second one invented for this.
      - Step 14's `\Microsoft\` task check was a plain `StartsWith`, so `\Microsoft\Windows \Defender\evil`
        (trailing space) and `\Microsoft\Windows\Defender\..\evil` both satisfied it. Now every path
        segment is verified individually. Naive-prefix and segment-verified counts are identical (231),
        so tightening it rejected nothing genuine.
- [!] **Three proposals were DECLINED rather than built**, each after being tested against real data:
      `.mof` (the WMI-persistence vector `MetadataNoiseRules`' own comment already refuses to treat as
      noise) and `.dat` (the `wallet.dat` extension — hard-excluding it under AppData would make a
      cryptocurrency wallet permanently invisible); and two drafts of a bare-language-code regex,
      `[a-z]{2,3}` which matched the registry hives `SAM`/`BBI` and `[a-z]{2}` which matched the word
      `go`. Replaced with a closed set of the 13 codes actually measured.
- [!] **STILL OPEN — a parser defect, not noise.** 194 of Shimcache's rows carry a raw tab-separated
      byte blob in `path` instead of a resolved path (an MSIX package-identity AppCompatCache record
      shape `ShimcacheParser` does not decode). Deliberately NOT classified as noise: hiding it would
      bury a decoding bug. Needs its own investigation.
- [x] Suite green: 2,397 → **2,502**.

## w8 — pagefile.sys / hiberfil.sys / swapfile.sys, Gateway #15 amendment, verified 8 Sep

Live tier (`windows.artifacts`, metadata only) and Lab tier (`windows.artifacts.lab
--recover-memory-swap-files`, raw export) both run through `verify-windows-module.sh` against the
real host. Three full verification rounds: initial build, after six code-review findings, after six
security-audit findings.

- [x] **All three files present and reconciled EXACTLY against the OS's own reporting**, read off the
      raw `$MFT` with no file-API open (all three are locked while Windows runs — `Copy-Item` on them
      fails `Access is denied` even elevated, which is why the raw reader exists).

      | File | `Get-ChildItem` truth | fact `size_bytes` |
      |---|---|---|
      | `pagefile.sys` | 1,476,395,008 | 1,476,395,008 |
      | `hiberfil.sys` | 1,715,789,824 | 1,715,789,824 |
      | `swapfile.sys` | 16,777,216 | 16,777,216 |

      Creation and modification timestamps match to the second on all three.
- [x] **The export is real data, not zeros — this is the check that actually proves the reader.**
      Matching hashes alone would not: they would agree just as happily on 1.6 GB of zeros, which is
      the `$UsnJrnl` sparse-run failure this repo already shipped once. `hiberfil.sys` begins with the
      `RSTR` hibernation signature and carries ~3,600/4,096 non-zero bytes at both sampled offsets;
      `pagefile.sys` ~3,000/4,096 at every offset past the first page. The sparse/boot-sector bug class
      did NOT recur.
- [x] **All three exported SHA-256 values reconcile against an independent `Get-FileHash` on the VM**,
      in every round. No `.partial` file anywhere under `--output` — the partial-file guarantee holds
      on the real host, not just in tests.
- [x] `swapfile.sys` is all zeros at every sampled offset. Recorded as **consistent but UNPROVEN**:
      16 MB preallocated and untouched is expected on an idle VM with no suspended UWP apps, and the
      identical code path returned real data for the other two files, but "genuinely empty" cannot be
      distinguished from "silently returned zeros" for this one file on this host.
- [!] **Two real-host findings corrected the build before it shipped, neither visible to a green suite:**
      - `PagingFiles` holds the literal placeholder `?:\pagefile.sys` — Windows' system-managed
        notation, and the DEFAULT on a stock install. A naive drive-letter parse yields `?`.
      - `HKLM\SYSTEM\CurrentControlSet\Control\Power\HibernateEnabled` **does not exist** on this host,
        while `powercfg /a` reports Hibernate and Fast Startup available and a 1.7 GB `hiberfil.sys`
        is present. Reading absent as "disabled" fires a false anomaly on a normal machine. Tri-stated
        to "not confirmed". The inverse then bit the relevance field: keyed off `HibernateEnabled ==
        true`, the Live tier's single most important sentence was silently omitted on this exact host.
        Re-keyed to file presence and confirmed firing in live output.
- [!] **`Win32_PageFileSetting` returns EMPTY on this host** — a system-managed pagefile has no setting
      instance. `Win32_PageFileUsage` is the class that reports it (`C:\pagefile.sys`, 1408 MB). The
      amendment's §8.4 step 1 named the wrong class; a verifier following it would have read the empty
      class and wrongly failed a correct collector. Doc corrected.
- [!] **NOT REPRODUCIBLE — measured across three consecutive runs, no reboot.** `pagefile.sys` hashed
      differently every run (`9e4b304e…` → `f978f8d7…` → `b310061f…`). `hiberfil.sys` was byte-stable
      across two runs and then **changed on the third** (`8a3548fe…` → `15328fca…`) — Fast Startup is
      enabled on this host and rewrites the hibernation image. `swapfile.sys` stable, but only because
      it is unused. A differing hash across two acquisitions is expected live-acquisition behavior,
      not evidence of tampering, and the disclosure now covers all three rather than the pagefile alone.
- [!] **The exported pagefile is an IOC false-positive minefield.** A 32 MB slice at ~45% into the
      export yields strings that read exactly like C2 infrastructure — `45.93.20.61:5466/api/`,
      `safa-hospital.com/wp-includes/file.exe`, `spoofer.sytes.net`,
      `lbandugzcfg.deepinspectionsystem.online/x11`. They are **Windows Defender signature definitions
      paged into memory**: the same slice carries 322 AV-engine markers (`mpengine`, `MpAsDesc`,
      `mpasdesc.dll`, `mpevmsg.dll`) and Microsoft's threat taxonomy (`Backdoor:Win64/CobaltStrikeLoader
      .CT!dha`, `Behavior:Win32/Dexphot.F`, `Backdoor:Win64/Bedep.B`). Defender's database contains
      malicious URLs by design. Any keyword/YARA/IOC sweep over an exported pagefile will match the
      VICTIM's own antivirus definitions and report them as findings. **We are not hitting this today**
      — PII Hit stayed at 10 across both Lab runs despite 3.2 GB exported, so analyzers do not scan
      `--output` — but it is now a disclosed ceiling.
- [x] **What Lab mode actually recovers**, from the same 32 MB slice (84,770 UTF-16 strings): user
      profile paths for both accounts including Desktop and Downloads (`C:\Users\Priyanshu\Downloa…`,
      `C:\Users\evidence2\Desktop\n…`), and executables referenced in paged memory — `cmd.exe`,
      `sshd.exe`, `svchost.exe`, `shell.exe`, `fqoofhrio.exe`. Process and path evidence that exists
      nowhere on disk.
- [x] **`hiberfil.sys` is exported still Xpress-Huffman compressed.** `Lznt1.cs` does not implement
      that algorithm; in-process decompression is deferred, not attempted, and the fact names
      `hibr2bin` / Volatility3 `windows.hibernation` / MemProcFS as the downstream path.
- [x] Twelve defects were found and fixed by review and audit on top of the two real-host findings —
      six correctness (partial file on cancel, `$MFT`-index failure reported as absence, no post-copy
      length assertion, relevance field never firing, `bootDrive` = scanned drive, missing tests) and
      six security (no same-volume disclosure on a 3.2 GB write to the seized volume, exported bytes
      carrying no record of the registry-resolved source path, `EvaluateVolumeMatch` failing open,
      swallowed `.partial` cleanup failure, unvalidated drive-letter character, untested write path).
- [x] Suite green: 2,672 → **2,682**.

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

## 2026-10-07 — W-USB: USB Device History rebuilt (docs/PLAN-USB-DEVICE-HISTORY.md §4.1, §7 steps 1-4)

- [x] Code + synthetic-fixture tests: `UsbRegistryCollector` (I/O), `UsbDeviceCorrelator` (one row per ContainerID group),
  `UsbEventSources` (1006 / Kernel-PnP / setupapi / VBR / MountedDevices decoders). `UsbDeviceHistoryTests` (14) cover
  USBSTOR stick, UAS SSD (SCSI-only), MTP phone, hub, root hub, internal webcam, composite, serial-less stick, wiped-Enum
  event-only devices, examiner media. Times are ISO-8601 UTC (`2025-06-01T09:00:00Z`).
- [!] **Real-host gate NOT run.** The Windows VM is VMware-encrypted: `vmrun start` fails with "A password is required",
  so it could not be powered on from this session (it was off; only the Ubuntu VM was running). No real-host counts exist.
  Still unverified: (1) the real `Properties\{83da6326...}\0064-0067` key layout (the reader accepts the value in the key or a
  `00000000` child), (2) the real 1006 EventData field names (`ParentId`, `SerialNumber`, `Capacity`, `PartitionTableBytes`,
  `Vbr0..3`), (3) a UAS device on real hardware, (4) the operator's laptop. Expected on the VM: USBSTOR absent, so zero
  device rows unless virtual USB devices exist; footprint must show the exclusion counts and MountedDevices attach/drop line.
  Run: `tools/vm-seed/verify-windows-module.sh windows.artifacts` once the VM is up, with a stick passed through.

### 2026-10-07 (later) — W-USB real-host gate on the operator's Windows laptop
- Ran `forensight.exe scan --module crossplatform.osmetrics` (USB Device History now lives in OS Artifacts on every OS, not windows.artifacts). 12 rows: the real UAS Samsung PSSD T7 (serial S6XPNS0T722830R after stripping Windows' `MSFT30` prefix, 8 connections, E:) and Seagate One Touch (00000000NACN0L5W, 2 connections), plus 10 device-only rows rebuilt from MountedDevices USBSTOR paths whose Enum keys no longer exist.
- Real-data fixes: 1006 `PartitionTable` is a DRIVE_LAYOUT_INFORMATION_EX (GPT partition id at entry+48) not a raw MBR/GPT sector; `PartitionTableBytes` is only a count; this Windows build has no Vbr fields, so volume_serial/filesystem need EMDMgmt or a Vbr-bearing build; revision comes from the USB HardwareID `REV_0100`; ids are `0x04E8` style.
- Timing: USB sub-artifact ~1 s when run inside OS Artifacts (hives come from the shared parse cache). The ~50 s seen earlier was the EZ Registry `ParseHive` of SOFTWARE (raw read 1.1 s, parse 51.6 s), now paid once by the OS Artifacts module itself, whole module 26 s.

### 2026-10-07 (evening) — W-USB review fixes, re-verified on the laptop (case USB-WIN-9)
- Correlator fixes: a shared serial never merges devices whose ContainerIDs differ; an MBR/GPT partition id claimed by two devices is attributed to neither (counted in the footprint); the VolumeInfoCache drive-letter label join is removed; `STORAGE#RemovableMedia#<ParentIdPrefix>&RM` mappings now match via the USBSTOR ParentIdPrefix; revision is BCD (`REV_1000` -> 10.00); the setupapi first-install time is converted to ISO UTC; `device_type` column dropped on every OS.
- Result: still 12 rows. Only the T7 and Seagate carry VID/PID, times and capacity. The 10 device-only rows have no USB/USBSTOR Enum key, no DeviceMigration entry, and no Kernel-PnP or Partition/Diagnostic record (both logs start 2025-12-02), so MountedDevices (name, serial, volume GUID) is all that survives. Their old drive letters were reassigned, so mount_point is empty.
- Tried and rejected: the Portable Devices key last-write as last_connected. Both candidate rows returned the identical second (2025-02-13T03:13:07Z), a bulk OS rewrite, not a plug-in.

### 2026-10-18 — Real Windows laptop: cross-OS suite + correlation P1 and speed work on real data (session 5)

Operator's real laptop (not the VM), elevated over SSH (`172.20.10.3` this time; the Mac took `.2`). Nothing seeded. Merged `main` @ `10e2d3d`.

- **Cross-OS suite** (CI filter, portable SDK 8.0.426 under `D:\fs-ci`, `git archive` source): 4,746 passed, 3 failed, 2 skipped, 14 m 24 s. All 3 failures are wall-clock budget tests (`LinuxUsbHistoryTests.Gzip_bomb_without_newlines…`, `SqliteDeletedRecordsDecoderTests.Freelist_leaf_with_a_flooded_cell_pointer…`, `AppleBookmarkItemsBudgetTests.Shared_array_archive_is_cut_off…`) and pass 3/3 when run alone. Skips: correlation replay (no captures) and the Spotlight real-host probe. **No Windows-only failures.**
- **Build note:** `-c Release` publish is refused by the Gateway #8 release guard (dev trust anchor), as designed. Timed with `-c Debug -p:Optimize=true`; only `ForenSight.Gui/Program.cs` has a `#if DEBUG`.
- **Scan:** `scan -m all -t C:\ --lab`, binary + dev LAB licence (bound to D:) + sidecar on D:. **300.6 s wall**, 118,672 collected → 40,596 output facts, 470 keyword/PII findings. Timing table in `reports/lab-timing-3/TIMING.md`. Fact read-back 1.9 s (~16 µs/fact vs ~106 µs on the pre-speed-work Mac baseline). Keyword Hits 57.8 s is the analysis tail (PII pass ~27 s, YARA ~27 s of which ~16 s is fixed binary-hash + 5,069-rule compile). Correlation ~1.7 s (~14 µs/fact).
- **Correlation on real data:** 0 Critical, 0 High. 2 `COR-CHAIN-01` linked chains (Medium), 1 Unlinked (Low, 324 signals), 610 Activity Day rows, 1 Coverage row (77 projected / 71 not-an-act / 29 deferred W2). **Both chains are false positives** (firefox.exe; DriverStore `igoswserver.exe`): the links are real (BAM/Process Snapshot → Run key / Scheduled Task → JumpList name the same file), but the only red flag is a Medium `pii:IpAddress` from the Amcache **`file_version`** field (`155.0.1.231`, `100.1.7.7`), which `PiiPatterns`' version-quad heuristic accepts because an octet is ≥ 100. 20 such hits. Also 20 Medium `pii:Phone` from File Activity Timeline `record_number_range`. Both are keyword-analyzer fixes, queued as P2 batch 0.
- **Code-only field names:** Recycle Bin `deletion_time_utc` / `user_sid` / `original_path` 12/12 ✅. Browser Downloads `target_path` 5/6, `start_utc` 5/6, `source_url` 6/6 ✅. Interactive Sessions `user_account` 379/379 and `data_Address` present ✅ (shares the RDP projection). USB Device History: 12 rows, but **`volume_serial` is empty on 12/12** (no Vbr fields on this build) and connect times exist on only 2/12, so the removable-media playbooks need a fallback join. Log Tampering, Task Events and RDP Sessions: 0 rows on this host (no clears, no RDP, TaskScheduler Operational off), so they stay VM-sweep items.
- **Correlation footprint lines** present: counts, noise handling, coverage, listing caps, hub rule (21), command-scan truncation/timeouts (159 texts, 99 head+tail, 0 timeouts), reference time and quiet hours. **No sidecar disclosure line**, because `sidecar/encryption/` is absent, so nothing is written. A "built-in names only" line is queued for P2.
- **Cleanup:** `D:\fs-ci` deleted (SDK, source, binary, licence, sidecar copy, output) and 17 test temp dirs removed from `%TEMP%`. T7 (`E:`) only read. Output kept on the Mac at `reports/lab-timing-3/LAPTOP-T3/`.

### 2026-10-19 to 2026-10-21 — Correlation P2 two-host sweep (sessions 10b and 11)

Seeded with `tools/vm-seed/seed-windows-p2.ps1` on the snapshotted VM (`172.16.247.130`); the operator's real laptop (`172.20.10.3`) is the unseeded baseline. Binary `-c Debug` self-contained, licences minted per host from `license request` on the Mac.

- **Laptop baseline (unseeded, 2026-10-20):** 25,786 facts, 0 Medium/High correlated findings, 1 Low Unlinked (295 signals). Prefetch `executable_path` + `volume_serial` filled 489/489, every serial matches its volume. USB `volume_serial` empty 12/12. Output `reports/p2-sweep/LAPTOP/`.
- **VM run 1 (2026-10-19, `--lab --no-carve`):** 13 playbooks fired. Three product bugs found:
  1. PWGUESS: an admin's network logon survives only as a merged Logon Events row headed by **4672**, so the 4624 success step never matched. Fix: a projection's event-id filter also accepts a row whose `session_events` lists the id (`CorrelationEngine.InSession`).
  2. ANON: one tor.exe act gave 3 findings (BAM/Priyanshu, Prefetch/no account, Process Snapshot/NETWORK SERVICE), and one title showed `\Device\HarddiskVolume3\…`. Fix: built-in service accounts fold like a missing account; in dedup a named account outranks an account-less twin; `\Device\HarddiskVolumeN` is stripped from titles and step process fields.
  3. SVCUSER missed SeedUserSvc. **Seed bug, not product:** the seed ran `updsvc.exe` at 21:10:34 and installed the service (7045) at 21:10:57, and the playbook is ordered. The seed now runs the binary after `sc create`.
  Tests: `CorrelationP2SweepFixTests` (8). Full suite 5,488 passed / 2 failed / 1 skipped; both failures (`LiveScanTailFollowTests`, `LinuxUsbHistoryTests.Gzip_bomb…`) are wall-clock tests and pass 4/4 alone.
- **REMOTERUN (2026-10-21):** `sdl-freerdp` as p2-admin from 172.16.247.1 → 4624 type 10, LSM 21/23/24. The helper ran inside the RDP session via an Interactive-principal scheduled task (parent `svchost.exe`, not explorer), then `logoff 2` signed it out. The VM had rebooted since seeding, so the tor.exe listener and the C2 beacon were restarted with `Win32_Process.Create` before the sweep.
- **VM run 2 (2026-10-21, fixed binary, `--lab --no-carve --sidecar C:\forensight\sidecar`):** 206,135 collected; ~28 min incl. 6 GB RAM capture; SHA256SUMS verified on the Mac. **15/17 playbooks fire:** ACCTABUSE (High), C2ORIGIN (High), FLAGIN (High), FLAGOPEN x2, COVER x2, DLDEL, DLRUN, DROPPER, ENCHIDE, PWGUESS, REMOTERUN, SVCUSER x2 (Seed User Service + SeedOutsideSvc), TASKUSER, ANON (**one** finding, clean path, account Priyanshu); plus 3 chains, 3 signal groups, 1 Unlinked (598). Output `reports/p2-sweep/VM-run2/`.
  - **RAT: seed blocked by Defender** (the AnyDesk stand-in was quarantined; adding Defender exclusions is out of bounds). Not a product result. Follow-up idea: Defender detection events 1116/1117 as a correlation signal.
  - DROPPER fired despite the quarantine: the download and run records outlived the binary.
  - Cosmetic, open: the large seed-session chain is titled after `SQLITE3.EXE` (the seeding tool, earliest Prefetch time) rather than the payload.
- **USBOUT / USBRUN: not tested, no flash stick.** Negative check only, on the laptop with the Samsung T7 SSD (`E:`, BusType USB, DriveType 3 Fixed): 4096-byte CSV on E: and in Documents, `E:\p2-usb-test\p2-portable.exe` run once, three Recent LNKs, `usb-device-focus` scan (7,604 facts). Both rules "evaluated, no match", as designed for a Fixed drive. The join keys are present: Prefetch `volume_serial` 6A7DF28B equals the LNK `volume_serial_number` for the same E: files, and LNK `drive_type` is `Fixed`. A positive run still needs a real removable stick. Output `reports/p2-sweep/LAPTOP-USB/`.
- **Cleanup:** VM snapshot restored by the operator (vmrun cannot: the VM is encrypted). Laptop: `D:\fs-p2`, `E:\p2-usb-test`, `Documents\p2-client-list.csv`, the three `p2-*.lnk` and `P2-PORTABLE.EXE-*.pf` deleted. Left behind, not removable by hand: one Amcache InventoryApplicationFile entry for `p2-portable.exe`.
