# Phone triage — real-device verification log (Real-Host Verification Gate)

Gateways #26 (Android) and #27 (iPhone). Every phone collector stays **UNVERIFIED ON HARDWARE** until
this log shows it reached real data on real phones: ≥2 Android makers and 1 iPhone, seeded with known
messages and calls, with counts compared against the phone itself.

Host: MacBook Air (Apple Silicon), macOS. Tools from Homebrew on PATH (the CLI records which file ran):
libimobiledevice 1.4.0_2, ideviceinstaller 1.2.0_1, libplist 2.8.0, libusbmuxd 2.1.1_1,
libimobiledevice-glue 1.3.3, adb 37.0.1. Case output on an external SSD (`/Volumes/exFAT`, exFAT).

## iPhone 15 Pro, iOS 26.3.1 (UDID 00008130-000275E6340A001C)

Conditions: already paired with this Mac; no owner backup password; **airplane mode OFF** (the Mac's
internet came through this iPhone's hotspot), so a message or call arriving during a run can move a
count by one or two. About 30 GB used on the phone.

### Run 1 — 2026-10-28 21:35–21:57 IST, case 2026-CF-0101, USB 2 (480 Mb/s), commit `f03ca45`

Total 22 min 14 s (`real 1334 s`). **Failed; nothing from the backup was parsed.**

| Step | Result |
|---|---|
| `forensight devices` | ✅ iPhone 15 Pro · iOS 26.3.1 · "Ready, trusted"; no Trust prompt |
| Identity (lockdown) | ✅ 1 Device fact |
| WillEncrypt | ✅ real phone answers **empty, exit 0** (key unset), read as "no password" — the case the round-2 rule had to allow |
| Temporary password on | ✅ the phone asked for its passcode once; entered by the operator |
| Encrypted backup | ❌ exit 255 after ~17 min, ~28 GB of real data (202,344 files) in `Snapshot/`, `SnapshotState = uploading`, no `Manifest.db`. Stopped in the middle of a 12.1 GB file |
| `encryption off` | ❌ failed once at the same moment → **temporary password left on the phone**; removed by hand minutes later (`WillEncrypt` then `false`, previously unset) |
| Crash reports | ❌ exit 255 at the same moment |
| App list | ❌ `ideviceinstaller 1.2.0` no longer accepts `-l` (now `list`); by hand, `list --user` lists 75 user apps |

Diagnosis: backup, cleanup and crash reports failing together, with the phone answering again a minute
later, points to the phone briefly dropping off USB (cause not confirmed; the Mac's unified log has no
usbmuxd entry for it). The backup's own reason was lost because `idevicebackup2` writes errors to stdout.

Bugs found and fixed (`aa647f9`, each with a regression test):
1. `ideviceinstaller list --user`, falling back to `-l` for 1.1.x.
2. `encryption off` retried for up to 3 min; a brief USB drop must not leave the password set.
3. A failed backup discloses `idevicebackup2`'s last stdout lines.
4. Invisible format characters stripped from app labels (`U+200E` before "WhatsApp" on this phone).
5. (`1555c21`) In-process tests found the real iPhone once real tools were on PATH; PATH fallback is
   now off inside the test assembly.

Field notes:
- **exFAT cluster size:** 202,520 small backup files took **44 GB on disk for 24 GB of data**, with
  128 KB clusters. A phone case drive should use smaller clusters, or APFS/NTFS.
- **exFAT has no Unix permissions:** the temporary password file shows `rwx------` but is not truly
  0600. macOS also writes `._*` AppleDouble files beside every file in the case folder.
- **Throughput:** about 1.6 GB/min average over USB 2, which is close to the USB 2 ceiling. A USB 3
  cable is the next variable.

### Runs 2–4 — 2026-10-28/29, cases 2026-CF-0102 to 0104

- **Run 2:** cancelled by the operator to change cables (SIGINT). Cancelling ran the cleanup:
  `encryption off` succeeded and the password was not left on the phone. Apps and crash reports were
  still collected (320 facts), which confirms the `list --user` fix on hardware.
- **Runs 3 and 4:** the backup failed within 1 s of `encryption on` with `Could not perform backup
  protocol version exchange, error code -1`. The new stdout capture showed the reason. Cause: the phone
  was still showing its passcode prompt. A replug did not help. Fixed in `29948ff`, which retries a
  refused start for up to 3 min. Cleanup succeeded both times.
- **Cable test:** a USB 3 cable through the operator's USB-C adapter still linked the iPhone at
  480 Mb/s and pulled the SSD down to 480 Mb/s too. Run 5 therefore used the original cable for the
  phone and the USB 3 cable for the SSD (10 Gb/s).

### Run 5 — 2026-10-29 00:08–00:56 IST, case 2026-CF-0105, USB 2, commit `29948ff` — ✅ COMPLETE

| Stage | Time |
|---|---|
| Identity + app list | 10 s |
| Encrypted backup: 45 GB real data (≈76 GB on the exFAT SSD), complete, `Manifest.db` written | 36 min 15 s (avg 21 MB/s ≈ 1.25 GB/min; peak ≈ 43 MB/s on large files = USB 2 ceiling) |
| Decrypt + parse sms.db, CallHistory, AddressBook, Safari | **8 s** |
| `encryption off` (first try) + crash reports | 7 s |
| Analysis + report.html | seconds |
| SHA256SUMS.txt over 246,146 files | ≈ 11 min (sequential), now parallel (`c8d6c81`, 2.6× measured on this backup) |
| **Total** | **47 min 18 s** |

Counts: Messages 1,327 · Call Log 2,009 · Contacts 362 · Browsing History 235 (after grouping) ·
Installed Applications 75 · Crash Logs 244 · Device 1. 546 message/call rows named from the phone's
address book.

**Operator check against the phone (2026-10-29): MATCH.** Checked items:
- the 5 latest calls: time, direction, contact, duration, and a WhatsApp call;
- the 5 latest SMS: time and text;
- 2 Safari entries.

Found and fixed:
- WhatsApp and Instagram calls carried an Apple Team ID prefix (`UKFA9XBX6K.net.whatsapp.WhatsApp`).
  Fixed in `2d04a48` and `406b01e`.

Open questions from run 5:
- All 1,327 messages are SMS (0 iMessage, 0 attachments), and the oldest is 2026-01-11, while calls go
  back to 2024-04-13. **Resolved 2026-10-29:** the operator has never sent an iMessage, so the two empty
  iMessage chats are correct. Spot check: the operator's Swiggy chat (latest 2026-10-28 20:38:18 IST,
  record 7017, SMS sender ID `SWIGGY-S`) is in `sms.db` and in the scan. iMessage rows are covered by
  the synthetic fixture (including `attributedBody`-only text) but **not yet seen on hardware**.
  Still open: the "Keep Messages" setting, which may explain the 2026-01-11 floor.
- Phone storage: `TotalDataAvailable` (89 GB) includes purgeable space; `AmountDataAvailable` is 3.2 GB.
  The 45 GB backup is complete: app binaries, iOS and system data, and iCloud-only photos are not part
  of any local backup.

Kept: the case folder 2026-CF-0105 (including the encrypted backup and its temporary password file)
stays on `/Volumes/exFAT` as the operator's reference backup for later phases.

## Samsung Galaxy M21 (SM-M215F), Android 12 / SDK 31, patch 2023-12-01 — 2026-10-30

Conditions: USB debugging on; airplane mode OFF (disclosed as a warning); Bluetooth OFF; bootloader locked.
Cases 2026-CF-0106 to 0109 on the SSD. A scan takes about 40 s.

**Field trap: "Always allow".** If Allow is tapped without the tick, the approval lasts one adb server.
ForenSight stops adb after every command, so the scan after `devices` was refused as unauthorized (0106).
The "not ready" message now says to tick the box (`1dfc5d2`).

Before a scan, also turn on Developer options → Stay awake, or set a long screen timeout. The Collector app is a
foreground app, and a locked screen can pause it. A cut stream keeps what was streamed and falls back to ADB.
None of the four runs hit this.

Counts, scan vs the phone's own providers and dumpsys (counts only):

| Artifact | Phone | Scan | Source |
|---|---|---|---|
| SMS | 273 | 273 ✅ | app |
| MMS | 0 | 0 ✅ | app |
| Call Log | 2,000 | 2,000 ✅ | app (Samsung keeps 2,000) |
| Contacts | 322 distinct contact ids in Data (Contacts table view: 319) | 322 ✅ | app |
| Calendar events | 5 | 5 ✅ | app |
| Media | 990 images + 225 videos | 1,215 ✅ | app |
| User apps | 53 (`pm list -3`) | 53 ✅ + 22 launchable preinstalled; 336 of 411 removed by the noise rule | app |
| Accounts | 10 (dumpsys) | 4 ❌ → 10 ✅ | dumpsys (`048067b`) |
| Paired Bluetooth | 10 (dumpsys) | 0 ❌ → 10 ✅ | dumpsys (`048067b`, `a00c98e`) |
| Takeover access | 0 accessibility services, 4 listeners (all system), 1 admin (system Knox Guard), no owner | same ✅ | settings + dumpsys device_policy |
| Device | 21 of 21 fields filled; bootloader locked; no root indicators | ✅ | getprop + app |

Bugs found and fixed (each has a regression test):
1. With Bluetooth off, the app's bonded list is empty. Since Android 8, an app sees only the accounts visible to it.
   dumpsys is now read too, and wins when it lists more.
2. Samsung appends the profiles to the device name, including raw service UUIDs. They are now a `profiles` field.
3. Account types `www.instagram.com`, `com.truecaller.account`, `digilocker` and `com.google.android.apps.tachyon` are now named.
4. The unauthorized message now asks for the "Always allow" tick.

Not a bug: only 18 rows were named by the address-book step. The call log already carried a cached name on 1,020
of the 2,000 calls, and 5 of 5 matchable SMS were named; the rest are bank and sender ids.

Still unverified: a phone WITH a device or profile owner; MMS with parts; any other maker or Android version.
Report (0109): 0 JS errors, 0 untipped names/numbers, Flow = Ego, drawers and full screen work.
The network drag check flaked once in 4 runs (timing in the checker).

Bugreport for Phase 5: `/Volumes/exFAT/forensight-phone-runs/android-bugreport-2026-10-30/` (26 MB zip,
SHA-256 in `SHA256SUMS.txt`, 64 tombstone files, ANR traces).

### Syslogs module (`mobile.android.syslogs`) — 2026-10-31, case 2026-CF-0112 — ✅ VERIFIED on this one phone

Live `adb bugreport` plus `logcat -d` on the same Galaxy M21 (SM-M215F), Android 12. Counts only.

| Item | Result |
|---|---|
| Total run | 185 s (the bugreport itself about 2.5 min); parse 1.1 s |
| Bugreport zip | 25.1 MB, found by name pattern (`dumpstate-<date>.zip`); 9 wanted sections found |
| Raw logcat | 280,581 lines kept in `phone/syslogs/` |
| Long lines | 5 cut at 32,768 characters (disclosed) |
| Crash History | 34 |
| Permission Use | 274 |
| Trusted ADB Keys | 1 |
| Android Log Events | 21 |
| Logged Process Starts | 79 |
| Running Processes | 162 (46 with `name_truncated`) |
| Indicator matcher | 19 bundles loaded, 0 hits |

**Bug the gate caught (case 2026-CF-0111, first run):** Android Phone and Syslogs ran at the same time. Both ran `adb get-state` right after discovery's `adb kill-server`, got an empty answer, and each then ran `adb kill-server`, killing the other's server. Root cause: Android Phone declared no load, so ScanRunner's exclusive BulkOutput rule did not separate it from Syslogs. Fixed by `AndroidPhoneModule.LoadFor => BulkOutput`, a test that every phone module declares BulkOutput, and one retry of `get-state` before "not ready". In the same case Syslogs also saw "not ready" because the phone physically dropped off USB (macOS lost it too); the retry and the disclosure behaved correctly.

Not verified: other makers and Android versions; Windows time zones under invariant globalization (see HANDOFF).

## WhatsApp (iPhone) group summary round, 2026-11-04

- `WhatsApp Group Summary` now lists the roster as the phone last synced it (`ZWAGROUPMEMBER`: current members, admins, former members; `ZWAGROUPINFO`: created time and creator) for every group chat, and a summary per broadcast list (`chat_type` broadcast list, recipients). The notice total is `notice_count` (renamed from `record_count`). `ZWAGROUPMEMBERSCHANGE` is still not read.
- Real backup (aggregates only, run with `FS_WA=1`): see the round's report; groups over 1,100 people are capped and disclosed.
- Call merge: WhatsApp's own call row and the system log row merge only when direction class and counterpart agree; the system row's direction, counterpart, name and answered are carried as `system_*`; a group call never takes the system counterpart; disagreements stay two rows and are counted in the footprint.
- Row counts: the probe's WhatsApp message count (344,137) and the regen's Messages total (344,142) are different things. The regen total is WhatsApp (342,815) plus SMS (1,327) under one sub-artifact name, and the probe reads a later backup of the same phone (taken 2026-10-31) than the regen (2026-10-29); no rows are lost between them.

### Android Wi-Fi Networks (`mobile.android`, OS Artifacts) — 2026-11-10, UNVERIFIED ON HARDWARE
Fixtures are now derived from AOSP source, not invented. Checked on android.googlesource.com: `WifiConfiguration.toString` at tags android-10.0.0_r1 (frameworks/base), android-11.0.0_r1 (frameworks/base), android-12/13/14/15.0.0_r1 and main (`packages/modules/Wifi`); `WifiConfigManager.dump` markers ("WifiConfigManager - Configured networks Begin/End ----", identical in android-10 to 15 and main); `WifiShellCommand` list-networks printf (`%-12d %-32s %-4s`, main; the command exists from Android 11); `ScanResultUtil.dumpScanResults` (main and android-10) for the scan-results rows; `IpConfiguration.toString`, `WifiEnterpriseConfig.toString`, `SecurityParams.toString` (main). What the source taught: the configured section is delimited by the two markers; blocks have column-0 lines (`SecurityParams List:`, `Enterprise config:`, `IP assignment:`, `Proxy settings:`, `lastConnected:`); the line prefix is `* ` (current) or `- DSBLE `; noise flags are bare words; there is no creation time and no password (only `PSK/SAE: *`); `lastConnected` is the phone's local clock as `MM-dd HH:mm:ss.SSS` (Android 10-14) or an ISO local date-time (15+), so it is shown as local text, not UTC; list-networks prints `wpa2-psk`, `wpa3-sae`, `wpa2-enterprise`, `wpa3 enterprise [192-bit]`, `owe`, `wep`, `open`, `passpoint r1/r2|r3`, `wapi-*`, `dpp`, joined by `/` with `^` on auto-upgraded entries.
Security fix: only the Configured-networks section is parsed (a nearby access point's name can no longer forge a saved network); duplicate or missing markers read nothing and say so; when list-networks answered, dumpsys only enriches its rows and dumpsys-only networks are counted in the footprint, not emitted. Wi-Fi passwords are masked in every quoted phone text (the unrecognised-format sample and the adb non-zero-exit text).
Not confirmable from source: the exact list-networks wording on Android 11 to 13 (read from main only; the command's file at android-11/12/14 tags was not diffed line by line), vendor-modified dumps (Samsung, Xiaomi), and whether SELinux lets `shell` read `dumpsys wifi` on every build. Pending on the next real Android run: both outputs parse, the footprint counts per source match what the phone shows under Settings, and no owner-added network is dropped by the Passpoint/carrier/suggestion rule.
