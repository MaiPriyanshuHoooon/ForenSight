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
