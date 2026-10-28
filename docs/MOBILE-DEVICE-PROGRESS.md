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

### Run 2 — pending
