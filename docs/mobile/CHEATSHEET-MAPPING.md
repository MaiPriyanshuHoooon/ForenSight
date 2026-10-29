# SANS FOR585 cheatsheet → ForenSight phone triage (reference, 2026-10-30)

Source: SANS FOR585 poster "The Most Relevant Evidence per Gigabyte" (v3.1, 2020 — iOS 13 / Android 10 era;
paths drift, so every row below is checked in a real backup or device before it is built). The operator
supplied it as the planning reference for later phases.

**How to read the poster for us.** Its iOS table has three columns: BFU, **Backup**, **Sysdiagnose**. Those
two columns are exactly our two iOS acquisition routes:

| Route | ForenSight status | Gateway |
|---|---|---|
| Encrypted iTunes-protocol backup (temporary password) | built, VERIFIED on one iPhone 15 Pro / iOS 26.3.1 | #27 |
| Crash reports via `idevicecrashreport -k` | built | #27 |
| Sysdiagnose (operator triggers it on the phone, pulled over the crash-report service) | **Phase 5** | #27 Phase 5 |
| Full file system (BFU/AFU extraction, checkm8, GrayKey, Cellebrite) | not reachable at triage | new gateway (lab import) |

Its Android table lists **full-file-system paths** (`/data/data/...`). At triage we have no root, so we reach
the *same data* through other doors: content providers (Collector app), `dumpsys`, `pm`, `logcat`,
`bugreport`. App-private databases (`/data/data/<app>/databases`) are NOT reachable.

---

## Part 1 — Phase 5: compromise check (operator's senior: top priority)

### iOS sysdiagnose

A sysdiagnose is Apple's own diagnostic bundle. The **user creates it on the phone** by pressing both volume
buttons + the side button for ~1 s; after ~10 min a `sysdiagnose_<date>_<device>.tar.gz` (200–500 MB)
appears under Settings → Privacy & Security → Analytics & Improvements → Analytics Data. We pull it over USB
with the crash-report service we already use. Nothing is installed on the phone; the operator presses the
buttons, so it is disclosed as an operator action in the footprint.

What it holds that a backup does not (poster "Sysdiagnose = Y" rows, plus MVT/iShutdown research):

| File in the bundle | Why it matters for compromise |
|---|---|
| `system_logs.logarchive/Extra/shutdown.log` | **iShutdown method (Kaspersky, 2024):** processes that delayed a reboot are logged with their path. Pegasus/Reign/Predator left processes under unusual paths (e.g. `/private/var/db/`, `/private/var/tmp/`). Cheap, high value, readable on any OS. |
| `ps.txt`, `ps_thread.txt` | running processes at capture time — unknown binaries, odd paths |
| `logs/MobileInstallation/mobile_installation.log.*` | every app install/uninstall with bundle id and time (poster: Sysdiagnose Y, Backup N) |
| `logs/MobileContainerManager/`, `logs/AppConduit/` | app containers created/removed |
| `CurrentPowerLog.PLSQL` (powerlog) | per-process activity and network over days — processes that should not exist |
| `logs/mobileactivationd/` | activation / reset history |
| `com.apple.MobileBackup.plist`, `com.apple.purplebuddy.plist` | restore and setup history (poster "Traces of destruction" Y/Y/Y) |
| `com.apple.wifi.plist`, `NetworkInterfaces.plist` | Wi-Fi history, MAC addresses |
| crash and jetsam reports | exploit crashes (e.g. in `IMTranscoderAgent`, `BlastDoor`, WebKit) |
| `system_logs.logarchive` (unified logs) | full process story; **decoded properly only on a Mac host** (`log show`); elsewhere disclosed as "kept, not decoded" |

### Android bugreport ("syslogs")

`adb bugreport case.zip` — Android's own diagnostic bundle, no root, no app install. Contains the full
`dumpstate` text: every `dumpsys` service, logcat buffers (main/system/events/radio/crash), kernel log,
process list, network state, system properties, plus `FS/data/tombstones` (native crashes), `anr/`, and the
`dropbox` entries (crash/ANR history kept for days, longer than logcat's hours).

Compromise signals in it (MVT `check-bugreport` / androidqf approach):

| Section | Signal |
|---|---|
| `dumpsys package` | sideloaded apps (installer not the Play Store), install/update times, signing cert hashes, dangerous permissions |
| `dumpsys accessibility`, `dumpsys device_policy`, notification listeners | the stalkerware trio: accessibility service + device admin + notification access |
| `dumpsys appops` | which app actually USED camera/mic/location/SMS, and when |
| `dumpsys batterystats` / usage | background activity by package |
| logcat / dropbox / tombstones | crashes in media or messaging code (exploit attempts), known-bad process names |
| `getprop` | build fingerprint, verified boot state, `ro.debuggable`, SELinux mode (root/tamper) |

### Matching and wording (from the handoff, unchanged)

- Offline indicator files in `sidecar/` — Amnesty `mvt-indicators` STIX2 (Pegasus, Predator, …) and Echap
  `stalkerware-indicators`; operator-supplied, never fetched, SHA-256 disclosed.
- Result wording: **"no known indicators found"**, never "not compromised".
- No new gateway (Phase 5 is in #26 and #27); a short plan first.
- Inputs needed: one sysdiagnose from the operator's iPhone, one `adb bugreport` from the Android session.

---

## Part 2 — iOS: what the poster says is in a BACKUP (our route) and where we stand

✅ built · 🟡 reachable by backup, not built (candidate) · 🔵 sysdiagnose (Phase 5) · ⛔ full file system only

| Poster row | Backup | Ours |
|---|---|---|
| `sms.db`, `CallHistory.storedata`, `AddressBook.sqlitedb`, `Safari/History.db` | Y | ✅ Messages, Call Log, Contacts, Browsing History |
| `Accounts3.sqlite` | Y | ✅ d3 Accounts |
| `CoreDuet/People/interactionC.db` | Y | ✅ d4 Contact Interactions |
| Notes (`NoteStore.sqlite`) | Y | ✅ d4 Notes |
| `UserConfigurationProfiles/` | Y | ✅ posture (MDM profiles) |
| `Media/PhotoData/Photos.sqlite` | Y | 🟡 d5 approved (Gateway #27 amendment), deferred by operator |
| `wireless/.../com.apple.commcenter.plist`, `CellularUsage.db` | Y | 🟡 **RFU d1** — ICCID, phone number, every SIM used in the phone |
| `SystemConfiguration/com.apple.wifi.plist` | Y | 🟡 **RFU d2** — known Wi-Fi networks with last-joined times |
| `TCC/TCC.db` | Y | 🟡 which apps were granted camera/mic/location/contacts — strong stalkerware signal on iPhone |
| `com.apple.MobileBackup.plist`, `purplebuddy.plist` | Y | 🟡 restore/setup history — "phone recently wiped/restored" |
| `com.apple.mobile.ldbackup.plist`, `Lockdown/data_ark.plist` | Y / BFU | 🟡 last backup time and computer |
| Bluetooth `ledevices.paired.db` / `MobileBluetooth.devices.plist` | Y | 🟡 paired devices (cars, headsets, watches) |
| `DeviceRegistry*` | Y | 🟡 paired Apple Watch, incl. previously paired |
| Safari `Bookmarks.db`, `Downloads.plist`, `Cookies.binarycookies` | Y | 🟡 |
| `Media/Recordings/*` (Voice Memos) | Y | 🟡 metadata only |
| Maps `GeoHistory.mapsdata`, `com.apple.Maps.plist` | Y | 🟡 searched/navigated places |
| `locationd/consolidated.db`, `significant*.plist` | Y | 🟡 check on a modern backup — most location moved to `routined` (⛔) |
| `com.apple.AppStore.plist` (last search), `IconState.plist`, `ClearedSections.plist`, `UserNotifications/` | Y | 🟡 low priority |
| `Health/healthdb*.sqlite`, `MedicalIDData.Archive` | Y | 🟡 skipped for RFU (not core triage) |
| `mobile_installation.log.*`, `CurrentPowerLog.PLSQL`, `MobileContainerManager` logs | N (Sysdiagnose Y) | 🔵 Phase 5 |
| `knowledgeC.db`, `routined/*.sqlite`, `netusage.sqlite`, `DataUsage.sqlite`, Mail, `Recents/`, Keyboard dynamic lexicon, `.obliterated` | N | ⛔ needs full file system |

**Lessons from the poster we already applied or should keep applying**
- WAL/journal files carry the newest rows — checked on the kept backup: 0 WAL files for our databases (RFU-PLAN e1).
- Apple timestamps are seconds since 2001-01-01 (`+978307200`); Chrome is microseconds since 1601 — our
  converters already handle both.
- Column names drift (`ZACCOUNT7` vs `ZACCOUNT2`): guard optional columns, declare schemas (e3 SchemaGap).

## Part 3 — Android: poster paths vs what adb (no root) reaches

| Poster row (full-FS path) | Our door at triage | Ours |
|---|---|---|
| `mmssms.db`, `calllog.db`, `contacts2.db`, `calendar.db`, `downloads.db` | content providers via the Collector app | ✅ built (UNVERIFIED ON HARDWARE) |
| `accounts_ce/de.db`, `system/sync/accounts.xml` | `dumpsys account` | ✅ Accounts |
| `packages.xml`, `packages.list` | `pm list packages -s/-3`, `dumpsys package` | ✅ Installed Applications |
| `usagestats/0/*` | `dumpsys usagestats` | ✅ app usage |
| `appops.xml` | `dumpsys appops` | 🔵 Phase 5 (permission USE times) |
| `device_policies.xml` | `dumpsys device_policy` | ✅ posture `device_owner` (UNVERIFIED) |
| `batterystats*.bin` | `dumpsys batterystats` | 🔵 Phase 5 |
| `notification_log.db` | `dumpsys notification --noredact` (history if enabled) | 🟡 check on the real phone |
| `misc/wifi/WifiConfigStore.xml` | `dumpsys wifi` (OEMs hide some) | 🟡 **RFU d2** |
| `SimCard.dat`, telephony | `dumpsys isub` / `telephony.registry` | 🟡 **RFU d1** |
| `build.prop` | `getprop` | ✅ Device |
| `recent_tasks`, `recent_images` | `dumpsys activity recents` (task list, no images) | 🟡 |
| `/sdcard/DCIM` EXIF | MediaStore (Collector) — EXIF GPS cheap there | 🟡 Phase 3 media |
| `tombstones`, dropbox, logcat | `bugreport`, `logcat -d` | 🔵 Phase 5 (logcat raw capture already kept) |
| Gmail, Chrome, Maps, WhatsApp, `bugle_db`, Samsung `cmh.db`, keyboard `dynamic.lm`, `locksettings.db`, `wpa_supplicant.conf` | app-private / system-only | ⛔ needs root or a lab image |

## Part 4 — Tools on the poster: reference only, never copied

iLEAPP / ALEAPP (Brignoni) — best open map of artifact paths and parsers per iOS/Android version; check
licence before reading code, use as a path/field reference. APOLLO (pattern-of-life SQL, knowledgeC —
mostly ⛔ for us). `iOS_sysdiagnose_forensic_scripts` (cheeky4n6monkey) — the Phase 5 sysdiagnose file
list. MVT (Amnesty) — already our reference for backup and bugreport checks (restrictive licence:
reference only, never copied; see Gateway #26/#27).

## Suggested order after RFU (for the operator to confirm)

1. **Phase 5 compromise check** — sysdiagnose (shutdown.log, ps, install log, powerlog, crash/jetsam, restore
   history) and bugreport (packages, accessibility/admin/notification trio, appops, getprop, tombstones), with
   offline indicator sidecars.
2. **iPhone backup extras with compromise value**, cheap on the existing registry: `TCC.db`,
   `MobileBackup.plist`/`purplebuddy.plist`, paired Bluetooth / Apple Watch.
3. Photos.sqlite GPS (d5, approved, deferred), Safari bookmarks/downloads, Maps history, Voice Memos metadata.
4. Phase 3 media; app parsers (WhatsApp first); lab full-file-system import (new gateway) for the ⛔ rows.
