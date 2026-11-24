# Gateway #27: iPhone triage (encrypted backup over USB)

> **Status: APPROVED 2026-10-26** (operator), as written: Option A (encrypted backup with a temporary password when none is set), the Phase 2 catalogue in
> §6 and the read-only exception for iPhone targets in §8.
> Every phone collector stays "unverified on hardware" until the Real-Host Verification Gate is run on
> real phones (`docs/MOBILE-DEVICE-PROGRESS.md`).
>
> **Operator decisions not reopened here:**
> - Basics first, app data later.
> - Phone triage scope.
> - C# only: ALEAPP/iLEAPP are used as reference, not shipped.
>
> Background, diagrams and the "syslog" explanation are in
> `docs/presentation/ForenSight-Phone-Triage-Architecture.pdf` §6.

## 1. The gap

There is no way to read an iPhone today. A seized, unlocked iPhone must yield, on scene:
- device identity;
- iMessage/SMS;
- calls, including WhatsApp/FaceTime VoIP calls with duration;
- contacts;
- Safari history;
- installed apps;
- later, WhatsApp chats and media hashing.

All of it lands in the same report and analyzers as the computer and Android scans.

## 2. Tier-one tools

| Tool | iOS approach | What we take |
|---|---|---|
| **Magnet OUTRIDER 4.0+** | Logical scans of **decrypted and encrypted backups**: iMessage, SMS, MMS media, contacts, calls, browser history, third-party apps. | The backup route and the artifact list. Encrypted backups are first-class. |
| **Cellebrite / Magnet AXIOM / Elcomsoft** | Advanced logical = iTunes-protocol backup **with a known password set by the tool**, plus AFC media and crash logs/sysdiagnose. | The temporary-password pattern. Crash logs and sysdiagnose as extra sources. |
| **GrayKey / checkm8 FFS** | Exploit-based full file system. | Out of scope for triage. |

## 3. Open-source baseline

| Project | Licence (as reported) | Use |
|---|---|---|
| libimobiledevice (`ideviceinfo`, `idevicebackup2`, `idevicecrashreport`, `idevicesyslog`, `idevice_id`, `idevicepair`) | LGPL-2.1 (library and utilities, per its README, checked 2026-10-28) | **Shipped unchanged as separate sidecar programs** per OS; spawned, never linked. |
| ideviceinstaller (separate repo) | GPL-2.0 | Same: an unmodified separate program, spawned only. |
| iphone_backup_decrypt (jsharkey13) | MIT | **Port to C#** (keybag, PBKDF2, AES key unwrap, per-file AES). Attribution in THIRD-PARTY-NOTICES. |
| iLEAPP | MIT | Database paths, SQL and field meanings for `sms.db`, `CallHistory.storedata`, AddressBook, Safari, WhatsApp. Port logic. |
| MVT (Amnesty) | custom, restrictive | Reference for backup records only; never copied. |
| go-ios | check | Fallback toolkit if a libimobiledevice build is a problem. |

## 4. Options

| | **A. Encrypted backup with temporary password (recommended)** | B. Unencrypted backup | C. AFC + lockdown only |
|---|---|---|---|
| Data | Everything in B, **plus call history, Safari history, Wi-Fi, Health, keychain** (Apple: these are encrypted-backup only) | Messages, contacts, notes, app data; **no calls, no Safari history** | Device info, apps, photos only |
| Phone change | Backup password set, then removed (or the owner's existing one used) | none beyond pairing | none beyond pairing |
| Work | + C# decryptor (~300 lines, port) | parse only | small |
| Verdict | **Recommended** | Rejected: loses calls, the core artifact | Fallback when no backup is possible |

## 5. Architecture

```
ForenSight (C#)                    libimobiledevice sidecar            iPhone
 DeviceDiscovery ── idevice_id -l / ideviceinfo ───────────────▶ lockdownd (paired? trusted?)
 IdeviceClient:
   ideviceinfo (identity), ideviceinstaller -l (apps)
   idevicebackup2 encryption on <temp>   (only if no password is set; temp recorded in the case FIRST)
   idevicebackup2 backup --full <case>/ios-backup
   finally: idevicebackup2 encryption off <temp>
   idevicecrashreport -k -e <case>/crash   (‑k = keep; never delete from the phone)
 BackupDecryptor  → Manifest.db → per-file AES → in-memory/case-scratch plaintext
 Parsers → Facts → existing analyzers, correlation, report
```

- **Module id:** `mobile.ios`. Registered once; entitlement in the registry.
- **CLI:** `triage scan --device ios:<udid>`. The GUI gets "Connected phone" on Scope, and a
  password prompt when the owner's backup password is needed.
- **Host prerequisites:**
  - Windows: Apple Mobile Device Support (iTunes or Apple Devices) for usbmuxd.
  - macOS: native.
  - Linux: the `usbmuxd` package.
  - A preflight check explains anything missing. Missing is disclosed, never silently empty.
- **Spawns:** only through `ProcessRunner` (arg arrays, timeouts, footprint).
- **Passwords:** never passed in a shell string. Passwords appear only in the in-memory case
  record, never in logs.
- **Decrypted plaintext stays in the case folder's scratch area** (the operator's chosen output),
  never on the target. It is wiped or kept per the case setting.

## 6. Artifact catalogue

### Phase 2: iPhone basics

Field names are shared with Android (`docs/manual/12-data-formats.md`).

| Sub-artifact | Backup source (domain / path) | Key fields | Correlation projection |
|---|---|---|---|
| `Device` | lockdown | model, product_type, ios_version, serial, udid, phone_number, imei (if exposed), device_name, timezone | not-an-act |
| `Installed Apps` | installation_proxy + backup `Info.plist` | bundle_id, name, version, install_utc (where known), container | act: app installed (Bound) |
| `Messages` | HomeDomain `Library/SMS/sms.db` | timestamp_utc, direction, counterpart, body, service (iMessage/SMS), thread_id, read_utc, attachments (+sha256) | act: message, Exact; keys: phone/email, UPI, wallet, URL |
| `Call Log` | HomeDomain `Library/CallHistoryDB/CallHistory.storedata` (`ZCALLRECORD`) | timestamp_utc, direction, counterpart, duration_seconds, **app** (`ZSERVICE_PROVIDER`: Phone / FaceTime / WhatsApp / …), answered | act: call, Exact; key: phone |
| `Contacts` | HomeDomain `Library/AddressBook/AddressBook.sqlitedb` | name, numbers, emails, organisation | not-an-act; join keys |
| `Browser History` | HomeDomain `Library/Safari/History.db` | url, title, visit_utc, visit_count | act: page visited, Exact; key: URL/domain |
| `Crash Logs` | crashreportcopymobile (`-k`) | process, timestamp_utc, type | not-an-act (Phase 5 curation) |

**Time conversion:** Core Data timestamps (seconds since 2001-01-01) are converted with the existing
`EpochTime` helper. A unit test pins the conversion.

### Later phases

These are within this family.

- **Phase 3:** camera roll listing and hashing through AFC.
- **Phase 4:** WhatsApp `ChatStorage.sqlite` (`AppDomainGroup-group.net.whatsapp.WhatsApp.shared`,
  `ZWAMESSAGE`), Notes, Wi-Fi. (Notes built 2026-10-30; **Wi-Fi built 2026-11-03** as `iPhone Wi-Fi Networks`; **WhatsApp built 2026-11-03**.)
- **Phase 5:** sysdiagnose / unified logs (operator triggers it on the phone; pulled with
  `idevicecrashreport -k`), curated like `MacUnifiedLogCollector`.
  - **Built (iOS half, 2026-10-30):** `IosSysdiagnose` reads the newest `sysdiagnose_*.tar.gz` in-process and finds files by name pattern
    (never a fixed path): Shutdown Delays (`shutdown*.log`), Running Processes (`ps.txt`), App Install History (`mobile_installation.log.*`),
    Activation History (`mobileactivationd.log.*`), Process Activity (`powerlog_*.PLSQL`) and iPhone Unified Log Events (the `.logarchive`, four curated
    `log show --archive` passes, macOS host only; other hosts keep and hash the archive). The operator presses the phone's buttons; ForenSight does not.
    A small tar reader (`IosTarLite`) replaces System.Formats.Tar, which throws on this archive's PAX headers.
    Logic drawn from iLEAPP (MIT) and Kaspersky's iShutdown research; MVT and EC-DIGIT-CSIRC/sysdiagnose used as a map only.
- **Amendment (operator, 2026-10-29), RFU d3/d4:** `Accounts3.sqlite` (HomeDomain `Library/Accounts/`), `interactionC.db` (CoreDuet), `NoteStore.sqlite` and the keyboard learned-words file, read from the same encrypted backup by the same method. Each is checked present in a real backup before it is built.
- **Amendment (operator, 2026-10-30), RFU d5:** `Media/PhotoData/Photos.sqlite` (CameraRollDomain) for per-asset GPS latitude/longitude, capture time and file name, read from the same encrypted backup by the same method. Approved only because it is cheaper than an EXIF reader; no media bytes are hashed or opened (Phase 3 stays separate). **Built 2026-11-02** as the `Photos` sub-artifact.
- **APPROVED 2026-11-03 (Option B): deleted-row recovery** for the parsed backup databases and WhatsApp `ChatStorage.sqlite` — see `sqlite-deleted-row-recovery.md` (Gateway #28, Part A). Measured on the kept backup: 0 freelist pages and zeroed free space in all nine databases; the value is in Recently Deleted/tombstone rows and key gaps.
- **Phase 5 indicator matching (2026-10-30):** offline STIX 2.1 indicator matching (operator-supplied `mobile/indicators/*.stix2`, never fetched) is part of the operator-approved Phase 5 plan, inside this gateway; no new gateway is needed.

## 7. Noise and relevance

- **Messages and calls:** no filtering; every row is a person's act.
- **Installed Apps:** user apps only. Apple system apps are excluded unless used, i.e. they appear in
  usage data.
- **Browser History:** one row per visit. Frequent identical reloads are aggregated with a
  `record_count` (§2c).

## 8. Forensic integrity and disclosed ceilings

- **Changes made to the phone:**
  - The pairing record ("Trust").
  - The backup-encryption toggle when no owner password exists, set and then removed.
  - Backup-service logs on the device.
  - The phone may ask for its passcode to change backup encryption.
  - All of this is disclosed in Scan Integrity.
- **Interrupted backup:** the temporary password is written to the case record **before** it is set.
  If removal fails, the report states that the phone still carries it, and gives the password so the
  owner/lab can remove it.
- **Owner's existing backup password unknown:** no backup. Device info, apps and AFC media still run.
  The report says "encrypted backup, password required".
- **Crash reports:** always `-k`. A unit test asserts the flag, because the default deletes them from
  the phone.
- **Ceilings:**
  - Locked or untrusted phone: out of scope.
  - Signal: none (excluded from backups).
  - Telegram/Instagram: limited, to be tested.
  - Live syslog has no history.
- **Real-Host Verification Gate:**
  - Unverified until a run on a real iPhone with seeded messages and calls. Counts are recorded in
    `docs/MOBILE-DEVICE-PROGRESS.md`.
  - CI uses fake `idevice*` programs replaying recorded output.
  - The decryptor is tested against a backup encrypted by the test itself.

### 8.1 Residual risks (added 2026-10-28, round-2 review)

- **The phone chooses file names inside the case folder.** `idevicebackup2` writes the backup under
  `phone/ios-backup/<UDID>/` with names from the phone's manifest, and `idevicecrashreport -e` writes
  each report under the name the phone gives it (`phone/crash-reports/`). Both tools are third-party
  code; ForenSight does not see the names before they are written. Mitigations: `--output` is a fresh
  case folder, the UDID is checked by `DeviceTarget.IsSafeIdentifier`, ForenSight reads the backup only
  through `Manifest.db` (never by walking the names), and the crash parser reads only regular files
  inside its folder. Not mitigated: a hostile phone, or a bug in either tool, could place a file with a
  hostile name (or, at worst, outside the folder) on the examiner's computer. Run phone scans from a
  single-user examiner account onto a dedicated case volume.
- **The tools are pinned, not trusted at any version.** Phone scans ship and are verified with:
  libimobiledevice **1.4.0** (2025-10-10), ideviceinstaller **1.2.0** (2025-10-30), and the libplist,
  libusbmuxd and libimobiledevice-glue releases that libimobiledevice 1.4.0's build requires. Each
  binary's version and SHA-256 are recorded in `sidecar/manifest.json` when it is provisioned under
  `sidecar/mobile/libimobiledevice/<rid>/`. A different version is a new verification run
  (docs/MOBILE-DEVICE-PROGRESS.md), not a drop-in.
- **Licensing:** the tools are LGPL-2.1 / GPL-2.0 and are only ever spawned. Never link them into
  ForenSight (P/Invoke or static link). The release ships their licence texts and a source offer in
  `THIRD-PARTY-NOTICES.txt`.

## 9. Questions for approval

1. Approve Option A (encrypted backup with a temporary password when none is set)?
2. Approve the Phase 2 catalogue in §6?
3. Approve the read-only exception in §8 for iPhone targets?

Please review this structural gap analysis and blueprint comparison. Once you approve or modify these requirements, I will provide the step-by-step C# architecture plan and execution blocks to build this module from scratch.
