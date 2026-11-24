# Gateway #26: Android phone triage (agent APK over ADB)

> **Status: APPROVED 2026-10-26** (operator), as written: Option B (agent APK + ADB, with a per-artifact ADB fallback), the Phase 1 catalogue in §6 and the read-only
> exception for phone targets in §8.
> Every phone collector stays "unverified on hardware" until the Real-Host Verification Gate is run on
> real phones (`docs/MOBILE-DEVICE-PROGRESS.md`).
>
> **Decisions already taken by the operator and their senior, not reopened here:**
> - The agent-APK route.
> - Basics first, app data later.
> - Scope is *phone triage*, not full mobile forensics.
> - C# only for the shipped host code; Kotlin only for the on-phone agent.
>
> Background, diagrams and the per-app reality check are in
> `docs/presentation/ForenSight-Phone-Triage-Architecture.pdf`. The UI mockups are no longer in the repository.

## 1. The gap

ForenSight triages Windows, macOS and Linux computers. It has no way to read a phone. Field teams
(RFU) need the same on-scene answer for a seized, unlocked Android phone: who the owner talks to,
what was said, which apps and accounts exist, and what the phone did recently. That answer goes into
the same report, through the same analyzers (PII/UPI/crypto, keywords, hash sets, correlation).

## 2. Tier-one tools

| Tool | Android approach | What we take |
|---|---|---|
| **Magnet OUTRIDER 3.5+** | Agentless over USB, Android 12+. Account data, SMS/MMS, third-party apps, recent apps, device ID, contacts, call logs. "Nothing cached on device." | The artifact list for Phase 1. "Stream to host, nothing written to the phone" becomes our transport rule. |
| **Magnet ACQUIRE / AXIOM (quick image)** | Installs an **agent** app, grants permissions without manual taps (Android 9+), and **uninstalls it after imaging** by default. | The agent lifecycle: install → grant → collect → uninstall, all disclosed. |
| **Cellebrite UFED (logical)** | Client APK through content providers, plus ADB backup where it still works. | Content providers as the data source. |
| **MOBILedit, Oxygen** | Agent app, plus ADB. | Same pattern; confirms the industry norm. |

**OUTRIDER weighting:** OUTRIDER chose agentless and markets it. We choose the agent because the
operator's senior requires the reliability it brings on phones where the OEM blocks
`content query` over ADB (§4, Option B). We still adopt OUTRIDER's "nothing cached on device"
rule, which the agent satisfies by streaming over a socket.

## 3. Open-source baseline

| Project | Licence (as reported) | Use |
|---|---|---|
| AFLogical OSE (NowSecure) | check | Classic agent-APK design (content providers to file). Last updated 2015. Reference only. |
| SMS Import/Export (tmo1/sms-ie) | GPL-3 | Modern Kotlin content-provider code. **Read, never copy** (GPL). |
| androidqf + MVT (Amnesty) | custom, restrictive | Checklist of what ADB can collect (packages, dumpsys, logcat). Reference only. |
| ALEAPP | MIT | Paths, SQL and field meanings for app artifacts (Phase 4 and Lab import). Port logic to C# with attribution. |

## 4. Options

| | A. Agentless ADB only | **B. Agent APK + ADB (recommended)** | C. ADB backup / APK downgrade |
|---|---|---|---|
| How | `adb shell content query`, `dumpsys`, `pm`, `pull` | ADB installs a Kotlin agent, grants permissions, forwards a socket; the agent reads content providers and streams NDJSON | `adb backup` of app data; install an old app build to make it backup-able |
| Coverage | Good, but OEM builds may block SMS/call providers to `shell` | Same list, reliable across OEMs; MMS parts, calendar, per-app permissions, MediaStore metadata | App-private data on some old versions |
| Footprint | USB debugging, ADB key | + app install and uninstall (package logs) | **High risk:** downgrade can lose user data |
| New stack | none | Kotlin, Android SDK, Gradle, signing key | none |
| Verdict | Fallback when the agent fails | **Recommended** | **Rejected:** not triage, risks evidence |

**Recommended: Option B, with Option A as an automatic, disclosed fallback per artifact.** If the
agent can't read a provider, the host tries the ADB equivalent and records which path produced each
row.

## 5. Architecture

```
ForenSight (C#)                         adb / adbd                  Collector APK (Kotlin)
 DeviceDiscovery ── adb devices -l ──▶
 AdbSystemCollectors ── getprop / dumpsys account,package,wifi / logcat -d
 CollectorSession:
   install -g --  (pinned SHA-256)  ──▶ installed
   appops set GET_USAGE_STATS allow ──▶
   forward tcp:<free> localabstract:forensight-<nonce>
   am start -n …/.CollectorActivity --es nonce <n>  ──▶  readers run
   ◀──────────── NDJSON stream over the socket (nothing written to phone storage) ──
   save raw stream + SHA-256 into case folder → parse → Facts
   finally: uninstall, forward --remove, footprint
```

- **Module id:** `mobile.android` (Live). Later `mobile.android.lab`. Registered once in
  `ModuleRegistration.RegisterDefaults()`. The licence entitlement is filtered in the registry.
- **Target:** a new `CollectionContext` target kind, `AndroidDevice(serial)`. The CLI takes
  `triage devices` and `triage scan --device android:<serial>`. The GUI gets "Connected phone" on the
  Scope step (mockup).
- **Process spawns:** `adb` only, through `ProcessRunner` (arg arrays, timeouts, kill-on-cancel,
  footprint).
- **Sidecar:**
  - `sidecar/mobile/adb/<rid>/adb` (Android platform-tools; check the redistribution terms).
  - `sidecar/mobile/forensight-collector.apk`. Its SHA-256 is pinned in code and checked before
    install; a mismatch is a hard refusal.
- **Socket hardening:** the agent accepts one connection. The host passes a random nonce in the
  start intent, and the agent's first line must echo it. The agent has **no INTERNET permission**.

## 6. Artifact catalogue

### Phase 1: basics

The shared field vocabulary is in `docs/manual/12-data-formats.md`.

| Sub-artifact | Source | Key fields | Correlation projection |
|---|---|---|---|
| `Device` | getprop, Build, Settings | model, manufacturer, android_version, security_patch, serial, build_fingerprint, sim_operator, timezone | not-an-act (context) |
| `Messages` | `content://sms`, `content://mms` + parts | timestamp_utc, direction, counterpart, counterpart_name, body, thread_id, read, app=SMS/MMS, attachment_sha256 | act: message sent/received, Exact; keys: phone number, UPI, wallet, URL |
| `Call Log` | `CallLog.Calls` | timestamp_utc, direction (in/out/missed/rejected/blocked), counterpart, counterpart_name, duration_seconds, sim_slot, app | act: call, Exact; key: phone number |
| `Contacts` | `ContactsContract` | name, numbers, emails, account_type (shows WhatsApp/Telegram sync), last_contacted, times_contacted | not-an-act; join keys: phone, email |
| `Calendar` | `CalendarContract` | title, start/end, location, attendees, account | act: event created, Range |
| `Installed Apps` | PackageManager + `dumpsys package` | package, label, version, first_install_utc, last_update_utc, installer (Play / sideloaded / ADB), granted_dangerous_permissions, risk indicator (e.g. "Sideloaded + can read SMS") | act: app installed, Exact |
| `App Usage` | UsageStatsManager / `dumpsys usagestats` | package, label, foreground_start_utc, duration | act: app used, Range (feeds heatmap) |
| `Accounts` | `dumpsys account` | account_name, account_type (com.google, com.whatsapp, …) | not-an-act; join key: email/phone |
| `Media` | MediaStore (listing only in Phase 1) | path, size, taken_utc, camera, gps (if EXIF) | act: photo taken, Exact (Phase 3 adds hashing) |
| `Bluetooth Devices` | bonded devices | name, address, type | not-an-act |
| `System Log` | `logcat -d` (curated) | timestamp, tag, message | Phase 5 curation; Phase 1 keeps a raw capture in the case folder only |

### Later phases

These need no new gateway; they are within this artifact family.

- **Phase 3:** media hashing against VICS/CAID/known-bad. App media folders
  (`Android/media/com.whatsapp/WhatsApp/Media`, Telegram).
- **Phase 4:** the encrypted WhatsApp backup file (copy + hash + "key required" disclosure).
- **Phase 5:** `bugreport` curation.
- **Phase 5 indicator matching (2026-10-30):** offline STIX 2.1 indicator matching (operator-supplied `mobile/indicators/*.stix2`, never fetched) is part of the operator-approved Phase 5 plan, inside this gateway; no new gateway is needed.

**Lab-mode import of full file-system extractions (Cellebrite/GrayKey/rooted zip) is a separate
artifact family and needs its own gateway.**

### Not possible, disclosed in the report's coverage note

WhatsApp, Telegram, Instagram and Signal chat databases, browser history, and app-private files.
Android's app sandbox blocks every non-root reader, the agent included.

## 7. Noise and relevance (§1–§4 standards)

- **Installed Apps:**
  - Keep: user-installed apps.
  - Keep: pre-installed apps with a launcher entry (the §2b rule ported: launcher activity = usable app).
  - Hard-exclude: system packages with no launcher activity.
- **Messages:** OTP and bank SMS are **kept**. They are user activity, and the analyzers mark UPI
  and account numbers.
- **Call Log, Contacts:** no filtering; every row is a person's act.
- **App Usage:** exclude launcher, System UI and keyboard foreground slices (machinery).
- **Aggregation:** one MMS = one row (parts merged, every part hash kept).

## 8. Forensic integrity and disclosed ceilings

An explicit exception to "read-only always", recorded here and disclosed per scan.

- **Changes made to the phone:**
  - USB debugging enabled (by the operator).
  - The host's ADB key is stored on the phone.
  - The agent is installed and uninstalled; package-manager logs record both.
  - The app-ops grant for usage stats.
- **Nothing is written to phone storage by ForenSight.** Data streams over the socket only.
- **Footprint log:** every adb command is logged.
- **Report:** a "Changes made to this phone" section in Scan Integrity.
- **Isolation:** airplane mode is recommended and checked (`dumpsys connectivity`). If the radio is
  on, a warning is shown; this is not a refusal.
- **Play Protect:** may scan the agent. The India enhanced-fraud-protection pilot targets
  internet-sideloaded installs, not ADB; to be **verified on real Indian Samsung/Xiaomi devices**
  before release. If Play Protect blocks the agent, the scan falls back to Option A per artifact and
  says so.
- **Restricted permissions:** SMS and call log are restricted on Android 10+. ADB-installed apps are
  expected to be allowlisted, and `-g` grants them. **Verify on each test phone.**
- **Ceilings:**
  - Locked phone: out of scope.
  - IMEI is unavailable on Android 10+.
  - Message deletion recovery is not attempted at the logical level.
  - The 64-digit WhatsApp E2E backup key is required to read WhatsApp backups.
- **Real-Host Verification Gate:**
  - Unverified until run on ≥2 real Android phones from different OEMs. Counts are recorded in
    `docs/MOBILE-DEVICE-PROGRESS.md`.
  - Tests use a fake `adb` that replays recorded output, so the pipeline runs end-to-end in CI.

## 9. Questions for approval

1. Approve Option B (agent + ADB, with per-artifact ADB fallback)?
2. Approve the Phase 1 catalogue in §6 as the first build?
3. Approve the read-only exception in §8 for phone targets?

Please review this structural gap analysis and blueprint comparison. Once you approve or modify these requirements, I will provide the step-by-step C# architecture plan and execution blocks to build this module from scratch.
