# Phone triage (Android + iPhone): GUI, report, schema, branch plan

## Handoff prompt for the new chat (paste this as the first message)

```
Continue the ForenSight phone-triage build on branch `feature/mobile-triage` (already pushed).
Check it out and work and push only there.

Read first:
- CLAUDE.md
- docs/mobile/PLAN.md (the full plan)
- docs/gateways/android-phone-triage.md (Gateway #26)
- docs/gateways/ios-phone-triage.md (Gateway #27)
- docs/mobile/mockup-gui-scope.png and docs/mobile/mockup-report-communications.png
  (the approved UI look)

Decisions already made (do not re-ask):
- I APPROVE Gateway #26 and #27 as written: Option B (Kotlin agent APK + ADB, with a per-artifact
  ADB fallback) for Android; Option A (encrypted backup with a temporary password) for iPhone;
  the Phase 1/2 catalogues; and the read-only exception for phone targets. Change both docs'
  status lines to APPROVED 2026-10-26 in your first commit.
- C# only in the shipped product. ALEAPP/iLEAPP are reference only. Never copy GPL code.
- One Fact schema for laptop and phone. Add an EvidenceSource to ScanMetadata and a shared
  field vocabulary in docs/schema/common-fields.md (for future AI features).
- Phone data feeds the existing analyzers and the correlation engine through CorrelationTable
  projections. Add a phone "Device summary" in place of the machine summary.

Build in this order, committing and pushing after each step:
1. Core: EvidenceSource, the common-fields doc, the device target kind, `triage devices`, and
   `triage scan --device android:<serial>|ios:<udid>`.
2. Android C#: AdbClient (via ProcessRunner), CollectorSession, ADB system collectors, parsers.
3. android-collector/: Kotlin APK source. It can't be compiled in the cloud; my local Claude
   builds it.
4. iOS C#: IdeviceClient, BackupDecryptor (C# port of the MIT iphone_backup_decrypt),
   ManifestDb, and parsers for sms.db, CallHistory, AddressBook and Safari.
5. GUI: Scope step "Connected phone" (as in the mockup).
6. Report: device card and Communications view; rebuild template.html.
7. Tests with a fake adb and fake idevice* programs, so a full CLI scan and report runs in the
   sandbox.

Sandbox notes:
- The .NET SDK here is old. To build locally, change UsbDeviceCorrelator.cs line 361
  `Split(['#','\\'], ...)` to `Split(new[]{'#','\\'}, ...)`, and NEVER commit that change.
- Phones can't be tested here. Mark every phone collector "unverified on hardware"; my local
  Claude tests on real phones and merges.
```

## Context
The user (new to phone development) wants ForenSight to triage Android phones and iPhones, so that
they and their senior can deliver a phone version. Already agreed in this conversation:
- **Android:** a Kotlin collector APK, installed and driven over ADB. It streams JSON over a USB
  socket and is uninstalled after the scan.
- **iPhone:** libimobiledevice sidecar tools. Pair, then take an **encrypted** backup with a
  temporary password, then decrypt and parse it in C#.
- **Scope:** basics first (device, SMS, calls, contacts, apps, logs). App chats and media come later.
- **Language:** C# only (user's choice). No Python in the product; ALEAPP/iLEAPP are used as
  reference for paths and SQL only.

The user now asks:
1. How the GUI will look.
2. How the HTML report will look.
3. Whether phone and laptop share one schema (they plan AI features later).
4. Where to build: on a new branch named **`feature/mobile-triage`**. Their local Claude Code
   reviews it on Wednesday, tests on real phones, then merges.

This cloud session has the full repo clone, so I can see the real folder structure. It cannot see
the user's local unpushed files, which aren't needed for this work.

## Answer to the schema question: one schema, plus an "evidence source"
- **Keep the existing `Fact` record unchanged** (`src/ForenSight.Core/Fact.cs`: ModuleId,
  SubArtifact, Classification, Fields, Severity). It is already generic; phones emit the same shape.
  All analyzers (PII/UPI/cards, keywords, hash sets, correlation), `facts.json`, `case.sqlite` and
  the report then work unchanged.
- **Add `EvidenceSource`** to `ScanMetadata` (`src/ForenSight.Core/ReportGenerator.cs:56`), with
  `Kind` (Computer | AndroidPhone | iPhone), `Model`, `OsVersion`, `Identifier` (serial/UDID),
  `ConnectedVia` and `ExtractionType` (Logical). Computer scans fill it from the host; nothing
  existing breaks.
- **Shared field vocabulary for AI later:** a new doc, `docs/schema/common-fields.md`. The same
  concept gets the same sub-artifact and field names on every platform, e.g. `Messages`
  {timestamp_utc, direction, counterpart, counterpart_name, body, app, thread_id}, `Call Log`
  {timestamp_utc, direction, counterpart, duration_seconds, app}, `Contacts`, `Installed Apps`
  (already exists). An AI layer can then ask "all messages to +91… on laptop and phone" with one
  query.
- `case.sqlite` (`EphemeralFactStore.cs:61`) gets an `evidence_source` table: one row per scan.

## How the GUI will look (the existing wizard, with one new choice)
Existing steps are kept: Template → Scope → Modules → Live Scan → Result
(`src/ForenSight.Gui/Views/*`). The only new UI is on the **Scope** screen:

```
┌ Scope ─────────────────────────────────────────────────────────────┐
│ Evidence source:  ( ) This computer   (•) Connected phone          │
│                                                                    │
│ Connected phones                                     [ Refresh ]   │
│ ┌────────────────────────────────────────────────────────────────┐ │
│ │ ● Samsung Galaxy A54 · Android 14 · R58N…   Ready              │ │
│ │ ○ iPhone 13 · iOS 18.1 · 00008110-…   Tap "Trust" on the phone │ │
│ └────────────────────────────────────────────────────────────────┘ │
│ Checklist: ☑ unlocked  ☑ airplane mode  ☑ USB debugging allowed    │
│ This scan will change the phone (disclosed in the report):         │
│   install + remove the ForenSight Collector app · ADB key saved    │
└────────────────────────────────────────────────────────────────────┘
```

- **Modules screen:** lists the phone modules: Device, Messages, Calls, Contacts, Apps, Usage,
  Logs; for iPhone, Backup.
- **Live Scan:** shows the phone's step list (install → collect → uninstall, or
  pair → backup → decrypt), with the same counters.
- **Result:** unchanged.
- **Design system:** UI.md Dark Glass tokens only.

## How the HTML report will look
- **Header:** a **device card** (icon, model, OS, serial/UDID, extraction type, "Logical").
- **Dashboard:** unchanged, with counts per sub-artifact.
- **New "Communications" view:** messages grouped into **conversation threads** (chat bubbles)
  plus a call-log table. PII/keyword hits are highlighted, as now.
- **Other phone sub-artifacts:** use the existing facts tables, plus `sub-artifact-briefs.json`
  entries and `CorrelationTable.cs` projections, as the CLAUDE.md "done" table requires.
- **Phone footprint:** listed in the existing Scan Integrity view.

**First deliverable after approval:** a clickable HTML mockup of the Scope screen and the report's
device card and Communications view, published so the user can see it before any backend work.

## Branch and folder structure
- Create `feature/mobile-triage` from `origin/main`. If the session's git proxy refuses a push to a
  non-designated branch (it refused tag pushes earlier), tell the user, and they push it from their
  laptop or allow it.
- New paths (the real repo layout, seen in this clone):
  - `android-collector/`: Kotlin Gradle project. I write the source here; it can't be compiled in
    this sandbox because Google's Android downloads are blocked.
  - `src/ForenSight.Modules/mobile/{android,ios}/`
  - `sidecar/mobile/` (gitignored binaries)
  - `docs/gateways/android-phone-triage.md` and `docs/gateways/ios-phone-triage.md`
  - `docs/schema/common-fields.md`
  - `tests/ForenSight.Tests/Functional/Mobile*`

## Build order
1. **Gateway reviews** for Android and iPhone, in `docs/gateways/`, per the CLAUDE.md Gateway Rule.
   Plus the UI mockup. **Stop for the user's approval.**
2. **Core:** `EvidenceSource`, the shared field doc, a `TargetKind` in `CollectionContext`, and the
   CLI commands `triage devices` and `triage scan --device android:<serial>|ios:<udid>`. Register
   modules `mobile.android` and `mobile.ios` in `ModuleRegistration.RegisterDefaults()`.
3. **Android C#:**
   - `AdbClient` uses the existing `ProcessRunner` (`src/ForenSight.Modules/common/ProcessRunner.cs`),
     with arg arrays, timeouts and footprint entries.
   - `CollectorSession`: install `-g` → appops → forward → `am start` → read the NDJSON stream →
     uninstall in a `finally`.
   - ADB system collectors: getprop, `dumpsys account/package`, `logcat -d`.
   - Parsers mapping the JSON to facts using the shared vocabulary.
4. **Kotlin APK source:**
   - Readers: SMS, MMS, CallLog, Contacts, Calendar, Apps + permissions, UsageStats, MediaStore
     listing, Device.
   - `LocalServerSocket` NDJSON stream.
   - No INTERNET permission.
5. **iPhone C#:**
   - `IdeviceClient` (ideviceinfo, idevicebackup2 with encryption on/off, `idevicecrashreport -k`).
   - `BackupDecryptor`: PBKDF2 + AES key unwrap (RFC 3394) + per-file AES, a C# port of the MIT
     `iphone_backup_decrypt`.
   - `ManifestDb` and parsers for `sms.db`, `CallHistory.storedata`, AddressBook and Safari, reusing
     the `common/` SQLite, plist and `EpochTime` helpers.
6. **GUI:** Scope screen evidence-source toggle and device list, following the
   `ScopeSelectionViewModel` patterns.
7. **Report:**
   - Device card and Communications view in `src/report-template`.
   - Rebuild `template.html` with npm, which is reachable here, and copy it to `Resources/`.
   - Add the briefs and correlation entries.

## Verification
- `dotnet build ForenSight.sln -c Release` and `dotnet test` (sandbox needs the one-line local
  build workaround I used earlier; never committed).
- **Fakes:** a fake `adb` and fake `idevice*` scripts that replay recorded output, used in tests so
  the CLI scan runs end-to-end in the sandbox and produces `report.html`. A Playwright screenshot of
  the report checks the device card and Communications view.
- **Parser tests:** synthetic NDJSON and synthetic SQLite fixtures (sms.db/CallHistory shapes), plus
  a decrypt test against a backup encrypted by our own test code.
- **Real-phone testing:** done by the user's local Claude (Wednesday) per the Real-Host Verification
  Gate. Build the APK, run on 2 Android phones and 1 iPhone, record counts in a
  `docs/MOBILE-DEVICE-PROGRESS.md`, then merge. Until then, every phone collector is reported as
  "unverified on hardware".
