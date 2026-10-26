# Phone triage — handoff (2026-10-26)

Branch `feature/mobile-triage`, merged to `main` after every step (operator's instruction: the
operator is the only contributor). Commit as **Priyanshu Malik <mallikpriyanshu03@gmail.com>**, with
no Claude co-author or session trailers.

## Where the build stands

| Step | What | Status |
|---|---|---|
| 1 | Core: EvidenceSource, TargetKind, `triage devices`, `scan --device` | ✅ |
| 2 | Android C# (`src/ForenSight.Modules/mobile/android/`) | ✅ |
| 3 | Kotlin Collector app (`android-collector/`) — not compiled (no Android SDK in the cloud) | ✅ source |
| 4 | iPhone C# (`src/ForenSight.Modules/mobile/ios/`) | ✅ |
| 5 | GUI Scope step "Connected phone" | ✅ |
| 6 | Report: device card, Device summary, Communications view, briefs, template rebuilt | ✅ |
| — | Code review + security audit fixes | 🔨 partly done — list below |
| 7 | End-to-end CLI tests (`triage scan --device` out of process, fake adb / idevice*) | ⬜ |
| — | Real phones (≥2 Android OEMs, 1 iPhone) → `docs/MOBILE-DEVICE-PROGRESS.md` | ⬜ operator's laptop |

Every phone collector is **UNVERIFIED ON HARDWARE** and says so in the footprint log.

Sandbox build note: `src/ForenSight.Modules/windows/UsbDeviceCorrelator.cs` line 361 needs
`Split(new[]{'#','\\'}, …)` on the old SDK here. Never commit it (`git update-index --skip-worktree`).
Five tests fail in this sandbox on the base branch too (root user, no USB bus): OperatorPaths,
LicensePicker default path, OsMetrics /sys/bus/usb, EncryptionCli fde prescan, MultiCollectorCli cap.

## Review fixes ALREADY applied

- ADB fallback: a value that forges a `Row:` line marks the output ambiguous and the artifact is NOT
  used (an attacker can cause missing data, never fabricated data). Tested.
- Partial agent rows are removed before the ADB fallback re-reads that artifact (no duplicates).
- A refused launcher query keeps every preinstalled app (`launchable` = null) instead of dropping them.
- Agent stream protocol is checked (`protocol` must be 1); fallback parser no longer fakes a hello.
- `sim_slot` → `subscription_id` (it was never a slot); label lookup is a dictionary.
- A Collector-app stream timeout is an agent failure (fallback still runs), not a lost module.

## Review fixes STILL TO DO (in this order)

### Blocking — evidence and phone safety
1. **CollectorSession must never uninstall a package it did not install.** Before `install`, run
   `pm path app.forensight.collector`; if present → refuse + disclose, never touch it. Track
   "installed by this run" separately from "is present".
2. **Install cancelled / timed out:** set `installAttempted` before `adb install`; in `finally`, probe
   `pm path` and uninstall, or disclose "UNINSTALL NOT CONFIRMED".
3. **iOS `encryption on` must be inside the try/finally**, with "maybe on" set before the call, so a
   timeout/cancel still runs `encryption off` and the "TEMPORARY BACKUP PASSWORD STILL SET" disclosure.
4. **adb host footprint:** spawn adb with `ADB_MDNS=0` and `ADB_MDNS_AUTO_CONNECT=0` (no multicast during a
   scan); `adb kill-server` at module end; disclose the 127.0.0.1:5037 server, `~/.android/adbkey*`,
   adb's temp log, and libimobiledevice pairing records on the host. `triage devices` must print its
   footprint (it currently discards it).
5. **Accept only USB adb devices** (`usb:` property present); refuse Wi-Fi/network adb with a disclosure
   (ConnectedVia currently claims "USB").
6. **iPhone discovery must not prompt "Trust":** use `idevicepair -u <udid> validate`, and
   `ideviceinfo -s` for untrusted phones. Match lockdown error codes as `(-19)` etc., not bare substrings.
7. **Counterpart join key:** `JoinKeys.Counterpart` must return null for multi-address values (`;`/`,`)
   and for iMessage `chat…` identifiers (today it keys on the last recipient's digits).
8. **iOS crash-log times are device-local:** read `timestamp` from the `.ips` JSON header, or emit
   `timestamp_local` — never `timestamp_utc` from the file name.

### High
9. Keybag hardening: `long` arithmetic in the TLV bounds check; cap `ITER`/`DPIC` (e.g. ≤ 50,000,000);
   map `ArgumentOutOfRangeException` to `InvalidDataException`; `ParseBackup` catches all non-cancel errors.
10. Agent stream: cap line length (hostile stream), and hash/save the RAW bytes (tee stream), not re-encoded lines.
11. Loopback stream confidentiality: host sends a random secret as the first line; `am start` carries only
    `sha256(secret)`; the agent checks it (and peer uid 2000) before streaming. Update PROTOCOL.md + Kotlin +
    FakeAdb. **Ask the operator** whether to record the adb-forward loopback in CLAUDE.md's network-exception list.
12. iOS timeouts: catch `TimeoutException`/`InvalidOperationException` around backup and identity calls so
    Device/apps/crash facts survive; same for Android `get-state`/`getprop`.
13. Kotlin: `query()` must throw on a null cursor (so the host falls back); host checks the `appops` result.
14. Device id match case-insensitively in `DeviceDiscovery.FindAsync`, continue with the discovered target;
    iOS backup folder = the folder idevicebackup2 actually created (contains Manifest.plist).
15. `content query` for large phones: stream via `stdoutLineSink` with a long timeout (no 64 MB cap).
16. Noise rules keyed on suspect-controlled names: App Usage machinery only for SYSTEM packages from a
    known list (not `.launcher`/`inputmethod` substrings); a dumpsys package block with more than one
    `flags=` line is treated as not-system (versionName injection).
17. Disclosure wording: the agent install DOES write to the phone (APK, dex, package/permission/appops
    records); filter `app.forensight.collector`'s own rows from Installed Applications / App Usage and say so.

### Low / hardening
18. Temporary password file 0600 (`FileStreamOptions.UnixCreateMode`); disclose argv visibility of the
    password on the examiner host.
19. `CollectionContext.IosBackupPassword` would print via the record's `ToString()` — wrap it in a type whose
    `ToString()` is `<redacted>`.
20. `PRAGMA trusted_schema=OFF` on every phone-database connection (`IosBackup.OpenReadOnly`).
21. Disclose that scratch plaintext is deleted, not wiped. Strip control characters from serials in notes.
22. `CorrelationTable`: Android Installed Applications as Exact only for `install_type=user`, Bound otherwise.
23. CLI message at `Program.cs` "Run 'triage list-modules --device …'" → point at `triage devices` / `-m all`.
24. Tidy: drop the `homes` parameter in `ApplyNoiseRules`; one shared `Trim`; fix `EvidenceSource.EnrichFrom`
    comment (ConnectedVia: fact wins).
25. `docs/MODULE-INTELLIGENCE-PASS.md`: add rows for `mobile.android` and `mobile.ios`.
26. Ship blocker, not code: the PRODUCTION `entitlements.bin` (`ReleaseSha256`) must be re-sealed with
    `mobile.android`/`mobile.ios` at the next release ceremony. The dev one is done.

## Then step 7

Out-of-process `triage scan --device android:<serial> -m all` and `--device ios:<udid>` against the fake
`adb` / `idevice*` scripts (`tests/ForenSight.Tests/Functional/MobileFakes.cs`, `MobileIosTests.FakeIdevice`),
licensed with `DevLicense.IssueAsync`, asserting report.html, facts.json, case.sqlite `evidence_source`,
and the footprint's phone disclosures. Then re-run the code-reviewer and security-auditor agents.
