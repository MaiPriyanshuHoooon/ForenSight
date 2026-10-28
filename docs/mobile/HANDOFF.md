# Phone triage — handoff (updated 2026-10-28)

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
| — | Code review + security audit fixes (items 1–25 below) | ✅ |
| 7 | End-to-end CLI tests (`triage scan --device` out of process, fake adb / idevice*) | ✅ `MobileCliTests` |
| — | Second review (code-reviewer + security-auditor on the whole phone diff) and its round-2 fixes | ✅ `2123acd`, `d84ffd1`, `09a1511` |
| — | APK build, signing, `PinnedApkSha256` | ⬜ operator's laptop (no Android SDK in the cloud) |
| — | Real phones (≥2 Android OEMs, 1 iPhone) → `docs/MOBILE-DEVICE-PROGRESS.md` | ⬜ operator's laptop |
| — | Item 26: re-seal PRODUCTION `entitlements.bin` with `mobile.android`/`mobile.ios` | ⬜ release ceremony |

The Android collector is **UNVERIFIED ON HARDWARE** and says so in the footprint log. The iPhone collector passed the
Real-Host Verification Gate on 2026-10-29 (iPhone 15 Pro, iOS 26.3.1; `docs/MOBILE-DEVICE-PROGRESS.md`) and states that
scope in every scan.

Sandbox build note: `src/ForenSight.Modules/windows/UsbDeviceCorrelator.cs` line 361 needs
`Split(new[]{'#','\\'}, …)` on the old SDK here. Never commit it (`git update-index --skip-worktree`).
Five tests fail in this sandbox on the base branch too (root user, no USB bus): OperatorPaths,
LicensePicker default path, OsMetrics /sys/bus/usb, EncryptionCli fde prescan, MultiCollectorCli cap.

## Review fixes — ALL APPLIED (2026-10-26/27), each with a regression test

`MobileSafetyTests` (phone and host safety), `MobileReviewFixTests` (evidence correctness),
`MobileCliTests` (out of process). In short:

- **Phone safety:** never touch a Collector package this run did not install (`pm path` first, no `-r`);
  an interrupted install is probed and removed or disclosed; iOS `encryption on` sits inside the
  try/finally, so `encryption off` always runs.
- **Host footprint:** adb runs with mDNS off and is stopped with `kill-server`; the footprint names the
  5037 server, `~/.android/adbkey*`, adb's log and libimobiledevice pairing records; `triage devices`
  prints its footprint.
- **Transport:** USB-only Android (network/emulator/mDNS refused). Collector stream **protocol v2**: the
  host sends a secret first; `am start` carries only its SHA-256; the app accepts uid 2000 + the
  secret only. Raw bytes are teed and hashed; lines are capped at 16 MiB. The adb-forward loopback is
  recorded in CLAUDE.md as socket exception #2 (operator-approved).
- **Discovery:** no "Trust" prompt (`idevicepair validate`, `ideviceinfo -s`); lockdown codes are
  matched as `(-19)`; device ids are matched case-insensitively.
- **Evidence:** group counterparts get no join key; crash times come from the zoned header
  (`timestamp_local` otherwise); keybag hardened (long bounds, round caps, AES key sizes); a timed-out
  step costs only that step; the ADB fallback streams `content query`; noise rules never key on
  an author-chosen name; the agent's own rows are removed and its writes disclosed.
- **Low:** 0600 password file + argv disclosure; `RedactedSecret`; `trusted_schema=OFF`; scrub
  disclosure; printable ids; Android install time Exact only for user installs; CLI hint; tidy;
  intelligence-pass rows.

**Note for the APK build:** build from the current Kotlin source. A v1 APK will not authenticate
against this host.

**Known, not phone-related:** `CorrelationP5W2ExtraTests.Authorized_keys…` flakes under parallel load:
`relatime` advances atime when a read lands a second after the write (atime == ctime). Main passed it
twice in a row on the same filter; it passes alone.

## Next

1. Operator discussion of future phases (RFU-first plan: `docs/mobile/RFU-PLAN.md`, to be written and approved).
2. Android items held for discussion (versionName injection, partial Collector streams, read timeout, …).
3. On the laptop: build/sign the APK, set `CollectorSession.PinnedApkSha256` in the same commit, run
   2 Android phones + 1 iPhone, record counts in `docs/MOBILE-DEVICE-PROGRESS.md`.
