# ForenSight Collector (Android agent)

The on-phone half of Gateway #26 (Option B). A small Kotlin app with **no dependencies** and **no
INTERNET permission**. The host (`src/ForenSight.Modules/mobile/android/`) installs it over ADB, starts
it with a nonce, reads its NDJSON stream through an `adb forward`ed socket, and uninstalls it in a
`finally`. Wire format: [`PROTOCOL.md`](PROTOCOL.md).

It is **read-only**: every permission is a READ permission, every provider is queried, nothing is
inserted, updated or deleted, and nothing is written to phone storage.

## Build (on a machine with the Android SDK — not possible in the cloud sandbox)

```bash
cd android-collector
gradle wrapper --gradle-version 8.7     # once, to create ./gradlew (not committed yet)
./gradlew assembleRelease
```

Sign the release APK with the lab's own key (never commit the keystore):

```bash
apksigner sign --ks forensight-lab.jks --out forensight-collector.apk \
  app/build/outputs/apk/release/app-release-unsigned.apk
```

## Ship and pin it

1. Copy the signed APK to the tool medium: `sidecar/mobile/forensight-collector.apk`.
2. Take its hash: `shasum -a 256 sidecar/mobile/forensight-collector.apk`.
3. Put that hash in `CollectorSession.PinnedApkSha256`
   (`src/ForenSight.Modules/mobile/android/CollectorSession.cs`) in the same commit.

Until step 3 the host **refuses to install the agent** (an unpinned agent is never installed on
evidence) and every artifact takes the ADB fallback, which the report discloses. A medium whose APK
does not match the pin is a hard refusal.

## Verify on real phones (Real-Host Verification Gate)

Run `triage devices`, then `triage scan --device android:<serial> -m all …` on at least two phones
from different OEMs (e.g. Samsung and Xiaomi). Record per-artifact counts, the agent/fallback split from
the footprint log, and anything Play Protect or the OEM blocked, in `docs/MOBILE-DEVICE-PROGRESS.md`.
Check especially:

- `adb install -g` grants SMS/Call log (restricted permissions on Android 10+).
- Play Protect's behaviour on ADB installs (India enhanced fraud protection pilot).
- MMS part hashing and UsageStats (`appops set … GET_USAGE_STATS allow`).
