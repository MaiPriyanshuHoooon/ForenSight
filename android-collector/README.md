# ForenSight Collector (Android agent)

The on-phone half of Gateway #26 (Option B). A small Kotlin app with **no dependencies** and **no
INTERNET permission**. The host (`src/ForenSight.Modules/mobile/android/`) installs it over ADB, starts
it with a nonce, reads its NDJSON stream through an `adb forward`ed socket, and uninstalls it in a
`finally`. Wire format: [`PROTOCOL.md`](PROTOCOL.md).

It is **read-only**: every permission is a READ permission, every provider is queried, nothing is
inserted, updated or deleted, and nothing is written to phone storage.

## Build

Needs JDK 17, the Android SDK (`platforms;android-34`, `build-tools;34.0.0`) and `ANDROID_HOME` set (with
Homebrew's `android-commandlinetools` that is `/opt/homebrew/share/android-commandlinetools`). The Gradle 8.7
wrapper is committed.

```bash
cd android-collector
./gradlew assembleRelease
```

Sign the release APK with the lab's own key, v2 + v3 schemes. The keystore and its password file live at
`keys/forensight-lab.jks` and `keys/forensight-lab.pass` (repo root, gitignored, never committed; alias
`forensight-lab`):

```bash
apksigner sign --ks ../keys/forensight-lab.jks --ks-pass file:../keys/forensight-lab.pass \
  --ks-key-alias forensight-lab --v1-signing-enabled false --v2-signing-enabled true --v3-signing-enabled true \
  --out forensight-collector.apk app/build/outputs/apk/release/app-release-unsigned.apk
apksigner verify --print-certs forensight-collector.apk
```

Signer certificate SHA-256: `7a360597f672a53b3a52562769b99db5b00299ce66799ba019c7a3d9fe10dc84`.

## Ship and pin it

1. Copy the signed APK to the tool medium: `sidecar/mobile/forensight-collector.apk` (gitignored).
2. Take its hash: `shasum -a 256 sidecar/mobile/forensight-collector.apk`.
3. Put that hash in `CollectorSession.PinnedApkSha256`
   (`src/ForenSight.Modules/mobile/android/CollectorSession.cs`) in the same commit.

An empty pin refuses the agent and every artifact takes the ADB fallback, which the report discloses. A medium
whose APK does not match the pin is a hard refusal. Re-take the hash and re-pin whenever the APK is rebuilt or re-signed.
`MobileSafetyTests` checks the pin against the local `sidecar/mobile/` APK when one is present.

## Verify on real phones (Real-Host Verification Gate)

Run `triage devices`, then `triage scan --device android:<serial> -m all …` on at least two phones
from different OEMs (e.g. Samsung and Xiaomi). Record per-artifact counts, the agent/fallback split from
the footprint log, and anything Play Protect or the OEM blocked, in `docs/MOBILE-DEVICE-PROGRESS.md`.
Check especially:

- `adb install -g` grants SMS/Call log (restricted permissions on Android 10+).
- Play Protect's behaviour on ADB installs (India enhanced fraud protection pilot).
- MMS part hashing and UsageStats (`appops set … GET_USAGE_STATS allow`).
