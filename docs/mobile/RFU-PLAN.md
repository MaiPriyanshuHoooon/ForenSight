# Phone triage — RFU plan (draft 2026-10-28, awaiting operator OK)

**Goal:** a fast, solid, general phone triage to demo for RFU (field use). Everything here stays inside
the approved Gateways #26 (Android) and #27 (iPhone): same artifact family, no new acquisition method.
Media hashing and app-specific parsers come after the demo.

Every new sub-artifact meets the CLAUDE.md "Done means" table:
- a noise rule and a `MODULE-INTELLIGENCE-PASS.md` row;
- an "About this artifact" brief, with `template.html` rebuilt;
- a `CorrelationTable` projection, or a not-an-act reason;
- its fields in `docs/schema/common-fields.md`;
- a regression test;
- **UNVERIFIED ON HARDWARE** until a real phone confirms it.

## In the RFU release, in order

| # | Item | What ships | Needs phones |
|---|---|---|---|
| a | Finish Phase 2 | Round-2 iPhone fixes | — ✅ done |
| b | Android field trust | (1) App list status from `pm list packages -s` / `-3`, so a crafted versionName cannot hide or plant an app. (2) A stream timeout or socket error keeps every artifact already streamed, and the raw stream is always hashed. (3) The Collector socket gets a ~5 s read timeout, and the footprint discloses the 127.0.0.1:5037 exposure. | — |
| c | APK and real phones | Build and sign the Collector APK from the current source; pin `PinnedApkSha256`. Install adb and libimobiledevice under `sidecar/mobile/`. Run the Real-Host Verification Gate on ≥2 Android makers + 1 iPhone seeded with known messages and calls. Record counts in `docs/MOBILE-DEVICE-PROGRESS.md`. Fix what it finds. | **Yes** |
| e1 | Phone file system (#1) | One interface, `IPhoneFileSystem`: open a file by (domain, path); list a domain. First implementation: the decrypted iPhone backup. Parsers never care how a file was obtained. | — |
| e2 | Parser registry and coverage report (#2) | Each parser declares the app id, the files it needs, the versions it supports and the facts it emits. Per-app coverage: *installed / data reachable / not reachable by this method*. Every installed chat app shows up before we parse it. | — |
| e3 | Schema fingerprints (#3) | A database whose tables or columns do not match a known schema is disclosed as "schema not recognised", never returned as nothing. | — |
| e4 | Evidence manifest (#6) | SHA-256 of every file pulled from the phone (backup databases, crash reports, APK, raw streams), one CSV in the case folder. | — |
| e5 | Parallel parsing (#7) | Backup databases parsed in parallel through `context.Workers` / `CapWorkers`, measured on a real backup. | — |
| d1 | SIM, carrier, subscriptions | iPhone: ICCID and phone number from lockdown. Android: SIM state and subscriptions from `dumpsys` (isub / telephony.registry). | Yes (OEM output varies) |
| d2 | Wi-Fi networks | iPhone: known networks from the encrypted backup. Android: saved networks from `dumpsys wifi`, disclosing what each OEM hides. | Yes |
| d3 | iPhone accounts | `Accounts3.sqlite` (HomeDomain) → `Accounts`, same fields as Android. | Yes (check it is in a real backup) |
| d4 | iPhone extras from the backup | `interactionC.db` (who the owner interacts with), Notes, keyboard learned words if present, a Health summary only if it is quick. **Each one is checked in a real backup before it is built.** | Yes |
| d5 | Photo EXIF location | Only if cheap (EXIF GPS from media already listed). Full media hashing waits. | — |
| f | Demo polish | Device card, Communications view, the new general artifacts and the coverage report read well; GUI Scope step; a short demo script (commands + what to show). | Yes (real report) |

The architecture items (e1 to e3) come before the new artifacts (d), so d3 and d4 are built on the
phone file system and the registry from the start. The order is therefore a → b → c → e1–e5 → d1–d5 → f.
Phone runs for c, d and f are batched into as few sessions as possible.

## Can wait unless cheap

- #5 cross-app identity graph
- #4 golden corpora from real phones (c starts one)
- #10 media blurring in the report
- #8 APK release pipeline and #9 Android fallback trust, which b and c cover

## Later, after the RFU demo (not started without the operator's go-ahead)

1. **Phase 3, media:** hashing against VICS/CAID/known-bad, `Photos.sqlite`, app media folders.
2. **App parsers, one app at a time, on the e2 registry:** WhatsApp first, then Telegram, Snapchat,
   Signal, Discord, Instagram and the rest.
3. **Lab full-file-system import** (Cellebrite / GrayKey / checkm8 images). A new acquisition family,
   so it needs a **new Gateway Review**.

## Later, needs a full file system (not reachable at triage)

- iOS notifications database
- iOS Biome / KnowledgeC
- iOS Significant Locations (`routined`)
- Android Digital Wellbeing
- Chrome and Samsung Internet history on Android (app-private storage)

## Held Android items (not RFU-critical, after b)

- MED: ContentQueryParser last-row fabrication (`--projection _id` cross-check).
- LOW:
  - install a 0600 scratch copy of the hashed APK;
  - partial mms/usage/media rows flagged NOT COLLECTED;
  - `subscription_id` read with `Str`;
  - Kotlin media path when `DATA` is null;
  - `HelloProblem` on a malformed first line;
  - logcat raw-byte hash;
  - socket source-tripwire test.
