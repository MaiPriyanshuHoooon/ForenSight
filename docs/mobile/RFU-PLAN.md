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
| d3 | iPhone accounts | `Accounts3.sqlite` (HomeDomain) → `Accounts`, same fields as Android. **Built 2026-10-30**: present in the kept backup (262 KB, 19 rows); **Rule revised after review (same day):** the first rule (parent-less, active, authenticated, visible) kept 7 and dropped real sign-ins. Measured on the 19 rows: 10 parent-less rows (7 with a username and active, authenticated and visible; 2 with a username but signed out, active 0 and authenticated 0, both iTunes Store; 1 Holiday Calendar with no username, hidden) and 9 child rows (6 with an empty username: CalDAV, CardDAV and IMAP Notes, 2 each; 3 with the parent's own username: CloudKit, Find My, Find My Friends; all active, authenticated and visible). New rule: drop only rows with no username and child rows whose username is empty or equals the parent's; keep the rest with a decoded `status`. Result: 9 kept (was 7), 10 removed (was 12); no child on this phone has a distinct username (the iMessage/FaceTime path is covered by a synthetic test only). UNVERIFIED-ON-HARDWARE beyond that one iPhone 15 Pro / iOS 26.3.1. | Yes (check it is in a real backup) |
| d4 | iPhone extras from the backup | `interactionC.db` (who the owner interacts with), Notes, keyboard learned words if present, a Health summary only if it is quick. **Each one is checked in a real backup before it is built.** | Yes **Built 2026-10-30** against the kept backup: `interactionC.db` (46 MB, 49,037 events, merged to 1,954 rows) and `NoteStore.sqlite` (2.2 MB, 105 notes, 102 kept, bodies decoded on all 102). **Keyboard learned words skipped:** `LocalDictionary` is 8 plain lines (too small to be a sub-artifact) and `user_model_database.sqlite` (7 MB) holds opaque model records, not words; it would need a non-SQLite text reader outside the parser registry. **Health summary skipped:** `healthdb_secure.sqlite` is in the backup but a summary is not quick (sample types, units and a per-type schema), and it is not core triage. UNVERIFIED-ON-HARDWARE beyond that one iPhone 15 Pro / iOS 26.3.1; interaction mechanism codes other than 4 (message) and 16 (call) are undecoded and shown as `other (mechanism N)`. |
| d5 | iPhone Photos (camera-roll metadata and GPS) | `Media/PhotoData/Photos.sqlite` (CameraRollDomain) via the Gateway #27 amendment (2026-10-30) → `Photos`: file name, folder, kind and type, taken/added/modified time, `gps_latitude`/`gps_longitude`, hidden, favourite, Recently Deleted, saving app. No media bytes are opened or hashed (Phase 3 stays separate). **Built 2026-11-02** against the kept backup: Photos.sqlite is 303.5 MB, **4,980 assets** (3,570 photos, 1,410 videos; the earlier "205 images + 53 videos" counted DCIM files present in the backup, the database lists the whole library). 2,578 have a real location (2,390 carry Photos' -180 "no location" marker, 12 are stored 0,0; all 2,402 left empty). 75 are in Recently Deleted (70 photos, 5 videos), 102 hidden, 82 favourites. Types: 669 screenshots plus 235 more detected by Photos, 189 Live Photos, 47 screen recordings, 55 cinematic, 15 slo-mo, 2 time-lapse, 1 panorama. Saving app on 4,828 (Camera 2,196, WhatsApp 785, SpringBoard 625, Snapchat 445, Instagram 249, Google Photos 90). Column emptiness: `original_file_name` is kept only where it differs from the stored name (1,688); the remaining Photos columns, which are empty or constant (cloud state, face/scene analysis, highlight links) are not read. Nothing is removed: every asset is a person's capture or save. Parse time 55 ms. **Review fixes (2026-11-02):** `timestamp_utc` is the act time: the capture time only when the saving app is Camera, else the time it reached the library (WhatsApp saves: 785, of which 50 were added over a day after capture; Camera: 2,165 of 2,196 added within 2 minutes of capture). `origin` is set only for shared-library, shared-album, another-iCloud-user or an unseen `ZSAVEDASSETTYPE`; on this backup it is empty on all 4,980 (`ZSAVEDASSETTYPE` is 3 everywhere, library-scope, share and `ZCLOUDISMYASSET` columns are NULL), so the shared path is synthetic-tested only. An asset with an origin is not projected as the owner's act. `deleted` follows `ZTRASHEDSTATE` (75; no leftover trashed dates here). One asset has a pre-2001 capture date (1979-12-31, a Snapchat image) and is now kept as a date. `modified_utc` dropped: it is later than the added time by over a minute on 3,947 of 4,980 assets and 2,098 of those were never edited, so it is Photos housekeeping. `folder` kept (11 values, needed to find the DCIM file in Phase 3). Subtypes 1, 100, 102 and 104 are shown as `other (subtype N)`: only 2, 10, 101 and 103 were corroborated on this phone. The `ZGENERICASSET` path was removed (unmeasured). UNVERIFIED-ON-HARDWARE beyond that one iPhone 15 Pro / iOS 26.3.1. | Yes |
| d6 | iPhone Wi-Fi networks | Gateway #27 Phase 4 ("Notes, Wi-Fi") → `iPhone Wi-Fi Networks`, one row per network from `com.apple.wifi.known-networks.plist` (SystemPreferencesDomain, parsed with the macOS known-networks reader), `com.apple.wifi.removed-networks.plist` (HomeDomain) and `com.apple.wifi-private-mac-networks.plist`. **Built 2026-11-03** against the kept backup: 66 networks = 2 saved + 64 removed from the list (no network is in both). Of the 2 saved: 1 last joined by the owner, 1 auto-joined by the phone; 2 have access points (6 BSSIDs in all, each with a recorded location), 2 have a private address, 2 are flagged captive. **Review fixes (2026-11-03):** every access-point position is listed in `locations` (the newest association is `gps_latitude/longitude`); 6 positions on the 2 saved rows. A removal says how many others went in the same minute (`removed_with_others`, 62 of 64) and the footprint line says "62 of 64 removals within one hour; the list records no actor". The private-address plist holds only a "scanned networks" list on this phone (2 entries, 0 joined), so it adds nothing: scanned-only networks are machinery, and the one private address comes from the known-networks plist (1 of 2 saved rows). No row has a non-UTF-8 name or a hidden character, no BSSID was rejected, 0 entries were skipped. **All 64 removals carry one time within a single hour** (3 distinct days across the list, 62 in one hour), the shape of a network-settings reset; the plist does not say who or what removed them, so the status is "Removed from the phone's list". Security types on the 66: WPA2 40, WPA/WPA2 20, WPA2/WPA3 4, WPA/WPA2/WPA3 1, OWE 1. Field emptiness: the join, location, private address and access-point fields are filled only on the 2 saved rows by nature; `hidden_network` is empty on all 66 (emitted only when true). Not emitted: `com.apple.wifi.plist` (36 settings, no network list) and `nearby-recommended-networks.plist` (empty, and the system's own suggestions). No password exists in these files (keychain). Projection: a manual join (`user_joined_utc`) and a removal (`removed_utc`) are acts; an automatic join is the phone reconnecting and is not. Real-backup Wi-Fi names are not recorded in any doc or test. UNVERIFIED-ON-HARDWARE beyond that one iPhone 15 Pro / iOS 26.3.1. | Yes |
| d7 | iPhone WhatsApp (chats and calls) | Gateway #27 Phase 4. `AppDomainGroup-group.net.whatsapp.WhatsApp.shared`: `ChatStorage.sqlite` → shared `Messages` (`app = WhatsApp`, so chats line up with iMessage and SMS in the Communications view and the correlation engine; the Android path has no WhatsApp parser to match), `CallHistory.sqlite` → shared `Call Log` (`app = WhatsApp`, `call_type`, `group_call`, `participants`), with `ContactsV2.sqlite` and `LID.sqlite` read once per backup (`WaIdentity`) to turn the app's privacy ids (`…@lid`) back into numbers and names. Media is referenced from the message row only (stored name, path, size, mime): no media bytes are opened or hashed (Phase 3). **Built 2026-11-03** against the kept backup: ChatStorage.sqlite is 313,176,064 bytes, 358,913 message rows in 765 chat sessions; **344,141 kept in 418 chats**, 14,772 removed with counts in the footprint: 11,191 group and system notices (types 6 and 10), 800 channel posts (`@newsletter`), 2,781 protocol rows with no text and no media (types 12, 19, 28, 30, 46, 51, 57, 59, 63, 66, 68, 75). Kept by type: Text 300,200, Sticker 15,984, Image 8,819, Link 8,441, Deleted for everyone 2,475, Document 2,470, Video 2,176, Voice or audio 2,080, GIF 311, Location 77, Contact card 59, and 'other (type N)' 1,049 rows over 18 codes that carry text or media (20: 347, 42: 300, 38: 120, 41: 79, 23: 56, 39: 40, 43: 32, 54: 17, 24: 14, 34: 10, 65: 10, 33: 7, 32: 6, 25: 5, 27: 3, 31/53/60: 1 each) and are not decoded because no code beyond the named ones was corroborated. 235,084 incoming, 109,057 outgoing; 240,553 one-to-one, 103,584 group, 4 status; 2024-03-20 to 2026-10-31. Who: 235,003 of 235,084 incoming rows resolve to a number (99.97%; group senders through the group-member table, privacy ids through LID.sqlite ZWAZACCOUNT/ContactsV2), 209,097 carry a name, 77 stay as an unresolved id (`whatsapp_id`), 4 status rows name no sender; 240,505 of 240,553 one-to-one rows have a number. An outgoing group message names no single person (`counterpart` empty, group in `chat_name`). Deleted-for-everyone rows (2,475) are kept and flagged `deleted`; 239 of them still carry text. Media rows 32,791 (27,590 with a stored path, 32,786 with a mime). Not read: delivery/read receipts (`ZWAMESSAGEINFO`), edits, reactions, `ZPUSHNAME` on the message (an encoded token, not a name), the group roster/membership-change tables, the spotlight and payment tables. Calls: CallHistory.sqlite 139,264 bytes, **276 call events** (207 aggregates): 144 outgoing, 86 incoming, 46 missed; 152 video; 169 connected; 1 group call (2 rows list participants); 274 of 276 name a person. Participant rows hang off the aggregate, not the event. No `-wal` exists for any WhatsApp database in the backup. Time: extract 4.4 s (decrypt of 313 MB), identity maps 0.24 s, chats 7.2 to 9.1 s for 358,913 rows (single SQLite reader, left serial), calls 27 to 50 ms. Field emptiness (344,141 rows): `counterpart` 335,983, `counterpart_name` 310,073, `body` 310,804, `chat_name` 103,584, `sent_by_sender_utc` 234,895, `attachment_*` 32,791 to 27,590, `media_title` 12,588, `gps_*` 77, `shared_contact*` 59, `starred` 17, `deleted` 2,475, `chat_hidden`/`chat_archived` 0 (emitted only when `ZHIDDEN`/`ZARCHIVED` is 1; `ZHIDDEN` sums to 126 over the sessions but no kept message row has the value 1, so its meaning is unverified). Not WhatsApp Business (`…WhatsAppSMB.shared`): unverified, not registered. UNVERIFIED-ON-HARDWARE beyond that one iPhone 15 Pro / iOS 26.3.1. | Yes |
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

## e1–e5 build plan (Opus, 2026-10-29)

**What exists.** `IosBackup.Extract(domain, path)` / `List(domain, prefix)` already are the phone file system, and parsers already take a plain path (`Func<moduleId, path, List<Fact>>`). The `Databases` table in `IosPhoneModule` is the seed of the registry. `RequireTables` catches a missing table only as a generic failure; a missing column silently becomes null. `SHA256SUMS.txt` already hashes every case file, and `HashExport` already writes `hashes/<module>.csv`. Parse is 8 s of a 47 min scan. Android reads records, not files, so it is out of e1 and takes part only in e2 (coverage) and e4 (stream, logcat, APK rows).

**e1: no `IPhoneFileSystem` interface yet.** One implementation (the backup) serves d3, d4 and later WhatsApp. The interface is extracted when a second source exists (lab full-file-system import, its own gateway).

| Commit | What | Regression test |
|---|---|---|
| C1 e1 | `IosBackup.DomainFileCounts()`; `ExtractDatabase` (main + `-wal`/`-shm` side by side) only if the kept backup lists WAL files | WAL-only row parsed; domain count on the fixture |
| C2 e2 | `IosParser` record (app id, domain, path, sub-artifact, name, verified-on, schema, parse) replaces `Databases` | tripwire: every parser has a schema and a briefed sub-artifact |
| C3 e3 | `SchemaGap(conn, schema)`: missing table → "SCHEMA NOT RECOGNISED — …", no parse; missing column → parse + disclose; non-SQLite → "not an SQLite database"; extra columns ignored | missing column, missing table, random bytes |
| C4 e2 | `PhoneCoverage`: `data_coverage` on every Installed Applications row (parsed / in the backup, no parser yet (N files) / not in the backup; Android: sandbox not reachable); footprint line lists every chat app found | WhatsApp in backup, Signal not, Android constant |
| C5 e4 | `Phone Evidence Manifest` facts (path, object_hashed, sha256 of the decrypted copy actually parsed, size, stored_as, used_for) from `Extract`, crash logs, APK, stream, logcat → `hashes/mobile.*.csv` via `HashExport`; NotAnAct, brief, schema doc | fixture sms.db hash, crash file hash, stream hash |
| C6 e5 | `Parallel.For` over the registry with `context.CapWorkers`, results in registry order | same facts at 1 worker and default; corrupt AddressBook loses only Contacts |

**Measured on the kept backup (counts only):** parse time before/after C6 (median of 3), decrypted DB sizes (peak memory), WAL/SHM rows for the 4 DBs and the d3/d4 candidates, AppDomain matches and chat-app states, schema gaps (expected 0), manifest row count, per-sub-artifact counts unchanged.

**Measured 2026-10-30 (audit/review fixes, counts only):**
- **WAL/SHM (e1 C1):** 0 `-wal`/`-shm` rows in Manifest.db for sms.db, CallHistory.storedata, AddressBook.sqlitedb, History.db, Accounts3.sqlite, interactionC.db and NoteStore.sqlite (3 WAL files in the whole 122,807-file backup, none of them these). `ExtractDatabase` is therefore not built; build it only if a future backup lists a WAL for a parsed database.
- **Peak memory (S3):** decrypted parsed DBs total 22.5 MB (sms 7.9, AddressBook 12.8, CallHistory 1.4, History 0.4); at most 4 are held at once, each as encrypted + decrypted bytes, so the parallel parse peaks near 50 MB. The larger cost is Manifest.db (213 MB encrypted, read and decrypted once in `IosBackup.Open`, about 430 MB transient, sequential, before the parallel parse). Both are far below 1 GB, so no code change; d3's interactionC.db (46 MB) fits the same budget.

**Gateway check:** e1–e5 are inside #26/#27. d3/d4 (Accounts3.sqlite, interactionC.db, keyboard words) are not named in #27 §6; same acquisition method, so a one-line §6 amendment, operator to confirm.

**Operator decisions (2026-10-29):** no `IPhoneFileSystem` interface yet; e4 ships as a **CSV only** (`phone/evidence-manifest.csv` in the case folder, covered by SHA256SUMS, not a report table, so no facts, brief or NotAnAct line), scoped to the files ForenSight read; `data_coverage` on every installed-app row; e5 kept; d3/d4 covered by a one-line Gateway #27 §6 amendment.
