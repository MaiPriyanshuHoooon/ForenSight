# Common fields — one vocabulary for laptop and phone facts

**Status:** adopted 2026-10-26 with Gateways #26 (Android) and #27 (iPhone).

ForenSight has **one** `Fact` schema (`src/ForenSight.Core/Fact.cs`): `ModuleId`, `SubArtifact`,
`Classification`, `Fields`, `Severity`. A phone scan emits exactly that shape, so every analyzer,
`facts.json`, `case.sqlite`, the correlation engine and the report work unchanged.

What a single schema does **not** give for free is *the same names for the same thing*. This document
is that contract. When a concept exists on more than one platform, it uses the sub-artifact name and the
field names below, on every platform. A later AI or cross-case layer can then ask *"every message to
+91 98xxx 44102, on the laptop and the phone"* as one query over `sub_artifact = 'Messages' AND
counterpart = …`, instead of one query per collector.

## Rules

1. **Names are `snake_case`**, plain English, no OS field names (CLAUDE.md §4A). Times end in `_utc`
   and hold ISO-8601 UTC (`2026-10-25T21:14:03Z`). Durations end in `_seconds`. Sizes end in `_bytes`.
2. **Reuse before you invent.** A sub-artifact that already exists on the laptop keeps its laptop name
   on the phone: `Installed Applications` (not "Installed Apps"), `Browsing History` (not "Browser
   History"). The gateway catalogues used the short names; this document overrides them.
3. **A field that means the same thing has the same name**, even when the source calls it something
   else (`ZSERVICE_PROVIDER`, `CallLog.Calls.TYPE`, `chat.service_name` all become `app` / `direction`).
4. **Decode, don't echo** (§4A/§4B). `direction` is a word, never an Android `TYPE` integer; Core Data
   seconds-since-2001 become `_utc` instants. Where the raw value matters for verification, it may ride
   along as `raw_*` (e.g. `raw_type`), never instead of the decoded value.
5. **Provenance on every phone fact:** `source` names the path that produced the row —
   `collector app` (the Kotlin agent), `adb` (the per-artifact ADB fallback, Gateway #26 §4),
   `adb + collector app` (the Android `Device` row when both contributed), `encrypted backup` (iPhone), or
   `lockdown` (the iPhone `Device` row, read live from the phone's lockdown service). An investigator can
   always say *how* a row was read.
7. **`record_id` on every row that has one:** the source store's own row id (Android provider `_id`, iOS
   `ROWID` / `Z_PK`). It is how an examiner finds the exact row again in the source database when
   verifying a fact; it is not a join key.
6. **Collectors never score.** A `risk_indicator` is a decoded fact ("Sideloaded + can read SMS"),
   never a severity.

## The evidence source (one per scan)

Not a fact: it is `ScanMetadata.EvidenceSource` in the report and the one-row `evidence_source` table in
`case.sqlite`. Same shape for every scan (`src/ForenSight.Core/EvidenceSource.cs`).

| Field | Computer | Android phone | iPhone |
|---|---|---|---|
| `kind` | `Computer` | `AndroidPhone` | `iPhone` |
| `model` | host name | "Samsung Galaxy A54 5G" | "iPhone 13" |
| `manufacturer` | — | samsung | Apple |
| `os_version` | OS description | "Android 14" | "iOS 18.1" |
| `identifier` | machine name | ADB serial | UDID |
| `connected_via` | "Live host" | "USB (ADB)" / "ADB + Collector app v1.0" | "USB (encrypted backup)" |
| `extraction_type` | "Live triage" / "Lab" | "Logical" | "Logical" |

## Shared sub-artifacts

### `Device` — not an act (context)

`model`, `manufacturer`, `os_version`, `serial`, `identifier`, `device_name`, `build_fingerprint`,
`security_patch`, `phone_number`, `imei`, `sim_operator`, `timezone`, `connected_via`, `extraction_type`,
`source`, plus per platform:

| Field | Platform | Meaning |
|---|---|---|
| `sdk_level` | Android | API level (`34`), from `ro.build.version.sdk`. |
| `product_code` | Android | The maker's model code (`SM-A546E`), next to the marketing name in `model`. |
| `sim_state` | Android | `gsm.sim.state` as the phone reports it (`READY`, `ABSENT`, `LOADED,ABSENT` for dual SIM). |
| `bootloader_locked` | Android | `true` when verified boot is green, `false` when orange (unlocked); empty otherwise. |
| `root_indicators` | Android | Decoded root signs: known root-manager packages, `ro.debuggable`/`ro.secure`/test-keys, unlocked bootloader; `none found` otherwise. Curated list, not exhaustive. |
| `device_owner`, `profile_owner` | Android | Device owner / work-profile owners from `dumpsys device_policy`. UNVERIFIED on hardware. |
| `jailbreak_indicators` | iPhone | Known jailbreak apps (Cydia, Sileo, Zebra, Filza, unc0ver, Dopamine…) among the backup's app list; curated, not exhaustive. |
| `mdm_profiles`, `supervised` | iPhone | Installed configuration profiles (MDM enrolment flagged) and supervision, from the backup's profile store; `not in this backup` when the store was not backed up. |
| `airplane_mode` | Android | `true`/`false` at scan time — the checklist asks for it on. |
| `build_version` | iPhone | iOS build (`22B83`), more precise than `os_version`. |
| `product_type` | iPhone | Apple's hardware id (`iPhone14,5`), from which `model` is named. |

`os_version` and `model` here are what `EvidenceSource.EnrichFrom` reads to fill the report header.

### `Messages` — act: message sent / received (Exact)

| Field | Meaning |
|---|---|
| `timestamp_utc` | When the message was sent (outgoing) or received (incoming). |
| `direction` | `incoming` · `outgoing` · `draft` · `failed` · `queued` |
| `counterpart` | The other party's address exactly as stored: phone number, e-mail, short code ("VK-HDFCBK"). |
| `counterpart_name` | Contact name for `counterpart`, when the address book has one. |
| `body` | The text. Never truncated in `facts.json`. |
| `app` | `SMS` · `MMS` · `iMessage` · `RCS` · `WhatsApp` (iPhone, from the backup) |
| `thread_id` | Conversation id — the report groups bubbles by it. |
| `read` | `true` / `false`. |
| `read_utc` | When it was read, where the platform records it. |
| `chat_name` | A group conversation's name (iMessage group), kept apart from `counterpart_name`. |
| `subscription_id` | The phone's subscription id for the SIM that carried it (Android); not a slot number. |
| `attachment_count`, `attachment_names`, `attachment_sha256` | MMS parts / iMessage attachments; hashes `;`-separated in part order. The hash-set analyzer checks each part (see `report-data-contract.md`, phone plain checks). |
| `sent_by_sender_utc` | Incoming only: when the sender's phone sent it (SMS `date_sent`), next to the received time in `timestamp_utc`. |
| `record_count` | Rows merged into this one (an MMS and its parts are one act, §2c). |
| `chat_type` | WhatsApp: `one-to-one` · `group` · `broadcast list` · `status` · `channel` (or `other (chat type N)`). |
| `message_type` | WhatsApp: `Text`, `Image`, `Video`, `Voice or audio`, `Contact card`, `Location`, `Link`, `Document`, `GIF`, `Sticker`, `Deleted for everyone`, or `other (type N)` for a code not corroborated. |
| `attachment_path`, `attachment_type`, `attachment_size_bytes`, `media_title`, `duration_seconds` | WhatsApp media referenced from the message row: the stored path (relative to the app container), mime type, size, title or caption, audio/video length. The media file itself is never opened. |
| `gps_latitude`, `gps_longitude` | WhatsApp location messages only. |
| `shared_contact`, `shared_contact_numbers` | WhatsApp contact card: the name and the numbers in its vCard. |
| `starred`, `deleted`, `chat_hidden`, `chat_archived` | WhatsApp, emitted only when `true`. `deleted` = deleted for everyone: the row is kept, its text is whatever the app left. |
| `whatsapp_id` | WhatsApp address that did not resolve to a number (a privacy id); empty when `counterpart` is a number. |
| `source` | Provenance (rule 5). |

### `Call Log` — act: call (Exact)

`timestamp_utc`, `direction` (`incoming` · `outgoing` · `missed` · `rejected` · `blocked` ·
`voicemail`), `counterpart`, `counterpart_name`, `duration_seconds`, `answered` (`true`/`false`),
`app` (`Phone`, `FaceTime`, `WhatsApp`, … — the VoIP provider where the platform records it),
`subscription_id` (the phone's subscription id for the SIM that carried it — not a slot number),
`location` (the place the phone's own geocoder gave the number, e.g. "Mumbai, India" — about the number,
not where the phone was), `source`. WhatsApp calls (iPhone) add `call_type` (`voice` · `video`), `group_call` (`true`), `participants` (`; `-separated numbers of a group call; `counterpart` is empty for it) and `whatsapp_id` (an unresolved privacy id).

`direction` is `unknown` (Messages and Call Log) when the platform's type code is one ForenSight does not
know; the code itself is kept in `raw_type`.

### `Contacts` — not an act; join keys phone / e-mail

`name`, `phone_numbers` (`;`-separated, as stored), `emails` (`;`-separated), `organisation`,
`account_type` (`com.google`, `com.whatsapp` — shows which apps sync this contact), `times_contacted`,
`last_contacted_utc`, `starred` (`true` when the owner marked the contact a favourite), `source`.

### `Installed Applications` — act: application installed (Exact on Android, Bound on iPhone)

Laptop collectors already emit this sub-artifact; phones use the same name and these fields:
`application` (display label), `package` (Android package / iOS bundle id), `version`, `installed_on`
(UTC), `last_update_utc`, `installer` (`Play Store`, `ADB / sideloaded`, `App Store`, an OEM store…),
`install_type` (`user` / `preinstalled`), `granted_permissions`, `risk_indicator`, `launchable` (Android: `true` when it has a launcher icon a person
can tap; empty when the launcher query was refused), `enabled` (Android: `false` when the app is disabled),
`data_coverage` (on every phone row: what this scan read of the app's own data. iPhone: `parsed — <database>`,
`in the backup, no parser yet (N files)` or `not in the backup`, with the reason where known, e.g. Signal;
Android: the app sandbox is not reachable), `source`.

### `Browsing History` — act: page visited (Exact)

Same name and core fields as the laptop browsers: `url`, `title`, `visit_time_utc`, `visit_count`,
`browser`, plus `record_count` when identical reloads were merged (§2c), `source`.

### `Accounts` — join key e-mail / phone (Android: messaging accounts; iPhone: accounts still signed in)

`account_name`, `account_type` (`com.google`, `com.whatsapp`, `com.samsung.android.mobileservice`…),
`application`, `source`. iPhone adds `owning_app` (the app that created the account), `created_utc` (when it
was added), `status` (`signed in`, `signed out`, `needs re-authentication`, plus `hidden in Settings`) and `services` (`; `-separated: the calendar, contacts, Find My… bindings that hang off the sign-in).
Username-less placeholders and service bindings that repeat their parent sign-in are not emitted; a binding with its own username (an iMessage or FaceTime registration) is its own row.

### `Contact Interactions` — act: contact with a person or group (Range, iPhone)

One row per app, kind, direction and person or group, merged from the system's own per-event record (§2c).
`app` (`WhatsApp`, `Snapchat`, `Gmail`, `Messages`, `Phone`… or the bundle id), `bundle_id`, `kind` (`message`,
`call`, or `other (mechanism N)` for codes ForenSight has not decoded), `direction` (`incoming` · `outgoing` ·
`other`), `counterpart` (number, e-mail or handle), `counterpart_name` (the display name the app held),
`chat_name` (the group or conversation name; an outgoing group message names no single `counterpart` and is counted once, an incoming one keeps its sender beside it), `first_utc`,
`last_utc`, `times_utc` (every event start, `; `-separated, oldest first), `record_count` (events merged), `source`.

### `Notes` — act: note written (Range created..modified, iPhone)

`title`, `body` (the note text; empty for a locked note or one whose text could not be decoded), `attachment_count`
(images and files placed inside the note; their content is not read), `folder`, `account` (`iCloud` or the on-device store),
`created_utc`, `modified_utc`, `locked` (`true`/`false`), `deleted` (`true` when marked for deletion or in Recently Deleted),
`record_id`, `source`.

### `Calendar` — act: event (Range)

`title`, `start_utc`, `end_utc`, `all_day` (`true`/`false`), `location`, `description`, `organizer`,
`attendees`, `account_name`, `account_type` (which app or account owns the calendar), `deleted` (`true`
when the provider still holds an event marked deleted, otherwise empty), `source`.

### `App Usage` — act: application used (Range)

`application`, `package`, `start_utc`, `end_utc`, `duration_seconds`, `source`.

### `Media` — act: photo / video taken (Exact)

`path`, `file_name`, `size_bytes`, `mime_type`, `taken_utc`, `modified_utc`, `dimensions` (`4000x3000`),
`album` (the MediaStore bucket: `Camera`, `Screenshots`, `WhatsApp Images`), `gps_latitude`,
`gps_longitude`, `sha256` (Phase 3), `source`. (A `camera` make/model field is NOT emitted yet; it needs
EXIF, which is Phase 3.)

### `Photos` — act: photo / video taken or saved into the camera roll (Exact, iPhone)

`file_name`, `original_file_name` (only when it differs), `folder`, `kind` (Photo / Video), `type` (Screenshot, Live Photo,
Screen recording...), `timestamp_utc` (the act time: capture time for a Camera shot, else when it reached the library), `taken_utc`, `added_utc`, `gps_latitude`, `gps_longitude` (same names as `Media`; empty when
the phone recorded no location), `origin` (only for shared or other-source items), `hidden`, `favorite`, `deleted`, `deleted_utc` (Recently Deleted), `saved_by` (the app that
saved it, with its bundle id), `name_warning` (only when a name holds hidden direction/format characters, shown as `<U+202E>` tags; the names themselves are kept verbatim), `record_id`, `source`.

### `iPhone Wi-Fi Networks` — act: manual join (Exact), network removed from the list (Exact), iPhone

One row per network. Same names as macOS `Saved Wi-Fi Networks` where they fit: `ssid`, `security_type`, `bssid` (all access points, `; `-joined), `first_seen_utc`,
`last_connected_utc`, `connect_mode`, `user_joined_utc`, `auto_joined_utc`, `how_it_was_added`, `hidden_network`. Plus `status` (Saved on the phone / Removed from the phone's list /
Private-address record only), `captive_portal`, `removed_utc`, `gps_latitude`/`gps_longitude`/`location_utc` (the recorded place of the access point last joined), `private_mac_address`,
`record_count`, `source`. Only `user_joined_utc` (a person chose the network) and `removed_utc` project as acts; an automatic join is the phone reconnecting by itself. No password: the phone keeps it in the keychain.

### `Bluetooth Devices` — not an act

`name`, `address`, `device_type`, `source`.

### `Crash Logs` — not an act

`process`, `timestamp_utc`, `timestamp_local`, `crash_type`, `file_name`, `source`.

`timestamp_utc` comes only from the report's own header, which carries the zone (an iOS `.ips` JSON first
line, or a `Date/Time:` line). A date taken from the FILE NAME is the phone's local time with no zone, so it
goes in `timestamp_local` (`yyyy-MM-ddTHH:mm:ss`, no `Z`) and `timestamp_utc` stays empty.

## Adding a field

Add it here first, in the same commit as the collector that emits it. If two platforms already emit the
concept under different names, rename one — a vocabulary with synonyms is the failure this file exists
to prevent.
