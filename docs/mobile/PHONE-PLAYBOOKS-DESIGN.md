# Phone playbooks — design (operator APPROVED 2026-10-29: PH-1..PH-3, PH-5..PH-6, the app families and the PII fix; PH-4 waits for the Android run)

## FINAL phone set (operator APPROVED 2026-10-29, after the over-engineering review)

An independent review found the 53-row catalogue below padded. About 8 rows are real two-record
correlations. The rest are single-record signals, annotations on another finding, normal life, or
time-only links in disguise. **The approved set is 8 playbooks.** The catalogue further down is kept only
as the record of what was considered. The verdicts below supersede it.

| # | Playbook | Absorbs | Status |
|---|---|---|---|
| 1 | PH-1 One-time code passed on | PH-32 (new login after the code) as an optional step | built (`02aac5f`); PH-32 step to add |
| 2 | PH-2 Sideloaded app with takeover access | PH-35 heuristics, PH-48 APK from a message, PH-49 SMS sent by an app (optional steps, field adds gated on the Android run) | built; steps to add |
| 3 | App family installed → used: remote control, anonymity, crypto wallet (no exchanges), vault, wipe tool | PH-3, PH-7, PH-8, PH-9, PH-23. Reported as **1 playbook × 5 families**; a new family is a catalogue entry, not a new playbook | built; wipe-tool ids to add |
| 4 | PH-5 Link in a message opened | PH-18 removed-history entry, PH-30 eSIM-scam link (its new-SIM step dropped: time-only) | built |
| 5 | PH-6 Paid the person who contacted you: payee = number, **UPI id** or **wallet address** | PH-25, PH-26, PH-27, PH-39 (call duration and app as step detail, no scam labels) | built (number only); widen |
| 6 | PH-11 Flagged media received and passed on | PH-10 as step 0, PH-42 as the recipient count | needs the hash-set analyzer to read `attachment_sha256` |
| 7 | PH-17 App used, then removed: catalogue families only, via `AnchorFinal` (no new step type) | — | to build |
| 8 | PH-31 Someone's code used to take over their account | — | to build; check on Android that the account name is the number |

- **Pending:** PH-4 call forwarding (expect a cut after the Android run).
- **Deferred:** PH-12, PH-36 (first in the app-parser backlog), PH-43, PH-46 (cross-device gateway).

**Not playbooks, but worth building as plain checks:**
- the hash-set analyzer over message attachment hashes;
- the watchlist analyzer extended to numbers, UPI ids, wallets and IMEIs;
- BIP-39 seed phrase as a PII pattern;
- the Echap stalkerware list as a single-record signal;
- root/jailbreak and MDM as device posture.

**Engine: phone items join the generic safety net.** `ActEvent.HasItem` counted only paths, hashes,
volumes, endpoints and pids, so phones had no Layer 2–3 safety net. Package and counterpart become items,
with the hub cap on high-degree counterparts.

**Cut engine additions:**
- bank-account mask, BSSID, ICCID, Bluetooth, volume-UUID and sender-ID join kinds;
- the "record missing" step type;
- the full bank-SMS amount parser;
- scam-type labels;
- side-by-side links on a phone (one owner reduces them to pure time proximity).

The case-input file survives only as a numbers / UPI / wallet / IMEI watchlist.

**Cut rows, by reason:**
- Signals or posture: PH-13, PH-35, PH-40, PH-52, PH-53.
- Annotations on another finding: PH-19, PH-20, PH-47.
- Normal life: PH-22, PH-24, PH-38, PH-41, PH-44, PH-45.
- Time-only links: PH-28, PH-29.
- Weak or covered elsewhere: PH-14, PH-15, PH-16, PH-21, PH-34, PH-37, PH-50, PH-51.


New rows in `CorrelationTable.Playbooks`, inside the approved correlation gateway (§3.4b: "a new row is
table data, not new engine code"). The engine's hard rule holds throughout: **records link only through
an identifier both name; time only orders records that are already linked.**

Measured on the verified iPhone (run 5, `2026-CF-0105`): 3,571 dated acts, 0 linked findings, because
every existing playbook is a computer playbook. The counts below were read from that run's `facts.json`
without printing any message text.

## Build

### PH-1 "One-time code passed on" (g3 Accounts) — iPhone + Android

The fraud pattern ("tell me the OTP you just got"), linked by the **code itself**. The code is an
identifier both records carry, so no time-only link is needed.

| # | Step | Source | Link | Strength |
|---|---|---|---|---|
| 0 | Code received | Messages, incoming, the body carries code wording (OTP / one-time / verification code) plus a 4–8 digit code | anchor | — |
| 1 | Code sent on | Messages, **outgoing**, the body contains the same code, sent to a counterpart that is not the code's sender, within 30 min after step 0 | code value | strong (record) |
| 2 | Call with that person (optional) | Call Log, the same counterpart as step 1, before step 1 | counterpart | strong (identity) |

- **Severity:** High when step 2 matched **and** the recipient is not in Contacts. Medium otherwise.
- **Guards:**
  - The recipient is not the phone's own number (Device `phone_number`).
  - The recipient is not a short-code / sender-ID address (`VK-HDFCBK`): replying a code to the service is a normal verification.
  - The code is not a common number (a year, an amount in the same message).
- **Other explanations:** shared with family on purpose; a code for a shared account.
- **Measured:** 263 incoming code messages (221 distinct codes) and 36 outgoing messages, giving **0 findings**. That is correct: nothing on this phone was passed on. A positive is proved by a fixture.
- **Engine work:**
  - a `Code` join kind and a normaliser that pulls the code from the code wording;
  - a Contacts lookup set, for the "not a saved contact" guard. Contacts stays not-an-act; it is only consulted.
- **Ceiling:** SMS/iMessage only. WhatsApp text bodies are not collected yet (app parsers come after RFU).

### PH-2 "Sideloaded app with SMS or accessibility access, then used" (g7 Execution) — Android

| # | Step | Source | Link | Strength |
|---|---|---|---|---|
| 0 | Installed from outside a store | Installed Applications, `install_type=user`, sideloaded installer (`AndroidApps.IsSideloaded`) | anchor | — |
| 1 | Holds a takeover permission | the same row's granted permissions: read/receive/send SMS, accessibility, notification listener, device admin | same record | record |
| 2 | Used | App Usage, the same package, after install | package | strong (identity) |

- **Severity:** High with SMS or accessibility access plus usage. Medium without usage.
- **Also a strong signal on step 0** (research: KYCShadow, Android "God Mode" trojans): the package has
  **no launcher icon** (not in the launchable set the module already reads), which is how the stage-two
  payload hides. The app name mimicking a bank or a government body ("KYC", "RTO challan") is shown,
  never scored.
- **Guards:** the installer is not a store. Exclude the phone maker's own packages (prefix of `ro.product.manufacturer`).
- **Other explanations:** an enterprise or work app installed by IT; a developer's own test build.
- **UNVERIFIED ON HARDWARE** like the rest of Android: fixture-tested only, until the Android run.

### PH-3 "Remote-control app set up, then used" (g4 Internet) — Android, iPhone partly

The screen-share fraud: a caller makes the victim install AnyDesk, TeamViewer QuickSupport or RustDesk
and read out the access code. The RBI and NPCI have warned about this since 2019.

| # | Step | Source | Link | Strength |
|---|---|---|---|---|
| 0 | Remote-control app installed | Installed Applications, the package in a remote-access catalogue (AnyDesk, TeamViewer/QuickSupport, RustDesk, AirDroid, ScreenConnect…) | anchor | — |
| 1 | Used | App Usage, the same package | package | strong (identity) |
| 2 | Code passed on (optional) | PH-1's step 1 with a code from that app's own SMS | code | strong |

- **Severity:** High on Android when the install is a user install with an exact time and step 1 matched. Medium otherwise.
- **iPhone ceiling:** the install time is only an upper bound and App Usage is not in a backup, so the iPhone finding stays at step 0, Medium.
- **The call that started it is NOT linked.** A caller and an install share no identifier, and 126 incoming calls from unsaved numbers on the reference phone show how weak a time-only link would be. The finding says so.

### PH-4 "Calls forwarded to the number that asked for it" (g3 Accounts) — check on real phones first

The `*401*<number>#` / `*21*<number>#` scam: a fake courier or telco caller makes the victim dial a
forwarding code, so the bank's OTP calls ring the fraudster. India's DoT suspended USSD forwarding on
2024-04-15, and the scam moved to other codes.

| # | Step | Source | Link | Strength |
|---|---|---|---|---|
| 0 | Forwarding code dialled | Call Log, outgoing, a number starting with `*401*`, `*21*`, `**21*`, `*61*`, `*62*` or `*67*` that carries a target number | anchor | — |
| 1 | That target had called | Call Log / Messages with the **target number** as counterpart, before step 0 | the forwarding target (identity) | strong |

- **Gate:** build only if a real Android phone and the iPhone record a dialled MMI code in their call log. iOS call history may not store it. Check on the Android verification run; until then, design only.

### PH-5 "Link in a message was opened" (g4 Internet) — iPhone now, Android when browser history is reachable

Smishing: "your parcel is held / KYC expires, tap here".

| # | Step | Source | Link | Strength |
|---|---|---|---|---|
| 0 | Link received | Messages, incoming, the body carries a URL | anchor | — |
| 1 | Opened | Browsing History visit to the **same URL** (normalised: scheme, `www.`, trailing slash and case folded; query kept), after step 0 | URL | strong (record) |
| 2 | App installed after (optional) | PH-2 / PH-3 anchor whose install follows step 1 | — | **not linked**: shown only when PH-2/3 fires on its own |

- **Severity:** Medium. High when the sender is not a saved contact and is not a registered sender ID (`XX-NAME`).
- **Guard:** join on the exact link, never on the site. A site-only join matched youtube.com on the reference phone.
- **Measured:** 568 incoming messages with links (61 sites), 1 site in Safari history, and 0 exact-link matches expected.

### PH-6 "Paid the person who called" (g3 Accounts) — both

| # | Step | Source | Link | Strength |
|---|---|---|---|---|
| 0 | Contact by a number | Call Log / Messages with counterpart N | anchor | — |
| 1 | Payment to that number | an incoming bank/UPI SMS naming payee N (`98xxxxxxxx@ybl`, "to 98xxxxxxxx"), after step 0 | the number | strong (identity) |

- **Severity:** High when N is not a saved contact. Medium otherwise. Paying a saved friend is normal, so the "Other explanations" line says so.
- **Measured:** 3 distinct payee numbers in bank SMS, 0 matching a counterpart.

### App families (one playbook row each, same shape as PH-3: installed → used, linked by package)

Each family extends the existing `Family` catalogue (`CorrelationTable.CatalogueFamilies`) with Android package
names and iOS bundle ids. The iPhone stops at "installed" (no App Usage in a backup).

| Row | Family | Examples |
|---|---|---|
| PH-3 | Remote control | AnyDesk, TeamViewer/QuickSupport, RustDesk, AirDroid, ScreenConnect |
| PH-7 | Anonymity | Orbot, Tor Browser, Onion Browser, and VPN apps the existing Anonymity family names |
| PH-8 | Crypto wallet *(new family)* | Trust Wallet, MetaMask, Exodus, Coinbase Wallet, Binance |
| PH-9 | Hidden vault *(new family)* | Calculator-vault / photo-hider apps (package names checked against the store listings) |

Every name is a lookup, never a score on its own. A catalogue entry that matches nothing on a real phone
stays in the catalogue.

That makes **9 phone playbooks** (PH-1 to PH-3 and PH-5 to PH-9), plus PH-4 once real phones show it is
reachable. More arrive with the WhatsApp and Telegram parsers, and with a full file system later
(notifications, KnowledgeC, Biome, locations).

## Research (2026-10-29)

- **Indian Android banking trojans:**
  - Microsoft (2023) found APKs sent over WhatsApp with fake bank and KYC lures.
  - KYCShadow (2026) asks for VPN and unknown-source installs, then drops a payload with no launcher icon that intercepts SMS and runs USSD codes.
  - The "God Mode" reporting covers accessibility abuse for overlays and silent fraud.
  - These shape PH-2.
- **Screen-share fraud:** the RBI's 2019 AnyDesk alert, and Indian police and NPCI guidance. These shape PH-3.
- **Call forwarding:** the DoT's 2024 USSD forwarding suspension, the cyber-cell advisories, and the codes in circulation. These shape PH-4.
- **Stalkerware:** Echap's `stalkerware-indicators` (package names, and an MVT STIX file) is the open catalogue behind MVT, spytrap-adb and AndroDR. It is a candidate sidecar list for a **single-record signal** on Android Installed Applications. It is not a playbook, and it is not built here: it would be a new sidecar input, offered separately.
- **iPhone MDM / configuration profiles:** an unknown profile is the main stalkerware indicator on an iPhone, and MVT reads it from a backup. That is a new artifact, not a playbook. Add it to RFU d4, checked in the kept backup first.

## Decline (recorded as results, not gaps)

| Candidate | Why not |
|---|---|
| Same counterpart across SMS, calls and WhatsApp/Instagram calls | 18 counterparts on ≥2 channels, **all saved contacts**: this describes every friend, not an act to investigate. It belongs in the Communications view (RFU f) as a "channels" column, not as a finding. |
| Unsaved caller, then a remote-control install or a bank debit (side by side) | No identifier is shared between the caller and the bank, so time alone would make the link, which the rule forbids. Measured: 1 of 113 debit SMS falls within 30 min of an unsaved incoming call. PH-1 catches the version of this that leaves a shared identifier. |
| Frequent unsaved number | 156 unsaved numbers, 7 with ≥5 records, 0 on two channels. That is delivery and service calls; a lead list, not a finding. Also a Communications-view column. |

## Fix alongside (noise, not a playbook)

**The 722 PII hits are not bank SMS.** 583 of them are `PHONE_NUMBER` matches on the phone's own
Contacts (346) and Call Log (237), where the field *is* a phone number by definition. All are Medium,
and they flood the report.

**Rule:** skip a PII hit when the matched field is the record's own identifier: Contacts
`phone_numbers`/`emails`, and Call Log / Messages `counterpart`. Hits inside message bodies stay:
UPI ids (18), checksum-valid Aadhaar (7) and e-mail (11). Expected result: 722 → about 139.

**Also:** on a phone scan, the coverage table should say "not applicable to a phone" for computer
playbooks, instead of "not evaluable: windows.* did not run".

## Done means (CLAUDE.md table)

- Each playbook gets a positive and a negative fixture test.
- PH-1 is checked on the kept iPhone backup (0 findings, and no false positive).
- The PII rule gets a `MODULE-INTELLIGENCE-PASS.md` row with its measured before/after counts.
- No new sub-artifacts, so no new briefs or projections beyond the code key.

## Full phone catalogue (planning, awaiting operator OK)

Operator, 2026-10-29: *"make the playbooks for like every possible outcome for generally a whole phone
triage."* This section names every outcome a whole phone triage should name, including the ones today's
data can't reach yet, and says what each needs. PH-1 to PH-9 above are approved and are **not changed
here**. PH-4 is being built separately. The new rows are PH-10 to PH-53.

**The engine rule holds for every row:**
- Records link only through an identifier both of them name.
- Time only orders records that are already linked.
- An account-only side-by-side link is allowed only between rare kinds, and is capped at Medium.

Every row was checked against that rule. A candidate that could only be joined by time, by place
proximity or by "same owner" is in the decline table at the end.

**Data status key**
- **now**: fires on sub-artifacts collected today. At most it needs a normaliser or a lookup in the engine.
- **now + sidecar**: as "now", plus a new operator-supplied list (watchlist, catalogue, lexicon, case input).
- **field add**: one more field or source on an artifact family that is already approved. No gateway is needed, but it must be checked on a real phone.
- **RFU d1 to d5**: the item in `RFU-PLAN.md`.
- **media hashing**: Phase 3 (`Photos.sqlite`, media SHA-256).
- **app parser: X**: needs that app's parser on the e2 registry.
- **full FS**: needs a full file system. The Lab FFS import is a new acquisition family, so it needs its own gateway.
- **cross-device**: needs one case holding ≥2 evidence sources (phone + laptop). That is a new correlation scope, so it needs its own gateway.

**IN** marks a pattern that is specific to Indian fraud (I4C, RBI and police advisories).

**New identifier kinds the engine needs.** `Code` (PH-1) and `URL` (PH-5) are already planned. This section adds:

| Identifier | Normalisation |
|---|---|
| UPI id | lower-case VPA |
| Bank account | bank sender ID + masked number, from a **bank-alert normaliser** |
| Wallet address | already checksum-validated by the PII engine |
| BSSID | lower-case MAC |
| ICCID / `subscription_id` | as stored |
| Sender ID | `XX-NAME`, with the prefix stripped |
| Bluetooth address | as stored |
| Removable volume UUID | the `XXXX-XXXX` in an Android storage path |
| Package + user/profile id | as stored |
| File name + size | as stored |

**Case inputs** are things the operator types in or loads per case: a watchlist of numbers, UPI ids, wallets and IMEIs, the scene's BSSIDs, and a scene geofence. They fit the P7 `sidecar/correlation/` loader, with SHA-256 disclosure. They are matches against the case, not links between records.

### g1 Matches

| ID | Finding | Chain (→ = identifier link) | Identifier | Severity · main guard | Other explanations | OS | Data | IN |
|---|---|---|---|---|---|---|---|---|
| PH-10 | **Flagged media received, and from whom** | Hash Match on an attachment or media file → the message carrying that `attachment_sha256` (or name+size) → its counterpart → (opt) saved contact | SHA-256; number | High. Only known-bad hash sets count, never "ignorable" sets. One file in many threads is one finding with N senders. | Unsolicited forward that was never opened | both | now: SMS/MMS/iMessage attachments, once the hash-set analyzer reads `attachment_sha256`. Gallery files: media hashing. WhatsApp/Telegram: app parser. | |
| PH-11 | **Flagged media passed on** (distribution) | flagged file (PH-10) → **outgoing** message with the same SHA-256 to a *different* counterpart | SHA-256 | High. The recipient must not be the original sender (that is "is this you?"). | Sent to police or a parent to report it: show the recipient, and flag 1930 or a known police number | both | as PH-10 | |
| PH-12 | **Flagged media made on this phone** (production) | Hash Match on a `Media` row in the Camera album whose EXIF make/model = `Device` model → (opt) PH-11 by hash | SHA-256; same-record EXIF | High. The EXIF model must equal the device, because a downloaded copy carries another camera. | A photo of a screen | both | media hashing + RFU d5 | |
| PH-13 | **In contact with a watchlisted number, UPI id or wallet** | case/HQ watchlist entry → Call Log/Messages counterpart, or a UPI id/wallet in a message body → (opt) payment naming it (PH-6/PH-25) → (opt) saved under a name | number; UPI; wallet | High. Numbers are normalised (+91, 0, spaces). The list's hash is disclosed. | **Victims match fraud watchlists too**: the title says "in contact with", never "member of" | both | now + sidecar (the crypto watchlist already exists; numbers and UPI ids are new) | IN |
| PH-14 | **Phone joined the scene's Wi-Fi** | case BSSID → a known network with that BSSID, and its join time | BSSID | High on BSSID. SSID only is Medium, because SSIDs repeat ("JioFiber-5G"). | Lives or works nearby | both | RFU d2 + case input | |
| PH-15 | **Photo taken at the case location** | case geofence → `Media` EXIF GPS inside the radius (and the case time window) → (opt) sent out (PH-11 shape, by hash) | case input; SHA-256 | Medium, because GPS accuracy varies. A match against the case, never photo-to-photo proximity. | Lives nearby; a stale or forged EXIF | both | RFU d5 + case input | |
| PH-16 | **Drug or weapon trade in chat, with payment and drop point** | ≥2 lexicon Keyword Hits in the thread with N, from both directions → a UPI id or account N sent, or a payment naming N (PH-6/PH-25) → (opt) N then sends a map link, coordinates or a GPS-tagged photo | number; UPI | Medium. High when the payment links. Requiring hits in both directions removes forwarded news and jokes. | Slang false hits; medical talk | both | now + sidecar (lexicon). WhatsApp/Telegram/Instagram: app parser | |

### g2 Hiding

| ID | Finding | Chain | Identifier | Severity · main guard | Other explanations | OS | Data | IN |
|---|---|---|---|---|---|---|---|---|
| PH-17 | **App used, then removed** | App Usage rows for package P → **no** Installed Applications row for P (also checked against `pm list packages -u`) → (opt) P is in a catalogue family (remote control, vault, stalkerware, loan, wallet) | package | Medium. High when P is remote control or stalkerware. Excludes the ForenSight collector itself and OEM updates that replace a package. | Ordinary clean-up | Android (iPhone: full FS, KnowledgeC/Biome) | now | |
| PH-18 | **Opened a link from a message, then removed it from history** | message URL (PH-5 step 0) → Safari `history_tombstones` row with the same exact URL | URL | Medium. High when the sender is unsaved and is not a sender ID. Joins the exact URL only, never the site. | Routine "clear history" | iPhone | field add (tombstones from the same `History.db`) | |
| PH-19 | **Messages with a person deleted while contact went on** | iOS 16+ "Recently Deleted" message rows (`chat_recoverable_message_join`) or interactionC records naming N → N is in another finding (payment, flagged media, watchlist) | number / handle | Medium. Fires only when N already sits in a finding, so a deleted chat with a friend is not a finding. | Normal tidying | iPhone (Android: none at logical level) | field add (recoverable rows); RFU d4 for interactionC | |
| PH-20 | **Flagged media hidden or binned** | Hash Match asset → the same asset has the hidden/trashed flag (`Photos.sqlite` hidden/trashed state; Android MediaStore `IS_TRASHED`) → (opt) PH-11 | SHA-256 (same asset) | High (inherited). | Bulk clean-up | both | media hashing (+ `Photos.sqlite`) | |
| PH-21 | **File moved into a hidden vault** | a file in a chat-media folder → the same SHA-256 (or name+size) under the vault family's storage path (PH-9) → vault used | SHA-256 / name+size; package | Medium. High with a Hash Match. Ceiling: vaults that use `.nomedia` folders are not in MediaStore. | Privacy | Android | media hashing + app-folder listing | |
| PH-22 | **Second hidden copy of a messaging app** | the same package (WhatsApp, Telegram) installed in another user or profile (Secure Folder, Dual Apps 95/999, Second Space) → two `Accounts` of that type → the clone used | package + user id; account name | Medium. Excludes a work profile whose device owner is an allowlisted EMM. WhatsApp Business is a separate package and is not a clone. | Separate work number | Android | field add (per-user `pm list packages --user`, Accounts per user) | |
| PH-23 | **Wipe tool installed and used** | wipe/cleaner family (iShredder, Shreddit, secure-delete apps) installed → used → (opt) PH-17 on another package after it | package | Medium | Storage clean-up | Android (iPhone: installed only) | now (catalogue family) | |
| PH-24 | **Self-destructing messenger installed and used** | ephemeral-messenger family → used | package | **Capped Medium.** Only the rare ones (Session, Briar, Threema, Wickr, Confide), never WhatsApp or Signal (see question 3). | Privacy-minded owner | both (iPhone: installed only) | now (catalogue family) | |

### g3 Accounts and money

| ID | Finding | Chain | Identifier | Severity · main guard | Other explanations | OS | Data | IN |
|---|---|---|---|---|---|---|---|---|
| PH-25 | **Paid a payment id a stranger sent** | incoming message from N carries a UPI id or bank account/IFSC (PII Hit) → bank/UPI **debit** alert naming that same UPI id or account → (opt) call with N before (PH-6 shape) | UPI; account | High when N is unsaved and is not a sender ID. Medium otherwise. Excludes merchant-QR VPAs that come from a registered sender ID. | Paying a friend's shared id | both | now (bank-alert normaliser). WhatsApp/Telegram: app parser | IN |
| PH-26 | **Long video call with an unsaved caller, then paid them** ("digital arrest") | Call Log, app WhatsApp/FaceTime/Skype, unsaved N, ≥30 min → messages from N with attachments (the "warrant") → payment naming N, or a UPI id/account N sent (PH-25) | number; UPI | High. Duration and the unsaved status are required. A foreign country code is shown, not scored. | A long call with a new business contact | both | now on iPhone (CallHistory carries WhatsApp calls; check the handle is a number). Android WhatsApp and Skype calls: app parser | IN |
| PH-27 | **Short video call from a stranger, then paid** (sextortion, victim side) | Call Log video/VoIP from unsaved N, <3 min → N sends media or a URL → payment naming N or N's UPI id | number; UPI | High with the payment, Medium without. The follow-up "police" number is **not** linked (time only). | Spam call | both | as PH-26 | IN |
| PH-28 | **Money in and straight out** (mule account) | bank credit alert to account A from party P → a debit from the same A of ≥80% of it within 2 h to party Q; ≥3 times, with distinct P | account (sender ID + mask); UPI | Medium. High with ≥3 distinct unsaved P and ≥2 distinct Q. Guards: one payer only (salary) is excluded, and a Q that is another account alerting on this phone is an own transfer. | A small shop or agent business. The finding says so. | both | now (bank-alert normaliser) | IN |
| PH-29 | **Phone used with many SIMs** (fake-KYC / SIM-box) | subscription list (ICCID, number) ≥N SIMs → messages carried on those `subscription_id`s include bank OTP/registration codes on ≥2 different SIM numbers | ICCID / `subscription_id` | Medium. High with OTPs for different banks on ≥3 SIMs. Dual SIM is normal, so the count is above 2. | A second-hand phone (look at each SIM's first-seen time); travel SIMs | Android (history); iPhone: current SIM only | RFU d1 | IN |
| PH-30 | **eSIM or SIM-change link opened** (SIM swap) | message with eSIM/SIM-upgrade wording + URL → a visit to the exact URL (PH-5 mechanism) → (opt) a new ICCID/subscription afterwards | URL; ICCID | High with the visit. Excludes the carrier's own sender ID plus its official domain (a genuine upgrade). | A genuine upgrade | iPhone now (Android: full FS for browser history) | now (+ RFU d1 for the ICCID step) | IN |
| PH-31 | **A person's code used to take over their account** (attacker side) | incoming message from a **person** N (not a sender ID) carrying an app's code wording ("WhatsApp code") → an `Accounts` row for that app registered to N's number on this phone | code + number | High. N must not be one of this phone's own SIM numbers (RFU d1). | Setting up a relative's WhatsApp | Android now (check that the WhatsApp account name is the number); iPhone RFU d3 | now | IN |
| PH-32 | **Account signed in elsewhere after a code** (takeover, victim side) | code message from sender S → a "new login / new device / password changed" message from the **same** S → (opt) PH-1 passed that code on | sender ID | Medium. High with PH-1. | The owner's own new phone | both | now | |
| PH-33 | **Same account on the phone and a computer** (attribution) | `Accounts` e-mail (Google/Apple) = the laptop's browser-sync or iCloud account | e-mail | Medium. Context for attribution, not wrongdoing. | A shared family account | both | cross-device | |

### g4 Internet and communications

| ID | Finding | Chain | Identifier | Severity · main guard | Other explanations | OS | Data | IN |
|---|---|---|---|---|---|---|---|---|
| PH-34 | **Repeated contact from a blocked number** (harassment, victim side) | Call Log `blocked`/`rejected` from N, ≥k times → messages from N with threat or sexual lexicon hits, or media → (opt) N is a saved contact (ex-partner) | number | Medium. A lexicon hit is required, which removes telemarketing. Sender IDs are excluded. | Spam | Android now (iPhone: the block list is not in CallHistory, field add to check) | now + sidecar (lexicon) | |
| PH-35 | **Monitoring app on the phone** (stalkerware, victim side) | package on the Echap `stalkerware-indicators` list, **or** a user install with accessibility + notification-listener + location and no launcher icon → used → (opt) device admin | package | High with no icon + usage. Medium on the list alone. | A parental-control app the owner knows about | Android. iPhone: unknown configuration profile (MVT reads it), RFU d4 add | now + sidecar | |
| PH-36 | **Joined a group from an invite link, then paid ids posted there** (task / investment scam) | message URL `chat.whatsapp.com/…` or `t.me/+…` from N → the group whose invite = that URL → UPI ids posted in the group → debit alerts naming them (PH-25 shape) | URL → group id; UPI | High with payment. Excludes groups created by saved contacts. | A genuine work group | both | step 0 now; the rest app parser: WhatsApp, Telegram | IN |
| PH-37 | **Unknown tracker travelling with the owner** | ≥2 tracker alerts naming the same tracker id at different times | tracker id | Medium | A borrowed bag or keys | both | full FS (iOS notifications/FindMy, Android notification history) | |
| PH-38 | **Phone and computer on the same network** | phone known-network BSSID = a BSSID in the laptop's Wi-Fi profiles/events | BSSID | Low context, Medium with another finding | Home network | both | cross-device | |

### g5 Crypto

| ID | Finding | Chain | Identifier | Severity · main guard | Other explanations | OS | Data | IN |
|---|---|---|---|---|---|---|---|---|
| PH-39 | **Wallet address from a stranger, looked up or paid** | checksum-valid address in an incoming message from unsaved N → the same address in a Browsing History URL (block explorer), an outgoing message, or an exchange alert | wallet address | High (checksum + identity). Excludes addresses sent by the owner's own number. | A legitimate P2P trade | both (Android browser: full FS) | now | IN (USDT investment scams) |
| PH-40 | **Wallet recovery phrase stored on the phone** | BIP-39 phrase with a valid checksum in Messages / Notes / screenshot OCR → wallet family installed (**side by side**: two rare kinds) | none (side by side) | **Capped Medium** | The owner's own backup | both | field add (BIP-39 detector in the PII engine) + RFU d4 Notes. OCR: Lab | |
| PH-41 | **Money sent to a crypto exchange, then its app used** | debit alert whose narration names an exchange (WazirX, CoinDCX, Binance P2P agent…) → that exchange's package (catalogue maps name → package) used | exchange (catalogue identity); package | Medium | Ordinary investing | both (iPhone: installed only) | now (bank-alert normaliser + catalogue) | IN |

### g6 Removable and transfer

| ID | Finding | Chain | Identifier | Severity · main guard | Other explanations | OS | Data | IN |
|---|---|---|---|---|---|---|---|---|
| PH-42 | **Same picture or video sent to many people** (morph or extortion circulation, mass distribution) | an outgoing attachment SHA-256 sent to ≥N distinct, mostly unsaved, counterparts → (opt) Hash Match / PH-12 / PH-43 origin | SHA-256 | Medium. High with a Hash Match. Excludes viral forwards, i.e. a file first received from ≥3 counterparts. | Business marketing | both | now (SMS/MMS/iMessage). WhatsApp: app parser | IN (loan-app morphs) |
| PH-43 | **Screen recording of a call sent to the caller** (sextortion, operator side) | video call with N → a `Media` row in the Screen Recordings album → an outgoing attachment with the same SHA-256 to N | number; SHA-256 | High | Sharing a recorded call with its participant | both | media hashing (attachments are hashed now) | IN |
| PH-44 | **File received over Bluetooth from a paired device** | Bluetooth share record (remote address, file name) → bonded `Bluetooth Devices` with the same address → `Media` file with the same name+size → (opt) Hash Match | Bluetooth address; name+size | Medium. High with a Hash Match. | Normal sharing | Android (iPhone AirDrop: full FS / sysdiagnose) | field add (Bluetooth OPP provider; check that it is reachable) | |
| PH-45 | **Files copied between the phone and an SD card or USB drive** | `Media` on a removable volume (`/storage/XXXX-XXXX`) → a `Media` file in internal storage with the same name+size → (opt) Hash Match | volume UUID; name+size | Medium. High with a Hash Match. | Moving photos to free space | Android | now | |
| PH-46 | **Same file on the phone and a computer** | phone `Media`/attachment SHA-256 (or name+size) = a laptop file | SHA-256; name+size | Medium. High with a Hash Match. | Normal sync | both | cross-device | |
| PH-47 | **Flagged media backed up to the cloud** | Hash Match asset → its cloud-backup state on the same asset → the account (`Accounts`) | SHA-256; account | High (inherited). It also tells the investigator a cloud request is worth making. | Automatic backup | iPhone (`Photos.sqlite`); Android: full FS | media hashing / full FS | |

### g7 Execution and apps

| ID | Finding | Chain | Identifier | Severity · main guard | Other explanations | OS | Data | IN |
|---|---|---|---|---|---|---|---|---|
| PH-48 | **APK from a message or link installed** | message URL or attachment named `X.apk` → `Media`/Downloads file `X.apk` (name, + size) → installed package whose base-APK SHA-256 = that file → (opt) PH-2 | file name; name+size; SHA-256 | High with the hash link + sideload. Medium on name alone. | A friend sharing a game | Android | field add (APK SHA-256 on Installed Applications). The name-only step: now | IN ("RTO challan.apk", "SBI Rewards.apk") |
| PH-49 | **Messages sent by an app, not by the person** (SMS stealer) | outgoing SMS whose `creator` package P is not the default SMS app → P sideloaded (PH-2) → (opt) the body carries a code received earlier (PH-1 code) | package; code | High | Auto-reply or backup apps (they would be store installs) | Android | field add (Messages `creator`) | IN |
| PH-50 | **Bank or government look-alike app** | app label matches a brand on the catalogue, but the package is not on that brand's official list → installed outside a store → used | package vs official list | High with sideload + SMS/accessibility | A regional or legacy official app missing from the list | Android | now + sidecar (official package list) | IN |
| PH-51 | **Loan app with access to contacts and photos** | package in the loan-app catalogue with contacts/photos/storage permissions → used → (opt) credit alert naming that lender → (opt) PH-17 | package; lender name | Medium. High when sideloaded. | A regulated lender's app | Android (iPhone: installed only) | now + sidecar (loan-app catalogue, e.g. the MeitY-blocked list) | IN |
| PH-52 | **Phone placed under someone else's control** | Android device-owner/admin package (`dumpsys device_policy`) not on an EMM allowlist and installed outside a store. iPhone: an installed configuration profile with an MDM, root-CA or VPN payload | package / profile id | High when unknown and sideloaded. Medium otherwise. | A company phone | both | field add (`device_policy`; iPhone profiles from the backup, RFU d4) | |
| PH-53 | **Rooted or jailbroken, and the tool was used** | root/jailbreak family (Magisk, KernelSU / Sileo, Cydia, TrollStore) installed → used, or an iPhone Crash Log process naming it. `bootloader_locked=false` is shown alongside. | package / bundle / process name | Medium. It is posture: the report should say data on a rooted phone can be altered. | An enthusiast | both | now | |

### Totals

| | g1 | g2 | g3 | g4 | g5 | g6 | g7 | All |
|---|---|---|---|---|---|---|---|---|
| Approved (PH-1 to PH-9) | — | 1 | 3 | 3 | 1 | — | 1 | 9 |
| New (PH-10 to PH-53) | 7 | 8 | 9 | 5 | 3 | 6 | 6 | 44 |

**New rows by the earliest data status at which they can fire:**

| Status | Rows | Count |
|---|---|---|
| now | 10, 11, 17, 23, 24, 25, 26, 27, 28, 30, 31, 32, 34, 39, 41, 42, 45, 53 | 18 |
| now + sidecar | 13, 16, 35, 50, 51 | 5 |
| field add | 18, 19, 22, 40, 44, 48, 49, 52 | 8 |
| RFU d1 / d2 / d5 | 29 / 14 / 15 | 3 |
| media hashing | 12, 20, 21, 43, 47 | 5 |
| app parser | 36 (and the Android half of 26 and 27) | 1 |
| full FS | 37 | 1 |
| cross-device | 33, 38, 46 | 3 |

**Full file system raises the ceiling of many rows**, but only one row needs it outright:
- KnowledgeC/Biome give PH-17 on an iPhone.
- Android Chrome/Samsung history gives PH-5, PH-30 and PH-39 on Android.
- The notifications databases give PH-17's "notification from a removed app" and PH-37.
- Digital Wellbeing gives PH-17 a longer window.
- Significant Locations give PH-15 a "visited", not only "photographed".

**Indian-fraud-specific: 17 rows** (PH-13, PH-25 to PH-31, PH-36, PH-39, PH-41 to PH-43, PH-48 to PH-51).

### Declined (recorded as results, not gaps)

| Candidate | Why not |
|---|---|
| Caller, then app install or payment, with nothing shared | Time is the only link. PH-25, PH-26 and PH-48 catch the versions that share an identifier. |
| The fake "police" or "YouTube" follow-up number in sextortion | It shares no identifier with the first caller. It is shown in the timeline only. |
| Courier, customs or KYC scam as its own row | By identifiers it is the same chain as PH-6 or PH-25. The story is a **narrative label** from a lexicon on those findings (question 6), not a separate row. |
| Fake trading app as its own row | Nothing tells it apart from PH-2 or PH-50 without a catalogue, and the app shares no identifier with the payments. PH-2 + PH-25 cover it. |
| Two photos, or a photo and a location, near each other | Place proximity is a time-only link in another dimension. It is allowed only against a case geofence (PH-15). |
| Searched for X, then did X | Time only. |
| Activity in quiet hours, bursts | Layer 4 signals already, not playbooks. |
| Health steps, screen time, charging as an alibi | They describe normal life, and any link would be time only. They are timeline context. |
| Contact saved as "CBI officer" / "Police" | A single record describing itself: at most a keyword signal. |
| Gaps in message or call `ROWID` sequences | A gap names nothing, so it is a signal only. PH-19 uses real deletion records instead. |
| Phone reset just before seizure | A single-record signal (setup time vs acquisition). |
| International calls, dual SIM, Signal/Telegram installed | Normal life. |
| Common contacts across two phones (Pathfinder/Oxygen graph) | A cross-device graph *view*, not a finding. It is a Communications view later. |
| Keyboard learned words matching the lexicon | A single-record signal (RFU d4). It names no counterpart. |
| SIM swap victim "lost service" | An absence with no record. PH-30 is the reachable part. |

### Questions for the operator

1. **Case inputs:** approve a per-case input file (watchlist numbers, UPI ids, wallets and IMEIs; scene BSSIDs; scene geofence) on the P7 sidecar loader, SHA-256-disclosed? PH-13, PH-14 and PH-15 depend on it.
2. **Cross-device rows** (PH-33, PH-38, PH-46): one case with a phone and a laptop is a new correlation scope and needs its own gateway. Schedule it, or park it?
3. **PH-24 scope:** rare ephemeral messengers only (recommended), or Signal and Telegram as well?
4. **Bank-alert normaliser** (PH-25, PH-28, PH-41): approve parsing the amount, the masked account and the counterparty from Indian bank/UPI SMS formats, with a test corpus taken from the kept iPhone run?
5. **Field adds to check on the real-phone run (RFU c):**
   - Android: `creator` on SMS; per-user package lists; `dumpsys device_policy`; the Bluetooth OPP provider; base-APK SHA-256 (read-only `sha256sum` over adb, disclosed).
   - iPhone: Safari tombstones; Recently Deleted message rows; configuration profiles.
   - Add these to the checklist now?
6. **Narrative labels:** a lexicon label on PH-6, PH-25, PH-26 and PH-27 ("courier", "customs", "CBI", "KYC", "task") shown on the finding, never used for severity?
7. **Catalogues:** who maintains the stalkerware (Echap), loan-app (MeitY-blocked) and official-bank-package lists, and how often are they refreshed?
8. **Absence steps** (PH-17 "used but not installed", PH-19): approve "the store that should hold this identifier has no row for it" as a step type? It is still keyed on an identifier.
9. **Flagged-media severity:** keep PH-10, PH-11 and PH-12 at High? Critical is reserved for FDE and live IOC, and UI.md forbids a third Critical class. That is the recommendation.

### Sources (2026-10-29)

- Cellebrite Pathfinder analytics: link analysis, common contacts and cross-case identifiers ([cellebrite.com/en/analytics](https://cellebrite.com/en/analytics/), [Pathfinder cross-case](https://cellebrite.com/en/how-to-use-the-cross-case-analysis-feature-in-cellebrite-pathfinder-to-find-hidden-correlations)).
- Magnet AXIOM Connections and Identifiers: rule-based links on shared attributes, and hash pivots ([Connections Q&A 2](https://www.magnetforensics.com/blog/axiom-connections-qa-part-2/), [Identifiers – Device](https://www.magnetforensics.com/blog/identifying-unique-devices-and-systems-in-magnet-axiom-investigations/)).
- Oxygen Forensic Detective: social graph and common contacts ([10 analytical features](https://oxygenforensics.com/10-analytical-features-available-in-oxygen-forensic-detective/)).
- SANS FOR585: evidence destruction and location validation ([FOR585 Q&A](https://sans.org/blog/sans-for585-q-a-smartphone-forensics-questions-answered)). iLEAPP and Biome/KnowledgeC coverage ([Magnet, Biome](https://magnetforensics.com/blog/bringing-it-back-with-biome-data)).
- MVT: iOS backup and Android adb checks, configuration-profile indicators, and the Echap stalkerware indicators ([docs.mvt.re](https://docs.mvt.re/en/latest/introduction/)).
- Digital arrest: the I4C advisory (Oct 2024) and the blocked Skype accounts ([Deccan Herald](https://www.deccanherald.com/india/amid-rise-in-digital-arrest-cases-indian-cyber-crime-coordination-centre-issues-advisory-for-citizens-3221509)).
- Sextortion: the video-call screen-recording method, fake police follow-ups and mule accounts ([The Quint](https://www.thequint.com/news/crime/cyber-crime-delhi-sextortion-whatsapp-calls-job-scam-cyber-security-modus-operandi), [The Statesman](https://www.thestatesman.com/cities/delhi-police-sextortion-racket-abas-khan-mewat-cyber-crime-rs-252-lakh-fraud-whatsapp-blackmail-facebook-scam-alwar-arrest-1503590855.html)).
- Loan apps: contact harvesting and morphed-photo circulation ([Moneylife](https://www.moneylife.in/article/fraud-alert-desperate-for-a-quick-loan-fake-apps-can-turn-a-5000-need-into-a-nightmare/81353.html), [The Dial](https://www.thedial.world/issue-5/india-loan-app-blackmail-deepfake-images)).
- Task and investment scams: Telegram tasks, fake trading apps and mule accounts ([Newschecker](https://newschecker.in/scam-watch/fraud-terror-and-trail-of-death-the-telegram-task-scam-spreading-fast-in-india), [The South First](https://thesouthfirst.com/news/the-telegram-trap-multi-crore-digital-ponzi-scam-in-the-garb-of-part-time-job/)).
- SIM swap and the eSIM link scam (I4C warning) ([MobileIDWorld](https://www.mobileidworld.com/india-warns-of-new-esim-scam-enabling-bank-fraud-through-mobile-number-hijacking/), [Hawkeye Forensic](https://hawkeyeforensic.com/?p=4590)).
- Already cited above: the KYCShadow and "God Mode" trojans, the RBI 2019 AnyDesk alert, and the DoT 2024 USSD forwarding suspension.
