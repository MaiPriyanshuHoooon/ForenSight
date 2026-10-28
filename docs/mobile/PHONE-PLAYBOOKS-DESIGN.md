# Phone playbooks — design (operator APPROVED 2026-10-29: PH-1..PH-3, PH-5..PH-6, the app families and the PII fix; PH-4 waits for the Android run)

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
