# Gateway #25: macOS Unified Logs (curated user-intent events)

> **Status: APPROVED 2026-10-09.** The operator pre-approved the recommended option in the request
> ("follow the recommended option and let's go and build this"). They also told us to keep only
> user-intended actions and to exclude system noise, and to run the module concurrently only where
> that is correct.
>
> This supersedes the deferral in `MacArtifactsLabModule.cs` ("Unified Logs … a future, SEPARATELY
> gated Gateway review") and the USB-history decline in `MacOsMetricsCollector.cs` ("costs minutes
> to scan"). That measurement used broad predicates. The curated set below takes about 60 s.

## 1. The measured problem (real host, Darwin 27, Apple Silicon, 2026-10-09)

| Measurement | Value |
|---|---|
| Retained window in `/var/db/diagnostics` | 11 days (2026-09-28 → 2026-10-09), 51 Persist tracev3 files |
| Velociraptor-style broad predicates (`process == 'tccd'`, all `loginwindow`, …), one pass | **193 s, 896,853 rows** |
| Of those: `tccd` XPC/access bookkeeping | 623,000+ rows, all machinery |
| Of those: `loginwindow` UI-state chatter (`setState:`, `SACShieldWindowShowing` sent by `biomesyncd`, `routined`, …) | 252,000+ rows, all machinery |
| `process == 'sudo'` alone | **5 s**, 51 rows |
| The curated predicate in §5, one pass | **60 s, 107 rows** |

**Lesson.** Run time follows how many rows match, not how big the store is. A tight predicate with a
cheap `process`/`subsystem` conjunct up front is what makes the unified log fit in Live triage. A
broad predicate is both slow and noise: 99.99% of its rows fail the §1a "asleep" test.

## 2. Tier-one tools

- **Magnet AXIOM** parses unified logs from a `.logarchive`. Its Unified Logs artifact is **off by
  default** because of "the number of hits it will generate and the extra processing time".
  **OUTRIDER** does not surface unified-log events in its on-scene triage view. Its macOS
  collections are handed to AXIOM for that. *Implication: the closest analog treats the full log as
  a lab-time artifact. A curated, user-intent subset is the on-scene niche nobody else fills.*
- **Velociraptor `MacOS.UnifiedLogHunter`** runs Apple's `log show --style json --predicate <q>
  --start/--end` over a CSV of 28 named filters. Those cover sudo, sshd, screensharingd, loginwindow
  password/TouchID, opendirectoryd password changes, Gatekeeper rejection, XProtect Remediator
  detections, manual profile installs, Safe Storage keychain prompts and the ALF firewall. That is
  the same mechanism recommended here. We take a stricter subset: its `tccd` and `sshd`-everything
  rows are the noise measured in §1.
- **KAPE / FTK / EnCase**: copy `/var/db/diagnostics` + `/var/db/uuidtext` for offline parsing. No
  on-scene interpretation.

## 3. Open-source baseline

- **mandiant/macos-UnifiedLogs** (Rust) and **ydkhatri/UnifiedLogReader** (Python) are full tracev3
  parsers: LZ4 chunks, catalog, firehose/oversize/statedump, resolved against `uuidtext` and the
  shared-cache `dsc` string files. The format is undocumented and shifts between releases.
  `scudette/go-macos-unifiedlogs` is a Go port.
- **UAC / Mac-Triage** collect the raw directories, and UAC also runs `log show` in live response.
- **Apple `log show`**: the only decoder that is correct by construction for the running OS, since it
  ships with it.

## 4. Options

| | Option | Footprint | Speed | Fidelity | Cost |
|---|---|---|---|---|---|
| A | **Curated `log show --style ndjson --predicate` (one OR'd pass) on the live host, parsed and synthesised in C#** | One child process, read-only, no file written | ~60 s / 11 days, runs concurrently | Apple's own decoder; `<private>` redaction applies | Small |
| B | Hand-rolled C# tracev3 + uuidtext + dsc parser (port of mandiant) | No child process; works on a dead-box image | Full decode of every chunk, minutes | Same redaction (redaction happens at write time) | Very large, and it breaks with every macOS release |
| C | Copy `/var/db/diagnostics` + `uuidtext` into the report folder for HQ to parse | Large output | Fast copy, no intelligence on scene | Full, deferred | Small, but it is a collection, not triage |

**Recommended: Option A.** It is Velociraptor's proven mechanism, uses Apple's own decoder, and
needs no new dependency. B remains the upgrade path for dead-box images. C is what AXIOM users
already have.

## 5. Event catalogue: user intent only (§1a, §2)

Each rule is one predicate clause. The cheap `process`/`subsystem` test always comes first.

| Event (plain label) | Predicate | Why it is a person's act | Seen on dev host |
|---|---|---|---|
| Sudo Command / Sudo Authentication Failure | `process == 'sudo' AND eventMessage CONTAINS 'COMMAND='` | A human elevated and ran a command | ✅ 2 |
| SSH Login / Failed / Invalid User | `process IN {sshd, sshd-session}` + `BEGINSWITH 'Accepted '\|'Failed '\|'Invalid user '` | Remote interactive access | ⬜ Remote Login off |
| Screen Sharing Authentication | `process == 'screensharingd' AND BEGINSWITH 'Authentication'` | Inbound remote control | ⬜ off |
| Console Login | `loginwindow` + `'[Login1 doLogin] \| shortUsername'` | A person logged in | ⬜ no login in window |
| Screen Unlocked | `loginwindow` + `'com.apple.sessionagent.screenIsLocked, to value:0'` | Unlock needs a person (password/TouchID/Watch) | ✅ 27 |
| Password Rejected | `opendirectoryd`, `category == 'auth'`, `BEGINSWITH 'Authentication failed for'` | A wrong password typed. Correlated to the same second as `LWDefaultScreenLockUI` password-field activity | ✅ 72 |
| Account Password Changed / Change Failed | `opendirectoryd` auth + `BEGINSWITH 'Password changed for'\|'Failed to change password'` | Account manipulation | ⬜ |
| Downloaded File Opened (Gatekeeper/XProtect check) | `CoreServicesUIAgent` + `CONTAINS 'malwareCheckEnded'` | Runs when a person opens a quarantined download. The message carries the destination path and risk level | ✅ 6 |
| Gatekeeper Blocked File | `CoreServicesUIAgent` + `CONTAINS 'rejection record'` | A person tried to open a blocked file | ⬜ |
| XProtect Remediator Detection | `subsystem == 'com.apple.XProtectFramework.PluginAPI' AND category == 'XPEvent.structured' AND NOT NoThreatDetected AND NOT "Success"` | Attacker-execution evidence (§1, high priority) | ⬜ clean host |
| Configuration Profile Installed/Removed (manual) | `subsystem == 'com.apple.ManagedClient' AND CONTAINS 'Source: Manual'` | A person installed a profile (proxy/root CA/MDM removal) | ⬜ |

**Excluded on measured evidence:**
- `tccd` (TCC.db is already collected by `MacTccCollector`).
- All other `loginwindow` and `sshd` chatter.
- Screen **lock** (auto-lock and sleep fail the asleep test).
- ALF firewall rows.
- XProtect clean scans.
- `info`/`debug` levels (not requested).

## 6. Columns (§4)

| Field | Plain header | Notes |
|---|---|---|
| `event` | Event | Label from §5 |
| `event_time` | Event Time | UTC, from `timestamp` |
| `user_account` | User Account | sudo/ssh/login user parsed from the message. `opendirectoryd` GeneratedUID resolved to a short name from `/var/db/dslocal/nodes/Default/users/*.plist`. Otherwise `userID` resolved to a name |
| `outcome` | Outcome | Success / Failure |
| `command` | Command | sudo `COMMAND=` |
| `run_as` | Run As | sudo `USER=` |
| `working_directory` | Working Directory | sudo `PWD=` |
| `remote_address` | Remote Address | ssh `from <ip>` |
| `auth_method` | Authentication Method | ssh `password`/`publickey`/`keyboard-interactive` |
| `file_path` | File Path | Gatekeeper `LSDownloadDestinationURLKey`, URL-decoded |
| `risk_indicator` | Risk Indicator | Decoded fact, never a score: Gatekeeper `LSDownloadRiskCategoryKey`, XProtect `status_message` / `caused_by` |
| `process` | Logging Process | Process name + PID |
| `record_count` | Records Merged | Only on rows merged per §2c |
| `message` | Log Message | The full `eventMessage`, verbatim: the evidence |

**Dropped as low value:**
- threadID, traceID, activity IDs, backtrace, sender image UUID/PC
- persona fields, machTimestamp, formatString, timezoneName
- `messageType`, which is constant per rule

**§2c aggregation:** rows with the same `event` + `user_account` within 2 s of each other merge into
one row. `opendirectoryd` can log one rejected password across domains.

## 7. Placement and concurrency

- **A Live tier inside `macos.artifacts`, not a new module id.** A new id would mean re-sealing
  `entitlements.bin` per tier with the off-repo provisioning seed, and every scan template would
  change with it.
- **Concurrency:** `ScanRunner` only serialises `VolumeScan` and `BulkOutput` modules. `log show`
  is a separate process doing neither, so it is correct to overlap it. The tier is **started first
  and awaited last**, so its ~60 s overlaps the other macOS tiers instead of being added after them.
  It collects into its own list, so no shared list is mutated concurrently.

## 8. Forensic integrity and disclosed ceilings

- **Read-only.** `log show` reads the store and writes nothing. It is spawned by argument array
  through `ProcessRunner` and recorded in the footprint log. `log collect` (which writes a
  `.logarchive`) is **not** used.
- **Self-footprint:** the `log` process is itself recorded in the unified log, the same as every
  other spawn already disclosed in `ScanRunner`. It may update the atime of tracev3 files it reads.
- **`<private>` redaction:** Apple redacts dynamic arguments at write time. Root does not unredact,
  and enabling private data needs a configuration change on the target, which is **declined**.
  Values are recovered from what stays public: GeneratedUIDs, sudo lines, Gatekeeper dictionaries.
- **Live host only.** On an offline target or a non-macOS host the tier returns empty and says so.
  Dead-box `.logarchive` input (`log show --archive`) or Option B is the upgrade path.
- **Timeout:** 5 min. On timeout the tier returns empty and discloses it. It never throws.
- **Retention:** it covers only what the ring buffer still holds (11 days here, often less). The
  retained window is disclosed.

## 9. Amendment (2026-10-09): Lab tier, aligned to tier-1 categories

**Operator direction:** "Only what a person does" meant *cut system noise*, not hand-typed acts only.
Collect the categories tier-1 tools surface from the unified log, with the noise reduced. This is
**approved**, following the same Live/Lab split as `windows.eventlogs` / `windows.eventlogs.lab`.

**Tier-1 category list:**
- AXIOM Unified Logs: AirDrop in/out, USB/Thunderbolt attach, Bluetooth connect/pair, Wi-Fi
  association, app launches and crashes, unlock method, sleep/wake.
- Velociraptor's 28 filters.
- CrowdStrike AUL predicates.

**Measured on the real host:**
- **Exploratory pass:** every daemon behind those categories, 3 days, unfiltered. **3,087,774 rows
  in 196 s.** `airportd` WiFiManager alone was 1.15 M rows, `bluetoothd` 0.70 M, `syspolicyd` 0.13 M.
- **Candidate predicate:** 11 days, **261 s**. Results per category:

| Category | 11-day result | Decision |
|---|---|---|
| AirDrop transfer (`sharingd`, `category == 'Metrics'`, `AirDrop.TransferResult`, plus Velociraptor's `Successfully issued sandbox extension for`) | 3 transfers, with direction (`sender`), size bucket, success, source app | **Lab, keep** |
| Bluetooth connect/disconnect (`bluetoothd`, `Server.TimeLine.Device`) | 70 rows: one iPhone's Continuity LE link flapping | **Lab, keep, summarised** to one row per device per day: first seen, last seen, count. Raw rows fail the asleep test |
| Sleep / wake (`powerd`, `sleepWake`, `Entering Sleep state due to` / `Wake from`) | 25 clamshell sleeps, 24 user-activity wakes | **Lab, keep.** Drop `Maintenance`, `Sleep Service` and `Notification Wake Back to Sleep`, which are machinery |
| Screen locked, logout (`loginwindow`) | 25 locks, 1 logout | **Lab, keep** (pattern of life) |
| Unlock method (`loginwindow` `APEventTouchIDMatch` / `NoMatch`) | 25 Touch ID matches | **Live**: enriches Screen Unlocked with `unlock_method`. A NoMatch becomes a "Touch ID Rejected" row |
| App crash (`ReportCrash`, `recordCrashEvent; … log: '<path>.ips'`) | 19 | **Lab, keep**: app name from the report filename. Drop `log: ''` |
| System extension state (`sysextd`, `now in state`) | 11, the same extension and version re-asserted | **Lab, keep, deduplicated** on (extension, version, state): first seen, last seen, count |
| Network share connection (`NetAuthSysAgent`, `URL = `) | 0 | **Lab, keep** (Velociraptor; user mounted a server). Not exercised on this host |
| USB mass storage (`kernel`, `USBMSC`) | 0, no USB attached in the window | **Lab, keep.** Not exercised on this host |
| Browser Safe Storage keychain prompt / denied (`securityd`) | 0 | **Lab, keep** (Velociraptor, credential-theft signal). Not exercised |
| Application firewall deny (`socketfilterfw`, `Deny`) | 0 | **Lab, keep**. Not exercised |
| Wi-Fi association (`airportd`) | 1,800+ rows of AUTO-JOIN metrics and scans; **every SSID `<redacted>`** | **DECLINED.** No usable network name. Known networks are already collected from the plist |
| Volume mounted (`diskarbitrationd`) | 182, **volume `<private>`** | **DECLINED.** No name. FSEvents and USB history cover it |
| App launches | the unified log carries no clean launch record | **DECLINED.** knowledgeC App Usage already covers it |
| TCC prompts | 0.6 M+ rows of tccd bookkeeping | **DECLINED.** TCC.db is already collected |

**Placement:** a "Unified Logs (Lab)" tier inside `macos.artifacts.lab`, Lab mode only.
- It queries **only the Lab-only clauses**. In Lab mode `macos.artifacts` runs too, so the Live
  clauses would otherwise produce duplicate rows.
- It is started first and awaited last, the same as the Live tier, so it overlaps FSEvents/Spotlight
  inside that module.
- Timeout: 10 min.

## Amendment, 2026-12-30: AirDrop and Bluetooth move to Live

The operator asked for both on scene. The two clauses moved unchanged from the Lab tier to a separate Live pass (23.5 s and 178 rows on the dev host, run beside the existing pass). Lab mode does not query them again.
