# Phone triage — handoff (updated 2026-10-29)

Branch `feature/mobile-triage`. After every finished, tested fix: commit, push the branch, fast-forward
`main` and push it (the operator is the only contributor). Commit as **Priyanshu Malik
<mallikpriyanshu03@gmail.com>**, with no Claude co-author or session trailers. Small commits, and a
regression test for every fix. Show the operator an RFU progress table with percentages from time to
time, and whenever they ask for "progress".

Phone tests: `dotnet test tests/ForenSight.Tests -c Release --filter "FullyQualifiedName~Mobile|FullyQualifiedName~ScopePhone"`
(131 at handoff, all passing).


## STATE AT END OF SESSION 2026-10-29 (read this first)

**Pushed to `main`:**
- quiet hours in the phone's time zone (`11eef6f`);
- the APK built, signed and pinned (`87d62aa`, `a3b3e71`);
- the CI retention and concurrency change (`0bb339a`);
- the report steps/rules readable (`b321f52`);
- the PII identifier skip (`176dbca`, `eb51984`), 722 → 128 on the iPhone scan;
- the design docs (`288f45f`, `039a04b`, `91d8129`).

The CI artifact cleanup is done: 23.09 GB → 1.34 GB, keeping only the v0.9.8 run `39227618330` (its Release was
deleted, so this is its only copy). The billing reconciliation still needs the `user` scope (`gh auth refresh -h github.com
-s user`) or the operator's usage CSV.

**Committed locally, NOT pushed** (needs the test gate, then push the branch and fast-forward main):
- `02aac5f` and `e2fb861`: phone playbooks.
- `30b3003`: the approved FINAL 8-playbook set. Read the top of `docs/mobile/PHONE-PLAYBOOKS-DESIGN.md`.
- `afd469e`, which is the review fixes:
  - the severity floor;
  - OTP messages no longer read as payments;
  - a short code no longer rated as a person;
  - exchange ids out of the wallet list;
  - the maker guard REMOVED;
  - app families now need install + used;
  - the per-rule `checked` counts.
- `2407827`: the contract doc.
- `955d69c`: the report's "nothing found" verdict banner (no blank cards; Programs/Endpoints hidden on a phone).
- `cd4b44e`: PH-6 payee widened to UPI and wallet.
- `8f6df5f`: PH-1 sign-in step.
- `55717f6`: wipe-tool family.
- `2690c7f`: PH-17.
- `0cb1e38`: Communications panes at equal height; the duplicate call table replaced by a link to the Call Log page.

**Uncommitted in the working tree, half-done work of agents that stopped:**
- `CorrelationTable.cs`, `PhoneKeys.cs`, `CorrelationPhoneTests.cs`: the playbook builder, mid-way through C5/C6/PH-11;
- `PhonePlainChecksTests.cs`, `sub-artifact-briefs.json`, `common-fields.md`, `report-data-contract.md`, `MODULE-INTELLIGENCE-PASS.md`: the plain checks agent;
- `MobilePostureTests.cs`: the posture agent.

Run `git diff` to see each. Relaunch the briefs below; tell each agent its partial work is in the tree to finish, not redo.

**Still to build** (agent briefs below):
- **A. Playbook builder, remaining:**
  - C5 PH-31: someone's code used to take over their account. Android Accounts, an account whose name is the code sender's number.
  - C6: phone items (package, counterpart) in the generic safety net, `ActEvent.HasItem`, with the hub cap. Probe the real scan; must not flood.
  - PH-11: flagged media passed on. It consumes Hash Match facts on Messages attachments (`sourceModuleId` = mobile.*, `sourceSubArtifact` = Messages, `sha256`, `record_id`), and needs a fixture if B has not landed.
  - Then run the local probe and the `Correlation|Mobile|ScopePhone` filter.
- **B. Plain checks** (analyzers, owns `analyzers/KeywordHash*`):
  1. Hash-set over Messages `attachment_sha256`.
  2. Watchlist: numbers, UPI VPAs, wallets, IMEIs, from one operator sidecar file, SHA-256-disclosed.
  3. BIP-39 seed phrase PII: High only with a valid checksum; embedded wordlist with its hash verified.
  4. Echap `stalkerware-indicators` `ioc.yaml` as an operator-supplied offline sidecar: Android package → "Known stalkerware package" signal.
- **C. Device posture** (collector):
  - Android: root-manager packages, props, `bootloader_locked`; `device_owner` from `dumpsys device_policy` (UNVERIFIED).
  - iPhone: jailbreak-app bundle ids; configuration/MDM profiles. Check the KEPT backup first for whether profiles are in it; if not, disclose "not reachable from a backup".
  - Shown in the device's integrity line.
- **D. Visualisation mockups** (report-frontend; no repo changes, real data, output to the SSD only):
  - Done: `/Volumes/exFAT/forensight-phone-runs/viz-mockups/time/` (idea-1 swimlane, recommended headline; idea-2 rhythm; idea-3 long calls) and `network/` idea-1 ego network and idea-2 who matters (its README may be missing).
  - Not done: `communications/` redesign (person-centric unified timeline; inbox split People / Businesses / OTP / Unknown; money panel from bank SMS).
  - The operator looks at the mockups and picks; only then is anything built into `src/report-template`.
- **E. After A–C:**
  - Run the full phone, correlation and report test filters plus `npm test`.
  - Code-review, then security-audit.
  - Regenerate the iPhone report from the kept scan and SHOW it to the operator before pushing.
  - Then RFU e) architecture, then d) general artifacts, then the Android verification run (ask for the phones).

**Operator decisions already made this session:**
- 8 final phone playbooks.
- The maker guard removed.
- App families need install + used (iPhone install-only becomes an unlinked signal).
- The 3 contacts named with a bare number stay as PII hits.
- The keystore lives in `keys/` in the repo, gitignored.

**Memory:** `ci-failure-patterns.md` (7 CI mistakes; walk the list before any tag).

**Agent briefs** (paste one per agent; every agent: commit as Priyanshu Malik <mallikpriyanshu03@gmail.com> via
`git -c user.name=… -c user.email=… commit`, no trailers, stage paths explicitly, do NOT push, one-line comments; the
real iPhone scan `/Volumes/exFAT/forensight-phone-runs/2026-CF-0105/facts.json` is the operator's PERSONAL data, so print
counts only and keep local probes in `.git/info/exclude`):
- analyzer-dev, "A. Playbook builder, remaining": the A list above, reading `docs/mobile/PHONE-PLAYBOOKS-DESIGN.md` top section and
  `CorrelationTable.cs`/`CorrelationEngine.cs`; do not edit `analyzers/KeywordHash*`.
- analyzer-dev, "B. Plain checks": the B list above; may add one NotAnAct/projection line to `CorrelationTable.cs`; do not rebuild
  `template.html` (say if needed).
- collector-dev, "C. Device posture": the C list above; inside Gateways #26/#27; read-only; extract from the kept backup only into
  `/private/tmp/claude-501/` and delete it after.
- report-frontend, "D. Communications redesign mockups": the D "not done" item above, written to
  `/Volumes/exFAT/forensight-phone-runs/viz-mockups/communications/`, with a README; UI.md tokens, vendored libraries only, no network.

## Where the build stands

| Item | Status |
|---|---|
| Phase 1 (Android), Phase 2 (iPhone), review rounds 1–2 | ✅ |
| RFU plan `docs/mobile/RFU-PLAN.md` | ✅ **approved by the operator 2026-10-29** (build e then d) |
| RFU b) Android field trust: pm list -s/-3, partial streams kept, 5 s secret timeout | ✅ `f63eea2` `5909ba8` `f03ca45` |
| RFU c) **iPhone** Real-Host Verification Gate | ✅ iPhone 15 Pro, iOS 26.3.1, run 5, operator-checked. See `docs/MOBILE-DEVICE-PROGRESS.md` |
| RFU c) Android: APK build + sign + pin, then ≥2 Android makers | 🟨 APK built, signed and pinned (`a3b3e71`, SHA-256 `07c31b89…`); keystore in `keys/` (gitignored); never run on a phone yet |
| RFU e) architecture, d) general artifacts, f) demo polish | ⬜ |
| Item 26: re-seal PRODUCTION entitlements.bin with mobile.android/mobile.ios | ⬜ release ceremony |

The iPhone scan says "VERIFIED ON HARDWARE on one iPhone 15 Pro, iOS 26.3.1 …; other models and
versions not verified" (`IosPhoneModule.VerificationNote`). **Android stays UNVERIFIED ON HARDWARE.**

## Next tasks, in order

1. ✅ **Done 2026-10-29: no gap.** The operator has never sent an iMessage, and the Swiggy SMS chat they named is in `sms.db` and in the scan. Original note: **iMessage gap.** The real `sms.db` holds 1,327 messages, all SMS. It has
   2 iMessage chats with 0 messages each, and the oldest message is dated 2026-01-11. "Messages in
   iCloud" is ON (kvtable carries CloudKit change tokens, and there are 24 `sync_deleted_messages`).
   The operator says the phone shows blue-bubble chats. They were asked for one blue-bubble chat (who
   it is with, and the date of the latest blue message).
   - If that message is missing from `sms.db`, the backup is leaving iMessages out. The scan must then
     disclose "Messages in iCloud is on: iMessages may not be in a local backup" instead of implying
     there were none.
   - The probe test `tests/ForenSight.Tests/Functional/ZzLocalProbe.cs` is local only and listed in
     `.git/info/exclude`. Run it with `FS_PROBE_BACKUP` and `FS_PROBE_PW` set; the paths are below.
   - Also worth parsing later: the `recoverable_message_part` / `deleted_messages` tables ("Recently
     Deleted"). They are empty on this phone.
2. ✅ **Done 2026-10-29** (`87d62aa`, `a3b3e71`). The keystore and its password are in `keys/` in the repo, gitignored. The only compile error was `--` in a manifest XML comment. Original steps: **Android APK.** Run `sdkmanager "platforms;android-34" "build-tools;34.0.0"`. Create a keystore at
   `~/ForenSight-keys/forensight-lab.jks` (outside the repo). Then `cd android-collector && gradle wrapper
   --gradle-version 8.7 && ./gradlew assembleRelease`, then `apksigner`. Copy the result to
   `sidecar/mobile/forensight-collector.apk` and set `CollectorSession.PinnedApkSha256` in the SAME
   commit. The Kotlin has never been compiled: expect compile errors and fix them. The 5 s soTimeout
   change in `CollectorActivity.kt` is guarded only by a source tripwire test.
3. **Correlation fixes, from the operator's report:**
   - The sidebar "Correlated findings" shows each finding's `steps` field as raw JSON. Render it as a
     readable list (step, time, item, account). This is in `src/report-template`; rebuild
     `template.html` and copy it into Core/Resources.
   - ✅ (`11eef6f`) Quiet hours were computed in UTC (`quiet_hours_note … UTC+00:00`) for a phone whose zone is
     Asia/Kolkata. Use the device's time zone.
4. **Phone playbooks.** The correlation page was empty for the iPhone: 3,571 dated acts, 0 linked
   findings, because every playbook is a computer playbook (the rules say "not evaluable: windows.* did
   not run"). The correlation gateway allows a new playbook as a table row (`CorrelationTable.cs`,
   `docs/gateways/correlation-engine.md` §3.4b), so no new gateway is needed. **Design first and show
   the operator before building.** The engine's hard rule: records link only through an identifier both
   name; time only orders records that are already linked. Candidate playbooks:
   - same counterpart across SMS, calls and WhatsApp/Instagram calls;
   - an unknown number (not in contacts) followed by bank OTP or debit SMS. This is the fraud pattern,
     and it needs care because the caller and the bank sender share no identifier;
   - (Android) a sideloaded app with SMS or accessibility permissions plus its usage.

   Also: 722 PII hits came from bank SMS. Check whether they are noise.
5. **RFU e) then d), per `docs/mobile/RFU-PLAN.md`.**
6. **Then the Android verification run** (ask the operator to bring the phones).

## The real iPhone run — facts the next session needs

- **The kept reference backup** (operator: keep it for later phases):
  `/Volumes/exFAT/forensight-phone-runs/2026-CF-0105/phone/ios-backup/00008130-000275E6340A001C`.
  Its password is in `…/2026-CF-0105/phone/ios-temporary-backup-password.txt`. It holds 45 GB of the
  operator's personal data: never copy it off the SSD, and never print message bodies beyond what a
  check needs.
- Tools come from Homebrew on PATH: libimobiledevice 1.4.0, ideviceinstaller 1.2.0, adb 37.0.1,
  gradle 9.8.2.
- `ideviceinfo -q com.apple.mobile.backup -k WillEncrypt` prints NOTHING (exit 0) when no password was
  ever set. That means "no password".
- iOS shows a passcode prompt right after `encryption on`. Until the operator enters it, the backup
  fails with "protocol version exchange, error code -1", so the start is retried for 3 min.
- Cables: this iPhone links at 480 Mb/s on the operator's cable. A USB 3 cable through their USB-C
  adapter still linked at 480 Mb/s and also pulled the SSD down. Check with `system_profiler
  SPUSBHostDataType`.
- Timing (run 5):
  - the backup took 36 min for 45 GB (USB 2, average 21 MB/s);
  - parsing took 8 s;
  - SHA256SUMS took 11 min sequentially and is now parallel (2.6× measured);
  - the total was 47 min.
- exFAT: 128 KB clusters, so 45 GB of data takes about 76 GB on disk. There are no Unix permissions,
  and macOS writes `._*` files.
- macOS shows an "Allow accessory to connect?" prompt the first time. The iPhone must be unlocked for
  USB data (USB Restricted Mode).
- In-process tests never use PATH tools (`MobileTestIsolation`). Before that fix, discovery tests
  reached the real phone.

## Raise with the operator separately (not phone work)

- **macOS Safari history:** probably over-counts `visit_count` after `BrowsingHistoryGrouping`. Every
  visit row carries the item's total, and the grouping adds them up. The iPhone uses
  `visit_count = 1` per visit. Not measured on the Mac yet.
- **Linux SSH atime:** `CorrelationP5W2ExtraTests.Authorized_keys…` flakes under parallel load
  (relatime). This hints that the Linux SSH collector's reads can move atime.

## Licensing (operator decision, 2026-10-28)

ForenSight is proprietary. libimobiledevice (LGPL-2.1) and ideviceinstaller (GPL-2.0) are only ever
**spawned, never linked**. Packaging generates `THIRD-PARTY-NOTICES.txt` with the licences and a
source offer. Watch SixLabors.ImageSharp's Split License. Details are in Gateway #27 §8.1.
