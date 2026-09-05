# Plan — system-noise filtering for the metadata artifacts

**Status:** designed 2026-09-04, NOT yet built. Windows first, then Linux, then macOS.
**Read first:** `CLAUDE.md` §"The Forensic Relevance Standard" (§2, §2a, §2b, §2c), then this file.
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

**Designed 2026-09-06. NOT built.** Steps 1–7 cut the sweep from 63,886 facts to 29,304, but they hit
the deleted-file walk hardest. Four tables now carry ~70% of what remains, and none of them has had
its own per-artifact reasoning yet (§2b). Everything below is measured on
`vm-results/windows/verify/full-forensic-sweep-20260905T215708Z`.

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

### Verification

One combined `full-forensic-sweep --lab` on the Windows VM, per `CLAUDE.md`'s gate. The specific
things that must be proven present afterwards, because each is what the corresponding rule could
wrongly eat: the 227 user-document timeline rows, the 80 Desktop journal operations, every 4625
failed logon, the `evidence2` account activity, and all 101 distinct scripts.

**Projected: 29,304 → ~12–13k facts.** `Document Content` (2,938) is deliberately out of scope here —
it belongs to Phase 4 of `docs/MODULE-INTELLIGENCE-PASS.md`.
