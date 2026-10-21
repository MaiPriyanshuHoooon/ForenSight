# PLAN-CORRELATION-P2 — Part 1 of 3: real-data fixes, file-system corroboration, engine inventory, cost, batching

Scope of this part: sections A–E only. The W1 playbook specs come in Part 2 and VM seeding in Part 3.
Every item here changes how the analyzers detect and link evidence that the collectors already put on disk.
Line references are to `main` as read on 2026-10-18.

**Status:** Part 1 approved 2026-10-18. Part 2 (W1 playbooks, sections F–I) approved 2026-10-18. Part 3 (sections J–L: evidence targets, checks, logistics) drafted 2026-10-18; the seed steps themselves are the operator's.

**Operator decisions (2026-10-18):**
1. PII hits on program-binary metadata are listed-only (A.d as written).
2. P2 may change `PrefetchCollector` to keep the executable path and volume serial (B2c), proved in the VM sweep.
3. `pf_file` and `record_number_range` join the PII exempt list in batch 0. Narrowed 2026-10-18: `non_system_files_sample` is NOT exempt (it names real files); its hits are list-only through A.d instead.
4. FSEvents ships tested on synthetic data; real-host proof in the P5 Mac run.

---

## A. Batch 0: real-data fixes from the laptop scan

The laptop scan (WINDOWS-VM-PROGRESS 2026-10-18) produced 2 linked chains. Both were false positives: their only red flag was a Medium `pii:IpAddress` read from Amcache `file_version` (`155.0.1.231`, `100.1.7.7`), 20 hits in total. The same scan also had 20 Medium `pii:Phone` hits from File Activity Timeline `record_number_range`.

### A.a A `*version*` field never yields an IpAddress

**Root cause.** `PiiPatterns.IsCredibleIpv4` accepts a dotted quad once any octet is 100 or more. A version quad like `155.0.1.231` passes that test. The IPv4 pattern row (PiiPatterns.cs ~line 398) already receives the field name as the third argument of `AcceptInContext`, but ignores it.

**Fix (one line, at the shared site every caller goes through).** In the IPv4 `PiiPattern` row:
`AcceptInContext: (v, c, field) => !field.Contains("version", StringComparison.OrdinalIgnoreCase) && IsCredibleIpv4(v, c)`.
- This covers `file_version`, `version`, `product_version`, `package_version`, `target_os_version` and `dls_version`.
- The IPv6 rows are left alone. Version strings are never IPv6-shaped.
- Operator keyword and regex lists are not affected. They do not go through `PiiPatterns`.

**Tests** (extend the existing PII precision tests, beside `PiiHexGuidCryptoTests`):
- Positive (suppressed): `PiiEngine.FindMatches("file_version", "155.0.1.231", "Amcache")` returns no IpAddress. The same holds for `"version"`, `"Product_Version"` and `"target_os_version"`.
- Negative (still reported): `FindMatches("title", "connect to 155.0.1.231", ...)` and `FindMatches("command", "http://45.93.20.61:5466/api/h", ...)` still return an IpAddress.
- Analyzer level: a synthetic Amcache fact with `file_version = 155.0.1.231` produces no `PII Hit`.

### A.b `record_number_range` joins the software-provenance skip list

**Root cause.** File Activity Timeline bulk rows (`bulk_create_summary` / `record_number_range` / `file_names`) carry NTFS record-number ranges. A 10-digit range end is read as a phone number. `record_number` is already exempt; the range field was missed.

**Fix.** Add `"record_number_range"` to `PiiExemptFields` in `KeywordHashAnalyzerModule.cs` (the NTFS identifier line, ~line 127). Its comment already explains why NTFS bookkeeping numbers are exempt.

**Tests:**
- Assert `KeywordHashAnalyzerModule.PiiExemptFieldNamesForTest` contains it. This is the existing enforcement-site regression pattern.
- Analyzer level: a File Activity Timeline fact with `record_number_range = "1234567890-1234567999"` produces no PII Hit, and the "skipped N software-provenance field(s)" footprint count goes up.
- Negative: an operator regex list matching that value still produces a Regex Hit, because operator lists still scan exempt fields.

### A.c The "built-in names only" disclosure line

**Root cause.** `CorrelationEngine.Apply` writes a footprint line only when the sidecar encryptor dictionary exceeds its cap (`load.ExceededCap`) or loads (`load.FilePath is not null`). When `sidecar/encryption/` is absent, it writes nothing. The laptop scan showed this.

**Fix.** Add a final `else` branch in `Apply` after the two existing branches:
`footprint.Record(FootprintKind.Other, CorrelationTable.ModuleId, "Correlation: no encryptor-process dictionary in sidecar; built-in names only.")`.

**Tests:**
- An `Apply` call with an empty sidecar directory writes exactly that line.
- An `Apply` call with a valid dictionary writes the existing `DiscloseFile` line and not the new one.
- An over-cap dictionary keeps its existing line only.

### A.d Recommendation: a PII hit on program-binary metadata is never a chain seed

**Recommendation.** A built-in `PII Hit` whose `sourceSubArtifact` is program-binary metadata stays listed under Unlinked signals, so nothing is silently dropped (gateway §3.5 L5). It never seeds or joins a Layer-2 chain, and never counts toward a Layer-3 "Several signals" group.
- The metadata sources are: Amcache, Shimcache, Prefetch, Installed Applications and Binary Integrity.
- **Why.** Those fields describe how the program was built and who published it, never the person. That is CLAUDE.md §1b: "describe the object or the actor, never the writer". Both laptop false positives were exactly this case. A.a removes the version-quad class, but other shapes stay possible (the laptop also showed 8 `PASSPORT_NUMBER` hits on Prefetch `pf_file` / `non_system_files_sample`).
- **Not covered (amended 2026-10-18).** A hit whose `fieldName` is `path`, `executable`, `raw_entry` or `uninstall_string` names the object itself or a command line, so it stays a full signal whatever its source (`CorrelationTable.ObjectOrCommandFields`). Version, publisher, product, company and other metadata fields stay list-only. Command-bearing fields (Run Keys `command`, Scheduled Tasks `exec_command`, 4688 `data_CommandLine`) are not binary metadata. An address inside a command line stays a full signal.
- Operator keyword and regex hits (`Keyword Hit`, `Regex Hit`) stay full signals everywhere. The investigator asked for them.

**Smallest implementation:**
- Add a `ListOnly` bool to `ActEvent`. Set it in `ObserveProjection` when the fact's sub-artifact is `PII Hit` and its `sourceSubArtifact` is in a static `ProgramMetadataSources` set in `CorrelationTable`.
- In `BuildChains`, ListOnly events do not add to `sigItem` and are not in `flags`.
- In `BuildSignalGroups`, skip ListOnly events.
- `UnlinkedFact` still lists them.
- Disclose the count in one footprint line ("N PII hit(s) on program metadata listed only, never linked").
- A plain `When` filter would be smaller, but it would remove the event entirely and break the L5 rule that nothing is silently dropped.

**Tests:**
- Laptop shape: an Amcache PII hit plus BAM, Run Key and JumpList records naming the same path gives no COR-CHAIN finding, and the hit is listed in Unlinked.
- Negative: a PII hit sourced from a user document still seeds a chain.
- Negative: an address in a Run Key `command` still seeds a chain.
- The existing `Every_medium_or_higher_input_signal_lands_in_a_finding_or_in_unlinked` test stays green.

---

## B. §3.1a: four file-system sources become corroborating-only projections

### B.1 What "corroborating-only" means in the engine

Add one field to `Projection`: `bool Corroborating`. The engine enforces it in one place each:

| Rule | Where it is enforced |
|---|---|
| Never an anchor | Candidate loop in `ObserveProjection`: skip `st == 0` when `proj.Corroborating` |
| Never a signal | `Signal` stays null (skip `SignalFor`) |
| No Activity Day, no quiet-hour baseline, no burst | Skip every `Count(...)` call. That covers the heatmap, the quiet-hour totals and the `_bursts` table (`Deleted` is a burst kind, so 300 journal deletes must never become a burst) |
| No reference-time effect | Skip the `_minTicks` / `_maxTicks` update |
| Never bridges or surfaces an L2 chain | A corroborating event names one item, so it adds no union edge. Also exclude it from the chain's `stages` and `modules` thresholds and from `flags`. It is attached as a listed step only to a chain that already surfaces without it |
| Fills a NameSize step | A file-system row may fill a NameSize Value step (USBOUT), but never an anchor |
| Joins only by record | Path is a Record link. Noise-stamped FS rows already join only through Record or Identity links (`Admissible`) |

### B.2 One shared normaliser fix: volume-relative paths

`$UsnJrnl`, File Activity Timeline and `$MFT (Deleted)` emit paths with no drive and no leading slash (`Windows\ServiceProfiles\...`, `Users\Manisha Malik\...`). `JoinKeys.PathKey` turns those into `windows/...`, not `/windows/...`, so they never equal a `C:\...` key.
- **Fix:** add `Norm.VolPath`. It prepends `/` when the value starts with neither a drive letter nor a slash, then calls `PathKey`.
- Use it only on these FS projections. A bare command name (`notepad.exe`) must not become `/notepad.exe`.
- **Test:** `VolPath("Users\raj\a.txt") == PathKey("C:\Users\raj\a.txt")`.

### B.3 Projection rows (fields checked in the laptop facts.json and the collectors)

| Sub-artifact (module) | Real fields | Kind | Act time / time kind | Join keys | Rows skipped |
|---|---|---|---|---|---|
| `NTFS $UsnJrnl` (`windows.artifacts.lab`; others reached by sub-name fallback) | `path` (null on 19,102 of 20,340 laptop rows), `file_name`, `mft_entry_number`, `change_types`, `first_change_utc`, `last_change_utc`, `record_count` | `Deleted` when `change_types` contains `FileDelete`, else `FileSeen` (two projections with `When`) | `first_change_utc`, Exact; `last_change_utc` as end | Path: `VolPath(path)`. When the path is null, resolve it through the MFT reference (B.4) | Burst and rewrite summary rows (`burst_summary` / `rewrite_summary` / `file_names`): they summarise many files, not one item |
| `File Activity Timeline` (`windows.artifacts.lab`) | `path`, `file_name`, `record_number`, `file_size_bytes`, `si_created_utc`, `si_modified_utc`, `fn_created_utc` … | `FileSeen` | `si_created_utc`, Bound (display only; $SI times can be timestomped) | Path: `VolPath(path)`; `record_number` read for B.4 | Bulk rows (`bulk_create_summary` / `record_number_range` / `file_names`) |
| `NTFS $MFT (Deleted)` (`crossplatform.deletedfiles`) | `original_path`, `path`, `file_name`, `record_number`, `parent_record`, `user_account`, `si_*_utc`, `path_source` | `Deleted` | Undated. There is no deletion time in the record; `si_mft_changed_utc` goes in Detail, labelled as the last metadata change | Path: `VolPath(original_path, path)`; account `name:user_account` (display only) | none |
| `macOS FSEvents` (macOS module; sub-name fallback) | `path`, `event_flags_decoded`, `record_count`, `volume`, `created_then_deleted` | `Deleted` when the flags contain `Removed`, else `FileSeen` | Undated (the store holds event ids, not times) | Path: `Path(path)` (absolute already) | none. Proved synthetically in P2; real-host proof in the P5 Mac run |

All four have Group `Hiding` for Deleted and `Matches` for FileSeen. Detail shows `change_types`, the MFT record number and the size.

### B.4 Resolving a null-path journal row through its MFT reference

This works like `ResolvePids`, in `Finish`, over the FS rows already selected (D.2):
- Build a map from `record_number` to (path, file_name) out of File Activity Timeline and `$MFT (Deleted)` rows.
- A `$UsnJrnl` row with a null path takes the path for its `mft_entry_number` only when its `file_name` equals that row's `file_name`.
- MFT entries are reused and the journal rows carry no sequence number, so the name check is the guard.
- When two rows claim one record number with different names, neither resolves, and that is counted in the footprint.
- The step's evidence line says "path from MFT record N".

### B.5 Moving the four out of `NotAnAct`

- Remove the four keys from `CorrelationTable.NotAnAct`. Spotlight Store and Document Content stay not-an-act (gateway §3.1a).
- Footprint line: "Correlation: N file-system record(s) held as corroboration only; M named a correlated item; never an anchor, a signal or an activity count."

### B.6 Test extensions

**Tripwire:**
- `StatusOf` returns `Projected` for all four.
- None of them is in `NotAnAct`.
- A new test pins the corroborating set: the projections with `Corroborating = true` cover exactly these four sub-artifacts.
- The deferred count stays 29.

**Determinism:**
- Add FS rows to the shuffled scenario in `Shuffled_input_gives_byte_identical_correlation_output`: a null-path journal row resolved through its MFT reference, a noise-stamped FS row, and two FAT rows claiming one record number.
- Byte-identical output and `finding_refs` across all seeds.

**Negatives:**
- FS rows alone never form any finding (L1, L2 or L3).
- 300 FS deletes in one hour create no Deleted burst.
- Activity Day totals and the quiet-hour note are identical with and without 10k FS rows.
- No FS row appears in Unlinked.
- An FS row never bridges two chains.
- A journal row whose name differs from the MFT-referenced row stays unresolved.

**Positive:**
- An FS row naming a chain item's path is attached as a listed step and gets `finding_refs`.
- A noise-stamped FS row joining by path is kept through `DropSystemNoise` (keep-cited).

**Kept as is:** a PII Hit whose source is a File Activity Timeline `file_name` is an analyzer fact, not an FS row, so it stays an ordinary signal.

---

## C. Engine capability inventory

| Capability | Present today? | Evidence in code | Smallest fix if missing |
|---|---|---|---|
| **Interval containment** (an act inside a record-defined session) | **No** | Range projections read only the start: the non-List branch of `ObserveProjection` sets `ticks = last = t`. So a session's `Last` equals its start, and `Admissible` only checks order | 1. `Projection.EndFields` (for example `last_event_utc`, `logoff_time_utc`) feeding `Last`. 2. A join slot "same canonical account, candidate time inside [ref.Ticks, ref.Last]". It is not admissible when the end is missing. Its `LinkOf` is Value (a record-defined range, not proximity). Needs the next row |
| **Canonical account key for joins** | **No** | Accounts are stored as `sid:X` or `name:x`; `Display()` resolves them only at output. A BAM `sid:` and a session `name:` never compare equal | In `Finish`, map `sid:X` to `name:<lower(_sidNames[X])>` when known. Use that key for every account-based join |
| **Bursts** | **Yes, two kinds** | (1) L4 `FindBursts`: per (kind, UTC hour), threshold median + 5·MAD with floors (LogonFailed 10, Deleted 50, Downloaded 15, others 10), for LogonFailed / Deleted / Downloaded / AccountChanged; listed only. (2) Playbook `Step.BurstMin` / `BurstWindowMinutes` / `BurstRef`: counts candidates sharing one key in a window ending at the referenced step (used by Account abuse) | Gaps: a burst matches on **one** slot only; and `Burst()` always sets `Required = false`, so a required burst is left out of the severity link set. Fix: `Step.Also` (a second slot that must also be equal) and `Required = !st.Optional` |
| **Bound / Undated records filling a non-anchor step** | **No** | `Admissible` returns false when `!e.Orderable`. LNK, JumpList, Amcache, Shimcache, Run Keys, Scheduled Tasks, ShellBags, every live-snapshot row and every corroborating FS row can therefore only be an anchor | Admit Bound/Undated candidates through Record or Identity links only. Skip their order check. Keep the order reference as the last *orderable* chosen step: split `prev` into the join source and the order reference |
| **Removable-media join: LNK `volume_serial_number` to USB** | **Partly** | LNK projects `Vol` from `volume_serial_number` (X8) and USB projects `Vol` from `volume_serial`. But `volume_serial` was empty on 12 of 12 laptop rows (no EMDMgmt entry, no Vbr fields in event 1006). And `JoinKeys.VolSerial` keeps only the first of a `"; "`-joined list | Make `VolSerial` match any listed serial: emit each, or index the USB row under each |
| **Removable-media join on USB `volume_guid`** | **No partner exists** | No projected source other than the USB row names a volume GUID. LNK carries serial, `drive_type` and label, not a GUID. MountPoints2 GUIDs are already merged into the USB row | No join to build. Removability is shown without the device: LNK `drive_type = Removable` plus `volume_serial_number` identifies a removable volume on its own. The device is named only when a serial exists. Never join on label or drive letter (gateway §3.4) |
| **Reading `drive_type` / signature state in a step filter** | **No** | `Step.Where` sees only `ActEvent`, which carries no raw fields | Add a `Traits` byte (`Removable` from `drive_type`, `NotTrusted` from `signature_status` ≠ Trusted), computed once in `ObserveProjection` |
| **Volume serial on execution records** | **No** | Prefetch's referenced files carry `\VOLUME{<time>-<serial>}`, but `PrefetchCollector.StripVolumePrefix` drops it and no field keeps it | Collector change (two fields): the executable's volume-relative path and its volume serial. Needs real-host proof in the P2 sweep |
| **Account-only (side-by-side) link with a time window** | **Partly** | `AccountLinkAllowed` checks kinds only, so an anti-forensic *program run* (`Executed`) is never "rare", although gateway §3.4 lists it. There is no window field | Take events instead of kinds, so a catalogue anti-forensic `Executed` counts as rare. Add `Step.WindowMinutes` for side-by-side steps (\|Δ\| ≤ window, no order claim) |
| **Catalogue family on an event** | **No** | The catalogue result exists only inside the signal string, which can be masked by a higher-precedence signal | Add a `Family` value to `ActEvent` (anonymity / anti-forensic / encryption), set where `SignalFor` already checks the catalogue |
| **A step re-picking a fact already chosen** | **Not guarded** | The pick loop does not exclude facts already chosen | One-line skip of already-chosen fact indices |

---

## D. Cost estimate and keeping corroboration cheap

**Baseline.** Correlation ran about 1.7 s over 118,672 facts on the laptop (~14 µs/fact). The FS rows are at their **collected** counts: about 78k File Activity Timeline (`$MFT`) and about 27k `$UsnJrnl`. The checked-in `facts.json` holds only the rows left after noise removal (11k and 20k), so a replay of it under-states the load. Today those rows are not-an-act: `Observe` does three dictionary updates and returns.

**D.1 A naive projection would cost about 5–8 µs per FS row:**
- a time parse;
- `PathKey` allocations;
- `StableTie` hashing every sorted field;
- one `ActEvent` per row in `_events` (all have a path, so `HasItem` is true);
- about 105k extra union-find items in L2.

That is +0.5–0.8 s on the laptop, about +30–50% of correlation time. Not acceptable.

**D.2 The lazy design (recommended):**
1. **Observe:** a corroborating row is not projected. Its fact index goes into a `List<int>` after the existing noise check. Stale, vendor-payload and merged-into-carve rows are still excluded. About 0.05 µs; 105k ints is about 420 KB.
2. **Finish, first step:** build the wanted-name set from the leaf file names of every non-FS event that has a path. Store it as a `HashSet<int>` of `string.GetHashCode(leaf, StringComparison.OrdinalIgnoreCase)` values. That API takes a span on .NET 8, so it allocates nothing.
3. **Scan the deferred indices once.** Read `file_name` (FSEvents: the path leaf as a span), hash it, look it up. About 0.1–0.15 µs per row.
4. Only matching rows go through `ObserveProjection` with the corroborating rules. Expect hundreds to a few thousand. Then run the B.4 MFT-reference resolution over that small set.
5. This stays order-free: the wanted set exists only after every fact has been observed, so shuffled input gives the same selection.

**Estimate:**
- 105k × ~0.15 µs ≈ 16 ms, plus ~2k matches × ~8 µs ≈ 16 ms, so about **30 ms**.
- That is under 2% of 1.7 s, and about +0.3 µs/fact averaged over 119k.
- The other Part-1 changes (traits, canonical accounts, end fields) add small per-event reads on events that are already projected. Expect under 0.5 µs/fact combined.

**Guards:**
- An allocation test: observing 100k synthetic FS rows that no other record names adds zero `ActEvent`s and stays under a small bytes-per-row bound (`GC.GetAllocatedBytesForCurrentThread`).
- Timing re-measured on the P2 VM sweep and compared with the laptop's ~14 µs/fact. A regression is an open item. The 1M-fact target stays with P3.

**Note for 6c (the analysis tail).** `Finish` already receives the fact list. The deferred list stores indices, so the tail design must keep FS facts addressable until `Finish`.

---

## E. Agent batching for A–C

Standing rules for every brief:
- Start `tools/agent-watchdog.sh 20` before launching any agent.
- Test runs: `dotnet test tests/ForenSight.Tests -c Release --filter "Category!=Benchmark" < /dev/null`, in the foreground with a timeout.
- No broad `pkill`. One-line code comments. No commits.
- Each batch runs analyzer-dev → test-engineer → code-reviewer → security-auditor, and goes back to the same dev agent for fixes.

| Batch | Work | Files | Tests (test-engineer) | Reviewer / auditor focus |
|---|---|---|---|---|
| **B0** (first) | A.a, A.b, A.c, A.d | `analyzers/PiiPatterns.cs`, `analyzers/KeywordHashAnalyzerModule.cs`, `analyzers/CorrelationEngine.cs` (`Apply`, `ActEvent.ListOnly`, `BuildChains`, `BuildSignalGroups`), `analyzers/CorrelationTable.cs` (`ProgramMetadataSources`) | All A tests, plus the full correlation suite. Determinism and playbooks-off stay green. Replay of `reports/lab-timing-3/LAPTOP-T3/facts.json` (gitignored, skipped when absent) expects 0 linked chains from PII-on-metadata | ListOnly cannot hide a hit from Unlinked; the version rule does not suppress addresses in command or text fields |
| **B1** | B in full, plus the Bound/Undated step admission from C (FS rows need it to fill a step) | `CorrelationTable.cs` (4 projections, `Corroborating`, `Norm.VolPath`, `NotAnAct` edit), `CorrelationEngine.cs` (deferred list, wanted-name prefilter, MFT-reference resolution, L2 attachment, admission rule), `common/JoinKeys.cs` | B.6 tests and the D allocation guard. Existing order tests (Hayabusa traps) stay green with Bound admission | Never-anchor / never-signal / no-count enforced in one place each; journal path-resolution guard; hostile paths escaped in evidence (`Esc` already applies); deferred list memory bounded |
| **B2** | The rest of C: end fields and interval slot, canonical account key, burst `Also` + `Required`, `Traits`, multi-serial `VolSerial`, event-based `AccountLinkAllowed` + `WindowMinutes`, `Family`, re-pick guard | `CorrelationTable.cs`, `CorrelationEngine.cs`, `common/JoinKeys.cs` | One synthetic positive and one negative per capability. Account abuse stays High via SID links. Side-by-side stays capped at Medium | Time never creates a link (the declined-#23 boundary): containment needs the account slot plus a record-defined end; a window applies only to side-by-side steps |
| **B2c** (separate, small) | Prefetch: two new fields (executable path, volume serial) | `windows/PrefetchCollector.cs`; a note in `docs/MODULE-INTELLIGENCE-PASS.md` | A parser fixture with a `\VOLUME{...-serial}` entry | Collector change: it needs proof in the P2 elevated VM sweep (Real-Host Verification Gate) |

Order: B0 → B1 → B2 (B2c can run in parallel with B2). Part 2's playbook rows depend on B1 and B2.

---

# Part 2 of 3: the 16 W1 playbooks

Written by the main session on 2026-10-18, at the operator's request, from gateway §3.4 and §3.4b, the Part 1 inventory, the engine code and the laptop `facts.json`. Every playbook is analyzer logic over records the collectors already extracted. Severity always follows decision 1: Medium by default; High only when a step is already High, or when every required link is a SHA-1/SID identity. Correlation never emits Critical.

## F. How a step joins (engine facts this part relies on)

- A step joins **the previous chosen step** through one slot (`Step.On`), with an equal value. A skipped optional step leaves `prev` unchanged.
- `LinkOf`: SHA-1/SID = Identity, Name = Value, no slot = SideBySide (capped at Medium, only between rare kinds), every other slot = Record.
- The anchor may be undated. A later step must be orderable today; Part 1 C ("Bound/Undated admission") lets Bound/Undated rows fill a step through Record/Identity links only.
- Part 1 capabilities used below: **Adm** (Bound/Undated admission), **Int** (interval containment + `EndFields`), **Acct** (canonical account key), **BurstAlso** (`Step.Also` + required bursts), **Tr** (`Traits`: Removable, NotTrusted), **Fam** (`Family` on an event), **Win** (`WindowMinutes` + event-based `AccountLinkAllowed`), **MultiVol** (multi-serial `VolSerial`), **Pf** (Prefetch path + volume serial, B2c), **Corr** (corroborating FS rows).

### F.1 New engine changes Part 2 needs (beyond Part 1)

| Id | Change | Why | Smallest fix |
|---|---|---|---|
| N1 | `Step.Distinct` | Dropper: the self-copy must sit at a **different** path from the one that ran | Candidate's `Path` must differ from `prev.Path` (one check in the pick loop) |
| N2 | Name key on path-bearing execution rows | Covering tracks and Hidden encrypted data join a program run to the tool's own config/history by tool name | Add `K(JoinKind.Name, Norm.FileName, <path field>)` to BAM/DAM, UserAssist, Process Execution (4688), Process Snapshot, Downloads (`target_path`) |
| N3 | Split `Encryption & Anti-Forensics` by `record_type` | One sub-artifact carries three shapes: catalogue hits (`path`), container history (`volume_path`, `tool`, `mount_point`, `config_last_written_utc`), wiper config (`tool`, `enabled_cleaners`, `secure_shred_enabled`, `free_space_overwrite_enabled`). Today all three get the catalogue projection, so container history has no path key and `ActKind.ContainerMounted` is never emitted | Three projections with `When` on `record_type`: catalogue (as now); `ContainerMounted`, Bound `config_last_written_utc`, Path from `volume_path`, Name from `tool`; wiper config `FileSeen`, Name from `tool`, Group Hiding |
| N4 | `Playbook.RequireSignal` | "Downloaded, then deleted" is an everyday pattern; it is a lead only when the item carries a red flag | A finding is kept only when one of its steps has a `Signal` (not ListOnly) |
| N5 | Remote-access built-in names, `Family.RemoteAccess` | The file-category catalogue has no remote-access category (checked) | A built-in list beside `CatalogueNames`: anydesk, teamviewer, screenconnect, connectwisecontrol, rustdesk, ngrok, splashtop, atera, meshagent, tacticalrmm, simplehelp, remotepc, supremo, ultraviewer. Sidecar extension like the encryptor list |
| N6 | `Norm.CommandTarget` | "Script downloaded and ran" must know which file a download command wrote. No field holds it | Parse the destination of recognised download forms only: PowerShell `-OutFile`/`-OutputPath`/`DownloadFile(url, path)`, `certutil -urlcache … <dest>`, `bitsadmin /transfer … <dest>`, `curl -o`/`--output`. Anything else gives no key (disclosed ceiling: obfuscated or variable-built paths are not followed). Add Keys to the 4104/4103 projection (today it has none) |
| N7 | `JoinKind.NameSize` | "Files taken to removable media": the copy on the removable volume and the local original share only file name + size | Key `lower(leaf)|size` from LNK `target_path` + `file_size_bytes` and File Activity Timeline `file_name` + `file_size_bytes`. `LinkOf` = Value |
| N8 | `Traits.Remote` + logon-type fix | Remote-only guards need "a real remote address". `Logon Events` Detail reads `logon_type`, but the real field is `data_LogonType` (laptop), so the column is always empty | `Remote` = endpoint present and not `-`, `LOCAL`, loopback, link-local or the host's own address. Fix the Detail field name |
| N9 | `Step.From` | When an optional step sits between two others, `prev` changes slot (USB has `Vol`, the local copy has `NameSize`) | Join source = chosen step index `From` (default: previous). The order reference stays the last orderable chosen step |

## G. Per-playbook specs

Shorthand used in the step tables:
- **Req** = required step; **Opt** = optional step.
- **Exec rows** = BAM/DAM `image_path`, UserAssist `name_rot13_decoded`, Process Execution 4688 `data_NewProcessName`, Prefetch `executable` (plus the B2c path), Process Snapshot `image`, Task Events 200 `data_ActionName`.
- **Staging** = `CorrelationTable.IsStagingPath`.

### G.1 Possible malware dropper (demo) — `COR-DROPPER-01`, g7 Execution

| # | Step | Sources and fields | On | Link | Req |
|---|---|---|---|---|---|
| 0 | Downloaded | Browser Downloads `target_path`, `start_utc` | anchor | — | Req |
| 1 | Ran | Exec rows, same path | Path | Record | Req |
| 2 | File hash recorded | Amcache `path` = same path, `sha1` | Path | Record (Adm) | Req |
| 3 | Copied itself | Amcache, same `sha1`, **different path**, in Staging (N1) | Sha1 | Identity (Adm) | Req |
| 4 | Set to start at logon | Run Keys `command`/`executable`, Scheduled Tasks `exec_command`, Service Installs `data_ImagePath`, Persistence (Live Snapshot) `target`, naming the copy | Path | Record (Adm) | Req |
| 5 | Running now | Process Snapshot `image` = copy | Path | Record (Adm) | Opt |
| 6 | Connected | Network Connections, same `pid` | Pid | Record | Opt |

- **Guard:** a step-2/3 Amcache `signature_status` ≠ Trusted (`Tr.NotTrusted`) or `risk_indicator` non-null. The same-SHA-1 copy rules out per-user installers, which extract a **different** binary.
- **Other explanations:** "A portable app or updater that copies itself into AppData and registers a Run entry." "A user who manually copied a downloaded tool and added it to startup."
- **Severity:** Medium; High when a step is High (for example a Hash Match on the copy).
- **Depends on:** Adm, Tr, N1.

### G.2 Anonymous browsing (demo) — `COR-ANON-01`, g4 Internet

| # | Step | Sources and fields | On | Link | Req |
|---|---|---|---|---|---|
| 0 | Anonymity tool ran | Exec rows with `Family = Anonymity` (tor.exe, Tor Browser firefox.exe under a `Tor Browser` folder) | anchor | — | Req |
| 1 | Installer downloaded | Downloads whose file name is an anonymity-installer name, same profile | none (account) | SideBySide (Win, 7 days) | Opt |
| 2 | Running now | Process Snapshot `image` = the tool path | Path, `From=0` | Record (Adm) | Opt |
| 3 | Local proxy open | Network Connections LISTEN on `127.0.0.1:9050` or `:9150`, same `pid` | Pid | Record | Opt |

- The tool's many runs are **one** step with `record_count` (Prefetch run list, UserAssist `run_count`).
- **Guard:** the anchor must be a catalogue match on the executable's own name or its Tor Browser folder, never a URL or keyword alone.
- **Other explanations:** "Privacy-conscious browsing, journalism or research use." "Tor Browser bundled with other software."
- **Severity:** Medium (one tool, no identity link). High only when a step is High.
- **Depends on:** Fam, Win, Adm, N9. It needs at least one optional step to fire, so a lone catalogue hit stays a single signal (`Playbook.MinSteps = 2`, a one-line engine rule).

### G.3 Covering tracks (demo) — `COR-COVER-01`, g2 Hiding

| # | Step | Sources and fields | On | Link | Req |
|---|---|---|---|---|---|
| 0 | Event log cleared | Log Tampering 1102/104, `data_SubjectUserSid`, `data_Channel` | anchor | — | Req |
| 1 | Anti-forensic program ran | Exec rows with `Family = AntiForensic` (BleachBit, SDelete, CCleaner, Eraser, `cipher /w`), same canonical account, \|Δ\| ≤ 120 min | none (account) | SideBySide (Win, Acct) | Req |
| 2 | Wiper configured | `Encryption & Anti-Forensics` wiper-config row (N3), same tool name | Name | Value | Opt |

- **Guard:** `AccountLinkAllowed` must see both events as rare (Win makes a catalogue anti-forensic run rare; an anonymity-tool run and an anonymity-installer download are rare too). A non-human SID on step 0 (S-1-5-18, -19, -20) does not anchor.
- **Other explanations:** "Routine disk clean-up or IT maintenance." "A log cleared by an administrator troubleshooting a full log." The finding says "no record links the two".
- **Severity:** Medium (side by side, capped).
- **Depends on:** Win, Acct, Fam, N2, N3.
- **Laptop:** Log Tampering had 0 rows, so `data_Channel` is unverified until the sweep.

### G.4 Hidden encrypted data (demo) — `COR-ENCHIDE-01`, g2 Hiding

| # | Step | Sources and fields | On | Link | Req |
|---|---|---|---|---|---|
| 0 | Container tool ran | Exec rows with `Family = Encryption` (veracrypt, truecrypt) | anchor | — | Req |
| 1 | Container in the tool's own history | `Encryption & Anti-Forensics` container-history row (N3): `volume_path`, `tool`, `mount_point` | Name | Value (Adm) | Req |
| 2 | Opened on a volume | LNK / JumpList `target_path` = `volume_path`, carrying `volume_serial_number` | Path | Record (Adm) | Opt |
| 3 | USB device | USB Device History `volume_serial` = LNK serial (MultiVol) | Vol | Record | Opt |

- **Never** join by drive letter, `mount_point`, `volume_name` or label (gateway §3.4).
- With no step 2, the finding says "volume not identified". With no serial on the USB row (real Windows 11), step 3 is skipped and the finding says "device not identified; removable volume serial X".
- **Guard:** step 1 comes from the tool's own history, not from the entropy heuristic. The analyzer's `Encrypted Container (corroborated…)` High finding on the same path makes the chain High.
- **Other explanations:** "Lawful use of encryption to protect personal or business data."
- **Severity:** Medium; High when the corroborated-container finding is a step.
- **Depends on:** Fam, N2, N3, Adm, MultiVol.

### G.5 Flagged file was opened — `COR-FLAGOPEN-01`, g1 Matches

| # | Step | Sources and fields | On | Link | Req |
|---|---|---|---|---|---|
| 0 | Flagged file | Hash Match, YARA Hit, Keyword Hit, Regex Hit, Known-Bad Process Image (`path`) | anchor | — | Req |
| 1 | Opened or run | LNK / JumpList `target_path`, ShellBags `resolved_path` (its folder), Exec rows, same path | Path | Record (Adm) | Req |
| 2 | How it arrived | Downloads `target_path`, or LNK with `Tr.Removable` naming the path | Path, `From=0` | Record | Opt |

- **Guard:** PII Hit is **not** an anchor here (PII in a user document is common, and decision A.d already lists metadata PII only). The anchor must carry a Medium+ signal.
- **Other explanations:** "An investigator, antivirus or backup tool opened the file." "A file opened before it was known to be flagged."
- **Severity:** High when the flag is High (a Hash Match is High by default); otherwise Medium.
- **Depends on:** Adm, Tr, N9.

### G.6 Flagged file arrived from outside — `COR-FLAGIN-01`, g1 Matches

| # | Step | Sources and fields | On | Link | Req |
|---|---|---|---|---|---|
| 0 | Flagged file | As G.5 step 0 | anchor | — | Req |
| 1 | Arrived | Downloads `target_path`, or LNK with `Tr.Removable` whose `target_path` is the file | Path | Record (Adm) | Req |
| 2 | Removable device | USB Device History by `Vol` from the LNK | Vol | Record | Opt |

- If both G.5 and G.6 fire on one anchor, they stay two findings sharing `finding_refs`. The L2 de-duplication already keeps a generic chain from repeating them.
- **Other explanations:** "Received from a colleague or vendor in good faith." "A security researcher's sample set."
- **Severity:** as G.5.
- **Depends on:** Adm, Tr, MultiVol.

### G.7 Downloaded, then deleted — `COR-DLDEL-01`, g2 Hiding

| # | Step | Sources and fields | On | Link | Req |
|---|---|---|---|---|---|
| 0 | Downloaded | Downloads `target_path`, `start_utc` | anchor | — | Req |
| 1 | Deleted | Recycle Bin `original_path`, `deletion_time_utc` (after the download) | Path | Record | Req |
| 2 | Deletion corroborated | `$MFT (Deleted)` / `$UsnJrnl` FileDelete naming the path (Corr) | Path | Record | Opt |

- **Guard (N4 RequireSignal):** kept only when a step carries a red flag: a Hash/YARA/Keyword hit on the path, an executable download, or the file ran in between (an Exec row on the path adds the signal through L3). Without this, every read-and-binned PDF would be a lead.
- **Other explanations:** "Normal tidying of the Downloads folder." "An installer deleted after installation."
- **Severity:** Medium; High when the flag on the item is High.
- **Depends on:** N4, Corr. A deletion that bypassed the Recycle Bin is visible only through Corr rows, which can't fill a required step, so it stays out of scope by design (disclosed in the rule status).

### G.8 Repeated failed sign-ins, then success — `COR-PWGUESS-01`, g3 Accounts

| # | Step | Sources and fields | On | Link | Req |
|---|---|---|---|---|---|
| 0 | Signed in | Logon Events 4624: `data_TargetUserName`, `data_TargetUserSid`, `data_IpAddress`, `data_LogonType` ∈ {3, 10} | anchor | — | Req |
| 1 | Failed sign-ins before | ≥ 5 × 4625 for the same name **and** the same source address, in the 10 min before step 0 | Name + `Also` Endpoint | Value (BurstAlso) | Req |

- **Guard:** `Tr.Remote` on the address (N8). A blank, `-` or loopback address never anchors; the laptop's 4625s were all `-`, which is exactly what this guard drops. The success must come from the same address as the failures.
- **Other explanations:** "A user who forgot a recently changed password." "A saved, stale credential in a mapped drive or service retrying."
- **Severity:** Medium (Value link).
- **Depends on:** BurstAlso, N8.

### G.9 Remote session ran new programs — `COR-REMOTERUN-01`, g3 Accounts

| # | Step | Sources and fields | On | Link | Req |
|---|---|---|---|---|---|
| 0 | Remote session | RDP Sessions, or Interactive Sessions with `Tr.Remote` on `data_Address`: `user_account`, `logon_time_utc`/`first_event_utc` → `logoff_time_utc`/`last_event_utc` (Int `EndFields`) | anchor | — | Req |
| 1 | Program ran inside it | Exec rows with an account (BAM `user_sid`, 4688 `data_SubjectUserSid`, UserAssist `user`), same canonical account (Acct), act time inside [start, end] (Int), **and** Staging path or a signal | Account + interval | Value (Int) | Req |
| 2 | Set to start | Persistence naming the step-1 path | Path | Record (Adm) | Opt |

- **Guard:** no end time → not admissible (Int never guesses a session length). Programs under `/windows/` and `/program files/` don't fill step 1 unless they carry a signal; otherwise every admin's RDP session would fire.
- **Wording:** "ran during the session", never "first run". BAM keeps only the last run, so "new" is claimed only when Prefetch shows no earlier run time.
- **Other explanations:** "A legitimate remote-support or admin session."
- **Severity:** Medium.
- **Depends on:** Int, Acct, N8, Adm.
- **Laptop:** all 378 Interactive Sessions were `LOCAL` and RDP Sessions had 0 rows, so this proves nothing until the sweep.

### G.10 Remote-control tool set up — `COR-RAT-01`, g4 Internet

| # | Step | Sources and fields | On | Link | Req |
|---|---|---|---|---|---|
| 0 | Remote-control program present | Exec rows, Downloads, Service Installs `data_ImagePath`, Installed Applications `install_location`, with `Family = RemoteAccess` (N5) | anchor | — | Req |
| 1 | Ran | Exec rows, same path | Path | Record (Adm) | Req |
| 2 | Set to start / installed as a service | Service Installs 7045 `data_ImagePath`, Run Keys, Scheduled Tasks, Persistence (Live Snapshot) `target` | Path | Record (Adm) | Req |
| 3 | Running now | Process Snapshot `image` | Path | Record (Adm) | Opt |
| 4 | Connected | Network Connections, same `pid` | Pid | Record | Opt |

- **Guard:** none beyond the catalogue. Every instance is worth a look on scene. The "Other explanations" line carries the benign reading.
- **Other explanations:** "IT-managed remote support installed by the organisation." "Personal use to reach this machine from home."
- **Severity:** Medium; High only if a step is High (for example a C2 match on step 4).
- **Depends on:** N5, Adm.

### G.11 Script downloaded and ran — `COR-DLRUN-01`, g4 Internet

| # | Step | Sources and fields | On | Link | Req |
|---|---|---|---|---|---|
| 0 | Download command | Process Execution 4688 `data_CommandLine`, PowerShell 4104 `data_ScriptBlockText`/`script_text`, Run Keys `command`, Scheduled Tasks `exec_command`/`exec_arguments`, Process Snapshot `cmdline`: a BehaviourRules download form, destination parsed by N6 | anchor | — | Req |
| 1 | The downloaded file ran | Exec rows, same path, after step 0 | Path | Record | Req |
| 2 | Set to start | Persistence naming the path | Path | Record (Adm) | Opt |

- **Guard:** N6 yields a key only for a parsed destination, so a bare `IEX (…DownloadString…)` with no file on disk can't link. It stays an L3/Unlinked signal, which is the honest result.
- **Other explanations:** "Software installers and admin scripts that fetch components the same way."
- **Severity:** Medium; High when the command's own Suspicious Command Behaviour finding is High.
- **Depends on:** N6, Adm.
- **Laptop:** 4688 rows carried no `data_CommandLine` (command-line auditing off), so this depends on 4104 and persistence commands there.

### G.12 Live connection to a flagged address, with its origin — `COR-C2ORIGIN-01`, g4 Internet

| # | Step | Sources and fields | On | Link | Req |
|---|---|---|---|---|---|
| 0 | Connection to a flagged address | C2 Endpoint Match `remote_address`, `pid`, `established` | anchor | — | Req |
| 1 | Owning program | Process Snapshot, same `pid` → `image` | Pid | Record (Adm) | Req |
| 2 | Where it came from, or how it starts | Downloads `target_path`, LNK with `Tr.Removable`, or persistence naming `image` | Path | Record (Adm) | Req |

- **Guard:** the pid must still be the same process. Process Snapshot and Network Connections come from one live pass. A pid seen only in one of them doesn't link.
- **Other explanations:** "A stale or shared indicator (CDN or cloud address) on a legitimate program."
- **Severity:** High (step 0 is CriticalIoc or High; correlation shows High and never Critical).
- **Depends on:** Adm, Tr.

### G.13 Same file on removable media and in a user folder — `COR-USBOUT-01`, g6 Removable

| # | Step | Sources and fields | On | Link | Req |
|---|---|---|---|---|---|
| 0 | File opened on a removable volume | LNK / JumpList with `Tr.Removable` (`drive_type`), `volume_serial_number`, `target_path`, `file_size_bytes` | anchor | — | Req |
| 1 | Same file in a user folder | LNK (local) or File Activity Timeline (Corr) with the same name + size (N7), under `/users/` | NameSize | Value | Req |
| 2 | Removable device | USB Device History by serial (MultiVol) | Vol, `From=0` | Record | Opt |

- **Guard:** step 1 must be a different volume from step 0, and the file must not be a system or program file. A name + size match on a 0-byte or under-1 KB file doesn't count (too many collisions).
- **Wording:** "opened from removable volume serial X; a file of the same name and size exists in Y". A copy is inferred, not recorded.
- **Other explanations:** "Moving one's own files to a personal backup drive." "The file was brought **in** from the USB, not taken out." Name + size cannot tell direction; the finding says so.
- **Severity:** Medium.
- **Depends on:** Tr, N7, N9, MultiVol, Corr.
- **Laptop:** USB `volume_serial` was empty on 12 of 12 rows, so step 2 is expected to be skipped on Windows 11 and the finding says "device not identified".

### G.14 Program run from a removable volume — `COR-USBRUN-01`, g6 Removable

| # | Step | Sources and fields | On | Link | Req |
|---|---|---|---|---|---|
| 0 | Program ran | Prefetch with its volume serial (Pf) | anchor | — | Req |
| 1 | That volume is removable | LNK / JumpList with the same `volume_serial_number` and `Tr.Removable` | Vol | Record (Adm) | Req |
| 2 | Removable device | USB Device History by serial | Vol | Record | Opt |

- **Guard:** a drive letter is never a join (letters are reused). Without Pf this playbook can't be evaluated, and the rule status says so.
- **Other explanations:** "Portable apps run from a personal USB stick."
- **Severity:** Medium.
- **Depends on:** Pf (B2c), Adm, Tr, MultiVol.

### G.15 New service from a user folder — `COR-SVCUSER-01`, g7 Execution

| # | Step | Sources and fields | On | Link | Req |
|---|---|---|---|---|---|
| 0 | Service installed | Service Installs 7045/4697 `data_ImagePath`/`data_ServiceFileName` in Staging, `data_ServiceName`, `data_AccountName` | anchor | — | Req |
| 1 | That binary ran | Exec rows, same path | Path | Record | Req |
| 2 | Unsigned or downloaded | Amcache `signature_status` ≠ Trusted (`Tr.NotTrusted`), or Downloads naming the path | Path, `From=0` | Record (Adm) | Opt |

- **Guard:** the Staging list already leaves out `/programdata/microsoft/`. **Laptop:** 0 of 105 service installs were in a staging path, so the base rate is low.
- **Other explanations:** "Driver and hardware-utility installers that register a service from a temporary folder while installing."
- **Severity:** Medium; High when a step is High.
- **Depends on:** Adm, Tr.

### G.16 Scheduled task runs a user-folder program — `COR-TASKUSER-01`, g7 Execution

| # | Step | Sources and fields | On | Link | Req |
|---|---|---|---|---|---|
| 0 | Task points into a user folder | Scheduled Tasks `exec_command`/`executable` in Staging (Bound `registration_date`), or Task Events 106/140 `data_TaskName` | anchor | — | Req |
| 1 | That program ran | Task Events 200 `data_ActionName`, or Exec rows, same path | Path | Record (Adm) | Req |
| 2 | Connected | Process Snapshot `image` → Network Connections `pid` | Path → Pid | Record | Opt |

- **Guard:** `Tr.NotTrusted` on the task (`signature_status` ≠ Trusted) **or** a signal on its command. **Laptop:** 2 of 37 tasks were in staging paths (OEM UpgradeTool in ProgramData, Zoom in AppData\Roaming). Both were Trusted, so this guard drops both.
- **Other explanations:** "A per-user updater (Zoom, Discord, Teams) registered by its own installer."
- **Severity:** Medium.
- **Depends on:** Adm, Tr.
- **Laptop:** Task Events had 0 rows, so it is proved in the sweep.

## H. Batches, order and tests

| Batch | Contents | Engine changes in the batch | Agents |
|---|---|---|---|
| **B3** | G.1 Dropper, G.10 Remote-control, G.11 Script download, G.15 Service, G.16 Task | N1, N5, N6, N8 (field fix only) | analyzer-dev → test-engineer → code-reviewer → security-auditor |
| **B4** | G.3 Covering tracks, G.4 Hidden encrypted data, G.7 Downloaded then deleted, G.8 Failed sign-ins then success, G.9 Remote session | N2, N3, N4, N8 (`Tr.Remote`) | same |
| **B5** | G.2 Anonymous browsing, G.5 Flagged opened, G.6 Flagged arrived, G.12 C2 origin, G.13 Removable out, G.14 USB run | N7, N9, `MinSteps` | same |

Order: B0 → B1 → B2 (+ B2c) → B3 → B4 → B5. Each needs the Part 1 batches before it.

**Tests per playbook (test-engineer):**
- One positive that fires, with the right severity and every link type checked.
- §6 negatives, as they apply to the playbook:
  - steps out of order;
  - different join values (Hayabusa traps);
  - noise-marked anchor;
  - account-only link between common kinds;
  - the playbook's own guard. Examples: G.1 a different SHA-1 → no finding; G.8 failures from `-` → no finding; G.9 no end time → no finding; G.13 a 0-byte file → no finding; G.16 a Trusted Zoom task → no finding.
- Standing tests stay green:
  - determinism;
  - playbooks-off;
  - the hub rule;
  - user account never bridges;
  - banned words over every new title and "Other explanations" line;
  - keep-cited through `DropSystemNoise` and `ReportBudget`.
- **B5 owes a B0 test:** G.5/G.6 add the first `Flagged` step, so B5 adds the test that a list-only PII hit is never a playbook candidate (the `!listOnly` gate in `ObserveProjection`, untestable until a playbook takes `Flagged`).
- Laptop replay (gitignored, skipped when absent): 0 High findings, and every new rule's status is "evaluated" or "source present, 0 rows", never a crash.

## I. Risks

- **Base rates are unmeasured for most rows.** Only G.15 and G.16 were measured on the laptop. Each playbook's count on the sweep and on a laptop replay goes in `WINDOWS-VM-PROGRESS.md`. A playbook firing on a clean machine is an open item.
- **N6 parsing is a ceiling, not a guarantee.** It follows only literal destinations, and says so in the rule status.
- **NameSize (G.13) can't tell direction** (in or out). The wording must not claim exfiltration.
- **Windows 11 USB rows carry no serial,** so every "device" step is optional and the finding names the volume, not the device.
- **Three sources had 0 rows on the laptop** (Log Tampering, Task Events, RDP Sessions). G.3, G.9 and G.16 are unproved on real data until the sweep.
- **Cost.** 16 playbooks add candidate lists, not per-fact work. Per-fact cost stays dominated by projection. Re-measure on the sweep against ~14 µs/fact.

---

# Part 3 of 3: sweep targets and checks

The seed steps themselves are the operator's to write. This part says what the sweep's `facts.json` must contain for each playbook to be proved, and how to check it. It is the target the seed steps aim at. Nothing here describes how to produce the activity.

## J. Evidence targets per playbook

"Must appear" = the rows, with these fields filled and these values shared, that the scan must emit. "Links on" = the value that must be equal across the rows.

| Playbook | Must appear in `facts.json` | Links on | Expected severity |
|---|---|---|---|
| G.1 Dropper | Downloads row; an Exec row on the same path; two Amcache rows with one `sha1` at two paths, the second in a staging folder, `signature_status` ≠ Trusted; a persistence row naming the second path | path; `sha1`; path | Medium |
| G.2 Anonymous browsing | An Exec row whose executable is a catalogue anonymity name, plus at least one of: a Downloads row for its installer (same profile, within 7 days), a Process Snapshot of it, or a LISTEN on 127.0.0.1:9050/9150 with its pid | path; pid | Medium |
| G.3 Covering tracks | Log Tampering (1102 or 104) with `data_SubjectUserSid` and `data_Channel`; an Exec row of a catalogue anti-forensic name, same account, within 120 min. Optional: an `Encryption & Anti-Forensics` wiper-config row for that tool | account (side by side); tool name | Medium |
| G.4 Hidden encrypted data | An Exec row of veracrypt/truecrypt; an `Encryption & Anti-Forensics` container-history row (`volume_path`). Optional: an LNK with `target_path` = `volume_path` and a `volume_serial_number` | tool name; path; volume serial | Medium (High with the corroborated-container finding) |
| G.5 Flagged opened | A Hash Match / YARA Hit / Keyword Hit / Regex Hit with `path`, at Medium or above; an LNK, JumpList, ShellBags or Exec row on that path | path | High for a Hash Match, else Medium |
| G.6 Flagged arrived | As G.5 step 0; a Downloads row, or an LNK with `drive_type` Removable, on that path | path | as G.5 |
| G.7 Downloaded then deleted | Downloads row; a Recycle Bin row whose `original_path` is that path and whose `deletion_time_utc` is later; a red flag on that path (hash/keyword hit, or an Exec row on it) | path | Medium |
| G.8 Failed sign-ins then success | ≥ 5 Logon Events 4625 for one `data_TargetUserName` from one routable `data_IpAddress` within 10 min, then a 4624 for the same name and address, `data_LogonType` 3 or 10 | name + address | Medium |
| G.9 Remote session | An RDP Sessions or Interactive Sessions row with a routable `data_Address` and both start and end times (`logoff_time_utc` or `last_event_utc`); an Exec row with the same account, inside that window, in a staging folder or carrying a signal | account + interval | Medium |
| G.10 Remote-control tool | An Exec/Downloads/Service Installs/Installed Applications row of a remote-access name (N5 list); an Exec row on its path; a persistence or service row on its path | path | Medium |
| G.11 Script downloaded and ran | A 4104 / 4688 / persistence command in a recognised download form with a literal destination path; an Exec row on that destination, later | path | Medium |
| G.12 C2 origin | A C2 Endpoint Match with `pid` (needs a sidecar C2 list naming the address); a Process Snapshot with that pid; a Downloads row, removable LNK or persistence row naming its `image` | pid; path | High |
| G.13 Same file on removable media and in a user folder | An LNK with `drive_type` Removable, `volume_serial_number`, `target_path`, `file_size_bytes` ≥ 1 KB; an LNK or File Activity Timeline row under `/users/` with the same file name and size | name + size; volume serial | Medium |
| G.14 Program run from a removable volume | A Prefetch row with the B2c volume serial; an LNK with that `volume_serial_number` and `drive_type` Removable | volume serial | Medium |
| G.15 Service from user folder | Service Installs 7045 with `data_ImagePath` in a staging folder; an Exec row on that path | path | Medium |
| G.16 Task from user folder | A Scheduled Tasks row with `exec_command` in a staging folder and `signature_status` ≠ Trusted (or Task Events 106); Task Events 200 or an Exec row on that path | path | Medium |
| Account abuse (P1) | 4720 by a human SID; 4732 adding that SID to S-1-5-32-544; 4624 by that SID | SID | High |

**Real-data proofs the sweep also owes:**
- Log Tampering `data_Channel` is filled.
- Task Events and RDP Sessions return rows (0 on the laptop).
- Prefetch carries the B2c volume serial and executable path.
- The `Logon Events` "Logon type" column is filled (N8 fix).
- USB rows: record whether `volume_serial` is filled on the VM.

## K. Checks to run on the sweep output

`F=vm-results/windows/verify/full-forensic-sweep-<stamp>/facts.json` (JSON Lines). Key `SubArtifact`, fields under `Fields`.

```bash
# every correlated finding: rule, severity, completeness
jq -r 'select(.SubArtifact=="Correlated Finding") | [.Fields.rule_id, .Severity, .Fields.completeness, .Fields.title] | @tsv' "$F"

# one playbook fired at least once (repeat per rule id in J)
jq -e -s '[.[] | select(.SubArtifact=="Correlated Finding" and .Fields.rule_id=="COR-DROPPER-01")] | length > 0' "$F"

# rows a finding cites carry its finding_id in finding_refs
id=$(jq -r 'select(.Fields.rule_id=="COR-DROPPER-01") | .Fields.finding_id' "$F" | head -1)
jq -r --arg id "$id" 'select(.Fields.finding_refs? // "" | contains($id)) | .SubArtifact' "$F" | sort | uniq -c

# rule status for every playbook (evaluated / not evaluable / source present, 0 rows)
jq -r 'select(.SubArtifact=="Correlation Coverage") | .Fields.rules | fromjson[] | [.id, .status] | @tsv' "$F"

# real-data proofs
jq -r 'select(.SubArtifact=="Log Tampering") | .Fields.data_Channel' "$F" | sort | uniq -c
jq -s '[.[] | select(.SubArtifact=="Task Events")] | length' "$F"
jq -s '[.[] | select(.SubArtifact=="RDP Sessions")] | length' "$F"
jq -r 'select(.SubArtifact=="Prefetch") | .Fields | keys[]' "$F" | sort -u

# Activity Day totals equal the dated projected acts
jq -s '[.[] | select(.SubArtifact=="Activity Day") | .Fields.total_acts | tonumber] | add' "$F"
jq -r 'select(.SubArtifact=="Correlation Coverage") | .Fields.dated_acts_counted' "$F"

# clean-machine guard (laptop replay, or the VM before seeding)
jq -s '[.[] | select(.SubArtifact=="Correlated Finding" and .Severity=="High")] | length' "$F"   # expect 0
```

Check the exact shape of the coverage `rules` JSON (`.id` / `.status`) when the batch lands, and adjust the query.

## L. Sweep logistics

**Operator decision (2026-10-18): two hosts.**
- **Real Windows laptop, never seeded:**
  - the clean-machine false-positive baseline (all 17 playbooks);
  - real field proofs: B2c Prefetch volume serial, the Logon type fix, USB rows with no serial, real removable LNKs;
  - real timing;
  - any scenario that occurs naturally there (the operator's own USB stick, real downloads).
- **Windows VM, seeded and rolled back from a snapshot:** only the scenarios that must be created on purpose.

**VM facts (operator, 2026-10-18):**
- **No snapshot exists.** Take one immediately before seeding (VMware snapshot, or `vmrun snapshot` from the Mac with the operator's OK), and roll back to it after the sweep.
- **Second-machine reachability for G.8/G.9:** unknown. Check when both hosts are on: can the laptop reach the VM?
- **Test C2 address in the VM's sidecar list for G.12:** approved.

1. **When:** once, after B5 passes review and audit. The operator switches the hosts on. (Per the one-final-sweep rule, no interim sweeps.)
2. **Laptop sweep (unseeded):** expect 0 High findings, and every playbook status "evaluated, no match" or "source present, 0 rows". This is the false-positive baseline. Any finding is a defect, or a real lead the operator reviews. Run the real-data proof checks from K here as well.
3. **The seeded VM sweep:** `tools/vm-seed/verify-windows-module.sh full-forensic-sweep --lab`, elevated, then roll back the snapshot.
4. **Checks:** run K for every row of J. A playbook whose evidence is present but which did not fire is a defect. A playbook whose evidence is absent is a seeding gap; record it and don't count it as proof.
5. **Timing:** correlation stage time against the laptop's ~14 µs/fact. A regression is an open item.
6. **Log:** a P2 section in `docs/WINDOWS-VM-PROGRESS.md` with, per playbook, fired / not fired / not seeded, the counts, and every bug found.
