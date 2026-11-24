# Correlation Engine + Activity Heatmap: research, design and build plan

> This plan is also the **Gateway Review** for the new `analyzers.correlation` stage (CLAUDE.md Gateway Rule).
> **Status: ✅ APPROVED by Priyanshu on 2026-10-17.** Build from §4 in order.

## Context

The demo on `demo/correlation-findings` (`demos/correlation-dashboard/v3-findings`) shows how correlated findings should look:
- the findings list and Flow strips;
- the Graph;
- the Storyline;
- the one-year calendar with the hour-of-day heatmap;
- the machine summary: What changed recently, Programs, Network endpoints.

All of its data is hand-written. A real scan yields 0.8–1M facts from 19 collectors (measured: 826,156 facts on the 8 Oct macOS Lab baseline). Nothing in the product joins facts from different modules into a named finding yet. Two demo pieces are fake and must become real: the Storyline "machine activity" bars, and the heatmap's mean-based "unusual hour".

This plan covers the intelligence layer:
- how facts are joined, checked, named and kept as evidence;
- how they reach those visuals;
- how the heatmap is computed.

It runs inside an approved pipeline: it reads facts the collectors already produced. It adds **zero target access and zero footprint**.

### Decisions Priyanshu made (2026-10-17, do not re-ask)
1. **Severity is rule-based, with no numeric score.** A finding is Medium by default. It is High only when one of its steps is already High (for example a known-bad hash or C2 hit), or when every link is an exact identity (same SHA-1, same SID).
2. **"Unusual hour" reuses the existing App Usage rule.** An hour is quiet when it has under 5% of the busiest hour's activity, and the rule applies only once there are at least 200 events (`OsArtifactRiskAnalyzer.cs:240-244`). The whole report uses this one definition.
3. **Correlation is built first.** The speed work (parallel analyzers, the 88 s read-back, the analysis tail) comes after it, as Phase 6.
4. **The first build ships all five demo findings plus the safety net**, on Windows first. macOS and Linux follow.
5. **Correlate anything suspicious, not just the five** (added mid-session). The catalogue grows to 31 named playbooks (§3.4b). Generic layers catch patterns no playbook names (§3.5).
   - **W1** = the 5 demo findings + 12 more Windows playbooks (17 in total) + every generic layer.
   - **W2** = 14 more, including macOS and Linux.

---

## 1. Research: how tier-one and open-source tools correlate

| Tool | What it does | Algorithm | What we take |
|---|---|---|---|
| **Magnet AXIOM: Connections** | Links artifacts that share a file name, path, hash, URL or source | Rule-based attribute joins, built in **one batch after processing**; can take hours on a full drive | Attribute joins, done once after collection. AXIOM **juxtaposes and never names intent**; we name intent, so we must stay as explainable |
| **AXIOM: Timeline** | Every timestamp on one axis, tagged by *timestamp category* (download, file opened…) | Each artifact normalised to a (time, category, key detail) row | The "act event" row (§3.1) |
| **Magnet OUTRIDER** (closest analog) | Flags apps of interest, keywords, CSAM hashes, live IPs | No cross-artifact correlation (Gateway #23 §1 confirms) | Correlation is **beyond OUTRIDER parity**; OUTRIDER's speed is the bar |
| **Timesketch: chain analyzer** | Links "download → execution" | Plugin = base-event query + linking attribute; linked events share a `chain_id` | A step = filter + join key; the finding id is stamped on every cited record |
| **Timesketch: browser_timeframe** | Tags events "outside active hours" | Per-hour histogram, then a percentile threshold, then the longest busy block (wrapping midnight) | Researched; we use our existing quiet-hour rule instead (decision 2) |
| **Sigma correlation spec v2 / Hayabusa v4** | Multi-event rules | `temporal_ordered`, `event_count`, `value_count`, each with `group-by` + `timespan`. **`aliases`** map different field names onto one join key | Our rule shape. Aliases = our per-module projection table. Hayabusa's 2026 bug fixes are tests we must pass: order enforced on *every* step, and every step must share the join value |
| **Elastic EQL `sequence by K with maxspan`** | Ordered multi-step detection | `SequenceMatcher` keeps partial matches per key per stage; O(k) per event | Partial matches per key, adapted for batch data as a hash join |
| **Microsoft Defender XDR** | Groups alerts into incidents | Shared entities (user, device, file, process, IP) plus time plus sequence | The safety net groups leftover signals by shared item |
| **SentinelOne Storyline** | One ID per process lineage | Compute the join key **once**, so correlation is a lookup, not a search | Normalise join keys once at projection |
| **Splunk risk-based alerting** | Catches combinations no rule names | Atomic detections add risk per entity; fires on total risk or distinct categories | The safety net: an item with signals from ≥2 triage groups or modules surfaces |
| **HOLMES** (IEEE S&P '19) | APT detection | Single indicators linked by information flow; alarm only when several stages connect | A finding needs ≥2 linked stages |
| **NoDoze** (NDSS '19) | Alert triage | Rarity of events, spread along the dependency graph; 86% fewer false alarms | Known-benign patterns are excluded up front (installer guard, OOBE guard) |
| **Rete** (Drools/CLIPS) | Rule engines at scale | Each condition pre-filters its own candidate list; joins work on those lists only | Candidate lists per (rule, step) |
| **Pattern of life** (Sarah Edwards / APOLLO; KronoGraph) | Show normal so departures stand out | Day × hour heatmaps | Calendar + heatmap framing |

Sources:
- [AXIOM Connections Q&A](https://www.magnetforensics.com/blog/axiom-connections-qa-part-2/)
- [AXIOM Timeline](https://www.magnetforensics.com/docs/axiom/html/Content/en-us/reviewing-evidence/explorers/viewing-timeline.htm)
- [OUTRIDER](https://www.magnetforensics.com/resources/magnet-outrider-overview/)
- [Timesketch browser_timeframe](https://github.com/google/timesketch/blob/master/timesketch/lib/analyzers/browser_timeframe.py)
- [Timesketch chain](https://github.com/google/timesketch/blob/master/timesketch/lib/analyzers/chain.py)
- [Sigma correlation spec](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-correlation-rules-specification.md)
- [Hayabusa releases](https://github.com/Yamato-Security/hayabusa/releases)
- [EQL](https://www.elastic.co/guide/en/elasticsearch/reference/current/eql.html)
- [EQL SequenceMatcher](https://github.com/elastic/elasticsearch/blob/main/x-pack/plugin/eql/src/main/java/org/elasticsearch/xpack/eql/execution/sequence/SequenceMatcher.java)
- [Defender XDR correlation](https://learn.microsoft.com/en-au/defender-xdr/alerts-incidents-correlation)
- [Splunk RBA](https://docs.splunk.com/Documentation/ES/7.3.1/RBA/GenerateRiskNotables)
- [HOLMES](https://arxiv.org/pdf/1810.01594)
- [NoDoze](https://www.ndss-symposium.org/ndss-paper/nodoze-combatting-threat-alert-fatigue-with-automated-provenance-triage)
- [Rete](https://en.wikipedia.org/wiki/Rete_algorithm)
- [Pattern of life](https://www.forensicfocus.com/articles/forensic-pattern-of-life-analysis)

**What the research says:**
- **Speed.** Every fast tool does the same three things:
  1. Normalise each record **once**.
  2. Pre-filter per rule step, so each rule only ever sees its own small candidate list.
  3. Join neighbouring steps with hash lookups.

  That is linear in the data, never quadratic.
- **Completeness.** No tool trusts named rules alone; each adds an entity safety net and states its coverage.
- **Naming.** Names come from the rule that matched, as deterministic templates, never generated text.
- **Scale.** SIEM tools (Elastic, Splunk, Defender) stream billions of events, so they need state machines and graphs over every event. We process one machine's ≤1M facts in a batch:
  - Named playbooks need only hash joins over small candidate lists.
  - Union-find appears once, in the generic chain layer (§3.5), and only over flagged items and their direct identity neighbours. That is thousands of items, never the full fact set.
- **Sources for the 30-playbook catalogue (§3.4b):**
  - [SANS Windows Forensic Analysis poster](https://www.sans.org/posters/windows-forensic-analysis) ("Evidence of…" categories)
  - [Elastic prebuilt rule: Gatekeeper Override and Execution](https://www.elastic.co/docs/reference/security/prebuilt-rules/rules/macos/defense_evasion_gatekeeper_override_and_execution)
  - [Elastic: Quarantine Attrib Removed](https://www.elastic.co/guide/en/security/current/quarantine-attrib-removed-by-unsigned-or-untrusted-process.html)
  - [Elastic EQL rules](https://www.elastic.co/docs/solutions/security/detect-and-alert/eql)
  - [Cyber Triage: suspicious TeamViewer use](https://www.cybertriage.com/blog/dfir-next-steps-suspicious-teamviewer-use/)
  - [Cyber Triage: remote-access artifacts](https://www.cybertriage.com/blog/dfir-artifacts-for-a-trojan-defense-and-remote-access/)
  - [Brute force, then success](https://feed.craftedsignal.io/briefs/2024-01-09-multiple-logon-failure-success/)
  - [INCIBE Windows artifacts (LNK volume serial)](https://www.incibe.es/en/incibe-cert/blog/windows-forensic-keys-essential-artifacts-digital-investigation)
  - [Data exfiltration investigation](https://hawkeyeforensic.com/data-exfiltration-investigation/)

---

## 2. What exists today (verified)

**Fact model.**
- `Fact` = `ModuleId`, `SubArtifact`, `Classification`, `Fields` (string→string), `Severity` (`Core/Fact.cs:61`).
- There is no id and no timestamp property. Times are `*_utc` strings, and a fact can carry several.

**Placement.** `AnalysisPostPass.Apply` (`Modules/analyzers/AnalysisPostPass.cs:20`) is the only stage that:
- sees collector facts **and** every analyzer finding (`ScanRunner.cs:555`, `:583`);
- may add fields to facts;
- runs before `DropSystemNoise` (`ScanRunner.cs:614`; the drop predicate is at `:1599`).

**Report budget.** `ReportBudget.IsFloor` (`Core/ReportBudget.cs:359`) keeps Medium+ and ThreatAnomaly facts. The cap per sub-artifact is absolute (`:33-35`).

**Code to reuse:**

| Area | Code |
|---|---|
| Existing joins | `FrequencyStacker` (exe name across 15 execution sources); `common/ProcessLineage.cs` (pid → ppid); `common/LiveNetworkEnrichment.cs` (socket → process); `windows/UsbDeviceCorrelator.cs`; `CarvedNameAnalyzer` |
| Program catalogue | `common/EncryptionScan.cs:266` (`EncryptorProcessScan.BuiltIn`, sidecar merge at `:328`); `Resources/file-categories.json` (Dark-Web, VPN, Encryption & Anti-Forensics) via `FileCategoryCatalog.ParseCatalog` (`common/FileCategoryCatalog.cs:83`); `common/AntiForensicsCollector.cs:24-44` (VeraCrypt/TrueCrypt mount history, BleachBit/CCleaner configs, sub-artifact "Encryption & Anti-Forensics") |
| Command-line signals | `BehaviourRules.cs:46-95` (today run only over LiveIoc facts) |
| Account map | User Accounts in `windows/WindowsOsMetricsCollector.cs:196-198` |
| Signature data | `common/AuthenticodeVerifier.cs:103-131` (`risk_indicator`, `signature_*`) |

**Join-key mismatches the normalisers must fix:**
- LNK volume serial is `X8` (`LnkJumpListCollector.cs:535`), USB uses `XXXX-XXXX` (`UsbDeviceCorrelator.cs:586`).
- BAM keeps `\Device\HarddiskVolumeN\…` paths.
- Prefetch has a bare name only.
- Amcache is the only SHA-1 source; File Hash is MD5/SHA-256 and prefiltered.
- Browser downloads carry no hash. Firefox has no target path.
- USB times lack the `_utc` suffix.

**Field traps (CLAUDE.md §1b):**
- Event log `user_sid` is the *writer's* context (`EventLogsCollector.cs:786`). Never key on it.
- Use `data_SubjectUserSid` for the person who acted.
- Use `data_TargetSid` / `data_MemberSid` / `data_TargetUserSid` for the account acted on.

**Timestamp meaning varies:**

| Source | What its time means |
|---|---|
| Shimcache | The file's modified time, not a run |
| Run Keys / Amcache `key_last_write_utc` | "No later than", for the whole key |
| Merged logon/RDP rows | A range (`first_event_utc`/`last_event_utc`, `EventLogsCollector.cs:494-496`) |
| Prefetch | A list of up to 8 runs |

**Registry gap.** `sub-artifact-briefs.json` is missing Account Changes, Log Tampering, RDP Sessions and Task Events (`EventLogsCollector.cs:886-907`). That is an existing Global-Standards defect, and those are exactly the account-abuse and covering-tracks sources.

**The hard boundary: declined Gateway #23** (`docs/decisions/browser-network-correlation.md`). A link made from time proximity "dresses a coincidence as a graded finding". This design differs because **every link is an identifier both records name**. Time only narrows a window between already-linked records; it never creates a link.

---

## 3. Design

### 3.0 Options considered (Gateway §0.1 step 4)

| | Option | Footprint | Speed | Verdict |
|---|---|---|---|---|
| A | Hand-written C# join per finding (5 methods) | none | fast | Each new finding repeats join, coverage and evidence code; no shared safety net; misses combinations |
| **B** | **Declarative tables (projections, catalogue, playbooks) as C# data + one hash-join matcher, running in `AnalysisPostPass`** | **none** | **one pass, <2 s / 1M facts** | **Recommended.** It is how Sigma/EQL/Rete work, shrunk to batch scale. A new finding is a table row, and coverage and evidence come for free |
| C | SQL self-joins in the in-memory store, or a full provenance graph (HOLMES-style) | none | slow at 1M rows (store has no indexes; `fields_json` is opaque) / heavy | Rejected: the store is unindexed JSON, and a graph is built for streaming SIEM scale we don't have |

### 3.1 Shape

```
all facts (collectors + analyzer findings, after noise stamping), inside AnalysisPostPass
  │  OBSERVE   one pass, dispatched by (module, sub-artifact) → compact "act events"
  ▼            (Spotlight and Document Content are never projected; $MFT, $UsnJrnl, File Activity Timeline and FSEvents are corroborating-only, see §3.1a)
candidate lists per (rule, step) + signal list + activity buckets   ← small by construction
  │  FINISH
  ├─ L1 playbooks: hash-join neighbouring steps on normalised keys → named findings (31, §3.4b)
  ├─ L2 generic chains: signal items grown along identity edges (union-find, hubs/accounts never bridge) → stage-titled findings
  ├─ L3 several signals on one item → "Several signals on <item>"
  ├─ L4 machine-relative anomalies: first-seen-recently, quiet-hour activity, bursts → signals
  ├─ L5 everything left → "Unlinked signals (N)" + per-rule coverage
  └─ activity: quarter-hour counts per (account, UTC day)
  ▼
finding facts (steps copied in) + `finding_refs` stamped on cited facts + Activity Day facts + 1 Coverage fact
```

**Observe/Finish split:**
- `Observe(fact)` touches every fact and is order-free.
- `Finish()` runs once and sorts deterministically.

Phase 6 can later move `Observe` behind the collectors (the analysis tail) with no redesign.

### 3.1a Amendment (operator, 2026-10-17): file-system sources are corroborating-only

`NTFS $MFT (Deleted)`, `NTFS $UsnJrnl`, `File Activity Timeline` and `macOS FSEvents` were listed as bulk not-an-act. That is overruled: they record the create, rename and delete of the very file a chain is about, and g2 ("Downloaded, then deleted") already names an optional `$MFT (Deleted)` step. They are projected as **corroborating-only** events:
- they may fill a playbook step or join an L2 chain, on the path key or the MFT reference;
- they never anchor a playbook, never carry a signal, and never count toward Activity Day or the quiet-hour baseline, because one file save writes several journal records.

A file-system row may fill a NameSize Value step (USBOUT), but never an anchor.

Spotlight Store and Document Content stay excluded: they describe a file's contents, not an act. Built in P2.

### 3.2 Data structures, and why each is enough

| Structure | Holds | Cost |
|---|---|---|
| `Dictionary<(module, subArtifact), Projection[]>` (static C# table, `CorrelationTable.cs`) | Per sub-artifact: event kind, which field is **the person's act time**, its time kind (`exact`/`list`/`range`/`bound`), and which fields are join keys with their normaliser | O(1) dispatch per fact |
| `ActEvent` (readonly struct) | fact index, act time (ticks), time kind, kind, account key, item keys (normalised strings, only for candidates) | ~40 B each; only candidates and signals are kept |
| `List<ActEvent>[rule, step]` | Candidates that passed the step's filter | Small: thousands, not lakhs |
| `Dictionary<string, List<int>>` per joined step (`StringComparer.OrdinalIgnoreCase`) | Next step's candidates indexed by join key | O(c) build, O(1) lookup |
| `Dictionary<string itemKey, SignalGroup>` | Layer 3: signals grouped by path key or SHA-1 (never by account) | O(s) |
| `int[] parent` union-find over item ids + `Dictionary<string, int>` item ids (signal items and their identity neighbours only) + per-item degree counter | Layer 2 generic chains. Hubs (degree > H) and accounts are leaves, never bridges | O(e·α(e)), e = identity edges touching signal items |
| `Dictionary<(kind, utcHour), int>` | Layer 4 bursts: median + k·MAD per kind over the machine's own history | O(n) |
| `Dictionary<(account, utcDay), int[96]>` | Quarter-hour activity counts | 365 × accounts × 96 ints; tiny |

**Event kinds, about 10:** Downloaded, Executed, FileSeen (with hash), Persisted, Connected/Listening, LoggedOn, LogonFailed, AccountCreated, GroupChanged, LogCleared, ContainerMounted, Opened, DeviceConnected.

**Normalisers** go in a new `common/JoinKeys.cs`:
- **`PathKey`** strips `\\?\`, `\Device\HarddiskVolumeN`, `\VOLUME{…}` and the drive letter, and folds slashes and case. Dropping the drive letter is only safe on the system volume, so a removable-volume join must also match the volume serial.
- **`VolSerial`** strips the hyphen, uppercases, and pads to 8.
- **`Sid`**: no change needed.

**Time rules:**
- Only `exact`, `list` and `range`-start times may order steps, enter a window, or count in the heatmap.
- A `bound` time is "no later than". It is display-only, labelled as such.

**Overall complexity:**

| Stage | Cost |
|---|---|
| One pass over n facts | O(n) |
| Building candidates | O(c), with c ≪ n |
| Joins | O(c) expected |
| Sorting candidates per step | O(c log c) |
| Memory | under 50 MB beyond the facts already held |
| Target | under 2 s per 1M facts |

### 3.3 Signals (single-record red flags)

- **Every Medium+ analyzer finding** already in the list: KeywordHash, YARA, hash-set, LiveIoc, OsArtifactRisk, Encryption.
- **Catalogue hits on execution and persistence rows.** The anonymity, encryption and anti-forensic program families come from the catalogue sources in §2, plus about 10 names: tor.exe, bleachbit*.exe, sdelete*.exe, eraser.exe, ccleaner*.exe, cipher.exe with /w, and similar.
- **BehaviourRules over Windows command fields:** Run Keys `command`, Scheduled Tasks `exec_command`, 4688 `data_CommandLine`, 4104 `data_ScriptBlockText`.
- **Single-record facts:**
  - executed from a user-writable folder (Downloads/Temp/AppData/Desktop);
  - autorun pointing to a user-writable path;
  - unsigned (`risk_indicator`);
  - log cleared (1102/104);
  - account created / added to Administrators.
- **Cut, on measured evidence:** a "rare program" signal. 60% of programs appear exactly once (`FrequencyStacker.cs:10-14`), so the flag would mean nothing.

### 3.4 The five playbooks (Windows first), with join keys and false-positive guards

How links are drawn: **record** = the record itself names the item (solid line). **value** = a shared identifier (dashed line). **side by side** = only an account and a window (no line).

**1. Possible malware dropper**

| # | Step | Source | Link to previous step | Strength |
|---|---|---|---|---|
| 1 | Downloaded | Browser Downloads `target_path` | anchor | — |
| 2 | Ran | UserAssist / BAM path, or Prefetch name | path key, or name in the same profile | strong / medium |
| 3 | Copied itself | **Amcache: same SHA-1 at a second, user-writable path** | SHA-1 | strong |
| 4 | Set to start at logon | Run Keys / Scheduled Task / Service command names the copy | path key | strong |
| 5 | Connected (optional) | LiveIoc connection, pid → Process Snapshot `image` = the copy | path | strong |

- **Required:** steps 1–4, plus a non-null `risk_indicator` (unsigned or similar).
- **Guard:** the same-SHA-1 self-copy kills the per-user-installer false positive. Zoom, Teams and Discord extract a *different* binary.

**2. Anonymous browsing**

| # | Step | Source | Link | Strength |
|---|---|---|---|---|
| 1 | Downloaded | Download from a catalogue anonymity host, or an anonymity-tool name | anchor | — |
| 2 | Installer ran | Prefetch/UserAssist | name = downloaded file | medium |
| 3 | Tool ran ×N | Catalogue program (tor.exe) under the same profile; `run_count` and Prefetch run list | path prefix in the same profile | medium |
| 4 | Local proxy (optional) | LiveIoc listener 127.0.0.1:9050/9150 | owning pid image = the tool | strong |

The 14 runs become **one** step with `record_count`, per §2c.

**3. Covering tracks**

| # | Step | Source | Link | Strength |
|---|---|---|---|---|
| 1 | Log cleared | Security 1102 / System 104 (`data_SubjectUserSid`) | anchor | — |
| 2 | Anti-forensic program ran | Catalogue program (BleachBit/SDelete/CCleaner…), Prefetch/UserAssist | same account, within 2 h | weak: **side by side** |
| 3 | Wiper configured (optional) | AntiForensicsCollector BleachBit config | same program | record |

- Account-only links are allowed **only between rare kinds** (log cleared, anti-forensic run, anonymity-tool run, anonymity-installer download, account created, failed-logon burst).
- They are capped at Medium and shown side by side, as the demo already says ("no record links the two").

**4. Account abuse**

| # | Step | Source | Link | Strength |
|---|---|---|---|---|
| 1 | Account created | 4720 `data_TargetSid` | anchor | — |
| 2 | Added to Administrators | 4732 `data_MemberSid` = target; group S-1-5-32-544 | SID | strong (identity) |
| 3 | Signed in | 4624 `data_TargetUserSid` = target; LogonType, `data_IpAddress` | SID | strong (identity) |
| 4 | Failed-logon burst before (optional) | ≥N 4625 for that name in 10 min | name + window | medium |

- **Guard:** `data_SubjectUserSid` must be a human account (S-1-5-21-…, RID 500 or ≥1000; RID 500 added 2026-10-17: the built-in Administrator is a person) and differ from the target. This removes Windows setup (OOBE) creating the first user.
- All three required links are SID identities, so the finding is **High** under decision 1.

**5. Hidden encrypted data**

| # | Step | Source | Link | Strength |
|---|---|---|---|---|
| 1 | Container tool ran | VeraCrypt/TrueCrypt, UserAssist/Prefetch | anchor | — |
| 2 | Container mounted | AntiForensicsCollector mount history names a container path | same program's own history | record |
| 3 | Opened on a volume | LNK/JumpList `target_path` = the container, or files on its volume; carries `volume_serial_number` | path key | strong |
| 4 | USB device (optional) | USB Device History `volume_serial` = LNK serial (after `VolSerial`) | volume serial | strong |

- **Never link by drive letter or volume label.** Both are reused and weak.
- With no LNK, the finding stops at step 2, Medium, and states "volume not identified".

### 3.4b The full named-playbook catalogue (Priyanshu, 2026-10-17: "not just the 5 demo findings")

These were researched from:
- the SANS FOR500 "Evidence of…" categories (download, execution, file opening, account use, external devices);
- Elastic's prebuilt EQL sequence rules (e.g. "Gatekeeper Override and Execution", "Quarantine Attrib Removed");
- Sigma correlation examples (failed logons, then success);
- Cyber Triage's remote-access-tool guidance;
- insider-exfiltration practice (LNK volume serial ↔ USB).

**Every row uses only sub-artifacts ForenSight already collects** (names as in `sub-artifact-briefs.json`). Rows are grouped by the 7 triage groups. **W1** = first Windows wave (P2). **W2** = second wave (P5, including macOS and Linux).

| Group | Finding (intent name) | Chain (→ = identity link) | Key joins | OS | Wave |
|---|---|---|---|---|---|
| g1 Matches | **Flagged file was opened** | Hash Match / YARA Hit file → LNK / JumpList / Recent Items / ShellBags / Prefetch naming that path → (opt) arrived by Downloads or USB | path key; volume serial | all | W1 |
| g1 | **Flagged file arrived from outside** | Hash Match / YARA / Keyword hit on a file → Downloads `target_path` / Quarantine / LNK on a removable volume | path; volume serial | all | W1 |
| g2 Hiding | Covering tracks *(demo)* | §3.4 | account (side by side) | win | W1 |
| g2 | Hidden encrypted data *(demo)* | §3.4 | path; volume serial | all | W1 |
| g2 | **Downloaded, then deleted** | Downloads `target_path` → Recycle Bin / Trash original path → (opt) $MFT (Deleted) record | path key | all | W1 |
| g2 | **Recovery points deleted** | Suspicious Command Behaviour / 4688 / 4104 naming `vssadmin delete shadows`, `wbadmin delete`, `bcdedit … recoveryenabled no` → Volume Shadow Copies shows none left → (opt) Log Tampering, same account | command record; account (side by side) | win | W2 |
| g2 | **Browser history removed** | Sites Missing From History + Deleted History (Recovered), same browser profile → (opt) anti-forensic program ran | profile path | all | W2 |
| g2 | **Hidden virtual machine** | Virtual Machine Apps ran → Virtual Machine Disk Files → LNK volume serial → USB Device History | path; volume serial | all | W2 |
| g3 Accounts | Account abuse *(demo)* | §3.4 | SID | win | W1 |
| g3 | **Password guessing, then sign-in** | ≥N failed logons for account X from IP Y in 10 min → successful logon X from Y. Linux: btmp/journald failures → Accepted, same user+IP. macOS: Unified Logs SSH | account + source IP (both identities) | all | W1 |
| g3 | **Remote session ran new programs** | RDP / Interactive Sessions (a start–end **interval**) → Prefetch/BAM/UserAssist first run by the **same SID inside that interval** | SID + interval containment (a record-defined range, not proximity) | win | W1 |
| g3 | **Disabled account brought back** | 4722 enabled by another human → 4624 by that SID | SID | win | W2 |
| g3 | **Signed in with someone else's password** | 4648 explicit credentials (subject → target) → 4688 process under the target | SID / logon id | win | W2 |
| g3 | **SSH key planted, then used** | SSH Keys/Trust `authorized_keys` entry → Auth log "Accepted publickey" with the **same key fingerprint** | key fingerprint | linux, mac | W2 |
| g3 | **Jump to root, then persistence** | Auth/Sudo Log `sudo -i`/`su` → root cron/systemd unit naming a program in `/tmp`, `/dev/shm` or `~` | sudo record; path | linux | W2 |
| g4 Internet | Anonymous browsing *(demo)* | §3.4 | name; path; pid | win, mac, linux | W1 |
| g4 | **Remote-control tool set up** | AnyDesk / TeamViewer / ScreenConnect / RustDesk / ngrok… downloaded, or Service Installs 7045 → ran → autorun/service → live connection | path; service image; pid | win, mac | W1 |
| g4 | **Script downloaded and ran** | Suspicious Command Behaviour / 4104 / 4688 / Shell Command History download command (`IEX … DownloadString`, `certutil -urlcache`, `bitsadmin`, `curl … \| sh`, `mshta http…`) → the file it names, executed → (opt) persistence naming it | command record names the path | all | W1 |
| g4 | **Document launched a program** | Process Snapshot lineage / 4688 `data_ParentProcessName` = Word/Excel/Outlook/Acrobat → child shell/script host → (opt) file it wrote, executed | ppid lineage (record) | win (mac live) | W2 |
| g4 | **Live connection to a flagged address, with its origin** | C2 Endpoint Match → owning process image → how it arrived (download/USB) → its autorun | pid → image path | all | W1 |
| g5 Crypto | **Crypto wallet in use** | Crypto Wallet Apps / Browser Wallet Extensions → app ran (Prefetch/UserAssist/App Usage) → Crypto Wallet Files / Wallet Contents in that app's data path → (opt) Crypto Address Watchlist Hit | app data path; file path | all | W2 |
| g6 Removable | **Same file on removable media and in a user folder** | USB Device History (`volume_serial`) → LNK/JumpList with that serial whose file matches a file in user folders (name + size) / ShellBags on that volume | volume serial; name+size | win | W1 |
| g6 | **Program run from a removable volume** | Prefetch/BAM/Amcache path on a removable volume → LNK `drive_type` removable + serial → USB Device History | volume serial | win | W1 |
| g6 | **Data staged in an archive, then moved out** | archive tool ran (7-Zip/WinRAR/zip) → Archive Contents / Archive Encryption file in user folder → same archive on USB (LNK serial) or in a Cloud-Sync folder | path; name+size; volume serial | all | W2 |
| g6 | **Flagged file shared by P2P** | P2P Apps ran → files in its download folder → Hash Match on them | path prefix; hash | all | W2 |
| g6 | **Flagged file in a cloud-sync folder** | Cloud-Sync client present → Hash Match / Keyword hit under its sync root | path prefix | all | W2 |
| g7 Execution | Possible malware dropper *(demo)* | §3.4 | path; SHA-1 | win | W1 |
| g7 | **New service from a user folder** | Service Installs 7045 image path in Users/Temp/ProgramData → that binary ran (Prefetch/BAM) → (opt) unsigned / downloaded | path key | win | W1 |
| g7 | **Scheduled task runs a user-folder program** | 4698 / Scheduled Tasks `exec_command` in a user-writable path → ran → (opt) connection | path key | win | W1 |
| g7 | **Download-and-run from the shell** | Shell Command History: `curl`/`wget … -o P` → `chmod +x P` → `P` (same path, in history order) → cron/systemd/LaunchAgent naming P | path; **history line order** (order-only time kind) | linux, mac | W2 |
| g7 | **App opened past Gatekeeper** | Download Provenance (Quarantine) → `xattr -d com.apple.quarantine` / `spctl` in Shell History or Unified Logs → App Usage / exec → Persistence (On-Disk Catalog) naming it → (opt) Privacy Grants (TCC) to it | path; bundle id | mac | W2 |

That is **31 named playbooks**: 17 in W1 and 14 in W2, on top of the generic layers below. Each row gets an "Other explanations to rule out" line and a false-positive guard, in the style of the dropper and account-abuse rows. A new row is ~20 lines of table data, not new engine code.

#### 3.4b-phone Phone playbooks (2026-10-29; the design note it cited is no longer in the repository)

Table rows plus four small engine additions: a `Code`/`Url`/`Payee` join slot (one `Token` per event), body normalisers in `common/PhoneKeys.cs`, a `Rate` hook for rules that decide their own severity, and Finish-time guards (`Saved`, `OwnNumber`, `MakerPackage` traits from Contacts and Device, which stay not-an-act). On a phone-only scan the computer rules read "not applicable to a phone".

| Rule | Anchor, then link | Severity | Ceiling |
|---|---|---|---|
| COR-PH1-01 one-time code passed on | incoming code message, then an outgoing message with the same code within 30 min to someone else (not own number, not a short code), optional earlier call with that recipient | High with the call and an unsaved recipient, else Medium | SMS/iMessage; outgoing joins on its first plausible 4-8 digit number |
| COR-PH2-01 sideloaded app with takeover access | sideloaded Android package holding SMS, accessibility, notification or device-admin access, then App Usage by package | High with SMS/accessibility and usage, else Medium | fixture-tested only; maker-prefixed packages left out |
| COR-PH3-01 remote-control app | catalogue package installed, then used (package) | High on Android with an exact user install and usage, else Medium | caller and install share no identifier, not linked; iPhone stops at installed |
| COR-PH5-01 link in a message opened | incoming message link, then a visit to the same normalised URL | High for an unsaved full number, else Medium | first link per message; bare `domain/path` text is not read |
| COR-PH6-01 paid the person who called | call or message counterpart number, then a debit message naming that number as payee | High when unsaved, else Medium | payee read only as a 10-digit mobile number |
| COR-PH7/8/9-01 anonymity, crypto wallet, hidden vault | catalogue package installed, then used (package) | Medium | catalogue holds only ids confirmed on store listings |


### 3.5 Beyond hand-written rules: how unforeseen patterns are caught (Priyanshu, 2026-10-17)

Named playbooks only find stories someone has written down. Four more layers run on every scan and need no story at all. The research basis:
- **HOLMES** maps any indicator onto a few *stages* and alarms when stages connect through information flow, with no rule per combination.
- **Defender XDR** groups alerts into incidents purely by shared entities.
- **Splunk risk-based alerting** fires on how many distinct categories hit one entity.

**Layer 2 — Generic chain builder.** Deterministic, no hand-written rules.
- **Items.** A file (path key / SHA-1), a program (image path), an account (SID), a device (USB serial / volume serial), an address (IP / host), an autorun entry.
- **Stages.** Each event kind maps to one of 7 stages: **Arrived** (downloaded, came from USB, extracted, written by another program), **Ran**, **Persisted**, **Connected**, **Account/privilege**, **Hid/removed**, **Opened**.
- **Identity edges.** These link two items, and only a record that names both can create one:
  - an autorun names a file;
  - a connection names a process image;
  - a download names a host and a file;
  - an LNK names a file and a volume serial;
  - Amcache names a path and a SHA-1;
  - a service names its image;
  - process lineage names parent and child;
  - 4648 names subject and target;
  - container history names a program and a container.
- **Algorithm.**
  - Start only from items that carry at least one signal.
  - Grow along identity edges, using union-find over items.
  - **Hubs are never bridges.** An item named by more than *H* distinct other items (explorer.exe, svchost.exe, chrome.exe, the `C:\Windows` tree) stops the growth.
  - **Accounts are never bridges**, because an account-only link is time proximity in disguise.
- **When it surfaces.** A group that spans **≥2 stages, ≥2 modules and ≥1 red flag** becomes a finding.
- **Its title** is composed from its stages in time order, for example **"Linked activity: updater.exe — arrived from USB → ran → set to start at logon → connected out"**. A small table maps common stage sets to short names: Arrived+Ran+Persisted → "Program set to auto-start after arriving"; Ran+Hid → "Removal tool activity". Every other combination still gets the composed title.
- **Honesty and overlap.** We don't know intent here, so there is no intent name. If a named playbook already covers the same items, the named finding wins and the generic one is dropped. A generic chain larger than a named finding is shown as "related activity" on it.

**Layer 3 — Several signals on one item** (the safety net). Signals on a single item that span ≥2 triage groups or modules, but have no identity edge to anything else.

**Layer 4 — Different from this machine's normal** (no rules at all; all judged against the machine's own history):
- **First seen in the last 7/30 days before acquisition:** new programs, autoruns, accounts, USB devices, endpoints, services. This drives "What changed recently".
- **Activity in this machine's quiet hours** (decision 2).
- **Bursts:** per event kind, hourly counts above median + k·MAD of the machine's own history, with a floor. For example "312 files sent to the Recycle Bin in 10 min" or "48 failed logons in 5 min".

These become signals. They feed layers 2–3 through their items, and are drawn on the storyline and heatmap. A burst on its own is listed, never linked by time.

**Layer 5 — Nothing is silently dropped.**
- Every remaining Medium+ hit, anomaly and burst is listed as **"Unlinked signals (N)"** with its source record.
- Per-rule coverage statuses are shown.
- The tripwire test covers every sub-artifact.

**What stays uncatchable, by design:** activity with no red flag and nothing unusual about it. That is normal use. It is still visible on the heatmap, the storyline and the module tables.

**How the rule set grows:**
- When a Layer-2 chain keeps showing up across real cases, it is promoted into a named playbook: a new table row.
- Later (**P7**), HQ can drop extra playbooks into `sidecar/correlation/` without a new build, loaded and SHA-256-disclosed the way keyword and YARA files already are (`SidecarPaths`).
- **No machine learning or LLM sits in the finding path.** Sentinel-Fusion-style ML grouping is not reproducible run to run, and cannot be explained line by line in court.

### 3.6 Severity (decision 1)

- **Medium by default.**
- **High only when** a constituent step is already High or above (CriticalIoc/CriticalFde included), or **every** link is an exact identity (SHA-1 or SID).
- **Never Critical:** correlation never emits Critical. The Critical step itself already carries its own badge.
- **No numeric score.** The finding shows each link's type and the count of distinct modules that agree.
- **The unusual-hour flag never feeds severity.**

### 3.7 Titles and wording

- **Title:** `<intent name>: <anchor item> (<account>)`, for example "Possible malware dropper: invoice_0921.exe (raj)". The intent names are Priyanshu's choice.
- **Body:**
  - 3–5 short evidence lines, one per step, each naming its source record;
  - per-rule "Other explanations to rule out";
  - the label "Investigative lead · not an evaluative opinion".
- **Banned-words test** (DESIGN-BRIEF list: "suggests", "malicious", "because", …) over every string the engine emits.

### 3.8 Output and evidence integrity

**Finding fact:**
- Module `analyzers.correlation`, sub-artifact "Correlated Finding", ThreatAnomaly.
- Fields: `title`, `rule_id`, `triage_group`, `first_act_utc`, `last_act_utc`, `accounts`, `completeness` ("4 of 5 steps").
- A `steps` JSON field copies each step: module, sub-artifact, act time, time kind, item, process, parent, account, link type, join key. So a lead renders fully even when the report budget cut its source row.

**Cited facts:**
- Each gets a `finding_refs` field, e.g. `COR-DROPPER-01#2`. It is an ordinary field, so it reaches `facts.json` and `case.sqlite`, and Filter Search finds it (`filter-search.js:25-29`).

**Keep-cited, one predicate in each of two places:**
- `ScanRunner.cs:1599`: a noise row that is cited is kept.
- `ReportBudget.cs:359` `IsFloor`: `|| cited`.
- The field name is mirrored as a Core constant, the way `ReportBudget.cs:64` mirrors `noise_class`.

**Noise-stamped facts:**
- Never an anchor, a signal, or a heatmap count.
- Stale (`--since`), vendor-payload and merged-into-carve facts are excluded outright (mirror `ScanRunner.cs:1574-1578`).
- Other stamped rows may be supporting steps, but only through a strong identity link.

**Determinism:**
- Finding ids come from (rule, first act time, anchor key). Output is sorted by the same tuple, so the byte-identical `facts.json` claim (`ScanRunner.cs:552-553`) holds.
- A cap of 50 findings per rule, disclosed when hit, keeps cited rows far below the 5,000-per-sub-artifact budget.

**Coverage:**
- One "Correlation Coverage" fact, plus footprint lines. Each rule gets a status: *evaluated, N found* / *no match* / *not evaluable: `<module>` did not run* / *source present, 0 rows (none occurred, or auditing off)*.
- A footprint line names any sub-artifact the projection table does not know.

### 3.9 Activity: calendar, heatmap, storyline bars (decision 2)

**What is counted:**
- Projected **act events** from **non-noise** facts, using exact, list or range-start times only.
- Each is attributed to the account the act names. Acts with no account go to an "Unattributed" row.
- So every count matches rows in `facts.json`.

**How it ships:**
- As facts: "Activity Day", one per (account, UTC day), holding **96 quarter-hour counts**.
- Quarter-hours, because India is +05:30 and Nepal +05:45.
- No new report payload section is needed.

**What the report does** (in JS, since `DisplayTimeZone` keeps zone conversion in the browser's Intl, never in C#):
1. Turn each quarter-hour into an instant, then into the display zone's local day and hour.
2. **Quiet hours:** hours of day with under 5% of the busiest hour's total, judged only with ≥200 events. The thresholds mirror `OsArtifactRiskAnalyzer.cs:240-244`, and the same fixture tests both the C# and the JS versions.
3. **Unusual cell** = activity in a quiet hour. **Step "unusual hour"** = a step whose act time falls in a quiet hour.
4. **Silent stretch** = at least 3 zero-count local days bounded by active days. It is **display-only**, worded "No records — the PC was off, or records were removed; this view alone cannot tell which". It is never a playbook step: absence plus timing is the #23 trap.
5. **Storyline "machine activity" bars** = the same buckets, so they become real counts.

### 3.10 Machine summary
- **Programs** and **Network endpoints** are computed in the browser from the existing islands. Prefetch, UserAssist and Amcache already carry FrequencyStacker's `execution_sources` / `times_seen_in_scan`; signing comes from `signature_*`; endpoints come from LiveIoc connections. If an island was truncated, the view says so (the `Truncations` payload already exists).
- **What changed recently** follows in P4b, as a small C# summary fact (first-seen per category in the 7/30 days before acquisition).

---

## 4. Build phases (correlation first, decision 3)

Delegation per standing workflow: dev agent → test-engineer → code-reviewer → security-auditor → report to Priyanshu → git-ops. Fixes go back to the same dev agent.

| Phase | Work | Files | Agent |
|---|---|---|---|
| **P0** | Write this review as the gateway doc, including a "differs from #23" section | `docs/decisions/correlation-engine.md` | main session |
| **P1** | Engine core + Account abuse + **generic layers 2–5** (generic chains, several-signals, machine-relative anomalies, unlinked list) + Coverage fact + Activity Day facts. The generic layers come first because they are the defence against "only hand-written findings" | **New:** `src/ForenSight.Modules/analyzers/CorrelationTable.cs` (projections, catalogue refs, playbooks as C# data, like `BehaviourRules.cs`); `analyzers/CorrelationEngine.cs` (Observe/Finish, matcher, safety net, activity, output); `common/JoinKeys.cs`. **Modify:** `analyzers/AnalysisPostPass.cs` (correlation runs last); `Core/ScanRunner.cs:1599`; `Core/ReportBudget.cs:359`; `sub-artifact-briefs.json` (+4 missing, +3 new: Correlated Finding, Activity Day, Correlation Coverage) | analyzer-dev (+ core-backend for the two Core predicates) |
| **P2** | The rest of **W1** (§3.4b): the other 4 demo findings + 12 more Windows playbooks + VM scenarios for each | `CorrelationTable.cs` rows; `tools/vm-seed/seed-windows.ps1` | analyzer-dev |
| **P3** | 1M-fact benchmark with planted chains | `tests/ForenSight.Tests/…/CorrelationBenchmarkTests.cs`, modelled on `KeywordHashThroughputBenchmarkTests.BuildFacts` (`:28`); `[Trait("Category","Benchmark")]` | test-engineer |
| **P4** | Report Correlation page, ported from demo v3: findings list, Flow, Graph (vendored force-graph 1.51.4), Storyline, calendar + heatmap, Programs, Endpoints; record drawer → Filter Search by `finding_refs`; module label in `data.js` | `src/report-template/src/modules/correlation*.js`; `docs/manual/12-data-formats.md`; rebuild + copy `template.html` | report-frontend |
| P4b | What changed recently (C# summary fact + view) | engine + view | analyzer-dev, report-frontend |
| **P5** | **W2** (§3.4b): macOS and Linux projections + their 14 playbooks (download-and-run from the shell, SSH key planted, jump to root, past Gatekeeper, crypto wallet, P2P, cloud-sync, archive staging, hidden VM, …) + real-host runs on the Linux VM and the Mac | `CorrelationTable.cs` | analyzer-dev |
| P7 | HQ rule pack: extra playbooks from `sidecar/correlation/`, SHA-256-disclosed like keyword and YARA files | engine loader + `SidecarPaths` | analyzer-dev |
| **P6** | Speed work (§5) | `ScanRunner.cs:484`, `EphemeralFactStore.cs:168`, `MachinePostureAnalyzer.cs` | perf-engineer, core-backend |

The demo branch is never merged. The real page is built on a feature branch.

**Global standards (same session as P1):**
- Add a CLAUDE.md row: "**Correlation projection** — every sub-artifact is projected (kind, act time, time kind, join keys) or listed as not-an-act with a reason; tripwire test".
- Add a back-fill item per module in `docs/MODULE-INTELLIGENCE-PASS.md`.

## 5. Phase 6: speed work (Priyanshu's questions, measured)

Baseline: `reports/lab-timing-2`, macOS Lab, 826,156 facts, run 2026-10-08. This is after Keyword Hits' matching went parallel (`1edf0bf`) and after the single parallel store read (`bdf1390`).

| Stage | Time |
|---|---|
| Fact snapshot read-back | **87.7 s** (larger than every analyzer combined) |
| Keyword Hits | 49.7 s |
| Machine Posture | 8.7 s, 0 findings |
| Artifact Risk | 1.4 s |
| Encryption Risk | 1.0 s |
| Carved Names | 0.8 s |
| Threat Signals | 0.4 s |
| Analyzers, serial total | ~62 s |
| Analyzers, expected parallel | ~50 s |

**Steps:**
1. **6a, profile first.** Find why the read-back takes 88 s although deserialisation is already parallel. Find why Machine Posture takes 8.7 s to find nothing.
2. **6b, parallel analyzers.** `ScanRunner.cs:484` runs them one at a time. They are safe to run together: each reads the same immutable snapshot and never another's output, and `ScanMemo` is already a `ConcurrentDictionary<Lazy>`.
   - Start all of them at once, keeping per-analyzer containment and timing.
   - Collect each one's findings into its own slot, then append to the store **in registry order** (as collectors do, `:447`).
3. **6c, the analysis tail.** This is the RAM-hash idea: forenram hashes on its own threads while writing, so there is no second pass.
   - **Tap:** at the two collector store calls (`ScanRunner.cs:1010`, `:1027`), feed a `System.Threading.Channels` channel. One background consumer runs every analyzer's `Observe`. `Finish` runs after the last collector.
   - **Final data only:** this is safe because published facts are append-only and never edited (`publishedThisModule`, `:998`). AVML's restart-from-offset-0 is why the Linux tail-hash was declined.
   - **Stable `Seq`:** add an init-only `Seq` to the `Fact` record so post-pass copies stay addressable. `with` copies keep it automatically.
   - **Order-free:** all ordering waits for `Finish`.
   - **Volatile evidence first:** the tail starts after the volatile-first tier, or runs below normal priority.
   - **Not done by the tail alone:** removing the read-back would mean the tail keeping every fact during collection. Decide that on memory measurements against the ~4 GB ceiling (`ScanRunner.cs:651`).

**Checks for every step:**
- `facts.json` SHA-256 identical before and after on the same input.
- Peak memory measured.
- Timings recorded in a new `reports/lab-timing*` baseline.
- CLAUDE.md "Parallel scan" row updated to cover analyzers.

## 6. Verification

**Unit tests (test-engineer):**
- Each playbook fires on its positive case.
- Negative cases:
  - OOBE account creation;
  - per-user installer (different hash);
  - noise-marked anchor;
  - account-only link between common kinds;
  - out-of-order steps (Hayabusa trap);
  - steps with different join values (Hayabusa trap).
- Determinism: shuffle the input, expect byte-identical output.
- Keep-cited through `DropSystemNoise` and `ReportBudget`.
- Tripwire test: every `sub-artifact-briefs.json` key is projected or not-an-act.
- Banned words.
- Quiet-hour fixture shared by the C# and JS versions.
- Quarter-hour bucketing in +05:30 and +05:45.
- **Playbooks-off completeness test.** Run with every named playbook disabled. Every planted chain must still surface, as a Layer-2 generic chain or a Layer-3 several-signals finding.
- **Generic-layer guards:**
  - a hub such as explorer.exe never merges two unrelated chains;
  - the user account never bridges two chains.

**Replay test:**
- Over the gitignored real Windows captures `vm-results/windows/*/facts.json`, skipped when absent.
- On a clean VM, expect zero High findings.

**Benchmark (P3):**
- 1M Windows-shaped facts with planted chains.
- Every planted chain must be found.
- Under 5 s and under 200 MB allocated.

**Real-Host Verification Gate (P2):**
1. Seed the Windows VM: same binary to Downloads and TEMP, HKCU Run → TEMP copy, reboot and log on.
2. Have a second human admin create an account, add it to Administrators, and use runas (4720/4732/4624).
3. Copy whoami.exe to `Downloads\bleachbit.exe` and run it, then `wevtutil cl "Windows PowerShell"` (104; don't clear Security).
4. Do one manual Edge download.
5. Run `tools/vm-seed/verify-windows-module.sh full-forensic-sweep --lab`. Use jq to confirm each lead, its `finding_refs` rows, and that Activity Day totals equal the projected rows.
6. Log the results in `docs/WINDOWS-VM-PROGRESS.md`, and compare correlation stage time against the baseline.

Per the "one final sweep" rule, all scenarios are seeded and checked in **one** elevated sweep at the end of P2.

**Report (P4):**
- Build `template.html`.
- Open the real VM report in a browser: dark and light themes, the page-wide date/account filter, and zone switch UTC ↔ Asia/Kolkata (the heatmap shifts by 5½ h and quiet hours stay consistent).

---

## §4a P5 plan: W2 (macOS, Linux and the remaining Windows playbooks)

> Written by the P5 planner (main session, 2026-10-23), from this gateway, PLAN-CORRELATION-P2,
> the engine code and the real captures. It mirrors PLAN-CORRELATION-P2's depth. **No new Gateway
> is needed** — every row below is a projection, schema or playbook change inside modules whose
> gateways are already approved (gateway §"Forensic Relevance Standard"). Field names were checked
> against the collector code **and** against the real facts named in each table, not from memory.
>
> Captures used: Linux `vm-results/linux/verify/full-forensic-sweep-20260920T181215Z/facts.json`;
> macOS `/Volumes/exFAT/.../macOS_lab_test_04/.../facts.json`, `reports/unified-logs-r2/`,
> `reports/spotlight-r4/`; Windows `reports/p2-sweep/VM-run2/facts.json`.

**Calls made at plan time (main session, 2026-10-23, under the operator's "recommended option = approval"):**
- Package History (dpkg/apt, dnf/yum) **and RPMDB** stay not-an-act. No W2 playbook needs them; user installs already surface through Installed Applications and the sudo `apt install` command.
- COR-DOCPROG ships on macOS as **live-only** (Process Snapshot lineage), with the ceiling disclosed in its rule status.
- The operator asked for the Linux seeding in the P5 brief, so the main session writes `seed-linux-p5.sh`, adding the three linkable sequences (SSH key then use, root cron in /tmp, download-and-run) on top of `seed-linux-extra.sh`.

### §4a.0 Scope and the one rule that shapes everything

Thirty sub-artifacts are in `CorrelationTable.Deferred` (29) plus `linux.containers.lab :: File Hash`.
Fourteen playbook rows in §3.4b are marked W2. This plan projects every deferred sub-artifact (or
marks it not-an-act with a reason) and specs every W2 playbook.

The rule that decides most calls is CLAUDE.md §1b, restated by the operator for Linux auth in this
very repo: **a filter signal must name the OBJECT or the ACTOR, never the WRITER.** For these
sources it means, concretely:

- **journald `uid` is the writer** (sshd-session and sudo run as root while authenticating a human).
  Never key a projection or a filter on it. The account is `user`/`user_account`, which the collector
  already resolved to the human from the PAM/session line.
- **auditd `login_uid` (auid) is the actor but is unset during the login it records** (`4294967295`
  = "not yet assigned", 174 of the AVC/login rows). Never require it to be set. Use `user_account`
  (the collector already prefers `acct` → resolved name).
- A path under `/home` or `/Users` is necessary, not sufficient (§1a). Cloud-sync daemon chatter,
  indexer writes and auto-update under a home are machinery. The projections below only fire on acts
  (a sudo command, a login, a file opened, a container run), so this is handled by *what* is
  projected, not by a path filter bolted on after.

### §4a.1 Projections for the 30 deferred sub-artifacts

LinkType is implied by the join slot (`CorrelationTable.LinkOf`): SID/SHA-1 = Identity, Name/NameSize
= Value, no slot = SideBySide, every other slot = Record. Account form is `sid:` / `name:` / `profile:`
(read from a path). "Writer" in the Account column means the field was rejected as unsafe per §1b.

**Project as acts (Linux):**

| Sub-artifact (module) | ActKind | Act time / TimeKind | Account (actor/object/writer) | Join keys (Norm) | Item / Process / Detail | Triage | Sig |
|---|---|---|---|---|---|---|---|
| `Audit Log (auditd)` (`linux.artifacts.lab`) — one projection per `event_type` via `When` | `elevation`→Command; `login`→LoggedOn; `logout`→(not projected); `cron_session`→Executed | `timestamp_utc` Exact (`session_start` as end) | `name:user_account` — **actor** (`acct`→resolved; the invoking user on elevation). `login_uid`/`uid` **writer**, never read | Path `CommandPath(executable)`; Target `CommandTarget(command_line)`; Endpoint `remote_addr`; Name `ToolName(executable)` | `command_line` / `executable` / Detail `outcome`,`terminal`,`elevations` | Accounts (login) / Execution (elevation) | Command |
| `Auth / Logons (journald)` (`linux.artifacts`) — projections by `event_type` | `login_success`→LoggedOn; `login_failure`→LogonFailed; `sudo`→Command; `session_opened`/`session_closed` (su)→(see note) | `timestamp_utc` Exact | `name:user` — **actor**. `uid` **writer**, never read | Name `Name(user)`; Endpoint `Endpoint(remote)`; Target `CommandTarget(detail)` for sudo; Name2 `ToolName(elevated_to)` | `detail` (the sudo command) / Detail `session_state`,`elevated_to`,`record_count` | Accounts (logons) / Internet via remote | Command on sudo |
| `Auth/Sudo Log` (`linux.artifacts`, auth.log text; present only when journald empty) | same shapes as journald above (same `ClassifyAuthMessage`) | `timestamp_utc` Exact | `name:user` — actor | same | same | Accounts | Command |
| `Auth / Logons (wtmp/btmp/utmp)` (`linux.artifacts`) | `wtmp`→LoggedOn; `btmp`→LogonFailed (via `When` on `source`) | `timestamp_utc` Exact | `name:user` — actor | Name `Name(user)`; Endpoint `Endpoint(remote_ip‖remote_host_or_addr)` | `user` / Detail `tty_line`,`source` | Accounts | — |
| `Last Login (lastlog)` / `Auth / Logons (wtmpdb/lastlog2)` (`linux.artifacts`) | LoggedOn | `last_login_utc`/`login_utc` Bound | `name:user` — actor | Name `Name(user)`; Endpoint `Endpoint(remote_host_or_addr)` | `user` | Accounts | — |
| `Shell Command History` (`linux.artifacts`, also macOS) | Command | `timestamp_utc` Exact **when present** (6/23 rows), else Undated (order-only; see §4a.4 N-W2-2) | `profile:source_file` — actor (home owner) | Target `CommandTarget(command)`; Path n/a | `command` / Detail `shell`,`sequence` | Execution | Command |
| `Persistence (cron)` (`linux.artifacts`) | Persisted | Undated (file mtime not emitted; Bound if added) | `name:owner` ‖ `profile:source_file` — actor | Path `CommandPath(cron-command of entry)` (new Norm, §4a.4) | `entry` / Process cron command / Detail `source_kind` | Execution | UserWritable, Command |
| `Persistence (systemd units)` (`linux.artifacts`) | Persisted | Undated | none (system scope) | Path `CommandPath(exec_start)` | `unit_name` / `exec_start` / Detail `provenance`,`scope` | Execution | UserWritable, Command |
| `Persistence (XDG autostart)` (`linux.artifacts`) | Persisted | Undated | `profile:source_file` — actor | Path `CommandPath(exec)` | `name` / `exec` / Detail `autostart_enabled` | Execution | UserWritable, Command |
| `Persistence (rc.local)` (`linux.artifacts`) | Persisted | Undated | none | Path `CommandPath(entry)` | `entry` | Execution | UserWritable, Command |
| `Recent Files (XBEL)` (`linux.artifacts`) | Opened | `visited_utc` Exact (`added_utc`,`modified_utc` fallbacks) | `profile:source_file` — actor | Path `Path(file://-stripped href)` (§4a.4 N-W2-1) | `href` / Detail `mime_type` | Execution (user file use) | — |
| `Docker Container` / `Podman Container` (`linux.containers`) | Executed | `started_at`/`created` Exact | `profile:storage_root` when rootless (actor); else none | Name `ToolName(names‖name‖image_ref)`; Target `CommandTarget(process_args)` | `names`/`name` / Process `image_ref`‖`image` / Detail `process_args`,`running`,`exit_code` | Execution | Catalogue, Command |
| `linux.containers.lab :: File Hash` | FileSeen | `modified_utc`/`created_utc` Bound | none | Path `Path(path)` | `path` / Detail `md5`,`sha256` | Matches | (flagged via analyzer Hash Match on same path) |

**Project as acts (macOS):**

| Sub-artifact (module) | ActKind | Act time / TimeKind | Account | Join keys (Norm) | Item / Process / Detail | Triage | Sig |
|---|---|---|---|---|---|---|---|
| `App Usage` (`macos.artifacts`) | Executed | `start_utc` Exact (`end_utc` as end) | none (knowledgeC carries no user field) | Name `ToolName(app)` | `app` / Detail `vendor`,`duration_seconds`,`interaction` | Execution | — |
| `Download Provenance (Quarantine)` (`macos.artifacts`) | Downloaded | `quarantined_utc` Exact | `name:responsible_app_name` (the agent, labelled as such) | Name `FileName(file_name)`; Endpoint n/a | `file_name` / Detail `downloaded_from_url`,`domain`,`responsible_app_bundle_id` | Internet | Family |
| `Downloads Without Source URL` (`macos.artifacts`) | Downloaded | `quarantined_utc` Exact | `name:responsible_app_name` | Name `FileName(file_name)` when present (rare) | `file_name`‖`responsible_app_name` / Detail `arrival_method` | Internet | — |
| `Recent Items (MRU)` (`macos.artifacts`) | Opened | Undated (no time field) | `profile:source_file` — actor | Path `Path(path)`; Path2 `Path(backing_file)` | `path` / Detail `list`,`disk_image_backed` | Execution (user file use) | — |
| `Persistence (On-Disk Catalog)` (`macos.artifacts`) | Persisted | Undated | `profile:source_file` — actor (user scope) | Path `CommandPath(program‖program_arguments)`; Name `ToolName(name)` (bundle id) | `name` / `program` / Detail `type`,`scope`,`run_at_load` | Execution | UserWritable, Command, Catalogue |
| `Unified Logs` / `Unified Logs (Lab)` (`macos.artifacts[.lab]`) — projections by `event` via `When` | `Sudo Command`→Command; `SSH Login`→LoggedOn; `SSH Login Failed`/`Sudo Authentication Failure`→LogonFailed; `Downloaded File Opened …`→Opened; `Console Login`/`Screen Unlocked`→LoggedOn | `event_time` Exact | `name:user_account` — actor (`account_source` discloses "named in message" vs "owner of logging process"); when source is the **logging process owner** on a non-auth event, treat as writer and drop account | Endpoint `Endpoint(remote_address)`; Path `Path(file_path)`; Target `CommandTarget(command)` | `summary` / `command` / Detail `outcome`,`auth_method`,`risk_indicator` | Accounts / Internet / Downloads | Command |
| `Privacy Grants (TCC)` (`macos.artifacts`) | Persisted | `last_modified_utc` Bound | none (system db) | Name `ToolName(client)` (bundle id) | `client` / Detail `service`,`auth_value` | Execution | — (joins the Gatekeeper playbook only) |

Notes on the macOS set:
- **Downloads have no on-disk path** on macOS — only `file_name`. So mac dropper/flagged-file chains
  join by **name**, a Value link capped at Medium, never Identity. This is a disclosed ceiling, not a
  collection gap; it is stated in each playbook's status.
- **`Downloads Without Source URL`** is 1,244 rows, mostly `sharingd`/AirDrop machinery with no file
  name. Projected so its dated rows feed Activity, but almost none carry a join key, so they surface
  as activity counts, not links. Acceptable.
- **su session rows** inside `Auth / Logons (journald)` (process `su`) carry `elevated_to` but no
  command; they are the jump-to-root anchor (§4a.2 COR-ROOTCRON). Project `session_opened`(su) as
  Command with `elevated_to` in Detail; `session_closed` is not projected (§2c — one act, one row).

**Mark not-an-act (with reason):**

| Sub-artifact | Reason |
|---|---|
| `Package History (dpkg/apt)` | package-manager transaction log; the lines name no actor, and the user-facing installs are already carried by `Installed Applications` (with `install_type`) and by the sudo `apt install` command in the auth sources. §2b. |
| `Package History (dnf/yum)` | same as dpkg/apt. |
| `Package History RPMDB` | RPM database inventory; point-in-time package state, no act. (If a future need arises, `install_time_utc`+`name` could become an `Installed` Bound projection like Windows `Installed Applications` — not needed for any W2 playbook, so left as not-an-act now.) |
| `System Log (syslog/messages)` | ambient OS logging (§2); the user-intent events (logons, sudo, cron) are projected from auth/journald/auditd instead. Keying anything here on `pid`/`uid` would be keying on the writer. |
| `System Journal (journald)` (general rows) | ambient OS logging. **Exception:** the `cron_run_summary` rows (they carry `command`,`account`,`run_count`) ARE projected — Executed, `first_run_utc`/`last_run_utc` as a List, `name:account`, Target `CommandTarget(command)`. Everything else in this sub-artifact is machinery and a `When` filter leaves it unprojected. |
| `Docker Registry Credentials` | stored-credential inventory; config state, no act. |

**Needs a JoinKeys normaliser change — see §4a.4:**
- `Recent Files (XBEL)` `href` is a `file://` URL → **N-W2-1** (strip `file://`, then `Path`).
- `Persistence (cron)` `entry` is `<schedule> [user] <command>` → **N-W2-1** also adds a cron-command
  extractor so `CommandPath` sees the command, not the schedule.
- macOS `/private/var`↔`/var` and `/private/tmp`↔`/tmp` firmlink fold in `PathKey` — **N-W2-1**. Shell
  history and Unified Logs on macOS emit both spellings; without the fold a `/private/tmp/x` download
  never joins a `/tmp/x` run.
- Linux paths are case-sensitive while `PathKey` lower-cases. This is accepted: it can only
  over-merge two files that differ solely in case (rare), never split a real chain. No change.

### §4a.2 The 14 W2 playbooks

Shorthand as in §3.4b/PLAN-CORRELATION-P2 §G: Req/Opt, "Exec rows" = the per-OS execution
projections above. Severity follows decision 1 (Medium default; High only when a step is already
High or every required link is an Identity). Each playbook needs an "Other explanations" line (drafted
below) and a false-positive guard. Fields were checked in the facts named.

**g2 Hiding**

1. **COR-VSSDEL-01 "Recovery points deleted"** (win) — anchor: `Suspicious Command Behaviour`/4688
   `data_CommandLine`/4104 naming `vssadmin delete shadows`, `wbadmin delete`, `bcdedit … recoveryenabled no`,
   `wmic shadowcopy delete` → `Volume Shadow Copies` shows none → (opt) `Log Tampering`, same account,
   side by side. Join: command record, then account (SideBySide). Guard: the command must match a new
   BehaviourRules "shadow-copy/backup deletion" category (see §4a.3 — not in `BehaviourRules.All`
   today). **Field reality:** `Volume Shadow Copies` was 0 rows on every P2 capture, and the catalog is
   empty on real hosts (memory `vss-catalog-is-empty-on-real-hosts`), so step 2 is informational only;
   the anchor is the command and the finding stands on it alone (MinSteps 1 + RequireSignal on the
   command). Other explanations: "routine backup rotation or a disk-cleanup script". Severity Medium.
2. **COR-BROWSERWIPE-01 "Browser history removed"** (all) — `Sites Missing From History` + `Deleted
   History (Recovered)` in the **same `browser`+`profile`** → (opt) anti-forensic program ran, same
   account. Join: `profile` (a composite Name key `browser|profile`, new §4a.4 N-W2-3). Both are
   already projected under `crossplatform.browser` as `Browsed` (Hiding group) — **add the playbook
   only.** Guard: both sub-artifacts must name the same profile; a profile that has only one of them
   does not fire (a fresh profile has missing-from-history with no recovery, which is normal). Other
   explanations: "the browser's own history-expiry, or the user clearing history for privacy".
   Severity Medium.
3. **COR-HIDDENVM-01 "Hidden virtual machine"** (all) — `Virtual Machine Apps` (vm inventory row, has
   `config_path`) → `Virtual Machine Disk Files` (`path`) → (opt) LNK `volume_serial_number` → USB.
   Join: path prefix (the VM folder), then Vol. Both projected under `crossplatform.filecategory` as
   FileSeen. Guard: the disk file must sit under or beside the VM config folder (path-prefix match),
   and a disk on a **removable/external** volume or named "burner"/"staging" raises it; a VM in the
   default `~/VirtualBox VMs` with no removable media is left at Medium. Other explanations: "ordinary
   local virtualization for development or testing". Severity Medium.

**g3 Accounts**

4. **COR-ACCTREVIVE-01 "Disabled account brought back"** (win) — 4722 (account enabled) by a human
   SID → 4624 by that same SID. Join: `data_TargetSid`(4722) = `data_TargetUserSid`(4624), Identity.
   **Field reality (VM-run2):** 4722 carries `data_TargetSid` and `data_SubjectUserSid`; `Account
   Changes` already projects `AccountChanged` for 4722/4726 with those keys — **add the playbook; the
   projection exists.** Guard: the enabler (`data_SubjectUserSid`) must be a human SID (`IsHumanSid`)
   and differ from the target (reuse `HumanCreator`). Other explanations: "an administrator
   re-enabling an account for a returning user". Severity **High** (SID identity links).
5. **COR-EXPLICITCRED-01 "Signed in with someone else's password"** (win) — 4648 explicit credentials
   (`data_SubjectUserSid` → `data_TargetUserName`) → 4688 process under the target's logon. **Field
   reality (VM-run2):** 4648 is projected as `ExplicitLogon` with Actor `data_SubjectUserSid` and Name
   `data_TargetUserName`; 4688 carries `data_SubjectUserSid`/`data_SubjectLogonId`. The clean join is
   subject→target by **name** then the target's 4688 by SID. Join: Name (4648 target → 4624 target to
   get the target SID) then SID to 4688; practically, ship it as 4648 → 4688 where 4688
   `data_SubjectUserName` = 4648 `data_TargetUserName` (Value link, Medium). Guard: subject ≠ target,
   both human; `data_TargetDomainName` present (the first VM 4648 had an empty target domain — a local
   SMB loopback; require a resolved target). Other explanations: "runas for legitimate admin work, or
   a scheduled task started under a service identity". Severity Medium.
6. **COR-SSHKEY-01 "SSH key planted, then used"** (linux, mac) — `SSH Keys/Trust` `authorized_keys`
   entry (`fingerprint_sha256`) → auth "Accepted publickey" with the **same key fingerprint**. Join:
   fingerprint (Identity). **BLOCKED on collection:** the auth side's fingerprint lives only inside
   `raw_line` ("… ssh2: ED25519 SHA256:JkZs…"); it is not a field. See §4a.3 flag — small collector
   change. `authorized_keys` side IS collected (`fingerprint_sha256`). Recommendation: **ship partial
   in P5** — the authorized_keys entry is projected and listed; the "then used" step is marked "not
   evaluable: auth key fingerprint not captured" until the collector field lands (recommended same
   session). Other explanations: "the user's own key, added by them for their own access". Severity
   High if the fingerprint join fires (Identity), else the key presence is a single signal.
7. **COR-ROOTCRON-01 "Jump to root, then persistence"** (linux) — `Auth / Logons (journald)` sudo `-i`
   or `su` (elevation) → root cron / systemd unit naming a program in `/tmp`, `/dev/shm` or a home.
   Join: account (SideBySide, within a window) OR — stronger — the persistence step's `CommandPath` is
   in `Staging` (which already lists `/tmp/`, `/dev/shm/`). **Field reality:** the VM cron row
   `*/17 * * * * root /tmp/.systemd-helper 3` and the XDG `exec=/tmp/.systemd-helper` both name a /tmp
   binary; sudo rows show `sudo -i`-style elevations. Ship it as: anchor = elevation to root (`sudo`
   with `elevated_to=root`, or `su`), Req step = `Persistence (cron/systemd/XDG/rc.local)` whose
   `CommandPath` `IsStagingPath`, linked **side by side by account within 24 h** (persistence has no
   time, so this is account-only between rare kinds — add elevation to the rare set, §4a.4 N-W2-5).
   Guard: the persistence program must be in a staging path (a root cron calling `/usr/bin/env true`
   does not fire — it is in the capture and must stay silent). Other explanations: "an administrator
   installing a legitimate root service". Severity Medium (side by side).

**g4 Internet**

8. **COR-DOCPROG-01 "Document launched a program"** (win; mac live) — `Process Snapshot` lineage /
   4688 `data_ParentProcessName` = Word/Excel/Outlook/Acrobat/Preview → child shell/script host → (opt)
   file it wrote, executed. Join: ppid lineage (Record). **Field reality (VM-run2):** 4688 carries
   `data_ParentProcessName` and `data_NewProcessName`; Process Snapshot carries `ppid`/`parent_process`.
   The `Parent` key already exists on both projections. Ship it as: anchor = an Exec row whose
   `Parent`(image) base name is in an office/reader set → this row's child is a shell/script host
   (`cmd`,`powershell`,`wscript`,`cscript`,`mshta`,`bash`,`sh`,`osascript`). Guard: a document app
   spawning its own updater or helper (same vendor path) does not fire; require the child to be a
   generic interpreter. Other explanations: "a document add-in or an office app's own update helper".
   Severity Medium (High if the child carries a signal).

**g5 Crypto**

9. **COR-WALLET-01 "Crypto wallet in use"** (all) — `Crypto Wallet Apps`/`Browser Wallet Extensions`
   → app ran (App Usage / Exec rows) → `Crypto Wallet Files`/`Wallet Contents` in that app's data path
   → (opt) `Crypto Address Watchlist Hit`. Join: app data path prefix; then file path. **Field
   reality:** `Crypto Wallet Apps` `path` = `~/Library/Application Support/Ledger Live` etc;
   `Wallet Contents`/`Crypto Wallet Files` `path` = `~/.electrum/wallets/…`, `~/.config/Exodus/…`;
   `Crypto Address Watchlist Hit` carries `address`,`sourceSubArtifact`. All projected under
   `crossplatform.filecategory`/`analyzers.keywordhash`. Ship: anchor = Wallet Apps/Files present
   (FileSeen, Crypto group), Req step = the same app's data-path file (path-prefix link — reuse
   `Path`), (opt) watchlist hit same path. Guard: wallet files alone are common; require either a
   `Wallet Contents` row with `has_seed_phrase`/`xpub_count`>0 **or** a watchlist hit, so a dormant
   installed wallet with no content does not fire (RequireSignal). Other explanations: "ordinary
   personal cryptocurrency use". Severity Medium (High on a watchlist hit, which is already High).

**g6 Removable**

10. **COR-ARCHIVESTAGE-01 "Data staged in an archive, then moved out"** (all) — archive tool ran
    (7-Zip/WinRAR/zip/`tar`) → `Archive Contents`/`Archive Encryption` file in a user folder → same
    archive on USB (LNK serial) or in a Cloud-Sync folder. Join: path / name+size / volume serial.
    **Field reality:** `Archive Contents` carries `path`,`entries`,`double_extension_count`,
    `nested_archive_count`; `Cloud-Sync` carries `cloud_root`/`local_path`. Ship: anchor =
    `Archive Contents`/`Archive Encryption` (FileSeen), Req = the archive `path` is under a `Cloud-Sync`
    `cloud_root` (path-prefix) **or** a LNK/USB name+size match. Guard: an archive that only ever sat
    in Downloads with no cloud/USB egress is Medium and says "no egress identified". Other
    explanations: "a normal backup or a file sent to a colleague". Severity Medium.
11. **COR-P2PSHARE-01 "Flagged file shared by P2P"** (all) — `P2P Apps` (torrent activity row, has
    `save_path`,`torrent_name`,`bytes_uploaded`) → files in its `save_path` → `Hash Match` on them.
    Join: path prefix; hash. **Field reality:** `P2P Apps` torrent rows carry `save_path`
    (`/home/priyanshu/Downloads/torrents`, `/media/usb-seed`, `/Volumes/EXT-SSD/misc`) and
    `bytes_uploaded`. Ship: anchor = a `Hash Match`/`Keyword Hit`/`YARA Hit` file whose path is under
    a P2P `save_path` (path-prefix, reuse `Path` with a prefix match — see §4a.4 N-W2-4). Guard: a P2P
    app installed but with `bytes_uploaded`=0 and no matched file under its save path does not fire.
    Other explanations: "the file was downloaded for personal use, not shared". Severity follows the
    hit (High for a Hash Match).
12. **COR-CLOUDHIT-01 "Flagged file in a cloud-sync folder"** (all) — `Cloud-Sync` client present
    (`cloud_root`) → `Hash Match`/`Keyword hit` under that sync root. Join: path prefix. **Field
    reality:** `Cloud-Sync` carries `cloud_root`/`local_path` (`~/Dropbox`, `~/Library/Mobile
    Documents/com~apple~CloudDocs`). Ship: anchor = the flagged file; Req = its path is under a
    `Cloud-Sync` `cloud_root` (path-prefix). Guard: the match must be a Medium+ analyzer hit, never a
    PII hit on metadata (§A.d). Other explanations: "an innocuous file that happens to live in a synced
    folder". Severity follows the hit.

**g7 Execution**

13. **COR-SHELLDLRUN-01 "Download-and-run from the shell"** (linux, mac) — `Shell Command History`:
    `curl`/`wget … -o P` → `chmod +x P` → `P` → cron/systemd/LaunchAgent naming P. Join: path
    (`CommandTarget` of the download writes P; `chmod +x P` and the bare run name P; persistence names
    P). **Field reality:** real history has `curl -L -o "X" url`, `wget http://…`, `curl -s http://…/payload.sh | bash`,
    `chmod +x`. `JoinKeys.CommandTarget` already parses `curl -o/--output`; add `wget -O` and a bare
    `> P` redirect (§4a.4 N-W2-4 small). Ship: anchor = a history download command whose `CommandTarget`
    yields P; Req = another history line (or an Exec row) naming P; (opt) persistence naming P.
    **Ordering:** join on P alone (strong), steps **Unordered/AllowUndated** — the gateway's "history
    line order" is a refinement, DEFERRED (§4a.4 N-W2-2): the path join catches the pattern without it,
    and strict ordering needs a new TimeKind that is not worth it until false positives appear. The
    `| sh` form (no file on disk) cannot link — it stays an L3/Unlinked signal, the honest result.
    Guard: P must be in a user/staging path. Other explanations: "an admin or developer fetching and
    running a tool by hand". Severity Medium (High if P carries a hit).
14. **COR-GATEKEEPER-01 "App opened past Gatekeeper"** (mac) — `Download Provenance (Quarantine)` →
    `xattr -d com.apple.quarantine`/`spctl` in `Shell Command History` or `Unified Logs` → App Usage /
    exec → `Persistence (On-Disk Catalog)` naming it → (opt) `Privacy Grants (TCC)` to it. Join: bundle
    id / app name (no path on quarantine). **Field reality:** real history has
    `xattr -dr com.apple.quarantine ~/Downloads/ForensicTool.app`; quarantine carries
    `responsible_app_bundle_id` + `file_name`; Unified Logs has "Downloaded File Opened
    (Gatekeeper/XProtect check)" with `file_path`; TCC `client` is a bundle id; On-Disk Catalog `name`
    is a bundle id. Ship: anchor = the `xattr -d …quarantine` history command (its `CommandTarget`/
    argument names the app path) → Req = App Usage / exec / On-Disk Catalog naming that app (by
    `ToolName` of the bundle/app name) → (opt) TCC grant to that bundle id. Guard: `xattr -d` on a
    user-downloaded app, not on an Apple-signed path. Other explanations: "a user deliberately opening
    a trusted app the first time (Gatekeeper's normal prompt)". Severity Medium.

### §4a.3 Playbooks whose fields are not collected yet

| Playbook | Missing field | Smallest collector change | New Gateway? | Recommendation |
|---|---|---|---|---|
| COR-SSHKEY-01 | auth "Accepted publickey" **key fingerprint** (in `raw_line` only) | `LinuxAuthCollector.ClassifyAuthMessage` + `MacUnifiedLogCollector`: capture the trailing `SHA256:…` fingerprint from the Accepted line into a `key_fingerprint` field (regex already matches the line; add one group). | No — a new field in an approved module. | **Build in P5.** Tiny, and it is the only thing between a partial and a full Identity-linked playbook. `authorized_keys` already carries `fingerprint_sha256`. |
| COR-VSSDEL-01 | a BehaviourRules category for shadow-copy/backup deletion | add one `BehaviourRule` row: `vssadmin\s+delete\s+shadows`, `wbadmin\s+delete`, `bcdedit[^\n]*recoveryenabled\s+no`, `wmic[^\n]*shadowcopy\s+delete`. | No — extends the analyzer. | **Build in P5** (one rule row; it is a cross-cutting signal anyway). |
| COR-SHELLDLRUN-01 | `wget -O` / `> P` destinations in `CommandTarget` | add `wget` `-O`/`--output-document` and a trailing `> P` redirect to `JoinKeys.CommandTarget`. | No. | **Build in P5** (a few lines; curl/PowerShell/certutil/bitsadmin already covered). |
| COR-SHELLDLRUN-01 (strict order) | an order-only time kind for shell-history sequence | §4a.4 N-W2-2. | No. | **Defer.** Ship the path-join version; build the order kind only if the path join over-fires on a real sweep. |
| COR-DOCPROG-01 (mac) | 4688-equivalent parent/child on live macOS | `Process Snapshot` already carries `ppid`/`parent_process`; the office-parent set is the only addition. | No. | **Build in P5** (win from 4688, mac from live Process Snapshot lineage; both fields exist). |
| COR-GATEKEEPER-01 | TCC `client` as a path | not needed — the bundle-id join suffices; `client`, On-Disk `name` and quarantine `responsible_app_bundle_id` are all bundle ids. | No. | **Build in P5** — no collection change. |

Everything else needs no collection change: the fields the 14 playbooks join on are already emitted
(verified in the captures named above).

### §4a.4 Engine changes

Keep them minimal and reuse what exists (bursts, `Within`/interval containment, `Distinct`,
`SharedKey`, `Step.From`, `Unordered`, `AllowUndated`, `WindowMinutes`, `OtherVolume`, multi-serial
`Vol` all already exist and are reused unchanged).

- **N-W2-1 — POSIX/firmlink path normalisation** (`common/JoinKeys.cs`). (a) In `PathKey`, after the
  existing folding, strip a leading `/private` so `/private/var`↔`/var` and `/private/tmp`↔`/tmp`
  join. (b) A `file://` strip for XBEL `href` (new `Norm.FileUrlPath`, or handle in `VolPath`). (c) A
  cron-command extractor: given a cron `entry`, drop the 5 schedule fields and an optional user field,
  then `CommandPathKey` the remainder (new `Norm.CronCommand`). Tests: `PathKey("/private/tmp/x") ==
  PathKey("/tmp/x")`; `CronCommand("*/17 * * * * root /tmp/.systemd-helper 3")` → `/tmp/.systemd-helper`.
- **N-W2-2 — order-only TimeKind for shell history. DEFERRED.** Not built in P5. The download-and-run
  playbook ships joining on the parsed path (strong) with `Unordered`+`AllowUndated`. Record the
  reason in the rule status. Build a `TimeKind.Order` (ordered by `source_file`+`sequence`, never
  counted, never reference time) only if a real sweep shows the path join over-firing.
- **N-W2-3 — composite browser-profile key** for COR-BROWSERWIPE-01: a `browser|profile` Name key on
  the two deleted-history projections (one `Key(JoinKind.Name, Norm.Name, …)` built from both fields,
  or reuse `AnchorBy`). One line in the projection; no engine change.
- **N-W2-4 — path-prefix join** for COR-P2PSHARE-01 / COR-CLOUDHIT-01 / COR-ARCHIVESTAGE-01: a step
  that matches when the candidate's `Path` is **under** the previous step's folder `Path`, not equal.
  Smallest form: a `Step.PrefixOf` bool checked in `Admissible` (prefix compare on the already-built
  path keys). Plus the `CommandTarget` `wget -O`/`>` extension (N-W2-3 of §4a.3). Reuse `Path`; no new
  JoinKind.
- **N-W2-5 — elevation is a rare kind.** Extend `CorrelationTable.IsRare` so a journald/auditd
  `elevation`/sudo/`su`-to-root event counts as rare (it already treats anti-forensic runs as rare),
  so COR-ROOTCRON-01's account-only side-by-side link to a staging-path persistence entry is allowed
  (§3.4 account-link rule). One predicate.
- **No new JoinKind** for SSH fingerprint in P5: COR-SSHKEY-01 ships partial (authorized_keys listed;
  "then used" not evaluable). When the `key_fingerprint` field lands, add `JoinKind.Fingerprint` +
  `Norm.Fingerprint` (trim, upper-case the `SHA256:` body) — one enum value and one normaliser, no
  matcher change.

### §4a.5 Cost

Per-fact budget is ~14 µs/fact (P2 laptop baseline, §D). The high-volume W2 sources are journald
auth (2,776 rows on the Linux sweep), auditd (1,295), App Usage (3,975 on the Unified-Logs mac run),
Unified Logs, syslog and System Journal. The two biggest — general `System Journal` and
`System Log` — are **not projected** (not-an-act / `When`-filtered), so they cost one dictionary
update each in `Observe` and stop. The auth/auditd/App Usage sources are already aggregated per §2c
(one row per act), so their projected counts are small (hundreds–low thousands). Every projection's
`When` filter and `EventIds`/`event`-type dispatch keeps candidate lists small **at projection**,
never in `Finish`. macOS FSEvents (170k rows) stays corroborating-only (§3.1a) — no change. Expected
added per-fact cost: well under 1 µs averaged; re-measure on the Linux VM sweep and the Mac run
against ~14 µs/fact, and record any regression as an open item, not a footnote.

### §4a.6 Tests per batch

Reuse `CorrelationKit` and the §6 suite. Per playbook: one positive that fires with the right
severity and every link type checked; the §6 negatives that apply (steps out of order where ordering
is claimed; different join values; noise-stamped anchor; account-only link between common kinds — must
NOT fire; the playbook's own guard, e.g. COR-ROOTCRON a root cron calling `/usr/bin/env true` → no
finding, COR-WALLET a dormant wallet with no content → no finding, COR-BROWSERWIPE a profile with
only missing-from-history → no finding). Standing tests stay green: determinism (shuffle → byte
identical), playbooks-off completeness (every planted chain still surfaces as L2/L3), hub rule, user
account never bridges, banned words over every new title/explanation, keep-cited through
`DropSystemNoise`/`ReportBudget`. Tripwire: after P5 the `Deferred` set is **EMPTY**.

**Recommendation on the Deferred enum/const:** keep `Coverage.Deferred` and the `Deferred` set, but
empty the set, and change the tripwire assertion from `Equal(29, …)` to `Empty(CorrelationTable.Deferred)`.
Reason: the empty set is the *proof* that W2 is done and the mechanism that catches a future macOS/Linux
sub-artifact added without a projection (it would land in `Unknown`, not silently). Removing the enum
value would delete that tripwire and the coverage-fact wording (`subartifacts_deferred_w2`,
`deferred_w2_facts_seen`, consumed by the report per `12-data-formats.md`); leaving it at 0 is a
one-line change and keeps the report contract stable. Add a new test that pins `Deferred` empty so a
re-deferral is a visible, deliberate edit.

### §4a.7 VM seeding and the Mac run

**Linux — `tools/vm-seed/seed-linux-p5.sh` (Ubuntu 26.04 arm64 VM).** The seed *steps* are the
operator's to write (per the session-6 safety-classifier note); this lists only the evidence targets
and the jq check each must satisfy, in the style the seed script already follows (`step`/`ok`/`skip`).
The inode-reuse trap (memory `seed-inode-reuse-invalidates-ground-truth`) applies: **create every
object first, delete nothing until all creation is done.** Snapshot the VM before seeding; roll back
after.

| Scenario (playbook) | Evidence that must appear | jq check |
|---|---|---|
| SSH key then used (COR-SSHKEY-01) | an `authorized_keys` entry with `fingerprint_sha256` **and** an `Auth / Logons (journald)` `login_success` whose key fingerprint equals it | `jq -e -s '[.[]\|select(.SubArtifact=="Correlated Finding" and .Fields.rule_id=="COR-SSHKEY-01")]\|length>0'` (full after the fingerprint field lands; partial until then) |
| Jump to root then /tmp cron (COR-ROOTCRON-01) | a journald `sudo` with `elevated_to=root` (or `su`), and a `Persistence (cron)`/systemd/XDG whose command is under `/tmp` or `/dev/shm`, same account window | `rule_id=="COR-ROOTCRON-01"` present; the benign `/usr/bin/env true` root cron produces none |
| Download-and-run from shell (COR-SHELLDLRUN-01) | `Shell Command History` with `curl -o P`/`wget -O P`, `chmod +x P`, `P`, and cron/systemd naming P | `rule_id=="COR-SHELLDLRUN-01"`; a `curl … \| sh` with no file produces only an Unlinked signal |
| Password guessing then success (COR-PWGUESS-01, Linux arm) | ≥5 `login_failure` for one user from one addr in 10 min, then a `login_success` same user+addr | rule present; the all-`invalid_user` `nosuchuserN` burst without a matching success produces none |
| Archive staging then egress (COR-ARCHIVESTAGE-01) | an `Archive Contents` file under a `Cloud-Sync` `cloud_root` (or on a USB save path) | `rule_id=="COR-ARCHIVESTAGE-01"` |
| Hidden VM (COR-HIDDENVM-01) | a `Virtual Machine Disk Files` row beside a `Virtual Machine Apps` config, ideally on external media | `rule_id=="COR-HIDDENVM-01"` |
| P2P share of a flagged file (COR-P2PSHARE-01) | a `P2P Apps` torrent row with a `save_path` and a `Hash Match` under it | `rule_id=="COR-P2PSHARE-01"` |
| Crypto wallet in use (COR-WALLET-01) | `Crypto Wallet Apps` + a `Wallet Contents` with `has_seed_phrase`/`xpub_count` (+ a watchlist hit) | `rule_id=="COR-WALLET-01"` |
| Browser history removed (COR-BROWSERWIPE-01) | `Sites Missing From History` + `Deleted History (Recovered)` in one profile | `rule_id=="COR-BROWSERWIPE-01"` |

The existing `seed-linux-extra.sh` already lays down most of this (auditd, tor, torrent stores,
wallets, cloud-sync, journald, sudo); `seed-linux-p5.sh` adds only the pieces a W2 chain needs that
the earlier scripts do not create as a *linkable sequence* (the SSH-key-then-use pair, the
root-cron-in-/tmp, the download-and-run history run). Run each check against
`vm-results/linux/verify/<stamp>/facts.json` after `verify-linux-module.sh full-forensic-sweep --lab`.

**macOS — NO app-driving, NO seeding that opens apps or runs osascript** (memory
`no-driving-user-apps`). The Mac run verifies against what is already on the real host plus the
existing lab fixtures. What the Mac run CAN verify with no app-driving, from the captures in hand:

- COR-GATEKEEPER-01, COR-SHELLDLRUN-01 (mac), COR-WALLET-01 — the real history already contains
  `xattr -dr com.apple.quarantine ~/Downloads/ForensicTool.app`, `curl -L -o …`, and the Electrum/
  Ledger/Exodus wallet files are on disk. These fire on real data.
- App Usage, Unified Logs (Sudo/SSH/Gatekeeper), Recent Items, Persistence, TCC — all present on the
  real host; their **projections** are verified on the real run (counts > 0, dated acts enter
  Activity).

Which macOS playbooks therefore stay **fixture-only** (synthetic, never proven on a driven app),
stated plainly: COR-SSHKEY-01 (mac) — needs an inbound SSH with a planted key, which we will not
stage by driving sshd; COR-DOCPROG-01 (mac live) — needs an office app to spawn a child live, which we
will not drive. Both ship tested on synthetic fixtures with the ceiling disclosed in the rule status,
exactly as FSEvents did in P2 (decision 4, session 6). The Real-Host Verification Gate is satisfied
for the *projections* (run on the real Mac, counts proven) and explicitly NOT claimed for those two
*playbooks*.

### §4a.8 Batching and agent order (analyzer-dev)

Standing rules (watchdog, foreground test runs with a tool timeout — macOS has no `timeout` command,
no broad `pkill`, one-line comments, no commits by the dev agent) as in PLAN-CORRELATION-P2 §E.

| Batch | Contents | Engine changes in the batch | Agents |
|---|---|---|---|
| **W2-0** | All 30 projections + not-an-act moves; N-W2-1 (POSIX/firmlink/cron normalisers); empty the `Deferred` set + tripwire flip; the small collector fields (SSH `key_fingerprint`, VSS BehaviourRule, `wget -O`/`>` in `CommandTarget`) | N-W2-1, N-W2-5 | analyzer-dev (+ collector-dev for the SSH field, same session) → test-engineer → code-reviewer → security-auditor |
| **W2-1** | Linux playbooks: COR-ROOTCRON, COR-SHELLDLRUN, COR-SSHKEY (partial), COR-P2PSHARE, COR-CLOUDHIT, COR-ARCHIVESTAGE, COR-BROWSERWIPE | N-W2-3, N-W2-4 | same |
| **W2-2** | macOS playbooks: COR-GATEKEEPER, COR-WALLET, COR-DOCPROG (mac live), COR-HIDDENVM; and the remaining Windows W2: COR-VSSDEL, COR-ACCTREVIVE, COR-EXPLICITCRED, COR-DOCPROG (win) | — | same |

Order W2-0 → W2-1 → W2-2. Each batch: analyzer-dev → test-engineer → code-reviewer → security-auditor,
fixes back to the same dev agent. The real-host runs (Linux VM sweep + Mac run) happen once, after
W2-2 reviews pass, per the one-final-sweep rule.

**Risks.** (1) Base rates for the Linux/mac playbooks are unmeasured — a playbook firing on a clean
host is an open item logged in the VM-progress docs. (2) macOS Downloads carry no path, so mac chains
that would be Identity on Windows are Value/Medium here — a disclosed ceiling, not a bug. (3) The
journald/auditd `uid`/`login_uid` trap (§4a.0) is the single highest-risk mistake; the projections
above are built to never read those fields, and a test must assert a uid=0 sudo row still projects its
actor. (4) `System Journal`/`System Log` left unprojected could hide a future high-value event —
mitigated by the empty-`Deferred` tripwire catching any new sub-artifact, and by the general rows
being genuine machinery today.

## §4b P7 plan: HQ rule pack (recommended option, taken as approved 2026-10-24)

P7 is in the approved plan (§3.5, §4). This section fixes the file format, which the plan left open.

- **Where:** `sidecar/correlation/*.json`, listed with `SidecarPaths.ListFiles` (AppleDouble twins skipped). A missing folder means no pack.
- **What a pack can say:** playbooks as data, mirroring `Playbook`/`Step` minus every `Func`. Steps name existing `ActKind`s and `JoinKind`s and use the existing step flags (`Optional`, `Within`, `WindowMinutes`, `BurstMin`/`BurstWindowMinutes`, `PathRel`, `NoPrior`, …). A `Where` is a declarative predicate on `ActEvent` fields: `equals`, `in`, `contains`, `exists`, numeric `gt`/`lt`, and `regex`. Regexes are compiled `NonBacktracking` with a match timeout. **No code, no expressions, no new projections:** a pack can only combine acts the engine already projects.
- **What a pack cannot do:**
  - Change severity: §3.6 still applies, and correlation still never emits Critical.
  - Shadow a built-in: ids must start `HQ-`, and a duplicate id is rejected.
  - Disable a built-in rule.
- **Validation fails closed per file.** A file with any unknown kind, field, operator, step flag or bad regex is rejected whole and disclosed. It never throws and never half-loads.
- **Caps:**
  - 64 files.
  - 256 KB per file.
  - 50 playbooks per file.
  - 8 steps per playbook.
  - A cap breach is a disclosed rejection.
- **Disclosure:**
  - The pack loader records its own line per loaded file (name, SHA-256 of the exact bytes parsed, playbook count); it does not use `SidecarPaths.DisclosureLoad`. Files are read once, capped at 256 KB; symbolic links, FIFOs and other non-regular files are rejected. Each rejected file gets a footprint line with the reason.
  - A pack finding carries `rule_source = "hq-pack:<file>@<sha256-prefix>"` and shows that in the report.
  - The Coverage fact lists pack rules like built-ins.
- **Off switch:** whatever disables built-in playbooks also disables packs.
- **Shipped content:** the build ships no pack. `docs/manual/07-sidecar-provisioning.md` documents the schema (`sidecar/` is gitignored; operators drop packs into `sidecar/correlation/`) with one commented example. A test fixture pack proves load, fire, reject and disclose.
- **Verification:** unit tests (valid pack fires on synthetic facts, each rejection path, cap breaches, hostile regex, determinism). Then a pack re-expressing one built-in W1 playbook must give identical findings to the built-in on a real capture replay.

## §4c Machine Posture folded into correlation; Machine Summary conclusions (Priyanshu, 2026-10-24)

**Status: built (item 9, branch `feature/correlation-p5-followups`).** `COR-POSTURE-01` lives in `CorrelationPosture.cs`, called from `CorrelationEngine.Finish`; the playbooks-off switch turns it off with the other built-in rules, and `Off-host Evidence` facts stay on. The report summary section is report-frontend's.

`analyzers.posture` is retired. Correlation's playbooks already cover its individual indicators. Its two unique outputs move here:

1. **Machine-wide concealment rule (`COR-POSTURE-01`):**
   - Counts concealment indicators across the whole machine, the same weights as `MachinePostureAnalyzer.Specs`: Tor/bridges, wiper/free-space, containers, torrent seeding, VPN, wallet/watchlist.
   - It is NOT tied to one item; correlation's several-signals rule is.
   - Severity: §3.6 still applies. Medium by default, High only where posture's old threshold (score ≥ 9) is met AND a constituent is already High. Never Critical.
   - Lists every contributing signal with its source record, and appears in Coverage.
   - States what was NOT examined (modules not run), as posture did.
2. **Off-host evidence:** a VM whose files are not on this host, a container on absent media, and cloud-only content. One unscored `Off-host Evidence` fact per item. It is never folded into severity.

**Machine Summary opens with "What we concluded about this machine".** The report builds it from facts already in the payload, with no new collection. In this order:
- **Encryption:** active full-disk encryption or a running encryptor (CriticalFde), containers, and BitLocker/FileVault/LUKS state from `analyzers.encryption`.
- **Live threats:** CriticalIoc hits (a known-bad image running, an ESTABLISHED socket to a known-bad endpoint), plus YARA/hash matches.
- **Correlated findings:** counts per triage group, with the top findings by severity, each linking to its finding.
- **Concealment posture:** `COR-POSTURE-01`, with its signals.
- **Evidence not on this disk:** the off-host list, labelled "seize or request before leaving".
- **Not examined:** modules that failed, did not run, or were trimmed. This keeps a short list from reading as a clean bill of health.

Each line is a plain-language sentence with its count and a link to the records. Severity colours are UI.md's four tiers only. An empty section says "None found", or "Not assessed" when its source module did not run; never blank.

Removal checklist:
- Analyzer and its tests.
- `ModuleRegistration`.
- `CorrelationTable` signal-source list (`:715`, `:1039`) replaced by the new rule.
- `TorrentResumeCollector` gets its own constant.
- `sub-artifact-briefs.json` (+ Off-host Evidence, − Machine Posture).
- `docs/decisions/machine-posture.md` marked superseded by this section.
- Docs listed by `grep -rl "Machine Posture" docs`.

## 7. In plain English (what I understood, what I researched, how it will work)

**What I understood.** The demo shows what a finding should look like. The hard part is making the tool *find* those chains itself among lakhs of facts, fast, without missing any, and without claiming links it can't prove.

**What the research showed.** Magnet AXIOM, Timesketch, Sigma/Hayabusa, Elastic, Microsoft Defender and Splunk all solve this the same way:
1. Read every record once, and boil it down to "what act happened, when, and on which file, program, account, device or address".
2. Give each rule step its own short list of candidates.
3. Join neighbouring steps by looking up shared identifiers in hash tables, never by comparing every record with every other.

That keeps the work proportional to the data: about 1M facts in under 2 s. Splunk and Defender add a safety net that groups leftover red flags by the thing they share, so new combinations still surface. Names come from the rule that matched, not from generated text, so they are the same every run and explainable in court.

**How it will work after the build.**

*Possible malware dropper.*
1. Chrome's download record says `invoice_0921.exe` landed in raj's Downloads at 08:57.
2. UserAssist names the same path as run at 09:01.
3. Amcache shows the **same SHA-1** at `AppData\Roaming\InvoiceSync\invoice_0921.exe`, and that copy is unsigned.
4. The HKCU Run key's command names that exact AppData path.
5. The live connection's process image is that path, talking to 203.0.113.45.

Each step is linked to the one before by an identifier both records contain: path, hash, path, path. So the engine emits "Possible malware dropper: invoice_0921.exe (raj)" with five evidence lines, each pointing at its source record. It is Medium, or High if 203.0.113.45 is on the operator's C2 list, because LiveIoc already scored that connection.

*Account abuse.*
- Event 4720 shows raj (a real person, RID 1001) creating `svc_backup`.
- Event 4732 adds that **same SID** to Administrators.
- Event 4624 shows that SID signing in over RDP from 10.0.0.23.

Every link is a SID, so this one is High. Windows setup creating its own first user doesn't trigger it, because the creator must be a different, human account.

*Covering tracks.*
- The Security log was cleared at 23:48 by raj.
- BleachBit ran under raj at 23:41.

No record names both, so the finding shows them **side by side**, "same account, 7 minutes apart", capped at Medium, and never draws a line between them.

*Something no rule names.* The 31 named playbooks only cover stories we wrote down, so four more layers need no story. The generic chain builder starts from anything flagged, follows only links that a record itself states (an autorun naming a file, a connection naming a program, an LNK naming a USB volume), and titles the result from its stages.

Say a stick plugged in at 02:10 carried `updater.exe`. It ran, a scheduled task points at it, and it is talking out. No playbook describes that exact chain, yet the engine shows "Linked activity: updater.exe — arrived from USB → ran → set to start at logon → connected out", with each link's source record. If only one file carries two red flags, it shows "Several signals on updater.exe".

Anything different from *this machine's own normal* also becomes a signal with no rule needed:
- a program first seen two days before seizure;
- 312 files sent to the Recycle Bin in ten minutes;
- activity at 3 AM on a machine that is always quiet then.

Whatever still links to nothing is listed under "Unlinked signals", so nothing flagged is ever silently dropped. When a generic chain keeps turning up in real cases, it becomes a named playbook, a one-row table addition.

*Nothing silently missed.* Every Medium+ hit lands in a named finding, a safety-net finding, or an "unlinked signals" count. Every rule reports evaluated / no match / not evaluable ("Live network didn't run"). A build-time test fails if any collector's sub-artifact is unaccounted for.

*The heatmap.* It counts the same act records per account in quarter-hours. The report shows them in the chosen time zone, marks hours that are normally near-silent for this machine (under 5% of its busiest hour), and labels empty multi-day gaps as "No records" without guessing why.

---

> "Please review this structural gap analysis and blueprint comparison. Once you approve or modify these requirements, I will provide the step-by-step C# architecture plan and execution blocks to build this module from scratch."

**Amendment 2026-11-20 (wording pass, no behaviour change).** Rule names, step names, other explanations, notes, status prose and footprint lines were rewritten to the writing standard (`docs/manual/23-writing-and-design-standard.md`). Rule IDs, join keys and the parsed status substrings are unchanged. New step field `link_label` and finding field `triage_group_label` carry plain-language forms of `join_key` and `triage_group`. The label is now "Investigative lead, not a conclusion". `DeferredW2` now reads "waiting for a projection". The HQ rule pack rejection line reads "was rejected" (was "REJECTED").
