# Windows noise analysis, round THREE — the modules rounds one and two never looked at

**Source:** `C:\ForenSight\out\W11-VERIFY` pulled to this Mac 2026-09-21 — `LAPTOP-VBA4PEFR`,
Windows 11 x64, elevated, `--lab --content-extraction --encryption-file-triage`, all 10 modules.
**47,000 facts** (JSON Lines). Every count below was computed with `python3` over that `facts.json`
by the main session. Nothing here is estimated.

## Why there is a round three

Rounds one and two took `File Activity Timeline` and `NTFS $UsnJrnl` from 124,677 to 67,834 and then
through the W11 survival gate at **−41.7% overall**. Both rounds reasoned about **those two artifacts**,
because they were 90% of the exhibit.

**The other eleven sub-artifacts were never reasoned about at all.** The operator found this by reading
the report, not the numbers: *"in the document text module ... there are many facts which are like
should have been excluded right like vs code packages?"* They were right, and the cause turned out to
be a defect rather than a missing rule — see R3-D1.

The rule this round exists to honour is `CLAUDE.md` §2b: **reason per sub-module, do not pattern-match.**

---

## 0. The defect that made round two's Document Content rules inert — FIXED, `913994c`

Before any new rule: `crossplatform.contentextraction` published every fact to the store DURING its
walk, then filtered afterwards. `ScanRunner` de-duplicates published facts **by reference**, and both
filters return new instances, so the unstamped original stayed in the store and the noise drop only
ever removed the copy.

| | measured on W11 |
|---|---:|
| `W-VENDORROOT` stamped | 5,454 |
| vendor-root rows that shipped anyway | **1,019** |
| paths appearing TWICE (once stamped, once not) | **286** (100% of all duplicated paths) |
| share of the whole artifact under `Program Files`/`ProgramData` | **72%** |

Same mechanism as the already-known `L-CARVE-DUP` and `L-FINDING-4`. Fixed by filtering per file
BEFORE publication; pinned by a test asserting every published fact is reference-identical to one the
module returns, verified non-vacuous by mutation.

**No new Document Content rule is proposed this round. The rules that exist were never allowed to
run.** Measure them working first — that is what the W14 sweep is for.

---

## 1. `Interactive Sessions` (796) — every one of §1b, §2c, §4A and §4B fails on one artifact

R2 approved D-RDP as *"784 LOCAL console rows → 'Interactive Sessions', actor from EventXML, §2c
episodes → 204"*. **The relabel landed. The actor extraction and the episode merge did not.**

Measured composition — 796 rows are **four sub-records of the same sessions**:

| event | meaning | rows |
|---|---|---:|
| 21 | session logon | 207 |
| 22 | shell start | 207 |
| 23 | session logoff | 200 |
| 24 | session disconnect | 182 |

Populated fields on all 796: `record_id, time_created_utc, event_id, provider, channel, computer,`
`user_sid, process_id, level, task, keywords, raw_xml`. That is the problem in one line:

- **`user_sid` is `S-1-5-18` on ALL 796** — LocalSystem, the **writer** of the record. §1b names this
  exact trap: *a filtering signal must describe the OBJECT or the ACTOR, never the WRITER.* Here it is
  not even a filter, it is the only identity column the artifact has, and it names the wrong party on
  every row.
- **The real actor is sitting unparsed inside `raw_xml`**: `<User>LAPTOP-VBA4PEFR\Manisha Malik</User>`,
  `<SessionID>12</SessionID>`, `<Address>LOCAL</Address>`. Distinct parsed `session_id` values across
  the artifact: **1** (i.e. the field does not exist).
- **`raw_xml` ships in full on every row** — §4B is "intelligence over raw dumps", and this is the dump.
- §4C asks every column to answer *Who did it? When? Where is the evidence?* This artifact currently
  answers **none** of them, while holding the answers in a string.

### R3-1 — proposal

1. **Parse `EventXML`**: emit `user_account`, `session_id`, `address` (and label `LOCAL` plainly as a
   console session, which is what R2 established these are — not RDP).
2. **§2c merge into episodes** keyed on `(SessionID, User)`, ordered by time: logon → shell start →
   disconnect → logoff becomes ONE row carrying `first/last_activity_utc`, a `session_state` string
   the way the Linux sudo merge already does, and `record_count`.
3. Keep every original `raw_xml` on the merged row so 100% of the evidentiary record survives (§2c).
4. Drop `keywords`, `task`, `level`, `provider`, `channel`, `computer` from the table — constant or
   near-constant across every row (§4C).

**Projected: 796 → ~207 rows**, each naming a real person, a real session and a real time range.
**This is aggregation, not suppression — nothing is removed.**

**What must survive, named:** all 207 logons and all 200 logoffs, every distinct `SessionID`, and the
full `raw_xml` of all 796 source records.

---

## 2. `Amcache` (1,397) and `Shimcache` (668) — the signer field exists and is unused

`CLAUDE.md` §1 requires these be *"filtered to non-standard/user binaries"*. R2 approved building the
Authenticode fields as a measurement prerequisite with no filter. **They are built and populated** —
this is the measurement R2 asked for.

| | Amcache | Shimcache |
|---|---:|---:|
| `Trusted` | 836 | 92 |
| `Unsigned` | 373 | 10 |
| `Untrusted` | 18 | 7 |
| `Unreadable` | 126 | 264 |
| (absent) | 44 | 295 |
| under `Program Files`/`(x86)`/`ProgramData` | 1,233 | ~220 |
| under `Users` | 106 | 84 |

### R3-2 — proposal

**Drop only where BOTH hold: `signature_status == Trusted` AND the path is under a vendor payload
root.** Never on either alone.

The signer describes the OBJECT (§1b-legal). The path alone must not decide it, because R2 settled that
for artifacts of EXECUTION *"real, launchable software is kept visible"* — a suspect running a stock
signed binary from Program Files is still execution evidence only if something else marks it, and a
**Trusted** signature is what says "this is the vendor's own unmodified binary".

| | rows | dropped | kept |
|---|---:|---:|---:|
| Amcache | 1,397 | **751** | 646 |
| Shimcache | 668 | **64** | 604 |

**What must survive, named and counted:** every `Unsigned` (383) and `Untrusted` (25) row **wherever it
sits**; every `Unreadable` row (390) — an unreadable signature is a reason to look, not to hide; all
190 rows under `Users`; every row with no path at all.

Shimcache's 295 rows with no signer are the MSIX/packaged-application descriptors R2 documented — they
carry no file on disk, so the rule cannot reach them and they are kept.

---

## 3. `Browsing History` (2,334) and `Cookies (Metadata)` (1,919) — NO RULE, and that is the finding

Measured populated fields:

- History: `browser, profile, url, visit_count, visit_time_utc, is_default_browser` on all 2,334;
  `title` on 1,530; 271 rows already §2c-grouped (`url_count`, `other_urls`).
- Cookies: `browser, profile, host, name, path, created_utc, secure, http_only` on all 1,919.

**Browsing history IS the artifact §1 calls high-priority user activity** — *"browser profile data
(history, cookies, downloads, stored credentials)"* is named verbatim as KEEP. A URL a person visited
is direct user interaction under §1a's own test: if the person had been asleep, the row would not exist.

**DECLINED, recorded as a result, not a gap:** no noise rule on either. The one candidate considered and
rejected was suppressing cookies by `host` against a tracker list — that is a hand-built denylist that
rots (§2b prefers a native signal), and a tracking cookie still proves the site was visited.

`is_default_browser` is constant-per-browser and is a §4C column-pruning candidate, nothing more.

---

## 4. `Process Snapshot` (203) — clean, no rule

Fields: `pid, ppid, image, is_path_verified, ceiling, process_lineage, execution_sources, parent_process`.
Already carries lineage and a path-verification flag, already de-doubled (L-FINDING-4 fix confirmed on
the real host: 203 rows, 203 pids). The Linux kernel-thread rule has no Windows equivalent worth
building at this count. **No rule. Say so and move on (§2b).**

---

## 5. `Log Integrity` (227) and `Event Record` (28) — no rule

`Log Integrity` is the negative-space evidence the survival gate exists to protect (gaps, clears,
rollovers). `Event Record` is already the residual bucket after the typed sub-artifacts took their
share. Neither is noise.

---

## Summary of round three

| Proposal | Artifact | Mechanism | Rows |
|---|---|---|---|
| **R3-D1** | Document Content | DEFECT, fixed `913994c` | 72% vendor payload → measure on W14 |
| **R3-1** | Interactive Sessions | §2c aggregate + §4A/§4B decode | 796 → ~207, nothing removed |
| **R3-2** | Amcache + Shimcache | signer AND vendor root | −815 of 2,065 |
| **R3-3** | Browsing History, Cookies | **DECLINED** — §1 names these as KEEP | 0 |
| **R3-4** | Process Snapshot, Log Integrity, Event Record | **clean, no rule** | 0 |

Total proposed removal: **815 rows**, plus 589 rows of aggregation that removes nothing.
Round three is deliberately small in suppression and large in **intelligence** — which is what §4 asks
for, and what the two big artifacts got in rounds one and two and these never did.

---

## 6. Operator questions, 2026-09-21 — carving vs. deleted files

Raised while reading the W11 exhibit. Both are recorded because the answer to each is a decision,
not a clarification.

### 6.1 "If carving recovers deleted files, why is the name not in the deleted-files module?"

**Because a filename is not in the file.** A name is `$FILE_NAME` metadata in the `$MFT`; a carved
object is a run of bytes matched by signature. A JPEG contains no record of what it was called, so
there is nothing to recover — which is why carved objects are named by byte offset
(`101038_SQLite_database.sqlite`). Carving is also filesystem-blind: it cannot tell a live file from a
deleted one, so a carved hit could not be filed as "deleted" even if it had a name. On W11 the carve
ran the FULL surface, so an unknown share of the 281 objects are live files.

**Permanently deleted files ARE already reported**, and that is what `NTFS $MFT (Deleted)` (856 rows on
W11) is: a shift-deleted or bin-emptied file keeps its `$MFT` record, with name, path, timestamps and
size, until that record is REUSED. Only after reuse is the name gone from the volume entirely.

Two things follow, and both are worth building:

- [!] **R3-5 — DECLINED by the operator, 2026-09-21. USER-DELETED-ONLY stays the default.** The
  proposal was to sweep with `--include-system-deletions`, or to reconsider the default, since the
  module suppresses records under `\Windows`, `\Program Files`, `\Program Files (x86)`, `\ProgramData`
  and `\System Volume Information`. **The operator considered it and kept the default as it stands.**
  Recorded as a decision, not a gap: the flag remains available per-run for the case where a system-tree
  deletion matters, and the footprint already states the trade in terms (*"a payload an intruder staged
  and deleted inside a system tree is NOT reported in this mode"*). Do not re-propose without new
  evidence.
- [x] **R3-6 — APPROVED by the operator 2026-09-21. Correlate carved offsets against deleted `$MFT` cluster runs.** A deleted record whose
  data runs cover the offset an object was carved from NAMES that object. This is the one route by
  which a carved body can regain a filename, and it is the natural extension of W-FINDING-2 item 1
  (hash the addressable deleted content): the same cluster-run read serves both. **The trap is the one
  this repo already documented twice** — a reused record names a different object, so the match must
  be corroborated (run overlap AND plausible size AND a sequence check), and an uncorroborated match
  must stay unnamed rather than be guessed at. Measure how many of the 281 carved objects any deleted
  record actually covers before deciding it earns its complexity.

### 6.2 "Was carving not unallocated free space only?"

**No — full surface, deliberately, and the flag is a no-op on NTFS today.** The W11 footprint states
it verbatim: *"SCOPE: full surface (allocation-aware free-space-only prioritisation is available via
`--carve-free-space-only`)."*

`docs/PLAN-ALLOCATION-MAP-NTFS-EXT4.md` is **NOT STARTED**, and it explicitly REJECTS making
free-space-only the default: restricting to free extents never scans **file slack** (the tail of a live
file's last cluster — allocated by definition, and frequently decisive), volume slack, or
partially-overwritten allocated regions. `AllocationMap` recognises FAT16/FAT32/exFAT only, so on the
laptop's NTFS volume the flag fails open to the full surface regardless.

- [ ] **R3-7 — disclose the no-op.** `--carve-free-space-only` currently accepts the flag and silently
  carves everything on NTFS, ext4 and APFS. The fail-open IS disclosed in the carve scope line, but an
  operator who passes the flag deserves to be told THEIR FLAG did nothing, in those terms.


---

## VERIFIED ON THE REAL HOST — W15, 2026-09-21

Targeted sweep, `--target 'C:\Program Files\Git'`, `crossplatform.contentextraction,windows.artifacts`,
`--lab --content-extraction`, exit 0. A vendor-heavy subtree was chosen deliberately: it is the exact
material the operator found in the report, and it verifies in minutes what a full-volume sweep needed
eleven hours to reach (the W14 full sweep was stopped at 688 of 29,390 content candidates for that
reason — it is OCR-bound, not blocked).

| | W11 (before) | W15 run 1 | W15 run 2 |
|---|---:|---:|---:|
| Document Content rows under a vendor root | **1,019** | 93 | **0** |
| duplicated (path, container) pairs | **286** | **0** | **0** |
| `W-VENDORROOT` stamped | 5,454 (inert) | 425 (live) | 425 (live) |
| Amcache dropped by R3-2 | — | **1,215** | **1,215** |

**Run 1 proved the publish-before-filter fix**: duplicates 286 → 0 and the rule finally bites.
**Run 2 closed the last 93**, which exposed a second defect worth more than the first.

### D-RESCUE-VENDOR — the §2a rescue was being fed the vendor's own copyright notices

After the publish fix, 93 of the 425 stamped rows still shipped. They were **rescued** — 178 Medium PII
hits scored against them. Reading the hits rather than the count (the M-FINDING-2 lesson, applied):

```
entityType   = EMAIL_ADDRESS
matchedValue = kenw@sybase.com
path         = C:\Program Files\Git\mingw64\share\antiword\8859-10.txt
context      = "# Copyright (c) 1999 Unicode, Inc. All Rights reserved."
```

**Every one was an email address in a COPYRIGHT HEADER** inside software Git ships — the Unicode
consortium in antiword's ISO-8859 tables, the Vim maintainers in `vim91/doc`. The PII engine was right
that they are email addresses. They are the vendor's notices, not a suspect's contacts, and they were
resurrecting precisely the bundled documentation the rule exists to remove.

**Fixed by making a vendor-payload stamp non-rescuable**, on CLAUDE.md §1's own wording: targeted
PII/regex/YARA hits count *"inside user files and non-system directories"*. A vendor payload root is
neither, so a hit there is out of scope by definition and cannot save the row describing it.

**The net is NOT weakened where §2a intends it.** A suspect-writable bucket — AppData, temp staging, a
third-party sandbox — still rescues normally, which is the whole reason those are classified rather
than hard-excluded. Both halves are pinned:
`A_scored_finding_does_not_rescue_a_vendor_payload_row` and
`A_scored_finding_still_rescues_a_suspect_writable_row`.

### Still to verify on a full sweep

- **R3-1** (Interactive Sessions) — the EVTX nested-UserData fix landed after W15 and needs an
  event-log sweep to confirm `user_account`, `session_id` and the 796 → ~207 episode merge.
- **R3-2** on Shimcache — Amcache is confirmed at 1,215 dropped; Shimcache's 64 needs a run where the
  hive is read.
- The W11 survival gate (JumpList 877 / LNK 617 / ShellBags 381) — W15 shows **882 / 617 / 384**,
  consistent with eight days of ordinary use and no rule touching them.

---

## R3-6 MEASURED, 2026-09-21 — the answer is 0, and the reason is two defects, not a refuted premise

The operator's condition on R3-6 was *"measure how many of the 281 carved objects any deleted record
actually covers before deciding it's worth the complexity."* Measured over `w11/facts.json` with
`python3`. **Zero.** But the zero says nothing about R3-6, because neither side of the join had data
in it.

| | measured on W11 |
|---|---:|
| Carved objects | 281 |
| Highest carve offset | 160,104,448 — **0.0625% of the 256,060,514,304-byte surface** |
| Deleted records shipped | 856 |
| …carrying any `content_clusters` (the only records that CAN name anything) | **7** |
| Carve offsets covered by one of those 7 cluster runs | **0** |

The 7 runs all begin past 244 MB. The carve stopped at 160 MB. The two sets cannot intersect by
construction — this is not a measurement of whether deleted records name carved bodies.

### Cause 1 — W-CARVE-BUDGET: the carve budget is spent on candidates the module then throws away

`SignatureCarver.CarveRange` charges every hit's length against the 5 GiB budget:

```csharp
if (++count >= maxFiles || (total += len) >= maxTotalBytes) yield break;
```

For a footer-less format `len` is a **guess** — the comment eight lines below says so in terms
(*"a footer-less, structure-less family (GZIP, TIFF, RAR, 7z) has its length guessed as the whole
MaxBytes budget"*). The arithmetic closes exactly:

- 78 GZIP × 50,000,000 cap + 7 × 7-Zip × 200,000,000 cap = **5,300,000,000** — the exact figure the
  footprint discloses as dropped
- plus 100,197,809 bytes actually kept = **5,400,197,809** ≥ the 5,368,709,120 cap

**85 three-byte magic-number false positives consumed 98.1% of the entire carve budget**, the carver
hit `yield break`, and the run ended having seen 0.06% of the volume. Bytes that were never written
to disk were billed to a budget whose only purpose is bounding what gets written.

**And the operator was told nothing.** `CarvingModule` computes `cappedOut` from POST-DROP numbers —
`facts.Count` (281) against `MaxFiles` (50,000) and `carvedBytes` (100 MB written) against
`MaxTotalBytes` (5 GiB) — so both tests were false and the *"RUN STOPPED AT A CAP — the surface past
the last carved offset was NOT scanned; absence of a result beyond it means nothing"* disclosure never
fired. The one sentence that would have revealed this is guarded by a condition that cannot be true
when the bug bites.

This is the fifth instance of this session's theme and the worst of them: not a feature that never
ran, a feature that ran on 0.06% of its input and reported success.

### Cause 2 — the namer pool is destroyed before anything can read it

The footprint discloses **2,297 records stamped `verdict=Drop-but-addressable`** — *"an OS
self-maintenance record whose content is still recoverable — resident in the MFT record, or reachable
through its cluster runs"* — and then `System-noise drop` removes **2,707** rows from that
sub-artifact. The records that carry cluster runs are precisely the ones being removed. **2,304
candidate namers exist at collection; 7 survive into `facts.json`.**

That is W-FINDING-2's *"`Hide` is a synonym for `Drop`"* with a second consequence nobody had costed:
it does not only delete deleted-image evidence, it deletes **R3-6's entire input**.

### What this settles about R3-6's architecture

R3-6 belongs in the **analyzer layer**. `ScanRunner` runs analyzers over the full immutable snapshot
*before* `DropSystemNoise`, so an analyzer sees all 2,304 addressable records and all 281 carved
objects, needs no collector change, no cross-module coupling, and stays OS-agnostic. A scored
correlation would additionally rescue the deleted row on the way out through the Medium+ survival
clause — the same clause W-FINDING-2 item 1 exists to make non-empty.

**R3-6 is NOT declined and NOT refuted. It is blocked on W-CARVE-BUDGET**, and its measurement must be
re-taken on a sweep where carving has actually seen the disk.

---

# ROUND FOUR, 2026-09-21 — the class of noise rounds 1–3 were not built to see

## Why there is a round four

The operator asked a direct question: *"is the filtering of system noise majorly done for each
module, specially the heavy lab ones?"* Measured against the W11 exhibit rather than answered from
impression, and the answer was **no**.

Rounds 1–3 cut **OS churn** — component store, servicing, Appx, vendor roots. They worked: overall
136,881 collected → 52,692 shipped, **61.5% removed**. But:

- `File Activity Timeline` + `NTFS $UsnJrnl` were still **71.8% of the shipped exhibit** (37,801 of 52,692).
- And **76.3% of the 25,741 surviving Timeline rows were still machinery** — just a different class.

| rows | % of Timeline | what it is |
|---:|---:|---|
| 9,076 | 35.3% | Nuitka compiler build output — `module.pandas.core.groupby.grouper.obj/.c/.const` |
| 4,564 | 17.7% | Zoom application state under `AppData\Roaming\Zoom` |
| 2,873 | 11.2% | OEM vendor — Acer CareCenter DebugLog, OEM Preload, `Recovery\OEM`, Norton |
| 2,785 | 10.8% | unpacked driver-installer payload — Brother `license.txt` × 30 languages, Realtek `0x0404.ini`… |

**Every one fails CLAUDE.md §1a's own test and sits inside a user directory**, which is precisely why
a path-shaped round could not see it. If the person had been asleep, would `module.pandas.io.formats
.style_render.c` exist? Yes — a compiler wrote it. The evidentiary facts are *"the suspect built a
Python tool"* and *"the suspect downloaded a printer driver"*: **two acts, rendered as 11,861 rows.**

`docs/NOISE-PROGRAMME-PHASES.md` confirms the gap structurally — its section titled **"Phase W —
Windows (first pass through §1a)"** has `W1` and `W2..W7` unticked. **Windows never had a §1a pass.**
macOS did, and it removed 85.4%.

## R4 rules — all in `noise-rules.json`, no new code

Data, not constants in a collector (§2a: *"where one shared rule file is easier to reason about"*).
**MEASURED by replaying the real W11 exhibit through the real `NoiseClassifier`**, not simulated:

| rule | stamped | signal |
|---|---:|---|
| `win-build-intermediates` (`**/*.build/**`) | **5,485** | build-system output convention |
| `win-oem-preload` (`**/OEM/**`) | **3,131** | manufacturer preload tree |
| `win-zoom-avatar-cache` | **2,761** | hashed avatar cache |
| `win-nuitka-cache` | **1,890** | compiler cache |
| `win-embedded-webview` (`**/EBWebView/**`) | **1,692** | Microsoft's fixed WebView2 profile folder name |
| `win-pycache` (`**/__pycache__/**`) | **176** | PEP 3147, a language convention |
| `win-panther` | **70** | setup/rollback working area |
| `win-nortonlifelock-silent` | **30** | preinstalled suite working files |
| | **15,235** | of which **14,839** are Timeline |

**`File Activity Timeline`: 25,741 → 10,902 (−57.6%).** Every rule non-zero on a real sweep, so the
release gate holds.

### The trap this round nearly walked into, recorded because it nearly shipped

**A blanket `Zoom` rule would have deleted a chat store.** `AppData\Roaming\Zoom\data` holds 4,564
rows — but 2,759 are `ConfAvatar\conf_avatar_<md5>_2` and 1,656 are `EBWebView` browser internals,
while the remaining 149 include **`zoomus.enc.db`** (the chat and contact store CLAUDE.md §1 names
as KEEP) and **three `@xmpp.zoom.us` account directories** that identify the user's Zoom accounts.
The rules are scoped to the two machinery subtrees and the chat store is asserted on the keep side
of `TimelineRound4NoiseTests`.

Same discipline on the build tree: `.build` is matched, **`.dist` is not** — that is the
distributable the suspect actually produced, and it sits right beside the scratch.

### DECLINED — the unpacked installer payload (2,785 rows)

Not ruled on, and not aggregated either. `W-BULKCREATE` records the operator's explicit call that
**under a user content root each file's own MACB timestamps ARE the evidence**, so burst collapse is
barred there. No suppression rule was found that keys on anything better than "this folder looks like
an unpacked installer", which is a heuristic, not a native signal (§2b). **Recorded as a decision.**

## U1 / `W-USN-ACL` — `$UsnJrnl`, and a wider rule the data refused

The operator observed that `$UsnJrnl` is mostly pathless and asked what the point of the module is
without paths. Two corrections, both measured:

1. **The pathless rows are not anonymous.** All **10,565** carry a `file_name`, a change type,
   timestamps and an MFT entry. *"`invoice.xlsx` was deleted at 14:32"* is evidence without a folder.
2. **The paths cannot be recovered, and this was already tried.** `afae127` (this session) resolves
   USN parents against deleted directories by incarnation. W18 real-host result: **0** rows gained a
   path, **1,005** chains refused because the slot now holds a different object. Pushing harder means
   accepting those refusals — the defect class that once put 387 Windows Update files inside
   ForenSight's own deployment folder. **Chasing paths here fabricates them.**

Content hashing (W-FINDING-2) does not apply: a USN record is a journal entry, not a file — there is
no content to hash and the file usually no longer exists.

### The wider rule the measurement killed

The obvious move was to drop every *addressable* pathless row (7,299 of them). **Measured: 3,136 of
the 3,137 non-`SecurityChange` addressable pathless rows belong to an object the journal records
being DELETED elsewhere.** Those rows are the earlier chapters of a deletion story whose delete row
the operator's own spare-deletes decision protects. Dropping them would keep *"file X was deleted"*
and discard *"file X was created and written at 02:14"*. **DECLINED on measured evidence.**

### What shipped

**`W-USN-ACL`: pathless AND `SecurityChange` is the only reason bit AND the object is never deleted
or renamed anywhere in the journal → dropped. 4,162 candidates, 663 spared, net 3,499 (29% of the
artifact).** An installer stamping ACLs in bulk; no human hand-edits permissions on 3,499 files.

**It narrows `docs/ANALYSIS-WINDOWS-NOISE.md` §3**, which listed `SecurityChange` among the reasons a
pathless row must never be dropped for. The narrowing is an **ordering argument, not a judgement**:
USN records are appended in USN order and the journal is trimmed from the OLDEST end, so if an ACL
stamp on X survives, any LATER delete of X survives too — nothing between them can be selectively
removed. The case §3 protects therefore always presents with its delete record present, and clause 3
keeps it. Pinned by `A_pathless_security_only_operation_is_now_W_usn_acl_territory`.

## Round four, combined

| | before | after | |
|---|---:|---:|---|
| File Activity Timeline | 25,741 | **10,902** | −57.6% |
| NTFS `$UsnJrnl` | 12,060 | **8,561** | −29.0% |
| whole exhibit | 52,692 | **~33,958** | −35.6% |
| the two heavy lab artifacts as a share of the exhibit | 71.8% | **57.3%** | |

**NOT YET HOST-VERIFIED.** Every number above is a replay of the W11 exhibit through the real rules,
which is stronger than a projection but is not a sweep. The Real-Host Verification Gate still applies.

---

## ROUND FOUR — VERIFIED ON THE REAL HOST, W20, 2026-09-21, 3.5 minutes, exit 0

`windows.artifacts,windows.artifacts.lab`, elevated, `--lab`. **33,604 facts.**

### File Activity Timeline — the projection held

| | W11 | W20 |
|---|---:|---:|
| collected | 80,105 | 79,800 |
| dropped as noise | 54,364 | **68,877** |
| **shipped** | **25,741** | **10,923** |

**−57.6%, against a replay projection of 10,902 — 21 rows apart** on a host that has had eight days
of ordinary use. The collected totals (80,105 vs 79,800) confirm the two runs are comparable.

### Every R4 bucket is gone, and what remains is explained

| bucket | rows left | |
|---|---:|---|
| `*.build` tree | **0** | |
| Nuitka cache | **0** | |
| OEM tree | **0** | |
| `Windows\Panther` | **0** | |
| `__pycache__` | 12 | the container DIRECTORY records — `**/__pycache__/**` needs a child, so the folder's own record is not matched. Its existence and MACB times are one row, not noise. |
| `EBWebView` / `ConfAvatar` / Norton | 7 / 19 / 1 | same, plus §2a rescues below |

**256 of the 10,923 shipped Timeline rows carry a noise stamp and were KEPT — and all 256 have an
analyzer finding on the same path.** That is CLAUDE.md §2a's Medium+ floor working exactly as
designed, not a leak. The footprint's own count is 281 rescues across all artifacts.

### The keep side, checked by name

| | rows |
|---|---:|
| `.dist` tree — the distributable the suspect PRODUCED | **1,566** |
| Zoom chat store (`zoomus*.enc.db`) | **4** |
| `Pictures` | 1,491 |
| `Downloads` | 4,686 |
| `Desktop` (incl. the `vivo phone` backup) | 433 |
| `Documents` | 173 |

The Timeline now reads as what a person did: Downloads 4,681 · AppData 3,688 · Pictures 1,490 ·
Desktop 430 · Documents 169.

### SURVIVAL GATE — PASSED, identical to W18

JumpList **882**, LNK **617**, ShellBags **384**. Byte-for-byte the same as the pre-R4 sweep.

### W-USN-ACL fired — 2,736

Non-zero on a real sweep, so the release gate holds. The other five rules on this artifact also fired:
`W-SIDECAR` 34,840 · `W-NCI` 4,721 · `W-PATHLESS-ATTR` 4,597 · `W-VENDORROOT` 1,689 · `W-APPXPKG` 432.

**`$UsnJrnl` is NOT comparable across the two sweeps and must not be reported as a regression.**
W20 collected 22,948 journal operations against W11's 13,753 — the journal grew with eight days of
use plus this session's own pushes and scans. The rule's count is the measurement that matters here,
not the shipped total.

### W-FINDING-5 verified in the same session, W19

Firefox `cache2`, previously unparsed: **0 → 144 rows** (143 sites + summary), **10,000 of 10,000
entries parsed with ZERO unreadable**. youtube.com 1,518 entries / 1,768 fetches, bing.com 851,
mail.google.com 333. The profile holds 19,499 entries / 1.06 GB; the walk stops at the 10,000 cap and
says so.

**The gate earned its keep twice this session.** The first deployed cache2 build returned **0 rows**:
the Windows cache sits under `AppData\Local` while `places.sqlite` is under `AppData\Roaming`, and
the derivation counted four `..` where its own comment named five hops. Zero rows is
indistinguishable from "this profile has no cache". Fixed by naming the ancestor instead of counting.

---

# RECALL TRACK — VERIFIED ON THE REAL HOST, 2026-09-21/22

## W-CARVE-BUDGET — fixed, and the scale of the old bug is now visible (W23)

| | W11 (before) | W23 (after) |
|---|---:|---:|
| objects carved | 281 | **42,416** |
| surface swept | 0.0625% | **3.16%** (8,092,292,720 of 256,060,514,304 B) |
| disclosure | **none — the cap test was false** | *"THE SCAN DID NOT REACH THE END OF THE SURFACE"* |

**The number that shows how bad the old accounting was: 7,584 unvalidated carves totalling
397,920,000,000 bytes were dropped before a byte was written.** Under the old rule those 398 GB were
billed against a 5 GiB budget — a **74× overrun by candidates that are never written**. That is why
the carve died at 0.06%.

**Residual found and fixed during this verification:** the run stopped on the CARVER's internal 5 GiB
budget while the module's `cappedOut` test — computed from bytes actually WRITTEN — was still false,
so *"RUN STOPPED AT A CAP"* did not print. The new unconditional SURFACE SWEPT line covered it, which
is exactly why it was made unconditional, but the two disclosures disagreed. The module now tracks
the same quantity the carver bills (`budgetedBytes`).

**A real operational finding: on a used 256 GB Windows volume the carve exhausts its 5 GiB budget at
~3% of the surface**, because the volume is dense with browser-cache PNG/JPEG fragments. Full-surface
carving is not reachable with the current caps — and now the operator is TOLD instead of being shown
a silent partial result.

## R3-6 — the gate measurement, finally answerable (W24, 8.9 min)

42,430 carved objects × 30,208 deleted records carrying cluster runs (30,484 extents). Cluster size
**4,096, derived unanimously from 30,199 records** — never assumed.

| | |
|---|---:|
| **names recovered** | **217** |
| refused — several records claim the offset | 34 |
| refused — offset is not a run's first byte | 139 |
| refused — carved length exceeds what the record allocated | 80 |

The refusal machinery is doing more work than the naming: **253 refusals against 217 names.**

**BUT THE HONEST READING, and it is not the flattering one: 198 of the 217 names are ForenSight's OWN
previously-carved output** — `1a0000_JPEG_image.jpg` and siblings, from earlier runs' `carved/`
folders that were later deleted. That is harness contamination, not evidence.

**Only 19 are genuine deleted files**, and they are Office/browser web assets
(`officebrowserfeedback.min.css`, `augloop-photos-edit.js`, `tagcloud.js`). Worse, several share an
identical carved size — `Winter.jpg`, `Graffiti.jpg` and `oteljs.js` all at 36,011 bytes — which is
implausible for three unrelated objects and suggests the corroboration still admits some wrong
matches.

**VERDICT: R3-6 works mechanically and refuses correctly, but its real-world value is NOT
demonstrated on this host.** The measurement the operator asked for before deciding it earns its
complexity is now answered, and the answer is *marginal and contaminated*. Keep it (it costs nothing
at scan time and the refusals are honest), but do not claim it recovers evidence until a clean host —
one ForenSight has not carved onto before — says so. **The equal-size cluster is an open defect.**

## W-FINDING-2 content hashing — verified (W22)

**655** records hashed from resident `$DATA` at no extra I/O; **6,706 read back off the platter
through their cluster runs**. Not hashed: 2,012 with no recoverable content, 10 with a sparse hole,
7 over the 64 MB cap, and **0 whose clusters could not be read**. So **7,361 deleted records now carry
a real full-content digest** where the artifact previously had no hash field at all.

## R3-9 OCR screening — verified on Windows (W22)

`Desktop\vivo phone`, 358 images, 2.8 GB: **3.3 minutes, 0.63 s/image**, **137 screened out** at
2000px and never OCR'd at full resolution. The same tree at the previously measured ~80 s/image would
have taken about **8 hours**.

## Firefox cache2 cost in Live Triage — measured per entry (W21)

Isolated on the host with the exact access pattern the reader uses: **0.29 ms per entry warm**. The
cold figure, derived from the W19 pair (18 s with the path broken → 90 s reading 10,000 entries), is
**~7.2 ms per entry** — 25× the warm cost, and cold is the on-scene case.

| | Live (2,000) | Lab (10,000) |
|---|---:|---:|
| warm | 0.6 s | 2.9 s |
| cold | **~14 s** | ~72 s |
| sites found | 91 | 143 |
