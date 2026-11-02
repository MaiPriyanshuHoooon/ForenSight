# Gateway #28 (APPROVED 2026-11-03, Option B): deleted-row recovery for non-browser SQLite stores

> **Status: APPROVED by the operator 2026-11-03 — Option B as written** (Lab-only carving over the in-scope stores; Live "Deletion Indicators" layer; separate "(Recovered)" sub-artifacts; Android deferred to its own amendment).
>
> **What this amends.** It takes the engine approved for browsers in `browser-artifacts.md` §5 #8
> (`common/SqliteDeletedRecords.cs`, Lab Mode only) and proposes running it over SQLite stores that other gateways already read:
>
> | Part | Stores | Amends |
> |---|---|---|
> | A. iPhone backup | `sms.db`, `CallHistory.storedata`, `AddressBook.sqlitedb`, iOS Safari `History.db`, `Accounts3.sqlite`, `interactionC.db`, `NoteStore.sqlite`, `Photos.sqlite`, and WhatsApp `ChatStorage.sqlite` (Phase 4, not built yet) | Gateway #27 `ios-phone-triage.md` |
> | B. macOS | `knowledgeC.db`, `QuarantineEventsV2`, user and system `TCC.db`, Gatekeeper `SystemPolicy` | Gateway #15 `filesystem-system-artifacts.md` |
> | B. macOS | QuickLook `index.sqlite` | Gateway #11 `deleted-file-recovery-quicklook-thumbnails.md` |
> | B. Linux | `wtmpdb`, `lastlog2`, `rpmdb.sqlite` | Gateway #15 |
> | B. Linux | podman `db.sql` | Gateway #21 `linux-container-artifacts.md` |
> | B. All OSes | Bitcoin Core SQLite `wallet.dat` (`common/WalletFileParser`) | `file-category.md` |
>
> The browser gateway's decisions cover only browser history. Recovered rows from these stores would be new sub-artifacts in other modules, so this is written as its own review rather than as an edit to each parent gateway.
>
> **Windows.** No SQLite store outside the browsers is read on Windows today. Windows Timeline (`ActivitiesCache.db`) is not collected; adding it is a new artifact family that needs its own gateway.

## 0. Measured first (2026-11-03)

These numbers come from local probes that are never committed: `tests/ForenSight.Tests/Functional/ZzRecoveryProbe.cs` and `ZzMacRecoveryProbe.cs`, both listed in `.git/info/exclude`.

Method:
- `SqliteDeletedRecords.Scan` was run read-only on scratch copies, with the default 2,000-record cap and again with a 1,000,000-record cap. Both runs gave identical results.
- Every scan ran before any SQLite connection opened the copy.
- All figures below are counts. No message text, number, name or other content was printed.

### 0.1 iPhone, kept backup `ios_test2`

The backup is encrypted. Each database was decrypted with `IosBackup.Extract` without `applyWal`, so the probe read the main file exactly as backed up. Scratch was `/Volumes/exFAT/forensight-phone-runs/zz-recovery/` and was deleted afterwards.

| Database | Bytes | Page size | Pages | Freelist pages | Table-leaf pages | Free bytes inside leaf pages (non-zero) | Freeblocks (non-zero bytes) | Candidates from `Scan` | Candidates whose column count matches a single live table |
|---|---|---|---|---|---|---|---|---|---|
| `sms.db` | 7,966,720 | 4096 | 1,945 | **0** | 1,143 | 1,012,003 (55) | 8 (0) | 5, all page-gap | 0 |
| `CallHistory.storedata` | 1,429,504 | 4096 | 349 | **0** | 147 | 37,663 (117) | 0 | 2, all page-gap | 0 |
| `AddressBook.sqlitedb` | 12,775,424 | 4096 | 3,119 | **0** | 122 | 131,631 (24) | 6 (0) | 3, all page-gap | 0 |
| iOS Safari `History.db` | 364,544 | 4096 | 89 | **0** | 45 | 34,983 (108) | 1 (0) | 1, page-gap | 1 (`history_items`) |
| `Accounts3.sqlite` | 262,144 | 4096 | 64 | **0** | 37 | 62,884 (22) | 1 (0) | 1, page-gap | 0 |
| `interactionC.db` | 46,882,816 | 4096 | 11,446 | **0** | 4,668 | 506,740 (13) | 2 (0) | 1, page-gap | 0 |
| `NoteStore.sqlite` | 2,240,512 | 4096 | 547 | **0** | 281 | 163,259 (114) | 3 (0) | 3, all page-gap | 0 |
| `Photos.sqlite` | 303,517,696 | 4096 | 74,101 | **0** | 44,388 | 14,012,649 (268) | 30 (0) | 25, all page-gap | 5 (none in `ZASSET`) |
| WhatsApp `ChatStorage.sqlite` | 313,176,064 | 4096 | 76,459 | **0** | 44,661 | 12,312,181 (8) | 4 (0) | 2, both page-gap | 1 (`ZWAPROFILEPICTUREITEM`) |

Across all nine databases:
- **0 freelist pages.**
- **0 non-zero freeblock bytes.**
- 99.99% of the free bytes inside pages are zero.
- **43 candidates, none of them with a known rowid.** Not one matches a message, call, note, photo-asset or WhatsApp-message table.
- The whole scan took about 0.7 s for the nine databases. The two largest took 407 ms and 199 ms.

Other findings from the same run:
- **WAL.** No `-wal` companion is in the backup for any of the nine databases (`Manifest.db` lists none), and every one of them is in WAL mode (header bytes 18/19 = 2). This matches Elcomsoft's note that the WAL is merged when a backup starts. On iPhone backups, therefore, a pending WAL is never the source of recovered rows. The one source left is the main file's free space.
- **Why the free space is empty.** The free space has been zeroed, and the freelists reclaimed:
  - Seven of the nine databases have `auto_vacuum` on.
  - Apple's own SQLite on this Mac answers `PRAGMA secure_delete` = **2 (FAST)**. FAST overwrites a deleted cell's bytes whenever the page is written anyway.
  - Inference: the iPhone uses the same Apple SQLite build. This was not verified on the phone; the measured zeroed freeblocks are consistent with it.
- **Ordering trap, found by the probe itself.** In a first run the probe opened a schema connection (`IosBackup.OpenReadOnly`) before scanning. A read-only open of a WAL-mode database left a `-wal` beside the scratch copy, and the scan then reported "WAL present".
  - So recovery must scan before any connection opens the copy, and before `Extract(applyWal: true)` checkpoints.
  - This matters for the disclosure even when the log is empty.
- **Deletion evidence that needs no carving.** Two measurable signals turned out to carry far more than free space:
  - **Recently Deleted and sync tombstone tables in `sms.db`:**
    - `recoverable_message_part`, `chat_recoverable_message_join`, `deleted_messages`, `unsynced_removed_recoverable_messages`, `sync_deleted_chats` and `sync_deleted_attachments`: 0 rows each.
    - `sync_deleted_messages`: **24 rows**. These are tombstones for deleted messages, awaiting iCloud sync.
    - On iOS 16 and later, "Recently Deleted" keeps message parts in live tables for 30 days. These are live rows, read with plain SQL.
  - **Key-range gaps.** These count keys missing between the lowest and highest live primary key. They are upper bounds, not deletion counts (see §3.4).

    | Table | Live rows | Keys missing inside range | Gap runs | Keys below the lowest live one |
    |---|---|---|---|---|
    | `sms.db` `message` | 1,340 | 107 | 90 | 5,584 |
    | `sms.db` `chat` | 975 | 18 | 17 | 1 |
    | `sms.db` `handle` | 980 | 21 | 16 | 1 |
    | `ZCALLRECORD` | 2,009 | 5,358 | 8 | 215 |
    | `ABPerson` | 362 | 1 | 1 | 0 |
    | iOS Safari `history_visits` | 637 | 0 | 0 | 130,457 |
    | iOS Safari `history_items` | 242 | 67 | 3 | 56,355 |
    | `ZINTERACTIONS` | 49,549 | 20,769 | 1,915 | 216,452 |
    | Notes `ZICCLOUDSYNCINGOBJECT` | 198 | 99 | 36 | 0 |
    | Photos `ZASSET` | 4,980 | 5,281 | 1,276 | 1 |
    | WhatsApp `ZWAMESSAGE` | 358,913 | 70,757 | 21,941 | 0 |
    | WhatsApp `ZWACHATSESSION` | 765 | 300 | 153 | 0 |
    | WhatsApp `ZWAMEDIAITEM` | 321,611 | 60,045 | 19,024 | 0 |

### 0.2 This Mac, unelevated, with the shell's existing access

Method:
- Each store's main file plus any `-wal`, `-shm` and `-journal` was copied read-only with `UnlockedFileReader` to `/Volumes/exFAT/forensight-phone-runs/zz-mac-recovery/` (deleted afterwards). The scan ran on that copy.
- WAL handling was checked by counting rows two ways: through the production `BrowserSqliteAcquisition.OpenAsync`, and from a copy of the main file alone.

| Store | Pages | Freelist pages | Mode | WAL | Candidates | Matched to a single live table | Rows the acquisition captured from the pending WAL |
|---|---|---|---|---|---|---|---|
| `knowledgeC.db` | 11,982 | 2 (1 non-zero leaf) | WAL, auto-vacuum | 1,779,872 B, 78 frames, 1 salt generation | **1,489**: 919 WAL (rowid known), 570 page-gap; 1 overflow cell skipped | 1,164 unique, 74 ambiguous, 251 none. `ZOBJECT` = 257, of which 242 rowid-known and **all 242 still live** (the WAL's current versions, not deletions). The rest are `Z_PRIMARYKEY`, `ZSTRUCTUREDMETADATA` and other Core Data bookkeeping. | **17** (11,761 rows with the WAL, 11,744 without). WAL handling confirmed. |
| `QuarantineEventsV2` | 80 | 0 | rollback | none | 12, page-gap | 2 to `LSQuarantineEvent` | n/a (no WAL) |
| System `TCC.db` | 34 | 0 | rollback | none | 3, page-gap | 0 to `access` | n/a (no WAL) |

Key-range gaps on the Mac:
- `ZOBJECT`: 260,494 keys missing in 102 runs. This is knowledgeC's own retention pruning.
- `LSQuarantineEvent`: 552 missing in 98 runs.
- TCC `access`: 83 missing in 25 runs.

**Not measured, stated plainly:**

| Store | Why not measured |
|---|---|
| User `TCC.db` | The directory is hidden from this shell by TCC. Needs Full Disk Access. |
| QuickLook `index.sqlite` | "Operation not permitted" (TCC). |
| `SystemPolicy` | Root 0600. Needs sudo. |
| Linux `wtmpdb`, `lastlog2`, `rpmdb.sqlite`, podman `db.sql` | Wrong host. Needs the Linux VM, elevated. |
| Bitcoin Core `wallet.dat` | Not present on this Mac. |

## 1. Industry standard

| Tool | Deleted SQLite records from iOS | Note |
|---|---|---|
| **Magnet OUTRIDER 4.0+** (closest analog, most weight) | Logical scans of decrypted and encrypted backups for iMessage, SMS, MMS, contacts, calls, browser history and third-party apps, "in minutes". **Magnet's 4.0 announcement does not mention deleted-record recovery or carving.** For computers (see `browser-artifacts.md` §3), OUTRIDER flags and AXIOM reconstructs. | On-scene triage does not carve. Our Live tier should not either. |
| **Magnet AXIOM** | Recovers deleted records from WAL and unallocated SQLite space and reports them as carved, separately from parsed rows. We could not confirm the exact column names from vendor documentation in this pass. | Lab-tier reference: recovered rows are kept apart from parsed rows. |
| **Cellebrite Physical Analyzer** | SQLite carving with a "deleted" state on recovered records. Practitioner reports name overflow chains of deleted records as a common limit. Vendor documentation not confirmed in this pass. | Recovered rows are labelled, never merged silently. |
| **Oxygen Forensic Detective** | SQLite viewer with recovery from free space and WAL. Vendor documentation not confirmed in this pass. | Same pattern. |
| **Elcomsoft** | States that since iOS 12 deleted records are cleared "almost immediately". Vacuuming makes deletion permanent. WAL files are merged when a backup starts, and low-level WAL analysis is "only practically usable for media files metadata". | **Our measurement agrees exactly.** |
| **Belkasoft** | Says recovering deleted `sms.db` content "requires a Full File System Extraction". Recommends **ROWID-gap analysis (a LAG query)** to show where messages were deleted, and recovering the content from other sources (Biome, KnowledgeC). Notes iOS 16 "Recently Deleted" keeps rows in `sms.db` for 30 days. | The two cheap signals (§0.1) come from here. |

**Cross-reference conclusion.** The tier-one consensus matches what we measured: carving free space in a **logical iPhone backup** yields close to nothing on modern iOS. Real recovery of deleted iOS rows needs a full file system extraction (GrayKey and checkm8 class, out of scope per Gateway #27 §2). What the field does extract from a backup is **deletion evidence**: Recently Deleted rows, sync tombstones and key gaps.

## 2. Open-source baseline

| Project | Licence | Use |
|---|---|---|
| FQLite (pawlaszczyk) | Apache-2.0 on GitHub today. A 2021 announcement said MPL-2.0 / GPL-3.0; check the LICENSE file at the pinned commit before borrowing anything. | Reference for freeblock and freelist recovery, and dropped-table recovery. Port ideas only. Never link it, and copy nothing unless the pinned licence is Apache-2.0. |
| bring2lite | CC-BY-NC (per the fork) | **Non-commercial: do not use** beyond reading the paper. ForenSight is proprietary. |
| sqlparse / Undark-style carvers (DeGrazia et al.) | Varies; not confirmed in this pass | Algorithm reference only (freeblock header loss, serial-type resync). |
| iLEAPP | MIT | Table meanings for `sms.db` Recently Deleted (`recoverable_message_part`, `chat_recoverable_message_join`), `sync_deleted_*`, and the WhatsApp `ZWAMESSAGE` fields. Port the logic. |

Our engine already does the mechanical decode:
- journal, WAL and freelist page images (rowid known);
- freeblock and page-gap resync (rowid inferred);
- bounds-checked parsing, with overflow cells skipped and counted.

No third-party code is needed.

## 3. What is honestly recoverable

1. **Freelist leaf pages and journal/WAL images.** The cell pointers are intact, so rowid and columns are exact. The table is not known: a free page has lost its b-tree parent. **Attribution must come from column shape** (count plus serial types) matched to the live schema, then a plausibility check on one or two typed fields (a Core Data date in range, a GUID-shaped text). Payloads longer than one page spill to overflow pages, which are freed and reused independently. Those cells are skipped and counted, never guessed. Note bodies (gzip protobuf in `ZICNOTEDATA`) and long messages are mostly in this class.
2. **Freeblocks.** The first 4 bytes of the freed cell are overwritten by the freeblock header. That destroys the payload length and rowid varints, and often the first header byte. Records are resynced from the serial-type header: `RowIdKnown = false`. They are deduplicated on content, and every one is labelled inferred.
3. **Page gaps** (between the cell-pointer array and the content area) are the same as freeblocks: inferred.
4. **Key-range gaps** prove that a key was assigned and is no longer present. They do not prove that a person deleted it. Causes we know of:
   - per-row deletion by the user;
   - "Keep Messages: 30 days / 1 year" auto-expiry, which is a user setting but executed by a daemon;
   - iCloud Messages offload;
   - Core Data and CoreDuet retention pruning (`interactionC.db`, `knowledgeC.db`, whose gaps are dominated by this);
   - Photos sync and resource churn;
   - WhatsApp's own pruning of system messages and media items;
   - rolled-back inserts.

   So a gap is reported as **"N keys absent between X and Y"**, never as "N messages deleted". It is emitted only for act tables where daemon pruning is not the dominant cause (§5).
5. **Recently Deleted and tombstone tables** are live rows: certain, not carved. Each tombstone carries only a GUID or record ID; it is a deletion record whose content may survive elsewhere (WhatsApp, `interactionC`, Biome).

### 3.1 False-positive risk and labelling

Our measurement is the warning: all 43 iPhone candidates and 251 of the 1,489 knowledgeC candidates match no table at all. Page-gap resync over near-zero bytes produces junk that looks like records.

Rules:
- **No column-shape match, no fact.** A candidate becomes a fact only when it matches one target table's shape **and** passes that table's typed plausibility check. The per-table matcher follows the pattern of Safari's `LooksLikeSafariHistoryVisitRow`.
- Everything else is counted in the disclosure only (`candidates_unattributed`).
- Every recovered fact carries:

  | Field | Value |
  |---|---|
  | `recovery_state` | `recovered — unverified` |
  | `recovered_from` | `freelist`, `journal`, `wal`, `freeblock-resync` or `page-gap-resync` |
  | `source_page_number` | the page the record came from |
  | `rowid` | the known one, or `INFERRED` / `unknown` with the same wording as the browser rows |
  | `attributed_table` | the live table the shape matched |
  | `attribution_basis` | which column shape and typed checks matched |

### 3.2 Relation to live rows (dedupe)

- **Rowid known** (freelist, journal, WAL): look up the same table and rowid among live rows, using `QueryByKeys` (already in the engine).
  - Same content: an older copy of a live row. Suppressed and counted as `still_live`. This is what all 242 knowledgeC `ZOBJECT` WAL cells were.
  - Different content: emitted as **"earlier version of a live row"**, with the live row's key in `live_row_key`. This covers edits, and unsends before iOS 16 kept their own history.
  - Absent: a deletion candidate.
- **Rowid inferred**: deduplicate on each table's natural unique key, never the rowid.

  | Store | Natural key used for dedupe |
  |---|---|
  | `sms.db` | `message.guid` |
  | WhatsApp | `ZWAMESSAGE.ZSTANZAID` |
  | `CallHistory` | `ZCALLRECORD.ZUNIQUE_ID` |
  | Notes | `ZIDENTIFIER` |
  | Photos | `ZASSET.ZUUID` |
  | knowledgeC | `ZOBJECT.ZUUID` |
  | Quarantine | `LSQuarantineEventIdentifier` |
  | TCC | (`service`, `client`, `auth_value`) |
  | wtmpdb | (`Login`, `TTY`, `User`) |

- A recovered message whose GUID matches a `sync_deleted_messages` tombstone is marked **"deletion corroborated by tombstone"**. Two independent signals are worth stating as such.
- Counterparts are resolved through the live `handle` table only when the recovered `handle_id` still exists. Otherwise the field says "handle not recovered".

## 4. Options

| | **A. Messages + WhatsApp only (iPhone)** | **B. Every in-scope store, both families, carving in Lab; live deletion indicators (Recommended)** | C. B plus Android later |
|---|---|---|---|
| Stores | `sms.db`, `ChatStorage.sqlite` | The IN rows of §5: 7 iPhone stores, 3 macOS, 3 Linux | B, plus Android `mmssms.db`, `calllog.db`, `contacts2.db` and WhatsApp `msgstore.db` (Gateway #26) |
| Live tier | none | **Deletion Indicators**: Recently Deleted rows and tombstones, plus key-gap counts for act tables. Plain SQL on the already-opened connection, a few ms per store. | same |
| Lab tier | carve 2 stores | carve every IN store; per-table shape matchers | same |
| Measured yield today | 0 attributable candidates | iPhone: 0 carved rows + 24 tombstones + gap evidence on 7 act tables; Mac: 2 attributable Quarantine candidates, knowledgeC WAL versions all live | Android unmeasured. Android databases are often not vacuumed, so the yield is likely higher; its own measurement is needed. |
| Speed | under 0.3 s | iPhone about 0.7 s total; knowledgeC 0.6 s; others under 20 ms | + Android |
| Footprint | none on the phone (scratch only) | iPhone: none. Laptop: one extra read-only pass over the target file and its `-wal` (atime caveat as already disclosed for browsers). No writes. | Android: the pull is already Gateway #26's footprint |
| Kernel/user | user-space file read | user-space file read | same |
| Verdict | Too narrow, and its only measured yield is zero | **Recommended** | Defer: Android gets its own measured amendment under Gateway #26 |

**Why B rather than "carve only where it yields".**
- On this phone, carving finds nothing. Another phone, or a future full-filesystem source, may differ, and the carving is cheap.
- The disclosure ("free space examined, zeroed, 0 freelist pages") is itself a finding the report must carry: it is the "secure delete" tell the browser disclosure already prints.
- The live indicators carry the real triage value, and they need no carving at all.

## 5. Per-store decision (§1a: does a recovered row record a person's act?)

| Store | Recovered row means | In/out | Matcher table | Live indicator |
|---|---|---|---|---|
| `sms.db` | a message sent or received, then deleted | **IN** | `message` (+ `attachment`) | Recently Deleted rows, `sync_deleted_messages` count, `message` key gaps |
| WhatsApp `ChatStorage.sqlite` | a deleted chat message | **IN** (built with Phase 4) | `ZWAMESSAGE`, `ZWACHATSESSION` | `ZWAMESSAGE` gaps. Revoked "deleted for everyone" messages stay as live rows: a flag on the main artifact. |
| `CallHistory.storedata` | a deleted call record | **IN** | `ZCALLRECORD` | key gaps (runs reported, because a bulk "Clear" makes a long run) |
| `NoteStore.sqlite` | a deleted note's title, folder and dates (the body is usually an overflow chain, so lost) | **IN** | `ZICCLOUDSYNCINGOBJECT` (note entity only) | already parsed: `ZMARKEDFORDELETION` / Recently Deleted folder |
| `AddressBook.sqlitedb` | a deleted contact | **IN** (low yield: 1 key gap) | `ABPerson`, `ABMultiValue` | key gaps |
| `Photos.sqlite` | a permanently deleted photo's name, time and GPS | **IN, `ZASSET` only.** The other 87 tables are analysis and sync machinery. | `ZASSET` | none. Gaps are dominated by sync and resource churn; the trashed state is already parsed. |
| iOS Safari `History.db` | a deleted visit | **IN** | reuse the Safari visit matcher | none |
| `interactionC.db` | a deleted "contacted X via app Y" record | **IN, Lab only.** Gaps are mostly CoreDuet retention pruning, but a recovered row still describes a person's act (§1a exception: the daemon wrote it, the act was the user's). | `ZINTERACTIONS` | **no gap indicator** (pruning) |
| `Accounts3.sqlite` | account configuration | **OUT** | — | — |
| `knowledgeC.db` (macOS) | deleted app-usage or focus intervals | **IN.** Pruning removes the row; the row is a user act. | `ZOBJECT` | **no gap indicator** (retention) |
| `QuarantineEventsV2` | a download record the user or a cleaner removed: classic anti-forensics | **IN** | `LSQuarantineEvent` | key gaps |
| `TCC.db` (user, system) | a revoked or reset privacy grant (`tccutil reset`, malware cleanup) | **IN, low** | `access` | key gaps |
| `SystemPolicy` | Gatekeeper policy rows | **OUT** (machinery) | — | — |
| QuickLook `index.sqlite` | cache eviction | **OUT.** Thumbnail eviction is machinery; Gateway #11 already proves deletion from live rows whose source file is gone. | — | — |
| `wtmpdb` (Linux) | a login record someone deleted: log wiping, highest value | **IN** | `wtmp` | key gaps |
| `lastlog2` | earlier versions of a user's last-login row | **IN, low** | `Lastlog2` | — |
| `rpmdb.sqlite` | rows rpm deletes and reinserts on every upgrade | **OUT** (machinery; removals are already in the package history) | — | — |
| podman `db.sql` | a removed container: attacker cleanup | **IN** | container config table | — |
| Bitcoin Core `wallet.dat` | key and metadata records | **OUT.** No act rows, and the parser deliberately reads only bounded metadata. | — | — |

## 6. Live vs Lab

- **Carving: Lab only**, unchanged from `browser-artifacts.md` §5 #8. OUTRIDER does not carve on scene, and the measured yield does not justify spending on-scene time.
- **Deletion Indicators: Live.** These are a few `COUNT(*)` and `LAG()` queries on a connection that is already open, plus Recently Deleted rows. Recently Deleted messages are certain content, so in Live they are parsed into `Messages` with `deleted_state = "recently deleted (restorable for 30 days)"`.

## 7. Report presentation

- **Carved rows** go in separate sub-artifacts named `<Artifact> (Recovered)`, after the existing `Deleted History (Recovered)`:
  - `Messages (Recovered)`
  - `Call Log (Recovered)`
  - `WhatsApp Messages (Recovered)`
  - `Notes (Recovered)`
  - `Contacts (Recovered)`
  - `Photos (Recovered)`
  - `Contact Interactions (Recovered)`
  - `App Usage (Recovered)`
  - `Downloads Quarantine (Recovered)`
  - `Privacy Grants (Recovered)`
  - `Logons (Recovered)`
  - `Containers (Recovered)`

  They are uncertain by construction and must never mix into a table of certain rows.
- **Certain deleted-state rows** are a flag on the main artifact. These are Recently Deleted messages, WhatsApp revoked messages and trashed photos, already done for Photos and Notes.
- **One `Recoverability Disclosure` fact per store**, reusing `BuildMeasuredDisclosureFields`, plus:
  - `freelist_pages`;
  - `free_bytes_nonzero` (the zeroing tell);
  - `candidates_unattributed`;
  - `still_live`;
  - tombstone and key-gap counts with the §3 wording.

  This fact is emitted even when nothing is recovered, because absence must never read as "nothing was deleted".
- **Correlation:** each `(Recovered)` sub-artifact is projected with `Tag: "recovered"` and `TimeKind.Bound`, like `Deleted History (Recovered)`. Deletion Indicators are not-an-act (Diag). Each sub-artifact also gets a `sub-artifact-briefs.json` entry.
- **Severity stays null in the collector.** Whether a recovered row is significant is the analyzers' call.

## 8. WAL handling: confirmed, and gaps found

**`BrowserSqliteAcquisition` (all laptop stores).**
- A `-wal` is present and scratch is available: the main/WAL/SHM triad is copied and the copy is opened. Pending rows are included. **Confirmed on `knowledgeC.db`: 17 WAL-pending rows captured.**
- There is no WAL (Quarantine and TCC are in rollback mode): immutable open. Nothing can be pending.

Gaps found:
1. **Hot rollback journal ignored.** For a rollback-mode store, `immutable=1` reads the main file and ignores a `-journal`. Mid-transaction that can mean reading uncommitted pages, and the journal's pre-images are never captured.

   Proposal: when `-journal` exists, copy it alongside and open the copy, so SQLite rolls it back in scratch. Recovery already scans the target `-journal` read-only.
2. **The two fallback paths lose pending rows:**
   - no scratch available;
   - the copy fails.

   Both already disclose it, and the wording is accurate.
3. **The copy is not atomic.** A checkpoint between copying the main file and the WAL can produce an inconsistent pair. This is a residual risk on a live host; disclose it once in the footprint.
4. **No hostile-schema guard.** `IosBackup.OpenReadOnly` sets `trusted_schema = OFF` and a progress-handler time budget. `BrowserSqliteAcquisition` sets neither.

   Several stores it opens are writable by the suspect: `wallet.dat`, `QuarantineEventsV2`, browser databases. This is outside this gateway's scope, but it is a security gap; flagged for the security auditor.
5. **The copy's WAL is gone after close.** The scratch copy is opened read-write, so closing it checkpoints the copy and removes its WAL. Recovery must therefore scan **the target path read-only (the browser precedent) or the copy before the connection opens**, never the copy after parsing.

**`IosBackup`.**
- `Extract(applyWal: true)` checkpoints a backed-up WAL into scratch.
- On this backup no WAL exists for any parsed database.
- Recovery must scan the extracted main file before `applyWal` and before any `OpenReadOnly`, because of the ordering trap in §0.1.

**Readers that bypass the WAL-aware acquisition.** None reads a target store.

| Reader | Why it is not a bypass |
|---|---|
| `IosBackup.OpenReadOnly` | Opens decrypted scratch copies, deliberately. |
| `ContentIndexSearch` | Opens ForenSight's own exported index. |
| `EphemeralFactStore` | ForenSight's own store. |
| `MessagingStoreCollector` | Never opens SQLite (size and time only). |
| Spotlight `store.db`, LevelDB | Not SQLite. |

**An engine gap that must be fixed with this work.** `SqliteDeletedRecords.MaxAllocatedPagesScanned = 65,536` stops the freeblock and page-gap walk at page 65,536, and **`ScanOutcome` does not say so**:

| Store | Pages | Pages not scanned |
|---|---|---|
| `Photos.sqlite` | 74,101 | 8,565 |
| `ChatStorage.sqlite` | 76,459 | 10,923 |

The outcome must report pages scanned and pages in the file, or the budget must scale with the file. Silent truncation is the failure mode the Real-Host Verification Gate exists to catch.

## 9. Integrity and ceilings

- Read-only throughout:
  - Phone: scratch copies only; the backup is never written.
  - Laptop: the target is read through `UnlockedFileReader` only; the existing atime disclosure for browser stores applies.
- No new process spawns, no network.
- **Ceilings stated in the product:**
  - Logical backups on modern iOS are vacuumed and secure-deleted, so carved yield is expected to be near zero.
  - Overflow content (long messages, note bodies) is not recovered.
  - Recovered rows are unverified.
  - Key gaps are upper bounds, not deletion counts.
  - The real recovery route is a full file system extraction, which is out of scope.
- **Real-Host Verification.**
  - iPhone: §0.1 is the baseline. Re-run after building; a seeded deletion (message, call, note) proves the indicators fire.
  - Mac: FDA-elevated re-run for user `TCC.db` and QuickLook; sudo for `SystemPolicy`.
  - Linux: elevated VM sweep for `wtmpdb`, `lastlog2`, `rpmdb` and podman.

## 10. Questions for approval

1. Approve **Option B**: Lab-only carving for the IN stores of §5, plus Live Deletion Indicators (Recently Deleted rows, tombstones, key gaps for the listed act tables)?
2. Approve the §5 in/out list, in particular OUT for `Accounts3`, `SystemPolicy`, QuickLook `index.sqlite`, `rpmdb.sqlite` and `wallet.dat`, and no gap indicator for `interactionC`, `knowledgeC` and `Photos`?
3. Approve the presentation in §7: separate `(Recovered)` sub-artifacts for carved rows, a flag on the main artifact for certain deleted-state rows, and a per-store disclosure even at zero?
4. Approve the two engine and acquisition fixes bundled with this work: page-budget disclosure (§8), and copying a hot `-journal` into scratch (§8.1)? The missing `trusted_schema` guard (§8.4) goes to the security auditor separately.
5. Defer Android (Option C) to a measured amendment under Gateway #26?

Sources: [Magnet OUTRIDER 4.0 announcement](https://www.magnetforensics.com/blog/introducing-magnet-outrider-4-0-now-with-ios-support/) · [Elcomsoft, five ways to recover iPhone deleted data](https://blog.elcomsoft.com/?p=9146) · [Belkasoft, deleted iMessages and ROWID gaps](https://belkasoft.com/lagging-for-win) · [FQLite](https://github.com/pawlaszczyk/fqlite) · [bring2lite fork (licence)](https://github.com/ranieri/bring2lite) · [oss-sec FQLite announcement](https://seclists.org/oss-sec/2021/q2/222) · [Forensic Focus, SQLite free lists/WAL/carving](https://www.forensicfocus.com/articles/forensic-analysis-of-sqlite-databases-free-lists-write-ahead-log-unallocated-space-and-carving/)

Please review this structural gap analysis and blueprint comparison. Once you approve or modify these requirements, I will provide the step-by-step C# architecture plan and execution blocks to build this module from scratch.
