# Gateway #15 — AMENDMENT: Bounded FSEvents Tier in Live Triage

> **Status:** 🟡 **DRAFT — awaiting approval.** Amends `docs/decisions/filesystem-system-artifacts.md`
> §1.2 (macOS artifact catalog) and §6 (locked decisions, specifically Q4's Live/Lab split and Q6's
> licence-tier placement). Does **not** re-litigate the top-level call — the user has already decided
> a bounded FSEvents pass belongs in Live Triage, with the full directory parse staying Lab/FULL. This
> document designs the boundary.
>
> **Depends on** an in-flight, separately-owned fix to `FsEventsCollector.cs`'s directory resolution
> (the hardcoded `/.fseventsd` no longer exists on modern macOS; the real store lives under
> `/System/Volumes/Data/.fseventsd`). This amendment designs against the FIXED resolution behaviour
> and does not re-specify that fix.

---

## 0. The motivating chain (recap, not re-argued)

1. Gateway #11's FileVault amendment (`docs/decisions/deleted-file-recovery-filevault-amendment.md`)
   gives `MacDeletedCollector` a mount-and-diff recovery path against local APFS snapshots — but
   snapshots only exist if Time Machine is configured, are retained **~24h by default**, and are
   purged under disk-space pressure (§4.1 of that amendment, its own citation of `tmutil`'s documented
   behaviour). On a real seized Mac, snapshot presence is close to a coin flip.
2. When no snapshot exists on a FileVault volume, deleted-file **content** is gone for anyone —
   confirmed exhaustively in that amendment's §4.2: the raw device node stays ciphertext even
   unlocked, because the VEK unwrap happens inside the APFS driver's read path, not below it. There is
   no raw-read shortcut.
3. So the honest on-scene question narrows from "recover the file" to "**prove a file existed and was
   removed from this path**." FSEvents is macOS's own filesystem-change log, needs no snapshot, and
   already records deletions **with paths** — Velociraptor's own `MacOS.Forensics.FSEvents` artifact
   description states this directly: "while malware frequently attempts to delete its tracks after
   execution, the artifacts recorded in the fseventsd logs can reveal the existence of these deleted
   files."
4. `FsEventsParser` (built in phase-2b) already decodes `Removed` (`0x02`) and `Renamed` (`0x08`). The
   capability exists today; it is Lab-gated (`macos.artifacts.lab`, FULL tier) and shaped as a generic
   artifact list (`event_flags_raw: 0x00000002` as the lead field) — an investigator on-scene asking
   "what got deleted" has no reason to open a Lab-only module, and if they did, would not recognize the
   answer from a hex flag.

---

## 1. Industry standard — how tier-one tools handle this

| Tool | Approach |
|---|---|
| **Magnet OUTRIDER** | Ships a **separate macOS installer** as of v3.0/3.1 (confirmed current). Magnet's own macOS-artifact education material lists FSEvents alongside knowledgeC.db, volume mount points, quarantine, AirDrop, and bash history as artifacts *worth* triaging — but OUTRIDER's own on-scene product copy (running processes, IP, browser history, admin-credentialed scans) does not publicly confirm it parses FSEvents specifically on-scene. **`[TK]`** — settled by: obtaining an OUTRIDER macOS triage report sample or vendor confirmation; until then, treat the analog as **philosophical, not literal** (same posture the parent Gateway #15 doc already takes for OUTRIDER's live-vs-timeline split generally — see its §3). |
| **KAPE** | Mac support is comparatively light (Windows-first tool); no direct FSEvents `Target`+`Module` pairing confirmed in public documentation. Not a strong analog here. |
| **Velociraptor** | The clearest real analog. `MacOS.Forensics.FSEvents` explicitly supports **filtering by Path, Flags, or a time-box on the source file**, is purpose-built to "help forensic investigators recover evidence of file operations, including deleted files," and documents a load-bearing ceiling this amendment inherits directly: **individual FSEvents records carry no timestamp** — Velociraptor substitutes the *source log file's* Mtime/Btime as a time proxy, the same mechanism this amendment proposes below. Velociraptor also documents a default collection timeout needing to be raised for a **full** parse — independent confirmation that an unbounded FSEvents walk is the slow path, and a bounded one is the fast path. |
| **FTK / EnCase / AXIOM** | Full indexed parse as part of a super-timeline (lab tier), not an on-scene bounded pass — consistent with the parent gateway's existing Live-vs-Lab framing. |
| **Cellebrite / plaso** | `plaso`'s `fseventsd.py` parses the same libyal-documented format this codebase's `FsEventsParser` already implements; used lab-side, not as a bounded on-scene triage step. |

**Pattern:** no tier-one/open-source tool treats FSEvents as *inherently* a heavy-only artifact —
Velociraptor's own artifact ships time-box and flag filters as first-class parameters specifically
because operators need a fast, targeted pass on-scene and a full pass in the lab. That is exactly the
Live/Lab split this amendment proposes, not a new idea — it's catching up to where Velociraptor
already sits.

## 2. Open-source baseline

- **UAC / AutoMacTC** — both run live, on the unlocked machine, via `find`/`stat`/`plutil`/`sqlite3`
  against mounted paths (confirmed in the FileVault amendment's own §2 research). Neither hand-rolls
  the FSEvents binary format; AutoMacTC's own artifact list does not include FSEvents parsing at all —
  this codebase's hand-rolled `FsEventsParser` (validated against the libyal `dtformats` spec, the same
  basis for plaso's parser) is already ahead of both baselines. No new parsing work is implied by this
  amendment — the "open-source baseline" question here is entirely about **collection policy**
  (bounded vs. full), not decoding.
- **Velociraptor** (see §1) is the operative open-source reference for the *policy* question and is
  cited above rather than repeated.

## 3. Magnet OUTRIDER cross-reference (weighted heaviest)

Per the note in §1, a literal "does OUTRIDER parse FSEvents on-scene" claim is `[TK]`. What is **not**
speculative is the parent Gateway #15 document's own already-approved cross-reference (§3 of that
doc): OUTRIDER's on-scene value is "the execution + device + recency subset, live and fast... it
deliberately does not build an AXIOM-class super-timeline on-scene." This amendment applies that exact
same philosophy one artifact deeper: **a bounded, deletion-focused FSEvents slice is the OUTRIDER-class
live answer; the full per-page/per-event/whole-retention parse stays the AXIOM-class lab answer.**
This is a direct, non-speculative application of a decision already locked in the parent gateway — it
does not require a new precedent, only extending the existing one down into this specific artifact.

---

## 4. Design questions, answered

### Q1 — What exactly is "bounded"?

Three bounds, combined, all with concrete defaults (not "configurable"):

| Bound | Default | Why this number |
|---|---|---|
| **Time window** (by log-file mtime, since individual records carry no timestamp — Velociraptor's own documented ceiling, confirmed above) | **72 hours** | 3× the FileVault amendment's own confirmed ~24h Time Machine snapshot retention window. The whole reason this tier exists is to cover what the snapshot tier misses; giving it 3× the snapshot's typical depth directly compensates for that gap instead of picking an arbitrary number. |
| **File-count ceiling** (after the time filter, newest-first by the log files' monotonic hex-name ordering) | **50 files** | Defensive ceiling, not a real-world expectation — the dev host's `.fseventsd` holds ~162 files across its *entire* retention history; a 72h window on a normally-active system should touch a small fraction of that. 50 exists to bound a pathological/attacker-inflated directory (many tiny crafted rotation files), the same posture `MaxFilesPerDirectory` already takes in the Lab collector, just scaled down for a Live budget. |
| **Record cap** (Removed/Renamed records only, see Q2) | **25,000 records** | Two orders of magnitude under the Lab tier's existing 2,000,000-record `FsEventsParser.MaxRecords` ceiling — bounded for genuine on-scene readability (25,000 rows is already more than an investigator triages by eye; it's a safety ceiling, not a target), truncation disclosed exactly like every other cap in this suite. |
| Per-file decompression cap | **Unchanged — reuse the existing 256MB `MaxDecompressedBytesPerFile`** | Already a defensive (zip-bomb) ceiling in the Lab collector; no reason to duplicate or diverge it for Live. |

**Cost reality vs. the "500GB in minutes" contract:** FSEvents cost does **not** scale with target disk
size — it scales with journal size, which is independent of how much data is on the volume. Reading a
few dozen gzip files of typically kilobytes-to-low-single-digit-megabytes each (compressed) is
sub-second work; the caps above exist for **adversarial-input safety** (a hostile or pathologically
large `.fseventsd`), not because realistic FSEvents parsing threatens the speed budget. `[TK]` — settled
by: running the bounded collector against a real seized/dev Mac's actual `.fseventsd` and logging
files-in-window, total bytes decompressed, and wall-clock time; expected result is low-single-digit-
second cost, but this has not been measured on real hardware in this design pass.

### Q2 — Which events?

**`Removed` (`0x02`) and `Renamed` (`0x08`) only** — the narrowest set that serves the stated purpose
("prove a file existed and was deleted"), and the exact two flags `FsEventsParser` already decodes
today. Argument against a wider set: `Created`/`Modified`/`InodeMetadataModified`/etc. answer a
different question ("what changed"), would multiply the record volume for no gain against this
specific evidentiary goal, and already have a home — the full event-type breadth stays exactly where
it is today, in the Lab tier's complete parse. Narrower is not just cheaper here, it's more honest: it
keeps the Live fact stream focused on the one claim it's built to support.

One thing this amendment does **not** conflate: `Removed` and `Renamed` are evidentially different
and must stay labeled as such (see Q4) — a `Renamed` record does not mean the file is gone, only that
the directory entry at that path changed. Both are useful (a rename immediately preceding seizure is
itself often relevant, e.g. move-to-Trash patterns), but only `Removed` supports a "this path no longer
resolves to this file" claim.

### Q3 — Where does it live?

**Recommended: fan a new sub-collector into `crossplatform.deletedfiles` (`DeletedFileRecoveryModule`),
not into `macos.artifacts` (Live).** `crossplatform.deletedfiles` is already **STANDARD** tier
(confirmed: `DevProvisioning.DefaultTable()`, alongside trash/Recycle-Bin and NTFS `$MFT` deleted-entry
recovery). Reasoning:

- **Investigator workflow match** — the design brief's own framing is exactly right: someone asking
  "what was deleted" opens Deleted Files, not a generic OS-artifacts grid. Burying deletion evidence in
  `macos.artifacts`'s persistence/TCC/shell-history grid defeats the point of building it.
- **Direct sibling to the capability it backstops** — `MacDeletedCollector`'s snapshot mount-and-diff
  tier already lives in this exact module. The new FSEvents sub-collector is answering the same
  question that tier answers when that tier comes up empty; keeping them in the same module means one
  registry entry, one licence check, one place in the report the investigator already looks.
- **Zero packaging cost** — because `crossplatform.deletedfiles` is already STANDARD, adding an
  internally-OS-gated sub-collector to it (mirroring how `MftDeletedCollector`/`LinuxDeletedCollector`/
  `MacDeletedCollector` are already three internally-gated, per-OS sub-collectors fanned into this one
  cross-platform module id) requires **no entitlement-table edit and no licence-bundle regeneration** —
  it ships as a source change inside an already-STANDARD module, not a new module id needing to be
  minted into the tier table.
- Placing it in `macos.artifacts` instead would require either a new STANDARD sub-tier there (splitting
  the deletion story across two report sections) or bolting a licence-relevant capability onto a module
  whose whole design point is "generic OS artifacts," diluting that module's identity.

### Q4 — Fact shape

`FactClassification.SystemContextMetric` (collector-emitted, same as every other fact in this module —
no scoring at this layer, matching the codebase's fixed two-classification design). Proposed field
shape (illustrative, not implementation code):

| Field | Value | Note |
|---|---|---|
| `event_type` | `"removed"` \| `"renamed_away"` | **The lead, human-readable field** — not the hex flag. Deliberately two distinct labels, never merged into one "deleted" bucket (see Q2). |
| `path` | the recorded path | |
| `is_directory` | bool | decoded from the existing `IsDirectory` flag bit |
| `source_log_file` | path to the `.fseventsd/<hex>` file | provenance |
| `source_log_file_mtime_utc` | the log file's own mtime | **the time proxy** — individual FSEvents records carry no timestamp of their own (confirmed by Velociraptor's own documentation, §1); this is the same substitute mechanism Velociraptor uses, disclosed as an approximation, not presented as the event's exact time |
| `event_id` | raw `wd` value | a monotonic ordering signal within a volume's journal, not a wall-clock time |
| `dls_version`, `event_flags_raw`, `event_flags_decoded` | unchanged from today's shape | kept as supporting/secondary fields — never the primary signal (this directly fixes the brief's stated complaint) |
| `evidentiary_note` | fixed string, always present | states the ceiling plainly — see Q order "Honest ceilings" below; not optional, not just for low-confidence records |

**Explicitly out of scope for this bounded pass:** a live path-existence check (`File.Exists(path)`) to
help disambiguate a `renamed_away` record's two possible sides, or to add "still doesn't exist" corroboration
to a `removed` record. Reasoning: that's a stat call per record, up to 25,000 times — its own atime/cost
footprint, undermining the "bounded, cheap" pitch — and existence-checking is something an investigator
(or a future correlation analyzer) can already do once against a live directory listing this suite
already collects elsewhere, far cheaper than N per-record stats here.

### Q5 — Licence-tier impact (stated explicitly, per the brief's instruction to make this prominent)

**What STANDARD gains that it didn't have:** a bounded, deletion-focused FSEvents signal — the last 72
hours of the volume's `.fseventsd` history (up to 50 files, up to 25,000 `Removed`/`Renamed` records),
surfaced as plain "removed"/"renamed away" facts inside the Deleted Files section of every scan,
**with no `--lab` flag and no licence upgrade required.** This is a genuinely new capability moving
down a licence tier — stated plainly, not minimized.

**What stays exclusively FULL (`macos.artifacts.lab`, unchanged):**
- The **complete** retention history — however far back the volume's `.fseventsd` actually goes, not
  capped at 72 hours.
- **All event types** (`Created`, `Modified`, `Exchanged`, `FinderInfoModified`, `PermissionChanged`,
  extended-attribute events, `Mount`/`Unmount`, etc.) — not just the two deletion-relevant flags.
  A real anti-forensic investigation (mass-deletion bursts, wipe-tool signatures, execution-adjacent
  file churn) needs the full event-type breadth, which only FULL provides.
- **No record cap** (2,000,000 vs. 25,000) and **no file-count ceiling** (parses every candidate file,
  not just the newest 50).
- The module stays the natural home for a future Spotlight/Unified-Logs addition (still deferred,
  unrelated to this amendment) — FULL keeps growing as the deep-parse tier; STANDARD's bounded slice
  does not grow with it.

This is a real, defensible value gap: STANDARD gets "was anything deleted recently, with a path," FULL
gets "the complete filesystem-change history for deep timeline reconstruction." Both have obvious
distinct customers (on-scene triage vs. lab-side deep-dive), which is the bar this project already
holds every other Live/Lab split to.

### Q6 — Deduplication with the snapshot-recovery tier

**Recommendation: do not suppress, do not merge — emit both, independently, and leave correlation to
the analyzer layer.** If `MacDeletedCollector`'s snapshot mount-and-diff tier recovers file X's content
AND this new sub-collector also emits a `removed` record for the same path, both facts are emitted as-is.
Reasoning:
- Suppressing at the collector layer would require one collector to know about and judge another
  collector's output — exactly the collector/analyzer boundary this codebase enforces everywhere else
  ("collectors emit facts, analyzers score/correlate," CLAUDE.md, Planning.md §0.1). A collector
  deciding "this fact is redundant" is a judgment call, not a fact.
- The two facts are not actually redundant in content: the snapshot tier proves recoverable **bytes**;
  the FSEvents tier proves an **event occurred**, at a coarser time bound. Together they're
  corroborating, not duplicate.
- **Concrete follow-on (not built here, flagged for a future analyzer):** a correlation rule keyed on
  case-normalized absolute path — when both a snapshot-recovered fact and an FSEvents `removed` fact
  share a path, the analyzer can present them as one corroborated finding rather than two separate
  report rows. That's report-layer/analyzer-layer work, out of scope for this collector-level amendment.

---

## 5. Honest ceilings (stated plainly, per the brief's requirement)

- FSEvents is **coarse and lossy**: it records that *a* change occurred at *page* granularity, not a
  guaranteed-complete audit log of every filesystem operation. macOS itself ages out and rotates the
  log; this is not something ForenSight can prevent or detect the true extent of.
- A `removed` record proves an **event was logged**, never that the file is actually unrecoverable
  (that's the snapshot tier's separate, independent finding) and never what the file **contained**.
  FSEvents carries paths and flags, never file bytes.
- **Absence proves nothing.** If a file was deleted and no FSEvents record survives (log rotated out,
  volume wiped, retention exhausted), that is silent — the report must never imply "no FSEvents record
  found" means "nothing was deleted."
- The 72-hour/50-file/25,000-record bounds mean a genuine deletion **outside** that window is
  invisible to the STANDARD tier by design — visible only in the FULL tier's unbounded pass. The fact
  set and any UI copy must make this window explicit, not just document it here.
- `renamed_away` records are explicitly **not** deletion evidence and must never be visually or
  linguistically conflated with `removed` records (see Q2/Q4).
- Every fact carries the fixed `evidentiary_note` string stating these ceilings inline — this project's
  posture is honest disclosure over confident claims, and that discipline has to survive contact with
  the actual report UI, not just this design doc.

---

## 6. Architectural options

### Option A — Do nothing; leave FSEvents Lab-only
- ➕ Zero new work, zero new risk.
- ➖ Leaves the motivating gap open: on a FileVault Mac with no snapshot, STANDARD-tier Live Triage has
  **no** deletion evidence at all. Directly contradicts the already-made top-level decision this
  amendment exists to implement. Not viable given the decision already taken — included only for
  completeness.

### Option B — New bounded sub-collector, fanned into `crossplatform.deletedfiles` — **RECOMMENDED**
Add a new internally-OS-gated sub-collector (macOS-only, empty elsewhere) to the existing
`DeletedFileRecoveryModule`, reusing `FsEventsCollector`'s existing candidate-directory resolution and
gzip-capped read helpers (promoted from `private` to `internal` where needed, not re-derived) and the
unchanged `FsEventsParser` pure parser, wrapped in the Q1 bounds and Q2 event filter.
- ➕ Reuses every hardened, already-tested piece of the Lab tier (parser, fail-closed discipline,
  candidate-directory resolution including the in-flight `/System/Volumes/Data` fix) — genuinely no new
  binary-format code. Lands in the module investigators already open for deletion evidence. **Zero
  licence-bundle/entitlement-table change** (§ Q3). Keeps the STANDARD/FULL boundary at a deliberate,
  documented, narrow-subset line rather than an all-or-nothing module-id flip.
- ➖ Two call sites now read `.fseventsd` (the bounded Live pass and the full Lab pass) rather than one —
  acceptable duplication of *invocation*, not of parsing logic, and no worse than this suite's existing
  precedent of per-tier `RunTier` wrappers around shared collectors.

### Option C — Add the bounded pass as a new STANDARD sub-tier inside `macos.artifacts` (Live)
Same bounds/event-filter design as Option B, but registered inside `MacArtifactsModule` alongside
persistence/TCC/shell-history instead of inside Deleted Files.
- ➕ Marginally simpler wiring (one existing async scratch-dir block already in that module, though
  FSEvents needs no scratch dir so this saves nothing real).
- ➖ Fails the Q3 workflow argument directly — an investigator looking for deletion evidence would not
  find it in the generic OS-artifacts grid. Also dilutes `macos.artifacts`'s existing identity as
  "persistence/usage/privacy/history," not deletion evidence. Not recommended.

**Recommended: Option B.**

---

## 7. Open items requiring approval or marked `[TK]`

- `[TK]` OUTRIDER's literal on-scene FSEvents parsing — not publicly confirmed; the cross-reference in
  §3 stands on the parent gateway's already-approved philosophical analog regardless of how this
  resolves.
- `[TK]` Real-hardware cost measurement (files-in-window, bytes, wall-clock) against an actual
  `.fseventsd` directory — settled by running the built collector against a real Mac and logging the
  three numbers in §4 Q1.
- Depends on the separately-tracked fix to `FsEventsCollector`'s `/System/Volumes/Data/.fseventsd`
  resolution landing first (noted at the top of this document) — this amendment's bounded collector
  should call the same fixed resolution helper, not a second copy.
- Once approved: `docs/decisions/filesystem-system-artifacts.md` §1.2/§6 and
  `docs/decisions/outrider-parity.md` should be updated to reflect the new STANDARD-tier bounded row —
  deferred until after approval and build, per this project's existing pattern of updating the parity
  checklist only once a module actually ships.

---

Please review this structural gap analysis and blueprint comparison. Once you approve or modify these requirements, I will provide the step-by-step C# architecture plan and execution blocks to build this module from scratch.

---

## DECISION (user, 2026-08-06): **APPROVED IN PRINCIPLE — bounds NOT yet locked**

The design is approved: bounded `Removed`/`renamed_away` sub-collector fanned into
`crossplatform.deletedfiles`, full parse stays `macos.artifacts.lab` / FULL tier.

**Verified while relaying:** `crossplatform.deletedfiles` is already STANDARD
(`DevProvisioning.cs` `standard` list), so this placement needs **no entitlement-table change and no
re-sealing of the Ed25519-signed `entitlements.bin`** — a real practical benefit of Option B over
Option C, worth more than the doc gives it credit for.

**HELD PENDING MEASUREMENT.** The 72h / 50-file / 25,000-record numbers are **provisional**. Before
they are locked and before any code is written, resolve the amendment's own `[TK]` on cost:

1. Land the `FsEventsCollector` firmlink fix (`/.fseventsd` → the Data-volume store) — until then the
   collector reads nothing on modern macOS, so any measurement would be meaningless.
2. Measure, on the real dev host's `.fseventsd` (~162 gzip log files, root-owned):
   - wall-clock to parse the whole directory vs. the proposed 72h/50-file subset
   - how many `Removed`/`Renamed` records each actually yields
   - how far back 50 files / 25k records genuinely reaches in wall-clock time — **if 50 files covers
     far more or far less than 72h in practice, the caps are the wrong shape, not just the wrong number**
3. Re-confirm the bounds against Live Triage's speed contract with those real figures, then lock.

**Rationale for holding:** the parent gateway's Lab-gating rationale is explicitly that FSEvents is a
"heavy whole-artifact-directory parse." If measurement shows the full parse is actually cheap, the
entire bounded/unbounded split is built on a premise that does not hold, and the right answer changes.
Measure before committing.

**Note on the licence-boundary tension (stated plainly):** Gateway #15's stated principle was keeping
the STANDARD-vs-FULL boundary "at the module-id level." A STANDARD licence now gains *some* FSEvents,
which softens that principle even though no module id changes. Accepted deliberately; FULL retains
full retention depth, all event types, and no caps.

---

## ⛔ BLOCKED 2026-08-06 — the premise does not currently hold

**Measured on the real host, elevated:** 174 FSEvents log files under `/System/Volumes/Data/.fseventsd`
were read successfully, and produced **ZERO facts**.

`FsEventsParser` accepts only `1SLD` (DLS1) and `2SLD` (DLS2). On this host the **first page signature
of every real log file is unrecognized** — the collector's own disclosure fires immediately
("unrecognized page signature … records parsed before that point are kept", and none were). The
parser's `FsEventsParser.cs:115` comment already anticipated exactly this: "a future DLS3+ format".

**Consequence for this amendment:** its central argument — *"`FsEventsParser` ALREADY decodes `Removed`
and `Renamed`; the capability exists, it is merely Lab-gated"* — **is false on current macOS.** The
capability does not exist in practice. Building the bounded Live tier now would ship a second
permanently-empty capability, i.e. precisely the failure mode CLAUDE.md's Real-Host Verification Gate
was just added to prevent.

**Also invalidated: the proposed bounds.** Measured, 50 log files reach back **~4 hours**, not the
assumed 72. The store holds 174 files / 9.5 MB total, so its whole retention is likely well under a
day — potentially a *narrower* window than the ~24h snapshot retention this tier was meant to
compensate for. That materially weakens the case for the feature even once parsing works, and must be
re-argued with real numbers rather than patched.

**Do not build until, in order:**
1. The real page format is identified (dump actual signatures + offsets from a live `.fseventsd`).
2. `FsEventsParser` parses real records on a real host — verified by record counts, not a green suite.
3. Retention is re-measured (how far back does the store ACTUALLY reach?) and the bounds re-derived.
4. The feature is re-argued if retention proves shorter than snapshot retention.

Status therefore reverts to **BLOCKED**, superseding the earlier "approved in principle" line above.
