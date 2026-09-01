# Gateway Review #24 — Triage collection scope on large volumes

**Status:** §7 DECIDED by the operator 2026-09-02 and **IMPLEMENTED** 2026-09-02 (`NtfsCollectionScope`,
commit `782a50c`). Suite green; **not yet real-host verified** — the Windows VM was down when it was
written, so the measured before/after in §7.5 is still outstanding.
**Prompted by:** the phase-3 scope question in `docs/HANDOFF-SCAN-PIPELINE-PERF.md`, and the
explicitly deferred **Q5 of Gateway #19** (`triage-noise-reduction.md`):

> **Q5 — The real firehose.** … Propose lowering the **report-carried** share via Q4 while leaving the
> collector's cap alone, and **revisiting the collector cap separately — it is a collection decision,
> not a noise one.**

This gateway is that separate revisit. It decides **what a collector enumerates**, which Gateway #19
deliberately did not touch.

---

## 0. Framing — this is a collection-shape decision, not a suppression one

> **SUPERSEDED IN PART, 2026-09-01.** This gateway was written while Gateway #19's Q1 still held.
> Q1 has since been **reversed by operator decision** (`triage-noise-reduction.md` §6): noise is now
> dismissed at COLLECTION and never reaches `facts.json`. The §0 argument below — "relocate the
> record, do not exclude it" — is therefore *stronger than it now needs to be*. Option C remains
> recommended, but on throughput and usability grounds rather than on the completeness grounds it was
> originally argued from. Read §0 as history; read #19 §6 for the current rule.

Gateway #19 locked one principle that this gateway may not undo:

> **Q1 — Suppression point.** Classify at analysis, suppress at presentation. **Never exclude at
> collection.** `facts.json` is always complete.

That rules out "collect fewer files". It does **not** rule out changing *where a collected record is
written*. The distinction is the whole of this gateway: a record that streams to a hashed sidecar file
in the output folder has not been excluded — it has been **relocated out of the fact model**. Nothing
is withheld from the examiner; what changes is whether 680,000 filesystem rows must also become
in-memory `Fact` objects, JSON in `facts.json`, and rows in an HTML exhibit.

**The governing asymmetry (inherited from #19):** a noisy report costs an investigator time; a silently
filtered report costs them the case. Every option below is judged on whether a defence expert can still
reconstruct the complete filesystem record from the output folder.

---

## 1. The measurement

Windows 11 ARM64 VM, ~25 GB occupied, `-m all --lab`, measured 2026-09-01.

| Sub-artifact | Facts | Module | Tier | Bound |
|---|---:|---|---|---|
| File Activity Timeline (`$MFT`) | 310,672 | `windows.artifacts.lab` | **Lab** | `FactCap = 1,000,000` |
| NTFS `$MFT` (Deleted) | 200,000 | `crossplatform.deletedfiles` | **LIVE** | `FactCap = 200,000` — **truncating already** |
| NTFS `$UsnJrnl` | 165,837 | `windows.artifacts.lab` | **Lab** | `MaxJournalBytes = 1 GB` (last 1 GB) |
| **Three filesystem enumerations** | **676,509 — 98.96%** | | | |
| Event Record | 3,493 | `windows.eventlogs.lab` | Lab | |
| Everything an investigator actually reads (Prefetch, Amcache, Shimcache, PII, IoC, browser, USB…) | **~7,000 — ~1%** | | | |

Three consequences, all measured rather than argued:

1. **Cost is O(files), not O(bytes).** 25 GB produced 683,569 facts. Disk size is irrelevant; file
   count is everything.
2. **A fact costs 2,457 bytes live** (measured over a 9-field `$MFT`-shaped fact). 683k facts = ~1.7 GB
   per materialised copy. The pre-phase-1 build peaked at **4,167 MB on a 4,091 MB machine** — paging —
   with OCR excluded from the run.
3. **Every bound in the codebase is a volume cap, not a scope filter.** `MftDeletedCollector` is
   *already* truncating at 200,000 on a 25 GB VM. What survives a cap is "the first N records
   encountered" — an arbitrary slice, not a forensically chosen one, and the examiner cannot tell which
   records were lost.

**Projection.** A 1 TB workstation volume holding 3–5M files yields 3–5M timeline facts (the 1,000,000
cap truncates), 200,000 deleted records (truncates), and a `$UsnJrnl` whose last 1 GB covers a *shorter
wall-clock window* than it does here. Live objects reach 7–12 GB before serialization, `facts.json`
approaches 5 GB, and the report becomes unopenable. 64 GB of workstation RAM survives the objects; it
does not make a 5 GB `facts.json` or its HTML exhibit usable.

**The point #19 already made, now quantified:** *"our 200k-fact firehose is the anomaly."*

---

## 2. Industry standard — how a full-suite tool handles whole-volume enumeration

Lab Mode is **AXIOM-shaped**, so Magnet AXIOM is the reference here, not OUTRIDER (see §4 for why the
usual OUTRIDER cross-reference does not govern this gateway).

### 2.1 Does AXIOM search every volume? No — the operator picks the depth, up front

AXIOM Process offers four named **search types**, chosen per evidence source before processing:

| Search type | What it covers |
|---|---|
| **Quick** | Only the most common evidence locations — default application data directories, the Windows registry, user profiles, My Documents. |
| **Full** | All areas of the drive or image, with better handling of fragmented files. |
| **Sector level** | Bit-by-bit, filesystem-agnostic — for unknown/unsupported filesystems or undecryptable drives. |
| **Custom** | Any combination, tailored to the case. |

Two things follow directly. First, **"search everything" is one option among four, not the default
posture** — and *Quick* is explicitly a curated set of well-known locations, which is very close to what
our Live Triage already does. Second, the depth is an **operator decision recorded in the case**, not a
property of the tool. AXIOM's Full ≈ our Lab Mode; AXIOM's Quick ≈ our Live Triage. We have the same
split, so the split is not the problem.

### 2.2 How does AXIOM show a case this large? It does not put it in a browser

This is the part that bears hardest on us.

- **AXIOM Process's output is a database, not a report** — `case.mfdb`, containing all processed
  evidence for the case.
- **AXIOM Examine is a native desktop client over that database**, with artifact selection and filters.
  Review happens against the database, virtualized; the analyst never loads the whole case into a
  document.
- **The report is produced afterwards, by the analyst, as a scoped export.** The exporting wizard makes
  scope an explicit choice: **All evidence / Items in the current view / Tagged items / Selected items
  only / Graded media items** — into CSV, Excel, PDF, HTML, PST, XML, or a Portable Case. As the
  documentation puts it, *"the items that AXIOM Examine displays depend on which artifacts you select
  and the filters that you apply."*
- Notably, the documentation carries **no export size limit and no oversized-report warning** — because
  the expected practice is that you export a curated subset. The question "how do you render three
  million rows in a browser" never arises, because nobody does.

**The read-across, stated plainly: every tier-one suite separates the complete parse from the exhibit.
The parse goes into a database; the exhibit is an analyst-curated export of it. ForenSight fuses the
two — it generates one static HTML report and one `facts.json` from everything, unconditionally, at scan
end, with no analyst in the loop.** That fusion is what makes a TB volume unrenderable, and no amount of
serialization tuning changes it.

The same shape holds across the rest of the tier-one field:

- **FTK** — evidence is processed into a case database (PostgreSQL); reports are generated from
  bookmarked/selected items.
- **EnCase** — evidence files plus a case; the report is built from bookmarks the examiner created.
- **X-Ways** — a volume snapshot persisted on disk; reports come from tagged items.
- **Autopsy** — a SQLite case database (`autopsy.db`) with a paging UI; "Generate Report" emits HTML or
  Excel from selected data sources, not the whole database.

---

## 3. Open-source baseline

- **Eric Zimmerman's MFTECmd** — parses the entire `$MFT` and writes **CSV/JSON to disk** for downstream
  analysis in Timeline Explorer. The complete parse exists; it is never held as an in-memory finding set
  and never rendered as a report table.
- **plaso / log2timeline** — collects broadly into a **storage file**, then `psort` filters at *output*
  time. Collection completeness and presentation volume are separated by construction.
- **fls / mac-robber (Sleuth Kit)** — emit **bodyfile** to stdout, designed to be redirected to a file
  and fed to `mactime`. A stream, by design.
- **KAPE** — `.tkape` Targets collect `$MFT`/`$UsnJrnl` **as files** into a container; parsing is a
  separate `.mkape` Module step whose output is CSV.
- **UAC** — collects artefacts as files into a tarball; no per-file fact model.
- **AutoMacTC** — module-scoped, writes per-module CSV/JSON output files.

**Baseline lesson: the universal shape for whole-filesystem output is a streamed file plus a hash — not
a record set carried through an analysis pipeline into a rendered document.**

---

## 4. Why the mandated OUTRIDER cross-reference does not govern here

`Planning.md` §0.1 requires an OUTRIDER cross-reference because OUTRIDER is the closest analog *for
on-scene triage*. It is the right reference for Live Triage and it was correctly applied in Gateway #19.
It is **not** the right reference for this gateway, because the artefacts in question
(`windows.artifacts.lab`'s `$MFT` super-timeline and `$UsnJrnl`) are Lab-tier, and OUTRIDER has no
Lab tier — Magnet's own answer to that job is AXIOM, a different product.

Recorded for completeness, and it still contributes one thing: OUTRIDER has **no whole-volume timeline
in its default triage profile at all**, which is why Gateway #19 §3 called our 200k-fact firehose "the
anomaly". That remains true and is the reason `crossplatform.deletedfiles` — a **Live-tier** module
running a 200,000-record `$MFT` walk on-scene — is in scope for this gateway (Q5 below) even though the
other two enumerations are Lab-tier.

---

## 5. Architectural options

### Option A — Keep the fact model; tune the caps and rely on phases 1–2

Lower `MftTimelineCollector`'s cap, keep everything else, let the phase-1 streaming and phase-2 report
work absorb the rest.

- **Pro:** no architectural change; phase 1 is already written.
- **Con:** does not scale. The cap is what truncates, and a lower cap truncates *more*, still
  arbitrarily. `MftDeletedCollector` already truncates at 200,000 on a 25 GB VM, so the failure is
  present at today's smallest realistic target. The examiner cannot tell which records were lost.
- **Verdict:** rejected. It makes the arbitrary slice smaller rather than making it non-arbitrary.

### Option B — AXIOM-style search depth as an explicit, recorded operator choice

Make the depth a named scan-scope selection rather than a side effect of `--lab`, mirroring AXIOM's
Quick / Full / Sector-level / Custom. Concretely: the three bulk enumerations move behind an explicit
scope selection, default off, each printed in the A11 scan-settings table with its measured cost, and
each disclosed in the footprint log whether or not it ran.

- **Pro:** matches §2.1 directly; small diff; nothing is hidden — an unselected scope is a *stated*
  scope, which is the standard #19 Q1 actually demands. Immediately makes a default `-m all --lab`
  sweep tractable, and fixes the anomaly that a Live-tier module walks 200,000 `$MFT` records on-scene.
- **Con:** when the operator *does* select Full — which on a real case they will, because the timeline
  is genuinely probative — every problem returns unchanged. It defers the scaling question rather than
  answering it.
- **Verdict:** necessary but not sufficient. Recommended **in addition to** Option C.

### Option C — Separate the complete parse from the exhibit, the way every suite in §2 does (Recommended)

This is the AXIOM `case.mfdb` architecture translated to a single-shot CLI tool. The three bulk
enumerations stop emitting one `Fact` per filesystem record. Each instead streams its complete parse
**straight to a hashed sidecar file in the output folder** — `timeline.csv`, `usnjrnl.csv`,
`deleted.csv` (the MFTECmd/bodyfile shape from §3) — hashed after write exactly as `facts.json` is,
with the hash and record count in the report metadata. Into the fact store each collector emits only:

1. **One summary fact per sub-artifact** — record count, time span covered, the sidecar file name, its
   SHA-256, and any truncation actually hit.
2. **Rows an analyzer flagged** — a timeline row whose path matched a keyword/hash/PII hit, an
   `$FN`-vs-`$SI` timestamp mismatch, a deleted record matching a known-bad hash. Those are findings,
   and findings belong in the exhibit.

- **Pro:** it is what every tool in §2 and §3 does. Collection stays **complete** — Q1 is honoured more
  strongly than today, because the sidecar has no cap where the fact model has one. It removes 98.96% of
  facts from the store, from `facts.json`, and from the report in a single move, which makes phases 1
  and 2 largely moot rather than merely cheaper. Memory becomes streaming-flat and independent of file
  count, so a TB volume becomes a throughput question rather than a capacity one. And the examiner
  gains something they do not have today: an uncapped, hashed, tool-readable timeline that loads
  directly in Timeline Explorer — the same downstream path MFTECmd feeds.
- **Con:** the largest diff of the three. Needs a streamed CSV writer, changes to three collectors, a
  `report-data-contract.md` addition for sidecar-artefact metadata, report UI for "3,214,556 records →
  timeline.csv (SHA-256 …)", and the forensic-integrity suite extended to cover the new output files.
  It also changes what `facts.json` contains — a deliberate, disclosed narrowing of the **fact model**,
  not of the **record** — and that distinction has to be stated in the report in plain words, not
  buried.
- **Verdict:** **Recommended**, combined with Option B.

### What this does *not* solve, and should be named now

AXIOM's answer to "how do you review three million records" is a **native virtualized client over a
database**. Ours is a single self-contained HTML file, which `Planning.md` §12 and `UI.md` lock in for
good offline-evidence reasons. Option C keeps that viable by ensuring the exhibit only ever carries
findings — but it is worth stating explicitly that **a static HTML document can never be the review
surface for a full-volume dataset**, at any file size or render budget. If interactive review of the
complete timeline is ever a requirement, that is a new product surface, not a report optimisation.
This is the finding phase 2 most needs to inherit.

## 6. Proposed decisions (pending approval — nothing is locked)

- **Q1 — Does the complete record survive?** Yes, and more completely than today: the sidecar CSV is
  uncapped where `FactCap` truncates. Gateway #19's Q1 is honoured — nothing is excluded at collection.
- **Q2 — What stays a Fact?** A per-sub-artifact summary fact, plus every row any analyzer flagged.
  Collector-emitted inventory rows leave the fact model.
- **Q3 — `facts.json` completeness wording.** It remains the complete record **of the fact model**, and
  the report must say, in the exhibit and the footprint log, that bulk filesystem enumeration lives in
  named sidecar files with stated hashes. This is a real change to what "complete" means and must not be
  papered over.
- **Q4 — Format.** CSV with a stable header (MFTECmd/bodyfile-compatible where practical) so it loads in
  Timeline Explorer and Excel without a converter. NDJSON as an alternative if you prefer machine-first.
- **Q5 — Do the bulk parses run by default?** Proposed **off in Live Triage** (they are Lab-shaped work,
  and AXIOM's Quick search covers exactly the curated locations Live Triage already reads) and **on in
  Lab Mode**, both printed in the A11 settings table. Note this reverses today's posture for
  `crossplatform.deletedfiles`, which is **Live tier** and currently runs a 200,000-record `$MFT` walk
  on-scene — the one place we are broader than OUTRIDER by accident rather than by decision.
- **Q6 — The existing caps.** With the fact model no longer the bottleneck, `MftTimelineCollector`'s
  1,000,000 and `MftDeletedCollector`'s 200,000 should be **removed** for the sidecar path, and any
  remaining truncation must name what it dropped.
- **Q7 — Ordering against phases 1 and 2.** This gateway changes the workload both later phases are
  tuning. It should land **before** the phase-1 A/B is re-measured and before phase 2 is scoped — which
  is the sequencing decision that prompted it.

**Open questions for you:**
1. **Q4's format** — CSV (loads in Timeline Explorer and Excel unaided) or NDJSON (machine-first)?
2. **Q5's Lab-Mode default** — bulk parses on by default, or opt-in even in Lab Mode?
3. **Do you want AXIOM's four-way search-depth naming** (Quick / Full / Sector-level / Custom) adopted
   verbatim as our scan-scope vocabulary? It would make the tool legible to an examiner who already
   knows AXIOM, at the cost of implying feature parity we do not have.

Everything else follows from the tier-one read-across in §2.

---

Please review this structural gap analysis and blueprint comparison. Once you approve or modify these requirements, I will provide the step-by-step C# architecture plan and execution blocks to build this module from scratch.

---

## 7. DECISION — operator, 2026-09-02. This supersedes §5's recommendation and §6's proposals.

Option C is **REJECTED**. Option B is **ACCEPTED and widened**: collection scope is not merely a
recorded operator choice, it is the default shape of the tool.

### 7.1 What was decided

1. **The report cap stays at 5,000 facts per sub-artifact.** Unchanged from Gateway #19.
2. **Facts over the cap still go to `facts.json`.** No sidecar relocation, no `timeline.csv`,
   no `usnjrnl.csv`, no `deleted.csv`. **Q4 (CSV vs NDJSON) is therefore moot and is withdrawn.**
3. **The tool no longer searches the whole volume.** The three bulk enumerations — `$MFT` timeline,
   `$MFT` deleted-record walk, `$UsnJrnl` — stop enumerating every record on the volume and collect
   from targeted high-value locations instead.
4. **Noise is not collected at all.** Gateway #19 §6 already dismissed forensic noise at collection;
   this extends the same posture from *what a record is* to *what the tool enumerates in the first
   place*. Nothing noisy is written anywhere — not to the report, and not to `facts.json`.

`facts.json` therefore means, and must be described as, **the complete record of the targeted
collection** — not "everything on the volume". That wording is already required by #19 §6 and now
carries more weight, because the narrowing is larger.

### 7.2 The §6.3 constraint-1 question, answered rather than skirted

Gateway #19 §6.3 constraint 1 forbids a rule that keys on **where an artifact sits**, and this
decision is explicitly location-based. The two are compatible, but only because they are different
kinds of act, and the distinction is the whole defensibility of this decision:

- A **dismissal rule** inspects a collected artifact and drops it. Dropping it for its directory is
  what §1 rejected: it does not survive cross-examination, because the examiner cannot say what was
  dropped or why that location was uninteresting *for this artifact*.
- A **collection scope** is declared before anything is read. "These roots were enumerated" is a
  stated methodology, testable and reproducible, and it is what every tier-one tool does — KAPE
  targets are literally path globs, and AXIOM's Quick search is precisely a curated location set
  (§2.1).

**The condition this imposes:** the scope must be **enumerated in the report, as the actual list of
roots walked**, not merely described as "high-value locations". An examiner must be able to read the
exhibit and say exactly what was and was not looked at. A scope that is summarised rather than listed
is indistinguishable from a hidden denylist, and would fail the same cross-examination §1 was written
to survive.

### 7.3 The remaining §6 questions

- **Q4 — format.** Withdrawn; no sidecar file exists.
- **Q5 — Lab-Mode default.** Still open in one respect: the bulk parses are now targeted rather than
  whole-volume in both tiers, so the Live/Lab split is no longer about volume. The `crossplatform
  .deletedfiles` Live-tier 200,000-record whole-volume walk noted in §6 Q5 is removed by decision 3
  regardless of tier.
- **Q6 — existing caps.** `MftTimelineCollector`'s 1,000,000 and `MftDeletedCollector`'s 200,000 stay
  as hostile-input backstops. With targeted collection they should no longer be reached; any run that
  does reach one must name what it dropped, as today.
- **AXIOM's Quick / Full / Sector-level / Custom naming.** Not adopted. It implies a feature parity
  this tool does not have, and with collection now targeted by default the four-way distinction has
  no behaviour behind it.

### 7.4 What §2.2's finding still means

Unchanged and still the governing constraint on the report: **a static HTML document can never be the
review surface for a full-volume dataset.** This decision makes that a non-issue rather than a
tension — the exhibit carries findings from a targeted collection, which is a size the locked format
can actually render.


---

## 7.5 Implementation, 2026-09-02 — Option A of the §3.1 fork

`docs/HANDOFF-NOISE-AND-SCOPE.md` §3.1 put the fork as: **A** filter by resolved path before emitting
facts, or **B** traverse `$INDEX_ROOT`/`$INDEX_ALLOCATION` from the root down to the targeted paths
only. **A was built.** B remains a performance optimisation to reach for against a measurement, not on
principle — A already satisfies the decision (no clutter, targeted collection, roots enumerated), and
the walks still have to parse `$MFT` to resolve a parent chain at all.

**What the scope is.** `ForenSight.Modules.Common.NtfsCollectionScope`, applied by all three walks:

- The target volume is probed for `\Windows\System32`. **No such directory → DATA volume → walked in
  full**, because there is no OS layout to narrow against and narrowing one would drop exactly the
  evidence such a volume exists to hold. Same outcome when the volume cannot be probed at all: the
  check failing widens the scope, never narrows it.
- **On an OS volume the one narrowed tree is `\Windows`**, kept only at the subtrees that record an
  actor's action — `Prefetch`, `Tasks`, `System32\Tasks`, `Temp`, `INF`, `appcompat`, `Panther`,
  `debug`, `security`, `ServiceProfiles`, `System32\config`, `SysWOW64\config`, `System32\winevt`,
  `System32\drivers`, `System32\LogFiles`, `System32\sru`, `System32\spool`,
  `System32\wbem\Repository`, `System32\GroupPolicy`. Everything else beneath `\Windows` is vendor
  payload: component store, driver store, servicing and update caches, the assembly cache.
- **Everything else on the volume is in scope** — user profiles, program installs, `$Recycle.Bin`,
  files dropped straight at the volume root, and any other top-level directory whatever it is called,
  including one that has itself been deleted and survives only as an `$MFT` record.

**Why the scope is not a fixed list of blessed folder names.** That was the first shape written and it
was wrong: a case's evidence sits in `C:\Work` as readily as in `C:\Users`, and a name allowlist
drops it silently. Naming the one vendor tree instead is both the larger cut (the component store is
where the record count actually is) and the safer one.

**§7.2's condition is met by `NtfsCollectionScope.Describe`**, which every walk emits unconditionally:
it lists the volume root, each top-level directory present when the walk ran, and every `\Windows`
subtree, verbatim — then states the excluded count, that the exclusion is a declared scope rather than
a suppression rule, and how to reverse it. A whole-volume run says so in the same place, so the absence
of narrowing is disclosed too.

**Reversibility (§6.3 constraint 3):** `--all-filesystem-records`.

**Unlocated records are kept**, never dropped, and counted apart — a record whose parent chain does not
resolve cannot be shown to be out of scope, and dropping it would turn a resolver failure into missing
evidence.

**Side effect worth naming:** `$UsnJrnl` facts now carry a resolved `path`. They previously carried a
parent MFT entry number and nothing else, so an examiner could not locate a journal record and no
path-keyed rule could match one — the same gap `7abbbd5` closed for the two `$MFT` walks. The parent
chain is resolved through the raw reader's existing entry index (new `WindowsRawVolumeReader.EntryIndex`),
which comes from the `$MFT` parse that route already did for this volume, so it costs no second parse.
