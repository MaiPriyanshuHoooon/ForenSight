# Gateway Review #19 — Triage Noise Reduction (path exclusion, recency cutoff, report volume)

**Status:** **APPROVED and BUILT** (`analyzers/NoiseClassifier.cs`, `ReportBudget.cs`,
`Modules/Resources/noise-rules.json`). The original "PROPOSED — no code written" line was left
stale for weeks; corrected 2026-09-01.
**AMENDED 2026-09-01 — Q1 is REVERSED by operator decision. See §6 before relying on §5.**
**Prompted by:** `rpt-7`, measured on the Windows VM 2026-08-16. `scan -m all -t C:` produced
**203,411 facts in 3m 52s** and a **177 MB `report.html`** that the browser offers to kill, and that
headless Edge could not render in 10 minutes. **200,000** of those facts came from one sub-artifact:
`crossplatform.deletedfiles`' `$MFT` deleted-entry walk, which is hard-capped at `FactCap = 200_000`.

---

## 0. Framing — this gateway decides what an investigator is NOT shown

Every other gateway in this repo decided how to *find* evidence. This one decides what to **withhold**,
and that makes it the most dangerous one to get wrong. Three distinct mechanisms are on the table and
they carry very different risk:

| Mechanism | What it changes | Worst-case failure |
|---|---|---|
| **Path/system-noise exclusion** | Which files are *collected at all* | Evidence deliberately hidden in an excluded directory is never seen. This is a **known anti-forensics technique**, not a hypothetical. |
| **Recency cutoff** | Which files are collected, by age | The oldest evidence disappears — and in possession cases (IP theft, historic fraud) the oldest artifact is frequently the most probative. |
| **Report volume cap** | Which collected facts reach the HTML exhibit | Presentation only, *provided* `facts.json` stays complete and the omission is stated on the page. |

The third is a rendering decision. The first two are **evidentiary policy**. They must never be
indistinguishable from "we looked and found nothing" — the exact failure mode CLAUDE.md's Real-Host
Verification Gate exists to catch, applied to suppression instead of collection.

**The governing asymmetry:** a noisy report costs an investigator time. A silently filtered report costs
them the case, and costs the defence a legitimate challenge. Every option below is judged on whether a
defence expert reading the report can reconstruct **exactly what was excluded and why**.

---

## 1. Industry Standard — how tier-one tools reduce noise

- **Magnet OUTRIDER** — reduces noise by **targeting, not excluding**. Its scan is driven by a settings
  panel of ~26 toggles (the same table we replicated as A11), each naming an artifact class. Its
  file-content scanning is scoped to selected directories and file types rather than "everything minus
  a denylist". It publishes the settings used in the report, which is why the "what we did NOT look
  for" table exists in ours.
- **KAPE** — the purest expression of the philosophy: `.tkape` **Targets** enumerate the exact paths
  worth collecting. There is essentially no denylist, because the allowlist *is* the product. A KAPE
  operator adds targets to widen scope; they never subtract noise.
- **Velociraptor** — VQL artifacts with explicit globs, plus operator-supplied filters at query time.
  Noise reduction is a *query* concern, applied after collection, and always visible in the artifact
  definition.
- **FTK / EnCase / X-Ways** — reduce volume with the **KFF / known-good hash filter** (NSRL), not path
  rules. The distinction matters: a hash filter suppresses a file because it is *provably* an unmodified
  OS/vendor file, which survives cross-examination. A path rule suppresses it because of *where it
  sits*, which does not.
- **Autopsy** — "Ingest filters" let the examiner skip known file types/paths, but the filter is named in
  the case record and is opt-in per ingest job.

**The pattern across all five: volume is reduced by allowlisting what matters or by hash-proving
known-good — not by denylisting directories.** The one exception is transient-file exclusion during
*live* collection, where tools skip paths that are provably volatile scratch space.

---

## 2. Open-Source Baseline

- **UAC** (Unix-like Artifacts Collector) — YAML artifact definitions with explicit `path_pattern` and
  `exclude_path_pattern`. Exclusions exist, are declarative, and ship in a file the examiner can read.
- **AutoMacTC** — module-scoped collection; no global denylist.
- **Eric Zimmerman's tools** (MFTECmd, PECmd, …) — parse everything present and leave filtering to the
  analyst downstream, in Timeline Explorer. Deliberately no built-in suppression.
- **plaso/log2timeline** — collects broadly, then `psort` applies filters at *output* time. The separation
  is explicit: collection is complete, presentation is filtered.

**Baseline lesson: where exclusions exist (UAC), they are declarative data, not compiled-in constants —
and the full pattern list is inspectable.** Where they don't (Zimmerman, plaso), the tool collects
completely and filters at presentation.

---

## 3. Magnet OUTRIDER cross-reference (highest weight — closest analog)

The real OUTRIDER 4.2.0 report read on 2026-08-07 (a live Win10 host) is the reference. What it does:

1. **It does not dump the filesystem.** Its "Collected Files" list is a curated set of artifact classes.
   Our `-m all` run emitted 200,000 deleted-file records because we walk the entire `$MFT`; OUTRIDER has
   no equivalent firehose in its default triage profile.
2. **Every reduction is a named setting in the report.** The settings table is how the examiner and the
   court see what was off. We already ship this table (A11) — it is the natural home for any filter this
   gateway approves.
3. **Its volume control is scope selection, made before the scan**, by an operator who is told what each
   toggle costs. It is not a silent post-hoc trim.
4. **Recency:** OUTRIDER does not apply a global age cutoff to artifact collection. Time filtering is an
   analyst action on the results.

**Read-across:** OUTRIDER solves our exact problem — a reviewable on-scene report — by **collecting less
on purpose, visibly**, not by filtering more invisibly. Our 200k-fact firehose is the anomaly, and the
`$MFT` deleted walk is where the volume actually comes from.

---

## 4. Architectural Options

### Option A — Denylist + global recency cutoff, applied at collection (the literal request)

A compiled-in list of high-churn Windows paths (`\Windows\WinSxS`, `\Windows\Temp`,
`\Windows\SoftwareDistribution`, `\Windows\Installer`, `\Windows\servicing`, `\ProgramData\Package Cache`,
per-user `\AppData\Local\Temp`, `\AppData\Local\Microsoft\Windows\INetCache`, browser cache dirs) skipped
during enumeration, plus a `--since <days>` cutoff dropping any artifact older than N days.

- **Pro:** biggest, cheapest volume reduction. Directly kills the WinSxS churn that already poisoned our
  PII analyzer (54,457 false phone matches from WinSxS build numbers).
- **Con:** collection-time exclusion means the evidence **never enters `facts.json`** either, so the
  complete record is gone, not just the view. A file planted in `\Windows\Temp` — the single most
  common place to hide one — is invisible. A recency cutoff at collection destroys the historic tail
  that possession cases live on.
- **Verdict:** rejected as specified. No tier-one tool suppresses at collection without hash proof.

### Option B — Collect everything; classify noise; suppress at *presentation* only

Collection is unchanged, so `facts.json` stays the complete evidentiary record. Every fact gains a
`noise_class` field set by an analyzer: `system-churn` (matched a known high-churn path rule),
`stale` (older than the recency threshold), or absent. The report **defaults to hiding** classified
facts behind a per-table toggle, with the counts stated inline.

- **Pro:** nothing is ever lost; the exhibit is quiet by default and complete on one click; a defence
  expert can reconstruct exactly what was hidden and re-include it from the same file. Matches
  plaso/psort and Autopsy's separation of collection from presentation.
- **Con:** does nothing about the 177 MB file or the load time — every fact is still in the blob. Solves
  the *noise* complaint but not the *performance* one.

### Option C — Option B's classification, plus a report-volume budget with paging and a hard evidentiary floor (Recommended)

Three layers, each with a different job:

1. **Collect everything, unchanged.** `facts.json` remains the complete record. This is the invariant
   the other two layers are allowed to trade against.
2. **Noise classification as an analyzer** (`analyzers/NoiseClassifier`), not a collector filter. Two rule
   families, both **data-driven** (an embedded JSON rule file, overridable from the sidecar like the
   keyword lists already are — the UAC lesson):
   - **Path rules** — per-OS high-churn directory globs, each rule carrying a `reason` string that is
     printed, never a bare boolean.
   - **Recency rule** — `--since <days>` (default **off**), classifying rather than dropping.
3. **Report volume budget.** The HTML exhibit carries at most **N facts per sub-artifact** (proposed
   default 5,000), chosen in this priority order, with **pagination** across whatever is carried:
   - **Floor, absolute:** every fact at severity **Medium or above**, every keyword/hash/PII hit, and
     every fact from a Critical class (FDE/IoC) is carried **regardless of the budget and
     regardless of noise class**. The cap can only ever drop unflagged, Low-severity facts.
   - Then unclassified Low facts, newest first.
   - Then noise-classified facts, if budget remains.
   - Any sub-artifact that was trimmed states **"showing X of Y — the complete set is in
     facts.json"** above its table, and the same statement is written to the footprint log.

- **Pro:** fixes all three complaints at once — noise, file size, and first-paint time — while making it
  structurally impossible for the cap to hide a finding. The severity floor is the part that makes this
  defensible: the only facts that can ever be omitted from the exhibit are ones no analyzer flagged.
- **Con:** the most work of the three. Needs an analyzer, a rule file, a payload-schema addition
  (`report-data-contract.md` change), and frontend paging.
- **Note:** it does **not** reduce `facts.json` (168 MB). That is correct — it is the record, not the
  exhibit — but it means "the complete set is in facts.json" must be a link the report actually makes
  usable, not a phrase.

---

## 5. Proposed decisions (pending approval — nothing is locked)

- **Q1 — Suppression point.** ~~Classify at analysis, suppress at presentation. **Never exclude at
  collection.** `facts.json` is always complete.~~ **SUPERSEDED 2026-09-01 — see §6.** Noise is now
  dismissed at COLLECTION and never reaches `facts.json`.
- **Q2 — Path rules.** Embedded JSON, sidecar-overridable, every rule carrying a printed `reason`. The
  full active rule list is rendered in the report's scan-settings table (A11), so "what we did not show"
  is as visible as "what we did not look for".
- **Q3 — Recency.** `--since <days>`, **default OFF**. When on, it classifies as `stale` and hides by
  default; it never drops. Its value appears in the settings table. Rationale: a default-on age filter
  would silently change what every scan reports.
- **Q4 — Report budget.** 5,000 facts per sub-artifact, with the **severity floor above it** — flagged
  facts are never subject to the cap. Paginated in the UI so an investigator can walk the whole carried
  set.
- **Q5 — The real firehose.** `MftDeletedCollector`'s `FactCap = 200_000` is the actual source of the
  177 MB file. Propose lowering the **report-carried** share via Q4 while leaving the collector's cap
  alone, and revisiting the collector cap separately — it is a collection decision, not a noise one.
- **Q6 — Disclosure wording.** Every trimmed table and every noise rule that fired emits a footprint
  entry. A report where nothing was hidden must say so too, so the absence of a notice is meaningful.
- **Q7 — Known-good hashes.** The tier-one answer to noise is NSRL (`#4-1`, `X1` in `PRIORITY-BUILD.md`),
  not path rules. Path rules are the pragmatic stand-in until the mmap hash store exists; this gateway
  does not replace that work, and the report should say which of the two suppressed a given file.

**Open question for you:** Q4's default of 5,000 per sub-artifact is a guess. On the measured run it
would cut the exhibit from 203,411 facts to roughly 15–20k — a ~10 MB report instead of 177 MB. If you
want the on-scene exhibit smaller still, say the number and I will size it to that instead.

---

Please review this structural gap analysis and blueprint comparison. Once you approve or modify these requirements, I will provide the step-by-step C# architecture plan and execution blocks to build this module from scratch.

---

## 6. Amendment, 2026-09-01 — targeted collection; noise is dismissed, not recorded

**Operator decision, recorded verbatim in effect:** collection becomes *targeted artifact collection*.
Forensic noise and clutter are **dismissed at collection** and are never written to `facts.json`,
because carrying them makes the scan long and the record unusable. The report's per-sub-artifact cap
stays at 5,000; facts beyond that cap still go to `facts.json`, which remains the fuller record **of
the targeted collection**.

### 6.1 What this changes

| | Before (§5 Q1) | After (this amendment) |
|---|---|---|
| Where noise is suppressed | At presentation, by the analyzer's `noise_class` toggle | **At collection** |
| Does noise reach `facts.json`? | Yes — it was the complete record of everything walked | **No** |
| What `facts.json` means | Everything the collectors saw | Everything the **targeted collection** kept |
| Report cap | 5,000 per sub-artifact, severity floor above it | Unchanged |
| Facts over the cap | In `facts.json` | Unchanged — still in `facts.json` |

### 6.2 What it costs, stated plainly

§0 of this gateway judged every option on whether "a defence expert reading the report can reconstruct
exactly what was excluded and why". Under §5 Q1 they could reconstruct it *from the file* — the rows
were there, merely hidden. **They no longer can.** A dismissed record exists nowhere in the output.

The concrete exposure §0 named is real and is now accepted: **a file deliberately placed in a
dismissed class is not recorded.** That is a known anti-forensics technique, not a hypothetical. The
decision is that the cost of an unusable 620 MB record dominated by Windows servicing churn is higher
than that exposure — which is a legitimate call, but it is a **trade**, not a free win, and this
section exists so nobody later mistakes it for one.

### 6.3 The four constraints that make it defensible

Because the record no longer holds the evidence of its own filtering, the disclosure has to do that job
instead. A dismissal rule is only permitted if it meets **all four**:

1. **It keys on what an artifact provably IS, never on where it sits.** A vendor component identity
   (`~31bf3856ad364e35~arm64~~10.0.26100.1742`) or an extension only Windows servicing emits is a
   statement about the artifact. `\Windows\Temp` is a statement about a location, and §1 already
   established why that does not survive cross-examination. This is the KFF/NSRL posture from §1,
   applied without a hash set.
2. **Every dismissal is counted and disclosed in the footprint log**, per sub-artifact, naming the rule
   and the exact number. Silence means nothing was dismissed, so the absence of a notice stays
   meaningful (§5 Q6 survives unchanged).
3. **Every dismissal is reversible from the command line** — a documented opt-out re-runs the scan with
   the class included, so no artifact is ever permanently unreachable by the tool.
4. **A severity floor still wins.** Nothing an analyzer would flag may be dismissed. Where a rule cannot
   be evaluated before analysis, the rule does not run.

### 6.4 Already built under this amendment

`Modules/Common/ServicingArtifactFilter.cs` (commit `8cb839b`), wired into the three whole-volume NTFS
walks and on by default in **both CLI and GUI**:

- **NTFS `$MFT` (Deleted)** — 99.97% of its 200,000 reported records were `.cat`/`.manifest`/`.mum`
  component-store churn, which consumed the module's entire cap before the walk reached a single user
  document. This was a **correctness failure**, not a volume one: the module exists to recover deleted
  *user* content and could not.
- **File Activity Timeline** — 62.4% of 310,672. **NTFS `$UsnJrnl`** — 54.2% of 165,837.
- It also dismisses `forensight-content-scratch-*`, this tool's own scratch directories, which the
  deleted walk had been reporting as recovered evidence. That one is dismissed even under the opt-out.

Disclosure per constraint 2, opt-out `--keep-servicing-artifacts` per constraint 3.

### 6.5 Still to do under this amendment

- **Event Record** — 58.6% of the 3,493 collected came from
  `Microsoft-Windows-Security-LessPrivilegedAppContainer/Operational`, a diagnostic channel of no
  investigative value. Needs a channel/event-ID target list built from the codified high-value set
  (4624, 4625, 4672, 4688, 4720, 4728, 4732, 4698, 4702, 4768, 4776, 5140, 5145, 1102, 4104, Sysmon).
- **The noise classifier is inert on 98.96% of facts.** Its rules match on path fields
  (`path`, `file_path`, …) that the three NTFS walks never emit — they carry `file_name` plus
  `parent_record_number` only. Every rule in `noise-rules.json` therefore matched nothing on the
  measured sweep. Resolving the `$MFT` parent chain to a full path would fix that *and* make the facts
  usable to an examiner, who currently cannot locate any file the timeline reports.
- **Gateway #24** (`triage-collection-scope.md`) was written while §5 Q1 still held, so its Option C is
  argued as "relocate the record, do not exclude it". That argument is now weaker than it needs to be —
  under this amendment, dismissal is permitted outright. #24 should be re-read in that light.

