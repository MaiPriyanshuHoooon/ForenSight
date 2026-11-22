# ForenSight Writing Standard

This standard covers every sentence and label an investigator reads: the HTML report, the C# text that lands in it (footprint lines, findings, correlation rules, the Triage Assessment, coverage and status notes), the desktop GUI, the CLI and the manual. Every module, every OS report (Windows, macOS, Linux, iPhone, Android) and every new feature must meet it. It was adopted on 2026-11-19 (operator decisions in `docs/HANDOFF-WORDING-PASS.md`).

**The reader** is a police or investigating officer in India. They are often not a forensic specialist, and they read the report cold, on scene or in court. If a sentence does not help that reader act, delete it.

## 1. Register

- Write neutral, factual, third-person text. Never use "you", "your", "we", "the tool", "let's", or an exclamation mark.
- Write instructions in the imperative: "Keep the device powered on." "Record the wallet addresses."
- Use the active voice with a clear subject. Use the present tense for results ("3 findings link 9 artifacts") and the past tense for actions taken ("The scan read 412 files").
- Use British/Indian spelling, with one exception: write **artifact**, never "artifact" (operator, 2026-11-21). Otherwise British: organisation, colour, analyse, analyser, licence (noun), recognise, behaviour, favourite, catalogue.
- Don't use all-caps for emphasis ("ZERO", "NEVER", "NOT"). The fixed status values (SEIZE, REVIEW ON SCENE, LOW PRIORITY, LICENCE REFUSED) and the print stamps (PARTIAL EXHIBIT, SUMMARY EXHIBIT) stay in capitals.
- Don't put developer references in user text: no `Gateway #`, `§`, `CLAUDE.md`, milestone codes (W2, P5, B2c, Q7), build history ("Before 2026-09-18…"), or raw enum and field names (`Sid`, `Sha1`, `IncompleteReason`).
- Expand every acronym on first use in each view: "Full-Disk Encryption (FDE)". Common terms (USB, PDF, URL, IP address) need no expansion.
- Write numbers as digits with grouping ("17,700"). Use the singular or plural correctly; avoid "fact(s)" constructions where the count is known.

## 2. No intent, no opinion

State what the artifact **records**, never why a person did it.

| Don't write | Write |
|---|---|
| Shows files the user chose to delete | Records files moved to the Recycle Bin and the time of each move |
| Recently Deleted and hidden items are often the ones someone wanted out of sight | Records items in the Recently Deleted and Hidden albums |
| Notes are where people keep passwords | Note bodies can contain account details, addresses and other personal data |
| May reveal browsing the user tried to erase | Recovers browsing history entries that are no longer in the live history |
| Suggests the machine was compromised | 2 indicator matches were recorded in the running processes |

**Banned words.** These are never used in tool-authored text, in any surface. They are enforced by tests.

- **Evaluative:** suggests, indicates, consistent with, supports, malicious, suspect, possessed, exfiltrated, deliberately, because, in order to, clean, safe, innocent, guilty, likely, probability, criminal.
- **Intent:** chose, wanted, tried to, intended, in order to hide, someone, out of sight.
  - The rule is about attributing motive, not about these words as such.
  - "Hidden" is allowed when it is a recorded attribute: a hidden file, the Hidden album.

Use instead: records, shows an entry for, matches, lists, contains, was recorded, links, was found, was not found.

## 3. Glossary — one term per concept

| Concept | Term | Replaces (never shown) |
|---|---|---|
| One collected row | **artifact** ("17,700 artifacts collected") | artifact, fact, record (as a count of rows), item |
| An evidence kind (Prefetch, Shell History) | **artifact type** | sub-artifact, artifact type |
| A unit that collects | **module** | collector |
| A unit that scores | **analyser** | analyzer |
| An artifact the analysers scored with a severity | **finding** | hit (for a scored item) |
| Linked artifacts that describe one act | **correlated finding**, made of numbered **steps** | chain, island, flow |
| What joins two steps | **link**: "same file path", "same hash", "same user account" | join key, raw key names |
| A match against a loaded list or rule | **indicator match** | IoC hit, watchlist hit |
| A keyword or pattern match in content | **keyword match**, **pattern match** | hit |
| Rows removed as operating-system activity | **excluded as system activity** | system noise, noise removed, dismissed |
| The scan's own side-effect record | **Scan Activity Log** | footprint, footprint log, disclosure log |
| What the scan reached and did not reach | **Scan Coverage** | what the tool did, what was searched |
| The SEIZE / REVIEW ON SCENE / LOW PRIORITY card | **Triage Assessment** | verdict, triage verdict |
| Its five scored areas | **assessment areas**: Malware and Unauthorised Access, Anti-Forensics, File Sharing and Transfer, Money and Cryptocurrency, Hash and Keyword Matches | lenses, Compromise, Content of Interest, Data Movement |
| The level of a finding | **severity**: Low, Medium, High, Critical | tier (in prose) |
| How well a finding is validated | **confidence** | — |
| A correlation or scoring rule | **rule** (ID + plain name: "COR-ACCTABUSE-01 Account Abuse") | playbook |
| The module or file an artifact came from | **source** | — |
| A module's end state | **Completed**, **Completed with errors**, **Stopped by operator**, **Not run** (with its reason) | did not finish cleanly, incomplete, ran to completion |
| Encoded report data (error messages only) | **report data** | island |

File and data names keep their names: `facts.json`, `footprint.json`, `case.sqlite`, `SHA256SUMS.txt`, rule IDs, field keys, and every evidence value.

## 4. Screen names

| Screen | Name | Screen | Name |
|---|---|---|---|
| `#/dashboard` | Dashboard | `#/correlation` | Correlated Findings |
| `#/constellation` | Evidence Map | `#/gallery` | Media Gallery |
| `#/story` | Timeline | `#/critical` | Critical Findings |
| `#/machine` | System Summary | `#/malware` | Malware Detection |
| `#/activity` | User Activity | `#/search` | Search |
| `#/network` | Network Activity | `#/integrity` | Scan Integrity |
| `#/device` | Device Summary | `#/calls` | Call Logs |
| `#/call-network` | Call Network | `#/money` | Financial Activity |

The sidebar captions are **Modules** and **Analysers**. Routes don't change.

**Artifact-type names** are data keys and are never renamed at source. Where a name is unclear or misspelt, one display-alias map shows a clean name in its place; the key stays in exports and tooltips.

## 5. Structure — say each fact once

| Place | Holds | Rule |
|---|---|---|
| **Heading** | The conclusion | A Title Case noun phrase of 3–8 words: "Priority Findings", "Scan Coverage" |
| **Summary line** | One sentence of context | Never repeats the heading |
| **Details** | Evidence | A Field \| Value list or a table, with no narrative that repeats the summary |
| **Strip, graph, chart** | Labels only | No sentences. One reading line under the chart at most |

When one point appears in two places, keep the better place and delete the other.

**Labels, buttons and column headers** are Title Case: "Open Details", "Clear Filters", "File Path". **Body text** is sentence case. A body is one sentence, two at most.

## 6. Fixed patterns

| Kind | Pattern | Example |
|---|---|---|
| Empty | No *things* recorded. | "No network connections recorded." |
| Empty after filtering | No *things* match these filters. | "No findings match these filters." |
| Error | Unable to load *thing*. *Cause, if known.* *One action.* | "Unable to load correlated findings. The report data is damaged. The full record is in facts.json." |
| Loading | Loading *thing*… | "Loading findings…" |
| Not run | Not run: *reason*. | "Not run: included in Event Logs (Lab)." |
| Control hint | What the control does, in a few words | "Drag to pan. Scroll to zoom." (never "drag a node and it stays") |

**Coverage cards** always use these rows, in this order. Each row is a short phrase or a number, never a paragraph:

> **Scanned** · **Not Scanned** (what, and why) · **Method** · **Engine and Rule Version** (or "Not recorded") · **Result** · **Limitations**

**Artifact descriptions** (`sub-artifact-briefs.json`) always use three parts:

| Part | JSON key | Content |
|---|---|---|
| **Description** | `summary` | One sentence: what the artifact is |
| **Data Recorded** | `shows` | A list of short noun phrases |
| **Investigative Relevance** | `matters` | One neutral sentence on what it can establish, with no motive |

**Absence is not innocence.** When nothing is found, say exactly what was checked: "No indicator matches in 412 scanned files." Never write "clean" or "safe", and never treat "not examined" as "nothing found".

## 7. Constraints on rewriting

- **Layout is frozen (operator, 2026-11-20).** Card positions, card sizes, the large SEIZE card and the large keywords stay exactly as they are; this standard changes words, not layout. Repeats and filler inside a card are deleted, and long paragraphs shrink to one short sentence. The only approved structural changes are listed in `docs/HANDOFF-WORDING-PASS.md` §3, plus any module the operator names for a redesign round, which follows `docs/REPORT-REDESIGN-PRINCIPLES.md`.
- **Plain wording on findings screens.** On the Dashboard, Correlated Findings, Flow strip and Timeline, a step says what happened in plain words: the rule's step name ("Account created", "Signed in", "Program ran", "Set to start automatically"), not the artifact-type name ("Account Changes", "Logon Events"). The sidebar and artifact pages keep the standard artifact-type names examiners search for (Prefetch, ShellBags, UserAssist).
- **Tone reference.** Write the way a commercial triage product presents findings: short labels, one-line facts, no explanation an investigator does not need to act. Prefer common words ("move funds", not "transact").

- Never change evidence: paths, hashes, timestamps, rule IDs, field values or anything extracted from the device.
- Never state what the scan did not do. Check the code before describing a method, a count or a coverage claim.
- Keep new text within about 120% of the old length, unless an approved restructure owns the layout.
- Keep `${…}` variables intact.
- **Machine-read prefixes are frozen.** Code parses these footprint lines, so the text up to and including each marker must stay byte-identical. Rewrite only the prose after it. Any regex that reads them must accept both the old and the new wording, so older reports still parse.
  - `System-noise drop: N fact` (dashboard.js)
  - `YARA: N candidate(s), N scanned, N matched, …` (malware.js)
  - `known-good suppression matched N fact` and the malware scope markers (malware.js `SCOPE_MARKERS`)
  - `Keyword/Hash: loaded ` (CorrelationVerdict.cs)
  - `Not run: ` (ModuleRun.NotRunPrefix)
  - `Phone indicators` (phone.js)
  - `could not resolve a raw block device for volume '` and `Spotlight Store: '` (mac-volumes.js)
  - `crypto address watchlist` (CorrelationEngine.cs)
  - the run-identity line (RunIdentity.cs): reworded once to `Scan identity (…Triage Assessment): `; `TryParse` accepts it and the old `Run identity (…the verdict): ` through `LegacyPrefix`
  - `not evaluable`, `did not run`, `0 rows`, `not applicable` (correlation-summary.js, correlation-verdict.js)
  - text the report reads back (each reader accepts the old and new wording): `Not run: included in ` (shell/names.js), `checked against N artifacts)` (modules/phone.js), the hashing-scope lines `files were not hashed`, `no known-bad set is loaded` and the YARA Lab-only line (malware.js `SCOPE_MARKERS`), `Several Matches on One Item — ` (insight-story.js), the keyword-analyser not-run line (verdict-hero.js)
- **Before rewording any C# string, grep the front end for a regex or `includes` that reads it.** The 2026-11 wording pass broke six such readers silently.

## 8. Enforcement

- `src/report-template/test/wording.test.mjs` checks the briefs, the field labels, the screen names and the string literals in `src/next/**` for banned words, jargon, second person, American spellings and developer references.
- C# tests check correlation, verdict and footprint text against the banned-word list, and check source string literals for developer references.
- A new module or screen is not done until its text passes this standard. This is a row in the CLAUDE.md "Global standards" table.
