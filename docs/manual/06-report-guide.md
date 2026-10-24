# 6 — Reading the report

`report.html` is a **single self-contained file**. Tailwind CSS is precompiled and inlined, Chart.js
is vendored and inlined, fonts are embedded. It opens in any browser with **no network connection**,
which is what makes it viable as an exhibit handed to someone else.

---

## 6.1 Structure

| Section | Contents |
|---|---|
| **Top bar** | Case number, host OS, scan start |
| **Dashboard** | Fact counts, severity distribution, module coverage |
| **Findings** | Everything scored, severity-ranked |
| **Critical Hits** | Every High/Critical finding, gathered across modules |
| **Malware Detection** | The malware pipeline read end to end — see below |
| **Artefacts** | Three-level navigation: module → sub-artifact → facts |
| **Scan metadata** | Tool version, case number, start/end, duration, fact count, `facts.json` SHA-256 |
| **Footprint log** | Every side effect, and every capability deliberately not used |

The artefact navigation is **generated from the data**. A module that emits a new sub-artifact name
appears automatically — nothing is hardcoded.

### Malware Detection

The malware pipeline's results are produced by two different modules — File Types computes the
fingerprints and flags extension/content mismatches, the keyword/hash analyzer resolves those
fingerprints against known-good and known-bad sets and runs YARA. Filed only that way, an
investigator asking *"did you find malware?"* had to already know to look under a section called
Keyword Hits.

This view gathers them and reads in pipeline order: how many files were fingerprinted, how many
known-good cleared, what matched known-bad, what YARA caught, and which files' contents contradicted
their names. It **selects** facts, it never duplicates or re-files them — every row still names the
module that collected it, and the same fact still appears under that module's own tables.

Two things it is careful about, both of which decide whether an empty result means anything:

- **"No file was fingerprinted" is shown differently from "nothing matched."** Hashing only runs when
  a known-bad set is loaded on the sidecar; a known-good set alone never promotes a file to a full
  read. A scan that hashed nothing cannot have found anything, and says so in those words.
- **The scope disclosures are reproduced from the footprint log verbatim**, not paraphrased. A folder
  outside the sweep, a file above the 500 MB cap, or a format skipped as inert was never examined —
  and an operator relying on that statement must read the scan's own words, not this view's summary
  of them.

---

## 6.2 Severity

| Tier | Meaning |
|---|---|
| Low | Contextual |
| Medium | Notable — a keyword hit, an unverified PII shape |
| High | Confirmed — checksum-validated identifier, known-bad hash, YARA hit |
| Critical | Immediate attention |

Critical carries two separable classes on the same tier: **Critical-FDE** and **Critical-IoC**.
Same colour, distinguishable in the tables and charts.

**Medium versus High is always a checksum, never a heuristic.** A 16-digit run that looks like a card
is Medium; the same run passing Luhn *and* carrying a real issuer prefix is High. Bitcoin addresses
are promoted on Base58Check or bech32; Ethereum on EIP-55 mixed-case. An all-lowercase Ethereum
address carries no checksum information and therefore correctly stays Medium — that is not a
downgrade, it is an accurate statement of what is known.

---

## 6.3 Read the footprint log

**This is the section that makes the rest of the report defensible, and it is the one most likely to
be skipped.**

It records:

- Every child process spawned, with its argument array
- Every elevation used
- Every network packet emitted, with subnet and count
- Every read promoted from metadata to full content, with the file and its size
- Every tier skipped, and **why**
- Every capability **deliberately not used** — including that the external IP was not sought
- Unavoidable traces, such as the Windows Prefetch entry created by running the executable

### Why "found nothing" is not a conclusion on its own

The codebase's correctness rule is *degrade to empty and disclose, never throw*. Its consequence:
**a broken collector and a correct-but-empty collector are indistinguishable in the findings.** No
exception, no error, just nothing — which is a legitimate forensic result.

The footprint is what separates them:

> `macOS FSEvents: listing '/System/Volumes/Data/.fseventsd' failed (UnauthorizedAccessException) —`
> `likely needs Full Disk Access (TCC) or elevation. Skipped, other volumes unaffected.`

versus a module that ran and genuinely found nothing. **Before concluding an artefact was absent,
confirm the footprint says the tool actually looked.**

---

## 6.4 Scan metadata and provenance

`report.html` prints as a **summary** by default. A full-record print of a real scan runs to roughly
1,700 pages (measured: 57,989 facts on a Linux sweep). Omitting rows from an evidence document is
only defensible if the omission is **stated and verifiable**, so the summary cites the complete
record instead of reproducing it:

| Field | Meaning |
|---|---|
| `FactsFileFactCount` | Total facts in `facts.json` — the untrimmed count |
| `FactsFileSha256` | SHA-256 of `facts.json`, hashed **in-stream** over the bytes handed to the OS as they were written (not read back from disk); only the byte count is checked against the closed file's length |

Hashing after the write is deliberate. Hashing the in-memory list instead would attest to something
that was never on disk. A reviewer can verify independently:

```bash
shasum -a 256 facts.json          # macOS / Linux
certutil -hashfile facts.json SHA256   # Windows
```

If a hash cannot be computed it degrades to null and is disclosed — never a failed scan.

**Verify the whole folder.** Scan Integrity → *Output files and verification* names
`SHA256SUMS.txt`. The run writes it last, after every other file in the output folder is final. It
holds the SHA-256 of each file there, `case.sqlite` and carved files included, and does not list
itself. An `UNREADABLE` line names a path it could not hash or deliberately skipped, with the reason;
`shasum -c` prints it as an improperly formatted line. The report is written before the manifest, so
it cannot confirm the manifest exists. From inside the folder:

```bash
shasum -a 256 -c SHA256SUMS.txt   # macOS
sha256sum -c SHA256SUMS.txt       # Linux
```

On Windows, compare `Get-FileHash -Algorithm SHA256 <file>` with that file's line.

### Per-module hashes (`hashes/`)

The output folder also holds `hashes/`, one CSV per module that hashed something during the scan
(`hashes/crossplatform.filecategory.csv`, `hashes/crossplatform.deletedfiles.csv`, and so on), and a
short `README.txt`. These files are not part of `report.html`. Open them in a spreadsheet or with
`grep` to look up a file's hash.

| Column | Meaning |
|---|---|
| Sub-Artifact | The report section the row came from |
| Object Hashed | What the digest covers: a target file read at its path, a source document, an email attachment, a deleted file body recovered from the volume, or a file this run wrote into the output folder (carved body, RAM image, page/hibernation copy) |
| File Path | Where the object is. For a file this run wrote, the path it was written to |
| File Size (bytes) | Bytes hashed, where the module recorded it |
| MD5, SHA-256 | The digests, lowercase hex. Some objects carry only SHA-256 |
| SHA-1 | Only in `windows.artifacts.csv`: the SHA-1 Windows recorded in Amcache over the first 31,457,280 bytes of the file. ForenSight did not compute it, so MD5 and SHA-256 are empty on those rows |
| Record / Container | What locates a row the path alone does not: the `$MFT` record of a deleted file, the message an attachment came from, the module a hash match came from, the source of an exported copy |
| Known-Bad Match | The hashset that matched (carving and hash-match analyzer files only) |

Each object is one row per module; the same file can appear in more than one module's CSV. Apart from
the Amcache SHA-1, these are ForenSight's own reads during the scan, with the access-time posture the footprint log discloses.
They are **not** an image or volume hash, and a live file that changed afterwards hashes differently.
Digests that do not describe a file or byte object are left out, and the footprint log counts them
per sub-artifact. A cell that starts with `=`, `+`, `-`, `@`, tab or CR has a leading `'` so a
spreadsheet shows it rather than running it. `report.html` is written before the manifest and cannot
carry its own hash; its SHA-256, and that of every CSV in `hashes/`, is in `SHA256SUMS.txt`.

### Time zone

The report opens in the zone chosen at scan time, for example `Asia/Kolkata (UTC+05:30)`. Every
instant shows as wall-clock time with its offset. The switch in any table header flips the whole
report to UTC and back. Search finds a timestamp typed in either spelling. Only the display changes:
the expanded value still shows the collected UTC string, and CSV/JSON export, `facts.json` and
`case.sqlite` stay UTC.

---

## 6.5 Noise, staleness and the report budget

Three layers reduce volume without ever losing data.

**1. Noise classification.** Facts matching known-noise rules are tagged and hidden behind a toggle.
Nothing is dropped — this only *adds* two fields.

**2. Staleness (`--since <days>`).** Facts older than N days are tagged stale and hidden behind the
same toggle. **Never dropped** — they stay in the report one click away and in `facts.json` in full.
Off by default: an age cutoff running on every scan would quietly hide the historic tail that
possession cases depend on.

**3. Report budget (`--report-fact-cap`, default 5000/sub-artifact).** Caps what is *inlined into the
HTML*, applied **after** `facts.json` is already on disk. The cap is **ABSOLUTE, findings included**:
facts scored Medium or above, and every Critical finding, get **FIRST CLAIM** on it — most severe
first, newest first within a tier — so unflagged facts are only shown once every finding already is.
A table whose findings alone exceed the cap still trims, from its least severe/oldest end, and says
so on its face.

The cap exists because a full-system scan produced a **177 MB report no browser could open**. Every
truncation is recorded and displayed. An analyzer sub-artifact that mixes hits found *inside an
extracted document* with hits found elsewhere on the system is capped as two independent partitions
— one for each — because the report splits those hits into separate views ("Document Extraction" vs.
the analyzer's own view, e.g. "PII Hit"); each view's banner states only the carried/total for the
rows that view actually shows. "Files With No Findings" is budgeted the same way: when the
document-extraction module exceeds the cap, only files with no surviving document hit are carried
(files with hits appear as their hit rows under "Document Extraction"; their bodies stay in
`facts.json`), and that view's banner counts exactly those files.

**`facts.json` is never capped, never noise-filtered, never staleness-filtered.** It is written
before any of these layers apply. It is the record; the report is the exhibit.

---

## 6.6 Printing

A `@media print` stylesheet flattens glassmorphism, blur and glow to a clean document. Wide content —
tables, diagrams, code blocks — scrolls inside its own container so the page body never scrolls
horizontally, on screen or on paper.

Print is always light, whichever screen theme is active.

## 6.6a Light and dark themes

By default, the report follows the operating system's light or dark setting. The Light and Dark icons
left of **Export** override it. Theming changes only presentation, never the data.

Choosing Light or Dark saves `forensight-theme` in the browser's `localStorage` for that viewer.
This is the only write the report makes, and it happens
only when someone clicks the toggle. **Open reports on a reviewer workstation, not the target.** On
the target machine, clicking the toggle writes that value into the suspect's browser profile.

---

## 6.7 A worked example

From the sample Lab-Mode scan in this repository:

```
facts        43,251
findings        483
   PII Hit      320      ← Medium; High where a checksum validated
   Keyword Hit   90      ← Medium
   Regex Hit     56      ← Medium
   Hash Match     6      ← High (set severity from the .high.txt filename suffix)
   YARA Hit       4      ← High
   Binary Integrity Heuristic  5
   Potential Encrypted Container (heuristic — not confirmable)  1   ← Medium, verbatim label
   Active Full-Disk Encryption 1   ← Critical-FDE
```

Two things to read out of that shape:

**483 findings from 43,251 facts is about 1%.** That ratio is the product of the precision work — an
earlier build of the same scan produced 39,321 findings from one over-broad sidecar regex, and a
findings list that size is not triage, it is a second haystack.

**The verbatim label** *"Potential Encrypted Container (heuristic — not confirmable)"* is required
wording, not a description someone chose. It states what the finding is worth. Promoting it to High
would need a chi-squared discriminator that is not implemented, so the label says so rather than
implying a confidence the tool does not have.
