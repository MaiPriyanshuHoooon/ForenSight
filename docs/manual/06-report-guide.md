# 6 — Reading the report

`report.html` is a **single self-contained file**. Tailwind CSS is precompiled and inlined, Chart.js
is vendored and inlined, and fonts are embedded. It opens in any browser with no network connection,
so it can be handed to another person as an exhibit.

---

## 6.1 Structure

The left navigation lists these screens, in this order.

| Screen | Contents |
|---|---|
| **Dashboard** | The Triage Assessment, critical items, scan activity and totals |
| **Evidence Map** | An interactive map of artifacts and the links between them |
| **Timeline** | Dated artifacts in time order |
| **System Summary** | The examined computer: volumes, accounts, devices and Scan Coverage |
| **User Activity** | Artifacts that record acts by a person or account |
| **Network Activity** | Network connections, interfaces and related artifacts |
| **Correlated Findings** | Linked artifacts that describe one act, shown as numbered steps |
| **Media Gallery** | Pictures found in the artifacts. The entry appears only when the artifacts include at least one picture |
| **Critical Findings** | Every High and Critical finding, gathered across modules |
| **Malware Detection** | The malware pipeline read end to end (see below) |
| **Keys & Secrets** | What unlocks something: drives and containers, wallets, network and device passwords, private keys (see below) |
| **Search** | Search across the report's artifacts |
| **Modules** and **Analysers** | Each module and analyser, expanding to its artifact types and their artifacts |
| **Scan Integrity** | Scan metadata, output file hashes, module results, scan settings and the Scan Activity Log |

A phone report replaces Timeline, System Summary, User Activity and Network Activity with **Device Summary**,
**Call Logs**, **Call Network** and **Financial Activity**.

The navigation under Modules and Analysers is generated from the data. A module that emits a new artifact
type appears automatically, and no list is hardcoded.

### Malware Detection

Two modules produce the malware pipeline's results. File Types computes the
fingerprints and records extension and content mismatches. The keyword and hash analyser resolves those
fingerprints against known-good and known-bad sets and runs YARA. Filed under those modules alone, the
results were hard to find from the question "was malware found?".

This screen gathers them and reads in pipeline order: how many files were fingerprinted, how many
were suppressed as known-good, what matched known-bad, what YARA matched, and which files' contents differ from
their names. It selects artifacts and does not copy or re-file them. Every row still names the
module that collected it, and the same artifact still appears under that module's own tables.

Two points decide whether an empty result means anything:

- **"No file was fingerprinted" is shown differently from "no match".** Hashing runs only when
  a known-bad set is loaded on the sidecar. A known-good set alone does not cause a file to be read in full. A scan that hashed nothing cannot have found a match, and the screen says so.
- **The scope notes come from the Scan Activity Log word for word.** A folder
  outside the sweep, a file above the 500 MB cap, or a format skipped as inert was not examined.
  The screen reproduces the scan's own wording so that a reader relies on the scan's statement and not on a summary of it.

### Keys & Secrets

This screen gathers every key, phrase and password the scan recovered, grouped by what each one unlocks.
The heading line states the number of items and that every value is shown in full. The tiles at the top
count **Drives and Containers** (not on a phone report), **Wallet Items**, **Saved Passwords** and
**Private Keys** (not on a phone report). A scan that recovered nothing says so, and says whether memory
was scanned for keys.

| Group | What it shows |
|---|---|
| **Unlocks a Drive or Container** | One card per drive with the encryption state and the keys that open it: BitLocker recovery keys and keys recovered from memory. Computer reports only |
| **Wallets** | Cryptocurrency wallet items, described below |
| **Network and Device Passwords** | Each saved Wi-Fi network that has a recovered password, with its security type, status and last connection time |
| **Private Keys** | Private keys recovered from memory and private key blocks found in files, with the file they came from. Computer reports only |
| **Other Keys in Memory** | One row counting memory keys that could not be matched to a drive on the selected volume |

Each wallet row is one of these:

- **Seed Phrase** or **Seed Phrase (wallet name).** A recovery phrase, shown in full. A phrase read out of a
  wallet says how: "Read as plaintext (wallet had no password)" or "Decrypted with a supplied password". A
  phrase found written in a file or note says how many places and occurrences hold it.
- **Private Key (wallet name).** A private key read from a wallet, shown in full with the same note.
- **Wallet key.** A wallet private key found in memory, with its chain where known.
- **Encrypted Wallet (wallet name).** The wallet is locked and no supplied password opened it. The row shows
  the crack hash with the Hashcat mode and the file it was saved as in `wallet-hashes/`, for the lab.

A phone report keeps only the **Wallets** group (found seed phrases) and **Network and Device Passwords**.

Every secret has a **Copy** control. Select a row to open its details. A group longer than eight rows shows
**Show N More**. Treat this screen, and `facts.json`, as holding secrets that can move funds. A seed phrase
or private key is a way to take the money, so do not move or spend anything from a wallet found here.

---

## 6.2 Severity

Severity has four fixed tiers, shown identically in badges, chart segments and table flags: Low, Medium, High and Critical. Critical carries two classes, **Critical-FDE** (encryption) and **Critical-IoC** (live indicator), which share a colour and stay distinguishable in the tables and charts. Each personal-data and keyword hit also records the checks it passed (`confidence`) and the reason for its tier (`severity_basis`). The rules are in [11 — Findings and severity](11-findings-and-severity.md).

---

## 6.3 Read the Scan Activity Log

The Scan Activity Log is the section that makes the rest of the report defensible. Read it before drawing a
conclusion from an empty table. It is on the **Scan Integrity** screen.

It records:

- Every child process spawned, with its argument array
- Every elevation used
- Every network packet emitted, with subnet and count
- Every read promoted from metadata to full content, with the file and its size
- Every tier skipped, and the reason
- Every capability not used, including that the external IP lookup was not made
- Unavoidable traces, such as the Windows Prefetch entry created by running the executable

### Why "found nothing" is not a conclusion on its own

A module that cannot read its source returns no artifacts and records why, instead of failing. A module
that failed to read and a module that read and found nothing therefore look the same in the artifact tables.

The Scan Activity Log separates them:

> `macOS FSEvents: listing '/System/Volumes/Data/.fseventsd' failed (UnauthorizedAccessException) —`
> `likely needs Full Disk Access (TCC) or elevation. Skipped, other volumes unaffected.`

A module that ran and found nothing has no such entry. Before concluding that an artifact was absent,
confirm that the Scan Activity Log shows the module read its source.

---

## 6.4 Scan metadata and provenance

`report.html` prints as a summary by default. A full-record print of a real scan runs to roughly
1,700 pages (measured: 57,989 artifacts on a Linux sweep). Omitting rows from an evidence document is
defensible only if the omission is stated and verifiable, so the summary cites the complete
record instead of reproducing it:

| Field | Meaning |
|---|---|
| `FactsFileFactCount` | Total artifacts in `facts.json`, before the report's per-type limit |
| `FactsFileSha256` | SHA-256 of `facts.json`, hashed in-stream over the bytes handed to the OS as they were written (not read back from disk); only the byte count is checked against the closed file's length |

The hash covers the bytes as written. Hashing the in-memory list instead would attest to something
that was never on disk. A reviewer can verify independently:

```bash
shasum -a 256 facts.json          # macOS / Linux
certutil -hashfile facts.json SHA256   # Windows
```

If a hash cannot be computed, the value is null and the Scan Activity Log records it. The scan does not fail.

**Verify the whole folder.** The Scan Integrity screen's *Output files and verification* section names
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
| Sub-Artifact | The artifact type the row came from |
| Object Hashed | What the digest covers: a target file read at its path, a source document, an email attachment, a deleted file body recovered from the volume, or a file this run wrote into the output folder (carved body, RAM image, page/hibernation copy) |
| File Path | Where the object is. For a file this run wrote, the path it was written to |
| File Size (bytes) | Bytes hashed, where the module recorded it |
| MD5, SHA-256 | The digests, lowercase hex. Some objects carry only SHA-256 |
| SHA-1 | Only in `windows.artifacts.csv`: the SHA-1 Windows recorded in Amcache over the first 31,457,280 bytes of the file. ForenSight did not compute it, so MD5 and SHA-256 are empty on those rows |
| Record / Container | What locates a row the path alone does not: the `$MFT` record of a deleted file, the message an attachment came from, the module a hash match came from, the source of an exported copy |
| Known-Bad Match | The hashset that matched (carving and hash-match analyser files only) |

Each object is one row per module; the same file can appear in more than one module's CSV. Apart from
the Amcache SHA-1, these are ForenSight's own reads during the scan, with the access-time posture the Scan Activity Log discloses.
They are **not** an image or volume hash, and a live file that changed afterwards hashes differently.
Digests that do not describe a file or byte object are left out, and the Scan Activity Log counts them
per artifact type. A cell that starts with `=`, `+`, `-`, `@`, tab or CR has a leading `'` so a
spreadsheet shows it rather than running it. `report.html` is written before the manifest and cannot
carry its own hash; its SHA-256, and that of every CSV in `hashes/`, is in `SHA256SUMS.txt`.

### Time zone

The report opens in the zone chosen at scan time, for example `Asia/Kolkata (UTC+05:30)`. Every
instant shows as wall-clock time with its offset. The switch in any table header flips the whole
report to UTC and back. Search finds a timestamp typed in either spelling. Only the display changes:
the expanded value still shows the collected UTC string, and CSV/JSON export, `facts.json` and
`case.sqlite` stay UTC.

---

## 6.5 System activity, age limits and the report limit

Three stages reduce volume. The first two remove rows from both `facts.json` and `report.html`.

**1. Rows excluded as system activity.** The system-activity rules tag rows that record operating-system activity and not an act by a person or account. `ScanRunner.DropSystemNoise` then removes the tagged rows from the run's output. The Scan Activity Log records the count removed for each artifact type, so a rule that removed nothing is visible as such. A tagged row is kept when an analyser scored a finding of Medium or above against it, and every Critical finding is kept.

**2. Age limit (`--since <days>`).** Artifacts older than N days are tagged and removed in the same stage, with the same exceptions: a Medium or above finding scored against the artifact's path keeps it, and a correlated finding that cites it keeps it. The limit is off by default, because an age limit would remove the older artifacts that possession cases depend on.

**3. Report limit (`--report-fact-cap`, default 5000 artifacts per artifact type).** This limits what `report.html` shows. It is applied after `facts.json` is written, so `facts.json` is never limited. The limit applies to findings too. Artifacts scored Medium or above, and every Critical finding, are carried first (most severe, then newest within a severity), so they are trimmed last. A table whose findings alone exceed the limit is still trimmed, from its least severe and oldest end, and a banner above the table gives the number shown and the total.

The limit exists because a full-system scan once produced a 177 MB report that no browser could open. An analyser artifact type that mixes matches found inside an extracted document with matches found elsewhere on the system is limited as two separate groups, because the report shows those matches in separate views ("Document Extraction" and the analyser's own view, for example "PII Hit"). Each view's banner states the number shown and the total for the rows that view holds. "Files With No Findings" follows the same rule. When content extraction exceeds the limit, only files with no surviving document match are carried. Files with matches appear as their match rows under "Document Extraction", and their bodies stay in `facts.json`. That view's banner counts exactly those files.

`facts.json` is never limited by the report limit. It holds every artifact that remains after the exclusions in stages 1 and 2, and it is written before the report limit applies. It is the record, and the report is the exhibit.

---

## 6.6 Printing

A `@media print` stylesheet flattens glass, blur and glow for a plain document. Wide content (tables, diagrams, code blocks) scrolls inside its own container, so the page body does not scroll
horizontally on screen or on paper.

Print is always light, whichever screen theme is active.

## 6.6a Light and dark themes

By default, the report follows the operating system's light or dark setting. The Light and Dark icons
left of **Export** override it. Theming changes only presentation, never the data.

Choosing Light or Dark saves `forensight-theme` in the browser's `localStorage` for that viewer.
This is the only write the report makes, and it happens
only when the toggle is clicked. Open reports on a reviewer workstation, not on the target. On
the target machine, clicking the toggle writes that value into the browser profile.

---

## 6.7 A worked example

From a sample Lab Mode scan:

```
artifacts    43,251
findings        483
   PII Hit      320      ← Medium; High where a checksum validated
   Keyword Hit   90      ← Medium
   Regex Hit     56      ← Medium
   Hash Match     6      ← High (severity from the .high.txt filename suffix)
   YARA Hit       4      ← High
   Binary Integrity Heuristic  5
   Potential Encrypted Container (heuristic — not confirmable)  1   ← Medium, verbatim label
   Active Full-Disk Encryption 1   ← Critical-FDE
```

Two points follow from that shape.

**483 findings from 43,251 artifacts is about 1%.** An earlier build of the same scan produced 39,321 findings from one over-broad sidecar pattern, and a findings list of that size does not support triage.

**The label** *"Potential Encrypted Container (heuristic — not confirmable)"* is fixed wording that states the finding's strength. Promoting it to High
would need a chi-squared discriminator that is not implemented, so the label states the limit and does not imply a confidence the tool lacks. The report may show this artifact type as "Possible Encrypted Container"; the stored key is unchanged.
