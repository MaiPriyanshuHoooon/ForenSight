# 12 — Forensic soundness

For examiners evaluating ForenSight for adoption, and for anyone preparing to testify to its output.

---

## 12.1 The four guarantees

### 1. Read-only

ForenSight never creates, modifies or deletes anything on the target. It does not cache to the
target disk. It writes no application logs, crash dumps or telemetry in release builds.

**The only permitted persistent write is inside `--output`.** This is enforced structurally: the
output directory is threaded through a single local in `ScanRunner`, and every write site —
`facts.json`, `footprint.json`, `report.html`, `carved/`, the RAM image, the content index — derives
from it.

**How it is verified:** a forensic-integrity test suite asserts that a module never writes to its
test volume, and a full elevated scan census (2026-08-17) found **no write outside the report output
folder attributable to any collector**.

### 2. No timestamp mutation

Accessing an artefact must not change its `atime`, `mtime` or `ctime`. Raw volume and sector reads
are preferred over standard file APIs wherever feasible — which is why `$MFT`, `$UsnJrnl` and
deleted-file recovery read the raw device rather than opening files.

Where a standard file API is used (macOS SQLite artefacts, for instance), the **`atime` posture is
disclosed in the footprint** rather than claimed to be zero.

**How it is verified:** integrity tests assert a module never changes a test file's
`atime`/`mtime`/`ctime`.

### 3. Offline-first

Licensing, report generation and every module work with **zero network connectivity**. There is no
CDN link, no web font, no external request anywhere in the shipped product — desktop application or
HTML report.

**The one exception is `--external-ip`**, which is opt-in, off by default, and performs exactly one
HTTPS GET. When it is **not** used, the footprint log records that the external IP was **deliberately
not sought** — so an examiner can state that no egress occurred, rather than merely observing that
none was logged.

`--active-network-sweep` emits UDP datagrams on the local segment. It is opt-in, off by default, and
its subnets and datagram count are disclosed.

### 4. Honest footprint disclosure

Where zero-footprint is not achievable, it is documented in the report:

| Unavoidable trace | Disclosed as |
|---|---|
| Windows Prefetch entry from running the executable | A footprint entry in every Windows report |
| `USBSTOR` entry for the tool medium | Same |
| Kernel driver load during RAM capture (Windows) | Named, with the acquirer and its version |
| Kernel module load during RAM capture (Linux) | Same |
| Snapshot mount (`--recover-filevault-snapshots`) | A reversible, non-disk-persistent mount-table mutation |
| Child processes | Each recorded with its argument array |
| Scratch copies of live WAL-mode SQLite databases | Recorded; the copies are deleted afterwards |

---

## 12.2 The collector/analyzer separation

**A collector never assigns severity. An analyzer never touches the target.**

This produces two properties that matter in an evidentiary setting:

1. **The scoring rules are auditable separately from the evidence.** You can change the severity map
   and re-run the analyzers over `facts.json` without re-touching the disk.
2. **A defence expert can challenge the scoring without challenging the collection.** Arguing a
   severity is wrong does not put the underlying observation in question.

---

## 12.3 Provenance of the record

`report.html` prints as a **summary** by default — a full-record print of a real scan runs to roughly
1,700 pages (measured: 57,989 facts). Omitting rows from an evidence document is only defensible if
the omission is **stated and verifiable**, so the summary cites the complete record:

| Field | Meaning |
|---|---|
| `FactsFileFactCount` | The complete, untrimmed fact count |
| `FactsFileSha256` | SHA-256 of `facts.json`, computed **in-stream** over the bytes handed to the OS as they were written — it attests the bytes written, not a read-back from disk; only the byte count is checked against the closed file's length (read from disk and hashed instead on a mismatch, disclosed) |

Hashing after the write is deliberate. Hashing the in-memory list would attest to something that was
never on disk.

```bash
shasum -a 256 facts.json
```

**`facts.json` is written before any trimming, noise classification or staleness tagging is applied.
Nothing the exhibit trims can be missing from disk.**

### The case database and the working store

The store a scan works in is an in-memory SQLite database. It is never written to disk and is discarded
when the run ends, as it always was. By default the run also exports **`case.sqlite`** beside
`report.html`. It is a SQLite copy of the final fact list, the same facts as `facts.json` after
system-noise removal, written **only** into the report folder the operator chose and never to the
target. The footprint log records its path and size. `--no-db` (CLI) or the Case setup checkbox (GUI)
declines it.

### The hash manifest

The last write of every run is **`SHA256SUMS.txt`** in the output folder. Anything it cannot hash, or deliberately does not enter (a link, a pipe, another mounted device), is an `UNREADABLE  <path>  (<reason>)` line rather than a silent omission. Files whose SHA-256 the run computed while writing them (`facts.json`, carved bodies, RAM images, page/hibernation exports) are listed from that digest when the byte count still matches, so large files are not read twice; `shasum -c` re-reads every file anyway. It holds the SHA-256 of
every other file there (`report.html`, `facts.json`, `footprint.json`, `case.sqlite`, carved and
extracted files), sorted by path. It does not list itself. The `hashes/` folder of per-module object hashes is written before it, from digests already on the facts (no second read of the target), so the manifest lists those CSV files too. Each file is hashed as a stream after it is
final. A reviewer verifies the whole folder with one command, run from inside it:

```bash
shasum -a 256 -c SHA256SUMS.txt     # macOS
sha256sum -c SHA256SUMS.txt         # Linux
```

The manifest covers `report.html`, so the report cannot quote the manifest's own hash. Record that
hash in your case notes if the folder leaves your custody.

### Display time zone

The report opens in the zone chosen at scan time (`--timezone`, or Case setup in the GUI). The default
is the system zone of the machine running ForenSight. It is read from `TZ` or the name of the
`/etc/localtime` link (readlink only, which can update the link's own access time; the footprint says
so). Zone offsets come from tz data embedded in ForenSight, so no host zone file is opened. If the
system zone cannot be resolved the report defaults to UTC and the footprint says exactly that. The conversion happens in the browser and
**changes nothing on disk**: `facts.json`, `case.sqlite` and every export keep the collected UTC
values. A one-click switch shows the report in UTC.

---

## 12.4 Reproducibility

| Recorded | Where |
|---|---|
| Tool version | Scan metadata |
| Case number | Scan metadata and the folder name |
| Scan start/end (UTC) | Scan metadata |
| Modules run | Scan metadata |
| Template resolved | Scan metadata |
| Every sidecar file loaded, by name and SHA-256 | Footprint log |
| Every child process, with its argument array | Footprint log |
| Every opt-in flag, used or deliberately not | Footprint log |

Sidecar files are hashed because chain-of-custody reproducibility needs **the exact rules that ran**,
not just that "a" rule set ran. A YARA hit is meaningless without knowing which rule set produced it.

---

## 12.5 Known limitations, stated

Reproduced deliberately. A tool that does not state its ceilings invites their discovery by opposing
counsel.

| Limitation | Detail |
|---|---|
| **macOS physical RAM** | Not achievable on Apple Silicon under SIP/Secure Boot. Industry-wide — Volexity Surge and Cellebrite Digital Collector fall back the same way. ForenSight collects logical volatile state and **separately emits an explicit "physical unsupported" fact** |
| **macOS Trash** | macOS keeps no original-path metadata alongside a trashed file. Filename, size and mtime only |
| **FileVault + raw APFS recovery** | Reads ciphertext on an encrypted volume. Disclosed, not faked |
| **journald compression** | This build decodes the uncompressed object path. Compressed objects are a disclosed partial |
| **Rotated logs** | Only the current file is read. `.1`/`.gz` siblings are not walked |
| **`*.sfl2` bookmarks** | Full Apple-bookmark decode is out of Live-tier scope. Plain string objects are extracted; reduced fidelity is disclosed |
| **Entropy container heuristic** | Labelled verbatim *"Potential Encrypted Container (heuristic — not confirmable)"*. Promotion to High needs a chi-squared discriminator that is not implemented |
| **Carving reassembly** | Fragments are stitched **only** where a checksum can confirm the result (PNG CRC-32). **JPEG is never stitched** — a valid marker chain proves well-formedness, not originality |
| **Carving scope** | `--carve-unallocated` scans **free space only**: file slack, volume slack and partially-overwritten allocated regions are skipped. Where the allocation map cannot be read it falls back to the whole disk and says so. `--carve-whole-disk` scans everything |
| **Windows / Linux Live IoC** | Fixture-tested real code behind runtime OS gates. macOS is the only hardware-verified path. **No claim of a real-hardware Windows or Linux run is made** |
| **Licensing** | Detects clock rollback, does not prevent it. A licensed attacker can dump their own install. Never marketed as tamper-proof |

---

## 12.6 Data handled with restraint

Deliberate non-collection, because the evidentiary value does not justify the risk:

| Not collected | Instead |
|---|---|
| Browser passwords | Origin + username only |
| Cookie values | Host, name, expiry only |
| Autofill values | Field names only |
| SSH private key material | **Presence only.** `id_*` files without a `.pub` sibling are never opened, encrypted or not. Key type comes from the public sibling |
| Wallet key material | Addresses and metadata |
| Archive contents behind a password | The encryption **bit** is read from header bytes. The password is never attempted |
| Perceptual/fuzzy hash fields in an imported hash set | Never read — a §0.3 boundary |

The BitLocker recovery key is the single exception: `--bitlocker-recovery-key` reads a genuine
secret. It is off by default, requires elevation, and is disclosed in **both** the footprint log and
the report body.

---

## 12.7 Injection and hostile-input resistance

| Vector | Mitigation |
|---|---|
| Shell injection from a filename or path | **No process is ever spawned with a concatenated string.** Argument arrays only, so there is no shell in the path |
| Path traversal via the case number | Validated as a path segment: no separators, no `.`/`..`, no trailing dot, no reserved device names |
| ReDoS from an operator regex | Every pattern carries a hard match timeout. A timeout degrades to "no match" for that pattern only |
| Malformed/hostile artefact | Three levels of fault isolation. A failure is a footprint entry, never a crash |
| Oversized sidecar file | Byte and entry caps on every text loader; an 8 MB cap on the catalog override |
| Hostile binary structure | Fail-closed bounds checking. An unrecognised `$UsnJrnl` `MajorVersion` is **rejected, never guessed** |
| Crash-reporter write to the target | Every failure contained to stderr and a non-zero exit |

---

## 12.8 Alignment with accepted practice

| Principle | How ForenSight meets it |
|---|---|
| Actions must not change the evidence | Read-only, no timestamp mutation, verified by an integrity test suite |
| A person must be competent to explain what was done | The footprint log records every action in plain language |
| An audit trail must exist and be reproducible by a third party | `footprint.json` plus SHA-256-hashed sidecar inputs |
| Responsibility for compliance rests with the case officer | Every opt-in capability states its cost before it is enabled |
| Tools should be validated before use | See [13 — Validation and testing](13-validation-and-testing.md) |
| Errors and limitations should be documented | §12.5, plus per-run disclosure in every report |

---

## 12.9 What a witness can and cannot say

**Supported by the tool's output:**

- "The tool made no modification to the target; a test suite and a full-scan census verify this."
- "Every side effect is recorded in the disclosure log, including the capabilities I chose not to use."
- "The report cites the complete record by SHA-256; here is that file and its hash."
- "The scoring rules are separate from the collection and can be re-applied without touching the disk."

**Not supported, and should not be claimed:**

- "The tool found everything." It is a triage tool with documented ceilings (§12.5).
- "Nothing was present." Only that nothing was found **and** the log confirms the tool could look.
- "The licence makes this tamper-proof." It does not, and the tool says so itself.
