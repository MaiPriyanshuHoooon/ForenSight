# 14 — Forensic soundness

This chapter is for examiners evaluating ForenSight for adoption and for anyone preparing to testify to its output.

---

## 14.1 The four guarantees

### 1. Read-only

ForenSight never creates, modifies or deletes anything on the target. It does not cache to the
target disk. It writes no application logs, crash dumps or telemetry in release builds.

**The only permitted persistent write is inside `--output`.** The code enforces this structurally: the
output directory is held in a single local in `ScanRunner`, and every write site (`facts.json`,
`footprint.json`, `report.html`, `carved/`, the RAM image, the content index) derives
from it.

**How it is verified:** a forensic-integrity test suite asserts that a module never writes to its
test volume, and a full elevated scan census (2026-08-17) found no write outside the report output
folder attributable to any module.

### 2. No timestamp mutation

Accessing an artifact must not change its `atime`, `mtime` or `ctime`. Raw volume and sector reads
are preferred over standard file APIs wherever feasible. For this reason `$MFT`, `$UsnJrnl` and
deleted-file recovery read the raw device and do not open files.

Where a standard file API is used (macOS SQLite artifacts, for instance), the Scan Activity Log states the `atime` posture
and does not claim it to be zero.

**How it is verified:** integrity tests assert a module never changes a test file's
`atime`/`mtime`/`ctime`.

**Linux target reads.** Every read of a target file's bytes under `linux/`, `crossplatform/` and `common/` goes through one shared helper (`ReadOnlyOpen`, or `UnlockedFileReader` for a strict regular-file open). On Linux it opens with `O_NOATIME`, so a read does not update the access time. If the kernel refuses that flag (the process neither owns the file nor holds `CAP_FOWNER`), the file is opened normally and counted; each module's Scan Activity Log entry states how many of its files fell back and may have had the access time updated. A scope per module keeps the count from mixing with modules running in parallel. The helper refuses a FIFO, socket, device or directory instead of reading it, and a test fails if one of these folders reads a target file by any other route. macOS and Windows have no equivalent flag, so their entries state that a read may move the access time.

**Hash Collected Files (opt-in, `--hash-collected`).** This pass reads each regular file the final results name, and each artifact store a module parsed, once, after collection. Its read posture:

- Each file is opened read-only without following a link; its type is checked on the open handle, and a pipe, socket, device or folder is never read. The 500 MB limit is applied from the file's size before it is opened.
- A cloud-only placeholder is never read, because reading it would download it. A network share, a file on another volume than the selected one, and this scan's own output folder, tool medium and snapshot mounts are never read.
- Size, modification time and change time are taken before and after each read. A file that changed during the read gets no digest and the status `Not hashed — changed while being read`.
- Linux uses `O_NOATIME` as above. On macOS and Windows a read can move the access time; the modification and change times cannot move. The Scan Activity Log states this for the run.
- A read that stops returning data for 15 seconds is abandoned and its file marked as stalled.

The Scan Activity Log records, under the `scan` module, the files read, bytes and speed; the files not read, counted by reason; the artifacts stamped per artifact type; the access-time posture; whether new digests were matched against a loaded known-bad set; and the artifacts excluded as system activity that were never hashed. A file without a digest has not been checked and is not recorded as a non-match. With the switch off, none of this happens and the `Hash Collected Files` row of the scan settings reads `Off`.

### 3. Offline-first

Licensing, report generation and every module work with no network connectivity. The shipped product, desktop application and
HTML report alike, contains no CDN link, no web font and no external request.

**The exception is `--external-ip`**, which is opt-in, off by default, and performs one
HTTPS GET. When it is not used, the Scan Activity Log records that the external IP lookup was not made,
so an examiner can state that no egress occurred and not only that none was logged.

`--active-network-sweep` emits UDP datagrams on the local segment. It is opt-in, off by default, and
the Scan Activity Log records its subnets and datagram count.

### 4. Full disclosure of side effects

Where zero footprint is not achievable, the report documents the side effect:

| Unavoidable trace | Recorded as |
|---|---|
| Windows Prefetch entry from running the executable | A Scan Activity Log entry in every Windows report |
| `USBSTOR` entry for the tool medium | Same |
| Kernel driver load during RAM capture (Windows) | Named, with the acquirer and its version |
| Kernel module load during RAM capture (Linux) | Same |
| Snapshot mount (`--recover-filevault-snapshots`) | A reversible mount-table change that does not persist on disk |
| Child processes | Each recorded with its argument array |
| Scratch copies of live WAL-mode SQLite databases | Recorded; the copies are deleted afterwards |

---

## 14.2 The module and analyser separation

**A module never assigns severity. An analyser never touches the target.**

This gives two properties that matter in an evidentiary setting:

1. **The scoring rules are auditable separately from the evidence.** The severity map can change
   and the analysers can re-run over `facts.json` without re-reading the disk.
2. **A defence expert can challenge the scoring without challenging the collection.** A dispute over
   a severity does not put the underlying observation in question.

---

## 14.3 Provenance of the record

`report.html` prints as a **summary** by default. A full-record print of a real scan runs to roughly
1,700 pages (measured: 57,989 artifacts). Omitting rows from an evidence document is defensible only if
the omission is stated and verifiable, so the summary cites the complete record:

| Field | Meaning |
|---|---|
| `FactsFileFactCount` | The complete, untrimmed artifact count |
| `FactsFileSha256` | SHA-256 of `facts.json`, computed in-stream over the bytes handed to the OS as they were written. It attests the bytes written, not a read-back from disk. Only the byte count is checked against the closed file's length; on a mismatch the file is read from disk and hashed instead, and the Scan Activity Log records this |

The hash covers the bytes as written. Hashing the in-memory list would attest to something that was
never on disk.

```bash
shasum -a 256 facts.json
```

`facts.json` is written after rows excluded as system activity, and rows older than `--since`, are removed, and before the report's per-type limit is applied. Nothing the report trims is missing from disk.

### The case database and the working store

The store a scan works in is an in-memory SQLite database. It is never written to disk and is discarded
when the run ends, By default the run also exports **`case.sqlite`** beside
`report.html`. It is a SQLite copy of the final artifact list, the same artifacts as `facts.json`, written only into the report folder the operator chose and never to the
target. The Scan Activity Log records its path and size. `--no-db` (CLI) or the Case setup checkbox (GUI)
declines it.

### The hash manifest

The last write of every run is **`SHA256SUMS.txt`** in the output folder. Anything it cannot hash, or does not enter (a link, a pipe, another mounted device), is an `UNREADABLE  <path>  (<reason>)` line rather than a silent omission. Files whose SHA-256 the run computed while writing them (`facts.json`, carved bodies, RAM images, page/hibernation exports) are listed from that digest when the byte count still matches, so large files are not read twice; `shasum -c` re-reads every file anyway. It holds the SHA-256 of
every other file there (`report.html`, `facts.json`, `footprint.json`, `case.sqlite`, carved and
extracted files), sorted by path. It does not list itself. The `hashes/` folder of per-module object hashes is written before it, from digests already on the facts (no second read of the target), so the manifest lists those CSV files too. Each file is hashed as a stream after it is
final. A reviewer verifies the whole folder with one command, run from inside it:

```bash
shasum -a 256 -c SHA256SUMS.txt     # macOS
sha256sum -c SHA256SUMS.txt         # Linux
```

The manifest covers `report.html`, so the report cannot quote the manifest's own hash. Record that
hash in the case notes if the folder leaves custody.

### Display time zone

The report opens in the zone chosen at scan time (`--timezone`, or Case setup in the GUI). The default
is the system zone of the machine running ForenSight. It is read from `TZ` or the name of the
`/etc/localtime` link (readlink only, which can update the link's own access time; the Scan Activity Log says
so). Zone offsets come from tz data embedded in ForenSight, so no host zone file is opened. If the
system zone cannot be resolved the report defaults to UTC and the Scan Activity Log says so. The conversion happens in the browser and
changes nothing on disk: `facts.json`, `case.sqlite` and every export keep the collected UTC
values. A switch in the report shows it in UTC.

---

## 14.4 Reproducibility

| Recorded | Where |
|---|---|
| Tool version | Scan metadata |
| Case number | Scan metadata and the folder name |
| Scan start/end (UTC) | Scan metadata |
| Modules run | Scan metadata |
| Template resolved | Scan metadata |
| Every sidecar file loaded, by name and SHA-256 | Scan Activity Log |
| Every child process, with its argument array | Scan Activity Log |
| Every opt-in flag, used or not used | Scan Activity Log |

Sidecar files are hashed because chain-of-custody reproducibility needs the exact rules that ran.
A YARA match cannot be interpreted without knowing which rule set produced it.

---

## 14.5 Known limitations, stated

The limitations are stated here in full so that a witness can describe the tool's ceilings accurately.

| Limitation | Detail |
|---|---|
| **macOS physical RAM** | Not achievable on Apple Silicon under SIP/Secure Boot. Other products, including Volexity Surge and Cellebrite Digital Collector, fall back the same way. ForenSight collects logical volatile state and separately records that physical capture is unsupported |
| **macOS Trash** | macOS keeps no original-path metadata alongside a trashed file. Filename, size and mtime only |
| **FileVault + raw APFS recovery** | Reads ciphertext on an encrypted volume. The Scan Activity Log records this |
| **journald compression** | This build decodes the uncompressed object path. Compressed objects are partly decoded, and the Scan Activity Log records this |
| **Rotated logs** | Only the current file is read. `.1`/`.gz` siblings are not walked |
| **`*.sfl2` bookmarks** | Full Apple-bookmark decode is out of Live-tier scope. Plain string objects are extracted, and the Scan Activity Log records the reduced fidelity |
| **Entropy container heuristic** | Labelled verbatim *"Potential Encrypted Container (heuristic — not confirmable)"*. Promotion to High needs a chi-squared discriminator that is not implemented |
| **Carving reassembly** | Fragments are stitched only where a checksum can confirm the result (PNG CRC-32). JPEG fragments are not stitched, because a valid marker chain shows a well-formed file and not an original one |
| **Carving scope** | `--carve-unallocated` scans **free space only**: file slack, volume slack and partially-overwritten allocated regions are skipped. Where the allocation map cannot be read it falls back to the whole disk and says so. `--carve-whole-disk` scans everything |
| **Windows / Linux Live IoC** | Tested against fixtures, with runtime OS gates. macOS is the only path verified on real hardware. No real-hardware Windows or Linux run is claimed |
| **Licensing** | Detects clock rollback, does not prevent it. A licensed user can dump the memory of their own install. The licence is not tamper-proof |

---

## 14.6 Data handled with restraint

The following are not collected, because the evidentiary value does not justify the risk of holding them:

| Not collected | Instead |
|---|---|
| Browser passwords | Origin + username only |
| Cookie values | Host, name, expiry only |
| Autofill values | Field names only |
| SSH private key material | Presence only. `id_*` files without a `.pub` sibling are not opened, encrypted or not. Key type comes from the public sibling |
| Archive contents behind a password | The encryption bit is read from header bytes. No password is attempted |
| Perceptual/fuzzy hash fields in an imported hash set | Not read (a design boundary in Planning.md §0.3) |

Some secrets are collected on purpose, because an examiner on scene needs them to open evidence. Each is
recorded in the Scan Activity Log and shown in full in the report:

- `--bitlocker-recovery-key` reads the BitLocker recovery key. It is off by default and requires elevation.
- Saved Wi-Fi passwords are read on an elevated scan, for every saved network on Windows, macOS and Linux.
- Cryptocurrency wallets: the recovery seed phrase and private keys are read from a wallet that has no
  password, and from a wallet that a password the operator supplied with `--wallet-password-file` unlocks.
  A wallet that no supplied password unlocks stays locked, and a crack hash is written to
  `<output>/wallet-hashes/` for the lab. A wallet seed or key can move funds: handle the report and that
  folder as evidence that holds a secret.

---

## 14.7 Injection and hostile-input resistance

| Vector | Mitigation |
|---|---|
| Shell injection from a filename or path | No process is spawned with a concatenated string. Argument arrays only, so no shell is involved |
| Path traversal via the case number | Validated as a path segment: no separators, no `.`/`..`, no trailing dot, no reserved device names |
| ReDoS from an operator regex | Every pattern carries a hard match timeout. A timeout gives "no match" for that pattern only |
| Malformed/hostile artifact | Three levels of fault isolation. A failure is a Scan Activity Log entry and not a crash |
| Oversized sidecar file | Byte and entry caps on every text loader; an 8 MB cap on the catalog override |
| Hostile binary structure | Fail-closed bounds checking. An unrecognised `$UsnJrnl` `MajorVersion` is rejected and not guessed |
| Crash-reporter write to the target | Every failure contained to stderr and a non-zero exit |

---

## 14.8 Alignment with accepted practice

| Principle | How ForenSight meets it |
|---|---|
| Actions must not change the evidence | Read-only, no timestamp mutation, verified by an integrity test suite |
| A person must be competent to explain what was done | The Scan Activity Log records every action in plain language |
| An audit trail must exist and be reproducible by a third party | `footprint.json` (the Scan Activity Log) plus SHA-256-hashed sidecar inputs |
| Responsibility for compliance rests with the case officer | Every opt-in capability states its cost before it is enabled |
| Tools should be validated before use | See [15 — Validation and testing](15-validation-and-testing.md) |
| Errors and limitations should be documented | Section 14.5, plus the per-run Scan Activity Log in every report |

---

## 14.9 What a witness can and cannot say

**Statements the tool's output supports:**

- "The tool made no modification to the target; a test suite and a full-scan census verify this."
- "Every side effect is recorded in the Scan Activity Log, including the capabilities that were not used."
- "The report cites the complete record by SHA-256; here is that file and its hash."
- "The scoring rules are separate from the collection and can be re-applied without touching the disk."

**Statements the output does not support:**

- "The tool found everything." It is a triage tool with documented ceilings (section 14.5).
- "Nothing was present." Only that nothing was found and the Scan Activity Log confirms the tool could read the source.
- "The licence makes this tamper-proof." It is not, and the tool states this.
