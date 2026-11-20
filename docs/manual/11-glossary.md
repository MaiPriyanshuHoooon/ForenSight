# 11 — Glossary

## Report terms

These are the terms the report, the desktop application and the CLI show to investigators.

| Term | Definition |
|---|---|
| **Analyser** | A module that reads collected artefacts and assigns a severity. It never reads the target |
| **Artefact** | One collected item: a row from a log, a registry value, a browser history entry. Stored in `facts.json` |
| **Artefact type** | A named kind of evidence, such as Prefetch, Shell History or Recycle Bin. The report groups artefacts by type |
| **Assessment areas** | The five scored areas behind the Triage Assessment: Compromise, Data Hiding and Removal, Data Movement, Money and Cryptocurrency, Content Matches. Each is capped at 20 points |
| **Correlated finding** | Artefacts from different sources that name the same file, account, device or address, linked into numbered steps. An investigative lead, not a conclusion |
| **Excluded as system activity** | Artefacts that record operating-system activity rather than a person's action. They are removed from `facts.json` and the report, and each removal is counted in the Scan Activity Log. An artefact an analyser scored Medium or above is kept |
| **Finding** | An artefact or correlated finding that an analyser scored with a severity |
| **Indicator match** | A match against a loaded list or rule: a known-bad hash, a watchlist entry, a YARA rule |
| **Keyword match / Pattern match** | A keyword, or a pattern such as a phone number or card number, found in file content |
| **Link** | What joins two steps of a correlated finding: same file, same hash, same account, same device, same address |
| **Module** | A unit that collects one family of artefacts from the target |
| **Recommended Actions** | Short on-scene actions drawn from the findings, shown with the Triage Assessment |
| **Scan Activity Log** | The record of every side effect the scan caused and every capability it did not use. Saved as `footprint.json` |
| **Scan Coverage** | What the scan examined and what it did not. Not examined is not the same as nothing found |
| **Severity** | Low, Medium, High or Critical. Critical has two classes: active full-disk encryption, and a live indicator match |
| **Triage Assessment** | A recommendation on handling the device: SEIZE, REVIEW ON SCENE or LOW PRIORITY, with a 0–100 score. A low score describes only what was examined |

## Technical terms

| Term | Definition |
|---|---|
| **Amcache** | Windows registry hive recording program presence, with SHA-1 |
| **`atime` / `mtime` / `ctime`** | Access, modification and change timestamps. ForenSight must not alter any of them |
| **Base58Check** | The checksummed encoding of legacy Bitcoin addresses. A stage-2 validator |
| **bech32** | The checksummed encoding of `bc1…` Bitcoin addresses. A stage-2 validator |
| **BitLocker** | Windows full-disk encryption. Detected by OEM-ID `-FVE-FS-` at offset 3 of the boot sector |
| **Carving** | Recovering file bodies from raw bytes by signature, with no file system and no file names |
| **Case folder** | `<--output>/<case-number>/`: everything a scan writes |
| **CFB / OLE2** | Compound File Binary: the container for legacy Office files and Outlook `.msg` |
| **Double-gating** | Requiring two explicit flags for the heaviest capabilities |
| **EFS** | Windows Encrypting File System. Detected from the `FileAttributes.Encrypted` bit (metadata only) |
| **EICAR** | The published industry anti-malware test string. Not malware |
| **EIP-55** | Ethereum's mixed-case address checksum. A stage-2 validator |
| **Ephemeral store** | The in-memory, temporary SQLite store that holds artefacts during a scan. Wiped on exit |
| **FDE** | Full-Disk Encryption |
| **FDA (Full Disk Access)** | A macOS privacy permission. It does not grant root and does not override POSIX permissions |
| **FileVault** | macOS full-disk encryption |
| **Firmlink** | A macOS link that makes a Data-volume path appear under `/`. Not all paths are firmlinked |
| **FSEvents** | macOS per-volume file-system change log. Survives file deletion. Requires root |
| **`.hashidx`** | Binary memory-mapped hash-set index for NSRL-scale sets |
| **IIN** | Issuer Identification Number: a payment card's leading digits, identifying the network |
| **jbd2** | The ext4 journal. Holds copies of inode tables that make deleted-file recovery possible |
| **`knowledgeC.db`** | macOS app usage and focus event store |
| **Known-bad / known-good** | Hash-set kinds. Known-good removes matching files from further checks; known-bad raises a finding |
| **Lab Mode** | The deeper tier (`--lab`), run at the lab. It runs everything Live Triage runs, then more |
| **LabOnly** | A module property: the module collects nothing outside Lab Mode |
| **LevelDB** | Key-value store used by Chromium extensions, including MetaMask |
| **Live Triage** | The default on-scene mode: metadata, headers and bounded samples |
| **LNK** | Windows shell-link file. Records volume details that remain after the removable media is gone |
| **LUKS** | Linux full-disk encryption. Header magic `"LUKS"` + `0xBABE` at offset 0 |
| **Luhn** | The mod-10 payment-card checksum. A stage-2 validator |
| **MACB** | Modified, Accessed, Changed, Birth: the four file-system timestamps |
| **`$MFT`** | NTFS Master File Table. One FILE record per file |
| **NDJSON** | Newline-delimited JSON. How yara-x output is read |
| **NPCI** | National Payments Corporation of India. Assigns the UPI handles ForenSight validates against |
| **OOXML** | Office Open XML: `.docx`, `.xlsx`, `.pptx` |
| **Prefetch** | Windows execution record (`.pf`): run count, last-run times, referenced files |
| **`QuarantineEventsV2`** | macOS download-origin store: where a downloaded file came from |
| **Report size limit** | The per-artefact-type limit on rows shown in the HTML report. The limit applies to every table; findings are kept first. Rows over the limit remain in `facts.json` |
| **Residue** | Files not resolved by the hash checks: the only YARA candidates |
| **Shimcache** | A versioned binary record in the Windows SYSTEM hive listing executables the OS saw |
| **Sidecar** | The data folder on the ForenSight medium. Analysers read it, never the target or the network |
| **Stage 1 / Stage 2** | Personal-data validation: shape match, then checksum. Stage 2 raises Medium to High |
| **Stale** | An artefact older than `--since <days>`. Removed from `facts.json` and the report unless a Medium-or-above finding or a correlated finding cites it |
| **System / Data volume split** | macOS Catalina and later: `/` is the read-only System volume; user data is on a separate Data volume |
| **TCC** | macOS Transparency, Consent and Control: the privacy-permission database |
| **Timestomping** | Altering file timestamps. Detectable from a `$SI` vs `$FN` mismatch in the `$MFT` |
| **UPI / VPA** | India's Unified Payments Interface; a Virtual Payment Address is `handle@psp` |
| **`$UsnJrnl`** | NTFS change journal. Records events for files that no longer exist |
| **`utmp` / `wtmp` / `btmp`** | Linux binary login records. Record size varies by architecture: 384 or 400 bytes |
| **WAL** | SQLite write-ahead log. Holds page copies recoverable as deleted records |
| **YARA / yara-x** | Pattern matching for file classification. Runs on residue only, in Lab Mode only |
| **Zero-footprint** | Leaving no trace on the target. Where that is not possible, the trace is recorded in the Scan Activity Log |

## Developer terms

| Term | Definition |
|---|---|
| **Collector** | The code name for a module that reads the target and emits artefacts. Never assigns severity |
| **Fact** | The code name for an artefact (`facts.json`, `Fact` type) |
| **Footprint log** | The code name for the Scan Activity Log (`footprint.json`) |
| **Gateway Review** | The design review approved before any module is built |
| **Sub-artifact** | The code name for an artefact type (`sub_artifact` key) |
