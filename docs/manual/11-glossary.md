# 11 — Glossary

| Term | Definition |
|---|---|
| **Amcache** | Windows registry hive recording program presence with SHA-1 |
| **Analyzer** | A module that reads collected facts and assigns severity. Never touches the target |
| **`atime` / `mtime` / `ctime`** | Access, modification and change timestamps. ForenSight must not alter any of them |
| **Base58Check** | The checksummed encoding of legacy Bitcoin addresses. A Stage-2 validator |
| **bech32** | The checksummed encoding of `bc1…` Bitcoin addresses. A Stage-2 validator |
| **BitLocker** | Windows full-disk encryption. Detected by OEM-ID `-FVE-FS-` at offset 3 of the boot sector |
| **Carving** | Recovering file bodies from raw bytes by signature, with no filesystem and no filenames |
| **Case folder** | `<--output>/<case-number>/` — everything a run writes |
| **CFB / OLE2** | Compound File Binary — the container for legacy Office files and Outlook `.msg` |
| **Collector** | A module that reads the target and emits neutral facts. Never assigns severity |
| **Critical-CSAM / -FDE / -IoC** | Three distinct finding classes on the same fourth severity tier. Not a fifth tier |
| **DLS1 / DLS2** | The page format of macOS FSEvents log files |
| **Double-gating** | Requiring two explicit flags for the heaviest capabilities |
| **EFS** | Windows Encrypting File System. Detected from the `FileAttributes.Encrypted` bit — metadata only |
| **EICAR** | The published industry anti-malware test string. Not malware |
| **EIP-55** | Ethereum's mixed-case address checksum. A Stage-2 validator |
| **Ephemeral store** | In-memory/temp-scoped SQLite holding facts during a scan. Wiped on exit |
| **Fact** | One structured observation. The only unit of data in the system |
| **FDE** | Full-Disk Encryption |
| **FDA (Full Disk Access)** | A macOS TCC permission. **Does not grant root** and does not override POSIX permissions |
| **FileVault** | macOS full-disk encryption |
| **Firmlink** | A macOS Catalina+ link making a Data-volume path appear under `/`. Not all paths are firmlinked |
| **Footprint log** | `footprint.json` — every side effect caused, and every capability deliberately not used. A deliverable |
| **FSEvents** | macOS per-volume filesystem change log. Survives file deletion. Requires **root** |
| **Gateway Review** | The mandatory design review completed and approved before any module is coded |
| **`.hashidx`** | Binary memory-mapped hashset index for NSRL-scale sets |
| **IIN** | Issuer Identification Number — a payment card's leading digits, identifying the network |
| **jbd2** | The ext4 journal. Retains inode-table copies that make deleted-file recovery possible |
| **`knowledgeC.db`** | macOS app usage and focus event store |
| **known-bad / known-good** | Hashset kinds. Known-good **suppresses**; known-bad **scores** |
| **LabOnly** | A module property marking it as collecting nothing outside Lab Mode. Descriptive — each module still enforces its own gate |
| **Lab Mode** | The heavy tier (`--lab`). Additive: runs everything Live Triage runs, then more |
| **LevelDB** | Key-value store used by Chromium extensions, including MetaMask |
| **Live Triage** | The default on-scene mode. Metadata, headers, bounded samples |
| **LNK** | Windows shell-link file. Embeds volume info that survives the removable media being gone |
| **LUKS** | Linux full-disk encryption. Header magic `"LUKS"` + `0xBABE` at offset 0 |
| **Luhn** | The mod-10 payment-card checksum. A Stage-2 validator |
| **MACB** | Modified, Accessed, Changed, Birth — the four filesystem timestamps |
| **`$MFT`** | NTFS Master File Table. One FILE record per file |
| **NDJSON** | Newline-delimited JSON. How yara-x output is parsed, because its text format is ambiguous |
| **NPCI** | India's National Payments Corporation. Assigns the UPI PSP handles the engine validates against |
| **OOXML** | Office Open XML — `.docx`, `.xlsx`, `.pptx` |
| **Prefetch** | Windows execution-evidence file (`.pf`) — run count, last-run times, referenced files |
| **`QuarantineEventsV2`** | macOS download provenance store — where a downloaded file came from |
| **Report budget** | The per-sub-artifact cap on facts inlined into the HTML. Medium-and-above are exempt |
| **Residue** | Files unresolved by the hash tiers — the only YARA candidates |
| **Shimcache** | A versioned binary blob in the Windows SYSTEM hive listing executables the OS saw |
| **Sidecar** | The tool medium's data tree. Analyzers read it and never the target or the network |
| **Stage 1 / Stage 2** | PII validation: shape match, then checksum. Stage 2 is what promotes Medium to High |
| **Stale** | A fact older than `--since <days>`. Tagged and hidden behind a toggle, **never dropped** |
| **Sub-artifact** | A named evidence type inside a module. Drives the report's navigation |
| **System / Data volume split** | macOS Catalina+: `/` is read-only System, user data is on a separate Data volume |
| **TCC** | macOS Transparency, Consent and Control — the privacy-permission database |
| **Timestomping** | Falsifying timestamps. Detectable via `$SI` vs `$FN` mismatch in the `$MFT` |
| **UPI / VPA** | India's Unified Payments Interface; a Virtual Payment Address is `handle@psp` |
| **`$UsnJrnl`** | NTFS change journal. Records events for files that no longer exist |
| **`utmp` / `wtmp` / `btmp`** | Linux binary login records. **Struct size varies by architecture** — 384 or 400 bytes |
| **WAL** | SQLite write-ahead log. Holds page images recoverable as deleted records |
| **YARA / yara-x** | Pattern-matching for file classification. Runs on residue only, Lab Mode only |
| **Zero-footprint** | Leaving no trace on the target. Where impossible, it is disclosed rather than hidden |
