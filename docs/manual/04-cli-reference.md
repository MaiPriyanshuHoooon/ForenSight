# 4 — CLI reference

Every capability is reachable from the command line. The GUI is a thin shell over this same registry, with
no separate code paths.

```
triage <command> [options]
```

| Command | Purpose |
|---|---|
| [`list-modules`](#41-list-modules) | List modules applicable to this host OS |
| [`scan`](#42-scan) | Run modules against a target and write a report |
| [`filter`](#43-filter) | Filter a completed scan's artifacts, with no re-scan |
| [`search`](#44-search) | Query a saved content index, with no re-scan |
| [`license status`](#45-license-status) | Inspect licence validity and entitlements |
| [`license request`](#45a-license-request) | Write a licence request for **this** medium, to email to the vendor |
| [`license issue`](#45b-license-issue) | **VENDOR**: sign a licence from a customer's request, and record it |
| [`license keygen-dev`](#46-license-devlab-commands) | **DEV/LAB**: generate a dev keypair |
| [`license issue-dev`](#46-license-devlab-commands) | **DEV/LAB**: mint a host-bound licence |
| [`license resign-acquirers`](#46-license-devlab-commands) | **DEV/LAB**: re-sign the acquirer manifest |

---

## 4.1 `list-modules`

```bash
triage list-modules
```

Prints the detected host OS and every module the registry exposes for it, with each module's
supported-OS set. Modules for other platforms are filtered out. The registry does the OS gating.

---

## 4.2 `scan`

### Required

| Option | Description |
|---|---|
| `-m, --module <id>` | Module id, a comma-separated list, or `all`. `all` stands alone and cannot be combined with explicit ids. Mutually exclusive with `--template` |
| `--template <id>` | A named template, or a path to a single-template JSON file. Mutually exclusive with `-m` |
| `-t, --target <path>` | Target path or volume, read-only |
| `-o, --output <dir>` | Report output directory — **the only path written to** |
| `--case-number <id>` | Chain-of-custody identifier. Names the folder the report lands in. Cannot contain characters illegal in a file name |
| `--license <path>` | The signed licence. **Required** — any failure refuses the scan entirely |

Supply exactly one of `-m` or `--template`.

### Phone scans

| Option | Description |
|---|---|
| `--phone-data <list>` | With `--device` only. A comma list of the data categories to collect — the report's own phone groups. iPhone: `os` (OS Artifacts), `browser` (Browser Data), `comms` (Messages & Calls), `whatsapp`, `photos`, `notes`, `files` (Files: the text of documents saved on the phone). Android: `os`, `comms`, `photos`, `files` (Android has no WhatsApp category: its app sandbox keeps those databases from a non-root reader, so `whatsapp` is refused for an Android phone). Omitted = all. `none` collects the Device row only (no backup, no Collector app). An unknown id is refused before anything is written (exit 1). The Device row is always collected. The Scan Activity Log records unselected data as "not selected by the operator", not as absent from the phone. **iPhone:** every category, `os` included, takes the encrypted backup. The backup is the core of an iPhone scan, and Accounts, Wi-Fi networks and configuration profiles exist only inside it. Parsers for unselected categories are skipped. The backup is skipped only when no category is selected at all, which the GUI allows and the CLI allows with `--phone-data none`. The Device row's `backup_status` then reads "not taken — no selected category needs it". **Android:** the Collector app always streams every artifact (except `files`, which is read with `adb` and does not need the app), so rows from unselected categories are dropped on the host and kept only in the saved raw stream. With no category selected (GUI, or `--phone-data none`), the app is not installed. The Sysdiagnose and Android Syslogs modules are separate modules, chosen with `-m`, and are not gated by this flag. Example: `--phone-data os,whatsapp,comms` |

### Mode

| Option | Description |
|---|---|
| `-l, --lab` | Lab Mode — unlock heavy analysis. Default is fast Live Triage |
| `--sidecar <dir>` | Base directory holding `keywords/`, `keywords-regex/`, `hashsets/`, `yara/`, `yara-rules/`, `encryption/`. Always local tool media — never the target, never the network. Default: the binary's own directory |
| `--parallel-modules <n>` | How many collector modules run at once. Default **4**. `1` runs them one at a time in registry order, as before parallel collection existed — except that a physical `--capture-ram` image is always taken first, at every cap (order of volatility). Two whole-volume walks (deleted files, carving, content extraction, the `*.artifacts.lab` tiers) never overlap, two bulk writers to `--output` never overlap, and the RAM image is taken alone. **When omitted**, the disk behind `--target` is probed read-only — Linux `/sys/block/<disk>/queue/rotational`, Windows `IOCTL_STORAGE_QUERY_PROPERTY` seek-penalty, macOS `diskutil info` `SolidState` — and a **rotational (HDD) disk gets 1**; an SSD or an undetectable media type gets 4. The cap used and the reason are one Scan Activity Log line and a row in the report's scan settings. Above 1, the Scan Activity Log also notes that live process/socket tables may list ForenSight's own child processes from sibling modules (every one PID-logged) |
| `--workers <n>` | Worker threads each module may use for its inner work: file hashing, YARA scanning (`yr -p` and the per-file lanes) and `$MFT` deleted-file content hashing. It is also an upper limit on loops that already scale with the core count (content extraction, file categories, journald, unified logs, Authenticode, `$MFT` record parsing, PII matching). It controls cost: lower it to keep the machine responsive, raise it on a many-core workstation. `1` to `64`; larger values are lowered to 64. **When omitted**: logical cores minus one, capped at 16, or **2** when the same read-only media probe as `--parallel-modules` says the target disk is rotational (HDD). The probe runs once per scan and feeds both settings. The value used and the reason are one Scan Activity Log line and a row in the report's scan settings |

### Opt-in capabilities

Each is **off by default**. The Scan Activity Log records each, whether used or not.

| Option | Effect | Cost |
|---|---|---|
| `--encryption-file-triage` | EFS bit + archive-encryption bit + Shannon entropy on the File Category walk | Bounded 4 KB first-block reads |
| `--bitlocker-recovery-key` | Read the BitLocker recovery key/protectors the OS holds | **Reads a real secret.** Windows, elevated, recorded in the report and the Scan Activity Log |
| `--active-network-sweep` | Active subnet discovery — one UDP datagram per candidate host on eligible /24-or-narrower interfaces, then re-read the ARP cache | **Emits packets other machines on the segment can see.** Skipped in Lab Mode |
| `--external-ip` | One HTTPS GET to `api.ipify.org` for the target's public IP | **The only outbound request ForenSight makes.** On a seized machine the request cannot be recalled and appears in that network's own logs |
| `--screenshot` | Capture the desktop, written to `--output` | Implemented on macOS. Windows and Linux accept the flag and record it as having no effect |
| `--capture-ram` | Capture physical memory | **Loads a kernel driver (Windows) or module (Linux)**, recorded in the Scan Activity Log. Slow, multi-GB. Image written **only** to `--output`/external media. macOS: logical volatile state only — Apple Silicon has no physical image |
| `--scan-memory-keys` | After `--capture-ram`, search the captured image for encryption keys (BitLocker, VeraCrypt and TrueCrypt AES, LUKS and dm-crypt, other AES key schedules, RSA private keys) and for secret patterns such as seed phrases, in one read of the image | **Needs `--capture-ram`**; `--lab` with `--capture-ram` turns it on. Keys are checked against the selected volumes only and nothing is mounted. Recovered keys are written to `<output>/keys/`: handle that folder as evidence. Not available on macOS. Off by default |
| `--content-extraction` | Parse document/image bodies + OCR | **Requires `--lab`.** Lab Mode alone does not enable it |
| `--no-ocr` | Skip OCR inside content extraction | **Only meaningful with `--lab --content-extraction`** (otherwise a stderr note, and the report records that it had no effect). Documents, e-mails and text-layer PDFs are still read in full; images and scanned/image-only PDF pages are not read for text and the OCR sidecar is never started. OCR is the slowest part of a Lab scan. The Scan Activity Log states how many images and scanned PDFs were skipped; each scanned PDF is kept as a row. The GUI's "Read text in images and scanned PDFs (OCR)" checkbox on the Document Text card sets the same switch |
| `--ocr-screenshots` | Phone scans only (`--device`): read the text in the phone's screenshots with the bundled OCR | Off in Live Triage; `--lab` turns it on, `--no-ocr` turns it off. iPhone: only pictures Photos marks as screenshots, decrypted from the backup into scratch (a picture Photos keeps only in iCloud is not in the backup and is counted as skipped). Android: only DCIM/Screenshots and Pictures/Screenshots, copied with `adb pull` into scratch; nothing is written to the phone, but reading a file can update its last-accessed time there. Needs the `photos` category. Output is the `Screenshot Text` artifact; a seed phrase in it also becomes a Seed Phrases match |
| `--content-scope <dir>` | Repeatable. Read documents only from these folders instead of the whole `--target` | **Requires `--content-extraction`.** A cost control, not a relevance filter: everything else is not read, and the Scan Activity Log says so. The GUI's "Search in" dropdown on the Document Text card sets it |
| `--deleted-scope <dir>` | Repeatable. Report only deleted files whose ORIGINAL location was under these folders | A reporting filter, not a speed control: recovery still reads the whole volume. Files with no recorded original location are kept (they cannot be shown to be outside); the Scan Activity Log counts both. The GUI's "Show deleted files that were in" dropdown on the Deleted Files card sets it |
| `--hide-unknown-deleted` | Drop deleted-file records no recovery tier could resolve an original folder for | Off by default. On a busy Windows volume these can run to thousands of rows. Independent of `--deleted-scope`: a *known* location outside the chosen folders is still dropped by that filter instead. Recovery still reads the whole volume; the count of dropped records is recorded in the Scan Activity Log. The GUI's checkbox on the Deleted Files card sets it |
| `--carve-unallocated` | Recover deleted files from **free space**: signature-carve only the unallocated clusters the allocation map names, into `--output/carved/`, each body hashed | **Requires `--lab`.** Slow and false-positive-heavy. File slack and allocated space are **not** scanned. If the allocation map cannot be read, the carve falls back to the whole disk and the footprint says so |
| `--carve-whole-disk` | Carve the **whole disk** — allocated space, file slack and volume slack as well as free space | **Requires `--lab`.** Turns carving on by itself (`--carve-unallocated` is not needed too). Much slower, and re-finds files that still exist by name |
| `--no-carve` | Turn carving **off** (both `--carve-unallocated` and `--carve-whole-disk`) even when the chosen `--template` asks for it | The only flag that can VETO a template — every other merges by OR. `full-forensic-sweep` forces carving, which on a large volume is a multi-hour pass over every unallocated cluster; without this the only way to decline was to abandon the template and hand-list its modules. The Scan Activity Log records the refusal, so an empty Carved File section cannot be mistaken for a carve that found nothing. **RAM capture has no such override** — it is bounded by the size of RAM and cannot be collected after the fact |
| `--recover-filevault-snapshots` | Mount a local Time Machine snapshot **read-only** and diff it | macOS. Runs only when the raw tier, which always runs first and makes no change to the target, recovered nothing. A reversible mount-table change that does not persist on disk, recorded in the Scan Activity Log. **Not** implied by `--lab` |
| `--wifi-passwords` | Accepted for compatibility; saved Wi-Fi passwords are always collected | **No effect.** Every elevated scan, Live Triage included, reads the saved Wi-Fi passwords in clear text (a real secret; recorded in the Scan Activity Log and the report). An unprivileged scan records that they were not read. Network names and connection times need no elevation |
| `--reverse-dns` | Resolve the remote addresses of live connections to host names | **Outbound DNS queries from the target** through its own resolver, up to 256 distinct addresses. Recorded in the Scan Activity Log |
| `--recover-memory-swap-files` | Export `pagefile.sys`, `hiberfil.sys` and `swapfile.sys` to `--output/memory-artifacts/` through the raw volume, SHA-256 taken while writing | **Requires `--lab`.** Windows only. Large; holds the paged and hibernated memory of every process |
| `--ios-backup-password-file <file>` | iPhone only. First line of the file is the existing backup password, for a phone that already encrypts its backups | Held in memory only and not recorded. Without it an encrypted phone is not backed up and the report says a password is required |
| `--wallet-password-file <file>` | One operator-held candidate wallet password per line (blank lines ignored). Each is tried against every encrypted wallet found — MetaMask and browser-extension vaults, Ethereum keystores — to recover the seed phrase or private keys on scene | Held in memory only and not recorded. This is a list of **known** passwords, not a cracking dictionary; at most 10,000 are read. A wallet that no candidate unlocks is left encrypted and a lab-crackable hash is written to `<output>/wallet-hashes/` instead. A wallet stored without a password (an Electrum wallet, for example) needs none. Electrum wallets that have a password and Exodus wallets are not opened. Bitcoin Core `wallet.dat` private keys are not read |

### Opt-outs: collection scope and system activity

Each of these **widens** what is collected. By default each narrows collection to records of an
act by a person or account, and the Scan Activity Log states the exact counts of every narrowing.

| Option | Effect | Default behaviour it turns off |
|---|---|---|
| `--all-filesystem-records` | Enumerate every record on the volume in the three NTFS walks (`$MFT` timeline, `$MFT` deleted-record walk, `$UsnJrnl`) | Default collection scope. On an **operating-system volume** (one carrying `\Windows\System32`) the walks collect everything except the `\Windows` vendor payload — component store, driver store, servicing and update caches — keeping the `\Windows` subtrees that record actions (`Prefetch`, `System32\config`, `System32\winevt`, `System32\Tasks`, `INF`, `appcompat`, `System32\sru`, `System32\spool`, `System32\wbem\Repository`, and the rest). A volume with **no** `\Windows\System32` is a data volume and is walked in full either way. The roots actually walked are listed verbatim in the Scan Activity Log; a record whose path could not be resolved is always kept |
| `--all-container-logs` | Collect every line of every container's stdout/stderr, uncapped | The security-indicator ruleset. By default a container log line is collected only when it matches one of nine enumerated rules — `secret-exposure`, `auth-failure`, `privilege-escalation`, `container-escape`, `shell-execution`, `web-attack`, `persistence`, `exfiltration`, `error-fault` — and the rule that matched is recorded on the artifact as `matched_rule`. Matching lines are then capped at 5,000 per container, oldest dropped first. Every log also yields a `Container Log Summary` artifact naming the file's absolute path on the target, its size, its total line count and exactly what was dropped. Limitation: the keyword, personal-data and hash analysers run over collected artifacts, so a line that matches no rule is never offered to them. Container identity, lifecycle, image, bind mounts, privilege/network posture, volumes, the writable upper layer and its whiteouts are collected in full either way |
| `--keep-servicing-artifacts` | Report Windows component-store artifacts (`.cat`/`.manifest`/`.mum`/`.mui`/`.cdf-ms`, and vendor component identities) in the three NTFS walks | Suppression by what the file provably **is**. On a measured Windows volume these files were 99.97% of the deleted-record walk and used its whole cap before any user document was reached |
| `--all-event-ids` | Collect every record from every Windows event channel in the Lab tier | The high-value event-ID target set. Log-clearing (1102/104) and every finding-mapped ID are collected either way |
| `--all-log-records` | Collect every line from the Linux journald, syslog and package-history walks | The actor-action target set, keyed on what **produced** the record, never on log priority: a kernel warning is high priority but records no act by a person, while `session opened for user root` is info-level and records a login. The journal/audit tamper trail is kept unconditionally |
| `--include-system-deletions` | Report every deleted `$MFT` record, including those Windows deleted while maintaining itself | By default the deleted-record walk reports user-deleted files only and leaves out records under `\Windows`, `\Program Files`, `\ProgramData` and `\System Volume Information` |

### Report volume

| Option | Description |
|---|---|
| `--since <days>` | Exclude artifacts older than N days. Excluded artifacts are removed from `facts.json` and `report.html`. An artifact is kept when an analyser scored a finding of Medium or above against its path, or a correlated finding cites it. Off by default, because an age limit would hide older artifacts that possession cases depend on |
| `--report-fact-cap <n>` | Artifacts per artifact type shown in `report.html`. Default 5000; `0` = unlimited. The cap exists because a full-system scan produced a **177 MB report no browser could open**. The cap applies to findings too. Artifacts scored Medium or above, and every Critical finding, are carried first (most severe, then newest within a severity), so they are trimmed last. A table whose findings alone exceed the cap is still trimmed, from its least severe and oldest end. `facts.json` is never capped |

### Report time zone and case database

| Option | Description |
|---|---|
| `--timezone <IANA id>` | The zone `report.html` opens in, e.g. `Asia/Kolkata`, `Europe/London`, `UTC`. Default: the system time zone of the machine running ForenSight (in live triage, the examined machine), read from `TZ` or the name of the `/etc/localtime` link (Windows: the configured zone, mapped through CLDR). If neither names a known zone the report defaults to UTC and the Scan Activity Log says the system zone could not be resolved. Offsets shown come from tz data embedded in ForenSight; no host zone file is opened. Unknown ids are refused before anything is written (exit 1). **Display only.** The report has a one-click UTC switch, and `facts.json`, `case.sqlite` and every export keep the collected UTC values |
| `--no-db` | Skip the case database. By default the run's final artifact list (the same artifacts as `facts.json`, after rows excluded as system activity are removed) is also written as `case.sqlite` beside `report.html`, inside `--output` only |
| `--hash-collected` | Hash Collected Files. After collection and the exclusion of system activity, reads every regular file the final results name, plus each artifact store a module parsed, once, and records its MD5 and SHA-256 (File MD5, File SHA-256, File Read for Hash, Size Hashed, Hashed At and File Hash Status in `facts.json`; one row per file in `hashes/<module>.csv`). Works in Live Triage and Lab Mode. Folders, links, pipes, sockets, devices, cloud-only files, network shares, files on other volumes, this scan's own output and files over 500 MB are not read; each skip is counted in the Scan Activity Log. New digests are matched against any known-bad set already loaded. Off by default |
| `--hash-all` | Widens the malware hashing sweep from Downloads, Desktop and removable media to every readable file on the fixed volumes, and hands it to known-bad sets without file sizes. The 500MB per-file limit still applies. **Needs `--lab`.** Command line only: the desktop application has no switch for it. Separate from `--hash-collected` |
| `--hash-scope <root>` | Repeatable. Limits the `--hash-all` sweep to the named roots (a mounted volume or any folder). A cost control, not a relevance filter. No effect without `--hash-all` |

Every run ends by writing `SHA256SUMS.txt` in the output folder: the SHA-256 of every other file in it (`report.html`, `facts.json`, `footprint.json`, `case.sqlite`, carved and extracted files), sorted by path, not listing itself. Entries it cannot hash or does not enter (links, pipes/sockets/devices, other mounted devices) are listed as `UNREADABLE  <path>  (<reason>)` lines; `shasum -c` reports them as improperly formatted lines. A manifest that cannot be written is a warning on stderr, never a failed scan. Verify a folder with `shasum -a 256 -c SHA256SUMS.txt` (macOS) or `sha256sum -c SHA256SUMS.txt` (Linux), run from inside it.

Before the manifest, the run writes a `hashes/` folder: one `hashes/<module-id>.csv` per module that hashed at least one object during the scan, plus a `README.txt`. Each row is one object and its digests — columns `Sub-Artifact` (the artifact type), `Object Hashed`, `File Path`, `File Size (bytes)`, `MD5`, `SHA-256`, `Record / Container`, plus `SHA-1` on `windows.artifacts.csv` (the Amcache SHA-1 Windows recorded over the first 31,457,280 bytes of a file, labelled as not computed by ForenSight) and `Known-Bad Match` on the carving and hash-match analyser files. It is built from the final artifact list (the same artifacts as `facts.json`), so nothing on the target is read again to write it. Digests that are not ForenSight's own hash of a file or byte object (SSH key fingerprints, the YARA ruleset digest) are left out and counted in the Scan Activity Log. A run that hashed nothing writes no `hashes/` folder. `SHA256SUMS.txt` lists every file in it.

### Content index

| Option | Description |
|---|---|
| `--export-index` | Export `content-index.fts.db` beside `report.html`. **Requires `--lab`.** Encryption is always on — supply one of the two below |
| `--index-passphrase <p>` | Argon2id. Portable: any reviewer with the passphrase opens it anywhere. Mutually exclusive with `--index-license-bound` |
| `--index-license-bound` | HKDF over the licence + this medium's controller serial. Stricter: unreadable off the creating stick |
| `--index-soft-cap-mb <n>` | Soft cap on total indexed text before a Scan Activity Log warning. Default 1024. No hard cap; indexing continues past it |

### Keeping files with a find

There is no option for this step: it runs on every scan, Live Triage and Lab Mode alike, after the analyzers finish. A file counts as a find when its row fed a Keys & Secrets item (seed phrase, private key, cloud or API secret, database credential, token) or a hit from an operator keyword or regex list.

- **Computer.** Each regular file with a find is copied to `<output>/files-with-finds/`, under its original folder path, with SHA-256 taken while copying (compared with the digest taken earlier in the scan when there is one). Limits: 50 MB per file and 1 GB in total, files with Keys & Secrets items first; a file past a limit is named in the Scan Activity Log as not copied. Links are never followed. A network share, a cloud-only placeholder, a file outside the selected volume and this scan's own output are never read. Each copy is listed in `files-with-finds/evidence-manifest.csv`, and its rows carry `export_file`. Reading a file to copy it can update its last-access time on macOS and Windows. A copy is never made when the selected volume cannot be determined; a file reached through a folder link that leaves the selected target is not copied. Kept copies are the original files, shown in full.
- **Phone (`--device`).** The copies of documents and screenshots made in the run's scratch folder are kept in `<output>/phone/documents/` or `<output>/phone/screenshots/` only when their row had a find, and listed in `phone/retained-copies-manifest.csv`. Every other copy is deleted (deleted, not overwritten).

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Completed; report written |
| `1` | Failed or cancelled. Everything goes to stderr and nothing else is written, so that an unhandled exception cannot cause the OS crash reporter to write a file onto the target |

On failure, a **partial `footprint.json`** may still exist. It records every side effect caused up
to the moment the run stopped, and its final entry marks the run incomplete. Retain it with the
case. An interrupted scan still needs a record of its side effects.

---

## 4.3 `filter`

```bash
triage filter --facts <path>/facts.json --term "hawala"
triage filter --facts <path>/facts.json --smart "<rule>"
```

Re-opens a completed scan's artifacts and filters them by term. It filters after the scan, with no re-scan and no
target access.

---

## 4.4 `search`

```bash
triage search --index <path>/content-index.fts.db --query "ledger"
```

Re-opens a persisted content index. Requires the same key material used at export — either the
passphrase or the licence + originating medium.

| Option | Description |
|---|---|
| `--passphrase <text>` | Passphrase for an index encrypted with a passphrase |
| `--license <file>` | Licence file for a licence-bound index (same licence and USB medium that created it) |
| `--sub-artifact <name>` | Repeatable. Limit the search to these artifact types; combines with `--module` |
| `--limit <n>` / `--offset <n>` | Results per page (1 to 500, default 20) and results to skip |
| `--evidence-root <path>` | Mount point of the current evidence. Each result's source file is hashed again (SHA-256, read-only) and compared with the fingerprint stored at index time |

---

## 4.5 `license status`

```bash
triage license status --license ./license.forensight
```

Prints the host device fingerprint and how it was derived, licence validity, licensee, feature tier,
issue/expiry dates, bound fingerprint, clock-rollback detection, entitled module
list, and the scheme's own honest limitations.

---

## 4.5a `license request`

```bash
ForenSight license request --out forensight-request.txt
```

Run the command from the medium that will carry ForenSight. The licence binds to the storage device the
binary is running from at that moment — a request made from a laptop's internal disk produces a
licence that only works on that laptop. The command prints the resolved medium, the device
fingerprint and what the binding means *before* it writes the file.

| Option | Meaning |
|---|---|
| `--out <path>` | **Required.** Where to write the request (a plain-text `.txt` file, so upload forms that refuse `.json` accept it) |

If the controller serial is unreadable, the command writes nothing and exits non-zero.
It uses no placeholder and no other disk. See [16 §16.6](16-licensing.md).

---

## 4.5b `license issue`

**Vendor and signing station only.** The production twin of `issue-dev`: same signing path, but the
fingerprint comes from the customer's request file instead of this host. Full procedure in
[19 — The signing station](19-signing-station.md).

```bash
triage license issue --request ./forensight-request.txt --out ./license.forensight \
  --provisioning ./dev-provisioning.json --licensee "Delhi Police Cyber Cell" \
  --tier LAB --days 365 --ledger ./issuance-ledger.csv
```

| Option | Meaning |
|---|---|
| `--request <path>` | **Required.** The customer's request file (`.txt`; a `.json` from an older version also works). It is untrusted input, validated field by field and never coerced |
| `--out <path>` | **Required.** Where to write the signed licence |
| `--provisioning <path>` | **Required.** The bundle holding the Ed25519 private seed. Signing-station only |
| `--licensee <name>` | **Required.** Recorded in the signed licence and the ledger |
| `--tier <LIVE\|LAB>` | Default `LAB`. LIVE = on-scene triage incl. RAM capture; LAB = LIVE + every Lab-mode module |
| `--days <n>` | Default 365. Must be 1 to 3650. A licence cannot be revoked |
| `--ledger <path>` | Append-only issuance CSV. Default: `issuance-ledger.csv` beside `--out` |
| `--yes` | Skip the confirmation prompt. Scripted stations only |

The request supplies **only** the fingerprint and a description to eyeball. Tier, expiry and the LE
flag come from these flags and never from the file. The command prints what it is about to
sign and waits for `yes` before writing.

---

## 4.6 `license` DEV/LAB commands

**Not for production.** These commands generate development keys, not lab keys.

| Command | Purpose |
|---|---|
| `keygen-dev --output <dir>` | Generate a dev Ed25519 keypair, sealed entitlement blob and signed acquirer manifest |
| `issue-dev --provisioning <bundle> --output <lic> [--tier LAB] [--licensee <n>] [--days <n>]` | Mint a licence bound to **this host's** live fingerprint |
| `resign-acquirers --provisioning <bundle>` | Re-sign the acquirer manifest with the existing key. Does not touch licences |

`dev-provisioning.json` holds private key material. Keep it out of the repository.

---

## 4.7 Argument safety

No process is spawned with a concatenated shell string. Every child process — `manage-bde`,
`system_profiler`, `lsof`, `yr`, a RAM acquirer — is invoked with an **argument array**. No
shell is involved, so a filename or path on the target cannot inject a command.

The operating-system artifact modules (Gateway #15) are barred from spawning a child process at all. The
test `OsArtifactsCliIntegrityTests.No_gateway15_module_spawns_a_child_process` enforces this.
