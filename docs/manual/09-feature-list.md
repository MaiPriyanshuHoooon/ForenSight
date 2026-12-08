# 9 — Feature list

ForenSight is a digital forensics triage tool for law-enforcement, defence, incident-response and
forensic-examiner teams. It runs from removable media on a live computer, or against a mounted volume
or raw disk image, and reports what the people who used the machine did: what they ran, opened,
downloaded, deleted, connected and hid. It also reports a short assessment of whether the device is worth
seizing. It is built for on-site use with no network connection. Output is a single self-contained HTML
report, a complete machine-readable record of every artifact collected, and a disclosure log of
everything the scan itself did to the machine.

This document lists what the product does. Where a capability is limited to one operating system,
needs elevated rights, is Lab-only or is switched on by the operator, the line says so. Section 14
states the limits of the product plainly. Each line carries a reference (for example `[D3]`) to the
internal verification record.

Conventions: **W** Windows, **M** macOS, **L** Linux. **Live** means Live Triage, the default.
**Lab** means Lab Mode, selected with `--lab`. **Opt-in** means an extra option the operator must
choose. **Elevated** means Administrator (Windows) or root (macOS, Linux).

---

## 1. Deployment and Operating Modes

- **Live Triage (default).** On-scene collection in minutes: metadata, file headers and bounded
  samples of the artifacts that record a person's activity. `[B1]`
- **Lab Mode (`--lab`).** Deeper analysis for headquarters: full event-log and file-system timelines,
  deleted-database-record recovery, journal and system-log decoding, YARA content scanning, and (with
  their own options) document extraction with OCR and carving. Lab Mode runs everything Live Triage
  runs. `[B2]`
- **Heavy operations need their own switch.** Document extraction, carving, the searchable index export,
  RAM capture, the BitLocker recovery key, the FileVault snapshot mount and the memory and swap file
  export are each a separate, explicit option. Choosing Lab Mode alone does not turn them on. `[B3]`
- **Command-line tool.** Commands: `scan`, `list-modules`, `devices`, `filter`, `search`, `license`
  (`status`, `request`) and `update` (`apply`, `rollback`, `status`). Every scan option is available
  from the command line. `[B4]`
- **Desktop application.** A guided interface for the same scan engine: choose a template, choose the
  scope, choose modules, watch a live scan, open the result. It also has Licensing, Settings and
  Updates screens. On Windows it asks for Administrator rights at launch; on macOS and Linux it asks
  for elevation at launch and continues unelevated, with a warning, if the examiner declines. `[B5]`
- **Scan templates.** Quick Triage, Full Forensic Sweep and USB / Device Focus. An agency can supply its
  own templates on the tool medium. A template that names a module the licence does not cover is
  skipped and disclosed. Full Forensic Sweep switches on RAM capture, carving of unallocated space,
  encrypted-file triage and the BitLocker recovery key, and requires a Lab licence. `[B6]`
- **Portable and self-contained.** Each operating system has its own self-contained build. No runtime
  is installed on the target. The tool, licence and operator-supplied reference data (keyword lists,
  hash sets, YARA rules) travel on one USB drive or external disk. `[B7]`
- **Offline by design.** A scan opens no network connection except the four operator-chosen options in
  Section 14. Licence checks, report generation and every analysis run offline. The report contains no
  external links, web fonts or scripts. `[B8]`
- **USB-bound licensing.** A licence is signed (Ed25519), verified offline against a public key built
  into the product, and bound to the storage controller serial of the medium that carries the tool.
  Two tiers: LIVE (on-scene modules, including RAM capture and phone triage) and LAB (LIVE plus every
  Lab module). Without a valid licence the scan is refused; there is no reduced free mode. The check
  runs twice, at launch and again before any output is created. `[B9]`
- **Offline updates.** A signed update bundle is verified against a release key built into the product,
  installed side by side on the medium, and can be rolled back. Case folders on the medium survive an
  update or rollback. The product contains no online update check. `[B10]`
- **Case discipline.** Every scan requires a case number. Reports are written to
  `<output>/<case number>/`. Re-running a case writes into a new time-stamped run folder instead of
  overwriting the earlier report. Output is refused if it points at a user profile area. `[B11]`
- **Parallel scanning.** Modules run concurrently (`--parallel-modules`, default 4; one at a time on a
  spinning disk) and inner work is spread over worker threads (`--workers`). Both are recorded in the
  report. `[B12]`
- **Time zone control.** The report opens in the computer's time zone or one named with `--timezone`,
  with a switch to UTC. The stored record always keeps UTC. `[B13]`

---

## 2. Supported Targets

| Target | Builds produced | Notes |
|---|---|---|
| Windows | x64, arm64 | Collected from the running system or a mounted NTFS volume. Raw-volume reads need elevation. |
| macOS | Apple Silicon, Intel | Some artifacts need Full Disk Access; others need root (see Sections 3 to 7). |
| Linux | x64, arm64 | glibc-based distributions. Some artifacts need root. |
| iPhone | Any supported host OS | Over USB, through an encrypted backup. Verified on one device model, from a macOS host (Section 8). |
| Android phone | Any supported host OS | Over USB with USB debugging enabled. Verified on one device model, from a macOS host (Section 8). |

- **Host OS detection is at run time.** A module for another operating system returns nothing and
  says so. The desktop application and CLI show only the modules that apply to the host. `[C1]`
- **Volume scope.** A scan reads only the volume the examiner selected. Fixed OS locations are read
  from the host; where the requested target and the examined location differ, the footprint log names
  both. `[C2]`
- **Carving and deleted-file modules** accept a raw device, a disk image file or a mounted volume as
  the surface to read. `[C3]`
- **Per-user data.** On Windows, all user profiles are read when elevated. On macOS and Linux, browser
  and file-type collectors cover every home folder when elevated; see Section 14 for the macOS
  per-user artifacts that cover only the account running the tool. `[C4]`

---

## 3. User Execution and Activity

### 3.1 Windows

| Artifact | What it shows |
|---|---|
| Prefetch | Programs that ran, run counts, up to eight last-run times, files each loaded `[D1]` |
| Amcache | Programs recorded as present or run, with SHA-1 where the hive holds it `[D2]` |
| Shimcache | Programs the compatibility cache recorded `[D3]` |
| BAM / DAM | Last-run times of programs, per user account `[D4]` |
| UserAssist | Programs launched from the desktop or Start menu, with counts `[D5]` |
| ShellBags | Folders browsed in File Explorer, including folders and removable media that no longer exist `[D6]` |
| LNK shortcuts and Jump Lists | Files opened, with target status (exists, missing, cannot be determined) and removable-media volume serial and label `[D7]` |

- Registry artifacts are read from the on-disk hive files, so locked hives and every user's hive are
  reached. Elevation is required. `[D8]`
- **Windows Event Logs (Live).** Eight curated channels (Security, System, Application, both
  PowerShell logs, Remote Desktop session logs, Task Scheduler), read directly from the log files and
  sorted into: Logon Events, Interactive Sessions, Remote Desktop Sessions, Account Changes, Service
  Installs, Process Execution, Device Events, Log Tampering (log cleared), Task Events and Log
  Integrity. Process Execution has command lines only where the machine's audit policy recorded them.
  Elevated. `[D9]`
- **Windows Event Logs (Lab).** Every `.evtx` file present on the machine. By default the investigative
  event set only; `--all-event-ids` keeps every record. Damaged or dirty log chunks are read and
  disclosed rather than refused. `[D10]`
- **File Activity Timeline (Lab, Windows).** Every file record in the NTFS Master File Table with both
  timestamp sets recorded side by side, so mismatched timestamps can be seen. A default scope keeps the
  walk to folders that record a person's actions; `--all-filesystem-records` widens it. Elevated. `[D11]`
- **NTFS change journal (Lab, Windows).** Create, rename, change and delete records, including for
  files that no longer exist. Elevated. `[D12]`

### 3.2 macOS

- **App Usage.** Periods when each application was in the foreground (from the system's activity
  database), with a per-day roll-up. `[D13]`
- **Recent Items.** Recently opened files, folders, applications and servers. `[D14]`
- **Shell Command History.** Terminal commands from the shell history files. `[D15]`
- **Download Provenance.** The web address and application behind each downloaded file, from the
  quarantine database; downloads recorded without a source address are listed separately. `[D16]`
- **Privacy Grants.** Which applications hold camera, microphone, Full Disk Access and similar
  permissions. `[D17]`
- **Gatekeeper configuration and OS Install Log.** Software-security posture and installed-update
  history. `[D18]`
- **Unified Logs.** Security events from the system log (Live); further user-activity events (Lab). `[D19]`
- **App Intents.** Messages sent, calls placed and media or alarm actions taken on the Mac, as recorded by the system's intents service. Incoming messages and calls are not listed. `[D20]`

### 3.3 Linux

- **Authentication and sudo.** `auth.log` or `secure`; `wtmp`, `btmp`, `utmp` (both 384- and 400-byte
  layouts); `lastlog`; `wtmpdb`/`lastlog2`; journald authentication events. `[D21]`
- **Shell Command History.** `.bash_history`, `.zsh_history` and similar, for every user when
  elevated. `[D22]`
- **Package History.** dpkg/apt, dnf/yum and RPM database install, update and removal history. `[D23]`
- **Recent Files, Accounts and Mount Configuration.** `[D24]`
- **System Journal, System Log and Audit Log (Lab).** journald (including LZ4- and Zstandard-compressed entries; XZ-compressed entries are not read), syslog
  and auditd, by default limited to records of a person's or account's actions; `--all-log-records`
  keeps everything. Multi-line audit events are merged into one row. `[D25]`
- **Containers.** Docker and Podman containers, volumes and registry sign-ins, with selected security
  lines from container logs (Live); image-layer changes, deleted-file markers and volume contents (Lab). `[D26]`

---

## 4. User Files and Storage

### 4.1 File-type intelligence (all OS)

A targeted, catalog-driven look at the places applications keep their data. It does not crawl the
disk.

- **Cloud sync.** Services present, signed-in account identity where the service records it, and how
  many files are cloud-only placeholders not held on the disk. `[E1]`
- **File sharing.** Torrent clients with name, hash, save path, completion time and share ratio. `[E2]`
- **Anonymity software.** The Tor Browser, with its last-run time and bridge configuration. `[E3]`
- **VPN software.** Endpoint, provider and DNS from configuration files; key material is counted and
  never read. `[E4]`
- **Messaging applications.** Which stores exist, their size, last-modified time and whether they are
  encrypted at rest. Contents are not read. `[E5]`
- **Encryption and anti-forensics tools.** Encryption tools and wiping tools, with recorded
  encrypted-container history and whether each container is present on the host. `[E6]`
- **Gaming accounts.** Steam account identifiers and last login. `[E7]`
- **Virtual machines.** Registered VMs and virtual disk files (format and declared size). The inside of
  a disk file is not examined, and the report says so. `[E8]`
- **Cryptocurrency wallet applications and wallet files.** Detected by location and file signature. `[E9]`
- **Wallet Contents.** Opens the wallet files it finds and reads out the recovery seed phrase and
  private keys. An Electrum wallet with no password gives up its seed phrase and master private key. An
  Ethereum keystore gives up its private key when a password the operator supplied unlocks it. Bitcoin
  Core `wallet.dat` is identified and its key records are counted; its private keys are not read on
  scene, and the report says so. An Exodus wallet and an Electrum wallet protected by a password are
  listed but not opened. Runs in Live Triage and Lab Mode. `[E14]`
- **Browser Wallet Extensions.** Finds wallet add-ons in Chromium-family browser profiles (MetaMask,
  Phantom, Coinbase Wallet, Binance, Trust, Rabby, Keplr, TronLink, Exodus Web3, OKX) and reads the
  stored vault. A vault with a matching supplied password gives up its seed phrase and private keys.
  `[E15]`
- **Wallet passwords (`--wallet-password-file`).** The operator names a file of passwords already held,
  one per line. Each is tried against every encrypted MetaMask-style vault and Ethereum keystore found.
  This is a list of known passwords, not a password-guessing tool: at most 10,000 are read. The
  passwords are held in memory only and are not recorded. `[E16]`
- **Crack hash for the lab.** A vault or keystore that no supplied password opens stays locked. A hash
  for Hashcat is written to `wallet-hashes/` in the case folder (MetaMask `-m 26600`, Ethereum keystore
  `-m 15700` for scrypt or `-m 15600` for PBKDF2), and the Scan Activity Log names the file and the
  mode. A MetaMask vault with a newer, higher iteration count may not crack from that hash; the log
  says so. `[E17]`
- **Seed Phrases.** A recovery phrase of 12 to 24 words found written in a file, a note or a screenshot
  text is reported with every place it was found. The phrase is shown in full. `[E18]`
- **Keys & Secrets screen.** One screen gathers what unlocks something: drives and containers, wallets,
  network and device passwords, and private keys. Wallet items, seed phrases and keys are shown in
  full with a Copy control, because they can move funds and the report must be handled as a secret.
  `[E19]`
- **Archive Contents.** File names inside ZIP archives, flagging double extensions and nested
  archives. `[E10]`
- **File hashing.** MD5 and SHA-256 of files of interest (Downloads, Desktop and removable media) when
  a known-bad hash set is loaded. `--hash-all` (Lab, opt-in) widens this to every readable file on the
  fixed volumes, up to 500 MB per file. `[E11]`
- **Hash Collected Files (`--hash-collected`, opt-in).** After collection, records MD5 and SHA-256 of
  every regular file the results name. Off by default because it adds reading time and, on Windows and
  macOS, can move access times. A file without a digest is not a non-match. `[E12]`
- **Mismatched file types.** A program or container carrying a harmless extension is flagged. `[E13]`

### 4.2 Deleted files

| Method | Platforms | What is recovered |
|---|---|---|
| Recycle Bin / Trash | W, M, L | Original path, deletion time and size (Windows, Linux); names, sizes and times (macOS, which does not record original paths) `[F1]` |
| NTFS Master File Table, deleted records | W (elevated) | Names, timestamps, size and cluster list of deleted files, with file contents hashed where the clusters still hold them. By default user-deleted files only; `--include-system-deletions` widens it. `[F2]` |
| ext4 journal | L (elevated) | Names and metadata only; the journal does not keep file contents `[F3]` |
| XFS log and Btrfs structures | L (elevated) | Names of deleted files `[F4]` |
| Deleted browser records (Lab) | W, M, L | History rows recovered from free space inside browser databases, kept as a separate artifact type `[F5]` |

Every method reports what it could not examine, separately from what it found.

- **Carving (Lab, opt-in: `--carve-unallocated` or `--carve-whole-disk`).** Recovers files by signature
  with no file system record: JPEG (baseline), PNG, GIF, BMP, PDF, ZIP/Office, GZIP, SQLite, WAV and
  7-Zip. Each candidate is validated structurally; fragments are joined only where a checksum can
  confirm the result (PNG). Default scope is free space, using the file system's allocation map
  (FAT, exFAT, NTFS, ext4, APFS); where the map cannot be read, the scan says so and reads the whole
  surface. Carved files are written to the report folder with MD5 and SHA-256. The scan refuses to write
  them to the disk being carved. `[F6]`
- **Memory and swap files (Lab, Windows, opt-in `--recover-memory-swap-files`).** Exports
  `pagefile.sys`, `hiberfil.sys` and `swapfile.sys` through the raw volume with a SHA-256. The hibernation
  file is exported still compressed. `[F7]`

### 4.3 Document content (Lab, opt-in: `--content-extraction`)

- **Text extraction** from PDF, Word, Excel and PowerPoint (current and legacy formats), RTF, plain text
  and similar (`.txt .csv .log .ini .cfg .conf .json .xml .md`), `.eml` and `.msg`, including
  attachments to a limited depth. `[G1]`
- **OCR** of images (PNG, JPEG, TIFF, BMP, WebP) and scanned PDFs with the bundled OCR engine. OCR can
  be turned off (`--no-ocr`). `[G2]`
- **Scope control.** `--content-scope` limits reading to named folders. `[G3]`
- **Persistent search index (Lab, opt-in).** `--export-index` writes an encrypted full-text index beside
  the report, protected by a passphrase or by a key bound to the licence and the tool medium. `triage
  search` queries it later with no re-scan. `[G4]`

---

## 5. Network and Communications

### 5.1 Web browsers (all OS)

- **Browsers covered.** Chrome, Edge, Brave, Opera, Opera GX, Vivaldi and other Chromium-based
  browsers (including Linux snap installs); Firefox; Safari (macOS). `[H1]`
- **Artifacts.** Browsing History, Downloads, Search Terms, Bookmarks, Top Sites, Open Tabs and Sessions,
  Extensions, Cookies, Autofill and Saved Logins (metadata only: names, sites and usernames, never
  passwords or cookie values), Cache (counts and sizes by site), and Sites Missing From History. `[H2]`
- **Running browsers are read without altering the databases.** Live databases are copied to scratch space
  outside the target, never opened for writing. `[H3]`
- **History grouping.** Repeat visits are grouped, with every URL and visit time kept in the row. `[H4]`
- **Deleted History (Lab).** See Section 4.2. `[F5]`

### 5.2 Live network state (Live System module)

| Artifact | W | M | L |
|---|---|---|---|
| Network Connections with owning process | IPv4 only | Yes | Yes `[I1]` |
| Process Snapshot (image path, parent, start time) | Yes | Yes | Yes `[I2]` |
| Process command line and user | Not collected | Yes | Yes `[I3]` |
| Connected Devices (ARP cache) | Yes | Yes | Yes `[I4]` |
| Firewall configuration | Yes | Yes | Yes `[I5]` |
| Visible Wi-Fi networks | Yes | Yes | Yes `[I6]` |

- **Binary Integrity.** Checks that running programs and start-up targets are what their file name
  claims. `[I7]`
- **Connection enrichment.** Each connection is joined to its owning process. Country, network owner and
  vendor names appear when the operator supplies the lookup tables on the tool medium. `[I8]`
- **Opt-in network actions** (Section 14): `--external-ip` (public address, one outbound HTTPS request),
  `--reverse-dns` (host names for remote addresses) and `--active-network-sweep` (UDP probes of the local
  subnet). Each is off by default and disclosed in the scan log, including when not used. `[I9]`
- **Saved Wi-Fi Networks, Mapped Network Drives and USB Device History** under Host Context
  (Section 11). `[I10]`

---

## 6. Persistence and Non-Standard Executables

- **Windows:** Run Keys (every user's hive plus machine hives), Scheduled Tasks, and Live Snapshot of
  start-up entries. `[J1]`
- **macOS:** Launch agents and daemons (user, global and system), login items, cron, from their settings
  files. `[J2]`
- **Linux:** systemd units (system and user), cron, `rc.local`, desktop autostart entries. `[J3]`
- **Threat Signals.** Start-up entries that launch from temporary or shared folders; command lines that
  match known attack techniques. `[J4]`
- **Executable Download (macOS).** Programs, installers and scripts downloaded to the Mac. `[J5]`
- **SSH trust (Linux).** Authorised keys and known hosts; private keys are noted by presence only and
  never opened. `[J6]`

---

## 7. Encryption and Volatile Data

- **Full-disk encryption state.** BitLocker (W), FileVault (M), LUKS (L): whether each volume is
  protected and unlocked, from the operating system's own query. `[K1]`
- **Volume header signature.** Raw first-sector check for BitLocker and LUKS markers on dismounted
  volumes (elevated). `[K2]`
- **Running encryptor.** Encryption programs running at scan time. `[K3]`
- **Encrypted-file triage (opt-in: `--encryption-file-triage`).** Windows EFS-encrypted files,
  password-protected ZIP archives, and large high-entropy files that may be encrypted containers. The
  last is a heuristic and is labelled "heuristic, not confirmable". No password is attempted. `[K4]`
- **BitLocker recovery key (opt-in, Windows, elevated).** Reads the recovery key and protectors that
  Windows already holds. It reads a real secret and is recorded in the scan log. `[K5]`
- **Live memory image (opt-in: `--capture-ram`).** Windows: ForenSight's own kernel driver
  (ForenRam), loaded for the capture and unloaded afterwards; capture depends on the operating system
  permitting the driver to load. Linux: a bundled userspace acquirer
  (AVML) producing a LiME-format image. The image is written only to the report folder or external
  media, with a SHA-256 and a capacity pre-check. Acquirer programs are checked against a signed
  manifest before they run, and a swapped program is refused. The driver or module load is disclosed
  in the scan log. Requires elevation and a Lab or LIVE licence. `[K6]`
- **macOS volatile state.** Memory statistics, pressure, swap and per-process memory use. A physical
  memory image is not available on Apple Silicon, and the report states that. `[K7]`

---

## 8. Phone Triage

Phones are scanned over USB with `--device`. The examiner must unlock the phone and approve trust.
Collected rows say which route produced them. A phone scan changes the phone; see Section 14.

**iPhone** (verified on one iPhone 15 Pro, iOS 26.3.1)
- Device identity and settings, installed applications, crash reports. `[L1]`
- Through an encrypted backup: Messages (SMS), Call Log (including WhatsApp and FaceTime calls where
  the system logged them), Contacts and Safari history, with names matched from the address book. `[L2]`
- WhatsApp chats, group rosters and notices, broadcast lists and calls. `[L3]`
- Wi-Fi networks with each saved password, decrypted from the encrypted backup's keychain. Passwords
  stored for this device only cannot be read from a backup and are counted. `[L8]`
- **Wallet apps in the iPhone keychain.** Recovery phrases and private keys that wallet apps (MetaMask,
  Trust Wallet, Coinbase Wallet, Exodus, Phantom, Rainbow, Mycelium, Blockchain.com) keep in the iPhone
  keychain are read from the encrypted backup. An item stored for this device only cannot be read from a
  backup. `[L13]`
- Choose categories with `--phone-data` (including `files`). An existing backup password can be supplied from a file. `[L4]`
- **Phone Documents.** The text of documents saved in the Files app (On My iPhone, with Recently Deleted
  marked; in Lab Mode also app Documents folders), read from the backup already taken. `[L11]`

**Android** (verified on one Samsung Galaxy M21, Android 12)
- Device identity, SMS, MMS, Call Log, Contacts, Calendar, installed applications, App Usage, Media list
  (names and metadata; files are not copied), Accounts, paired Bluetooth devices and takeover-access
  settings (accessibility services, notification listeners, device administrators). `[L5]`
- **Wallet apps are not opened.** A wallet app keeps its phrase and keys in its own private storage,
  which Android does not open to a computer over USB without root. A phrase is found only where the
  person left it outside that storage: a screenshot read with `--ocr-screenshots`, a note or a file in
  Download. `[L14]`
- **Syslogs.** From a bugreport and system log: Crash History, Permission Use, Trusted ADB Keys, Android
  Log Events, Logged Process Starts and Running Processes. `[L6]`
- **Phone Documents.** The text of documents in Download and Documents, listed with a read-only `find` and
  copied with `adb pull`. Nothing is written to the phone. `[L11]`
- **IMEI** where the phone allows it, accepted only with a valid check digit. Android 10 and later withhold
  it without root; the Device row then tells the examiner to dial `*#06#`. `[L9]`
- **App Usage sessions** record how each one ended: the app left or closed, the screen turned off or the
  phone shut down. `[L10]`

**Both**
- **Keeping files with a find.** After analysis, only the files whose rows fed a Keys & Secrets item or an
  operator keyword or regex hit are kept. Computer: copied to `files-with-finds/` with SHA-256 taken while
  copying, an evidence manifest and limits of 50 MB per file and 1 GB in total. Phone: the copy of a document
  or screenshot with a find is kept and the rest are deleted. The Scan Activity Log states the counts. `[L12]`
- **Spyware indicator check.** Phone data is matched against indicator lists on the tool medium (several
  STIX2 bundles are shipped). A match is evidence of a match to a list, not proof of compromise. `[L7]`

---

## 9. Search and Detection

All analysis runs on the collected record, never on the target, and uses reference data on the tool
medium.

- **Keyword and regex lists.** Plain-text word lists (whole word by default, substring by naming
  convention) and regular-expression lists, each with its own severity and a time limit per match. `[M1]`
- **Personal and financial data.** Email addresses, phone numbers, UPI payment IDs, payment card numbers
  (issuer prefix plus Luhn check), Bitcoin and Ethereum addresses (checksum-validated), IMEI numbers
  and credential-like secrets such as private keys. Each hit records the checks it passed and the basis of its severity. `[M2]`
- **Hit grouping.** One value found in many places is one hit that lists every place. `[M3]`
- **Hash sets.** Known-bad and known-good sets (the folder decides which), MD5 and SHA-256. Large sets
  load through a compact index. A file matching both a known-good and a known-bad set is reported as a
  conflict, never silently suppressed. `[M4]`
- **YARA (Lab).** Rules from the tool medium are applied by a bundled YARA engine. The engine and
  rules must both be present; if not, the scan log says how many files would have been scanned. `[M5]`
- **Cryptocurrency watchlist.** Addresses found on the machine are matched to a supplied list. `[M6]`
- **Malware Detection view.** Hash, known-bad, YARA and file-type results in one place, with the scan's
  own coverage notes. `[M7]`
- **Search and filter.** Search inside the report across all collected fields, with a smart-match option
  that expands to related terms and discloses every expansion. `triage filter` re-opens a finished
  scan's record and filters it with no re-scan. `[M8]`

---

## 10. Correlation and Triage Assessment

- **Correlated Findings.** The product joins artifacts from different parts of the scan that name the
  same file, account, device or address, using built-in rules for named patterns (for example a
  downloaded program that then ran, an event log cleared, failed sign-ins followed by a success, a new
  administrator account, a program run from removable media). Findings are rated Medium by default and
  High only when a step is already High or every link is an exact identity. A rule appears in the
  Coverage record whether or not it fired. `[N1]`
- **Linked Activity and Several Signals on One Item.** Catch-all layers for patterns no named rule
  covers. `[N2]`
- **HQ rule packs.** Additional rules can be supplied on the tool medium as data files. `[N3]`
- **Activity Day.** One row per account per day with activity counts in 15-minute blocks, and a view of
  hours outside the machine's usual quiet period. `[N4]`
- **Concealment signals.** A single finding that weighs several concealment indicators together (an
  anonymity tool with bridges, a wiper set to overwrite free space, a container on absent media, and
  similar). Capped at High. It is not a probability or a measure of guilt, and a low score is never
  evidence of innocence. `[N5]`
- **Off-host Evidence.** Virtual machines, encrypted containers and cloud-only content whose files are
  not on this computer are listed as a pointer to where more evidence lies. They are never scored. `[N6]`
- **Triage Assessment.** A handling recommendation for the device: SEIZE, REVIEW ON SCENE or LOW
  PRIORITY, with its reasons and with the lists and modules that were and were not available. SEIZE
  needs strong reasons in two areas, or a live indicator match, or a match on a list the operator marked
  seize-on-match. It is a recommendation about the device, not a conclusion about any person. `[N7]`

---

## 11. Host and System Context (Live)

| Artifact | W | M | L |
|---|---|---|---|
| OS Install Info | Yes | Yes | Yes |
| User Accounts | Yes | Yes | Yes (Accounts, Section 3.3) |
| Recently Logged-On Users | Yes | Yes | Yes (Authentication, Section 3.3) |
| Installed Applications (user-installed, plus included applications a person can open) | Yes | Yes | Yes |
| Hardware Footprint (serial, model, memory) | Yes | Yes | Yes |
| USB Device History | Yes | Volume names and mount points only | Yes, from retained kernel logs |
| Saved Wi-Fi Networks, with the saved password of every network on an elevated scan | Yes | Yes (macOS may withhold them with FileVault on Apple Silicon) | Yes |
| Mapped Network Drives | Yes | Yes | Yes |

`[O1]` USB history on Windows recovers vendor, product, serial and connection times, including for
devices that are no longer attached. macOS keeps no equivalent record: no serial number or attach time
survives. Applications that are operating-system plumbing are left out by design.

---

## 12. Reporting and Export

- **Self-contained HTML report.** One file that opens in any browser with no network connection. `[P1]`
- **Screens.** Dashboard, Evidence Map, Timeline, System Summary, Correlated Findings, Media Gallery,
  Critical Findings, Malware Detection, Keys & Secrets, Search and Scan Integrity, plus a page for every artifact type
  with a plain-language note on what it shows and why it matters. Phone reports add Device Summary, Call
  Logs, Call Network and Financial Activity. `[P2]`
- **Complete record.** `facts.json` holds every collected artifact and is never capped. `case.sqlite`
  holds the same artifacts (disable with `--no-db`). `[P3]`
- **Scan Activity Log.** `footprint.json` and the Scan Integrity page list every child program run
  (with its arguments), every elevation, every network action, every skipped step and why, every
  option deliberately not used, and unavoidable traces such as the Windows Prefetch entry the tool's own
  execution creates. A partial log is written even when a scan is cancelled or fails. `[P4]`
- **Integrity hashes.** `SHA256SUMS.txt` covers every file in the case folder. The SHA-256 of
  `facts.json` is taken over the bytes written and stored in the report metadata. `[P5]`
- **Report size budget.** `--report-fact-cap` (default 5,000 per artifact type) keeps the report openable.
  Medium and above findings are kept first. Every cut is recorded; `facts.json` is not cut. `[P6]`
- **System activity is removed, not hidden.** Operating-system background records are classified and
  removed from the report and `facts.json`, counted per artifact type in the Scan Activity Log. A
  record that an analyser rated Medium or above, and every Critical finding, is kept. The default
  collection scope and the options that reverse it are documented (`--all-event-ids`,
  `--all-log-records`, `--include-system-deletions`, `--all-filesystem-records`,
  `--keep-servicing-artifacts`, `--all-container-logs`). `[P7]`
- **Age filter (opt-in).** `--since <days>` removes older artifacts from the outputs unless an analyser
  rated them Medium or above or a correlated finding cites them. Off by default. `[P8]`
- **Export.** CSV, JSON (credentials masked) and PDF from the report, generated in the browser with no
  network. A print layout summarises and cites the complete record. `[P9]`
- **Severity.** Four fixed tiers: Low, Medium, High, Critical. Critical covers two classes: active
  full-disk encryption or a running encryptor, and a live indicator (a known-bad program running or a
  connection to a known-bad address). `[P10]`

---

## 13. Forensic Soundness and Integrity

- **Read-only collection.** No module creates, modifies or deletes anything on the target. Output goes
  only to the report folder. `[Q1]`
- **Access times.** On Linux, reads use `O_NOATIME`. On Windows, protected artifacts are read through the
  raw volume, which does not open files. On macOS, and for some Windows files, standard file reads can
  move access times; the scan log states this for the run. Modification and change times are not
  altered. `[Q2]`
- **Safe process use.** Every external program is started with an argument list, never a shell string. `[Q3]`
- **Fault isolation.** A failure in one artifact is recorded with its reason and costs only that
  artifact. A module that cannot examine something says so rather than returning an unexplained empty
  result. `[Q4]`
- **No hidden side effects.** The scan log records every change the scan causes on the machine, including
  the RAM driver load, mounted snapshots and (for phones) the temporary backup password or Collector
  app. `[Q5]`
- **No crash dumps or telemetry** are written to the target. A cancelled scan still persists its
  disclosure log. `[Q6]`
- **Output placement.** Output is refused if it points at a user profile area or a file system root. The
  carving module refuses to write carved files to the disk being carved. A RAM image destination on the
  target volume is disclosed. `[Q7]`
- **Licence limits are stated, not hidden.** See Section 14. `[Q8]`

---

## 14. Scope and Limitations

These are limits of the current product. They are stated here so that no line above is read as broader
than it is.

**Network use.** A scan opens no network connection except: (1) `--external-ip`, one HTTPS request to
a public address-echo service; (2) `--reverse-dns`, DNS queries sent from the target through its own
resolver; (3) `--active-network-sweep`, UDP datagrams to the local subnet, visible to other machines
(skipped in Lab Mode); (4) for an Android scan, a local connection on the examiner's own computer to the
phone through the USB cable. Each is off by default (except the Android connection, which is part of an
Android scan) and recorded in the scan log. These actions can appear in the target network's logs.

**Phones change the phone.** An iPhone with no backup password has a temporary one set for the backup
and removed afterwards; if the connection drops, removal can fail and must be checked by hand. On
Android the Collector app is installed and then removed; the phone's package and system logs keep a
record of both. The phone must be unlocked and have approved the computer. Each is listed in the report.
Phone support is verified on one iPhone model and one Android model only. Other models, makers and
versions may return partial or empty results. iPhone iMessage rows have not been checked against a
real phone. Backups of large phones take tens of minutes over USB 2.

**Licensing.** Clock rollback within a licence term is detected, not prevented. A licence is bound to a
storage-controller serial; a spoofed serial remains possible. A licensed user can inspect the memory of
their own running copy. A licence cannot be revoked offline. ForenSight does not claim to be
tamper-proof.

**Elevation and permissions.** Raw-volume reads (Windows), most macOS system artifacts, system logs,
journals and RAM capture need elevation. macOS needs Full Disk Access for Safari, privacy grants and
several databases; Spotlight and FSEvents need root. An unelevated run returns less and says so.

**Windows.** Live System covers IPv4 connections only and does not record process command lines or owning
user. Desktop screenshot is not available on Windows or Linux (the option is accepted and recorded as
having no effect; macOS only). Event-log command lines depend on audit policy. Deleted files on SSDs
with TRIM may have zeroed or partly zeroed contents; the record reports that state.

**macOS.** Persistence, App Usage, Recent Items, Shell History, Privacy Grants and Download Provenance
cover the account that runs the tool; other local accounts are not listed. Physical memory capture is
unavailable on Apple Silicon. macOS keeps no USB serial numbers.

**Linux.** ext4 deleted-file recovery returns names and metadata, not contents. 

**Deleted data and carving.** Carving recovers files without names or paths. Progressive, lossless and
arithmetic-coded JPEGs, TIFF and RAR are not carved. A recovered or carved file is evidence that the data
existed, not of who deleted it.

**Documents and OCR.** HEIC and HEIF images are not read. OCR output can contain misreads, and a
misread number fails checksum validation. Content extraction and OCR can be slow on large volumes.

**Findings are indicators.** Keyword, hash, YARA, PII and correlation results identify items for an
examiner to review. The Triage Assessment is a handling recommendation. Neither is a conclusion about
any person, and a clean result is not a clearance: the scan log lists what was not examined.

**Verification coverage.** Collectors were run against real hosts on: macOS 26 (Apple Silicon), a
Windows 11 ARM64 virtual machine and a physical Windows laptop, and an Ubuntu ARM64 virtual machine,
with ground-truth counts compared to native tools. Windows x64 and Linux x64 builds, the macOS Intel
build and Windows ARM64 and Linux ARM64 release builds are produced by the same code; operating-system
versions other than those named have not each been exercised.

---

## 15. System Requirements

- **Examiner media.** A USB drive or external disk carrying the build for the operating system under
  examination, the licence file and the sidecar folder. A fast, large disk is advised for case output;
  phone backups, RAM images and carved files can reach tens of gigabytes.
- **Report viewer.** Any current web browser, offline.
- **Phone triage.** A USB cable, the phone unlocked with trust approved. Android needs USB debugging
  enabled. The phone tools (adb, libimobiledevice) are used from the tool medium when present, or
  otherwise from the host's search path, and the scan log names which copy ran.
- **Optional reference data on the tool medium.** Keyword and regex lists, known-bad and known-good hash
  sets, YARA rules and engine, indicator lists, crypto-address watchlist, network-owner and vendor lookup
  tables, OCR engine and language data, correlation rule packs.
- **Memory.** A scan with document extraction and OCR over a full volume can exceed 4 GB of memory.
