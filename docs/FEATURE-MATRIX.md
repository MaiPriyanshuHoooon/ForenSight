# ForenSight — Feature Matrix & Capability Specification

> Version 1.0 · Generated 2026-08-31 · Derived from the shipped module registry
> (`ModuleRegistration.RegisterDefaults`), the CLI surface, and the approved Gateway Reviews.

---

## 1. High-Level Overview

ForenSight is a cross-platform (Windows / macOS / Linux) digital-forensic triage and analysis
platform that extracts, correlates and scores evidence from a live or seized machine without
writing to it, mutating its timestamps, or making a single network request. It operates in two
tiers — **Live Triage** for on-scene lead generation in minutes, and **Lab Mode** for deep
recovery, document/OCR content extraction and full-timeline reconstruction at headquarters — and
produces a single self-contained HTML exhibit backed by a complete `facts.json` record and a
`footprint.json` disclosure log of every side effect the run caused. Its governing architectural
rule is a strict collector/analyzer split: collectors emit neutral facts and never assign a
severity, analyzers assign severity and never touch the target, which makes the scoring logic an
auditable artefact separate from the evidence itself.

---

## 2. Categorized Feature Modules

Twelve functional groups spanning 19 collector modules and 4 analyzer modules.

| # | Group | Registry modules |
|---|---|---|
| A | **Host & System Context** | `crossplatform.osmetrics` |
| B | **Web & Application Activity** | `crossplatform.browser` |
| C | **Application Category Intelligence** | `crossplatform.filecategory` |
| D | **Encryption & Anti-Forensics** | `crossplatform.encryption`, `analyzers.encryption` |
| E | **Volatile / Live System State** | `crossplatform.liveioc`, `crossplatform.ramacquisition`, `analyzers.liveioc` |
| F | **Deleted-Data Recovery & Carving** | `crossplatform.deletedfiles`, `crossplatform.carving` |
| G | **OS-Native Artifact Parsers** | `windows.artifacts(.lab)`, `windows.eventlogs(.lab)`, `macos.artifacts(.lab)`, `linux.artifacts(.lab)`, `linux.containers(.lab)` |
| H | **Document Content & OCR** | `crossplatform.contentextraction` |
| I | **Detection, Correlation & Scoring** | `analyzers.keywordhash`, `analyzers.correlation` |
| J | **Reporting, Visualization & Exhibit Integrity** | Report generator, footprint log, integrity view |
| K | **Search, Filtering & Post-Scan Review** | `triage filter`, `triage search`, content index |
| L | **Platform, Deployment & Administration** | Registry, templates, CLI, GUI, licensing, sidecar |

**Tier legend used throughout:** `Live` = runs by default · `Lab` = requires `--lab` ·
`Opt-in` = requires an explicit flag on top of its mode · `Gated` = separately licence-gated.

---

## 3. Detailed Feature Matrix

### A. Host & System Context — `crossplatform.osmetrics`

| Module / Category | Feature Name | Technical Capabilities | Value / Impact |
|---|---|---|---|
| Host Context | OS Install Info | Runtime-detected OS, build and install date from registry / `system_profiler` / `/etc` config reads | Establishes the baseline every other timestamp in the case is judged against |
| Host Context | User Accounts | Windows SAM/profile enumeration; macOS `dscl`; Linux `passwd`/`group` parsed in-process | Establishes who holds an account on the exhibit machine |
| Host Context | Recently Logged-On Users | Registry profile list, macOS login records, Linux `wtmp`/`utmp` | Separates account holders from actual users, with times |
| Host Context | Installed Applications | Windows Uninstall keys (SystemComponent / update / parent-owned entries suppressed); macOS bundles under `/Applications`, `~/Applications`, downloads only; Linux package DB reads with no `dpkg` shell-out | Shows deliberately installed software instead of 400+ OS plumbing bundles — 427→73 on a real host |
| Host Context | Hardware Footprint | Serial, model identifier, UUID, CPU (incl. Apple Silicon `chip_type`), normalized `physical_memory` | Ties the report to a physical device, in one unit format across all three OSes |
| Host Context | USB Device History | Windows `USBSTOR` vendor/product/**serial** + key last-write; macOS Finder `FavoriteVolumes` `.sfl2`/`.sfl3` incl. stale generations; Linux `sysfs` USB-IF class filtering (fail-open) | Survives the device itself being gone; on macOS installer `.dmg` mounts and internal volumes are excluded by bookmark resource level — 113→8 rows on a real host |
| Host Context | Saved Wi-Fi Networks | Per-OS wireless profile stores | Places the machine geographically and socially |
| Host Context | Mapped Network Drives | Mounted/remembered share enumeration | Identifies off-host storage that must also be seized |

### B. Web & Application Activity — `crossplatform.browser`

| Module / Category | Feature Name | Technical Capabilities | Value / Impact |
|---|---|---|---|
| Browser | Multi-engine profile discovery | Chromium family (Chrome, Edge, Brave, Opera, Opera GX, Vivaldi) via `Local State`; Firefox via `profiles.ini`; Safari fixed root; Snap/Flatpak roots on Linux | One module covers eight browsers instead of eight near-duplicate collectors |
| Browser | Lock-free database acquisition | Closed DB → `immutable=1` read-only open; live WAL DB → main + `-wal` + `-shm` scratch copy, never a read-write open, never a stray journal left behind | Reads a browser that is running at seizure time without altering or locking the evidence |
| Browser | Browsing History | One row per (browser, profile, title, host); every URL and visit time retained in `other_urls` / `other_visits_utc`; untitled rows never grouped | Collapses 16,394 rows to 7,602 on a real host as a **re-shaping, not a filter** — no record is dropped |
| Browser | Search Terms | Chromium `keyword_search_terms` collapsed per term with `url_count` and first-searched URL | Turns seven near-identical "gmail" rows into one intent record |
| Browser | Downloads | Source URL, target path, bytes received | The provenance chain for a file found on disk |
| Browser | Bookmarks / Top Sites / Open Tabs | Chromium SNSS session parsing, Firefox `sessionstore.jsonlz4` (Mozilla LZ4 decoded in-process), Safari tab plists, browser frequency ranking | Reconstructs what was on screen and what mattered at seizure |
| Browser | Cookies / Autofill / Saved Logins (metadata) | Host, name, expiry, field names, origin + username — Safari `Cookies.binarycookies` decoded in-process | Records that a credential exists without extracting the credential — evidentiary value with no added risk |
| Browser | Cache & Extensions | Cache entry metadata, installed add-ons incl. wallet extensions | Surfaces sites visited that history no longer shows, and crypto tooling |
| Browser | Sites Missing From History | Cross-reference of sibling browser stores against the history table | Recovers browsing the user cleared from history but not from every store |
| Browser | Epoch normalization | WebKit, Firefox microsecond and Mac-absolute epochs all normalized to one UTC field | A three-browser timeline is directly comparable without manual conversion |
| Browser | Deleted History (Recovered) `Lab` | Rollback-journal pre-images, WAL frame images, freelist / freeblock / cell-gap scanning | Recovers cleared history as a **separate sub-artifact** — a recovered row is never merged into live history |
| Browser | Recoverability Disclosure | Per browser/profile statement of what was not recoverable and why | Distinguishes "found nothing" from "could not look" |

### C. Application Category Intelligence — `crossplatform.filecategory`

| Module / Category | Feature Name | Technical Capabilities | Value / Impact |
|---|---|---|---|
| File Category | Catalog-driven targeted walk | Embedded JSON catalog with `path` / `filename` / `signature` rule types, OS-filtered, grouped into shared `WalkTarget`s, depth-capped, parallel | Enumerates each directory once regardless of rule count; never crawls a disk |
| File Category | Stage-2 signature confirmation | 32-byte header read only on name-matched candidates (e.g. Berkeley DB `0x00053162` at offset 12) | Confirms identity without opening every file |
| File Category | Cloud-Sync intelligence | Signed-in account identity (Apple ID + DSID, Dropbox host id, OneDrive cid, Drive account) plus cloud-only placeholder census via `SF_DATALESS` / recall attributes | Names who legal process is addressed to, and quantifies what imaging the disk will **not** capture |
| File Category | P2P intelligence | Torrent resume stores parsed (bencode): name, info-hash, save path, completion time, **share ratio** | Share ratio separates distribution from possession |
| File Category | Dark-web intelligence | Tor self-written last-run timestamp; `torrc` bridge configuration (obfs4 / snowflake) | Dates execution rather than file copy; a configured bridge is deliberate censorship evasion |
| File Category | VPN intelligence | Endpoint, provider, peer key, DNS from OVPN/WireGuard configs; private/pre-shared/inline key blocks recognised so they are **counted and skipped** | Provides an endpoint to serve process on without extracting key material |
| File Category | Messaging intelligence | Store existence, size, last-modified, encryption-at-rest state; key/token files counted, never opened | Tells a lab whether an exhibit is worth prioritising |
| File Category | Encryption & anti-forensics intelligence | VeraCrypt recorded container history with present/absent-on-host flag; wiper enabled-cleaner list incl. free-space overwrite | "A container was mounted that is not attached to this host" is a seizure instruction |
| File Category | Gaming identity | Steam VDF parse → SteamID64, account name, persona, last login | Frequently the only identifier tying a victim-supplied handle to this machine |
| File Category | Virtual machine inventory | Registered VM list with config-path resolution check; `.vmdk`/`.vdi`/`.qcow2` header parse for format and declared virtual capacity | A non-resolving VM path is an entire filesystem nobody has seized; explicit "contents NOT examined" prevents silence being read as clearance |
| File Category | Crypto wallet detection | Wallet file and wallet-app catalog, hardware-wallet catalog, browser wallet extensions | Locates asset custody evidence |
| File Category | Wallet deep parse `Lab` | Berkeley DB `wallet.dat`, Electrum JSON, Ethereum V3 keystores, MetaMask LevelDB decoded in-process | Extracts addresses (never key material) which then flow into checksum-validated PII scoring |
| File Category | Archive Contents | Entry-name enumeration with **double-extension** and **nested-archive** flags | Detects name *shapes* (`invoice.pdf.exe`) a keyword list cannot express |
| File Category | File Hash | MD5 + SHA-256, demand-driven — no known-bad hashset means no file is hashed; sized sets widen to Downloads/Desktop/removable at no read cost | Hashing cost is paid only when there is something to compare against |
| File Category | `--hash-all` `Lab` `Opt-in` | Widens the sweep from the high-value directories to every readable file on the fixed volume(s), stock system directories included, and hands it to size-less sets. The 500 MB per-file cap still applies | Full coverage when needed; withheld sweeps are disclosed as **not a clearance** |
| File Category | `--hash-scope` `Lab` `Opt-in` | Narrows the widened sweep to named roots (a volume or any directory) | A cost control, never a relevance filter — every omitted fixed volume is named in the footprint |
| File Category | Hash Collected Files (`--hash-collected`) `Opt-in` | After collection, reads once each regular file the final results name and each artifact store a module parsed, and records MD5 and SHA-256 (`file_md5`, `file_sha256`, `file_hash_status` and related fields; `hashes/<module>.csv`, `Artifact Store` rows). Live Triage and Lab Mode; 500 MB cap; links, pipes, sockets, devices, cloud-only files, network shares, other volumes and this scan's own output are never read; changed-while-read and stall checks; late match against any loaded known-bad set | An investigator can cite a digest for every file the report points at. Off by default because it adds read time and, on macOS and Windows, can move access times; a file without a digest is not a non-match |
| File Category | Format triage (Stages 1–2) | Skips a file only when its extension claims a flat, non-container format **and** a 32-byte header read confirms it; never an executable, container or `.tmp` | Cuts hashing cost without creating a blind spot; skips are counted and disclosed |
| File Category | Extension/content mismatch | Header is an executable or container under a flat extension | `Risk Indicator` on the file's row — X-Ways-style file-type verification |
| File Category | Catalog override `Lab` | `FORENSIGHT_FILECATEGORY_CATALOG_OVERRIDE`, unioned onto the embedded set, 8 MB cap, degrades to embedded on error | Points the walk at a mounted image or custom path without losing built-in coverage |

### D. Encryption & Anti-Forensics — `crossplatform.encryption` + `analyzers.encryption`

| Module / Category | Feature Name | Technical Capabilities | Value / Impact |
|---|---|---|---|
| Encryption | FDE state query | `manage-bde -status` (Win), `fdesetup status` + `diskutil apfs list` (macOS), `lsblk -f` + `/etc/crypttab` (Linux) | Catches mounted-and-**unlocked** FDE, which an on-disk signature cannot see |
| Encryption | Volume header signature | Raw first-sector read: LUKS `"LUKS"`+`0xBABE` at 0; BitLocker OEM-ID `-FVE-FS-` at offset 3 | Catches dismounted FDE, which the OS query cannot see |
| Encryption | Running encryptor process | Live process table against an encryptor signature dictionary | Third independent surface; each of the three alone has a blind spot |
| Encryption | EFS Encrypted File `Opt-in` | Windows `FileAttributes.Encrypted` from directory metadata already in hand | No body read, no `atime` touch |
| Encryption | Archive Encryption `Opt-in` | ZIP general-purpose flag bit 0 from the local file header | Password never attempted, archive never decrypted |
| Encryption | Potential Encrypted Container `Opt-in` | Conjunction: ≥5 MiB **and** size % 512 == 0 **and** no known container magic **and** Shannon entropy of first 4 KB > 7.7 | Alignment + size gates cut entropy's false-positive rate to things actually shaped like a volume |
| Encryption | Container-history corroboration | Entropy candidate whose path appears in recovered VeraCrypt history is promoted Medium→High | Two weak signals combine into one defensible one |
| Encryption | BitLocker recovery key `Opt-in` | Reads the protector Windows already holds; elevated | Explicitly disclosed in report **and** footprint because it extracts a genuine secret |
| Analyzer | Severity mapping | Deterministic state→severity lookup: active FDE or running encryptor → **Critical-FDE**; EFS/encrypted archive → High; entropy heuristic → Medium with the verbatim label *"Potential Encrypted Container (heuristic — not confirmable)"* | Decides on-scene whether the machine can be seized powered-off; the verbatim label refuses to overstate what the finding is worth |

### E. Volatile / Live System State — `crossplatform.liveioc`, `crossplatform.ramacquisition`, `analyzers.liveioc`

| Module / Category | Feature Name | Technical Capabilities | Value / Impact |
|---|---|---|---|
| Live IoC | Process snapshot | PID, PPID, kernel-verified image path, command line, user, start time, parent, owner facets | The execution state that vanishes at power-off |
| Live IoC | Socket table + socket→PID join | Linux: `/proc/net/{tcp,tcp6,udp,udp6}` inode column matched to every `/proc/<pid>/fd/*` symlink — pure metadata, no P/Invoke, no shell-out. Windows native API; macOS argument-array `lsof`/`netstat` | Answers "which process is talking to that address", the join that makes the data actionable |
| Live IoC | Connection enrichment | Geo/ASN lookup, PTR resolution, OUI vendor lookup for MACs | Turns an IP column into an attributable endpoint |
| Live IoC | Persistence enumeration | Autostart entries as they exist on disk, per OS | Shows what survives a reboot |
| Live IoC | Connected Devices (ARP) | Passive ARP cache read | Maps the local segment with zero emissions |
| Live IoC | Active network sweep `Opt-in` | One UDP datagram per candidate host on eligible /24-or-narrower interfaces, then ARP re-read; subnets and datagram count disclosed; skipped in Lab Mode | Completes the segment map — with the packets it emits stated in the exhibit |
| Live IoC | Duplicate-MAC flag | Cross-references the ARP/interface tables | Surfaces spoofing and NAT'd device collision |
| Live IoC | Binary Integrity | Running image header vs. its extension and location; honest extension-spoofing classification | A "PDF" executing from a temp directory is not a PDF |
| Live IoC | Firewall / Wi-Fi state | Firewall configuration, saved networks, visible networks, saved Wi-Fi passwords (`Opt-in`), mapped drives | Network posture at the moment of seizure |
| Live IoC | External IP `Opt-in` | One HTTPS GET to `api.ipify.org` — **the only outbound request the tool can ever make** | Deliberate, disclosed egress; when unused, the footprint states it was deliberately not sought |
| Live IoC | Desktop screenshot `Opt-in` | Written to `--output`; macOS-implemented, Windows/Linux accept and disclose as inert | Captures on-screen state; never written to the target |
| Analyzer | Live-vs-dormant IoC scoring | Known-bad image hash **running** or an **ESTABLISHED** socket to a known-bad endpoint → Critical-IoC; the same indicator dormant → High; header/extension mismatch → Medium–High | A known-bad file on disk is a lead; the same file executing with an open socket is an incident |
| RAM | Physical memory capture `Opt-in` | Windows: **ForenRam**, an in-house WDM driver (ECDSA P-256 challenge-response gate, `MmCopyMemory` physical reads, enumerated physical ranges). Linux: vendored AVML/LiME. Signed acquirer manifest verified before any acquirer executes | Recovers keys, decrypted documents and chat state that exist only in RAM — with a first-party acquirer rather than a trusted third-party binary |
| RAM | Destination enforcement | Image written **only** to `--output` or external media — locked, not configurable; destination checked and disclosed if it is on the target volume | Makes it structurally impossible to write a multi-GB image onto the evidence |
| RAM | macOS volatile state | `vm_stat`, `memory_pressure`, `sysctl vm.swapusage`, hardware profile, memory-sorted process table, **plus an explicit "physical unsupported" fact** | A full physical bitstream is unattainable on Apple Silicon under SIP; the report can never imply an image was taken when it was not |
| RAM | Capture manifest | SHA-256 of the image, capacity pre-check, per-step footprint disclosure of driver/module load | Chain of custody for the image, and honest disclosure of the one module that cannot be zero-footprint |

### F. Deleted-Data Recovery & Carving — `crossplatform.deletedfiles`, `crossplatform.carving`

| Module / Category | Feature Name | Technical Capabilities | Value / Impact |
|---|---|---|---|
| Deleted Data | Trash / Recycle Bin tier | Windows `$I`/`$R` pair parsing (original path, deletion time, size); Linux XDG `.trashinfo`; macOS `~/.Trash` filename/size/mtime | Unelevated, safe on-scene; macOS's absence of original-path metadata is disclosed, not faked |
| Deleted Data | NTFS `$MFT` (Deleted) | Raw `\\.\C:` read, FILE records with the in-use flag clear; filename, MACB from `$STANDARD_INFORMATION`, resident `$DATA` inline, non-resident data-run cluster list | Raw reads are required (`$MFT` is OS-locked) and conveniently satisfy the no-`atime` rule |
| Deleted Data | APFS snapshot diff | Container → container-omap → volume superblock → FS-tree walk, snapshot-vs-live diff | Recovers deletions on Apple filesystems; ciphertext on a FileVault volume is disclosed, not faked |
| Deleted Data | ext4 journal recovery | jbd2 journal parse for retained inode-table blocks → inode number, size, MACB incl. `i_dtime`, extent cluster list; journalled directory blocks scanned to re-link filenames | ext4 zeroes the live inode's extent tree, so this is the only route that works |
| Deleted Data | XFS / Btrfs collectors | Per-filesystem deleted-entry recovery | Coverage beyond the ext4 default on modern distros |
| Deleted Data | QuickLook Thumbnail Cache | Read-only mount of an existing local APFS snapshot (the cache directory is a kernel DataVault that denies even root with FDA); metadata-only in Live, bitmap decode in Lab for rows whose source file is gone | The strongest "this file existed and someone looked at it" artefact on a Mac — with snapshot *creation* declined because it writes to the evidence disk |
| Deleted Data | Recoverability Disclosure | Per-tier statement of what was not recoverable and why | "Nothing found" and "could not look" are different results |
| Carving | Signature carving `Lab` `Opt-in` | FS-agnostic streaming scan of image/device/file; 256-entry first-byte dispatch table; 12 formats with header-, structure- and footer-derived lengths | Recovers bodies after the filesystem record is gone entirely |
| Carving | Structural validation | JPEG marker-chain walk, PNG **per-chunk CRC-32**, SQLite length from `page_size × page_count`, BMP/WAV header lengths | Separates a real file from three bytes that happened to match |
| Carving | Provable reassembly only | Fragments stitched **only** where a checksum can confirm the result (PNG). **JPEG is never stitched** | A forensic tool must not present a plausible reconstruction as a recovery |
| Carving | Free-space scope (default of `--carve-unallocated`; `--carve-whole-disk` widens to the whole surface) | Free-extent restriction via the allocation map (FAT16/32/exFAT, ext4, NTFS, APFS — bare, MBR- or GPT-partitioned); APFS unions the space-manager free queue so the newest deletions aren't missed; a partitioned disk is all-or-nothing — ONE unrecognised partition refuses the whole map by name, never a silent partial scan; unpartitioned gaps between partitions count as free too; **falls back to the full surface and says so** whenever the map cannot be read | Faster, and never silently scans a subset while implying it scanned everything |

### G. OS-Native Artifact Parsers

| Module / Category | Feature Name | Technical Capabilities | Value / Impact |
|---|---|---|---|
| Windows | Prefetch | Eric Zimmerman `Prefetch` library (MIT); bytes supplied by the raw-volume-first reader | A near-complete execution log: what ran, how often, when, what it loaded |
| Windows | Amcache / Shimcache | `Amcache.hve` program presence with SHA-1; `AppCompatCache` versioned binary blob hand-parsed **fail-closed** — an unrecognised version is rejected, never guessed; separately fault-isolated | Records executables the OS saw even if never run; a corrupt Amcache cannot take Shimcache down |
| Windows | Run Keys | `SOFTWARE` + every `NTUSER.DAT` parsed as **hive files, not the live registry** | Works dead-box, bypasses locks, needs no live registry |
| Windows | USB / Mounted Devices | `SYSTEM\...\Enum\USBSTOR` with serials; `MountedDevices` read at its **real** root-level SYSTEM location, with the deviation from the brief documented | Device→drive-letter mapping that survives the device being gone |
| Windows | LNK & JumpLists | LNK shell-link parsing; AutomaticDestinations OLE2/CFB containers; CustomDestinations concatenated records | Files opened from removed media, embedding the stick's volume serial and label |
| Windows | UserAssist / BAM / ShellBags | Registry-backed execution counts, background activity moderator, shell folder access records | Execution and folder-access history from the user hive |
| Windows | Scheduled Tasks | Task Scheduler XML via `System.Xml.Linq`; `ComHandler`/`SendEmail`/`ShowMessage` deliberately not decoded and disclosed | Persistence and remote-execution vectors |
| Windows | Event Logs (Live) | Hand-rolled bounded EVTX/BinXML parser fed by the raw-volume reader; 8 curated channels, ~40 triage-critical event IDs; per-channel cap applied **after** ID filtering, newest-first | Reaches evidence the standard API cannot: a live `Security.evtx` refuses to open while the Event Log service holds it |
| Windows | Event Logs — bucketing | Logon Events, Account Changes, Service Installs, Process Execution, RDP Sessions, Device Events, **Log Tampering** (1102/104), Task Events, Log Integrity | Named buckets an analyst reads directly; log-clearing surfaced as a neutral fact |
| Windows | Event Logs (Lab) | **Every `.evtx` present**, every record, no ID filter, no cap, plus bounded raw XML per record and an `Event Record` catch-all | Nothing is dropped for being uninteresting; the analyst can eyeball exactly what Windows wrote |
| Windows | EVTX integrity handling | Bounds-checked against each chunk's own 64 KB window; record framing validated independently of BinXML so one malformed record never stalls the walk; dirty/failed-CRC chunks parsed **and disclosed**, never refused | Refusing a dirty log would discard evidence from a machine that was simply running at acquisition |
| Windows | `$MFT` super-timeline `Lab` | Every allocated FILE record with **both** `$STANDARD_INFORMATION` and `$FILE_NAME` MACB sets side by side | The mismatch between the two sets is a documented timestomp signal — emitted neutrally, never as an accusation |
| Windows | `$UsnJrnl` change journal `Lab` | `$Extend\$UsnJrnl:$J` ADS, `USN_RECORD_V2`/`V3` decode, fail-closed on unknown `MajorVersion` or inconsistent `RecordLength` | Create/delete/rename/data-change transitions **including for files that no longer exist** |
| macOS | Persistence | LaunchAgents / LaunchDaemons (user, global and `/System/Library`), login items, cron, emond | The full launchd surface, deliberately broader than the live-IoC quick look |
| macOS | App Usage | `knowledgeC.db` app-usage and focus events via the same safe-open idiom | Minute-by-minute activity reconstruction |
| macOS | Download Provenance | `QuarantineEventsV2` — the URL a downloaded file came from | Establishes where a file on the disk originated |
| macOS | Privacy Grants (TCC) | Per-user and system `TCC.db`; `last_modified` correctly read as a **plain Unix epoch**, not Mac-absolute | Which apps held camera/mic/full-disk access — evidence, and a check on what the machine could observe (a 31-year timestamp error otherwise) |
| macOS | Recent Items / Shell History | `*.sfl2` NSKeyedArchiver bookmark plists with reduced-fidelity string extraction **disclosed**; `.zsh_history` in both `EXTENDED_HISTORY` shapes plus zsh's byte-metafication XOR quirk | Recovers commands and MRU paths correctly on real shells rather than plausibly |
| macOS | Install Log / Gatekeeper | `/var/log/install.log`, `SystemPolicyConfiguration` | Software provenance and security-policy posture |
| macOS | Keychain & Wi-Fi passwords | Gated keychain decryption path, saved network credentials | Credential recovery within an explicit, disclosed boundary |
| macOS | FSEvents `Lab` | Per-volume `/.fseventsd/<hex>` gzip DLS1/DLS2 page decode; boot volume, its **Data-volume split**, and every `/Volumes/<name>` | The macOS equivalent of `$UsnJrnl` — a change log that survives the files themselves |
| macOS | Spotlight Store `Lab` | `.Spotlight-V100/Store-V2/<uuid>/store.db` parse yielding filename, content type, index timestamps and **`kMDItemWhereFroms`** | Download provenance for essentially every indexed file; path chains that do not genuinely resolve are reported as unknown, never asserted |
| macOS | System/Data volume resolution | Volume actually holding a path resolved via `stat -f %Sd` → `diskutil info`; never assumes firmlinking | A collector reading `/.fseventsd` returns zero facts on every Catalina+ Mac while throwing no error — this is the guard against that class of silent bug |
| Linux | Logon records | `wtmp`/`btmp`/`utmp` fixed-layout parse handling **both** 384-byte and 400-byte `struct utmp` architecture variants; modern `wtmpdb`/`lastlog2` SQLite; `lastlog` | Assuming one layout produces plausible-looking garbage on the other, not an error |
| Linux | Auth / sudo log | `auth.log` (Debian) or `secure` (RHEL) | Privilege escalation and authentication history |
| Linux | Persistence | systemd units (`/etc`, `~/.config`, `/lib`, `/usr/lib`), cron (`/var/spool/cron/**`, `/etc/cron.d`, `/etc/crontab`), `rc.local`, XDG autostart | Every mainstream boot-persistence vector |
| Linux | SSH trust graph | `authorized_keys`, `known_hosts`; `id_*` private keys noted for **presence only**, never opened | Maps lateral movement — often the most valuable artefact on a server — without touching key material |
| Linux | Package history | dpkg/apt text logs, dnf/yum logs, `rpmdb.sqlite` with a single RPM header-tag parser serving both SQLite and BerkeleyDB backends | Software timeline across distro families |
| Linux | Accounts / mounts / recent files | `passwd`, `group`, `fstab`, XBEL recent-file store | Host configuration context |
| Linux | Distro-family resilience | Every candidate path tried rather than branching on `/etc/os-release` | A collector that detects the distro breaks on a derivative; one that tries all known paths does not |
| Linux | journald `Lab` | In-process binary journal decode; persistent **and** volatile roots; one level of machine-id dirs; `*.journal~` dirty files **are** read | An unclean shutdown is exactly when the interesting entries are |
| Linux | syslog / auditd `Lab` | RFC3164 and RFC5424 line formats; auditd `type=… msg=audit(...)` emitted one fact per line with the shared event id preserved | Covers non-systemd and forwarding distros; correlation is deliberately left to a future analyzer |
| Linux | Container artifacts | Docker and Podman (rootful and rootless) metadata: `config.v2.json`, `hostconfig.json`, `repositories.json`, `containers.json`, `images.json`, `layers.json`, OCI `config.json`; writable upper layer enumerated as a plain directory tree | On a containerised host the evidence lives in a filesystem no host-level collector reads |
| Linux | Container Lab tier | Full lower+upper image-layer walk, whiteout deletion facts and layer/volume hashing under `--lab` | Image layers carry 300,000+ inodes — deliberately kept out of Live Triage |
| Linux | Container log ruleset | A container log line is collected only when it matches one of nine enumerated security indicators (`secret-exposure`, `auth-failure`, `privilege-escalation`, `container-escape`, `shell-execution`, `web-attack`, `persistence`, `exfiltration`, `error-fault`), recorded on the fact as `matched_rule`; matches then capped at 5,000/container, oldest first. One `Container Log Summary` per log names the file's path on the target, size, line count and everything dropped. `--all-container-logs` reverses it | Gateway #21 §8, superseding §7 Q1. A log line carries no producer or event id to key on, so the rule keys on content — and is enumerated rather than inferred. Measured: 21,414 facts of pure liveness padding on one host |
| **Windows / macOS** | **Containers — NOT COLLECTED** | No container collector registers on Windows or macOS. Docker Desktop, Rancher Desktop, Colima and `podman machine` all run Linux containers inside a VM disk image (`Docker.raw` on macOS, `ext4.vhdx` under WSL2 on Windows), which no host-filesystem collector reads. Native **Windows** containers (`C:\ProgramData\Docker`, `windowsfilter` layers) are host-visible and also uncollected | **A known gap, not a decision.** Gateway #21 Q7 scoped out LXC, systemd-nspawn and rootless Docker; it never covered Docker Desktop. Parsing a guest disk image is a new artifact family and needs its own gateway |

### H. Document Content & OCR — `crossplatform.contentextraction`

| Module / Category | Feature Name | Technical Capabilities | Value / Impact |
|---|---|---|---|
| Content | Bounded target walk `Lab` `Opt-in` | **The one module that genuinely walks `--target`** — extension-filtered before any file is opened, bounded depth; whole-home document sweep | Turns "there are 40,000 files" into "three of them mention this account number" |
| Content | Tier-1 managed parsers | PDF, OOXML, legacy OLE2/CFB, RTF, plain text, `.eml` (RFC 5322), `.msg` (Outlook CFB) — all in-process, no shell-out | Format coverage without a native dependency in the common path |
| Content | Tier-2 OCR sidecar | Vendored `tesseract`/`pdfium` invoked via **argument array**; image-only PDFs rasterised first; sidecar language packs honoured; self-contained USB bundling | A photographed page with no text layer becomes searchable text |
| Content | Attachment extraction | Bounded-depth recursion — an `.eml` with a PDF attachment yields both | Evidence nested inside a container is not missed |
| Content | Container validation & isolation | Dispatch by extension then by container validation; a `.doc` that is not valid OLE2 is skipped with a named footprint exception, not a crash | One hostile or mislabelled file costs itself and nothing else |
| Content | Cap and truncation record | Per-file text cap with truncation recorded; facts carrying no extracted text are dropped | The exhibit never implies it read more, or less, than it did |
| Content | Typed entity engine | Structured, traceable entity findings over extracted text with noise suppression and dedicated viewers | Every hit is traceable back to the document and offset that produced it |
| Content | Zero-analyzer-change design | Emits a `text_content` field; `analyzers.keywordhash` already iterates every string field of every fact | Document *contents* became searchable without one line of analyzer change — the payoff of the collector/analyzer split |

### I. Detection, Correlation & Scoring — `analyzers.keywordhash`, `analyzers.correlation`

| Module / Category | Feature Name | Technical Capabilities | Value / Impact |
|---|---|---|---|
| Analysis | Zero target access by construction | Inputs are the ephemeral store plus local sidecar files only; never the target, never the network | Scoring can be re-run and audited without re-touching evidence |
| Analysis | Keyword lists | `<sidecar>/keywords/*.txt`; whole-word by default, `name.substr.txt` for substring; each list compiles to **one alternation regex** | A 5,000-word list costs one pass, not 5,000 |
| Analysis | Regex lists | `<sidecar>/keywords-regex/*.txt` compiled individually (capture groups and backreferences do not compose under alternation), each with a hard match timeout | A pathological pattern degrades to "no match" instead of hanging the scan |
| Analysis | PII engine — shape stage | Email (file-extension endings dropped), phone, UPI (`handle@psp` against PSP handles NPCI actually assigned), credit card (shape **plus** a real issuer prefix at a length that issuer uses), Bitcoin, Ethereum | Precision built into the shape stage, before any promotion |
| Analysis | PII engine — checksum stage | **Luhn** for cards, **Base58Check/bech32** for Bitcoin, **EIP-55** for Ethereum → Medium promoted to High | Medium→High is always a checksum, never a heuristic: "looks like a card" vs. "is a card" |
| Analysis | Phone-number discipline | International (leading `+`): 8–15 digits in 2–5 groups. Bare: exactly 10 or 11. Unseparated: exactly 10 **beginning 2–9**. IPv4 shapes, dotted versions and all-same-digit filler rejected | The leading-digit rule separates real numbers from Unix epoch seconds, which are also 10 digits and all begin with 1 |
| Analysis | Field gating | Denylist by exact name and by **suffix** — `_bytes`, `_size`, `_count`, `_offset`, `_port`, `_ms`, `_url`, `_uri`, `_path`, `_hash`, `_digest`; `_id` deliberately excluded because `caller_id` really is a phone number | Without it, `physical_ram_bytes = 8589934592` is reported as a telephone number, and one history table yields tens of thousands of phantom phone hits |
| Analysis | Publisher/vendor carve-out | `publisher`, `vendor`, `maintainer`, `signer` exempt from the built-in PII engine; operator lists still scan them; the tool's own hash fields exempt | 1,515 dpkg packages sharing one distro mailing-list address would otherwise emit 1,515 identical findings |
| Analysis | Hash matching | `hashsets/known-good/` and `known-bad/` (folder decides the kind, no manifest to invent); severity from a `name.high.txt` filename suffix; **both algorithms evaluated**; known-good checked first; NSRL-scale sets via a Bloom-filter prefilter | A SHA-256 known-bad can never silently override an MD5 known-good — the conflict surfaces as a finding |
| Analysis | YARA tier `Lab` | Bundled per-OS **yara-x** CLI via argument array; rules compiled once to `.yarc`; **NDJSON output parsing** (the default text format is genuinely ambiguous and cannot be parsed correctly); residue only, extension-bounded, ≤64 MB | Catches the variant hashing misses, without becoming the cost of every scan |
| Analysis | Hash-first / YARA-last pipeline | Known-good suppress → known-bad match → residue → YARA | Hashing is an index lookup; YARA is a full content scan. Ordering keeps YARA off the critical path |
| Analysis | Graceful tier disablement | No hashset → no hashing at all. No YARA binary or rules → footprint states how many candidates *would* have been scanned | A missing capability is a disclosed skip, never a throw and never a silent no-op |
| Analysis | Crypto watchlist | Sanctioned-address watchlist with chain labelling from `<sidecar>/crypto-addresses/` | Links wallet artefacts to designated entities offline |
| Analysis | Behaviour heuristics | Rule-driven behavioural indicators over collected live-system facts | Flags patterns no single artefact expresses |
| Analysis | **Machine-wide concealment rule (`COR-POSTURE-01`)** | Weighted concealment signals across the whole machine (Tor with bridges, wiper set to overwrite free space, container on absent media, torrent share ratio, multiple VPN profiles, wallet, watchlisted address), **de-duplicated** so one artefact cannot score twice. One correlation finding in the Hiding group, Medium by default, High only at a weighted count of 9 or more when a constituent record is already High, never Critical. Lists every signal with its source record, carries `posture_score`, `posture_signals` and `not_examined`, and appears in Correlation Coverage | Reads six individually unremarkable facts together without hiding any of them |
| Analysis | Off-host Evidence | **An unscored `Off-host Evidence` fact per VM, encrypted container or cloud-only content whose files this host does not hold** (`item_kind`, `item`, `location`, `reason`, `source_module`, `source_sub_artifact`, `source_path`). Never folded into any score | "The evidence is elsewhere, go and get it" is not "this person is concealing something"; an early build rated an ordinary developer Mac "ELEVATED POSTURE" off iCloud and a VMware entry |
| Analysis | Posture honesty constraints | Not a probability and not a measure of guilt; **a low score is never evidence of innocence**; when no signal exists no finding is emitted; `not_examined` and Coverage name the modules that did not run; severity ceiling is High | Keeps a correlation score from being read as a conclusion |
| Analysis | Noise classification | Rule-file-driven tagging of stale/noisy rows via a `NoiseClassifierDelegate`; adds two fields, **drops nothing** | Volume reduction that is reversible by a single toggle |

### J. Reporting, Visualization & Exhibit Integrity

| Module / Category | Feature Name | Technical Capabilities | Value / Impact |
|---|---|---|---|
| Reporting | Single-file offline exhibit | Vite + `vite-plugin-singlefile` → `template.html` embedded resource; precompiled Tailwind, vendored Chart.js, embedded `.woff2` fonts; C# injects a JSON data blob at generation time | Opens in any browser with **no network connection** — which is what makes it viable as an exhibit handed to someone else |
| Reporting | Data-driven navigation | Three-level tree (module → sub-artifact → facts) generated **from the data** | A module that emits a new sub-artifact name appears automatically; nothing is hardcoded |
| Reporting | Dashboard | Fact counts, severity distribution, module coverage, charts for uniform and single-record panels | Summary before detail, state encoded in form as well as number |
| Reporting | Critical Hits view | Always-on severity-scoped surface over {High, Critical-FDE, Critical-IoC} with thumbnails for qualifying facts | The highest-severity findings without the analyst having to search for them |
| Reporting | Filter Search view | Store-backed filter over all metadata strings, substring + token-AND, live during the scan and post-scan | Ad-hoc interrogation of the exhibit at every severity |
| Reporting | Smart match | Offline stemming + a curated ~24-group DFIR thesaurus (single source of truth, shared by the report JS and Core as an embedded resource); long synonyms match as substrings, short ones (`eth`, `btc`, `ip`, `tor`) only on word boundaries | Similar-meaning search that stays deterministic and explainable — **every expansion is disclosed** and expanded hits are highlighted in a distinct colour from literal ones |
| Reporting | Concept chips | Empty filter state shows DFIR concepts actually present in this report as clickable chips with live counts | Turns a blank search box into a guided starting point |
| Reporting | Per-shape sub-panels | Mixed-record sub-artifacts split into per-shape sub-panels; structured viewers; extracted-intelligence summary as its own view | Heterogeneous records render as coherent tables rather than a sparse grid |
| Reporting | Scan Integrity view | Footprint entries by kind (CLI child, elevation, target mount, network egress, other), cumulative timeline, doughnut/polar/bar/scatter charts | Makes the disclosure record readable rather than a wall of JSON |
| Reporting | Footprint log | Every child process with its argument array, every elevation, every packet with subnet and count, every promoted read with file and size, every skipped tier **and why**, every capability **deliberately not used**, and unavoidable traces such as the Windows Prefetch entry the tool's own execution creates | Recording that the tool **chose not** to make a network request is what lets an examiner state under oath that no egress occurred |
| Reporting | Exhibit provenance | `FactsFileFactCount` (untrimmed) and `FactsFileSha256`, hashed **in-stream** over the exact bytes handed to the OS for the file (it attests the bytes written, not a read-back), then only the hashed byte count is checked against the closed file's length (mismatch → read from disk and hash instead, disclosed); degrades to null and discloses rather than failing the scan | Hashing the in-memory list would attest to bytes that were never on disk |
| Reporting | Report budget | `--report-fact-cap` (default 5000/sub-artifact) applied **after** `facts.json` is persisted; the cap is **absolute** — Medium-and-above and every Critical get **first claim**, not an exemption, most severe/newest first; every truncation recorded | A full-system scan produced a 177 MB report no browser could open; `facts.json` is never capped |
| Reporting | Staleness toggle | `--since <days>` tags older facts as stale and hides them behind a toggle — **never drops them**; off by default | An age cutoff running on every scan would quietly hide the historic tail possession cases depend on |
| Reporting | Print / PDF pipeline | `@media print` flattens glass, blur and glow; prints as a **summary** citing the complete record rather than reproducing ~1,700 pages | Omitting rows from an evidence document is defensible only when the omission is stated and verifiable |
| Reporting | In-report export | Client-side Blob downloads: CSV, JSON (credential-masked), PDF via the print pipeline — **zero network**, the report never talks to anything but itself | Hand-off in the reviewer's preferred format without a server or a vendored PDF library |
| Reporting | Case folder discipline | `<--output>/<case-number>/`; re-running a case nests under `run-<UTC-timestamp>` instead of overwriting, and discloses it; case number validated as a path segment identically by CLI and GUI from one implementation | A completed exhibit is never destroyed by a repeat scan, and the GUI can never accept what the CLI rejects |

### K. Search, Filtering & Post-Scan Review

| Module / Category | Feature Name | Technical Capabilities | Value / Impact |
|---|---|---|---|
| Post-Scan | `triage filter` | Re-opens a completed scan's `facts.json` and filters by term or `--smart` rule — **no re-scan, no target access** | Re-interrogate the evidence without touching the machine again |
| Post-Scan | Persistent content index `Lab` `Opt-in` | `content-index.fts.db` (SQLite FTS) exported beside `report.html`; **exported before** the thumbnail stage so base64 image data is never indexed as searchable text | A queryable database re-openable weeks later without re-touching the evidence |
| Post-Scan | Mandatory index encryption | Two mutually exclusive key modes: `--index-passphrase` (Argon2id, portable) or `--index-license-bound` (HKDF over the licence + the medium's controller serial, unreadable off the creating stick) | The index holds extracted evidence content at rest, so encryption cannot be turned off |
| Post-Scan | `triage search` | Re-opens the index with the same key material used at export | Full-text review at HQ with no re-acquisition |
| Post-Scan | Index soft cap | `--index-soft-cap-mb` (default 1024) emits a footprint warning and continues; no hard cap | Volume is disclosed rather than silently truncated |

### L. Platform, Deployment & Administration

| Module / Category | Feature Name | Technical Capabilities | Value / Impact |
|---|---|---|---|
| Platform | Module registry | `registry.ForHost(HostOsDetector.Current, entitlement)` composes two filters — host OS and licence entitlement; runtime OS gating, never build-time | The UI never hardcodes an OS check; a wrong-platform module returns empty cleanly instead of throwing |
| Platform | Single composition root | `ModuleRegistration.RegisterDefaults()` called by **both** the CLI and the GUI | Exactly one module list exists to fall out of sync |
| Platform | Scan templates | Locked JSON catalog — Quick Triage, Full Forensic Sweep, USB/Device Focus — expanding to the same `-m` / `--lab` / flag inputs; a template naming an unentitled module is **skipped and disclosed**, never a hard failure | Repeatable, named scan profiles without a second execution path |
| Platform | CLI-first surface | `list-modules`, `scan`, `filter`, `search`, `license status`, plus DEV/LAB provisioning commands | Every capability is headlessly verifiable; the GUI is a thin shell over the same registry |
| Platform | Avalonia desktop GUI | Six screens — template selector, OS/scope, module toggles (grouped by each module's own `LabOnly` property), live scan view, licensing, result handoff; "Dark Glass" design system shared with the report | Anything the GUI can do the CLI can do; a capability in one and not the other is a bug |
| Platform | Genuinely indeterminate progress | Horizontal marquee; no artificial delays, no hardcoded percentages, no implied total; live-updating surfaces use solid fills with **no** `backdrop-filter` | A progress bar that claims to know how long a forensic scan takes is lying — and compositing blur every frame is what makes a UI stutter |
| Platform | Live facts grid | The GUI hands `ScanRunner` its own fact store so it outlives the call and can be polled mid-scan; that caller then owns disposal | Real-time visibility while remaining ephemeral in both cases — only the lifetime differs |
| Platform | Three-level fault isolation | `SubArtifactRunner` (one sub-artifact) → `ArtifactTierRunner` (one tier) → module; every failure is a footprint entry naming the sub-artifact and the exception type | A Full Disk Access denial on one artefact costs you that artefact and nothing else |
| Platform | Contained termination | No unhandled exception escapes — an OS crash reporter writing an `.ips` file onto the target would be a forbidden write; a **partial `footprint.json`** is persisted first with a final entry marking the run incomplete | Even an interrupted scan owes, and delivers, a disclosure record |
| Licensing | USB-bound offline licence | `SHA-256(salt ‖ storage-media controller serial)` fingerprint; Ed25519-signed licence file verified against an embedded public key; entitlements, expiry, tier, LE-verified flag, clock-rollback detection | Works with zero network connectivity; binds to the physical medium holding the binary |
| Licensing | Fail-closed gate | Enforced at two independent sites — the CLI at launch and `ScanRunner` before it creates `--output`; the test harness opts out via a greppable `UnenforcedLicenseGate.Instance` sentinel | A caller that forgets the argument runs **nothing**, never everything |
| Licensing | Binary self-integrity | The executable hashes itself at launch and compares against the signed value | Detects a patched or substituted binary before it examines evidence |
| Licensing | Signed acquirer manifest | RAM acquirers under `sidecar/acquirers/` verified against a signed manifest before execution | These are the binaries that load a kernel driver into the target — a swapped acquirer is refused, not run |
| Licensing | Stated limitations | A licensed attacker can memory-dump their own install; clock rollback is **detected, not prevented**; a spoofed known-legitimate serial remains possible — **never marketed as tamper-proof** | A security claim that is not qualified is a security claim that will be over-read |
| Sidecar | Provisioning contract | `keywords/`, `keywords-regex/`, `hashsets/`, `yara/`, `yara-rules/`, `encryption/`, `ioc/`, `acquirers/`, `crypto-addresses/`, `ocr/`, `oui/`, `templates/` — always local tool media, never the target, never the network | One documented directory layout carries every operator-supplied input |

---

## 4. Technical & Integration Specifications

### 4.1 Parsed input formats

| Family | Formats |
|---|---|
| **Windows structures** | Registry hives (`SYSTEM`, `SOFTWARE`, `NTUSER.DAT`, `Amcache.hve`), Shimcache versioned blob, EVTX + BinXML, Prefetch `.pf`, LNK shell links, JumpList OLE2/CFB + concatenated CustomDestinations, Task Scheduler XML, NTFS `$MFT` / `$UsnJrnl` / boot sector |
| **macOS structures** | Binary and XML plists, NSKeyedArchiver + Apple bookmarks (`.sfl2`/`.sfl3`), `Cookies.binarycookies`, FSEvents DLS1/DLS2 gzip pages, Spotlight `Store-V2`, APFS container/omap/FS-tree, QuickLook `index.sqlite` |
| **Linux structures** | `struct utmp` (384- and 400-byte layouts), `lastlog`, `wtmpdb`/`lastlog2` SQLite, journald binary journal, RFC3164/RFC5424 syslog, auditd records, RPM header-tag records (SQLite and BDB backends), dpkg/apt logs, systemd units, `.desktop`, XBEL, ext4 jbd2 journal, XFS/Btrfs metadata |
| **Databases** | SQLite (live, `immutable=1`, WAL, `-wal`/`-shm`/`-journal`, freelists, freeblocks, cell gaps), LevelDB, Berkeley DB |
| **Browser stores** | Chromium SNSS sessions, Firefox `sessionstore.jsonlz4` (Mozilla LZ4), `profiles.ini`, `Local State`, JSON bookmark stores |
| **Documents (Lab)** | PDF; OOXML `.docx .dotx .docm .xlsx .xlsm .xltx .pptx .pptm`; legacy OLE2/CFB `.doc .dot .xls .xlt .ppt .pps`; RTF; `.txt .csv .log .ini .cfg .conf .json .xml .md`; `.eml` (RFC 5322); `.msg` (Outlook CFB) |
| **Images → OCR (Lab)** | `.png .jpg .jpeg .tif .tiff .bmp .webp` |
| **Application state** | Bencode (torrent resume), Steam VDF, OpenVPN/WireGuard configs, `torrc`, Electrum/Ethereum-V3 JSON wallets, Docker/Podman JSON metadata |
| **Virtual disks** | VMDK, VDI, QCOW2 — header/format and declared capacity only, contents explicitly not examined |
| **Carving signatures** | JPEG, PNG, GIF, BMP, PDF, ZIP/OOXML, GZIP, TIFF, SQLite, WAV, RAR, 7-Zip |
| **Raw surfaces** | Disk images, block devices, ordinary files, raw volumes (`\\.\C:`, `/dev/*`) |

### 4.2 Output and export

| Artefact | Path | Notes |
|---|---|---|
| `report.html` | `<output>/<case>/` | Self-contained, offline, print/PDF-capable |
| `facts.json` | `<output>/<case>/` | The complete record — never capped, noise-filtered or staleness-filtered |
| `footprint.json` | `<output>/<case>/` | Disclosure log; a partial version persists even on failure |
| `carved/` | `<output>/<case>/` | Carved bodies, each SHA-256 + MD5 hashed |
| `hashes/<module>.csv` | `<output>/<case>/` | One row per hashed object per module; with `--hash-collected`, also one `Artifact Store` row per parsed store file |
| RAM image + manifest | `<output>/` or external media | Locked destination; SHA-256 in the manifest |
| `content-index.fts.db` | beside `report.html` | Encrypted SQLite FTS; Argon2id or licence-bound HKDF |
| Screenshot | `<output>/` | Opt-in |
| In-report exports | client-side | CSV, JSON (credential-masked), PDF via print — Blob downloads, zero network |

**Exit codes:** `0` completed and report written · `1` failed or cancelled, everything to stderr,
nothing else written.

### 4.3 Storage backends

| Store | Technology | Lifetime |
|---|---|---|
| Fact store | SQLite, in-memory / temp-scoped | **Wiped on exit.** `ScanRunner` normally constructs, uses and disposes it in one call; the GUI may hand in its own so it can be polled mid-scan and then owns disposal — ephemeral either way |
| Content index | SQLite FTS, encrypted at rest | Persists only when `--export-index` is passed; encryption is mandatory |
| Target system | — | **Nothing is ever written to it.** No caching, no logs, no crash dumps, no telemetry |

### 4.4 Interfaces and extension points

| Interface | Contract |
|---|---|
| `ICollectorModule` / `IAnalyzerModule` | The two module contracts; collectors emit `Severity = null` facts, analyzers emit scored facts and never touch the target |
| `Fact` record | `(ModuleId, SubArtifact, Classification, Fields, Severity?)` — `Fields` is an ordered string dictionary, deliberately untyped so the report renders any artefact and analyzers scan any field without code changes |
| `ModuleRegistry.ForHost(os, entitlement)` | The sole authority on what runs; composes OS gating and licence entitlement |
| `ModuleRegistration.RegisterDefaults()` | The single composition root, called identically by the CLI and the GUI |
| `NoiseClassifierDelegate` | How Core consumes rule-file-driven behaviour from Modules without a circular reference (`Core` must not reference `Modules`); null means classification is off |
| Scan template JSON | `{ id, label, moduleIds[], lab, flags{}, keywordRules[] }` — resolved by `TemplateResolver`; also accepted as a path to a single-template file |
| Sidecar directory contract | Fixed folder names under `--sidecar`; the folder decides semantics (e.g. `hashsets/known-good` vs `known-bad`), severity from a `name.high.txt` filename suffix |
| Catalog override | `FORENSIGHT_FILECATEGORY_CATALOG_OVERRIDE` — Lab only, 8 MB cap, unioned onto the embedded catalog, degrades to embedded on error |
| Report data contract | A JSON blob injected into `template.html` at generation time; documented in `docs/report-data-contract.md` |
| **Network API** | **None, by design.** Single-process modular monolith — no microservices, no IPC, no localhost API surface. A forensic tool that opens a listening socket on a seized machine has added an attack surface to the evidence |

### 4.5 Deployment and runtime

| Aspect | Specification |
|---|---|
| Runtime | C# / .NET 8+, NativeAOT self-contained single-file publish |
| Distribution | Per-OS dedicated binaries — `win-x64`, `osx-arm64`, `osx-x64`, `linux-x64`. No universal runtime-detecting binary |
| Desktop GUI | Avalonia UI (XAML + MVVM) |
| Report build | Vite + `vite-plugin-singlefile`, precompiled Tailwind, vendored Chart.js, embedded Inter and JetBrains Mono `.woff2` |
| Connectivity | **Offline-first.** Licensing, report generation and all module logic work with zero network. No CDN, no web fonts, no external request anywhere in the shipped product |
| Process invocation | Every child process spawned with an **argument array**, never a concatenated shell string; Gateway #15 modules are barred from spawning a child process at all, enforced by test |

### 4.6 Privilege and elevation matrix

| Capability | Requirement |
|---|---|
| Trash/Recycle Bin, browser stores, file category walk, live process/socket tables | None |
| Windows raw-volume reads — `$MFT`, `$UsnJrnl`, EVTX, deleted-file recovery | Elevation |
| macOS Safari, `TCC.db`, `knowledgeC.db`, quarantine | Full Disk Access |
| macOS FSEvents, Spotlight store | **Root.** FDA grants TCC exemptions; it does not override POSIX permissions on `root:wheel` mode-700 paths |
| macOS QuickLook thumbnails | Root + an existing local APFS snapshot (`--recover-filevault-snapshots`) |
| Physical RAM capture | Elevation + a kernel driver (Windows) or module (Linux) load, fully disclosed |
| Carving a raw block device | Elevation. A file or image target needs none |

### 4.7 Forensic-integrity guarantees

| Guarantee | Enforcement |
|---|---|
| Read-only | No create, modify or delete on the target; no caching to the target disk; no app logs, crash dumps or telemetry in release builds |
| No timestamp mutation | Raw volume/sector reads preferred over standard file APIs; `atime`/`mtime`/`ctime` preservation pinned by the forensic-integrity test suite |
| No hardcoded absolute paths | `Environment.GetFolderPath(SpecialFolder.*)` everywhere |
| Runtime OS gating | Wrong-platform modules return an empty result set cleanly; they never throw and never blindly execute |
| No shell-injection surface | Argument arrays only; no shell in the path |
| Ephemeral state | In-memory/temp-scoped SQLite wiped on exit; only the exported report folder persists |
| One-directional data flow | A collector cannot ask an analyzer anything; an analyzer cannot touch the target |
| Honest disclosure | Where zero footprint is unachievable (RAM driver load, Windows Prefetch/USBSTOR traces from merely running the executable), it is documented in the report rather than omitted |
| Real-host verification gate | Every OS-specific collector must be run against the real host before it is called done — a green test suite cannot distinguish a broken collector from a legitimately empty one |

### 4.8 Severity model

Four fixed tiers, used identically in badges, chart segments and table flags.

| Tier | Meaning | Examples |
|---|---|---|
| **Low** | Contextual | Baseline system facts; a Weak or Plausible PII hit (shape only, failed check, placeholder, fake or sequential number, unlabelled phone, unvalidated email); a Validated hit outside a user file; a known public value; technical identifiers (IP, MAC, GPS, IMEI, ICCID) unless Confirmed |
| **Medium** | Notable, partly corroborated | Validated financial or national-ID hit in a user file (checksum plus range, or checksum plus label); a validated phone (valid country code, length and plan) or email (real TLD, consumer mailbox or label) in a user file; whole-word keyword hit in a user file; Plausible secret (PEM header only, test payment key); Confirmed secret outside a user file; JWT; entropy container heuristic |
| **High** | Confirmed or case-linked | Crypto watchlist match, known-bad hash, YARA hit, EFS/encrypted archive, posture ceiling; a Validated or Confirmed secret (full private key, live cloud/API/DB/payment key, credential assignment with a real-looking value, BIP-39 phrase with context) in a user file; a Confirmed financial or national-ID hit (checksum, range and label, e.g. a Luhn card with IIN and a card word); 3+ distinct list terms in one user file |
| **Critical** | Immediate operator attention | Two separable classes on one tier: `CriticalFde` (active FDE / running encryptor) and `CriticalIoc` (known-bad image running, or an ESTABLISHED socket to a known-bad endpoint) |

Hit severity is **two axes** (amended 2026-11-12, full rule table in `docs/HIT-SEVERITY-RULES.md`). *Confidence* is how sure
we are the pattern is real, counted in points from the checks it passed (checksum, issuer or number-plan range, placeholder and
sequential-digit vetoes, entropy, label or context words): Weak, Plausible, Validated, Confirmed. *Inherent sensitivity* orders the
kinds (secrets, then financial identifiers, national IDs, contact details, technical identifiers) and sets how much of that confidence
becomes severity: a Confirmed secret or financial/national ID is High, a Validated one Medium, a contact detail tops out at Medium and a
technical identifier at Medium only when Confirmed. A hit outside a user's own file drops one tier; a known public value is Low; Critical
is never used for hits. Operator keyword and regex lists use their own severity as the ceiling and step down for weak matches; three or more
distinct terms of one list in one user file step a keyword up one tier. Every hit carries `confidence` (the checks passed) and
`severity_basis`. "User file" is `UserFilePaths.IsUserFile` (the same test the verdict uses); the known-public list is embedded and
extendable under `<sidecar>/pii-known-public/*.txt`. The triage verdict does not read these severities; correlation reads only the High tier.

### 4.9 Measured reference figures

From the sample corpus on a macOS host (Full Disk Access granted, without root):

| | Live Triage | Lab Mode |
|---|---|---|
| Facts | 42,592 | 43,251 |
| Findings | 78 | **483** |
| `Document Content` | 0 | 150 |
| `PII Hit` | 64 | 320 |
| `Keyword Hit` / `Regex Hit` | 0 / 6 | 90 / 56 |
| `Hash Match` / `YARA Hit` | 0 / 0 | 6 / 4 |

The shape of that difference is the argument for Lab Mode: the **fact** count barely moves while the
**finding** count rises 6×. Lab Mode does not find many more artefacts — it reads deeper into the
ones Live Triage already found. 483 findings from 43,251 facts is roughly 1%; an earlier build with
one over-broad sidecar regex produced 39,321, and a findings list that size is not triage, it is a
second haystack.

---

## 5. Documented Ceilings

Stated as product specification rather than left as inference, because a capability list that omits
its own limits is not usable as evidence.

| Ceiling | Status |
|---|---|
| Physical RAM image on Apple Silicon | Unattainable under SIP and Secure Boot — an industry-wide limit. Logical volatile state is collected and an explicit "physical unsupported" fact is emitted |
| macOS USB serials / attach times | macOS keeps no equivalent of `USBSTOR`. Volume names and mount points survive; device identity does not |
| macOS Trash original paths | Not stored by the OS alongside a trashed file |
| Spotlight store paths and liveness | **⚠ THIS ROW WAS STALE AND IS CORRECTED (2026-09-22).** The "disproven on real data (0 of 100,006 parent ids matched)" reading was a **one-field parser defect**, fixed 2026-09-13: the record prefix holds four varints, not three. Ground-truthed on a purpose-built APFS image — **125 of 125 chains resolved**, and liveness works with them. The real limit is narrower: a chain whose ancestor was never parsed reports `path_complete = False` with an explicit "NOT RECONSTRUCTED" note, never a path rooted at `/`; and only `ProvablyAbsent` claims a deletion, `Undeterminable` never does |
| QuickLook source identity | The real `index.sqlite` carries an inode, not a path; `cloudthumbnails.db` is not yet parsed |
| journald compressed objects | The uncompressed object path is decoded; compressed objects are a disclosed partial |
| Rotated logs | Only the current file is read; `.1`/`.gz` siblings are not walked, and that is disclosed |
| Entropy container promotion | Promoting Medium→High needs a chi-squared discriminator that is not implemented, so the verbatim label says so |
| `4688` command lines | Audit-policy dependent; a blank column is disclosed as such rather than read as "nothing ran" |
