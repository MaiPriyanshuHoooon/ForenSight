# CLAUDE.md: ForenSight.Modules

Loaded when working in this folder. The root `CLAUDE.md` still applies.

## The Forensic Relevance Standard

ForenSight is an on-site, air-gapped, rapid triage tool for law enforcement, defence, incident responders and
forensic investigators. Its philosophy is a **high signal-to-noise ratio**: surface user intent and attacker
execution, and remove ambient OS noise.

### 1. Keep and parse: user intent and execution

- **User-generated data**: files under Desktop, Downloads, Documents, AppData\Local, `/home/*`, `~/*`; deleted user files, carved items, user-encrypted containers.
- **Execution and activity**: UserAssist, Prefetch, Amcache/Shimcache (non-standard binaries), LNK, Jump Lists, Shellbags, recent files, process execution tied to user sessions.
- **Identity and communications**: shell histories, browser profile data, chat and mail stores, saved Wi-Fi profiles, SSH keys, cloud-sync folders.
- **User-level persistence**: user startup entries, Run keys, cron, scheduled tasks, launch agents, custom scripts.
- **Targeted scanning hits**: YARA, regex and PII hits inside user files and non-system directories.

### 1a. The test is direct user interaction, not a user-controlled path

A path under `/Users`, `/home` or `~` is necessary but not sufficient. Ask: **does this record an act a person
performed** (opening, editing, saving, creating, deleting, downloading, running, plugging in, logging in)?
Machinery operating on a user's data (cloud-sync daemons, indexers, thumbnail generators, backup churn,
atomic-write staging, WAL/SHM sidecars, auto-update and telemetry) is noise even inside a home directory.
Heuristic: if the person had been asleep, would this row still exist? If yes, exclude it.

**Exception, checked before excluding:** where a background record is the only surviving evidence that a user
object existed (a sync log naming a deleted file, a backup catalogue entry for a wiped volume), keep it. Exclude
the daemon's bookkeeping, never a daemon's record that names a user object nothing else accounts for.

### 1b. A filter signal must describe the object or the actor, never the writer

macOS `_kMDItemOwnerUserID` names the **object**, so it is safe to filter on. Linux journald `uid` names the
process that **wrote** the line (`sshd-session` and `sudo` run as root while authenticating a human), so
filtering uid 0 would delete every sudo command. auditd `login_uid` names the actor but is unset during the very
login being recorded, so it is also unsafe. Before keying a rule on a uid, SID, owner or account field, state
whether it names the thing acted on, the person who acted, or merely the code that wrote the record; and for an
actor field, check its lifecycle.

### 1c. Reason from the investigator's chair

Before any noise rule, state: (a) the examiner's on-scene questions; (b) rows that answer them (kept); (c) rows
that never can, and why (removed); (d) the edge case where a boring row is key evidence (deleted traces, log
clearing or timestomping, encrypted containers, removable media, cloud-sync of deleted files) and how the rule
keeps it. A rule whose (d) is unanswered is not built. Data shape alone never justifies removal.

### 2. Exclude: system operational noise

Ambient OS and system logs, default OS binaries and libraries (`System32`, `/usr/bin`, `/System/Library`) unless
tampered or matched to an IOC, OS temp and installation caches (WinSxS, package-manager caches), and system
caches and service artifacts. Prefer a native OS signal over a hand-built denylist: for Linux installed
applications, keep what the user installed or what ships a desktop entry, and drop auto-installed libraries.

### 2a. How: system noise is removed, never hidden

Noise does not ship in `facts.json` or `report.html`; it is not stamped and hidden behind a toggle.

- **Hard-exclude at collection**: never parsed, never emitted. For high-volume zero-intent OS noise decidable from the path or record alone.
- **Classify, then drop**: `NoiseClassifier` stamps `noise_class` + `noise_reason`, and `ScanRunner.DropSystemNoise` removes every stamped fact. Use it where the judgement needs fields the collector cannot see, or where the bucket is suspect-writable (temp staging, third-party sandboxes). A stamped fact an analyzer scored **Medium or above**, and every Critical finding, is kept regardless.

Either way the removal is disclosed per sub-artifact, with counts, in the footprint log. A rule that removes zero rows on a real sweep must be visible as such.

### 2b. Reason per sub-module; do not pattern-match

Each sub-artifact needs its own judgement of what is relevant for that artifact. A pre-installed application the
suspect actually used is evidence, so "only manually installed packages" would be wrong.

### 2c. Aggregate multi-record events

One act is one row. When records share a correlating key (auditd `SYSCALL`+`PROCTITLE`+`PATH` on
(timestamp, serial); sudo/PAM session opened, command, closed on pid and time window), merge them into one row
with a `record_count` and every original `raw_line`, and decode payloads (auditd `PROCTITLE` is hex). One matched
value seen in many files or fields is one hit listing every place (`alsoFoundAt`, `records`, `occurrences`).

### 3. Module requirements

1. Path exclusions by default for stock OS directories in every file scanner, YARA module and carver.
2. Parsers over OS-maintained meta-artifacts (registry hives, system event logs) return only entries involving non-default, user-initiated or untrusted software and paths.
3. Speed and resource discipline; zero cloud or network.
4. Investigator-centric grouping: User Execution & Activity, User Files & Storage, Network & Communications, Persistence & Non-Standard Executables.

### 4. Column intelligence

Plain-language column names (no raw OS field names); decode flags, bitmasks and epochs; synthesise derived
columns (`Risk Indicator`, `Decoded Command Line`, `User Context`) instead of echoing rows; prune static and
mostly-empty columns. **Severity stays in the analyzer layer.** A collector emits `Severity = null` without
exception; a `Risk Indicator` is a decoded fact ("path is under `/tmp`"), never a score.

## macOS System/Data volume split

Since Catalina `/` is the read-only System volume and user data lives on the Data volume. `.fseventsd`,
`.Spotlight-V100` and `.DocumentRevisions-V100` exist only on the Data volume; `/Users`, `/var/log/install.log`,
`/Library/LaunchAgents`, the TCC database and cron tabs are firmlinked and reachable from both. Never assume a
macOS artifact is under `/`. `Path.GetRelativePath` breaks across firmlinks. Resolve the holding volume with
`stat -f %Sd` then `diskutil info` (see `MacDeletedCollector.ResolveTargetAsync`), except in Gateway #15 modules,
which may not spawn child processes (`OsArtifactsCliIntegrityTests.No_gateway15_module_spawns_a_child_process`).
