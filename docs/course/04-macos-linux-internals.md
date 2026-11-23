# Chapter 04 — macOS and Linux internals for forensics

On 30 July 2026 `FsEventsCollector` was committed. It read `/.fseventsd`. It passed the test
engineer, the code reviewer and the security auditor, and for a week it returned **zero facts on
every modern Mac** — because since macOS Catalina that directory doesn't exist at `/`. It lives on a
different volume that happens to be mounted under `/System/Volumes/Data`. Nothing threw. "No
filesystem events" is a legal forensic result, so the bug looked exactly like a quiet machine. Two
months later, on 28 September, the Linux side taught the same lesson a different way: the tool
claimed that reading a file didn't change its access time, and that was false on almost every file a
triage cares about. Both bugs came from not knowing how the operating system actually lays out and
timestamps its data. This chapter builds that knowledge for macOS (APFS, the System/Data split,
FSEvents, Spotlight, TCC, quarantine, SIP) and Linux (ext4, jbd2, journald, auditd, sudo/PAM, apt,
`/proc`, `/sys`), ending with the one subject that spans both: access-time semantics.

## Learning goals

After this chapter you can:

- Explain APFS containers, volumes and volume roles, the Catalina+ read-only System volume, and
  firmlinks — and say, for a given path, which volume it's really on.
- Describe what FSEvents, Spotlight, TCC, the quarantine database and launchd plists record, and what
  each one does *not* prove.
- Explain ext4 inodes, extents and directory entries, and why unlinking a file leaves its name
  recoverable as slack.
- Explain jbd2, why it's a circular log, and why recovery must order by **transaction sequence**,
  not by physical position.
- Parse an auditd line, group its records into one act, and explain why `login_uid = 4294967295` does
  *not* mean "daemon".
- Tell apart fields that describe the **object**, the **actor** or the **writer**, and say which can
  safely drive a noise filter.
- State exactly when a read changes atime under Linux `strictatime`/`relatime`/`noatime` and under
  APFS, and how `O_NOATIME` + `CAP_FOWNER` avoid it.

## Prerequisites

- [Chapter 01](01-the-problem-digital-forensics-triage.md) — forensic soundness, why timestamps
  matter.
- [Chapter 02](02-architecture.md) — collectors emit facts, the footprint log discloses.
- [Chapter 03](03-windows-internals-ntfs-registry.md) — much of the vocabulary (inode ≈ FILE record,
  extent ≈ data run, slack, sequence numbers) carries over. The ideas from NTFS repeat here with
  different byte layouts.

---

## 1. Theory — macOS

### 1.1 APFS: containers, volumes, snapshots

**APFS** (Apple File System, macOS 10.13+) separates *space* from *filesystems*. A disk partition
holds one **container**. The container holds several **volumes**, and they all share the container's
free space — there's no fixed size per volume. Each volume has a **role**: System, Data, Preboot,
Recovery, VM (swap). `diskutil apfs list` shows the tree.

APFS is **copy-on-write**: it never overwrites a block in place, it writes a new one and updates
pointers. That makes **snapshots** cheap (freeze the old pointers) and makes deleted-file recovery
harder than on ext4 or NTFS: there is no single table of records, just trees of objects. The
**object map** points at nodes, file-system records (inodes, directory records, extents) sit in a
B-tree keyed by object id, and old versions of structures linger only until their blocks are reused.

APFS timestamps are nanoseconds since 1970. Each inode stores `create_time`, `mod_time`,
`change_time` and `access_time`.

### 1.2 The System/Data split and firmlinks (Catalina and later)

Since macOS 10.15 the boot volume is really **two** volumes in the same container:

- The **System** volume, mounted read-only at `/`. Since Big Sur (11) it's a **Signed System
  Volume**: a cryptographically sealed snapshot. On this dev Mac `mount` shows
  `/dev/disk3s1s1 on / (apfs, sealed, local, read-only, journaled)` — note the `s1s1`, a snapshot of
  volume 1.
- The **Data** volume, read-write, mounted at `/System/Volumes/Data`
  (`/dev/disk3s5 … (apfs, local, journaled, nobrowse, protect, root data)`).

So that `/Users` or `/Applications` still work, macOS stitches parts of the Data volume into the
System volume's namespace with **firmlinks**: bidirectional, kernel-level links listed in
`/usr/share/firmlinks`. That file has 18 entries on the dev Mac, including `/Users`, `/Volumes`,
`/private` and `/usr/local`. Anything *not* in that list — notably the per-volume metadata stores at
the Data volume's root — is only reachable through `/System/Volumes/Data`:

| Path | at `/` | on the Data volume |
|---|---|---|
| `.fseventsd`, `.Spotlight-V100`, `.DocumentRevisions-V100` | missing | exists |
| `/Users`, `/var/log/install.log`, `/Library/LaunchAgents`, TCC db, crontabs | yes (firmlinked) | yes |

Checked on the dev Mac while writing this: `ls -ld /.fseventsd` → "No such file or directory";
`/System/Volumes/Data/.fseventsd` → `drwx------ root wheel`.

Two practical traps follow:

1. **APIs don't tell you.** .NET's `DriveInfo.GetDrives()` on macOS omits `/System/Volumes/Data`
   *and* lists an unmounted `/Volumes/Macintosh HD` (verified on a real host; recorded in
   CLAUDE.md). Enumerating mounts with it looks thorough and misses the one that matters.
2. **Path arithmetic breaks.** `/Users/x` and `/System/Volumes/Data/Users/x` are the *same inode*,
   but `Path.GetRelativePath("/System/Volumes/Data", "/Users/x")` gives `../../../Users/x`, as if the
   file were outside the volume. To find which device really holds a path, ask the kernel
   (`stat -f %Sd`) and then `diskutil info`.

### 1.3 SIP, TCC and why "root" isn't enough

**System Integrity Protection** (SIP, El Capitan+) stops even root from modifying protected system
locations such as `/System`, `/usr` (except `/usr/local`), `/bin` and `/sbin`, and from attaching to
Apple-signed processes. With the sealed System volume it means the OS files are known-good. For
triage that's a filter in your favour: nothing under `/System/Library` changes unless SIP was
disabled — which is itself a finding.

**TCC** (Transparency, Consent and Control) is the privacy layer that asks "Allow Terminal to access
your Desktop folder?". It protects user data (Desktop, Documents, Downloads, Mail, Messages,
Photos, removable volumes, full disk access, camera, microphone…) *per application*, and root is not
exempt. Decisions are stored in SQLite databases:

- per user: `~/Library/Application Support/com.apple.TCC/TCC.db`
- system-wide: `/Library/Application Support/com.apple.TCC/TCC.db` (itself TCC-protected)

The `access` table has `service` (e.g. `kTCCServiceSystemPolicyAllFiles`), `client` (bundle id or
path), `auth_value` and `last_modified`. That's forensic evidence ("this app got microphone access
on this date"), and also an operational obstacle: a triage tool without Full Disk Access sees an
empty home directory and, if careless, reports it as empty. ForenSight hit this on 0.9.4, "TCC
blocked the USB read" (`docs/CROSS-OS-PARITY-CHECKLIST.md` row 12).

### 1.4 FSEvents

`fseventsd` records **which paths changed** so that Spotlight, Time Machine and apps can catch up
without rescanning. It writes gzip-compressed log pages into each volume's `.fseventsd` directory. Each
record holds a path, an event id (a volume-wide increasing counter), a flags bitmask (created,
removed, renamed, modified, inode-meta-modified, is-file/is-dir…) and, in newer formats, a node id
(the inode). Page signatures: `1SLD` (DLS1, 10.5-10.12), `2SLD` (10.13+) and `3SLD` (Ventura+).

Its forensic value: it **survives deletion** — "`/Users/x/Downloads/plan.pdf` created, modified,
removed" is recorded even after the file is gone, and even for files on a USB stick. Its limits:
no absolute timestamps per record (only the page file's own time and event-id order), and it's
dominated by background churn (caches, sync, Spotlight itself), which is why §1a of the relevance
standard ("would this row exist if the person were asleep?") matters so much here.

### 1.5 Spotlight

Spotlight's metadata index lives at `<volume>/.Spotlight-V100/Store-V2/<uuid>/store.db` (plus a
`.store.db`), with per-user CoreSpotlight indexes under `~/Library/Metadata/CoreSpotlight`. For every
indexed file it keeps attributes such as `kMDItemDisplayName`, `kMDItemContentType`,
`kMDItemWhereFroms` (download URL), `kMDItemLastUsedDate`, `kMDItemUseCount`, and internal fields
like **`_kMDItemOwnerUserID`**, the uid that owns the indexed file. The store is proprietary: pages
and records compressed and varint-encoded, parsed from reverse-engineering (the mac_apt and
spotlight_parser work).

### 1.6 Unified logs

Since 10.12, most macOS logging goes to the **unified log**: `.tracev3` files under
`/var/db/diagnostics`, with format strings kept separately in `/var/db/uuidtext` and the shared
cache (`dsc`). A log line on disk is mostly a pointer to a format string plus arguments, so to read it
you need all three stores, and their layout changes across releases. `log show` is the supported
reader; offline, you need a dedicated parser.

### 1.7 Persistence: launchd, login items

`launchd` starts everything. Its job definitions are property lists (`.plist`, XML or binary):

- `~/Library/LaunchAgents` — per user, run at that user's login
- `/Library/LaunchAgents`, `/Library/LaunchDaemons` — installed by software, for all users / as root
- `/System/Library/LaunchAgents|Daemons` — Apple's own, SIP-protected

Keys to read: `Label`, `Program`/`ProgramArguments`, `RunAtLoad`, `KeepAlive`, `StartInterval`.
A user LaunchAgent with `RunAtLoad` pointing into `/tmp` or a hidden folder is a classic persistence
finding. Login items and background items (Ventura's Background Task Management database) are the
other persistence surfaces.

### 1.8 Quarantine and download provenance

When a quarantine-aware app (browsers, Mail, Messages, AirDrop) saves a downloaded file, it adds the
extended attribute **`com.apple.quarantine`** (flags; timestamp; agent name; event UUID) and writes a
row into `~/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2`, a SQLite database with
the `LSQuarantineEvent` table (download URL, origin URL, agent bundle, time). Gatekeeper checks the
attribute on first launch. Two limits matter: `curl` and `wget` **don't** set it, and a user can
strip it (`xattr -d`), so its absence proves nothing. Rows in the database outlive the file.

`knowledgeC.db` (`~/Library/Application Support/Knowledge/`) records app focus/usage periods — the
closest macOS gets to Windows UserAssist.

---

## 2. Theory — Linux

### 2.1 ext4: superblock, groups, inodes

**ext4** is the default Linux filesystem on Debian/Ubuntu. At byte 1,024 of the volume is the
**superblock** (magic `0xEF53` at offset 0x38 inside it) with the block size (usually 4 KiB), inode
count, feature flags and the journal inode number. The volume is divided into **block groups**, each
with a block bitmap, an inode bitmap and a slice of the **inode table**.

An **inode** (typically 256 bytes) is a file's metadata: mode (type + permissions), uid/gid, size,
link count, the timestamps `atime`, `ctime`, `mtime`, `dtime` (deletion time), `crtime` (birth, in the
extended area), and the map of where the data is. It does **not** hold the name. Names live in
directories. Inode 2 is the root directory; inode 8 is conventionally the journal.

### 2.2 Extents

ext3 mapped data with lists of block pointers. ext4 uses **extents**: "logical block L, length N,
starting at physical block P". The inode's 60-byte `i_block` area holds an extent header (magic
`0xF30A`, number of entries, tree depth) and up to four extents. Bigger files use an extent **tree**.
It's the same idea as NTFS data runs, stored differently.

### 2.3 Directories and why deleted names survive

A classic (linear) ext4 directory block is a chain of **directory entries**:

```
+--------+---------+----------+-----------+------------------+
| inode  | rec_len | name_len | file_type | name (name_len)  |
|  4 B   |   2 B   |   1 B    |    1 B    | padded to 4 B    |
+--------+---------+----------+-----------+------------------+
```

`rec_len` is the distance to the next entry. To **unlink** `b`, ext4 does not zero it. It **grows the
previous entry's `rec_len`** to swallow `b`'s space:

```
before:  [a | rec_len=12] [b | rec_len=16] [c | rec_len=...]
after:   [a | rec_len=28 ................] [c | rec_len=...]
                  ^ b's bytes (inode + name) still here: "slack"
```

A walker that follows `rec_len` jumps straight from `a` to `c` and never sees `b`. A carver that tries
every 4-byte-aligned offset for "something shaped like a dirent" finds it. That's the same pattern as
NTFS `$I30` slack in [Chapter 03](03-windows-internals-ntfs-registry.md).

Large directories use **htree** (hashed B-tree) indexing: an index root in block 0, index nodes, and
leaf blocks that are ordinary dirent chains. The `.` and `..` entries live only in the root block.

When ext4 deletes a file it also sets `dtime`, frees the blocks, and — unlike ext3 in some cases —
**clears the extent information in the inode**. So the live inode table rarely tells you where a
deleted file's data was. That's why ext4 undelete tools go to the journal.

### 2.4 jbd2: a circular journal of whole blocks

ext4's journal (**jbd2**) guards metadata against crashes. By default (`data=ordered`) it logs
**metadata blocks** — inode-table blocks, directory blocks, bitmaps — before they're written to
their home location. A transaction on disk is:

```
[descriptor block: magic 0xC03B3998, blocktype 1, h_sequence = T, tags: fs-block 1234, fs-block 5678, ...]
[data: copy of fs-block 1234]
[data: copy of fs-block 5678]
...
[commit block: blocktype 2, h_sequence = T]
```

The kernel documentation's header table: `h_magic` at 0x0 (`0xC03B3998`), `h_blocktype` at 0x4,
`h_sequence` at 0x8 ("Transaction ID"), and "All fields in jbd2 are written to disk in big-endian
order" — unlike ext4 itself, which is little-endian. Block types: 1 descriptor, 2 commit, 3/4
superblock v1/v2, 5 revoke.

The journal is a fixed-size region used as a **ring**: once it reaches the end it wraps and
overwrites the oldest checkpointed transactions. For forensics this is a gold mine and a trap at once:

- **Gold mine**: the journal holds *older copies* of inode-table and directory blocks, from before a
  file was deleted — with its extents and its name still in them.
- **Trap**: because it wraps, **physical position says nothing about age**. Block 10 of the journal
  might be from transaction 90,000 and block 5,000 from transaction 89,200. If you walk it in order and
  keep "the first copy of inode 2,362,250 I see", you keep an arbitrary one.

Add **inode reuse** — ext4 hands a freed inode number to the next file created — and you can attach
a deleted file's inode number to the *previous* tenant's name. The fix is to order every sighting by
`h_sequence`. Prefer the newest. And reject a name committed *after* the transaction that recorded the
inode's deletion, because that name belongs to the next tenant.

### 2.5 journald

systemd's **journal** stores logs in binary files: `/var/log/journal/<machine-id>/*.journal` when
persistent, `/run/log/journal/` when volatile (lost at reboot — check which one a host uses). The
file starts with the magic `LPKSHHRH`, then a header, then an arena of **objects**: DATA (one
`FIELD=value` pair, deduplicated and possibly compressed with XZ, LZ4 or ZSTD), FIELD, ENTRY (a
timestamped list of pointers to DATA objects), ENTRY_ARRAY, hash tables and TAG (sealing). Newer
systemd writes a **compact** variant with 32-bit offsets.

Fields starting with an underscore are **trusted**: the journal daemon adds them from the kernel, not
from the sender. `_PID`, `_UID`, `_GID`, `_COMM`, `_EXE`, `_CMDLINE`, `_SYSTEMD_UNIT`, `_BOOT_ID`. So
`_UID` is reliable — but it's the uid of the **process that wrote the log line**. Keep that in mind
for section 2.10.

### 2.6 auditd

The Linux audit subsystem (`auditd`, logs in `/var/log/audit/audit.log`) records kernel events chosen
by rules (`auditctl -w /etc/shadow -p wa -k shadow`) plus PAM events. One line:

```
type=SYSCALL msg=audit(1727500000.123:4512): arch=c00000b7 syscall=221 success=yes exit=0 ppid=1402 pid=1510 auid=1000 uid=0 ... comm="bash" exe="/usr/bin/bash" key="exec"
type=EXECVE  msg=audit(1727500000.123:4512): argc=3 a0="curl" a1="-O" a2="http://x/y.sh"
type=CWD     msg=audit(1727500000.123:4512): cwd="/tmp"
type=PROCTITLE msg=audit(1727500000.123:4512): proctitle=6375726C002D4F00...
```

- `msg=audit(<epoch seconds>.<millis>:<serial>)` — records with the same **timestamp and serial**
  belong to one kernel event. The serial alone isn't unique: it resets, and collides across times.
- `PROCTITLE` is the full command line, **hex-encoded** whenever it contains spaces or odd
  characters, arguments separated by NUL bytes. Decode it or it's useless.
- A **login** is several PAM events — `USER_AUTH`, `USER_ACCT`, `CRED_ACQ`, `LOGIN`, `USER_START` —
  each with its own serial, typically within the same millisecond.
- `auid` (**audit/login uid**) is the uid of the human who *logged in*. It's set by `pam_loginuid`
  at login and then inherited, unchanged, through `su` and `sudo`. That makes it the best "who really
  did this" field on Linux. Before it's set it holds `4294967295` — the unsigned form of −1, "unset".
  `ses` (session id) works the same way.

### 2.7 sudo and PAM

`sudo` logs through syslog/journald (and `/var/log/auth.log` on Debian-family systems). One `sudo cmd`
produces three lines sharing a pid:

```
sudo: pam_unix(sudo:session): session opened for user root(uid=0) by priyanshu(uid=1000)
sudo: priyanshu : TTY=pts/0 ; PWD=/home/priyanshu ; USER=root ; COMMAND=/usr/bin/apt install nmap
sudo: pam_unix(sudo:session): session closed for user root
```

The `COMMAND=` line is the evidence. Note which user each line names: the COMMAND line names the
*invoking* user, the PAM lines name the *target* (root).

### 2.8 Packages: dpkg, apt and desktop entries

On Debian/Ubuntu:

- `/var/lib/dpkg/status` — every package dpkg knows, with `Status: install ok installed`,
  `Priority`, `Essential`, and no timestamps.
- `/var/log/dpkg.log*` — dated `install`/`upgrade`/`remove` actions: the *when*.
- `/var/lib/apt/extended_states` — apt's own `Auto-Installed: 1` marker for packages pulled in as
  dependencies. Not being marked means someone asked for it (or it's part of the base system).
- `/usr/share/applications/*.desktop` — **desktop entries**, the freedesktop.org convention for
  anything that appears in the app launcher. If a package ships one, a person can launch it.

### 2.9 `/proc` and `/sys`

These aren't files on disk. They're kernel interfaces that look like files:

- `/proc/<pid>/exe` (symlink to the running binary, suffixed ` (deleted)` if the file was removed after
  it started — a classic sign of fileless or self-deleting malware), `/proc/<pid>/cmdline`
  (NUL-separated argv), `/proc/<pid>/environ`, `/proc/<pid>/fd/`, `/proc/net/tcp` and `tcp6` (sockets
  in hex), `/proc/net/arp`, `/proc/self/mountinfo`.
- `/sys/block/<disk>/queue/rotational` — 1 for a spinning disk, 0 for SSD/NVMe.

Reading them changes nothing on disk, but they describe *this instant* only, and a process can lie
about its `cmdline` (it's writable memory), which is why `exe` is the stronger signal.

### 2.10 Object, actor, writer

Every filtering decision on these logs comes back to one question: *what does this field describe?*

| Field | Describes | Safe for a noise filter? |
|---|---|---|
| macOS Spotlight `_kMDItemOwnerUserID` | the owner of the indexed file — the **object** | yes |
| auditd `auid` | the logged-in human — the **actor** | only after checking its lifecycle |
| journald `_UID` | the process that wrote the line — the **writer** | never |

`sshd` and `sudo` run as root *while authenticating a human*. A rule of "uid 0 = system noise" on
journald would delete every sudo command on the machine.

---

## 3. Theory — access time, on both

A file's **atime** is meant to be "last read". Taken literally, every read becomes a disk write, so
every OS compromises:

| Mode | When a read updates atime |
|---|---|
| Linux `strictatime` | every read |
| Linux `relatime` (the default since kernel 2.6.30) | if the old atime is ≤ mtime or ≤ ctime, **or** is more than 24 hours old |
| Linux `noatime` | never |
| Linux `lazytime` | updates kept in memory, written back lazily (combines with the above) |
| APFS default | on a read, "but only if its value is prior to the timestamp stored in the mod_time field" |
| APFS `strictatime` flag | every read |
| APFS `noatime` | never |
| Windows NTFS | depends on `NtfsDisableLastAccessUpdate` (system-managed by default on modern Windows) |

The Linux rows come from `mount(8)`: relatime means "Access time is only updated if the previous
access time was earlier than or equal to the current modify or change time", plus the 24-hour rule.
The APFS rows come from Apple's APFS reference (`APFS_FEATURE_STRICTATIME`), as quoted and
clarified by the Eclectic Light Company's 2025 article — Data volumes mount with the default rule,
not strict.

Now think about what a triage tool reads: files that were *written* and not read since (atime ≤
mtime), and files nobody has touched in over a day. **Under relatime that's nearly every file of
interest** — so "relatime means reads don't change atime" is exactly backwards for forensic work.

Linux has a way out. `open(2)` with **`O_NOATIME`**: "Do not update the file last access time …
when the file is read". But the man page restricts it: permitted only if "the effective UID of the
process matches the owner UID of the file" or the caller "has the CAP_FOWNER capability". Otherwise
the open fails with `EPERM`. An elevated triage tool runs as root, which has `CAP_FOWNER`, so it
normally works. When it doesn't, you have to fall back to a normal open *and say so*.

macOS has no `O_NOATIME`. The honest options there are: record atime **before** you read (so the
report shows the true pre-scan value), read the raw device instead of the file, or disclose that the
on-disk atime may move.

---

## 4. In ForenSight: the practical story

### 4.1 FSEvents: a week of silent zeros

`FsEventsCollector` shipped on 30 July 2026 (commit `806e86d`) reading `/.fseventsd`. On every
Catalina+ Mac that path doesn't exist, the collector found no files, and it reported an empty
timeline with no error. The CLAUDE.md account is blunt: it "returned zero facts on every modern Mac
for a week, silently, having passed test-engineer, code-reviewer and security-auditor". Its tests
built a synthetic `.fseventsd` in a temp directory, so they could never touch the real path.

The first fix used `DriveInfo.GetDrives()` to find every mounted volume and look for `.fseventsd` on
each. It hit the second trap in section 1.2: `DriveInfo` doesn't list `/System/Volumes/Data` on
macOS. The shipped version names the Data volume's store explicitly as a fixed OS location, keeps
`/.fseventsd` for pre-Catalina hosts, and still adds every `Fixed` drive for external volumes.
Because Gateway #15 modules may not spawn processes (enforced by
`OsArtifactsCliIntegrityTests.No_gateway15_module_spawns_a_child_process`), it can't shell out to
`diskutil` the way `MacDeletedCollector.ResolveTargetAsync` does.

Out of this came the **Real-Host Verification Gate** ([Chapter 12](12-testing-and-verification.md)):
before an OS-specific collector is called done, run it on a real host, show it reached real data, and
assert that at least one candidate path actually exists. `CandidateDirectories` is `internal`
precisely so a test can check that on a real Mac.

FSEvents then became the macOS showcase of the noise programme. One example from
`docs/MODULE-INTELLIGENCE-PASS.md` (M2-1): `SystemPathExclusions.IsOwnReportOutput` "existed, had two
call sites, and `FsEventsCollector` named it in a comment **without ever calling it**" — the tool was
reporting its own report being written. Calling it removed 5,312 rows.

### 4.2 Spotlight: one field, 65% of the artifact

The Spotlight store was the largest macOS artifact and mostly noise: Xcode headers, system
frameworks, fonts. Two rounds of content-type rules had failed to justify themselves. Then the
ownership field was tried. From the code comment in `MacSpotlightCollector.cs`: "Measured on the real
boot volume: 32,351 of 49,992 rows (65%) are UID 0, and they SUBSUME the entire Xcode-toolchain
question (all 24,287 public.c-header / mig-source / iig-source rows are inside that set)". Before
accepting the rule it checked for evidence loss: "the only root-owned rows under a user home are 61
vendor installer directories". The survivors were "Dropbox 4,685, Desktop 2,872, Downloads 683 — the
user's own material".

This works because `_kMDItemOwnerUserID` describes the **object**, and — the argument in the comment —
"no suspect can make root own a file without already being root, so there is nothing to hide behind
it". A record with *no* owner field is kept: "an absent field is not evidence of system ownership".

### 4.3 The same idea, ported to Linux, would have been a disaster

The obvious next move was a uid rule on Linux, where uids under 1,000 are system accounts. CLAUDE.md
§1b records the measurement on the real Ubuntu sweep: "`uid=0` on 2,231 of 3,480 journald auth rows
looks exactly like 'root noise'. It is not. The processes are `sshd-session` (2,019) and `sudo`".
Filtering them "would delete every sudo command on the box: the single highest-value artifact a Linux
triage produces".

auditd's `auid` looked better, because it names the actor. But 1,746 of the 1,874 rows with the
unset value `4294967295` were `event_type=login`. `auid` isn't assigned yet *during the login being
recorded*, so filtering "unset = daemon" would delete real logins, including the seeded ones. Both
Linux auth artifacts therefore stay unfiltered by ownership. That's recorded as a **decline on
evidence**, not an open gap. Instead, the auditd collector renders the sentinel as
`not yet assigned`, so a reader doesn't mistake `4294967295` for a real uid.

### 4.4 Aggregation: one act, one row

The same logs had the opposite problem: one act spread over many rows (CLAUDE.md §2c). auditd writes
7-10 records per syscall or login. sudo writes a three-line PAM triplet. Measured for sudo:
"2,752 session records against 1,371 real commands — two rows of lifecycle bookkeeping per row of
evidence" (`LinuxAuthCollector.cs:93-96`).

Getting the key right took several rounds:

- **auditd**: the key is the *instant* (`epoch.millis`), not the serial, because "a login is USER_ACCT,
  CRED_ACQ and USER_START with three serials at the same millisecond". The pid is *not* in the key,
  because "CWD and PROCTITLE carry no pid at all". It's used later only to split two different
  programs that logged in the same millisecond.
- **sudo**: pid + **day**, because pids get reused. The user is deliberately *not* in the key, since
  "the COMMAND line names the INVOKING user (priyanshu) while the PAM pair names the TARGET (root), so
  keying on it matched nothing at all." Measured: 1,596 distinct pids, 1,552 with exactly one clean
  triplet and 25 with two (pid reuse over weeks).

Every merged row carries `record_count` and every original `raw_line`, so nothing evidentiary is lost.

### 4.5 Installed Applications: 1,515 packages the user never installed

On the stock Ubuntu VM, "Installed Applications" listed **1,515** packages — exactly matching
`dpkg-query` (`docs/LINUX-VM-PROGRESS.md`) and almost all distro plumbing: `acl`, `libc6`,
`adwaita-icon-theme`. The rule in CLAUDE.md §2b keeps packages apt doesn't mark `Auto-Installed`,
keeps anything with a desktop entry (Firefox ships with Ubuntu but the suspect may have browsed in
it), and hard-excludes the rest. On the real host a surprise appeared: "grep, dash, init, util-linux,
ubuntu-minimal and six more surfaced as 'User-installed'". Debian's base system isn't recorded in
`extended_states` at all, because it's nothing's dependency. So a third native signal was added —
`Essential: yes` or `Priority: required/important`. Result: **1,573 → 88** rows, with `install_type`
and an `installed_on` date from `dpkg.log`.

### 4.6 ext4 deleted files: slack, sequence and the next tenant

The first measured sweep had 337 "ext4 Journal (Deleted)" facts, and "333 have `path_confidence:
none` and 90% of them carry no name" (`docs/PLAN-EXT4-DELETED-RECOVERY.md` §1). The root cause was
section 2.3: the collector only walked the `rec_len` chain, so it never saw unlinked names.
`XfsDeletedCollector` already had a real-host-proven "scan every byte position for a plausible entry"
pass for XFS, and Phase 2 ported it to ext4.

The real host then caught three defects that synthetic tests couldn't have:

1. **Arrival order.** Merging journal sightings first-wins, in physical order, gave every one of the
   5 seeded deleted files "the name of the PREVIOUS tenant of its reused inode number (dpkg temp
   files), at `complete_live_matched` confidence. Five confidently wrong paths." The `file_type`
   cross-check couldn't catch it — both tenants were regular files, and there are only 7 file types.
   Fix: read `h_sequence`, prefer the newest sighting, and reject names committed after the inode's
   delete transaction.
2. **Slack vs live.** Ranked purely by sequence, a stale carve from a podman overlay block journaled
   seconds earlier beat the truth and "named `/home/priyanshu/fsrecov/alpha` as `l2` and `solo` as
   `merged`". A slack carve's transaction number only bounds the dead name's age *from above* — the
   block was written at T, but the name inside it may have died long before. So **live outranks slack
   outright**, and only within a kind does the newer transaction win.
3. **Ancestors need the same gates as leaves.** Directory components on the path were resolved
   "as of each file's own delete transaction" (`ResolveDirectoryLinksAt`). Otherwise a
   correctly-named file sat in a wrong directory with full confidence.

Headline after Phase 2: filename fill rate **10% → 27.4%**, 5/5 exact nested full paths, 200/200 exact
htree filenames, 0 wrong names, 0 false positives on 404 live controls.

An older bug in the same walk is worth knowing too. The data-block index for a descriptor's tags was
recomputed from a variable the loop also advanced, so "dataIdx grew as J + t(t+3)/2 + 1,
quadratically. … one 250-tag descriptor advanced j by ~31,000 blocks, so the walk left 99.9% of a 512
MB journal unread." It was silent, like everything else in this chapter.

And one about the *fixture*. The seed script deleted 5 files, then created 600 htree files; ext4
recycled the freed inodes, so "`/home/priyanshu/fsrecov/htree` took inode 2362250, the number recorded
as ground truth for a deleted `.txt`". Reconciliation then flagged a *correct* result as a bug. The
rule since: create everything, record inodes, *then* delete.

### 4.7 atime, 28 September 2026

`FileCategoryEngine`'s disclosure said atime was preserved on macOS and Linux. The Linux VM log said
the same thing in different words: the rootfs is "mounted `relatime` (the mainstream default), under
which reads generally do not advance atime at all". Section 3 shows why that's backwards. Commit
`79fa267`:

> FileSignatures, FileHashProvider, ZipEntryScanner, EncryptionFileTriage and ContentExtraction all
> opened target file bodies with a plain FileStream, which updates atime under Linux relatime
> (atime <= mtime, <= ctime, or >24h old) on almost every file a triage cares about — while
> FileCategoryEngine's disclosure claimed atime was preserved on macOS/Linux, which is false on both
> for different reasons.

The fix was one shared helper, `ReadOnlyOpen`, which opens with `O_NOATIME` on Linux, falls back to a
normal open only on `EPERM`, and **counts** the fallbacks so the footprint can say how many files may
have been touched. macOS can't do that, so the disclosure was corrected to the measured APFS rule,
and the report records each file's accessed time *before* reading it.

Verification, from `docs/CROSS-OS-PARITY-CHECKLIST.md`: "Linux O_NOATIME verified —
`~/.bitcoin/wallet.dat` signature read, atime stayed at its pre-scan value (ext4, relatime)". On macOS
"reported accessed_utc is the pre-read value; the target's atime does move (disclosed)".

There was a false alarm on the way. "A probe PDF in `~/Documents` had its atime changed with NO scan
running (GNOME indexer)". GNOME's Tracker/LocalSearch indexer reads new documents in the background,
so the probe's atime moved on its own and would have made a correct fix look broken. Hence the
advice: "use a hidden-folder file for this test". The indexer skips dot-directories. Make sure your
control really is a control before you conclude anything from it.

---

## 5. In the code

### 5.1 Finding the real FSEvents store

`src/ForenSight.Modules/macos/FsEventsCollector.cs:722-734`

```csharp
internal static IReadOnlyList<string> CandidateDirectories(string moduleId, CollectionContext context)
{
    var seen = new HashSet<string>(StringComparer.Ordinal);
    var dirs = new List<string>();
    void AddCandidate(string dir) { if (seen.Add(dir)) dirs.Add(dir); }

    // Pre-Catalina / non-split hosts.
    AddCandidate("/.fseventsd");
    // Catalina+ System/Data split: the boot store lives on the Data volume and is NOT firmlinked
    // to /. Named explicitly because DriveInfo.GetDrives() does not surface this mount on macOS
    // (verified on a real host: it omits /System/Volumes/Data and reports an unmounted
    // /Volumes/Macintosh HD instead). A fixed OS location, not a user path.
    AddCandidate("/System/Volumes/Data/.fseventsd");
```

The rest of the method adds every `DriveType.Fixed` mount, capped, from `DriveInfo`. The `HashSet`
de-duplicates the boot volume's aliases. The method is `internal` so a real-host test can assert that
the list reaches an existing directory. That's the tripwire the original bug lacked.

### 5.2 The ownership rule

`src/ForenSight.Modules/macos/MacSpotlightCollector.cs:623-628`

```csharp
if (canonical.Properties.TryGetValue("_kMDItemOwnerUserID", out var ownerRaw)
    && long.TryParse(ownerRaw, out var ownerUidValue)
    && (ownerUidValue < 500 || ownerUidValue >= 4294967294L))
{
    nonHumanOwned++;
    continue;
}
```

On macOS, human accounts start at uid 501, so under 500 is root or a daemon (`_spotlight`, `_mbsetupuser`
…). `4294967294`/`4294967295` are the nobody/unset sentinels. Missing or unparsable owner → the `if`
fails → the row is kept. `nonHumanOwned` feeds a footprint line with the count, because removals are
disclosed per sub-artifact.

### 5.3 TCC: decode, but never invent

`src/ForenSight.Modules/macos/MacTccCollector.cs:84`

```csharp
internal static string DecodeAuthValue(long value) => value switch
{
    0 => "Denied",
    1 => "Unknown",
    2 => "Allowed",
    3 => "Limited",
    _ => $"Unrecognised value ({value}) — not in Apple's documented TCC enum; reported raw, not interpreted",
};
```

The comment above it: "the macOS 26.2 verification host stores values 4 and 5 (one and five rows
respectively) that are in no published TCC enum. Inventing a meaning for those would put a fabricated
authorisation state into an evidence report." Decoding raw values is required (CLAUDE.md §4A), but
the decode stops where the documentation stops.

### 5.4 Quarantine and its blind spot

`src/ForenSight.Modules/macos/MacExecutionUsageCollector.cs:207` reads
`~/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2` through the shared safe SQLite
route (immutable open, or scratch copy for a live WAL database — never a read-write open on the
target). Line 373 notes that "curl/wget do not write com.apple.quarantine by default". The class
remarks (lines 18-20) record a correction: an earlier "no atime mutation" claim "was empirically
false: the Gateway #15 integrity test observed the QuarantineEventsV2 DB's atime move on read" — the
APFS rule of section 3 in action.

Unified logs are **not collected**. `MacArtifactsLabModule.cs:24` marks it as a `ponytail:` ceiling:
"chunked, LZ4-compressed, AND cross-referenced against separate `uuidtext`/`dsc` string-cache files
whose own layout changes across macOS versions", with no offline library, and a rule against
shelling out to interpreters.

### 5.5 jbd2 by sequence, live over slack

`src/ForenSight.Modules/crossplatform/LinuxDeletedCollector.cs:60`, `:185-192`, `:1161-1162`

```csharp
private const uint Jbd2Magic = 0xC03B3998;
...
if (blk is null || blk.Length < 12 || BinaryPrimitives.ReadUInt32BigEndian(blk) != Jbd2Magic)
    continue;
if (BinaryPrimitives.ReadUInt32BigEndian(blk.AsSpan(4)) != Jbd2Descriptor)
    continue;
...
uint seq = BinaryPrimitives.ReadUInt32BigEndian(blk.AsSpan(8)); // jbd2 h_sequence — transaction order
...
private static bool Outranks(NameSighting a, NameSighting b) =>
    a.Live != b.Live ? a.Live : a.Seq > b.Seq;
```

Note `ReadUInt32BigEndian`: jbd2 is big-endian while ext4 around it is little-endian. Mix those up
and nothing matches the magic, so you get another silent zero. `Outranks` is the two-sentence
lesson of 4.6 in one line: if one sighting is live and the other slack, live wins; otherwise the higher
transaction wins. Lines 194-199 keep the comment about the quadratic `dataIdx` bug next to the fix.

### 5.6 auditd: parse, group by instant, decode

`src/ForenSight.Modules/linux/LinuxAuditCollector.cs:39` — the line grammar:

```csharp
@"^type=(\S+)\s+msg=audit\((\d+)\.(\d+):(\d+)\):\s*(.*)$", RegexOptions.Compiled, TimeSpan.FromSeconds(1));
```

Groups: record type, seconds, milliseconds, serial, the rest. The one-second regex timeout is a
defence against hostile log lines built to cause catastrophic backtracking. A timeout only abandons
that line's key/value extraction (lines 188-192).

`:203` — `var eventKey = $"{epochSec}.{epochMsec}";`, the instant, with the reasoning in lines 194-202.

`:371` and `:766` — `UnsetId = "4294967295"` and `loginUid: auid == UnsetId ? NotYetAssigned : auid`.

`:858` — `DecodeProctitle`:

```csharp
if (proctitle.Length % 2 != 0 || !proctitle.All(Uri.IsHexDigit))
    return proctitle;
...
var bytes = Convert.FromHexString(proctitle);
return System.Text.Encoding.UTF8.GetString(bytes).Replace('\0', ' ').TrimEnd();
```

Odd length or a non-hex character means auditd didn't encode it, so pass it through. Otherwise
hex-decode and turn the NUL argument separators into spaces. `6375726C002D4F` becomes `curl -O`.

### 5.7 sudo: the grouping key

`src/ForenSight.Modules/linux/LinuxAuthCollector.cs:107-114`

```csharp
// pid alone is not an identity -- pids are reused -- so it is bucketed by the day, and a
// reused pid days later cannot join a different elevation. The USER is deliberately NOT part
// of the key: the COMMAND line names the INVOKING user (priyanshu) while the PAM pair names
// the TARGET (root), so keying on it matched nothing at all.
static string GroupKey(Fact f) =>
    $"{f.Fields.GetValueOrDefault("pid")}|" +
    $"{(f.Fields.GetValueOrDefault("timestamp_utc") ?? "").Split('T').FirstOrDefault()}";
```

Note the ceiling honestly: a sudo session that crosses midnight UTC splits into two groups. The
measured 25 double-triplet pids show reuse does happen, which is why the key isn't the pid alone.

### 5.8 Installed Applications: three native signals

`src/ForenSight.Modules/linux/LinuxOsMetricsCollector.cs:154-167`

```csharp
internal static bool IsInvestigatorRelevantPackage(
    string? name, bool isBaseSystem, IReadOnlySet<string> autoInstalled, IReadOnlySet<string> withDesktopEntry)
{
    if (string.IsNullOrEmpty(name)) return false;
    if (withDesktopEntry.Contains(name)) return true;
    if (isBaseSystem) return false;
    return !autoInstalled.Contains(name); // a person actually asked for it
}
```

The order is the reasoning. Launchable wins outright, whatever else is true. Base system is out. Then
apt's marker decides. All three signals are kept by the OS itself (desktop entries, dpkg's
`Essential`/`Priority`, apt's `extended_states` read at `:258`) rather than a hand-kept list of
package names, which would rot and be distro-specific. `:273-275` writes the count of hard-excluded
packages into the footprint.

### 5.9 `/proc` and `/sys`

- `src/ForenSight.Modules/linux/LinuxLiveIocCollector.cs:125` reads the `/proc/<pid>/exe` link;
  `:229-230` reads `/proc/net/tcp`, `tcp6`, `udp`, `udp6`. When `exe` can't be read (another user's
  process under restrictions), the collector falls back to `cmdline` and marks it `unverified`
  (`:170-171`) — because a process can rewrite its own argv.
- `src/ForenSight.Modules/common/StorageMediaProbe.cs:12` and `:65` follow
  `/proc/self/mountinfo` → `/sys/dev/block/MAJ:MIN` → the parent disk's `queue/rotational`. That's how
  the parallel scheduler decided the Ubuntu VM was on NVMe (`rotational = 0`) and picked 4 concurrent
  modules ([Chapter 09](09-performance-engineering.md)).

### 5.10 `ReadOnlyOpen`: O_NOATIME with an honest fallback

`src/ForenSight.Modules/common/ReadOnlyOpen.cs:22-25` and `:40-54`

```csharp
private const int O_RDONLY = 0x0;
private const int O_NOATIME = 0x40000;
private const int O_CLOEXEC = 0x80000;
private const int EPERM = 1;
...
public static FileStream Open(string path)
{
    if (OperatingSystem.IsLinux())
    {
        var fd = open(path, O_RDONLY | O_NOATIME | O_CLOEXEC | O_NONBLOCK, 0);
        if (fd < 0)
        {
            // O_NOATIME refused (EPERM) or any other failure: retry without it; a success is counted as a fallback.
            fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK, 0);
            if (fd >= 0)
                NoteFallback();
        }
        if (fd >= 0)
            return FromFd(path, fd); // fstat: only a regular file is returned; a FIFO, socket, device or directory is refused
    }

    return new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
}
```

Line by line:

- The constants come from `asm-generic/fcntl.h`, which is what both x86-64 and arm64 use (the comment
  at lines 20-21 says so). They are *not* portable to every architecture; that's fine because the
  project ships `linux-x64` and `linux-arm64` only, but it's worth knowing.
- `O_CLOEXEC` stops the descriptor leaking into any child process.
- The runtime check `OperatingSystem.IsLinux()` is the "runtime OS gating" rule, not an `#if`.
- `SafeFileHandle(ownsHandle: true)` makes .NET close the fd when the stream is disposed.
- Any failure of the `O_NOATIME` open is retried without it, and a successful retry is counted as a fallback.
  If the retry fails too, the normal open raises its own exception, so the caller sees what it always did.
- `O_NONBLOCK` stops a FIFO from hanging the open; `FromFd` then refuses anything that is not a regular file.
- The count is kept per module through `BeginFallbackScope`, so modules running in parallel do not mix their counts.
- Every read under `linux/`, `crossplatform/` and `common/` goes through this helper (or `UnlockedFileReader`); a test fails otherwise.
- `Interlocked` because the scan is parallel ([Chapter 10](10-concurrency-and-correctness.md)).

And the macOS half, `src/ForenSight.Modules/common/FileCategoryEngine.cs:365-381`: `BuildFact` reads
`LastAccessTimeUtc` from directory metadata **before** Stage 2 opens the file. The disclosure at
`:569-588` reports the fallback count and states the APFS rule in plain words: "a read updates the
access time whenever it is older than the modification time … the target's on-disk atime may change
as a result of this scan. Disclosed here rather than hidden."

---

## 6. Terms

| Term | Plain-English meaning | Where it shows up in ForenSight |
|---|---|---|
| APFS container / volume | A partition-level pool of space / a filesystem inside it | `MacDeletedCollector` volume resolution |
| Volume role | System, Data, Preboot, Recovery, VM | System/Data split |
| Signed System Volume | Read-only, cryptographically sealed OS snapshot at `/` | Why `/System/Library` is filtered |
| Firmlink | Kernel link stitching a Data-volume folder into `/` | `/Users` works at `/`; `.fseventsd` doesn't |
| `/System/Volumes/Data` | Where the Data volume is mounted | `FsEventsCollector`, Spotlight |
| SIP | System Integrity Protection; even root can't change OS files | Relevance filtering |
| TCC | Per-app privacy consent; blocks even root | `MacTccCollector`; the USB-read block |
| Full Disk Access | The TCC grant a triage tool needs | Operator README |
| FSEvents | Log of changed paths per volume | `FsEventsCollector`, `FsEventsParser` |
| DLS1/2/3 | FSEvents page format versions (`1SLD`…`3SLD`) | `FsEventsParser` |
| Spotlight store | Metadata index in `.Spotlight-V100` | `MacSpotlightCollector` |
| `_kMDItemOwnerUserID` | Uid owning the indexed file (an object field) | 65% ownership rule |
| Unified log / tracev3 | macOS binary logging | Not collected (ceiling) |
| LaunchAgent / LaunchDaemon | launchd job plist, per user / system-wide | `MacPersistenceCollector` |
| `com.apple.quarantine` | Download-provenance extended attribute | `MacExecutionUsageCollector` |
| QuarantineEventsV2 | Per-user DB of downloads | Download Provenance sub-artifact |
| knowledgeC.db | App-usage/focus store | App Usage sub-artifact |
| Superblock | ext4's volume header at byte 1,024 | `LinuxDeletedCollector` geometry |
| Inode | File metadata without the name | Deleted-inode recovery |
| `dtime` | ext4 deletion time | `IsPlausibleDeletionTime` |
| Extent | Logical range → physical blocks | Recoverable content |
| Directory entry (dirent) / `rec_len` | Name→inode record / distance to next | `ParseDirBlock`, slack carving |
| Slack (dirent) | Unlinked entry swallowed by the previous `rec_len` | 10% → 27.4% names |
| htree | Hashed-index ext4 directory | "naming lifted, paths not" |
| jbd2 | ext4's journal, a ring of metadata block copies | `RecoverFromJournal` |
| `h_sequence` | jbd2 transaction id (big-endian) | `Outranks` |
| Inode reuse / next tenant | Freed inode number given to a new file | Five wrong paths, fixture bug |
| journald / `LPKSHHRH` | systemd binary log / its magic | `JournaldParser` |
| Trusted field (`_UID`) | Added by journald, not the sender — but describes the writer | uid decline |
| auditd / `msg=audit(t:serial)` | Kernel audit log / record correlation stamp | `LinuxAuditCollector` |
| `auid` / login uid | The human who logged in, kept through sudo | `login_uid`, "not yet assigned" |
| PROCTITLE | Hex-encoded, NUL-separated command line | `DecodeProctitle` |
| PAM | Pluggable authentication modules; writes session open/close | sudo triplet |
| `extended_states` | apt's Auto-Installed markers | Installed Applications |
| Desktop entry | `.desktop` launcher file | "launchable" rule |
| `/proc`, `/sys` | Kernel state exposed as files | Live IOC, storage probe |
| atime | Last-access timestamp | `ReadOnlyOpen`, disclosures |
| strictatime / relatime / noatime / lazytime | Linux atime update policies | Section 3 |
| `O_NOATIME` | Open flag: this read doesn't update atime | `ReadOnlyOpen` |
| `CAP_FOWNER` | Capability to bypass file-owner checks | Why root can use `O_NOATIME` |
| Object / actor / writer field | What the record is about / who acted / what wrote it | Filtering rule §1b |

---

## 7. What we could have done differently

**Parse APFS raw on macOS.** Everything on macOS currently goes through the file API: FSEvents,
Spotlight, TCC, quarantine. That's why atime can move and TCC can block reads. A raw APFS reader
(like the Windows raw volume reader) would satisfy the timestamp rule rather than disclose it, and
bypass TCC for reading. Costs: APFS is far more complex than NTFS (object maps, B-trees,
checkpoints, encryption per volume on FileVault/T2/Apple Silicon — often the data is only readable
through the unlocked, mounted volume anyway). mac_apt and the APFS parsers in commercial tools do
it, mostly on images. For live triage on Apple Silicon, reading through the mounted volume with
disclosure is the pragmatic choice. What we'd do differently is decide it explicitly, early, rather
than discovering the atime consequence in September.

**Use the OS's own tools.** `log show` for unified logs, `mdls`/`mdfind` for Spotlight,
`journalctl -o json` and `ausearch -i` for Linux logs. They're correct by definition and handle format
changes for you. But they're child processes (banned in Gateway #15 modules), they may not exist on a
minimal host, they behave differently across versions, and some write state of their own. Live-response
collectors such as UAC (a shell-script collector) take this route, built
around native commands. ForenSight's in-process parsers are more work and more portable. For
unified logs the balance may flip — a gated review should compare a hand-rolled parser against
bundling a vetted parser.

**Filter by uid on Linux anyway.** Rejected on measurement (4.3). The lesson generalises past uids:
before keying a filter on a field, write down in one sentence whether it describes the object, the
actor, or the writer, and check whether it's unset *during* the event you care about.

**ext4: trust extundelete or The Sleuth Kit.** TSK's `fls -d` lists deleted entries without inventing
names. extundelete and ext4magic recover from the journal. ForenSight needed per-file confidence,
noise filtering and the live/slack/sequence rules inline, and both tools are GPL C/C++ (licensing
and packaging friction in a NativeAOT binary). Porting the already-proven XFS slack pattern was the
right call. Note that Magnet OUTRIDER has no Linux capability at all, so on Linux the tier-one
reference is TSK, not OUTRIDER (`PLAN-EXT4-DELETED-RECOVERY.md` §1).

**atime: don't read at all.** The strongest fix is to not open file bodies on Linux or macOS during
Live Triage — metadata only, with bodies in Lab mode. The shipped mix (O_NOATIME on Linux, record
before reading on macOS, disclose everything) keeps signature and hash checks, which triage needs.
An `fanotify`-style or raw ext4 reader would remove the Linux fallback case entirely, at large cost.

---

## 8. Common mistakes & how we caught them

| Mistake | How it surfaced | Fix |
|---|---|---|
| Reading `/.fseventsd` on Catalina+ | A week of zero facts; found later by real-host checking | Name `/System/Volumes/Data/.fseventsd`; real-host tripwire |
| Trusting `DriveInfo.GetDrives()` on macOS | Real host: Data volume missing, phantom `/Volumes/Macintosh HD` | Fixed OS locations; `stat -f %Sd` + `diskutil` where spawning is allowed |
| `IsOwnReportOutput` referenced in a comment, never called | Phase M noise pass | Call it: −5,312 FSEvents rows |
| Content-type rules for Spotlight | Two rounds unable to justify | Object-owner rule, 65% |
| Proposed uid filter on journald/auditd | Measured before building: sudo and logins would vanish | Declined on evidence |
| One act as 3-10 rows (auditd, sudo) | Event-inflation survey | Group by instant / pid+day, keep `raw_line`s |
| Keying sudo groups on the user | Matched nothing | Drop user from key |
| 1,515 "installed applications" | Report review | Three native signals: 1,573 → 88 |
| `grep`, `dash` as "User-installed" | Real host after first rule | Base-system (`Essential`/`Priority`) test |
| First-wins merge over the jbd2 ring | 5/5 seeded files named after previous tenants | Order by `h_sequence`; delete-transaction bound |
| Slack ranked with live by sequence | podman names mid-path | Live outranks slack |
| Quadratic `dataIdx` in the tag loop | 99.9% of a 512 MB journal unread | Hoist `firstData` |
| Seed script recycled its own ground-truth inodes | Correct result flagged as wrong | Create all, record, then delete |
| "relatime means reads don't touch atime" | 28 Sep review of every body read | `ReadOnlyOpen` with `O_NOATIME` |
| "No atime mutation" claimed for QuarantineEventsV2 | Gateway #15 integrity test saw atime move | Disclose; record atime first |
| Probe file in `~/Documents` | GNOME indexer moved its atime with no scan running | Use a hidden-folder control |

---

## 9. Self-check

1. Why doesn't `/.fseventsd` exist on a current Mac?
<details><summary>Answer</summary>Since Catalina, <code>/</code> is the read-only System volume. <code>.fseventsd</code> lives at the root of the Data volume, which is mounted at <code>/System/Volumes/Data</code>, and it isn't one of the firmlinked paths.</details>

2. Where can you see which paths are firmlinked?
<details><summary>Answer</summary><code>/usr/share/firmlinks</code> — e.g. <code>/Users</code>, <code>/Applications</code>, <code>/private</code>, <code>/usr/local</code>.</details>

3. Why is "the collector returned empty" not verification?
<details><summary>Answer</summary>Because a broken collector (wrong path, unreadable store) and a correct one on a quiet machine both return empty with no error. You have to show it reached real data, or prove the candidate paths exist and are genuinely empty.</details>

4. Does running as root let a process read another user's Desktop on macOS?
<details><summary>Answer</summary>Not necessarily. TCC protects it per application, and root isn't exempt. The tool needs Full Disk Access.</details>

5. What does FSEvents give you that the live filesystem can't, and what doesn't it give you?
<details><summary>Answer</summary>A record that a path was created, modified, renamed or removed, surviving the file's deletion. It doesn't give a per-record timestamp, and it records background activity as readily as user activity.</details>

6. Why is `_kMDItemOwnerUserID < 500` safe to filter on, while journald `_UID == 0` is not?
<details><summary>Answer</summary>The Spotlight field describes the object — who owns the file. A non-root suspect can't create root-owned files. journald's <code>_UID</code> describes the writer; <code>sshd</code> and <code>sudo</code> run as root while serving humans.</details>

7. Why does an unlinked ext4 filename often survive, and why doesn't a normal directory walk see it?
<details><summary>Answer</summary>Unlink grows the previous entry's <code>rec_len</code> over it instead of zeroing it. A walk that follows <code>rec_len</code> jumps over those bytes.</details>

8. Why can't you process jbd2 blocks in physical order and keep the first copy of each inode?
<details><summary>Answer</summary>The journal is a ring, so physical position says nothing about age. Combined with inode reuse, first-wins keeps an arbitrary — often an older tenant's — copy.</details>

9. What endianness are jbd2 headers, and where is the transaction id?
<details><summary>Answer</summary>Big-endian. <code>h_sequence</code> is at offset 0x8, after the magic (0x0) and block type (0x4).</details>

10. Why does a live directory sighting outrank a slack carve even when the carve's transaction is newer?
<details><summary>Answer</summary>A live sighting means "linked at transaction T". A carve's T is only when the containing block was written; the dead name inside may be much older. Its T is an upper bound, not a date.</details>

11. Two auditd records have the same serial but different timestamps. Same event?
<details><summary>Answer</summary>No. Serials reset and collide. Records belong together only when timestamp and serial both match — and a single login spans several serials at the same instant.</details>

12. `auid=4294967295` on a `LOGIN` record: daemon activity?
<details><summary>Answer</summary>No. That's the unset value, and auid isn't assigned until the login being recorded completes. Filtering it would delete real logins.</details>

13. Why does the sudo aggregation key leave out the user name?
<details><summary>Answer</summary>The COMMAND line names the invoking user and the PAM session lines name the target (root), so a user-name key never joins the three lines.</details>

14. A file was written yesterday and never read. The volume is ext4 with `relatime`. Does a plain read change its atime? On APFS?
<details><summary>Answer</summary>Yes on ext4: its atime is ≤ mtime (and possibly >24 h old). Yes on APFS: default mode updates atime when it's older than mtime.</details>

15. When does `O_NOATIME` fail, and what does ForenSight do then?
<details><summary>Answer</summary>With <code>EPERM</code>, when the caller neither owns the file nor has <code>CAP_FOWNER</code>. <code>ReadOnlyOpen</code> falls back to a normal open, counts it, and the count appears in the footprint disclosure.</details>

---

## 10. Hands-on exercises

Only on your own Mac or VMs, never on evidence.

1. **Map the split.** Run `mount`, `diskutil apfs list` and `cat /usr/share/firmlinks`. Then
   `stat -f %Sd /Users` and `stat -f %Sd /System/Volumes/Data/Users`. Explain why they match, and why
   `/.fseventsd` and `/System/Volumes/Data/.fseventsd` don't both exist.
2. **Watch atime by the rules.** On the Linux VM, in a hidden directory (so the indexer ignores it):
   `mkdir ~/.atimelab && echo x > ~/.atimelab/f && stat ~/.atimelab/f`, wait a minute, `cat` it,
   `stat` again. Repeat with `python3 -c "import os; os.close(os.open('f', os.O_RDONLY|os.O_NOATIME))"`
   after writing to it again. Then compare with `findmnt -o TARGET,OPTIONS /`.
3. **The same on APFS.** Make a file, note `stat -f '%Sa %Sm'`, read it, check again; then `touch -a`
   it to a time *after* mtime and read again. Predict each result before running it.
4. **Read an audit event by hand.** On the Linux VM, `sudo ausearch -m EXECVE -i | head` and the raw
   `/var/log/audit/audit.log`. Pick one `PROCTITLE` and decode it with `xxd -r -p | tr '\0' ' '`.
   Then find all records for the same instant and count how many rows one act produced.
5. **Journal ring.** Read `/proc/fs/jbd2/*/info` on the VM, then (as root, read-only)
   `debugfs -R 'logdump' /dev/<root-dev> | head -50` and find two descriptor blocks whose sequence
   numbers aren't in physical order.
6. **Installed-app signals.** Pick five packages from `dpkg-query -W`. For each, check
   `grep -A2 "Package: <name>$" /var/lib/apt/extended_states`, its `Priority`/`Essential` in
   `dpkg -s`, and `dpkg -L <name> | grep '\.desktop$'`. Predict whether ForenSight keeps it.

---

## 11. Further reading

- [Apple File System Reference (PDF)](https://developer.apple.com/support/downloads/Apple-File-System-Reference.pdf) — Apple's on-disk spec: containers, object maps, inodes, and `APFS_FEATURE_STRICTATIME`.
- [Apple Platform Security — Signed system volume security](https://support.apple.com/guide/security/signed-system-volume-security-secd698747c9/web) — why `/` is a sealed, read-only snapshot.
- [Apple — About System Integrity Protection](https://support.apple.com/en-us/102149) — what SIP protects and what it means for root.
- [Eclectic Light Company — Be careful when interpreting APFS timestamps](https://eclecticlight.co/2025/10/24/be-careful-when-interpreting-apfs-timestamps/) — the APFS atime modes, with the reference quote and a correction in the comments.
- [libyal dtformats — FSEvents disk log stream format](https://github.com/libyal/dtformats/blob/main/documentation/MacOS%20File%20System%20Events%20Disk%20Log%20Stream%20format.asciidoc) — record layouts for the DLS versions.
- [Linux kernel — ext4 data structures](https://docs.kernel.org/filesystems/ext4/index.html), especially [directory entries](https://docs.kernel.org/filesystems/ext4/directory.html) and [the journal (jbd2)](https://docs.kernel.org/filesystems/ext4/journal.html) — the authoritative layouts behind section 2.
- [systemd — Journal File Format](https://systemd.io/JOURNAL_FILE_FORMAT/) — objects, compression and compact mode.
- [Red Hat — Understanding audit log files](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/7/html/security_guide/sec-understanding_audit_log_files) — a worked, field-by-field reading of real auditd records.
- [open(2) man page](https://man7.org/linux/man-pages/man2/open.2.html) and [mount(8) man page](https://man7.org/linux/man-pages/man8/mount.8.html) — the exact rules for `O_NOATIME`, `relatime`, `noatime`, `strictatime`.
- [proc(5) man page](https://man7.org/linux/man-pages/man5/proc.5.html) — every `/proc` file a live-response collector reads.
- Brian Carrier, *File System Forensic Analysis* (Addison-Wesley, 2005), chapters on Ext2/Ext3 — inodes, directory slack and why names outlive files; the concepts carry to ext4.
