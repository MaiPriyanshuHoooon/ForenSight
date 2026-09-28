# Chapter 03 — Windows internals for forensics: NTFS, the registry and execution artifacts

On 27 September 2026 you timed a Live Triage on the Windows 11 ARM VM and found that
`crossplatform.osmetrics` — a module that only needs to open three or four registry hives — took
**97 seconds**. Almost all of it was spent parsing *every* FILE record on the volume (66.5 s reading
the `$MFT` at about 5 MB/s, plus 26.4 s parsing it) just to answer "where on disk is
`C:\Windows\System32\config\SOFTWARE`?". The fix, a walk down NTFS's own directory B+-trees, cut that
to about 20 s. The first draft of the walk also contained four bugs, each of which would have made
the tool say something false about evidence. Every one of them came from a detail of the NTFS
on-disk format. This chapter teaches that format from the first sector up, so you can see *why* each
of those bugs was a bug, and then covers the other Windows artifacts ForenSight reads: registry hives,
event logs, Prefetch, LNK files and shadow copies.

## Learning goals

After this chapter you can:

- Read an NTFS boot sector by hand and work out where the `$MFT` is and how big a FILE record is.
- Explain FILE records, attributes, resident and non-resident data, data runs, and
  `$ATTRIBUTE_LIST` extension records well enough to decode one in a hex editor.
- Apply an update-sequence-array fixup correctly, and explain why the stride is 512 bytes even on a
  4Kn disk.
- Describe how a directory is stored (`$INDEX_ROOT`, `$INDEX_ALLOCATION`, `$BITMAP`, all named
  `$I30`), and why a freed INDX block can lie to you.
- Explain what a file reference is (48-bit entry + 16-bit sequence) and how the sequence number
  protects you from reused slots, both for deleted-file recovery and for path resolution.
- Open a raw volume on Windows without changing timestamps, and explain the alignment rules for
  doing so.
- Name the main registry hives and execution artifacts (Amcache, ShimCache, UserAssist, BAM,
  ShellBags, Prefetch, LNK/Jump Lists, EVTX, VSS), say what each proves and what it does not.

## Prerequisites

- [Chapter 01 — the problem](01-the-problem-digital-forensics-triage.md): forensic soundness and why
  "read-only" is a hard rule.
- [Chapter 02 — architecture](02-architecture.md): collectors, facts, the footprint log and the
  "null means fall back, never skip" contract.
- Comfort reading little-endian integers from a byte array. If `BinaryPrimitives.ReadUInt16LittleEndian`
  is new to you, read its documentation first — every excerpt below uses it.

---

## 1. Theory, from zero

### 1.1 Sectors, clusters and volumes

A disk stores data in **sectors**, the smallest unit the hardware reads or writes. For decades a
sector was 512 bytes. Modern drives often have 4,096-byte physical sectors; some still *pretend* to
have 512-byte sectors ("512e"), and some expose 4,096-byte sectors directly ("4Kn", for "4K native").

A **partition** is a contiguous range of sectors. When a partition is formatted with a filesystem it
becomes a **volume**. A filesystem doesn't hand out single sectors; it hands out **clusters**, a
fixed number of sectors (NTFS's default is 4,096 bytes per cluster). Clusters are numbered from the
start of the volume: that number is the **LCN** (logical cluster number). Inside one file, clusters
are numbered from the start of the file: that is the **VCN** (virtual cluster number). Most of NTFS
is about mapping a file's VCNs to the volume's LCNs.

```
Volume:  | LCN 0 | LCN 1 | LCN 2 | ... | LCN 786,432 | ... |
             ^ boot sector            ^ $MFT starts here (say)
File X:  VCN 0 -> LCN 9,000   VCN 1 -> LCN 9,001   VCN 2 -> LCN 44,120  (fragmented)
```

### 1.2 The boot sector (`$Boot`)

Sector 0 of an NTFS volume is the boot sector. The fields you need are:

| Offset | Size | Meaning |
|---|---|---|
| 0x03 | 8 | OEM ID — literally `"NTFS    "` (NTFS + four spaces) |
| 0x0B | 2 | Bytes per sector |
| 0x0D | 1 | Sectors per cluster |
| 0x28 | 8 | Total sectors in the volume |
| 0x30 | 8 | LCN of `$MFT` |
| 0x38 | 8 | LCN of `$MFTMirr` (a backup of the first few records) |
| 0x40 | 1 | FILE record size (signed; see below) |
| 0x44 | 1 | Index (INDX) record size, same encoding |
| 0x48 | 8 | Volume serial number |
| 0x1FE | 2 | `55 AA` end-of-sector signature |

The record-size byte is odd. If it is positive, it's a number of clusters. If it is negative, the size
is 2 to the power of its absolute value. The usual value is `0xF6`, which is −10 as a signed byte, so
a FILE record is 2¹⁰ = **1,024 bytes**. Index records are usually 4,096 bytes.

Every one of these numbers comes off a disk you're examining, which means an attacker could have put
any value there. Section 6 shows how ForenSight's parser handles a hostile exponent.

### 1.3 Everything is a file, including the metadata

NTFS's key idea: all filesystem metadata is stored in ordinary-looking files, described by the same
table as user files. That table is the **Master File Table**, `$MFT`. The first entries are reserved:

| Entry | Name | Purpose |
|---|---|---|
| 0 | `$MFT` | The table itself (so the MFT describes its own fragmentation) |
| 1 | `$MFTMirr` | Copy of the first records |
| 2 | `$LogFile` | Transaction log for metadata changes |
| 3 | `$Volume` | Volume name, version, dirty flag |
| 4 | `$AttrDef` | Attribute type definitions |
| 5 | `.` | **Root directory** |
| 6 | `$Bitmap` | Which clusters are in use |
| 7 | `$Boot` | The boot sector(s) |
| 8 | `$BadClus` | Bad clusters |
| 9 | `$Secure` | Security descriptors |
| 10 | `$UpCase` | Upper-case table used to compare names |
| 11 | `$Extend` | Directory holding `$UsnJrnl`, `$ObjId`, `$Quota`, `$Reparse`, … |

Entry 5 matters most to us: every path walk starts there.

### 1.4 FILE records

Each MFT entry is a **FILE record**, normally 1 KiB. Its header:

| Offset | Size | Field |
|---|---|---|
| 0x00 | 4 | Signature `"FILE"` (`"BAAD"` marks a record NTFS found corrupt) |
| 0x04 | 2 | Offset of the update sequence array (USA) |
| 0x06 | 2 | Number of USA entries |
| 0x08 | 8 | `$LogFile` sequence number (LSN) |
| 0x10 | 2 | **Sequence number** — bumped every time this slot is recycled |
| 0x12 | 2 | Hard-link count |
| 0x14 | 2 | Offset of the first attribute |
| 0x16 | 2 | **Flags**: `0x01` in use, `0x02` is a directory |
| 0x18 | 4 | Bytes used in this record |
| 0x1C | 4 | Bytes allocated for this record |
| 0x20 | 8 | Base record reference (non-zero means *this* is an extension record) |

After the header comes a list of **attributes**, one after another, terminated by the type value
`0xFFFFFFFF`.

### 1.5 Attributes

In NTFS a file has no single "content" field. It has attributes, and the file's bytes are just one of
them. Common types:

| Type | Name | What it holds |
|---|---|---|
| 0x10 | `$STANDARD_INFORMATION` | Four timestamps, DOS attributes, owner/security ids |
| 0x20 | `$ATTRIBUTE_LIST` | Where the rest of the attributes live, when they don't fit |
| 0x30 | `$FILE_NAME` | A name, the **parent directory reference**, four more timestamps, sizes |
| 0x80 | `$DATA` | File content. The unnamed one is "the file"; named ones are alternate data streams |
| 0x90 | `$INDEX_ROOT` | Root node of a B+-tree index (directories) |
| 0xA0 | `$INDEX_ALLOCATION` | The rest of the index's nodes, in INDX blocks |
| 0xB0 | `$BITMAP` | Which INDX blocks are in use (for a directory) |
| 0xC0 | `$REPARSE_POINT` | Symlinks, junctions, cloud placeholders |

Every attribute starts with a common header: type (offset 0), total length (4), a **non-resident
flag** (8), name length in characters (9), name offset (0x0A), flags (0x0C: compressed, encrypted,
sparse) and attribute id (0x0E).

**Resident vs non-resident.** If an attribute's content is small it is stored *inside* the FILE record
right after its header: that's a **resident** attribute, with content length at +0x10 and content
offset at +0x14. A small text file of a few hundred bytes can live entirely inside its 1 KiB MFT
record — which matters to forensics, because deleting it leaves the content sitting in the MFT.

If the content is too big it's stored in clusters elsewhere and the attribute holds only a map:
that's **non-resident**. The non-resident header adds starting VCN (+0x10), ending VCN (+0x18), the
offset of the data-run list (+0x20), allocated size (+0x28), **real size** (+0x30) and
**initialized size** (+0x38). Initialized size is the easiest to overlook: bytes past it are defined
to read as zero whatever the clusters physically contain. That exact rule is what made the Volume
Shadow Copy catalog look empty on a real host (section 5.9).

`$FILE_NAME` and `$STANDARD_INFORMATION` are always resident. `$INDEX_ALLOCATION` is always
non-resident.

### 1.6 Data runs

The map for a non-resident attribute is a list of **data runs** (also called mapping pairs). Each run
is "this many clusters, starting at this LCN". They're packed tightly:

```
header byte: high nibble = size of the offset field, low nibble = size of the length field
then: length (little-endian, unsigned), then offset (little-endian, SIGNED, relative to the previous run's LCN)
a 0x00 header byte ends the list

  21 18 34 56   00
  |  |  +---+   +-- end
  |  |    +-- offset = 0x5634  (2 bytes, since high nibble = 2)
  |  +-- length = 0x18 = 24 clusters (1 byte, since low nibble = 1)
  +-- header 0x21
=> 24 clusters starting at LCN 0x5634
```

Two subtleties:

1. The offset is **relative** to the previous run's start and signed, so a later fragment can sit
   *before* an earlier one on disk.
2. An offset field of size zero means a **sparse** run: no clusters are allocated and the range reads
   as zeros. `$UsnJrnl:$J` is usually sparse at the front because the journal discards its old head.

### 1.7 The update sequence array (fixups)

A disk writes one sector at a time. If power fails half way through writing a 1 KiB FILE record, you
could end up with the first 512 bytes new and the second 512 bytes old — a **torn write**. NTFS
detects that with the **update sequence array**:

1. Before writing, NTFS picks a 2-byte **update sequence number** (USN — not to be confused with the
   change journal's USN).
2. For every 512-byte stride of the record, it copies the stride's last 2 bytes into the array and
   overwrites them with the USN.
3. On read, you check that every stride still ends with the USN (if one doesn't, that stride came from
   a different write: the record is torn), then put the saved original bytes back.

```
FILE record (1024 bytes), USA at 0x30, count 3
  0x30: [USN=0x0007][orig bytes of stride 0][orig bytes of stride 1]
  0x1FE: 07 00   <- must equal USN; replaced with orig stride 0
  0x3FE: 07 00   <- must equal USN; replaced with orig stride 1
count = 1 (the USN itself) + 1024 / 512 = 3
```

INDX blocks (directory index nodes) and `$LogFile` pages use the same mechanism.

**The stride is always 512 bytes.** It isn't "one per physical sector". The libyal NTFS
specification puts it plainly: "On disk the last 2 bytes for each 512 bytes block is replaced by the
fix-up placeholder value." A 4Kn volume reports 4,096 bytes per sector in its boot sector, and its
1 KiB FILE records *still* carry three USA slots. If you use the boot sector's bytes-per-sector as the
stride, you'll check the wrong bytes on every 4Kn disk. The first draft of the `$I30` walk did exactly
that (section 2.4).

Until you apply the fixup, the bytes at 0x1FE and 0x3FE are wrong. So is anything that straddles them,
such as an attribute header or a file name. That leads to a subtle trap: apply it **exactly once**.
Apply it twice and step 3 fails, because by then the stride ends in the original bytes, not the USN.

### 1.8 File references and sequence numbers

When one NTFS structure points at a FILE record — a directory entry pointing at its child, a
`$FILE_NAME` pointing at its parent, an attribute list pointing at an extension record — it uses an
8-byte **file reference**:

```
bits 0-47   MFT entry number   (6 bytes)
bits 48-63  sequence number    (2 bytes) — the sequence the target had when the reference was made
```

Why the sequence number? MFT slots get reused. Delete `report.docx` from entry 88,412 and later a
new file lands in the same slot. Any old reference to entry 88,412 now points at the wrong file. But
the slot's sequence number went up when it was recycled, so an old reference carrying sequence 3
doesn't match a record now at sequence 4. **A reference whose sequence doesn't match the record is
stale.** Get this wrong and you attach deleted files to the wrong folder, or resolve a path to a
stranger's file.

The entry number is 48 bits, but many readers (including the `MFT` NuGet library ForenSight uses)
store it in a 32-bit `uint`. A real volume never gets near 2³² records. But if you just cast, a
hostile reference with bits 32-47 set gets *silently truncated* into a different, valid-looking entry
number. The safe move is to refuse the reference, not truncate it.

### 1.9 Timestamps: `$STANDARD_INFORMATION` vs `$FILE_NAME`

A file has two sets of four timestamps (often written **MACB**: Modified, Accessed, Changed-metadata,
Born/created). Each is a Windows FILETIME: 100-nanosecond intervals since 1 January 1601 UTC.

- `$STANDARD_INFORMATION` (SI) timestamps are what Explorer shows, and a user-mode program can set
  them with `SetFileTime`. That is exactly what "timestomping" tools do.
- `$FILE_NAME` (FN) timestamps are maintained by the filesystem driver. They are generally only
  updated when the name itself changes (create, rename, move), and ordinary user-mode APIs cannot set
  them directly.

So an SI creation time *earlier* than the FN creation time — or SI times with zeroed sub-second
precision — is a classic timestomping indicator. It's a heuristic, not proof: some legitimate
operations (copying, extracting archives, some installers) produce SI/FN disagreement too.

Last-access time is special. Windows has long allowed disabling its updates for performance
(`NtfsDisableLastAccessUpdate`, visible via `fsutil behavior query disablelastaccess`), and on
modern Windows the default is "system managed". So a Windows last-access time is weak evidence at
best — and reading a file through the normal file API may or may not change it depending on that
setting. That's one reason ForenSight reads raw sectors on Windows (section 1.13).

### 1.10 Directories: B+-trees named `$I30`

A directory is a FILE record with the directory flag set, whose child list is stored as an **index**:
a B+-tree sorted by file name. All three of its index attributes carry the name **`$I30`** (the index
of attribute type 0x30, `$FILE_NAME`):

- **`$INDEX_ROOT:$I30`** (resident, always present): the root node. For a small directory it holds
  every entry and there is nothing else.
- **`$INDEX_ALLOCATION:$I30`** (non-resident, only for larger directories): a stream of fixed-size
  **INDX blocks** (usually 4,096 bytes), each one a tree node.
- **`$BITMAP:$I30`**: one bit per INDX block. A 1 means the block is part of the live tree, a 0 means
  it's free.

`$INDEX_ROOT` content starts with a 16-byte header — indexed attribute type (0x30), collation rule
(file-name order), **index block size**, clusters per block — then an **index node header**: offset
to the first entry, total size of entries, allocated size, and flags (`0x01` = this node has
children).

An INDX block starts with `"INDX"`, the USA offset and count, an LSN, the block's own VCN, and then at
offset 0x18 the same index node header.

Each **index entry** is:

| Offset | Size | Field |
|---|---|---|
| 0 | 8 | File reference of the child (48+16) |
| 8 | 2 | Entry length |
| 10 | 2 | Key length |
| 12 | 2 | Flags: `0x01` has a sub-node, `0x02` last entry in this node |
| 16 | key | A copy of the child's `$FILE_NAME` content |
| end−8 | 8 | Sub-node VCN, if flag `0x01` |

The key is a copy of the child's `$FILE_NAME`: parent reference (0), four timestamps (8-39),
allocated size (40), real size (48), flags (56), name length in characters (64), **namespace** (65),
and the UTF-16 name from offset 66.

Namespaces: 0 POSIX (case-sensitive), 1 Win32, 2 DOS (the 8.3 short name like `PROGRA~1`), 3
Win32+DOS (the long name already fits 8.3). One file can appear in a directory index **twice**, once
under its long name and once under its DOS name. Both point at the same FILE record.

```mermaid
graph TD
  R["$INDEX_ROOT (in the FILE record)<br/>entries: [kernel32.dll -> VCN 2] [ntdll.dll -> VCN 5] [END -> VCN 9]"]
  R --> B2["INDX block VCN 2<br/>advapi32.dll ... gdi32.dll"]
  R --> B5["INDX block VCN 5<br/>kernelbase.dll ... msvcrt.dll"]
  R --> B9["INDX block VCN 9<br/>ole32.dll ... zipfldr.dll"]
  F["INDX block VCN 7 — FREED ($BITMAP bit = 0)<br/>still says 'INDX', still lists old names"]
```

**Why freed INDX blocks matter.** When a directory shrinks and a node is no longer needed, NTFS clears
its bit in `$BITMAP:$I30`. It does *not* wipe the block. It keeps its `"INDX"` signature, a valid
fixup and every stale entry, until something reuses it. That's a gift to forensics: the **$I30
slack** tools (and INDXParse) recover names of deleted and moved files from those blocks. It's
also a trap for anyone *resolving live paths*. Scan every block that says `"INDX"` and you'll find
entries for files that no longer live there. The only authoritative "is this node live?" signal is
the `$BITMAP` bit. Collation order and the `"INDX"` signature don't tell you.

A correct lookup descends the tree using collation order (upper-cased via `$UpCase`) to find the
right sub-node. A linear scan of every *live* node is simpler and gives the same answer, at the cost
of reading every block. For the handful of directories on the path to a registry hive, that cost is
tiny.

### 1.11 `$ATTRIBUTE_LIST` and extension records

A FILE record is only 1 KiB. A heavily fragmented file needs a long data-run list. A file with many
hard links has many `$FILE_NAME`s. A huge directory's `$INDEX_ALLOCATION` can itself be split. When
the attributes don't fit, NTFS moves some of them into **extension records** — other FILE records
whose header "base record reference" points back at the base — and writes an **`$ATTRIBUTE_LIST`**
(type 0x20) into the base record. It lists every attribute of the file: type, name, starting VCN, and
the file reference of the record that holds it.

A single non-resident attribute can also be split into several **instances** across extension
records, each covering a VCN range (VCN 0-4,011 in one record, 4,012-9,000 in another). To rebuild
the stream you sort the fragments by starting VCN, check they're contiguous, and concatenate their
run lists.

The attribute list can itself be non-resident if it gets big. And an extension record can
(pathologically) carry its own list. A careful reader handles the common case and *refuses* the
exotic ones rather than guessing.

`$UsnJrnl:$J` is essentially always split this way; a busy machine's `C:\Windows\System32` directory
often is too. A fresh VM's System32 often is not. That one difference cost you a CI round (section 2.5).

### 1.12 Deleted files and `$UsnJrnl`

**Deleting a file** in NTFS doesn't erase anything straight away. The FILE record's in-use flag
(0x16, bit 0x01) is cleared, the file's clusters are marked free in `$Bitmap`, and its entry is
removed from the parent's `$I30` index. The record itself, with its name, parent reference,
timestamps and data runs, stays in the `$MFT` until the slot is reused. So recovering deleted files
from the `$MFT` is: walk every record, keep the ones with the in-use flag clear, rebuild their paths
from the parent references, and check whether their clusters have since been reallocated.

Rebuilding the path is where sequence numbers bite. A deleted file's `$FILE_NAME` names a parent by
entry number *and* sequence. If the parent's slot has since been recycled, the entry number now
belongs to some other directory, and following it produces a confident, wrong path.

**`$UsnJrnl`** (in `$Extend`) is the **change journal**. Its `$J` stream is a sequence of
`USN_RECORD_V2`/`V3` structures, each saying "file reference F, in parent P, named N, had reason
R at time T" — where reason is a bitmask such as `FILE_CREATE`, `DATA_EXTEND`, `RENAME_NEW_NAME`,
`FILE_DELETE`, `CLOSE`. It records files that were created and deleted within minutes, and names them.
It gives you a parent *entry number* but no path, so you need the `$MFT` (including deleted directory
records) to resolve paths. `$LogFile`, by contrast, is the metadata *transaction* log used for crash
recovery. It's much harder to parse and much shorter-lived.

### 1.13 Reading a raw volume on Windows

You can't just open `C:\Windows\System32\config\SYSTEM` while Windows is running. The kernel holds it
open and refuses to share it. Same for `$MFT`, the other live hives and active EVTX logs. There are
three ways around that:

1. **Volume Shadow Copy** — make a snapshot and read from it. That *writes* to the volume (a new
   shadow copy), so ForenSight doesn't do it.
2. **Backup semantics** — `FILE_FLAG_BACKUP_SEMANTICS` with `SeBackupPrivilege` lets you open files
   bypassing ACLs, but it still goes through the file system and still meets sharing violations for
   some files.
3. **Raw volume** — open `\\.\C:` and parse NTFS yourself. That's what ForenSight does.

Microsoft's `CreateFile` documentation sets the rules for a volume handle: the caller "must have
administrative privileges"; the disposition must be `OPEN_EXISTING`; and "When opening a volume …
the `dwShareMode` parameter must have the `FILE_SHARE_WRITE` flag" (the live OS is still writing to
it). It adds: "You should assume that all Microsoft file systems open volume handles as noncached.
The restrictions on noncached I/O for files also apply to volumes." Those restrictions are that
**both the offset and the length of every read must be multiples of the sector size.** Read 100
bytes at offset 3 and you get `ERROR_INVALID_PARAMETER`. So every raw reader needs a layer that
widens a request to sector boundaries, reads, and copies out the slice you asked for.

The pay-off is that a sector read never goes through the file system's per-file path. No file is
opened, so no file's last-access time can change. The rule "don't mutate timestamps" is *satisfied*,
not just disclosed. File locks don't apply either.

One more trap: a volume mounted as a folder (`C:\evidence-mnt`) starts with "C" but lives on a
different disk. Derive `\\.\C:` from the path's first letter and you'll read the *examiner's* disk
and report it as evidence. Ask the OS for the volume that actually holds the path instead.

### 1.14 The registry

The Windows registry is a set of **hive files**, each a tree of keys and values:

| Hive | File | What forensics wants from it |
|---|---|---|
| SYSTEM | `C:\Windows\System32\config\SYSTEM` | ShimCache, services, USB devices, BAM, mounted devices, current control set |
| SOFTWARE | `…\config\SOFTWARE` | Installed programs, machine Run keys, OS version, network profiles |
| SAM / SECURITY | `…\config\SAM`, `SECURITY` | Local accounts, policy |
| NTUSER.DAT | `C:\Users\<name>\NTUSER.DAT` | Per-user Run keys, UserAssist, RecentDocs, typed paths, ShellBags (older Windows) |
| UsrClass.dat | `C:\Users\<name>\AppData\Local\Microsoft\Windows\UsrClass.dat` | ShellBags (Windows 7+), per-user COM classes |
| Amcache.hve | `C:\Windows\AppCompat\Programs\Amcache.hve` | Program inventory with SHA-1s and paths |

A hive file is a `regf` header followed by 4 KiB `hbin` blocks. Each block is carved into **cells**:
`nk` (key), `vk` (value), `sk` (security), and subkey lists (`lf`, `lh`, `li`, `ri`). A cell's size is
stored negative while it's allocated, so deleted keys and values can sometimes be recovered from
positive-size (free) cells. Live hives also have transaction logs (`.LOG1`, `.LOG2`): the hive on
disk can be "dirty", with recent changes still only in the logs.

Each key has a **last-write time** — the only timestamp the registry keeps, and it's per *key*, not
per value.

### 1.15 Execution and activity artifacts

These answer "what ran, and who ran it?". None of them is perfect on its own:

- **Prefetch** (`C:\Windows\Prefetch\*.pf`): made by the OS when a program starts, to speed up the
  next launch. It holds the executable name, a **run count**, up to **8 last-run times** (Windows 8+),
  and the files and directories loaded in the first seconds. Windows 10+ compresses `.pf` files with
  XPRESS Huffman (signature `MAM\x04`). Prefetch may be disabled, notably on some servers and on
  SSD-optimised configurations.
- **Amcache.hve**: an inventory. Modern builds (Windows 10 1803+) keep
  `Root\InventoryApplicationFile`, with path, SHA-1 of the first 31.4 MB, publisher, and link date. It
  proves a file was *present* and inventoried, which is strongly suggestive of execution but isn't
  proof of it.
- **ShimCache / AppCompatCache** (SYSTEM hive, `…\Control\Session Manager\AppCompatCache`): a
  compatibility-check cache of executable paths with the file's *modification* time, not its run
  time. On Windows 10+ the presence of an entry is not proof of execution either. It's written at
  shutdown, so a live machine's hive may not yet show recent entries. The binary format changes by
  Windows version (XP `0xDEADBEEF`, 7 `0xBADC0FEE`, 8 `00ts`/`10ts`, 10 with a header of `0x30` or
  `0x34`).
- **UserAssist** (NTUSER, `…\Explorer\UserAssist\{GUID}\Count`): GUI launches via Explorer, with run
  count, focus count, focus time and last-run time. Value names are **ROT13**-encoded (letters rotated
  by 13) — obfuscation, not encryption.
- **BAM** (Background Activity Moderator, SYSTEM hive,
  `…\Services\bam\State\UserSettings\<SID>`): per user SID, full path of an executable and a
  last-execution FILETIME. Windows 10 1709+; retention is short.
- **ShellBags** (UsrClass.dat and NTUSER `…\Shell\BagMRU` + `Bags`): Explorer remembers view settings
  for every folder a user opened, *including folders on removable media and ones since deleted*. The
  tree of numbered BagMRU subkeys mirrors the folder hierarchy; each value is a **shell item** blob.
- **LNK files** (`…\Recent\*.lnk`): a Shell Link records the target path, the target's MAC times
  *at link time*, its size, the volume serial and type, and often the NetBIOS name and MAC address of
  the machine that made it. **Jump Lists** (`AutomaticDestinations-ms` — OLE compound files full of
  LNK streams; `CustomDestinations-ms`) keep per-application recent items.
- **EVTX** (`C:\Windows\System32\winevt\Logs\*.evtx`): event logs. A 4 KiB file header, then
  64 KiB **chunks** with their own headers and CRC32s, then records (`2A 2A 00 00` magic) containing
  **Binary XML** that refers to templates cached per chunk. Key IDs: Security 4624/4625 (logon
  success/failure), 4688 (process creation, if auditing is on), 4720 (account created), 1102 (log
  cleared); System 7045 (service installed); RDP LocalSessionManager 21/24/25.
- **Volume Shadow Copies (VSS)**: copy-on-write snapshots kept in `C:\System Volume Information`.
  Older versions of files that the attacker has since changed or deleted can live on inside them.

---

## 2. In ForenSight: the practical story

### 2.1 The foundation: a raw reader that returns null instead of lying

`WindowsRawVolumeReader` is the base the whole Windows tier stands on (Gateway #15 §6.2). Its contract
is simple and strict: every method either returns bytes it is sure of, or returns `null`. Null means
"take the disclosed standard-API fallback". It never means "skip". Every fallback writes a footprint
line so the report can say which route each piece of evidence came from.

The first time the Windows tier ran on a real host, that contract saved it from shipping broken. The
reader resolved **zero** paths from a 269k-record `$MFT`. Every locked hive fell back to a file API
that can't open locked hives, so Shimcache, Run Keys and Mounted Devices all returned nothing. From
`docs/WINDOWS-VM-PROGRESS.md` §P1 there were two bugs:

1. The `MFT` library's `GetFullParentPath` needs a directory map that its stream constructor never
   builds, so the reader now walks the parent chain itself.
2. "a `\\.\C:` handle rejects any read that is not sector-aligned (so reads are widened to sector
   bounds)". Raw fallbacks went **383 → 3**. The remaining three were
   `C:\Users\{All Users,Default User,Public}\NTUSER.DAT`, which genuinely don't exist.

A third early bug is in the `TryOpen` remarks. A volume mounted as a directory (`C:\evidence-mnt`)
spells "C", and on 15 August 2026 on the VM, deriving `\\.\C:` from it "opened a raw handle on the
EXAMINER'S boot disk and served its bytes as the evidence's". The fix asks the OS for the volume GUID
path instead.

### 2.2 Why a single path lookup cost 90 seconds

Before September 2026, looking up *any* path went like this: parse every FILE record in the `$MFT`,
build a dictionary from full path to record, then look the path up. This was correct and exhaustively
tested — but one lookup cost a full-table parse. The 27 September handoff measured it on the Windows
11 ARM VM (118 GB volume):

> osmetrics ~90 s = full $MFT index (66.5 s read at ~5 MB/s + 26.4 s parse) to open 3–4 locked hives
> … A one-file Document Text run = 66 s, 61 s of it the same index (home discovery reads NTUSER hives).

That was the tool's worst scaling property: the cost of opening four files grew with the number of
files on the disk.

### 2.3 The walk design

Windows itself doesn't parse the whole MFT to open `C:\Windows\System32\config\SOFTWARE`. It starts at
the root directory (entry 5), looks up `Windows` in the root's `$I30` index, reads that FILE record,
looks up `System32` in *its* index, and so on. Four lookups, each reading a handful of blocks. The
branch `wip/ntfs-dir-walk` (commit `980a6d4`) did the same:

```
components = ["Windows", "System32", "config", "SOFTWARE"]
dir = FILE record 5 (root), fixed up
for each component:
    candidates = every index entry named `component` in dir's $I30
                 ($INDEX_ROOT entries, then every LIVE INDX block)
    for each candidate: read its FILE record, fix it up, and accept it only if
        - its sequence number == the reference's sequence, and it is in use
        - its OWN $FILE_NAME names THIS directory as parent, with THIS name
    exactly one accepted -> descend (or return it, if it's the last component)
    zero accepted        -> clean NotFound
    anything the walk doesn't understand -> StructuralFailure -> fall back to the full index
```

There are three outcomes, and the design lives in the difference between the last two:

- **Resolved** — here's the record.
- **NotFound** — the directory parsed cleanly and the name isn't there. Most callers probe several
  optional paths (does this user have a `UsrClass.dat`?), so a miss must *not* trigger a full-index
  build, or the speed-up disappears.
- **StructuralFailure** — the walk met a shape it doesn't handle (compressed index, missing bitmap,
  torn block, ambiguous match…). The caller falls back to the full index, disclosed once per volume.
  Correctness never goes down, only speed.

Two decisions were deliberate. First, a **linear scan of live blocks** instead of a proper B+-tree
descent. The directories on these paths are small enough that the difference is noise, and a linear
scan has no collation logic to get wrong (`$UpCase` subtleties, DOS names, POSIX-namespace case
sensitivity). Second, the full index route is **kept, untouched**, as the fallback and as the ground
truth in tests.

### 2.4 The review: four ways to say something false

The code-reviewer agent (brief 4.2 in the 27 September handoff) checked the branch against the NTFS
format. Commit `26ca6b8` lists what it fixed: "freed INDX blocks are skipped via $BITMAP:$I30
(missing bitmap falls back to the full index), every candidate is checked against its $FILE_NAME
parent before it is accepted, the update-sequence fixup is shared (NtfsFixup, fixed 512-byte
stride), EZ gets unfixed bytes, a directory as the last component is a miss, and 48-bit references are
enforced." Taken one at a time:

**B1/B2 — freed INDX blocks without `$BITMAP`.** The first draft scanned every block in
`$INDEX_ALLOCATION` that started with `"INDX"`. A freed block still says `"INDX"` and still lists its
old entries. Two failure modes follow:

- **B1, a hidden live file.** A freed block ahead of the live one carries a stale entry for
  `SOFTWARE` pointing at an old slot. The draft took the first match, found the sequence didn't match,
  and reported NotFound, even though a live block further on named the real file. The hive is on disk
  and the tool says it isn't.
- **B2, a resurrected moved file.** A file moved to another folder leaves a stale entry in a freed
  block of its old directory. If the old slot hasn't been reused, the reference's sequence still
  matches and the record is still in use. The draft "found" the file at a path where it no longer
  exists.

The fix has three layers. Read `$BITMAP:$I30` and skip every block whose bit is clear. If the bitmap
is missing, don't guess — fall back. Try **every** candidate, not just the first. And accept a
candidate only if its *own* `$FILE_NAME` names this directory as its parent. That last check makes B2
impossible even if the bitmap were wrong, because a moved file's `$FILE_NAME` names its *new* parent.

**The fixup stride.** The walk's own fixup copy used `_geometry.BytesPerSector` as the stride — you
can still see it in `980a6d4` (`ApplyFixup(rec, usaOffset, usaCount, _geometry.BytesPerSector)`).
On any 4Kn volume that checks bytes 4,094-4,095 of a 1 KiB record (out of range) and fails every
record. Or, in a variant, it checks the wrong bytes and never restores the real ones.
`MftDeletedCollector` had its own copy using 512, which was correct. There were now "two independent
(and, until now, subtly different) copies". The fix extracted **one** shared `NtfsFixup.Apply` with a
constant 512, which also checks the count against the buffer length, and made both callers use it.
The test `Walk_FourKSectorGeometry_ResolvesViaWalk_NoFallback` pins it.

**EZ double fixup (M1).** After fixing up a record by hand for the sequence and flag checks, the draft
passed the *already fixed* buffer to Eric Zimmerman's `FileRecord` constructor, which applies its
**own** fixup. Applied twice, the check fails, since each stride now ends in its original bytes, not
the USN, and EZ reports `FixupOk=false`. The fix clones the raw bytes before fixing them up and hands
EZ the unfixed copy.

**48-bit references (M3).** Index entries carry 48-bit entry numbers. The reader stores `uint`. The
draft masked and cast. Now any reference with bits 32-47 set is a StructuralFailure: "refusing to
truncate it".

A smaller one, **M2**: the full index never keys a *directory* by its own path, only files, so a
last path component that's a directory is a NotFound in the walk too. Otherwise the two routes
would disagree.

Verified on the VM: "osmetrics 97 s -> 22 s, one-file Document Text 66 s -> 12 s, identical facts, no
fallback."

### 2.5 CI: the busy runner's System32

The same commit made the real-host equivalence test
(`RealHost_DirectoryWalk_ResolvesTheSameMftEntryAsTheFullIndex`) run on the GitHub Windows runners,
x64 and ARM. For `SOFTWARE`, `SYSTEM`, `explorer.exe` and the runner's own `NTUSER.DAT`, it asserts
the walk and the full index name the same MFT entry. It failed on both runners, for
`C:\Windows\System32\config\SOFTWARE`. From commit `2f76e12`:

> a busy, heavily-used runner's System32 directory spills $INDEX_ROOT/$INDEX_ALLOCATION/$BITMAP off
> the base FILE record via its own $ATTRIBUTE_LIST, which the walk refused as a StructuralFailure —
> safe (falls back), but the debug hook collapsed that into the same "null" as a genuine NotFound, so
> the test couldn't tell them apart and failed hard. A fresh VM's smaller directories never hit this
> shape, which is why it passed there.

There were two separate lessons:

1. **The test hook threw away information.** A safe fallback and a real correctness miss looked
   identical. The hook now returns the whole `DirectoryWalkResult`. The test *fails* on a real miss
   or a wrong entry, but only *reports* a StructuralFailure — unless `FORENSIGHT_REQUIRE_WALK=1` is
   set for a coverage run.
2. **The walk should handle this shape**, because it's what real, used machines look like. It now
   follows a directory's resident `$ATTRIBUTE_LIST` into extension records, with the same
   sequence-number check as `$I30` itself (a slot the list still names may have been reused). It merges
   a split `$INDEX_ALLOCATION` from several instances by starting VCN, using the same
   `MergeOrderedFragments` already written for split `$DATA`. And it reads a non-resident
   `$BITMAP:$I30` off its own runs. One more case became a StructuralFailure instead of a false
   NotFound: a *candidate* that has its own attribute list may keep its `$FILE_NAME` in an extension
   record the parent check can't see.

This is the Real-Host Verification Gate ([Chapter 12](12-testing-and-verification.md)) working at
one remove: the VM is *not* the target spec. A fresh install is the least fragmented NTFS there will
ever be.

### 2.6 The last 30 seconds: an eager `EntryIndex`

After the merge, `windows.artifacts` still had an unexplained ~30 s gap. `PageHibernationFilesCollector`
(presence and size of `pagefile.sys`, `hiberfil.sys`, `swapfile.sys`) called `raw.EntryIndex(...)` up
front, "just to check $MFT index health, before resolving any candidate". `EntryIndex` always builds
the whole index. It bypasses the walk-first route. So the last tier in the module paid a
whole-volume parse to look up 2-4 known root-level files (commit `f429ca5`). The fix added a
`TryResolveMetadata(..., out bool indexUnavailable)` overload that surfaces `ResolveRecord`'s own
signal, so the full index is built only if the walk really can't answer. Per
`docs/CROSS-OS-PARITY-CHECKLIST.md`: `windows.artifacts` 74 s → ~45 s.

The general lesson: once there are two routes to the same data, one cheap and one expensive, *every*
entry point to the expensive one is a performance bug waiting to happen. Grep the callers.

### 2.7 Deleted records and the 387 misplaced Windows Update files

`MftDeletedCollector` walks every FILE record for deleted files. On the 6 September 2026 host it
reported 387 Windows Update files inside `forensight\bin\zh-Hant`. The code comment explains why: the
parent's sequence number (the top 16 bits of the `$FILE_NAME` parent reference) "were being masked
away and thrown out". That directory slot had been recycled — by this tool's own deployment — so
deleted files whose real parent had lived in that slot resolved to a "full, confident, WRONG path".
Keeping the sequence and refusing mismatched parents fixed it.

The same collector shows the cost of reading the `$MFT` well. Per `ChunkReadBytes`' remarks, raw
sequential reads on the VM ran at "1 KiB hit 12.4 MB/s, at 64 KiB 194 MB/s, at 1 MiB 394 MB/s". The
old loop did one read per 1 KiB record. With 4 MiB chunks and a parallel parse, `deletedfiles` went
from 49 s to about 9-13 s ([Chapter 09](09-performance-engineering.md) has the full story).

### 2.8 Other real-host lessons

- **EVTX**: the first real run of `windows.eventlogs` produced **0** logon events. The Live cap of
  5,000 was being applied at *parse* time, and the parser walks chunks oldest-first, so "only the
  oldest 5,000 of Security's ~24,600 records were ever read". Reconciled afterwards against
  `Get-WinEvent`: Security 24,661 vs 24,661, System 3,087 vs 3,087. The Lab tier parsed all 213
  `.evtx` files with zero malformed record spans. The chunk layout was checked against real bytes with
  a throwaway Python decoder *before* the C# parser was written, and that caught that "every on-disk
  offset field is chunk-relative, not an absolute file offset".
- **VSS**: the shadow-copy "catalog" at
  `C:\System Volume Information\{3808876b-c176-4e48-b7ae-04046e6cc752}` is **allocated but never
  written** on a real host. Its `$DATA` measured `actualSize=65,536 init=0` — initialized size zero,
  so by NTFS's rules it reads as 65,536 zero bytes while `vssadmin list shadows` shows a live copy.
  The metadata actually lives in the **store files**, named `{store-GUID}{3808876b-…}`, one per
  shadow copy (the VM's was 570,425,344 bytes). Three plausible theories (path resolution, parser
  offsets, a sparse zero-fill bug) were each tested and disproven on the way. The project memory
  records "do not touch `TryReadFile`" on the strength of this artifact.
- **LNK**: 4 of the 6 real LNKs on the VM had no LinkInfo block at all (UNC or shell-namespace
  targets). They emitted a blank `target_status` that looked like a broken collector, and now say
  `undeterminable` with a reason.

---

## 3. In the code

### 3.1 The boot sector, with a hostile exponent

`src/ForenSight.Modules/common/NtfsBootSector.cs:66-71`

```csharp
sbyte perRecord = unchecked((sbyte)boot[0x40]);
if (perRecord < 0 && (-perRecord is < 8 or > 20))
    return null;
long recordSize = perRecord >= 0 ? perRecord * bytesPerCluster : 1L << -perRecord;
if (recordSize is < 256 or > (1 << 20))
    return null;
```

- Line 66 reinterprets the byte as signed, so `0xF6` becomes −10.
- Line 67 is the subtle one. In .NET, `1L << n` only uses the low six bits of `n` (the shift count is
  taken mod 64). A hostile exponent of 72 would become `1L << 8` = 256, which passes the range check on
  line 70. The comment above it lists real examples (`0xB8` → 256, `0xB0` → 65,536). So the exponent
  is bounded **before** the shift. The same method also rejects anything whose OEM ID isn't
  `"NTFS    "` (line 41), which before extraction wasn't checked at all — on FAT32 or exFAT the old
  code "walked garbage".

### 3.2 One fixup, 512-byte stride

`src/ForenSight.Modules/common/NtfsFixup.cs:20` and `:28-46`

```csharp
private const int UsaStride = 512;

public static bool Apply(Span<byte> buf, int usaOffset, int usaCount)
{
    var expectedUsaCount = buf.Length / UsaStride + 1;
    if (usaCount != expectedUsaCount)
        return false;
    if (usaCount < 1 || usaOffset < 0 || usaOffset + usaCount * 2 > buf.Length)
        return false;

    var usn = BinaryPrimitives.ReadUInt16LittleEndian(buf.Slice(usaOffset, 2));
    for (var s = 0; s < usaCount - 1; s++)
    {
        var sectorEnd = (s + 1) * UsaStride - 2;
        if (sectorEnd + 2 > buf.Length)
            return false;
        if (BinaryPrimitives.ReadUInt16LittleEndian(buf.Slice(sectorEnd, 2)) != usn)
            return false; // fixup mismatch -> torn buffer
        buf.Slice(usaOffset + (s + 1) * 2, 2).CopyTo(buf.Slice(sectorEnd, 2));
    }
    return true;
}
```

- The stride is a constant, never the geometry's sector size.
- The count check (1 KiB record → 3, 4 KiB INDX → 9) is new relative to both old copies. A record
  claiming 200 USA slots is structurally suspect, and refusing it is cheaper than reasoning about it.
- The loop compares, *then* restores — that's why running it twice fails.
- It takes a `Span<byte>`, so `MftDeletedCollector` can fix up records **in place inside a 4 MiB chunk
  buffer** (`MftDeletedCollector.cs:1135-1143`) with no per-record copy. The comment there notes the
  old `.ToArray()` ran "887k times on the real 908 MB host $MFT".

### 3.3 Opening the raw volume

`src/ForenSight.Modules/windows/WindowsRawVolumeReader.cs:144` onward (`TryOpen`) is a ladder of
rungs, each of which returns `null` with a footprint line: wrong OS (a runtime check, never
`#if`), not elevated (`Environment.IsPrivilegedProcess`), no resolvable volume, not NTFS. The open
itself, at line 190:

```csharp
volume = new FileStream(volumePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
```

No P/Invoke: .NET's `FileStream` already issues `CreateFileW` with share flags that work on a
volume. The class remarks (lines 34-45) explain why `FILE_FLAG_NO_BUFFERING` was *not* added — it
would force alignment on every read for no gain at record granularity — and mark it as a `ponytail:`
upgrade path "only against a measurement".

Alignment is handled one layer down, in `RunStream.ReadSectorAligned` (`:2846-2869`):

```csharp
long alignedOffset = volumeOffset - volumeOffset % _bytesPerSector;
int lead = (int)(volumeOffset - alignedOffset);
int alignedCount = checked((lead + count + _bytesPerSector - 1) / _bytesPerSector * _bytesPerSector);
...
_scratch.AsSpan(lead, usable).CopyTo(buffer.AsSpan(offset, usable));
```

Round the start down to a sector, round the length up, read into scratch, copy out the middle. The
general version for whole devices is `common/AlignedDeviceStream.cs:55-81`. It *probes* for the block
size (512…4,096) rather than assuming it (lines 39-53), because a 4Kn disk rejects 512-byte reads and
macOS `/dev/rdiskN` behaves the same way (lines 6-9).

### 3.4 The walk's choke point

`WindowsRawVolumeReader.cs:1279` — `ResolveRecord` is the single place every targeted read resolves a
path. Line 1284 short-circuits to the full index if it's already built (by this reader, or by
another module sharing the scan's `ScanMemo`), because walking again would just cost more. Otherwise
it calls `TryWalkDirectoryIndex` inside a `try` (any exception from hostile data becomes a
StructuralFailure, never a crash). Only a StructuralFailure falls back, and it's disclosed once per
volume.

### 3.5 Accepting a candidate

`WindowsRawVolumeReader.cs:1406-1439`, condensed:

```csharp
// M1: EZ's FileRecord constructor applies its OWN fixup, so it needs the UNFIXED bytes
var unfixed = (byte[])rawOriginal.Clone();
if (!TryFixupRecord(rawOriginal, out var childFixupReason))
    return Structural(childFixupReason!);
var fixedRaw = rawOriginal;

if (ReadRecordSequence(fixedRaw) != candidate.SequenceNumber || !IsRecordInUse(fixedRaw))
    continue; // stale index entry — try the next candidate
...
var namesThisChild = NameAttributes(ezRecord).Any(fi =>
    fi.ParentMftRecord is { } parent && parent.MftEntryNumber == dirEntry &&
    string.Equals(fi.FileName, name, StringComparison.OrdinalIgnoreCase));
if (!namesThisChild)
{
    if (ezRecord.Attributes.OfType<AttributeList>().Any())
        return Structural(...); // its real $FILE_NAME may be in an extension record
    continue;
}
if (accepted is not null)
    return Structural(...); // two live records claim this name: ambiguous
```

Read it as four gates. Sequence and in-use (line 1413) catch reused slots. The parent/name check
(1425) catches moved files — B2. The attribute-list escape (1436) avoids turning "can't verify" into
"not found". The ambiguity check refuses to choose between two live claimants. `continue` means "this
candidate is stale, keep looking"; `Structural` means "I don't understand this directory, use the
full index". Getting that distinction right is the whole design.

`ReadRecordSequence`, `IsRecordInUse` and `IsRecordDirectory` (`:1949-1951`) are one-liners over
offsets 0x10 and 0x16 — the header table in section 1.4.

### 3.6 `$BITMAP` is the only truth

`WindowsRawVolumeReader.cs:1776-1796` and `:1812-1819`:

```csharp
// B1/B2: NTFS reuses a freed INDX block lazily, and the freed block keeps both its "INDX"
// signature and its stale entries until overwritten. $BITMAP:$I30 is the ONLY authoritative
// "is this block still live" signal ...
if (bitmapContent is null)
{
    structuralReason = "$INDEX_ALLOCATION is present but $BITMAP:$I30 is missing — cannot tell a live INDX block from a freed one";
    return candidates;
}
...
for (long offset = 0; offset + indexBlockSize <= stream.Length; offset += indexBlockSize)
{
    var blockIndex = offset / indexBlockSize;
    var byteIndex = (int)(blockIndex / 8);
    var bitIndex = (int)(blockIndex % 8);
    if (byteIndex >= bitmapContent.Length || (bitmapContent[byteIndex] & (1 << bitIndex)) == 0)
        continue; // $BITMAP says this block is FREE — skip it, stale entries and all (B1/B2)
```

Block *n*'s bit is bit `n % 8` of byte `n / 8`, least-significant first. A block beyond the bitmap
counts as free. Then each live block gets its own fixup via the shared `NtfsFixup.Apply` (`:1841-1848`);
a failure there is torn data, so it's a StructuralFailure, not a silent skip.

### 3.7 Following the directory's attribute list

`WindowsRawVolumeReader.cs:1642-1694` (in `TryFindChildInDirectory`) is the CI fix. For every list
entry of type 0x90/0xA0/0xB0 named `$I30`, it reads the extension record, fixes it up, and checks its
sequence against the list's reference (line 1674) — "a slot the list still points at may since have
been reused for something unrelated". It refuses a nested list rather than recursing. The collected
`$INDEX_ALLOCATION` instances are then sorted by starting VCN and merged; a gap in the VCN range is a
StructuralFailure.

### 3.8 Index entries and 48-bit references

`WindowsRawVolumeReader.cs:1878` (`CollectIndexEntries`), core at `:1906-1912`:

```csharp
if ((fileRef & 0xFFFF_0000_0000UL) != 0)
{
    structuralReason = "an INDEX_ENTRY's file reference sets bits above the " +
        "32-bit entry number this reader represents — refusing to truncate it";
    return false;
}
candidates.Add(((uint)(fileRef & 0x0000_FFFF_FFFF_FFFFUL), (ushort)(fileRef >> 48)));
```

`0xFFFF_0000_0000` masks bits 32-47 — the part of the 48-bit entry number a `uint` can't hold. The
low 48 bits are the entry and the top 16 the sequence. Earlier in the loop, entry flag `0x0002`
(last entry) is skipped because it carries no key, and the name is read from key offset 64 (length)
and 66 (UTF-16 name). Matching is case-insensitive against every namespace, which is why
`Walk_MatchesDos8Dot3Name` passes.

### 3.9 Parent sequence in the deleted-record walk

`src/ForenSight.Modules/crossplatform/MftDeletedCollector.cs:1205-1213`:

```csharp
long rawParentRef = BinaryPrimitives.ReadInt64LittleEndian(fn);
long parentRef = rawParentRef & 0x0000_FFFF_FFFF_FFFF; // low 48 bits: the record number
// The TOP 16 bits are the parent's sequence number at the time this name was written. ...
// measured on the 2026-09-06 host, 387 Windows Update files were reported inside
// 'forensight\bin\zh-Hant' because that directory record had been recycled ...
ushort parentSeq = (ushort)((rawParentRef >> 48) & 0xFFFF);
```

Same structure as 3.8, other direction: a child naming its parent. Lines 1220-1227 prefer the richest
namespace (POSIX 0, Win32 1, Win32+DOS 3, DOS 2 last), so the report shows `Program Files`, not
`PROGRA~1`.

### 3.10 The eager index trigger, removed

`src/ForenSight.Modules/windows/PageHibernationFilesCollector.cs:286`:

```csharp
metadata = raw.TryResolveMetadata(moduleId, context, candidate.AbsolutePath, out var indexUnavailable);
```

Compare `WindowsRawVolumeReader.cs:2104-2108`: `EntryIndex` calls `PathIndex`, which always builds.
Resolving through `TryResolveMetadata` goes walk-first. The "is the index broken?" question is now
answered only when a lookup actually needed the index.

### 3.11 The tests that pin it

`tests/ForenSight.Tests/Functional/WindowsRawVolumeReaderDirectoryWalkTests.cs` builds synthetic NTFS
volumes in memory (FILE records, INDX blocks, bitmaps, attribute lists) and asserts both the answer
and `DebugFullIndexBuilt`, meaning *which route* was taken:

- `:549` `Walk_FreedBlockStaleEntryAheadOfLiveBlock_ResolvesTheLiveRecord` — B1: freed block 0 with a
  stale `SOFTWARE` (sequence 99), live block 1 with the real one; bitmap `(false, true)`.
- `:582` `Walk_FreedBlockStaleEntryForMovedFile_ReturnsCleanMiss` — B2: must return null *without*
  building the full index.
- `:708` `Walk_FourKSectorGeometry_ResolvesViaWalk_NoFallback` — the stride bug.
- `:727` `Walk_MissingBitmap_FallsBackToFullIndex_WithDisclosure`.
- `:757`, `:791`, `:841` — attribute list, split allocation, non-resident bitmap.
- `:880` `RealHost_DirectoryWalk_ResolvesTheSameMftEntryAsTheFullIndex` — on Windows it opens the
  real `C:` and compares the two routes. It asserts it wasn't *skipped* on CI
  (`GITHUB_ACTIONS == "true"`), because a skipped check on CI is a check that never ran. The
  `FORENSIGHT_REQUIRE_WALK` switch is at line 951.

### 3.12 Execution artifacts, briefly

- `windows/UserAssistCollector.cs:141` — `Rot13`: letters only; digits and backslashes pass through.
  The payload must be exactly 72 bytes (Win7+) or the entry fails closed.
- `windows/ShimcacheParser.cs:46` — `HeaderWindows10_1809Plus = 0x34`. Only the two Windows 10 header
  variants are parsed; XP's `0xDEADBEEF`, 7's `0xBADC0FEE` and 8.x's `00ts`/`10ts` return null
  ("FAIL CLOSED") rather than guess.
- `windows/AmcacheShimcacheCollector.cs:41` — modern `Root\InventoryApplicationFile`, with the legacy
  `Root\File` as a disclosed fallback.
- `windows/BamCollector.cs:32` — `{controlSet}\Services\{service}\State\UserSettings`.
- `windows/PrefetchCollector.cs` — parsing delegated to Eric Zimmerman's `Prefetch` package, bytes
  read through the raw route.
- `windows/UsnJrnlCollector.cs:9-26` — hand-rolled `USN_RECORD_V2/V3` (Microsoft-documented fixed
  layouts). `$UsnJrnl:$J` is "ALWAYS split across $ATTRIBUTE_LIST extension records and commonly
  SPARSE", so the raw route follows the list and zero-fills sparse holes.
- `windows/WindowsHiveAccess.cs:81-89` — the only place a `RegistryHive` is constructed, so that
  write-capable APIs (`ProcessTransactionLogs`, export) are provably never called. The consequence is a
  real ceiling: **transaction logs are not replayed**, so changes still sitting only in a live hive's
  `.LOG1/.LOG2` aren't seen.

---

## 4. Terms

| Term | Plain-English meaning | Where it shows up in ForenSight |
|---|---|---|
| Sector | Smallest unit a disk reads or writes (512 or 4,096 bytes) | `NtfsBootSector.BytesPerSector`; alignment in `RunStream` |
| 4Kn / 512e | Drives with native 4 KiB sectors / 4 KiB drives emulating 512 | The fixup-stride bug; `AlignedDeviceStream` probing |
| Cluster | NTFS allocation unit, a whole number of sectors | `BytesPerCluster` |
| LCN / VCN | Cluster number on the volume / within one file | Data runs, `MergeOrderedFragments` |
| `$MFT` | Table with one FILE record per file, including itself | `OpenMftStream`, `MftDeletedCollector` |
| FILE record | 1 KiB entry in the `$MFT` describing one file | `ReadRawFileRecord` |
| Attribute | Typed piece of a FILE record (name, times, data, index) | `ScanI30Attributes` |
| Resident / non-resident | Stored inside the FILE record / stored in clusters elsewhere | `ReadData`, `ScanI30Attributes` |
| Data run | "N clusters starting at LCN L", packed | `DecodeDataRuns`, `AccumulateRuns` |
| Sparse run | A run with no clusters that reads as zeros | `$UsnJrnl:$J` handling |
| Initialized size | Bytes past this read as zero regardless of disk | VSS catalog "empty" finding |
| Update sequence array (fixup) | Torn-write check: last 2 bytes of each 512 bytes | `NtfsFixup.Apply` |
| File reference | 48-bit MFT entry + 16-bit sequence number | `CollectIndexEntries`, `ReadFileName` |
| Sequence number | Counter bumped when an MFT slot is recycled | Stale-candidate and parent checks |
| `$STANDARD_INFORMATION` | User-settable timestamps and attributes | MACB fields, page/hibernation facts |
| `$FILE_NAME` | Name + parent reference + driver-maintained timestamps | Path rebuilding, parent verification |
| MACB | Modified, Accessed, Changed (metadata), Born | Timeline columns |
| Timestomping | Faking SI timestamps with `SetFileTime` | SI vs FN comparison |
| `$I30` | Name of a directory's three index attributes | The directory walk |
| `$INDEX_ROOT` / `$INDEX_ALLOCATION` | Root node inside the record / other nodes in INDX blocks | `TryFindChildInDirectory` |
| INDX block | One B+-tree node, usually 4 KiB, with its own fixup | Block loop in the walk |
| `$BITMAP:$I30` | One bit per INDX block: live or free | B1/B2 fix |
| $I30 slack | Stale entries left in freed INDX blocks | Why the bitmap check exists |
| Namespace (POSIX/Win32/DOS) | Which naming rules a `$FILE_NAME` follows | Case-insensitive match; DOS-name test |
| `$ATTRIBUTE_LIST` | Index of a file's attributes across extension records | CI fix; `$UsnJrnl` reads |
| Extension record | Extra FILE record holding overflow attributes | `ResolveExtensionRecord` |
| `$UsnJrnl:$J` | Change journal of create/delete/rename events | `UsnJrnlCollector` |
| `$LogFile` | Metadata transaction log for crash recovery | Not parsed |
| Raw volume handle | `\\.\C:` opened as a device, bypassing the file API | `WindowsRawVolumeReader.TryOpen` |
| DASD | Direct access storage device — Microsoft's name for that handle | CreateFile docs |
| Hive | One registry file (SYSTEM, SOFTWARE, NTUSER.DAT…) | `WindowsHiveAccess.TryOpenHive` |
| Cell (nk/vk) | Registry record for a key / a value | Parsed by EZ `Registry` |
| Transaction log (.LOG1/.LOG2) | Pending hive changes not yet written back | Not replayed (ceiling) |
| Prefetch | Per-executable launch cache with run count and times | `PrefetchCollector` |
| Amcache | Program inventory hive with SHA-1s | `AmcacheShimcacheCollector` |
| ShimCache | Compatibility cache of exe paths + mtimes | `ShimcacheParser` |
| UserAssist | ROT13 Explorer launch counters per user | `UserAssistCollector` |
| BAM | Per-SID last-execution times | `BamCollector` |
| ShellBags | Explorer's per-folder view memory | `ShellBagsCollector` |
| LNK / Jump List | Shortcut with target metadata / per-app recent list | `LnkJumpListCollector` |
| EVTX / BinXML | Event log file format / its binary XML encoding | `EvtxParser` |
| VSS store file | Where a shadow copy's data and metadata really live | `VssEnumerationCollector` |

---

## 5. What we could have done differently

**Build the full index once and share it (what we had).** Simple, and once the index is built, every
lookup is free. KAPE and most EZ-tool pipelines effectively do this: they *copy* `$MFT` and the
target files off the volume (KAPE's raw copy mode), then parse offline. On a lab workstation with
a fast disk that's fine. On-scene, "time to first answer" is what matters, and 90 s to open four
hives failed that. It's still the right fallback.

**Descend the B+-tree properly.** A real descent reads one block per tree level instead of every live
block. You'd need `$UpCase`-based collation (the volume's own upper-case table, not .NET's), and to
think through POSIX-namespace names that only differ in case. For the directories on the path to a
hive it would save milliseconds. Next time: stay linear, and measure first if a hot path ever walks a
100,000-entry directory.

**Use Windows itself: `FSCTL_GET_NTFS_FILE_RECORD` / open-by-file-ID.** Ask NTFS for a record by
number, or ask the file system for the path→ID mapping. That's fast and correct — but it goes back
through the file system driver, which is exactly what the raw reader avoids (locks, and last-access
semantics). It also only works on the live, mounted volume, not on an image. Velociraptor's NTFS
accessor makes the same choice to parse raw. Keeping one parser that works on live volumes *and*
images is worth the effort.

**Use a mature library end to end.** The walk hand-parses `$INDEX_ROOT` because the `MFT` library's
index-entry decode "discards each entry's OWN file reference … and keeps only the $FILE_NAME key's
PARENT reference" — right for timelines, useless for lookups. The Sleuth Kit (via bindings) or
libfsntfs would give a tested lookup, at the cost of a native dependency in a NativeAOT
single-file binary. The hybrid that shipped (library for generic attribute and run parsing,
hand-rolled only where the library's model is wrong) is a sensible middle. Its cost is that
there are now two parsers that must agree. That's why the real-host equivalence test exists.

**Replay hive transaction logs into a memory copy.** EZ's `Registry` can apply `.LOG1/.LOG2`. It was
walled off because the API is write-capable. The better option is to replay into a *private in-memory
copy*, which is still read-only toward the target. That's a known gap worth closing; Magnet OUTRIDER
and KAPE+RECmd both surface dirty-hive state.

**Magnet OUTRIDER** is closed-source, so we can't say how it resolves paths. Its published focus
is minutes-scale triage of execution evidence, which is the budget that made 90 s unacceptable.

---

## 6. Common mistakes & how we caught them

| Mistake | How it surfaced | Fix |
|---|---|---|
| Reader resolved **0** paths from a 269k-record `$MFT` | First Windows real-host run; every locked hive empty | Walk parent chain directly; sector-align reads (383 → 3 fallbacks) |
| Unaligned read on `\\.\C:` | `ERROR_INVALID_PARAMETER`; a real-host carve died on its first unaligned read, at offset `0x88800c` (`AlignedDeviceStream` remarks) | `ReadSectorAligned`, `AlignedDeviceStream` |
| Volume derived from drive letter of a mounted folder | VM, 15 Aug 2026: read the examiner's disk as evidence | Ask the OS for the volume GUID path |
| Scanning freed INDX blocks (B1/B2) | Code review of `wip/ntfs-dir-walk` | `$BITMAP` gate, try every candidate, verify `$FILE_NAME` parent |
| Fixup stride = bytes per sector | Code review | Shared `NtfsFixup`, stride 512, 4Kn test |
| Fixing up twice before handing bytes to EZ | Code review (M1) | Pass a clone of the unfixed bytes |
| Truncating 48-bit references into `uint` | Code review (M3) | Refuse, don't truncate |
| Test hook collapsed "fell back" and "not found" into `null` | CI failure on x64 + ARM runners | Return the full outcome; separate assertions |
| Fresh VM hid `$ATTRIBUTE_LIST` directories | CI runners' busy System32 | Follow resident attribute lists |
| Eager `EntryIndex` forced the full parse | Unexplained 30 s gap in `windows.artifacts` | Walk-first overload, per candidate |
| Parent sequence masked away | 387 Windows Update files placed in `forensight\bin\zh-Hant` | Keep and check parent sequence |
| Live cap applied at parse time, oldest-first | 0 logon events on real Security.evtx | Separate raw backstop from post-filter cap |
| VSS catalog assumed to hold metadata | 3 real-host rounds, zero facts | Read the store files; don't touch `TryReadFile` |

The pattern: synthetic tests build exactly the shape you imagined, so they can't find the shape you
didn't. Every row above except the review findings was caught by running on a real host.

---

## 7. Self-check

1. What is at offset 0x03 of an NTFS boot sector, and why check it?
<details><summary>Answer</summary>The OEM ID <code>"NTFS    "</code>. Without it, a FAT32/exFAT/ReFS volume's unrelated bytes get read as an MFT location and parsed as garbage.</details>

2. The byte at 0x40 is `0xF6`. How big is a FILE record?
<details><summary>Answer</summary>0xF6 is −10 as a signed byte, so 2¹⁰ = 1,024 bytes.</details>

3. Which MFT entry is the root directory?
<details><summary>Answer</summary>Entry 5.</details>

4. What is the difference between a resident and a non-resident attribute?
<details><summary>Answer</summary>Resident content is stored inside the FILE record right after the attribute header. Non-resident content is stored in clusters elsewhere, described by data runs.</details>

5. Decode the data run `31 20 00 10 02 00`.
<details><summary>Answer</summary>Header 0x31: 1-byte length, 3-byte offset. Length 0x20 = 32 clusters. Offset bytes <code>00 10 02</code> little-endian = 0x021000. So 32 clusters at LCN 0x21000; then <code>00</code> ends the list.</details>

6. How many USA entries does a 4,096-byte INDX block have, and why doesn't it depend on the sector size?
<details><summary>Answer</summary>1 + 4096/512 = 9. The stride is fixed at 512 bytes by the on-disk format, whatever the device's sector size.</details>

7. Why does applying the fixup twice fail?
<details><summary>Answer</summary>The first pass replaces each stride's last two bytes (the USN) with the saved originals. The second pass then finds those original bytes, not the USN, and reports a torn record.</details>

8. What two parts make up a file reference, and what does the second protect against?
<details><summary>Answer</summary>A 48-bit MFT entry number and a 16-bit sequence number. The sequence catches references to a slot that has since been reused for a different file.</details>

9. Why can't you trust an INDX block just because it starts with "INDX" and its fixup is valid?
<details><summary>Answer</summary>Freed blocks keep their signature, fixup and stale entries until reused. Only <code>$BITMAP:$I30</code> says whether a block is part of the live tree.</details>

10. Describe B1 and B2 in one sentence each.
<details><summary>Answer</summary>B1: a stale entry in a freed block ahead of the live one made the walk stop and report a present file as missing. B2: a stale entry for a moved file whose slot wasn't reused made the walk "find" the file at its old path.</details>

11. Even with a correct bitmap, why check the candidate's own `$FILE_NAME` parent?
<details><summary>Answer</summary>It's an independent check against the authoritative record: a moved or renamed file's <code>$FILE_NAME</code> names its current parent and name. It still holds even if the bitmap is wrong or missing.</details>

12. Why did the walk pass on the VM but fail on CI runners?
<details><summary>Answer</summary>The runners' heavily-used System32 had split its <code>$I30</code> attributes into extension records via an <code>$ATTRIBUTE_LIST</code>. The fresh VM's hadn't. The walk safely fell back, but the test hook couldn't tell a fallback from a miss.</details>

13. What's the difference between the walk's `NotFound` and `StructuralFailure`, and why does it matter for speed?
<details><summary>Answer</summary>NotFound means the directory parsed cleanly and the name isn't there, so no full index is needed. StructuralFailure means the walk doesn't understand the shape, so it falls back. Treating every miss as a failure would force the full parse on every optional probe and erase the speed-up.</details>

14. Why is an Amcache or ShimCache entry not proof of execution on Windows 10?
<details><summary>Answer</summary>Both can record executables that were only present or examined (inventoried, compatibility-checked), not run. ShimCache also stores the file's modification time, not a run time. Corroborate with Prefetch, BAM, UserAssist or event 4688.</details>

15. The VSS catalog read back as all zeros although a shadow copy existed. Why?
<details><summary>Answer</summary>Its <code>$DATA</code> had an initialized size of 0. NTFS defines bytes beyond the initialized size as zero, so the file genuinely reads as zeros. The shadow-copy metadata is in the per-copy store files.</details>

---

## 8. Hands-on exercises

Read-only, on your own VM or a disk image you made — never on evidence.

1. **Read a boot sector.** On the Windows VM, in an elevated PowerShell, read the first 512 bytes of
   `\\.\C:` (e.g. `[IO.File]::OpenRead('\\.\C:')` and read 512 bytes into a buffer), or open the
   volume in HxD read-only. Decode bytes/sector, sectors/cluster, `$MFT` LCN and the record size by
   hand. Check them against `fsutil fsinfo ntfsinfo C:`.
2. **Decode one FILE record.** With `fsutil file queryfileid C:\Windows\explorer.exe`, get its file
   ID. The low 48 bits are the entry number. Multiply by 1,024, add the `$MFT` offset (assume the
   start of the MFT is contiguous), read 1,024 bytes, apply the fixup by hand, and find the flags,
   sequence and every attribute type.
3. **Watch B2 happen.** Make a directory with ~300 files (enough to need `$INDEX_ALLOCATION`), move
   half of them elsewhere, then run an INDX slack parser (e.g. INDXParse) on the old directory. Find
   entries that are still there but whose `$BITMAP` bit is 0.
4. **Run the equivalence test yourself.** On the elevated VM:
   `FORENSIGHT_REQUIRE_WALK=1 dotnet test tests/ForenSight.Tests --filter RealHost_DirectoryWalk`.
   Then fragment System32-like state (many files in one folder) on a scratch NTFS VHDX and see if
   you can trigger an `$ATTRIBUTE_LIST` on a directory.
5. **Timestomp a file and catch it.** On the VM, set a file's creation time back with PowerShell
   (`(Get-Item x).CreationTime = '2001-01-01'`), then compare SI and FN creation times with MFTECmd.
6. **Registry by hand.** Export a ROT13 UserAssist value name with `reg query` and decode it
   yourself; then compare with the `name_rot13_decoded` field in a ForenSight report.

---

## 9. Further reading

- [libyal — NTFS format specification (libfsntfs docs)](https://github.com/libyal/libfsntfs/blob/main/documentation/New%20Technologies%20File%20System%20(NTFS).asciidoc) — the most complete public description of the on-disk format, including the 512-byte fixup rule and file references.
- Brian Carrier, *File System Forensic Analysis* (Addison-Wesley, 2005), chapters 11-13 — the classic treatment of NTFS concepts, data structures and analysis; still the best explanation of why sequence numbers matter.
- [Microsoft — CreateFileW, "Physical Disks and Volumes"](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilew) — the official rules for `\\.\C:`: admin rights, `FILE_SHARE_WRITE`, noncached alignment.
- [Microsoft — Master File Table](https://learn.microsoft.com/en-us/windows/win32/fileio/master-file-table) — short official overview of the MFT and small files stored in it.
- [Microsoft — USN_RECORD_V2 structure](https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ns-winioctl-usn_record_v2) — the change-journal record layout `UsnJrnlCollector` implements.
- [Microsoft — fsutil behavior](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/fsutil-behavior) — `disablelastaccess` and why Windows last-access times are unreliable.
- [The Sleuth Kit — NTFS implementation notes and `istat`/`fls`](https://www.sleuthkit.org/sleuthkit/docs.php) — reference open-source NTFS parser worth comparing any hand-rolled one against.
- [Eric Zimmerman's tools](https://ericzimmerman.github.io/) — MFTECmd, RECmd, PECmd, LECmd, JLECmd, EvtxECmd; ForenSight uses his `MFT`, `Registry` and `Prefetch` libraries.
- [libyal — Windows Prefetch format](https://github.com/libyal/libscca/blob/main/documentation/Windows%20Prefetch%20File%20(PF)%20format.asciidoc) and [EVTX format](https://github.com/libyal/libevtx/blob/main/documentation/Windows%20XML%20Event%20Log%20(EVTX).asciidoc) — byte-level references for two artifacts in this chapter.
- [SANS — Windows Forensic Analysis poster](https://www.sans.org/posters/windows-forensic-analysis/) — one-page map of which artifact answers which question (execution, file opening, USB, account usage).
- [Velociraptor — NTFS accessor](https://docs.velociraptor.app/docs/forensic/ntfs/) — how another live-response tool parses raw NTFS to read locked files, with its own trade-offs.
