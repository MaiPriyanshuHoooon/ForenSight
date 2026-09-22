# Priority build list — what a tier-one triage tool must have and we don't

Created 2026-08-16. Scope: **only** the features that are table stakes for an OUTRIDER/KAPE/
Velociraptor-class tool. Depth, polish and nice-to-haves stay in `WHATS-LEFT.md`; this file is the
short list we work through first.

Each row says whether it needs a **Gateway Review** before code (Planning.md §0.1). "Amend #15" means
the gateway is already approved and this artifact is a new sub-collector inside its remit; "NEW
gateway" means it needs its own review and stop-phrase.

---

## Cross-cutting — blocks all three OSes

| # | What | Why it is table stakes | Gate |
|---|---|---|---|
| ~~X1~~ | ✅ **DONE 2026-08-19 — NSRL known-good at scale** (`#4-1`, CAPABILITY-GAPS P1) | Known-good suppression is *how* triage gets fast — it turns 500 GB into a reviewable set on-scene. RDS Modern Minimal is **72.8M SHA-256**; `HashsetLoader` caps at 5M / 256 MB in memory, **14× over**. FTK KFF, X-Ways, Autopsy and EnCase all consume NSRL and none load it into RAM. Also blocks §17 "ship the databases" from ever completing. | none (mmap store + RDSv3 extractor) |
| X2 | ⚠️ **DISCLOSED 2026-08-19 (behaviour unchanged) — `--target` still reports the examiner's machine** (`core-1`, `#7-2`) | Point at seized media and Live/IoC still lists **your** processes and network, and Lab Mode prints **your** RAM size. That is wrong evidence in a report that names a case number. | none |

---

## Windows — the field OS, and the weakest surface

| # | What | Why it is table stakes | Gate |
|---|---|---|---|
| ~~W1~~ | ✅ **DONE 2026-08-21 — EVTX, Gateway #20, Option C (hand-rolled parser)** (`#15-4`) | Logons/failed-logons (4624/4625/4634/4647/4648/4672/4776), account changes, service installs (7045/7034/7036/4697), RDP sessions, PowerShell execution (4103/4104), device events, log tampering (1102/104), task events — Live tier (8 curated channels) + Lab tier (all 213 channels present, every record). No ServiceStack-encumbered EvtxECmd, no child process, no live `wevtapi` call — a hand-rolled bounded EVTX/BinXML parser fed by the existing raw-volume reader (Security.evtx is refused by the standard file API while the Event Log service holds it open — measured on the VM). Real-host verified: 213/213 channels parsed with 0 malformed record spans; per-channel counts reconcile EXACTLY against `Get-WinEvent` on 5 of 6 checked channels, the 6th off by 2 from live log growth during the scan-then-query gap. A real bug was found and fixed by this verification (Live's disclosed cap was wired into the RAW parse instead of the post-filter selection, silently zeroing `Logon Events` on a channel dominated by non-curated noise in its oldest chunks) — see `docs/gateways/windows-event-logs.md` §7. | none — built |
| ~~W2~~ | ✅ **DONE 2026-08-21 — `$UsnJrnl` returns records** (`usn-1`) | **126,425 records on the VM, up from 0** — including **16,996 deletions WITH filenames**, 7,174 renames, 59,727 creates. Three independent defects, each alone sufficient to guarantee empty: (1) `$Extend\$UsnJrnl` always uses an `$ATTRIBUTE_LIST`, which the raw reader refused outright, and the standard API cannot substitute (Windows denies `:$J` while mounted — confirmed `UnauthorizedAccessException`); (2) `:$J` is sparse, which was refused, and a sparse run's zero delta was accumulated as a real LCN — a leading sparse run would have served **boot-sector bytes as journal content**; (3) a record's byte offset IS its USN, so the journal grows at the end and the wrapped front is a hole — reading the first 1 GB read 1 GB of zeros (on this volume the hole is 1.927 GB of a 1.94 GB stream). Following the attribute list was **not enough**: the EZ MFT library decodes `AttributeInformations` to an EMPTY list even for a real 136-byte RESIDENT one, so the list content is now hand-parsed off the raw FILE record. Reconciles exactly against `fsutil usn queryjournal`: the sparse-hole skip lands on byte `0x72e90000`, which IS the volume's `First Usn`. | none — built |
| ~~W3~~ | ✅ **DONE 2026-08-21 — ShellBags + UserAssist + BAM/DAM** | Real-host reconciled: ShellBags **33 = 33** BagMRU entries with **22/22 MFT references matching `fsutil file queryfileid`** (the 4 uncheckable ones are folders that no longer exist — the artifact's whole point), BAM/DAM **45 = 45** across 5 SIDs, UserAssist **29 = 29**. Running it found four defects a green suite could not see: BEEF0004 field offsets 12 bytes short (long names lost, **26 facts carrying plausible-but-WRONG MFT numbers**), shell item type `0x74` undecoded (it roots 6 of this host's bags, poisoning every child path), the `0x00` users-property-view signature compared in the wrong byte order, and a doubled path separator. Original rationale: `grep` found **none of the three** in source. ShellBags = every folder the user opened, including on USB devices that are no longer attached — often the only proof a removed device was browsed. UserAssist = GUI program execution counts and last-run times. BAM/DAM = last-run per user SID. All three are registry reads through the raw hive access that already works, so this is the cheapest high-value trio on Windows. | none — built |
| W4 | **SRUM (`SRUDB.dat`)** | Per-application **bytes sent/received** and per-user application runtime, retained 30–60 days. It is how you answer "did data leave this machine, and through which app" without a network capture. KAPE and OUTRIDER both collect it. Not referenced anywhere in source. | amend #15 |
| W5 | **A RAM acquirer that can actually load** (`#7-15`) | Not a testing gap — **Windows full RAM capture is impossible as shipped**. WinPmem's driver is on Microsoft's vulnerable-driver blocklist, on by default in Win11: `could not start service: This driver has been blocked from loading`. Not HVCI; VBS is off on the test VM. Needs a non-blocklisted acquirer selected. Related: `#7-1`, the driver service is never removed after a failed capture, so `winpmem` stays registered on the seized machine. | **NEW gateway** (§8 is high-risk) |
| W6 | ✅ **Gateway amendment APPROVED 2026-09-07 — Volume Shadow Copies** | No references in source. VSS is how you reach *prior versions* of the hives, `$MFT` and user files — often the only place a deleted artifact still exists. KAPE treats `--vss` as standard. Option B (catalog enumeration only, hand-rolled parser off the raw volume reader, Lab-tier, no child process, no `NtfsCollectionScope` change) approved with a build plan; content recovery (mount-and-collect) explicitly deferred to a future round. | [`filesystem-system-artifacts-vss-amendment.md`](./gateways/filesystem-system-artifacts-vss-amendment.md) — build not yet started |
| W8 | ✅ **Gateway amendment APPROVED 2026-09-07 — `pagefile.sys` / `hiberfil.sys` / `swapfile.sys`** | **No references anywhere in source** — not collected, not carved, not even listed. The pagefile holds fragments of everything that was ever in RAM (chat text, decrypted document contents, keys, URLs) and `hiberfil.sys` is a compressed FULL memory image written to disk — on a machine where live RAM capture is blocked (W5, WinPmem is on Microsoft's vulnerable-driver blocklist) it is often the ONLY memory evidence obtainable. Both are locked while Windows runs, so they need the raw-volume reader that already exists. Option B approved with a build plan: Live-tier metadata fact for all three files (existence/size/MACB, no content read), Lab-tier opt-in raw export to `--output` (still Xpress-Huffman-compressed for `hiberfil.sys` — in-process decompression explicitly deferred). Kept as its own document from W6: `System Volume Information` (step 18 of the noise pass) is untouched by either amendment — see the VSS doc §4 Q2 for why there is no collision. | [`filesystem-system-artifacts-page-hibernation-amendment.md`](./gateways/filesystem-system-artifacts-page-hibernation-amendment.md) §8 — **BUILT, tests green** (`PageHibernationFilesCollector` Live + `PageHibernationExportCollector` Lab/opt-in, `WindowsRawVolumeReader.OpenFileStream`/`TryResolveMetadata`); real-host verification (§8.4) still pending |
| W7 | **Process command line + owning user** (`#6-1`) | `cmdline` and `user` are **null on every process** today (a disclosed v1 ceiling). A process list without the command line barely narrows anything — it is the difference between "powershell.exe is running" and seeing what it was told to do. | none |

---

## macOS — good coverage with two holes and one live correctness bug

Already built and real-host verified: `knowledgeC.db` app usage, `QuarantineEventsV2` download
provenance, TCC, persistence, shell history, install log, Safari, recent items.

| # | What | Why it is table stakes | Gate |
|---|---|---|---|
| M1 | **FSEvents parser — actively broken** (`#15-1`, CAPABILITY-GAPS P0.1) | **174 log files read → 0 facts** on a real host. `FsEventsParser` accepts only the `1SLD`/`2SLD` page magics and every real file on a modern Mac uses something else. FSEvents is macOS's own log of deletions **with paths, needing no snapshot** — on a Mac with no local snapshots (the common case) it is the best answer to "what did the suspect delete". Currently marked *paused*. Identify the real page format first; do not guess it. | already #15 |
| M2 | **Unified Logs (`.tracev3`)** | The macOS equivalent of EVTX and the largest missing macOS source. Deliberately deferred: chunked, LZ4-compressed and requiring the `uuidtext`/`dsc` catalogue to resolve format strings. Real work, but a tier-1 tool sees system events on macOS. | **NEW gateway** |
| ~~M3~~ | ✅ **DONE 2026-08-23 — Spotlight store, Gateway #22** | Real-host verified elevated: **100,004 records with a clean file name**, and `kMDItemWhereFroms` recovering genuine download provenance (`Polyverse-Wider-V2.0.0.dmg` ← polyversemusic.com, `mern-crud-basic.zip` ← chatgpt.com). Format derived from real bytes, which corrected the literature: the `bv41` frame is **LZ4, not the LZVN** every published writeup claims — taking that on trust would have shipped a parser decoding nothing while looking like an empty index. Running it found two defects a green suite could not: a prefix field consumed as a fixed 1 byte is a **varint** (it reads as a single `0x00` on the per-user store, so one store "verified" it while the real volume store desynced every property after it — 95 filenames out of 38,127, a 394× miss), and a `Directory.Exists` reporting a permission denial as "not present". ⚠️ ~~**Two capabilities are NOT delivered:** full paths and deletion detection. Gateway §4's parent-chain premise is disproven on real data — **not one of 100,006 parent ids matched any parsed record's item id** — so no path is asserted and liveness resolves for no record.~~ **BOTH DELIVERED 2026-09-13.** That "disproven premise" was a THIRD defect of the same kind as the two above it: the record prefix holds **four** varints, not three, so the field being compared as `parent_id` was not `parent_id`. Ground-truthed against a purpose-built 300 MB APFS image with known paths — **125 of 125 chains resolved, none to a nonexistent path** — and liveness resolves with them. Note the methodological point: the wrong conclusion had been measured twice on two real hosts and agreed both times, because both reads were of the same mis-parsed bytes; only EXTERNAL ground truth caught it. | none — built |
| ~~M4~~ | ✅ **DONE 2026-08-23 — QuickLook thumbnail cache** | The mount → read → unmount sequence is proven end-to-end on real hardware: FDA granted, snapshot mounted read-only, both local-account caches found by the bounded glob, `index.sqlite` opened read-only with the WAL-copy path exercised, clean unmount. Two published claims were wrong and were corrected against the host: the cache sits one level deeper than every writeup states (under `com.apple.quicklook.ThumbnailsAgent/`), and the table is **`basic_files`, not `files`** — which is why the first clean run recovered 0 rows. ⚠️ **Ceilings:** the cache is a kernel-enforced DataVault that denies **root**, reachable only inside a snapshot mount, so a target with no local snapshot yields nothing (creating one was proposed and **declined** — it writes to evidence, §16). And `index.sqlite` carries **no path or filename**, only an inode; the paths live in the still-unparsed `cloudthumbnails.db`. Row-return after the schema fix is unverified. | already #11 |
| M5 | **FileVault RAW-tier fabrication + symlinked `--output`** (`#11-1`, `#11-2`, CAPABILITY-GAPS P0.2) | Correctness, not capability: on a truncated image the RAW tier can report a file as **deleted when it wasn't** (a claim about a suspect that is simply false), and a symlinked `--output` can write **onto the seized disk**. Both currently *paused*. Approved fix shape is prove-completeness-or-refuse. | already #11 |

---

## Linux — written, almost none of it ever executed

⚠️ Every Linux row below is unverified on real hardware. The build gaps are real regardless, but the
first honest step is running what exists on a real Linux host — see `WINDOWS-VM-PROGRESS.md`.

| # | What | Why it is table stakes | Gate |
|---|---|---|---|
| ~~L1~~ | ✅ **DONE 2026-08-22 — journald LZ4/ZSTD objects decode** | Real-host verified: **38 ZSTD DATA objects decoded, 0 skipped for any reason**, and the longest decoded message (3,803 chars — only reachable via a decoded object) is an exact substring of `journalctl`. Decoded with ZstdSharp.Port + K4os.Compression.LZ4 (both MIT, pure-managed, no native asset) per Gateway #15 §6.3, not hand-rolled. Building it found a real defect: the per-object `flags` byte is a **different bit namespace** from the header's — ZSTD is `0x04` there, not `0x08` — and the wrong value would have decoded **nothing** while looking like "nothing was compressed". XZ stays unimplemented (pre-v246 systemd only) but is now counted **by name** rather than lumped; LZ4 is fixture-verified only, since this host's journald links libzstd alone. Also corrected: the old 9,605-vs-9,635 shortfall was never compression — a skipped object loses a field, not an entry; the delta is live journal growth between scan and count. | none — built |
| ~~L2~~ | ✅ **DONE 2026-08-19 — `LinuxOsMetricsCollector` has now executed** | Written (dpkg status, os-release, machine-id, DMI/sysfs, `/proc/mounts`, `/sys/bus/usb`, NetworkManager) and its tripwire test skips off-Linux, so today it proves nothing. Treat as unverified, not as working. | none |
| ~~L3~~ | ✅ **DONE 2026-08-22 — jbd2 built, and a non-ext4 host no longer reads as clean** | The stated gap was jbd2 depth, which was built and reconciled 2026-08-19 (**847 recovered / 6,840 rejected** on re-run 2026-08-22 — jbd2 is a ring buffer and this session's own apt installs rotated older transactions out; the recovery path is untouched). What remained was the disclosure: on XFS or btrfs the whole tier produced nothing behind *"not an ext4 superblock (bad magic)"*, which reads as "no deleted files". The fstype was already being parsed out of `/proc/self/mountinfo` and thrown away; it now names the filesystem and separates *not-ext4* from *ext4-without-extents*. Real-host verified against purpose-built loop-backed **XFS** and **btrfs** volumes on the VM. ⚠️ **XFS/btrfs deleted-file RECOVERY itself is still not built** — see the open decision below. | none — built |
| ~~L4~~ | ✅ **DONE 2026-08-22 — `linux.containers` + `linux.containers.lab`** (Gateway #21) | Real-host verified against a seeded VM (Docker 29.1.3 + podman 5.7.0, four storage roots, five containers each): **20 containers reconciled 20 = 20** against `docker ps -a` / `podman ps -a`, exit code 42 recovered on every root, the dropped payload found in all 3 podman upper layers, and **6 whiteout deletion facts** (`bin/vi`, `var/spool`) — container-native deletion records *with the filename attached*. Running it corrected three wrong assumptions a green suite could not see: the whiteout errno is **ENXIO, not ENODEV**; podman's `db.sql` **summary columns are stale** and only the embedded JSON blob is truthful; and the first run returned **0 facts** because the new module ids were not entitled — a refused module looks exactly like an empty one. ⚠️ **Docker layer CONTENTS are a disclosed ceiling** — Docker 29 is containerd-backed, so the join lives in BoltDB (see decision below). | none — built |
| ~~L5~~ | ✅ **DONE 2026-08-19 — Licence binding on real Linux hardware** (`lic-2` tail) | The sysfs ancestor walk to the usb_device's own `serial` was written 16 Aug and has **never run against a real `/sys`**. Only the pure path logic is fixture-tested. | none |

---

## Suggested order

**Closed 2026-08-19 — see `docs/CAPABILITY-GAPS.md` "P1 verification record" for the evidence:**

- **X1 (NSRL)** — 72,877,109-entry `FSHIDX02` index built in constant memory; suppression proven on
  macOS (3/3, unseeded), Windows (25/25) and Linux (25/25).
  - **COVERAGE is not SUPPRESSION, and the two differ by two orders of magnitude.** NSRL *coverage*
    — the share of files in a directory that NSRL recognises — measures 33.0% of
    `C:\Windows\System32` and 61.4% of macOS `/usr/lib`. Its *suppression* on a real whole-disk
    macOS sweep (M1, 2026-09-22) is **163 facts, 0.37% of the exhibit**. A reader who takes the
    coverage figure for the tool's effect overstates it by roughly two orders of magnitude (166x against the /usr/lib figure, 89x against System32).
  - The set is not underperforming, it is **under-fed**: only 1.71% of facts carry a hash at all
    (91.8% of a macOS exhibit is event/log records with no file to hash), and NSRL hit 21.8% of
    those. Both of its best-covered trees are ALREADY hard-excluded by `SystemPathExclusions`
    before it sees them; `/Applications` (48.1%) is where its real value sits.
  - Full working: `docs/NOISE-PROGRAMME-PHASES.md` §"M1" and `docs/ANALYSIS-MACOS-NOISE-M2.md` §M1.
- **L2** — ran on real Ubuntu 26.04 aarch64: **3,040 facts** (1,515 dpkg packages, 8 USB devices,
  OS install info, hardware footprint). It works. Running it also *found* a bug — see below.
- **L5** — the sysfs walk resolved a real fingerprint via `/sys/block/nvme0n1/device/serial` and a
  minted licence validated on the host. No longer fixture-only.
- **X2** — confirmed real and now **disclosed**, not fixed: pointing `--target` at
  `/Volumes/exFAT` still collects 483 processes / 66 sockets / 41 persistence items **from the
  examiner's Mac**. The old wording ("a POINT-IN-TIME read of a running system") never said *whose*
  system, which in a report headed with a case number reads as the target's. Live/IoC now states
  plainly that those facts describe the examiner's workstation. **Open decision for the user:**
  whether Live/IoC should instead REFUSE to run when `--target` is not the host. That changes
  behaviour, so it was not done unilaterally.
- **PII false-positive storm (new, found by L2)** — the built-in PII engine mined dpkg's
  `Maintainer` field, emitting **1,515 Medium-severity "PII Hit" findings on one Ubuntu host**, all
  `ubuntu-devel-discuss@lists.ubuntu.com`. Software-provenance fields (`publisher`, `vendor`,
  `maintainer`, `signer`) are now exempt from the built-in engine and the skip count is disclosed;
  operator-supplied keyword/regex lists still scan them in full. Verified: 3,040 facts → 1,525.

---

## Suggested order (remaining)

1. ~~**W1 (EVTX)**~~ — done 2026-08-21.
2. ~~**W3 (ShellBags/UserAssist/BAM)**~~ — done 2026-08-21.
3. ~~**W2 (`$UsnJrnl`)**~~ — done 2026-08-21.
4. ~~**L1 (journald compression)**~~ — done 2026-08-22.
5. ~~**L3 (non-ext4 disclosure)**~~ — done 2026-08-22.
6. ~~**L4 (containers)**~~ — done 2026-08-22.
7. ~~**M3 (Spotlight)** / **M4 (QuickLook)**~~ — both done 2026-08-23.
8. **M1 (FSEvents)** — shipped code returning zero on every real Mac. Now the only remaining member of the "ships and returns zero" class.
5. **W4 (SRUM)** / **W6 (Volume Shadow Copies)** — the next untouched Windows artifacts.
6. **W5 (RAM acquirer)** — Windows memory capture is impossible until this is answered.

W5 and M2 each need a Gateway Review before any code. (M3's — Gateway #22 — was approved and built 2026-08-23.) (L4's — Gateway #21 — was approved and built 2026-08-22.)

---

## ✅ CLOSED 2026-08-23 — XFS and btrfs deleted-file recovery are BUILT

Linux deleted-file recovery is no longer ext4-only. All three now run, each verified against a
purpose-seeded volume with exact known ground truth (`tools/vm-seed/seed-linux-fs-recovery.sh`).

| Filesystem | Default on | Names recovered | Paths | Contents |
|---|---|---|---|---|
| **ext4** | Ubuntu, Debian | 61 of 540 (real host, ambient) | 19 complete / 40 partial — all inode-matched, **leads to verify** | ❌ metadata only |
| **XFS** | RHEL, Rocky, Alma | **13 of 13** | via shortform parent chain | ❌ metadata only |
| **btrfs** | Fedora, openSUSE | **13 of 13** | **13 of 13 complete**, tree evidence, no guessing | ✅ **12 of 13, bytes proven** |

**btrfs is the only tier where file contents actually come back.** ext4 and XFS free the extent map
on unlink; btrfs is copy-on-write, so an older generation's `EXTENT_DATA` still points at extents that
are usually still allocated. Proven rather than asserted: `DEL-05.txt`'s recovered extent published
physical offset `105971712`, and reading the raw device there returns the seeded payload byte-for-byte.

Zero live negative controls were ever reported as deleted on any of the three, and zero structurally
invalid survivors. Details and the defects found by running them: `docs/gateways/deleted-file-recovery-xfs-btrfs-amendment.md`.

---

## Open decision for the user — containerd BoltDB (Docker layer contents)

Docker 29 is **containerd-backed**: there is no `image/overlay2/layerdb`, and the container→writable-
layer join now lives in `/var/lib/containerd/io.containerd.metadata.v1.bolt/meta.db`, a Go BoltDB
B+tree. So on a Docker host ForenSight collects container identity, state, exit codes, mounts, env key
names and logs **in full**, but cannot reach the writable layer's dropped files. Podman is unaffected —
its `containers.json` carries the layer join outright, and layer contents and whiteouts are collected.

The ceiling is disclosed by name, so a Docker host never reads as "no dropped files". But it is a real
gap, and it is the *same* format that gates containerd and Kubernetes hosts generally.

No vetted managed C# BoltDB reader exists, so this falls under Gateway #15 §6.3's hand-roll carve-out —
the same one `JournaldParser` was built under — as a bounded, read-only B+tree page walk.

**Decide:** fund a read-only containerd BoltDB reader, or accept podman-only layer coverage as a
disclosed v1 ceiling.
