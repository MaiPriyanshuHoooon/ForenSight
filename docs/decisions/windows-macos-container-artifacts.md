# Gateway Review #25 — Container artifacts on Windows and macOS

**Status:** PROPOSED — awaiting user approval. **No code written.**
**Prompted by:** the gap surfaced 2026-09-02 while verifying the Gateway #21 amendment — the container
modules declare `SupportedOs = { HostOs.Linux }`, so on Windows and macOS they never register and the
scan says *nothing at all* about containers. Gateway #21 Q7 scoped out LXC, systemd-nspawn and rootless
Docker as deliberate ceilings; it never mentioned Docker Desktop, so this has been an **undisclosed
gap**, not a decision.

**Operator direction, 2026-09-02:** disclosure alone is rejected. The container module must actually
work on Windows and macOS, and the Gateway #21 §8 security-indicator ruleset must apply there too.

---

## 0. Framing — this is a nested-evidence problem, not a path problem

On Linux the container estate is plain host filesystem: `/var/lib/docker`, `/var/lib/containers`,
`~/.local/share/containers`. A collector opens files.

On Windows and macOS, Docker Desktop / Rancher Desktop / Colima / `podman machine` all run Linux
containers **inside a virtual machine**, and the entire estate — every config, every image layer, every
log — lives inside one guest disk image on the host. A host-filesystem collector sees a single opaque
multi-gigabyte file and nothing else.

So the question this gateway decides is not "which paths", it is: **does this tool parse a guest
filesystem out of a disk image, in process, read-only?** Everything else follows from that answer.

One class is different and must not be conflated: **native Windows containers** (Windows Server
containers / process isolation) store on plain NTFS at `C:\ProgramData\Docker`, in the *same*
`config.v2.json` format the Linux collector already parses. Those need no image parsing at all.

---

## 1. The measurement — verified on a real host, 2026-09-02

### 1.1 macOS (this development host, Apple Silicon, Docker Desktop installed)

```
~/Library/Containers/com.docker.docker/Data/vms/0/data/Docker.raw
    228.3 GiB apparent, 2.9 GiB actual (APFS sparse), mtime 2026-08-30
    -rw-r--r--  priyanshu staff       <-- owned by the USER; no elevation required
```

Parsed directly, read-only, with `dd` + a byte-level probe:

| Property | Value |
|---|---|
| Partition scheme | **MBR** (`0x55AA` at 0x1FE; LBA1 zeroed, so not GPT) |
| Partitions | one — type `0x83` (Linux), start LBA **2048**, 478,722,048 sectors (228.3 GiB) |
| Filesystem at LBA 2048 | **ext4** — superblock magic `0xEF53` at partition offset 0x438 |
| Block size | 4096 |
| Blocks / inodes | 59,840,256 / 14,966,784 |

That is a bare, unencrypted, MBR-partitioned ext4 volume in a sparse raw file. **Nothing about it is
exotic.**

Also host-visible and *already* partly collected on Linux by `LinuxDockerCollector.CollectRegistryCreds`:
`~/.docker/config.json` (registry credential store reference), plus `~/Library/Group Containers/
group.com.docker/settings.json` and Docker Desktop's own host-side logs under
`~/Library/Containers/com.docker.docker/Data/log/`.

Other macOS runtimes, absent on this host and therefore **unverified**: Colima (`~/.colima/…/*.raw` via
Lima), Rancher Desktop (`~/.rd/`), `podman machine` on Apple Hypervisor
(`~/.local/share/containers/podman/machine/applehv/*.raw`).

### 1.2 Windows — documented layouts, **NOT yet verified on the VM** (it was powered off)

Every row below must be confirmed on the Windows VM before any of it is trusted, per CLAUDE.md's
Real-Host Verification Gate.

| Runtime / backend | Where the estate lives | Format |
|---|---|---|
| Docker Desktop, WSL2 backend (current) | `%LOCALAPPDATA%\Docker\wsl\disk\docker_data.vhdx` | **VHDX** containing ext4 |
| Docker Desktop, WSL2 backend (older) | `%LOCALAPPDATA%\Docker\wsl\data\ext4.vhdx` | VHDX containing ext4 |
| Docker Desktop, Hyper-V backend | `C:\ProgramData\DockerDesktop\vm-data\DockerDesktop.vhdx` | VHDX containing ext4 |
| **Native Windows containers** | `C:\ProgramData\Docker\containers\<id>\config.v2.json`, `…\windowsfilter\<layer>\`, `…\image\windowsfilter\` | **plain NTFS — no image at all** |
| `podman machine` (WSL2) | `%LOCALAPPDATA%\Packages\…podman-machine-default…\LocalState\ext4.vhdx` | VHDX containing ext4 |
| WSL distros generally | `%LOCALAPPDATA%\Packages\<PFN>\LocalState\ext4.vhdx` | VHDX containing ext4 |

The forensic asymmetry is stark: **macOS needs no new container format (raw), Windows needs VHDX.**

---

## 2. How tier-one tools handle it

**Magnet OUTRIDER** — the closest analog and the one §0.1 weights most heavily. OUTRIDER is an
on-scene triage tool: keyword and hash-set scanning, encryption detection, browser and account
artifacts, running-process capture. **It does not parse container disk images, on any OS.** Its answer
to "what containers ran on this Mac" is nothing at all. That is not a reason for us to do nothing — it
is the parity gap, and it is the same gap this tool already closed on Linux where OUTRIDER also has no
coverage (Gateway #21 §2 established that).

**Magnet AXIOM** — treats a VM disk image as **another evidence source**. AXIOM ingests VHD/VHDX and
raw/dd images directly and will process a Docker Desktop VHDX as a nested evidence item with its own
Linux artefact pass. The workflow is deliberate and examiner-driven: add image → process → review. It
is not automatic, and it is a lab workflow, not an on-scene one.

**KAPE** — `.tkape` targets are path globs against a Windows volume. KAPE's answer is **collect the
container, parse it elsewhere**: it will copy `ext4.vhdx` out (it can, via its raw-handle file copy,
even while locked) and hand it to a `.mkape` module or another tool. KAPE itself never looks inside.
This is the strongest precedent for the "collect-and-defer" option below, and also its limitation — a
30 GB VHDX copy is not a triage action.

**FTK / EnCase** — both mount VHD/VHDX and raw images natively as evidence items, and both parse
ext2/3/4, so an examiner reaches the container estate in two manual steps. Again: lab, not scene.

**Velociraptor** — VQL over accessors. It has raw-NTFS and offset/paged accessors and community
artifacts that collect WSL VHDX files; parsing ext4 inside them is not a first-class accessor. Its
practical answer today is closer to KAPE's.

**Net finding.** Every tier-one product either (a) ignores container images at triage time, or (b)
handles them as a *separate lab ingest*. **No tier-one tool parses a container guest filesystem
automatically during a triage scan.** Doing so is therefore a genuine differentiator — and also why the
footprint and ceiling disclosures matter more here than usual: we would be claiming coverage nobody
else claims.

---

## 3. The open-source baseline

| Project | Relevance |
|---|---|
| **docker-explorer** (Google) | Parses a Docker storage root offline — `config.v2.json`, overlay2 layer chains, mounts. Assumes the filesystem is **already mounted**. This is the parsing model our Linux collector already mirrors. |
| **container-explorer** (Google) | The containerd/Kubernetes analog. Same assumption. |
| **libvhdi** (Joachim Metz / libyal) | Reference VHD/VHDX reader: BAT, block allocation, dynamic/differencing disks. The canonical spec-grade implementation to read against; MIT/LGPL, C. |
| **libfsext** (libyal) | Reference ext2/3/4 reader — superblock, group descriptors, inodes, extent trees, directory entries. |
| **UAC** | Collects `/var/lib/docker` on Linux. Its macOS profile does **not** reach inside Docker Desktop's VM. |
| **AutoMacTC** | macOS triage. No container coverage of any kind. |
| **Eric Zimmerman tooling** | Windows estate; nothing for containers or ext4. |
| **WSL forensics research** | The `ext4.vhdx` route is well documented in the DFIR literature; the accepted method is mount-or-parse the VHDX offline. |

**Baseline finding:** the file formats are fully documented and have reference implementations, but
**no open-source triage collector does this inline either.** We would be porting libvhdi's + libfsext's
territory into managed C#, scoped to what a container estate needs.

---

## 4. What this codebase already has — the decisive input

This is not a from-scratch build. Verified by reading the source, 2026-09-02:

| Capability | Where it already lives | Reusable? |
|---|---|---|
| **MBR partition table** parse | `Common/AllocationMap.MbrPartitions` | **Yes, directly.** Already handles "bare volume vs. MBR-partitioned" — the exact `Docker.raw` case |
| **ext4 superblock** | `LinuxDeletedCollector.ParseSuperblock` → `Ext4Geometry` | Yes |
| **ext4 inode** | `LinuxDeletedCollector.ParseInode` | Yes |
| **ext4 directory block** | `LinuxDeletedCollector.ParseDirBlock` | Yes |
| **ext4 group descriptors / inode tables** | `ReadInodeTableBlocks`, `ReadInode` | Yes |
| **ext4 extent tree → physical blocks** | `ReadExtentPhysicalBlocks` | Yes |
| **Parent-chain path reconstruction to root inode 2** | `LinuxDeletedCollector` (amend #11), bounded against cycles | Yes |
| **Docker/podman metadata parsers** | `LinuxDockerCollector`, `LinuxPodmanCollector`, `LinuxPodmanLabCollector` | Yes — they take paths, not a runtime |
| **The log ruleset** | `ContainerLogRules` (Gateway #21 §8) | Yes — pure, no I/O |
| **Bounded/hardened read discipline** | `BoundedFileReader`, `LinuxTextLogReader` | Yes |
| **VHDX** | — | **NO. This is the one genuinely new format.** |

The ext4 parser's own doc lists what it deferred and those gaps become load-bearing for a *forward*
walk: **htree directory hashing, legacy non-extent block maps, inline-data inodes, deep (>1) extent
index nesting**. A journal-undelete pass tolerated those; a directory-tree walk will meet them.

**Consequence:** on **macOS the remaining work is small** — an offsetting stream over the partition plus
a forward directory walk on parsers that exist. On **Windows it is larger** — VHDX first.

---

## 5. Forensic-integrity analysis

**Mounting is not available to us, on either OS.**
- macOS cannot mount ext4 without macFUSE + ext4fuse — a third-party kernel extension. Barred outright
  (Planning.md §3–4: no dependencies, nothing installed on the target).
- Windows `wsl --mount --vhd` requires WSL running, attaches the disk, and **mutates system state**.
  Barred by the same rule that made Gateway #21 Q2 a hard no.

**In-process, read-only parsing is therefore the only route that satisfies the zero-footprint pillar.**
That is an unusually clean argument for the heaviest option.

**The daemon socket stays a hard no.** Gateway #21 Q2 refused `/var/run/docker.sock`. The Windows/macOS
equivalents — the Docker Desktop named pipe `\\.\pipe\docker_engine`, the CLI `docker ps`, and
`wsl.exe` — are refused for the same reason and must not reappear as "the easy route".

**Reading a LIVE VM disk is crash-consistent at best.** If Docker Desktop is running, the guest is
writing to the image while we read it: a directory block and the inode pointing at it can disagree. The
collector must detect whether the VM process is live and **disclose the read as crash-consistent**,
never present it as a clean image. This is a new disclosure category; nothing in the suite says it yet.

**The sparse-file trap, and it is a real one.** `Docker.raw` reports **228.3 GiB** from `File.Length`
while occupying **2.9 GiB**. Any size cap, any progress estimate, and any "is this file too big"
guard that uses logical length will behave catastrophically. Reads must be inode-driven (touching only
allocated blocks), and the footprint should report both apparent and allocated size.

**Scope must be targeted, exactly as Gateway #24 §7 decided for NTFS.** The Mac's guest carries
**14,966,784 inodes**. Walking it whole would recreate the problem §7 just solved. The guest walk must
be scoped to the container roots — `/var/lib/docker/{containers,image,overlay2/l}` and
`/var/lib/containers/storage` — with the roots **enumerated in the report** per §7.2.

**Timestamps.** Reading the image is a normal file read through the OS API and may touch the image
file's own atime; there is no raw route on macOS for a user-owned file and none is needed. Disclose it
the way `LinuxTextLogReader` already does. Nothing inside the guest is touched at all — we never mount
it, so no guest atime can change.

**Elevation.** Verified on macOS: `Docker.raw` is user-owned and world-readable — **no elevation
needed**. On Windows, `%LOCALAPPDATA%\Docker` is user-owned but `C:\ProgramData\Docker` and
`C:\ProgramData\DockerDesktop` are not, and a running Docker Desktop holds the VHDX open, so the raw
NTFS route (`WindowsRawVolumeReader`, already built) is likely required — **to be verified on the VM.**

---

## 6. The options

### Option A — Detect, hash and defer (the KAPE / tier-one pattern)

Register the module on all three OSes. On Windows/macOS, locate the runtime and its image, record
path / apparent size / allocated size / mtime / SHA-256, and disclose it as a nested evidence item
requiring separate processing.

*For:* days of work, no new parsers, matches what every tier-one tool actually does.
*Against:* **produces zero container facts** — no identity, no lifecycle, no mounts, no logs, so the
ruleset has nothing to run on. **The operator has explicitly rejected this as the endpoint.** Hashing a
228 GiB sparse file is also not a triage-time action.

### Option B — Native Windows containers only, plus Option A's disclosure elsewhere

Extend the existing collectors to `C:\ProgramData\Docker` (plain NTFS, identical `config.v2.json`
format) so Windows *server* containers are fully covered, and disclose the VM image everywhere else.

*For:* small — mostly path resolution and OS gating on parsers that already exist. Real facts for a
real deployment class. Native Windows containers are exactly where `windowsfilter` layer diffs and
whiteout equivalents live.
*Against:* covers a **minority** of installs. The overwhelmingly common case — Docker Desktop with a
Linux VM — is still nothing, and **macOS gets nothing at all**, which does not meet the direction given.

### Option C — Parse the guest filesystem in place, read-only (RECOMMENDED)

Build a nested-evidence reader and run the **existing** container collectors and the **existing**
`ContainerLogRules` against the guest.

Staged so value lands before the hardest part:

- **C1 — macOS raw + ext4 forward walk.** `AllocationMap.MbrPartitions` locates the `0x83` partition; an
  offsetting `Stream` presents it as a volume; the `LinuxDeletedCollector` ext4 primitives are lifted
  into a shared `Ext4FileSystem` reader and given a forward directory walk and read-file-by-inode. Feed
  the guest's `/var/lib/docker` to `LinuxDockerCollector` through a path-abstraction seam.
  *Verified feasible on the real host: single MBR partition, bare ext4, no elevation.*
- **C2 — native Windows containers.** Option B, folded in. Cheapest real coverage on Windows.
- **C3 — VHDX.** A managed dynamic-VHDX reader (header, region table, BAT, 
  block allocation) presenting the same `Stream`, so C1's ext4 walk applies unchanged. Differencing
  disks are a documented, disclosed ceiling for v1.
- **C4 — other runtimes.** Colima/Lima, Rancher Desktop, `podman machine` (applehv raw, WSL2 vhdx). All
  reduce to "a raw or VHDX image containing ext4" once C1 and C3 exist.

*For:* real facts on both OSes; **full parity with the Linux ruleset by construction**, because it is
the same code; the only route that satisfies zero-footprint since neither OS can mount ext4 without
installing something; capability no tier-one triage tool offers; and roughly 70% of the parsing is
already written and shipping.
*Against:* by far the largest build. Introduces the codebase's first VM-image reader and its first
*forward* ext4 walk, which will hit the four deferred ext4 features. Crash-consistency on a live VM is a
new class of caveat. Real risk of a subtly wrong walk that returns plausible-but-wrong facts — the
exact failure this project's verification gate exists to catch, so C1 cannot ship on a green suite
alone.

### Recommended: **Option C, staged C1 → C2 → C3 → C4**, with C1 and C2 as the first deliverable.

C1 is the one with verified-on-host feasibility and no elevation requirement; C2 is nearly free and is
the only Windows coverage that needs no new format. C3 is the genuinely new engineering and should be
scheduled on its own once C1 has proved the ext4 walk against a real corpus. **Option A's disclosure is
not discarded — it becomes the honest fallback inside C** for any runtime or format a given host
presents that C cannot yet parse (a differencing VHDX, an encrypted store, a locked file).

---

## 7. The log ruleset — unchanged, and that is the point

Per the operator's direction, container logs on Windows and macOS are collected under the **same**
`ContainerLogRules` from Gateway #21 §8: the nine enumerated security indicators, `matched_rule` on
every fact, 5,000 matching lines per container (oldest dropped first, rules run over the whole file),
a `Container Log Summary` per log, and `--all-container-logs` to reverse it.

No new rules, no per-OS variants. `ContainerLogRules` is already pure and I/O-free, so it applies
unchanged the moment a guest log file can be read. The `source_file` recorded on each fact must name
the **guest** path *and* the host image that contains it, so an examiner can find the original.

The clutter argument is even stronger here than on Linux: the Mac's guest image carries 14.9M inodes,
and its image layers are the same 300,000-inode-scale trees Gateway #21 kept out of Live Triage.
Targeted scope (§5) plus the ruleset is what makes this collectable at all.

---

## 8. Real-host verification plan

Per CLAUDE.md's gate, and stricter than usual because a wrong filesystem walk returns
plausible-but-wrong facts rather than an error.

1. **macOS (available now).** Parse `Docker.raw`, list the guest's `/var/lib/docker/containers`, and
   reconcile **every** container id, name, image and state against `docker ps -a` run by the operator.
   A container present in one and not the other is a defect, not a difference.
2. **Byte-level cross-check.** For at least one container log, compare the bytes the ext4 walk returns
   against `docker cp`/`docker logs` output of the same file — the same discipline
   `triage verify-raw-dev` applies to the NTFS raw reader. **This is the accept/reject test for C1.**
3. **A tripwire test** that fails when a container runtime is installed on the host but no candidate
   image path resolves — the `FsEventsCollector` lesson.
4. **Live-VM behaviour.** Run once with Docker Desktop running and once stopped; confirm the
   crash-consistency disclosure appears in the first and not the second, and that neither run throws.
5. **Windows** (VM currently off): confirm every §1.2 path, which backend is in use, whether the VHDX
   is locked while Docker Desktop runs, and whether `C:\ProgramData\Docker` exists for native
   containers. **None of §1.2 is verified yet and none of it may be reported as working until it is.**

---

## 9. Open questions for approval

- **Q1 — Option C, staged as C1 → C2 → C3 → C4?** Confirm the staging, and confirm C1 (macOS) + C2
  (native Windows containers) as the first deliverable, with VHDX (C3) scheduled separately.
- **Q2 — Module identity.** Do Windows/macOS containers register as the existing `linux.containers`
  (renamed `containers`/`containers.lab`, OS-gated internally), or as new `windows.containers` /
  `macos.containers` ids? Renaming touches the registry, scan templates, the GUI's module list and
  every doc that names the id; separate ids duplicate registration but keep those stable.
  **Recommendation: rename to `containers` / `containers.lab`** — one artifact family, one id, and the
  registry's `ForHost` already does the OS gating that keeps it off hosts with no runtime.
- **Q3 — Live-VM reads.** Read a running VM's image and disclose crash-consistency, or refuse and
  disclose, telling the operator to stop Docker Desktop first? **Recommendation: read and disclose.** A
  triage tool that refuses whenever the subject is running is not a triage tool, and on-scene the VM
  usually IS running — but the disclosure must be explicit and must appear in the report, not only the
  footprint.
- **Q4 — Guest scope.** Confirm the guest walk is scoped to the container roots and enumerated in the
  report per Gateway #24 §7.2, rather than walking the guest filesystem whole (14.9M inodes measured).
- **Q5 — Image hashing.** Should the guest image be hashed for chain of custody? A 2.9 GiB actual /
  228 GiB apparent sparse file makes this expensive and ambiguous. **Recommendation: no by default**;
  record path, apparent size, allocated size and mtime, and offer hashing behind an explicit opt-in.
- **Q6 — Deferred ext4 features.** htree directories, non-extent block maps, inline-data inodes and
  deep extent nesting are deferred in the current parser. Build them in C1, or defer with a disclosed
  ceiling and a tripwire that says so when one is encountered? **Recommendation: defer with a loud
  per-occurrence disclosure** — a container root is a shallow, extent-based, modern-ext4 tree in
  practice, but "in practice" must never become a silent empty.
- **Q7 — Ceilings to confirm as deliberate.** Differencing/linked VHDX, encrypted or BitLocker-locked
  stores, Kubernetes/containerd-only hosts inside the VM, and LCOW. Confirm each is disclosed rather
  than silently empty.

---

Please review this structural gap analysis and blueprint comparison. Once you approve or modify these requirements, I will provide the step-by-step C# architecture plan and execution blocks to build this module from scratch.
