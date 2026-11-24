# Gateway Review #21 — Linux Container Artifacts (Docker · podman · containerd)

> **Type:** Planning.md §0.1 Mandatory Gateway Architectural Gate
> **Modules proposed:** `linux.containers` (Live) + `linux.containers.lab` (Lab) — Linux-only collectors
> **Status:** 🟡 **GATEWAY DRAFTED — AWAITING APPROVAL** (2026-08-22). Structural gap analysis + blueprint comparison only. **No implementation code exists or is authorised by this document.**
> **Priority:** `docs/PRIORITY-BUILD.md` **L4** — *"Overlay2 layer contents, container configs and logs. Increasingly where the evidence actually lives on a Linux host, and not touched."*
> **Prior state:** zero references to `docker`, `podman`, `containerd`, `overlay2` or `/var/lib/containers` anywhere in `src/`. This is a greenfield artifact family, not a depth gap.

---

## 0. Framing — what this artifact family actually is

A Linux host that runs containers has **two filesystems**: the one the host boots from, and a stack
of layered images that the running workload actually lives in. Every collector this repo has built so
far — persistence, shell history, SSH, cron, journald, ext4 undelete — reads the **first** one. On a
containerised host that is the wrong filesystem. The webshell, the dropped miner, the exfil script,
the attacker's bash history: all of it lands in a container's **writable upper layer**, which is a
plain directory on the host's ext4 (`/var/lib/docker/overlay2/<mount-id>/diff/`) that nothing in the
current product enumerates.

Two properties make this cheap relative to its value, and one makes it expensive:

- **Cheap:** the forensically load-bearing metadata is **plain JSON files on disk**. `config.v2.json`,
  `hostconfig.json`, `repositories.json`, `containers.json`, `images.json`, `layers.json`, the OCI
  `config.json`. No binary format to reverse, no compression, no catalogue to resolve. This is the
  opposite of the `.tracev3` / Spotlight-store situation.
- **Cheap:** the writable layer is a **normal directory tree**, readable with `Directory.Enumerate*`.
  No overlay driver involvement is required — and must be avoided (see §5.4).
- **Expensive:** the *image* layers under the same `overlay2/` root are entire distribution rootfs
  trees. A three-image host trivially carries 300,000+ inodes and tens of GB there. That half cannot
  go anywhere near Live Triage.

That asymmetry — tiny metadata + tiny upper layer + enormous lower layers — is what the Live/Lab
split in §6 is built around.

---

## 1. Industry Standard — how tier-one tools handle containers

**Magnet OUTRIDER.** Does not do this. See §3 — this is the finding, and it changes the argument.

**Magnet AXIOM / AXIOM Cyber.** Processes a Linux image and will surface files that happen to live
under `/var/lib/docker`, but treats them as ordinary filesystem objects. There is no first-class
"Container" artifact category that joins a container id to its config, its log and its writable
layer. In practice examiners get the *bytes* and none of the *attribution*.

**KAPE.** Windows-only by construction (`.tkape` targets resolve against Windows volumes and KAPE's
raw NTFS handle). There is no Docker/podman target in `KapeFiles`, and there could not usefully be
one. KAPE is not a reference architecture for this artifact.

**Velociraptor.** Has container coverage, and the shape of it is the single most instructive data
point in this section: `Linux.Applications.Docker.Info` and its siblings work by **HTTP over the
Docker Unix socket** (`/var/run/docker.sock`, root required). Velociraptor is an EDR-style live agent
on a running fleet, so asking the daemon is correct for *its* threat model. It is not correct for
ours — see §5.3.

**FTK / EnCase.** Image-side, filesystem-level. Same position as AXIOM: the `overlay2` tree is
visible as directories, and reconstructing "which of these 40 hashed directory names is the container
that ran the malware" is left entirely to the examiner. Neither ships the `layerdb/mounts` join.

**Google container-explorer** (the tool Google now points to, having archived docker-explorer — §2).
Not a tier-one commercial product, but it is the only tool in this section that does the job
properly, and it is the de-facto reference design: **fully offline, parses low-level metadata
straight off disk, never contacts a daemon**, supports containerd (BoltDB `meta.db`), Docker
(`config.v2.json`) and podman (SQLite `db.sql`), and reconstructs the layered view by reading
`lowerdir`/`upperdir` itself.

**Net industry pattern:** the commercial tier is *weak* here — it collects the bytes without the
container model. The two tools that do it well split cleanly by threat model: **live-agent tools ask
the daemon (Velociraptor); offline-forensics tools parse the disk (container-explorer).** ForenSight
is an on-scene triage tool operating on a machine that may be evidence. It belongs on the disk side.

---

## 2. Open-Source Baseline — the collection mechanics

| Tool | Mechanism | Verdict for us |
|---|---|---|
| **UAC** (`tclahr/uac`) — `artifacts/live_response/containers/{docker,podman,containerd,lxc,...}.yaml` | **100% shell commands.** Every artifact is `collector: command`: `docker container ls --all --size`, `docker stats --all --no-stream`, `docker inspect %line%` in a `foreach` over container ids. Output is dumped as text files. | **Structurally unavailable to us.** Gateway #15 modules are barred from spawning child processes (`OsArtifactsCliIntegrityTests.No_gateway15_module_spawns_a_child_process`). UAC's entire container capability is the one mechanism this codebase cannot use. Useful only as a *checklist of what an examiner expects to see*. |
| **docker-explorer** (Google, Python) | Offline parse of `/var/lib/docker` — AuFS and OverlayFS, container configs, layer chains. | **Archived read-only 2026-04-17.** Google's own README now redirects to container-explorer. Still the clearest published description of the `layerdb` → `overlay2` join. Reference material, not a dependency. |
| **container-explorer** (Google, Go, Apache-2.0) | Offline, daemon-free. containerd BoltDB `meta.db`; Docker `config.v2.json`; podman SQLite `db.sql`. Reconstructs the filesystem by mounting overlayfs itself; supports drift detection (container upper vs. base image) and export. | **The design to copy, not the code to ship.** Go binary → USB sidecar → child process → barred. Its *architecture* — offline metadata parse + `lowerdir`/`upperdir` reconstruction — is exactly Option B below. Its mount-based reconstruction is exactly what we must **not** copy (§5.4). |
| **Velociraptor artifact definitions** | Socket/VQL, as above. | Rejected mechanism; see §5.3. |
| **container-diff** (Google) | Compares two *images* by pulling them from a registry. | Not a forensic collector. Requires network and a registry. Out of scope. |
| **AutoMacTC / AVML / WinPmem / EZ tools** | No container coverage — wrong OS or wrong layer. | N/A. |
| **Eric Zimmerman tooling** | None. Windows-only estate. | N/A. |

**Baseline synthesis:** the open-source world is split between *"shell out to the CLI"* (UAC — which
we cannot do) and *"parse the disk offline"* (docker-explorer, archived; container-explorer, Go).
**There is no managed/C# implementation of any of this**, and no NuGet package to reuse. What we would
be building is genuinely new code in this ecosystem — but it is JSON parsing and directory walking,
not format reverse-engineering. Gateway #15 §6.3's "reuse a vetted library rather than hand-roll"
rule has nothing to point at here, and also has nothing hard to protect us from.

---

## 3. Magnet OUTRIDER cross-reference (weighted heaviest) — **OUTRIDER does not do this at all**

Stating it plainly, because §0.1 makes OUTRIDER the anchor and an honest negative is a real finding:

**OUTRIDER has no container capability, and cannot have one, because OUTRIDER does not run on Linux.**
Its supported targets are Windows and macOS computers, iOS and Android devices, and external drives.
There is no Linux agent, no `/var/lib/docker` parser, and no container artifact category anywhere in
its feature set. The closest analog in the entire OUTRIDER model is its **live system artifacts**
tier — running processes and loaded state — which is an *entirely different artifact* from a
container's persisted writable layer.

**What that means for the priority argument, in three parts:**

1. **The parity checklist cannot justify this row.** Every other row in `docs/decisions/outrider-parity.md`
   is anchored to a feature OUTRIDER ships. This one is not. Building it is a decision to exceed the
   anchor, not to reach it, and it should be approved on that basis explicitly rather than by
   inheriting the checklist's momentum.

2. **The justification that does hold is a capability-honesty one.** ForenSight ships a Linux target.
   A Linux target that reports "persistence: clean, shell history: clean, no suspicious binaries" on a
   host whose entire workload is containerised is producing a **confidently wrong triage result** —
   which is precisely the failure class CLAUDE.md's Real-Host Verification Gate exists to catch,
   arriving here by a different route. The tool is not silent about containers; it is *silent in a way
   that reads as exculpatory*. That is a stronger argument than parity ever was.

3. **It also means there is no reference behaviour to imitate.** For EVTX (Gateway #20) the industry
   agreed on an approach and we followed it. Here the commercial tier is weak (§1) and the closest
   analog is absent. The design below is anchored on **container-explorer** instead, and that
   substitution should be an explicit, approved decision rather than an implicit one.

---

## 4. The artifact catalog — what is reachable from disk alone

Ranked by triage value. **"Disk"** = readable with file APIs and no running daemon. **"Daemon"** =
genuinely requires the runtime to be alive and answering.

### 4.1 Docker (rootful) — root `/var/lib/docker`, overridable by `/etc/docker/daemon.json` → `"data-root"`

| # | Artifact | Path | Source | Why it matters |
|---|---|---|---|---|
| 1 | **Container config** | `containers/<id>/config.v2.json` | Disk | The whole container identity: `Name`, `Image`, `ImageID`, `Created`, `Path`+`Args`, `State{Running,Pid,StartedAt,FinishedAt,ExitCode,OOMKilled}`, `Config{Env,Cmd,Entrypoint,User,WorkingDir,Labels}`, `MountPoints`, `LogPath`, `RestartCount`. **`Config.Env` routinely carries credentials and API tokens in plaintext.** |
| 2 | **Writable (upper) layer** | `overlay2/<mount-id>/diff/**` | Disk | **The row's headline.** Every file the container created or modified after start — the attacker's dropped payload, the modified binary, the in-container shell history. Joined to the container via #4. |
| 3 | **Host config** | `containers/<id>/hostconfig.json` | Disk | `Binds`/`Mounts` (**host paths exposed into the container** — the escape surface and the exfil route), `Privileged`, `CapAdd`, `SecurityOpt`, `Devices`, `NetworkMode`, `PidMode`, `PortBindings`, `ReadonlyRootfs`. `Privileged:true` + `Binds:["/:/host"]` is a container escape, stated on disk in JSON. |
| 4 | **Container→layer join** | `image/overlay2/layerdb/mounts/<id>/{mount-id,init-id,parent}` | Disk | The single non-obvious step. Without it, `overlay2/` is 40 hashed directories with no owner. This file is what makes #2 attributable. |
| 5 | **Container logs** | `containers/<id>/<id>-json.log` (+ `.1`…`.n`) | Disk | JSON-lines, one object per line: `{"log":"…","stream":"stdout|stderr","time":"<RFC3339Nano>"}`. Frequently the **only** record of what the workload did. Present only under the default `json-file` driver — under `journald` the content is in journald, which **L1 already reads**. |
| 6 | **Image inventory** | `image/overlay2/repositories.json` | Disk | `name:tag` → digest. Proves *what was pulled*, including images since deleted from the local store but still referenced. |
| 7 | **Image config + build history** | `image/overlay2/imagedb/content/sha256/<id>` | Disk | `created`, `config.Env`, `config.Cmd`, and `history[]` with the `created_by` RUN lines — the image's build recipe. Distinguishes a stock upstream image from one an attacker rebuilt. |
| 8 | **Layer chain metadata** | `image/overlay2/layerdb/sha256/<chain-id>/{diff,cache-id,parent,size}` | Disk | Maps chain-ids to `overlay2` directories; lets a layer be labelled *image* vs *container-writable*, which is what makes the Lab-tier walk bounded and meaningful. |
| 9 | **Volumes** | `volumes/<name>/_data/**` | Disk | Persisted data that **survives `docker rm`** (see §4.4). Databases, uploads, keys. |
| 10 | **Volume / network metadata** | `volumes/metadata.db`, `network/files/local-kv.db` | Disk, **BoltDB** | Go B+tree format; no managed C# reader exists. See §6.4 — recommended *disclosed-unparsed* in v1. |
| 11 | **Registry credentials** | `~/.docker/config.json` (`auths`, base64) | Disk | Credential material. Policy question — see Q5. |
| 12 | **Daemon socket presence** | `/var/run/docker.sock` (existence, mode, mtime) | Disk (`stat` only) | A cheap, zero-risk indicator that the daemon is/was running. We record its existence and **never open it** (§5.3). |
| 13 | Live CPU/mem, `docker top`, in-flight exec sessions | — | **Daemon** | The only genuinely daemon-only data, and none of it is triage-load-bearing. |

**containerd** (`/var/lib/containerd`) — used by Kubernetes nodes and by Docker when the containerd
image store is enabled. Content blobs at `io.containerd.content.v1.content/blobs/sha256/*` and
snapshots at `io.containerd.snapshotter.v1.overlayfs/snapshots/<n>/fs` are plain files, but the
**metadata that names them is BoltDB** (`io.containerd.metadata.v1.bolt/meta.db`). See §6.4.

### 4.2 Podman / containers-storage

Rootful root: `/var/lib/containers/storage`. Rootless root: `$XDG_DATA_HOME/containers/storage`,
else **`$HOME/.local/share/containers/storage`**. Both overridable by `graphroot=` in
`/etc/containers/storage.conf` (rootful) or `~/.config/containers/storage.conf` (per user).

| Artifact | Path (relative to the storage root) | Source | Notes |
|---|---|---|---|
| **Container list** | `overlay-containers/containers.json` | Disk | id, names, image, **layer**, metadata, created. Podman's equivalent of the `layerdb/mounts` join and #1 combined. |
| **OCI runtime spec** | `overlay-containers/<id>/userdata/config.json` | Disk | Process args, env, capabilities, mounts, namespaces — the podman analog of `config.v2.json` + `hostconfig.json`. |
| **Container log** | `overlay-containers/<id>/userdata/ctr.log` | Disk | podman's default `k8s-file` driver. CRI format: `<RFC3339Nano> stdout F <message>`. **Different format from Docker's JSON-lines** — two parsers, not one. |
| **Image list** | `overlay-images/images.json` | Disk | names, digests, created. |
| **Layer metadata** | `overlay-layers/layers.json` | Disk | Layer parentage and which layer is a container's writable layer. |
| **Layer contents** | `overlay/<layer-id>/diff/**` | Disk | Same shape as Docker's `overlay2/<id>/diff`. |
| **Volumes** | `volumes/<name>/_data/**` | Disk | Same as Docker. |
| **State DB** | `db.sql` (**SQLite**, podman ≥5 default) *or* `libpod/bolt_state.db` (**BoltDB**, podman ≤4 default) | Disk | The version split decides parser scope. **Must be measured on the VM before Option B's scope is fixed** — see §8 step 6. |
| **Rootless registry creds** | `$XDG_RUNTIME_DIR/containers/auth.json` | Disk | Credential material; Q5. |

**Rootless storage-driver wrinkle:** rootless podman may use `vfs` instead of `overlay`/`fuse-overlayfs`
on older kernels. Under `vfs` **every layer is a full copy**, so the same host's layer tree can be an
order of magnitude larger, and the "upper layer is small by construction" assumption behind the Live
tier does not hold. The storage driver is stated in `storage.conf` and inferable from the directory
names present (`overlay/` vs `vfs/`) — read it and cap accordingly.

### 4.3 Free attribution we already have and are throwing away

`/proc/<pid>/cgroup` for any process in a container contains its container id
(`…/docker-<id>.scope`, `…/libpod-<id>.scope`, or a `kubepods` path). `LinuxLiveIocCollector`
**already enumerates every process** and already reads `/proc`. Joining that to `containers.json` /
`config.v2.json` gives "this running process belongs to container X running image Y" with **no
socket, no child process, and no new file reads.** This is the cheapest win in the whole review and
should be called out as a deliberate, separately-scoped follow-on (Q6) rather than folded in.

### 4.4 Deleted and stopped containers — what actually survives

| Event | Config | Log | Writable layer | Volume | Image |
|---|---|---|---|---|---|
| `docker stop` / `podman stop` | ✅ intact, `State.Running=false` + `FinishedAt` + `ExitCode` | ✅ | ✅ | ✅ | ✅ |
| `docker rm` / `podman rm` | ❌ dir unlinked | ❌ unlinked with it | ❌ `overlay2/<mount-id>` tree removed, `layerdb/mounts/<id>` removed | ✅ **survives** unless `-v` | ✅ survives |
| `docker rmi` | — | — | — | — | ❌ layers removed (containerd blobs linger until GC) |

Three consequences:

- **Stopped containers are fully reachable and are the high-value case.** A stopped container is a
  complete, frozen, timestamped record. Nothing special is needed to reach it — it just has to not be
  filtered out by a "running containers" mindset.
- **Removed containers are not reachable through this module.** Once the daemon unlinks the tree, those
  are ordinary deleted files and the only route is the **ext4/jbd2 tier** (`LinuxDeletedCollector`,
  L3), and only until overwrite. This module must say so rather than imply completeness.
- **But three things do survive a removal and are directly emittable as facts:**
  (a) **volumes** — anonymous and named volumes persist unless `-v` was passed, so the removed
  container's *data* is often still there under `volumes/<name>/_data`;
  (b) the **image and its build history**, so "what was pulled and run" is still provable;
  (c) **orphaned layer directories** — an `overlay2/<dir>` with no referent in `layerdb` (unclean
  daemon shutdown, interrupted removal, crash). `docker system prune` exists because these accumulate.
  *"A writable layer is present on disk with no owning container record"* is a genuine, reportable
  fact and is the closest this module gets to recovering a removed container.

---

## 5. Cross-cutting constraints (bind every option below)

### 5.1 No child processes — so UAC's entire approach is off the table
`docker`, `podman`, `nerdctl`, `ctr`, `crictl` are **not available as data sources.** The tripwire test
`OsArtifactsCliIntegrityTests.No_gateway15_module_spawns_a_child_process` enforces this by asserting
zero `FootprintKind.CliChild` entries for the gated module ids, and any new container module should be
added to that test's `AllModuleIds` array as part of the build. Per §4, **nothing forensically
load-bearing is lost** — the CLI is a convenience wrapper over the same JSON files. The CLI *is*
however the correct **verification oracle**, run by hand by the examiner during the real-host gate
(§8) — barred from the product, essential to proving the product.

### 5.2 Never a hardcoded storage root — read the config file, don't shell out
Gateway #15 modules name fixed OS locations rather than discovering them via subprocess. That is
satisfiable here **without** losing correctness, because the overrides are themselves files:

- `/etc/docker/daemon.json` → `"data-root"` (default `/var/lib/docker`)
- `/etc/containers/storage.conf` → `[storage] graphroot=` (default `/var/lib/containers/storage`)
- `~/.config/containers/storage.conf` → per-user `graphroot=`

Relocating `/var/lib/docker` onto a bigger disk is one of the most common Docker admin operations in
existence. A collector that only knows the default path returns a **confident zero** on those hosts —
textbook broken-vs-legitimately-empty. Reading the config is one JSON/INI parse and closes it.

Note also that the examiner's own `XDG_DATA_HOME` is meaningless for resolving a *target* user's
rootless root; the on-disk `storage.conf` is the authority.

### 5.3 The `/var/run/docker.sock` decision — treat as its own call, and the recommendation is **no**

A Unix-socket HTTP call is **not** a child process, so the existing tripwire would not catch it. That
is exactly why it needs deciding here in the open rather than being discovered later in a diff.

**Against opening it:**
- **The daemon is a writer we cannot bound.** A `GET /containers/json` is read-only in *our* intent,
  but it is serviced by a long-running root process that logs the API call (journald or
  `/var/log/docker.log`) and updates its own state. We would be *causing writes to the evidence* by
  proxy, and would have to disclose them without being able to enumerate them.
- **It requires the daemon to be alive**, i.e. the machine to be running. Every artifact in §4 is
  readable from a powered-off disk image too. Choosing the socket makes the module strictly less
  applicable.
- **It means trusting attacker-controlled code.** On a compromised host the daemon is the attacker's
  process. Reading its files means parsing the attacker's *data*; asking the socket means believing
  the attacker's *answers*. A backdoored daemon that hides a container from `/containers/json` cannot
  hide `overlay2/<id>/diff` from a directory walk.
- **It buys almost nothing** (§4.1 row 13): live CPU/memory and `docker top`. `State.Pid` is already
  in `config.v2.json`, and process attribution is already free from `/proc` (§4.3).

**Recommendation: never open the socket.** Record its presence, mode and mtime as a fact (a useful
"the daemon was running" indicator) and stop. If this is ever revisited, it needs its own gateway
amendment, not a code review.

### 5.4 Never walk `merged/`, never mount anything
`overlay2/<id>/merged` is the **live overlayfs mountpoint** for a running container. Walking it (a)
double-counts every lower-layer file, inflating the report with the whole base image; (b) routes every
read through the kernel overlay driver instead of plain ext4; (c) is empty for stopped containers, so
it silently produces divergent results depending on container state. **Walk `diff/` only.**

Equally: **do not reconstruct the merged view by mounting.** container-explorer does this
(`mount -t overlay`), and it is the one part of its design we must reject — mounting modifies the
target's mount table, requires a child process or a syscall we would have to P/Invoke, and is a write.
If a merged view is ever wanted it can be *computed* (upper shadows lower, whiteouts subtract) without
touching the kernel.

### 5.5 Footprint — the honest list for the report
- **atime may move on every file read.** No Linux raw-volume read path exists in this codebase outside
  the ext4/jbd2 block-device tier; everything else uses standard file APIs. Same disclosed posture as
  the whole existing Linux tier (`LinuxArtifactsModule`'s module-level disclosure is the precedent and
  the wording model).
- **On a live host the writable layer is moving under us.** Files can appear and vanish mid-walk; a log
  being appended by the daemon yields a torn tail. The inventory is point-in-time and must say so.
- **`/var/lib/docker` is mode 0710, root-owned.** Already satisfied — the product is elevated-only.
- **Nothing is created.** No mounts, no scratch copies on the target, no daemon contact.
- **Reading a container's log does not require the daemon** and does not perturb it.

### 5.6 Collector discipline
Facts only. `Privileged:true`, `Binds:["/:/host"]`, a binary in the upper layer, a whiteout over
`/etc/passwd` — all of these are *facts*, and every one of them is a severity judgement the
**analyzer** layer makes, not the collector. Same rule that already holds for `LinuxPersistenceCollector`
emitting `exec_start` without deciding whether it is a backdoor.

---

## 6. Architectural options

### Option A — Metadata only (no layer contents)
Parse the JSON/SQLite metadata for Docker and podman: configs, hostconfigs, image inventory, layer
chain, container list, volume *names*. Emit one fact per container, image, volume. No `diff/` walk at
all. Single module, Live tier only.

- **Footprint:** minimal — a few dozen small JSON files, tens to hundreds of KB total. atime only.
- **Speed:** seconds. Genuinely free in a triage budget.
- **Kernel-space:** none. Pure user-space file reads.
- **Gap:** it does not deliver the row's headline. The examiner learns *what ran* and never *what it
  did*. The dropped payload in the writable layer — the reason L4 exists — is not collected. Also
  leaves the whiteout/deletion evidence entirely unaddressed.

### Option B — Metadata + bounded writable-layer inventory (Live) / full layer, log and whiteout parse (Lab) — **✅ RECOMMENDED**

Two registry-visible modules, mirroring the `windows.eventlogs` / `windows.eventlogs.lab` split that
Gateway #20 established one gateway ago.

**`linux.containers` (Live tier)** — bounded by construction, safe for on-scene:
- Runtime discovery + storage-root resolution via config files (§5.2); explicit *"no container runtime
  found"* disclosure when nothing resolves.
- All of §4.1 rows 1, 3, 4, 6, 7, 8, 12 and all §4.2 metadata — pure JSON/SQLite parse.
- **Writable-layer *inventory* only**: for each container's `diff/`, walk and emit path, size, mtime,
  and depth-capped counts. **No hashing, no content read.** The upper layer is small by construction
  (a container that writes GBs to its own layer is itself the finding, and the cap catches it).
- **Log tail only**: last *N* lines / capped bytes, reusing the exact `LinuxTextLogReader` discipline
  (`TakeLast`, not `Take` — that reader's own doc comment records the head-vs-tail bug this would
  otherwise reproduce, plus its `MaxLineLengthChars` guard against a single crafted mega-line).
- Volume *inventory* (name, path, size, mtime) — not contents.

**`linux.containers.lab` (Lab tier, `LabOnly => true`)** — the enormous half:
- Full `*-json.log` / `ctr.log` parse, every record, both formats.
- **Full image-layer content enumeration + hashing**, handed to the existing FileCategory / hash /
  NSRL-suppression pipeline. NSRL suppression matters *more* here than anywhere else in the product:
  an image layer is a stock distro rootfs and is almost entirely known-good, so suppression is what
  turns "300,000 files" into a reviewable delta.
- **Whiteout enumeration** in the writable layer (deleted-with-filename evidence — see Q3).
- Volume content walk; buildkit / containerd blob store where reachable.

- **Footprint:** identical in kind to Option A, larger in extent — many more files touched, so many
  more atimes moved, disclosed as one module-level statement. Still nothing written.
- **Speed:** Live tier in seconds on a normal host. Lab tier is a full-tree walk and is explicitly not
  a triage-path cost.
- **Kernel-space:** none, in either tier. Reading `diff/` is a plain ext4 read; the overlay driver is
  never engaged (§5.4).
- **Cost:** two log formats, the BoltDB question (§6.4), and the whiteout-detection question (Q3).

### Option C — Option B plus live daemon-socket enrichment
As B, plus a Unix-socket HTTP client against `/var/run/docker.sock` / the podman API socket for live
state.

- **Rejected**, on the §5.3 reasoning: it buys live CPU/memory and nothing else, costs daemon-side
  writes we cannot enumerate, requires trusting attacker-controlled code on the seized host, makes the
  module inapplicable to powered-off targets, and would slip past the existing child-process tripwire
  unnoticed. Recorded here explicitly so it is not quietly reintroduced later as "just an enrichment."

### 6.1 Module placement — `linux.containers`, not part of `linux.artifacts`
CLAUDE.md's rule is *one artifact = one module*. Containers are not one artifact — they are a family,
exactly as `linux.artifacts` is a family of six sub-collectors behind one registry-visible parent.
The established shape applies directly: **one parent module fanning out to sub-collectors via
`ArtifactTierRunner.RunAsync` per-tier fault isolation**, plus a `.lab` sibling.

It should be **its own module, not a seventh tier inside `linux.artifacts`**, because:
1. **Gateway #20 precedent.** EVTX split out of `windows.artifacts` for the same reasons, approved
   2026-08-21. Consistency here is cheap and the precedent is one gateway old.
2. **Skippability.** Most Linux hosts run no containers. A separate module can be deselected, and more
   importantly can emit a single clean *"no container runtime found"* disclosure instead of six silent
   empty tiers.
3. **The module id is the licence-tier boundary.** The Lab half has to be separately gateable.
4. `linux.artifacts` is already six tiers and a different gateway's remit.

Registration goes in `ModuleRegistration.RegisterDefaults` alongside the existing pairs. Both new ids
should be added to `OsArtifactsCliIntegrityTests.AllModuleIds` so the no-child-process and
no-write assertions cover them from day one.

### 6.2 Reuse `BrowserHomes.ResolveHomeDirectories` for rootless podman — **yes, verbatim**
This is not a close call. The helper already solved precisely the bug this would otherwise reproduce:
its own doc comment records that under `sudo` — *the tool's only supported mode* — `HOME` is `/root`,
so a current-user-only scan enumerated neither `/home/priyanshu` nor `/home/evidence2` and reported
zero facts while disclosing full coverage. Rootless podman lives at
`<home>/.local/share/containers/storage` under **every** user home. A single-home implementation would
return zero containers on a host where every container is rootless, with a disclosure claiming
otherwise — the worst version of the broken-vs-empty trap, for the second time, in the same place.

Two additions on top, both file-based and both inside the Gateway #15 rules (§5.2): read
`~/.config/containers/storage.conf` for a per-user `graphroot` override, and the rootful
`/etc/containers/storage.conf` / `/etc/docker/daemon.json` equivalents.

### 6.3 Live vs Lab boundary, stated as a rule
> **Live collects metadata and the *upper* layer. Lab collects the *lower* layers.**

The upper layer is the container's own delta and is small by design; the lower layers are entire
distro images. That single sentence is the whole split, it is defensible in a report, and it maps
cleanly onto "what an attacker put there" vs "what the vendor shipped."

### 6.4 BoltDB — the one scope decision inside Option B
`volumes/metadata.db`, `network/files/local-kv.db`, containerd's `meta.db` and podman ≤4's
`bolt_state.db` are all **BoltDB**, a Go-specific B+tree page format. **No vetted managed C# reader
exists**, so Gateway #15 §6.3's reuse rule has nothing to point at, and hand-rolling it is a real
parser project with real format risk.

**Recommended v1 scope: JSON and SQLite only.** Everything in §4 that carries triage weight for Docker
and podman ≥5 is JSON or SQLite; the BoltDB stores hold volume/network metadata that is largely
reconstructable from `volumes/<name>/_data` and `hostconfig.json`'s `Binds`. **BoltDB stores must be
detected and disclosed by name as present-but-unparsed** — never silently skipped. That is the direct
lesson of L3: a silent zero reads as "nothing there," and naming the format is the difference between
a disclosed ceiling and a bug.

The real casualty is **containerd-only hosts (Kubernetes nodes)**, where the metadata is BoltDB and
there is no JSON fallback. That is a legitimate v1 ceiling but it must be stated as one, in the
report, by name.

---

## 7. Open questions for approval

> ### ⛔ Q1 AMENDED 2026-09-02 — "Lab = full logs" is SUPERSEDED. See §8 below.
> The rest of the 2026-08-22 approval stands unchanged. Only the **log-body** half of Q1 changed:
> container stdout/stderr is no longer collected in full in either tier. Everything else Q1 approved —
> two modules, Live metadata + upper-layer inventory, Lab full layers + whiteouts + hashing — is
> untouched, as are Q2–Q7.

> ### ✅ APPROVED BY USER 2026-08-22 — build the Recommended Option (B).
> Every question below is answered by that approval, taking each recommendation as written:
> **Q1 yes** — two modules, Live = metadata + upper-layer inventory + log tail, Lab = full layers,
> full logs, whiteouts, hashing. **Q2 confirmed hard no** — no `/var/run/docker.sock`, and revisiting
> it needs a gateway amendment, not a code review. **Q3 → option (b)**, the BCL-only whiteout
> heuristic, with the real exception and errno **measured on the aarch64 host before it is trusted**
> and the mechanism disclosed in the report; no `lstat` P/Invoke. **Q4 → JSON + SQLite v1 scope**,
> with the BoltDB (containerd/Kubernetes, podman ≤4) ceiling disclosed by name, not silently empty.
> **Q5 → presence and key names only, never secret values**, matching `LinuxSshCollector`.
> **Q6 → separate follow-on** — `/proc/<pid>/cgroup` attribution lives in `LinuxLiveIocCollector`
> under a different gateway; it is cheap and worth doing, but not inside this build's diff.
> **Q7 confirmed** — LXC, systemd-nspawn and rootless *Docker* are a deliberate, disclosed v1 ceiling.

### The questions as originally posed

- **Q1 — Option B as scoped?** Two modules (`linux.containers` + `.lab`), Live = metadata + upper-layer
  inventory + log tail, Lab = full layers + full logs + whiteouts + hashing.
- **Q2 — Socket: confirm the hard no** (§5.3), including that revisiting it requires a gateway
  amendment rather than a code review.
- **Q3 — Whiteouts: build in v1, or defer?** An overlayfs whiteout is a **character device with device
  number 0/0 and the same name as the hidden file** — *not* the `.wh.`-prefixed AUFS/OCI-tarball
  convention (Docker converts `.wh.` entries to real whiteouts on unpack). Opaque directories carry the
  `trusted.overlay.opaque="y"` xattr. A whiteout in a container's **upper** layer is the container-native
  equivalent of a deletion record *with the filename attached* — the highest-value deleted-file signal
  in this entire artifact family. **The problem is detection from .NET:** the BCL exposes no `st_mode`
  file-type or `st_rdev`, so this needs either (a) a `libc` `lstat` P/Invoke, which carries real
  `struct stat` layout risk across aarch64/x86_64 and glibc/musl — exactly the class of assumption this
  repo has been bitten by before; or (b) a BCL-only heuristic: entry enumerates, not a directory, not a
  symlink, `FileInfo.Length == 0`, and `File.OpenRead` fails (device major 0 has no registered driver
  → `ENODEV`). **Recommendation: (b)**, with the actual exception and errno **measured on the real
  aarch64 host before it is trusted**, and the mechanism disclosed in the report.
- **Q4 — BoltDB:** accept the JSON+SQLite v1 scope with a disclosed containerd/Kubernetes ceiling
  (§6.4), or fund a BoltDB reader as part of this build?
- **Q5 — Credential material:** `~/.docker/config.json` `auths` and `$XDG_RUNTIME_DIR/containers/auth.json`
  contain base64 registry credentials, and `Config.Env` in `config.v2.json` routinely contains
  plaintext API tokens. **Recommendation: emit the *presence* and the *key names*, never the secret
  values**, matching how `LinuxSshCollector` reports key presence and type rather than key material.
  Confirm.
- **Q6 — `/proc/<pid>/cgroup` process→container attribution (§4.3):** free, no new reads, but it lives
  in `LinuxLiveIocCollector`, a different module under a different gateway. In scope here as a
  cross-module amendment, or a separate follow-on?
- **Q7 — LXC / systemd-nspawn / Docker rootless:** UAC covers LXC, and Docker also has a rootless mode
  (`~/.local/share/docker`). Out of v1 scope as recommended. Confirm, so the ceiling is deliberate.

---

## 8. Real-host verification plan — and its honest cost

Per CLAUDE.md's Real-Host Verification Gate. **The test VM (Ubuntu 26.04 aarch64) currently has no
docker, no podman, no `/var/lib/docker`, no `/var/lib/containers`** — user-verified. So *every*
candidate path fails `Directory.Exists` today, which is exactly the condition CLAUDE.md defines as
"broken, not empty." **This module cannot be verified at all until an estate is seeded**, and the
seeding is the largest of any Linux row so far: L1 and L3 each needed one loop-mounted volume; this
needs a working container estate across **four distinct storage roots**.

**Required seeding, in order:**

1. **Rootful Docker.** `apt install docker.io` → creates `/var/lib/docker` with the overlay2 driver.
   **Requires network on the VM** to pull an image, or a `docker save`/`load` tarball sideloaded from
   the examiner's machine. (Offline-first governs the *product*, not the *fixture* — but the
   dependency should be stated.) **Images must be arm64**; a seeded amd64 image silently fails to
   start and leaves a created-but-never-run container, which would look like a collector bug.
2. **All four container lifecycle states**, because each proves a different code path:
   - **running**, with a file written inside (`echo payload > /tmp/x`) → proves the
     `layerdb/mounts` → `overlay2/<mount-id>/diff` join actually resolves and the file appears;
   - **stopped** → proves `State.Running=false`, `FinishedAt`, `ExitCode` are read correctly;
   - **removed** (`docker rm`) → proves what genuinely disappears, and that the orphan-layer detection
     and the "removed containers are out of reach, see the ext4 tier" disclosure are honest;
   - **a container that deleted an image-supplied file** (`rm /etc/hostname` inside) → **the only way
     to verify Q3's whiteout heuristic against a real char device 0/0 on real aarch64.**
3. **Volumes and binds:** one named volume with content, one anonymous volume, one host bind mount →
   proves `hostconfig.json` `Binds` parsing and the volume-survives-`rm` claim in §4.4.
4. **Log volume above the cap:** a container that writes more stdout than the Live tail cap → proves
   the cap holds *and* that the tail (not the head) is kept. `LinuxTextLogReader`'s doc comment records
   that this exact bug shipped once already, with a disclosure claiming the opposite behaviour.
5. **Rootless podman — separately and necessarily.** `apt install podman`, then run containers as a
   **non-root** user. **Installing rootful docker proves nothing whatsoever about this path.** Seed it
   under **two** homes (`/home/priyanshu` and `/home/evidence2` both already exist per
   `BrowserHomes`'s own comment) — with one home, the single-home bug §6.2 warns about would pass the
   test undetected.
6. **Rootful podman at least once** → proves `/var/lib/containers/storage`, **and establishes which
   podman major version Ubuntu 26.04 ships.** That decides `db.sql` (SQLite, parseable today) vs
   `bolt_state.db` (BoltDB, out of v1 scope per §6.4). **Measure this before Option B's scope is
   finalised** — it can move podman from "fully covered" to "partially disclosed" on the flagship
   distro.
7. **A relocated data-root:** set `"data-root": "/srv/docker"` in `/etc/docker/daemon.json` for one run
   → proves the §5.2 config-override read. Without this step the collector is unverified against the
   single most common real-world Docker deployment variation.
8. **Tripwire tests** (the CLAUDE.md pattern, skipping cleanly off-Linux):
   - if a runtime storage root resolves, assert **at least one** candidate path beneath it exists —
     a collector whose paths all fail `Directory.Exists` is broken, not empty;
   - assert a host with **no** runtime produces an explicit "no container runtime found" disclosure
     rather than silence;
   - add both module ids to `OsArtifactsCliIntegrityTests.AllModuleIds`.
9. **Reconcile against the vendor CLI, by hand** — the same method W1/W2/W3/L1 used:
   `docker inspect <id>` vs. our per-field facts; `docker logs <id> | wc -l` vs. our record count;
   `podman inspect` likewise. The CLI is barred from the product (§5.1) and is precisely the right
   oracle for proving it.

**Honest cost estimate:** one dedicated VM session; network access (or a sideloaded image tarball);
two runtimes × two privilege modes = **four storage roots**, each seeded with four lifecycle states,
plus volumes, an oversized log, and a relocated data-root. Realistically **half a day of VM work
before a single line of collector code can be trusted** — and per CLAUDE.md, until that seeding
exists, any "it returned empty" result from this module is indistinguishable from a total failure and
**must not be reported as working.**

---

## 9. Gateway Stop

> "Please review this structural gap analysis and blueprint comparison. Once you approve or modify these requirements, I will provide the step-by-step C# architecture plan and execution blocks to build this module from scratch."

---

## 10. Measured amendment 2026-08-22 — the real layout on a seeded host, and where §4 was wrong

§4's artifact catalog was written from documentation. The VM was then seeded for real (Docker 29.1.3,
podman 5.7.0, Ubuntu 26.04 aarch64, four storage roots, five containers each) and measured. **The
podman half of §4 holds. The Docker half does not.**

### 10.1 Docker 29 is containerd-backed — `image/overlay2/layerdb` does not exist

§4.1 built the whole Docker plan on `image/overlay2/layerdb/mounts/<id>/mount-id`, calling it "the
non-obvious join without which `overlay2/` is just hashed directories with no owner". Measured:

```
Storage Driver: overlayfs          <- NOT overlay2
/var/lib/docker: buildkit containers engine-id network plugins rootfs runtimes swarm tmp volumes
```

There is **no `image/` directory and no `overlay2/` directory at all.** Docker 29 defaults to the
containerd-backed image store, so image and layer metadata live in
`/var/lib/containerd/io.containerd.metadata.v1.bolt` — **BoltDB**, the exact format §6.4 scoped out
as an optional ceiling. It is not optional any more; on modern Docker it is the *only* route to the
container→writable-layer join. Layer bytes themselves sit under
`/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/<n>/{fs,work}`.

`/var/lib/docker/rootfs/overlayfs/<container-id>/` does exist and *is* keyed directly by container
id — but measuring it shows `bin/ etc/ usr/ lib/` present, i.e. it is the **live merged mount**, not
an upper layer. §5.4 already forbids walking `merged/` and that prohibition applies here unchanged.
Only running containers have one; it disappears on stop.

**What Docker still gives up freely, verified in `config.v2.json`:** `Name`, `State.ExitCode` (42 on
the seeded stopped container), `State.FinishedAt`, `Image` (sha256 digest), `Config.Image`
(`busybox:latest`), `ImageManifest`, `LogPath`, `MountPoints`, `NetworkSettings`, plus
`hostconfig.json` and `<id>-json.log` beside it. There is **no** mount-id or layer-id field, so image
*identity* is free and layer *contents* are not.

### 10.2 Podman is fully reachable from plain JSON — better than §4.2 assumed

`overlay-containers/containers.json` carries the join in the record itself:

```
keys: ['created', 'flags', 'id', 'image', 'layer', 'metadata', 'names']
```

That `layer` field is the container→layer join, needing no database at all. `overlay/<layer>/diff/`
is then the genuine **upper** layer — measured on the running container as exactly
`etc/ proc/ run/ sys/ tmp/`, not a merged rootfs — and the seeded payload was found at
`overlay/9404ae27…/diff/tmp/evil.sh`.

**Whiteouts are real and Q3's premise is confirmed.** The seeded `rm -f /bin/vi; rm -rf /var/spool`
produced, in that container's upper layer:

```
c--------- 3 root root 0, 0 …/diff/var/spool
c--------- 3 root root 0, 0 …/diff/bin/vi
```

Character devices, major/minor **0/0**, carrying the deleted file's own name — a deletion record with
the filename attached, exactly as §4.4 predicted. Q3's approved BCL-only heuristic can be measured
against these two known-good entries rather than trusted blind.

podman 5.7.0 also means **SQLite `db.sql`, not BoltDB** (§6.4's podman ≤4 concern does not apply on
this distro), and rootless storage under both seeded homes confirms §6.2's `BrowserHomes` reuse.

### 10.3 Scope consequence — build now, and what is deliberately deferred

Nothing here invalidates Option B; it moves one tier of it behind a format this build does not read.

| Runtime | Metadata, state, logs, mounts, volumes, image identity | Writable-layer contents + whiteouts |
|---|---|---|
| **podman** (rootful + rootless) | ✅ built | ✅ built |
| **Docker 29** (containerd-backed) | ✅ built | ⚠️ **deferred — needs a containerd BoltDB reader** |

The Docker layer ceiling is **disclosed by name** in the footprint — never a silent empty — stating
that container metadata was collected in full and that layer contents require a store this build does
not parse. That is the honest form; a Docker host must not read as "no dropped files" when the truth
is "we could not look".

**Open decision for the user:** fund a read-only containerd **BoltDB** reader (no vetted managed C#
library exists, so it falls under §6.3's hand-roll carve-out, the same one `JournaldParser` was built
under — roughly a bounded B+tree page walk), which would close the Docker layer tier *and* unlock
containerd/Kubernetes hosts generally. Or accept podman-only layer coverage as a disclosed v1 ceiling.

---

## 11. Build record 2026-08-22 — what running it corrected

Both modules are built, registered and real-host verified. Two more §7/§10 assumptions were wrong and
were only visible because the modules were run on a seeded host, not because a test failed.

### 11.1 Q3's errno was wrong — ENXIO, not ENODEV

§7 Q3 reasoned that an overlayfs whiteout would fail `File.OpenRead` with **ENODEV**, "device major 0
has no registered driver". Measured against the two known-good seeded whiteouts with an elevated
probe: `System.IO.IOException`, *"No such device or address"*, **errno ENXIO (6)**. The heuristic
still worked, because both land in the same `catch (IOException)` — but the *disclosed mechanism*
would have named the wrong errno in an evidence report until it was measured.

Reviewing the first cut also found the catch was **too broad**: any `IOException` returned `true`, so
an unrelated I/O failure would have been reported as a **deletion record with a filename attached**.
That is the same evidence-fabrication class as the ext4 tier's 2,414 phantom deleted files. It now
matches only the two errnos that actually mean "no such device" (ENXIO 6, ENODEV 19 — .NET puts the
raw errno in `HResult` on Unix) and returns `false` for anything else. Re-verified after tightening:
all **6** whiteout facts (`bin/vi` + `var/spool` × 3 podman roots) still detect.

### 11.2 podman's `containers.json` carries no state — and `db.sql`'s summary columns lie

§10.2 measured `containers.json`'s keys and stopped there. It holds **identity only** — no running
flag, no exit code. State lives in `db.sql`'s `ContainerState` table, where the **`State` and
`ExitCode` summary columns are stale**: both read 0 for a container that had measurably exited 42.
Only the embedded `JSON` blob in that row is truthful. The collector parses the blob.

`running` is deliberately left **null** rather than inferred for a live container: the blob omits the
key instead of setting `exited: false`, and a collector must not turn an absent key into a positive
claim. `pid`, `started_at` and the `finished_at` sentinel already establish liveness for a reader.

### 11.3 The licence gate returned zero facts, silently

The first VM run produced **0 facts**. Neither new module id was in `DevProvisioning.DefaultTable()`,
so the licence gate refused both — and a refused module is indistinguishable from a module that found
nothing. Entitled (`linux.containers` → STANDARD, `linux.containers.lab` → FULL), `entitlements.bin`
resealed with the existing dev key, and the dev-anchor pin in `Directory.Build.targets` updated to
match. **Any new module needs this step**, or it ships as a silent no-op.

### 11.4 Verified on the real host

Four storage roots (docker rootful, podman rootful, podman rootless × **both** seeded homes, via
`BrowserHomes.ResolveHomeDirectories` per §6.2). Reconciled **20 = 20** against `docker ps -a` and
`podman ps -a` on all four. `fs-stopped` reports **exit 42** on every root; Docker `fs-running` reports
running. The dropped payload surfaced in the upper-layer inventory of all 3 podman roots. Log facts
carry `FORENSIGHT-LOG-TAIL-MARKER`, proving **tail**, not head, with the cap disclosed per file.
`rootfs/overlayfs` appears in **zero** facts — §5.4 proven, not merely claimed. `/var/run/docker.sock`
presence is recorded by `stat()` only, never opened (§5.3).


---

## 8. AMENDMENT — container log volume, operator decision 2026-09-02 (IMPLEMENTED)

**This formally overrides §7 Q1's "Lab = full logs".** Unbounded container log reads are no longer the
default in either tier. Full analysis and options in
`docs/decisions/linux-container-log-volume-amendment.md`; the operator selected **Option B and extended
it with a security-indicator allowlist**. Implemented in `ForenSight.Modules.Linux.ContainerLogRules`.

### 8.1 What was measured

`linux.containers.lab` produced **21,414 `Docker Container Log` facts** — the largest single bucket left
on Linux. Re-measured on the live VM, **all of it synthetic**: `LOGLINE-<n> padding…` ×20,001 and
`heartbeat` ×1,411. Docker's default `json-file` driver applies no rotation limit unless configured, so
that is a floor, not a ceiling.

### 8.2 Why the log body needs a content rule when nothing else here does

Every other dismissal rule in this codebase keys on a field the record carries — a Windows event ID,
journald's `_COMM`, a syslog producer, a vendor file identity. A container log line is
`{"log":"<arbitrary string>",…}`: no producer, no meaningful severity, so `heartbeat` and
`POST /admin/upload.php 200` are structurally identical. The rule therefore keys on CONTENT, which is
why it is an explicit enumerated allowlist rather than an inferred heuristic.

### 8.3 The rule

A line is collected only if it matches one of nine enumerated indicators, and the rule that matched is
written onto the fact as `matched_rule`:

| Rule | Recognises |
|---|---|
| `secret-exposure` | private keys, AWS/GitHub/Slack tokens, `*password*`/`*secret*`/`*api_key*` assignments, `Authorization:` headers |
| `auth-failure` | authentication/authorization refusal, `pam_unix`, failed password, HTTP 401/403 **in status context** |
| `privilege-escalation` | `sudo`/`su`/`pkexec`/`doas`, setuid/setcap, user administration, `uid=0`, `CAP_*`, `--privileged`, `/etc/{sudoers,shadow,passwd}` |
| `container-escape` | runtime sockets, `release_agent`, `nsenter`/`unshare`/`chroot`/`pivot_root`, `/proc/{self,1}/*`, host mounts, `CVE-` |
| `shell-execution` | shells and `-c`/`-i` invocations, `/dev/tcp/`, `mkfifo`/`socat`/`ncat`, interpreter one-liners, `base64 -d`, `curl`/`wget` |
| `web-attack` | requests to admin/upload/login/manager endpoints, dot-file probes, traversal, SQLi/XSS shapes, scanner user-agents, webshell names |
| `persistence` | crontabs, `authorized_keys`, `rc.local`, systemd unit writes, `LD_PRELOAD`/`ld.so.preload` |
| `exfiltration` | `scp`/`rsync`/`tftp`, `.onion`/`torsocks`/`ngrok`, paste and collaborator services, archive-and-send |
| `error-fault` | error/failed/denied/refused/fatal/panic/exception/OOM/crash — **the broad sweep, deliberately LAST** so specific rules name the fact first |

Matching lines are then capped at **5,000 per container, oldest dropped first**. The rules run over the
WHOLE readable file and the cap is applied to what MATCHED — so an indicator 200,000 lines back is still
found, and the budget is spent on security-relevant output rather than on whatever sat at the end.

### 8.4 The metadata record

Every log file yields a `Container Log Summary` fact (one per container, bounded): `runtime`,
`container_id`, absolute `source_file` **on the target**, `total_lines`, `size_bytes`, `lines_scanned`,
`lines_collected`, `dropped_no_indicator`, `dropped_operational_noise`, `dropped_over_cap`,
`truncated`, `read_truncated`, `rules_applied`, `matched_rules`, `max_lines_per_container`. The
footprint additionally prints the whole ruleset, once per scan, so the exhibit states the rules it was
produced under.

### 8.5 Reversal, and the limitation that is stated rather than implied

`--all-container-logs` restores the unfiltered, uncapped read. The limitation is disclosed in the
footprint, the CLI help and the class doc: **the keyword/PII/known-hash analyzers run over collected
facts**, so an unmatched line is not merely absent from the report — it is never offered to the matching
engine, and nothing else in this tool reads the container storage root.

### 8.6 What is explicitly NOT affected

Container identity, creation/start/finish/exit state, image digest and reference, bind mounts,
privilege and network posture, capabilities, volumes, the writable upper layer and its whiteouts are
collected in FULL, unchanged. Verified by running the same host with and without the opt-out: `Docker
Container` 5/5, `Podman Container` 15/15, `Podman Upper Layer` 144/144, whiteouts 6/6, volumes and layer
content identical in both modes.

### 8.7 One structural consequence

The Lab tier no longer re-reads container logs. Its only remaining log differentiator WAS Q1's "full
logs"; with one ruleset and a byte-bounded reader that reads the whole file either way, a second pass
only re-classified the same bytes and emitted a **second identical `Container Log Summary` per
container** — measured on the real host as 10 summaries for 5 logs. Logs are now collected once, by the
Live `linux.containers` module, and the Lab tier discloses that by name.

### 8.8 Real-host verification

Ubuntu 26.04 ARM64 VM, 2026-09-02, elevated:

| | ruled (default) | `--all-container-logs` |
|---|---:|---:|
| `Docker Container Log` facts | **0** | 21,414 |
| `Container Log Summary` facts | 5 | 5 |
| total scan facts | 55,554 | 76,978 |

Zero collected lines is *verifiably* legitimate on that host — the raw logs were read directly and hold
only `LOGLINE-*` padding, `heartbeat`, `stopping` and `bind-data`. Because "correct-but-empty" and
"broken" look identical (CLAUDE.md's verification gate), the ruleset was ALSO proved positively: a
disposable fixture container log carrying one line per category was placed in the real docker root,
scanned, and removed. All nine categories fired, each line carrying the right `matched_rule`, with
`heartbeat` dropped as noise, `Listening on port 8080` dropped as no-indicator, and **`healthcheck
failed` KEPT** — confirming indicators are evaluated before the noise patterns on real data.

Two defects were found by that run and by probing the ruleset against 200,000 synthetic lines, neither
of which any unit test had caught:

1. **A bare `\b401\b`/`\b403\b` matched `LOGLINE-401`** and reported it as an authentication failure.
   HTTP status context is now required.
2. **`AWS_SECRET_ACCESS_KEY=…` was missed.** `\bsecret\b` cannot match inside that name because `_` is a
   word character, so there is no boundary. The unit test used `DB_PASSWORD=` and passed. Credential
   keywords now allow a sub-token on both sides.
