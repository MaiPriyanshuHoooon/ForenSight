# Gateway #11 — AMENDMENT: FileVault Deleted-File Recovery (via mounted/unlocked FS)

> **Status:** ✅ **APPROVED 2026-08-05 — Option C, Q1–Q7 LOCKED.** Amends `docs/decisions/deleted-file-recovery.md` §6 (the
> macOS APFS tier). Targets the single remaining 🔥 Critical row in `docs/DEFERRED-FEATURE-MATRIX.md`
> ("FileVault deleted files") plus its tightly-coupled 🟠 High prerequisite ("Folder → device resolve").
>
> **Inherits, does not re-argue:** collectors-emit-facts / analyzers-score, read-only + no-timestamp-
> mutation (Planning.md §3–4), runtime-OS-gating, argument-array-only process spawn, honest-footprint
> disclosure, and the existing `MacDeletedCollector` raw-APFS-traversal machinery (container → container
> omap → volume superblock → FS-tree walk → snapshot-vs-live diff) which stays as-is for the
> non-FileVault case.

---

## 0. The question this amendment answers

`MacDeletedCollector` (`src/ForenSight.Modules/crossplatform/MacDeletedCollector.cs`) opens the **raw
device** (`ResolveDevice`, line ~469 — accepts only `/dev/...` or an existing raw-image file) and walks
APFS B-trees directly. On the dev host (FileVault ON) this correctly recovers **nothing**: the container
superblock (NXSB) parses fine, but the volume superblock (APSB) and everything under it — B-trees, file
data, snapshot metadata — reads back as ciphertext. That is disclosed honestly today, not hidden. But
**most real seized Macs run FileVault** (Apple Silicon defaults strongly toward it, and enterprise MDM
frequently forces it), so today's collector's real-world deleted-file recovery rate on macOS is close to
zero. This amendment asks: **given a booted, unlocked FileVault Mac, is there ANY read path that reaches
plaintext deleted-file evidence, and at what cost to the read-only/no-target-write contract?**

---

## 1. How tier-one tools handle this

| Tool | Cold/raw image of a locked FileVault disk | Live, unlocked, running Mac |
|---|---|---|
| **Magnet AXIOM** | Decrypts a **captured image** if it has the recovery key/password/institutional key (offline, post-acquisition) — not a live-mount technique | AXIOM/Cyber has a live **macOS agent/collection kit** that runs ON the unlocked machine and reads through the mounted, already-decrypted filesystem — same posture as any live-response tool |
| **Cellebrite Digital Collector (MacQuisition)** | Requires the recovery key/password for an offline image; cannot read ciphertext blindly | Ships specifically as a **bootable/live collector run on the target Mac** — its entire value proposition for FileVault Macs is running while the volume is unlocked, i.e. going through the OS's own decrypt path, not raw block reads |
| **Magnet OUTRIDER** | N/A — OUTRIDER is on-scene triage only, no offline imaging step | Runs live on the seized, powered-on machine exactly like ForenSight does; for an unlocked FileVault Mac it reads via the standard file APIs (mounted, decrypted) for its live artifact sweep — it does **not** attempt raw-device APFS parsing at all |
| **KAPE** | N/A (Windows-first; Mac collectors are lighter) | Same logical-layer posture — reads via the live, mounted FS |
| **FTK/EnCase (imaging tier)** | Full raw/E01 image + **offline FileVault decryption given the password or the escrowed recovery key**, in the lab, not on-scene | — |

**The pattern that matters for us:** every tool that operates *live, on-scene, on an unlocked machine* —
which is ForenSight's exact operating model — gets past FileVault by **going through the OS's own
already-unwrapped decryption path** (mounted filesystem, live agent), never by racing raw ciphertext
bytes off the block device. Raw-device parsing (what `MacDeletedCollector` does today) is exactly the
**cold-image** technique, and cold-image tools all require the actual key/passphrase to decrypt — which
we don't have and are not proposing to obtain. There is no tier-1 precedent for "read FileVault ciphertext
raw and make sense of it" because that isn't a technique anyone has — it's cryptographically the
correct dead end, and it's why our own build correctly returns nothing today.

## 2. Open-source baseline

- **AutoMacTC / UAC** — both explicitly assume they run *live on the unlocked machine* and collect via
  normal file-system paths (they invoke `find`, `stat`, `plutil`, `sqlite3` against live mounted paths).
  Neither attempts raw APFS parsing at all; when a target is FileVault-locked and not the running host,
  both simply can't reach it — same ceiling, less capability than us on the *unencrypted* case (we still
  keep our raw B-tree tier for that).
- **apfs-fuse** — reads a **raw** APFS container/image and needs the **volume key** (password-derived or
  the recovery key) passed in explicitly to decrypt an encrypted volume for FUSE-mounting; it does not,
  and structurally cannot, read ciphertext without that key. Confirms: raw-device APFS tooling requires
  the key, full stop — there is no bypass.
- **The Sleuth Kit (APFS support)** — same story: TSK's APFS pool support decrypts only when given a
  password/recovery key; otherwise it reports the volume as locked and returns nothing.
- **Consensus:** every open-source APFS parser treats "raw bytes + no key" as an unconditional dead end.
  None of them offer a fourth way. The only way any tool — commercial or open-source — gets plaintext
  off a FileVault volume without the key is by **going through the OS while it's unlocked**.

## 3. Magnet OUTRIDER cross-reference (weighted heaviest)

OUTRIDER's whole operating model is "plug into a running, logged-in machine, sweep fast, leave." For
macOS targets it reads live artifacts through the mounted filesystem — the same posture Gateway #1–#10
already gave our own macOS collectors (`Environment.GetFolderPath`, normal `File`/`Directory` APIs) for
everything *except* deleted-file recovery, which alone went to raw-device parsing because that's the only
way to see something the live filesystem view doesn't show (a name no longer present in the live
directory tree). OUTRIDER does not attempt on-scene deleted-file *carving* or *raw metadata recovery* on
macOS at all — for the Mac specifically its "quick win" tier does not extend below the live mount. Our
Gateway #11 push beyond that (matching KAPE/TSK's raw MFT-equivalent ambition) is why we hit the wall
OUTRIDER simply doesn't try to climb. The takeaway for OUTRIDER-parity purposes: **matching or exceeding
OUTRIDER on FileVault Macs only requires reaching the live, mounted view — which is a lower bar than what
we already attempted with raw parsing.**

## 4. The three candidate mechanisms — answered

### 4.1 Mounting local APFS snapshots read-only (`tmutil` + `mount_apfs -s`)

- **Does it work?** Yes, in principle, on a booted/unlocked Mac with local Time Machine snapshots
  present. `tmutil listlocalsnapshots <mountpoint>` enumerates snapshot names (kept ~24h by default,
  purged under disk-space pressure — same ceiling already disclosed for the raw-snapshot-diff tier).
  `mount_apfs -o ro,nobrowse -s <snapname> <device-or-mountpoint> <new-mountpoint>` mounts that snapshot
  read-only, `nobrowse` keeps it out of Finder/`diskutil list` casual view.
- **Root required?** Yes — mounting any volume/snapshot requires root, consistent with everything else
  in this codebase already being elevation-gated for raw/privileged operations.
- **SIP impact?** SIP protects specific **system-owned paths** from modification (blocking things like
  `mount -uw /` to remount root read-write, or writes under `/System`). A **read-only** mount of a
  snapshot onto an **arbitrary, non-system mountpoint** (i.e., a directory we create under `--output`) is
  a different operation — it is not documented as SIP-restricted, and multiple sysadmin references
  (Time Machine snapshot-browsing guides) show this working on SIP-enabled, stock macOS. **`[TK]`** — not
  independently verified on a real Sonoma/Sequoia host in this session; the test that would settle it:
  `sudo mount_apfs -o ro,nobrowse -s <snap> /System/Volumes/Data /tmp/testmount` on a real machine with
  SIP on, then confirm read access and a clean `umount`.
- **Full Disk Access (TCC)?** Likely required for the invoking process (same class of prompt-and-skip
  ceiling already documented for Safari history / Keychain reads in Gateways #1–#2). **`[TK]`** — needs
  a real-host check of whether TCC gates `mount_apfs` itself or only the subsequent file reads.
- **Does it work on the Data volume specifically?** Yes — since Catalina's System/Data volume-group
  split, Time Machine local snapshots cover the **volume group**, and the Data volume (where nearly all
  user files live) is snapshotted and mountable the same way as the System volume. This is the volume
  that matters for deleted-file recovery.
- **What does it change on the target?** (a) A **mount table entry** — an in-kernel, in-memory structure
  (visible via `mount`/`diskutil list` while active); this is **not a write to the target's persistent
  disk**, but it IS a live state mutation on the running system, in the same class as spawning a process
  or loading the §8 RAM-acquisition driver — both already treated as disclosed footprint, not a hard
  violation, elsewhere in this codebase. (b) A **mountpoint directory**, which per this task's constraint
  lives under `--output` (the only writable location) — never a directory created on the target. (c) An
  **unmount** at the end (`try`/`finally`), reversing (a). Net target-disk delta: **zero bytes written to
  target storage.** Net target-system-state delta: **one transient mount-table entry**, present only for
  the module's runtime, disclosed start-to-finish.

### 4.2 Reading the decrypted volume through the unlocked raw device node (`/dev/rdiskNsM`)

**Answer: NO — the raw device node stays ciphertext even when the volume is unlocked and mounted
normally elsewhere.** This is the load-bearing fact for the whole amendment, and it is exactly what
`MacDeletedCollector` already empirically found on the dev host. Reasoning: FileVault's volume encryption
key (VEK) is unwrapped into **kernel memory held by the APFS driver** at unlock time — decryption happens
*inside* the APFS mount/read path (the driver decrypts each logical block as it services a file-system
read through the normal I/O stack). A raw read of `/dev/rdiskNsM` goes straight to the storage device,
**below and outside** that driver's read path entirely — it never asks the APFS driver to decrypt
anything, so it gets exactly what's physically on the medium: ciphertext. (On Apple Silicon there is also
an unrelated, always-on hardware encryption layer at the SSD-controller/Secure-Enclave level that is
transparent to *every* reader including raw reads — this is why an entirely FileVault-OFF volume still
reads as plaintext raw; it's a different, always-decrypt-below-the-driver layer. FileVault ON adds the
*software*, APFS-driver-level VEK layer on top, and that is the one that makes raw reads ciphertext.)
**Conclusion: the existing raw B-tree parser cannot simply be "pointed at a different node" — there is no
plaintext raw node for a FileVault-protected volume, unlocked or not.** Getting plaintext requires going
through the driver, i.e., a mount (§4.1) — there is no shortcut.

### 4.3 APFS snapshot access without mounting (`fs_snapshot_*` / attrlist / Foundation APIs)

**Answer: this collapses into §4.1, it is not a fourth path.** The BSD syscalls behind snapshot handling
(`fs_snapshot_create`, `fs_snapshot_mount`, `fs_snapshot_rename`, `fs_snapshot_delete` — private, declared
in `<sys/fsgetpath.h>`-adjacent headers, not a public/stable API) are literally what `mount_apfs -s` calls
under the hood; `fs_snapshot_mount` **is** a mount operation, just invoked without the CLI wrapper. There
is no NSFileManager/attrlist surface that reads snapshot **file contents** without going through a mount
— `getattrlist`/`fs_snapshot_*` metadata calls can enumerate/inspect snapshots as objects but not read
their file bytes independent of mounting one. Practical implication: if we build §4.1, a later engineering
refinement could call `fs_snapshot_mount` directly via P/Invoke instead of shelling out to `mount_apfs`
(saves one child-process spawn) — but the **footprint is identical** (still a mount-table entry, still
needs unmount), so this is a sub-variant of Option C below, not a separate architectural tier.

### 4.4 What Option 1 (mount) gets us that raw parsing never could

Because a mounted snapshot is read through the **already-unwrapped VEK in the kernel driver**, every file
byte returned is genuine plaintext — the exact same guarantee a live AXIOM/Cellebrite agent relies on.
This means mounting a snapshot and diffing its directory listing against the live `/System/Volumes/Data`
tree recovers **real file content**, not just metadata — strictly more than the current raw-parse tier
ever delivered even on an unencrypted volume (today's Round 3 already extracts extents/content pointers
from ciphertext-free volumes; a mount gives the same reach on FileVault volumes, for free, because the OS
does the decryption for us).

---

## 5. Prerequisite: Folder → device resolve (🟠 High)

`ResolveDevice` (line ~469) today: `target.StartsWith("/dev/") || File.Exists(target)`. A directory
`--target` (the overwhelmingly common invocation shape — investigators point at `/` or a mounted volume,
not a raw device node) is silently skipped. Fix: resolve a directory/mountpoint to its APFS device via
`diskutil info <path>` (arg-array CLI, read-only, same `ProcessRunner` pattern already used elsewhere in
this codebase) — parses `Device Node:` (e.g. `/dev/disk3s5`) and, for the container, `Part of Whole:` /
`APFS Container Reference:`. No elevation needed for `diskutil info` itself (informational query); the
subsequent raw-device open still elevation-gates as today. This is a small, low-risk, CLI-based read
(consistent with the macOS collection pattern used everywhere else) and is a **hard prerequisite** for
Option C below — a mount design is pointless if `--target /` still resolves to nothing.

Degradation: `diskutil info` failing/absent (non-macOS build accidentally invoked, or a target string that
resolves to nothing) → empty result, disclosed, exactly like every other collector's wrong-OS/wrong-input
path.

---

## 6. Architectural options

### Option A — Status quo (do nothing further)
Keep raw-device-only parsing; FileVault stays a disclosed, honest zero. Ship the §5 folder-resolve fix
alone (it's needed regardless and is nearly free) but leave the 🔥 Critical row open.
- **Footprint:** none beyond what's already shipped. **Speed:** unaffected. **Kernel/user-space:** pure
  user-space raw reads, as today.
- **Forensic-integrity cost:** zero — no new target-state touch at all.
- **Cannot do:** recover anything on a FileVault volume, i.e., most real seized Macs. This is why it
  doesn't resolve the Critical item — included only as the baseline for comparison.

### Option B — Folder-resolve fix only, raw-device parsing stays primary, FileVault ceiling stays disclosed-and-skipped
Same as A plus §5. Meaningfully improves usability (directory targets now work) and unlocks recovery on
**non-FileVault** Macs and `hdiutil`-mounted raw images pointed at by folder path — a real, currently-broken
case — without touching the mount question at all.
- **Footprint:** one additional read-only CLI child (`diskutil info`) per invocation, argument-array,
  disclosed like every other CLI shell-out in this codebase.
- **Speed:** negligible — one process spawn.
- **Kernel/user-space:** none — pure user-space query + existing raw block reads.
- **Forensic-integrity cost:** none — no mount, no new target-state mutation of any kind.
- **Cannot do:** still nothing on FileVault. Does not close the Critical row.

### Option C — Option B + opt-in APFS snapshot mount-and-diff (RECOMMENDED)
Adds: (1) enumerate local snapshots (`tmutil listlocalsnapshots <resolved-device-or-mountpoint>`); (2) for
each, `mount_apfs -o ro,nobrowse -s <snap> <device> <mountpoint>` where `<mountpoint>` is a directory
created **under `--output`** (never on the target); (3) walk the mounted snapshot's directory tree
(standard `Directory.EnumerateFileSystemEntries`, read-only) and diff filenames/paths against the live
mounted tree (`/System/Volumes/Data` or the resolved volume's live mountpoint) — present-in-snapshot,
absent-live = recovered deleted file, with **genuine plaintext content** readable straight off the
mounted snapshot; (4) `umount` in a `try`/`finally`, always, even on cancellation/exception. Gated behind
a **new opt-in flag** (e.g. `--recover-filevault-snapshots`), OFF by default — mirrors the `--capture-ram`
precedent for "this option touches live target state, so it must be a deliberate operator choice, never
default-on."
- **Footprint:** the mount-table entry (transient, kernel-memory-only, no target-disk write), the
  mountpoint directory (lives under `--output` only), the CLI children (`tmutil`, `mount_apfs`, `umount`
  — all argument-array, all disclosed), and — same as §4.1 — this needs a **distinct, clearly-labeled**
  footprint record. The current `FootprintKind` enum (`CliChild`, `Elevation`, `Network`, `Other`) has no
  dedicated "target mount" kind; recommend either adding one (`TargetMount`) or, at minimum, a
  conspicuously-worded `Other` entry — this is a design decision for the approval questions below, not
  something to decide unilaterally in this document.
- **Speed:** proportional to snapshot count × directory size — bounded (local snapshots are typically
  few and thinned), not a full-disk operation; nowhere near the "500 GB in minutes" budget risk that
  carving (Gateway #12) already flagged.
- **Kernel/user-space:** user-space only (no kext, no driver) — the mount itself is serviced by the
  existing in-kernel APFS driver via a standard, already-shipped syscall path; we load no new kernel code
  (unlike the §8 RAM modules, which is the actually kernel-invasive precedent in this codebase).
- **Forensic-integrity cost — stated plainly:** this **does** touch running target-system state (a mount
  table entry), which is arguably in tension with the letter of "never create/modify/delete anything on
  the target system" (§3 rule 3) even though **zero bytes are ever written to the target's persistent
  storage** and the mutation is fully reversed (`umount`) before the module returns. This is the same
  class of tension the RAM-acquisition module (§8) already lives with for process/driver footprint, and
  it resolves the same way there: **disclose exhaustively, make it opt-in, never default-on.** It should
  **not** ship as part of the default Live Triage pass — it belongs behind its own explicit flag, same
  posture as `--capture-ram`.
- **Cannot do:** recover anything if (a) no local snapshots exist (common — they're thinned/purged under
  space pressure; disclosed exactly like the existing raw-snapshot-diff ceiling), (b) the volume is
  FileVault-**locked** (not currently unlocked/mounted — there is nothing to mount a snapshot of; a locked
  volume has no live driver-held VEK), (c) SIP or TCC blocks the mount **`[TK]`** (degrades to disclosed
  empty, never a crash), (d) non-macOS (empty, runtime-gated as always).

### Option D — Option C's mount mechanism via direct `fs_snapshot_mount` syscall (P/Invoke) instead of shelling out to `mount_apfs`
Same footprint and forensic-integrity profile as Option C (§4.3 established these collapse into the same
tier) — the only difference is removing one CLI child-process spawn per snapshot by calling the private
`fs_snapshot_mount` syscall directly. Marginal speed/footprint win, added engineering risk (private,
undocumented syscall signature, more fragile across macOS versions than the stable `mount_apfs` CLI).
**Not recommended as the initial build** — worth revisiting only if `mount_apfs` shell-out proves too
slow or too noisy in practice; Option C should ship first since it uses the stable, documented CLI tool.

## 7. Degradation matrix (every option)

| Condition | Behavior |
|---|---|
| Non-macOS host | Empty result, disclosed — existing runtime-OS gate, unchanged |
| Not elevated (no root) | Empty result, disclosed — existing elevation gate, unchanged |
| `--target` is a directory (no `/dev/...`) | **Fixed by §5** — resolves via `diskutil info`; if that also fails, empty + disclosed |
| No local snapshots | Empty snapshot-diff result, disclosed (same wording as today's raw-tier ceiling) |
| FileVault volume currently **locked** | Nothing to mount a snapshot of — empty, disclosed, distinct message from "no snapshots" |
| FileVault volume unlocked/mounted normally | **Option C's target case — this is what recovers files** |
| SIP/TCC denies the mount `[TK]` | Caught exception → empty, disclosed, never a crash |
| `--recover-filevault-snapshots` flag not passed | Option C code path never runs at all — same "opt-in absent = module simply doesn't attempt it" posture as `--capture-ram` |
| Mount succeeds, diff/read fails partway | `try`/`finally` still unmounts; partial results kept, failure disclosed |

---

## 8. Recommendation

**Adopt Option C** (folder-resolve fix + opt-in snapshot mount-and-diff), gated behind a new flag,
OFF by default, exactly mirroring the `--capture-ram` precedent for "this touches live target state, so
it is the operator's deliberate choice." This is the only mechanism among the three researched (§4.1–4.3)
that can reach plaintext on a FileVault-protected, unlocked Mac — every raw-device alternative is a
cryptographic dead end, confirmed by both the existing dev-host finding and every open-source APFS tool's
identical requirement for the actual key. It matches how every tier-1 live-collection tool (AXIOM/Cyber's
macOS agent, Cellebrite Digital Collector) actually solves this exact problem on-scene: run while unlocked,
read through the OS's own decrypted path, never fight the ciphertext.

---

## 9. Approval questions

- **Q1.** Approve the §5 folder→device-resolve fix (`diskutil info`, arg-array, no elevation) as an
  unconditional, always-on prerequisite fix (it has no forensic-integrity cost and fixes a real, currently
  silent skip)?
- **Q2.** Approve Option C — opt-in APFS snapshot mount-and-diff — as the mechanism for the FileVault
  case, accepting that it is a genuine (reversible, non-disk-persistent) target mount-table mutation,
  disclosed and gated behind its own flag, never default-on?
- **Q3.** Flag name — `--recover-filevault-snapshots`, or fold it into a broader existing/future name (e.g.
  reuse `--lab` gating instead of a dedicated flag)? Recommend a dedicated flag, matching `--capture-ram`'s
  precedent of one flag per target-state-touching capability.
- **Q4.** Footprint modeling — add a new `FootprintKind.TargetMount` (clean, queryable, distinct in the
  report) or fold this into `Other` with a conspicuous message string? Recommend adding the new kind — a
  mount is categorically different from a CLI spawn or an elevation check, and the report should be able
  to say "this run touched target state" without text-parsing a footprint message.
- **Q5.** Locked-vs-unlocked distinction — should the module attempt to *detect* "FileVault locked" (via
  `fdesetup status` / `diskutil apfs list`, reusing Gateway #5's existing FDE-state query) and emit a
  distinct disclosed message ("locked — cannot recover without the key") versus "unlocked but no
  snapshots" versus "unlocked, snapshot-diff ran"? Recommend yes — three distinct honest messages, not one
  generic ceiling note.
- **Q6.** Should the mounted-snapshot diff **replace** the existing raw-device snapshot-diff tier, or run
  **alongside** it (raw tier still attempted first/in parallel for the non-FileVault case, since it needs
  no mount at all and is cheaper when it works)? Recommend alongside — try the zero-footprint raw path
  first; only mount if the raw path yields nothing (i.e., only reaches for the more invasive mechanism
  when the cheaper one has already proven insufficient).
- **Q7.** Given the `[TK]` items (exact SIP/TCC behavior for a non-system-path read-only snapshot mount on
  a real Sonoma/Sequoia host, and whether `tmutil`/`mount_apfs` need Full Disk Access specifically) —
  proceed to build against the documented/expected behavior now, with the build itself serving as the
  real-hardware verification (same approach used for the existing raw-APFS traversal, which was validated
  against a real `hdiutil` image after the fact), or hold for a dedicated verification pass first?

---

> Please review this structural gap analysis and blueprint comparison. Once you approve or modify these requirements, I will provide the step-by-step C# architecture plan and execution blocks to build this module from scratch.

---

## 10. APPROVED ANSWERS (user, 2026-08-05) — LOCKED

- **Q1 → YES.** §5 folder→device resolve (`diskutil info`, arg-array, no elevation) ships as an
  unconditional always-on prerequisite fix.
- **Q2 → YES, Option C.** Opt-in APFS snapshot mount-and-diff approved, accepting the reversible,
  non-disk-persistent target mount-table mutation, exhaustively disclosed, never default-on.
- **Q3 → dedicated flag `--recover-filevault-snapshots`** (matches the `--capture-ram` one-flag-per-
  target-state-touching-capability precedent). NOT folded into `--lab`.
- **Q4 → add `FootprintKind.TargetMount`.** A mount is categorically distinct from a CLI spawn or an
  elevation check; the report must be able to say "this run touched target state" without text-parsing
  a message string.
- **Q5 → YES, three distinct honest messages:** "FileVault LOCKED — cannot recover without the key" vs
  "unlocked but no local snapshots" vs "unlocked, snapshot-diff ran". Reuse Gateway #5's existing FDE
  state query (`fdesetup status` / `diskutil apfs list`) rather than adding a new probe.
- **Q6 → ALONGSIDE, raw tier FIRST.** Attempt the zero-footprint raw-device path first; mount ONLY if
  the raw path yields nothing. Never reach for the more invasive mechanism until the cheaper one has
  proven insufficient.
## 11. [TK] ITEMS — SETTLED ON REAL HARDWARE 2026-08-05

Verified on the dev host: Apple Silicon, **SIP enabled**, **FileVault On**, run as root.

| [TK] | Result | Evidence |
|---|---|---|
| Does SIP block `mount_apfs -o ro,nobrowse -s` onto a non-system mountpoint? | **NO — mount succeeds** | All 4 variants succeeded: volume-mountpoint AND device-node (`/dev/disk3s5`) as the source; with AND without `nobrowse`; mountpoint in `/tmp` AND in `$HOME`. **The arg shape already shipped (volume mountpoint + `ro,nobrowse`) is correct — no change needed.** |
| Do `tmutil`/`mount_apfs` need Full Disk Access? | **YES — FDA is REQUIRED** | Without FDA the mount fails `Operation not permitted` (EPERM, exit 77) even as root with SIP on. With FDA granted, identical command succeeds. This was the sole cause of the first failed run. |
| Is a mounted snapshot readable PLAINTEXT on a FileVault volume? | **YES — confirmed** | Coherent decrypted directory tree (`Applications`, `Users`, `System`, `.Spotlight-V100`) + 4096 bytes read off a real file. Printable ratio 227/4096 ≈ 5.5% — *below* the ~39% a uniform-random ciphertext would give, consistent with genuine null-padded binary plaintext. A coherent FS tree is itself proof: ciphertext cannot produce one. |
| Is the read-only mount actually enforced? | **YES — by the kernel** | `touch` on the mount → `Read-only file system` (EROFS). **The read-only guarantee is enforced in-kernel, not by our code's discipline** — a bug in ForenSight physically cannot write to a mounted snapshot. Worth stating in the report as a forensic-integrity property. |

**Conclusion: Option C is VIABLE and the shipped mount invocation is correct.**

### 11.1 Operational requirement this creates — Full Disk Access

ForenSight **requires Full Disk Access on the target Mac** for the mount tier to function. Consequences:

- Run from a terminal, the process inherits the **terminal's** TCC grant, not its own. Shipped as a signed
  app bundle, the bundle itself must be granted FDA.
- Granting FDA is an operator action in System Settings on the *target* machine — it is a **target-state
  change** and must be disclosed as such in operator docs, same honesty posture as the mount itself.
- The module must **detect** missing FDA and say so specifically, rather than surfacing a bare EPERM.
  A reliable probe: attempt to read `/Library/Application Support/com.apple.TCC/TCC.db` — readable only
  by an FDA-holding process. (This is exactly how the verification script distinguished the two cases.)

- **Q7 → BUILD NOW** against documented/expected behaviour; the build serves as its own real-hardware
  verification (the approach already used for the raw-APFS traversal, validated against an `hdiutil`
  image after the fact). Both `[TK]` items must degrade to disclosed-empty, never a crash.
