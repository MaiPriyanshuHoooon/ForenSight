# Module Intelligence Pass — live checklist

**If you are a new session: read this file, then read `CLAUDE.md` §"The Forensic Relevance
Standard".** That section is the governing spec for every entry below — the filtering rules, the
exclusion rules, the column-intelligence rules. This file only tracks *what has been done to which
module*. It does not restate the rules.

**Started:** 2026-09-02 · **Order:** Linux → Windows → macOS → cross-platform

## How this pass runs

For each module, in order:

1. **Read** the collector and the sub-artifact it emits. Check `docs/FEATURES-LIVE-TRIAGE.md` /
   `docs/FEATURES-LAB-MODE.md` for its documented behaviour first — do not re-derive it.
2. **Audit against the Standard** — noise it collects that it should not; columns that are cryptic,
   empty, or constant; intelligence it could synthesise and doesn't.
3. **Decide.** A module that already meets the Standard is marked `CLEAN` with one line of evidence
   and left alone. Do not modify for the sake of a diff.
4. **Modify** — filtering, schema, derived columns. Collectors still emit `Severity = null`;
   a `Risk Indicator` is a decoded fact, never a score.
5. **Verify on the real host** where the module is OS-specific — the `CLAUDE.md` Real-Host
   Verification Gate applies in full. A filtering change is exactly the kind that turns a working
   collector into a silently-empty one, and green tests cannot tell those apart.
6. **Test, then commit.** One commit per module. Update this file's row in the same commit.

**No Gateway Review is required** — these are approved modules being refined, not new artifact
families. A genuinely new artifact family still needs its gateway.

**System noise is REMOVED, never hidden** — see `CLAUDE.md` §2a, rewritten 2026-09-13 on the
operator's instruction. Hard-exclude at collection for pure OS operational noise; classify (Gateway
#19 `noise_class`) for user-reachable paths, where `ScanRunner.DropSystemNoise` then removes the
stamped rows from BOTH `facts.json` and `report.html` — classification's only remaining privilege is
that a row an analyzer scored Medium or above survives the rule that matched it. Record which
mechanism each module got, and why, in its row.

## Status key

| Mark | Meaning |
|---|---|
| ☐ | Not yet reviewed |
| ◐ | Reviewed, changes in progress |
| ☑ | Done — modified, verified, committed |
| ✓ CLEAN | Reviewed, already meets the Standard, deliberately unchanged |

---

## Baseline measurement — real Linux host

`vm-results/linux/full-lab-sweep-report.html` (Ubuntu arm64 VM, Lab sweep, 2026-08-17) is the
evidence base for Phase 1. **36,803 facts.** Volume by sub-artifact:

| Facts | Sub-artifact | Read |
|---:|---|---|
| 10,312 | `analyzers.keywordhash` :: PII Hit | almost certainly hitting system files |
| 5,000 | `linux.artifacts` :: Package History (dpkg/apt) | **pinned at its cap — truncated** |
| 5,000 | `linux.artifacts.lab` :: System Journal (journald) | **pinned at its cap — truncated** |
| 5,000 | `linux.artifacts.lab` :: System Log (syslog/messages) | **pinned at its cap — truncated** |
| 3,557 | `crossplatform.deletedfiles` :: ext4 Journal (Deleted) | |
| 2,522 | `linux.artifacts` :: Auth/Sudo Log | |
| 2,442 | `linux.artifacts` :: Auth / Logons (journald) | |
| 1,515 | `linux.artifacts.lab` :: Audit Log (auditd) | One act, one row: keyed on the instant rather than auditd's serial (a fresh serial per sub-record split each login three ways), with a second pass regrouping login/logout steps by process+session. PROCTITLE hex decoded to `command_line`, uid resolved to an account, plain-language columns. Fixed `res=success'` — auditd's `msg='…'` wrapper left a trailing quote so **every** outcome was null. 15,705 → 8,526. | `3232c1f` |
| `linux.artifacts` :: Auth / Logons — sudo aggregation | The PAM triplet (`session opened` → `COMMAND=` → `session closed`) collapses into the command row with `session_state` and `elevated_to`. Keyed on pid, NOT user: the command line names the invoking user and the session pair the target, so the user key merged 156 rows instead of 1,379. Same-instant siblings merged too. 16,068 → 5,918. | `3232c1f` |
| `linux.artifacts` :: Auth/Logons + Auth/Sudo Log | Fixed the sudo classifier (journald omits the `sudo:` prefix auth.log carries, so 4,133 records classified as nothing). auth.log is skipped entirely when journald yields auth events — same events, second format. Machine-generated PAM session pairs (cron/atd/systemd-user/logind-manager/sudo) and session-teardown chatter dropped. 22,152 → 5,837; unparsed 5,923 → 56. | `357e250` |
| `linux.artifacts.lab` :: System Journal + System Log | Auth records delegated to the Live sibling (84% were byte-identical). Message-level rules: cron PAM pairs, snapd Go traces, container `level=info` lifecycle, and logger lines without an integrity-anomaly word. Columns pruned; `user_account` resolved from uid. 18,489 → 1,054. | `357e250` |
| `crossplatform.contentextraction` :: Document Content | Added `SystemPathExclusions` — the shared default exclusion set §3.1 requires, usable by every file scanner. Skips stock OS trees, machine-generated dependency caches (`.nuget`, `node_modules`, `site-packages`…) wherever they live, and any directory holding a previous ForenSight report. Never excludes an explicitly targeted path, `/usr/local`, `/opt`, `/usr/bin` or a user home; every skip is counted and disclosed. 4,825 → 667, **OCR 1,348 → 50**. | `f76f1f1` |
| `crossplatform.osmetrics` :: Installed Applications | the whole distro |

Eight sub-artifacts carry **~90% of all facts**, and three of them hit their fact cap — the ambient
noise is voluminous enough to crowd out real evidence before the cap is reached. Everything below
~360 facts is plausibly signal already and is a lower priority for this pass.

**`Installed Applications` audit (1,515 rows, all distro-shipped).** Sample: `3cpio`,
`accountsservice`, `acl`, `adduser`, `adwaita-icon-theme`, `alsa-base` — Ubuntu base system, every
one. Violations found:

- `status` — **100% constant** (`install ok installed`). Rule 4C: drop.
- `source` — **100% constant** (`/var/lib/dpkg/status`). Rule 4C: drop; it is already in the
  footprint disclosure, which is where provenance belongs.
- No install time at all. dpkg's `status` file carries none — but `/var/log/dpkg.log` does, and it
  is *already collected* by `LinuxPackageHistoryCollector`.
- No user-intent signal, though the OS maintains one: **`/var/lib/apt/extended_states`** records
  `Auto-Installed: 1` for every package pulled in as a dependency. Packages *not* marked auto are
  exactly the ones a human asked for (`apt-mark showmanual`).

**Decided rule for this artifact** (the worked example in `CLAUDE.md` §2b): keep user-installed
packages, **also** keep pre-installed ones that ship a `/usr/share/applications` desktop entry —
a stock Firefox the suspect browsed in is evidence — and hard-exclude the rest (auto-installed with
no desktop entry: libraries, fonts, icon themes, kernel modules).

---

## Phase 1 — Linux

### `linux.artifacts` — Linux Live

| | Sub-artifact | Collector | Notes |
|---|---|---|---|
| ☑ | Auth/Logons + Auth/Sudo | `LinuxAuthCollector` | **22,152 → 5,837 verified.** sudo parser fixed (0 → 1,373 commands); auth.log skipped when journald yields events; machine-generated session pairs and teardown chatter dropped |
| ☑ | Auth/Logons (journald) round-one addendum | `LinuxAuthCollector` | 2026-09-06: sshd-session login_success/session_opened/session_closed lifecycle merged into one row per connection (state machine anchored on login_success, not a timer) — 6,298 → 3,082 on the round-one baseline. See `PLAN-SYSTEM-NOISE-FILTERING.md` §8.3/§8.9 step 1. |
| ☐ | Shell History | `LinuxShellHistoryCollector` | bash/zsh/python history |
| ☐ | Persistence | `LinuxPersistenceCollector` | systemd units, cron, rc.local, XDG autostart |
| ☐ | SSH | `LinuxSshCollector` | authorized_keys, known_hosts, identity files |
| ☐ | Package History | `LinuxPackageHistoryCollector` | audited — 2 constant columns, raw lines undecoded, all 5,000 rows are the base-OS install |
| ☐ | Recent/Mount | `LinuxRecentMountCollector` | recently-used.xbel, fstab, passwd/group |

### `linux.artifacts.lab` — Linux Lab

| | Sub-artifact | Collector | Notes |
|---|---|---|---|
| ☑ | journald | `JournaldCollector` | **18,315 → 1,040 verified.** Auth delegated to the Live sibling; message-level rules for cron/snapd/container/logger chatter; 5 columns pruned, `user_account` added |
| ☑ | syslog/messages | `LinuxSyslogCollector` | **174 → 14 verified.** Shares journald's message-level ruleset |
| ☐ | audit.log | `LinuxAuditCollector` | keep user-attributed events, drop kernel background |
| ☑ | audit.log round-one addendum | `LinuxAuditCollector` | 2026-09-06: login-phase records chained by pid+30s gap (the (phase,pid,ses) key could never join a login's own steps — ses is unset until USER_START); enriched AUID=/UID= parser fix (defect, not noise) — 6,400 → ~3,569 projected. See `PLAN-SYSTEM-NOISE-FILTERING.md` §8.1/§8.2/§8.9 steps 2–3. |

### `linux.containers` / `linux.containers.lab`

| | Sub-artifact | Collector | Notes |
|---|---|---|---|
| ☐ | Docker | `LinuxDockerCollector` | log lines already ruleset-scoped (Gateway #21 amendment) |
| ☐ | Podman (rootful) | `LinuxPodmanCollector` | |
| ☑ | Podman (rootful, full layers) | `LinuxPodmanLabCollector` | **Split 1,473 → 138 container changes + 1,335 image baseline.** Gateway #21's lower-layer walk still runs and still hashes; it is reported separately, not dropped |
| ☑ | Podman round-one addendum | `LinuxPodmanLabCollector` / `LinuxPodmanCollector` | 2026-09-06: the 1,335-row image baseline is now hard-excluded as a display fact (walk+hash unchanged, verified by a known-bad-hash regression test) — 1,335 → 0. Live-tier Podman Upper Layer (144 rows) now delegates to this tier's split when both ran in the same scan. See `PLAN-SYSTEM-NOISE-FILTERING.md` §8.4/§8.5/§8.9 steps 4 and 6. |

### Linux paths inside cross-platform modules

| | Where | File | Notes |
|---|---|---|---|
| ☑ | Deleted-file recovery | `LinuxDeletedCollector` | **389 → 361 verified.** The 62% fill-block bug was already fixed by `0c8ba2e` (my audit read a capture from six hours before it); this pass adds a deletion-time plausibility bound and collapses 3 constant columns |
| ☐ | Trash | `RecycleTrashCollector` | Linux branch only |
| ☑ | PII Hit (analyzer) | `KeywordHashAnalyzerModule` | **10,312 → 747, of which 733 move to Document Extraction, leaving 14.** systemd_unit false positives gone; pairwise field/type exemption added |
| ☐ | Live IOC | `LinuxLiveIocCollector` | Not a full pass. 2026-09-06 addendum: Persistence (Live Snapshot)'s systemd-unit rows (337 of 374) now delegate to `linux.artifacts`' dedicated collector when it ran in the same scan — 374 → 37. See `PLAN-SYSTEM-NOISE-FILTERING.md` §8.6/§8.9 step 7. |
| ☑ | OS metrics — Installed Applications | `LinuxOsMetricsCollector` | **DONE and verified on the real host (1,573 → 88).** Hard-excludes distro plumbing and Debian base system; adds `install_type` + `installed_on`; drops 2 constant columns |
| ☑ | Content extraction (Document Content) | `ContentExtractionModule` | **4,825 → 667 verified, OCR runs 1,348 → 50.** Shared stock-OS path exclusions, dependency caches, and the tool's own prior output |
| ☐ | OS metrics — remaining sub-artifacts | `LinuxOsMetricsCollector` | OS Install Info, Hardware Footprint, Saved Wi-Fi. **USB Device History: rebuilt 2026-10-07 (kernel/udisks carve, one row per device, ISO-8601 UTC times); verified on the VM against virtual devices only, physical-stick pass-through still manual; review fixes 2026-10-07 evening (boot ids per reboot, local-mtime year, 0x ids, device_type dropped) built but not re-run on the VM** |

---

### Phase 1 round one — system-noise pass, VERIFIED on the real host 2026-09-06

Seven steps built per `docs/PLAN-SYSTEM-NOISE-FILTERING.md` §8, then re-measured on the real Ubuntu
26.04 aarch64 host: **18,540 → 11,570 facts (−37.6%)**, visible 18,429 → 11,459, hidden unchanged at
111. Survival gate passed with `lost: []` on the user-document set; every seeded attack artifact
present and visible. Full account, including the two defects the premise checks caught before any
code was written, in `docs/LINUX-VM-PROGRESS.md`.

**Only ~1,600 of the ~7,000 removed rows were "noise" in the hide-it sense.** The rest was
aggregation (`CLAUDE.md` §2c — one act, one row) and two collectors re-reporting artifacts another
module already owned. This round added **zero** classification rules.

**The round's most valuable finding was not a filter.** The survival gate's set comparison caught a
pre-existing defect in `ContentExtractionModule`: one `IOException` from a routine procfs race
aborted the entire lazy `/` walk, silently costing 44 user documents including seeded case evidence.
Fixed in `a6b041d`. A green suite cannot distinguish that from a legitimately thin result — which is
the whole premise of the Real-Host Verification Gate.

**Still the two giants after round one:** `Audit Log (auditd)` 4,348 and `Auth / Logons (journald)`
3,480 remain 68% of the exhibit. A round two would have to reason about the SSH principal (per
Windows step 12 and the playbook's "the test is the PRINCIPAL, not the type"), not add a filter.

**Declined, with reasons:** the cron/autostart schema overlap between `crossplatform.liveioc` and
`LinuxPersistenceCollector` — real duplication, but the schemas genuinely differ and the counts do
not agree (19 vs 2 for autostart), so it needs its own design pass rather than a mechanical
delegation.

### Phase 1 round two — PLANNED, not built. Linux noise is largely GONE; the remaining work is enrichment and defects.

`docs/PLAN-SYSTEM-NOISE-FILTERING.md` §9 was planned against
`vm-results/linux/round1-20260906T103015Z/facts.json` (11,570 facts) and reached a conclusion worth
recording prominently, because it changes what later rounds should even look for:

**Round two's 11 steps change the total fact count by ZERO — 11,570 → 11,570 — and reduce visible
rows by exactly 162.** After round one there is no meaningful system noise left in the Linux exhibit
to filter. Nine of the eleven steps are pure enrichment, one is a single classify rule (sudo rows
invoking ForenSight's own build/test harness), and one is a defect fix.

**So the Linux programme's centre of gravity has moved from NOISE REDUCTION to ENRICHMENT AND
DEFECTS.** Do not open a Linux round three looking for rows to hide; the measured answer is that
there are not any. Look instead for:

- **Missing time signal.** `Package History (dpkg/apt)` carries no timestamp despite being named
  "History"; `Persistence (systemd units)` — the home of the seeded backdoor — has zero time signal
  on all 337 rows; `Binary Integrity` (122) and `Podman Container` (15) likewise.
- **Cross-OS mechanism vocabularies that are Windows-shaped** (§9.4's parity matrix):
  `FrequencyStacker.ExecutionArtifacts` excludes both Linux giants and two macOS sub-artifacts;
  `ExecutableFields` is missing `command`, which breaks `Shell Command History` on Linux AND macOS
  identically, since it is shared code.
- **Defects.** `ext4 Journal (Deleted)` reports a false 17.7-year span because the plausibility guard
  already applied to `Dtime` was never applied to `Mtime`/`Atime`/`Ctime` (13 of 337 rows carry
  garbage, including a date 8 years in the future).
- **Column intelligence (`CLAUDE.md` §4).** Explicitly scoped as its own future round rather than
  crammed into §9.

`Shell Command History` is flagged there as the highest-value/lowest-volume artifact on the host — 23
rows that read as a complete attacker playbook. Volume and value are not correlated, and this
programme should stop treating them as if they were.

### Phase 1 §1a pass — DONE AND REAL-HOST VERIFIED. The section above was wrong; here is why it mattered.

**Superseding note, 2026-09-18.** Everything above this line predates `CLAUDE.md` §1a/§1b/§2a/§2c and
its central claim — *"after round one there is no meaningful system noise left in the Linux exhibit to
filter … do not open a Linux round three looking for rows to hide"* — was **falsified twice on the real
VM**. Live state is `docs/NOISE-PROGRAMME-PHASES.md` Phase L; analysis in
`docs/ANALYSIS-LINUX-NOISE-R2.md`. Both rounds are built, merged and host-verified:

| Round | Sweep | Facts | Δ |
|---|---|---:|---:|
| §1a round one | `full-sweep-baseline-20260913T111010Z` | 16,321 → 11,848 | **−27.4%** |
| §1a round two | `full-forensic-sweep-20260916T171929Z` | 15,413 → **8,937** | **−42.0%** |

auditd 4,920 → 1,190 · ext4 deleted 2,482 → 712 · system journal 782 → 355 · podman 138 → 12 ·
accounts 135 → 14. Survival gate passed: 4/4 planted deleted files recovered with full paths, 0/4 live
controls wrongly reported deleted, all 200 htree fixtures kept by name inside one burst row.

**Why the earlier conclusion was wrong, and what Phase 3 (macOS) should take from it:**

- **It measured the wrong thing.** Round two was planned against an 11,570-fact exhibit in which the two
  Linux giants were *already truncated* — `audit.log` had rotated to `audit.log.1` and the collector
  read only the active file (L-FINDING-1). The artifact looked clean because 90% of it was missing.
  **Before concluding an artifact is clean, prove you are looking at all of it.**
- **"No rows to hide" and "no work to do" are different claims.** The −42% came mostly from §2c
  aggregation, not suppression: auditd writes 7–10 sub-records per act and sudo/PAM writes three, so one
  human action was being reported as ten. 100% of the evidentiary record survives in those merged rows.
  An exhibit with zero filterable noise can still be several times more inflated than the machine was busy.
- **The enrichment/defect items it listed were real and are also now shipped** — they were simply not
  *instead of* noise work. Missing time signal, the Windows-shaped mechanism vocabularies and the
  `ext4 Journal (Deleted)` plausibility guard were all closed in the same programme.

Still open on Linux, both recorded in the phases file: **L-CARVE-DUP** (declined with reason — carving
publishes each hit immediately, so a collapsed row would add to the originals rather than replace them)
and **L12 — the shipped `sidecar/yara/yr` is a macOS arm64 Mach-O, so YARA has never run on Linux or
Windows at all.** `--carve-free-space-only` is measured as of 2026-09-18 (L11).

**Carving — free-space-only now reads the real filesystems (2026-09-30, `0eae61a`).** Until then the
allocation map understood FAT16/FAT32/exFAT only, so `--carve-free-space-only` silently fell back to the
full surface on every volume these three OSes actually ship. It now reads APFS (space-manager bitmap ∪
free queue), ext4 (group bitmaps, BLOCK_UNINIT honoured) and NTFS (`$Bitmap`, record 6 identity-checked),
bare, MBR- or GPT-partitioned. Relevance rules that hold for this artifact:
- **Full surface stays the default.** Free-only skips file slack and partially overwritten allocated
  regions, so it is a cost control, never a relevance filter — and the footprint says what it skipped.
- **Fail open, always named.** Any map that cannot be read (encrypted, inconsistent, hostile) carves the
  full surface with the reason (A1–A15 / E1–E5 / N1–N4 in `PLAN-ALLOCATION-MAP-NTFS-EXT4.md`); no partial
  map is ever `Recognised`.
- **Volume slack counts as free.** A filesystem smaller than its volume (resize-shrunk ext4, NTFS
  `TotalSectors` < partition, an APFS container short of its partition) leaves a tail no map describes;
  it is carved, with NTFS's backup boot sector excluded.
- **Encrypted APFS volumes pool their free space at container level**, so a free-only carve of a
  FileVault container will surface ciphertext noise; the caveat names the encrypted volumes and snapshot
  count rather than pretending the carve is clean.
Verified: APFS on the operator's real containers (V5), ext4 and NTFS on real e2fsprogs/ntfsprogs images.
Open: ext4 on the Ubuntu VM, NTFS on a real Windows volume.

**Carving precision overhaul (2026-10, branch `carving-precision`; code-complete, real-host gate OPEN).** Measured need: 30% of a
Linux carve was the tool re-finding its own output, 5,409 of 6,209 Windows PNGs were icons, Mac gzip 1,698/1,698 invalid.
Now: self-carve guard (REFUSE), cluster-stride probing, full structural validators (10 formats), relevance by pixel size,
known-good/known-bad hash rules, SHA-256 dedupe (`occurrence_count`), encrypted/zeroed-surface verdict with early stop,
kept-only caps, and NTFS name merge (`MergeIntoCarves`: a corroborated deleted-record name lands on the carve; a
system-noise record removes it; multi-copy rows and known-bad hashes are never dropped on one record). Report: five
`Recovered *` groups with a lazy `<img>` grid + `Carving Summary`. Not done: gzip rotated-log rule (needs plan §4.6
measurement 1), ext4/APFS name merge (their collectors emit no block extents), real-host runs.

## Phase 3 — macOS: ROUND ONE BUILT AND VERIFIED 2026-09-07

> **Round one is done.** Nine steps, `PLAN-SYSTEM-NOISE-FILTERING.md` §10, real-host verified against
> a second elevated sweep. Suite 2,551 → 2,614. **162,067 → 305,765 facts** — the total went UP
> because `FSEvents` had returned **zero** facts on every real Mac since it was written and now
> returns 199,290; every other artifact shrank and the report still got 14% smaller. Spotlight
> 100,874 → 50,006 (it was 100% duplicated across two store generations), `other_properties`
> 192.3 MB → 40.4 MB, OS Install Log 5,000 → 257. Survival gate passed, `lost: []`.
> **Full write-up: `docs/MACOS-VM-PROGRESS.md`.**
>
> **Round two: BOTH open items are now CLOSED (2026-09-13).** See the section immediately below.

### Phase 3 round two — 2026-09-13. Both round-one open items closed.

#### 1. Spotlight parent-chain reconstruction: FIXED. It was a one-field parser defect, and the earlier DECLINE rested on a wrong premise.

Round one recorded this as "the premise is falsified — `parent_id` does not index the `item_id`
namespace" and declined to build on it. **That conclusion was right about the data and wrong about
the cause.** The measurement that settled it:

- `parent_id` had **50,006 distinct values across 50,006 rows** — every row a unique parent, which is
  structurally impossible for a directory id and is the tell the earlier pass did not compute.
- `item_id` **is** the file's inode, verified directly: a Spotlight row for
  `.../ServiceHub/5AA74646-…-RemoteServiceBroker-1379-rgcj1dt5-1.log` carried `item_id` 177235244 and
  `stat` on that same file reports inode **177235244**. Its real parent is 177234752; the emitted
  `parent_id` said 1626991.

**The record prefix holds FOUR varints, not three, and the parser was reading the wrong one.** Real
layout: item inode · flag byte · **store ordinal** · **parent inode** · last-updated. Field 3 — the
parent — was read purely to stay aligned and thrown away (`out _`); field 2, a dense per-record
insertion counter, was emitted as `parent_id`. Nothing could ever join, so 0 of 100,874 chains
resolved.

**Proved against byte-exact ground truth, not inferred.** A 300 MB APFS disk image was created,
seeded with a known tree, indexed by the host's own `mds`, and parsed: `/alpha` (inode 16) →
`/alpha/beta` (17) → `/alpha/beta/gamma` (18) → `probe1.txt` (19) reproduced field 3 = 2, 16, 17, 18
in exact lockstep with `stat`'s parent inodes. Reconstructing every named record yielded **125 paths,
all 125 byte-identical to a real on-disk path, none naming a path that does not exist.**

**A second latent defect the first one was masking.** `liveness` stats the reconstructed path joined
onto `spotlightRoot` — which ends in `.Spotlight-V100`. The moment reconstruction started working,
every indexed file would have been reported `ProvablyAbsent`: a fabricated deletion claim on every
row. The volume is that directory's parent; fixed with it.

**Real-host gate:** the CLI, rebuilt, against the ground-truth volume — 71 facts, `path_complete`
True on 71/71, `liveness` Present on 71/71, **0 reconstructed paths that do not exist on disk**. The
Data-volume store still needs elevation and was not re-swept here.

| | Before | After |
|---|---:|---:|
| Spotlight rows with a reconstructed path | 0 of 100,874 | every row whose ancestors were parsed |
| Rows falsely reported as deleted once paths resolve | would have been all of them | 0 |

**This unblocks §10.4, which is now the top Spotlight item and is NOT built here.** The
Xcode-toolchain `content_type` filter (73% of the artifact: 48,668 `public.c-header`, 24,964
`public.folder`) was declined solely because no location signal existed to tell an SDK header from a
byte-identical file in a suspect's own folder. `reconstructed_path` is that signal. It needs an
elevated sweep of `/System/Volumes/Data/.Spotlight-V100` to measure before any rule is written —
do not write one blind.

#### 2. FSEvents: 160,920 → ~37,300 measured, and the round-one framing was already stale.

Round one's "199,290 facts, 90,040 of them `~/Library` churn" was superseded by
`docs/PLAN-FIXES-2026-09-10.md` Item 1, which aggregated per `(volume, path)` and hard-excluded the
Apple/OS buckets (commit `b244ca8`). Measured on the newest elevated lab sweep
(`lab_testCase9`, 2026-09-12, 276,900 facts total), the residual was **160,920** — far above that
plan's 10,600-13,000 projection, because its own bucket D deferred `Application Support` to "measure
it in a round two rather than guess a catch-all rule now". This is that round.

| Bucket | Rows | Mechanism | Reasoning |
|---|---:|---|---|
| **Application bundle interiors** | **99,286 (62%)** | hard-exclude | 88,417 of them are ONE act — an Ableton Live update staging `.Ableton Live 12 Standard_updated.app` beside a `.app.Old` backup of the previous bundle. §2c: one act, one row, and that row already exists in `Installed Applications`. The `.app` suffix is the OS's own bundle convention (§2b, a native signal). **The bundle's own row is kept** — the rule requires a further path segment — so `Applications/evil.app` still surfaces; only vendor-shipped guts go. |
| `Library/Application Support/FileProvider/` | 16,515 | hard-exclude | An opaque `<UUID>/database/db` plus `wharf/wharf/delete/<UUID>` — not one row carrying a name a person would recognise. `CloudDocs` (iCloud Drive, 4,464) and the vendors' own trees are untouched and stay visible. The provider database's own contents are a distinct, uncollected artifact family — forward pointer, same posture as Biome. |
| `Application Support/Ableton/`, `Preferences/Ableton/` | 18,572 | noise rule | Vendor-shipped factory packs, presets and `_autoupdates` staging. Identical judgement to the `GForce`/`iZotope`/`MeldaProduction`/`Line 6`/`Avid` rules already shipped; added as siblings rather than a new mechanism. |
| **Union** | **123,601 → residual 37,319** | | |

**False-positive check, run against the same sweep: ZERO matches under `Desktop`, `Documents`,
`Downloads`, `Pictures`, `Movies` or `Music`.**

**Of the ~37,300 residual, ~12,000 is this operator's own dev tooling** (`Claude` 5,129, `.vscode`
2,078, `.claude` 2,077, `private/tmp/claude-*` 6,403, `Code`, `AvaloniaUI`, `.ServiceHub`).
`PLAN-FIXES-2026-09-10.md` judgment call 4 declined to write a rule for these and that decision
stands — it would be baking one machine's development environment into the product ("VM is not the
target spec"). It is a named, disclosed exception, not an unexplained residual.

**Not verified on the real host by this session:** FSEvents needs elevation on the Data volume and
no passwordless sudo was available. The rules were measured against the preserved `lab_testCase9`
sweep and are unit-tested; the before/after re-sweep is outstanding.

### The baseline this round was planned against (2026-09-06)

**The baseline exists now.** `vm-results/macos/baseline-20260906T160425Z/MACBASE-20260906/` —
elevated `full-forensic-sweep --lab --target /` on a real Apple Silicon Mac, macOS 26.2 (25C56),
arm64. All 11 modules registered for macOS ran. **162,067 facts, 388 MB `facts.json`, 63 MB
`report.html`** — against Linux's 11,570 facts and 18 MB. `vm-results/` is gitignored; the files are
root-owned and local only.

| Sub-artifact | facts | share |
|---|---:|---:|
| **Spotlight Store** | **100,874** | **62%** |
| Document Content | 19,501 | 12% |
| PII Hit | 9,082 | 6% |
| Browsing History | 7,446 | 5% |
| App Usage | 5,989 | 4% |
| OS Install Log | **5,000 — a cap, hit exactly** | |
| Cookies (Metadata) | 2,696 | |
| Search Terms | 2,470 | |
| Downloads Without Source URL | 1,211 | |
| Shell Command History | 1,128 | |

### Findings from the baseline — measured, not assumed

**1. Spotlight path reconstruction succeeds on ZERO rows. This is a DEFECT, not a filtering question.**

```
path_complete False : 100,868
path_complete True  :       0
```

Every record carries `path_fidelity: "NOT RECONSTRUCTED — the parent chain did not resolve, so no
path is claimed for this record."` `CLAUDE.md` forbids keying any rule on whether a path resolved,
and that rule exists to protect genuine unlocated evidence — but 0-of-100,874 is not "some records
lacked a parent", it is reconstruction that never works at all. **Filtering these rows would bury the
bug**, which is precisely the Windows Shimcache lesson: never classify a parser defect as noise. Fix
the parent-chain reconstruction BEFORE deciding what macOS should filter — the filtering question
cannot be answered honestly until the rows say where the files were.

**2. 73% of Spotlight Store is developer toolchain, not user intent.** `content_type` distribution:
`public.c-header` 48,668 · `public.folder` 24,964 · `com.netscape.javascript-source` 4,904 ·
`public.data` 3,066 · `public.json` 2,738. Xcode SDK headers and directories.

**3. `other_properties` is a raw dump — `CLAUDE.md` §4A and §4B violated in one column.** Each row
carries ~40 undecoded Spotlight internals concatenated into a single string:
`_kMDItemContentCreationDateWeekdayOrdinal=4 | _kMDItemFinderFlags=0 | _kMDItemTypeCode=0 | ...`.
Raw OS field names, dumped rather than synthesised, and the bulk of the 388 MB.

**4. `OS Install Log` is exactly 5,000 — a cap hit precisely.** Determine which end it truncates
before anything else; `ContainerLogRules` already documents the correct pattern (rules applied to
every readable line, cap applied to what MATCHED, oldest matches dropped, `dropped_over_cap`
disclosed).

### What Phase 3 must do first

Per `CLAUDE.md`'s Real-Host Verification Gate and the macOS System/Data volume split: **assert every
macOS collector's candidate paths actually resolve on this host.** The founding example of that gate
is a macOS bug — `FsEventsCollector` read `/.fseventsd`, which does not exist on any Catalina+ Mac
because the store lives on the Data volume and is not firmlinked to `/`; it returned zero facts for a
week and passed all three review gates. Note this baseline's Spotlight rows resolve
`/System/Volumes/Data/.Spotlight-V100`, i.e. the Data volume — so that collector got it right, and
the others must each be checked rather than assumed.

### Phase 3 round three — "Phase M", the whole-disk pass. 2026-09-22.

**Live state: `docs/NOISE-PROGRAMME-PHASES.md` §"Phase M". Full working:
`docs/ANALYSIS-MACOS-NOISE-M2.md`.** Rounds one and two measured a HOME-DIRECTORY sweep; round three
is the first `--target /` whole-disk baseline (M0-R: 861,308 items → 57,326 facts, 9,667 hits) and it
is what every count below is measured against.

**Six items, and the thing worth carrying forward is that FOUR of them were defects, not noise.**

| item | what | measured |
|---|---|---|
| **M-FINDING-4** | The Solana "checksum" was a LENGTH TEST — `Base58Is32Bytes` sat in both the admission and the promotion slot, so all 314 Solana hits shipped at **High**. 95.06% of RANDOM 43-char base58 passes it. | 314 → 300 reported, 224 High / 76 Medium; High-severity PII 2,584 → 2,494 |
| **M2-1** | `SystemPathExclusions.IsOwnReportOutput` existed, had two call sites, and `FsEventsCollector` named it in a comment **without ever calling it** — the sixth "built correctly, never ran" this programme has found. | −5,312 FSEvents rows |
| **M2-2** | Office `SolutionPackages` — Microsoft's own web-addin payload, scoped to `SolutionPackages` and NOT the Office container. | −4,588 |
| **M2-4** | Spotlight OS catalogue, keyed on `kMDItemContentType`. | Spotlight 1,984 → 671 (−66.2%) |
| **M2-5** | Spotlight `other_properties` — §4A raw `kMDItem*` names and §4B undecoded hex bplists. Promote the human evidence to named columns, drop indexer bookkeeping, extract text from blobs. | dump −37.4%; 11 new columns, `title` on 613/671 rows |
| **M1** | NSRL suppression **measured for the first time on any OS**. | **163 facts, 0.37%** |

#### What this round teaches, beyond macOS

**1. The obvious rule was wrong FOUR times, and measurement caught all four — review caught none.**
This is now the single most reliable pattern in the programme:

- *Downgrade the Solana hits to Medium* → would have buried real crypto addresses. The junk needed
  EXCLUDING and the real addresses needed to stay High.
- *Use the ed25519 curve test as the admission gate* → a Program Derived Address is off-curve **by
  construction** and every Wormhole-wrapped mint is a PDA. Would have deleted **76 real token mints
  to catch 5 extra junk rows**. The 2×2 that settled it: all 14 URL-context hits are junk, all 300
  non-URL hits are real. One predicate was being asked two different questions.
- *Drop Spotlight's OS catalogue on the `com.apple.*` bundle id* (100% of rows carry one) → would
  have deleted **353 contacts, 204 calendar events, 35 notes**. §1b exactly: the bundle id names the
  WRITER, the content type names the OBJECT.
- *Replace undecoded hex blobs with a "(binary value)" marker* → **26 of 77 blob values are >85%
  printable**, and two carry real evidence (a shortcut's own human-readable summary, and its target
  bundle id). Printable-run extraction — what `strings(1)` does — recovers them and still satisfies
  §4B.

**2. §4C's "drop a column that is ~99% constant" is a per-HOST measurement and must not be applied
mechanically.** `kMDItemIsShared`, `kMDItemEventIsCancelled` and `kMDItemIsAllDay` are 100% constant
on this Mac and were **KEPT**: their non-default value is real evidence (a shared note is
communication; a cancelled event is a changed plan), and a rule built on one host's constancy deletes
that signal on the next host. What was dropped on the constancy test is bookkeeping that carries no
evidence in EITHER state — `kMDItemRole` (present on 353 rows, empty on all 353),
`_kMDItemAppEntityPriority` ("0" on all 577).

**3. Redundancy must be measured on the UNION, not the intersection — and this one bit us mid-build.**
`kMDItemAppEntityTitle` == `kMDItemDisplayName` on **359/359** rows carrying both, which made dropping
it look perfectly safe. It is also present on 218 rows where `kMDItemDisplayName` is absent, so the
drop was replaced with a title FALLBACK. `kMDItemRelatedUniqueIdentifier` passed the same test
properly — identical on 204/204 **and zero rows carry it without** its twin — so it is dropped.
`_kMDItemExternalID` == `_kMDItemAppEntityInstanceIdentifier` on only **354 of 577 (61%)** and both
were KEPT. Identical sample values proved nothing in any of the three cases.

**3a. And the fix's own justification was then overstated 218× and corrected the same hour.** "218
rows would lose their only title" is false: those rows carry `kMDItemTitle`, which is promoted anyway,
so `kMDItemAppEntityTitle` is measured to be the only title on **exactly one row**. The fallback still
earns its place — one real row, zero cost — but a claim that survives into a commit message is a claim
someone will build on. Same discipline as the `entityType=CRYPTO` 7× correction earlier this round.

**4. A separator collision is a schema defect, not cosmetics.** `other_properties` joined its
`key=value` pairs with `" | "` — the same separator the parser uses for a MULTI-VALUED property's own
elements — so `kMDItemAlternateNames=Nitu | Bhaiya` read as a property called `Bhaiya`. Measured, that
turned **338 real keys into 45,914 apparent ones** in the report and to anything parsing the column.

**5. NSRL: coverage is not suppression, and nothing in the docs had said so.** Coverage (33.0% of
`System32`, 61.4% of `/usr/lib`) is what NSRL *recognises*; suppression is what it *removes*, and
that is **0.37%** — the two differ by roughly two orders of magnitude — 61.4% vs 0.37% is 166x, 33.0% vs 0.37% is 89x — a gap a reader was being invited to close in the wrong direction.
Corrected in `PRIORITY-BUILD.md` and `CAPABILITY-GAPS.md`. The set is not underperforming, it is
**under-fed**: only 1.71% of facts carry a hash at all, and both its best-covered trees are already
hard-excluded by `SystemPathExclusions` before it sees them.

**6. One DECLINE, recorded as a result.** Browser artifacts are 32% of the exhibit (13,983 rows) and
stay. Top hosts are a person's browsing, and **Search Terms is 2,081 distinct terms across 2,088 rows
— 99.7% unique**, each a string a person typed. Collapsing SSO/redirect chains was considered and
rejected: the browser does not record the chain, so it would have to be inferred from timing.

#### Real-host verification status — read this before quoting any of the six

One whole-disk sweep (M6B, 2026-09-22, exit 0, 38,377 facts) plus a targeted Spotlight run closed
**three** of the six. **The sweep ran UNELEVATED**, which collapsed `macOS FSEvents` from 11,585 rows
to 132, and that single fact decides the rest:

| item | verdict |
|---|---|
| **M2-5** | ✅ verified — every projected count exact, survival gate exact on two runs, all 11 columns confirmed inside the report payload |
| **M2-4** | ✅ verified in a full sweep (previously isolation only) |
| **M-FINDING-4** | ✅ verified — 220 High / 77 Medium, and the off-curve Wormhole PDA the rejected rule would have deleted is present |
| **M2-1**, **M2-2** | ❌ **unverified.** Both target FSEvents. Their rows read 0, which is the expected result **and** exactly what an unreachable artifact produces. This is the founding example of the Real-Host Verification Gate, so 0 is reported as unverified, never as pass |
| **M-FINDING-1** | ❌ not exercised; cannot be on this host (`/Volumes/Macintosh HD` is a symlink to `/` and the walk skips reparse points) |

**And the sweep caught a defect that review did not** — the fourth such this round. M2-5's empty-value
guard left **35 bare `key=` pairs** in `other_properties`: a source present but empty was correctly
refused a column and then fell back into the dump. Those three promoted sources were measured to be
**the only empty-valued pairs in the entire artifact**, so every one existed because promotion had
declined it. Fixed and re-verified on the host at 0 of 10,526 pairs.

#### Open, not closed by this round

- **`MAC_ADDRESS` went 23 → 1,386** on the whole-disk sweep, all from `text_content`, all correctly
  Medium. One is a DAW preset list (`43-40-38-34-32-30`); one is a real MAC the user typed into a
  shell transcript, which is arguably a correct hit. **Should `text_content` be eligible for
  network-identifier patterns at all?** Not decided.
- **Spotlight `kMDItemAccountHandles`** mixes real phone numbers with localized UI strings, so it has
  no single meaning to name a column after. Left visible and unclaimed rather than guessed at.

### Phase 3 round four — Spotlight decoder, paths and S1–S9. 2026-10-09.

**Plan and build status: `docs/PLAN-SYSTEM-NOISE-FILTERING.md` §12.** Elevated real-host sweep
`reports/spotlight-r4/2026-CF-0910` (`macos.artifacts.lab --lab --target /`), measured against
`reports/lab-timing-2/2026-CF-0907`. Gated: test-engineer (467 synthetic tests incl. hostile store
bytes), two rounds of code review and security audit, 1,347/1,347 on the filtered suite.

| measure | before (0907) | after (0910) |
|---|---|---|
| Spotlight rows with a complete path | 12 of 221,691 | **78,912 of 93,752 (84.2%)** |
| `where_froms` (download source) rows | 33 | **303** |
| Spotlight facts collected / after the noise drop | 223,322 / 223,322 | 383,734 / 105,448 |
| Total facts before / after the noise drop | 826k / 368k | 989k / **253k** |
| facts.json | 500 MB | **268 MB** |
| Wall time | 7m00s | **10m12s** (regression, see open items) |

**Survival gate: PASSED, keyed on `item_id` (the inode), not on paths.** The noise drop removes rows
before `facts.json` is written, so the "before" set is the 0907 run with its paths re-derived by
anchoring its parent chains on 0910's reconstructed paths. 156,943 baseline rows are absent:
106,923 resolve to a path and **every one is explained by a named S rule**. The remaining 50,020 are
all package trees (tensorflow, PyQt, pandas, `.pyc`) under one unrecoverable ancestor. `lost: []` for
Documents, Downloads, Music, Movies and Pictures. Desktop lost 1,463, all S1 (dependency trees, user
decision) or S7 (`.framework` interiors); user scripts lost 508, all S3 extension code or S5 Ableton.
The single `where_froms` row lost was a pre-fix misdecode (binary, not a URL).

**P5 against `mdls` and `lstat`, 300 + 2,000 sampled user rows:** content type 300/300, last-used
104/104 (where mdls has one), size 1,993/1,995 against the file on disk (both diffs changed since
indexing). `mdls -plist` reports `kMDItemFSSize` as 0 for every file, so it is not an oracle for size.

**Unscoped rules on real Spotlight paths:** all hits were Desktop dev projects. Build output
(`bin/Debug`, `bin/Release`, `obj`) and bundled runtimes (`matplotlib`, docx
template parts) were widened to Spotlight as S9 (user, 2026-10-09; ~6.5k rows projected, not
re-swept). **The Android `res/*` rules were deliberately NOT widened**: their hits are user project
source, including `strings.xml` and `google_maps_api.xml`, which can hold API keys.

#### Open, not closed by this round

- **Kind is wrong on 6,446 Spotlight rows (~6%)**: JSON and plain-text files show
  `NSStringPboardType` / `NSRTFPboardType` instead of "Plain Text Document".
  - **Probe result, 2026-10-09 (root):** the dbStr-5 list opens with the unlocalized key twice, once with an
    empty language suffix and once with `Base`. The translations follow: `ar`, `ca`, … `en` = "Plain Text
    Document" … `zh_TW`. The pick took the first entry.
  - **Fix (uncommitted):** `PickKind` prefers `en`, then `en_*`, then the first entry.
  - **Not yet verified** on the real host; the next sweep will show it.
- **Unified Logs (`MacUnifiedLogCollector`, `74d716e`) has not been through this pass.** It shipped after
  round three and was never measured for noise, §2c aggregation, column intelligence, or its tier time
  under the parallel scheduler. Next macOS item after the Spotlight follow-ups. See CLAUDE.md "Global
  standards".
  - **Audit and plan written 2026-10-09: `docs/PLAN-SYSTEM-NOISE-FILTERING.md` §13.** Live is already clean
    (78 of 78 rows are a person's act); Lab 101 to about 43 by aggregation (lock/sleep/wake 83 to 32, crash loop
    10 to 5, Bluetooth 3 to 1). Two defects: Bluetooth `Device connected` never occurs, and macOS logs no
    successful `sudo`. UL is 97 to 100% of scan wall time; splitting into concurrent per-process passes projects
    Live 52 to about 28 s, Lab 206-244 to about 90 s. Not built yet.
- **Scan time +3 min: ACCEPTED by the operator on 2026-10-09.** Lab mode runs at HQ, so the extra time is acceptable. No speed fix is planned; this is closed as a decision, not a gap. The original numbers follow. Spotlight tier 60 → 146 s, fact read-back 87.7 → 121 s, Keyword Hits
  49.7 → 211 s. Cause: the decoder now keeps every record, and 278k of them are classified noise but
  only dropped after the analyzers have scanned them.
- **92 block walks per generation end on a zero or oversized record length** (newly disclosed;
  previously silent).
  - **The 2026-10-09 probe says NOT padding:** `restAllZero=0 notAllZero=184` across `store.db` and
    `.store.db`. Real bytes follow every cut, so records are probably being lost.
  - The per-block detail is still needed to find the cause.
- Not re-measured: the S1–S9 counts after S9, and the store layout probe (P1).

## Phase 2 — Windows

Real host: Windows 11 Pro ARM64 10.0.26100, `tools/vm-seed/verify-windows-module.sh`.

**The overlap question the handoff asked first is answered, and the Linux win does NOT reapply.**
Measured on the 2026-09-01 sweep, by shared MFT entry number:

| Pair | Shared entries |
|---|---:|
| File Activity Timeline ∩ $MFT (Deleted) | **2** |
| $UsnJrnl ∩ Timeline | 7,049 |
| $UsnJrnl ∩ Deleted | 50,323 |

Timeline and Deleted are the allocated and unallocated halves of one table — disjoint by
construction, nothing to dedup. $UsnJrnl records *events over time*; the $MFT records *current
state*. These are complementary views, not journald/auth.log duplicates. The volume had to come
from filtering and aggregation instead.

### `windows.artifacts.lab` — Windows Lab

| | Sub-artifact | Collector | Notes |
|---|---|---|---|
| ☑ | File Activity Timeline | `MftTimelineCollector` | **46,770 → 17,357 verified.** `\Program Files\WindowsApps` joins `\Windows` as a narrowed tree in `NtfsCollectionScope` (63% of the artifact: 165 vendor packages, 7,896 rows for one Teams bundle's webpack chunks). Size came from `$FILE_NAME`, which NTFS never updates after create/rename — it read "0" for 75% of real files; now `file_size_bytes` off `$DATA`. Dropped both sequence numbers and `parent_record_number` | `16dec5f` |
| ☑ | NTFS $UsnJrnl | `UsnJrnlCollector` | **97,410 → 24,502 verified.** §2c: NTFS writes a record per reason-mask change, so one save is FileCreate → DataExtend\|FileCreate → …\|Close. Grouped by file reference, closed by the journal's own `USN_REASON_CLOSE`; 13,622 rows merged 2–8 records. `file_attributes` decoded; dropped `major_version`, `source_info_raw`, `reason_raw`, both sequence numbers, `parent_mft_entry_number` | `50fc98e` |

### `windows.eventlogs` / `windows.eventlogs.lab`

| | Sub-artifact | Collector | Notes |
|---|---|---|---|
| ☑ | Logon Events | `EventLogsCollector` | **9,896 → 4,085 verified.** §2c: 4624 → 4672 → 4634/4647 are one session, tied by Windows' own Logon ID. The key is PER-EVENT-ID — 4672 names the session in `SubjectLogonId`, the rest in `TargetLogonId`, and a single-field key merges none of the 2,952 4672 records while looking like it worked. 4625/4648 deliberately unmerged. Added `audit_result` (the success/failure bit out of the Keywords mask) and decoded `level`; dropped `event_id_qualifiers`, `provider_guid`, `thread_id` | `c873dfd` |
| ✓ CLEAN | Event Record | `EventLogsCollector` | 782 rows on the host, every one a PowerShell operational event — script execution, not ambient noise. `raw_xml` is voluminous (18.2 MB) but Gateway #20 §6 Q3 specifies it; dropping a gateway-specified field is not this pass's call |

### `windows.artifacts` — Windows Live

| | Sub-artifact | Collector | Notes |
|---|---|---|---|
| ☑ | Prefetch | `PrefetchCollector` | `referenced_files_sample` was the first 25 referenced files — on all 308 entries that meant NTDLL/KERNEL32/.NLS behind an unreadable `\VOLUME{…}\` prefix. Now `non_system_files_count`/`_sample`: `\USERS\PRIYANSHU` is the top root at 530, `\WINDOWS\TEMP` staging visible at 53. Dropped `prefetch_hash` (a substring of `pf_file`); `parsing_error` only when true | `33895a9` |
| ☑ | Shimcache · Amcache | `AmcacheShimcacheCollector` | The `ceiling` prose column — the same 200-char sentence on all 398 / all legacy rows — moved to the footprint, where a limitation belongs | `33895a9` |
| ☐ | UserAssist · BAM/DAM · LNK · JumpLists · ShellBags · Run Keys · Scheduled Tasks | | 238 and below; check but do not grind |

### Windows paths inside cross-platform modules

| | Sub-artifact | Collector | Notes |
|---|---|---|---|
| ☑ | PII Hit (analyzer) | `KeywordHashAnalyzerModule` | **97,522 → 73 verified.** `usn` is a journal byte offset counting through the 10-digit phone-number range — 99.87% of the artifact. Same failure as Linux `systemd_unit`; MFT entry/sequence numbers exempted with it. The 73 left are identifier shapes inside content-addressed filenames — a token-boundary rule for Phase 4 |  `0e6f8a5` |
| ☑ | NTFS $MFT (Deleted) | `MftDeletedCollector` | **200,000 (the cap) → 825 verified.** Volume already earned by `ServicingArtifactFilter` + the WindowsApps narrowing; the defect that survived was the sparse-run sentinel — 60 of 435 rows printed `LCN -1 x208`, an address no carver can read, for a body never allocated. Renamed `data_runs` → `content_clusters` | `eb06b56` |
| ☑ | Persistence (Live Snapshot) | `WindowsLiveIocCollector` | **1,032 → 919 verified**, scheduled tasks 447 → 332. schtasks writes a CSV header per task FOLDER and the parser skipped only line 0, so 115 rows (26%) were a task named "TaskName" running "Task To Run" — fabricated persistence. `reconcile_with`, a developer TODO printed on every row, removed from all three OS collectors | `77b1505` |
| ☑ | Shared exclusions | `SystemPathExclusions` | Filtering Prefetch's reference lists exposed the Windows list as incomplete: XtaCache, Globalization, Microsoft.NET, SyChpe32, UUS, AppPatch, SystemApps, WindowsApps added. `\Windows\INF`, Prefetch, Tasks and Temp deliberately kept | `33895a9` |

**Measured and rejected: the timestomp anomaly column.** "$SI created before $FN created" is the
classic tell and looks like the obvious derived field for the timeline. On real Windows it fires on
**85.27%** of records — setup and servicing preserve a package's original $SI while $FN is written
when the file lands on the volume, so a stock `.cat` shows $SI 2024-09-05 against $FN 2026-09-01.
$SI and $FN disagree on 94–98% of rows overall and agree on all four on 1%. A flag that fires on
85% of rows is a second noise source, not intelligence. Both sets stay neutral facts; the judgement
stays in the analyzer layer, where the gateway put it. **Do not re-derive this.**

### Phase 2 result, measured on the real host

Full Lab sweep (`full-forensic-sweep --lab`), Windows 11 Pro ARM64 10.0.26100:

| | Before | After |
|---|---:|---:|
| **Total facts** | **683,569** | **63,886** (−91%) |
| File Activity Timeline | 310,672 | 17,320 |
| NTFS $MFT (Deleted) | 200,000 *(the cap)* | 798 |
| NTFS $UsnJrnl | 165,837 | 31,568 |
| Logon Events | — | 6,407 (from 9,896 pre-pass) |
| PII Hit | 825 *(97,522 once paths resolved)* | 680 |
| Persistence (Live Snapshot) | 1,032 | 587 |

`facts.json` for `windows.artifacts.lab` alone went 198 MB → 32.7 MB. The 200,000 cap on the
deleted-record walk is no longer reached, so that artifact finally reports user content instead of
spending its whole budget on `.cat`/`.manifest`/`.mum` before the first user document.

**Two further passes on the same host since** (`docs/PLAN-SYSTEM-NOISE-FILTERING.md`, its own
programme rather than this checklist's): steps 1-7 took 63,886 → 29,304 facts on 2026-09-05, and
steps 8-11 took 29,304 → **26,087 facts and 9,924 visible rows** on 2026-09-06. The two numbers
diverge because steps 8b/9/11b CLASSIFY rather than drop — the evidentiary record in `facts.json`
stays complete and the report hides the rows behind its toggle. Per-artifact figures and the survival
checks are in `docs/WINDOWS-VM-PROGRESS.md`.

**Evidence re-verified on the final sweep**, all present: the seeded `svchost-update.exe` scheduled
task, `\ForenSightSeedLogon` running `whoami`, the `nosuchuser1-4` failed-logon spray from `::1`
(NOTE, 2026-09-06: this has since aged out of `Security.evtx` — the 2026-09-05 and 2026-09-06 sweeps
both carry ZERO 4625 records. Reseed before using this host to verify anything about failed logons),
the `evidence2` account (244 facts), Tor Browser and qBittorrent, `Documents\kyc-pack`, the Google
Drive folder, the crypto wallet, and 1,635 PowerShell execution events.

### What Phase 2 learned, for Phase 3

- **The duplication win did NOT come from where the handoff expected it.** The three NTFS artifacts
  are complementary, not redundant (see the overlap table above). It came instead from
  `windows.artifacts :: Scheduled Tasks` vs `crossplatform.liveioc :: Persistence` — **236 tasks,
  100% overlap, zero unique to either side**. Look for duplication ACROSS MODULES, not just within
  one; `CollectionContext.ModuleIdsInRun` now exists so a collector can delegate to a better sibling.
- **Measure a derived column before building it.** The $SI-before-$FN timestomp flag is the obvious
  intelligence for the $MFT timeline and fires on 85.27% of real Windows records. Two hours of
  measurement beat a plausible-looking feature.
- **Renaming a field breaks the exemptions keyed on its old name.** Renaming `usn` to
  `first_usn`/`last_usn` silently re-broke the PII fix in the same session it was made; only the
  real-host run caught it. Grep the analyzers for any field name you rename.
- **A verification tool must not change how the local suite behaves.** The runner's cross-RID
  publish landed in `src/ForenSight.Cli/bin`, and the CLI integrity fixtures take the newest
  `triage.dll` anywhere under it — six unrelated tests failed until the runner got `BaseOutputPath`.
- **Prose is not a column.** `ceiling`, `reconcile_with`, `format_note`, `schema` — fixed explanatory
  strings emitted on every row. Limitations belong in the footprint log. Check macOS for the same.

## Next work — two planned pipelines (designed 2026-09-04, not yet built)

Both are specified in full; read them before touching either area:

- **`docs/PLAN-MALWARE-DETECTION-PIPELINE.md`** — path-exclude (flat/inert formats only) → magic-byte
  extension-confirm → KFF hash → YARA. Stages 3-4 already exist and are correctly ordered; stages 1-2
  are new. Lab Mode hashes everything in scope (operator decision), 20 min-13 hrs depending on file
  count and storage type. The NSRL known-good `.hashidx` (2.33 GB) already exists on the operator's
  drive and just needs copying into `sidecar/hashsets/`.
- **`docs/PLAN-SYSTEM-NOISE-FILTERING.md`** — the metadata artifacts ($MFT, $UsnJrnl, Event Logs,
  timeline). Extension/name rules, GUID heuristics, SID + logon-type classification, burst collapse,
  Authenticode, process-tree normalisation, temporal clustering.

**They are separate pipelines with separate exclusion lists and must never share one.** A file can be
hidden as boring system churn in one and reported as a Critical malware finding in the other; that is
correct. Merging the lists recreates the `System32` blind spot the design exists to close.

**One proposal is rejected on measured evidence** — scoping `$MFT (Deleted)` to `$Recycle.Bin` +
`Users\*` would drop 417 of 798 records (52%, the unlocated ones, which are the `rm -rf` signature)
and `$Recycle.Bin` yields **zero** on a real host. See that plan's §2.

## Phase 3 — macOS

**⚠ THIS HEADING IS STALE — Phase 3 is DONE across three rounds.** It was written when macOS had not
started and is kept only because the Phase 1 result table below it belongs to Linux, not here. The
live macOS record is **"Phase 3 — macOS: ROUND ONE BUILT AND VERIFIED"** above, its round two, and
its **round three ("Phase M", 2026-09-22)**. Modules covered: `macos.artifacts`,
`macos.artifacts.lab`, plus the macOS branches of the cross-platform collectors
(`MacDeletedCollector`, Trash, Live IOC, OS metrics).

### Phase 1 result, measured on the real host

Full Lab sweep with content extraction, same host, before and after this pass:

| | Before | After |
|---|---:|---:|
| **Total facts** | **65,361** | **18,379** |
| Audit Log (auditd) | 12,130 | 6,329 |
| Auth / Logons (journald) | 15,446 | 6,199 |
| System Journal (journald) | 18,315 | 933 |
| Auth/Sudo Log | 5,435 | 0 (deduped into journald) |
| Document Content | 4,825 | 236 |
| PII Hit | 1,638 | 747 (733 of them move to Document Extraction) |
| System Log (syslog) | 568 | 8 |
| ext4 Journal (Deleted) | 438 | 334 |
| Installed Applications | 1,570 | 88 |
| Podman Layer Content | 1,473 | 138 container changes + 1,335 image baseline, split |

**Evidence preserved throughout**, re-verified at every step: the `/tmp/.systemd-helper` cron
backdoor running as root, 63 pkexec escalations, the `evidence2` account creation, 1,379 sudo
commands with decoded command lines, 1,488 logins, and every seeded PII identifier (Bitcoin,
bech32, Ethereum, UPI, PAN, Aadhaar, IBAN).

**OCR runs dropped 1,348 → 50** — the most expensive operation in the tool, previously spent
transcribing Ubuntu's icon theme.

### Recommended order for Phase 1 fixes

1. **ext4 Journal (Deleted)** — a correctness bug that fabricates evidence; everything else is volume.
2. **PII Hit** — one line (`systemd_unit` exemption) removes ~6,900 false positives.
3. **System Log (syslog)** — fix the dead parser, then hard-exclude kernel boot lines.
4. **Package History (dpkg/apt)** — decode the raw line, exclude the base-OS install window.
5. **System Journal (journald)** — security-indicator ruleset, reusing `ContainerLogRules`' pattern.
6. **Auth/Logons + Auth/Sudo** — fix the sudo-COMMAND parse gap FIRST, then drop non-auth rows.

## Phase 4 — cross-platform and analyzers

Not started. `crossplatform.browserartifacts`, `crossplatform.filecategory`,
`crossplatform.contentextraction`, `crossplatform.carving`, `crossplatform.encryption`,
`crossplatform.liveioc`, `crossplatform.osmetrics`, `crossplatform.ram`, and the five analyzers.

**Carried forward from the Linux pass, not yet examined:**

- **`linux.containers` (live)** — `Docker Container Log` 1,000 facts, `Podman Upper Layer` 144 on the
  2026-08-31 sweep. Container stdout/stderr is application output with no inherent structure, so the
  actor-action test doesn't transfer cleanly — decide the axis before coding, don't pattern-match §2b.
- **PII `pii:IpAddress`** — now the dominant hit kind on Linux (5,857 of 5,857 PII hits at last
  measurement), mostly from `Auth / Logons` and `sshd-session` records where a source IP **is** the
  evidence. Likely correct, not noise — measure before changing. Also still reported by design: GNOME/
  snap extension ids logged as `<name>@ubuntu.com` in journald message text — neither the value nor the
  field can prove what they are, and widening the exemption would become a vendor-domain denylist that
  suppresses real people.
- **Windows PII residue (73 hits)** — identifier shapes glued to more hex inside content-addressed
  asset filenames (Teams webpack chunks, Prefetch hashes). A token-boundary rule in the shared PII
  engine changes Linux/macOS results too, so it belongs here, measured across all three.
  - **⚠ PARTLY BUILT 2026-09-22 (P4-3) AND MEASURED ON macOS ONLY — this warning was hit exactly as
    written.** The IMEI boundary change (`(?<!\d\.)(?<![0-9A-Fa-f])…(?![0-9A-Fa-f])(?!\.\d)`) IS a
    token-boundary rule in the shared engine, and so are the new MAC and IPv4 context rules. All three
    therefore change **Linux and Windows output too**, and neither was re-measured. The macOS evidence
    is strong (1,764 → 229 PII findings in one tree, every survivor inspected by hand) but it is
    single-OS evidence for a cross-OS change.
  - **What specifically needs re-measuring, and why each could move:**
    - **Linux `pii:IpAddress` was 5,857 of 5,857 hits**, mostly `Auth / Logons` and `sshd-session`
      records where a source IP **is** the evidence. The new rules only fire on a preceding single `/`
      or a version label, neither of which appears in an sshd line — so the expectation is ~zero change.
      **Expectation is not measurement.**
    - **Linux MAC addresses**: the interface-name list already covers `eth`/`enp`/`ens`/`wlan`/`wlp`/
      `br`/`docker`/`veth`, so a journald or NetworkManager line enumerating interfaces WILL now be
      suppressed on Linux. That is the intended behaviour and it is unmeasured.
    - **Windows**: the 73-hit residue is hex-glued identifier shapes, which the IMEI hex boundary now
      rejects. Some of the 73 should disappear; how many is unknown.
  - **Do this on the next Linux and Windows sweeps, before either is called clean again.** State the
    before/after per `matchKind` and check the survival side — a source IP in an auth log is the single
    highest-value Linux artifact this programme has.
- **`launch_dir` is misnamed on Windows** (holds a registry key path or the literal "Task Scheduler")
  but is a real directory on Linux/macOS. Renaming is a cross-platform schema change — measure all
  three before touching it.

### Content extraction: volume boundary + prior-run folders (round 5, 2026-11-13)

| Module | Sub-artifact | Change | Real host |
|---|---|---|---|
| `crossplatform.contentextraction` | Document Content (and every hit raised on it) | The walk no longer crosses into a volume the operator did not select (`MountBoundary`, shared by every `EnumerateCandidates` call). **Rule:** a mount point is entered only when it is the target's own mount, or the target is on the host's system root and the mount is a system volume — macOS: APFS under `/System/Volumes/*` (the Data volume's user data is reached via its firmlinks); Linux: a local disk/tmpfs mount outside `/media`, `/mnt`, `/run/media` (a separate `/home`, `/var`, `/boot` stays in). Pruned: `/Volumes/*`, disk images, removable media, network/FUSE/overlay/squashfs/autofs/devfs. Windows needs no table (C:\ cannot reach D:\; mounted folders are reparse points, already skipped). Kernel mount table only (getmntinfo, `/proc/self/mountinfo`), no child process. Every pruned and every entered mount is disclosed in one footprint line. Earlier ForenSight output folders (`facts.json` + `footprint.json` + `SHA256SUMS.txt`) are pruned whole and disclosed with count; a run folder named as `--target` is still read. Hit label: a hit in a path under no home folder now reads `file outside a home folder`, never `user document` (severity unchanged — a suspect USB named as the target is still evidence). Fixed alongside: `UserFilePaths` split Windows paths with `Split('/', '\\', opts)`, which binds `'\\'` to the int count overload, so `C:\Windows\…` was never recognised as a system folder. | Mac 2026-11-13, `-m crossplatform.contentextraction -t / --lab --content-extraction --no-ocr`, UNELEVATED, Release osx-arm64: 9 mounts pruned (`/Volumes/exFAT`, `/Volumes/Sample`, `/Volumes/Recovery`, 2 VeraCrypt DMGs, `/dev`, autofs home, a nullfs AppTranslocation, a leftover test APFS mount), 7 `/System/Volumes/*` APFS mounts entered. Document Content rows under `/Volumes`: **1,246 (2026-11-12 sweep) → 1** (an e-mail attachment materialised in this run's own scratch, pre-existing). First real run caught a second route: `/System/Volumes/Data/Volumes/exFAT` is the same mount reached through the Data volume root (39 old run folders walked there); fixed by mapping that alias, re-run shows 0. Walk time 351 s → 224 s. 4 prior run folders under the repo pruned. Unverified: elevated run (other users' homes, `/private/var/root`), Linux and Windows hosts. |

### KFF / NSRL known-good hash suppression — code built, data not provisioned

`HashMatcher` already implements FTK's Ignore-then-Alert discipline end to end: known-good is checked
before known-bad, a match suppresses (counted, never silently dropped) before a file would ever reach
the Lab-only YARA tier. The `.hashidx` binary store (`HashSetStore.cs`), the RDSv3 SQLite streaming
extractor (`tools/provision-sidecar.py`), and the sizing analysis (raw 32-byte SHA-256, 2.33 GB, no
truncation — see `docs/gateways/nsrl-yara-scale-plan.md`) are all written. **`sidecar/hashsets/
known-good/` does not exist on disk** — nobody has run the extractor against a downloaded NSRL RDSv3
release and shipped the result. That is the entire gap: a provisioning step, not a code change. KFF is
orthogonal to the noise-reduction work in this document — it suppresses known-good FILE CONTENT by
hash; the MFT/journal/event-log/timeline noise this pass targets is metadata records with no file to
hash, filtered instead by path scope and record identity (`ServicingArtifactFilter`,
`NtfsCollectionScope`, `noise-rules.json`, message-level rules). Do not conflate the two mechanisms.

---

---

## Phones — `mobile.android` (Gateway #26) and `mobile.ios` (Gateway #27)

Built 2026-10-26 with the Standard applied from the first line, so this is a record of the rules in the
code, not a back-fill. **Every row is ◐: the rules are built and unit-tested against fakes, but the
Real-Host Verification Gate (≥2 Android OEMs, 1 iPhone, counts in `docs/MOBILE-DEVICE-PROGRESS.md`)
has not been run.** No phone sweep exists to measure removal counts against yet; the footprint log
discloses every rule's count per scan, so the first real sweep will show any rule that removes nothing.

| | Sub-artifact | Module | Rule / intelligence |
|---|---|---|---|
| ◐ | Messages | both | **Never filtered.** One MMS with all its parts = one row (`record_count`, attachment names + SHA-256 merged). Direction decoded from Android `type` / iOS `is_from_me`. Counterpart named from the phone's own address book. A group (multi-address, or an iMessage `chat` + digits id with no `@`) gets no single-person join key; `chatterjee.r@…` is still a person. |
| ◐ | Call Log | both | **Never filtered.** Direction decoded (in/out/missed/rejected/blocked), `answered`, the calling app from the phone account / `ZSERVICE_PROVIDER` (WhatsApp vs carrier). |
| ◐ | Contacts | both | **Never filtered.** Android's per-field data rows merged into one row per contact; `account_type` shows which apps sync the contact. |
| ◐ | Calendar | android | Unfiltered (events are the owner's). |
| ◐ | Installed Applications | android | §2b ported: keep user installs and preinstalled apps with a launcher entry; remove preinstalled packages with none (a refused launcher query keeps them all, never drops). `Risk Indicator` = sideloaded + reach (SMS, accessibility, notifications, mic, background location). ADB fallback: user/system status comes from `pm list packages -s`/`-3` (names only), not from dumpsys flags an app's versionName can imitate; a dumpsys block for an unlisted or repeated package is rejected and disclosed, and every `-3` package is kept. ForenSight's own Collector app is removed (it describes the examiner). Correlation: Exact for user installs, Bound for preinstalled. |
| ◐ | Installed Applications | ios | installation_proxy's user list only — Apple's own apps never appear. Bound. |
| ◐ | App Usage | android | Foreground slices of the firmware's own launcher, keyboard and System UI removed — exact package list AND the package manager says SYSTEM, never a name match (a sideloaded look-alike stays). The Collector app's own slices removed. |
| ◐ | Accounts, Bluetooth Devices | android | Unfiltered inventory (not acts). |
| ◐ | Android Wi-Fi Networks | android | 2026-11-09, UNVERIFIED ON HARDWARE (no phone available; synthetic fixtures of Android 10 and 14 output). One `cmd wifi list-networks` and one `dumpsys wifi`, merged to one row per SSID+security (§2c, `sources` and `record_count`). **Kept:** every network the person saved (each is a place the phone joined). **Removed at collection, counted in the footprint:** Passpoint (real FQDN), carrier-provisioned (`carrierId` > 0), app-suggested and ephemeral networks — the person did not join them. Passwords never emitted; exposing lines are counted. Correlation: listed as not-an-act (one last-connected time that an auto-reconnect overwrites; no manual/automatic split as on the iPhone). **To do on the real phone run:** confirm both formats parse, that `cname`/`creationTime`/`lastConnected` exist on that Android version, and that the drop rule removes nothing the owner added. |
| ◐ | Media | android | Listing only (Phase 1). Unfiltered; hashing is Phase 3. |
| ◐ | Browsing History | ios | Safari: one row per visit, each with its own time, then the shared `BrowsingHistoryGrouping` (same as the Mac) folds one title on one host into one row; every visit time survives in `other_visits_utc` (§2c). |
| ◐ | Crash Logs | ios | Not an act. Time from the report header with its zone; a file-name date is `timestamp_local`, never UTC. |
| ◐ | Accounts | ios | RFU d3, `Accounts3.sqlite`. One row per real sign-in; child service bindings (CalDAV, CardDAV, CloudKit, Find My, Notes IMAP: a parent account) fold into the parent's `services`; only username-less placeholders (Holiday Calendar) and children with an empty or the parent's own username are removed; signed-out and hidden accounts stay with a decoded `status` (a lapsed iTunes Store sign-in is evidence). Kept backup: 19 rows, 10 removed, 9 kept. Keyed on the account's own state, never on the writing process. Projected for iOS as signed-in accounts (identity keys); Android shares the sub-artifact. |
| ◐ | Contact Interactions | ios | RFU d4, `interactionC.db`. 49,037 per-event rows (WhatsApp alone 41,052) merged into one row per app, kind, direction and person or group (§2c, `record_count`, first/last time, and `times_utc` listing every event so the correlation engine places each one). A group message fans out to every member in the source and is counted once. Rows with no sender or recipient are removed (0 on the kept backup: every row names a person or conversation, so the rule is disclosed at zero, not absent). Kept backup: 49,037 events, 1,954 rows. Not filtered by app: iMessage and call rows duplicate Messages and Call Log on purpose, because this is the copy that outlives a deleted message. Mechanism codes beyond 4 (message) and 16 (call) are shown as `other (mechanism N)`, not guessed. |
| ◐ | Notes | ios | RFU d4, `NoteStore.sqlite` (group container `group.com.apple.notes`). Body decoded from the gzip + protobuf `ZDATA` (4 MiB inflate cap; locked or undecodable notes list with an empty body, `locked` says why). Empty shell records (no title, date or text) removed: 3 of 105 on the kept backup. `deleted` = marked for deletion or in the Recently Deleted folder. Inline attachments counted (`attachment_count`), not read. Entity number looked up by name, not hard-coded. Act: written (Range created..modified). |
| ◐ | Photos | ios | RFU d5, `Photos.sqlite` (CameraRollDomain), metadata only. 4,980 assets, all kept (each is a capture, screenshot or save; none removed). Coordinates: Photos' -180 "no location" marker (2,390) and 0,0 (12) become empty, leaving 2,578 real locations. Recently Deleted (75), hidden (102), favourite (82) kept and flagged; `original_file_name` only when it differs; `saved_by` names the app (Camera, WhatsApp, Snapchat...). the constant or empty analysis columns not read. Correlation: Captured, Exact, `timestamp_utc` (capture time for Camera, else added time), key `original_file_name` then `file_name`; rows with an `origin` are not the owner\'s act. `modified_utc` dropped as Photos housekeeping. |
| ◐ | iPhone Wi-Fi Networks | ios | Gateway #27 Phase 4, three plists in the backup. §2c: one row per SSID across known, removed and private-address lists (`record_count`). 66 networks: 2 saved, 64 removed from the list (all within one hour, the shape of a network reset). Removed networks kept and flagged (the list was changed). Excluded as not an act: `com.apple.wifi.plist` (settings only) and nearby-recommended (empty; system suggestions). Auto-join kept as a labelled field, not projected (§1a). Parser shared with macOS (`MacWifiKnownNetworks.ReadEntry`). Review fixes: rows keyed on the raw SSID bytes (`ssid_hex` when not UTF-8), BSSIDs normalised, every AP position kept in `locations`, removals tagged `removed_with_others` and kept out of the burst count (the list names no actor), only the joined private-address list is read. |
| ◐ | WhatsApp (iPhone) | ios | Gateway #27 Phase 4, RFU d7. `ChatStorage.sqlite` into `WhatsApp Messages` (`app = WhatsApp`), group and chat notices into `WhatsApp Group Events` (one row per notice, codes decoded from the backup's own behaviour, undecoded codes kept with the raw code and `notice_text`), `CallHistory.sqlite` into `WhatsApp Calls`. Removed with counts: incoming channel posts (delivered to subscribers whether or not the owner looked: asleep test), incoming status posts, and protocol rows with no text and no media, counted per type (the writer of record is not an act, so a protocol row that names a group member is still removed). Kept: stickers, links, media references, revoked rows (flagged `deleted`), unverified types as `other (type N)` only when they carry text or media. §2c: one message is one row; call events stay events. Calls also in the system call log merge into one row only on the same direction class and a non-conflicting counterpart (last 9 digits), carrying the system row's own fields as `system_*`; a disagreement keeps both rows and is counted in the footprint. `WhatsApp Group Summary`: one row per group chat and per broadcast list (not the Status session). The roster is `ZWAGROUPMEMBER`, the phone's last-synced membership and not a history: `current_members` (admins marked), `admins_count`, `former_members`, with a person listed as both counted once as current; `group_created_utc` and `group_created_by` from `ZWAGROUPINFO`. Lists are capped at 1,100 people and loads at row limits, both disclosed; `ZWAGROUPMEMBERSCHANGE` is not read. The notice total is `notice_count`. Identity: privacy ids resolve to numbers through LID.sqlite and ContactsV2; `ZPUSHNAME` on a message is an encoded token, not used. Names and ids capped at load; hidden-character warnings scan the full values. Media bytes never opened (Phase 3). Correlation: reuses Messages and Call Log projections (Communicated, Exact, key counterpart). Single reader for the big database. |
| ◐ | Saved Wi-Fi Networks (macOS) | macos | Correlation only, 2026-11-03: no longer listed as not-an-act. A manual join (`user_joined_utc`, from `JoinedByUserAt`) projects as Connected/Exact on the SSID and is counted, the same as the iPhone; the automatic join (`auto_joined_utc`) is the Mac reconnecting and is not projected. Windows and Linux rows have no manual-join time and project nothing. The known-networks plist is root-only (mode 600), so an unelevated scan still gets no join history; verified by a synthetic projection test and the existing macOS Wi-Fi tests, not on this Mac. |
| ◐ | Device | both | One row: getprop + the app's record (Android), lockdown (iOS). Android also records airplane mode and warns when it is off. |
| — | System Log | android | Raw `logcat -d` saved to the case folder with its SHA-256; not parsed into facts until Phase 5. |

### iPhone Phase 5 — sysdiagnose compromise check (`mobile.ios`, 2026-10-30)

Measured on one iPhone 15 Pro, iOS 26.3.1, newest of two sysdiagnose archives (counts only; see `docs/MOBILE-DEVICE-PROGRESS.md`).
Stock rows are **classified, then dropped by the noise classifier unless an indicator hit rescues them**; nothing is hard-excluded at collection for the two rows marked so.

| | Sub-artifact | Rule / intelligence | Real counts |
|---|---|---|---|
| ◐ | Shutdown Delays | One row per reboot (§2c): clients printed before a SIGTERM line belong to it; kernel pid 0 not listed. `risk_indicator` joins Unusual path / Jailbreak component / Third-party app path, else "Stock paths only". `frequently_delaying` = non-stock programs that delayed more than 4 reboots. | 69 reboots from 2,412 lines; 0 outside stock roots |
| ◐ | Running Processes | Every ps row emitted with `path_class` (stock / third-party app / no path / unusual / jailbreak); stock rows dropped later by the classifier unless rescued. Jailbreak names and paths (bash, sshd, dropbear, frida-server, `/var/jb`, Cydia/Sileo folders) are never stock. | see run report |
| ◐ | App Install History | One row per act per bundle id within 1 h across installd restarts (journal lines merged, raw kept). Phone-local times need a zone: header offset, else name offset, else `timestamp_local` (not UTC, Undated in correlation). | 45 acts from 1,558 lines |
| ◐ | Activation History | Only non-Activated state, `should_hactivate: true`, erase/reset words; repeats within 1 h fold, raw kept. Routine start-up dumps, certificate reissues and carrier checks are not events. | 0 rows from 2,532 lines (legitimately empty) |
| ◐ | Process Activity | One row per process over three powerlog tables with the system clock offset applied. Nothing removed; `runs_at_stock_path` (same name at a stock path in ps) lets the classifier drop stock ones unless rescued. `bundle_id` is never a stock signal (self-declared). | see run report |
| ◐ | iPhone Unified Log Events | Four curated `log show --archive` passes on a Mac (profile/MDM, installer, exploit-surface crash, unusual-path or jailbreak program); other hosts keep and hash the archive. | 0 rows (nothing matched on this phone) |

### Android Phase 5 — Syslogs: the bugreport (`mobile.android.syslogs`, 2026-10-31)

Measured on one saved Galaxy M21 (SM-M215F), Android 12 bugreport (25 MB zip; counts only; parse 1.4 s). ON by default beside Android Phone. The live `logcat -d` raw capture moved here from Android Phone and is **not parsed**: it is the same buffer as the bugreport's SYSTEM LOG, so parsing both would count one act twice. Live acquisition (`adb bugreport`) is UNVERIFIED until the operator's run.

| | Sub-artifact | Rule / intelligence | Real counts |
|---|---|---|---|
| ☑ | Crash History | Tombstone text + its `.pb` twin = one crash (§2c); ANR file + the "VM TRACES AT LAST ANR" section = one ANR (key pid + second); dropbox keeps only `*_crash`, `*_anr`, `*_watchdog`, SYSTEM_TOMBSTONE/RESTART/LAST_KMSG (the rest are OS diagnostics); a dropbox tombstone and a system-log `am_crash` with the same time/pid fold into the file row. Every crash kept (a crash is a compromise signal; no process filter). Fields use the matcher's names: `process`, `process_name`, `image_path`, `package`. | 34 rows: 32 tombstones (32 `.pb` twins folded), 2 ANR (1 folded with the section); dropbox 78 entries, 0 crash-class, removed 66 system_server_wtf + 11 system_app_wtf + 1 boot-progress |
| ☑ | Permission Use | Per package x privacy op (camera, microphone, location, SMS, contacts, call log, phone, calendar, sensors, overlay, usage, clipboard...). Newest allowed / rejected time converted with the phone's zone. System vs user label from `dumpsys package` (SYSTEM flag) and KEPT as a label (the stock camera is what a person uses). Removed: uids under 10000 (platform processes), grants never exercised, special-access ops (overlay, all-files, usage access, device ids, write SMS) with only a REJECTED time (the OS checking itself; a rejected camera/mic/location/SMS read is kept: the app tried), non-privacy ops. | 274 rows (123 user-installed, 151 preinstalled) from 599 pairs: 291 platform pairs, 15 never used, 310 reject-only special-access pairs removed, 1,286 non-privacy ops never read |
| ☑ | Trusted ADB Keys | One row per trusted computer (label, MD5 fingerprint like adb shows it, connected at capture). The last-connected time lives in a binary key store the bugreport text cannot hold intact on Android 12, so it is filled only where the text carries it. | 1 key; last-connected present on 0 |
| ☑ | Android Log Events | Act-level only, from SYSTEM/EVENT/RADIO: screen on/off (`power_screen_state` ignored when `screen_toggled` exists: same act), unlock (receiver burst = 1), install/update/uninstall (broadcast burst per package = 1), USB cable connect/disconnect (CONFIGURED is not a second connect), trusted computer using USB debugging (key never copied), boot start, app crash/ANR (folded into Crash History). Every original line kept in `raw_lines`. Everything else stays in the raw bugreport. Radio buffer: no curated rule matched. | 39 rows from 16,054 EVENT + 16,455 RADIO + 239,254 SYSTEM lines: USB 18 lines -> 17 rows, USB debugging 14 -> 4, install/remove (named app) 112 -> 5, package broadcasts naming no app 131 -> 0 (raw only), unlock 50 -> 3, screen 17 -> 10; standard AOSP `android.intent.action.*` names matched as well as Samsung ones |
| ☑ | Logged Process Starts | Distinct app processes from `am_proc_start` (uid 10000+), one row each with first/last start and count, so a known-bad process name can match. Platform uids removed. An inventory, not an act. | 82 processes from 226 lines; 59 platform-uid starts removed |
| ☑ | Running Processes | `ps -A -T` main threads only; kernel threads removed; labelled App / System process. Same sub-artifact name as iOS so a match is CriticalIoc. ps prints the 15-character TAIL of a long name, so the full name is recovered by pid from the activity manager list (or am_proc_start) and the rest carry `name_truncated`. No stock-path judgement (ps shows a name, not a path). | 162 processes (53 names extended, 45 still 15 characters and flagged); 411 kernel threads and 3,682 non-main thread rows removed |

## Phase 1 audit — findings against the real host

Profiled from `vm-results/linux/full-lab-sweep-report.html` (fill rate, distinct values and top
values per column). Two cross-cutting problems appear in almost every sub-artifact:

- **`source_file` is 100% constant nearly everywhere** — one identical path on every row. It is
  provenance, and provenance belongs in the footprint log. Rule 4C: drop it from the tables.
- **Raw log lines are dumped rather than decoded.** Several artifacts declare a structured schema
  and fill little or none of it, leaving `raw_line` as the only real column. Rule 4A/4B: the
  decoded columns are the product; the raw line is the evidentiary backup, not the presentation.

### ext4 Journal (Deleted) — 3,557 facts — **CORRECTNESS BUG, fix first**

Not a noise problem. **The collector is decoding erased inode-table slots as if they were deleted
files.** The tell is all-ones sentinels across every field at once:

| Column | Value | Count | What it is |
|---|---|---:|---|
| `deleted_time_utc` | `2106-02-07T06:28:15` | 2,200 | `0xFFFFFFFF` as a 32-bit time_t |
| `links_count` | `65535` | 2,244 | `0xFFFF` |
| `size_bytes` | `-1` / `4294967295` | 2,120 | `0xFFFFFFFF` |
| `mode_octal` | `7777` | 2,375 | every permission bit set |

A sampled row claims a 7.4-exabyte file deleted in **2029** and modified in **1996**. Roughly 62%
of this artifact is not evidence — it is freed slots read as records, and it actively misleads an
investigator who trusts a "deleted file" row.

- `file_name` is only **10% filled** — 90% of the "deleted files" have no name at all.
  **Phase 2 (2026-09-12) moved this to 27.4%** (1,599 of 5,834) via directory-block slack carving,
  real-host verified at 5/5 exact nested paths and 200/200 exact htree filenames with 0 wrong names
  and 0 false positives on 404 live controls — see `docs/LINUX-VM-PROGRESS.md`.
  **Phase 3 (2026-09-12) then classified the OS churn**: 5,834 → 5,439 facts, +389 rows tagged as
  system noise (dpkg state, `/usr/share`, dependency caches, snap and service state), survival gate
  passed with all seeded evidence and 48 user-home rows intact. Classify-only — nothing is
  hard-excluded at collection, so a plantable system directory still reaches the analyzers.
- `extents` **100% empty**; `recoverable` **100% constant `false`**; `source` **100% constant**.

**Action:** validate before emitting — reject an inode whose mode/links/size/timestamps carry the
all-ones sentinel. Expect ~3,557 → ~340. This is a hard-exclude, and it is a bug fix.

### System Log (syslog/messages) — 5,000 facts (capped) — **PARSER NOT RUNNING**

Six of eight declared columns are **100% empty**: `format`, `timestamp_utc`, `hostname`, `process`,
`pid`, `message`. Every row carries only `raw_line` plus a constant `source_file`. The structured
parser exists in the schema and populates nothing.

Content is kernel boot spam — `kernel: Booting Linux on physical CPU`, `kernel: Linux version
7.0.0-29-generic`. Textbook hard-exclude: the OS talking to itself, no suspect-reachable surface.

**Action:** fix the parser, then hard-exclude kernel/boot-facility lines at collection. This artifact
hit its 5,000 cap on boot messages, so real evidence later in the file was never collected.

### System Journal (journald) — 5,000 facts (capped)

Ambient chatter — `im-config` shell tracing, `GTK_IM_MODULE=''`, input-method configuration. 4,492
of 5,000 rows are syslog priority 6 (informational).

| Column | Problem |
|---|---|
| `hostname` | **100% constant** — one machine per scan, by definition |
| `unresolved_fields_skipped` | **1% filled** |
| `seqnum` | 5,000 distinct, journald's internal sequence number — Rule 4C names internal handle IDs explicitly |
| `realtime_usec_raw`, `monotonic_usec` | raw epoch counters duplicating `realtime_utc` — Rule 4A says decode, don't dump |
| `comm` / `exe` / `syslog_identifier` | three near-identical views of the same process (`systemd`×1438 in all three) |

**Action:** priority alone is too blunt a filter — `pam_unix(sudo:session): session opened` is also
priority 6 and is exactly what we want. Use the security-indicator ruleset pattern already built for
containers (`ContainerLogRules`, commit `8559534`) rather than inventing a second mechanism. Add a
`user_account` derived column resolving `uid`.

### Package History (dpkg/apt) — 5,000 facts (capped)

`tool` and `source_file` both **100% constant**. `raw_line` undecoded. Every row dates from
**2026-04-23** — the distribution build date, i.e. the original OS installation, not user activity.

**Action:** decode into Date / Action / Package / Version columns; hard-exclude the state-machine
lines (`startup archives install`, `status unpacked`) and the base-OS install window.

### Auth/Sudo Log — 2,522 facts

`distro_family` and `source_file` **100% constant**. `event_type` fills only **74%**, `user` **66%**
— the unparsed remainder is `systemd-logind` hardware chatter (`New seat seat0`, `Watching system
buttons on /dev/input/event2`), which is not an auth event at all.

**Action:** hard-exclude rows that carry no auth `event_type` **after** confirming the parser
recognises everything it should — see the warning below.

### Auth / Logons (journald) — 2,442 facts

`hostname` **100% constant**. `event_type` 63%, `user` 55%.

⚠️ **Do NOT simply drop the unparsed rows here.** A sampled row with `event_type: null` reads
`priyanshu : TTY=/dev/pts/0 ; PWD=/home/priyanshu ; USER=root ; COMMAND=…` — a **sudo command
execution**, which is among the highest-value user-intent evidence on the machine. The parser is
failing to classify it. Fix the parser first; dropping unparsed rows before that would delete the
best evidence in the artifact.

### PII Hit — 10,312 facts

Only **126 distinct values** across 10,312 findings. The top three account for 8,344 of them and
none is a person's PII:

| Value | Count | What it actually is |
|---|---:|---|
| `system@38011c2b…-000000` | 5,477 | a systemd transient unit name |
| `user@1000.service` | 1,440 | a systemd user-session unit |
| `ubuntu-devel-discuss@lists.ubuntu.com` | 1,427 | the Ubuntu maintainer mailing list |

Two of these are already handled since this report was captured: `publisher` was added to
`PiiExemptFields` on 2026-08-28 (`7f63328`), and per-value dedup landed 2026-09-02 (`c363b50`).

**Still outstanding:**
- **`systemd_unit` is not exempt** — it is a machine-generated identifier that contains `@` by
  construction, and it produces ~6,900 of these hits. Add it to `PiiExemptFields`.
- `sourceRecoveredFrom` is **100% empty** → drop.
- `checksumValid` is `False` on 10,308 of 10,312 — correct per the UI.md rule that promotion needs a
  checksum, but it confirms almost everything here is an unvalidated shape match.

## Event-inflation survey — Linux (2026-09-03)

Every Linux sub-artifact with 20+ rows was checked for CLAUDE.md §2c inflation: rows sharing a
timestamp (plus a process/path where the schema has one) that are steps of a single act.

**Defects found and fixed:** `Audit Log (auditd)` and `Auth / Logons (journald)` — see Completed.

**Flagged by the heuristic, cleared by judgment** — the rule asks whether an investigator would call
it one event or several, and here the answer is several:

- `ext4 Journal (Deleted)` — 64 rows at one instant, but **64 distinct inodes**: a real bulk delete
  (`rm -rf`), not one act logged 64 times. Merging would destroy per-file evidence. *(Separate
  quality issue for its own pass: 44 of those 64 carry no filename.)*
- `Shell Command History` — 11 distinct commands across zsh and bash. The apparent timestamp
  collision is `.bash_history` carrying **no timestamps at all**, not repeated records of one act.

**No other Linux sub-artifact shows the pattern.** Re-run this survey per OS before closing a phase.

## Carving precision + deleted-files $UsnJrnl — real-host gate, 2026-10-01

Branch `carving-precision`. Full numbers are in `docs/HANDOFF-SESSION-2026-10-01e.md` §1.

- **Windows laptop C: (`crossplatform.deletedfiles`, run C7).** 100/100 deleted seeds were returned, including all 45 JPG/PNG. All 100 resolved to their real folder via "MFT + $UsnJrnl" (the folder's own MFT record had already been reused). `deleted_utc` was within 0.1 s of the delete. Journal load was under 1 s. Content State, as measured on an NVMe with TRIM: most non-resident bodies were zeroed or partially zeroed. A re-hash from the raw disk equalled the collector's digest, so the read path is correct. That measurement produced the new state `partially zeroed (TRIM likely)`, which keeps its hash.
- **T7 exFAT (carving).** The avatar, 192 PNG, camera JPEG (Canon EOS 80D), PDF and docx were kept with exact hashes. The 256² RGBA PNG was dropped. Nothing was TRIMmed.
- **Ubuntu VM (carving).** The output guard refused all 6 cases and wrote nothing. Measurement #1: 89% of the kept gzips are rotated `dmesg.0` → rotated-log drop.
- **Mac.** The guard refused output on the internal disk and on a DMG. The T7 APFS seeds came back. The internal disk's free space is plaintext, not ciphertext; it held Siri catalogs, now dropped.
- **Bugs the gate caught:**
  - the JPEG validator rejected valid files with pad bytes before EOI;
  - the zeros footprint said "100.0%" and "absence expected" while objects were kept;
  - deleted-file paths were fed to YARA as live files (security);
  - the USN walker could crash on a hostile $J.

## Back-fill — Correlation projection (standard added 2026-10-17)

Every module's sub-artifacts must be projected in `CorrelationTable.cs` or listed as not-an-act with a reason
(gateway `docs/gateways/correlation-engine.md`). P1 builds the table; W1 (P2) completes Windows, W2 (P5)
completes macOS and Linux. A module is ☑ when every sub-artifact it emits is projected or not-an-act and the
tripwire test passes for it.

Tally as of 2026-10-17, from the P1 replay over the real captures. It counts only the sub-artifacts seen in those
captures. Across the registry, 76 of 175 keys are projected, 70 are not-an-act, 29 are deferred (all macOS and
Linux) and 0 are unknown. Every row stays ☐ until the tripwire test (P1 test suite) exists and passes.

| | Module | Wave | Notes |
|---|---|---|---|
| ☐ | `crossplatform.browser` | W1 Windows rows, W2 the rest | P1 tally: 9 projected, 5 not-an-act, 0 deferred. |
| ☐ | `crossplatform.carving` | W1 Windows rows, W2 the rest | `Carved File` (893 rows on the Linux sweep) is now listed as not-an-act (carved fragment, no act time) in P5/W2-0. |
| ☐ | `crossplatform.contentextraction` | W1 Windows rows, W2 the rest | P1 tally: 0 projected, 1 not-an-act. |
| ☐ | `crossplatform.deletedfiles` | W1 Windows rows, W2 the rest | P1 tally: 1 projected, 3 not-an-act. |
| ☐ | `crossplatform.encryption` | W1 Windows rows, W2 the rest | P1 tally: 0 projected, 2 not-an-act. |
| ☐ | `crossplatform.filecategory` | W1 Windows rows, W2 the rest | P1 tally: 11 projected, 0 not-an-act. |
| ☐ | `crossplatform.liveioc` | W1 Windows rows, W2 the rest | P1 tally: 4 projected, 2 not-an-act. |
| ☐ | `crossplatform.osmetrics` | W1 Windows rows, W2 the rest | P1 tally: 3 projected, 4 not-an-act. USB Device History field names are verified from code only, pending the P2 sweep. |
| ☐ | `crossplatform.ramacquisition` | W1 Windows rows, W2 the rest | P1 tally: 0 projected, 1 not-an-act. |
| ☑ | `linux.artifacts` | W2 (P5) | P5/W2-0 (2026-10-23): all 9 deferred sources resolved. Projected: Auth / Logons (journald), Auth/Sudo Log, Auth / Logons (wtmp/btmp/utmp), Last Login (lastlog), Auth / Logons (wtmpdb/lastlog2), Shell Command History, Persistence (cron / systemd units / XDG autostart / rc.local), Recent Files (XBEL), SSH Keys/Trust (authorized_keys rows). Not-an-act: Package History (dpkg/apt, dnf/yum, RPMDB), System Log. Accounts are the actor or the file owner, never journald `uid`. Real-host sweep on the Linux VM still pending (one final sweep). |
| ☑ | `linux.artifacts.lab` | W2 (P5) | P5/W2-0: Audit Log (auditd) projected by `event_type` (elevation, login, cron_session; `login_uid` never read), System Journal (journald) projected for `cron_run_summary` rows only (all other rows are ambient logging). Real-host sweep pending. |
| ☑ | `linux.containers` | W2 (P5) | P5/W2-0: Docker Container and Podman Container projected (Executed; rootless Podman carries the profile account); Docker Registry Credentials not-an-act. Real-host sweep pending. |
| ☑ | `linux.containers.lab` | W2 (P5) | P5/W2-0: `File Hash` now projected under this module (FileSeen, matches group), same as under `crossplatform.filecategory`. |
| ☑ | `macos.artifacts` | W2 (P5) | P5/W2-0: App Usage, Download Provenance (Quarantine), Downloads Without Source URL, Recent Items (MRU), Persistence (On-Disk Catalog), Privacy Grants (TCC), Unified Logs and Shell Command History projected. Downloads carry a file name and no path, so mac chains join by name (a value link). The downloading app is not an account. Real-host Mac run: projections only (no app driving). |
| ☑ | `macos.artifacts.lab` | W2 (P5) | P5/W2-0: Unified Logs (Lab) projected with the same events as Unified Logs. The logging process owner is the writer, so only events that name the person in the message carry an account. |
| ☐ | `windows.artifacts` | W1 (P1/P2) | P1 tally: 11 projected, 2 not-an-act, 0 deferred. Field names were checked against the `vm-results/windows` captures. |
| ☐ | `windows.artifacts.lab` | W1 (P1/P2) | P1 tally: 0 projected, 3 not-an-act. |
| ☐ | `windows.eventlogs` | W1 (P1/P2) | P1 tally: 4 projected, 2 not-an-act. Log Tampering, Task Events and RDP `user_account`/`data_Address` field names are verified from code only, pending the P2 sweep. |
| ☐ | `windows.eventlogs.lab` | W1 (P1/P2) | P1 tally: 5 projected, 3 not-an-act. |

## P2 B2c field additions (2026-10-18, UNVERIFIED on a real Windows host)

- **Prefetch** (`windows.artifacts`): added `executable_path` (volume-relative, from the `\VOLUME{time-serial}` entry whose last segment is the exe) and `volume_serial` (8 upper-case hex, same form as LNK `volume_serial_number`). The non-system sample is unchanged.
- **NTFS $UsnJrnl** (`windows.artifacts.lab`): added `mft_sequence_number` (file reference `>> 48`) beside `mft_entry_number`.
- **NTFS $MFT timeline** (`windows.artifacts.lab`): added `mft_sequence_number` (FileRecord.SequenceNumber).
- **NTFS $MFT (Deleted)** (`crossplatform.deletedfiles`): added `mft_sequence_number` (it already parsed it for the journal join).
- Prefetch matches a header name truncated at 29+ chars by a UNIQUE prefix of the referenced file name (2+ candidates give null); the serial is accepted only as exactly 8 hex digits. `mft_sequence_number` is now consumed by correlation B.4. Briefs list no field names, so none changed and `template.html` was not rebuilt. Real-host check is pending the P2 elevated Windows sweep.

## Real-host verification

`tools/vm-seed/verify-linux-module.sh <module-id>` pushes, rebuilds on the Ubuntu 26.04 arm64 VM,
runs that one module elevated against the real host, prints per-sub-artifact fact counts and opens
the report. Run it for every change before marking a row ☑.

## Completed

| Module / sub-artifact | Change | Commit |
|---|---|---|
| `crossplatform.osmetrics` :: Installed Applications | Hard-excluded auto-installed packages with no desktop entry (1,515 → ~150 expected). Added `install_type` (User-installed / Pre-installed (launchable)) and `installed_on` from dpkg.log. Renamed `name` → `application`. Dropped `status` and `source`, both 100% constant. | `541aadf` |
| `analyzers.keywordhash` :: PII Hit on `mobile.*` | Skip a PII hit when the matched field is the phone record's own identifier: Contacts `phone_numbers`/`emails`, Call Log and Messages `counterpart`/`counterpart_name`, Device `phone_number`/`imei`/`serial`/`identifier` (pairwise by kind; message `body` untouched). Analysis-time skip, disclosed per sub-artifact in the footprint. Measured on the kept iPhone scan (4,253 facts): 722 → 128 PII Hits (Phone/Contacts 346 → 3, Phone/Call Log 237 → 0; UPI 21, e-mail 12, Aadhaar-valid 7 in Messages kept). The 3 left are Contacts `name` values that are bare numbers, left on purpose. | `176dbca` |
| `analyzers.keywordhash` :: phone plain checks | Four approved single-record checks on `mobile.*`: message-attachment SHA-256 against the hashsets (`Hash Match`), identifier watchlist `mobile/watchlist.txt` (numbers, UPI, IMEI Luhn, wallets) -> `Phone Watchlist Hit`, Echap `mobile/stalkerware-ioc.yaml` -> `Known Stalkerware Package`, and BIP-39 seed phrases (High with checksum, Medium without; shown masked). Absent files disclosed as NOT RUN. | `f23c5d3` |
| `NoiseClassifier` :: `mobile.ios` Process Activity (`phone-system-daemon`) | Classify-then-drop powerlog rows whose collector field `runs_at_stock_path` is `true` (the same process name ran from a sealed stock path in ps.txt at capture). Never keyed on `bundle_id`: the binary declares that itself, so spyware can fake `com.apple.*`. The indicator matcher reads every name first; a hit keeps its row through `rescue_key` (`module|sub|process_name`) in `DropSystemNoise`, disclosed separately from path rescues. Removal count unmeasured until the operator sweep. | uncommitted |
| `NoiseClassifier` :: `mobile.ios` Running Processes (`phone-stock-binary`) | Classify-then-drop ps rows whose collector `path_class` is exactly `stock` (Signed System Volume). `jailbreak`, `unusual`, `no path` and `third-party app` are never stamped. Same `rescue_key` rescue, so a stock-named process matching an indicator survives at CriticalIoc. Removal count unmeasured until the operator sweep. | uncommitted |

### USB Device History — cross-OS status (2026-10-07 evening)
- One schema on all three OSes (`common/UsbColumns.cs`); `device_type` removed everywhere; ids `0x04E8`, revision `1.00`, times ISO UTC, users joined with "; ".
- Windows: review fixes done, re-verified on the laptop (12 rows; see WINDOWS-VM-PROGRESS.md).
- macOS: attached rows no longer use Finder DateLastSeen or the fseventsd-uuid birth as last_connected; physical_device only with a serial; lead devices keyed per USB node; IOUSBHostDevice children behind hubs/docks walked. Host run with no drive attached (9 detached rows); the attached-drive path still needs a re-run with the T7 plugged in.
- Linux: review fixes built, not re-run on the VM.
- Full Disk Access: probe opens TCC.db directly (no File.Exists gate), operator home via getpwnam, MacDeletedCollector reuses the shared probe.

## Cross-cutting: worker threads (`--workers`, GUI Settings) — 2026-10-24

Inner parallel loops now take their degree from `context.Workers` / `context.CapWorkers(...)`.
Converted: FileHashProvider, YaraRunner (`yr -p` + per-file loop), MftDeletedCollector (hash + record
parse), ContentExtractionModule, FileCategoryEngine, AuthenticodeVerifier (via Amcache/Shimcache),
MacUnifiedLogCollector, JournaldCollector, LinuxDeletedCollector, LinuxPodmanLabCollector,
KeywordHashAnalyzer PII pass. Left on purpose: NoiseClassifier and EphemeralFactStore (Core, no
context), ImageHasher (fixed pair). Any new module with an inner parallel loop must use the context —
a bare constant or raw `Environment.ProcessorCount` is a defect. Real-host timing: pending the final sweep.

### macOS App Usage — sittings, day facts, intents split (round 5, 2026-11-13)

Plan: `/Volumes/exFAT/ForenSight-runs/2026-11-13-round5/mockups/PLAN.md`. Collector `MacExecutionUsageCollector`; analyzer fix in `OsArtifactRiskAnalyzer.ScoreOffHoursUsage`.

| Sub-artifact | Before | After | Rule |
|---|---|---|---|
| App Usage | 3,844 rows, all streams mixed; duration = span | 823 sittings, 136.4 h in front | `/app/usage` only; same-app records <=300 s apart and no screen-off between = one sitting; runs <10 s in front not listed (348 runs, 495 raw records, still in totals and on the day fact); local day/hour from each record's own `ZSECONDSFROMGMT`; category from the app's `LSApplicationCategoryType`, then a browser/terminal table |
| App Usage Day | none | 30 days | hourly seconds per app, brief activations verbatim, screen sessions (366), first/last use |
| App Intents | inside App Usage (1,617) | 6,526 rows, own sub-artifact | `/app/intents` split (Messages / Calls / Media) |
| (excluded) | 95 sync, 127 Siri signals, 160 notification, 47 bluetooth, 6 media/web | 0 | hard-excluded, per-stream counts in the footprint |

Real-host result vs the plan's 2026-11-12 numbers (store rolled a day): 823 vs 827 sittings, 136.4 vs 135 h, 1,171 vs 1,170 runs; VeraCrypt still one sitting (5 records, 387 s). **Analyzer regression found and fixed:** the off-hours rule filtered the removed `stream` field and ran on zero sessions on every Mac since the §10.9 cleanup; it now evaluates 823 sittings and flags 2 groups, and writes a footprint line when it has 0 sessions.

Back-fill: Android `App Usage` still carries `duration_seconds` and the old shape; it needs the same sittings pass before the report's screen-time view can take it.

### macOS App Intents — bursts, incoming dropped (round 8, 2026-11-14)

Collector `MacExecutionUsageCollector.AddIntentBursts`. Measured on the round-7 sweep (6,526 rows, one field: intent label) and a copy of the live knowledgeC (6,826 rows: source app, `INTENTCLASS`, `DIRECTION`, `DONATEDBYSIRI`).

| Question | Answer |
|---|---|
| (a) On-scene | Which app did the person message or call from, when, how heavily, on which days; did they ask Siri; what alarm/media actions. |
| (b) Kept | Direction 1 (outgoing: WhatsApp 4,887 + 41 calls, Instagram 728, Snapchat 20, Messages 5, Calls 50) and direction 0 (Music 122, alarms 75): a person's act. Missing direction field: kept (fail open). |
| (c) Removed | Direction 2 (incoming): 897 rows (Gmail 210, Snapchat 292, WhatsApp 156, Telegram 83, Messages 86, InCallService 65, other 5). Someone else's act; the row holds no sender, text or number, and would exist with the person asleep. Per-app counts in the footprint. |
| (d) Edge | A received message as the only trace: the row proves only "app X got something at T" and the app's own store holds the rest; removed with counts disclosed. Unknown direction and Siri-donated rows stay. |
| §1b | `DIRECTION` describes the interaction (the act), safe to filter on. The source bundle id is the writer, so it names the app (a column) but never decides. Direction 0 is "not directional", not "machinery": kept. |
| §2c | Same app + intent + direction under 300 s apart = one burst row: `time_utc` first, `last_time_utc`, `record_count`, `raw_times` (all kept). |

Real host (unelevated, own account): 6,826 donations -> 638 burst rows (5,929 donations kept, 897 incoming dropped, 6,826 = 5,929 + 897). Per app/intent: WhatsApp messages 357, Music 72, Instagram 69, alarms 56, calls 68, Snapchat 10. Correlation: now `Range` with `bundle_id` join key. Brief updated (template.html not rebuilt: round-8 owner).

### Volume boundary across modules (2026-11-13, operator rule "no module may scan a drive I didn't select")

Amendment in `docs/gateways/file-category.md`. Shared rule: `MountBoundary` (target's own volume only; host system group when target is `/`; Windows other drive letters skipped; `/Volumes`, `/media`, `/mnt`, `/run/media` skipped even if the mount table is unreadable). Rule refined: no module SCANS an unselected drive. Routed through MountBoundary: File Types removable intake, File Hash (`--hash-all` Windows drives + Unix mount pruning), content extraction. EXEMPT fixed-path OS-kept records, read on mounted volumes and disclosed: Trash `.Trashes/<uid>`, FSEvents `.fseventsd`, Spotlight `.Spotlight-V100`, encryption state of attached drives, USB/device history (list: `docs/gateways/file-category.md` amendment). Tripwire: `NoUnselectedVolumeTests` (exempt files listed there).

### macOS FSEvents + Spotlight + Document Content — round 7 (2026-11-14, plan `PLAN-SYSTEM-NOISE-FILTERING.md` §14)

Built from the 2026-11-12 sweep replay (213,014 facts). The elevated sweep that measures the real after-numbers is the main session's; per-rule counts below are replays over the baseline facts, not a new sweep. Operator decisions: S10 interaction-gated; unpathed Spotlight CLASSIFIED on the S10 gate; D1 no-hit rows only; `.claude/skills/synced` and `.agents/skills` excluded.

| Step | Artifact | Rule | Mechanism | Replay on baseline |
|---|---|---|---|---|
| B1 | FSEvents | record cap counts RETAINED records; logs read newest-first (`NewestFirst`); footprint names the cut ("k oldest log file(s) not read") | defect fix | not measurable without the elevated sweep: the baseline hit the cap |
| B2 | FSEvents | F10 atomic-write temp (target segment any non-`/`), F11 `Library/Apple/`, F12 `CommandLineTools/SDKs/`, F13 `ProtectedSystem/`, F18 `.tmp.<pid>.<hex>`, F19 `/.gradle/`, F20 `Previous System/` stripped then rules re-applied | hard-exclude (`HardExcludeRuleId`) | per-rule counts print in the existing hard-exclude footprint line; `Previous System/private/var/{audit,log}` and `/private/tmp` survive |
| B3 | FSEvents | F14 headless `scoped_dir*/**`, F15 component/extension/screen_ai/Greaselion version interiors, F16 `Cache_Data`, `Partitions/*/Cache`, F17 `MSBuild*`, `claude-*-cwd`, `NuGetScratch**` | classify then drop, 10 `mac-fsevents-*` rules in `noise-rules.json` | F14 2,162 · F15 1,420 (plan 1,413) · F16 1,679 · F17 3,752 (MSBuild 1,001 incl. 2 `MSBuildTemp*`, cwd 2,727, NuGet 24); `scoped_dir` and id/version rows stay; zero-match rules print `=0` |
| B4 | Spotlight | S10 `SpotlightAppStateNoise` (pathed + unpathed share one gate), S11 `com.apple.help.topic` + `com.apple.toolkit.tool` into `OsCatalogueContentTypes` | classify (S10), hard-exclude (S11) | S10 pathed 50,225 (plan 50,709) · unpathed 13,580 of 14,591 (plan 14,592) · S11 4,198 (4,014 + 184) |
| B5 | Document Content | **DELETED 2026-11-14 (operator)**: matched 0 after the review fix — every candidate was encrypted/password-protected (kept as evidence) and plain no-hit bodies are already `no-signal`. Was: D1 `DocumentMachineryNoise`: editor/Chromium profile internals, tool homes, IdentityServices, app-bundle interiors, user logs, only when `entity_hits=none` | classify | 1,418 machinery rows, 777 no-hit classified (plan 1,400 / 755) |
| B6 | VM Disk Files | V1 (operator 2026-11-14): one row per logical disk. `-sNNN`/`-fNNN`/`-flat` extents fold into their descriptor in the same folder; walk row + header read fold into one `record_type: virtual disk` row with `extent_count`, `extents` (every piece file), summed `size_bytes`, earliest created / latest modified+accessed, capacity from the descriptor or summed over extents, `record_count` | aggregate (§2c): walk rows held back from live publish in `FileCategoryModule`, folded in `VirtualMachineCollector.ConsolidateDisks`, absorbed walk rows dropped by path only after the VM stage returns (a failed VM stage leaves every walk row) | real host 2026-11-14: `/Volumes/APFS` 222 → 7 (104 extents collapsed, 111 pieces named; Ubuntu capacity = descriptor RW sum); `/` 6 → 3 |
| B7 | all | `Noise classification, Spotlight Store` footprint line (pathed, unpathed, D1 counts, keep-lists, carve-outs), per-type S11 counts, `=0` for zero-match FSEvents rules | disclosure | |

**Premises that failed.** (1) The existing test claimed `com.apple.toolkit.tool` was 24 user shortcuts; on the baseline all 184 are the stock Shortcuts/App Intents action list (`is.workflow.actions.*`, `com.apple.*`), none with an interaction attribute. Test updated. Ceiling closed (operator 2026-11-14): toolkit.tool now drops only when `kMDItemIdentifier` (else `_kMDItemExternalID`) starts `com.apple.`/`is.workflow.` (baseline: 105 + 79 = all 184); a third-party App Intents row is kept and counted in the footprint. (2) "1,400 machinery doc rows, 755 no hit": every `entity_hits=none` Document Content row on the baseline is a `BINARY / ENCRYPTED_BLOB` or an extraction error, i.e. exactly the rows `ContentNoiseReason` exempts on purpose; D1 therefore matches only tool-managed trees and leaves Skype/Microsoft/Dropbox/Notion/Adobe app data. (3) V1: the two rows per disk come from different stages (`CategoryIntelligence` walk row, live-published by reference, and `VirtualMachineCollector` header row), and `EnsureConsistentRecordTypePerSubArtifact` documents "never drops or merges a fact". Resolved in B6 above without touching the engine or ScanRunner: the module withholds VM-disk walk rows from live publish, so nothing has to be withdrawn.

**Safety-net fix.** `ScanRunner.DropSystemNoise` rescued by `path` only, so a Spotlight row (which names its file in `reconstructed_path`) could never be rescued by a Medium+ finding. `ScoredByPath` now also checks `reconstructed_path`.

**Survival set** is asserted in `tests/ForenSight.Tests/Functional/MacNoiseRound7Tests.cs` (every interaction attribute, keep-list entry and carve-out; `scoped_dir`/id/version rows; `Previous System` audit/log/tmp; Downloads, Trash, Keychains, LaunchAgents; CoreSpotlight rows). Final sweep to check by name: the §14.5 list. Not exercisable here: removable-media FSEvents, malware in `~/Library` (unit tests only).

### Content identity back-fill (2026-11-14, standard added in round 7, `PLAN-CONTENT-IDENTITY.md`)

| Module | Status |
|---|---|
| crossplatform.contentextraction | DONE — leaders/copies, light copy rows, footprint counts |
| crossplatform.filecategory | OPEN — take digest from `ContentIdentity` |
| crossplatform.keywordhash | DONE — copy paths folded into hit groups; YARA one scan per digest |
| thumbnails | OPEN |
| crossplatform.liveioc | OPEN — record only |
| linux.containers.lab | OPEN — record only |
| crossplatform.carving | DONE (already reads once) |
| deleted, mobile, wallet | N/A |
| `ContentSanitizer.HashAndPreview` | OPEN (low) — binary bodies still re-hash |

## Back-fill — Wording (standard added 2026-11-19, `docs/WRITING-STANDARD.md`)

Every module's user-facing text needs the wording standard applied: its footprint `Detail` prose, finding and status text, artefact-type description (`sub-artifact-briefs.json`), and column labels. The one-pass rewrite of every existing module is tracked in `docs/HANDOFF-WORDING-PASS.md` (Phase 3: agents C1, C2, C3 ×2, B1, R1–R3). A module is back-filled when its text passes the guard tests and the DOM-text sweep. A module added later must pass the standard before it is done.

## Back-fill — Collected-file paths (standard added 2026-11-23, `PLAN-NAMED-FILE-HASHING.md`)

Standard: every artifact type a module emits is either resolved in `common/FactFilePaths.cs` (which field names the live file, and its resolver) or listed under `NoLiveFile` with a reason, so the opt-in Hash Collected Files pass (`--hash-collected`) can hash it. A tripwire test fails on any `sub-artifact-briefs.json` key that is neither, so the declaration half is enforced for every module that has a brief. A module added later declares its types in the same change.

What remains open is real-host verification, per OS. The pass is verified only where its field was read against a real host's artifacts; a resolved field that never meets a real path is the same class of defect as a collector that reads a missing directory (Real-Host Verification Gate).

| OS | Item | Status |
|---|---|---|
| Linux | Every module's artifact types declared in `FactFilePaths` (resolved or `NoLiveFile` with a reason) | DONE for every type in `sub-artifact-briefs.json`, enforced by the tripwire |
| Linux | Run `--hash-collected` on the Linux VM (`tools/vm-seed/verify-linux-module.sh`) and confirm each resolved type stamps real files (`Recent Files (XBEL)`, `Audit Log (auditd)` `file_path` and `executable`, `Trash`, `Persistence (On-Disk Catalog)`, `Downloads`, store files of journald, syslog, auth, package history); confirm the `O_NOATIME` fallback count | OPEN |
| Linux | Verify the `NoLiveFile` entry "path field not yet verified" on a real host (`Downloads Without Source URL`) and promote it to a resolver if its field holds a live path | OPEN |
| Windows | Every module's artifact types declared in `FactFilePaths` | DONE for every type in `sub-artifact-briefs.json`, enforced by the tripwire |
| Windows | Run `--hash-collected` on the Windows VM (`tools/vm-seed/verify-windows-module.sh`) and confirm the resolvers that need Windows path forms: `Amcache` and `Shimcache` `path`, `LNK Files` and both `JumpList` types `target_path`, `ShellBags` `resolved_path`, `Process Execution` `data_NewProcessName`, `File Activity Timeline` and `NTFS $UsnJrnl` volume-relative `path`, `Recycle Bin` `content_pointer` | OPEN |
| Windows | Verify the `NoLiveFile` entries listed as "path field not yet verified" or as command lines (`Prefetch`, `BAM/DAM`, `Run Keys`, `Scheduled Tasks`, `Service Installs`) and promote any that hold a resolvable file path | OPEN |
| macOS | Every module's artifact types declared in `FactFilePaths` | DONE for every type in `sub-artifact-briefs.json`, enforced by the tripwire |
| macOS | Run `--hash-collected` on the real Mac (`macos.artifacts.lab`) and confirm `Spotlight Store` (`liveness_checked_at` when `liveness` is Present), `macOS FSEvents` (volume-joined path, Data-volume paths), `Recent Items (MRU)`, `QuickLook Thumbnail Cache`, `Trash` stamp real files; a firmlinked `/Users/x` and its Data-volume alias read once; a dataless iCloud file is skipped | OPEN |
| macOS | Verify the `NoLiveFile` entries "path field not yet verified" on a real host (`Download Provenance (Quarantine)`, `Downloads Without Source URL`) and promote them if their path field holds a live file | OPEN |
| Cross-platform | `crossplatform.*` and analyser types (`Hash Match`, `YARA Hit`, `Keyword Hit`, `PII Hit`, `Regex Hit`, `Known-Bad Process Image`) declared | DONE for every type in `sub-artifact-briefs.json`, enforced by the tripwire |
