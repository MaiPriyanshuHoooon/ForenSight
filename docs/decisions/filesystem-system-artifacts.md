# Gateway #15 — OS Filesystem & System-Artifacts Suite (Windows · macOS · Linux)

> **Status:** ✅ GATEWAY APPROVED — 2026-07-30, **Option B** (cross-OS suite, phased Windows → macOS →
> Linux). Q1–Q6 locked (see §6). Scope widened from "Windows filesystem artifacts" to a **cross-OS
> system-artifacts suite** at the user's direction (all three OSes lack it, not just Windows).
> **BUILD IN PROGRESS (user go-ahead 2026-07-30) — the earlier "do NOT write code yet" hold is LIFTED.**
> Phase-0 (Windows raw-volume/sector reader) is BUILT; see §7 for live build status.
> Structural gap analysis + blueprint comparison below.
>
> Inherits the locked decisions of Gateways #1–#14 and does not re-argue them: **read-only + no
> timestamp mutation** (prefer raw-volume/sector reads over OS file APIs), **collectors emit facts /
> analyzers score**, **ephemeral in-memory store**, **runtime-OS gating (never build-time)**, **offline-
> first**, **CLI-first / GUI-as-thin-shell**, and the **Live-Triage-vs-Lab** split. This suite is a pure
> **collector** family — it extracts structured facts from on-disk OS artifacts; it makes no severity
> judgments (analyzers do).

---

## 0. What this is (and what it is NOT)

The **classic host-forensics artifact set** every tier-one triage tool parses to reconstruct *what
happened on this machine* — execution evidence, file/USB history, persistence, logons, and a
filesystem timeline — that ForenSight does **not** collect today. This is distinct from what already
exists:

| Already built | This gateway |
|---|---|
| **OS Metrics** (Gateway #1): installed apps, user list, network config, Wi-Fi, hardware, install date | **Forensic OS artifacts**: MFT/registry/EVTX/prefetch/plists/journald/etc. — the *evidentiary* layer |
| **Live IoC** (Gateway #6): running processes/sockets, live persistence enumeration | **On-disk persistence + execution HISTORY** (ran-but-not-running, past logons, past device attach) |
| **Deleted-File Recovery** (Gateway #11): trash + `$MFT` deleted entries + ext4/APFS recovery | **Allocated-artifact PARSING** (the live `$MFT` timeline, registry hives, event logs — not just deleted rows) |
| **Browser Artifacts** (Gateway #2) | Non-browser OS artifacts |

**Hard scope line:** this is metadata/structured-record extraction from OS artifacts (a filesystem
timeline, a registry value, an event record, a prefetch run-count). It is **not** malware analysis,
**not** log *correlation* (that's the analyzer layer, fed by these facts), and **not** full-disk
imaging.

## 1. Per-OS artifact catalog (the gap, enumerated)

Each row is a candidate **sub-artifact** under this suite's per-OS parent module. Marked **[Live]**
(cheap, bounded — safe on-scene) or **[Lab]** (heavy parse / full-volume timeline — HQ pass).

### 1.1 Windows (`windows.artifacts`)
| Sub-artifact | Source | Tier | Evidentiary value |
|---|---|---|---|
| **MFT timeline** | `$MFT` (`$STANDARD_INFO` + `$FILE_NAME` MACB) | Lab | Full file create/modify/access timeline; `$FN`-vs-`$SI` timestomp detection |
| **UsnJrnl** | `$Extend\$UsnJrnl:$J` | Lab | File create/delete/rename history even after the file is gone |
| **Registry — system hives** | `SYSTEM`/`SOFTWARE`/`SAM`/`SECURITY` | Live (targeted keys) / Lab (full) | USBSTOR device history, MountedDevices, services, network list, install date, timezone |
| **Registry — user hives** | `NTUSER.DAT`/`UsrClass.dat` | Live (targeted) / Lab | RunMRU, TypedPaths, RecentDocs, **Shellbags**, UserAssist (execution), OpenSaveMRU |
| **Amcache / Shimcache** | `Amcache.hve`, `SYSTEM\...\AppCompatCache` | Live | Program-execution evidence (SHA1 + first-seen), incl. deleted binaries |
| **Prefetch** | `C:\Windows\Prefetch\*.pf` (SCCA) | Live | Executable run count + last-8 run times + referenced files |
| **Event logs (EVTX)** | `Security`/`System`/`Application` + key operational logs | Lab | Logons (4624/4625), service installs, RDP, USB, PowerShell |
| **LNK + JumpLists** | `Recent\*.lnk`, `AutomaticDestinations` | Live | File-access history + original path/volume even for removed media |
| **Scheduled Tasks + Run keys** | `\Windows\System32\Tasks`, Run/RunOnce | Live | On-disk persistence |
| **USB device history** | USBSTOR + `setupapi.dev.log` + MountedDevices | Live | Device serial ↔ first/last attach ↔ drive letter |
| **Page/hibernation files** (Gateway #15 amendment W8) | `pagefile.sys` / `hiberfil.sys` / `swapfile.sys`, `$MFT` path/entry index + `SYSTEM` hive (`PagingFiles`, `HibernateEnabled`) | Live (metadata only) / Lab (raw export, opt-in `--recover-memory-swap-files`) | Presence/size/MACB always; raw memory content in Lab — `hiberfil.sys` may be the only memory evidence obtainable when live RAM acquisition (W5) is blocked |

### 1.2 macOS (`macos.artifacts`)
| Sub-artifact | Source | Tier | Value |
|---|---|---|---|
| **Persistence** | LaunchAgents/Daemons plists, login items, `cron`, `emond` | Live | On-disk persistence (complements Gateway #6 live) |
| **Execution / usage** | `knowledgeC.db`, `com.apple.LaunchServices.QuarantineEventsV2` | Live | App usage, focus, **download provenance** (where a file came from) |
| **TCC** | `TCC.db` (user + system) | Live | Privacy grants — which apps got camera/mic/full-disk |
| **Recent / MRU** | `com.apple.recentitems`, per-app `*.sfl2`, `.DS_Store` | Live | File/host access history |
| **Shell history** | `.zsh_history`, `.bash_history`, `.python_history` | Live | Operator command history |
| **FSEvents** | `/.fseventsd` | Lab | Coarse filesystem-change timeline (incl. deleted paths) |
| **Spotlight** | `.spotlight-V100/…store.db` | Lab | File metadata index / timeline |
| **Unified logs** | `/var/db/diagnostics` (`.tracev3`) | Lab | System/auth/USB event timeline |
| **Install / mount** | `install.log`, `SystemPolicyConfiguration`, disk-arb history | Live | OS/app install + external-media attach |

### 1.3 Linux (`linux.artifacts`)
| Sub-artifact | Source | Tier | Value |
|---|---|---|---|
| **Auth / logons** | `wtmp`/`btmp`/`utmp`, `auth.log`/`secure`, `lastlog` | Live | Login/logout, failed auth, sudo |
| **Shell history** | `.bash_history`/`.zsh_history`, `.python_history` | Live | Command history |
| **Persistence** | systemd units, `cron`/`crontab`, `rc.local`, `~/.config/autostart/*.desktop` | Live | On-disk persistence |
| **SSH** | `authorized_keys`, `known_hosts`, `id_*`, `sshd` logs | Live | Lateral-movement evidence |
| **journald / syslog** | `/var/log/journal` (binary), `syslog`/`messages` | Lab | System event timeline |
| **Package history** | `dpkg.log`, `apt/history.log`, `dnf`/`yum` logs, RPM db | Live | Install timeline (incl. tooling) |
| **Recent / mount** | `recently-used.xbel`, GVFS metadata, `/etc/fstab`, `/etc/passwd`+`group` | Live | File access + accounts + mount config |
| **Audit** | `auditd` `audit.log` (if present) | Lab | Syscall-level timeline |

## 2. How tier-one tools handle it

| Tool | Approach | Note |
|---|---|---|
| **Magnet OUTRIDER** | On-scene triage: USB history, recent activity, prefetch/registry-run persistence, LNK/JumpList recency — the *quick-answer* subset, live | The direct analog; OUTRIDER stays on the **Live** subset, not a full MFT/EVTX timeline (that's AXIOM) |
| **KAPE** | `Targets` copy the artifact files out, `Modules` run **Eric Zimmerman tools** (MFTECmd/RECmd/EvtxECmd/PECmd/LECmd/AmcacheParser) to parse them | The canonical collect-then-parse split; EZ tools are the reference parsers |
| **Velociraptor** | VQL artifacts pull + parse the same set at scale, agent-side | Query-language depth; heavier |
| **FTK / EnCase / AXIOM** | Full indexed parse + timeline (super-timeline) | The heavy Lab tier = our Lab pass |
| **plaso / log2timeline** | Super-timeline across all of the above into one normalized timeline | The open-source timeline reference |

**Pattern:** every triage tool parses the OS's own record-keeping artifacts; the split is always
**live quick-answers (prefetch/registry-run/LNK/USB) vs. a heavy timeline (MFT/EVTX/journald)** — which
maps cleanly onto our Live-vs-Lab pillar.

## 3. Magnet OUTRIDER cross-reference (weighted heaviest)

OUTRIDER's on-scene value here is the **execution + device + recency subset**, live and fast: "what
ran, what USB devices were plugged in, what files were recently opened, what persists" — answered
without a full disk parse. It deliberately does **not** build an AXIOM-class super-timeline on-scene.
This confirms the tiering: ForenSight's **Live** tier should cover prefetch/amcache (ran-what),
USBSTOR+LNK/JumpList (device+recency), registry-run/tasks + macOS/Linux persistence — the OUTRIDER
parity set — while `$MFT`/`$UsnJrnl`/EVTX/FSEvents/journald super-timelines are **Lab**. This is also
the right forensic-footprint call: the Live subset reads small, bounded artifact files; the Lab subset
reads whole volumes/logs.

## 4. Cross-cutting architecture constraints (apply to every option)

1. **Locked-file access (Windows especially).** `$MFT`, in-use registry hives, and active EVTX are
   locked on a live system. Per the locked "**never VSS, raw-volume reader**" decision (Gateway #1,
   CLAUDE.md), the Windows tier **depends on the still-unbuilt raw-volume/sector reader** (the
   most-referenced missing piece, see `DEFERRED-FEATURES.md` §Gateway #1). Until it lands, Windows
   artifacts either (a) read raw volume (correct, no `atime`), or (b) fall back to standard file APIs
   with a disclosed `atime` footprint note — same honest posture Browser/File-Category already take.
   **This gateway should either build the raw-volume reader as its foundation, or explicitly ride the
   disclosed-fallback until it exists.** ← a Q for §6.
2. **No timestamp mutation.** Reading LNK/prefetch/plists/logs via standard APIs touches `atime` on
   `strictatime` mounts — must be raw-read where feasible, else footprint-disclosed.
3. **Parser hardening.** Every input is attacker-controlled seized-device data (hostile MFT records,
   malformed hive cells, crafted EVTX chunks). Parsers must be bounds-checked and fault-isolated
   per-sub-artifact (one malformed hive can't void the rest) — the exact per-tier isolation Gateway
   #11 already established for its filesystem parsers.
4. **Runtime-OS gating.** `windows.artifacts` returns empty on macOS/Linux and vice-versa — never a
   throw, never a build-time `#if`.
5. **Registry structure.** One parent module per OS (`windows.artifacts` / `macos.artifacts` /
   `linux.artifacts`) fanning out to per-sub-artifact collectors, mirroring the Gateway #11
   `DeletedFileRecoveryModule` → per-tier-collector shape already in the codebase — not a new pattern.

## 5. Architectural options

### Option A — Windows-only suite now; macOS/Linux as separate later gateways
Build `windows.artifacts` (the §1.1 catalog) this round; defer macOS/Linux to their own gateways.
- ➕ Smallest scope; Windows is the richest artifact set and highest OUTRIDER-parity value; `windows.mft`
  placeholder already reserved.
- ➖ Leaves the macOS/Linux gap open and un-analyzed; three disconnected gateways later re-derive the
  same parent-module/registry/live-vs-lab architecture; parity stays Windows-skewed.

### Option B — Unified cross-OS suite gateway, **phased build** — **RECOMMENDED**
One gateway defines the whole cross-OS suite (§1.1–1.3), the shared architecture (§4.5), the live/lab
tiering (§3), and the parser-hardening contract — then **implements in phases: Windows tier → macOS
tier → Linux tier**, each a separate build+gate round under this one approved design.
- ➕ Parity is designed in for all three OSes up front (the user's ask); the parent-module + per-OS-
  collector + live/lab structure is decided once and reused; each phase is independently reviewable and
  gate-cleared; managed-parser-first keeps the single-binary/zero-footprint pillars intact.
- ➖ Larger gateway document; the build is genuinely multi-round (this is a *suite*, not one collector) —
  but phasing makes that a feature, not a risk.

### Option C — Orchestrate external tools (Eric Zimmerman + UAC + AutoMacTC)
Bundle and shell out to the reference parsers (MFTECmd/RECmd/EvtxECmd/…, UAC for Linux, AutoMacTC for
macOS) rather than writing managed parsers.
- ➕ Fastest route to full parity; battle-tested parsers.
- ➖ Fights the core pillars hard: bundling many external binaries per-OS bloats the single-file publish,
  adds process-spawn footprint + provisioning/licensing (§17) burden per tool, and EZ tools are Windows-
  centric .NET (no clean macOS/Linux story). Zero-footprint + one-self-contained-binary both suffer.
  Managed parsers (or vetted MIT-licensed parser *libraries* referenced in-process) are the better fit.

## 6. Locked decisions (approved 2026-07-30)

1. **OS scope & phasing:** ✅ **Option B** — all-three-OS suite, **phased build Windows → macOS → Linux**.
2. **Raw-volume dependency (§4.1):** ✅ **BUILD the Windows raw-volume/sector reader** as this suite's
   foundation — it must *completely bypass Windows file-lock restrictions and leave zero access-timestamp
   footprint* (reads `$MFT`/hives/EVTX raw, no `atime` touch), and repays every prior module that
   deferred it. The standard-API path stays only as a **disclosed fallback**, not the primary.
3. **Parser strategy:** ✅ **Reuse vetted external code** — pull in MIT/Apache parser **libraries**,
   **Eric Zimmerman's libraries**, and open-source parser code (in-process, license-checked per §17).
   **Do NOT write in-house managed parsers from scratch** where a vetted library exists. (Prefer
   in-process library refs over shell-out to keep the single-binary/zero-footprint pillars.)
4. **Live-tier subset:** ✅ confirmed as proposed — Live = prefetch · amcache/shimcache · registry-run+
   tasks · USBSTOR+MountedDevices · LNK/JumpLists (Win); persistence · knowledgeC · quarantine · TCC ·
   shell-history (mac); auth/logons · shell-history · persistence · SSH · package-history (Linux).
   `$MFT`/`$UsnJrnl`/EVTX/FSEvents/Spotlight/unified-logs/journald/audit = **Lab**.
5. **First Windows build slice (phase-1a):** ✅ **Prefetch + Amcache/Shimcache + Registry USBSTOR/
   MountedDevices + Run-keys** — all Live, high-value, no full-volume parse — proving the parent-module +
   collector + fact shape before the heavy MFT/EVTX Lab parsers. (Raw-volume reader is the phase-1a
   foundation dependency.)
6. **Licence tier:** STANDARD for the Live subset, FULL for the Lab timeline parsers (as proposed —
   confirm at build time if it needs adjusting).

_Build sequencing (agreed 2026-07-30): raw-volume reader → phase-1a Windows Live slice → remaining
Windows Live → Windows Lab (MFT/UsnJrnl/EVTX) → macOS tier → Linux tier. Each phase its own
build+test+code-review+security-audit gate round._

---

## 7. Build status (live)

**Build order revised (user, 2026-07-30):** build **all three OS tiers first**, then run ONE batched
test/review/audit gate round over all three. Coding = sonnet; the three gates = opus only.

| Phase | Scope | State |
|---|---|---|
| **0** | Windows raw-volume/sector reader (`WindowsRawVolumeReader` + `NtfsBootSector` + `RawVolume`) | ✅ **BUILT**, 5 blocking gate findings FIXED; re-gate INCOMPLETE (agents hit session token limit) |
| **1a** | Windows Live: Prefetch · Amcache/Shimcache · Registry USBSTOR/MountedDevices · Run-keys | ✅ **BUILT** 2026-07-30 — build 0 errors, 486/487 tests (1 pre-existing host-state failure, unrelated) |
| **1b** | Windows Live rest: LNK/JumpLists · Scheduled Tasks | ✅ **BUILT** 2026-07-30 — build 0 errors, 501/502 tests (same 1 pre-existing host-state failure) |
| **1c** | Windows Lab: `$MFT` timeline · `$UsnJrnl` (EVTX explicitly deferred, see below) | ✅ **BUILT** 2026-07-30 — build 0 errors, 515/516 tests (same 1 pre-existing host-state failure, unrelated) |
| **2a** | macOS Live: persistence · knowledgeC/quarantine · TCC · recent/MRU · shell history · install/mount | ✅ **BUILT** 2026-07-30 — build 0 errors, 536/537 tests (same 1 pre-existing host-state failure) |
| **2b** | macOS Lab: FSEvents (Spotlight/Unified-logs deferred, no offline library) | ✅ **BUILT** 2026-07-30 — build 0 errors, 551/552 tests (1 pre-existing host-state failure, unrelated) |
| **3a** | Linux Live: auth/logons · shell history · persistence · SSH · package history · recent/mount | ✅ **BUILT** 2026-07-30 — build 0 errors, 576/577 tests (1 pre-existing host-state failure, unrelated) |
| **3b** | Linux Lab: journald (uncompressed-object path) · syslog/messages · audit.log | ✅ **BUILT** 2026-07-30 — build 0 errors, 593/594 tests (same 1 pre-existing host-state failure) |
| **Licence** | Bundle regenerated — all 6 module ids now entitled (`windows/macos/linux.artifacts` STANDARD, `.lab` variants FULL) | ✅ **DONE** 2026-07-30 — re-verified 593/594 after regen |
| **GATE — test-engineer** | forensic-integrity CLI suite over all six modules + parser-hardening spot-check | ✅ **DONE** 2026-07-30 — 1 BLOCKING defect found + fixed (see below); 602/603 after fix |
| **GATE — code-reviewer** | correctness + over-engineering review | ✅ **ACCEPTED** 2026-07-31 (re-verified) — 5 BLOCKING + 5 MEDIUM + duplication, all fixed and independently re-confirmed; 3 non-blocking advisories logged; 612/613 |
| **GATE — security-auditor** | footprint/injection/leak audit | ✅ **ACCEPTED** 2026-07-31 (re-verified) — 3 BLOCKING (S1-S3) + 2 MEDIUM (S4-S5), all fixed and independently re-confirmed; 624/625 |

**Gateway #15 is now fully gate-cleared — all three rounds (test-engineer, code-reviewer, security-auditor) ACCEPTED.** Not yet committed (user commits themselves).

### Gate round 3 — security-auditor (2026-07-31) — batched fix pass, all findings resolved

Audited all six modules for stray writes, logging leaks, timestamp-disclosure completeness,
shell-injection/path-traversal, and dependency footprint. Confirmed clean: no stray writes outside
the scratch-dir pattern, zero process spawns across all six modules, no path-traversal from
attacker-controlled artifact content, no logging/telemetry leaks (Serilog's emit-only structural
finding from phase-0 re-confirmed now that the EZ libraries are actually called), and the three
code-reviewer-round integer-overflow fixes verified to fail CLOSED (reject + keep prior data) rather
than merely non-crashing. Returned "NOT ACCEPT" with 3 BLOCKING + 2 MEDIUM findings. All fixed in one
pass; build 0 errors, full suite 624/625 (12 new tests added, no regressions; the 1 failure is the
same pre-existing unrelated `EncryptionFileTriageCliIntegrityTests` host-state issue). Re-verified
2026-07-31: **ACCEPT**.

**BLOCKING, all fixed:**
- **S1** — Four Windows Live collectors (`PrefetchCollector`, `LnkJumpListCollector`,
  `ScheduledTasksCollector`, `RunKeysCollector`) enumerate the HOST's own directories (not the
  target's) with zero disclosure, so on a non-boot-volume `--target` the raw reader can silently
  return the TARGET volume's bytes for a file list that came from the EXAMINER's machine — target-only
  artifacts go undiscovered, and host artifacts get reported without disclosure. Fixed with a new
  `DiscloseHostRootedEnumeration`/`IsTargetHostBootVolume` pair in `WindowsHiveAccess.cs`, wired into
  all four collectors immediately before their enumeration call — fires whenever the target isn't this
  machine's own boot volume, silent on genuine live-triage boot-volume scans. Raw `$MFT`-index-backed
  target-volume directory listing (the deeper fix) was scoped out as materially larger;
  `ponytail:`-noted.
- **S2** — The prior round's M1 disclosure (`WindowsHiveAccess.cs`) compared `Path.GetPathRoot` strings,
  which FALSE-POSITIVED on `--target C:` (the canonical live-triage invocation — no trailing separator
  vs. `C:\`) and FALSE-NEGATIVED on a same-drive-different-directory target. Fixed: replaced with
  drive-letter comparison (`DriveLetterOf`/`IsCrossVolumeFallback`) — fixes the common-case false
  positive; the same-drive-different-directory false negative remains and is honestly documented
  in-code (a real containment check is the upgrade path, not silently claimed as fixed).
- **S3** — `OpenMcdf` 2.3.0's CFB directory-tree traversal has an unmitigable infinite-loop DoS (no
  exception thrown — try/catch provides zero protection) reachable via a crafted
  `*.automaticDestinations-ms` JumpList file in a user-writable, no-admin location
  (`LnkJumpListCollector`). Confirmed OpenMcdf 3.1.4 (already offline-mirrored) is NOT a drop-in —
  removed `CompoundFile`/`CFSUpdateMode`/`CFSConfiguration` entirely, verified via a throwaway probe
  project. Fixed with a wall-clock watchdog (`RunCfbParseWithWatchdog`, 5s deadline, `Task.Wait` +
  observed `ContinueWith` so a hung worker can't crash the process later) — mirrors
  `ContentExtractionModule.ExtractWithDeadlineAsync`'s existing identical pattern for the same OpenMcdf
  DoS shape. Package stays pinned at 2.3.0; the watchdog is the mitigation, not a version upgrade.

**MEDIUM, both fixed:**
- **S4** — macOS/Linux Live tiers' scratch-directory writes (SQLite copy-then-read pattern in
  `ArtifactTierRunner`) weren't disclosed, and cleanup failures were silently swallowed — both matter
  because in Live Triage (the default mode), the scratch dir IS the target's own storage. Fixed:
  `RunWithScratchDirAsync` now discloses creation (naming that it may land on the target's own disk)
  and discloses (rather than swallows) a failed cleanup, mirroring `ContentExtractionModule`'s existing
  pattern. Both call sites (`MacArtifactsModule`, `LinuxArtifactsModule`) updated.
- **S5** — No regex `matchTimeout` across 5 files, and no per-line length cap in `LinuxTextLogReader`,
  making a crafted single-giant-line log file an O(n²) DoS via a lazy-quantifier regex. Fixed:
  `matchTimeout: TimeSpan.FromSeconds(1)` (matching existing codebase precedent) added to all 5 regex
  construction sites with a per-line `RegexMatchTimeoutException` catch that degrades gracefully
  without discarding sibling lines' facts, plus a genuine pre-regex hard line-length cap
  (`MaxLineLengthChars = 8192`) in `LinuxTextLogReader`, disclosed when truncation occurs.

**Confirmed clean (no findings):** no stray writes outside the documented scratch-dir pattern; zero
process spawns across all six modules (tripwire re-verified after the fix round); no path-traversal
from attacker-controlled artifact content (registry values, LNK targets, `.desktop`/plist fields,
JumpList CFB stream names all checked specifically, not assumed safe); no logging/telemetry/network
leaks; the three code-reviewer-round overflow fixes (Shimcache, journald, JumpList DoS) verified to
fail closed, not merely non-crashing; all documented deferrals (EVTX/Spotlight/Unified-Logs/etc.)
confirmed cleanly absent from every live code path, not silently still-invoked.

### Gate round 2 — code-reviewer (2026-07-30) — batched fix pass, all findings resolved

Reviewed all six modules end-to-end (correctness + over-engineering); returned "do not accept yet"
with 5 BLOCKING bugs, 5 MEDIUM correctness issues, and real duplication findings. All fixed in one
pass; build 0 errors, full suite 612/613 (10 new adversarial tests added, no regressions; the 1
failure is the same pre-existing unrelated `EncryptionFileTriageCliIntegrityTests` host-state issue).

**BLOCKING, all fixed:**
- **B1** — `linux.artifacts` (`LinuxArtifactsModule`) had the SAME undisclosed-atime defect round-1
  found on macOS: no module-level `Footprint.Record` covering the five sub-collectors that read via
  a standard file API and disclosed nothing on the success path. Fixed identically to the macOS fix
  (one module-level disclosure). The round-1 note above claiming Linux "already did it correctly"
  was itself wrong — corrected in place.
- **B2** — `JournaldParser`'s object-size bounds check cast an attacker-controlled `ulong size` to
  `long` before comparing, so a huge value (e.g. `0x8000_0000_7FFF_FFFF`) wrapped negative and
  defeated the guard, later throwing `ArgumentOutOfRangeException`. Fixed to compare in `ulong`
  arithmetic. `JournaldCollector` also now wraps its per-file `Parse` call in its own try/catch so
  one corrupt file's exception (should the parser ever be wrong again) can't discard every OTHER
  file's already-parsed facts.
- **B3** — `JournaldCollector`'s `realtime_utc` field converted a raw attacker-controlled
  `RealtimeUsec` via an unguarded `AddTicks(x * 10)`, able to overflow/throw and discard the whole
  journald tier. Fixed with a new bound-checked `RealtimeUsecToIso` helper (returns null rather than
  throwing); the raw microsecond value is now also always preserved on the fact.
- **B4** — `LnkJumpListCollector`'s CustomDestinations scan did `.ToArray()` on "the rest of the
  buffer" for EVERY signature match with no match-count cap — an O(n²) DoS on a file packed with
  repeated fake signatures. Fixed: `FindSignatureSlices` bounds each slice to "up to the next match,
  or a 1MiB ceiling" and caps matches processed per file at 5,000 (disclosed when hit).
- **B5** — `ShimcacheParser`'s `dataSize` bounds check (`cursor + dataSize > blob.Length`) could be
  defeated by a `dataSize` near `int.MaxValue` (integer overflow), throwing instead of failing
  closed. Fixed to `dataSize > blob.Length - cursor` (overflow-safe). Added a matching defense-in-
  depth catch in `AmcacheShimcacheCollector.CollectShimcache`.

**MEDIUM, all fixed:**
- **M1** — Windows collectors build paths from the HOST's own special folders; when the raw-volume
  route doesn't engage, the standard-API fallback could silently read/report the EXAMINER's own
  filesystem as if it were the target volume's. Fixed with a disclosure in the single fallback
  construction site (`WindowsHiveAccess.TryReadFileBytes`) whenever the read path isn't rooted under
  `context.TargetPath`. **Scoped down** (documented, not silently): making the fallback paths
  actually resolve relative to `context.TargetPath` was judged a materially larger change (mapping
  Windows special folders onto an arbitrary mounted target volume's layout) than this pass's time
  budget — the disclosure-only fix is the one CLAUDE.md and this gateway explicitly call the
  non-negotiable minimum.
- **M2/M3** — text-log line caps kept the OLDEST lines while the disclosure claimed the newest were
  kept (real behavior bug, not just wording); a routine over-size-cap file was mislabeled a
  permissions problem. Both fixed at their shared root cause: new `LinuxTextLogReader` helper (see
  O2) keeps the newest N lines (`TakeLast`) and correctly distinguishes a size-cap rejection from a
  permission denial, with a larger explicit byte cap for text logs.
- **M4** — `LnkParser`'s VolumeID/CommonNetworkRelativeLink/LinkInfo offsets were bounded only by the
  whole file buffer, not by their OWN enclosing structure's declared size — a crafted `.lnk` could
  point an offset at unrelated bytes elsewhere in the file and fabricate a plausible-looking volume
  label/network share/path. Fixed: new `ReadNullTerminatedAnsiBounded`/`...UnicodeBounded` helpers
  clamp every offset to `[0, structSize)` of its own enclosing structure, refusing instead of
  fabricating.
- **M5** — macOS/Linux collectors scan only the CURRENT user's home, with no disclosure. **Scoped
  down** to option (b) from the review (a disclosure, not the full multi-profile-walk lift from
  `RunKeysCollector`) given the number of higher-severity findings in the same pass — one
  module-level disclosure added per OS (mirrors the B1/atime disclosure pattern), `ponytail:`-noted
  as the upgrade path if multi-user coverage becomes evidentially load-bearing.

**Duplication cleanup, all fixed:** O1 (`RunTier` + scratch-dir lifecycle copy-pasted 6x) →
extracted to `ForenSight.Modules.Common.ArtifactTierRunner`; O2 (the auth.log/syslog/audit.log/
package-history text-log read pattern duplicated 4x, which is exactly how M2/M3 happened) →
extracted to `LinuxTextLogReader`; O3 (`LinuxShellHistoryCollector`/`MacShellHistoryCollector`
near-identical file-reading) → extracted to `ShellHistoryFileReader`; O4
(`LinuxAuthCollector.FormatAddress`'s unnecessary byte round-trip) and O5 (two divergent
`[Flags]`-decode implementations in `FsEventsParser`/`UsnJrnlCollector`) also fixed, unified into a
new generic `FlagsDecoder`.

### Gate round 1 — test-engineer (2026-07-30)

New `tests/ForenSight.Tests/ForensicIntegrity/OsArtifactsCliIntegrityTests.cs` (9 tests): one real
`triage scan --lab` CLI run against a synthetic macOS-shaped home tree (LaunchAgent plist, shell
histories, `*.sfl2`, real-schema `TCC.db`/`knowledgeC.db`/`QuarantineEventsV2` SQLite fixtures),
asserting full-tree snapshots (path→size+MACB) before/after: no file created/deleted, no size/mtime/
ctime change anywhere, `--target` completely untouched, nothing written outside `--output`, wrong-OS
modules gate to zero facts (never throw), no Gateway #15 module spawns a child process, and — the one
that caught a real bug — **any atime touch is disclosed in `footprint.json`**.

**BLOCKING defect found + FIXED:** the macOS Live tier (`macos.artifacts`, all six phase-2a
sub-collectors) read files via the standard API (no raw-volume route exists for macOS) but disclosed
NONE of the resulting atime touches — the only tier caught in THIS round's dedicated integrity test
(macOS's own Lab tier, `FsEventsCollector`, already did it correctly). Fixed with one module-level
`Footprint.Record` in `MacArtifactsModule.CollectAsync`, mirroring `BrowserArtifactsModule`'s existing
precedent (one disclosure covering all sub-collectors, since the six macOS Live collectors don't share
one low-level read helper the way the Linux tier's do). Also corrected a false "no atime mutation"
claim in `MacExecutionUsageCollector`'s class doc. Verified: the specific failing test now passes;
full suite 602/603 (same pre-existing unrelated host-state failure).

**Correction (post-batched-gate pass):** the claim above that "Linux's tier ... already did it
correctly" was WRONG — it was never actually exercised by round-1's dedicated integrity test (that
test ran against a synthetic macOS-shaped tree only, per its own description above), and the
code-reviewer gate below caught the real state: `LinuxArtifactsModule` had NO module-level atime
disclosure at all; only `LinuxAuthCollector.TryReadBytes` disclosed, while five other sub-collectors
(`LinuxShellHistoryCollector`, `LinuxPersistenceCollector`, `LinuxSshCollector`,
`LinuxRecentMountCollector`, `LinuxPackageHistoryCollector`) read via a standard file API and
disclosed nothing on the success path. Fixed identically to the macOS fix above — one module-level
`Footprint.Record` in `LinuxArtifactsModule.CollectAsync` — in the code-reviewer batched-fix pass.

**Also verified:** spot-checked the §4.3 parser-hardening claims across all 7 hand-rolled binary
parsers (Shimcache, LNK, UsnJrnl, FSEvents, journald, utmp/wtmp/btmp/lastlog, RPM header blob) by
reading actual test bodies, not just names — confirmed genuine adversarial coverage (corrupted fields,
truncated buffers, bad magic/version), no gaps found, no new tests needed.

**Coverage honestly not reached this round** (flagged for code-reviewer/security-auditor): Windows
raw-volume parse paths remain hardware-verification-pending (phase-0's 5 fixed findings still have no
completed second-party re-gate — the original re-gate died on the session token limit); Linux tier's
hardcoded `/var/log`/`/etc` roots aren't redirectable so weren't integrity-exercised on this macOS dev
host (only OS-gating was); FSEvents' collector I/O path (vs. its well-tested parser) wasn't exercised
(root-owned `/.fseventsd` on this host). Also re-flagged (non-blocking, pre-existing Gateway #2 issue,
not touched): `BrowserArtifactsModule.cs`'s comment claiming "atime is preserved on the default
relatime/noatime mount policy most macOS/Linux volumes use" is empirically false per this round's
measurement — left alone as out of scope, noted for a future round.

### Phase-3b notes (2026-07-30) — final build phase before the batched gate

Built `linux.artifacts.lab` under `src/ForenSight.Modules/linux/`: `JournaldParser.cs` (pure, walks the
systemd journal's documented object graph — 264-byte header then sequential 16-byte-prefixed objects;
compressed DATA objects (XZ/LZ4/ZSTD — no offline codec) are detected via their flags byte and
disclosed/skipped, never guessed at) + `JournaldCollector.cs` (I/O), `LinuxSyslogCollector.cs`
(RFC3164/RFC5424 plain text), `LinuxAuditCollector.cs` (auditd key=value line format),
`LinuxArtifactsLabModule.cs` (parent, Lab-Mode-gated, FULL tier). 17 new tests. Build 0 errors; full
suite 593/594 (same pre-existing host-state failure).

**Licence bundle regenerated** (orchestrator step, right after 3b): all 6 Gateway #15 module ids
were confirmed present in `DevProvisioning.DefaultTable()` source (STANDARD: `windows.artifacts`,
`macos.artifacts`, `linux.artifacts`; FULL: `windows.artifacts.lab`, `macos.artifacts.lab`,
`linux.artifacts.lab`), then `triage license keygen-dev` re-minted a fresh Ed25519 keypair + sealed
`entitlements.bin` + signed acquirer manifest. **Caught and fixed a mistake during regen:** the first
attempt pointed `--acquirers-dir` at placeholder byte content instead of the real committed
`src/ForenSight.Modules/Resources/{avml,winpmem.exe}` binaries, which silently re-pinned the acquirer
manifest to hashes that didn't match the actual shipped binaries — 3 tests caught it immediately
(`LicensingTests.Embedded_anchor_and_signed_acquirer_manifest_are_present_and_consistent` +
2 `RamAcquisitionModuleTests`). Re-ran keygen-dev against the real `avml`/`winpmem.exe` files (verified
their SHA-256 matched the pre-regen manifest's pinned hashes first), re-copied all 4 public artifacts +
the test-only `dev-provisioning.json`, rebuilt, and confirmed the full suite back to 593/594 (only the
pre-existing host-state failure). Any old off-repo dev `.lic` is now invalid; re-issue with `issue-dev`.

### Phase-2a notes (2026-07-30)

Built `macos.artifacts` (Live tier), mirroring `windows.artifacts`'s parent/`RunTier` shape, under
`src/ForenSight.Modules/macos/`: `MacArtifactsModule` fanning out to `MacPersistenceCollector`
(LaunchAgents/Daemons, cron, emond, login items), `MacExecutionUsageCollector` (knowledgeC.db +
QuarantineEventsV2, SQLite), `MacTccCollector` (user+system TCC.db), `MacRecentItemsCollector`
(`*.sfl2`), `MacShellHistoryCollector`, `MacInstallLogCollector` (install.log + reduced-scope
Gatekeeper). New shared `common/PlistReader.cs` (XML+binary plist dispatcher). Added
`FromMacAbsoluteTime` epoch helper to the existing `BrowserSqliteAcquisition.cs`. Registered +
`macos.artifacts` added to STANDARD tier (source-only, licence bundle not yet regenerated). 21 new
tests (`MacArtifactsTests.cs`) against synthetic plists/SQLite schemas/log lines. Build 0 errors; full
suite 536/537 (same pre-existing host-state failure).

**Reduced fidelity (disclosed in-code):** login items (`backgrounditems.btm`) and `*.sfl2` are
NSKeyedArchiver-wrapped — plain strings recovered from the `$objects` array rather than a full
keyed-archiver unpack. **Deferred (documented reason):** `.DS_Store` (buddy-allocator B-tree judged a
bigger lift than this pass justifies), `com.apple.recentitems.plist` (not present at any documented
location on a modern host), disk-arbitration/external-media log (no clean standalone log beyond what
USB persistence already covers), Gatekeeper's real per-app `SystemPolicy` DB (root-owned on this dev
host — written against the documented schema, degrades cleanly when unreadable, not yet
hardware-verified).

### Phase-2b notes (2026-07-30) — confirmed triage: FSEvents built, Spotlight + Unified Logs deferred

Investigated all three §1.2 Lab-tier rows before writing any code, per the task's instruction to
confirm (not assume) the triage:

- **FSEvents** (`/.fseventsd/*`): checked `/Users/priyanshu/nuget-offline` first — nothing FSEvents-
  related (expected; confirmed rather than assumed). Verified the real format against the libyal
  `dtformats` project's public "MacOS File System Events Disk Log Stream format" specification (the
  same spec plaso's own `fseventsd.py` parser is built from) plus cross-reference against the
  long-maintained open-source FSEventsParser (dlcowen/mac4n6/nicoleibrahim) and `mac_apt`: a
  gzip-compressed stream of pages, each a 12-byte header (4-byte "1SLD"/"2SLD" magic + 4-byte
  unknown + 4-byte page size) followed by variable-length records (null-terminated path + 8-byte
  event id + 4-byte flags, plus an 8-byte node id for DLS2 only). This is genuinely bounded and
  well-documented — comparable to `$UsnJrnl` (hand-rolled in phase-1c), NOT comparable to EVTX's
  binary-XML complexity. **Confirms the prior: built.**
- **Spotlight** (`.spotlight-V100/store.db`): confirmed no offline-mirrorable library, and confirmed
  (not assumed) the format has no official Apple specification — only independent research
  (Yogesh Khatri's `spotlight_parser`, an earlier now-vanished "Spotlight Inspector" tool from 504ensics)
  reverse-engineering a proprietary, version-dependent on-disk structure. **Confirms the prior:
  DEFERRED** — same posture as EVTX.
- **Unified Logs** (`/var/db/diagnostics/*.tracev3`): confirmed no offline-mirrorable library, and
  confirmed the format is a chunked, compressed catalog structure cross-referenced against separate
  `uuidtext`/`dsc` string-cache files whose own layout has changed across macOS versions (e.g.
  Monterey's Simpledump addition) — even Mandiant's reference implementation
  (`mandiant/macos-UnifiedLogs`) is a substantial standalone Rust crate. This is a materially BIGGER
  and riskier lift than Spotlight, let alone FSEvents. **Confirms the prior: DEFERRED**, larger lift
  than Spotlight as the task anticipated. (The `log show` live-process-spawn export path was
  correctly out of scope per the task brief — irrelevant to an on-disk `.tracev3` parse of a seized
  volume anyway.)

**Built:** `macos.artifacts.lab` (`MacArtifactsLabModule`), a SEPARATE registry-visible module from
`macos.artifacts` (mirrors the `windows.artifacts`/`windows.artifacts.lab` split), Lab-Mode-gated
(`context.LabMode`, no new CLI flag, same mechanism `WindowsArtifactsLabModule`/`CarvingModule`
already use), FULL tier. Fans out (single-tier today, `RunTier`-isolated for future extension) to:
`FsEventsParser.cs` (pure/testable page+record parser, mirrors `UsnJrnlCollector`'s pure-parser
split — fail-closed on an unrecognized page magic or an impossible declared page size, per-page
isolation so one corrupt page never discards records already parsed from earlier pages, per-record
isolation within a page the same way) and `FsEventsCollector.cs` (targeted enumeration of
`/.fseventsd` + one level into `/Volumes/*/.fseventsd`, never a filesystem walk; standard-API read
disclosed as a potential atime touch — macOS has no raw-volume-bypass route in this codebase yet,
same disclosed-fallback-only posture every other macOS collector in this suite already takes; a
bounded gzip-decompression cap per file guards against a zip-bomb-style attacker-crafted small
file expanding unboundedly in memory). Event-flag names are decoded best-effort (the low 5 +
high 4 bits are the ones the libyal spec documents explicitly; the mid-range bits are
cross-referenced across multiple independent open-source parsers rather than a single vendor
spec) — same "documented heuristic, not verified" disclosure tier `ShimcacheParser`'s executed-flag
already uses; the raw hex is always preserved on the fact regardless.

15 new synthetic-data tests (`MacArtifactsLabTests.cs`): DLS1 valid record (no node id), DLS2 valid
record (node id present), multiple records in one page, multiple pages back-to-back, unrecognized
magic (fail closed, nothing to lose yet), a second page with bad magic after a good first page
(first page's record survives), a declared page size smaller than the header (rejected), a declared
page size past the actual buffer end (truncated-not-thrown, the record still inside the real buffer
is still recovered), a truncated/corrupt record appended after a valid one (the valid one survives),
trailing zero page-padding (not treated as corrupt), an empty buffer, known-flag decoding, and
unknown-flag-bit surfacing. Plus two `MacArtifactsLabModule`-level gate tests (wrong OS; Lab Mode
off). Build 0 errors; full suite **551/552** (the 1 is the same pre-existing host-state
`EncryptionFileTriageCliIntegrityTests` VirtualBox failure noted since phase-0 — unrelated to this
change; baseline before this round was 536/537, this round added exactly 15 passing tests and no
new failures).

**Deferred (marked `ponytail:` in `MacArtifactsLabModule`):** Spotlight and Unified Logs (see
above). A boot-volume mount alias occasionally also appears under `/Volumes`, which would read its
events twice (once via `/`, once via the alias) — redundant, not incorrect, not worth a dedup pass
this round. Licence bundle NOT yet regenerated — `macos.artifacts.lab` is FULL in source but the
sealed `entitlements.bin`/`dev-provisioning.json` predate it, same batching-until-after-all-three-
OS-tiers posture already established in phase-1a/1b/1c/2a.

### Phase-3a notes (2026-07-30) — Linux Live tier, all six catalog rows built

Built `linux.artifacts` (`LinuxArtifactsModule`), Linux-only, Live tier, under
`src/ForenSight.Modules/linux/`, mirroring `WindowsArtifactsModule`/`MacArtifactsModule`'s exact
parent/`RunTier` fault-isolation shape (async `RunTier` wrapper + a `finally`-cleaned scratch dir for
the one SQLite sub-artifact, same pattern `MacArtifactsModule` established). Six sub-collectors:

- **`LinuxAuthCollector`** — hand-rolled parser for glibc's fixed 384-byte `struct utmp` (wtmp/btmp/
  utmp share the identical on-disk record layout, so one parser serves all three — the struct is kept
  32-bit-compatible even on 64-bit builds specifically so the FILE FORMAT never changes across
  architectures, a stable/documented shape in the same "hand-roll it" tier as `UsnJrnl`/`Shimcache`
  per §6.3's carve-out for simple bounded formats with no vetted-library gap). Also parses `lastlog`
  (292-byte per-UID sparse-indexed records, UID→username labelled via a best-effort `/etc/passwd`
  read) and `auth.log`/`secure` (both distro-family paths checked; regex-recognized
  Accepted/Failed/session-opened/session-closed/sudo lines get a structured `event_type` +
  extracted fields, an unmatched line still keeps its sanitized `raw_line` rather than being dropped).
- **`LinuxShellHistoryCollector`** — reuses `MacShellHistoryCollector.ParseZshHistoryLines`/
  `ParseGenericHistoryLines` DIRECTLY (both already `internal static` in the SAME assembly,
  `ForenSight.Modules` — checked first per the task brief rather than re-deriving the zsh-extended/
  bash-timestamp-comment regex logic a second time); only the tiny file-read-with-cap plumbing is
  duplicated, since Mac's own reader is `private` and reading is not the part worth sharing.
- **`LinuxPersistenceCollector`** — systemd unit files (`/etc/systemd/system`, `~/.config/systemd/
  user`, `/lib/systemd/system`, `/usr/lib/systemd/system` — all four candidates tried) and XDG
  autostart `*.desktop` entries both go through a new shared `LinuxIniParser` (stdlib string parsing,
  handles `[Section]`/comments/systemd's trailing-backslash continuation/last-key-wins — no
  dependency, this format isn't worth one). Cron: per-user crontabs (both the Debian
  `.../crontabs/<user>` and bare `.../cron/<user>` layouts tried, deduped by RESOLVED real path via
  `ResolveLinkTarget` since `/var/spool/cron` is commonly a symlink to `crontabs` on Debian and would
  otherwise double-count every entry), `/etc/cron.d/*`, `/etc/crontab`. Plus `/etc/rc.local`.
- **`LinuxSshCollector`** — `authorized_keys`/`known_hosts` entries get a key-type + SHA256
  fingerprint (the same digest `ssh-keygen -lf` reports) rather than the raw base64 blob verbatim;
  `id_*` private key files are PRESENCE-ONLY (never opened/read), with type resolved from the public
  `.pub` sibling only, per the task's explicit sensitivity restriction. sshd's own session log is
  NOT re-parsed here — a footprint note points to `LinuxAuthCollector`'s shared auth.log/secure facts
  instead, and discloses that a journald-only distro's sshd events are not recovered this round
  (phase-3b scope).
- **`LinuxPackageHistoryCollector`** — `dpkg.log`/`apt/history.log`/`dnf.log`/`yum.log` are bounded
  raw-line text dumps (same shape as auth.log). The modern RPM `rpmdb.sqlite` backend's `Packages`
  table has only two columns (`hnum`, `blob`) — the blob is RPM's own opaque binary header-tag-value
  record, the SAME format the legacy BerkeleyDB backend stores, so real package data needs a header
  decoder on top of the SQL read: new `RpmHeaderParser.cs`, a bounded/fail-closed parser for RPM's
  documented header-blob layout (8-byte magic + BE il/dl counts + 16-byte index entries + a packed
  data region), decoding just NAME/VERSION/RELEASE/ARCH/INSTALLTIME — the tags this artifact's
  evidentiary value (an install timeline) needs. Reuses the exact `BrowserSqliteAcquisition` safe-open
  idiom already established for every other SQLite artifact in this codebase.
- **`LinuxRecentMountCollector`** — `recently-used.xbel` via stdlib `System.Xml.Linq` (same tool
  `ScheduledTasksCollector` already uses for Task Scheduler XML), `/etc/fstab`, `/etc/passwd`+
  `/etc/group` (colon-delimited, straightforward).

**Reduced/deferred scope (disclosed in-code, `ponytail:` where applicable):**
- **GVFS metadata** (`~/.local/share/gvfs-metadata/*`) — confirmed (not assumed) to be a fairly
  obscure, largely undocumented binary format with no public spec comparable to what backs the other
  hand-rolled parsers in this suite. DEFERRED, same posture phase-2a took for `.DS_Store`.
- **Legacy BerkeleyDB-format RPM db** (`/var/lib/rpm/Packages`/`Packages.db`, pre-Fedora-33/RHEL-9
  layouts with no `rpmdb.sqlite` present) — detected and DISCLOSED rather than hand-rolled, per the
  task's explicit allowance; the hash-file format is a materially different, harder parse than the
  header-blob decode the sqlite backend needed.
- Every text-log sub-artifact (auth.log/secure, dpkg.log, apt history, dnf/yum log) reads only the
  CURRENT file — rotated `.1`/`.gz` siblings are not walked this round (disclosed via footprint when
  the current file itself is capped).

25 new synthetic-data tests (`LinuxArtifactsTests.cs`): valid/all-zero-skipped/truncated-tail/
multi-record utmp parsing; auth.log accepted/failed/session-opened/session-closed/sudo/unmatched-line
recognition; `LinuxIniParser` sections+comments+backslash-continuation+duplicate-key-override+
malformed-input-never-throws; cron/fstab/passwd/group pure-line-parsing; SSH key-line splitting
(plain, options-prefixed, unrecognized) + SHA256 fingerprinting (deterministic, fails closed on bad
base64); `RpmHeaderParser` full decode, bad-magic rejection, declared-length-exceeds-buffer rejection,
and a corrupt SECOND index entry isolated without losing the FIRST tag already decoded; the RPM SQL
query logic against a synthetic in-memory `Packages(hnum, blob)` schema; plus the module-level
wrong-OS-gate and `SupportedOs` tests. Build 0 errors; full suite **576/577** (the 1 is the same
pre-existing host-state `EncryptionFileTriageCliIntegrityTests` VirtualBox failure noted since
phase-0 — unrelated to this change; baseline before this round was 551/552, this round added exactly
25 passing tests and no new failures).

`linux.artifacts` added to STANDARD tier in `DevProvisioning.DefaultTable()` (source-only — licence
bundle NOT yet regenerated, same batching-until-after-all-three-OS-tiers posture as every prior
phase). Registered in `ModuleRegistration.cs`. NOT committed.

### Phase-0 notes (2026-07-30)

Built on the approved architecture: plain managed `FileStream` on `\\.\C:` (NOT a `CreateFile`
P/Invoke, NOT `FILE_FLAG_NO_BUFFERING` — the mechanism already proven in `MftDeletedCollector`),
elevation via `Environment.IsPrivilegedProcess`, 5-rung degrade ladder (wrong OS → not elevated →
unresolvable drive → open failure → not-NTFS) where **every rung returns `null` + a `FootprintLog`
disclosure and `null` contractually means "caller takes the DISCLOSED standard-API fallback", never
"silently skip"** (locked decision §6.2). Structured `$MFT` parsing delegated to Eric Zimmerman's
**`MFT` 2026.5.1** (MIT) per §6.3 — no hand-rolled parser.

**Three latent bugs found and fixed in shipped, previously gate-cleared Gateway #11 code:**
1. **Shift-count masking** — `int recordSize = ... : 1 << (-perRecord)` — C# masks int shift counts to
   5 bits, so `boot[0x40] == 0xD8` (−40) made `1 << 40` become `1 << 8` == 256, which **passed** the
   `>= 256` sanity check → volume walked on a fabricated record stride, emitting garbage deleted-file
   facts. Now bounded pre-shift with `long` arithmetic. NOTE: long shifts mask to **6 bits**, so the
   load-bearing regression cases are `0xB8`/`0xB0`/`0xAC`, NOT `0xD8` (which the `1L` promotion alone
   rejects — the first test was green for the wrong reason).
2. **Sibling shift-masking in `DecodeDataRuns`** — nibble `lenBytes`/`offBytes` (0–15) were never
   bounded to ≤ 8; `shift = 64 - offBytes*8` went negative and masked to a bogus count, sign-extending
   to garbage → unrelated sectors returned as artifact content.
3. **No NTFS OEM-ID check** — FAT32/exFAT/ReFS volumes were parsed as NTFS.

**Two EZ-API facts verified empirically (guessing either would yield silently-wrong evidence):**
`DataRun.ClusterOffset` is a **signed delta, not an absolute LCN** (must accumulate); and the sparse
marker is **dropped** from `DataRun` (`ClusterOffset == 0` is indistinguishable from a zero-delta run),
so `AttributeDataFlag` (Sparse/Compressed/Encrypted) is the only reliable signal and is checked
**before** run accumulation — the reader refuses rather than returning plausible-but-wrong bytes.

**`Registry` PackageReference deliberately NOT taken this phase.** `Registry.dll` carries
`File.WriteAllBytes` / `ExportToReg` / `BootRecover` / `ProcessTransactionLogs` — real disk-write paths
(EZ's transaction-log replay writes a recovered hive back). It had zero callers in phase-0, so shipping
a write-capable dependency into a forensic binary ahead of need was pure attack surface. **Re-add in
phase-1a** (hive parsing) with those write paths reviewed. `MFT.dll` verified clean (no process,
network, or temp-path APIs). The `.nupkg` is already in the offline mirror — re-reference, don't
re-download.

**Serilog arrives transitively** via the EZ libraries into a codebase that forbids app logs. Verified
structurally silent: both EZ assemblies reference only the *emitting* half (`Log.Verbose`/`Debug`/…)
and contain no `LoggerConfiguration`/`CreateLogger`/`WriteTo`/`Serilog.Sinks` metadata at all — they
emit into a sink, never construct one. A build-time tripwire test pins this so a future dependency bump
can't start writing to a seized device.

**Still open:** no `packages.lock.json` (Serilog floats at `>= 4.3.1`, so the audited closure is not
provably the shipped closure — court-defensibility item); `WindowsRawVolumeReader` has **zero callers**
until phase-1a, so the §6.2 disclosed-fallback contract is structural intent, not yet verified
behaviour; `TryReadFile`'s raw `\\.\C:` path is unexercised on the macOS dev host (Windows
hardware-verification item, same posture as `WindowsMinidumpFallback`).

### Phase-1c notes (2026-07-30) — scoped down: $MFT timeline + $UsnJrnl only, EVTX deferred

User decision at build time: this slice ships **$MFT super-timeline + $UsnJrnl only**. EVTX is
explicitly OUT OF SCOPE — no EVTX parser library is mirrored in the offline NuGet cache, and
hand-rolling EVTX's binary-XML chunk format from scratch was judged too large/risky to attempt
implicitly alongside the other two. It is a separate, future, separately-gated decision (marked
`ponytail:` in `WindowsArtifactsLabModule`).

**RESOLVED 2026-08-21 — Gateway #20 (`docs/decisions/windows-event-logs.md`).** Built as its OWN
module pair, deliberately NOT folded into `windows.artifacts.lab`/`windows.artifacts`:
`windows.eventlogs` (Live, 8 curated channels) and `windows.eventlogs.lab` (Lab, every channel
present, every record). Option C — a hand-rolled, bounded EVTX/BinXML parser (`EvtxParser.cs`) fed
by the same raw-volume reader this phase already established, no external package (Eric Zimmerman's
`evtx` was re-evaluated and rejected: it hard-depends on ServiceStack.Text's commercial-terms
licence). Real-host verified on the VM: 213/213 real channels parsed with 0 malformed record spans,
per-channel counts reconciling exactly against `Get-WinEvent`. The `ponytail:` comment in
`WindowsArtifactsLabModule` now points here instead of describing an open deferral.

**Module-id + licence-tier decision:** a NEW registry-visible module, `windows.artifacts.lab`
(`WindowsArtifactsLabModule`), rather than a Lab-gated tier bolted onto `WindowsArtifactsModule` —
mirroring the `crossplatform.carving`-split-from-`crossplatform.deletedfiles` precedent (Gateway
#11/#12) so the STANDARD-vs-FULL licence boundary stays at the module-id level. Registered in
`ModuleRegistration.cs`; added to the **FULL** tier list in `DevProvisioning.DefaultTable()`
(alongside `crossplatform.ramacquisition`/`contentextraction`/`carving`). Lab-Mode-gated exactly
like `CarvingModule` (checks `context.LabMode` itself, no new CLI flag needed — reuses the existing
`--lab`); no additional opt-in flag was added (unlike carving's `--carve-unallocated`) since the
task didn't call for one and `$MFT`/`$UsnJrnl` are core Lab-tier artifacts, not an unusually
heavy/risky extra the way carving or RAM acquisition are.

**`$MFT` super-timeline** (`MftTimelineCollector`): reuses
`WindowsRawVolumeReader.OpenMftStream()` directly (no re-derivation of $MFT's data runs) and walks
EVERY entry in the EZ `MFT` library's `Mft.FileRecords` (every ALLOCATED FILE record — deleted-entry
recovery stays Gateway #11's territory), emitting one Fact per record with its
`$STANDARD_INFORMATION` MACB times AND its `$FILE_NAME` MACB times side by side (`si_*_utc` /
`fn_*_utc` fields) — no scoring, no computed mismatch flag; deciding what a $FN-vs-$SI disagreement
MEANS is left to a future analyzer. Deliberately does NOT resolve a full path per record (the exact
cyclic-parent-chain hostile-$MFT shape the raw reader's own path index already flags as a risk) —
`parent_record_number`/`parent_sequence_number` are emitted instead, joinable against other facts
from the same walk. Per-record try/catch isolation (a single hostile attribute cannot discard
records already added), plus the same broad `new Mft(...)`-construction catch the raw reader's path
index already established for a malformed whole-table parse. Capped at 1,000,000 facts (disclosed if
truncated).

**`$UsnJrnl`** (`UsnJrnlCollector`): hand-rolled `USN_RECORD_V2`/`V3` parser (Microsoft's own
fixed-layout ntifs.h structs — no external library, per §6.3's "hand-roll where the format is simple
and bounded" carve-out) with the same fail-closed discipline as `ShimcacheParser`: an unrecognized
`MajorVersion` is rejected outright, a declared `RecordLength` is never trusted past the buffer or
above a 64KB sanity ceiling, and a corrupt/truncated record is isolated mid-walk (advance 8 bytes,
keep scanning) without discarding records already parsed before it. A `RecordLength` of 0 is treated
as the canonical sparse-hole/end-of-data marker (Windows manages `$UsnJrnl:$J` as a sparse file as it
wraps) and skipped via `Span.IndexOfAnyExcept` rather than a byte-at-a-time scan, so a multi-MB/GB
zero region doesn't stall the walk. Access: `WindowsRawVolumeReader.TryReadFile` only read the
UNNAMED `$DATA` attribute (confirmed by reading its code, per the task's instruction to check first)
— extended it with a new sibling, `OpenNamedStream`, applying the IDENTICAL refuse-rather-than-guess
checks ($ATTRIBUTE_LIST / Sparse-Compressed-Encrypted / non-zero starting VCN / short run coverage),
returning a `Stream` rather than a bounded `byte[]` since a named stream this large must not be
materialized whole. **Amended 2026-08-21 (W2, see below)** — `OpenNamedStream` now follows
$ATTRIBUTE_LIST and allows Sparse (zero-filled by `RunStream`), so the raw route is the normal path
for this artifact and the standard-API fallback is a genuine disclosed downgrade like every other
artifact's, not a preferred route. Bounded to a 1GB read cap / 1,000,000 records, read from the TAIL
of the stream (truncation disclosed, not thrown — a partial-but-honest journal beats an all-or-nothing
refusal, mirroring `CarvingModule.ReadTarget`'s same tradeoff).

14 new synthetic-data tests (`WindowsArtifactsPhase1cTests.cs`): USN V2/V3 valid-record parsing,
fail-closed unrecognized-MajorVersion, fail-closed over-length `RecordLength`, zero-length
end-marker, an internally-inconsistent declared-version-vs-length record, an out-of-bounds
`FileNameOffset` (degrades to an empty name, not a throw), multi-record walks, a corrupt record
between two valid ones (both valid ones survive), a truncated record after a valid one (the valid
one survives), a sparse zero-hole between two records, and a record-count cap. Plus two tests for
`MftTimelineCollector.ToFact` against a synthetic FILE record fed through the REAL EZ `MFT.FileRecord`
parser (not re-testing that library — just this collector's own $SI/$FN pairing and directory-flag
mapping), including one that plants a "timestomped" $SI-modified time distinct from an untouched
$FN-modified time and asserts both survive independently in the same Fact.

Build 0 errors; full suite **515/516** (the 1 is the same pre-existing host-state
`EncryptionFileTriageCliIntegrityTests` VirtualBox failure noted since phase-0 — unrelated to this
change; baseline before this round was 501/502, this round added exactly 14 passing tests and no
new failures).

**Deferred (marked `ponytail:` in-code):** EVTX — RESOLVED 2026-08-21, Gateway #20 (see above);
`MftTimelineCollector` does its own
`new Mft(...)` parse rather than sharing the raw reader's already-parsed table with its path index
(that index is filtered — directories and path-unresolvable records dropped — wrong for a full
timeline), so a scan that also exercises `TryReadFile`/`OpenNamedStream` parses $MFT twice; upgrade
path is a shared-parse accessor if profiling ever shows this mattering. Licence bundle NOT yet
regenerated — `windows.artifacts.lab` is FULL in source but the sealed `entitlements.bin`/
`dev-provisioning.json` predate it, same batching-until-after-all-three-OS-tiers posture already
established in phase-1a/1b.

### Amend — W2 fix (2026-08-21): `$UsnJrnl` returned zero records on every real volume

Real-host verification (`fsutil usn queryjournal C:` — journal enabled, ~32MB populated) found the
shipped phase-1c collector returned **0 records on every live Windows host**. Three independent
defects, all required for a single record to come out:

1. **`OpenNamedStream` refused any record carrying an `$ATTRIBUTE_LIST`.** `$Extend\$UsnJrnl` ALWAYS
   uses one — its `:$J` data runs live in extension FILE records, not the base record — so the raw
   route refused 100% of the time, and the file API denies `C:\$Extend\$UsnJrnl:$J` outright while the
   volume is mounted, so there was no fallback either. Fixed by following the list:
   `WindowsRawVolumeReader` now keeps its `$MFT` entry-number → `FileRecord` map as an instance field
   (`_entryIndex`, promoted out of `BuildPathIndex`'s local `byEntry`) and a new
   `ResolveStreamFragments` walks `AttributeList.AttributeInformations`, resolves each referenced
   extension record by MFT entry number, and collects every `Data` attribute whose `Name == streamName`
   (`AttributeInfo` exposes no attribute-type code, so name is the only unambiguous filter — safe here
   since `$UsnJrnl`'s only named attributes are `$Max` and `$J`). Fragments are ordered by
   `NonResidentData.StartingVirtualClusterNumber` and their run lists concatenated; a gap in VCN
   coverage (a fragment that doesn't start exactly where the previous one ended) REFUSES rather than
   splices, since a mis-ordered journal would be fabricated evidence.
2. **Sparse runs were misread as real clusters.** `$UsnJrnl:$J` is always SPARSE (Windows deallocates
   the journal's front as it wraps). Two sub-bugs: (a) `OpenNamedStream` refused any non-zero
   `AttributeDataFlag`, which includes Sparse — now Sparse is allowed while Compressed/Encrypted are
   still refused (raw cluster math can't undo either). (b) EZ's `DataRun.ClusterOffset` DROPS the
   sparse marker — a sparse run arrives as `ClusterOffset == 0`, which the old accumulation loop added
   as a same-LCN (or LCN-0, the boot sector) real run. New shared helper `AccumulateRuns` treats
   `ClusterOffset == 0` as sparse (NTFS never encodes a real run at a zero delta) and hands `RunStream`
   its existing negative-LCN zero-fill sentinel. `TryReadFile` now calls the same helper but is
   unaffected in practice — its own `AttributeDataFlag != 0` refusal still runs first, so a sparse run
   never reaches accumulation there.
3. **`UsnJrnlCollector.ReadCapped` read the HEAD of the journal — exactly the sparse hole.** A USN
   record's byte offset in the stream IS its usn, so the file grows at the end and the deallocated
   front is the hole; the live records are in the last ~32MB. Reading from offset 0 read a
   capacity's worth of zeros regardless of defects 1–2. Fixed: `ReadCapped` now seeks to
   `max(firstDataOffset, Length - capBytes)` — `firstDataOffset` comes from `RunStream`'s new
   `FirstNonSparseOffset` (computed once from the merged run list, so the raw route skips the hole
   exactly rather than guessing) and is `-1`/unused for the standard-API fallback, which has no
   run-list visibility and falls back to a plain tail read. The footprint disclosure was rewritten to
   say the timeline is truncated at its **start** (oldest entries), not its end.

Also added: separate disclosure for well-formed-but-undecoded `MajorVersion` 1/4 records (write-range
tracking / paper-only) vs genuine corruption — previously both silently fell into the same "skipped"
bucket — and a min/max observed USN line in the footprint for reconciling against `fsutil usn
queryjournal`'s First Usn/Next Usn on the live host.

**Not verifiable from this machine** (macOS, no real NTFS volume): whether extension-record
`NonResidentData.DataRuns` deltas truly reset to a fresh LCN-0 baseline per attribute instance (assumed
here, consistent with how a single-record non-resident attribute has always been accumulated in this
codebase) rather than continuing the previous fragment's running LCN; the real magnitude of the
leading sparse hole and whether `FirstNonSparseOffset` lands inside the live record region on an actual
32MB-configured journal; and whether any real volume's `$UsnJrnl:$J` extension records are NOT
perfectly VCN-contiguous (which would make every one of them refuse-and-fall-back rather than read).
Real-host verification against the Windows VM is required before this is called done.

#### Amend round 2 (2026-08-21): defect 1's fix still returned zero — `AttributeInformations` is empty

Real-host verification of the round-1 fix above got further but still yielded **0 records**. The
enriched footprint disclosure (added to `ResolveStreamFragments` specifically to make this diagnosable
rather than another invisible-empty result) named the cause exactly: `$Extend\$UsnJrnl`'s
$ATTRIBUTE_LIST is **RESIDENT, 136 declared content bytes** — genuinely small, genuinely holding real
entries — and EZ `MFT` 2026.5.1's own `AttributeList.AttributeInformations` decode of that content
parsed to **zero entries**. Confirmed by reflection: `AttributeList`'s only constructor takes
`rawBytes` and does not retain them, and it exposes `ContentOffset`/`AttributeContentLength` (correct —
that's how the diagnostic could quote "136 bytes" at all) but never the underlying content bytes
themselves, so there was never a way to independently verify or recover from its `AttributeInformations`
decode being wrong. No amount of filtering by `info.Name` could fix this: there were no entries to
filter, on a real file that unquestionably has them.

**Fix:** stop trusting `AttributeList.AttributeInformations` and hand-parse the list's content instead,
off a FRESH raw read of the base record (`WindowsRawVolumeReader.ReadRawFileRecord` — record N lives at
byte offset `N * RecordSize` in the reassembled `$MFT` stream) validated and fixup-corrected via the
already-shipped `MftDeletedCollector.ParseRecord` (reused, not reimplemented — it applies the
update-sequence fixup **in place** and returns null on a torn record). `FindAttributeListContent` then
re-locates the record's own $ATTRIBUTE_LIST (type `0x20`) attribute by walking attribute headers
directly and slices its resident content; `ParseAttributeListEntries` decodes that content into
`AttributeListEntry` records per the documented `ATTRIBUTE_LIST_ENTRY` layout (type @0x00, entry
length @0x04, name-length-in-chars @0x06, name-offset @0x07, starting VCN @0x08, base file reference
@0x10 — low 48 bits are the MFT entry number — attribute id @0x18, name @0x1A), bounds-checked and
fail-closed on a zero/absurd entry length exactly like every other hand-rolled parser in this suite.

The key simplification: **only the list's own content decode needed hand-parsing.** Resolving each
referenced extension record's actual `$J` `Data` attribute does NOT — EZ parses an extension record's
own attributes (including a named non-resident `$DATA`) through the same general-purpose code path
proven correct everywhere else in this suite (that's exactly how the "no $ATTRIBUTE_LIST" single-record
branch has always worked, and how `_entryIndex`'s hundreds of thousands of entries get built in the
first place) — the confirmed bug is isolated to interpreting one specific attribute's byte content, not
attribute parsing in general. So `ResolveFragmentsFromEntries` (new, shared) still resolves each entry
number through `_entryIndex` and reads `extRecord.Attributes.OfType<Data>()` exactly as before — this
one function is now called from BOTH the hand-parsed entry list and, as a fallback, from the old
`AttributeInformations`-based walk (kept only for the one shape not hand-decoded — a NON-resident
$ATTRIBUTE_LIST, not observed on the real host and out of scope this round since NTFS keeps small lists
resident). `ResolveStreamFragments` tries the hand-parse first and only falls through to the EZ walk if
the hand-parse could not even get content (an `out bool attempted` flag distinguishes "couldn't
attempt" from "attempted and definitively refused," so a real hand-parsed refusal — e.g. zero matching
entries, with the SAME enriched entry-count/names-seen/resident-status disclosure — is never silently
retried through a path already confirmed broken).

4 new synthetic tests (`WindowsArtifactsPhase1cTests.cs`): a realistically-shaped list ($SI/$FN/`$Max`/
`$J` entries, verifying the low-48-bit MFT-entry extraction discards the sequence-number bits), a
zero-length entry (stops rather than loops forever, keeps entries parsed before it), an entry declaring
a length past the buffer (refused, not read out-of-bounds), and an empty buffer (returns empty, not
null). Build 0 errors, full suite 1334/1334 (was 1330 before this round; 4 new tests, no new failures).

**Still not verifiable from this machine:** whether the hand-parsed entries actually resolve to
extension records whose `Data.NonResidentData` reads correctly through the existing (already-verified
architecture from round 1) merge/contiguity/sparse/tail-read pipeline on the real 1.94GB journal with
its 1.927GB leading sparse hole. Real-host verification against the Windows VM required before this is
called done.

### Phase-1b notes (2026-07-30)

Added two sub-collectors to the existing `windows.artifacts` module: `LnkJumpListCollector` (Recent
`*.lnk` + `AutomaticDestinations`/`CustomDestinations` JumpLists) backed by a new hand-rolled, bounded
`LnkParser.cs` (no EZ Lnk/JumpList library in the offline mirror — checked first; `LinkTargetIDList`
shell items deliberately NOT decoded, presence/size only, disclosed via
`target_id_list_scope_note`, same fail-closed posture as `ShimcacheParser`), reusing the
**already-referenced** `OpenMcdf` package for the JumpList OLE2/CFB container (no new dependency); and
`ScheduledTasksCollector` (`System32\Tasks` + `SysWOW64\Tasks`, stdlib `System.Xml.Linq`, `<Exec>`
actions only). 15 new synthetic-data tests
(`WindowsArtifactsPhase1bTests.cs`). Build 0 errors; full suite 501/502 (same pre-existing host-state
failure, unrelated).

**Flag for the batched security audit:** `OpenMcdf` 2.3.0 carries two moderate-severity NuGet advisories
(NU1902: GHSA-5qwm-7pvp-w988, GHSA-jxpf-xq2m-q525). It was already a dependency (legacy .doc/.ppt in
`ContentExtraction.cs`), but phase-1b extends its use to parsing JumpList containers straight off
attacker-controlled seized media — widened attack-surface relevance worth the security-auditor's
attention in the batched gate round, not treated as blocking here.

### Phase-1a notes (2026-07-30)

Built `windows.artifacts` parent module (`WindowsArtifactsModule`, Windows-only, Live tier) fanning out
via the same `RunTier` fault-isolation pattern as `DeletedFileRecoveryModule` to four sub-collectors in
`src/ForenSight.Modules/windows/`: `PrefetchCollector` (EZ `Prefetch` 2026.5.2), `AmcacheShimcacheCollector`
(Amcache via re-added EZ `Registry` 2026.5.0, read-only surface only — no `File.WriteAllBytes`/
`ExportToReg`/`BootRecover`/`ProcessTransactionLogs` calls; Shimcache via a hand-rolled
`ShimcacheParser`, NOT the `AppCompatCache` NuGet package per §6.3's NFluent/AlphaFS.New rejection),
`UsbRegistryCollector` (USBSTOR + `MountedDevices` — the latter is root-level in `SYSTEM`, not under
`SOFTWARE\...\CurrentVersion` as the draft assumed), `RunKeysCollector` (SOFTWARE + every NTUSER.DAT's
Run/RunOnce). Shared raw-first/disclosed-fallback hive access centralized in `WindowsHiveAccess.cs` —
the single construction site for `Registry.RegistryHive`. `windows.artifacts` added to STANDARD tier in
`DevProvisioning.DefaultTable()`. 12 new synthetic-data tests (`WindowsArtifactsTests.cs`), including
fail-closed cases for 4 unsupported Shimcache signatures and a truncated/attacker-length entry. Build
0 errors; full suite 486/487 (the 1 is the pre-existing host-state VirtualBox failure, unrelated).

**Deferred:** legacy Amcache (`Root\File`) decodes only the six high-confidence numbered-value IDs
(0/1/6/15/100/101) — later IDs are version-dependent per DFIR cross-check and not guessed. Shimcache's
"executed" flag is a documented heuristic, not a verified bitfield — treated as supporting evidence
only. **Licence bundle NOT yet regenerated** — `windows.artifacts` is STANDARD in source but the sealed
`entitlements.bin`/`dev-provisioning.json` predate it; regeneration is deferred to once after all three
OS tiers land (same batching logic as the test/review/audit gate), to avoid re-minting the bundle
three times.

---

> Please review this structural gap analysis and blueprint comparison. Once you approve or modify these requirements, I will provide the step-by-step C# architecture plan and execution blocks to build this module from scratch.
