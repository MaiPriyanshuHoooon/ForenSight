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
| **3** | Linux tier (§1.3) | ⬜ next |
| **GATE** | batched test + review + audit over ALL tiers | ⬜ after phase 3 |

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
materialized whole. `$UsnJrnl:$J` is commonly SPARSE, which the raw route deliberately REFUSES
(same "AttributeDataFlag is the only reliable signal, checked before run accumulation" posture
`TryReadFile` already established) — `UsnJrnlCollector` then takes a genuine disclosed standard-API
fallback (`FileStream` on the literal `path:$J` syntax), which is not "less correct" here: the OS
itself resolves sparse holes correctly, where raw cluster math cannot safely guess. Bounded to a 1GB
read cap / 1,000,000 records (truncation disclosed, not thrown — a partial-but-honest journal beats
an all-or-nothing refusal, mirroring `CarvingModule.ReadTarget`'s same tradeoff).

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

**Deferred (marked `ponytail:` in-code):** EVTX (see above); `MftTimelineCollector` does its own
`new Mft(...)` parse rather than sharing the raw reader's already-parsed table with its path index
(that index is filtered — directories and path-unresolvable records dropped — wrong for a full
timeline), so a scan that also exercises `TryReadFile`/`OpenNamedStream` parses $MFT twice; upgrade
path is a shared-parse accessor if profiling ever shows this mattering. Licence bundle NOT yet
regenerated — `windows.artifacts.lab` is FULL in source but the sealed `entitlements.bin`/
`dev-provisioning.json` predate it, same batching-until-after-all-three-OS-tiers posture already
established in phase-1a/1b.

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
