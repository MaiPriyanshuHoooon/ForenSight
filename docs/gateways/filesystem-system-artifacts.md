# Gateway #15 — OS Filesystem & System-Artifacts Suite (Windows · macOS · Linux)

> **Status:** ✅ GATEWAY APPROVED — 2026-07-30, **Option B** (cross-OS suite, phased Windows → macOS →
> Linux). Q1–Q6 locked (see §6). Scope widened from "Windows filesystem artifacts" to a **cross-OS
> system-artifacts suite** at the user's direction (all three OSes lack it, not just Windows).
> **Build deferred to a later session (user, 2026-07-30) — do NOT write implementation code yet.**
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

> Please review this structural gap analysis and blueprint comparison. Once you approve or modify these requirements, I will provide the step-by-step C# architecture plan and execution blocks to build this module from scratch.
