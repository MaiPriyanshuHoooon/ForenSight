# 01 — The problem: digital forensics and on-site triage

On 26 August 2026 a Gateway Review for a feature that would have taken about 150 lines of code was
**declined**. Gateway #23 proposed correlating browser timestamps with Wi-Fi history to say which network
the machine was on when a cookie was set. The data was already in memory, and the join would have run in
under a millisecond. It was turned down because the operating system does not record connection *intervals*
precisely enough to support that inference, and the report it would appear in goes to court. That decision makes
no sense if you think of ForenSight as "software that reads files". It makes complete sense once you
understand the discipline it serves. Forensics is not about getting data. It is about getting data *in a way
you can defend*, and saying no more than the data supports. This chapter builds that discipline from zero:
what digital forensics is, why triage exists, what "forensically sound" means, and where ForenSight
sits among the tools it measured itself against.

## Learning goals

After this chapter you can:

- Explain the classic forensic process (collection → examination → analysis → reporting) and where triage
  cuts across it.
- Define forensic soundness and state the four ACPO principles in your own words.
- Apply RFC 3227's order of volatility to decide what to collect first on a live machine.
- Explain chain of custody and why hashing a record *after* it is written matters.
- Compare live and dead-box acquisition, and say what each can and cannot see.
- Say what "evidence of user intent and execution" means, with concrete Windows, macOS and Linux artifacts.
- Place Magnet OUTRIDER, KAPE, Velociraptor, FTK, EnCase, UAC, AutoMacTC, AVML, WinPmem and Eric
  Zimmerman's tools on a map, and position ForenSight against them.
- Explain the Gateway Review process as a requirements-engineering technique, not as bureaucracy.

## Prerequisites

- [Chapter 0 — Orientation](00-orientation.md), for the data-flow picture and vocabulary.

---

## 1. Theory, basic → advanced

### 1.1 What digital forensics is

**Digital forensics** is the identification, preservation, collection, analysis and presentation of
digital evidence in a way that is acceptable to a legal or organisational decision-maker. The last clause
is what separates it from ordinary data recovery. A data-recovery engineer succeeds when the customer
gets their files back. A forensic examiner succeeds only if a sceptical third party, such as a defence
expert, a judge or an internal review board, can check *how* the data was obtained and reach the same
conclusion.

NIST SP 800-86 (2006) splits the work into four phases:

```
 Collection  ──►  Examination  ──►  Analysis  ──►  Reporting
 (acquire,         (extract the       (draw            (explain what
  preserve          relevant bits      conclusions      was done and
  integrity)        from the bulk)     from them)       what it means)
```

- **Collection**: identify sources, acquire the data, and preserve its integrity.
- **Examination**: process the bulk and pull out what is relevant. For example, parse the registry, carve
  deleted files or decode timestamps.
- **Analysis**: interpret the extracted data. For example, "this USB stick was connected ten minutes
  before these files were deleted."
- **Reporting**: present the findings along with the method, the tools and their limitations.

ForenSight's architecture maps onto these phases almost one to one. Collectors do collection and much of
examination (they parse and decode). Analyzers do analysis. The report generator and footprint log do
reporting. [Chapter 2](02-architecture.md) shows how the code enforces those boundaries.

### 1.2 Evidence has a shape: persistent, volatile, and in between

Digital evidence lives in places with very different lifetimes:

| Where | Examples | Lifetime |
|---|---|---|
| CPU registers, caches | Current instruction state | Nanoseconds |
| RAM | Running processes, open sockets, decrypted keys, clipboard | Until power-off |
| Kernel tables | Routing table, ARP cache, process table | Seconds to minutes |
| Temporary file systems | `/tmp` on tmpfs, swap | Until reboot or overwrite |
| Disk | Files, registry hives, logs, databases, deleted-but-not-overwritten data | Months to years |
| Remote | Cloud logs, SIEM, email servers | Organisation's retention policy |
| Archival media | Backups, tapes | Years |

The shorter an item's lifetime, the sooner you must capture it, and the more capturing it disturbs
everything else. That tension is the subject of §1.5.

### 1.3 Dead-box forensics: the gold standard, and why it is slow

The classic method is **dead-box** (or "post-mortem") forensics:

1. Power off the machine, often by pulling the plug, which preserves the disk state exactly as it was.
2. Remove the disk and attach it to an examiner workstation through a **hardware write blocker**, a
   device that passes read commands through and physically drops write commands.
3. Make a **forensic image**, a bit-for-bit copy of every sector including unallocated space, in a
   format such as raw `dd` or E01 (EnCase's format, which adds compression and embedded hashes).
4. **Hash** the source and the image (MD5/SHA-1/SHA-256). Matching hashes prove the copy is exact.
5. Examine the *image*, never the original, using tools like FTK or EnCase.

It is thorough and defensible. It is also slow. Imaging a 2 TB disk takes hours. Examination queues at a
busy lab can run to months. Seizing the machine also removes it from its owner, which is a real harm if the
owner turns out to be innocent or is only a witness.

It also has a structural blind spot. **Pulling the plug destroys everything volatile**, including running
processes, network connections, and the keys that unlock a full-disk-encrypted volume. On a modern laptop with
BitLocker or FileVault, the dead-box image may be unreadable ciphertext.

### 1.4 Live forensics and triage

**Live forensics** collects from the running system. You gain access to volatile state and to decrypted
volumes. You pay by **disturbing** the system, because any program you run occupies memory, may create
files, and changes logs and caches.

**Triage** is a specific use of live (or quick dead-box) collection. It means spending *minutes* to decide
what matters *most*. Rogers et al. named the idea in the 2006 *Computer Forensics Field Triage Process
Model* (CFFTPM). They argued that in time-critical cases such as child exploitation, missing persons or
threats to life, "seize everything, analyse later" is inappropriate, because investigators need leads
within hours. Their model's phases (planning, triage, user usage profiles, chronology/timeline, internet
activity, case-specific analysis) could serve as a table of contents for ForenSight's module list.

Triage answers questions like:

- Is this the right machine? (Accounts, owner, install info.)
- Is there contraband or evidence here worth seizing? (Hash hits, keyword hits, file categories.)
- Is something about to disappear? (Running encryptors, mounted encrypted volumes, open connections.)
- What did the user *do*, and when? (Execution artifacts, browser history, recent files.)

Triage does **not** replace full examination. ForenSight's own manual says so (`docs/manual/14-forensic-soundness.md`
§12.9). A witness should never say "the tool found everything", because it is a triage tool with documented limits.

### 1.5 Order of volatility (RFC 3227)

RFC 3227, *Guidelines for Evidence Collection and Archiving* (Brezinski & Killalea, February 2002), gives
the canonical ordering in §2.1. Collect from most volatile to least volatile:

1. registers, cache
2. routing table, ARP cache, process table, kernel statistics, memory
3. temporary file systems
4. disk
5. remote logging and monitoring data relevant to the system
6. physical configuration, network topology
7. archival media

The same RFC lists things to avoid (§2.2). Don't shut down until collection is complete. Don't trust
the system's own programs. Don't run programs that alter the access times of every file on the system.

The advanced point is that **collecting one layer disturbs the layers below it**. Running a memory
acquirer uses memory, which pages some data out to disk and loads a driver. Walking the disk to hash files can
update access times. So the order is a real engineering constraint as well as a priority list: the most
volatile item must be captured *before anything else perturbs it*. ForenSight encodes this directly.
A module that declares `ModuleLoad.VolatileFirst` runs **first and alone**, before any sibling module touches
the host. This is covered in §3 below.

### 1.6 Forensic soundness

A process is **forensically sound** when it preserves the evidence's integrity and can be explained and
repeated. The UK's *ACPO Good Practice Guide for Digital Evidence* (v5, 2012) states four principles that
courts and procurement specs still cite:

1. **No change.** No action taken should change data that may subsequently be relied upon in court.
2. **Competence.** Where a person must access original data, they must be competent to do so and able to
   explain the relevance and implications of their actions.
3. **Audit trail.** A record of all processes applied to digital evidence should be created and preserved,
   so that an independent third party can repeat them and reach the same result.
4. **Responsibility.** The person in charge of the investigation is responsible for ensuring the law and
   these principles are followed.

Live collection seems to violate Principle 1 by definition, since running anything changes something. The
accepted resolution, from SWGDE's *Best Practices for Computer Forensic Acquisitions*, is to **minimise change to
the fullest extent possible, understand the impact of your technique, and document it**. That leads to
ForenSight's two-part stance, stated in `Planning.md` §4:

- never *voluntarily* write, cache or log anything on the target, and
- **honestly disclose** the changes you cannot avoid. On Windows, running any `.exe` creates a Prefetch
  entry, and plugging in any USB stick writes a `USBSTOR` registry key.

Principle 3 is ForenSight's **footprint log** (`footprint.json`). It records every child process with its argument
array, every elevated read and every network emission, and it also records every *deliberate non-action*,
such as "the external IP was deliberately not sought". That last category is what lets an examiner testify
that no egress happened, rather than merely that none was logged.

### 1.7 Read-only acquisition in practice: the timestamp problem

"Read-only" sounds simple: open files for reading. It is not. File systems record timestamps, and some of
them change when you merely *read*:

| Timestamp | Meaning | Changes on read? |
|---|---|---|
| mtime | Content last modified | No |
| ctime (Unix) | Metadata (inode) last changed | No, unless atime updates touch it |
| atime | Last accessed | **Potentially yes** |
| crtime/birth | Created | No |

- **Linux** ext4 usually mounts with `relatime`. atime updates on a read if it is older than mtime/ctime
  or more than 24 hours old, which covers almost every file a sweep cares about. The `O_NOATIME` open flag
  suppresses the update, but only for the file's owner or a process holding `CAP_FOWNER`.
- **Windows** NTFS last-access updates are governed by `NtfsDisableLastAccessUpdate`. The robust
  alternative is to bypass the file API entirely and read the raw volume (`\\.\C:`), parsing NTFS
  structures yourself. [Chapter 3](03-windows-internals-ntfs-registry.md) covers this.
- **macOS** APFS has no `O_NOATIME` equivalent. The honest move is to disclose that reads may update atime.

This is why `Planning.md` §4 says "prefer raw volume/sector-level reads over standard OS file APIs". Raw
reads also recover what the file API can't see: locked files, deleted entries and slack space.

### 1.8 Chain of custody

**Chain of custody** is the documented history of the evidence. RFC 3227 §4.1 asks: where, when and by
whom was the evidence discovered and collected, handled or examined; who had custody during what period;
how it was stored; and when and how custody changed hands. For physical exhibits that is a paper log. For
digital output it is a **cryptographic hash**. If the hash you record at collection matches the hash at
trial, the bytes did not change in between.

The subtle part is *which bytes* you hash. Hash an in-memory data structure and you attest to something that
may never have reached disk in that form. Hash the file *after* it is written, from the disk, and you attest
to exactly what the court will receive. ForenSight does the latter. Section 3 of this chapter shows the line.

### 1.9 Evidence of user intent and execution

This is the core of the field. Much of a disk is the OS talking to itself: update logs, caches, telemetry, system
libraries. Investigators care about **what a person did**. `CLAUDE.md` §1a puts the test in one question:
*"if the person had been asleep, would this row still exist?"* If it would, the row is machinery and not
evidence.

The artifacts that record human action are well known:

| Category | Windows | macOS | Linux |
|---|---|---|---|
| Program execution | Prefetch, Amcache, Shimcache, UserAssist, BAM/DAM | KnowledgeC app usage, quarantine events | shell history, auditd `EXECVE`, sudo logs |
| File/folder access | LNK files, Jump Lists, ShellBags, RecentDocs | Recent items (SFL), FSEvents, Spotlight | `recently-used.xbel`, shell history |
| Logons | Security EVTX 4624/4625, RDP logs | Unified log, `utmpx` | wtmp/btmp, journald, auth.log |
| Devices | USBSTOR, MountedDevices | IORegistry, bookmarks | udev, journald |
| Persistence | Run keys, services, scheduled tasks | LaunchAgents/Daemons, login items | cron, systemd units, shell rc files |
| Communications | Browser DBs, PST/OST | Safari/Chrome DBs, Mail | Browser DBs, mbox |

Two refinements from the project's measured work are worth learning now. [Chapter 5](05-signal-vs-noise.md)
goes deeper.

- **A user path is necessary but not sufficient.** A cloud-photo daemon rewriting its database under
  `~/Pictures` is inside a home directory, but no person did anything.
- **A filter must describe the object or the actor, never the writer.** On Linux, `sudo` and `sshd` run as
  root (`uid=0`) *while authenticating a human*. Filtering out `uid=0` rows would delete every sudo command on
  the box, which is the most valuable record a Linux triage produces.

### 1.10 Advanced: validation and admissibility

Courts care whether a tool's results are reliable. In US federal courts the *Daubert* standard asks whether
a technique has been tested, peer reviewed, has a known error rate and is generally accepted. NIST's
**Computer Forensics Tool Testing (CFTT)** programme exists to supply that testing. It splits forensic work
into functions (write blocking, imaging, string search, …) and writes a specification and test set for
each. ForenSight's answer at its own scale is threefold:

- a **forensic-integrity test suite** that asserts no writes, no timestamp changes and no log files;
- a **Real-Host Verification Gate** that runs each collector on a real machine and reconciles its output
  against native tools;
- a **stated-limitations table** in every report (`docs/manual/14-forensic-soundness.md` §12.5). As the manual
  puts it: "A tool that does not state its ceilings invites their discovery by opposing counsel."

---

## 2. The tools landscape

`Planning.md` §0.1 names ten reference tools. They fall into four groups.

```mermaid
quadrantChart
    title Where the reference tools sit
    x-axis Collect-only --> Collect + analyse
    y-axis Lab / fleet --> On-scene single machine
    quadrant-1 On-scene intelligence
    quadrant-2 On-scene collection
    quadrant-3 Fleet / lab collection
    quadrant-4 Lab analysis suites
    OUTRIDER: [0.78, 0.9]
    ForenSight: [0.85, 0.82]
    KAPE: [0.55, 0.62]
    UAC: [0.2, 0.7]
    AutoMacTC: [0.45, 0.6]
    AVML: [0.08, 0.75]
    WinPmem: [0.1, 0.72]
    Velociraptor: [0.6, 0.2]
    FTK: [0.9, 0.12]
    EnCase: [0.88, 0.18]
    EZ tools: [0.7, 0.35]
```

*(Positions are qualitative, meant to orient you, not measured.)*

| Tool | Kind | What it does | What ForenSight took from it |
|---|---|---|---|
| **Magnet OUTRIDER** | Commercial on-scene triage | Fast preview of Windows/Mac (and later mobile) devices for contraband, illicit apps, encryption, OS artifacts, RAM, screenshot, external IP. Magnet quotes about 1 million files in an average of 41 s in one test | The product model, the module catalog naming (`Planning.md` §7), the honest zero-footprint caveat, and "flags, doesn't reconstruct" |
| **KAPE** (Kroll, Eric Zimmerman) | Free Windows triage collector + parser | *Targets* (`.tkape`: which files to copy) and *Modules* (which programs to run over them) | The collection/processing split; artifact-typed routing |
| **Velociraptor** | Open-source endpoint platform | Server + agents; artifacts written in VQL; fleet-scale hunting | Contrast case: a server/agent architecture ForenSight deliberately does not have |
| **FTK / EnCase** | Commercial lab suites | Full image processing, indexing, case management, E01 format | The "lab" end of the Live/Lab split; the bar for reporting |
| **UAC** | Open-source Unix collector (shell) | Collects artifacts from Linux, macOS, BSD, AIX, Solaris, ESXi with built-in tools, respecting order of volatility | The Linux/macOS artifact list; CLI shell-outs via argument arrays |
| **AutoMacTC** (CrowdStrike) | Open-source macOS triage (Python) | Modular per-artifact scripts; live or mounted-image | macOS artifact coverage; also an example of the Python packaging pain ForenSight rejected |
| **AVML** (Microsoft) | Linux RAM acquirer | Static Rust userland binary; no per-kernel build | Vendored for Linux RAM capture (Gateway #7) |
| **WinPmem** (Velocidex) | Windows RAM acquirer | Signed kernel driver; multiple read methods | Vendored first, then replaced by DumpIt, then by ForenSight's own **ForenRam** driver (28 August) |
| **Eric Zimmerman's tools** | Free Windows parsers (.NET) | MFTECmd, PECmd, RECmd, EvtxECmd, … | A reason C#/.NET was chosen (`Planning.md` §3, §14): "direct line to court-tested parsers" |

### 2.1 How ForenSight positions itself

The gateways converge on one line, first recorded in Gateway #2 and repeated in #23: **"OUTRIDER flags;
AXIOM reconstructs."** (AXIOM is Magnet's lab-analysis suite.) ForenSight's position is:

1. **OUTRIDER parity on the fast path.** `docs/decisions/outrider-parity.md` tracks every OUTRIDER feature,
   including fast scan, critical hits with thumbnails, encryption detection, BitLocker key recovery,
   templates, external media, filter search, keyword and hash hits, live artifacts, OS metrics, RAM capture
   and screenshot, to a module and a gateway.
2. **Three OSes from one codebase**, with Linux as a first-class target. OUTRIDER's computer focus is
   Windows/Mac, and `Planning.md` §3 (item 9) makes cross-platform a non-negotiable.
3. **Deliberate, labelled steps into AXIOM territory**, always as `--lab`: unallocated carving, a full-text
   search index, deep `$MFT`/`$UsnJrnl` timelines. Gateway #23 is explicit that such a step "does not get
   to arrive as a free side effect".
4. **Radical disclosure.** Every side effect and every non-action is in the footprint log, and every
   ceiling is in the report.
5. **Offline, USB-bound licensing** that works air-gapped. OUTRIDER's model is also portable, but ForenSight binds
   to the stick's controller serial and verifies with Ed25519 locally.

### 2.2 How the tools do on-scene collection differently

Taking the OS-artifact sub-module as an example (from Gateway #1 §1–3):

- **OUTRIDER** runs a *normal* scan (current user, no elevation) and an *admin* scan (all users, protected
  artifacts). On macOS the admin scan needs Full Disk Access.
- **KAPE** copies locked hives by reading the raw volume, then runs parsers over the copies.
- **UAC** runs the system's own commands (`last`, `ss`, `dpkg -l`) and saves their output.
- **ForenSight** chose a hybrid (Gateway #1 Option C, "artifact-typed routing"). Locked Windows hives are
  read from the raw NTFS volume, never through VSS, because a shadow copy is itself a write. macOS started
  with CLI shell-outs via argument arrays. Then, on 2026-08-16, the normal/admin split was dropped
  entirely and ForenSight became **elevated-only**. The licence gate already needed elevation to read the
  USB controller serial, so no unprivileged path was reachable anyway.

---

## 3. In ForenSight: the practical story

### 3.1 The problem statement, in the project's own words

`Planning.md` §1: "Today, officers/investigators spend days to weeks manually collecting relevant data from
a seized device. This tool reduces that to minutes by automating collection and surfacing **intelligence,
not raw data dumps**." The target in §3 is "scan 500 GB in minutes, not days/weeks (Outrider-class
throughput)".

### 3.2 What "minutes" turned out to mean

Real measurements from `docs/CROSS-OS-PARITY-CHECKLIST.md` (0.9.5, quick-triage template, ARM64 hosts):

| Host | One module at a time | Four in parallel |
|---|---|---|
| macOS (NVMe) | 20 s | 15 s |
| Windows 11 ARM VM | 80 s | 63 s |
| Ubuntu ARM VM | 30 s | 22 s |

The same Windows VM running a *full Lab sweep* in early September took **1,507 s** and produced **683,569
facts** (`docs/HANDOFF-SCAN-PIPELINE-PERF.md`). The gap between those numbers is the Live/Lab split in action.
The handoff also records the insight that drove scale work: "Cost is driven by **file count, not disk
size**."

### 3.3 What "intelligence, not dumps" turned out to mean

The measured Windows Lab sweep was **98.96%** filesystem enumeration (`$MFT` timeline 310,672 rows, deleted
`$MFT` 200,000, `$UsnJrnl` 165,837). "Everything an investigator actually reads", meaning Prefetch, Amcache,
Shimcache, PII and IoC, was **about 7,000 facts, about 1%**. The operator's instruction, preserved in a comment
in `ScanRunner.cs`, was blunt: "an investigator will not read 224,752 rows of OS churn to reach the 18,797 that
describe a person, and a record nobody reads is not evidence."

The Linux "Installed Applications" sub-artifact is the canonical example (`CLAUDE.md` §2b). It listed
**1,515 packages** on a stock Ubuntu VM, nearly all distro plumbing (`libc6`, `adwaita-icon-theme`).
"Keep only manually installed" looks like the fix but is wrong, because the suspect used Firefox even though it
shipped with Ubuntu. The rule that shipped keeps packages apt does not mark `Auto-Installed`, keeps any package
that ships a desktop entry (so a human can launch it), and excludes the rest. Both signals are maintained by the OS,
so no hand-built denylist is needed.

### 3.4 Soundness, measured

- **Timestamps.** The P5 check on Windows (15 August) recorded **0 of 51 artifacts mutated**.
- **Writes.** On 17 August, a whole-root-filesystem census on Linux (a marker file, then `find / -xdev -newer`
  after a full elevated scan of the published binary run from a tmpfs "USB") found **no write attributable
  to any collector**. The only changed files were the host's own session logs recording the examiner's SSH/sudo
  session (`docs/WHATS-LEFT.md` pkg-2).
- **atime on Linux.** On 2026-09-28, `O_NOATIME` was verified. A `~/.bitcoin/wallet.dat` signature read left atime
  at its pre-scan value. There was one instructive false alarm: a probe PDF in `~/Documents` had its atime
  changed *with no scan running*, because the GNOME indexer touched it. The lesson recorded was to use a hidden-folder
  file for this test (`docs/CROSS-OS-PARITY-CHECKLIST.md`).
- **macOS.** The reported `accessed_utc` is the *pre-read* value, and the target's atime does move. That is disclosed
  rather than hidden.

### 3.5 Things deliberately not collected

Soundness also means restraint. `docs/manual/14-forensic-soundness.md` §12.6 lists data ForenSight refuses to
take because the evidential value does not justify the risk. It records browser passwords as origin + username only,
cookie values as host/name/expiry only, SSH private keys as **presence only** (never opened), and wallet key material as
addresses only. It reads the encryption *bit* of a password-protected archive and never attempts the password. The one
exception, the BitLocker recovery key, is off by default and disclosed in both the footprint log and the report
body.

### 3.6 The Gateway Review as requirements engineering

`Planning.md` §0.1 forbids writing implementation code for any module until a **Gateway Review** is approved.
Each review has five fixed steps:

1. How tier-one commercial tools (OUTRIDER, KAPE, Velociraptor, FTK, EnCase) do it.
2. How the open-source baseline (UAC, AutoMacTC, AVML, WinPmem, EZ tools) does it.
3. A specific cross-reference to **OUTRIDER**, which carries the most weight.
4. Two or three concrete architectural options with footprint/speed/kernel-vs-user trade-offs, and one
   **Recommended Option**.
5. A verbatim stop phrase, then wait.

In software-engineering terms this is a combination of three established practices:

| Practice | What it is | How the gateway embodies it |
|---|---|---|
| **Competitive benchmarking / prior-art review** | Survey how others solve the problem before designing | Steps 1–3 |
| **Trade-off analysis** (e.g. ATAM, the SEI's Architecture Tradeoff Analysis Method) | Evaluate options against quality attributes (here: footprint, speed, integrity) | Step 4 |
| **Architecture Decision Record (ADR)** | A short, dated, versioned record of a decision, its context and consequences | The "Locked decisions" section, plus dated amendments |
| **Stage-gate** | A formal go/no-go checkpoint between phases | Step 5 and per-module approval |

What makes it work in practice:

- **Amendments rather than rewrites.** Gateway #1's external-IP decision is struck through and replaced, with
  the date and reason. The history of *why* survives.
- **Declines are kept.** Gateway #23 (browser/network correlation) and QuickLook snapshot creation are both
  in `docs/decisions/` marked declined, with their measured findings. `CLAUDE.md` says to "check
  `docs/decisions/` first", because a proposal may already have been settled.
- **Measured, not asserted.** Gateway #22 (Spotlight) derived the on-disk format *on a real host*. Gateway #23's
  §4 is titled "The Precision Problem — measured, not asserted". The QuickLook spec opens with a banner
  saying two of its three assumptions were **wrong** when tested on real hardware.
- **Scope of approval is explicit.** Approval is per module and does not carry over. Fixing or extending an approved
  module needs no new gateway, but a genuinely new artifact family does. That keeps the gate from becoming a tax on
  maintenance.

---

## 4. In the code

### 4.1 Order of volatility as a type

`src/ForenSight.Core/ICollectorModule.cs:64-74`:

```csharp
[Flags]
public enum ModuleLoad
{
    None = 0,
    /// <summary>Walks a whole volume (full $MFT / journal / surface): memory- and seek-heavy.</summary>
    VolumeScan = 1,
    /// <summary>Writes gigabytes into --output (RAM image, carved/, pagefile export).</summary>
    BulkOutput = 2,
    /// <summary>Order of volatility: runs first and alone, before any sibling touches the host.</summary>
    VolatileFirst = 4,
}
```

RFC 3227 becomes a flag. A collector declares which shared resources it holds (`LoadFor(context)` at
`ICollectorModule.cs:52`). The parallel scheduler added on 27 September then guarantees two things: two
`VolumeScan` modules never overlap, and a `VolatileFirst` module (physical RAM capture) runs *before and
without* any sibling. The commit that hardened this, `fix(scan): capture physical RAM first and alone at every
cap, cap 1 too` (2026-09-28), is the order of volatility enforced by the scheduler.

### 4.2 Reading without touching atime

`src/ForenSight.Modules/common/ReadOnlyOpen.cs:40-54`:

```csharp
public static FileStream Open(string path)
{
    if (OperatingSystem.IsLinux())
    {
        var fd = open(path, O_RDONLY | O_NOATIME | O_CLOEXEC, 0);
        if (fd >= 0)
            return new FileStream(new SafeFileHandle((IntPtr)fd, ownsHandle: true), FileAccess.Read);

        if (Marshal.GetLastPInvokeError() == EPERM)
            Interlocked.Increment(ref _noAtimeFallbackCount);
        // Any other errno (ENOENT, EACCES, …) — let the normal open surface its own exception.
    }

    return new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
}
```

Line by line:

- `OperatingSystem.IsLinux()` is a **runtime** OS check, not a compile-time one, per `CLAUDE.md`'s "runtime OS
  gating" rule.
- `open(…, O_RDONLY | O_NOATIME | O_CLOEXEC)` calls libc directly through P/Invoke (.NET's mechanism for calling
  native C functions). .NET's `FileStream` has no way to pass `O_NOATIME`. `O_CLOEXEC` stops the descriptor from
  leaking into any child process.
- `EPERM` means the kernel refused `O_NOATIME` because the process neither owns the file nor holds `CAP_FOWNER`.
  The code **counts** that fallback so the footprint log can disclose how many reads *may* have updated atime.
  It does not pretend.
- `FileShare.ReadWrite | FileShare.Delete` lets the open succeed on files the OS or another program is actively
  writing. Triage must not fail just because the target is alive.

### 4.3 Degrade and disclose, never crash

`src/ForenSight.Modules/common/SubArtifactRunner.cs:25-60` wraps every sub-artifact:

```csharp
context.Progress.SetActivity(subArtifact);
try
{
    var result = await collect();
    facts.AddRange(result);
    // …publish live, report item counts…
}
catch (OperationCanceledException) when (ct.IsCancellationRequested)
{
    throw;
}
catch (Exception ex)
{
    // Covers TCC/FDA denials, locked files, malformed SQLite/JSON/plist/LZ4 — never
    // crash the module.
    context.Footprint.Record(FootprintKind.Other, moduleId,
        $"{subArtifact}: skipped — {ex.GetType().Name}: {ex.Message}");
}
```

This is forensic soundness in code:

- A malformed plist on the suspect's disk, which could be hostile, costs **one sub-artifact**, not the scan.
- The failure is **recorded** in the footprint (ACPO Principle 3). The report can then say "could not
  look" instead of silently implying "nothing there".
- Cancellation still propagates, so an operator who stops the scan really stops it.

Why "never crash" matters forensically is in `docs/manual/13-architecture.md` §13.7. An unhandled exception
would let the OS crash reporter write an `.ips` file *onto the target*, which is a forbidden write.

### 4.4 Chain of custody: hash what is on disk

`src/ForenSight.Core/ScanRunner.cs:539-545`:

```csharp
await WriteFactsJsonAsync(factsPath, allFacts, cancellationToken);

// The exhibit prints as a summary by default, so it must be able to point at the complete
// record and prove it is the one on disk. Hashed AFTER the write, from the bytes actually
// persisted — never from the in-memory list, which would attest to something that was
// never on disk. …
metadata = metadata with { FactsFileFactCount = allFacts.Count, FactsFileSha256 = await TryHashFileAsync(factsPath, footprint, cancellationToken) };
```

The report shows this SHA-256. An examiner can run `shasum -a 256 facts.json` years later and prove the record
is unchanged. The report prints as a summary by default, since a full print of a 57,989-fact scan runs to about 1,700
pages. The hash is what makes that omission defensible: the summary cites the complete record exactly.

### 4.5 A case number that cannot escape its folder

`src/ForenSight.Core/CaseNumber.cs:20` and `:30`: the case number names the output folder, so it is validated
as a *path segment*. It rejects `/ \ : * ? " < > |`, `.` and `..`, a trailing dot, and Windows reserved device names
(`CON`, `LPT1`, …). A case number typed at a crime scene should never be able to write outside the case folder.
The same class is used by both CLI and GUI.

---

## 5. Terms

| Term | Plain-English meaning | Where it shows up in ForenSight |
|---|---|---|
| Digital forensics | Recovering and interpreting digital evidence defensibly | The whole project |
| Triage | Fast, targeted collection to decide what matters first | Live Triage mode |
| Dead-box | Examining a powered-off machine's disk image | Not ForenSight's mode; the "lab" contrast |
| Live forensics | Collecting from a running system | ForenSight's default |
| Forensic image | Bit-for-bit copy of a disk, including unallocated space | Not produced; ForenSight reads in place |
| Write blocker | Hardware that passes reads and drops writes | Replaced by software discipline + disclosure |
| Order of volatility | Collect the shortest-lived evidence first | RFC 3227; `ModuleLoad.VolatileFirst` |
| Forensic soundness | Preserving integrity and being able to explain and repeat | `docs/manual/14-forensic-soundness.md` |
| ACPO principles | UK's four principles: no change, competence, audit trail, responsibility | Footprint log, disclosures |
| Chain of custody | Documented history of who held the evidence and how | SHA-256 of `facts.json` after write |
| atime / mtime / ctime | Access / modify / metadata-change timestamps | `ReadOnlyOpen`, raw reads |
| `O_NOATIME` | Linux open flag that suppresses atime update | `ReadOnlyOpen.cs` |
| Evidence of execution | Artifacts proving a program ran | Prefetch, Amcache, UserAssist, auditd |
| Footprint | Traces the tool itself leaves on the target | `footprint.json` |
| Gateway Review | Five-step research-and-options gate before coding a module | `docs/decisions/`, `Planning.md` §0.1 |
| ADR | Architecture Decision Record: dated decision + context + consequences | Gateways' "Locked decisions" |
| CFTT | NIST's forensic tool-testing programme | Model for the integrity suite |

---

## 6. What we could have done differently

**Produce an image as well.** ForenSight collects *facts* and never a forensic image. KAPE and UAC both
copy raw artifact files (hives, logs, databases) into a container, so an examiner can re-parse them later
with other tools. ForenSight's `facts.json` is reproducible from its own parsers but cannot be independently
re-parsed by, say, RECmd. A "preserve raw artifact copies to `--output`" option would strengthen ACPO
Principle 3 at a modest size cost. It is worth a gateway.

**Adopt a standard output format.** The report and `facts.json` are bespoke. CASE/UCO (the Cyber-investigation
Analysis Standard Expression) exists to let tools exchange forensic results. Emitting it alongside
`facts.json` would make ForenSight's output consumable by lab suites.

**Validate against CFTT-style test sets.** The project validated against its own seeded VMs, which was the
right first move. The next level is the published NIST CFTT/CFReDS data sets, so results can be compared
with other tools on common ground.

**Gateways: lighter for small changes.** Gateway #1 is 141 lines and #23 is 411. For a module like RAM
acquisition that depth is justified. For a one-artifact extension it is heavy. The project already relaxed
this ("A module whose gateway is approved does not need re-approval to be fixed or extended"). A formal
"mini-gateway" template of research, one decision and a stop would make that line crisper.

**Lead with the relevance standard.** As Chapter 0 noted, the Forensic Relevance Standard came after most
collectors were written. The CFFTPM paper's "user usage profiles" phase is essentially the same idea, and had been
available since 2006.

---

## 7. Common mistakes & how we caught them

| Mistake | Why it's a forensics mistake | How it was caught |
|---|---|---|
| External IP looked up "if online" by default | Uncontrolled egress from a seized machine, visible in the suspect's network logs | Gateway #1 amendment `net-1`, 2026-08-16. Now opt-in, and "deliberately not sought" is disclosed |
| Windows build numbers in filenames reported as phone numbers | False positives presented as PII evidence | Real-host sweep, `fix: Windows build numbers in filenames were reported as phone numbers` (15 August) |
| GUIDs reported as credit cards; later, an inode number and a SHA-256 as HIGH PII | A "High" finding must be checksum-validated, not a shape match | `fix(pii): stop reporting GUIDs as credit cards` (21 August); `fix(pii): stop an inode number and a SHA-256 shipping as HIGH-severity PII` (22 September) |
| FSEvents reported ForenSight's *own* output as evidence | The tool's footprint showing up as the suspect's activity | `fix(macos): stop FSEvents reporting ForenSight's own output as evidence` (22 September) |
| Filtering Linux auth rows on `uid=0` was proposed | `uid` names the writer (sshd/sudo), not the actor, so the filter would delete every sudo command | Measured on the real sweep and declined, recorded in `CLAUDE.md` §1b |
| A volume mounted as a directory made the tool read the examiner's disk | Evidence from the wrong machine is worse than none | `fix: a volume mounted as a directory made the tool read the examiner's disk` (15 August) |
| A probe PDF's atime moved, apparently from the scan | It was the GNOME indexer, with no scan running. Test design matters | 0.9.5 integrity check notes, `docs/CROSS-OS-PARITY-CHECKLIST.md` |

---

## 8. Self-check

1. What separates digital forensics from data recovery?
   <details><summary>Answer</summary>The result must be defensible: a sceptical third party must be able to check how the data was obtained and reach the same conclusion.</details>

2. Name NIST SP 800-86's four phases.
   <details><summary>Answer</summary>Collection, examination, analysis, reporting.</details>

3. What does dead-box forensics lose that live forensics can capture?
   <details><summary>Answer</summary>Volatile state: RAM, running processes, network connections, and decryption keys for mounted full-disk-encrypted volumes.</details>

4. Put in RFC 3227 order: disk, ARP cache, archival media, temporary file systems.
   <details><summary>Answer</summary>ARP cache → temporary file systems → disk → archival media.</details>

5. Why is the order of volatility more than a priority list?
   <details><summary>Answer</summary>Collecting one layer disturbs the layers below it (a memory acquirer uses memory and loads a driver), so the most volatile item must be captured before anything else perturbs it. ForenSight runs `VolatileFirst` modules first and alone.</details>

6. State ACPO Principle 3 and name ForenSight's implementation of it.
   <details><summary>Answer</summary>An audit trail of all processes applied to digital evidence must be created and preserved so a third party can repeat them. ForenSight's is `footprint.json`, plus SHA-256 of every sidecar file loaded.</details>

7. How does live collection reconcile with ACPO Principle 1 ("no change")?
   <details><summary>Answer</summary>Minimise change, understand its impact, and disclose it. Never voluntarily write, and document the unavoidable OS side effects such as Prefetch and USBSTOR.</details>

8. Why does ForenSight hash `facts.json` after writing it rather than hashing the fact list in memory?
   <details><summary>Answer</summary>The hash must attest to the bytes actually on disk, which the court receives, not to an in-memory structure that may differ from what was persisted.</details>

9. On Linux, when does `O_NOATIME` fail, and what does ForenSight do then?
   <details><summary>Answer</summary>It fails with EPERM when the process neither owns the file nor holds CAP_FOWNER. ForenSight falls back to a normal open and counts the fallback, so the footprint discloses how many reads may have updated atime.</details>

10. Give one execution artifact per OS.
    <details><summary>Answer</summary>Windows: Prefetch / Amcache / UserAssist. macOS: KnowledgeC app usage / quarantine events. Linux: shell history / auditd EXECVE / sudo log.</details>

11. Why was filtering Linux auth logs on `uid=0` declined?
    <details><summary>Answer</summary>`uid` names the process that wrote the record (sshd, sudo run as root while authenticating a human), not the actor. Filtering it would delete every sudo command, the highest-value Linux artifact.</details>

12. What does "OUTRIDER flags; AXIOM reconstructs" mean for ForenSight's scope?
    <details><summary>Answer</summary>The fast path flags and surfaces; heavy reconstruction (timelines, correlation, carving) belongs in the lab. ForenSight only steps into reconstruction deliberately, under `--lab`, with a gateway.</details>

13. Map the five Gateway steps onto requirements-engineering practices.
    <details><summary>Answer</summary>Steps 1–3: competitive benchmarking and prior-art review. Step 4: trade-off analysis (ATAM-like) with a recommendation. Locked decisions and amendments: ADRs. Step 5 and per-module approval: stage-gate.</details>

14. Why was Gateway #23 declined even though it was the cheapest module ever proposed?
    <details><summary>Answer</summary>Its cost was evidential, not computational. It would manufacture a location inference from OS records whose intervals are too imprecise to support it (join instants, not sessions), in a report that goes to court. It also closes no OUTRIDER parity gap.</details>

15. Why did ForenSight drop OUTRIDER's normal-vs-admin scan split?
    <details><summary>Answer</summary>The licence gate already needed elevation to read the USB controller serial, so no unprivileged path was reachable. On Windows, unelevated collection of locked hives returns almost nothing anyway. Elevated-only removed a whole tier to build and verify.</details>

---

## 9. Hands-on exercises

Do these on a VM or your own test machine, **never on evidence**.

1. **Watch atime move.** On a Linux VM: `stat` a file in a hidden folder, `cat` it, and `stat` it again under
   `relatime`. Then write a 10-line C program that opens it with `O_NOATIME` and compare. Explain why
   the GNOME indexer ruined the non-hidden test in §3.4.
2. **Order of volatility drill.** List what you would collect first on a live Windows laptop with BitLocker
   on and a browser open. Then find in `ScanRunner.cs` how ForenSight schedules RAM capture relative to
   other modules (search for `VolatileFirst`).
3. **Read a declined gateway.** Read `docs/decisions/browser-network-correlation.md` §0, §3 and §4. Write
   a 5-sentence summary of why it was declined, in the voice of a defence expert.
4. **Build the footprint mentally.** Run a small CLI scan on a VM (`-m crossplatform.osmetrics`) and read
   `footprint.json`. Classify each entry as unavoidable trace, child process, elevation, deliberate
   non-action, or skipped sub-artifact.
5. **Compare with KAPE.** Read the KAPE docs' Targets/Modules section. Write down which ForenSight concept
   corresponds to each, and one thing KAPE preserves that ForenSight does not (raw artifact copies).
6. **Draft a mini-gateway.** Pick an artifact ForenSight does not collect (for example, Windows Timeline
   `ActivitiesCache.db`). Write the five steps in one page, ending with the verbatim stop phrase.

---

## 10. Further reading

- [RFC 3227 — Guidelines for Evidence Collection and Archiving](https://www.rfc-editor.org/rfc/rfc3227). The source of the order of volatility and chain-of-custody checklist; short enough to read in full.
- [NIST SP 800-86](https://csrc.nist.gov/pubs/sp/800/86/final). The four-phase process and per-data-source guidance, from an IT and incident-response angle.
- [ACPO Good Practice Guide for Digital Evidence v5 (PDF)](https://www.digital-detective.net/digital-forensics-documents/ACPO_Good_Practice_Guide_for_Digital_Evidence_v5.pdf). The four principles in their original context.
- [SWGDE — Best Practices for Computer Forensic Acquisitions](https://www.swgde.org/documents/published-complete-listing/17-f-002-best-practices-for-computer-forensic-acquisitions/). The "minimise change, understand the impact" standard behind live-collection soundness.
- [Rogers et al. (2006) — Computer Forensics Field Triage Process Model](https://commons.erau.edu/jdfsl/vol1/iss2/2/). The academic origin of on-scene triage; compare its phases with ForenSight's modules.
- [NIST Computer Forensics Tool Testing Program](https://www.nist.gov/itl/ssd/software-quality-group/computer-forensics-tool-testing-program-cftt). How tools are validated for court, and a model for the integrity suite.
- [Magnet OUTRIDER](https://www.magnetforensics.com/products/magnet-outrider/). The closest analog; read its feature list alongside `docs/decisions/outrider-parity.md`.
- [KAPE documentation](https://ericzimmerman.github.io/KapeDocs/). Targets vs modules; the open standard for Windows triage collection.
- [UAC — Unix-like Artifacts Collector](https://github.com/tclahr/uac). How a shell-based collector respects order of volatility across many Unix platforms.
- [AVML](https://github.com/microsoft/avml) and [WinPmem](https://winpmem.velocidex.com/). The open-source memory acquirers that shaped Gateway #7.
- [AutoMacTC (CrowdStrike blog)](https://www.crowdstrike.com/en-us/blog/automating-mac-forensic-triage/). A modular macOS triage design, and a look at the Python approach ForenSight moved away from.
- Brian Carrier, *File System Forensic Analysis* (Addison-Wesley, 2005). The standard text on how file systems store and lose data; essential before Chapters 3 and 4.
