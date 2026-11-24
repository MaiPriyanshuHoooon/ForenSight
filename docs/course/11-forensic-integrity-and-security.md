# Chapter 11 — Forensic integrity & security

On 2026-09-28 the security auditor looked at the parallel-scan release (0.9.5) and found five
problems, none of which a green test suite had flagged. A cancelled RAM acquisition left its
elevated child process running. Five parsers opened target files in a way that moved their access
time on Linux, while the report claimed access times were preserved. A walker could hash a RAM image
that a sibling module was still writing into `--output`. That exclusion missed on macOS because
`/tmp` is really `/private/tmp`. None of these would have crashed anything or produced an obviously
wrong row. Each would have given a defence expert a sentence like "the tool changed the evidence and
its own disclosure says it didn't." This chapter covers the rules that stop that sentence from being
true, how ForenSight enforces them in code, and how the audit found the places where it didn't.

## Learning goals

After this chapter you can:

- State the non-negotiable integrity rules from `CLAUDE.md` and explain the courtroom reason for each.
- Explain why "read-only" is not the same thing as "no timestamps changed", and how `O_NOATIME`,
  `relatime` and raw volume reads relate.
- Spawn a child process without a shell, and explain why argument arrays close off command
  injection (CWE-78) where escaping does not.
- Treat every byte from a seized disk as attacker-controlled: bounds checks, caps, decompression
  bombs, path traversal (CWE-22), ReDoS.
- Design a footprint log that discloses every unavoidable side effect, including ones caused by the
  OS recording that your tool ran.
- Explain what "fail closed" means for a licence gate and why the test-only escape hatch has a
  greppable name.
- Walk through each 2026-09-28 audit finding: what the bug was, why the tests missed it, and what
  fixed it.

## Prerequisites

- [Chapter 1 — The problem](01-the-problem-digital-forensics-triage.md): forensic soundness, chain
  of custody, order of volatility.
- [Chapter 2 — Architecture](02-architecture.md): collectors, the fact store, `ScanRunner`, the
  footprint log.
- [Chapter 4 — macOS & Linux internals](04-macos-linux-internals.md): atime, relatime, firmlinks.
- [Chapter 10 — Concurrency & correctness](10-concurrency-and-correctness.md): cancellation and
  process trees.

---

## 1. Theory, from basic to advanced

### 1.1 What "forensically sound" means

Evidence is only as good as your ability to show it wasn't changed by the person who collected it.
Every standard in this field says this in its own words:

- **ACPO Principle 1** (UK, *Good Practice Guide for Digital Evidence*): no action taken should
  change data that may later be relied on in court.
- **ACPO Principle 2**: when someone has to access original data, they must be competent to do so
  and able to explain the relevance and implications of what they did.
- **ACPO Principle 3**: an audit trail of every process applied to digital evidence must be created
  and preserved.
- **ACPO Principle 4**: the person in charge of the investigation is responsible for making sure the
  law and these principles are followed.
- **NIST SP 800-86** describes collection as acquiring data "using procedures that preserve the
  integrity of the data", followed by examination, analysis and reporting.
- **ISO/IEC 27037** covers identification, collection, acquisition and preservation, written for the
  *Digital Evidence First Responder*, the person on scene. That is ForenSight's user.

Two of these ideas pull against each other. Principle 1 says change nothing, but a **live triage**
runs a program on the suspect's running machine, and running a program changes that machine. The
OS records that the program ran, its process table grows, and memory pages get evicted. Principle 2
is the way out. Where you can't avoid a change, you must be able to explain it. ForenSight's design
follows from that:

1. **Avoid every change you can** (read-only, no timestamp mutation, no network, no temp files on
   the target).
2. **Disclose every change you can't avoid**, specifically enough that a witness can explain it.

### 1.2 Admissibility: why "tested" and "error rate" matter

In US federal courts, expert evidence is assessed under the **Daubert standard** (from *Daubert v.
Merrell Dow Pharmaceuticals*, 1993, now Federal Rule of Evidence 702). The judge asks whether the
technique can be and has been tested, whether it has been peer reviewed, what its known or potential
error rate is, whether there are standards controlling its operation, and whether it is generally
accepted. A forensic tool's output comes into court through an expert, so the tool inherits these
questions. That is why ForenSight treats the following as product features, not engineering hygiene:

- A **test suite** that asserts integrity properties ("tested").
- A **stated-limitations** section in the manual (`docs/manual/14-forensic-soundness.md` §12.5),
  which is the honest form of "known error rate".
- **Reproducibility**: tool version, sidecar hashes and child-process argument arrays in
  `footprint.json`, so a third party can re-run the same rules.

NIST's CFTT (Computer Forensics Tool Testing) programme validates specific tool versions, and that
is why `ScanRunner` records a "VERSION POINTER MISMATCH" when the running build and the installed
build disagree. Validation is per-version.

### 1.3 Read-only is harder than it sounds

"Don't write to the target" sounds like one rule. In practice there are at least six ways a read-only
program still writes:

| Write path | Example | ForenSight's answer |
|---|---|---|
| Explicit file write | a log file beside the binary | only `--output` is ever written |
| Metadata write caused by a read | atime update on `open()`+`read()` | raw volume reads; `O_NOATIME`; disclose the rest |
| Temp files | SQLite WAL sidecars, extraction staging | scratch copies disclosed and deleted; never the target's temp for native libs |
| Runtime side effects | .NET SDK telemetry, single-file extraction | shipped binary is self-contained, natives beside the exe |
| Child-process side effects | PowerShell's AMSI probe files | disclosed on every run |
| OS execution records | Prefetch, Amcache, Shimcache, unified log, `auth.log` | disclosed on every run |

The last two are the humbling ones. Your code doesn't write them. The OS writes them *because* your
code ran. You can't prevent them without modifying the OS, which is itself a write. The only honest
option is disclosure.

### 1.4 Timestamps: MACB, atime and relatime

File systems keep up to four timestamps per file, often abbreviated **MACB**:

- **M**odified (`mtime`): content last changed.
- **A**ccessed (`atime`): content last read.
- **C**hanged (`ctime` on Unix): *metadata* last changed (permissions, owner, link count). On
  Windows "C" is often used loosely for creation.
- **B**irth: creation time (`crtime`/`btime`).

`atime` is the fragile one, because a plain read can update it. If your scanner reads every file in
`~/Documents`, and each read moves `atime` to "now", you have just erased the last-opened evidence
for every document the suspect opened. Worse, the report you hand over shows your scan time as the
access time.

Operating systems softened this for performance reasons, not forensic ones:

- **Linux `strictatime`**: every read updates atime.
- **Linux `relatime`** (the default on mainstream distros since 2.6.30): a read updates atime only if
  the current atime is **older than or equal to mtime or ctime**, or **more than 24 hours old**.
  That sounds lenient, but think about which files a triage cares about. The documents a suspect
  opened *yesterday* have an atime more than 24 hours old, so a read updates them. Relatime protects
  hot files, not evidence.
- **Linux `noatime`**: never updates atime.
- **`O_NOATIME`** (`open(2)` flag, Linux only): this particular open doesn't update atime, whatever
  the mount option. The kernel only allows it if the caller owns the file or has `CAP_FOWNER`, and
  refuses otherwise with `EPERM`. Root has `CAP_FOWNER`, and elevated scans run as root, so in
  practice it works.
- **macOS (APFS)** has no `O_NOATIME`. Behaviour depends on mount policy. ForenSight measured on a
  real host that a read updates atime when atime is older than mtime.
- **Windows (NTFS)** updates last-access lazily (it can be deferred by up to an hour), and
  `NtfsDisableLastAccessUpdate` can switch it off system-wide. Modern Windows sets that value
  depending on volume size.

The most robust approach is to **not use the file API at all**. If you read the raw volume
(`\\.\C:` on Windows, the block device on Linux) and parse the file system yourself, the OS doesn't
see a file being opened, so there is nothing to update. That's why `$MFT`, `$UsnJrnl`, registry
hives and deleted-file recovery in ForenSight read raw sectors. As
`docs/WINDOWS-VM-PROGRESS.md` puts it, the raw-read fixes are what produced "0 mutations out of 51
artifacts" in the P5 timestamp check.

### 1.5 Ephemeral state and offline-first

Two more rules keep the tool from leaving a mark:

- **Ephemeral state**: working data lives in an in-memory or temp-scoped SQLite store that is wiped
  on exit. The only thing that persists is the report folder the operator named. A crash dump, a
  cache or an index left behind on the target is a write.
- **Offline-first**: a scan never opens a socket. Air-gapped sites need this, and a triage tool that
  makes a network call is also *changing the network*: DNS caches, firewall logs and proxy logs
  elsewhere record it. There are two opt-in exceptions, both off by default and both disclosed:
  `--external-ip` (one HTTPS GET) and `--active-network-sweep` (UDP on the local segment). When
  `--external-ip` is not used, the footprint records that it was *deliberately not sought*, so an
  examiner can say "no egress occurred" and not just "none was logged".

The 2026-09-22 amendment to `CLAUDE.md` adds **one** permitted network path: an operator-clicked
"Check for Updates" at HQ, following Magnet OUTRIDER's *Manage → Check for Updates* model. The rule
is that the updater is a separate code path that never runs during a scan, never runs
automatically, and never runs unless the operator asks. At the time of writing that online route
hasn't been built. `src/ForenSight.Cli/UpdateCommand.cs:11-14` states that `update check` "is Phase 2
and deliberately absent", and the shipped `update apply | rollback | status` verbs are offline only.
They verify an Ed25519-signed manifest and every file hash before writing anything.

### 1.6 Runtime OS gating and hardcoded paths

A forensic tool ships per-OS binaries, but its modules still have to check the OS **at runtime**.
The reason is subtle. A Windows collector compiled into a cross-platform library will be *called* on
macOS if the registry ever lists it wrongly. The contract in
`src/ForenSight.Core/ICollectorModule.cs:55-60` is that a collector "MUST return an empty result set
cleanly on an unsupported OS — never throw, never blindly execute a wrong-OS code path." Blindly
executing is the dangerous part: a Windows-only code path that shells out to `reg.exe` on Linux
fails harmlessly, but one that interprets a path like `C:\Windows` as a relative Linux path could
read, or in the worst case write, somewhere unexpected.

Hardcoded absolute paths (`C:\Users\...`, `/Users/...`) are banned for the same family of reasons.
Paths resolve through `Environment.GetFolderPath(Environment.SpecialFolder.*)` and friends, so a
profile on `D:` or a renamed home directory still resolves. [Chapter 12](12-testing-and-verification.md)
shows the counter-rule: *fixed OS locations* are sometimes the right answer (macOS
`/System/Volumes/Data/.fseventsd`), but only once you've verified on a real host that they resolve.

### 1.7 Command injection and argument arrays

**Command injection (CWE-78)** happens when a program builds a shell command line by concatenating
strings and one of those strings contains shell syntax. Consider:

```
sh -c "networksetup -getairportnetwork " + ssid
```

If a suspect names their Wi-Fi network `x; rm -rf ~`, the shell sees two commands. On a forensic
tool this is an unusually sharp threat, because **the attacker chooses your inputs in advance**:
file names, SSIDs, user names and registry values on a seized machine are all suspect-controlled,
and the suspect may know which tools investigators run.

Escaping is fragile. Each shell (sh, cmd.exe, PowerShell) has different quoting rules, and
`cmd.exe`'s are famously irregular. The robust fix is **not to have a shell at all**. OWASP's
command-injection cheat sheet recommends structured mechanisms that "automatically enforce the
separation between data and command". In .NET that mechanism is `ProcessStartInfo.ArgumentList`
with `UseShellExecute = false`. Each list element reaches the child as exactly one `argv` entry. On
Unix no shell is involved. On Windows .NET quotes each element so the child's C runtime parses it
back into the same single argument.

Argument arrays close off *command* injection. They don't close off **argument injection**: a value
beginning with `-` can still be read as an option by the child. The defences there are to put
untrusted values after `--` where the tool supports it, to validate values, or to avoid passing
untrusted values at all. The licence gate's PowerShell call (below) takes the last route: "No
caller-supplied string is interpolated into the command."

### 1.8 Hostile input: parsers over attacker-controlled bytes

A forensic parser's input is, by definition, a file from a device controlled by someone who may
want the investigation to fail. The threat model:

- **Crash the tool**: a malformed length field sends an index out of bounds, and the whole scan dies
  on-scene.
- **Exhaust resources**: a 42 KB zip that inflates to petabytes (a *zip bomb*); an archive with a
  hundred million central-directory records; a PDF with a billion pages; a regex that backtracks
  exponentially on a crafted string (*ReDoS*).
- **Mislead**: a structure that parses "successfully" into the wrong answer. This is the most
  dangerous kind for a forensic tool, because it produces confident false evidence.
- **Escape**: a path like `../../etc/cron.d/x` inside an archive or a case number (CWE-22, path
  traversal) that makes the tool write outside its folder.

The defences are the same ones every hardened parser uses, applied without exception:

1. **Bounds-check every length and offset before using it**, and fail closed. If a length field says
   the entry runs past the buffer, stop parsing this node. Don't clamp and carry on.
2. **Cap everything the attacker can inflate**: input size, output size, entry count, recursion
   depth, pages, attachments, captured child-process output.
3. **Trust measured bytes, not declared sizes**. A zip entry's declared uncompressed length is
   attacker data. Count what you actually read.
4. **Reject unknown versions**. An unrecognised format version is refused, never guessed at.
5. **Time-box regexes**. .NET's `Regex` takes a `matchTimeout`.
6. **Isolate faults**. A parser failure becomes a disclosed partial result for *that* artifact,
   never a crash of the run.

The advanced version is **fuzzing**: generating millions of mutated inputs automatically and
watching for crashes, hangs and allocations. Coverage-guided fuzzers (AFL++, libFuzzer; SharpFuzz
brings them to .NET) instrument the code and steer mutations toward new branches. ForenSight's
hostile-input suites are *hand-written* adversarial cases (truncations, overlong lengths, cycles),
not coverage-guided fuzzing. Section 5 comes back to that.

### 1.9 Fail closed vs fail open

A security control **fails closed** when an error in the control denies the action, and **fails
open** when an error permits it. For a licence gate, "I couldn't read the licence, so I'll run
everything" is fail-open. The subtle version of fail-open is a **nullable default**: a method
`Scan(..., ILicenseGate? gate = null)` where `null` means "no enforcement". Every future caller that
forgets the argument gets an unlicensed full run, and nothing looks wrong. The fix is to make `null`
a hard error and give the legitimate "no enforcement" case (tests) an explicit, ugly, searchable
name.

### 1.10 Footprint disclosure as a data structure

The disclosure isn't a paragraph in a PDF. It's an **append-only, timestamped, thread-safe log** that
every component writes to *as the side effect happens*, serialised to `footprint.json` next to the
report. Some properties make it trustworthy:

- **Record before acting** when the action is the side effect (kill a process, spawn a child).
  If the action throws, the record already exists.
- **Record what you chose *not* to do** ("external IP NOT sought"), because absence of a log line is
  not evidence of absence.
- **Record counts, not just categories** ("did not enter 3 directories"), so a rule that silently
  stopped working shows up as a zero.
- **Survive failure**: a cancelled or crashed scan must still write its partial footprint, because
  the side effects already happened.

---
## 2. In ForenSight: the practical story

### 2.1 The census that proved "read-only", and what it found instead

Asserting "we write nothing" in a unit test is easy. Proving it on a real OS is harder, because the
OS writes constantly. ForenSight's approach was a **differential census**: record the file-system
state, run a full scan, record it again, then attribute every difference.

**Windows, 2026-08-16** (`docs/WINDOWS-VM-PROGRESS.md`, P5). The first method, an mtime walk, had a
hole: it misses files created *and deleted* inside the scan window. It was replaced with an **NTFS
change-journal (`$UsnJrnl`) diff**, which records every create/delete. Every write outside `--output`
traced to one of three causes, none of them a collector:

1. **Running the exe at all**: `C:\Windows\Prefetch\TRIAGE.EXE-<hash>.pf`, plus Amcache/Shimcache
   entries.
2. **The licence gate's PowerShell child**: `%LOCALAPPDATA%\Temp\__PSScriptPolicyTest_<random>.ps1/.psm1`
   created then deleted (leaving `$Extend\$Deleted` and journal records),
   `…\PowerShell\StartupProfileData-NonInteractive` rewritten, and a
   `Microsoft-Windows-PowerShell%4Operational.evtx` write seen on 1 of 3 runs.
3. **OS background churn** the tool did not cause (TokenBroker cache, EBWebView breadcrumbs, other
   `.pf` files).

The finding that mattered: causes (1) and (2) were **entirely undisclosed**, "16 footprint entries,
zero mentioning an execution trace". The tool wasn't writing to the target. The OS was, *because of*
the tool, and the report said nothing about it. Both are now disclosed on every run. The census
itself also had two bugs "both of which produced *plausible* wrong output": `fsutil file
queryfilenamebyid` silently fails without a `0x` prefix, and because `Reason` precedes `Parent file
ID` in a USN record, emitting on `Reason` paired every file with the *previous* row's directory.
That version "confidently reported `…\EBWebView\facts.json`". Your verification tools can lie too.

**Linux, 2026-08-17** (`docs/WHATS-LEFT.md`, pkg-2). A marker file plus `sudo find / -xdev -newer`
across a full elevated scan of the **published self-contained binary** run from a tmpfs "USB"
(`/tmp/toolmedia`). The only files modified outside `--output` were `auth.log`, `syslog` and two
journald files. They were attributed line by line to the OS recording the SSH+sudo session: the
mtime landed exactly on a `systemd-logind: Removed session 199` entry. Two corrections came out of
it. `.forensight-hwm` (the anti-rollback high-water mark) is written **beside the licence file on
the tool media**, by design, not in a home directory. And `/root/.dotnet/TelemetryStorageService/*.trn`
appeared under `dotnet run` but belongs to the .NET **SDK**, which is absent from the published
binary. **Verify integrity with the binary you ship, not the one you develop with.**

**Timestamps, same passes.** Windows: "0 mutations out of 51 artifacts" (`SYSTEM`, `SOFTWARE`,
`Amcache.hve`, `NTUSER.DAT`, 40 prefetch files, 20 LNKs). Linux: 14 read artifacts sampled, only
`auth.log` moved, and it moved in mtime *and* ctime, meaning the host appended to it. A read wouldn't
change ctime.

### 2.2 The Ctrl-C that left nothing behind

Also on 16 August, a real Ctrl-C keypress in the Windows VM console left `--output` "CREATED BUT
COMPLETELY EMPTY — no footprint.json at all". Every side effect already caused on the machine was
recorded nowhere. The cause was in a library default: System.CommandLine's
`ProcessTerminationTimeout` is **2 seconds**. On Ctrl-C it cancels, waits 2 s, then force-kills.
The Windows artifacts module needed about 8 s to unwind. macOS had hidden the bug because a small
scan unwinds inside 2 s. The fix raised it to 30 s (`src/ForenSight.Cli/Program.cs:1394-1404`). The
integrity rule "a cancelled scan still writes a partial footprint" had been true in the in-process
test and false in the real binary.

### 2.3 The 2026-09-28 audit of the parallel scan

Version 0.9.5 introduced parallel collectors: up to four modules at once, with resource classes so
two whole-volume walkers never overlap (see [Chapter 9](09-performance-engineering.md) and
[Chapter 10](10-concurrency-and-correctness.md)). Concurrency changes *when* things happen, and
several integrity assumptions had quietly depended on the old one-at-a-time order. The
security-auditor agent's pass produced these findings. The fixes are commits `48b9878`, `79fa267`,
`6196b6b` and `1e74489`.

**Finding 1: child processes survived cancel/skip** (`48b9878`). `ProcessRunner` killed its child
only when its *own* timeout or output cap fired. The catch clause was
`catch (OperationCanceledException) when (!ct.IsCancellationRequested)`, so when the *caller's*
token was cancelled (the operator pressed Cancel or Skip), the filter was false, the catch was
skipped, and the child kept running. For most children that's a leaked process. For a RAM acquirer
it's an **orphaned elevated process, possibly with a kernel driver loaded, still writing a
multi-gigabyte image**, after the report says the scan ended. Every cancellation path now kills the
whole tree, waits briefly for it to exit, and records the reason *before* the kill.

**Finding 2: atime mutation plus a false disclosure** (`79fa267`). `FileSignatures`,
`FileHashProvider`, `ZipEntryScanner`, `EncryptionFileTriage` and `ContentExtraction` opened target
bodies with a plain `FileStream`. On Linux under relatime that updates atime on "almost every file a
triage cares about". Meanwhile `FileCategoryEngine`'s footprint text *claimed* atime was preserved
on macOS and Linux, which the commit calls "false on both for different reasons". The fix has two
parts, and the second is the more important one:

- A shared `ReadOnlyOpen` helper opens with `O_NOATIME` on Linux, counting fallbacks when the kernel
  refuses with `EPERM`.
- The macOS disclosure was **corrected** to the measured rule: there is no `O_NOATIME` on macOS, and
  a read updates atime when atime is older than mtime. But `FileCategoryEngine` records
  `accessed_utc` from directory metadata *before* its Stage-2 header read, so the **reported** value
  is the pre-scan one even though the on-disk atime may change. This was verified with a real CLI
  scan against a probe file with atime < mtime: "the reported accessed_utc matched the pre-scan value
  while the file's on-disk atime measurably advanced afterward."

The lesson: **a false disclosure is worse than an undisclosed side effect.** An undisclosed side
effect is an omission. A disclosure that says "atime preserved" when it wasn't is an affirmative
misstatement in an evidentiary document.

Real-host confirmation, recorded in `docs/CROSS-OS-PARITY-CHECKLIST.md`: on the Ubuntu VM,
`~/.bitcoin/wallet.dat` had its signature read and its atime "stayed at its pre-scan value (ext4,
relatime)". A probe PDF in `~/Documents` had its atime changed "with NO scan running" by the GNOME
indexer. That's a trap for anyone testing this: use a hidden-folder file.

**Finding 3: parallel-run atime ordering** (`1e74489`). Once modules overlap, "record the timestamp
before you read the file" is no longer something one module can guarantee on its own. Module A can
record a file's atime *after* module B has already read that file. On macOS, where a read can move
atime, A would then report B's read time as the suspect's last access. The fix was in the
scheduler. In Lab Mode, File Category (which records `accessed_utc` and may walk the whole volume)
is declared a `VolumeScan`, the same class as Content Extraction (which reads file bodies), and two
`VolumeScan` holders never run together. Live Triage keeps File Category parallel, because the Live
walk is targeted rather than whole-volume and speed matters most on-scene. That residual exposure is
the kind of thing the macOS atime disclosure exists to cover. (The commit message says only
"FileCategory is a VolumeScan in Lab Mode". The atime rationale here is this course's reading of why
that pairing matters. Check `ModuleLoad` in `ICollectorModule.cs:64-74` against the module list and
decide for yourself.)

**Finding 4: the tool hashed its own scratch as evidence** (`6196b6b`, `1e74489`). Before
parallelism, `--output` was only recognised as "ours" by the marker files `facts.json` and
`report.html`, which are written *at the end*. In sequential registry order that happened to be
safe. In parallel, File Category could walk into `--output` while the RAM module was growing a multi-gigabyte
image there, or while deleted-file recovery had a FileVault snapshot mounted there, and hash it,
reporting ForenSight's own working data as a finding on the suspect's disk. The same applied to the
tool's own `forensight-*-scratch-*` directories under the temp folder, which hold browser and
content working copies. `docs/PLAN-PARALLEL-SCAN.md` §1 row 22 had predicted exactly this hazard
before the code was written. The fix is `OwnRunPaths`: every walker prunes these directories at
directory level, counts the skips, and discloses the count.

**Finding 5: the exclusion missed on macOS because of symlinks.** On macOS `/tmp` and `/var` are
symlinks into `/private`. If the operator passes `--output /tmp/case` and the walker enumerates
`/private/tmp/case/...`, a string comparison says "not under output". `OwnRunPaths` therefore stores
both the path as given and its **real path**, resolved component by component and recursively,
because `/var` → `/private/var` can itself contain further links.

Two smaller items from the same pass also count as integrity work. `ScanSettings` used to state "a
physical RAM capture ran first and alone" in every parallel report, *even when no RAM capture ran*.
It now says so only when one did. And `OrderByModule` now matches module ids exactly, so `x.lab`
never sorts with `x` and `facts.json` order no longer depends on completion order.

### 2.4 Why the tests didn't catch these

Each of the five findings slipped past a green suite for a reason worth remembering:

| Finding | Why no test failed |
|---|---|
| Orphaned child | Tests exercised timeout and cap, not an external cancel mid-spawn |
| Linux atime | The dev host is macOS; the Linux path only ran on the VM |
| False macOS disclosure | A disclosure is a string, and no test compares a string to reality |
| Parallel atime order | A timing interleaving that needs two real modules and a real file |
| Own-scratch hashing | Synthetic targets never contain the output folder; `/tmp` symlink is macOS-only |

Four of the five need a **real host** or a **real concurrency interleaving** to show up.
[Chapter 12](12-testing-and-verification.md) is about that gap.

### 2.5 The security-auditor role

ForenSight's workflow runs each change through a fixed sequence of agents: dev agent →
test-engineer → code-reviewer → **security-auditor** → real-host verification by the main session.
The auditor's checklist (`.claude/agents/security-auditor.md`) is short and specific to forensics:

- Read-only guarantee: no create/modify/delete on the target, no cache or temp writes to the target disk.
- Timestamp integrity: no atime/mtime/ctime mutation.
- Footprint log completeness: prefetch, USBSTOR, extracted helpers, PID lifespans, temp dirs.
- Injection/traversal: argument arrays only, no path traversal from untrusted names, bounded regex.
- No leaks: no logging, telemetry, crash dumps or network egress in release builds.
- Elevation documented, not silently assumed; macOS TCC failures caught gracefully.

"Integrity/footprint violations are always blocking." The auditor is a separate agent from the
code reviewer on purpose. A reviewer asks "is this code correct?" The auditor asks "if this code is
correct, what did it do to the evidence, and did it say so?" Those are different questions, and the
first can pass while the second fails.

---

## 3. In the code

### 3.1 The footprint log: one data structure behind the whole disclosure

`src/ForenSight.Core/FootprintLog.cs:37-47`:

```csharp
public sealed class FootprintLog
{
    private readonly ConcurrentQueue<FootprintEntry> _entries = new();

    /// <summary>Append one side-effect entry. Safe to call from any collector thread.</summary>
    public void Record(FootprintKind kind, string moduleId, string detail) =>
        _entries.Enqueue(new FootprintEntry(DateTimeOffset.UtcNow, kind, moduleId, detail));

    /// <summary>A point-in-time copy of all entries recorded so far, in order.</summary>
    public IReadOnlyList<FootprintEntry> Snapshot() => _entries.ToArray();
}
```

It is deliberately tiny. It is **append-only** (there is no `Remove`), **thread-safe** (a
`ConcurrentQueue`, because since 0.9.5 four collectors write to it at once), and **timestamped at
enqueue** so the footprint is the chronological truth. `docs/PLAN-PARALLEL-SCAN.md` §3.3 says the
footprint "is NOT reordered — interleaving is the chronological truth", even though `facts.json`
*is* re-sorted into registry order. `FootprintKind` (`:8-17`) has five values: `CliChild`,
`Elevation`, `Network`, `Other`, `TargetMount`. `ScanRunner` writes it to `footprint.json` inside
the case folder (`ScanRunner.cs:528`).

The first entry every scan writes (`ScanRunner.cs:213-215`) states the boundary out loud:
"Report output root = '…'. This directory — plus the tool medium's own state files — is the ONLY
location this run writes to; the target system is read-only throughout."

### 3.2 Argument-array process spawning

`src/ForenSight.Modules/common/ProcessRunner.cs:40-69`, trimmed:

```csharp
var psi = new ProcessStartInfo
{
    FileName = fileName,
    RedirectStandardOutput = true,
    RedirectStandardError = true,
    StandardOutputEncoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false),
    StandardErrorEncoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false),
    UseShellExecute = false,
    CreateNoWindow = true,
    WorkingDirectory = workingDirectory ?? "",
};
foreach (var a in args)
    psi.ArgumentList.Add(a);

using var proc = new Process { StartInfo = psi };
proc.Start();

footprint.Record(
    FootprintKind.CliChild,
    moduleId,
    $"{subArtifact}: spawned '{fileName} {string.Join(' ', args)}' (pid {proc.Id})");
```

Line by line:

- `FileName` is the program, never a command line. There's no `/bin/sh -c`.
- `UseShellExecute = false` means .NET calls `posix_spawn`/`CreateProcess` directly, with no shell
  and no Windows "open with" association lookup.
- `ArgumentList.Add(a)` puts each argument in its own slot. An SSID containing `; rm -rf ~` reaches
  `networksetup` as one odd-looking argument and nothing else.
- The explicit UTF-8 encodings are an integrity fix too. The default is the console code page, which
  on Windows is an OEM page (437/850). The W11 sweep showed Hindi OCR output coming back as mojibake
  ("5ΓÇ£ αÑ»αÑ¼"), which is evidence silently corrupted in transit (comment at `:45-51`).
- `WorkingDirectory` can be pinned so a child's relative-path writes (a RAM acquirer's output) land
  off-target.
- The spawn is recorded to the footprint **with its full argument list and PID**. That's how
  `docs/manual/14-forensic-soundness.md` §12.4 can promise "every child process, with its argument
  array".

The grep test for this rule is simple: no `"/bin/sh"`, no `"cmd.exe /c"`, no `Arguments =` string
concatenation of untrusted values anywhere in `src/`. `Arguments` (the single-string property) is
the one to watch in review.

### 3.3 Killing the tree on every cancellation (audit finding 1)

`ProcessRunner.cs:91-119`:

```csharp
catch (OperationCanceledException)
{
    // Any cancellation path (caller token, timeout, or a read hitting the capture cap)
    // must kill the child tree — an orphaned elevated child (e.g. a RAM acquirer) is a
    // forensic-integrity bug, not just a leaked handle. Record BEFORE the kill since the
    // kill is the real action on the host.
    var reason = ct.IsCancellationRequested
        ? "operator cancel/skip"
        : capExceeded
            ? $"stdout/stderr exceeded the {MaxCaptureChars / (1024 * 1024)} MB capture cap"
            : $"timed out after {timeout}";
    footprint.Record(
        FootprintKind.CliChild,
        moduleId,
        $"{subArtifact}: forcibly killed pid {proc.Id} (entire process tree) — {reason}.");
    TryKill(proc);
    await TryWaitForExitAsync(proc);
    await ObserveAsync(stdOutTask);
    await ObserveAsync(stdErrTask);

    if (ct.IsCancellationRequested)
        throw new OperationCanceledException(ct);
    ...
}
```

The bug was a single `when (!ct.IsCancellationRequested)` filter on the `catch`. It was reasonable
when written: "if the caller cancelled, let the exception flow up". But flowing up skipped the kill.
Things to notice in the fix:

- **Record before kill.** The kill is the side effect on the host, so it's logged first.
- **`Kill(entireProcessTree: true)`** (`:149`). A PowerShell child that launches `WMI` helpers, or an
  acquirer that forks, would otherwise leave grandchildren behind.
- **`TryWaitForExitAsync`** (`:155-163`) waits up to 5 s so a caller that deletes a partial RAM image
  or stops a driver service right after doesn't race a still-exiting child.
- **Observe the read tasks**, so a faulted task isn't left unobserved.
- **The exception type still tells the caller *why***: a caller cancel stays an
  `OperationCanceledException`, the cap becomes `InvalidOperationException`, and the timeout becomes
  `TimeoutException`.

The same file shows the hostile-input rule applied to *child output*. `MaxCaptureChars` is 64 Mi
characters (`:22`) because "a crafted Info.plist inflating system_profiler JSON could otherwise
balloon the buffer and OOM the whole scan" (`:17-21`). An attacker can reach your parser *through*
an OS tool.

### 3.4 Opening a file without touching atime (audit finding 2)

`src/ForenSight.Modules/common/ReadOnlyOpen.cs:40-57`:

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

[DllImport("libc", SetLastError = true, CharSet = CharSet.Ansi)]
private static extern int open(string pathname, int flags, int mode);
```

What's going on:

- .NET's `FileStream` has no way to pass `O_NOATIME`, so the helper calls libc `open(2)` directly
  through P/Invoke and wraps the returned file descriptor in a `SafeFileHandle`.
- The constants (`:22-25`) come from `asm-generic/fcntl.h`: `O_NOATIME = 0x40000`, `O_CLOEXEC =
  0x80000`. The comment notes these are identical on x86-64 and arm64. That matters because
  ForenSight ships `linux-x64` *and* `linux-arm64`, and on some architectures (not these two) the
  values differ.
- `O_CLOEXEC` keeps the descriptor from leaking into any child process spawned later.
- **Fallback only on `EPERM`**: the one case where the kernel refuses `O_NOATIME` (caller isn't the
  owner and lacks `CAP_FOWNER`). That fallback *may* move atime, so it is **counted**
  (`NoAtimeFallbackCount`) and `FileCategoryEngine.cs:569` puts the count in the disclosure. Any
  other errno falls through to the normal open, so callers see exactly the exceptions they already
  handle.
- `FileShare.ReadWrite | FileShare.Delete`: opening a live file must never *block* the suspect's
  running programs. Blocking them would change behaviour on the target.
- On macOS and Windows this is a plain open, and the disclosure says so per OS.

Ten call sites route through it: `FileSignatures.cs:72`, `ZipEntryScanner.cs:29`,
`EncryptionFileTriage.cs:142`, `FileHashProvider.cs:152` and six in `ContentExtraction.cs`.

### 3.5 Never reading yourself back (audit findings 4 and 5)

`src/ForenSight.Modules/common/OwnRunPaths.cs:33-56` decides "is this path ours?":

```csharp
public bool IsOwn(string fullPath, bool count = true)
{
    foreach (var root in _outputRoots)
        if (IsUnderOrEqual(fullPath, root))
        {
            if (count)
                Interlocked.Increment(ref _outputSkips);
            return true;
        }
    foreach (var temp in _tempRoots)
    {
        if (!fullPath.StartsWith(temp + Path.DirectorySeparatorChar, Cmp))
            continue;
        var rest = fullPath.AsSpan(temp.Length + 1);
        var cut = rest.IndexOf(Path.DirectorySeparatorChar);
        if (IsScratchName(cut < 0 ? rest : rest[..cut]))
        { ... return true; }
    }
    return false;
}
```

And `:88-117` builds the roots:

```csharp
private static string[] Forms(string path)
{
    try
    {
        var full = Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
        var real = RealPath(full);
        return string.Equals(full, real, Cmp) ? new[] { full } : new[] { full, real };
    }
    ...
}

internal static string RealPath(string fullPath, int depth = 0)
{
    var root = Path.GetPathRoot(fullPath) ?? "";
    var current = root;
    foreach (var part in fullPath[root.Length..].Split(Path.DirectorySeparatorChar, StringSplitOptions.RemoveEmptyEntries))
    {
        current = Path.Combine(current, part);
        var info = new DirectoryInfo(current);
        if (info.Exists && info.LinkTarget is not null && depth < 32
            && info.ResolveLinkTarget(returnFinalTarget: true)?.FullName is { } target)
            current = RealPath(Path.GetFullPath(target), depth + 1);
    }
    return Path.TrimEndingDirectorySeparator(current);
}
```

Design points:

- **Both forms are kept**, the given path and the real path, because the enumerator might report
  either one depending on how it was rooted.
- **`IsUnderOrEqual` appends the separator** before `StartsWith`. Without that, `/cases/out`
  would "contain" `/cases/output-old`, a classic prefix bug.
- **Case sensitivity follows the OS** (`:15-16`): ordinal on Linux, ignore-case on Windows and macOS.
- **`depth < 32`** bounds symlink cycles. A hostile or broken link loop can't hang the scan.
- **Directory-level pruning** (`Enumerate`, `:60-66`, via `ShouldRecursePredicate`) means an own
  directory's contents are "never enumerated or opened", which is cheaper and also removes the atime
  question entirely.
- **Disclose with counts** (`:69-79`): "did not enter N director(ies) at or inside this run's own
  --output folder … or M of ForenSight's own temporary forensight-*-scratch-* directories". A zero
  prints nothing, and a non-zero count is visible evidence the rule fired.

### 3.6 Fail-closed licence gate

`src/ForenSight.Core/ScanRunner.cs:182-196`:

```csharp
// Q7 FAIL-CLOSED (docs/decisions/licensing.md §7 M2): a missing gate is NOT "no enforcement" —
// it is a refusal. A field caller that forgets the argument must run NOTHING, never everything
// unlicensed. The in-process legacy test harness opts out EXPLICITLY with the greppable
// UnenforcedLicenseGate.Instance sentinel; there is no silent default that runs modules.
if (licenseGate is null)
    throw new InvalidOperationException(
        "ScanRunner requires an explicit licence gate. Pass a verified ILicenseGate, or " +
        "UnenforcedLicenseGate.Instance for the in-process test harness. A missing gate fails " +
        "CLOSED — no module runs (strict).");

// Second site to the CLI's own launch-time refusal: an invalid gate is a hard stop before
// ScanRunner ever creates --output, so there is no path where an invalid-gate scan proceeds.
if (licenseGate.Decision is { IsValid: false })
    throw new InvalidOperationException(...);
```

And the sentinel, `src/ForenSight.Core/Licensing.cs:118-130`:

```csharp
public sealed class UnenforcedLicenseGate : ILicenseGate, IModuleEntitlement
{
    public static readonly UnenforcedLicenseGate Instance = new();

    private UnenforcedLicenseGate() { }

    public LicenseDecision Decision { get; } = new(
        LicenseStatus.Valid, "UNENFORCED (in-process test harness)", "UNENFORCED", ...
        new[] { "LICENCE ENFORCEMENT DISABLED — explicit in-process test-harness sentinel, never a field path." });

    public bool ReVerifyEntitled(string moduleId) => true;
}
```

Three things to notice:

1. **`null` throws.** Forgetting the argument runs nothing.
2. **The bypass is a singleton with a private constructor and a loud name.** You can't construct a
   "no enforcement" gate by accident, and `grep -r UnenforcedLicenseGate src/` shows every place that
   opted out. `CLAUDE.md` forbids adding a second way out.
3. **Two independent sites.** The CLI refuses at launch, and `ScanRunner` refuses again *before*
   `Directory.CreateDirectory(output)` at `:258`, so an invalid licence doesn't even create a folder.
   A third, per-module check runs at dispatch (`ScanRunner.cs:659-672`): `ReVerifyEntitled`
   re-derives the key and re-decrypts the AES-GCM entitlement blob for each module id, so "there is
   no cached 'isEntitled' boolean to patch". [Chapter 13](13-licensing-and-cryptography.md) covers
   the cryptography.

### 3.7 Path traversal through the case number

The case number *names the output folder*, so it's a path segment typed by a human and possibly
pasted from a document. `src/ForenSight.Core/CaseNumber.cs:49-71`:

```csharp
public static string? Validate(string? value)
{
    if (string.IsNullOrWhiteSpace(value))
        return "A case number is required to continue.";

    if (value.IndexOfAny(IllegalCharacters) >= 0 || value.Any(char.IsControl))
        return $"Invalid format — these characters are not allowed:  {IllegalCharactersDisplay}";

    var trimmed = value.Trim();

    if (trimmed.All(c => c == '.'))
        return "A case number cannot be '.' or '..' — it names the folder the report is written into.";

    if (trimmed.EndsWith('.'))
        return "A case number cannot end with '.' — it names the folder the report is written into.";

    if (ReservedDeviceNames.Contains(trimmed))
        return $"'{trimmed}' is a reserved device name and cannot be used as a folder name.";

    return null;
}
```

It's an **allow-shape, deny-escape** validator: separators and control characters are rejected
outright, `.`/`..` can't climb, a trailing dot is rejected because Windows silently strips it, and
`CON`/`NUL`/`COM1`-style names are rejected because on Windows they open a *device*, not a folder.
`ScanRunner.cs:235-238` re-validates even though both the CLI and GUI already did, because
`ScanRunner` "is also called in-process by tests and must not be talked into a '../' path segment".
Validate at every trust boundary, not just the outermost one.

The same case-folder code (`:246-255`) refuses to overwrite a completed exhibit. A second scan for
the same case nests under `run-<UTC stamp>` and says so in the footprint.

### 3.8 Hostile structures: caps, bombs and 48-bit references

**Zip central-directory bomb.** `src/ForenSight.Modules/common/ZipEntryScanner.cs:10-45`:

```csharp
public const int MaxArchivesPerScan = 500;
private const long MaxSourceBytes = 200L * 1024 * 1024;
private const int MaxEntriesPerArchive = 5000;
private const int MaxDeclaredEntries = 100_000;
private const int MaxEntryNameLength = 512;
private const int MaxTotalFilenameBytes = 256 * 1024;
...
if (CountCentralDirectoryRecords(stream, centralDirectoryOffset.Value) is null)
{
    footprint.Record(FootprintKind.Other, moduleId,
        $"Archive scan: '{Sanitize(path)}' — NOT opened, entry names NOT listed. Its central directory " +
        $"holds more than the {MaxDeclaredEntries:N0}-record hard ceiling. .NET's ZipArchive " +
        "materialises EVERY central-directory record before any per-entry cap can apply, ...");
    return null;
}
```

The key insight is in the disclosure text: `ZipArchive` allocates an object per central-directory
record *before* your loop sees the first entry, so a per-entry cap inside the loop is too late. The
count is walked first, **without allocating**, and an archive over 100,000 records is skipped whole.
The disclosure also says "This is a SKIPPED READ, not a finding that the archive is empty", which is
the fail-honest rule. Note `Sanitize(path)`: the path is attacker-chosen and is going into a report.

**Decompression bomb in document extraction.** `ContentExtraction.cs:35-39` caps extracted text at
20,000 characters per file ("the actual decompression-bomb defense … bounds what we ever keep, not
just what we accept in"), and `:372-384` bounds the bytes *read* from each zip entry:

```csharp
// Decompression-bomb defense: bound the bytes actually READ from the (attacker-declared,
// untrusted) zip entry, never trust ZipArchiveEntry.Length.
private static bool AppendTextNodes(ZipArchiveEntry entry, StringBuilder sb)
{
    var (xml, byteCapped) = ReadEntryCappedText(entry, MaxExtractedTextChars * 8);
    try
    {
        using var reader = System.Xml.XmlReader.Create(new StringReader(xml),
            new System.Xml.XmlReaderSettings { DtdProcessing = System.Xml.DtdProcessing.Prohibit, XmlResolver = null });
```

`DtdProcessing.Prohibit` and `XmlResolver = null` shut off XML external entities (XXE) and
"billion laughs" entity expansion. A malicious `.docx` can't make the parser fetch a URL or read
`/etc/passwd`. The same file caps recursion depth at 2 (`MaxRecursionDepth`, "the Nuix 'bottomless
pit' + zip-bomb lesson"), attachments at 50 per container, PDF pages at 200, and input at 200 MiB.

**48-bit NTFS file references.** An NTFS file reference is 64 bits: a 48-bit MFT entry number plus a
16-bit sequence number. `WindowsRawVolumeReader.cs:1870-1891` explains why the directory walker
*refuses* a reference with bits 32–47 set:

```csharp
/// Returns false (structural
/// failure) only for a file reference this reader cannot represent (M3): a real entry's MFT number
/// never sets bits 32-47, so a set bit there means a full 48-bit reference this reader would
/// otherwise silently truncate into the wrong 32-bit entry number.</summary>
private static bool CollectIndexEntries(...)
{
    ...
    while (pos + 16 <= end && pos + 16 <= buf.Length)
    {
        var fileRef = BinaryPrimitives.ReadUInt64LittleEndian(buf.Slice(pos, 8));
        var entryLength = BinaryPrimitives.ReadUInt16LittleEndian(buf.Slice(pos + 8, 2));
        ...
        if (entryLength < 16 || pos + entryLength > end || pos + entryLength > buf.Length)
            break; // corrupt/short entry length — stop scanning this node
```

Two hostile-input rules are visible. **Bounds before use**: the loop condition checks 16 bytes are
available, and an `entryLength` that's too short or runs past the node stops the scan instead of
reading garbage. **Never silently truncate**: casting a 48-bit number to `uint` would quietly
resolve the *wrong file*, so it's reported as a structural failure, and the caller falls back to the
full index. A few hundred lines later (`:2220-2240`) the same file explains why the 16-bit sequence
number must match exactly. `MftDeletedCollector` once "reported 387 Windows Update files inside
ForenSight's own deployment folder, confidently and wrongly", because a reused MFT record inherited
a deleted directory's number.

### 3.9 Disclosing what the OS does because you ran

The licence gate on Windows reads the storage-controller serial with PowerShell, and PowerShell
litters. `src/ForenSight.Modules/licensing/SerialReaderWindows.cs:59-84`:

```csharp
// One spawn, two queries, zero selection logic in PowerShell — the join and the choice of
// disk happen in SelectSerialForToolVolume below, where they are fixture-testable without a
// Windows host. No caller-supplied string is interpolated into the command.
var args = new[]
{
    "-NoProfile", "-NonInteractive", "-Command",
    "ConvertTo-Json -Compress -Depth 4 @{ " + ... + " }",
};
// §4 honest disclosure: ProcessRunner records the SPAWN, but a PowerShell child also
// LITTERS the target, and that residue was invisible in the report until the 16 Aug
// change-journal census found it. Recorded before the spawn so it is disclosed even if
// the child then fails or times out — the files are written either way.
footprint.Record(FootprintKind.Other, "licensing",
    "Device Serial: starting a PowerShell child WRITES to the target, ... AMSI script-policy probe files " +
    "'%LOCALAPPDATA%\\Temp\\__PSScriptPolicyTest_<random>.ps1/.psm1' are created and then deleted ...");
```

The `-Command` string is a compile-time constant, so there's no injection surface. Everything that
depends on data (which disk, which partition) happens in C#, where it can be unit-tested. The
disclosure is recorded **before** the spawn, because the probe files are written whether or not
PowerShell succeeds. The `__PSScriptPolicyTest_*` files come from PowerShell checking whether AMSI
and the script execution policy would allow a script; they're a PowerShell startup behaviour, not
something ForenSight asked for.

`ScanRunner.RecordSelfExecutionFootprint` (`ScanRunner.cs:929-975`) writes the per-OS equivalent
for the tool itself. Windows: Prefetch `TRIAGE.EXE-<hash>.pf`, Amcache (with SHA-1), Shimcache.
Linux: sudo's `COMMAND=` lines in `auth.log` and journald, and systemd session scopes in `syslog`.
macOS: "One full scan produced 717 entries attributed to process 'triage'" in the unified log. Every
variant ends with the same point: "these traces land on the machine this process RUNS on. When that
machine is the evidence — a live on-scene triage — they are on the evidence, and this paragraph is
the disclosure of that fact."

`SelfExecutionFootprintTests` pins that the disclosure exists, so it can't quietly be deleted.

### 3.10 Opt-in network, disclosed either way

`src/ForenSight.Modules/common/ExternalIpProbe.cs:29-32`:

```csharp
if (!context.ExternalIpOptIn)
{
    context.Footprint.Record(FootprintKind.Network, moduleId,
        $"{subArtifact}: NOT sought — the external-IP lookup is opt-in (--external-ip) and was " + ...
```

The "didn't" is recorded. An examiner can testify to a negative ("the tool made no outbound
request") from a positive record, not from silence.

### 3.11 Not unpacking onto the target

One last integrity decision lives in the build, not in C#. `.github/workflows/release.yml:182-187`:

> Do NOT "fix" that with IncludeNativeLibrariesForSelfExtract — that makes the binary unpack natives
> into the TARGET machine's temp directory at runtime, a write to the evidence machine, which the
> read-only pillar forbids. The separate file is the forensically correct form.

A .NET single-file app can bundle native libraries (here `libe_sqlite3`) and extract them to a temp
directory at startup. That's convenient, and on a forensic tool it's a write to the evidence disk
on every run. ForenSight ships the native library as a sibling file on the USB instead.
[Chapter 14](14-build-packaging-release.md) has the packaging side.

---

## 4. Terms

| Term | Plain-English meaning | Where it shows up in ForenSight |
|---|---|---|
| Forensically sound | Collected in a way that doesn't change the evidence, or that explains every change it made | The four guarantees, `docs/manual/14-forensic-soundness.md` |
| ACPO principles | UK police guidance: don't change data, be competent to explain, keep an audit trail, the officer in charge is responsible | §12.8 alignment table |
| Daubert standard | US test for admitting expert evidence: tested, peer-reviewed, known error rate, standards, acceptance | Why stated limitations and a test suite are product features |
| MACB | Modified, Accessed, Changed (metadata), Born: the four file timestamps | Every file-system fact |
| atime | Last-access timestamp; a plain read can update it | `ReadOnlyOpen`, FileCategory disclosure |
| relatime | Linux mount default: update atime only if it's ≤ mtime/ctime or >24 h old | Why Linux reads still move evidence atimes |
| `O_NOATIME` | Linux `open(2)` flag: this open never updates atime (owner or `CAP_FOWNER` only) | `ReadOnlyOpen.cs:23` |
| Raw volume read | Reading sectors of the disk and parsing the file system yourself, bypassing file APIs | `$MFT`, `$UsnJrnl`, hives, deleted recovery |
| Footprint log | Append-only record of every side effect the tool caused, written to `footprint.json` | `FootprintLog.cs` |
| Self-execution trace | A record the OS makes because a program ran (Prefetch, Amcache, Shimcache, unified log, `auth.log`) | `RecordSelfExecutionFootprint` |
| AMSI probe file | `__PSScriptPolicyTest_*.ps1/.psm1` files PowerShell creates and deletes at startup | Licence gate disclosure, `SerialReaderWindows.cs` |
| Command injection (CWE-78) | Untrusted text becoming part of a shell command | Prevented by `ProcessRunner` argument arrays |
| Argument injection | Untrusted text parsed as an *option* by the child program | Avoided by not passing untrusted values to PowerShell |
| Path traversal (CWE-22) | `..` or separators in a name escaping the intended folder | `CaseNumber.Validate` |
| Zip bomb | A small archive that expands to enormous size or record counts | `ZipEntryScanner` ceilings, `ContentExtraction` caps |
| XXE | XML External Entity: an XML file that makes the parser fetch or read other resources | `DtdProcessing.Prohibit`, `XmlResolver = null` |
| ReDoS | Regular-expression denial of service by catastrophic backtracking | Regex `matchTimeout` (e.g. `BehaviourRules.cs:39`, 250 ms) |
| Fail closed | An error in a control denies the action | Licence gate: null or invalid gate runs nothing |
| Sentinel | A named, special value that marks a deliberate exception | `UnenforcedLicenseGate.Instance` |
| Process tree kill | Killing a process and every descendant it spawned | `proc.Kill(entireProcessTree: true)` |
| Real path | A path with every symlink resolved | `OwnRunPaths.RealPath`, `/tmp` → `/private/tmp` |
| Ephemeral store | Working data kept only in memory or temp for the run, wiped on exit | `EphemeralFactStore` |
| Security auditor | The review role that asks what code did to the evidence and whether it said so | `.claude/agents/security-auditor.md` |

---

## 5. What we could have done differently

**Disk imaging first, then analyse the image.** The classic lab approach (FTK Imager, `dd`, `ewfacquire`
with a hardware write-blocker) is the gold standard for "read-only": the evidence disk is never
mounted read-write, and every tool afterwards reads a hash-verified copy. ForenSight is a *live triage*
tool, like Magnet OUTRIDER and KAPE, because imaging a 2 TB NVMe on-scene takes hours and misses RAM.
The trade-off is accepting OS-level execution traces and disclosing them. If your use case lets you
image first, do that. ForenSight's `--target` does accept a mounted image, and then the execution
traces land on the examiner's workstation instead.

**Kernel-level read-only enforcement.** You could mount target volumes read-only, or run the tool in a
sandbox (Linux `unshare` plus a read-only bind mount, macOS sandbox profiles) so a bug *can't* write.
That's defence in depth that ForenSight doesn't have. Integrity currently depends on code discipline
plus tests plus census. The cost: live triage reads the running system's root volume, which you can't
remount, and sandboxing a tool that needs raw device access and elevated privileges is hard to do
convincingly. It's still worth prototyping on Linux.

**Velociraptor's approach to atime.** Velociraptor offers raw NTFS access (`ntfs` accessor) for
exactly this reason, and on Linux uses ordinary reads, leaving mount policy to the operator. KAPE's
target collection copies files, using raw access for locked ones. ForenSight went further than
either by adding `O_NOATIME`, and it discloses the macOS gap instead of claiming parity. A tool that
wanted full parity on macOS would need raw APFS parsing for every read, which is a large project
given APFS's copy-on-write B-trees and encryption.

**Coverage-guided fuzzing.** ForenSight's hostile-input tests (for example
`tests/ForenSight.Tests/Functional/LevelDbFuzzTests.cs`, described in its header as "Hostile-input
coverage … a truncated/corrupt/adversarial file must fail closed … never allocate unbounded, never
hang") are hand-written cases. Coverage-guided fuzzing with SharpFuzz plus libFuzzer over the NTFS,
EVTX, LNK, plist and LevelDB parsers would find the cases nobody thought to write. It's the single
highest-value security addition not yet made. Run it at HQ on a schedule, not in CI (see the CI cost
discussion in [Chapter 12](12-testing-and-verification.md)).

**A compile-time ban instead of a review rule.** "No `Arguments =` string" and "no plain `FileStream`
on a target body" are currently enforced by review and audit. A Roslyn analyzer (or the
`BannedApiAnalyzers` package with a `BannedSymbols.txt`) could make `ProcessStartInfo.Arguments` and
`new FileStream(string, …)` compile errors outside a single allow-listed helper. The atime finding is
exactly the bug such a ban would have prevented: five call sites that each "just opened a file".

**Separate process for untrusted parsing.** Browsers parse hostile input in sandboxed renderer
processes. A forensic tool could run parsers in a low-privilege child and pass results back, so a
memory-safety bug in a native dependency (SQLite, OCR, YARA) can't reach the elevated parent. .NET's
managed memory safety removes most of this risk for C# parsers. It doesn't cover native libraries.
ForenSight accepts that risk today.

**Disclosure as structured data, not prose.** Footprint entries are human-readable strings. That's
right for the witness, but it makes machine checks (for example "every child spawned was also killed
or exited") depend on parsing text. Adding a structured field (event type, PID, path) alongside the
prose would make the audit trail queryable. Chapter 12's flaky-test story shows the cost: a test
waits for a footprint line by `StartsWith` on its text.

---

## 6. Common mistakes & how we caught them

| Mistake | How it was caught | Fix |
|---|---|---|
| Undisclosed Prefetch/Amcache/Shimcache and PowerShell AMSI residue ("16 footprint entries, zero mentioning an execution trace") | NTFS change-journal census, Windows VM, 2026-08-16 | `RecordSelfExecutionFootprint`, licensing disclosure before spawn, `SelfExecutionFootprintTests` |
| Integrity census tool itself wrong (`fsutil` without `0x`; USN `Reason` before `Parent file ID`) | Implausible output (`…\EBWebView\facts.json`) noticed during the audit | Verify the verifier; switch to journal diff |
| Ctrl-C left `--output` empty, no footprint | A real keypress in the VM console | `ProcessTerminationTimeout` 2 s → 30 s |
| .NET SDK telemetry files under `/root/.dotnet` | Linux whole-rootfs census | Census the *published* binary, not `dotnet run` |
| Child survived operator cancel/skip | Security audit, 2026-09-28 | Kill tree on any cancellation (`48b9878`) |
| Plain `FileStream` moved Linux atime; disclosure claimed otherwise | Security audit | `ReadOnlyOpen` with `O_NOATIME`; corrected macOS text (`79fa267`) |
| Walker could hash this run's own RAM image / scratch | Predicted in `PLAN-PARALLEL-SCAN.md` §1 #22; confirmed by audit | `OwnRunPaths` (`6196b6b`, `1e74489`) |
| `/tmp` vs `/private/tmp` mismatch | Security audit | Given path **and** real path |
| "RAM capture ran first" claimed when none ran | Code review of the same release | Conditional wording in `ScanSettings` |
| Nullable licence gate meant "no enforcement" | Licensing gateway review (M2) | Null throws; `UnenforcedLicenseGate` sentinel |
| Reused MFT record put 387 Windows Update files inside ForenSight's own folder | Real-host review of deleted-file output | Exact sequence-number match or refuse |
| OEM code page turned Hindi OCR into mojibake | W11 real-host sweep | Explicit UTF-8 on child stdout/stderr, pinned by a test |

The pattern across the table: **almost none of these were caught by a unit test**. They were caught
by a census, a real keypress, a real host, or an adversarial reviewer.

---

## 7. Self-check

1. Name the four ACPO principles in one line each.
   <details><summary>Answer</summary>1: don't change data that may be relied on in court. 2: if you must access original data, be competent and able to explain what you did. 3: keep an audit trail of every process applied. 4: the officer in charge is responsible for compliance with the law and the principles.</details>

2. Why can't a live-triage tool meet ACPO Principle 1 literally, and what does it do instead?
   <details><summary>Answer</summary>Running any program on a live machine makes the OS record it (Prefetch, unified log, auth.log) and changes memory. The tool avoids every change it can and discloses the unavoidable ones precisely, under Principles 2 and 3.</details>

3. Under Linux `relatime`, when does a read update atime?
   <details><summary>Answer</summary>When the current atime is earlier than or equal to mtime or ctime, or more than 24 hours old. That covers most files a triage cares about.</details>

4. What does `O_NOATIME` require, and what does ForenSight do when the kernel refuses it?
   <details><summary>Answer</summary>The caller must own the file or have CAP_FOWNER; otherwise open fails with EPERM. ReadOnlyOpen falls back to a normal open, increments NoAtimeFallbackCount, and the count goes into the disclosure.</details>

5. Why do `$MFT`, `$UsnJrnl` and registry hives avoid the atime problem entirely?
   <details><summary>Answer</summary>They're read from the raw volume and parsed by ForenSight, so the OS never sees a file open or read, and there's no file-level access to record.</details>

6. What exactly does `ProcessStartInfo.ArgumentList` prevent, and what does it not prevent?
   <details><summary>Answer</summary>It prevents command injection: no shell parses the arguments, so metacharacters in a value can't start new commands. It doesn't prevent argument injection, where a value starting with "-" is read as an option by the child.</details>

7. The pre-fix `ProcessRunner` had `catch (OperationCanceledException) when (!ct.IsCancellationRequested)`. Walk through what happened when the operator pressed Skip during a RAM capture.
   <details><summary>Answer</summary>The caller's token was cancelled, so the filter was false and the catch didn't run. The exception propagated without killing the child, and the elevated acquirer kept running and writing its image after the module was reported as skipped.</details>

8. Why was the corrected macOS disclosure described as more important than the Linux code fix?
   <details><summary>Answer</summary>A disclosure that says atime is preserved when it isn't is an affirmative false statement in an evidentiary document. An unfixed side effect that is honestly disclosed can be explained in court; a false claim undermines the whole report.</details>

9. Give two reasons `OwnRunPaths` stores both the given and the real path of `--output`.
   <details><summary>Answer</summary>Symlinks (macOS `/tmp` → `/private/tmp`, `/var` → `/private/var`) mean the enumerator may report either form; and the given path is the one the operator and report use while the real path is what a volume walk encounters.</details>

10. Why is `UnenforcedLicenseGate` a singleton with a private constructor, not a `bool enforce = true` parameter?
    <details><summary>Answer</summary>A default parameter can be omitted by accident, which fails open. A named sentinel must be chosen deliberately, and every use can be found with grep. Null throws, so forgetting runs nothing.</details>

11. Why does `ZipEntryScanner` count central-directory records itself before constructing `ZipArchive`?
    <details><summary>Answer</summary>ZipArchive materialises every central-directory record up front, so a per-entry cap in the loop is too late. An archive with millions of tiny records would allocate gigabytes. Counting without allocating lets it skip the archive whole and disclose the skip.</details>

12. Why must a 48-bit NTFS reference with bits 32–47 set be rejected, not cast to `uint`?
    <details><summary>Answer</summary>Truncation silently produces a different, valid-looking entry number, so the parser would resolve the wrong file: confident false evidence. Rejecting it as a structural failure lets the caller fall back to the full index.</details>

13. Why does the PowerShell AMSI disclosure get recorded *before* the spawn?
    <details><summary>Answer</summary>The probe files are written as PowerShell starts, whether or not the query then succeeds, times out or fails. Recording first guarantees the disclosure exists even if the child throws.</details>

14. Why ship `libe_sqlite3` beside the binary instead of using `IncludeNativeLibrariesForSelfExtract`?
    <details><summary>Answer</summary>Self-extraction unpacks the native library into the running machine's temp folder on every launch, which is a write to the evidence machine. A sibling file on the tool medium avoids it.</details>

15. Four of the five 2026-09-28 findings share a property that explains why unit tests missed them. What is it?
    <details><summary>Answer</summary>They only show up on a real host (Linux atime, macOS symlinks, real disclosure vs reality) or under a real concurrency interleaving (cancel during spawn, parallel modules touching the same files and folders). Synthetic single-threaded fixtures don't exercise them.</details>

---

## 8. Hands-on exercises

All read-only. Run these on your dev machine or a VM snapshot, never on evidence.

1. **Watch relatime move an atime.** On a Linux VM, create a file in a hidden folder (the GNOME
   indexer touches `~/Documents`), set its atime into the past with `touch -a -d '2 days ago' f`,
   `stat` it, `cat` it, and `stat` it again. Then write a 10-line C or Python program that opens with
   `O_NOATIME` and repeat. Compare with what `ReadOnlyOpen.cs` does.
2. **Prove argument arrays.** Write a small .NET console app that runs `/bin/echo` with
   `ArgumentList.Add("a; touch /tmp/pwned")`, then the same with `Arguments = "a; touch /tmp/pwned"`
   and `FileName = "/bin/sh", Arguments = "-c \"echo a; touch /tmp/pwned\""`. Which ones create the
   file? Explain why in terms of who parses the string.
3. **Read a real footprint.** Run a scan of `crossplatform.osmetrics` into a scratch folder with your
   dev licence, open `footprint.json`, and classify every entry by `FootprintKind`. Find the
   self-execution paragraph and the "Report output root" line. Which entries were recorded *before*
   the action they describe?
4. **Audit a collector yourself.** Pick one collector in `src/ForenSight.Modules/linux/` and run the
   security-auditor checklist by hand: every file open (atime?), every spawn (argument array?
   recorded?), every length field read from the target (bounded?). Write down what you'd flag.
5. **Break `OwnRunPaths` on paper.** Given `--output /tmp/case` on macOS, list three paths an
   enumerator might produce for a file inside it, and check each against `IsOwn`. Then consider a
   Windows `--output` on a junction. What would `RealPath` do?
6. **Find every bypass.** Run `grep -rn "UnenforcedLicenseGate" src/ tests/` and confirm that no file
   under `src/` other than its definition references it. What would it mean if one did?

---

## 9. Further reading

- [NIST SP 800-86, *Guide to Integrating Forensic Techniques into Incident Response*](https://csrc.nist.gov/pubs/sp/800/86/final): the collection → examination → analysis → reporting model, with practical guidance on data sources.
- [ACPO *Good Practice Guide for Digital Evidence* v5 (PDF)](https://www.digital-detective.net/digital-forensics-documents/ACPO_Good_Practice_Guide_for_Digital_Evidence_v5.pdf): the four principles every UK practitioner is measured against. Short and worth reading in full.
- [ISO/IEC 27037:2012](https://www.iso.org/standard/44381.html): the international guideline for identification, collection, acquisition and preservation, written for first responders.
- [Daubert Standard, Cornell LII](https://www.law.cornell.edu/wex/daubert_standard): the five admissibility factors your tool's documentation is quietly answering.
- [NIST Computer Forensics Tool Testing (CFTT) programme](https://www.nist.gov/itl/ssd/software-quality-group/computer-forensics-tool-testing-program-cftt): how tools are independently validated, per version, and why ForenSight records its build.
- [OWASP OS Command Injection Defense Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html): the "separate data from command" rule, and the argument-injection caveat.
- [CWE-78: OS Command Injection](https://cwe.mitre.org/data/definitions/78.html) and [CWE-22: Path Traversal](https://cwe.mitre.org/data/definitions/22.html): the canonical weakness entries, with real-world examples and mitigations.
- [`open(2)` man page](https://man7.org/linux/man-pages/man2/open.2.html): the exact semantics of `O_NOATIME` and `O_CLOEXEC`, and when `EPERM` is returned.
- [`ProcessStartInfo.ArgumentList` (Microsoft Learn)](https://learn.microsoft.com/en-us/dotnet/api/system.diagnostics.processstartinfo.argumentlist): how .NET passes each element as one argument on every OS.
- [SharpFuzz](https://github.com/Metalnem/sharpfuzz): coverage-guided fuzzing for .NET with AFL++ or libFuzzer, the natural next step for ForenSight's parsers.
