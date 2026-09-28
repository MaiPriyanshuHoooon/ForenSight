# Chapter 5 — Signal vs noise: the Forensic Relevance Standard

**Why this chapter matters.** In early September 2026 a full Lab sweep of a Windows 11 test machine
produced **683,569 facts**. Almost none of them described anything a person did: 310,672 rows of
File Activity Timeline, 200,000 deleted `$MFT` records (exactly the cap, so the collector ran out of
budget on `.cat` and `.manifest` files before it reached a single user document), and 97,522 "PII
hits", 99.87% of which turned out to be NTFS journal byte offsets that happened to look like phone
numbers. Three rounds of work later the same machine produced **63,886** facts, then 29,304, then
26,087, with every seeded piece of attacker evidence still present
(`docs/MODULE-INTELLIGENCE-PASS.md`, "Phase 2 result"). No new collector was written to get there.
The work was deciding *what counts as evidence*, and that decision is harder than any parser. This
chapter explains the doctrine ForenSight settled on, the Forensic Relevance Standard in `CLAUDE.md`,
the theory behind it, the numbers that forced each rule, and the mistakes that nearly deleted real
evidence along the way.

## Learning goals

After this chapter you can:

- Explain precision, recall, the base-rate fallacy and alert fatigue, and say why a triage tool
  that is right about every individual row can still be useless.
- Apply the test from `CLAUDE.md` §1a ("if the person had been asleep, would this row still
  exist?") to a new artifact and defend the answer.
- Say, for any field you want to filter on, whether it names the **object**, the **actor** or the
  **writer**, and why only the first two can carry a filter (§1b).
- Choose between hard-excluding at collection and classify-then-drop, and explain the Medium+
  safety net and how it failed silently for weeks.
- Reason per sub-artifact instead of pattern-matching, using the 1,515-package Ubuntu example.
- Aggregate a multi-record event (auditd, sudo/PAM) into one row without losing any of the
  original record.
- Run a noise-reduction round the way the project runs one: measure first, write down what must
  survive, replay the rule, then pass a survival gate.

## Prerequisites

- [Chapter 1 — The problem](01-the-problem-digital-forensics-triage.md): what triage is and why
  on-scene time is precious.
- [Chapter 2 — Architecture](02-architecture.md): collectors, the fact store, analyzers, and the
  rule that collectors never score.
- [Chapter 4 — macOS & Linux internals](04-macos-linux-internals.md): journald, auditd, Spotlight,
  FSEvents. You will meet all of them here.

---

## 1. Theory, from zero

### 1.1 What "noise" means in forensics

A forensic collector reads an artifact (a log, a database, a filesystem table) and emits
**facts**: one structured row per record. Every row is *true*, in the sense that the record really
exists. The question is not "is this row correct?" but "does this row help an investigator answer
a question about the case?"

On a normal computer the operating system writes to its own files constantly. Windows services the
component store, macOS re-indexes Spotlight, Ubuntu's `systemd` rotates journals, browsers write
caches, cloud-sync daemons rewrite their databases. All of that leaves records in exactly the
places a forensic tool reads. Left alone, the machine's own housekeeping outnumbers the person's
activity by one or two orders of magnitude.

So "noise" in this project has a narrow meaning: **records that are accurate but describe the
machine talking to itself, not a person acting.** Noise is not wrong data. Wrong data is a *defect*
and gets fixed, never filtered (you will see why that distinction matters in §6).

### 1.2 The confusion matrix

Think of every row a tool shows as a prediction: "this is worth an investigator's attention". Each
prediction lands in one of four cells.

```
                         Actually relevant     Actually noise
                       +--------------------+--------------------+
  Tool shows it        | true positive (TP) | false positive (FP)|
                       +--------------------+--------------------+
  Tool removes it      | false negative (FN)| true negative (TN) |
                       +--------------------+--------------------+
```

Two ratios summarise the matrix:

- **Precision** = TP / (TP + FP). Of the rows shown, how many deserve attention? Low precision
  means the investigator wades through junk.
- **Recall** = TP / (TP + FN). Of the rows that deserve attention, how many were shown? Low recall
  means evidence was lost.

Every filter trades one against the other. Remove nothing and recall is perfect while precision
collapses. Remove aggressively and precision is perfect while recall quietly bleeds. In forensics
the two errors are **not symmetric**. A false positive costs the investigator a few seconds. A false
negative can cost the case, and nobody ever sees it, because a missing row does not announce itself.
The project's operator stated this directly when the deleted-file work started:
**"recall is worse than noise"** (`docs/NOISE-PROGRAMME-PHASES.md`, "RECALL TRACK").

### 1.3 The base-rate fallacy

Suppose a detector flags a record as suspicious with a 1% false-positive rate and a 99% detection
rate. That sounds excellent. Now suppose 1 record in 100,000 is actually malicious. Out of a
million records, about 10 are malicious and the detector finds roughly all 10. It also flags 1% of
the 999,990 innocent records: about 10,000 false alarms. The chance that any single flag is real is
about 10 in 10,010, or 0.1%.

That is the **base-rate fallacy**: ignoring how rare the thing you are looking for is. Stefan
Axelsson's 2000 paper applied it to intrusion detection and showed that the false-alarm rate, not
the detection rate, is what decides whether a detector is usable at all, because true events are so
rare. The same arithmetic applies to forensic triage. A Windows machine with 683,569 facts and a
few hundred that matter is an extreme low-base-rate problem. A rule that is "only" 99% precise on
the noise it keeps still buries the evidence.

The project hit this in its purest form with the proposed "rare executable" flag (flag binaries
seen only once, a standard SANS technique). On the real Windows host 291 of 487 distinct binaries
appeared exactly once, so "rarity" fired on 60% of them (`docs/NOISE-REDUCTION-PLAYBOOK.md` §4).
Without a fleet baseline to make rarity rare, the signal meant nothing.

### 1.4 Alert fatigue

When most flags are false, people stop reading flags. Security operations centres call this
**alert fatigue**: analysts facing high false-positive rates develop quick-dismissal habits and end
up closing real alerts too. Industry surveys regularly report that a large fraction of alerts are
never investigated at all. A triage report is not an alert queue, but it fails the same way. An
investigator facing 97,522 PII hits will not look at hit 97,523, and if one of the 97,522 was a real
card number, the tool had it and the investigator never saw it. Volume does not just waste time; it
actively lowers the chance that real evidence is noticed.

### 1.5 Signal detection theory

Psychologists formalised the same idea in **signal detection theory (SDT)**. An observer receives
an internal response that is higher, on average, when a signal is present than when only noise is.
Two things are measured separately:

- **Sensitivity (d′)**: how far apart the "noise" and "signal + noise" distributions are. This is a
  property of the *information available*.
- **Criterion**: the threshold the observer uses to say "yes". This is a *policy choice*.

```
   noise only          signal + noise
      ____                 ____
     /    \               /    \
    /      \      |      /      \
___/        \_____|_____/        \___
                  ^ criterion
       false alarms  |  hits
```

Moving the criterion only trades hits for false alarms along a fixed curve. To get *both* more hits
and fewer false alarms you must increase d′: find a feature that separates the populations better.

This is the most useful single idea in the chapter. Almost every good rule in the ForenSight noise
programme is a **d′ improvement, not a criterion change**. `Auto-Installed: 1` in apt's database,
`_kMDItemOwnerUserID` on macOS, the Windows Logon ID linking a logon to its logoff, a Solana address
being a real point on the ed25519 curve: each is a feature that separates evidence from noise far
better than "is it in `/usr`?" ever could. Every bad rule the project rejected was a criterion
change dressed up as insight ("hide type-3 logons", "hide uid 0").

### 1.6 Four ways to decide what to exclude

There are four families of mechanism, and the project ranked them by how hard they are for a
suspect to game and how fast they rot (`docs/RESEARCH-NOISE-EXCLUSION-TIER1.md` §B):

| Family | Example | Robustness |
|---|---|---|
| **Cryptographic identity** | the file's SHA-256 is in NIST's NSRL known-software set | Cannot be faked by renaming or moving. Weakness is coverage only. |
| **OS-maintained metadata** | apt's `Auto-Installed` marker; filesystem owner uid; Windows Logon ID | The OS or package manager asserts it, in a record the file itself cannot influence. |
| **Convention enforced by a framework** | SQLite `-wal`/`-shm` sidecars; the `.app` bundle suffix | Enforced on every write of that shape, on every host. |
| **Hand-built lists** | a denylist of paths or package names | Suspect-controllable (anyone can write into a "noisy" folder) and rots as vendors change. |

**Allowlists vs denylists.** An *allowlist* says "collect only these things" (KAPE's target files
work this way: anything not named is never touched). A *denylist* says "collect everything except
these things". Allowlists are precise but blind to artifact families nobody listed. Denylists see
everything but must be maintained forever and can be abused: hiding a file inside a directory the
tool is known to ignore is an old anti-forensics trick. ForenSight deliberately collects broadly and
filters centrally, so it lives in denylist territory, which is why it works so hard to replace name
lists with native signals from the top two rows.

### 1.7 Advanced: filters compose, and composition hides failures

Real pipelines chain several filters: a collector-time exclusion, then a classifier, then a drop
stage, then a report budget. Two properties of chains bite hard in practice:

1. **Recall multiplies.** If three stages each keep 99% of true evidence, the pipeline keeps
   0.99³ ≈ 97%. Small losses in each stage compound, and no single stage looks guilty.
2. **Empty looks like success.** If a stage silently stops working, the output simply has fewer
   rows. In forensics "fewer rows" is also what a clean machine looks like. A broken filter and a
   working filter on a quiet host are indistinguishable from the output alone.

The second property is why this project's disclosure rule exists: every removal is counted per
sub-artifact in the footprint log, and a rule that removed zero rows on a real sweep must be visible
as zero. You will see in §5 that this rule caught several filters that had never actually run.

---

## 2. The Forensic Relevance Standard, section by section

The Standard lives in `CLAUDE.md` under "The Forensic Relevance Standard". It is short, and each
paragraph exists because a measurement forced it. Here it is in the order a reader meets it.

### 2.1 §1 — What to keep: user intent and attacker execution

The Standard's first move is to name the *categories* that matter, grouped by what an investigator
asks:

- **User-generated data**: documents, scripts, archives in Desktop/Downloads/Documents/home
  directories, deleted and carved user files, encrypted containers.
- **Evidence of execution and user activity**: UserAssist, Prefetch, Amcache/Shimcache (filtered to
  non-standard binaries), LNK, Jump Lists, Shellbags, recent-file lists.
- **Identity and communications**: shell histories, browser data, chat and mail stores, Wi-Fi
  profiles, SSH keys, cloud-sync folders.
- **User-level persistence**: Run keys, cron jobs, scheduled tasks, launch agents.
- **Targeted scanning hits**: YARA, regex and PII hits *inside user files and non-system
  directories*.

That last qualifier ("inside user files and non-system directories") later decided a real bug
(§5.4, D-RESCUE-VENDOR).

### 2.2 §1a — Direct user interaction, not merely a user-controlled path

The first version of the idea was path-based: keep things under `/home`, `/Users`, `C:\Users`. It
turned out to be necessary but not sufficient. The worked example from a real macOS sweep:

- `Users/x/Downloads/Screenshot 2026-09-11 at 8.57.53 PM.png` — a person pressed a key.
- `Users/x/Pictures/Photos Library.photoslibrary/resources/cpl/cloudsync.noindex/…` — the
  `cloudphotod` daemon talking to its database.

Both live in the same home directory. Only one is evidence. The Standard therefore asks a narrower
question of every row:

> **Does this record an act a PERSON performed?** — opening, editing, saving, creating, deleting,
> downloading, renaming, moving, running, printing, sharing, plugging in, logging in.

and gives a heuristic that is easy to apply at the keyboard:

> **If the person had been asleep, would this row still exist?** If yes, it is machinery.

Machinery includes cloud-sync daemons, indexers and thumbnailers, backup and snapshot churn,
atomic-write staging and WAL/SHM/journal sidecars, and application auto-update, licence and
telemetry writes, even when every byte of the path is under a home directory.

**The exception, and it must be checked first.** A background record can be the *only* surviving
evidence that a user object existed: a sync log naming a file that has since been deleted, a backup
catalogue entry for a wiped volume. Then it is evidence, because the act it attests to was the
user's even though a daemon wrote it down. Exclude a daemon's bookkeeping; never exclude a daemon's
record of a user object nothing else in the scan accounts for.

### 2.3 §1b — Filter on the OBJECT or the ACTOR, never the WRITER

This is the most transferable lesson in the chapter, and it came from a near miss.

On macOS, Spotlight records `_kMDItemOwnerUserID`, the uid of the account that owns the indexed file.
Filtering rows whose owner uid is below 500 (system accounts) removed **65% of the Spotlight
artifact in one line**. Linux uses the same uid convention, so the obvious next step was to port the
rule. Measured on the real Linux sweep, the port would have been a catastrophe:

- journald's `uid` was **0 on 2,231 of 3,480 auth rows**. It looks exactly like "root noise". But
  the processes were `sshd-session` (2,019 rows) and `sudo`, which *run as root while authenticating
  or elevating a human*. Filtering uid 0 would have deleted every sudo command on the box, the single
  most valuable artifact a Linux triage produces.
- auditd's `login_uid` (auid) is the right *kind* of field, because it names the human who logged
  in and follows them through `su`/`sudo`. But its "unset" value `4294967295` appeared on 1,874 rows,
  and **1,746 of those were `event_type=login`**: auid is simply not assigned yet during the very
  login being recorded. Filtering "unset auid = daemon" would have deleted real logins, including the
  seeded ones.

The table from `CLAUDE.md` is worth memorising:

| Field | Describes | Safe to filter on |
|---|---|---|
| macOS `_kMDItemOwnerUserID` | the **owner of the file** (object) | yes |
| Linux journald `uid` | the **process that wrote the log line** (writer) | never |
| Linux auditd `login_uid` | the **human actor**, followed through su/sudo | only after checking its lifecycle |

Before keying any rule on a uid, SID, owner or account field, answer in one sentence: *does this
field name the thing acted on, the person who acted, or merely the code that wrote the record?* And
for an actor field, check whether it is unset *during* the event you care about. The Linux auth
giants therefore stayed unfiltered by ownership. That is recorded as a **decline**, a result, not a
gap waiting to be closed.

The same writer trap appeared on Windows. The Remote Desktop session events carried
`user_sid = S-1-5-18` (the SYSTEM account, the event log's writer) while the real user, session ID
and source address sat unparsed in nested XML. A rule on `S-1-5-18` would have hidden every RDP
session (`docs/NOISE-PROGRAMME-PHASES.md`, R3-D2).

### 2.4 §2 — What to exclude

The exclusion list is the mirror of §1: ambient OS logs with no user attribution, default OS binaries
and libraries (`System32`, `/usr/bin`, `/System/Library`) unless tampered or matching an IOC, OS temp
and installer caches (WinSxS, MSI cache, apt/brew/pip caches), and system caches (driver caches,
icon/thumbnail caches, generic crash dumps). The canonical failure the programme was started to fix:
the Linux Installed Applications list reported every distro-shipped package, hundreds of libraries
the user never chose.

### 2.5 §2a — Noise is removed, never hidden

An earlier build stamped noise rows with a class and left them in the output behind a "Show N
system-noise fact(s)" toggle. On 2026-09-13 the operator changed the policy: **system noise does
not ship in either output file**. The reasoning, recorded in `ScanRunner.cs` beside the drop call:
*"an investigator will not read 224,752 rows of OS churn to reach the 18,797 that describe a person,
and a record nobody reads is not evidence."*

That decision costs something real, and the code comment says so: `facts.json` stops being a
complete transcript of everything collected. So two mechanisms exist, and the choice between them is
about *where* removal is cheapest and *what safety net* it keeps:

```mermaid
flowchart LR
    T[Target system] --> C{Collector}
    C -- "pure OS self-talk<br/>(decided from path/record alone)" --> X[HARD-EXCLUDE<br/>never emitted]
    C --> S[(Fact store)]
    S --> A[Analyzers score facts]
    A --> N[NoiseClassifier stamps<br/>noise_class + noise_reason]
    N --> D{DropSystemNoise}
    D -- "stamped, and nothing<br/>scored Medium+ names it" --> R[removed, counted<br/>in footprint]
    D -- "unstamped, or rescued" --> O[facts.json + report.html]
```

**Hard-exclude at collection.** The record is never parsed or emitted. Use it for high-volume,
zero-intent noise that can be recognised from the path or record alone: kernel ring-buffer lines,
package caches, stock library directories, dpkg status-machine lines, distro plumbing packages,
application bundle interiors. It also saves scan time and memory. Its cost: there is no safety net,
because a fact that never exists cannot be scored.

**Classify, then drop.** `NoiseClassifier` (Gateway #19) adds `noise_class` and `noise_reason` to
matching facts. Later, `ScanRunner.DropSystemNoise` removes every stamped fact. Use this when the
judgement needs fields a collector cannot see, or when a shared rule file is easier to reason about
than a constant buried in one collector.

**What classification buys: the Medium+ floor.** A stamped fact that an analyzer scored **Medium
or above**, and every Critical finding, survives. So when a bucket is *suspect-writable* (temp
staging, `AppData`, `private/var/folders`, third-party sandboxes), classify rather than hard-exclude:
not to hide it, but so a YARA or hash hit planted there still surfaces. Everything the OS purely says
to itself can be hard-excluded outright.

Whichever mechanism is used, the removal is **disclosed per sub-artifact with counts** in the
footprint log.

### 2.6 §2b — Reason per sub-module; do not pattern-match

**Installed Applications collected 1,515 packages on a stock Ubuntu VM** (the measured audit says
1,515 in `MODULE-INTELLIGENCE-PASS.md`; a later sweep of the same module counted 1,573). Sample:
`3cpio`, `accountsservice`, `acl`, `adduser`, `adwaita-icon-theme`, `alsa-base`. Every one Ubuntu's
base system. Two of the columns were 100% constant (`status` = `install ok installed`, `source` =
`/var/lib/dpkg/status`), and no row carried an install time.

The tempting rule, "keep only manually-installed packages", is almost right and wrong in a way that
matters: **Firefox ships with Ubuntu**, so apt marks it auto-installed, but a suspect who browsed in
it has made it evidence. The rule that shipped (`541aadf`):

- **Keep** packages the user explicitly installed: not marked `Auto-Installed: 1` in
  `/var/lib/apt/extended_states`.
- **Keep** pre-installed packages that are *usable applications*: they own a desktop entry under
  `/usr/share/applications`. A human can launch it, so it is in scope.
- **Hard-exclude** everything auto-installed **and** without a desktop entry: libraries, fonts,
  icon themes, kernel modules.

A later measurement added one more native signal: Debian's *base system* (`Essential: yes`,
`Priority: required/important`) is absent from `extended_states` because it is nobody's dependency,
so `grep`, `dash`, `init` and `util-linux` initially appeared as "User-installed". Nobody installs
grep. Result on the real host: **1,573 → 88**, with two derived columns added (`install_type`,
`installed_on` read from `dpkg.log`).

Note that every signal here is one the OS already maintains (apt's marker, the freedesktop
convention, Debian's priority field). None is a list of package names someone typed. The playbook
states the reason: two drafts of a hand-written name regex on Windows were thrown out after they
matched the registry hives `SAM` and `BBI`, and then the word `go`.

### 2.7 §2c — One act, one row

**One thing a person did is ONE row.** Many formats decompose a single act into several atomic
sub-records that share an id, a pid or a timestamp. Emitting one fact per sub-record inflates the
count several times, buries the act in its own bookkeeping, and makes an artifact look busier than
the machine was.

- **auditd** writes `SYSCALL` + `PROCTITLE` (+ `CWD`, `PATH`, `EXECVE`, `AVC`) for one syscall, and
  `USER_ACCT` + `CRED_ACQ` + `LOGIN` + `USER_START` for one login: 7–10 rows per act.
- **sudo/PAM** writes `session opened` → `COMMAND=…` → `session closed` for one elevation, sharing a
  pid within seconds.

The rule: merge records that share a correlating key into one row that synthesises *who, what ran,
in what context, and whether it succeeded*, and carry `record_count` plus **every original
`raw_line`**, so 100% of the evidentiary record survives. Decode payloads while merging (auditd's
`PROCTITLE` is hex).

The question to ask of every artifact: *would an investigator call this one event or several?*
Sometimes the answer is several. The Linux inflation survey found 64 `ext4 Journal (Deleted)` rows
at one instant, but they were 64 distinct inodes: a real `rm -rf`, not one act logged 64 times.
Merging would have destroyed per-file evidence, so it was left alone.

### 2.8 §4 — Column intelligence

Filtering decides which rows ship. §4 decides what each row *says*:

- **A. Plain-language names.** Never `dwFileAttributes` or `mft_record_number`; decode flags and
  epochs, or show decoded beside raw.
- **B. Intelligence over raw dumps.** Derived columns: `Risk Indicator` ("Executed from Temp"),
  `Decoded Command Line`, `User Context` (uid/SID resolved to a name).
- **C. Prune low-value columns.** Drop columns that are constant or nearly always empty, unless
  chain of custody requires them. Every surviving column should answer who, what, when, where, or why
  it is suspicious.

And one hard boundary: **severity stays in the analyzer layer.** A collector's `Risk Indicator` is a
decoded *fact* ("path is under `/tmp`"), never a score.

§4C has a trap the macOS pass measured: "99% constant" is a *per-host* measurement.
`kMDItemIsShared`, `kMDItemEventIsCancelled` and `kMDItemIsAllDay` were 100% constant on the test
Mac and were **kept**, because their non-default value is real evidence on the next machine (a
shared note is communication; a cancelled event is a changed plan). What was dropped on the
constancy test is bookkeeping that carries no evidence in *either* state, such as `kMDItemRole`,
present on 353 rows and empty on all 353.

---

## 3. In ForenSight: the practical story

### 3.1 How a round is run

The Windows pass turned into a written procedure, `docs/NOISE-REDUCTION-PLAYBOOK.md`, so Linux and
macOS could repeat it instead of re-inventing it. Its shape:

1. **Get a real baseline first. Never plan against a fixture.** Run a full elevated sweep on the real
   host, then copy it somewhere the next sweep will not delete. "Every number in the plan, in every
   commit message and in every code comment comes from `python3` over that `facts.json`. A number
   nobody computed is a number nobody can defend."
2. **Plan per artifact**, demanding four things: the measured composition; which mechanism and why;
   **what must SURVIVE, named, with its count** (the paragraph to read first); and the projected
   before/after computed by *replaying the rule over `facts.json`*, not estimated. The planner is also
   told to flag anything that is a *defect* rather than noise.
3. **Build** with a premise check before the riskiest steps: "trace the field this rests on and
   answer whether it can be true for a malicious row". If the premise fails, do not build it.
4. **Survival gate.** Replay the new output and prove, by name and count, that seeded attack
   artifacts, user documents (compare the *set*, `lost: []`), negative-space evidence (failed logons,
   unlocated deleted records) and anything the new rule could have eaten are all still present.

"A count going down is the easy half. Every round ends with a survival gate, not a total."

### 3.2 The measured results, OS by OS

**Linux, Phase 1** (Ubuntu arm64 VM, full Lab sweep with content extraction):

| | Before | After |
|---|---:|---:|
| Total facts | 65,361 | 18,379 |
| System Journal (journald) | 18,315 | 933 |
| Auth / Logons (journald) | 15,446 | 6,199 |
| Audit Log (auditd) | 12,130 | 6,329 |
| Auth/Sudo Log | 5,435 | 0 (deduplicated into journald) |
| Document Content | 4,825 | 236 |
| Installed Applications | 1,570 | 88 |
| OCR runs | 1,348 | 50 |

Evidence preserved at every step: the `/tmp/.systemd-helper` cron backdoor running as root, 63
`pkexec` escalations, the `evidence2` account creation, 1,379 sudo commands with decoded command
lines, 1,488 logins, and every seeded PII identifier. The OCR line matters for speed: OCR is the most
expensive operation in the tool, and it had been spending most of its time transcribing Ubuntu's icon
theme.

**Linux, the §1a rounds** (after the Standard gained §1a/§1b/§2a/§2c): 16,321 → 11,848 (−27.4%), then
15,413 → **8,937 (−42.0%)**. auditd 4,920 → 1,190; ext4 deleted 2,482 → 712. Most of the −42% was
§2c aggregation, not suppression.

**Windows** (Windows 11 Pro ARM64): **683,569 → 63,886 (−91%)**, then 29,304, then 26,087. File
Activity Timeline 310,672 → 17,320; `$MFT (Deleted)` 200,000 (the cap) → 798; `$UsnJrnl` 165,837 →
31,568; PII Hit 97,522 → 73 once the journal-offset exemption landed. Later, on a real x64 laptop,
round two's survival gate: **136,881 facts collected → 84,189 dropped → 52,692 shipped**, −41.7% on
the common subset, with Jump Lists and the other "user interaction by definition" artifacts unchanged
to the row.

**macOS** (real Apple Silicon Mac): the first baseline was 162,067 facts, 62% of them Spotlight.
Round one pushed the total *up*, to 305,765, because `FSEvents` had been returning **zero** facts on
every real Mac since it was written and now returned 199,290. Every other artifact shrank and the
report still got 14% smaller. A later round took FSEvents from 160,920 to about 37,300 by
hard-excluding application-bundle interiors (99,286 rows, 88,417 of them *one* Ableton update
staging a copy of its bundle beside a backup) and vendor factory content, with **zero** matches under
Desktop, Documents, Downloads, Pictures, Movies or Music.

### 3.3 The obvious rule was wrong, again and again

The single most reliable pattern in the programme is that the textbook answer failed on real data,
and measurement, not review, caught it.

- **"Hide logons by type."** Standard DFIR advice treats type-3 (network) logons as background. On the
  real host all 1,076 type-3 rows were the human's own SSH sessions. The test is the *principal*, not
  the type.
- **"Flag $SI-created-before-$FN-created as timestomping."** The classic tell fired on **85.27%** of
  real Windows records, because setup and servicing preserve a package's original timestamps. A flag
  that fires on 85% of rows is a second noise source. Measured and rejected.
- **"Scope deleted-file recovery to `$Recycle.Bin` + `Users\*`."** It would have dropped 417 of 798
  records (the unlocated ones, which are exactly the `rm -rf` signature) and `$Recycle.Bin` yielded
  zero on the real host.
- **"Drop Spotlight's OS catalogue on the `com.apple.*` bundle id."** It would have deleted 353
  contacts, 204 calendar events and 35 notes. The bundle id names the *writer* (§1b); the content type
  names the *object*, and that is what the shipped rule keys on (Spotlight 1,984 → 671).
- **Two proposals in the plan itself** were caught by the builder's premise check. One rested on a
  field, `binary_path_outside_system_dirs`, that tests only the *whole* `\Windows` tree, so a service
  at `C:\Windows\Temp\evil.exe` read `False`. The other was a plain `StartsWith("\Microsoft\")` that
  `\Microsoft\Windows \Defender\evil` (note the trailing space) satisfies.
- **Declining is a valid outcome.** `.mof` (WMI persistence) and `.dat` (`wallet.dat`) were both
  proposed as noise extensions and refused.

### 3.4 When "no noise left" was wrong

After Linux round one, round two was planned against an 11,570-fact exhibit and concluded that its
eleven steps would change the total by **zero**. The checklist then said: *do not open a Linux round
three looking for rows to hide*. That conclusion was falsified twice. The exhibit had been measured
with the two biggest artifacts truncated: `audit.log` had rotated to `audit.log.1` and the collector
read only the active file. The artifact looked clean because 90% of it was missing. The lesson now
written into the checklist: **before concluding an artifact is clean, prove you are looking at all of
it.** And "no rows to hide" is not "no work to do": an exhibit with no filterable noise can still be
several times inflated by §2c.

### 3.5 Aggregation, measured

- **auditd**: 15,705 records were 10,510 real events. After aggregation and the `res=success'`
  parser fix (auditd's `msg='…'` wrapper left a trailing quote, so *every* outcome had parsed as null),
  15,705 → 8,526 (`3232c1f`).
- **sudo**: 2,752 PAM session records surrounded 1,371 real commands. The first attempt keyed on the
  user and merged only 156 rows, because the `COMMAND=` line names the *invoking* user while the PAM
  session pair names the *target* (root). Keying on pid fixed it: 16,068 → 5,918.
- **Windows logons**: 4624 → 4672 → 4634/4647 are one session tied by Windows' own Logon ID. But 4672
  names the session in `SubjectLogonId` and the others in `TargetLogonId`, so a single-field key
  merged none of the 2,952 4672 records "while looking like it worked". 9,896 → 4,085.
- **`$UsnJrnl`**: NTFS writes one record per reason-mask change, so one save is `FileCreate` →
  `DataExtend|FileCreate` → … → `Close`. Grouped by file reference and closed by the journal's own
  `USN_REASON_CLOSE`: 97,410 → 24,502.
- **PowerShell**: 866 script-block fragments became 102 readable scripts.

---

## 4. In the code

### 4.1 Native signals in the Linux package filter

`src/ForenSight.Modules/linux/LinuxOsMetricsCollector.cs:154`

```csharp
internal static bool IsInvestigatorRelevantPackage(
    string? name, bool isBaseSystem, IReadOnlySet<string> autoInstalled, IReadOnlySet<string> withDesktopEntry)
{
    if (string.IsNullOrEmpty(name)) return false;
    // Launchable wins outright: a stock browser or calculator the suspect could have used is
    // evidence however it arrived on the machine.
    if (withDesktopEntry.Contains(name)) return true;
    // ... Nobody installs grep.
    if (isBaseSystem) return false;
    return !autoInstalled.Contains(name);                // a person actually asked for it
}
```

Read the order: *launchable* is checked first and wins outright, so Firefox survives even though apt
calls it auto-installed. Only then is the base system dropped, and only then does apt's marker
decide. `autoInstalled` comes from `ReadAutoInstalledPackages` (line 72), a tiny RFC822 stanza parser
over `/var/lib/apt/extended_states`, the same file `apt-mark showmanual` reads.
`ReadPackagesWithDesktopEntries` scans `/var/lib/dpkg/info/*.list` for owned files under
`/usr/share/applications/` with no package-manager invocation (a spawn would be a footprint). The
method also discloses its own failure mode: if `/var/lib/dpkg/info` is missing, nothing is excluded
on that basis, "broader than it would otherwise be, never narrower". That is the correct direction to
fail in.

### 4.2 Aggregating auditd

`src/ForenSight.Modules/linux/LinuxAuditCollector.cs:194-203`

```csharp
// Keyed on the INSTANT, not on auditd's serial. auditd spends a fresh serial on each
// sub-record of one act -- a login is USER_ACCT, CRED_ACQ and USER_START with three
// serials at the same millisecond -- so keying on the serial left one act spread across
// three rows.
//
// The pid is NOT part of the key: CWD and PROCTITLE carry no pid at all, and adding it
// would strand them away from the SYSCALL they describe. ...
var eventKey = $"{epochSec}.{epochMsec}";
```

Notice this is more subtle than `CLAUDE.md`'s shorthand "correlate on (timestamp, serial)". The
class doc comment (line 21) still says that, and it is true that the serial must never be used
*alone* because it resets and collides. But the real host showed auditd giving each step of a login
its own serial within the same millisecond, so the shipped key is the instant, followed by a split
when records in one millisecond name different processes, and a second pass that chains login steps
by pid. When code and doctrine disagree, the code's comment tells you which measurement won.

`DecodeProctitle` (line 858) turns the hex argv into a command line: odd length or non-hex means
"already plain text", otherwise hex-decode and replace the NUL separators with spaces. auditd hex-encodes
`proctitle` deliberately so a user cannot inject text that fools the log parser; decoding it at merge
time gives the investigator the command that ran.

### 4.3 Aggregating sudo

`src/ForenSight.Modules/linux/LinuxAuthCollector.cs:104-114`

```csharp
internal static List<Fact> AggregateSudoSessions(List<Fact> facts, out int merged)
{
    merged = 0;
    // pid alone is not an identity -- pids are reused -- so it is bucketed by the day, ...
    // The USER is deliberately NOT part of the key: the COMMAND line names the INVOKING user
    // (priyanshu) while the PAM pair names the TARGET (root), so keying on it matched nothing at all.
    static string GroupKey(Fact f) =>
        $"{f.Fields.GetValueOrDefault("pid")}|" +
        $"{(f.Fields.GetValueOrDefault("timestamp_utc") ?? "").Split('T').FirstOrDefault()}";
```

The survivor is the `COMMAND` row. It gains `session_state` (`"Opened → Executed → Closed"`),
`elevated_to` (the target user from the PAM pair: "priyanshu ran X as root"), `record_count`, and a
`raw_line` that joins every original line, command first. An orphan open or close with no command is
**kept as its own row**, because an elevation whose command is unaccounted for is the more
interesting case, not less.

### 4.4 The classifier never removes

`src/ForenSight.Modules/analyzers/NoiseClassifier.cs:127` is the entry point. Its loop begins:

```csharp
foreach (var fact in facts)
{
    if (fact.Severity is not null and not Core.Severity.Low)
    {
        result.Add(fact);
        continue;
    }

    var matched = MatchPathRule(fact, applicable);
    if (matched is not null)
    {
        churnCounts[matched.Rule.Id] = churnCounts.GetValueOrDefault(matched.Rule.Id) + 1;
        result.Add(WithNoise(fact, ClassSystemChurn, matched.Reason));
        continue;
    }
    // then principal, directory-record, engine-lifecycle, stock-service, stock-task ...
```

Each branch returns a *new* fact with two extra fields; nothing is removed here. Counts are kept per
rule so they can be disclosed. The path rules live as data in
`src/ForenSight.Modules/Resources/noise-rules.json`, replaceable wholesale by a sidecar copy (the UAC
lesson: rules are data, not constants). A rule can be scoped by `os` and by `sub`, one sub-artifact.
`noise-rules.json:107-113` shows why `sub` exists:

```json
{
  "id": "appstate-uwp-packages-timeline",
  "os": "Windows",
  "sub": "File Activity Timeline",
  "glob": "**/AppData/Local/Packages/**",
  "reason": "Per-user UWP/MSIX application state ... Scoped to this one artifact: the same
             directory holds the Edge/Chrome profiles, PSReadLine's console history and the
             Recent/LNK store, and the modules that read those are never classified by this rule."
}
```

An unscoped rule on `AppData\Local` would have silently removed the browser and shell-history
modules' findings. The playbook turns this into a standing rule: any rule touching a user-reachable
path needs `"sub"` scoping.

`AnalysisPostPass.Apply` (`src/ForenSight.Modules/analyzers/AnalysisPostPass.cs:20`) is the single
thing both the CLI and the GUI pass to `ScanRunner`. It exists because originally only the CLI passed
the classifier; a GUI scan produced a report with no noise classification at all.

### 4.5 The drop and its rescue

`src/ForenSight.Core/ScanRunner.cs:1113` onward:

```csharp
static bool Scored(Fact f) =>
    f.Severity is not null and not Severity.Low || f.Classification == FactClassification.ThreatAnomaly;
...
static bool RescueBar(Fact f) => f.Severity is not null and not Severity.Low;      // line 1138
...
static bool RescuableStamp(Fact f) =>                                                  // line 1180
    !(f.Fields.TryGetValue("noise_reason", out var reason)
      && reason is not null
      && reason.Contains("vendor-pay", StringComparison.OrdinalIgnoreCase));
...
if (Noise(fact) && !Scored(fact))                                                      // line 1203
{
    if (ScoredElsewhere(fact)) { rescued++; kept.Add(fact); continue; }
    dropped[(fact.ModuleId, fact.SubArtifact)]++;   // counted per sub-artifact
    continue;
}
kept.Add(fact);
```

Three predicates, three different questions:

- `Scored` asks *may this fact itself be dropped?* An analyzer's own finding (`ThreatAnomaly`) always
  ships, even at Low.
- `RescueBar` asks *can this finding protect another row?* Only Medium and above, exactly what §2a
  promises.
- `RescuableStamp` asks *is this row even eligible for rescue?* A vendor-payload stamp is not.

`ScoredElsewhere` builds sets of the paths **and hashes** named by any Medium+ finding and keeps a
stamped row that shares one. An empty path never matches, or one pathless finding would exempt every
pathless row. The next section explains why each of those lines exists.

---

## 5. Common mistakes and how we caught them

### 5.1 The safety net that never fired (FINDING-SCORED-FLOOR)

The original drop kept a stamped fact only if `Scored(fact)` held. Read that with Chapter 2's rule in
mind: **collectors always emit `Severity = null`**, and no analyzer ever writes a severity back onto a
source fact (`grep -rn "with { Severity" src/` returned zero matches). Analyzers build *new* findings.
So `Scored` could never be true for a collector row, and the floor that justified "remove, not hide"
had never saved a single row. Measured on a real Linux sweep: of 900 facts for which `Scored` held,
893 came from `analyzers.keywordhash`, 6 from `analyzers.liveioc`, 1 from `analyzers.posture`, and
**zero from any collector**. A known-bad hash on a file in a suspect-writable path produced a finding
that survived, while the row describing the file (name, timestamps, size) was deleted.

Fixed in `adc4d68`: rescue a stamped row when a scored finding names the same path; later extended to
hashes, because 2,586 of 3,563 deleted `$MFT` records have no resolved path. The first real-host
measurement of the fix found the rescue fired **zero** times, and that zero was reported as a null
result rather than absorbed: on that host, stamped rows (deleted inodes, system-tree documents) and
scored rows (PII in user files) simply did not overlap.

### 5.2 One predicate, two meanings (M-FINDING-2)

After the fix, the macOS sweep showed 14 rescues, which looked like success. Reading the rescue
*detail* instead of the *count*: 11 were driven by a **Low** keyword hit, and 21 of 507 exempted paths
had no Medium+ scorer at all. `Scored` had been reused to build the rescue set, and its
`ThreatAnomaly` arm let any finding, even Low, protect a row, while the footprint disclosure promised
"Medium or above". The code was over-keeping (the safe direction for recall), but the disclosure an
investigator reads was overstating its own threshold, which in a tool whose disclosures are the
evidentiary record *is* the bug. The fix split out `RescueBar`; rescues went 14 → 3, all Medium+.
The general lesson recorded there: *when a helper is reused in a second place, re-ask what it means
there, not just whether it compiles.*

### 5.3 Rules that were correct and never ran

Four Windows features were correctly written and had never once run on real data
(`NOISE-PROGRAMME-PHASES.md`, round three). The clearest:
`ContentExtractionModule` published each fact during its walk and filtered afterwards. `ScanRunner`
de-duplicates by *reference*, and the filter returned new instances, so the stamped copy was dropped
and the unstamped original shipped. Measured: 5,454 stamped, 1,019 vendor-root rows shipped anyway
(72% of the artifact), and 286 paths present twice. Fixed in `913994c` ("filter before publishing").
Only the operator reading the report and noticing vendor packages in Document Content started the
investigation. Degrade-to-empty design means a broken filter produces a plausible report.

### 5.4 The rescue resurrected copyright notices (D-RESCUE-VENDOR)

After that fix, 93 of 425 vendor-root rows still shipped, rescued by 178 Medium PII hits. Every hit
was an **email address in a copyright header**: `kenw@sybase.com` in antiword's ISO-8859 tables, the
Vim maintainers in `vim91/doc`. The engine was right that they were email addresses. They were not a
suspect's contacts. §1 already said targeted hits count "inside user files and non-system
directories", so a vendor-payload stamp was made non-rescuable (`RescuableStamp` above) while
suspect-writable buckets still rescue normally. Result on the host: vendor-root rows 1,019 → 93 → 0.

### 5.5 Classifying a parser defect as noise

194 Shimcache rows held an undecoded binary blob in the path column. Hiding them would have buried a
decoding bug; they were fixed instead. Similarly, Spotlight path reconstruction succeeded on **zero of
100,874** rows on the first macOS baseline. The checklist refused to filter until the parser was
fixed, because "0 of 100,874 is not 'some records lacked a parent', it is reconstruction that never
works". The cause turned out to be one field: the record prefix holds four varints, and the parser
emitted a per-record insertion counter as `parent_id` (the tell: 50,006 distinct parent values across
50,006 rows). Also on Linux, `ext4 Journal (Deleted)` was decoding erased inode slots as files: 2,200
rows with a deletion time of `2106-02-07T06:28:15` (that is `0xFFFFFFFF` as a 32-bit time), 2,244 with
65,535 links. That was a correctness bug that *fabricated* evidence, fixed first.

### 5.6 Renaming a field re-broke an exemption

The Windows PII flood came from the `usn` field (journal byte offsets counting through the 10-digit
phone range). The fix exempted `usn`. In the same session a separate change renamed `usn` to
`first_usn`/`last_usn`, and the exemption silently stopped applying. Only the real-host run caught it.
Rule: grep the analyzers for any field name you rename.

### 5.7 Stale prose

Look again at the `reason` text in the `noise-rules.json` excerpt above: it says the rows are
"REMOVED from this run's output, not hidden", and two sentences later that they are "in facts.json in
full and one click away here", which described the old toggle policy. A disclosure string that
contradicts itself is a small bug with real consequences in court, and "stale §2a comments" is an open
item in the phases file for exactly this reason.

---

## 6. Terms

| Term | Plain-English meaning | Where it shows up in ForenSight |
|---|---|---|
| Noise | Accurate records of the machine talking to itself | Everything `NoiseClassifier` stamps or a collector hard-excludes |
| Defect | Wrong data (a parser or logic bug) | Fixed, never filtered: Shimcache blob, Spotlight parent ids, ext4 sentinels |
| Precision / recall | Share of shown rows that matter / share of rows that matter that were shown | The survival gate is a recall check; the fact count is a precision proxy |
| Base rate | How common the thing you look for is | Why a 1%-false-positive rule still floods a 683,569-fact exhibit |
| Alert fatigue | People stop reading flags when most are false | The 97,522 PII hits nobody would have read |
| d′ (sensitivity) | How well a feature separates signal from noise | apt's marker, owner uid, Logon ID: good features |
| Criterion | Where you set the "yes" threshold | "Hide type-3 logons": a threshold, not a better feature |
| Allowlist / denylist | Collect only listed / collect all but listed | KAPE targets vs `SystemPathExclusions` |
| Native signal | A marker the OS itself maintains | `extended_states`, desktop entries, `Essential: yes` |
| Object / actor / writer | The thing acted on / the person / the code that logged it | §1b: filter only on object or (lifecycle-checked) actor |
| Hard-exclude | Never emit the record | Installed Applications plumbing, bundle interiors |
| Classify-then-drop | Stamp `noise_class`, remove later | `NoiseClassifier` + `ScanRunner.DropSystemNoise` |
| Medium+ floor / rescue | A stamped row survives if a Medium+ finding names its path or hash | `RescueBar`, `ScoredElsewhere` in `ScanRunner.cs` |
| Aggregation (§2c) | Merge sub-records of one act into one row | auditd, sudo/PAM, 4624/4672/4634, `$UsnJrnl` |
| `record_count` / `raw_line` | How many originals were merged / all original lines | Every aggregated row |
| Survival gate | Proving named evidence is still present after a rule | Every round's final step |
| Footprint disclosure | Per-sub-artifact counts of what was removed and why | `footprint.json`, report |
| `sub` scoping | Limit a path rule to one sub-artifact | `noise-rules.json` AppData rules |

---

## 7. What we could have done differently

**Allowlist collection, like KAPE.** KAPE's targets name exactly what to collect, so there is almost
nothing to filter. It is fast and precise, and it is blind to anything nobody wrote a target for.
ForenSight chose broad collection plus central filtering, and paid for it with a months-long noise
programme. The payoff is that FSEvents, Spotlight and `$UsnJrnl` evidence that no target list names
is still found. If you rebuilt this for a single, narrow customer (say, CSAM triage) a KAPE-style
target list plus Magnet OUTRIDER's approach (size prefilter, then hash match against an
operator-supplied known-bad set) would be simpler and arguably better. For a general tool, the
project's choice stands.

**Keep hiding instead of removing.** The earlier toggle kept `facts.json` a complete transcript.
Removal made the output readable but put all the weight on the Medium+ rescue, which (§5.1) did not
work for weeks. A middle path worth considering next time: write the dropped rows to a separate,
clearly labelled `noise.jsonl` in the output folder, excluded from the report, so the record is
complete and the exhibit is clean. That costs disk space on the output drive, not on the target.

**A stable fact identity.** The rescue matches by path and hash because `Fact` has no id. A stable id
per fact, with analyzers referencing the source id, would let the floor reach pathless, hashless
rows. It was considered (W-FINDING-2 options 2 and 3) and deferred.

**Invest in native signals earlier.** The research doc lists owner SID on Windows (via `$Secure`) and
file uid/gid on Linux as unbuilt tier-1 signals. The macOS owner rule removed 65% of an artifact in
one line. Starting with "what does the OS already record about who owns this?" before writing any
path rule would have saved rounds.

**Measure recall directly.** The survival gate checks seeded artifacts, which is a sample. A planted
corpus of known user activity per OS (the project has VM seed scripts) scored automatically as recall
per artifact would turn the gate into a number that regresses visibly.

**Industry comparison.** Velociraptor puts exclusion regexes in each artifact's parameters, so each
artifact author decides; plaso uses filter files; Autopsy uses NSRL to hide known files. None of them
publishes a general "OS noise" rule set, which is why this project had to build its own, and why it
leans on measurement rather than borrowed lists.

---

## 8. Self-check

1. What is the difference between noise and a defect, and why does it matter which one you call it?
   <details><summary>Answer</summary>Noise is accurate data about machine activity; a defect is wrong data. Filtering a defect hides a bug (the Shimcache blob, 0-of-100,874 Spotlight paths), so defects are fixed, never classified.</details>
2. Define precision and recall. Which does a survival gate protect?
   <details><summary>Answer</summary>Precision = shown rows that matter / shown rows; recall = relevant rows shown / all relevant rows. The survival gate protects recall.</details>
3. A rule removes 99% of noise and 1% of evidence. Why might it still be a bad rule?
   <details><summary>Answer</summary>Evidence is rare and asymmetric in cost; a 1% recall loss can be the one row that matters, and nobody sees a missing row. Also, in a chained pipeline small recall losses compound.</details>
4. State the §1a heuristic and its exception.
   <details><summary>Answer</summary>"If the person had been asleep, would this row still exist?" If yes, it is machinery. Exception: a background record that is the only surviving evidence of a user object (sync log naming a deleted file) is evidence.</details>
5. Why was porting the macOS `_kMDItemOwnerUserID < 500` rule to journald's `uid` wrong?
   <details><summary>Answer</summary>The macOS field names the file's owner (object); journald's uid names the process that wrote the line (writer). sshd-session and sudo run as root while acting for a human, so uid 0 covered 2,231 of 3,480 auth rows including every sudo command.</details>
6. Why is auditd's `login_uid` still unsafe even though it names the actor?
   <details><summary>Answer</summary>Its lifecycle: it is unset (4294967295) during the login being recorded, 1,746 of 1,874 unset rows were logins.</details>
7. When should you classify rather than hard-exclude?
   <details><summary>Answer</summary>When the location is suspect-writable (temp, AppData, sandboxes), or the decision needs fields the collector cannot see. Classification keeps the Medium+ rescue; hard-exclude has no safety net.</details>
8. Why did the Installed Applications rule keep packages with a desktop entry even if auto-installed?
   <details><summary>Answer</summary>A pre-installed app the suspect used (Firefox) is evidence; a desktop entry means a human can launch it.</details>
9. Why was the sudo aggregation keyed on pid and not user?
   <details><summary>Answer</summary>The COMMAND line names the invoking user and the PAM pair names the target (root); keying on user matched almost nothing (156 vs 1,379).</details>
10. What must an aggregated row carry so no evidence is lost?
    <details><summary>Answer</summary>`record_count` and every original `raw_line`, plus decoded fields (who, what, context, outcome).</details>
11. Explain why the §2a Medium+ floor never fired before `adc4d68`.
    <details><summary>Answer</summary>It checked the stamped fact's own severity, but collectors always emit null severity and analyzers create new findings rather than scoring the source row, so the condition could never be true for a collector row.</details>
12. What did M-FINDING-2 get wrong, given that it only over-kept rows?
    <details><summary>Answer</summary>The disclosure promised a Medium+ bar while Low findings were rescuing rows; a disclosure that does not match the code is itself the defect in an evidentiary tool.</details>
13. Why can "drop columns that are 99% constant" delete evidence?
    <details><summary>Answer</summary>Constancy is per host; a flag like kMDItemIsShared is constant on one Mac but its non-default value is evidence on another.</details>
14. In SDT terms, what kind of change is "hide all type-3 logons", and what is the better alternative?
    <details><summary>Answer</summary>A criterion shift on a weak feature; better is a higher-d′ feature, the principal (who logged on), which the host data showed separates the human's SSH sessions.</details>
15. Why must noise rules and the malware pipeline never share an exclusion list?
    <details><summary>Answer</summary>Attackers hide in System32 precisely because it is noisy; a file can be churn in the timeline and a Critical hit in the malware pipeline. Sharing lists recreates the blind spot.</details>

---

## 9. Hands-on exercises

All read-only; never run against evidence.

1. **Classify five fields.** Open `src/ForenSight.Modules/linux/LinuxAuditCollector.cs` and list every
   field the aggregated row emits. For each, write "object", "actor" or "writer", and whether it is
   ever unset during the event it describes.
2. **Replay a rule.** On any `facts.json` from a VM sweep, write a 20-line Python script that applies
   one `noise-rules.json` glob to one sub-artifact and prints the before/after count and the ten most
   common surviving directories. Then write down, before looking, what must survive.
3. **Break the rescue.** In a scratch branch, change `RescueBar` back to `Scored` and run
   `dotnet test tests/ForenSight.Tests --filter A_low_severity_finding_does_not_rescue_the_row_it_names`.
   Watch it fail, then revert. This is mutation testing: proving a test actually guards the line.
4. **Apt signals by hand.** On an Ubuntu VM run `apt-mark showmanual | wc -l`, then count packages
   that own a file under `/usr/share/applications` with
   `grep -l '^/usr/share/applications/.*\.desktop$' /var/lib/dpkg/info/*.list | wc -l`. Compare to the
   88 the collector reported and explain any gap.
5. **Find an inflated artifact.** Pick any sub-artifact with 1,000+ rows in a sweep, group by
   timestamp (to the second) and pid if present, and report the largest groups. Decide: one act or
   many? Write the §2c argument either way.

---

## 10. Further reading

- [Stefan Axelsson, "The Base-Rate Fallacy and the Difficulty of Intrusion Detection" (ACM TISSEC, 2000)](https://dl.acm.org/doi/10.1145/357830.357849) — the classic argument that false-alarm rate, not detection rate, decides usability.
- [Precision and recall (Wikipedia)](https://en.wikipedia.org/wiki/Precision_and_recall) — clear definitions and the relationship to the confusion matrix.
- [Signal Detection Theory handout, David Heeger (NYU)](https://www.cns.nyu.edu/~david/handouts/sdt/sdt.html) — d′ versus criterion with diagrams; the best short introduction.
- [Rapid7, "What Is Alert Fatigue in Cybersecurity?"](https://www.rapid7.com/fundamentals/alert-fatigue-cybersecurity/) — the human side of too many false positives.
- [NIST National Software Reference Library](https://www.nist.gov/itl/csd/secure-systems-and-applications/national-software-reference-library-nsrl) — the known-good hash corpus and how forensic tools use it to eliminate known files.
- [KAPE `!SANS_Triage.tkape` target](https://github.com/EricZimmerman/KapeFiles/blob/master/Targets/Compound/!SANS_Triage.tkape) — an allowlist triage design, with comments explaining what was left out and why.
- [Red Hat, "Understanding Audit Log Files"](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/7/html/security_guide/sec-understanding_audit_log_files) — how one audit event becomes several records, and why `proctitle` is hex.
- [freedesktop.org Desktop Entry Specification](https://specifications.freedesktop.org/desktop-entry/latest/) — the convention the Installed Applications filter relies on.
- [`apt-mark(8)` manual](https://manpages.debian.org/stable/apt/apt-mark.8.en.html) — `showmanual`/`showauto` and the auto-installed marker.
- In this repo: `docs/NOISE-REDUCTION-PLAYBOOK.md` (the procedure), `docs/RESEARCH-NOISE-EXCLUSION-TIER1.md` (how tier-1 tools do it), `docs/NOISE-PROGRAMME-PHASES.md` (every finding, including the ones summarised here).
