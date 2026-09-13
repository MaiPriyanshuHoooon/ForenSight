# Research — how tier-1 triage tools exclude system noise, and the gap against ForenSight

**Research and specification only. No C# written, no collector touched, per the task brief.**
Read first: `CLAUDE.md` §1, §1a, §2, §2a, §2b, §2c, §4; `docs/PLAN-SYSTEM-NOISE-FILTERING.md` §11 (the
user-interaction standard, already applied to macOS FSEvents — not re-derived here);
`docs/NOISE-REDUCTION-PLAYBOOK.md`; `docs/MODULE-INTELLIGENCE-PASS.md`.

This document answers a different question than §11. §11 took CLAUDE.md's own doctrine and applied it,
by hand, to one OS's data. This document goes outward: what do the tools Planning.md names as the
field's baseline (KAPE, OUTRIDER, Velociraptor, UAC, AutoMacTC, mac_apt, plaso, Autopsy, CyLR, FastIR,
NSRL) actually *do*, mechanically, to keep signal-to-noise high — and where does that leave gaps this
codebase hasn't closed yet.

---

## A. What the field does, per tool

### KAPE (Eric Zimmerman) — curated inclusion, not automatic exclusion

KAPE's `.tkape` Targets are an **allowlist by construction**: a target lists the exact files/paths to
collect, so anything not listed is never touched at all — the opposite of ForenSight's model (collect
broadly, then classify or hard-exclude). The compound triage target
[`!SANS_Triage.tkape`](https://github.com/EricZimmerman/KapeFiles/blob/master/Targets/Compound/!SANS_Triage.tkape)
composes ~23 named targets (Antivirus, EvidenceOfExecution, LNKFilesAndJumpLists, RegistryHives, SRUM,
ScheduledTasks, WebBrowsers, WindowsTimeline, and others) and its own comments state what was
**deliberately left out and why**: Recycle Bin *data files* (as opposed to the `$I`/`$R` index),
Outlook PST/OST, and cloud-storage user files are excluded from the triage target specifically because
"they have the potential to return large amounts of data" — a volume/turnaround-time judgment, not a
relevance judgment. The mechanism is human curation of a static target list, re-published per artifact
family as the format changes; there is no per-file "is this noise" rule at collection time, because
the whole point of a Target is that anything not named in it is never opened.
[Source](https://raw.githubusercontent.com/EricZimmerman/KapeFiles/master/Targets/Compound/!SANS_Triage.tkape)

**Robustness class:** curated **allowlist**, hand-maintained. Extremely precise (zero false positives
by construction — you only ever get what's named) but rot-prone the other direction: a new artifact
family with real evidentiary value is invisible until someone writes a new `.tkape` entry for it.
ForenSight's architecture is the mirror image on purpose (Planning.md's "collect broadly, filter
centrally" was chosen over a KAPE-style target list) — this is a real, useful contrast, not a
deficiency on either side.

### Magnet OUTRIDER — hash-matching against provided sets, not general OS-noise suppression

Reading OUTRIDER's own documentation
([Magnet Forensics docs](https://docs.magnetforensics.com/docs/outrider/html/Content/en-us/outrider/magnet-outrider.htm),
[MAG24 hashing blog post](https://www.magnetforensics.com/blog/mag24-hashing-and-matching-for-triage-with-vics-and-caid-in-magnet-outrider/)),
**there is no documented general "OS system noise" filter** — its stated filtering mechanism is
narrower and different in kind: a **file-size prefilter** followed by MD5/"MAG24" hash matching against
an *operator-supplied* hash set (VICS/CAID for CSAM, or a custom list of files of interest), so a
full-content hash is only computed for files whose size already matches a target in the set. This is a
speed optimization for finding **known-bad** content quickly, not a mechanism for suppressing
**known-good** OS files — OUTRIDER's later-stage keyword/regex filtering
([feature blog](https://www.magnetforensics.com/resources/using-outriders-new-features-to-create-your-own-triage-workflows/))
narrows the *result set* after a scan, again by keyword relevance to the case, not by OS-noise
classification. **This directly informs a correction to how this codebase's own code comments describe
OUTRIDER**: `NoiseClassifier.cs`'s doc comment says "every tier-one tool (OUTRIDER, KAPE, FTK/EnCase
KFF) reduces volume by allowlisting scope or hash-proving known-good" — the allowlisting-scope half is
true of KAPE, the hash-proving-known-good half is documented for FTK/EnCase's KFF (see Autopsy/NSRL
below, which implements the same KFF concept in the open), but **is not documented as OUTRIDER
behaviour** anywhere findable — OUTRIDER's hash matching is a known-BAD lookup, not known-good
suppression. Flagged here rather than asserted silently; it is a correction to a claim already in the
codebase, not a new finding to act on.

**Robustness class:** hash equality against an **operator-supplied** set is maximally robust when it
fires (cryptographic identity, not a guess) but by design says nothing about ordinary OS files unless
someone put them in the set — OUTRIDER's own workflow assumes the examiner brings the set (CSAM
databases, a case's own IOC hashes), not a vendored known-good baseline.

### Velociraptor — per-artifact VQL parameters, exclude regex is a per-artifact author decision

Velociraptor artifacts are individually-authored VQL queries wrapped in YAML, and exclusion is a
parameter *of that specific artifact*, not a platform-wide policy. The one concretely documented
example is
[`Windows.NTFS.ADSHunter`](https://docs.velociraptor.app/artifact_references/pages/windows.ntfs.adshunter/):
it takes an `AdsNameExclusion` regex parameter, ships with common legitimate Alternate-Data-Stream
names pre-populated in that exclusion, and separately excludes NTFS system files by default. The
pattern generalizes across Velociraptor's artifact library (glob-based path targeting + an
include/exclude regex knob per artifact) but **there is no single cross-artifact noise-classification
layer** — each artifact's author decides, in that artifact's own YAML, what counts as noise for that
one artifact. [Source](https://docs.velociraptor.app/artifact_references/pages/windows.ntfs.adshunter/)

**Robustness class:** a **per-artifact hand-maintained regex denylist**, same rot risk as any denylist,
but scoped tightly (one artifact, one author, one well-understood false-positive shape — ADS stream
names) rather than one giant cross-cutting list. The lesson for ForenSight is organizational, not
mechanical: `noise-rules.json`'s existing `sub` scoping (per-`SubArtifact` rules, already built —
`NoiseRule.Sub` in `src/ForenSight.Modules/analyzers/NoiseClassifier.cs`) is this exact idea, already
adopted.

### UAC (Unix-like Artifacts Collector) — YAML profiles, exclusion by artifact-file name, data not code

UAC ([tclahr/uac](https://github.com/tclahr/uac), [docs](https://tclahr.github.io/uac-docs/)) collects
by **profile**: a YAML file lists which artifact-definition files to run, and an artifact can be
excluded from a run with a `!` prefix (e.g. `--artifacts files/logs/*,\!files/logs/var_log.yaml`). The
load-bearing property — already the direct inspiration for this codebase's own `noise-rules.json`
design, per the comment "the UAC lesson" in `NoiseClassifier.cs` line 41 — is that **the set of
what-to-collect is DATA (a YAML/shell artifact-definition file), never a hardcoded list buried in
program logic**, so a new distro/artifact shape is a new data file, not a rebuild. UAC does not publish
a documented per-record "is this noise" classifier beyond artifact-level inclusion/exclusion; its
granularity is "collect this whole artifact category or don't."

**Robustness class:** **coarse allowlist/denylist, but correctly externalized as data** — the
mechanism ForenSight already borrowed for `noise-rules.json`. Its granularity (whole artifact
categories) is coarser than ForenSight's per-record rules; nothing further to import here beyond what
is already adopted.

### AutoMacTC and mac_apt — module/plugin scoping, not per-record noise filtering

Both [AutoMacTC](https://github.com/CrowdStrike/automactc) and
[mac_apt](https://github.com/ydkhatri/mac_apt) ([mac_apt wiki](https://github.com/ydkhatri/mac_apt/wiki/Home),
[release announcement](http://www.swiftforensics.com/2017/09/releasing-macapt-macos-artifact-parsing.html))
are plugin/module frameworks: the examiner selects which artifact modules to run (Safari history,
recently-used items, Spotlight searches, autostart items, and so on), and each module owns its own
parsing logic for its one artifact. **Neither tool's public documentation describes a cross-module
noise-classification layer** — the noise-reduction decision in both tools is "did the examiner choose
to run this module," which is a coarser, human-driven version of the same idea as KAPE's Target
curation. Nothing found in either tool's documentation resembles this codebase's per-record
`noise_class`/`noise_reason` stamping, or a native-OS-signal rule like the `kMDItemOwnerUserID`
approach already built here.

**Robustness class:** **module-level allowlist**, curated by the examiner per run — no per-record
mechanism to rank against ForenSight's own finer-grained approach.

### plaso / log2timeline — a path allowlist filter file, not an exclude list, despite the name

The
[Collection Filters documentation](https://github.com/log2timeline/plaso/blob/main/docs/sources/user/Collection-Filters.md)
and the community
[`filter_windows.txt`](https://github.com/mark-hallman/plaso_filters/blob/master/filter_windows.txt)
work by **naming exactly the paths plaso should process** (the MFT, `$LogFile`, `$UsnJrnl`, specific
registry hives, specific browser history/cookie files, Prefetch, LNK/JumpLists, Recycle Bin index
files) — everything not matched by a path pattern in the filter file is skipped, which is functionally
identical to KAPE's Target model even though plaso calls the mechanism a "filter." The project's own
open issue
([log2timeline/plaso#1537](https://github.com/log2timeline/plaso/issues/1537)) records a long-standing
feature request to add a genuine *exclude* mode to the filter-file format, precisely because
allowlist-only filtering cannot express "collect this directory except its cache subfolder" — the
exact shape of problem `noise-rules.json`'s glob rules already solve for ForenSight.

**Robustness class:** curated **allowlist**, same family as KAPE. The unresolved plaso issue is a
useful negative data point: an allowlist-only design provably cannot express what this codebase's
classify-then-drop mechanism (`NoiseClassifier` + `ScanRunner.DropSystemNoise`) already can, which is
evidence FOR keeping the two-mechanism design (§2a) rather than moving to a pure target-list model.

### Autopsy / Sleuth Kit + NIST NSRL — hash-based known-good suppression, the clearest KFF example

This is the one tool in the set that documents true **known-good hash suppression** the way
`NoiseClassifier.cs`'s comment describes for "FTK/EnCase KFF." Autopsy's
[Hash Lookup Module](https://www.sleuthkit.org/autopsy/docs/user-docs/4.6.0/hash_db_page.html) loads
an NSRL hash set and marks matching files "Known" (not "good" or "bad" — Autopsy deliberately keeps
those separate); by default the "Known Files" filter is OFF in File Discovery, meaning **operators opt
in to hiding NSRL-known files** rather than having them hidden automatically. NIST's own description of
the [RDS minimal set](https://www.nist.gov/itl/ssd/software-quality-group/national-software-reference-library-nsrl/nsrl-download/current-rds)
explains the minimal publication carries just the distinct `FILE` rows (path/hash pairs), a smaller
download specifically built for exactly this file-elimination workflow, as opposed to the full
publication's manufacturer/OS/package metadata.

**Robustness class:** the single most robust mechanism researched — cryptographic content identity, no
path or name guess anywhere in the decision. Its only real weakness (not a rot risk, a coverage limit):
it only fires on a file whose exact bytes match a known release; a locally-modified, recompiled, or
unreleased-version file is invisible to it and must fall through to a different signal.

### CyLR and FastIR — targeted collection, no independent noise-filtering claim found

[CyLR](https://github.com/orlikoski/CyLR) collects a configurable set of default or custom
glob/regex-specified paths and streams them off-host; its own documentation emphasizes speed and low
host impact, not a noise-classification step. Search did not surface FastIR Collector documentation
with any noise/known-good mechanism beyond "collects a fixed list of Windows live-response artifacts to
CSV." **Stated honestly per the brief's "if you cannot verify something, say so" instruction:** neither
tool's public material describes anything beyond scope curation (an allowlist of paths/artifacts to
collect), so there is no additional mechanism from these two to rank in section B.

### DFIR practitioner writing (item 6 of the brief) — partially verifiable, reported honestly

- **Sarah Edwards (mac4n6)** — verifiable and directly relevant to the *method*, not a specific
  exclusion list: her published methodology (FOR518, [mac4n6.com](http://www.mac4n6.com/)) is dynamic
  testing — install an app, monitor with `fsmon`, and empirically determine where it writes forensic
  data — which is a manual version of exactly what `docs/PLAN-SYSTEM-NOISE-FILTERING.md` §11 did by
  reading `FsEventsCollector.cs` and a real sweep rather than assuming. No specific "known-noise list"
  artifact of hers was found to cite.
- **NIST/NSRL, SANS's own DFIR training material** — covered above (NSRL) and in the OUTRIDER/Autopsy
  entries; SANS's public material found in this search discusses alert-triage validation generally
  (SANS PICERL, general false-positive reduction principles) rather than a file/path-specific
  known-noise list for disk triage.
- **Yogesh Khatri (swiftforensics)** — covered above under mac_apt; his blog is real and active but
  the specific posts surfaced describe artifact *parsing* (BTM, APPLIST) rather than a noise-exclusion
  methodology as such.
- **Brett Shavers, Nicole Ibrahim, 13Cubed** — **not verifiable for this specific claim.** Search did
  not surface a citable Brett Shavers, Nicole Ibrahim, or 13Cubed publication specifically about
  triage signal-to-noise or known-noise exclusion lists. Per the brief's instruction, this is stated
  as a gap in what could be found rather than asserted from memory — none of these three should be
  cited as a source for this document's claims.

---

## B. Mechanisms ranked by robustness

Ranked from "cannot be gamed by a suspect and does not rot" down to "a suspect fully controls this
signal, use only as corroboration." ForenSight's own two proven examples set the bar for tier 1: apt's
`Auto-Installed` marker + the freedesktop desktop-entry convention (`CLAUDE.md` §2b,
`LinuxOsMetricsCollector.cs`), and macOS `kMDItemOwnerUserID` (this task's brief: 65% of the Spotlight
artifact in one rule).

| Tier | Mechanism | Found in | Why it's robust / not |
|---|---|---|---|
| **1 — Native, cryptographic** | Hash equality against a known-good corpus (NSRL RDS) | Autopsy/Sleuth Kit; code built here (`HashMatcher`, `HashSetStore.cs`) | Content identity, not a guess about location or name. Immune to path/rename tricks. Weakness is coverage, not gaming: a modified or unreleased binary is simply absent from the set, never falsely matched. |
| **1 — Native, OS-maintained metadata** | Package-manager file ownership (`dpkg`'s `Auto-Installed` marker + per-package `.list` files; rpm's package database) | apt/dpkg tooling; **already partially built** here (`LinuxOsMetricsCollector.cs`) | The OS/package manager itself asserts "I put this file here, as part of package X." Not authored by the file's own name or path — the assertion lives in a separate, tamper-evident database the file itself cannot influence. |
| **1 — Native, OS-maintained metadata** | File-system owner identity (Linux/macOS `uid`/`gid`; Windows owner SID via `$STANDARD_INFORMATION`→`$Secure`/`$SDS`) | macOS `kMDItemOwnerUserID` (already built, `MacSpotlightCollector.cs`); NTFS mechanism documented at [sleuthkit.org/NTFS wiki](https://github.com/sleuthkit/sleuthkit/wiki/NTFS) and [u0041.co $Secure writeup](https://u0041.co/posts/articals/ntfs-security-artifact/) | The filesystem/kernel stamps this at creation time under a privilege boundary an ordinary user process (or a suspect's malware, absent privilege escalation) cannot forge for a file it didn't create as root/SYSTEM. Same evidentiary class as the macOS win, unbuilt on Windows and Linux (see §C, §E). |
| **1 — Native, OS/framework-maintained convention** | Fixed save-machinery naming shapes SQLite WAL/SHM/journal, atomic-write dot-prefix, sandbox `.sb-` staging | `docs/PLAN-SYSTEM-NOISE-FILTERING.md` §11.1 signal 2 (already reasoned in depth there); Velociraptor's ADS-name exclusion is the same *class* of convention-based rule for a different format | Enforced by the kernel/framework on every write of that shape, on every host — not authored by any one app. Correctly flagged in §11.1 as carrying one caveat: a suspect COULD imitate the shape by hand; mitigated wherever an independent artifact (real file content) still sees the underlying file. |
| **2 — Native, but requires a live pairing** | Record-native writer identity (journald `_COMM`/`_PID`; auditd `exe=`) | Already the backbone of the Linux pass (`docs/PLAN-SYSTEM-NOISE-FILTERING.md` §9.4); **absent from Windows `$UsnJrnl`** and macOS FSEvents by format design (§11.2's own finding) | Direct OS attribution when the format carries it at all — but several important formats (NTFS `$UsnJrnl`, FSEvents) structurally do not carry a writer field, so this signal simply isn't available there; it is not weaker where present, just narrower in coverage than tier 1. |
| **2 — Native, cryptographic identity of the PUBLISHER not the file** | Code-signing verification (Authenticode, `codesign`) | Already built and used on Windows for RunKeys/ScheduledTasks (`AuthenticodeVerifier.cs`) — **not yet extended to Amcache/Shimcache or Prefetch** (see §C) | Tells you who signed the binary, which is a strong "is this vendor software" signal, but a legitimately-signed vendor binary run maliciously (living-off-the-land) still passes — use as one input to a Risk Indicator, never as the sole basis for excluding execution evidence. |
| **2 — Native, but a per-scan cross-reference, not a fixed table** | Sibling-artifact attribution (does another collector in the SAME run already own this exact bundle-id/path) | `docs/PLAN-SYSTEM-NOISE-FILTERING.md` §11.1 signal 3, §11.2 Rule F9, and the Windows Scheduled-Tasks/Persistence 100%-duplication finding (§9 "What Phase 2 learned") | Cannot rot into a stale list because it re-derives from the current run's own facts every time — but only fires when the sibling module ran and covers that exact record, so it is narrow, not a general-purpose filter. |
| **3 — Corroboration only, never sole basis** | Burst/synchrony membership (`record_count`, many rows sharing a timestamp/session), rarity of a binary across a fleet | §11.1 signal 5; the Windows-pass "flag rare executables" lesson (`docs/NOISE-REDUCTION-PLAYBOOK.md` §4: 291/487 binaries were unique, so rarity fired on 60%) | Real signal, systematically wrong when used alone — the Windows pass measured exactly this failure mode. Pair with a tier-1/2 signal before it does any work. |
| **4 — SUSPECT-CONTROLLED, never a sole basis** | Path prefix / directory denylist (`SystemPathExclusions.LinuxPrefixes`, `WindowsFragments`, `MacPrefixes`); filename/extension pattern; "looks machine-generated" naming heuristic | `SystemPathExclusions.cs` (explicitly self-documents as a denylist, "Prefixes skipped:" disclosure); §11.1 signal 6 | A path is where the OS *usually* keeps something, not proof the file in it was written by the OS — and CLAUDE.md §1a's own worked example (a cloud-sync daemon writing under `Pictures/`) shows a genuinely user-owned path holding pure machinery. A filename or extension is fully inside a suspect's control in both directions (name malware "vacation.jpg"; a legitimate cache blob is hash-named). Necessary as the FIRST, cheapest pass over bulk kernel/package noise (§2a's hard-exclude tier is explicitly for exactly this), never sufficient alone, and never allowed to gate anything that scored Medium+ (§2a's own stated safety net). |

**What this ranking says about ForenSight's own history:** every mechanism this codebase has already
proven (apt `Auto-Installed`, freedesktop desktop entries, macOS `kMDItemOwnerUserID`, `WindowsPrincipals`'
well-known-SID table, `AuthenticodeVerifier`, sibling-artifact cross-reference) sits in tier 1–2. Every
mechanism the codebase itself calls out as rot-prone (`SystemPathExclusions`'s own doc comment: "a
denylist of package names, which rots and is distro-specific") sits in tier 4. The gap work in §C/§D is
about extending tier-1/2 coverage to the OSes and artifacts that don't have it yet, not inventing a new
mechanism family.

---

## C. Gap analysis against this codebase

For each tier-1/2 mechanism found in the field, whether ForenSight already has it, partially has it, or
lacks it — ranked by expected signal-to-noise gain, cheapest/highest-confidence first.

### 1. NSRL known-good hash suppression — **code built, data not provisioned. Highest-leverage, near-zero-cost gap.**

`docs/MODULE-INTELLIGENCE-PASS.md` (§"KFF / NSRL known-good hash suppression") already states this
precisely: `HashMatcher` implements Ignore-then-Alert end to end, `HashSetStore.cs` is the on-disk
store, `tools/provision-sidecar.py` is the RDSv3 SQLite streaming extractor, and the sizing analysis
lives in `docs/gateways/nsrl-yara-scale-plan.md`. **`sidecar/hashsets/known-good/` does not exist on
disk.** This is the single largest gap this research found across every OS: the exact tier-1 mechanism
Autopsy/NSRL documents as its core noise-reduction feature is fully coded here and simply
unprovisioned. It is a data-provisioning task (download an NSRL RDSv3 release, run the extractor,
ship the result), not a code change — outside this document's remit, but the highest-value single
action available, and it is orthogonal to and additive with everything else in this document (it
suppresses known FILE CONTENT; the rest of this document is about metadata records with no bytes to
hash, which is the axis `docs/MODULE-INTELLIGENCE-PASS.md` already draws).

### 2. Package-manager file ownership as a GENERAL path→package signal — **partially built, scoped too narrowly**

`LinuxOsMetricsCollector.cs` already reads `/var/lib/dpkg/info/<pkg>.list` directly off disk (no
`dpkg -S` shell-out) to answer one narrow question: "does this package ship a desktop entry" for the
Installed Applications sub-artifact. The same on-disk data — every path dpkg believes it owns — is not
exposed as a general-purpose "is this arbitrary file OS-package-owned" signal usable by any other
collector. Meanwhile `SystemPathExclusions.LinuxPrefixes` (`/usr/share/`, `/usr/lib/`, etc.) is exactly
the rot-prone, distro-specific denylist CLAUDE.md §2b itself warns against, used by every Linux
file-scanning/content/carving module today (`SystemPathExclusions.IsStockSystemPath`). A path-owned
lookup keyed on the OS's own package database would answer the same "is this OS-shipped" question with
a tier-1 signal instead of a tier-4 one — see §D.1 for the concrete build.

### 3. Windows file/directory owner SID — **not built at all.** Direct Windows analog of the macOS win already proven.

Grep of `MftTimelineCollector.cs` and `WindowsRawVolumeReader.cs` finds no owner-SID read anywhere.
`WindowsPrincipals.cs` already resolves well-known service SIDs for **logon events** (Desktop Window
Manager, per-service SIDs, virtual per-session accounts — `docs/PLAN-SYSTEM-NOISE-FILTERING.md` §4),
but the exact same well-known-SID table has never been applied to a FILE's owner. This is the most
direct, lowest-risk import of the codebase's own proven macOS pattern: `kMDItemOwnerUserID == 0` (root)
already cut 65% of one macOS artifact; `TrustedInstaller`/`SYSTEM`/`BUILTIN\Administrators`-as-installer
ownership of an MFT row is the same idea on the same OS family this codebase already has the SID
vocabulary for. See §D.2/§E.

### 4. Authenticode signature verification — **built for two collectors, CLAUDE.md's own text calls for a third that's missing it**

`AuthenticodeVerifier.cs` is wired into `RunKeysCollector.cs` and `ScheduledTasksCollector.cs`.
CLAUDE.md §1 itself names "Amcache/Shimcache (**filtered to non-standard/user binaries**)" as a
HIGH-PRIORITY requirement — grep of `AmcacheShimcacheCollector.cs` finds **zero** references to
`Authenticode`, `Signature`, `SystemPathExclusions`, or any exclusion mechanism at all: it appears to
collect unfiltered. `PrefetchCollector.cs`, by contrast, already calls
`SystemPathExclusions.IsStockSystemPath` (tier-4 path filter — better than nothing, but not the
signature signal CLAUDE.md's own line calls for). This reads as a real, checkable gap against the
Standard's own explicit text, not a new proposal — see §D.3.

### 5. Linux file uid/gid ownership — **not built.** The direct Linux analog of the same macOS win.

No `st_uid`, file-owner, or "is this owned by a real user account" check was found anywhere in
`src/ForenSight.Modules/linux/`. The macOS `kMDItemOwnerUserID` rule and a Linux "file `uid` resolves
to a real login-capable account (`/etc/passwd` `UID_MIN`..`UID_MAX`, non-`nologin` shell) vs. `root` or
a system service uid" rule are the same signal on siblings OSes. See §D.4/§E.

### 6. Known-folder GUIDs (Windows `KNOWNFOLDERID`) — **used for decoding, not for classification**

`ShellItemParser.cs` already resolves `KNOWNFOLDERID` values when decoding a shellbag target — that is
a *decode* use, not a *noise* use. There is no found instance of using the known-folder taxonomy itself
(per-user vs per-machine, roaming vs local) as an independent classification signal the way, say, a
"this MFT row's KNOWNFOLDERID is `FOLDERID_ProgramFilesCommon`, not `FOLDERID_Documents`" check could
feed a Risk Indicator or a noise rule. Lower priority than 1–5 (marginal gain over what
`SystemPathExclusions.WindowsFragments` already covers by literal path), noted for completeness per the
brief's explicit ask.

### 7. Windows logon-type/principal correlation — **already fixed, the lesson already applied**

Not a gap: `docs/NOISE-REDUCTION-PLAYBOOK.md` §4 records the type-3-logon lesson directly ("the test is
the PRINCIPAL, not the type"), and `EventLogsCollector.cs` line ~666-672 already calls
`WindowsPrincipals.Describe` to classify the account behind a logon event, which is exactly the
tier-1/2 combined signal this document would otherwise recommend. Cited here so this document does not
re-propose something already shipped.

---

## D. Prioritised, per-OS implementation specification

Every rule below states the collector, the exact signal, what it must NOT match, and how to measure a
non-zero count before it is called done — this repo's own standing discipline
(`docs/NOISE-REDUCTION-PLAYBOOK.md` §1, §5). Every rule respects CLAUDE.md §1a's exception: a
background/daemon record that is the only surviving evidence a user object existed stays visible.

### D.0 — Cross-OS, do first: provision the NSRL known-good hash set

**Not a collector change — a data-provisioning task**, listed first because it is the single highest
leverage-per-hour item found in this research and is already 100% code-complete
(`docs/MODULE-INTELLIGENCE-PASS.md`'s own "KFF / NSRL" section). Run
`tools/provision-sidecar.py` against a downloaded NSRL RDSv3 (or the minimal set — see §A's Autopsy
entry for why the minimal publication is the right one to start with: distinct `FILE` rows only, no
manufacturer/OS/package metadata this tool doesn't need) release, populate `sidecar/hashsets/known-good/`,
and disclose the provisioned set's version/date in the footprint log (the disclosure mechanism already
exists per `HashMatcher`'s Ignore-then-Alert design). **Measurement:** run the existing Lab
content-extraction sweep on a stock VM before and after provisioning; the delta is every known-good
file now suppressed from the Hash Matching analyzer's output, and the count must be printed, not
implied.

### D.1 — Linux: generalize package-manager file ownership into a shared, path-keyed signal

**Collector/location:** a new shared helper in `src/ForenSight.Modules/common/` (e.g.
`PackageOwnershipIndex`, parallel in spirit to `SystemPathExclusions`), built once per scan by reading
`/var/lib/dpkg/info/*.list` (Debian/Ubuntu — already the exact directory `LinuxOsMetricsCollector.cs`
reads, just not exposed generally) and, for RPM-based distros, the modern `/var/lib/rpm/rpmdb.sqlite`
file directly via a SQLite reader (no shell-out — the constraint in the task brief and the pattern
`ProcessLineage`/`FrequencyStacker` already follow of reading structured on-disk state rather than
invoking a CLI). **Disclose, don't silently degrade:** on an older RPM host still using the Berkeley DB
`Packages` format (pre-RPM 4.16-era, no SQLite backend), state in the footprint log that path-ownership
resolution could not run and no file was excluded on that basis — mirroring the exact disclosure
pattern `LinuxOsMetricsCollector.cs` already uses when `/var/lib/dpkg/info` doesn't exist.

**Signal:** "this exact path is listed as owned by an installed package" — tier 1, native,
OS-maintained.

**Rule:** for a generic file-scanning module currently gated only by `SystemPathExclusions.IsStockSystemPath`
(the tier-4 prefix list), a path resolving to a package owner is classified/excluded with the reason
naming the owning package — replacing a guess ("this looks like `/usr/lib`") with a fact ("`libc6`
owns this exact file"). This also lets the exclusion reach **user-writable trees the current prefix
list deliberately does NOT cover** (`/usr/local`, `/opt` — see `SystemPathExclusions.cs`'s own comment
that these are "deliberately NOT excluded... where locally-installed software lives") *correctly*: a
package-manager-installed file under `/opt/vendor-app/` can now be told apart from a suspect's own
drop-in at the same path, which a path prefix alone cannot do.

**Must NOT match:** a file that shares a path with a package file only because the suspect
overwrote/replaced it — the ownership index answers "did the package MANAGER put this exact file
here" from its own manifest, which is a claim about installation, not present-tense file identity; a
tampered binary at a package-owned path is a **hash mismatch against the package's recorded hash**
question, out of scope for this rule and belongs with the malware pipeline
(`docs/PLAN-MALWARE-DETECTION-PIPELINE.md`) instead.

**Measurement:** on a real Ubuntu/Debian host, build the reverse index and report (a) total distinct
paths resolved, (b) how many previously-visible rows in `crossplatform.contentextraction`/a generic
file-listing artifact newly resolve to a package (expect this to be large — the codebase's own
`SystemPathExclusions.cs` doc comment already measured 4.3% user-space yield on a real content-extraction
pass, meaning ~95.7% was OS files the current prefix list only partially recognizes), and (c) the
survival check: every file under `/home`, `/root`, and every seeded user document must resolve to
**no package** (a false match here is a correctness bug, not a filtering success, and must block the
rule).

### D.2 — Windows: MFT/File Timeline owner SID via `$Secure`/`$SDS`

**Collector:** `MftTimelineCollector.cs` (and `WindowsRawVolumeReader.cs`, which already parses raw
volume structures and is the natural place to add a `$Secure` reader).

**Signal:** the file's owning SID, resolved from `$STANDARD_INFORMATION`'s security-descriptor index
into `$Secure`'s `$SDS` stream — tier 1, native, OS-maintained, cryptographically distinct from a path
guess. Reuse `WindowsPrincipals.cs`'s existing well-known-SID table (already built for logon events) so
`TrustedInstaller`, `NT AUTHORITY\SYSTEM`, and `BUILTIN\Administrators`-as-installer are recognized
with zero new vocabulary.

**Rule:** an MFT/file-timeline row whose owner SID is `TrustedInstaller`, `SYSTEM`, or a well-known
service SID (from `WindowsPrincipals.ServiceSidPrefixes`) and whose path is NOT already a user-space
path (`SystemPathExclusions.IsUserSpace`) is CLASSIFY-AND-HIDE, not hard-exclude — §2a's dividing
question ("could a suspect have put something here") answered NO for the ownership half, but the row
still sits wherever it sits on disk, so keep the existing user-space carve-out as a second gate.

**Must NOT match:** a file a real interactive-user SID owns even if it later got moved into a system
directory by an installer running AS that user (the owner SID travels with the file record, not the
directory); an owner SID belonging to a **local Administrator account a person actually uses day to
day** (their SID is `S-1-5-21-<domain>-500`-pattern or a normal RID ≥1000, never one of
`WindowsPrincipals`' fixed prefixes) — this rule must resolve the SID against the exact fixed table
already vetted for logon events, never a heuristic guess like "SID looks like an admin."

**Measurement:** on a real Windows host, read `$Secure`, count MFT rows by resolved-owner class
(TrustedInstaller / SYSTEM / well-known service / real user SID / unresolved), and name the split.
Survival check: every seeded user document and every file under the real user's profile must resolve
to that user's own SID, by name — `lost: []` is the assertion, per
`docs/NOISE-REDUCTION-PLAYBOOK.md` §5.

### D.3 — Windows: extend Authenticode verification to Amcache/Shimcache, close CLAUDE.md's own named gap

**Collector:** `AmcacheShimcacheCollector.cs`.

**Signal:** `AuthenticodeVerifier.Verify` (already built, already used by `RunKeysCollector.cs` and
`ScheduledTasksCollector.cs`) — tier 2, native, cryptographic identity of the publisher.

**Rule:** apply the exact pattern already in `RunKeysCollector.cs`/`ScheduledTasksCollector.cs`
(`ExtractExecutablePath` → `Verify` → `RiskIndicator`) to every Amcache/Shimcache entry, satisfying
CLAUDE.md §1's own explicit requirement ("Amcache/Shimcache (filtered to non-standard/user binaries)")
that currently has no implementation to point at. A signed, Microsoft-attributed binary at a stock
system path is the strongest available "non-standard" negative signal; combine with the existing
`SystemPathExclusions.IsStockSystemPath` path check (already used by `PrefetchCollector.cs`) rather
than replacing it — the two signals corroborate.

**Must NOT match:** a signed **third-party** binary (a legitimate but non-Microsoft vendor) — signed
does not mean "stock Windows," so the rule is specifically "Microsoft-signed AND stock system path,"
never "signed" alone, matching how `AuthenticodeVerifier.RiskIndicator` is already used elsewhere
(flagging *unsigned*, not un-flagging everything signed).

**Measurement:** real Windows host, before/after row count for Amcache/Shimcache, plus the survival
check named in `docs/NOISE-REDUCTION-PLAYBOOK.md` §4's own already-learned lesson for this exact
artifact family: "flag rare executables" was rejected there because 60% of distinct binaries were
unique — so this rule's signature check must be validated against the SAME real-host dataset to confirm
it does not silently reintroduce that rejected heuristic through the back door (a binary can be both
rare AND legitimately Microsoft-signed; the rule here keys on signer + path, never rarity).

### D.4 — Linux: file uid/gid ownership as a metadata-classification signal, the Linux analog of the macOS win

**Collector:** whichever broad Linux metadata-walking artifact plays the role FSEvents played on
macOS — the generic content/file-listing walk currently gated by `SystemPathExclusions.IsStockSystemPath`
(Linux has no FSEvents-equivalent kernel journal; the nearest analog is a general file-metadata scan
over the filesystem, or, if a future Linux "timeline" artifact enumerates inode metadata directly, that
collector).

**Signal:** file `uid`, checked against `/etc/login.defs`' `UID_MIN`/`UID_MAX` (the OS's own boundary
between "real login-capable account" and "system/service account," already a native convention rather
than a guess) — tier 1, directly parallel to `kMDItemOwnerUserID == 0` on macOS.

**Rule:** a file owned by `uid 0` (root) or a uid below `UID_MIN`, sitting outside `/root` (which stays
fully visible per `SystemPathExclusions.IsUserSpace`'s own existing inclusion of `/root/`), is a strong
"OS/service-installed, not user-authored" signal. Pair with D.1's package-ownership index where both
are available — a file owned by `uid 0` AND resolved to a package is the highest-confidence combination
found in this research; a file owned by `uid 0` with NO package match is still noteworthy (a
root-installed file the package manager doesn't know about) and should stay visible or classify with a
different, weaker reason, never silently dropped the same way.

**Must NOT match:** a file a real user (`uid` ≥ `UID_MIN`) owns, even one placed in a directory that
LOOKS system-y (this is exactly the case the macOS FSEvents work already proved matters — see
`docs/PLAN-SYSTEM-NOISE-FILTERING.md` §11.3's Mobile Documents finding: don't conflate "path looks
systemy" with "is systemy," always check the actual owning signal, not the path alone).

**Measurement:** on a real Linux host, count rows by owner-uid class (root/system uid vs real user uid)
across whichever artifact this is applied to, cross-reference against D.1's package index for the
corroboration case, and run the same survival check as D.1 (every user-authored file, named, must
resolve to that user's own uid).

---

## E. Windows and Linux specifically — what §1a changes that hasn't been checked yet

macOS has been through three noise-reduction rounds and, as of `docs/PLAN-SYSTEM-NOISE-FILTERING.md`
§11, one full pass under the newer, stricter §1a "direct user interaction" test. **Windows and Linux
have each had one round (§§3-7, §§8-9) and neither has been checked against §1a at all.** §11.5 already
states which of its findings generalize as *properties of the signal* rather than macOS-specific
mechanics — repeated here because it is the direct answer to what this document was asked to check for
Windows/Linux specifically, not re-derived:

**What §1a would ask on Windows, concretely, artifact by artifact:**

- **`$UsnJrnl`** (`UsnJrnlCollector.cs`) — checked directly by §11.5: its emitted fields (`Usn`,
  `TimestampFileTime`, `Reason`, `SourceInfo`, `FileAttributes`, `FileName`) carry **no process
  field**, the same structural gap as macOS FSEvents. §1a's signal-2 approach (save-machinery naming
  conventions: WAL/SHM/journal sidecars, Office `~WRS`/`~$`, atomic-write temp names) **ports directly
  and identically** — Office's temp-file convention is literally the same code on both OSes, and
  SQLite's WAL format doesn't know what OS it's on. This is un-built on Windows today; the exact rules
  proposed in §11.2 (F2, F4) should be re-measured against a real Windows `$UsnJrnl` extract before
  building, per the same discipline.
- **Amcache/Shimcache, Prefetch, MFT/File Timeline** — these are execution/creation EVIDENCE artifacts,
  not ambient activity logs; §11.3's own reasoning for macOS Persistence and Process Snapshot applies
  in the OTHER direction here: §1a's "asleep test" is the wrong frame for durable configuration state,
  but Amcache/Shimcache/MFT rows describe discrete ACTS (a program ran, a file was created) that DO
  answer §1a's question directly for a real user-context execution — the gap here is not that §1a
  would exclude too much, it's that the corroborating native signals to run the test with (owner SID,
  signer) are unbuilt (§D.2, §D.3), so today's filtering leans on path guesses alone.
- **Scheduled Tasks / Run keys** — §11.3's Persistence reasoning applies directly and by name: a
  scheduled task or Run-key entry is durable configuration, not an activity log; §1a's asleep-test does
  not apply to it (it would still exist asleep or not), and the existing `AuthenticodeVerifier`-based
  Risk Indicator, not a §1a rule, is the right place for judgment — already correctly built this way.
- **Event Logs (logons)** — already resolved, not a gap: `WindowsPrincipals`'s principal-not-type fix
  (§C.7) IS the Windows implementation of exactly the signal §1a's "who actually did this" question
  asks for.

**What §1a would ask on Linux, concretely:**

- **journald / auditd** — already the Linux round's own strongest signal (`_COMM`/`_PID`/`exe=`, §9.4),
  which is signal-1 in §11.1's own ranking (the HIGHEST tier, "when present"). Linux is AHEAD of both
  other OSes here, not behind — nothing to add.
- **Persistence (cron/systemd user units, LaunchAgent-equivalent)** — the macOS Persistence decline
  (§11.3, §11.5 "generalizes directly") applies: durable configuration, §1a's asleep-test does not
  apply, no rule should be built here on the same reasoning already spelled out for macOS.
- **A future Linux content/file-metadata timeline, if built** — has no §1a pass yet because no such
  broad activity-timeline artifact exists on Linux the way FSEvents does on macOS (Linux's nearest
  analog, inotify, is not persisted anywhere for after-the-fact triage). If one is ever added, §11.1's
  signal ranking and the WAL/SHM/journal + Office temp-file rules (§11.2 F2/F4, cross-platform by
  construction) are the starting point, not a fresh derivation.
- **The uid/gid + package-ownership gap (§D.1, §D.4)** is Linux's actual open item for this document's
  purpose: not a §1a "was this a person's act" question (that's already well-served by
  journald/auditd's process attribution), but the tier-1/tier-4 gap named in §C — Linux's file-scanning
  modules still lean on `SystemPathExclusions.LinuxPrefixes`, the same class of signal §1a's own macOS
  work proved insufficient on its own (a path can be user-owned and still be pure machinery; a path can
  look system-y and still need the real ownership check to confirm it).

---

## Summary

No C# written, no collector modified — research and specification only, as instructed. Every claim
above about an external tool carries the URL it came from; the one place OUTRIDER's behaviour is
already asserted in this codebase's own comments but could not be verified from OUTRIDER's public
documentation is named explicitly (§A, "Magnet OUTRIDER") rather than left standing unchecked.

---

## CORRECTIONS — verified by the main session against the repo and the real sweeps, 2026-09-13

Two of this document's findings did not survive checking. Both are recorded here rather than edited
away, because the reasoning that produced them is still worth reading.

**1. Recommendation #1 (provision the NSRL known-good hash set) is ALREADY DONE.** The claim that
`sidecar/hashsets/known-good/` "is simply empty on disk" is false:

```
-rwx------  1 priyanshu  wheel  2332329664  Aug 19 18:59  sidecar/hashsets/known-good/nsrl-modern-minimal.hashidx
```

2.33 GB, in place since 2026-09-07, and `HashsetLoader.LoadFolder(..., knownGood: true)` already reads
it. The stale line in `docs/PRIORITY-BUILD.md` saying it "just needs copying in" is what misled this
research. **What remains open is not provisioning but MEASUREMENT** — nobody has reported how many
facts the known-good set actually suppresses on a real sweep. That is the real gap.

**2. The Linux ownership recommendation (#4) is DECLINED on measured evidence.** Porting the macOS
`_kMDItemOwnerUserID` win to Linux looked obvious and would have destroyed the most valuable artifact
on the platform. journald's `uid` is **0 on 2,231 of 3,480 auth rows**, and the processes are
`sshd-session` and `sudo` — which run as root while authenticating a *person*. auditd's `login_uid` is
the right kind of field but is unset during the very login events it would be used to filter (1,746 of
1,874 unset rows are `event_type=login`).

The generalisation is now **`CLAUDE.md` §1b**: a filtering signal must describe the OBJECT acted on or
the ACTOR who acted, never the WRITER of the record. Read that section before proposing any rule keyed
on a uid, SID, owner or account field. Recommendation #2 (Windows owner SID from `$Secure`/`$SDS`) is
unaffected and still stands — a file's owner SID describes the object, exactly as the macOS field does.
