# Windows noise analysis, round two — W9 post-double-store sweep, real x64 laptop

**Source:** `vm-results/windows/verify/w9-verify-real/` — `LAPTOP-VBA4PEFR`, Windows 11 x64, one human
account, elevated `--lab --content-extraction --encryption-file-triage`, binary `8a00295`, 2026-09-13
18:18–18:25Z. **89,850 facts** (JSON Lines). Reasoned by Fable over the real file; **every number below
must be recomputed by the main session before anything is built** (loader in §7; `F` is the fact list).

Round one (`docs/ANALYSIS-WINDOWS-NOISE.md`) shipped W-SIDECAR / W-VSCODE / W-VENDORROOT /
W-PATHLESS-ATTR / W-NCI and declined the SDK-extension denylist, the timestomp flag and (for now) the
`$Secure` owner SID. None of those is re-proposed here.

## Orchestrator verification and decisions — read this first; it overrides the body

Recomputed by the main session against `facts.json`, 2026-09-14. **Reproduced exactly:** Cookies
3,838 = 1,919×2 · History 4,668 = 2,334×2 · Extensions 136 = 68×2 · 6,426 of 6,502 IP hits have ≤2
groups (`ce::` 2,068, `A::` 1,932, `b::C` 916, `b::` 916, `B::` 309) · 20,132 hex-named timeline rows
(20,079 `cache2\entries`) · 8,211 OCR-absent Document Content rows · 607 MeasuredBoot · RDP 784 rows,
all `S-1-5-18`, event 21 ×204, 34 SessionIDs, every 21/22/24 `Address=LOCAL` · burst rows claim 27,029
files over 951 distinct names · W-REWRITE 10 groups / 1,276 rows · user-root timeline rows 12,350
(+1 `.ssh\authorized_keys`). The 16 `InstallLocation` values are all specific application folders.

**New, found while verifying: D-DOUBLE-BROWSER is CROSS-OS.** The Linux sweep
(`full-sweep-defects-20260913T174407Z`) has Cookies 198 = 99×2, History 62 = 31×2, Extensions 26 = 13×2,
Bookmarks 8 = 4×2, Top Sites 20 = 10×2 — half with `is_default_browser`, half without. The Linux D3
"Cookies 152 → 198" result was really 99 distinct cookies. Fix once, in the shared module.

| Proposal | Decision | Why |
|---|---|---|
| **W-DIGESTNAME** | ❌ **DECLINED** — replaced by **W-FFLOCAL** | The name is the SOLE basis and a suspect controls it; timeline rows carry no hash, so the classify-then-drop "Medium+ survives" net is empty for them. And the body's claim that `cache2` is in `SystemPathExclusions.BrowserInternalFragments` is **wrong** — it is not in that list. |
| **W-FFLOCAL** *(new, replaces W-DIGESTNAME)* | ✅ build | Firefox's **local** profile directory — `AppData\Local\Mozilla\Firefox\Profiles\<dir>`, the non-roaming twin of the `Path` Firefox itself records in `profiles.ini` — is by Mozilla's design the disposable cache store; user data lives in the Roaming profile. Describes WHERE THE OBJECT LIVES by the application's own config, no name used. **Measured: timeline 20,148** (`cache2` 20,081 · `safebrowsing` 51 · `startupCache` 8 · `jumpListCache` 6 · `settings` 2) · **$UsnJrnl 164** (`activity-stream.*.json.tmp` 74, `cache2` 46, `safebrowsing` 29, `startupCache` 13, `.startup-incomplete` 2) · Document Content 0 · 17 PII hits sit in `cache2` (the hits are their own facts and survive on their own severity). Residual hex names left unfiltered: 53 (Intel ShaderCache 37, Zoom 11, Qt 5) — not worth a name rule. Classify-then-drop. W-FINDING-5 (cache2 unparsed) stays open as a recall gap. |
| **W-INSTALLROOT** | ✅ build **with a guard** | `InstallLocation` is written by the installer itself, so a malicious installer could claim `C:\Users\x\Documents`. Ignore any location that is a volume root, a profile root (`Users\<name>`), `AppData`/`Roaming`/`Local`/`LocalLow` themselves, or equal to or an ancestor of a user-content root (Desktop/Documents/Downloads/Pictures/Videos/Music/OneDrive). None of the 16 on this host trips the guard; count unchanged (1,291 timeline, 30 Document Content). |
| W-BROWSERINT | ✅ build, **re-measure** | Its marginal counts were taken after W-DIGESTNAME; they change now W-FFLOCAL runs first. |
| W-REWRITE | ✅ build | §2c, removes nothing. |
| **W-BULKCREATE** | ✅ **non-user roots only** | Under user roots each file's own MACB times ARE the evidence (a photo's original timestamps, a build tree's order); a burst row that keeps only the names loses them. User-root aggregation is **not built this round** — operator's call, and only if the row carries every member's record number and timestamps. |
| Document Content: W-VENDORROOT, W-INSTALLROOT, `\windows\logs\` | ✅ build | as the body |
| D-DOUBLE-BROWSER · D-IPV6 · D-BURST-COUNT · D-OCRFAIL · D-RDP (label, actor from EventXML, §2c episodes) · D-MACHEX · stale comments | ✅ build (defects first) | as the body |
| D-DELETED-DISCLOSURE | ✅ items 1 (split disclosure by verdict/extension class) and 3 (unlocated → summary row carrying every name); ⏸ item 2 (hash addressable content) deferred | item 2 is a new read path on the raw volume; its own step later |
| Amcache/Shimcache Authenticode fields | ✅ build as the measurement prerequisite (no filter) | `CLAUDE.md` §1 requires it; measure on the next sweep |
| D-LOW-FINDING-KEPT | ⏸ not this round | a policy question about Low engine-stamped findings, 215 rows |

| # | Sub-artifact | Rows | % | Verdict this round |
|---|---|---:|---:|---|
| 1 | `File Activity Timeline` | 51,768 | 57.6% | 3 rules + 1 aggregation, measured sequentially |
| 2 | `Document Content` | 12,349 | 13.7% | 66% is one defect (OCR-absent rows); 2 rules after it |
| 3 | `PII Hit` | 7,677 | 8.5% | 86% is one regex defect; no noise rule |
| 4 | `Browsing History` | 4,668 | 5.2% | **DEFECT: every row stored twice** (real 2,334); no rule |
| 5 | `Cookies (Metadata)` | 3,838 | 4.3% | **DEFECT: stored twice** (real 1,919); no rule |
| 6 | `NTFS $UsnJrnl` | 2,815 | 3.1% | 1 aggregation + 2 rules; burst-count defect confirmed |
| 7 | `Amcache` / `Shimcache` | 1,354 / 670 | 2.3% | signer NOT measurable here — prerequisite named |
| 8 | `RDP Sessions` | 784 | 0.9% | mislabelled console sessions; §1b writer-SID; §2c → 204 |
| 9 | `JumpList` 877 · `LNK` 617 · `Prefetch` 515 · `ShellBags` 381 | 2,390 | 2.7% | user interaction by definition — no rule |
| 10 | `NTFS $MFT (Deleted)` | 23 | — | 20 of 23 are harness; recall loss is host state; W-FINDING-2 is structural |

## 0. Harness contamination — subtract before reasoning, never write a rule for it

216 rows are the orchestrator's own work: `C:\ForenSight\` (binary, `bin\`, `out\`, `sidecar\`), the
`._*` AppleDouble files from untarring a Mac-made archive, the Mac at `172.20.10.2`, and OpenSSH.

| Sub-artifact | Harness rows | of | Kind |
|---|---:|---:|---|
| `NTFS $UsnJrnl` | 71 | 2,815 | 49 `C:\ForenSight` + 22 `._*` (one overlaps) |
| `File Activity Timeline` | 44 | 51,768 | 43 `C:\ForenSight` + 1 `._*` |
| `NTFS $MFT (Deleted)` | **20** | **23** | 19 `._*` + 1 `C:\ForenSight` |
| `ShellBags` | 13 | 381 | the examiner browsing `C:\ForenSight\out` |
| `Keyword Hit` | **10** | **11** | the sidecar's own keyword lists matching themselves |
| `JumpList (Auto)` 9 · `Prefetch` 9 (7 + 2 sshd) · `Document Content` 7 · `Shimcache` 7 · `LNK` 6 · `Regex Hit` 6 · `Amcache` 4 · `Process Snapshot` 4 · `Service Installs` 2 · `PII Hit` 2 · `Binary Integrity` 1 · `Connected Devices (ARP)` 1 · `Network Connections` 1 | | | |

`RDP Sessions` carries **zero** harness rows (§1.5 — SSH logons do not produce LSM 21–25 events).
`Browsing History` has no `172.20.10.x` URL. Snippet: `harness.py` (§7).

## 1. The orchestrator's four questions

### 1.1 `$UsnJrnl` 19,349 (W3) → 2,815 — host activity and window roll, not a regression

The journal is read as a fixed tail: `$J` is 17,478,343,888 bytes, sparse; **41,049,296 bytes** of live
data were read (246,770 records). On this laptop that window is about **four hours**: the 2,815 rows span
`2026-09-13T14:01:29Z → 18:22:15Z`, **2,427 of them in the 14:xx hour**, 388 in 18:xx (our own scan).
W3 ran at ~13:54Z and saw the previous four hours — ordinary use. By W9 that data had rolled out and the
window was owned by a PnP/driver servicing pass at 14:39:37–14:41:20Z: `setupapi.dev.log` alone took
**24,696 operations in seven bursts** (1,249 / 3,532 / 4,893 / 6,098 / 5,661 / 2,551 / 712), plus 714
`Windows\INF` PNF rewrites, 510 `System32\drivers` creates and the Pester hard-link churn. 27,575 of those
ops collapsed into 30 burst rows (24 survive; 6 were classify-dropped). No W3 `facts.json` exists on this
Mac (`C:\ForenSight\out\W3` was never pulled), so the two cannot be diffed row-for-row — but nothing in
`7fb46c6..8a00295` touches `UsnJrnlCollector.cs`, and the window arithmetic is sufficient.

**W-FINDING-4 CONFIRMED (defect).** 24 burst rows: Σ `files_changed` = **27,029**, Σ distinct
`file_names` = **951**. `BurstToFact` (`UsnJrnlCollector.cs:707,715,718`) uses `members.Count` for
`files_changed` and joins every member's `FileName`, so one file rewritten 6,098 times reads "6,098 files
changed in this one folder". Fix, no new mechanism: `files_changed` = distinct file references (or names)
in the burst; add `operations` = `members.Count`; `file_names` = distinct names each with its count
(`setupapi.dev.log ×6,098`); the headline becomes "6,098 operations on 1 file". Secondary: the fixed
`seconds / 5` bucket in `CollapseBursts` splits one act into seven rows; a gap-based run (next op ≤5 s
after the previous) would make it one — the same helper W-BULKCREATE (§2.1) needs, so build it once.

```python
B=[f["Fields"] for f in F if f["SubArtifact"]=="NTFS $UsnJrnl" and f["Fields"].get("files_changed")]
print(len(B), sum(int(r["files_changed"]) for r in B), sum(len(set(r["file_names"].split("; "))) for r in B))
ts=sorted(f["Fields"]["first_change_utc"] for f in F if f["SubArtifact"]=="NTFS $UsnJrnl"); print(ts[0],ts[-1])
```

### 1.2 `NTFS $MFT (Deleted)` 947 → 23 — recall loss is host state; W-FINDING-2 is real but structural

What W1's 947 survivors actually were: **946 resolved under `Users\Manisha Malik\AppData`** (Firefox
`cache2` hash-named entries and similar) and 1 unlocated `.txt`. **Zero** under Desktop / Documents /
Downloads / Pictures / OneDrive. So nothing an examiner would have called user evidence was lost between
W1 and W9 — the 946 were themselves machinery that W-DIGESTNAME (§2.1) would now remove.

Code: `MftDeletedCollector.cs` changed once between W1 (12:10Z) and W9 — `6ab0ab6` (18:24 IST), footprint
wording only (`git show 6ab0ab6 --stat`). The parent-sequence rejection `a3e7782` predates W1 by a week.
The W3 rules (`7fb46c6`) touch only the timeline and journal collectors. **No recall change shipped.**

Host state, consistent on every number: unallocated named records found **338,049 → 287,757 (−50,292)**
while allocated records went **969,312 → 969,325 (+13)** — the signature of a servicing pass that deletes
and re-allocates records in place (the 14:39Z PnP event) plus Firefox cache eviction reusing `cache2`
records. Of W1's 946 record numbers, 4 now hold *new* `cache2` entries in the W9 timeline and 58 appear in
the W9 journal; the rest were reused under trees the timeline does not walk. Definitive proof needs the
host (re-read those record numbers' sequence counters); it is not obtainable from `facts.json`.

**W-FINDING-2, assessed.** `UserDeletionScope.Classify` (`common/UserDeletionScope.cs:223`), path-null
branch: keep only `{docx doc xlsx xls pptx ppt pdf rtf txt csv zip rar 7z py vbs bat cmd}`; executables,
images and `.ps1` → `Hide` (stamped); **everything else → `Drop`**. Under §2a a stamped row is now
REMOVED, so an unlocated deleted `.exe`, `.jpg`, `.mp4`, `.kdbx`, `wallet.dat`, `.pem`, `.ovpn`,
`.sqlite`, `.eml`, `.pst`, `.json` or extension-less file leaves no trace in either output. It cannot be
counted on this exhibit because those rows are not in it; the footprint gives 656 "not reported" and
1,767 "stamped" but neither is split by verdict or extension class. Three things to build, none a rule:

1. **Disclose the split** — `MftDeletedCollector.ResolvePaths`: count `Hide` vs `Drop`, and for
   unlocated records tally by extension class, so the next sweep can measure what the name test eats.
2. **Make the safety net real.** The footprint says stamped rows are kept "so the malware pipeline
   reaches every one of them", but a deleted record carries no hash field, so `KeywordHashAnalyzer`
   known-bad matching can never fire on it and nothing can promote it to Medium — §2a then removes all
   of them. Hash the addressable content (`resident_content_base64`, or the first cluster run) into
   `sha256` at collection so the Medium+ survival clause has something to act on.
3. **Invert the unlocated default from `Drop` to one summary row** — the Linux R1 pattern already shipped
   in `5f786b7` (`ext4 Journal (Deleted)`: `path_confidence=none` → one row naming count, span and the
   inode list). One row per (`parent_record`, extension class) carrying every file name keeps 100% of the
   record at ~1/100th the row count.

Also stale, two comments now contradicting §2a: `UserDeletionScope.Verdict.Hide` ("let the report hide it
behind its toggle … Never used to make a row disappear") and the `_comment` in `noise-rules.json` ("still
shown in the report behind a one-click toggle").

```python
# W1 file: vm-results/windows/verify/w1-baseline-real/facts.json, loaded the same way as F -> W1
D1=[f["Fields"] for f in W1 if f["SubArtifact"]=="NTFS $MFT (Deleted)"]
print(len(D1), sum(1 for r in D1 if (r["path"] or "").startswith("Users\\Manisha Malik\\AppData")), sum(1 for r in D1 if not r["path"]))
T9={f["Fields"]["record_number"] for f in F if f["SubArtifact"]=="File Activity Timeline"}
print(sum(1 for r in D1 if r["record_number"] in T9))   # 4 reused in-scope
```

### 1.3 W-FINDING-1 — fixed in `6ab0ab6`, verified in the W9 footprint

W1 said: *"were KEPT IN FULL but stamped as system noise, so the report hides them behind its one-click
toggle … Nothing here is removed from facts.json"*. W9 says: *"They are still COLLECTED, so the malware
pipeline reaches every one of them … What happens to a stamped row AFTER that is the report stage's call,
and under the current policy (CLAUDE.md §2a) it is REMOVED from both facts.json and report.html unless an
analyzer scored it Medium or above. The exact number removed, per sub-artifact, is disclosed separately by
the 'System-noise drop' entry — read the two together, because this count is what was stamped, not what
survived."* That matches `ScanRunner.DropSystemNoise` (`ScanRunner.cs:856`: drops `noise_class` facts
unless `Severity` ≥ Medium or `Classification == ThreatAnomaly`). **Closed** — except the two stale
comments named in §1.2.

### 1.4 `$UsnJrnl` survivors under AppData — Firefox machinery, and the native signals for it

1,784 of 2,815 sit under `Users\Manisha Malik\AppData`; **1,444 inside the one Firefox profile**, and
**1,130 of those in `datareporting\glean\db`** — Glean telemetry's atomic-replace loop on one file:
`data.safe.tmp` create (40; the other 490 creates were burst-collapsed) → `data.safe.bin` rename (530) →
old `data.safe.bin` delete (530). The burst collapser refuses renames and deletes by design, so the loop
survives at 1,060 rows. The same shape repeats for `recovery.jsonlz4`/`recovery.baklz4` (session-store
autosave) and `activity-stream.*.json.tmp`. Two signals, neither a filename list:

- **W-REWRITE (§2c aggregation, `$UsnJrnl`)** — rows sharing (`path`, `change_types`), i.e. the SAME
  object undergoing the SAME operation ≥20 times inside the journal window, become one row carrying the
  count, first/last time and USN range. A file deleted 530 times was re-created 529 times; that is a
  daemon's loop, not `rm -rf`, so the "never collapse deletions" caveat is not violated — the row still
  says "deleted 530 times". **10 groups absorb 1,276 rows → 10**; 0 groups under a user root; the
  largest user-root repeat is 1. Every group is Firefox state or `CloudStore` (28 `SecurityChange`).
- **W-BROWSERINT (classify-then-drop)** — the profile root Firefox itself declares in `profiles.ini`
  (already resolved by `FirefoxBrowserCollector`, line 78) **and** a subdirectory the codebase already
  names as browser plumbing in `SystemPathExclusions.BrowserInternalFragments` (`safebrowsing`,
  `datareporting`, `startupCache`, `shader-cache`, `crashes`, `security_state`, `jumpListCache`, `gmp-*`,
  `features`, `cache2` …). **Loose files at the profile root are never touched** — a first draft keyed on
  "profile root minus the evidence stores" would have eaten `tabnotes.sqlite`, `logins.db` and
  `credentialstate.sqlite`, which is why the rule is scoped to the machinery *directories* the content
  walk already skips. Marginal after W-REWRITE: **91** on `$UsnJrnl`, **128** on the timeline; 0 FP.
  Edge's internals are already removed by `appstate-local-microsoft-*` (13,117 timeline + 77 journal
  rows this run); Firefox's were not because `Mozilla` is not under `\Microsoft\` — this closes that
  asymmetry with the list the repo already maintains rather than a second one.

After W-DIGESTNAME + W-REWRITE + W-BROWSERINT the journal is **2,815 → 1,426**, and 71 of those are
harness. What remains: `System32\drivers` 288 (the PnP pass), pathless 231 (169 `FileDelete` — kept on
purpose, round one §3), `System32\config` 61 (hive transactions), 322 AppData singles.

### 1.5 `RDP Sessions` 784 — not RDP, not harness: the human's own console sessions, 3.8× inflated

Every row is `Microsoft-Windows-TerminalServices-LocalSessionManager` 21/22/23/24 with
`<User>LAPTOP-VBA4PEFR\Manisha Malik</User>` and **`<Address>LOCAL</Address>` on all 784** — console
logon (21, 204), shell start (22, 204), logoff (23, 197), disconnect/lock (24, 179), across **34
`SessionID`s** from 2025-09-10 to 2026-09. LSM writes these for local sessions too; the bucket name in
`EventLogsCollector.Bucket` (`EventLogsCollector.cs:736,759`) is wrong for the LOCAL case. Two defects
and one §2c:

- **§1b:** `user_sid` is `S-1-5-18` on every row — the WRITER (LSM runs as SYSTEM). The actor is in
  `UserData/EventXML/User`; the row must carry `User Account` from there, and `Source Address`.
- **Label:** "RDP Sessions" only when `Address != LOCAL`; otherwise "Interactive Sessions".
- **§2c:** one logon episode (21 → 22 → 24/25 → 23, correlated on `SessionID` and order) is one act:
  **784 → 204 rows** — logon, shell start, disconnect, logoff and duration as columns. This is a real
  triage asset (when was she at the keyboard), currently buried four-fold.

```python
import re; R=[f["Fields"] for f in F if f["SubArtifact"]=="RDP Sessions"]
g=lambda x,t:(re.search(r"<%s>(.*?)</%s>"%(t,t),x) or [None,None])[1]
print(collections.Counter((r["event_id"],g(r["raw_xml"],"Address")) for r in R), len({g(r["raw_xml"],"SessionID") for r in R}), sum(1 for r in R if r["event_id"]=="21"))
```

## 2. Proposals — measured SEQUENTIALLY, in the order to apply them

Each rule keys on a signal the OS, the filesystem or the application's own registry maintains about the
OBJECT; none keys on the writer; none is a hand-built path or name denylist. FP = rows under
Desktop/Documents/Downloads/Pictures/Videos/Music/OneDrive/`.ssh`, browser evidence stores, or
`ConsoleHost_history.txt`. "Marginal" = counted after every rule above it has already run.

### 2.1 `File Activity Timeline` — 51,768 → 25,586 (50.6% removed), user-root rows 12,351 → 12,351

| Order | Rule | Signal — what it describes | Mechanism | Marginal | FP | → rows |
|---|---|---|---|---:|---:|---:|
| 1 | **W-DIGESTNAME** | file name is a bare 32/40/64-hex digest — the object's name IS its content hash, the convention of a content-addressed store. Nothing a person names has this shape; the existing `ServicingArtifactFilter` "hex cache-shard identity" rule is the same judgement one size smaller. Breakdown: Firefox `cache2\entries` 20,079 · Intel `ShaderCache` 37 · Zoom 11 · `qtshadercache` 5 | **classify-then-drop** (AppData is suspect-writable; a hash-named dropper that YARA/known-bad scores Medium+ must surface). Stamp `NoiseClassifier.NoiseClassField` in `MftTimelineCollector` next to the W3 rules; predicate `MetadataNoiseRules.IsContentAddressedName` | **20,132** | **0** | 31,636 |
| 2 | **W-INSTALLROOT** | path is under an `InstallLocation` the OS's own Uninstall registry records (`crossplatform.osmetrics` → `Installed Applications.install_location`, 16 values on this host). The per-user analogue of W-VENDORROOT: Windows' own record of where an installer put its payload. Movavi 978 · VS Code 242 · Zoom `bin` 71 | classify-then-drop (user-space); install locations passed from the osmetrics collector or re-read from `HKCU\…\Uninstall` in `MftTimelineCollector` | **1,291** | **0** | 30,345 |
| 3 | **W-BROWSERINT** | §1.4 — inside the Firefox profile root from `profiles.ini` AND in a directory named by `SystemPathExclusions.BrowserInternalFragments`. Loose profile-root files never matched | classify-then-drop, reusing the existing fragment list | **128** | **0** | 30,217 |
| 4 | **W-BULKCREATE** | §2c aggregation: ≥20 files created in ONE parent directory with consecutive `si_created_utc` gaps ≤5 s — one extraction / install / build, not 20 acts. One row per run: folder, count, span, `record_number` range, every name (distinct by construction on NTFS). Same shape and disclosure as the shipped `$UsnJrnl` burst row, with the W-FINDING-4 fix applied from the start | aggregation in `MftTimelineCollector` (new gap-run helper shared with `UsnJrnlCollector.CollapseBursts`) | **4,717 rows → 86 rows**, non-user roots only (Python `Lib\test` 566, `Lib` 169, Zoom `ConfAvatar` 158, `tcl8.6\tzdata` 141, `OEM\CaringCenter\DRV` 131, `Windows\INF` 334 …) | **0** | **25,586** |

**W-BULKCREATE under user roots is the orchestrator's call, measured both ways.** The same run rule
would also fold **58 groups / 8,323 rows** under Downloads (41 groups: the two Nuitka build trees
`gui_launcher.build`, three driver-installer unpacks), Pictures (14: phone-photo imports of 2023-08-05)
and Desktop (3: `vivo phone\New folder`, 2023-06-29) — every one of them is genuinely a single act
(an unpack, a build, a bulk copy), and every name survives on the row. Applied, the artifact ends at
**17,321**. Not applied, 12,351 user-root rows stay one-per-file. Recommendation: apply it — the report
inlines 5,000 of 51,768 today, so per-file rows for a 2,745-file build tree are already invisible, while
one row saying "2,745 files built here at 20:57Z" is legible. Either way `Documents` (169), `Videos`,
`Music`, `OneDrive` (14) and `.ssh\authorized_keys` are untouched (no group ≥20).

Remaining after 2.1: Downloads 10,218 · AppData 9,679 (Zoom `ConfAvatar` 3,408 + `WebviewCacheX64`
1,856; Python `Python310` ≈3,100; `Nuitka\Cache` 1,837; `pip` 236) · `OEM\CareCenter\DebugLog` 2,064 ·
Pictures 1,490 · Desktop 430. The Python and Zoom-data blocks are the two remaining machinery blocks
with no native signal in this exhibit: Python's HKCU Uninstall entry has no `InstallLocation` (its
`HKCU\Software\Python\PythonCore\3.10\InstallPath` does, and is not collected); Zoom's `data\` is app
state outside its `InstallLocation`. Named, not solved.

```python
hexn=re.compile(r"^[0-9a-f]{32}$|^[0-9a-f]{40}$|^[0-9a-f]{64}$",re.I)
T=[f["Fields"] for f in F if f["SubArtifact"]=="File Activity Timeline"]
s1=[r for r in T if hexn.match(r["file_name"])]; T=[r for r in T if not hexn.match(r["file_name"])]           # 20132
locs=[l.rstrip("\\").replace("C:\\","").strip('"').lower() for l in (f["Fields"].get("install_location") for f in F if f["SubArtifact"]=="Installed Applications") if l]
ui=lambda p:any(p.lower()==l or p.lower().startswith(l+"\\") for l in locs)
s2=[r for r in T if ui(r["path"])]; T=[r for r in T if not ui(r["path"])]                                     # 1291
# W-BROWSERINT and W-BULKCREATE: final.py / bulk_final.py — gap<=5s runs per parent dir on si_created, files only, >=20.
# NOTE: `path` on timeline and journal rows already INCLUDES the file name; parent = path.rsplit("\\",1)[0].
```

### 2.2 `NTFS $UsnJrnl` — 2,815 → 1,426

| Order | Rule | Mechanism | Marginal | FP | → rows |
|---|---|---|---:|---:|---:|
| 1 | **W-DIGESTNAME** (as 2.1) | classify-then-drop in `UsnJrnlCollector` | **32** | 0 | 2,783 |
| 2 | **W-REWRITE** (§1.4) — same `path` + same `change_types` ≥20 → one row (`occurrences`, first/last, USN range) | aggregation, `UsnJrnlCollector` after `CollapseBursts` | **1,276 → 10** | 0 | 1,517 |
| 3 | **W-BROWSERINT** (§1.4) | classify-then-drop | **91** | 0 | **1,426** |

Not proposed: 46 remaining `*.tmp` staging rows at the profile root (`sessionCheckpoints.json.tmp` 16,
`activity-stream.*.json.tmp` 30) — below threshold, and `.tmp` alone is suspect-controllable. The
`FileCreate(X.tmp)` → `RenameOldName(X.tmp)` pairing is the OS's own atomic-replace signature and would be
the honest rule if this class ever grows; recorded, not built.

### 2.3 `Document Content` — 12,349 → 983, of which two steps are defects, not noise

| Order | Item | What it is | Mechanism | Marginal | → rows |
|---|---|---|---|---:|---:|
| 1 | **D-OCRFAIL (defect)** | 8,211 rows whose `extraction_error` is *"tesseract/tessdata not provisioned on sidecar"* — one row per image saying the same sentence, plus one footprint line each (the 8,775-entry footprint is mostly these). `ContentExtractionModule.DropTextlessFacts` keeps them because `IsCoverageGap` treats "not provisioned" as per-file. 1,428 are user pictures, 3,702 are Zoom's emoji PNGs, 2,247 vendor-root. **Fix:** when the sidecar is absent, emit ONE row per source root with the count (or none) and one footprint line; keep per-file rows for per-file failures only. Harness note: `sidecar/ocr/windows-x64/` exists in the repo but `tesseract.exe`/tessdata were not on the host's sidecar — provisioned, these would have OCR'd. | defect | **8,211** | 4,138 |
| 2 | **D-IPV6 knock-on** | once the IPv6 regex is fixed (§3), 2,114 documents whose only "hit" was `ce::`-class junk become no-signal and fall to the EXISTING `NoiseClassifier` `no-signal` rule (`NoiseClassifier.cs:375`). 2,061 are `OEM\CareCenter\DebugLog`. Nothing to build. | existing rule | **2,114** | 2,024 |
| 3 | **W-VENDORROOT (extend to Document Content)** | round one's rule, never applied to this walk: `Program Files`, `Program Files (x86)`, `ProgramData`. 274 of these carry a real analyzer hit — the `PII Hit` row survives on its own severity; only the document body row goes. | classify-then-drop (ProgramData is user-writable) | **1,011** | 1,013 |
| 4 | **W-INSTALLROOT** (as 2.1) | Zoom `bin` 26, VS Code 3, Movavi 1 | classify-then-drop | **30** | **983** |

Remaining: `Windows\Logs\MeasuredBoot` **607** — TCG measured-boot logs flagged `BINARY /
ENCRYPTED_BLOB` by the entropy classifier. `\windows\logs\` is not in `SystemPathExclusions.WindowsFragments`
although every neighbour of it is; adding it is the existing stock-OS-tree mechanism (§2: "standard OS
event logs … kernel background traces"), hard-exclude at the walk, admin-only tree. **+607**, plus
`Windows\Panther` 11. Then 178 AppData, 69 Downloads, 40 `.vscode`, 8 Desktop — 128 with a real signal.

```python
D=[f["Fields"] for f in F if f["SubArtifact"]=="Document Content"]
print(sum(1 for r in D if r["extraction_error"] and "tesseract" in r["extraction_error"]))   # 8211
# knock-on: doc2.py — docs with entity_hits=yes whose every PII hit is junk-IPv6 and no Keyword/Regex/Crypto hit -> 2114
print(sum(1 for r in D if "\\Logs\\MeasuredBoot" in r["path"]))                                # 607
```

### 2.4 `PII Hit` — 7,677 → 1,105 by two defects; no noise rule

No rule is proposed: after the defects below, 1,105 hits remain (EMAIL 408 · Aadhaar 232 · Passport 107
· IPv4 76 · Phone 62 · MAC 61 · Card 50 · Crypto 45 · IMEI 42 · …), 91 checksum-valid, 67 under user roots.
Their sources are the vendor-root documents §2.3 removes (Git `share` docs 129 emails, Acer CareCenter 59,
WinSAT 61 Aadhaar-shaped numbers) — the source-object rules fix the document rows; the hits stay because
they are findings, which is correct. Two engine notes for the PII track, not this one: `PASSPORT_NUMBER`
matches GUID fragments (`D3611534`) and URL tokens (`S1994014`) — 43 of 107 from Windows Kits; and 241
hits are on `file_name` (Zoom avatar names `…@xmpp.zoom.us`, 94 EMAIL) — a file name is not human text.

### 2.5 No rule — say so

- **`Browsing History` / `Cookies (Metadata)`** — user evidence by definition. Both are doubled (§3).
  Corrected recall for the phase log: Cookies **276 → 1,919** (not 3,838); History 2,334.
- **`JumpList` 877 · `LNK` 617 · `ShellBags` 381** — direct user interaction; only harness rows (9/6/13).
- **`Prefetch` 515** — execution evidence; no path column, so no signer/root signal applies. 9 harness.
- **`Process Snapshot` 208 / `Network Connections` 78** — double-store confirmed gone.
- **`Log Integrity` 227** — one row per EVTX channel, 86 of them with `records_parsed = 0`. Optional §4C:
  one summary row for the 86 empty channels. Not noise.

## 3. Defects (not noise rules) — highest value first

| Id | Where | What | Measured |
|---|---|---|---|
| **D-DOUBLE-BROWSER** | `BrowserArtifactsModule.StampDefaultBrowser` (`BrowserArtifactsModule.cs`, the loop ending at `:161`) | Returns `fact with { Fields = … }` after the originals were published; both copies reach the store — the exact L-FINDING-4 mechanism, which `e603b1c` fixed only for `ProcessLineage` and `LiveNetworkEnrichment`. Half of every browser table carries `is_default_browser`, half does not. | Cookies 3,838 = **1,919×2**; History 4,668 = **2,334×2**; Extensions 136 = **68×2**. `dup.py`. |
| **D-IPV6** | `analyzers/PiiPatterns.cs:263` | Compressed-IPv6 pattern `(?:[0-9A-Fa-f]{1,4}:){1,6}:(…)?` accepts ONE hex group before `::`, and its lookbehind excludes hex letters only — so `Service::` yields `ce::`, `Lib::Class` yields `b::C`. Fix: word-character lookaround `(?<![0-9A-Za-z_:.])…(?![0-9A-Za-z_:.])` and ≥3 groups unless the literal is `::1`/`::`. | **6,426 of 6,502** IP hits have ≤2 groups (`ce::` 2,068 · `A::` 1,932 · `b::C` 916 · `b::` 916 · `B::` 309); 75 IPv4; 1 real IPv6. 84% of the artifact. `pii.py`. |
| **D-BURST-COUNT** (W-FINDING-4) | `UsnJrnlCollector.BurstToFact` | §1.1 | 27,029 claimed vs 951 distinct |
| **D-RDP-LABEL / D-RDP-SID / RDP §2c** | `EventLogsCollector.Bucket`, fact builder at `:647` | §1.5 | 784 rows, all LOCAL, all SID `S-1-5-18`, 204 real episodes |
| **D-OCRFAIL** | `ContentExtractionModule.DropTextlessFacts` / `IsCoverageGap` | §2.3 | 8,211 rows |
| **D-MACHEX** | `windows/UsbRegistryCollector.cs:96` (`Mounted Devices.value_data`) | REG_BINARY UTF-16LE device signatures are emitted as a `5F-00-3F-00-…` hex dump (§4A: decode, don't dump); the MAC regex then matches every 6-octet window. Decode to text at the collector and the false MACs vanish at source. | **146** `MAC_ADDRESS` hits, every one from this field |
| **D-DELETED-DISCLOSURE** | `MftDeletedCollector.ResolvePaths` | §1.2 items 1–3: split stamped/dropped by verdict and extension class; hash addressable content so §2a's Medium+ net can fire; unlocated default → summary row | 1,767 stamped + 656 dropped, unsplit |
| **D-LOW-FINDING-KEPT** | `ScanRunner.DropSystemNoise.Scored` | Every `ThreatAnomaly` counts as scored, so the 215 hits the PII engine itself stamped (130 Aadhaar Verhoeff-failed `system-noise`, 85 `win-temp` `system-churn`, all **Low**) survive the drop the engine asked for. Minor; decide whether Low-severity, engine-stamped findings should be exempt. | 215 |
| **W-FINDING-5 (recall)** | `FirefoxBrowserCollector` | Firefox `cache2` is not parsed — `Cache (Metadata)` = 2 rows, both Edge. The 20,079 hash-named timeline rows were the exhibit's only trace of that cache; W-DIGESTNAME removes them, so the parser gap must be logged with it. | 20,079 |
| **stale text** | `UserDeletionScope.Verdict.Hide` doc comment; `noise-rules.json` `_comment` | both still describe the pre-§2a toggle | — |

## 4. Amcache / Shimcache — signer filtering: NOT measurable on this exhibit; the prerequisite

Neither row shape carries a signature field. `Amcache` has `publisher` and `product_name` (the PE
**version resource** — suspect-controlled, "microsoft corporation" on 697 rows, `None` on 420) and `sha1`
(first 31 MB only). `Shimcache` has 377 path rows and 293 UWP rows (`package_publisher_id`:
`8wekyb3d8bbwe` 192, `cw5n1h2txyewy` 66, DuckDuckGo 26, others 9). NSRL known-good matched **59 facts in
the whole run** (not split by artifact) — too thin to carry a rule, and the current Win11 build postdates
the "modern-minimal" set. What is missing is exactly what `RunKeysCollector.cs:127-147` already does:
`AuthenticodeVerifier.Verify(path)` → `signature_status`, `signature_signer`, `risk_indicator`. Add those
three fields in `AmcacheShimcacheCollector.CollectAmcache` / `CollectShimcache` for rows whose `path`
resolves, then measure on the next sweep. Composition to expect: Amcache 1,248 under vendor/OS roots,
106 under `Users` (AppData 85, Downloads 19, Desktop 1); the 208 rows corroborated by Prefetch/Shimcache
(`execution_source_count > 1`) are the ones an investigator reads first — sort by it in the report.

**Declined now:** W-VENDORROOT on Amcache (~1,240 rows) — an *unsigned* binary in `Program Files` is the
row to keep, and the root cannot tell it from a signed one; the signer is the signal. UWP publisher-ID
filtering — DuckDuckGo IS user evidence, and a Microsoft inbox app the person used is evidence (§2b).

## 5. Declined this round

- **Owner SID from `$Secure`** — unchanged from round one; still unmeasurable, still behind `Get-Acl`.
- **Vendor-root / publisher rules on execution artifacts** — §4.
- **A `.tmp` name rule on the journal** — 46 rows, suspect-controllable; the create→rename pairing is the
  honest form if ever needed (§2.2).
- **Keeping the Firefox `cache2` timeline rows as "browser evidence"** — they ARE what was viewed, but
  20,079 hash-named timeline rows are not the way to show it; the parser (W-FINDING-5) is.
- **Filtering `Log Integrity` or `Prefetch`** — no signal, no need.

## 6. What must SURVIVE, by name and count (the survival gate for W10)

- Timeline user roots **12,351** exactly: Downloads 10,225 · Pictures 1,492 · Desktop 435 · Documents 175
  · Videos 10 · OneDrive 8 (+6 deeper) · Music 4 · `.ssh\authorized_keys` 1 (+1). Under the user-root
  W-BULKCREATE option the SET of names survives inside 58 rows; assert on names, not rows.
- `ConsoleHost_history.txt`: timeline 1, journal 4, Document Content 1.
- Firefox evidence stores at the profile root, timeline: `places.sqlite`, `cookies.sqlite`,
  `formhistory.sqlite`, `favicons.sqlite`, `key4.db`, `cert9.db`, `permissions.sqlite`,
  `webappsstore.sqlite`, `storage.sqlite`, `protections.sqlite`, `content-prefs.sqlite`,
  `search.json.mozlz4`, `sessionstore.jsonlz4`; plus `storage\` 894 rows, `sessionstore-backups` 4,
  `bookmarkbackups` 2, `extensions` 3; and the loose `tabnotes.sqlite`, `logins.db`, `credentialstate.sqlite`.
- Journal: 231 pathless rows (169 `FileDelete`); `Desktop\DuckDuckGo.lnk` (the one user-root row).
- Deleted: the 3 non-harness rows; and the harness 20 until `COPYFILE_DISABLE=1` is in the push.
- RDP → sessions: all 34 `SessionID`s and all 204 logon episodes, now with `User Account` filled.
- PII: the 91 checksum-valid hits (IMEI 42, Crypto 26, Aadhaar 17, Card 6) and the 76 High.
- Every `Browsing History`, `Cookies`, `LNK`, `JumpList`, `ShellBags`, `Prefetch` row — once, not twice.

## 7. Loader and scripts

Scripts are in the planner's scratch dir
`/private/tmp/claude-501/-Users-priyanshu-Desktop-Forensic-Tool-ForenSight/df465710-3e7a-4ea4-b118-11b7e069ff6d/scratchpad/win-fable/`
(`load.py`, `fp.py`, `fields.py`, `tl.py`, `usn.py`, `dup.py`, `pii.py`, `pii2.py`, `doc.py`, `doc2.py`,
`rdp.py`, `rdp2.py`, `inst.py`, `ff.py`, `del.py`, `exec.py`, `harness.py`, `seq.py`, `final.py`,
`bulk_final.py`). The loader every snippet assumes:

```python
import json, collections, re
t=open("vm-results/windows/verify/w9-verify-real/facts.json").read().lstrip()
F=json.loads(t) if t.startswith("[") else [json.loads(l) for l in t.splitlines() if l.strip()]
```
