# Handoff — forensic noise, collection scope, and the report bottleneck

**Updated:** 2026-09-02 · **Base commit:** `8c3d2ed` · **Suite:** 2019/2019 green

> ⚠️ **One flaky test.** `FactStoreBatchInsertTests.A_live_poll_is_served_while_AddRange_is_still_writing`
> fails intermittently under full-suite load and passes in isolation and on re-run (observed 2 of 4 runs
> on 2026-09-02). It is a timing-sensitive concurrency check on the fact store and predates this round's
> changes. Not investigated — noted so a future red run is not mistaken for a regression.

**Targets.** Windows 11 ARM64 VM `Priyanshu@172.16.247.128`, `C:\forensight\` (triage.exe, vm.lic,
sidecar, seeded). Ubuntu 26.04 ARM64 VM `priyanshu@172.16.247.129`, `~/triage-new`,
`~/forensight.lic`, sidecar at `~/sidecar` (**copy it from the repo — the VM has no `sidecar/` of its
own, and a scan with no keyword lists silently reports zero regex hits**). Both VMs live under
`/Volumes/APFS`; the Ubuntu one is usually powered off.

Read `CLAUDE.md` first, especially the **Real-Host Verification Gate**. Six defects this round were
invisible to a green suite and only appeared in real output.

---

## 1. The governing principle (decided by the operator — do not re-litigate)

**Collect what evidences what a PERSON did.** The tool exists so an investigator or LEA can act on a
seized victim-or-suspect machine, so a fact earns its place by recording an actor's action —
authentication, execution, account change, install, mount, remote access, exfiltration — not by
recording an OS default.

Three consequences, all now locked:

1. **Gateway #19 Q1 is REVERSED** (`triage-noise-reduction.md` §6). Forensic noise is dismissed **at
   collection** and never written to `facts.json`.
2. **Gateway #24 is DECIDED** (`triage-collection-scope.md` §7). Option C rejected — no sidecar
   CSV/NDJSON, Q4 withdrawn. Report cap stays **5,000 per sub-artifact**; over-cap facts still go to
   `facts.json`. **No whole-volume search** — targeted artifact collection only.
3. **Severity is not the axis.** The obvious journald rule is "keep priority ≤ warning" and it is
   wrong: priority is system *health*. A kernel DMA warning is high priority and evidence of nothing;
   `session opened for user root` is priority 6 (info) and is the line an investigation is looking
   for. Windows made the same call by keeping 4624/4688/4720/7045 rather than "all errors".

**Every dismissal rule must meet all four §6.3 constraints** — binding, not advice:
1. Keys on what an artifact **provably is**, never where it sits.
2. Counted and disclosed per sub-artifact in the footprint; silence means nothing was dismissed.
3. Reversible from the CLI, so no artifact is permanently unreachable.
4. Never outranks a severity floor.

**§7.2's added condition**, which makes a location-based *scope* compatible with constraint 1: a
declared collection scope must be **enumerated in the report as the actual roots walked**. A summarised
scope is indistinguishable from a hidden denylist.

---

## 2. What is done (all real-host verified)

### Windows

| Measure | Before | After |
|---|---:|---:|
| `windows.eventlogs.lab` total facts | 3,493 | **9,822** |
| — Security records | **0** | 11,377 |
| — Windows PowerShell / PowerShell-Operational | **0** | 4,938 / 2,174 |
| — System | **0** | 1,477 |
| — Logon Events / Process Execution | **0** / **0** | 7,953 / 510 |
| — generic "Event Record" chatter | 3,493 | 623 |
| `.evtx` readable by the raw route | 45 of 180 | **180 of 180** |
| `$MFT` timeline facts carrying a path | **0** | **96,907 / 96,907** |
| Noise rules firing | **0 of 683,569** | **54,495 of 99,861** |
| `crossplatform.deletedfiles` facts | 200,000 (99.99% servicing) | 691 |

### Linux

| Measure | Before | After |
|---|---:|---:|
| Total facts (`linux.artifacts` + `.lab`) | 267,983 | **57,221** |
| System Journal (journald) | 197,384 | 17,388 |
| System Log (syslog) | 19,999 | 330 |
| Package History (dpkg/apt) | 14,956 | 4,264 |
| `pii:Phone` hits | 141 | **0** |
| `Regex Hit` | 5,596 | **2** |
| syslog lines that actually parse | **0%** | **100%** |

Kept on Linux is actor evidence: sshd-session 6,705, systemd-logind 4,184, sudo 3,923, containerd
709, CRON 515, snapd 294, podman 274, dockerd 197, pkexec 56, plus the tamper trail
(systemd-journald, auditd, rsyslogd, logrotate) kept unconditionally — the floor equivalent of
Windows 1102/104.

### Commits this round

| Commit | What |
|---|---|
| `cd9e294` | LZNT1 + `$ATTRIBUTE_LIST` wired into `WindowsRawVolumeReader`; `triage verify-raw-dev` |
| `798503a` | Windows Lab event-ID target list; Gateway #24 §7 decision recorded |
| `7abbbd5` | `$MFT` parent chain → full paths, both walks |
| `d17f7f0` | PII/regex precision: phone strictness, vendor addresses, `PWD=` credential bug |
| `9baabd6` | Linux log target sets + rsyslog RFC3339 parser fix |

### Six defects a green suite could not see

All six looked like success. Every one was found by reading real output.

1. **`InitializedSize` ignored** (`WindowsRawVolumeReader`). Allocated-but-never-written clusters were
   served as file content — another file's data spliced into an unrelated artifact (measured: ARM64
   machine code inside an `.evtx` where the OS returns zeros). Evidence contamination, affecting
   **every** raw read, not just compressed ones.
2. **`PWD=/home/...` reported as a discovered credential at HIGH severity**, 2,792 times. High is
   exempt from the report cap, so it could never be trimmed out.
3. **`LinuxSyslogCollector` knew only RFC3164/RFC5424.** rsyslog's current default writes RFC3339 with
   no `<PRI>`, so every `/var/log/syslog` fact on every modern Debian/Ubuntu came back with all fields
   null and only `raw_line` set. A raw_line-only fact is still a fact, so it looked like it worked.
4. **`ActualSize` read from the last `$DATA` fragment**; NTFS records it only on the VCN-0 one, so
   multi-fragment streams declared 0 bytes and PowerShell's logs were unreadable.
5. **A partially allocated compression unit treated as stored**, putting an LZNT1 chunk header into
   the file body as content.
6. **112 of 187 phone hits were `4294967295`** — UINT32_MAX, auditd's "unset" sentinel — inside
   journald message text, which no field-name rule can gate.

### The standing verification tool

```bash
triage verify-raw-dev --dir "C:\Windows\System32\winevt\Logs" --pattern *.evtx --footprint
```

Reads every file by BOTH the raw-volume and file-API routes, compares SHA-256, **re-reads the API on
both sides** so a live write cannot be mistaken for a bad decode, and prints the cluster-run layout
for any mismatch. Use this — not the test suite — to accept any change to the raw reader.

---

## 3. Next, in order

### 3.1 Gateway #24 §7 implementation — BUILT 2026-09-02 (`782a50c`), NOT YET REAL-HOST VERIFIED

**Option A was built** — `ForenSight.Modules.Common.NtfsCollectionScope`, applied by all three walks.
Details in `docs/gateways/triage-collection-scope.md` §7.5. Suite 1963/1963 green, which per §5 proves
nothing: **the Windows VM was down when this was written, so no before/after has been measured.**

**What still has to happen on the Windows VM**, and it is the whole verification:

1. Re-run `-m all --lab` and read the footprint's `collection scope —` lines. They must name the volume
   root, the actual top-level directories of `C:`, and every `\Windows` subtree, verbatim.
2. Record the new fact counts for `File Activity Timeline`, `NTFS $MFT (Deleted)` and `NTFS $UsnJrnl`
   against the 96,907 / 691 / (post-`9baabd6`) baseline, and the excluded count each walk reports.
3. **Confirm the scope did not eat evidence.** Grep the new `facts.json` for the seeded artifacts under
   `C:\Users\Priyanshu` — they must all still be there. A large drop that also loses a seeded file is
   the failure mode, not a success.
4. **Confirm `$UsnJrnl` facts now carry a resolved `path`.** They are newly path-resolved; a run where
   every `path` is null means `EntryIndex` came back null and the walk silently widened to unlocated —
   which the footprint does say, so read it.
5. Sanity-check `--all-filesystem-records` restores the old counts.

Confirmed against the source before the change, 2026-09-02:

| Walk | What it iterates today | Measured on the Windows VM |
|---|---|---|
| `MftTimelineCollector` | `foreach (mft.FileRecords.Values)` — every allocated record | **184,174 records** → 96,907 facts |
| `MftDeletedCollector` | every FILE-record slot, `RecordScanCap` 4,000,000 | ~373,000 scanned → 691 facts |
| `UsnJrnlCollector` | last 1 GB of `:$J`, `MaxRecords` 1,000,000 | bounded, but not targeted |

They do NOT crawl the filesystem reading file bodies — they parse `$MFT` and `$UsnJrnl:$J`, which are
single files. But they DO enumerate every record on the volume, and the servicing filter and noise
classifier are **post-enumeration** filters: they cut what is reported, not what is walked.

**The fork to decide before coding.** Finding records under `\Users\X\Downloads` requires resolving
parent chains, which currently means parsing the whole `$MFT` regardless. So "targeted" can mean:

- **A — filter by resolved path before emitting facts.** Cuts `facts.json`, memory and report size.
  Small change: path resolution (`7abbbd5`) was the prerequisite and is done, which is what made a
  location-scoped walk expressible at all.
- **B — traverse `$INDEX_ROOT`/`$INDEX_ALLOCATION` from the root down to the targeted paths only.**
  Also cuts parse time and I/O. Large change: a new NTFS B-tree walker; EZ's library does not do this.

**A was done** (see above). It satisfies the operator's requirement (no clutter, targeted collection, roots
enumerated in the report per §7.2). B is a performance optimisation — reach for it against a
measurement, not on principle.

Whichever is chosen, §7.2's condition is binding: **enumerate the walked roots in the report**, as the
actual list, not a summary.

### 3.2 Linux `containers.lab` — MEASURED, and it needs an operator decision

Measured on the live VM 2026-09-02: **every one of the 21,414 `Docker Container Log` facts is
synthetic** — `LOGLINE-<n> padding…` ×20,001 from `fs-bigLog` and `heartbeat` ×1,411 from `fs-running`.
The host holds no real container log data, so no content rule can be tuned or validated on it.

The axis does not transfer, and the reason is structural: every dismissal rule shipped so far keys on a
field the record itself carries (event ID, `_COMM`, syslog producer, vendor file identity). A Docker log
line is `{"log":"<arbitrary string>","stream":…,"time":…}` — no producer, no meaningful severity.
`heartbeat` and `POST /admin/upload.php 200` are structurally identical.

**RESOLVED — the operator approved Option B and extended it with a security-indicator allowlist,
2026-09-02.** Gateway #21 §7 Q1 is formally superseded; the reversal and the full ruleset are recorded
in `linux-container-artifacts.md` §8. Implemented as `ContainerLogRules`: nine enumerated indicator
categories, `matched_rule` on every fact, 5,000 matching lines per container (oldest dropped first,
rules run over the WHOLE file so the cap is spent on security-relevant output), a per-container
`Container Log Summary` carrying the original file's path/size/line count and exactly what was dropped,
and `--all-container-logs` to reverse it. Real-host verified: **21,414 → 0 collected lines** on the VM,
which is verifiably legitimate there (the logs hold only synthetic padding and `heartbeat`), plus a
positive proof via a disposable fixture in which all nine categories fired correctly.

The search-coverage cost is accepted knowingly and is stated in the footprint, the CLI help and the
class doc rather than implied. Lifecycle, mount, privilege and upper-layer metadata are unaffected —
proved by running the same host with and without the opt-out and diffing the counts.

Two ruleset defects that only real data exposed: a bare `401`/`403` matched `LOGLINE-401`, and
`AWS_SECRET_ACCESS_KEY=` was missed because `_` is a word character so `\bsecret\b` never bounded. Both
fixed and covered by tests.

### 3.2b Linux live

Not yet examined. From the 2026-08-31 sweep: `Docker Container Log` was 21,359 facts (5,001 carried),
`Podman Layer Content` 1,473, `File Hash` 1,344. Container stdout/stderr is application output with no
inherent structure, so the actor-action test does not transfer cleanly — decide the axis before
coding. `linux.containers` (live) had `Docker Container Log` 1,000 and `Podman Upper Layer` 144.

### 3.3 macOS — EXAMINED 2026-09-02 on the real host. No noise crisis; TWO REAL BUGS instead.

Full `-m all --lab` run on the Mac (unelevated): **32,885 facts**, against Windows' 96,907 and Linux's
82,434. The big buckets are Browsing History 7,508, App Usage 5,926, OS Install Log 5,000 — genuine
user activity, not chatter. **macOS does not need the Windows/Linux treatment.** What it needed was two
defects that only real output could show:

**BUG 1 — `OS Install Log` kept the OLDEST entries at its cap (`ed0c158`, fixed and re-verified).**
`/var/log/install.log` on the host is 42 MB / 271,998 lines running to 2026-09-02. The collector reads
the last 5 MB, then stopped at `MaxInstallLogFacts = 5,000` — reading FORWARD, so it kept the front of
the tail. Measured: it reported install history **2026-07-06 → 2026-07-17** while the log ran to
**2026-09-02**. The most recent six and a half weeks of installs were silently absent, which on an
on-scene triage is precisely the part that matters. After the fix, verified on the same host:
**2026-08-22 → 2026-09-02**, with the drop disclosed ("the OLDEST 23,794 were dropped … truncated at
its START"). `LinuxSyslogCollector` already had this right and was the model.

**BUG 2 — `MacShellHistoryCollector` had the same shape (`3bff80e`).** `.Take(MaxLinesPerFile)` over an
append-ordered history file keeps the oldest 50,000 commands. Latent on this host (1,128 facts) but the
identical defect, on the highest-value actor artifact there is. Now `.TakeLast`.

Swept every other capped walk for the shape. `MacOsMetricsCollector`'s login cap is correct (`last`
emits newest-first), `LinuxSyslogCollector` and the journald walk are correct, and the NTFS walks were
already tail-read. These two were the only ones.

**Verified healthy while there:** `FsEventsCollector` correctly targets
`/System/Volumes/Data/.fseventsd` (the `806e86d` fix) and discloses the TCC/elevation refusal by name.

**Left alone deliberately:** `Persistence (On-Disk Catalog)` is 878 of 928 facts under
`/System/Library` — Apple's own sealed, signed System volume, the macOS analog of Windows servicing
artifacts. Suppressing it is tempting and was NOT done: Gateway #15 §1.2 explicitly asked for the full
launchd surface, and the honest version of the rule (§6.3 constraint 1 — key on what it provably IS)
would have to verify the seal is actually enabled, which needs `csrutil` — a child process Gateway #15
modules are barred from spawning. At 2.8% of the macOS fact count it is not worth a gateway amendment
yet. Reconsider if a macOS host ever shows a volume problem.

### 3.4 PII precision — MEASURED, FIXED and RE-VERIFIED (`c363b50`)

The handoff said "measure before changing anything". Measured, and it was not what the wording
suggested. **5,889 of the 5,905 `pii:IpAddress` findings were the SAME value** — `172.16.247.1`, the
examiner's own SSH client — recurring once per sshd/sudo/logind journal record. **Five distinct IP
values produced 5,905 findings.** So the answer to "is a source IP evidence or noise" is: it is
evidence, and it was being reported 1,181 times over.

Fixed in the analyzer, not by suppressing anything: **one finding per distinct value per place it was
found** (kind + value + module + sub-artifact + path + field), carrying an `occurrenceCount`. A value
seen somewhere else still gets its own finding, because that is a different fact about the evidence.
The count is omitted entirely when something occurred once, so its presence always means "this
repeated".

This is not a dismissal rule and meets no §6.3 test, because nothing is dismissed. It matters
specifically because PII findings are Medium/High + `ThreatAnomaly` and therefore **cap-exempt** (§3.5)
— those 5,905 rows could not be trimmed by any downstream control, and they bury the genuine hit.

Re-verified on both real hosts:

| Host | PII Hit before | after | Total facts |
|---|---:|---:|---|
| Ubuntu 26.04 VM | 5,914 | **27** | 82,434 → 77,003 |
| macOS (this host) | 630 | **252** | 32,885 → 32,541 |

Every distinct value survived. The journald IP now reads as
`172.16.247.1 ×1,296 | System Journal (journald) / message` — strictly more information than 1,296
identical rows. Note it still appears once per journal FILE, which is intended: a different source file
is a different place.

### 3.4b Remaining PII precision

`pii:IpAddress` is now the dominant hit kind on Linux (5,857 of 5,857 PII hits). Most come from
`Auth / Logons` and `sshd-session` journald records, where a source IP **is** the evidence — so this
may be correct rather than noise. Measure before changing anything. Also still reported by design:
GNOME/snap extension ids logged as `<name>@ubuntu.com` inside journald message text (256 on the
measured host) — neither the value nor the field can prove what they are, and widening the rule would
become a vendor-domain denylist that suppresses real people.

### 3.5 The report cap — resolved, no action needed

Investigated and **it is not a bug**. `PII Hit`/`Regex Hit` exceed 5,000 because they carry
Medium/High severity and `ThreatAnomaly` classification, which makes them exempt from the cap by
design (Gateway #19 §4 Option C layer 3 item 1: *a finding can never be trimmed out of the exhibit*).
Sub-artifacts showing exactly **5,001** are the cap working plus one floor-exempt finding. The fix for
"too many findings" is upstream precision, which is what `d17f7f0` and `9baabd6` did.

### 3.6 Front-end rendering — RE-MEASURED 2026-09-02. Premise holds. One free 17.7% taken.

Re-measured on both real hosts at `3bff80e`, as instructed:

| | facts | facts.json | report.html | of which data island |
|---|---:|---:|---:|---:|
| macOS (this host) | 32,541 | 24.7 MB | 23.5 MB | 23.0 MB |
| Ubuntu 26.04 VM | 77,003 | 57.7 MB | 26.3 MB | — |

**The premise survives the re-measurement.** The template itself is only 534 KB; effectively the whole
report is the injected blob. Fact counts falling 79–91% did not shrink it proportionally because the
reductions hit sub-artifacts that were already over the 5,000 report cap — trimming 197,384 journald
facts to 17,553 changes `facts.json`, not what the report inlines.

**Taken already, and it was free:** the data island was serialized with `WriteIndented = true`.
It is machine-read by the front-end and never by a human, so 22.7% of it was whitespace. Now compacted
(`ReportGenerator.CompactOptions`, cloned from the shared context so the `\u003C` escaping that stops a
`</script>` breakout cannot drift). Verified on the real host: **report.html 23,522,350 → 19,351,586
bytes (−17.7%)**, identical fact set, and **`facts.json` is deliberately untouched and still indented** —
un-indenting THAT changes its bytes and its hash, which stays the operator's call (§3.7).

**What is left is genuinely the front-end.** 19.4 MB for a real 32,576-fact evidence set is close to the
floor for a single inlined file, and on macOS there is nothing left to cut at collection: the big
buckets are Browsing History 7,508, App Usage 5,926, OS Install Log 5,000 — all actor evidence. The
operator-supplied techniques (virtual scrolling, backend pre-chunking, Web Workers, chunked rendering,
retained per-module render state) are the remaining lever and are a project, not a patch.

**Do not re-derive the Windows number from these.** The Gateway #24 §7 scope (§3.1) is unverified on the
Windows VM, and Windows was the host with the 96,907-fact timeline — it is where the scope should move
the report size most.

Operator-supplied techniques to apply (via Gemini, 2026-09-02):
- **Virtual scrolling** (render only visible rows)
- **Pre-chunk the index data on the backend** so the front-end never slices a large blob at runtime
- **Offload heavy work to Web Workers**
- **Pagination / chunked incremental rendering**
- **Pre-render module HTML, keep rendered state** so a revisited tab is not rebuilt

Governing constraint (Gateway #24 §2.2, §7.4): **a static HTML document can never be the review
surface for a full-volume dataset.** Targeted collection is what makes the locked single-file format
viable — the exhibit carries findings, not an inventory.

### 3.7 Deferred — phase-1 scan perf

`docs/HANDOFF-SCAN-PIPELINE-PERF.md`. Code complete and green, **not real-host verified**. Item 3 is
blocked: `ForenSightJsonContext` sets `WriteIndented = true`, so stored `fields_json` cannot pass
byte-identically into `facts.json`. Unblocking means un-indenting `facts.json` — a deliberate
format/hash change, the operator's call. Item 5 not started.

---

## 4. Environment traps (all cost hours already)

- **The Linux VM has no `sidecar/`.** Copy `sidecar/keywords`, `keywords-regex`, `crypto-addresses` to
  `~/sidecar` and pass `--sidecar ~/sidecar`. Without it every regex list silently loads empty and
  reports zero hits — which looks exactly like a successful noise fix. This nearly shipped as one.
- **The 1507 s / 683,569-fact / 620 MB baseline is INVALID** — predates `b7be6f6`; content extraction
  contributed zero facts to it.
- **PowerShell over ssh must be base64 UTF-16LE `-EncodedCommand`.** `powershell -File` fails
  (execution policy) and `-Command -` from stdin silently runs nothing and exits 0.
- **A stalled scan looks ALIVE.** Sample `Win32_Process` Read/WriteOperationCount; 0 ops over 15 s is
  stalled.
- **CLI output goes to `<output>\<CASE-NUMBER>\`**, not `<output>\`.
- **`dotnet publish` for a foreign RID leaves a binary in `bin/Debug/net8.0/<rid>/`**, which the CLI
  integrity fixtures then execute on macOS (58 failures). Delete that directory after publishing.
- **Release publish is blocked by the `FSG8001` trust-anchor guard** (the committed dev placeholder
  key). Publish `-c Debug` for VM testing.
- **`Get-Content | ConvertFrom-Json` cannot complete on a large `facts.json`** — pull it to the Mac, or
  run `python3` over it on the VM itself.
- Windows Update (`TiWorker`) and Defender (`MsMpEng`, ~800 MB) skew every timing run on a 4 GB box.
- **VM seed:** `C:\Users\Priyanshu` is the seeded Windows user. The Ubuntu journal carries ~125,000
  synthetic `fs-bigLog`/`fs-running` load-test entries — **do not tune rules against those**; real
  journald on that host is ~72,000 records.

---

## 5. Method note — the lesson worth carrying

Every high-value finding this round came from **reading real output, not from tests**. The suite went
1830 → 1934 green and never once failed on any of the six defects above, because this codebase's
correct-for-forensics rule — *degrade to empty and disclose, never throw* — makes a broken collector
and a correct-but-empty one indistinguishable.

Two habits that paid:

- **Parse the data island, don't regex-scrape it.** An early scrape of `report.html` mis-attributed
  values across fact boundaries and produced a confident, wrong diagnosis (an IP "reported as a
  phone", a "1,570-package" claim). Both were corrected only by decoding the JSON properly. One of
  those wrong numbers had already reached a footprint disclosure before it was caught.
- **Distrust a result that is too good.** `Regex Hit: 5,596 → 0` was not a fix; it was the sidecar
  failing to load.
