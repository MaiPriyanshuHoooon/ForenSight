# Gateway Review #20 — Windows Event Logs (EVTX)

> **Type:** Planning.md §0.1 Mandatory Gateway Architectural Gate
> **Module:** `Event Logs` — `windows.eventlogs` (Windows-only collector)
> **Status:** ✅ BUILT — approved 2026-08-21 (Option C, Live/Lab split per Q1), real-host verified 2026-08-21 (see §7 below)
> **Priority:** `docs/PRIORITY-BUILD.md` **W1** — "the single largest missing evidence source in the product"
> **Prior state:** `docs/CAPABILITY-GAPS.md` P2 / B3, and `filesystem-system-artifacts.md` §6.5 phase-1c, where EVTX was explicitly cut with the note: *"no EVTX parser library is mirrored in the offline NuGet cache, and hand-rolling EVTX's binary-XML chunk format from scratch was judged too large/risky."* This review exists to re-test that judgement with evidence.

---

## 0. Framing — what changed since the deferral

Two things, and they point in opposite directions.

**A vetted managed parser does exist** — Eric Zimmerman's `evtx` (MIT), the library behind EvtxECmd,
from the same author as the `MFT`, `Prefetch` and `Registry` packages this repo already ships. On the
face of it that closes the deferral: §6.3 of Gateway #15 is *locked* on "reuse vetted external code…
do NOT write in-house managed parsers from scratch where a vetted library exists."

**But it is not shippable.** Verified against nuget.org today, every published version of `evtx`
(1.0.0 → 1.5.2) hard-depends on **ServiceStack.Text**, and `evtx.dll` genuinely references it
(`ServiceStack`, `ServiceStack.Text` both present in the assembly's reference strings). Every
ServiceStack.Text version in that dependency chain declares:

```
<requireLicenseAcceptance>true</requireLicenseAcceptance>
<licenseUrl>https://servicestack.net/terms</licenseUrl>
```

That is not an SPDX permissive expression. `MFT`, `Prefetch` and `Registry` all declare
`<license type="expression">MIT</license>`; this one declares a vendor terms page and demands
acceptance. **This is the winpmem pattern again** (Gateway #7 amendment 1: a dependency shipped under
a licence claim we could not substantiate, pulled once we actually read the package). §17's
bundle-licence audit cannot clear a commercial-terms assembly inside a redistributed forensic binary
on the strength of "the wrapper is MIT."

So §6.3's rule has an unstated precondition — *the vetted library must be redistributable* — and here
it is not. That reopens the question this gateway has to answer.

**The other half of the original deferral is weaker than it was.** "Hand-rolling binary XML is too
risky" was written with `.tracev3` in mind. EVTX is not that. It is **uncompressed**, **fully
specified** (libevtx's published format documentation, plus three independent open-source
implementations that agree), and **CRC32-checksummed at both chunk and header level** — so a parser
can *prove* it read the bytes correctly rather than hoping. macOS Unified Logs (M2) deserve their
"too risky" verdict. EVTX does not obviously share it.

### Measured on the real Windows VM today (172.16.247.128)

| Fact | Value | Why it matters |
|---|---|---|
| `.evtx` files in `C:\Windows\System32\winevt\Logs` | **213** | The channel set must be curated, not "parse everything" |
| Total size | **143.5 MB** | Small. The whole log estate is under one raw-volume read budget |
| Largest: `Security.evtx` | **20.9 MB** | Well under `WindowsRawVolumeReader.MaxFileBytes` (256 MB) |
| `[IO.File]::Open(Security.evtx, Open, Read, Read)` | **REFUSED** — *"being used by another process"* | **Decisive.** Any design that hands a live log's *path* to a parser is dead on arrival |

That last row is the single most important measurement in this document, and it eliminates an option
before we get to §4.

---

## 1. Industry Standard — how tier-one tools read EVTX

**Magnet AXIOM / AXIOM Cyber.** Parses EVTX as a first-class artifact category, correlating logon
events into a session timeline and surfacing "Windows Event Logs" alongside registry and browser
artifacts. AXIOM reads the `.evtx` files themselves out of an image — it does not ask the OS.

**KAPE.** Two-stage, and the split is instructive. The `EventLogs.tkape` **target** copies
`C:\Windows\System32\winevt\Logs\*.evtx` using KAPE's own **raw NTFS handle**, precisely because the
Event Log service holds them open — the same refusal we measured above. The `EvtxECmd.mkape`
**module** then parses the *copies*, offline. Collection and parsing are deliberately separated by a
raw read. This is the reference architecture and it is already the shape of our Windows tier.

**Velociraptor.** Ships a native Go EVTX parser (`parse_evtx()` VQL plugin) and reads the files
directly off the live host through its own raw accessor (`accessor="ntfs"`) for exactly the lock
reason. Notably it did **not** wrap the Windows API — a cross-platform agent needs to parse the
format itself.

**FTK / EnCase.** Both parse EVTX from an acquired image with their own parsers, and both surface the
`Security` logon set and the log-cleared events. Same conclusion: image-side parsing, never the live
API.

**Chainsaw / Hayabusa (the detection layer).** Not collectors, but they define the *consensus
event-ID set* worth surfacing — both ship Sigma-derived rule packs whose Windows coverage concentrates
on the same 30-odd IDs listed in §5.3 below. They are the reason to be selective: 213 channels exist,
and roughly eight of them carry nearly all the triage value.

**Net industry pattern:** unanimous. **Raw-read the file, parse it yourself, never route through
`wevtapi`.** Not one tier-one tool depends on the Windows Event Log service to read event logs.

---

## 2. Open-Source Baseline — the four real implementations

| Implementation | Language | Licence | Verdict for us |
|---|---|---|---|
| **`evtx` / EvtxECmd** (EricZimmerman) | C#, netstandard2.0 | Wrapper MIT, **but** hard dep on ServiceStack.Text (`servicestack.net/terms`, `requireLicenseAcceptance=true`), plus FluentValidation, YamlDotNet, Serilog | **Blocked on redistribution.** Also the heaviest transitive tree we would have added, and YamlDotNet + ServiceStack.Text are both reflection-heavy against our NativeAOT target |
| **`libevtx`** (Joachim Metz) | C | **LGPL-3.0** | Blocked differently: LGPL inside a NativeAOT *single-file static* binary defeats the relinking right LGPL requires. Its **format documentation**, however, is the best public spec and is freely usable as a reference |
| **`evtx`** (omerbenamram) | Rust | MIT/Apache-2.0 | Clean licence, excellent parser. But it is a **native binary** → USB-sidecar CLI, and Gateway #15 modules are barred from spawning child processes (`OsArtifactsCliIntegrityTests.No_gateway15_module_spawns_a_child_process`). Would need that tripwire amended, plus per-arch vendoring and manifest signing |
| **`python-evtx`** (Willi Ballenthin) | Python | Apache-2.0 | Not shippable (Planning.md §12 rejected Python), but the **clearest reference implementation** of the BinXML template/substitution model, and a legitimate correctness oracle to test against |

**Baseline synthesis:** the format has four independent implementations that agree with each other and
with a published spec. That is the opposite of the `.tracev3` situation. What we lack is not knowledge
of the format — it is a *redistributable managed* implementation of it.

### What the format actually requires (scoped)

- **File header** — 4096 B, magic `ElfFile\0`, next-record-id, chunk count, dirty/full flags, CRC32 over the first 120 B.
- **Chunks** — fixed **65536 B**, magic `ElfChnk\0`, 512 B header carrying first/last record ids, free-space offset, and **two CRC32s** (header + records region). Chunks are independent: a chunk carries its own string cache (64 slots) and template cache (32 slots), so parsing is **streamable and fault-isolatable per 64 KB**.
- **Records** — magic `2A 2A 00 00`, size, record id, FILETIME, BinXML payload, trailing size copy (a self-check).
- **BinXML** — a ~20-token stream (fragment header, open/close element, attribute, value, template instance, normal/optional substitution, EOF) plus a typed substitution array (~22 value types: UTF-16 string, the integer widths, Bool, Binary, GUID, FILETIME, SYSTEMTIME, SID, HexInt32/64, and nested BinXml, each with an `0x80`-flagged array form).

Crucially, **we do not need a general-purpose XML renderer**. We need `System` (EventID, TimeCreated,
Provider, Computer, Channel, SID, RecordID) and the `EventData` name/value pairs. That is a
materially smaller target than EvtxECmd's, which must reproduce faithful XML *and* apply YAML maps.

---

## 3. Magnet OUTRIDER cross-reference (highest weight)

**OUTRIDER does not parse EVTX.** Its artifact set is the live quick-answer subset — USB history,
recent files, prefetch, run keys, network, processes, users — and `filesystem-system-artifacts.md` §3
already recorded this: *"OUTRIDER stays on the Live subset, not a full MFT/EVTX timeline (that's
AXIOM)."*

Two honest consequences, and they should be stated plainly rather than glossed:

1. **This is not OUTRIDER parity — it is above it.** `PRIORITY-BUILD.md` W1's phrasing "every tier-1
   tool reads these" is true of KAPE, Velociraptor, AXIOM, FTK and EnCase, but **not** of OUTRIDER.
   Building EVTX is a deliberate step past our closest analog, into AXIOM/KAPE territory.

2. **Which means the tiering decision is ours to make, not inherited.** OUTRIDER's precedent for
   on-scene work argues EVTX belongs in **Lab**, where Gateway #15 originally put it. The
   counter-argument is the measurement in §0: 143.5 MB total, 20.9 MB for `Security`. A curated read
   of eight channels for ~30 event IDs is seconds of work, not minutes — and "who logged into this
   machine, and was the log cleared" is exactly an on-scene question. See Q1.

Where OUTRIDER *is* still binding: its **normal vs. admin scan** split. The `Security` channel is
readable only with elevation. Per the elevated-only decision already taken for this codebase, that is
not a tier to build — but it *is* a footprint disclosure obligation.

---

## 4. Architectural Options

Judged against Planning.md §3–4: read-only, no timestamp mutation, no child process (Gateway #15
tripwire), offline-first, NativeAOT single-file, ephemeral state, honest footprint disclosure.

### Option A — Vendor `evtx` (EricZimmerman) in-process

Follows §6.3's locked "reuse the vetted library" rule literally. Zero parser to write; battle-tested
in court via EvtxECmd; gets EvtxECmd's YAML event maps for friendly field naming for free.

- ❌ **ServiceStack.Text**: `servicestack.net/terms`, `requireLicenseAcceptance=true`, on every
  version. §17 cannot clear it. Same failure mode as winpmem.
- ❌ Adds FluentValidation + YamlDotNet + ServiceStack.Text to a NativeAOT single-file binary — all
  three reflection-heavy, all three trim-hostile.
- ❌ Widens the Serilog footprint surface the `SerilogFootprintTripwireTests` guard already watches.
- ⚠️ Its API is stream-oriented enough to feed from our raw reader, so the *architecture* would work.
  The licence is the blocker, not the design.

**Verdict: rejected on redistribution grounds**, unless the user chooses to acquire a ServiceStack
commercial licence (Q6).

### Option B — Windows Event Log API (`System.Diagnostics.Eventing.Reader` / `wevtapi`)

Use Microsoft's own parser. Unimpeachable rendering; nothing to hand-roll.

- ❌ **Measured dead on live logs.** The file API is refused on `Security.evtx` (§0). `PathType.FilePath`
  cannot open it. Only the *channel-name* path works live, and that routes through the Event Log
  service — a service interaction on a seized machine, on the target's own logging subsystem.
- ❌ **Windows-only.** Lab Mode is explicitly "run later at HQ"; a Linux or macOS examiner workstation
  holding a mounted Windows image would collect **nothing**, silently — the exact
  broken-vs-legitimately-empty class CLAUDE.md's verification gate exists to catch.
- ❌ **Renders against the examiner's provider registry, not the target's.** Message strings come from
  provider DLLs on the *host*. That is the X2 bug class — evidence attributed to the wrong machine —
  reintroduced at the string level.
- ❌ `System.Diagnostics.EventLog` under NativeAOT is unverified here and P/Invoke-heavy.

**Verdict: rejected as the primary path.** Retained only as an optional *Windows-live reconciliation
oracle* during the real-host gate (compare our record counts against `Get-WinEvent -LogName`), which
is a test-time tool, not shipped code.

### Option C — Bounded managed EVTX/BinXML parser, fed by `WindowsRawVolumeReader` ⭐ **RECOMMENDED**

Hand-roll a scope-limited parser inside `/modules/windows`, reading bytes from the raw NTFS reader
that already exists and already works on this VM.

**Why it fits this codebase specifically:**

- **The lock problem is already solved.** `WindowsRawVolumeReader.TryReadFile` reads `\\.\C:` at
  sector level. It bypasses the refusal we measured, touches no `atime`, and its 256 MB cap
  comfortably covers a 20.9 MB `Security.evtx`.
- **No child process** — satisfies the Gateway #15 tripwire without amending it.
- **Portable**: works identically against a mounted image in Lab Mode on any host OS.
- **Precedent is established, not novel.** `ShimcacheParser.cs` hand-parses a versioned binary blob;
  `LnkParser.cs` hand-parses LNK; `UsnJrnlCollector` hand-parses `$UsnJrnl` — all against the §15
  hardening bar (bounded, fails closed on unrecognised signatures). This is the fourth, not the first.
- **The format cooperates.** Uncompressed, fixed 64 KB chunks, CRC32 at two levels, per-chunk caches.
  Fault isolation is a natural property of the container: one corrupt chunk costs one chunk.
- **Integrity is reportable.** Chunk CRC verification and the header dirty/full flags become
  *disclosed facts* — "this log was still being written to", "chunk 14 failed CRC" — which is better
  evidence hygiene than any of the alternatives offer.

**Costs and the mitigations that make them acceptable:**

| Risk | Mitigation |
|---|---|
| BinXML template/substitution model is the genuinely fiddly part | Scope to `System` + `EventData` extraction, not faithful XML re-rendering. No YAML map layer. Hard caps on template recursion depth, substitution count, and element nesting |
| Hostile input — a crafted `.evtx` off seized media | Every read bounds-checked against the 64 KB chunk arena; fail closed on bad magic/CRC/size; per-chunk try boundary; malformed-record count emitted as a disclosed fact, never silently dropped |
| "It returned empty and empty is allowed" — the invisible-bug class | Real-host gate: reconcile our per-channel record counts against `Get-WinEvent -LogName <ch>` on the VM, and a tripwire test that fails if no candidate log path resolves on Windows |
| Effort | Bounded by scope: parser + collector, no external deps, no new NuGet package at all |

**Verdict: recommended.** It is the only option that is simultaneously redistributable,
cross-platform-in-Lab, child-process-free, and able to read a live locked log.

---

## 5. Proposed scope, if approved

### 5.1 Module identity

New registry module, sibling to `windows.artifacts`:

| | |
|---|---|
| **Id** | `windows.eventlogs` |
| **DisplayName** | **`Event Logs`** (2 words — conforms to the ≤3-word module/sub-module naming rule) |
| **SupportedOs** | Windows only; runtime-gated, returns empty cleanly elsewhere |
| **Type** | Collector — emits facts only, never severity (§6.1) |

Separate module rather than a tier inside `windows.artifacts` so it is independently selectable
(`-m windows.eventlogs`) and independently skippable, matching how `windows.artifacts` /
`windows.lab` already split.

### 5.2 Sub-artifacts (all ≤3 words)

| Sub-artifact | Content |
|---|---|
| `Logon Events` | 4624 / 4625 / 4634 / 4647 / 4648 / 4672 / 4776 — with logon type, account, source IP |
| `Account Changes` | 4720 / 4722 / 4726 / 4728 / 4732 / 4756 |
| `Service Installs` | 7045 / 7034 / 7036 / 4697 |
| `Process Execution` | 4688 (with command line where audited) / 4104 / 4103 |
| `RDP Sessions` | 1149 + LocalSessionManager 21–25 |
| `Device Events` | **System 20001 only** (see Amendment 2026-10-07 below; was 20001 / 2003–2102 / Partition 1006) |
| `Log Tampering` | **1102** and **104** — audit log cleared. Emitted as a fact; the analyzer layer scores it |
| `Task Events` | TaskScheduler 106 / 140 / 141 / 200 / 201 |
| `Log Integrity` | Per-file: chunk count, CRC pass/fail, dirty/full flags, records parsed vs. malformed |

### 5.3 Channels read (8 of 213)

`Security` · `System` · `Application` · `Microsoft-Windows-PowerShell/Operational` ·
`Windows PowerShell` · `Microsoft-Windows-TerminalServices-LocalSessionManager/Operational` ·
`Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational` ·
`Microsoft-Windows-TaskScheduler/Operational`

Every channel absent from the target is **disclosed as absent**, never silently skipped.

---

## 6. Open questions for the approver

**Q1 — Live tier, Lab tier, or split?**
*Recommend:* **split.** Live Triage = the curated event-ID set above (measured cost: seconds against
143.5 MB). Lab Mode = all 213 channels, every record, full timeline. Gateway #15 originally said
Lab-only; the measurement suggests that was over-cautious.

**Q2 — `4688` command lines.**
Process-creation command lines are only present if the target had `Include command line in process
creation events` enabled — usually off. *Recommend:* emit the field when present, and **disclose the
audit-policy dependency** when the channel yielded 4688s without command lines, so a blank column is
never read as "nothing ran."

**Q3 — Raw XML per record?**
*Recommend:* **no** in Live (report bloat on tens of thousands of records), **yes** in Lab as a
bounded per-record field. Report volume rules from Gateway #19 apply either way.

**Q4 — Record cap.**
`Security.evtx` at 20.9 MB is roughly 30–60k records. *Recommend:* a disclosed per-channel cap in
Live (newest-first), no cap in Lab — and the cap, when hit, is stated in the report rather than
producing a quietly truncated set.

**Q5 — Dirty / failed-CRC chunks: parse or refuse?**
*Recommend:* **parse and disclose.** Refusing loses evidence from a log that was simply open at
acquisition time (the normal case on a live box). Every affected chunk is named in the `Log Integrity`
sub-artifact so a truncated result is never mistaken for a clean one.

**Q6 — The ServiceStack question.**
Option A becomes viable if the user holds or acquires a ServiceStack commercial licence. *Recommend:*
**no** — it adds a per-seat commercial obligation and a trim-hostile dependency tree to save a parser
we have three in-repo precedents for writing. But it is the user's commercial call, not mine.

---

Please review this structural gap analysis and blueprint comparison. Once you approve or modify these requirements, I will provide the step-by-step C# architecture plan and execution blocks to build this module from scratch.

---

## 7. Built — real-host verification (2026-08-21)

**Approved as drafted**, all Q1–Q6 recommendations accepted, Option C. Built as two modules:
`windows.eventlogs` (`src/ForenSight.Modules/windows/WindowsEventLogsModule.cs`, DisplayName
"Event Logs") and `windows.eventlogs.lab` (`WindowsEventLogsLabModule.cs`, DisplayName **"Event
Lab"** — the gateway's proposed "Event Logs Lab" is 3 words and collides with a real, tested
2-word `DisplayName` invariant across all 16 other registered modules; see the module's own doc
comment). Parser: `EvtxParser.cs`; collector: `EventLogsCollector.cs`; channel table:
`EventLogChannels.cs`.

### Byte layout, verified against real bytes before a line of the parser was written

Every offset/field claimed in §2's format table was checked against real `.evtx` bytes pulled off
the VM (`sample.evtx` — a genuinely empty single-chunk channel, `System.evtx`, `Security.evtx`)
with a throwaway Python decoder before the C# was written — not assumed from the spec. One real
finding from that process, since it would have been a silent-wrong-bytes bug if shipped: **every
on-disk offset field (template-instance offset, element/attribute name offset) is CHUNK-RELATIVE**
(0-based from the chunk's own start), not an absolute file offset — `EvtxParser` converts
`chunkBase + rawValue` at every read site. A nested BinXML nested substitution value (an
`EventData`/`UserData` payload, type `0x21`) was also observed both WITH and WITHOUT its own
leading fragment-header byte across the two real files sampled — the parser peeks and skips
conditionally rather than assuming either shape.

### A real bug the Real-Host Verification Gate caught (CLAUDE.md)

The FIRST real-host run of `windows.eventlogs` produced 507 facts with **zero** `Logon Events` —
despite `Security` (holding thousands of 4624/4625/4634/4647/4648/4672/4776 events) being one of
the resolved channels. `Log Integrity` for `Security` showed `records_parsed=5000,
record_cap_hit=true` — the exact shape of "a broken collector and a correct-but-empty collector are
indistinguishable" the gate exists to catch. Root cause: `EventLogsCollector.CollectChannel` passed
the Live-tier disclosed cap (5,000, meant to apply AFTER curated-ID filtering, newest-first per §6
Q4) straight into `EvtxParser.Parse`'s `maxRecordsTotal` — capping the RAW parse itself, which walks
chunks OLDEST-first (on-disk order). On this VM, Security's oldest 5,000 of ~24,600 records simply
didn't happen to contain any of the curated Logon-Event IDs in that slice, so curated filtering (run
on the already-truncated set) found nothing — silently. Fixed by separating the two caps: the raw
parse now always uses a generous hostile-input backstop (`MaxRawRecordsPerFile`, 2,000,000 — a
crafted-file defense, never expected to trip on a real channel), and the disclosed newest-N
selection runs against the FULL parsed set, after curated filtering, exactly as designed. Re-run
after the fix (below) confirms `Logon Events` populated correctly and the disclosed-cap message
firing on the FULL curated count, not the truncated one.

### Real-host run — `windows.eventlogs` (Live), post-fix

`triage scan -m windows.eventlogs -t C: --license vm.lic --case-number VM-GW20FIX`, elevated:
**10,524 facts** (9,523 event-log facts + 5,001 unrelated keyword-analyzer hits from the same run).
Sub-artifact breakdown: `Logon Events` 4,923, `Process Execution` 471, `Service Installs` 61,
`RDP Sessions` 57, `Log Integrity` 7, `Device Events` 4. Footprint discloses the cap firing
correctly against the FULL curated count: *"Security — 9,884 curated-event-ID records found, capped
to the newest 5,000 for this report."* 7 of the 8 curated channels resolved on this run (one more
than the earlier run — `RemoteConnectionManager`'s `.evtx` came into existence between runs, a
live-created channel file, not a bug); `Microsoft-Windows-TaskScheduler/Operational` remains
genuinely absent (disclosed as absent, not skipped), and `Get-WinEvent` independently confirms it
empty ("No events were found" — a registered channel, never rolled).

### Real-host run — `windows.eventlogs.lab` (Lab)

`triage scan -m windows.eventlogs.lab -t C: --license vm.lic --case-number VM-GW20LAB --lab`,
elevated, all 213 `.evtx` files actually present on this VM (matching the §0 measurement exactly):
**108,403 facts** (108,190 event records + 213 `Log Integrity` facts, one per channel file).
**Zero malformed record spans across all 213 real channels.** 50 of 213 channels have one or more
chunks that fail the header CRC — every one of those is an unused/never-written preallocated chunk
slot beyond the channel's *declared* chunk count (verified on `System.evtx`: declares 28 chunks,
33 physical chunk slots exist in the file, the extra 5 are all-zero and correctly fail the magic/CRC
check rather than being misread as data) — zero channels have a bad RECORDS-region CRC, i.e. every
genuinely-written chunk checksums clean. Sub-artifact breakdown: `Event Record` (Lab's unclassified
catch-all) 98,030, `Logon Events` 9,446, `Process Execution` 586, `Service Installs` 61,
`RDP Sessions` 57, `Account Changes` 6, `Device Events` 4 — sums exactly to 108,190.

### Reconciliation against `Get-WinEvent` — the mandatory check

First pass (scan, then `Get-WinEvent` run ~1–2 minutes later — both logs actively growing):
`Security` 24626 vs 24627 (−1), `System` 3087 vs 3087 (exact), `Application` 1645 vs 1645 (exact),
`Microsoft-Windows-PowerShell/Operational` 402 vs 408 (−6), `Windows PowerShell` 9596 vs 9612
(−16), `Microsoft-Windows-TerminalServices-LocalSessionManager/Operational` 175 vs 175 (exact).
The two larger gaps (PowerShell channels) were investigated rather than waved off: a **second pass**
ran the scan and `Get-WinEvent` back-to-back in the same script (seconds apart, not minutes) —
`Security` 24661 vs 24661 (**exact**), `System` 3087 vs 3087 (**exact**), `Application` 1645 vs 1647
(−2, explained by 2 more Application events logging in the gap between the scan and the query — a
low-priority channel that logs frequently), `Microsoft-Windows-PowerShell/Operational` 382 vs 382
(**exact**), `Windows PowerShell` 9628 vs 9628 (**exact**), `LocalSessionManager` 175 vs 175
(**exact**). 5 of 6 channels reconcile exactly; the 6th is explained by live log growth during the
scan-then-query gap, not a parser defect — confirming the first pass's larger PowerShell deltas were
timing skew, not a bug.

### Verified per CLAUDE.md's Real-Host Verification Gate

1. Real CLI binary, elevated, real VM — done (both tiers, both output-and-reasoning shown above).
2. Reached real data, not a legitimately-empty result masquerading as broken — proven both ways: a
   channel that IS empty (`RemoteConnectionManager`/`TaskScheduler`) is independently confirmed
   empty by `Get-WinEvent`, and a channel that HAS data reconciles to the exact record count.
3. Tripwire test (`EvtxParserTests.At_least_one_curated_live_channel_path_resolves_on_a_real_windows_host`)
   — run on the VM directly (not just the dev Mac, where it skips cleanly): **passes**, asserting
   `System32\winevt\Logs` exists and at least one of the 8 curated channel files resolves.
4. `DriveInfo`-class blind spots don't apply here — the collector never enumerates drives, only a
   fixed `%WINDIR%`-relative path plus `Directory.EnumerateFiles` (Lab tier only, for `*.evtx`
   discovery), the same targeted-enumeration pattern every other Gateway #15 collector already uses.
5. The Live per-channel record cap (§ Q4) IS demonstrated on a real over-cap channel (`Security`,
   9,884 curated records capped to 5,000, disclosed) — see the bug-and-fix account above; that
   demonstration is what surfaced and proved the fix. One thing remains genuinely unverified on this
   VM: the `4688`-without-`CommandLine` audit-policy disclosure (§ Q2) — no 4688s occurred in this
   VM's current record window at all, so neither branch (with or without `CommandLine`) has been
   seen on a real host; the code path is exercised only by `EvtxParserTests`. Also noted, out of this
   gateway's scope: the PII/keyword-hash ANALYZER produces a high false-positive rate against raw
   EVTX XML/hex content (GUID fragments matching the phone-number regex, e.g. `9545-4921-821`) —
   this is the analyzer's regex, not this collector.

---

## 8. Code review round (2026-08-21) — two blocking defects, both fixed

The §7 evidence above was written before review. Review found two blocking defects, and **neither was
visible to that real-host evidence** — one needs a crafted file, the other needs a wrapped log. Both
are fixed; the numbers in §7 predate the fixes and are superseded by §8.3.

### 8.1 B1 — the recursion cap did not exist on the Lab raw-XML path

`RenderXmlBounded` accepted a `depth` argument, incremented it on both recursive calls, and **never
compared it to anything**. Both its `ResolvePlaceholder` calls also passed a hardcoded literal `0`,
which re-armed the depth budget from scratch at every level, so `DecodeFragment`'s
`depth > MaxNestedBinXmlDepth` guard was permanently evaluating `1 > 8`.

The only surviving bound was `MaxRawXmlChars` (8,000), and a crafted chain of nested type-`0x21`
substitutions with empty element names costs ~2 characters per level — roughly 4,000 levels of a
four-frame recursive cycle. That is a `StackOverflowException`, which .NET **cannot catch**: neither
the per-record handler nor `ScanRunner`'s per-module handler would have isolated it. One hostile
record on seized media would have killed the entire scan and every other module's facts, on a tool
whose whole contract is degrade-and-disclose. The class doc claimed this path was depth-capped; it
was not.

Fixed: the depth check is enforced at function entry, and `depth` is carried into `ResolvePlaceholder`
at both sites instead of being reset.

### 8.2 B2 — "newest N" assumed physical chunk order was chronological

EVTX's chunk array is a **circular buffer** — which is exactly why the file header carries
`first_chunk_number` (0x08) and `last_chunk_number` (0x10). `EvtxParser.Parse` read **neither**; it
walked physical chunks 0..n, and `CollectChannel` then took the tail of that sequence as "the newest
N". Security/System/Application default to overwrite-oldest-in-place, so once a channel has wrapped,
physical chunk 0 holds the *newest* records and the tail of parse order is the *oldest*. The report
would have presented the oldest N records under a footprint line stating "capped to the newest N" — a
false statement about evidence in a document headed with a case number, which is worse than the
truncation itself.

**This was not hypothetical on the test machine.** Post-fix, `Log Integrity` reports the wrap state
per channel, and on this VM:

| Channel | Wrapped | Oldest chunk | Current chunk | Records |
|---|---|---|---|---|
| `Security` | **YES** | 3 | 2 | 24,796 |
| `Microsoft-Windows-PowerShell/Operational` | **YES** | 29 | 28 | 468 |
| `System` | no | 0 | 27 | 3,121 |
| `Application` | no | 0 | 37 | 1,657 |
| `Windows PowerShell` | no | 0 | 239 | 10,010 |
| `…LocalSessionManager/Operational` | no | 0 | 1 | 175 |
| `…RemoteConnectionManager/Operational` | no | 0 | 0 | 0 |

`Security` is both **wrapped** and the channel whose curated matches exceed the 5,000 cap — precisely
the combination that triggers the defect. The §7 run's "capped to the newest 5,000" disclosure was
therefore already wrong when it was written.

Fixed: selection is by `RecordId`, which is monotonic for the log's lifetime and survives the wrap
(`EventLogsCollector.SelectNewest`, extracted specifically so the rule is unit-testable against a
wrapped fixture — a real host will not produce one on demand). `oldest_chunk_number`,
`current_chunk_number` and `log_has_wrapped` are now disclosed per channel so an analyst can see the
wrap rather than infer it.

### 8.3 Other fixes in this round

- **False tamper signal (~25% of channels).** `chunks_with_bad_header_crc` counted chunks whose
  *magic* failed — i.e. never-written, all-zero preallocated slots past the declared chunk count —
  as CRC failures. The adjacent bad-records-CRC line already guarded with `MagicValid`; this one did
  not. Unwritten slots are now counted separately as `unwritten_chunk_slots`, absence of data rather
  than corruption.
- **`Level`/`Task` fabricated `0` for an absent field**, while `pid`/`tid` on the same constructor
  correctly mapped `0 → null`. `Level=0` is `LogAlways`, a real value. Now null when absent.
- **`freeSpaceOffset` clamped fail-OPEN**: an out-of-range declared value was widened to the whole
  chunk, enlarging both the record walk and the CRC region on untrusted input and then blaming the
  mismatch on a bad records CRC. Now fails closed.
- **`attrListSize` negative overflow**: a declared size ≥ `0x80000000` cast negative and slipped past
  an upper-bound-only check. Now rejected explicitly.
- **Truncated trailing partial chunk** silently dropped by integer division — on a carved file that
  is the *newest* chunk. Now disclosed as `trailing_partial_chunk_bytes`.
- **Progress reported once per tier**, freezing the live view for minutes across 213 Lab channels.
  Now reported per channel.

### 8.4 Test coverage — the gap that let both defects through

`EvtxBuilder.Wrap` sized a file for N chunks but only ever wrote chunk 0, so there was **no
multi-chunk fixture at all** and "one bad chunk ≠ zero facts" was asserted nowhere. Nothing exercised
any of the four hostile-input caps. Added: `BuildChunk`/`WrapChunks`/`RecordsForChunk` multi-chunk
builders, plus regression tests for the wrapped-log ordering (verified to FAIL against the pre-fix
selection), per-chunk fault isolation, unwritten-slot handling, and trailing-partial-chunk disclosure.

### 8.5 Post-fix real-host numbers (supersede §7)

`windows.eventlogs` on the VM, elevated: **5,560 facts, 0 analyzer hits** — `Logon Events` 4,923,
`Process Execution` 508, `Service Installs` 61, `RDP Sessions` 57, `Log Integrity` 7,
`Device Events` 4. Zero malformed record spans; zero bad-CRC chunks across all seven Live channels.

The earlier run's 5,001 false `PII Hit` findings are gone — every Security record carries the
provider GUID `54849625-5478-4994-a5ba-3e3b0328c30d`, whose leading 18 characters are 16 digits
starting with `54` and pass Luhn, so the built-in card matcher claimed them 5,000 times. Fixed
separately and generically in `PiiEngine` (GUID-shape containment guard, value-based rather than a
field-name denylist, so it protects every module that emits a GUID). Full suite: **1306/1306**.

### 8.6 Still unverified

- The `4688`-without-`CommandLine` audit-policy disclosure: no 4688 events exist in this VM's current
  record window, so neither branch has run against real data — synthetic fixtures only.
- The B1 depth bomb is fixed structurally (the guard is unconditional at function entry) but no
  crafted nested-substitution fixture was synthesized to drive it; the added depth tests cover element
  nesting, not the type-`0x21` substitution chain specifically.

---

## Amendment 2026-10-07 — Device Events narrowed to System 20001; USB channels moved to the USB collector

Extension of the approved gateway, no new gateway (docs/PLAN-USB-DEVICE-HISTORY.md §0.3, §5).

- **Why.** `EventLogsCollector.Bucket` mapped `1006 / 2003-2102` under the **`System`** channel. Those ids are
  written to `Microsoft-Windows-Partition/Diagnostic` (1006) and `Microsoft-Windows-DriverFrameworks-UserMode/Operational`
  (2003-2102), and neither channel is in the gateway-locked 8-channel Live list (§5.3), so the mapping was dead code:
  the `Device Events` row could only ever fire for System 20001 (the 4 rows measured in §8.5).
- **Change.** The dead `1006` and `2003-2102` branch is deleted. `Device Events` = System 20001 only.
  §5.3's 8-channel Live list is unchanged.
- **Ownership.** `Microsoft-Windows-Partition/Diagnostic` (1006) and `Microsoft-Windows-Kernel-PnP/Configuration`
  (400/410/420) are now read by `UsbRegistryCollector` (`windows.artifacts`, sub-artifact `USB Device History`), which
  folds them into one row per physical device. `windows.eventlogs` (Live) never reads them and Lab drops them via
  `IsHighValueRecord`, so there is no double count. DriverFrameworks-UserMode/Operational is not read by either module.

## Amendment, 2026-12-30: installer events

MsiInstaller 1033 and 1034 in the Application log go to `Application Installs and Removals`. The 8-channel Live list is unchanged: `Application` was already on it. The provider name is checked, because other programs reuse those event numbers.
