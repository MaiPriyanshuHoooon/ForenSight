# Gateway Review #20 — Windows Event Logs (EVTX)

> **Type:** Planning.md §0.1 Mandatory Gateway Architectural Gate
> **Module:** `Event Logs` — `windows.eventlogs` (Windows-only collector)
> **Status:** ⏳ AWAITING APPROVAL — drafted 2026-08-21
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
| `Device Events` | 20001 / 2003–2102 / Partition 1006 |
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
