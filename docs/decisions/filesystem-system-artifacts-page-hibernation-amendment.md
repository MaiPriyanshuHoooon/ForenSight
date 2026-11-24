# Gateway #15 — AMENDMENT: `pagefile.sys` / `hiberfil.sys` / `swapfile.sys` (W8)

> **Status:** ✅ **APPROVED 2026-09-07 — Option B (metadata Live + raw/compressed export Lab,
> opt-in), per-file tiering as drafted.** Pre-approved by the user ahead of this document; the
> analysis below is the required §0.1 governance record, followed by the locked decision and the
> concrete build plan.
>
> Amends `docs/decisions/filesystem-system-artifacts.md` §1.1 (Windows artifact catalog) and §6/§7.
> Written as its own file, separate from the W6 (Volume Shadow Copies) amendment — different formats
> (Xpress-Huffman vs. NTFS on-disk structures), different industry analogs, different real-host
> reconciliation commands (`powercfg`/`fsutil` vs. `vssadmin`), and — the one relationship that DOES
> need to be stated explicitly — a direct scope boundary against Gateway #7 (RAM Acquisition), see §4
> Q-relation below, that VSS has no equivalent of.

---

## 0. Three files, not one artifact

`pagefile.sys`, `hiberfil.sys` and `swapfile.sys` are grouped under one PRIORITY-BUILD.md row because
they are all Windows memory-management files that are locked while the OS runs and therefore all need
the raw-volume reader — but they are NOT one artifact and must not be treated identically:

| File | Content | On-disk form | Location |
|---|---|---|---|
| `pagefile.sys` | Paged-out virtual memory (any process, any content — chat text, decrypted document buffers, credentials, URLs) | **Raw, uncompressed** | Operator-configurable, one or more volumes (`SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PagingFiles`) — NOT guaranteed to be `C:\pagefile.sys` |
| `hiberfil.sys` | A full physical-memory image captured at the moment of hibernation | **Xpress-Huffman compressed** (MS-XCA, the LZ77+Huffman variant), with a documented hibernation-file header | Always the boot/system volume, OS-managed, not user-relocatable |
| `swapfile.sys` | Modern/UWP app suspend-to-disk paging (Windows 8+) | **Raw, uncompressed** | Boot/system volume, OS-managed |

Treating all three identically would either under-serve `hiberfil.sys` (it needs a decompression story
the other two don't) or over-build for `pagefile.sys`/`swapfile.sys` (they need no new algorithm at
all). §4 tiers each on its own facts.

## 1. How tier-one tools handle it

| Tool | Approach | Note |
|---|---|---|
| **Magnet OUTRIDER** | On-scene product literature emphasizes RAM/live artifacts, not a documented pagefile/hiberfil pull as part of the fast checklist — `[TK]`, not publicly confirmed either way, same posture as every other OUTRIDER-specific claim this suite treats as philosophical rather than literal absent a sample report. What the parent gateway's already-approved cross-reference DOES establish (§3, re-applied): a bounded, per-file existence/metadata check is squarely inside OUTRIDER's live quick-answer tier; a multi-GB export is not something a fast on-scene pass does casually — it is an explicit, deliberate operator action, exactly like RAM capture itself (Gateway #7 Q6). |
| **KAPE** | Ships a `PageFile.tkape` / `HiberFile.tkape`-class Target that simply COPIES the raw files out (no parsing, no decompression) for later lab analysis — confirming "capture now, decompress/analyze later" is the standard triage posture, not a ForenSight-specific compromise. |
| **Velociraptor** | `Windows.Memory.PageFile`/hibernation-adjacent artifacts collect the raw file for offline analysis; does not decompress `hiberfil.sys` in-agent. |
| **FTK Imager** | Its "Capture Memory" dialog has an explicit checkbox to ALSO grab `pagefile.sys` alongside the live RAM capture — a direct, tier-one confirmation that pagefile is treated as memory-adjacent evidence collected alongside (not instead of) a live capture. |
| **Volatility / Volatility3** | Consumes a raw memory image; hibernation support (`imagecopy`/`raw2dmp` in Volatility 2, `windows.hibernation`/`windows.pagefile` plugins in Volatility3) expects the CALLER to have already produced a decompressed or original hibernation file — i.e. even the reference analysis framework does the DECOMPRESSION step as a distinct, separate stage from acquisition, the same split this amendment proposes. |

**Pattern:** every tier-one and reference tool separates **acquiring the file** from **decompressing/
analyzing its content** — nobody expects the triage-time collector to also be the Xpress-Huffman
codec. That maps directly onto this suite's own capture-in-Live-or-Lab / parse-later doctrine, already
locked for RAM Acquisition (Gateway #7 §6 Q7: "capture-only in v1... parsing... deferred to Lab Mode
/ a separate analysis gateway").

## 2. Open-source baseline

- **`hibr2bin`** (Matthieu Suiche / MoonSols Windows Memory Toolkit) — the canonical open reference
  for hibernation-file decompression: parses the hibernation header (`hibr`/`HIBR` signature family)
  to locate the compressed-block table and memory-range descriptors, then applies Xpress-Huffman
  decompression block-by-block to reconstruct a raw memory image. **This is genuinely separate work
  from anything in this codebase today** — see §3.
- **Volatility 2's `imagecopy`/`raw2dmp`** implement the same decompression independently in Python;
  Volatility3's `windows.hibernation` plugin is the current maintained reference. Neither is a
  license-compatible library ForenSight could link (GPLv2, and Python besides — this codebase is
  C#/.NET only).
- **MemProcFS** can mount a hibernation file directly as a live-memory-like view, again implying its
  own internal Xpress-Huffman decoder — same conclusion: every tool that reads `hiberfil.sys`
  reimplements this decompression itself; there is no shared permissive library to reference here the
  way `MFT`/`Prefetch`/`Registry` gave Gateway #15 phase-1a a ready EZ library.
- **Eric Zimmerman** ships no pagefile/hiberfil tool.

## 3. Does `Lznt1.cs` already cover this? No — checked, and the answer matters

The task explicitly asks this to be checked rather than assumed, and the honest answer is **no,
Xpress-Huffman is separate work**:

- `Lznt1.cs` (already in this codebase, `src/ForenSight.Modules/windows/Lznt1.cs`) implements **LZNT1**
  — the algorithm NTFS uses for `FILE_ATTRIBUTE_COMPRESSED` `$DATA` streams. Per its own doc comment,
  LZNT1 is a stream of 4 KiB-window chunks, each either stored verbatim or compressed as literal-byte /
  16-bit-back-reference tokens with a length/displacement split that WIDENS as the chunk fills — a
  pure LZ77 variant, **no entropy-coding (Huffman) stage at all**.
- **Xpress-Huffman** (the MS-XCA "LZ77+Huffman" variant `hiberfil.sys` uses, also used by BranchCache
  and WIM images) adds a genuine Huffman entropy-coding stage on top of LZ77 — a distinct bitstream
  format, distinct decode tables, distinct algorithm family member. Reusing `Lznt1.cs` for this would
  silently decode garbage; the two are related only in that Microsoft's MS-XCA document happens to
  describe LZNT1's plain-LZ77 sibling alongside the Huffman variant, not because they share a decoder.
- **Conclusion, stated plainly: a new `XpressHuffman.cs` would be required to decompress `hiberfil.sys`
  in-process, and it is NOT built as part of this amendment (§4 Q4/§5).**

## 4. Magnet OUTRIDER cross-reference (weighted heaviest)

As in §1, OUTRIDER's literal behavior here is `[TK]`. Applying the parent gateway's already-locked
philosophy again: existence/metadata is a Live quick-answer; a multi-gigabyte export (`pagefile.sys`
routinely runs several GB, `hiberfil.sys` up to the full RAM size) is not something a fast on-scene
pass does without explicit operator opt-in — exactly the posture Gateway #7 already locked for RAM
Acquisition (§6 Q6: "explicit opt-in flag only, never in the default pass") and which this amendment
adopts identically for the export tier (§ Q4 below). The FTK Imager precedent in §1 additionally
confirms the industry treats grabbing `pagefile.sys` as a natural RIDER on a memory-acquisition
workflow, not a bolt-on to a generic filesystem walk — reinforcing why this artifact's evidentiary
framing should echo RAM Acquisition's language even while staying architecturally inside Gateway #15
(§ relation to Gateway #7, below).

### Relation to Gateway #7 (RAM Acquisition) — stated explicitly, per the task's requirement

**These stay two separate modules with two separate mechanisms, and that separation is deliberate:**

- **Gateway #7 (`crossplatform.ramacquisition`)** captures **live, currently-resident** physical
  memory from a RUNNING system, via a vendored, driver-loading acquirer — an affirmative, disclosed
  kernel-state change on the target (§0 of that gateway), gated behind explicit opt-in specifically
  because of that footprint.
- **This amendment (Gateway #15)** reads an **already-existing on-disk file** that the OS itself wrote
  at some point in the past, via the SAME raw-volume-reader mechanism every other Gateway #15
  collector already uses — no driver, no kernel-state change beyond the read-only raw volume open this
  suite's foundation already performs for every artifact.

They are **sibling memory-evidence sources, not competing implementations of the same capability**:
Gateway #7 answers "what is in memory right now"; this amendment answers "what memory content did the
OS itself already write to disk." The PRIORITY-BUILD.md framing — `hiberfil.sys` as "often the ONLY
memory evidence obtainable" when W5 (Gateway #7's Windows acquirer) is blocklisted — is exactly this
relationship: **this artifact is `hiberfil.sys`'s independent existence as a fallback, not a fix
folded into Gateway #7.** No module id, licence tier, or opt-in flag from Gateway #7 is reused or
touched by this amendment; the two report as separate module ids inside separate report sections.

## 5. Design questions, answered

### Q1 — Locating the files (never assume `C:\`)

`pagefile.sys` location(s) are **operator-configurable**, potentially plural, potentially on a
non-boot volume: read `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\
PagingFiles` (a multi-string value, one entry per configured pagefile, `"<path> <initial> <max>"`
format) via the existing raw hive-access path (`WindowsHiveAccess.cs`, already this suite's
foundation) rather than assuming `C:\pagefile.sys`. `hiberfil.sys`/`swapfile.sys` are always on the
boot/system volume by OS design (not user-relocatable) but PRESENCE must still be checked, never
assumed — hibernation can be disabled (`powercfg /h off`), and `swapfile.sys` may legitimately be
absent depending on OS version/config.

### Q2 — Per-file tiering (the task's central question, answered per-file, not with one blanket rule)

| File | Live tier | Lab tier (opt-in) |
|---|---|---|
| `pagefile.sys` | Metadata-only fact: presence, configured location(s), on-disk size, MACB from `$MFT` `$STANDARD_INFORMATION` (never a standard-API `FileInfo` call — reuse the raw reader's already-built path/entry index the same way `TryReadFile` internally does, so no atime risk and no live handle needed at all) | Raw export, byte-for-byte, to `--output` |
| `swapfile.sys` | Same shape as `pagefile.sys` | Same shape as `pagefile.sys` |
| `hiberfil.sys` | Metadata-only fact, PLUS the `HibernateEnabled` registry state cross-checked against the file's presence/size (a decoded discrepancy fact, see §Q5) | Raw (still Xpress-Huffman-COMPRESSED) export to `--output` — **NOT decompressed in-process this round** (§3, §6) |

No content is read, sampled, or string-swept in the Live tier for any of the three — that is a
multi-GB read against the speed-discipline pillar for zero triage value the metadata fact doesn't
already provide, and it is not what any tier-one tool does either (§1).

### Q3 — Why export, not "string/keyword sweep in place"?

The task's third listed option — sweeping the raw bytes for keywords/regex in place rather than
exporting — was considered and rejected for this round:

- These files are unstructured memory fragments with no schema; a keyword hit inside them has almost
  no addressable context (no filename, no application, often no clean text-encoding boundary) compared
  to the SAME keyword hit inside a real file the existing Keyword Hits analyzer already surfaces with
  full path/context. The marginal triage value of an in-place sweep here is low.
- An export needs no new regex/scanning machinery at all — it is a streaming read straight to
  `--output`, the way the RAM Acquisition module already establishes for a similarly-sized artifact
  (streaming SHA-256 computed on write, no second read of a multi-GB file). Reusing that
  established pattern is strictly less work than building and hardening a new in-place regex sweep
  over attacker-controlled multi-GB binary content — which is also its own genuine security-hardening
  surface (regex timeouts, line-length caps — CLAUDE.md §2c already flags this exact class of bug
  as something this project has hit before, `docs/decisions/filesystem-system-artifacts.md` S5).
- Export is also what every tier-one/reference tool actually does (§1) — KAPE copies, FTK Imager
  copies, Volatility expects a file handed to it. There is no in-place-sweep precedent to follow.

**Decision: export, not in-place sweep**, matching industry practice and reusing existing streaming/
hashing machinery rather than building new hardening surface.

### Q4 — Opt-in, tier, and licence placement

**Live metadata fact: no opt-in, fanned into the existing `windows.artifacts` (STANDARD, no change).**
Genuinely cheap (an already-built path/entry-index lookup plus one registry read), matching the cost
bar of every other Live artifact in this suite.

**Lab export: new opt-in flag, fanned into the existing `windows.artifacts.lab` (FULL, no change).**
New `CollectionContext.RecoverMemorySwapFilesOptIn` (naming mirrors the existing
`RecoverFileVaultSnapshotsOptIn`), new CLI flag `--recover-memory-swap-files`, requires `--lab` (same
double-gate shape `--carve-free-space-only` already uses against `--carve-unallocated`). Off by
default — this is a genuinely large, evidentially sensitive export (raw memory content of every
process that ran on the machine), and Gateway #7's own §6 Q6 precedent is explicit that anything in
this weight class is opt-in, never default. **No new module id, no entitlement-table edit, no
licence-bundle regeneration** — same zero-packaging-cost reasoning the FSEvents amendment established
for reusing an already-FULL module.

### Q5 — Column intelligence (§4B) — decoded facts, not scores

Beyond the raw existence/size/timestamp fields, two derived (still purely factual, never scored)
fields earn their place:

- **`memory_evidence_relevance`** (hiberfil.sys only) — a fixed, factual note when hibernation is
  enabled: *"Contains a compressed full memory image. If live RAM acquisition is unavailable (see
  Gateway #7 W5 — WinPmem blocklisted), this file may be the only obtainable memory evidence on this
  host."* This decodes what the artifact IS, it does not assert a Severity.
- **`hibernation_configuration_discrepancy`** (hiberfil.sys only) — set when `HibernateEnabled == 1`
  in the registry but `hiberfil.sys` is absent or near-zero size: a fixed factual note that this can
  indicate the file was recently cleared (`powercfg /h off` then `/h on`, or manual deletion),
  removing memory evidence. Stated as a decoded possibility, matching the same collector-may-describe-
  what-a-state-can-mean posture the VSS amendment's zero-found fact uses — the judgment of whether
  that is actually suspicious stays with a future analyzer.

## 6. Honest ceilings (stated plainly)

- **`hiberfil.sys` is exported STILL COMPRESSED.** This round produces a genuine, usable artifact
  (`hibr2bin`, Volatility3's `windows.hibernation`, and MemProcFS can all consume it directly), but
  ForenSight itself does not decompress it and cannot answer "what was in memory" from it without a
  downstream tool. Building an in-process Xpress-Huffman decoder is real, separate future work (§3),
  not attempted here.
- **No content is read for the Live-tier fact on any of the three files** — a triage-time size/
  presence check only.
- **`pagefile.sys`/`swapfile.sys` export is uncompressed and can be many GB** — the pre-flight
  free-space check (§7.3) can refuse the export outright on a constrained `--output` destination;
  there is no compression fallback in this round (Gateway #7's auto-compress-if-tight behavior is
  NOT reused here — ponytail-noted as a future add only if a real case hits this ceiling).
- **A relocated, hidden, or alternate-stream pagefile that the registry doesn't name is not found** —
  this amendment reads the documented `PagingFiles` registry value; it does not independently search
  every volume for a file that merely happens to be named `pagefile.sys`.
- **This is not RAM acquisition.** An on-disk swap/hibernation file is never a substitute for live RAM
  when live acquisition is available and unblocked — it is a fallback source, explicitly framed as
  such (§Q5), never presented as equivalent evidentiary quality.
- **None of the three exports are reproducible — all three are LIVE OS-managed files.** Real-host
  measurement (2026-09, three consecutive exports on one VM, no reboot): `pagefile.sys` hashed
  differently on every run (the running memory manager writes it continuously); `hiberfil.sys` was
  byte-stable for two runs and then changed on the third (`powercfg /a` confirmed Fast Startup
  available on that host, and Fast Startup rewrites the hibernation image on shutdown); `swapfile.sys`
  was stable only because it was unused on that VM (16 MB, all zeros) — an active `swapfile.sys`
  (suspended UWP apps) should be expected to drift the same way. A differing SHA-256 across two
  acquisitions of the same file is expected behavior for all three, not evidence of tampering. Stated
  in the export fact's `evidentiary_note` and in the report's Scan Settings summary.
- **The exported `pagefile.sys`/`hiberfil.sys` are an IOC/keyword-sweep false-positive minefield —
  disclosed, not filtered.** A running antivirus engine's in-memory signature database (malicious
  URLs, malware family names, Microsoft's threat-name taxonomy) is process memory like any other, and
  gets paged/hibernated into these two files by the OS. Real-host measurement: a 32 MB slice taken
  ~45% into one exported `pagefile.sys` carried 322 AV-engine markers
  (`mpengine`/`MpAsDesc`/`mpasdesc.dll`/`mpevmsg.dll`) alongside live-looking indicators —
  `http://45.93.20.61:5466/api/h`, `http://safa-hospital.com/wp-includes/file.exe`, a
  `*.deepinspectionsystem.online` URL, `http://spoofer.sytes.net` — plus Microsoft threat names
  (`Backdoor:Win64/CobaltStrikeLoader.CT!dha`, `Behavior:Win32/Dexphot.F`, `Backdoor:Win64/Bedep.B`)
  that are Windows Defender's OWN definition data, not contacted infrastructure or suspect activity.
  ForenSight's own analyzers do not scan `--output` today (confirmed: PII hit count was unchanged
  across Lab runs that exported 3.2 GB) and this amendment does not change that — but any external
  keyword/YARA/IOC tool run against the export directory will hit this. The export fact's
  `evidentiary_note` carries the same warning; corroborate any hit from this export against another
  source before treating it as evidence.

## 7. Architectural options

### Option A — Do nothing; leave all three unread (status quo)
- ➕ Zero risk.
- ➖ Leaves exactly the gap PRIORITY-BUILD.md flags: on a host where Gateway #7's Windows RAM
  acquirer is blocklisted (the current shipped state per that gateway's own amendment), there is
  today NO memory evidence path at all. Not viable given the stated priority.

### Option B — Per-file tiered metadata (Live) + raw export (Lab, opt-in); no decompression — **RECOMMENDED**
Exactly §Q1–§Q5 above: existence/size/MACB facts for all three in Live; raw byte-for-byte export
(compressed for hiberfil.sys, raw for the other two) in Lab behind a new opt-in flag.
- ➕ Reuses 100% existing machinery (raw path/entry index, hive access, a streaming-export/hash
  pattern modeled directly on Gateway #7's already-built streaming-SHA-256-on-write) — genuinely no
  new binary-format decoder needed for Round 1. Delivers the actual PRIORITY-BUILD.md-cited value
  ("often the ONLY memory evidence obtainable") immediately, since the compressed file IS usable
  evidence to a downstream tool today. Matches how every tier-one/reference tool actually splits
  acquisition from analysis (§1). No new module id or licence change.
- ➖ Does not itself let ForenSight answer "what was in memory" from `hiberfil.sys` without an
  external tool — an honest, disclosed ceiling (§6), not a hidden one.

### Option C — Option B + an in-process Xpress-Huffman decompressor for `hiberfil.sys` this round
Adds a hand-rolled `XpressHuffman.cs` plus a hibernation-header parser, decompressing to a raw memory
image inside ForenSight itself.
- ➕ A fully self-contained memory image, no downstream tool required.
- ➖ Genuinely large, high-risk new binary-format work — comparable in scope to this suite's own
  `$UsnJrnl`/FSEvents builds, BOTH of which needed multiple real-host-verification rounds to fix
  defects invisible to a green test suite (the parent gateway's own W2 amendment history, cited in
  the VSS amendment §4 Q3). Attempting it in the SAME round as first shipping this artifact risks
  exactly the "ships and returns wrong/empty bytes for a week, undetected" failure class CLAUDE.md's
  Real-Host Verification Gate exists to catch. Deferred to a future, separately-scoped, separately-
  verified round — not rejected outright, just not this round's scope.

**Recommended: Option B.**

---

Please review this structural gap analysis and blueprint comparison. Once you approve or modify these requirements, I will provide the step-by-step C# architecture plan and execution blocks to build this module from scratch.

---

## DECISION (user, 2026-09-07): APPROVED — Option B, as drafted

No modifications to the recommended option. Proceed directly to the build plan below.

---

## 8. Build plan (Option B)

### 8.1 Files

| File | Purpose |
|---|---|
| `src/ForenSight.Modules/windows/WindowsRawVolumeReader.cs` | **MODIFY.** Add a new public streaming primitive, e.g. `OpenFileStream(string moduleId, CollectionContext context, string windowsAbsolutePath)`, generalizing `OpenMftStream()`'s streaming shape (returns a `Stream`, not a capped `byte[]`) to an ARBITRARY resolved path via the existing path index + `RunStream`/`AccumulateRuns` machinery `TryReadFile`/`OpenNamedStream` already share. Needed because `pagefile.sys`/`hiberfil.sys` can legitimately exceed the existing `MaxFileBytes` (256 MB) cap `TryReadFile` enforces — this is the one genuinely new reader capability either amendment needs. Refuses (discloses, returns null) on Compressed/Encrypted `$DATA` exactly like every sibling method; Sparse is allowed (pagefile.sys is commonly sparse). |
| `src/ForenSight.Modules/windows/PageHibernationFilesCollector.cs` | **NEW.** Live metadata collector: reads `PagingFiles` from the `SYSTEM` hive (via `WindowsHiveAccess.cs`) plus the fixed `hiberfil.sys`/`swapfile.sys` boot-volume locations, resolves each through the raw reader's path/entry index (no content read), emits one fact per file per §Q2/§Q5. Windows-only, degrades to empty on wrong OS/no elevation. |
| `src/ForenSight.Modules/windows/PageHibernationExportCollector.cs` | **NEW.** Lab, opt-in-gated: for each file the metadata collector found present, opens it via the new `OpenFileStream`, streams it to `--output/memory-artifacts/<filename>` with a streaming SHA-256 computed on write (mirror the pattern already established in the RAM Acquisition module — reuse its helper if it is written generically enough to share, otherwise a small new one modeled on it, not re-derived from scratch), pre-flight free-space-checks `--output` against the file's already-known size (from the Live-tier fact) and hard-refuses with a clear disclosed reason rather than truncating mid-stream. One fact per exported file (path, sha256, byte count, start/end timestamps, and for `hiberfil.sys` the explicit "still compressed" note from §6). |
| `src/ForenSight.Modules/windows/WindowsArtifactsModule.cs` | **MODIFY.** Fan `PageHibernationFilesCollector` into the existing Live `RunTier` list. |
| `src/ForenSight.Modules/windows/WindowsArtifactsLabModule.cs` | **MODIFY.** Fan `PageHibernationExportCollector` into the existing Lab `RunTier` list, gated on `context.LabMode && context.RecoverMemorySwapFilesOptIn` (mirrors the double-gate `CarveFreeSpaceOnly` already uses). |
| `src/ForenSight.Core/CollectionContext.cs` | **MODIFY.** Add `public bool RecoverMemorySwapFilesOptIn { get; init; }` with a doc comment mirroring `RecoverFileVaultSnapshotsOptIn`'s style. |
| `src/ForenSight.Cli/Program.cs` | **MODIFY.** Add `--recover-memory-swap-files` following the exact `recoverFileVaultSnapshotsOption` pattern (line ~328), wired the same way into the built `CollectionContext`. |
| `tests/ForenSight.Tests/.../WindowsArtifactsPageHibernationTests.cs` | **NEW.** See §8.4. |
| `docs/decisions/filesystem-system-artifacts.md` | **MODIFY.** §1.1 catalog table gains rows for all three files; §7 build-status table gains a phase entry once built and real-host verified. |
| `docs/decisions/outrider-parity.md` | **MODIFY.** Fold into the existing "OS filesystem & system artifacts" row's description, same as the VSS amendment. |
| `docs/PRIORITY-BUILD.md` | **MODIFY.** W8 row gate column → point at this file; mark done once real-host verified. |

### 8.2 Fact schema

**`PageHibernationFilesCollector`** (`SubArtifact = "Page & Hibernation Files"`, Live,
`windows.artifacts`, `FactClassification.SystemContextMetric`): one fact per file per §Q1/§Q2 —
`file_name`, `volume`, `present` (bool), `size_bytes`, `created_utc`, `modified_utc`,
`configured_via_registry` (bool, pagefile.sys only), `evidentiary_note` (per-file fixed string from
§Q5), plus the two conditional discrepancy/relevance fields for `hiberfil.sys`. `Severity` stays null.

**`PageHibernationExportCollector`** (`SubArtifact = "Page & Hibernation Files — Export"`, Lab,
`windows.artifacts.lab`): one fact per successfully exported file — `file_name`, `exported_relative_
path` (relative to `--output`), `sha256`, `byte_count`, `export_started_utc`, `export_completed_utc`,
`still_compressed` (bool, true only for hiberfil.sys), `evidentiary_note` naming `hibr2bin`/
Volatility3's `windows.hibernation` plugin/MemProcFS as the downstream decompression path (§6). A
refused export (insufficient `--output` space) emits a fact stating the refusal reason rather than
silence.

### 8.3 Tests (`test-engineer` scope)

- `PagingFiles` multi-string registry value parsing: single entry, multiple entries (multi-volume
  pagefile config), malformed/empty value (degrades to the fixed boot-volume guess with a disclosed
  "not registry-confirmed" note, never a throw).
- Synthetic `$MFT` FILE records naming `pagefile.sys`/`hiberfil.sys`/`swapfile.sys` at a fake path →
  correct size/MACB extraction via the path/entry index, no content read attempted.
- `HibernateEnabled` registry value cross-checked against synthetic file presence: both present (no
  discrepancy note), enabled-but-absent (discrepancy note fires), disabled-and-absent (no discrepancy
  note — expected state).
- `OpenFileStream` (new reader primitive): correct byte-for-byte round-trip against a synthetic
  multi-run non-resident `$DATA` attribute exceeding the existing 256 MB cap (proving the NEW method,
  not `TryReadFile`, is what this collector must use); Sparse-run handling (zero-fill, matching
  `RunStream`'s existing sentinel); Compressed/Encrypted refusal (same as every sibling method).
- Export collector: streaming hash correctness against a known-content synthetic stream; pre-flight
  free-space refusal (synthetic destination with insufficient space) never partially writes a file;
  Lab-Mode-off and opt-in-flag-off gates (module returns empty facts, no export attempted, in either
  case).
- Forensic-integrity: no child process, no atime touch (raw route only — like the VSS amendment, if
  the raw route fails there is no legitimate standard-API fallback for a locked system file, so the
  collector discloses and emits nothing rather than attempting a file-API open that would either fail
  or touch atime), nothing written outside `--output/memory-artifacts/`.

### 8.4 Real-host verification (Windows VM) — REQUIRED before this is called done

1. **Pagefile ground truth.** Use **`Get-CimInstance Win32_PageFileUsage`**, NOT
   `Win32_PageFileSetting`. Measured 2026-09-07 on the VM: `Win32_PageFileSetting` returns **empty**,
   because a *system-managed* pagefile has no explicit setting instance to report — only
   `Win32_PageFileUsage` reports it (`C:\pagefile.sys`, `AllocatedBaseSize` 1408 MB). A verification
   step that reads the empty class and concludes "no pagefile configured" would wrongly fail a
   correct collector. Compare against the registry `PagingFiles` value the collector reads and
   against the collector's reported `size_bytes`.
2. **Hibernation ground truth.** `powercfg /a` (reports whether hibernation is available and why not,
   if applicable) and the `HKLM\SYSTEM\CurrentControlSet\Control\Power\HibernateEnabled` registry
   value directly, plus a plain elevated directory listing (`dir /a:sh C:\hiberfil.sys`, hidden+system
   attributes) for real size. Compare all three against the collector's fact. **Measured 2026-09-07:
   `HibernateEnabled` DOES NOT EXIST on the VM, yet `powercfg /a` reports `Hibernate` and
   `Fast Startup` available and a 1,715,789,824-byte `hiberfil.sys` is present.** An absent value is
   therefore "not confirmed", never "disabled" — reading it as disabled fires a false discrepancy
   note on a completely normal machine.
3. **Swapfile ground truth.** `dir /a:sh C:\swapfile.sys` (may legitimately be absent — confirm the
   collector reports absence cleanly, not an error, if so).
4. **Run the real collector via the CLI** (`triage scan --target C: ...` for the Live metadata tier,
   then `triage scan --lab --recover-memory-swap-files ...` for the export tier) and reconcile every
   fact field against steps 1–3.
5. **Verify the export.** Confirm the exported `hiberfil.sys` copy in `--output/memory-artifacts/` is
   byte-for-byte identical to the source (hash it independently via `Get-FileHash -Algorithm SHA256`
   on the VM against the ORIGINAL, locked file — note this itself needs an elevated context capable
   of reading a locked system file; if the OS's own tooling cannot hash the live locked file either,
   that is itself worth recording as a reconciliation ceiling, not silently skipped) and reconcile
   against the fact's reported `sha256`.
6. **Prove `OpenFileStream` actually exceeds the 256 MB cap it exists to bypass** — confirm on the
   real VM that at least one of these files is genuinely larger than 256 MB (extremely likely for
   `hiberfil.sys`/`pagefile.sys` on any real host) and that the export completes correctly, not just
   that it compiles — this is the load-bearing new capability this amendment adds to the reader, and
   an untested large-file path is exactly the invisible-until-real-host-verified bug class CLAUDE.md
   warns about.
7. **Record the result** in `docs/WINDOWS-VM-PROGRESS.md`, including reconciled sizes/hashes and any
   defect the real-host run surfaced.
