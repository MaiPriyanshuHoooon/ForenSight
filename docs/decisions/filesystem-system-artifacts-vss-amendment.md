# Gateway #15 — AMENDMENT: Volume Shadow Copies (W6)

> **Status:** ✅ **APPROVED 2026-09-07 — Option B (catalog enumeration only), Live-scope decided as
> Lab-tier.** Pre-approved by the user ahead of this document; the analysis below is the required
> §0.1 governance record, followed by the locked decision and the concrete build plan.
>
> Amends `docs/decisions/filesystem-system-artifacts.md` §1.1 (Windows artifact catalog) and §6/§7
> (locked decisions / build status). Does **not** reopen `NtfsCollectionScope`'s `System Volume
> Information` exclusion (step 18, `docs/PLAN-SYSTEM-NOISE-FILTERING.md` §7.7) — §4 below explains
> exactly why there is no collision.
>
> Written as its own document rather than folded into the W8 (`pagefile.sys`/`hiberfil.sys`/
> `swapfile.sys`) amendment: different on-disk format, different industry analogs (KAPE `--vss` /
> libvshadow vs. `hibr2bin`/Volatility hibernation plugins), different real-host reconciliation
> commands, and no shared code beyond "reads off the raw volume reader" — the same reasoning that
> already keeps the FileVault, QuickLook and windows-acquirer amendments in separate files under
> this project's existing convention.

---

## 0. Why this needs its own decision, not just "add another Lab collector"

Every locked pillar this suite already carries (read-only, no timestamp mutation, collectors-emit-
facts, runtime-OS gating) applies unchanged. What is genuinely new here is a **hard constraint**
Gateway #15 itself created and that VSS collides with head-on: `OsArtifactsCliIntegrityTests
.No_gateway15_module_spawns_a_child_process` forbids every `windows.*`/`macos.*`/`linux.*` collector
in this suite from spawning a process. Every real-world way an operator normally "does VSS" —
`vssadmin`, `diskshadow`, `wbemtest`/WMI's `Win32_ShadowCopy`, PowerShell's `Get-CimInstance` — is a
child process or an RPC call to a service that itself spawns one. So the first question this
amendment must answer, concretely, is **not** "should ForenSight read Volume Shadow Copies" (yes,
obviously — KAPE treats `--vss` as a standard target) but **"how does a Gateway #15 module reach VSS
without a process spawn, an RPC call, or a driver load."**

## 1. How tier-one tools handle it

| Tool | Approach | Note |
|---|---|---|
| **Magnet OUTRIDER** | On-scene product literature does not publicly confirm VSS enumeration as part of the fast triage checklist — OUTRIDER's stated scope is USB/recent-activity/persistence/registry-run, not a snapshot-aware pull. **[TK]** — treated as philosophical, not literal, matching how this suite's own parent gateway already treats OUTRIDER's macOS FSEvents cross-reference (`filesystem-system-artifacts-fsevents-live-amendment.md` §1). What OUTRIDER's own architecture *does* confirm (§3 of the parent gateway, re-affirmed here): the "live quick-answer" tier never does a full-volume/multi-snapshot timeline on-scene — that stays AXIOM's job. |
| **KAPE** | `--vss` flag mounts every shadow copy on the target (`vshadowmount`-class libvshadow tooling, or its own VHD-based mount helper) and re-runs the SAME Targets against each mounted snapshot. This is **the reference for the "mount-and-collect" tier** (§4 Q3 below), and it is explicitly the SLOW, multiply-the-work option — Kroll's own documentation warns `--vss` multiplies collection time by the shadow-copy count. |
| **Velociraptor** | `Windows.System.VSS`/`Windows.Forensics.VSS` list shadow copies via `Win32_ShadowCopy` WMI, then several artifacts read files INSIDE a shadow copy via the raw NTFS accessor pointed at `\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopyN\<path>` directly — a plain file-handle open against the shadow-copy device object, no `vssadmin`, no mount, no drive letter. This is the concrete precedent for the deferred "mount-and-collect" design in §4 Q3. |
| **X-Ways Forensics** | Documented "Volume Snapshot" browsing reads shadow copies **without invoking any Windows VSS API** — it parses the on-disk VSS structures directly, the same reverse-engineered-format approach as libvshadow (below). This is the strongest tier-one precedent for the exact architecture this amendment recommends. |
| **FTK / EnCase / AXIOM** | Full VSS-aware timeline/parse as part of the lab-tier super-timeline — same Live-vs-Lab split the parent gateway already established for `$MFT`/`$UsnJrnl`/EVTX. |

**Pattern:** enumerating what shadow copies exist is cheap and every tool does it; reading FILES out
of them is the expensive, multiply-the-work step every tool (including KAPE) treats as a deliberate,
separate, slower pass — confirming the two-tier split this amendment proposes independent of the
child-process constraint.

## 2. Open-source baseline

- **libvshadow** (Joachim Metz / libyal project) is the reference reverse-engineering of the VSS
  on-disk format — the same family of format documentation (`dtformats`) this codebase already built
  `FsEventsParser`/Spotlight's `bv41` decode from. Its public specification documents: a **catalog**
  file inside `System Volume Information`, conventionally named `{3808876b-c176-4e48-b7ae-
  04046e6cc752}` **[TK — exact GUID and byte offsets to be confirmed against the real VM before
  code, per the Real-Host Verification Gate]**, listing every shadow-copy SET (creation time,
  originating volume, set GUID) and pointing at per-copy **store** files (separately GUID-named
  files in the same directory) that hold the copy-on-write block map needed to reconstruct historical
  file content.
- **libvshadow is LGPLv3/GPLv3-licensed tooling**, not a permissive library — consistent with why
  this suite has never linked it (the same reason `EvtxECmd`/ServiceStack.Text and `AppCompatCache`
  were rejected for Gateway #20/#15 phase-1a: license terms this codebase cannot absorb). What IS
  reusable, and already the established pattern (`$UsnJrnl`, FSEvents, the RPM header blob,
  Shimcache), is **hand-rolling a parser against the PUBLISHED FORMAT SPECIFICATION** — documentation
  is not code, and reading a public spec to write an independent implementation carries none of
  libvshadow's own license.
- **`vssadmin`/`diskshadow`** (Microsoft, in-box) are the operator-facing verification tools this
  amendment's real-host section reconciles against — never something the collector itself invokes
  (§0, the child-process constraint).
- **Eric Zimmerman** ships no VSS tool — his catalog is Windows-artifact-parser-focused
  ($MFT/registry/EVTX/etc.), not VSS-specific; no gap to note beyond confirming there is nothing to
  reuse from that side either.

## 3. Magnet OUTRIDER cross-reference (weighted heaviest)

Per §1, OUTRIDER's literal on-scene VSS behavior is `[TK]` — not publicly confirmed either way. What
is not speculative is the parent gateway's own already-approved cross-reference (§3 of
`filesystem-system-artifacts.md`, re-applied here exactly as the FSEvents amendment already did for
a different artifact): OUTRIDER's on-scene value is the **cheap, bounded, live quick-answer** subset;
a full AXIOM-class super-timeline stays off-scene. Enumerating shadow copies (does prior-version
evidence exist at all, and how far back) is a cheap quick-answer; mounting each one and re-running
every collector against it is precisely the AXIOM-class heavy timeline OUTRIDER's own architecture
never attempts on-scene. That is the exact dividing line this amendment draws in §4 Q3.

There is also a second, sharper argument for keeping this bounded: shadow-copy **absence** is itself
often the more interesting signal on-scene. `vssadmin delete shadows /all` immediately before an
incident is a textbook anti-forensic move (ransomware operators run it routinely to block recovery).
An investigator's most time-sensitive VSS question on-scene is not "recover a prior version of this
one file" (that can wait for the lab) — it is **"were shadow copies deleted, and does 'zero found'
mean none were ever made or that they were just wiped."** That is exactly what a cheap catalog
enumeration answers, and full mount-and-collect does not answer any better.

## 4. Design questions, answered

### Q1 — How is VSS reached without a child process?

**Parse the VSS catalog directly off the raw volume, through the SAME `WindowsRawVolumeReader` path
index every other Gateway #15 collector already uses.** `System Volume Information` is
ACL-restricted to `SYSTEM` at the file-API level, but that restriction is irrelevant here for the
identical reason it is already irrelevant to `$Extend\$UsnJrnl` (also ACL/lock-restricted): the raw
reader resolves paths against its own `$MFT`-derived path index and reads clusters directly off the
volume handle, bypassing NTFS ACL enforcement entirely (the same mechanism, not a new one). The
catalog file is a normal, single, comparatively small NTFS file (bounded well under the reader's
existing 256 MB `MaxFileBytes` cap) — so this needs **zero new capability on the reader itself**,
only a new pure parser plus a new targeted-path collector shaped exactly like
`AmcacheShimcacheCollector`/`RunKeysCollector`: resolve one absolute path, hand the bytes to a pure
parser, emit facts. No `vssadmin`, no WMI/CIM, no `diskshadow`, no driver, no mount.

**Why not `\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopyN\`?** That path genuinely needs no child
process either (it's a plain `FileStream.Open`, same shape as `\\.\C:` today) — but it depends on the
OS having already auto-exposed the shadow copy as a numbered device object, a runtime state this
amendment has not verified on the real VM, and it only helps the (deferred, §Q3) content-reading
tier, not enumeration. It is named here as the leading candidate for that future round, not built
now.

### Q2 — The `System Volume Information` exclusion collision — resolved, nothing changes

**Nothing in `NtfsCollectionScope` changes.** The exclusion (`VendorPayloadTrees`, step 18) suppresses
`System Volume Information` from exactly three GENERIC per-record WALKS — the `$MFT` timeline, the
`$MFT` deleted-record walk, and `$UsnJrnl` — because for those three artifacts every record under that
tree is VSS's own bookkeeping churn (thousands of internal writes with zero user-intent value), and
`NtfsCollectionScope`'s own doc comment is explicit that this is a declared collection SCOPE for those
three walks specifically, not a general denylist.

The new VSS collector never calls `NtfsCollectionScope.Contains()` at all, for the same reason
`AmcacheShimcacheCollector`/`RunKeysCollector`/`UsnJrnlCollector`'s own `$Extend\$UsnJrnl` read never
do: it is a **targeted single-path lookup** against one specific, named artifact file (the catalog),
not an enumeration loop over every indexed path that would otherwise need filtering. The scope check
exists to keep VSS's OWN bookkeeping out of OTHER artifacts' general activity timelines; it was never
a statement that VSS's bookkeeping is uninteresting in its OWN right, and this collector is the
dedicated place that bookkeeping's evidentiary content belongs. Both things are true at once, on
purpose: the File Activity Timeline correctly stays free of thousands of VSS-internal noise rows,
and a NEW, separate, purpose-built collector correctly surfaces the small number of catalog-level
facts (one row per shadow copy, not one row per internal write) that are actually useful. No noise-pass
work is undone.

### Q3 — Scope: enumerate-and-report vs. mount-and-collect

**Round 1 (this amendment, built now): enumerate-and-report ONLY.** Parse the catalog, emit one fact
per shadow-copy set (creation time, originating volume, set GUID) — cheap, bounded (one small file),
Lab-tier-safe. **Explicitly NOT built this round:** re-running any collector against a mounted/
remapped snapshot to recover prior-version file content. Reasoning:

- This is the KAPE `--vss` "multiplies scan time by the snapshot count" problem stated plainly in
  §1 — a machine with 12 restore points would turn every other Lab-tier collector into 12 passes,
  a direct hit against the speed-discipline pillar (§3.3) with no bound proposed yet.
- The actual content-recovery mechanism (a copy-on-write block-remapping reader over the store files,
  OR the `HarddiskVolumeShadowCopyN` device-path route) is comparable in complexity and risk to this
  suite's own `$UsnJrnl`/APFS-snapshot-diff work — both of which shipped in **multiple** amendment
  rounds after the real-host VM caught defects a green test suite could not (§ "Amend — W2 fix" and
  "Amend round 2" in the parent gateway, and Gateway #11 §6's three-round APFS build). Shipping a
  content-reader in the SAME round as first enumeration, unverified against a real host, is exactly
  the pattern CLAUDE.md's Real-Host Verification Gate exists to prevent.
- Enumeration alone already answers the sharper on-scene question from §3 (were shadow copies
  deleted) without any of that risk.

Content recovery is deferred to its own future round/amendment, explicitly `ponytail:`-noted in the
collector, once catalog enumeration is real-host-verified and (if warranted) a bounded, opt-in,
Lab-only design for reading INTO a snapshot is separately reasoned through.

### Q4 — Fact shape (one row per shadow copy, §2c)

One shadow copy = one point-in-time snapshot = one investigatorable event. One fact per catalog
entry, never per internal store block:

| Field | Value | Note |
|---|---|---|
| `shadow_copy_set_id` | raw GUID from the catalog | kept for cross-tool/chain-of-custody correlation |
| `created_utc` | decoded FILETIME from the catalog entry | the plain-language lead field |
| `originating_volume` | drive letter/volume name the snapshot is of | |
| `age_at_scan_time` | derived, human-readable (`"14 days old"`) | §4B-style derived field, not a score |
| `content_recovery_note` | fixed string, always present | states plainly that this fact confirms EXISTENCE only — see honest ceilings below |

When the catalog parses cleanly but contains **zero entries**, ONE fact is still emitted (never
silence): a fixed-text fact stating no shadow copies were found as of scan time, and that this can
mean either VSS/System Restore was never enabled OR that existing copies were deleted — both readings
stated together, deliberately, since a collector may describe what a state can mean without scoring
which is true (that judgment stays with a future analyzer, per the collectors/analyzers split).

### Q5 — Live vs. Lab tier and licence

**Lab tier, no new module id, no new opt-in flag.** Fanned into the existing `windows.artifacts.lab`
(`WindowsArtifactsLabModule`, already FULL tier) alongside `$MFT`/`$UsnJrnl` — the closest artifact
family by format-reverse-engineering risk and effort, not by raw byte-count (the catalog file itself
is small). This is a conservative placement: this amendment has not real-host-measured the catalog's
actual parse cost the way the FSEvents live-amendment insisted on before ever proposing a Live-tier
promotion, so Live-tier promotion is explicitly left as a CANDIDATE future amendment once the Round-1
build is real-host-verified — not decided now. No CLI flag is added (matches the `$MFT`/`$UsnJrnl`
precedent: "not an unusually heavy/risky extra," Lab Mode alone gates it). **Zero entitlement-table
change, zero licence-bundle regeneration** — `windows.artifacts.lab` is already FULL.

## 5. Honest ceilings

- **Enumeration proves existence, not content.** A shadow-copy fact says a snapshot existed at a
  timestamp; it says nothing about whether the specific file/hive/record an investigator wants is
  actually recoverable from it. That is the deferred §Q3 content-recovery tier's job, not this one's.
- **Zero found is genuinely ambiguous**, stated as such in the fact itself (§Q4) rather than implied
  to mean either "clean machine" or "wiped machine."
- **The catalog itself can be incomplete or corrupted** by normal VSS storage-area churn (older
  entries are pruned as the diff area fills) — a real, disclosed, native ceiling of the artifact, not
  a bug in this parser.
- **This amendment does not evidence-preserve.** If an investigator judges live shadow copies are at
  risk of deletion, the correct on-scene action (`vssadmin create shadow` to freeze current state, or
  imaging the disk) is a MANUAL OPERATOR DECISION outside this tool's scope — ForenSight reads,
  it never creates.
- **Format details carry `[TK]`** (§2) pending confirmation against the real Windows VM before any
  code is written — the exact catalog GUID, byte offsets, and entry layout are training-knowledge
  claims, not yet host-verified.

## 6. Architectural options

### Option A — Do nothing; leave VSS unread (status quo)
- ➕ Zero risk.
- ➖ Leaves the gap PRIORITY-BUILD.md flags open: KAPE treats this as standard; ForenSight has zero
  path to prior-version evidence. Not viable given the user's stated priority.

### Option B — Catalog enumeration only, hand-rolled parser, Lab-tier — **RECOMMENDED**
Parse the VSS catalog off the raw volume (§Q1), emit one fact per shadow-copy set (§Q4), Lab-tier,
no new module id (§Q5). Content recovery explicitly deferred (§Q3).
- ➕ No child process (satisfies the hard #15 constraint directly, §0). No new dependency, no license
  exposure (hand-rolled against a public format spec, §2). Small, bounded, real-host-verifiable in one
  pass — matches this project's own stated lesson from `$UsnJrnl`'s two-round real-host fix cycle:
  ship the smallest verifiable slice first. Answers the sharpest on-scene VSS question (deletion
  signal) without the KAPE-style scan-time multiplication risk.
- ➖ Does not recover prior-version file content in Round 1 — an investigator who specifically wants
  "the old registry hive back" still has to wait for a future round.

### Option C — Full mount-and-collect (KAPE `--vss`-equivalent) in the same round
Build the block-remap/device-path content reader now and re-run existing Lab collectors against every
discovered snapshot.
- ➕ Full parity with KAPE `--vss` immediately.
- ➖ Violates the speed-discipline pillar without a stated bound (§Q3); comparable-complexity prior
  work in this exact codebase (`$UsnJrnl`, APFS snapshot-diff) needed multiple real-host-verification
  rounds to get right, and this round has not yet even confirmed the catalog format on real hardware.
  Rejected for this round; may be revisited as its own future amendment once Round 1 is verified.

**Recommended: Option B.**

---

Please review this structural gap analysis and blueprint comparison. Once you approve or modify these requirements, I will provide the step-by-step C# architecture plan and execution blocks to build this module from scratch.

---

## DECISION (user, 2026-09-07): APPROVED — Option B, as drafted

No modifications to the recommended option. Proceed directly to the build plan below.

---

## 7. Build plan (Option B)

### 7.1 Files

| File | Purpose |
|---|---|
| `src/ForenSight.Modules/windows/VssCatalogParser.cs` | **NEW.** Pure parser (no I/O): decodes the VSS catalog byte layout into a list of shadow-copy-set records. Fail-closed on an unrecognized header/signature (same posture as `ShimcacheParser`/`FsEventsParser`) — a malformed catalog yields zero facts plus a disclosed parse-failure reason, never a throw and never fabricated entries. |
| `src/ForenSight.Modules/windows/VssEnumerationCollector.cs` | **NEW.** I/O collector: resolves `System Volume Information\{catalog-GUID}` on the boot/target volume via `WindowsRawVolumeReader.TryReadFile`, hands bytes to `VssCatalogParser`, maps entries to `Fact`s per §Q4 (including the explicit zero-found fact). Windows-only; empty result set on wrong OS/no elevation/no raw-reader-open, matching every sibling collector's degrade ladder. |
| `src/ForenSight.Modules/windows/WindowsArtifactsLabModule.cs` | **MODIFY.** Fan `VssEnumerationCollector` into the existing `RunTier` list alongside `MftTimelineCollector`/`UsnJrnlCollector`. No constructor signature change beyond adding the new collector instance. |
| `tests/ForenSight.Tests/.../WindowsArtifactsVssTests.cs` | **NEW.** See §7.4. |
| `docs/decisions/filesystem-system-artifacts.md` | **MODIFY.** §1.1 catalog table gains a "Volume Shadow Copies" row (Lab); §7 build-status table gains a phase entry once built and real-host verified. |
| `docs/decisions/outrider-parity.md` | **MODIFY.** No new row needed — VSS is a sub-artifact of the existing "OS filesystem & system artifacts" parity row; update that row's description to name VSS once shipped, matching how `$UsnJrnl`/ShellBags additions were folded into the same row rather than creating new ones. |
| `docs/PRIORITY-BUILD.md` | **MODIFY.** W6 row gate column → point at this file; mark done once real-host verified. |

No `CollectionContext` change, no CLI flag, no `ModuleRegistration.cs` change (module ids are
unchanged), no entitlement/licence-bundle regeneration.

### 7.2 `VssCatalogParser` — what to decode

Before writing a byte offset, confirm the real layout on the VM (§7.5) rather than trusting the
`[TK]`-flagged training-knowledge claims in §2. At minimum the parser needs to produce, per entry:
shadow-copy-set GUID, creation FILETIME, originating-volume identifier. Bounds-check every declared
length/offset against the buffer exactly like `ShimcacheParser`'s overflow-safe `dataSize` check —
this is attacker-controlled seized-media data. An unrecognized catalog header signature is a fail-
closed empty result with a disclosed reason, not a best-effort guess.

### 7.3 Fact schema (`SubArtifact = "Volume Shadow Copies"`, `FactClassification.SystemContextMetric`)

Exactly the five fields in §Q4's table above, plus the always-present zero-found fact when the
catalog parses but yields no entries. `Severity` stays null (collector layer). No raw hex/offset
fields surfaced to the report beyond what supports the plain-language columns (§4A) — `raw_catalog_
entry_bytes` may be kept internally for defense-in-depth debugging but is not a report column.

### 7.4 Tests (`test-engineer` scope)

- Synthetic catalog bytes (built from the confirmed §7.5 real layout) → correct decode of 1 entry,
  multiple entries, zero entries (emits the explicit zero-found fact, not silence).
- Truncated catalog → fails closed, no fabricated entry.
- Corrupted second entry after a valid first entry → first entry survives (per-entry isolation, the
  same discipline `ParseAttributeListEntries`/`FsEventsParser` already established).
- Unrecognized catalog signature → empty result + disclosed reason, not a throw.
- Module-level: wrong-OS gate (macOS/Linux → empty, no exception), Lab-Mode-off gate (module returns
  empty when `context.LabMode == false`), no-elevation gate (raw reader open fails → disclosed
  fallback path, not a throw).
- Forensic-integrity: extend `OsArtifactsCliIntegrityTests` coverage — confirm the new collector never
  spawns a child process (already covered by the existing blanket assertion, but re-run it after this
  collector lands) and touches no atime (raw route only, no standard-API fallback exists for this
  artifact — if the raw route fails, the collector emits nothing rather than falling back to a file-API
  read of an ACL-denied SYSTEM directory, since there is no legitimate standard-API path here at all).

### 7.5 Real-host verification (Windows VM) — REQUIRED before this is called done

1. **Confirm the catalog exists and its real byte layout.** On the VM, locate
   `C:\System Volume Information\` (requires an elevated/SYSTEM-context directory listing —
   `dir /a C:\System Volume Information` from an elevated prompt, or `icacls` to inspect the ACL
   first). Identify the actual catalog filename and dump its first few hundred bytes (a raw hex
   viewer, or a throwaway elevated PowerShell `[System.IO.File]::ReadAllBytes(...)` against a COPY —
   never mutate the live file) to confirm or correct every `[TK]` claim in §2 before finalizing
   `VssCatalogParser`'s offsets.
2. **Establish ground truth.** Run `vssadmin list shadows` and `vssadmin list shadowstorage` as the
   OPERATOR (never spawned by the collector) to get the real count, creation timestamps, and
   originating volumes of existing shadow copies. If the VM has none, create one for the purpose of
   this verification with `vssadmin create shadow /for=C:` — again, an operator action outside the
   tool, done specifically to produce ground truth to reconcile against, not something the shipped
   collector ever does itself.
3. **Run the real collector via the CLI** (`triage scan --lab ...`) against the VM and compare its
   `Volume Shadow Copies` fact count and per-entry creation timestamps/originating volume against
   step 2's `vssadmin` output. Counts must reconcile exactly, matching the discipline `windows.
   eventlogs`/`$UsnJrnl` were held to (`docs/decisions/windows-event-logs.md` §7, the parent gateway's
   own W2 fix).
4. **Prove the "zero found" case is not a bug indistinguishable from real absence** — the Real-Host
   Verification Gate's own explicit warning (CLAUDE.md). If step 2 confirms shadow copies exist but
   the collector reports zero, that is the FsEventsCollector-class silent-failure bug, not a
   legitimate empty result — do not ship until the real count is reproduced.
5. **Record the result** in `docs/WINDOWS-VM-PROGRESS.md` per its existing per-artifact log format,
   including the exact reconciled counts and any defect the real-host run surfaced.
