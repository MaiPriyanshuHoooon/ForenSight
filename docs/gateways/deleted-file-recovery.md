# Gateway #11 — Deleted-File Recovery

> **Status:** ✅ APPROVED 2026-07-27 — **Option B** (Recycle Bin/Trash parser + NTFS `$MFT` deleted-entry
> recovery; carving deferred to a future Gateway #12). Build deferred until the user gives the go-ahead —
> no implementation code starts before that signal. The step-by-step C# architecture plan is the next
> artifact when the build is greenlit.
>
> This review inherits the locked decisions of Gateways #1–#10 and does not re-argue them: the
> **collectors-emit-facts / analyzers-score** split, the **read-only + no-timestamp-mutation** pillar
> (Planning.md §3–4), **runtime-OS-gating** (empty result set on the wrong platform, never throw),
> **argument-array-only process spawn**, and **honest-footprint disclosure**. Where recovering *deleted*
> data changes the rules (raw volume reads, elevation, unbounded scans), it says so explicitly.

---

## 0. Why this needs its own gateway

`windows.mft` is a registered module **id placeholder with no collector behind it**, and there is today
**no deleted-file recovery anywhere in the tool**. Planning.md lists `$Recycle.Bin` and `$MFT`/`$UsnJrnl`
as Windows high-value targets (§host-targets) and names an "Artifact Carving" phase (§ progress UI), but
none of it is built. Deleted-file recovery touches the two highest-risk pillars head-on — **raw
volume/sector reads** (elevation, bypassing the OS file API) and, at the deep end, **unbounded full-disk
scans** that fight the "fast live triage" promise — so it gets its own §0.1 review rather than riding in
on another module.

---

## 1. How tier-one tools handle deleted files

| Tool | Recycle Bin / Trash | MFT deleted entries | Unallocated carving | Posture |
|---|---|---|---|---|
| **Magnet OUTRIDER** | ✅ parses `$Recycle.Bin` | ⚠️ limited / artifact-level | ❌ **defers to AXIOM** | *Triage* — quick artifacts on-scene; deep recovery is a lab job |
| **KAPE** | ✅ collects `$Recycle.Bin` target | ✅ collects `$MFT`+`$J`, parses via MFTECmd/RBCmd modules | ❌ collect-and-parse, no carve | Collect structured artifacts, parse them; no signature carving |
| **Velociraptor** | ✅ `$I` parsers | ✅ NTFS MFT VQL plugins | ❌ (Yara hits, not general carve) | Live-response, structured NTFS parsing |
| **FTK / EnCase** | ✅ | ✅ | ✅ **full deep carve + unallocated** | Heavyweight lab imaging tier |
| **The Sleuth Kit** | — | ✅ `fls -d`, `icat` | ✅ `tsk_recover`, PhotoRec/Scalpel | Reference OSS implementation of both tiers |

**The decisive pattern:** the *triage-class* tools (OUTRIDER, KAPE, Velociraptor) do **Recycle Bin + MFT
deleted entries** but **do not carve unallocated space on-scene** — carving is slow, metadata-free, and
high-false-positive, so it lives in the *imaging/lab* tier (AXIOM, FTK, EnCase, PhotoRec). Since OUTRIDER
is our closest analog and explicitly punts deep carving to AXIOM, that boundary is the one to copy.

## 2. Open-source baseline

- **Eric Zimmerman — RBCmd** (`$I`/`$R` Recycle Bin parser) and **MFTECmd** (`$MFT`, `$J` UsnJrnl parser):
  the canonical reference implementations. Both are the structures we'd re-implement natively in managed
  C# — no P/Invoke, no external binary, no Windows-only dependency to parse the bytes.
- **The Sleuth Kit** (`fls -d` = list deleted, `icat` = extract by inode, `tsk_recover`): reference for
  MFT-deleted recovery and carving semantics.
- **PhotoRec / Scalpel**: reference signature-carving engines (header/footer databases) — the model for
  Option C, and the reason it's deferred (unbounded scan, FP-heavy).
- **freedesktop.org Trash spec** (`~/.local/share/Trash/{files,info}`) for Linux; macOS `~/.Trash` +
  volume-level `/.Trashes/{uid}` structure. Both are plain files — no special access needed.

## 3. Magnet OUTRIDER cross-reference (weighted heaviest)

OUTRIDER surfaces Recycle Bin contents as part of its fast on-scene artifact sweep and leaves
unallocated-space carving to AXIOM. It does **not** stop to carve a 500 GB disk while an officer waits.
That is exactly our Live-Triage-vs-Lab split (`--lab`): the quick structured deleted-artifact wins belong
in Live Triage; any full-disk carve belongs behind `--lab` (or its own later gateway), never in the
default path.

## 4. Architectural options

### Option A — Recycle Bin / Trash parser only (cross-platform, Live-Triage-safe)
Parse only the OS trash structures: Windows `$Recycle.Bin\{SID}\$I*` (metadata) + `$R*` (content),
macOS `~/.Trash` + `/.Trashes/{uid}`, Linux XDG `Trash/{files,info}`. **Pure managed parsing**, no raw
volume read, no elevation for per-user trash. Emits facts: original path, deletion timestamp, size,
recoverable-content pointer. Trivially zero-footprint and cross-platform; highest reuse of the existing
collector pattern.
- ➕ Fast, deterministic, no elevation, no raw I/O, ships in days.
- ➖ Misses everything emptied from the bin — no true "deleted" recovery, only "in the trash."

### Option B — Option A **+ NTFS `$MFT` deleted-entry recovery** (Windows raw-read tier) — **RECOMMENDED**
Adds a native `$MFT` parser reading the raw volume (`\\.\C:` sector access, **runtime-gated to
Windows/NTFS**, **elevation-gated**, footprint-disclosed) that surfaces deleted FILE records: filename,
MACB timestamps (`$STANDARD_INFORMATION` + `$FILE_NAME`), size, **resident `$DATA` content inline**, and
the **non-resident data-run cluster list** (content recoverable when clusters aren't yet overwritten).
Raw read is *required* here anyway (`$MFT` is OS-locked) and conveniently satisfies the no-atime rule.
This is the KAPE + MFTECmd triage tier. Returns an empty set cleanly on non-Windows / non-NTFS.
- ➕ Real deleted-file recovery for the highest-value OS; matches OUTRIDER/KAPE triage scope; no external
  binary; the raw-read + elevation cost is disclosed, not hidden.
- ➖ Substantial bounded new code (FILE record + attribute + data-run + fixup-array parsing); Windows/NTFS
  only in v1 (ext4/APFS undelete is a later add); needs admin/root.

### Option C — Option B **+ signature carving of unallocated space** (Lab-mode deep tier)
Adds a carving engine over raw unallocated clusters (header/footer signatures — JPEG `FFD8…FFD9`, PNG,
PDF, ZIP/DOCX, …), **`--lab`-gated**, bounded, and disclosed-slow. The FTK/PhotoRec tier.
- ➕ Recovers files with no surviving metadata (emptied bin, formatted, overwritten MFT).
- ➖ Unbounded full-disk scan (fights the "500 GB in minutes" pillar), high false-positive, no filenames,
  needs its own bounded-scan discipline. **Fundamentally a different module** — belongs in its own §0.1
  gateway + Lab gating, not smuggled in here.

## 5. Recommendation

**Adopt Option B.** Ship the cross-platform Recycle Bin / Trash parser **and** the Windows `$MFT`
deleted-entry recovery tier — the exact scope OUTRIDER and KAPE treat as triage-appropriate — while
**explicitly deferring carving (Option C) to its own future Gateway #12**, Lab-mode-gated. This gives
investigators the high-value quick wins (what was trashed cross-platform; what was deleted-but-not-yet-
overwritten on NTFS, with recoverable resident content) without the slow, metadata-free, false-positive-
heavy full-disk carve that would violate the fast-live-triage pillar and deserves a separate risk review.

**Suggested split:** cross-platform Trash parser = a Live-Triage collector; `$MFT` recovery = an
elevation-gated, Windows-runtime-gated, footprint-disclosed collector that also lays the raw-NTFS-read
groundwork the rest of the unbuilt Windows filesystem suite (`$UsnJrnl`, registry hives, `$LogFile`) will
reuse.

---

> Please review this structural gap analysis and blueprint comparison. Once you approve or modify these requirements, I will provide the step-by-step C# architecture plan and execution blocks to build this module from scratch.
