# Windows noise analysis — W1 baseline, real x64 laptop

**Source:** `vm-results/windows/verify/w1-baseline-real/` — `LAPTOP-VBA4PEFR`, Windows 11 x64 build
26200, elevated sweep, 2026-09-13. **137,970 facts.** Reasoned by Fable over the real file; **every
number below was then independently recomputed against `facts.json` by the main session** before any
code was written (the programme's standing rule: do not accept a subagent's numbers).

`File Activity Timeline` 94,421 (68.4%) + `NTFS $UsnJrnl` 30,256 (21.9%) = **90.3% of the exhibit.**

## 0. What already runs — calibrate expectations against this

| Artifact | Suppressed at collection | Reported | Classify-dropped | In `facts.json` |
|---|---:|---:|---:|---:|
| File Activity Timeline | 596,009 | 151,866 | 57,445 | **94,421** |
| NTFS $UsnJrnl | 121,997 | 31,016 | 760 | **30,256** |

`$UsnJrnl` also already merges 79,606 reason-mask records into 33,840 one-row-per-operation facts and
collapses 2,871 non-delete folder-churn ops into 47 burst rows. **Everything below is what survives
two rounds of filtering.**

## 1. The §1a picture, quantified

**File Activity Timeline.** Unambiguous machinery — Program Files + Program Files (x86) + ProgramData
30,160, `.vscode\extensions` 11,963, AppData 36,011, OEM/Windows/Recovery 3,797 — is **81,931 of
94,421 (86.8%)**, before Downloads is even considered. Downloads' own 10,212 rows are 98.3% the
product of **five** bulk-unpack acts (two archive extractions, three driver-installer trees), not
10,212 acts. The population a person plausibly created or saved object-by-object is ~2,000–2,500 rows,
about **2.5%** of the artifact.

**NTFS $UsnJrnl.** 26,778 of 30,256 (88.5%) carry no resolved path. Of the 3,478 that do, **zero**
resolve to Desktop/Documents/Downloads/Pictures/OneDrive; 1,521 of the 1,613 `Users` rows are one
Firefox profile's IndexedDB and `cache2` blobs.

## 2. Shipped rules — measured SEQUENTIALLY, in the order applied

Overlap is real: a rule's standalone count is not its marginal count. These are marginal.

### File Activity Timeline — 94,421 → 51,725 (45.2% removed)

| Rule | Signal — and what it describes | Drops | FP: user content | FP: browser evidence |
|---|---|---:|---:|---:|
| **W-SIDECAR** | filename ends `-wal`/`-shm`/`-journal` — SQLite's own naming for a write-staging file. Describes what the OBJECT **is**. CLAUDE.md §1a names this class verbatim: *"atomic-write staging, lock files, WAL/SHM/journal sidecars — the write, not the document."* | 579 | **0** | 0 real |
| **W-VSCODE** | path under `\.vscode\extensions\<publisher>.<id>-<semver>\` — the VS Code marketplace's own directory naming convention, maintained by the installer, not by us. Describes the OBJECT's provenance. | 11,963 | **0** | 0 real |
| **W-VENDORROOT** | path root is `Program Files`, `Program Files (x86)` or `ProgramData` — Windows' own reserved vendor-payload roots. Describes WHERE THE OBJECT LIVES by OS convention, not a name denylist. | 30,154 | **0** | 0 real |

Surviving roots: Users 47,872 · OEM 2,537 · Windows 876 · Recovery 384 · $Recycle.Bin 27.
**12,357 user-content rows survive** (Desktop/Documents/Downloads/Pictures/OneDrive).

### NTFS $UsnJrnl — 30,256 → 16,109 (46.8% removed)

| Rule | Signal | Drops | FP: user content |
|---|---|---:|---:|
| **W-SIDECAR** | as above | 517 | **0** |
| **W-PATHLESS-ATTR** | no resolved path **AND** `change_types` records no create/delete/rename/overwrite/truncate/security/stream/encryption op — i.e. pure attribute, hard-link, EA or index churn. Describes the OPERATION the record itself declares. | 7,252 | **0** |
| **W-NCI** | `FILE_ATTRIBUTE_NOT_CONTENT_INDEXED` in the object's own `$STANDARD_INFORMATION`, inherited from its folder's "don't index" setting. An OBJECT property. | 6,378 | **0** |

**8,117 `FileDelete` rows survive.** That is deliberate — see §3.

**Combined: the two artifacts go 124,677 → 67,834, a 45.6% cut of 90% of the exhibit.**

## 3. What was deliberately NOT dropped, and why

**19,526 pathless `$UsnJrnl` rows that record a destructive or creative operation are KEPT** —
`FileDelete` 7,559, `FileCreate` 2,465, `DataOverwrite/RenameOldName` 4,676 and so on.

The operator's instruction was to hard-exclude *"raw, pathless **attribute** changes"*, and that
wording is exactly right: a pathless row is pathless **because the file's MFT record is gone**. On an
anti-forensics case that is not a defect in the row, it is the point of the artifact — the `$UsnJrnl`
is the only place a deletion survives after the record it described was reused. Dropping every
pathless row would delete the single highest-value thing this artifact contributes, and it would do
so most completely on exactly the machines where it matters most.

So the split is on **what operation the record declares**, which the record carries for itself:

- pure attribute / hard-link / EA / index churn → **7,252 dropped** (`HardLinkChange,Close` 5,913;
  `IndexableChange,BasicInfoChange,Close` 1,172; `BasicInfoChange,Close` 141; `EaChange,Close` 26)
- anything that created, deleted, renamed, overwrote, truncated or re-secured an object → **kept**

**Deletion bursts (44.5% of `$UsnJrnl` clustering into 149 one-second windows) are NOT dropped.** The
collector's own footprint explicitly declines to collapse deletions, because *a mass deletion is
exactly the act this module exists to show*. If this is revisited it must be §2c AGGREGATION — one
row per burst carrying the count and every member file name — never removal.

## 4. Assessed and NOT built this round — owner SID from `$Secure`/`$SDS`

The programme was banking on this as the Windows analogue of the macOS ownership win. **It could not
be measured**: neither top artifact emits an owner field today (confirmed by full field enumeration),
so there is no data to test it against without writing the collector first.

Two reasons for caution before anyone spends that effort:

1. This host has **one human account**, who plausibly installed everything on it herself. Unlike
   macOS — where `_kMDItemOwnerUserID < 500` separates Apple's files from the user's — a single-admin
   Windows laptop may show her SID, or `BUILTIN\Administrators`, or `SYSTEM` on vendor payload
   depending purely on whether UAC token-splitting was active at each install.
2. **W-VENDORROOT already removes the 30,154-row block** that owner-SID was expected to reach.

**Cheap next step before committing engineering time:** `Get-Acl` on 5–10 known Program Files vendor
files and on 5–10 of her own documents, and compare owners. Five minutes; it settles whether the
signal separates anything on this class of host.

## 5. Declined

- **A hand-built extension denylist for SDK/dev-tool payload** (`.h/.lib/.cpp/.idl/.cmake/.rst/…`),
  which would have measured 25,701 rows. Rejected: it is a denylist, which the method forbids — and
  **W-VENDORROOT subsumes it entirely**, since every one of those rows sits under a vendor root.
  This is the round's clearest illustration of the method paying off: the native signal reached more
  rows than the denylist would have, and needs no maintenance.
- **A "Timestomp Flag"** on SI-created-before-FN-created. Measures 13,404 rows (14.2%), but the top
  hits are OEM factory-image copies and ordinary browser download-then-rename. It would manufacture
  more false positives than every rule here removes real noise.

## 6. §2c and §4 findings

- **§2c:** File Activity Timeline is a per-object `$MFT` snapshot, not an event stream — §2c does not
  apply by construction. `$UsnJrnl` already aggregates correctly and discloses it. No further work.
- **§4:** no column in either schema is empty or constant for ~99% of rows; both are already lean.
  `fn_*`/`si_*` read as cryptic but are **not** redundant — FN-vs-SI divergence is the primary
  timestamp-tampering surface. Relabel for the report, never prune. `record_number` /
  `mft_entry_number` look like internal handles but are the cross-artifact correlation key — keep,
  relabel to "MFT Record #".
