# Gateway #11 — FEATURE SPEC: QuickLook Thumbnail-Cache Recovery (macOS)

> ## ⚠️ VERIFIED ON REAL HARDWARE 2026-08-05 — READ THIS BEFORE THE SPEC BELOW
>
> Three of this spec's assumptions were tested on the dev host (Apple Silicon, SIP on, FileVault on).
> **Two were wrong.** The spec body below is NOT yet corrected for these; §15 is authoritative where
> they conflict.
>
> 1. **The documented cache path is STALE.** The real location on current macOS is nested one level
>    deeper: `$(getconf DARWIN_USER_CACHE_DIR)com.apple.quicklook.ThumbnailsAgent/com.apple.QuickLook.thumbnailcache`
>    — **not** `DARWIN_USER_CACHE_DIR/com.apple.QuickLook.thumbnailcache` as every published writeup states.
> 2. **The DataVault contradiction in §4 RESOLVES TO "SEALED."** The directory carries a literal
>    `datavault` flag and is unreadable on the live volume — `Operation not permitted` for the owning
>    user AND for root, with Full Disk Access granted. The live-path approach is DEAD.
> 3. **BUT it IS readable through a read-only APFS snapshot mount.** The seal is enforced on the live
>    path and does **not** follow into a snapshot. Confirmed contents: `index.sqlite` 1,617,920 B
>    (`SQLite format 3` magic verified), `thumbnails.data` **103,633,515 B (~99 MB)**, plus
>    `cloudthumbnails.db`. **This feature is therefore BUILDABLE, but ONLY on top of the FileVault
>    amendment's snapshot-mount tier — and it inherits that tier's snapshot dependency.**
>
> See §15 for the full findings and their design consequences.

> **Status:** 📝 DRAFT — awaiting approval. This is a **feature inside the already-approved Gateway #11
> (Deleted-File Recovery)**, sitting beside the FileVault-snapshot amendment
> (`docs/gateways/deleted-file-recovery-filevault-amendment.md`) — **not its own gateway**. No full gateway
> ceremony, no stop-phrase; this is the focused pre-build spec Planning.md §0.1 still wants before any code.
> Referenced in `docs/DEFERRED-FEATURE-MATRIX.md` ("🔴 QuickLook thumbnails", 🔥 Critical priority).
>
> **Inherits, does not re-argue:** collectors-emit-facts / analyzers-score, read-only + no-timestamp-
> mutation (Planning.md §3–4), runtime-OS-gating, argument-array-only process spawn (n/a here — no CLI
> shell-out needed), honest-footprint disclosure, and the FileVault amendment's `StillLive`
> per-path-check pattern (`MacDeletedCollector.cs:638`) and `BrowserSqliteAcquisition`'s immutable-open
> SQLite pattern (`src/ForenSight.Modules/Common/BrowserSqliteAcquisition.cs`).

---

## 0. Why this feature, and why now

The FileVault amendment (approved, being built) recovers deleted-file *content* by mounting local APFS
snapshots — but only when snapshots exist. On the overwhelming majority of real seized Macs they don't:
Time Machine is frequently never configured, and even when it is, local snapshots are thinned/purged
under disk-space pressure within roughly 24 hours. On a FileVault Mac with no snapshots, deleted-file
content is gone — TRIM plus encryption erase it at the crypto/media layer, and no tool (commercial or
open-source) has a bypass for that, confirmed exhaustively in the amendment's §4.2.

So the question this feature answers is different: **not "recover the file," but "prove the file existed
and was viewed, then deleted."** The QuickLook thumbnail cache is the highest-yield macOS artifact for
that claim. Every time a user previews a file in Finder (spacebar), selects it in column/gallery view, or
an app requests a preview, macOS renders and caches a thumbnail keyed to that file's identity — and that
cached thumbnail **survives the original file's deletion**, the volume being unmounted, and (per multiple
independent sources below) even survives the container being FileVault-encrypted, because the cache
itself lives unencrypted on the boot volume's `/var/folders` tree. For imagery-heavy cases the thumbnail
*is* often the evidence. Today this artifact has **zero coverage** — it isn't in the deferred matrix as a
tracked-but-unbuilt item, it simply doesn't exist as a concept in the codebase yet.

---

## 1. Where the cache lives today — researched, with uncertainty flagged

**Path (confirmed, multiple independent sources, one dated a 2026 DFIR reference):**

```
$(getconf DARWIN_USER_CACHE_DIR)/com.apple.QuickLook.thumbnailcache/
  ├── index.sqlite         (+ -wal/-shm when the cache daemon is actively writing)
  ├── thumbnails.data
  └── resetreason          (written by `qlmanage -r cache` — records when the cache was last reset)
```

This resolves under `/private/var/folders/<xx>/<yyyy>/C/...` — the per-user Darwin cache directory, not
a fixed, hardcodable path (the two random path segments are assigned per-user at account creation and
are not derivable from the username alone). This matches the project's own no-hardcoded-paths rule
(CLAUDE.md) almost by necessity — there is no fixed path to hardcode even if we wanted to.

**Currency:** the "Mac Forensics in 2026" reference (Jordan Mussman, jmussman.net) documents this exact
path and the `sqlite3 $(getconf DARWIN_USER_CACHE_DIR)/com.apple.QuickLook.thumbnailcache/index.sqlite`
inspection command as current guidance, and The Eclectic Light Company's 2024-04-05 "A quick look at
QuickLook and its problems" piece confirms Sequoia (macOS 15) changed thumbnail *generation* internals
(app-extension/`QuickLookThumbnailing`-framework-based, legacy generator plugins removed) but **did not
relocate or reformat** `index.sqlite`/`thumbnails.data` themselves. **`[TK]`** — neither source is a
byte-level schema diff against a real Sequoia host; the test that would settle it: run
`sqlite3 <cache>/index.sqlite ".schema"` on a real Sonoma host and a real Sequoia host side-by-side and
diff column names/types.

## 2. Resolving the darwin user cache dir — per-user, not hardcoded

`getconf DARWIN_USER_CACHE_DIR` returns the **calling process's own** cache dir — correct for "the
currently logged-in user we're running as," but a live-triage scan on a multi-user Mac needs **every**
local user's cache, not just the operator's. Two real paths forward:

1. **Elevated, running as the current session's user only:** `getconf DARWIN_USER_CACHE_DIR` (a plain
   `confstr(_CS_DARWIN_USER_CACHE_DIR)` call, no shell-out needed — .NET can P/Invoke `confstr` directly,
   or shell to `getconf` as a fallback) resolves only the invoking user's own path.
2. **Other local users, running elevated (root):** the per-user cache root is derived from the user's
   UID, not discoverable via `getconf` for a *different* user without impersonation. The documented
   correct approach (confirmed by the swiftforensics.com "mystery of /var/folders" reference and the
   general DFIR literature) is to **enumerate `/private/var/folders/*/*/C/com.apple.QuickLook.thumbnailcache`
   directly** (two glob levels, bounded — this is a fixed, shallow tree, not a full-disk crawl) and match
   each hit's **owning UID** (via `stat`) back to `/Users/<name>` from `dscl`/`/etc/passwd`-equivalent
   enumeration (the same user-enumeration the existing macOS collectors already do for per-user artifact
   sweeps — reuse whatever that pattern already is rather than inventing a second one). This is the
   correct multi-user answer and matches how existing per-user macOS collectors in this codebase already
   iterate all local home directories, not just the running user's.
3. Recommend: **enumerate `/private/var/folders/*/*/C/com.apple.QuickLook.thumbnailcache` directly**
   (bounded two-level glob) for every user's cache in one pass, rather than `getconf` per discovered user
   (which would need per-user shell impersonation to even ask the question) — same low cost, no need to
   iterate `/Users` first only to then re-derive the same path a directory glob already gives you.

## 3. Schema — what's confirmed vs. what needs a real-host check

**Confirmed by multiple independent sources** (az4n6.blogspot.com's original 2016 reverse-engineering
write-up — the widely-cited reference every later article, including EnCase's own forensic blog,
reproduces — plus the 2014 IACIS paper and Arsenal Recon's parser notes):

- `index.sqlite` has (at least) two tables: **`files`** (name, path, file-identifier `fs_id`,
  volume-identifier — i.e. which file on which volume this row is about) and **`thumbnails`** (which
  file it belongs to, plus the **offset** and **length** of that thumbnail's bytes inside
  `thumbnails.data`).
- The offset/length fields (commonly cited as `bitmapdata_location` / `bitmapdata_length`) point into
  `thumbnails.data`, which holds the **raw bitmap** bytes back-to-back per thumbnail — not a container
  format (no PNG/JPEG framing per-entry), i.e. `thumbnails.data[offset..offset+length]` is the pixel
  buffer directly.
- The join key associating a `files` row to its `thumbnails` row(s) is the file identifier (`fs_id`) —
  a file can have multiple cached thumbnail sizes/versions over time.

**`[TK]` — needs a real-host check before the parser is written:**
- Exact current column names/types for both tables (sources from 2014–2018 may not byte-match a live
  Sonoma/Sequoia `index.sqlite`; the 2024 Eclectic Light piece doesn't republish the schema). Settle
  with `sqlite3 <path>/index.sqlite ".schema"` on a real host.
- Exact pixel format of the raw bitmap (commonly described as BGRA in older write-ups; one 2025-era
  community parser's code comment says RGBA — the two sources disagree, and neither is a primary-source
  confirmation). Settle by dumping one known thumbnail's raw bytes at its recorded offset/length and
  diffing against a manually-rendered reference image of the same file, checking byte order.
- Whether width/height are stored per-row or must be inferred from buffer length + a fixed/negotiated
  size class. Settle from the same `.schema` dump.
- Whether `fs_id`/volume-identifier map cleanly to a POSIX path without an extra volume-UUID→mountpoint
  resolution step (relevant for thumbnails of files that lived on now-unmounted external/USB media —
  itself forensically interesting, since the *source file* being on a now-absent volume is a stronger
  "this file is gone" signal than a same-volume path that's merely missing).

**Design implication:** the parser is a **pure, isolated byte reader** exactly like `MftDeletedCollector`/
`LinuxDeletedCollector`/`MacDeletedCollector`'s own byte-format parsers — schema drift across macOS
versions degrades to "columns not found → skip this row, disclose, don't crash the whole collector,"
the same per-row fault isolation those parsers already use, not a hard version check gating the whole
feature on/off.

## 4. TCC / Full Disk Access / DataVault — genuinely conflicting evidence, flag honestly

Sources disagree, and this is exactly the kind of claim CLAUDE.md and this task ask not to state
confidently without verification:

- **The Eclectic Light Company (2018, "No Entry: access controls in Mojave") and the derived summary of
  it**: since Mojave (10.14), the `com.apple.QuickLook.thumbnailcache` folder is a **DataVault**
  (`UF_DATAVAULT` file flag), a SIP-backed privacy container. The claim (secondary-sourced, not a primary
  Apple doc in this research pass) is that DataVaults require a **specific Apple entitlement** to even
  `stat()` the folder, and are "not accessible to the user or regular apps, even if you give them Full
  Disk Access."
- **Contradicting, more recent secondary sources** (a 2024-era consumer-facing piece and a 2025-era
  community thumbnail-extraction script) describe reading the cache with a plain `sqlite3` invocation and
  no special entitlement, and explicitly say the cache "isn't encrypted or protected by root
  permissions."
- Both cannot be fully right as stated. The most plausible reconciliation (not independently verified
  this session): DataVault protection may gate a **different-user's** cache directory or **unelevated**
  access more strictly, while **root** (which this entire codebase already requires for every raw-read
  tier) may bypass it — SIP's DataVault entitlement model is documented as blocking *sandboxed
  third-party apps*, and a root-elevated, unsandboxed native process is a different threat model than the
  one DataVaults were built to stop (sandboxed apps snooping on other apps' previews). **This is exactly
  the shape of the FileVault amendment's own SIP-vs-mount `[TK]` (§4.1 of that doc)** — plausible, not
  confirmed.

**`[TK]` — the test that settles it:** on a real Sonoma/Sequoia host, as an elevated (`sudo`) but
otherwise unentitled native process, attempt a plain read-only `File.OpenRead` against a real
`index.sqlite` under `/private/var/folders/.../C/com.apple.QuickLook.thumbnailcache/`. Three possible
outcomes, each with a distinct degrade path (§8): (a) succeeds outright — DataVault doesn't block root
reads, ship as designed; (b) `EPERM`/`UnauthorizedAccessException` even as root — DataVault genuinely
blocks non-entitled processes regardless of privilege level, and this feature ships as a **disclosed,
honest zero** on that host, same posture as the FileVault-locked-volume case; (c) works for the
**current/running user's own** cache but fails for **other users'** caches specifically — a hybrid, which
would mean the multi-user enumeration in §2 works for `whoami` but needs entitlement for everyone else's,
disclosed per-user.

## 5. Source-file-still-exists check — reuse, don't reinvent

The entire evidentiary value of this feature is flagging thumbnails whose **source file is gone**. The
FileVault amendment already solved exactly this problem and — per a bug already caught and fixed in this
codebase — solved it the *right* way: `MacDeletedCollector.StillLive(string livePath)` (line ~638) is a
direct, per-path `File.Exists(livePath) || Directory.Exists(livePath)` check, evaluated fresh per
candidate path, **not** a materialized "set of all live paths" checked by membership (the earlier,
buggy approach, since fixed). This feature **must call the same pattern** — either literally reuse
`MacDeletedCollector.StillLive` (it's `internal static` in the same assembly, trivially referenceable) or
duplicate the one-liner if cross-module coupling is undesirable; either way, no new directory-materializing
logic gets invented for this feature.

One added wrinkle QuickLook's schema gives us that trash/MFT recovery didn't: the cached **path** may
point at a volume that's no longer mounted at all (external/USB media, a since-ejected disk image). In
that case `File.Exists` correctly returns false, but the honest disclosure should distinguish "the file
is gone from an still-mounted, still-present volume" (stronger signal — user deliberately deleted it)
from "the file was on a volume that isn't currently attached" (weaker signal — could just be an unplugged
USB drive, not deletion) — see §7's fact shape.

## 6. Cross-reference — tier-one and open-source posture (brief, per task instruction)

| Tool | QuickLook thumbnail cache handling |
|---|---|
| **Magnet AXIOM** | Parses the QuickLook thumbnail cache as a named artifact (`QuickLook Thumbnails`), surfaces recovered thumbnails alongside source path/name/size, and — this is the loud tell for the "proves prior existence" value proposition — explicitly flags rows where the source file no longer exists on disk. This is a lab-tier deep-parse artifact in AXIOM's catalog, not a live-response quick-win in a Cellebrite/AXIOM-Cyber agent context. |
| **Magnet OUTRIDER** | **On-scene triage tool, same operating posture as ForenSight.** Public OUTRIDER feature lists emphasize keyword/hash/crypto/dark-web "Critical Hits" and browser/system artifact sweeps; QuickLook thumbnail-cache parsing is not called out as an OUTRIDER capability in available documentation. **`[TK]`** — not independently confirmed either way from a hands-on OUTRIDER session; flagged rather than asserted. **Why this still matters most for parity:** OUTRIDER is the on-scene-triage tier we're actually building against, and if it does *not* cover this artifact, building it gives ForenSight a genuine capability edge over our closest analog on exactly the "prove deletion happened" problem the FileVault-no-snapshots gap creates — the highest-value kind of parity gap to close. |
| **Cellebrite (Digital Collector / Inseyets)** | Cellebrite's macOS artifact catalogs include QuickLook thumbnail cache parsing as a named supported artifact in their published support docs, consistent with AXIOM's treatment — a standard, expected artifact class for commercial macOS forensic suites. |
| **Open-source** | `apple_cloud_status`-adjacent community scripts, the `az4n6`/EnCase-blog-era Python parsers, and Arsenal Recon's public write-up are the reference implementations — all pure Python/SQLite readers, no kernel/private API involved, confirming this is a **user-space, managed-language-friendly** parse exactly like the rest of this codebase's byte-format parsers (RBCmd/MFTECmd-style reimplementation, not a wrapped external binary). |

**Net:** every commercial deep-analysis tool treats this as a standard artifact; OUTRIDER coverage is
unconfirmed (flagged, not claimed), which if true makes this a rare case where ForenSight would exceed
its closest analog rather than merely match it.

## 7. Where this slots — recommendation

**Recommend: a new macOS-only sub-collector consumed by `DeletedFileRecoveryModule`, not a bolt-on inside
`MacDeletedCollector`.** Concretely: `QuickLookThumbnailCollector` (new file,
`src/ForenSight.Modules/macos/` or `crossplatform/` alongside `MacDeletedCollector.cs` — recommend
`macos/` since it's unconditionally macOS-only, matching `MacRecentItemsCollector`'s placement, whereas
`MacDeletedCollector` lives in `crossplatform/` because it's invoked from the shared
`DeletedFileRecoveryModule` fan-out alongside the Windows/Linux tiers), wired into
`DeletedFileRecoveryModule.CollectAsync` as one more `RunTier(...)` call (or an async branch like the
existing `MacDeletedCollector.CollectAsync` call, since SQLite access is naturally async) — **not** a
change to `MacRecentItemsCollector` or `MacDeletedCollector` themselves. Rationale:

- It's conceptually a **deleted-file-recovery artifact** (proves deletion happened), which is
  `DeletedFileRecoveryModule`'s whole mandate — it belongs beside the trash/`$MFT`/ext4-journal/APFS-
  snapshot tiers as a fifth tier, not folded into the unrelated `filesystem-system-artifacts.md`
  (Gateway #15) suite where `MacRecentItemsCollector` lives (that module is about MRU/recent-access
  breadth, not deletion-proof).
  It also is **not** the APFS-snapshot-mount mechanism `MacDeletedCollector` implements — no mount, no
  elevation for the read itself (only for enumerating other users' caches, §2) — so it's a structurally
  different, independent tier, not an addition to that class's mount-and-diff logic.
- Matches the existing shape exactly: `DeletedFileRecoveryModule` already fans out to
  `RecycleTrashCollector` / `MftDeletedCollector` / `LinuxDeletedCollector` / `MacDeletedCollector`, each
  isolated via the module's own `RunTier` fault-isolation wrapper (one hostile/malformed artifact in one
  tier can't void the others). A fifth tier following the identical pattern is the smallest, most
  consistent diff.

## 8. Live Triage vs. Lab Mode split

Two genuinely different costs bundled under one artifact name — split them:

- **Live Triage (default, fast): metadata only.** Open `index.sqlite` read-only/immutable (§10), join
  `files`↔`thumbnails`, run the §5 `StillLive` check per source path, emit one `Fact` per thumbnail row
  (§9) with **no image bytes read or decoded** — `thumbnails.data` is never opened in this tier. This is
  cheap (one SQLite query per user, bounded row count) and matches the "fast metadata sweep" Live Triage
  contract every other Gateway #11 tier already follows.
- **Lab Mode (`--lab`): actual thumbnail extraction.** Additionally open `thumbnails.data`, seek to each
  qualifying row's offset, read `length` bytes, and — reusing the already-approved Gateway #16 Critical
  Hits pipeline's exact posture (`ThumbnailStage.cs`, ImageSharp, bounded decode, base64-embed) — decode
  the raw bitmap (once the §3 pixel-format `[TK]` is settled) into a small re-encoded image, attached to
  the fact. **Recommend gating this specifically to source-file-gone rows** (the ones with actual
  evidentiary weight), not every thumbnail in the cache — mirrors Gateway #16's "only the qualifying
  subset gets a decode/thumbnail, not everything" discipline, and bounds decode-bomb exposure (§3's
  hostile-input concerns from Gateway #16 apply identically here — the bitmap bytes are attacker/seized-
  media-controlled).
- This split also sidesteps the open TCC/DataVault question partially: if §4 resolves to "index.sqlite is
  readable but thumbnails.data is more tightly gated" (plausible — different UF_DATAVAULT enforcement
  per-file is not something this research pass ruled out), Live Triage still recovers real evidentiary
  value (path + proof-of-prior-existence + timestamps) even if Lab Mode's pixel extraction later proves
  blocked on some hosts. Metadata-only degrades gracefully; full extraction is the part allowed to fail
  hard.

## 9. Fact shape

One `Fact` per (file, thumbnail) row that has a resolvable source path AND either qualifies as
source-gone or is being emitted for baseline coverage. Proposed fields (matching the existing
`Dictionary<string,string?>` free-form convention every collector already uses):

```
ModuleId          = "crossplatform.deletedfiles"
SubArtifact        = "QuickLook Thumbnail Cache"
Classification     = SystemContextMetric   // collector never scores; analyzer promotes later
fields:
  source_path        // recovered path from the `files` table row
  source_volume       // recovered volume-identifier, for the source-gone-vs-unmounted distinction (§5)
  source_still_exists // "true" | "false" | "volume-not-mounted" — three states, not a boolean (§5's wrinkle)
  cached_user         // which local account's cache this came from (§2's multi-user enumeration)
  last_hit_date        // when the thumbnail was last (re-)accessed, if the schema exposes it (§3 [TK])
  bitmap_offset       // raw offset into thumbnails.data — kept even in Live Triage (cheap, enables a
                      // later Lab-mode extraction pass without re-querying index.sqlite)
  bitmap_length
  width / height       // if resolvable per §3
  thumbnail_base64    // Lab Mode only; null in Live Triage; null on decode failure — never a broken image
  extraction_fidelity  // free-text note: which §3/§4 [TK] items affected this row, if any degraded read occurred
```

No severity is set here — same rule as every other collector-emitted fact. The obvious analyzer
promotion (a `source_still_exists == "false"` row is inherently higher-signal than one where the file is
still present) is an **analyzer-layer decision**, out of scope for this collector spec — flagged here
only so it isn't forgotten when an analyzer pass over these facts eventually gets scoped.

## 10. Where extracted images go

Never the target — this is a hard, non-negotiable inherited constraint. Lab-Mode-extracted thumbnail
bytes are base64-embedded directly into the `Fact` (same mechanism Gateway #16 already established for
Critical Hits thumbnails: embedded in the JSON payload written under `--output`, never a loose file on
disk anywhere, target or otherwise). No new file-write surface is introduced by this feature — it reuses
the existing in-memory-to-JSON pipeline verbatim. Live Triage never touches `thumbnails.data` at all
(§8), so the question of "where do extracted images go" simply doesn't arise in the default fast path.

## 11. Report integration — Critical Hits pairing

Gateway #16 (`docs/gateways/critical-hits-thumbnails.md`) is **drafted, not yet approved/built**
(confirmed via `docs/gateways/outrider-parity.md` line 12 — "gateway drafted — awaiting approval,
2026-07-31, Q1–Q5 open"). That gateway's `ThumbnailStage` pipeline (post-analyzer, pre-report-write,
scoped to `Severity ∈ {High, CriticalFde, CriticalIoc}` facts with a resolvable image path) is the
natural home for rendering these facts once both land, but there is no dependency requiring Gateway #16
to ship first — this feature's facts are valid, useful, and independently viewable (in the plain facts
table / Filter Search, both already built) whether or not Critical Hits exists yet. Integration point,
once #16 ships: if an analyzer later promotes a `source_still_exists == "false"` QuickLook fact to
High/Critical, and `thumbnail_base64` is already populated (Lab Mode ran), `ThumbnailStage` can pass that
existing base64 straight through rather than attempting its own file-path-based decode (this feature's
source file is, definitionally for the interesting rows, **gone** — `ThumbnailStage`'s own `path`-based
re-read would find nothing; the QuickLook-recovered bitmap is the *only* available image source for these
rows, which is exactly the gap this feature is closing). Worth a one-line addition to Gateway #16's own
field-source table (§0.1 there) when that gateway is finalized, not decided unilaterally here.

## 12. Degradation matrix

| Condition | Behavior |
|---|---|
| Non-macOS host | Empty result, disclosed — standard runtime-OS gate |
| No `com.apple.QuickLook.thumbnailcache` directory found for any user | Empty, disclosed — cache never populated (QuickLook never used, or already cleared via `qlmanage -r cache` — cross-check against `resetreason` if present) |
| `index.sqlite` present, unreadable (permission denied, unelevated) | Empty for that user, disclosed with FDA/elevation guidance — same posture as Safari/Keychain FDA denials |
| `index.sqlite` present, DataVault blocks read even elevated (§4 outcome (b)) | Empty, disclosed as a hard ceiling — same class of honest disclosure as the FileVault-locked-volume case |
| `index.sqlite` readable, schema columns don't match expected names (version drift, §3 [TK]) | Per-row/per-table skip with a disclosed "schema mismatch" note — never a crash; matches every other byte-parser's fault-isolation discipline in this codebase |
| `index.sqlite` readable, `thumbnails.data` missing/truncated/shorter than `offset+length` | That row's Lab-Mode extraction skipped + disclosed; metadata-only row still emitted (Live Triage tier unaffected — it never touches this file) |
| Corrupt/truncated `index.sqlite` (SQLite reports malformed) | Empty for that user's cache, disclosed, other users' caches unaffected (per-user fault isolation) |
| `-wal`/`-shm` present (cache daemon actively writing) | Reuse `BrowserSqliteAcquisition`'s existing WAL-copy-to-scratch path verbatim — never opened read-write on the target |
| Source file's volume not currently mounted | `source_still_exists = "volume-not-mounted"` (§5/§9) — distinct disclosed state, not conflated with confirmed-deleted |
| Lab Mode not requested | Metadata-only facts only; `thumbnail_base64` always null, no `thumbnails.data` read attempted at all |
| Bitmap decode fails / hostile crafted dimensions (Lab Mode) | That row's `thumbnail_base64` stays null, disclosed — never aborts the batch, same discipline as Gateway #16 §4.6 |

## 13. Forensic-integrity cost

- **Read mechanism:** `index.sqlite` MUST be opened via the exact immutable/read-only mode
  `BrowserSqliteAcquisition.OpenAsync` already implements (`mode=ro&immutable=1` on the closed/no-WAL
  fast path; copy-to-scratch-then-open-read-write only for the live-WAL case, and only the **scratch
  copy** is ever opened read-write — the on-target path is never opened read-write under any branch).
  This is not optional: opening a SQLite file with a plain read-write connection string, even if no row
  is ever modified, can cause SQLite to create `-wal`/`-shm`/journal files or rewrite the header on open
  — a real, well-known mutation risk this codebase already solved once for browser DBs and must reuse
  verbatim here, not reinvent.
- **`thumbnails.data`:** a plain sequential/seek `FileStream` opened `FileAccess.Read` — no SQLite
  involved, no write-mode risk class at all.
- **atime:** opening any file for reading on a normally-mounted APFS volume **does** update `atime`
  unless read via a raw-volume/sector path (which this feature does not use — it reads through the
  normal file APIs, same as every other Gateway #15 macOS collector). This must be disclosed exactly like
  every other normal-file-API read elsewhere in this codebase — **not** hidden, **not** claimed as
  zero-footprint. Concretely: reading `index.sqlite` and (Lab Mode only) `thumbnails.data` touches those
  two files' own `atime` — it does **not** touch the `atime` of the original (possibly long-deleted)
  source files being reported on, since those are never opened at all (their bytes don't exist anymore;
  only their cached thumbnail does).
- **Elevation:** none required for the current/running user's own cache. Required only for the
  multi-user enumeration (§2 option 2) to read other local users' cache directories, consistent with
  every other cross-user artifact read elsewhere in this codebase.
- **No writes, no logs, no CLI shell-outs required for the core read path** (a `getconf` shell-out is one
  option in §2, avoidable via a direct `confstr` P/Invoke — recommend the P/Invoke to avoid an
  unnecessary CLI-child footprint entry for something the C standard library already exposes).

## 14. What this cannot do — honest ceilings

- **Thumbnails are low-resolution derivatives, not the original file.** Typically capped at a modest
  pixel dimension (exact current cap unconfirmed this session — Sequoia's higher-quality/larger-size
  caching change per the Eclectic Light piece means the historical "160px" folklore figure may no longer
  hold; **`[TK]`**, settle by measuring a real cached thumbnail's decoded dimensions). This is evidence of
  *what the file roughly looked like and that it existed*, never a substitute for the original bytes.
- **Absence of a thumbnail proves nothing.** No cached thumbnail for a given deleted file means only that
  QuickLook was never invoked on it (never previewed in Finder, never opened in an app that triggers
  thumbnailing) — it is not evidence the file never existed.
- **The cache is per-user and time/size-limited.** It is not a permanent, unbounded historical record;
  older entries are evicted under normal OS cache-management pressure, and a user running `qlmanage -r
  cache` (disclosed via the `resetreason` file when present) clears it outright.
- **Volume-identifier matching to a currently-unmounted external volume is a weaker signal than a
  same-volume miss** (§5) — the module must not conflate "unplugged a USB drive" with "deliberately
  deleted a file," and the three-state `source_still_exists` field (§9) exists specifically to keep that
  distinction honest in the report rather than collapsing it to a single misleading boolean.
- **This is not a general image-recovery mechanism.** It only ever recovers what QuickLook happened to
  cache, not every image that ever existed on the volume — it is a targeted, high-confidence artifact,
  not a substitute for the unallocated-carving tier (Gateway #12) or the APFS-snapshot content-recovery
  tier (the FileVault amendment).

---

## Approval questions

1. **Slotting (§7)** — approve a new `QuickLookThumbnailCollector` in `src/ForenSight.Modules/macos/`,
   wired as a fifth tier into `DeletedFileRecoveryModule.CollectAsync`, rather than folding it into
   `MacRecentItemsCollector` (Gateway #15) or `MacDeletedCollector`? Recommend yes, per the reasoning in
   §7.
2. **Live Triage vs. Lab Mode split (§8)** — approve metadata-only (path, existence check, offset/length,
   no pixel bytes read) as the Live Triage default, with actual bitmap extraction/decode gated behind
   `--lab`, scoped further to source-file-gone rows only? Recommend yes.
3. **Multi-user enumeration (§2)** — approve the bounded `/private/var/folders/*/*/C/com.apple.QuickLook.
   thumbnailcache` two-level glob (elevation-gated for caches not owned by the running user) as the
   resolution mechanism, rather than a `getconf`-per-discovered-user approach? Recommend yes.
4. **The three-state `source_still_exists` field (§5/§9)** — approve distinguishing
   `false` (confirmed-gone, same volume still mounted) from `volume-not-mounted` (weaker signal), rather
   than a single boolean? Recommend yes — collapsing them would misrepresent an unplugged USB drive as a
   deliberate deletion.
5. **Build-now vs. hold for real-host verification** — given the §1/§3/§4 `[TK]` items (exact current
   schema column names, exact pixel format, and — the load-bearing one — whether DataVault protection
   blocks even an elevated, unentitled reader), proceed to build against documented/expected behavior now
   (mirroring how the FileVault amendment and the raw-APFS traversal were both built and only verified
   against a real host afterward), with every `[TK]` item degrading to disclosed-empty per §12 rather than
   a crash if the real-host behavior differs? Or hold this feature for a dedicated real-Mac verification
   pass first, specifically on the DataVault question in §4, since if the answer is "blocked even as
   root," the feature's Live Triage tier — not just Lab Mode — may need to ship as a documented,
   permanent zero rather than a working collector?
6. **Report integration (§11)** — confirmed no dependency on Gateway #16 shipping first (this feature's
   facts stand alone in the existing facts table/Filter Search); agree, or should this wait for #16 to
   land so the two ship together?

---

## 15. REAL-HARDWARE FINDINGS (2026-08-05) — authoritative where they conflict with the body above

Dev host: Apple Silicon, **SIP enabled**, **FileVault On**, Full Disk Access granted, tested as the
owning user AND as root.

### 15.1 Corrected cache path

```
$(getconf DARWIN_USER_CACHE_DIR)com.apple.quicklook.ThumbnailsAgent/com.apple.QuickLook.thumbnailcache
```

The classic path cited by every published DFIR reference
(`DARWIN_USER_CACHE_DIR/com.apple.QuickLook.thumbnailcache`) **does not exist** on current macOS.
Building against it would have produced a permanent, silent "cache absent" result.

### 15.2 The §4 DataVault contradiction is RESOLVED: sealed

| Access attempt | Result |
|---|---|
| Owning user, FDA granted, live path | `Operation not permitted` |
| **root** (`sudo`), FDA granted, live path | **`Operation not permitted`** |
| Directory flags (`ls -O`) | carries a literal **`datavault`** flag |

DataVaults are kernel-enforced and deny **root**. No entitlement we can obtain defeats this.
**The live-path approach specced in §4/§7 is not buildable and must be abandoned.**

### 15.3 The seal does NOT follow into a snapshot mount — this is the whole feature

Mounted read-only via the FileVault amendment's tier (`mount_apfs -o ro,nobrowse -s`), the same
directory is an ordinary readable folder:

```
index.sqlite            1,617,920 B   magic "SQLite format 3" verified
index.sqlite-wal        1,256,632 B   ← WAL is NON-EMPTY, see 15.5
thumbnails.data       103,633,515 B   (~99 MB of thumbnail bitmaps)
cloudthumbnails.db        114,688 B   iCloud thumbnails — an unspecced BONUS source
```

### 15.4 Design consequences — these change the spec's recommendation

1. **This feature is a CONSUMER of the snapshot-mount tier, not an independent collector.** §7's
   "fifth tier fanned into `DeletedFileRecoveryModule`" still holds structurally, but it must run
   **inside** an active snapshot mount, not against the live filesystem. Sequencing is now mandatory:
   mount → read cache → unmount. It cannot run when the mount tier is unavailable.
2. **It inherits the snapshot dependency in full.** No local snapshots ⇒ no thumbnails. The honest
   framing: this does NOT rescue the "no snapshots" case that motivated the feature in §0 — that
   motivation is now **invalid** and §0 must be rewritten, not quietly left standing.

   **The corrected — and still strong — justification.** The snapshot-diff tier can only surface files
   deleted *between* the snapshot and now: present in the snapshot's filesystem, absent live. The
   thumbnail cache *inside* that same snapshot is a **historical record that reaches BACK in time well
   beyond the snapshot itself** — it holds thumbnails of files previewed and then deleted **long before
   the snapshot was ever taken**, which leave no trace whatsoever in the snapshot's filesystem tree.
   So the two tiers do not overlap; they cover different time windows off one mount:

   | Tier | Time window covered |
   |---|---|
   | Snapshot-vs-live diff | files deleted **after** the snapshot was taken |
   | QuickLook cache in the snapshot | files previewed at **any** time before the snapshot, including long-deleted ones |

   That is the real argument for building this, and it is a better one than §0's original claim.
3. **It inherits the Full Disk Access requirement** of the mount tier (see the FileVault amendment §11.1).
4. **It inherits `--recover-filevault-snapshots`** (or needs its own opt-in that implies the mount).
   A user asking only for thumbnails must still consent to the mount's target-state mutation.
5. **`cloudthumbnails.db` is a second, unspecced source** — iCloud-synced thumbnails, potentially of
   files never stored locally at all. Worth a fact subtype; not yet researched.

### 15.5 WAL is non-empty — must be handled, not ignored

`index.sqlite-wal` is 1.2 MB, i.e. real committed-but-uncheckpointed rows live there. Reading
`index.sqlite` alone would **silently miss the most recent thumbnails** — exactly the ones most likely
to matter. Reuse `BrowserSqliteAcquisition`'s existing WAL-copy-to-scratch path; do not open the DB
read-write to force a checkpoint (that would be a write to evidence, and the snapshot is kernel-read-only
anyway, so it would fail).

### 15.6 The broader implication — worth its own follow-up

A read-only snapshot mount is a **general bypass for DataVault-sealed artifacts**, not a
deleted-files trick. Anything on macOS we have written off as "sealed, unreachable" should be
re-examined through the mount. This materially raises the value of the snapshot-mount tier beyond the
deleted-file use case that justified it, and is a strong argument for surveying what else is sealed.

---

## 16. AMENDMENT 2026-08-23 — creating a snapshot when none exists (USER-APPROVED)

### The problem this answers

§15 established that the QuickLook cache is reachable only inside a read-only APFS snapshot mount.
That left the feature with a hard dependency on a snapshot the target happened to already have.
Measured on the dev host: `tmutil listlocalsnapshots /` returned **zero**. Time Machine is often
never configured on a seized Mac, and even when it is, local snapshots are thinned within roughly
24 hours. So on the common real target, M4 as built reads nothing — correctly, but uselessly.

### The decision

**The user explicitly approved (2026-08-23) creating a local snapshot when none exists, on condition
that the report discloses honestly that this writes to the evidence disk.** That condition is the
load-bearing half of the decision and is specified below, not left to implementation taste.

### Why this is categorically different from the mount tier

The existing mount tier's approval rests on a claim printed in its own footprint text: *"Transient,
in-kernel mount-table entry only — zero bytes written to the target's persistent disk."* Snapshot
creation breaks that claim. It is a **persistent write to the evidence volume**. It must therefore
NOT be folded into `--recover-filevault-snapshots`, whose approval was premised on the zero-write
property. It gets its own opt-in flag, and an operator who enables only the mount tier must never
get a snapshot created as a side effect.

### Required shape

1. **Separate opt-in flag.** Distinct from `--recover-filevault-snapshots`, named so that it cannot
   be read as anything but a write (e.g. `--create-snapshot-writes-to-target`). Off by default. It
   implies the mount tier; the mount tier never implies it.
2. **A new `FootprintKind`.** `TargetMount` is documented as *read-only* mount/unmount and must not
   be reused to record a write. A new kind — `TargetWrite` — makes the entry impossible to overlook,
   and since the report groups the footprint log by kind, it surfaces as its own category rather
   than as one more line in a list of benign reads.
3. **Only when there is genuinely no alternative.** If any usable local snapshot already exists, use
   it and create nothing. Creation is a fallback, never the default path.
4. **Disclose before acting, and disclose specifics.** Following `MemoryAcquirerRunner`'s precedent
   for its own irreversible step: record the intent *before* the write, then record the created
   snapshot's exact name, its creation timestamp, and the command that removes it.
5. **Do not delete it afterwards.** Deleting an APFS snapshot releases the blocks it pinned, which
   makes previously-frozen free space eligible for reuse — on evidence, that is a worse act than
   leaving an examiner-created artifact behind. It stays, and it is disclosed by name so the lab can
   account for it. Note in the disclosure that its existence also *pins* freed blocks, which
   preserves rather than destroys, so the net effect is stated fairly rather than only as damage.
6. **The report says it in plain words.** Not "target state mutation" — the disclosure must say that
   ForenSight wrote to the evidence disk, what it wrote, and why, in language an investigator can
   quote in court without translating it first.

### Honest statement of what this costs

The tool's first pillar is read-only. This feature deliberately breaches it under an explicit
operator opt-in, because the alternative is that the best available proof a deleted file once
existed is unreachable on most real targets. That trade is the operator's to make per-case, which is
exactly why it is a flag and not a default — and why the report must make the breach conspicuous
rather than bury it.
