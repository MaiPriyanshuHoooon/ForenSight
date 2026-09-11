# Plan — ext4 Deleted-File Recovery: Filename/Path Resolution + Noise Filtering

> Status: DRAFT PLAN, not yet approved for build. Research-only deliverable per the user's request.
> No code in this document has been written or committed. Scope: `LinuxDeletedCollector.cs` (the
> `ext4 Journal (Deleted)` sub-artifact of `crossplatform.deletedfiles`). XFS/btrfs siblings are
> touched only where they share code (`WalkJournalChain`, `HasImpossibleIntermediate`, `IsPlausibleName`,
> `ReadAt`, `ResolveBlockDevice` in `LinuxDeletedCollector.cs`, called by `XfsDeletedCollector.cs`).

## 0. Gateway determination (read this before building anything)

**No new Gateway Review is required for Phases 1–4.** Every change in them is a filtering, schema,
or intelligence change to `LinuxDeletedCollector`, a module whose Gateway #11 review (`docs/gateways/
deleted-file-recovery.md`, amended for Linux/XFS/btrfs in `deleted-file-recovery-xfs-btrfs-amendment.md`)
is already ✅ APPROVED and BUILT. CLAUDE.md's carve-out for this work programme applies directly:
"filtering, schema and intelligence changes, not new artifact families."

**Phase 5 (content export / "recover the actual bytes") is different and is NOT cleared by this
determination.** Gateway #11's own text, verified by reading it, defers *extraction* (as opposed to
*metadata* recovery) to Gateway #12 explicitly — even for Windows, where non-resident `$MFT` content
is disclosed as a cluster list only, never read and written to `--output`. Gateway #12 (`docs/gateways/
unallocated-carving.md`) is the **only** place in this codebase that writes recovered file bytes to
`--output` (`CarvingModule` → `--output/carved/`); grepping every deleted-file collector (`Mft`, `Xfs`,
`Btrfs`, `Linux`) for `WriteAllBytes`/`OutputDirectory` confirms **none of them exports bytes today** —
not even btrfs, whose gateway amendment *proved* extent bytes were still readable on the raw device as
a one-off manual verification step, but shipped no code that writes them anywhere. Writing ext4
extent bytes to `--output` for facts where `recoverable: true` would be new capability of the exact
kind Gateway #12 §0 calls out as categorically different from a fact-only collector ("it produces file
bodies, not facts... unlike every fact-only collector so far"). **Decision needed from the user before
Phase 5 is built — see §7.**

## 1. Root cause — CONFIRMED, not just hypothesized

Read `LinuxDeletedCollector.ParseDirBlock` (line 649) and its only caller, the directory-block branch
of `RecoverFromJournal`'s journal walk (line 183–196). It is exactly the rec_len chain walk the
hypothesis describes: `pos += recLen` (line 667) advances strictly by each entry's own declared
record length, so the loop only ever visits records that were **live in that block at the moment jbd2
journaled it**. ext4 unlink does not zero or shorten a dirent — it splices it out by extending the
*previous* entry's `rec_len` to swallow the freed slot (this is standard ext4 dirent-removal
behaviour, and it is why every ext4-undelete tool that recovers names at all does it by scanning
directory-block bytes rather than trusting the live chain). A chain walk steps over that slack
unconditionally. Measured: of 337 recovered inodes, 333 have `path_confidence: none` and 90% of them
carry no name — matching the "chain walk skips slack" mechanism exactly, not a coincidence.

**Prior art, concretely** (Web research plus the codebase's own XFS work):

- **extundelete** (GPL, C++) parses `jbd2` journal descriptor+data block pairs the same way this
  collector already does, and recovers directory contents from journaled directory-block copies; its
  own documentation and forum reports describe directory recovery as inherently partial because a
  block is only as complete as whatever transaction last journaled it — the same "log captures dirty
  state, not a clean directory listing" property this codebase already documented for XFS buffer-type
  log items (§2.3 of the XFS amendment). No public source describes extundelete doing byte-level slack
  scanning inside a live rec_len span; it primarily walks live entries and relies on journaling many
  historical copies of the *same* block to catch a name before it was removed.
- **ext4magic** (GPL, C) goes further: it explicitly reads directory data blocks out of the journal
  and — this is the specific, citable technique — **its own documentation states it skips HTREE INDEX
  blocks** ("these blocks contain only deleted redundant entries which are often completely out of
  date and can cause problems during file recovery"). Two things follow directly for this plan: (a)
  ext4magic confirms directory-block byte-scanning past the live chain IS the standard technique for
  ext4 name recovery, corroborating the hypothesis; (b) it flags htree **index** blocks specifically
  (not htree **leaf** blocks, which are ordinary linear dirent blocks) as the source of false/stale
  matches — informs §3.3 below.
- **The Sleuth Kit** (`fls -d -r`): lists a deleted entry with a `*` prefix and its inode number; when
  the name cannot be resolved it shows nothing better than the inode — TSK does not fabricate a name.
  This is the presentation precedent this codebase already follows (`path_confidence: none`, no name)
  and should keep following for genuinely unresolvable rows after this work lands.
- **PhotoRec** has no directory-aware recovery at all (pure signature carving) — not applicable to
  naming, only cited in Gateway #12's own scope.
- **Magnet OUTRIDER**: confirmed via its own product pages, OUTRIDER's supported targets are Windows,
  Mac and external drives (plus iOS more recently) — **it has no Linux/ext4 capability at all**, a fact
  already stated in `docs/gateways/linux-container-artifacts.md` §1 ("OUTRIDER has no container
  capability, and cannot have one, because OUTRIDER does not run on Linux"). OUTRIDER therefore
  carries **zero weight** for this specific module, unusually — the Gateway Rule's "weighted heaviest"
  clause has nothing to weigh here. **KAPE + MFTECmd is Windows-only too.** The genuine tier-one
  analog for Linux dentry recovery is TSK (open-source, and the reference every commercial Linux tool
  — AXIOM Cyber, X-Ways — builds its own ext4 parser against) — already the comparison Gateway #11's
  own table uses.
- **Velociraptor**: has no documented ext4-specific deleted-dirent VQL plugin found in research; its
  Linux artifacts are predominantly live-response (proc, service state), not raw ext4 forensics — not
  a source of technique here.

**Directly relevant prior art already IN this codebase**: `XfsDeletedCollector.ParseDataBlockEntries`
(line 379) already implements the exact technique this plan needs, for XFS's sibling problem (buffer-
type log items capture dirty sub-regions, not clean blocks, so a fixed-offset walk misses entries).
Its solution — documented in `deleted-file-recovery-xfs-btrfs-amendment.md` §2.3(2), real-host-proven
against `/dev/loop18` — is "scan every byte position ... for anywhere a structurally plausible entry
starts, rather than trusting a fixed stride." **Phase 2 ports this exact pattern to ext4's dirent
shape.** This is the single most important finding of this research pass: the fix is not a new
algorithm, it is applying an already-proven-on-a-real-host technique from the sibling collector.

## 2. What the noise actually is (measured, not assumed)

From `vm-results/linux/verify/full-forensic-sweep-20260906T103015Z/facts.json`, 337 `ext4 Journal
(Deleted)` facts, filtered/aggregated directly:

| Signal | Value |
|---|---|
| `path_confidence` | `none`: 333, `complete_live_matched`: 4 |
| Named (`file_name` non-null) | 4 of 337 — all 4 are Docker: 3× `/var/lib/docker/containers/<id>/config.v2.json` (or its `.tmp-` sibling), 1× the seed script's own `/var/tmp/fsrecov` scratch dir |
| `mode_octal` distribution (unnamed rows) | `120777` (symlink) ×124, `100644`/`100664`/`100600`/`100755` (regular file) ×170, `40700`/`41777`/`40755`/`40710` (directory) ×28, misc ×11 |
| `size_bytes == 0` (unnamed rows) | 211 of 333 |
| `recoverable` (unnamed rows) | `false` on all 333 — no surviving extents |
| Timestamp clustering | **124 of 333 unnamed rows share one exact minute** (`2026-08-13T21:24`) — all mode `120777` (symlinks), size 0 |
| Inode range | 528,689 – 4,986,404 — spans the whole volume, not a contiguous run |
| Data-quality defect found in passing | 2 rows report `size_bytes` in the tens of quadrillions (`30518476274167905`), which exceeds ext4's own maximum file size (16 TiB for 4K blocks) by three orders of magnitude — `IsDeleted`'s size check is `Size >= 0`, which does not catch an implausibly *large* size the way the existing `IsPlausibleDeletionTime` bound catches an implausible dtime |

**Interpretation.** The 124-symlink cluster at one timestamp is almost certainly Docker's overlay2
"shortnames" directory (`/var/lib/docker/overlay2/l/<20-char>` — pure symlinks to layer diff paths,
pruned in bulk by `docker system prune`/image removal). The 4 named rows are Docker's atomic
config-rewrite pattern (write `.tmp-config.v2.json<rand>`, rename over `config.v2.json`, leaving the
old inode's dirent unlinked) — this is daemon self-talk, not user action, on every container
lifecycle event. `size_bytes == 0` for 211 of 333 rows is consistent with either genuinely-empty files
or (more likely for many) with the collector correctly reporting no journaled size for a slot whose
directory-only entry was recovered without its own inode-table copy landing in the same journal
window. This is exactly what Gateway #21's own container-artifacts research (`docs/gateways/
linux-container-artifacts.md` §0) independently found and flagged as **high-value, not noise**:
`/var/lib/docker/overlay2/<id>/diff/` is where "the webshell, the dropped miner, the exfil script, the
attacker's bash history" actually lands on a containerised host. **The daemon's own bookkeeping churn
(the symlink farm, the tmp-config rewrite dance) is noise; the diff/ content layer underneath it is
not** — these are different paths inside the same `overlay2/` tree and must get different treatment.

**§2c aggregation check — no action needed.** `docs/MODULE-INTELLIGENCE-PASS.md`'s own event-inflation
survey already examined this exact artifact for §2c inflation and correctly cleared it: "`ext4 Journal
(Deleted)` — 64 rows at one instant, but 64 distinct inodes: a real bulk delete (`rm -rf`), not one act
logged 64 times. Merging would destroy per-file evidence." One deleted inode is one deleted file; the
124-symlink cluster found in this pass is the same shape (64→124, still one row per distinct inode) —
confirmed, not re-litigated. No merge/`record_count` work belongs in this plan.

## 3. The inode-reuse corroboration rule

A carved slack dirent maps a NAME to an INODE NUMBER at some unknown past moment; ext4 reuses inode
numbers, so a name recovered from block slack could belong to an entirely different, earlier tenant of
that inode. The codebase already treats this as a first-class risk for the *live-tree-match* tier
(`ComputePath`'s `complete_live_matched` case, with its explicit "MATCHED BY CURRENT INODE OCCUPANT,
not independently verified" disclosure) — the same discipline must extend to slack-carved names.

### 3.1 The corroboration signal this plan uses

`ParseDirBlock` already parses and then **discards** each entry's `file_type` byte (line 658, bound to
`fileType`, consumed nowhere) — ext4's `EXT4_FT_*` nibble (1=regular, 2=dir, 3=chrdev, 4=blkdev,
5=fifo, 6=socket, 7=symlink; 0=unknown/feature not enabled). This is directly comparable to the
recovered inode's own `Mode & 0xF000` (`S_IFMT`). **The rule: a candidate name is REJECTED outright
when its dirent's `file_type` is nonzero and disagrees with the target inode's `S_IFMT`** — this is
strong, mechanical evidence of inode reuse (a symlink's old dirent naming a directory-shaped inode
cannot be the same tenant). A `file_type == 0` neither confirms nor rejects (some volumes/entries carry
it unset) — treat as uncorroborated-but-not-contradicted, same tier as today.

### 3.2 Second-order signal — build only if proven necessary

"Prefer a candidate whose journal transaction is adjacent to the inode's dtime" is a real, defensible
tiebreaker, but it requires threading a transaction/sequence identifier through the walk that today's
structures don't carry. **Do not build this in Phase 2.** Measure first: if the real-host verification
run shows a meaningful rate of *file-type-corroborated* multi-candidate collisions (two candidates, both
matching S_IFMT, different names, same inode) — as opposed to collisions the file_type check alone
already resolves — build the transaction-adjacency tiebreaker as a follow-up. State the measured
collision rate in the Phase 2 commit's footprint/verification notes either way, so the decision is
data-backed, not guessed.

### 3.3 Collisions are reported, never silently resolved

When two or more *distinct* names survive corroboration for the same inode, **do not pick one.** Emit
a new `path_confidence` value, `name_ambiguous`, leave `file_name`/`full_path` null (fabricating one of
several plausible names is worse than a dash — stated directly in the task, and consistent with
`rejected_impossible`'s existing "never reported as a path" posture), and add a new field
`name_candidates` (semicolon-joined) so the row is fully auditable. This mirrors the existing
`ComputePath` "AMBIGUOUS on the live filesystem... not resolved, to avoid guessing" precedent for the
live-tree tier — same judgment, new source.

### 3.4 htree directories — the ceiling is lifted for naming, with one thing to verify

Deferred v1 ceiling in the class doc: "htree directory hashing." Re-examined: htree is a hash-indexed
**lookup** structure layered over the SAME linear-dirent-block format — a large directory's individual
**leaf** blocks (where the actual name→inode dirents live) are ordinary ext4 directory blocks, byte-
for-byte identical in format to a small directory's single block. The htree **root/index** blocks are
different: after real `.`/`..` entries (with `..`'s `rec_len` deliberately stretched to hide the index
region from tools that don't understand htree), the rest of the block holds `dx_root_info` +
`(hash, block)` pairs — not dirents. ext4magic's own documentation (§1) independently confirms this
split and says it skips exactly the index blocks for this reason.

**Conclusion: the "htree deferred" ceiling never actually blocked leaf-block name recovery — it only
ever mattered for *enumerating a large directory in hash order*, which this collector has never needed
to do** (it recovers names by inode-number lookup from whatever blocks the journal happened to capture,
not by directory traversal). Phase 2 lifts this ceiling for naming as a natural consequence of the
slack-scan fix, not as separate work. **What must still be verified on the real host**: whether the
new byte-scan produces any false-positive "name" out of an htree index block's `(hash, block)` pairs
reinterpreted as `(inode, rec_len, name_len, file_type, name-bytes)`. `IsPlausibleName`'s printable-
ASCII filter should reject the overwhelming majority of such reinterpretations, but "should" is exactly
the word the Real-Host Verification Gate exists to catch — Phase 2's seed script extension (§5) adds an
htree-sized directory specifically to test this, and Phase 2 only claims the ceiling lifted if that
test comes back clean. If it does not, add an explicit htree-root/index detection guard (the `dx_root_info`
signature immediately after `.`/`..` is a cheap, specific check) — built only if the real-host run
proves it's needed, not preemptively.

## 4. Phases

Each phase is independently buildable, testable, real-host-verifiable, and committable, in the stated
order — the order matters for two reasons: (a) Phase 3's location-based filtering cannot act on a path
that doesn't exist yet, so it must follow Phase 2's naming work (the ordering problem named in the
brief); (b) Phase 1's data-quality bound is cheap, safe, and independent of naming, so it goes first and
establishes a clean baseline count before the naming work changes the picture.

---

### Phase 1 — Data-quality bound: reject implausibly large sizes

**Files touched**: `src/ForenSight.Modules/crossplatform/LinuxDeletedCollector.cs` only.

**What changes**: `Ext4Inode.IsDeleted` currently guards `Size >= 0` (rejects negative/all-ones-sentinel
sizes) but not implausibly *large* ones. Add an upper bound: ext4's own maximum file size for the
recovered geometry's block size is a known, principled ceiling (16 TiB for 4 KiB blocks; ext4's actual
formula is `blockSize/4 * (blockSize/4)^depth` for extent-mapped files, but the simple, honest, already-
precedented approach — matching `IsPlausibleDeletionTime`'s "wide, not tuned to this machine" reasoning
— is a single generous constant: reject `Size` above ext4's documented absolute maximum (16 TiB) rather
than computing a per-volume exact bound. Add the constant next to `IsPlausibleDeletionTime`, name it
`IsPlausibleFileSize`, and gate `IsDeleted` on it exactly like the existing dtime check.

**Why this is safe / not overreach**: two measured rows (30+ quadrillion bytes) are physically
impossible on ext4 regardless of geometry — this is the same class of "erased/fill slot masquerading as
evidence" bug the dtime and mode/links checks already exist to catch, not a noise-suppression policy
call.

**Tests** (`tests/ForenSight.Tests/Functional/LinuxDeletedRecoveryTests.cs`, synthetic only): a
`Theory` case feeding a fabricated `Ext4Inode` with `Size` at the boundary (16 TiB exactly — kept) and
just above it (rejected), alongside the existing dtime/mode/links fixtures already in that file — follow
the existing `Rejects_hostile_superblock_geometry`-style pattern.

**Real-host verification**: `tools/vm-seed/verify-linux-module.sh crossplatform.deletedfiles` (no new
seed needed — the two garbage rows are already present on the VM's real journal state). Success metric:
**337 → 335 facts** (the two impossible-size rows gone), zero change to any of the other 335 rows'
fields, zero change to the 4 already-named rows. Append the before/after counts to
`docs/LINUX-VM-PROGRESS.md` in the existing dated-entry style (see the `crossplatform.deletedfiles`
entries around line 330).

**Commit**: `fix(linux): reject ext4 deleted-inode records with an impossible file size`

---

### Phase 2 — Directory-block slack carving (the core ask: name + path resolution) — ✅ DONE 2026-09-12

> **Built, real-host verified, committed.** Results and the three defects the Real-Host Verification
> Gate caught are in `docs/LINUX-VM-PROGRESS.md` ("ext4 deleted-file naming — Phase 2"). Headline:
> filename fill rate 10% → **27.4%**, 5/5 exact nested full paths, 200/200 exact htree filenames,
> 0 wrong names, 0 false positives on 404 live controls. Two things below changed during the build
> and the text as written is superseded:
>
> - **Step 3/4's corroboration is not `file_type` alone.** `file_type` vs `S_IFMT` is too weak on its
>   own (7 legal values, so any two regular files agree). Sightings are ranked by jbd2 `h_sequence`,
>   and — the part no one predicted — **live chain sightings outrank slack carves regardless of
>   sequence**, because a slack carve's transaction is only an upper bound on the dead dirent's age.
>   Ranked by sequence alone, a stale carve from a podman overlay block journaled seconds ago beat the
>   truth and asserted a wrong *directory* mid-path on the real host.
> - **Ancestor path components needed the same gates as the leaf name**, resolved as of each file's own
>   delete transaction (`ResolveDirectoryLinksAt`). The plan assumed feeding slack names into the
>   existing `childLinks` was sufficient; it was not, and the resulting wrong-directory paths carried
>   full confidence where no structural check could catch them.
> - **htree: naming lifted, paths not.** Confirmed the slack scan never fabricates a name from an index
>   block. But ext4 keeps `.`/`..` only in an htree directory's ROOT block, so a name from a LEAF block
>   has no owning-directory self-reference — reported `name_only` with the mechanism in `path_note`.

**Files touched**: `src/ForenSight.Modules/crossplatform/LinuxDeletedCollector.cs`. Read, but do not
need to change: `XfsDeletedCollector.cs` (the pattern being ported), `WalkJournalChain`/
`HasImpossibleIntermediate` (reused unchanged — see design note below).

**Design** (concrete enough to build without re-deriving):

1. **New pure parser**, modeled directly on `XfsDeletedCollector.ParseDataBlockEntries` (line 379):
   `ParseDirBlockSlack(ReadOnlySpan<byte> block, uint inodesCount)` returning
   `IReadOnlyList<(long Inode, string Name, byte FileType)>`. Scan every byte offset `pos` in the block
   (not just the rec_len-chain stops): read `inode` (4 bytes LE), `nameLen` (byte at `pos+6`), `fileType`
   (byte at `pos+7`); accept when `inode != 0 && inode <= inodesCount && nameLen in [1,255] && pos+8+
   nameLen <= block.Length && IsPlausibleName(name)`. This is ext4's little-endian 4-byte-inode
   `ext4_dir_entry_2` shape versus XFS's big-endian 8-byte-inode shape — same technique, different field
   widths, same validation idiom (`IsPlausibleName` is already `internal static` and shared — reuse it,
   do not reimplement). `rec_len` is read but not required to be structurally valid at a byte-scan
   candidate position (unlike the existing chain-walk `ParseDirBlock`, which does require it) —
   informational only, dropped from the return tuple's validation.
2. **Wire it into the journal walk**: in `RecoverFromJournal`'s directory-block branch (the `else`
   branch at line 183–196), call `ParseDirBlockSlack(data, g.InodesCount)` in addition to the existing
   `ParseDirBlock(data, g.BlockSize)`, over the same `data` block. Both call sites see the same bytes;
   the slack scan simply finds more of them.
3. **Do not blindly merge into `childLinks` with first-wins silent dedup** (which is what the existing
   chain-walk entries do today) — that would let a slack-carved name silently overwrite or be
   overwritten with no corroboration or collision visibility. Instead, accumulate a new
   `Dictionary<long, List<(string Name, byte FileType)>> slackCandidates`, keyed by inode, across the
   whole walk (both the chain-walk's own entries AND the new slack entries feed one candidate pool per
   inode — the chain-walk's "live at journal time" entries are just as subject to inode-reuse risk as a
   slack find, they've simply had no explicit corroboration check applied to them before now either).
4. **Resolve candidates in the final fact-emission loop** (line 227 onward), per deleted inode, only for
   inodes NOT already given a name via the existing `childLinks` fast path used for path chain-walking —
   i.e. this is additive to, not a replacement of, the existing `childLinks`/`WalkJournalChain` machinery:
   - Filter `slackCandidates[ino]` by §3.1's file_type-vs-S_IFMT rule (drop contradicted).
   - Distinct survivor names == 0 → unchanged behaviour (`none`, as today).
   - Distinct survivor names == 1 → treat exactly as an ordinary `childLinks` entry would be (feed it
     into the SAME `childLinks`/`dirParent` population the chain-walk already uses, with `Parent` taken
     from any accompanying `.`/`..` self-reference recovered from the SAME block if present, else
     `null`) — this is deliberate: once a name is resolved, it flows through the **existing, unchanged**
     `WalkJournalChain` → `ComputePath` → live-tree-completion pipeline with no new code path, exactly
     matching the "reuse what's in the file already" directive. A slack-recovered name with a resolvable
     parent surfaces as `complete_journal`/`complete_live_matched`/`partial` exactly like a chain-walk
     name would; one without a parent surfaces as `name_only`, unchanged.
   - Distinct survivor names >= 2 → **new** `path_confidence = "name_ambiguous"`, `file_name = null`,
     `full_path = null`, new field `name_candidates` = semicolon-joined survivor names, `path_note`
     explains why (§3.3).
5. **New `Fact` field**: `name_candidates` (nullable, only populated for the ambiguous case). No other
   schema changes to the fact shape — `path_confidence` gains exactly one new legal value.

**What this does NOT touch**: `WalkJournalChain` (shared with XFS) is called with the exact same
signature, unchanged — slack-resolved names are fed into its INPUT dictionaries, not into a parallel
mechanism, so XFS is unaffected by this phase.

**Ceilings status after this phase** (update the class doc's ponytail-scope comment, line 23–25):
htree LIFTED for naming (§3.4) — pending real-host confirmation, state it conditionally until verified;
legacy non-extent block maps — still deferred, unrelated (rejected earlier at `ParseSuperblock`); inline-
data inodes — still deferred (a completely different in-inode dirent encoding this phase does not
parse); deep extent nesting — still deferred, unrelated to naming.

**Tests** (synthetic fixtures, `LinuxDeletedRecoveryTests.cs`):
1. A fabricated directory block where a live entry's `rec_len` was extended over a now-unlinked dirent
   (build the exact byte layout the root-cause hypothesis describes) — assert `ParseDirBlockSlack` finds
   the swallowed `(inode, name)` pair that `ParseDirBlock` (chain walk) misses.
2. A candidate whose `file_type` says `FT_DIR` (2) but the target inode's `Mode & 0xF000 == 0x8000`
   (`S_IFREG`) — assert it is rejected by the resolution step and does not surface as `file_name`.
3. Two candidates for one inode, different names, neither type-contradicted — assert
   `path_confidence == "name_ambiguous"`, `file_name == null`, `name_candidates` lists both.
4. A fabricated htree-root-shaped block (`.`/`..` entries + `dx_root_info` + `(hash,block)` pairs after
   them) — assert `ParseDirBlockSlack` does not fabricate a plausible name out of the index bytes (this
   is a synthetic proxy for the real-host check in §3.4; both are needed, this one is fast/deterministic,
   the real-host one is the actual proof).

**Real-host verification**: extend `tools/vm-seed/seed-linux-ext4-path-recovery.sh` (do not replace —
its existing DEL/LIVE nested-path scenario already covers "deep nested path" and stays valid ground
truth) with two additions, guarded behind the script's existing `--cleanup` convention:
- **htree-sized directory**: create a directory with enough small-named entries to force ext4's htree
  promotion (a few hundred to ~1,000 short names is enough to overflow one 4 KiB block on a stock
  `mkfs.ext4`), delete a known subset, keep the rest live as negative controls — the concrete scenario
  §3.4 needs proof against.
- **note, do not build**: a "docker-style churn" scenario is NOT needed as a seed addition — the real VM
  already produces it continuously and organically (confirmed in §2's measured data), so seeding a fake
  one would only add noise to reconcile against; Phase 3's verification run reads it directly off the
  live host instead.

Run `tools/vm-seed/verify-linux-module.sh crossplatform.deletedfiles`. Success metrics (report the exact
numbers from the real run, not projected ones):
- 0 fabricated/incorrect names on every seeded ground-truth DEL file (path-for-path correct, matching
  the XFS amendment's own "13 of 13 name-for-name" verification bar).
- 0 false name/path assignment on every LIVE negative control.
- Of the 335 baseline rows from Phase 1, report how many move from `none` to
  `name_only`/`partial`/`complete_journal`/`complete_live_matched`/`name_ambiguous` — this is the
  headline metric the whole task exists to move.
- 0 false positives out of the htree-index-block negative scenario (or, if any appear, that the guard
  from §3.4's fallback was added and now shows 0).

Append full results to `docs/LINUX-VM-PROGRESS.md` (dated entry, same style as the existing
`crossplatform.deletedfiles` entries) and to `docs/MODULE-INTELLIGENCE-PASS.md`'s `ext4 Journal
(Deleted)` section (update the "10% filled" filename-fill-rate line with the new measured number).
Update `docs/FEATURES-LIVE-TRIAGE.md` §7's ext4 algorithm description (currently ends at "Directory
blocks captured in the journal are scanned to re-link filenames" — extend it to describe the slack scan
and the corroboration rule) and its ceiling list.

**Commit**: `feat(linux): recover deleted ext4 filenames from directory-block slack (dentry carving)`

---

### Phase 3 — Noise: hard-exclude vs. classify-and-hide (path-aware, so it follows Phase 2) — ✅ DONE 2026-09-12

> **Built and real-host verified, but NOT as written below.** See `docs/LINUX-VM-PROGRESS.md`
> ("ext4 deleted-file noise filtering — Phase 3"). Three corrections:
>
> - **Every rule this section names matches 0 rows.** The `overlay2/l` symlink farm, `/tmp`,
>   `/var/tmp` and the podman overlay paths were measured when this artifact produced 337 facts;
>   against the post-Phase-2 output they are empty. The real noise is package and service churn
>   (`/var/lib/dpkg` 112, `/usr/share` ~95, `.dotnet` 60, `/usr/lib` 23, `/var/snap` 29). Rules were
>   written against the re-measurement.
> - **Nothing is hard-excluded at collection.** `/usr/lib` and `/usr/share` are where an attacker
>   plants a binary because it blends into noise. A collection-time exclude can never be scored by an
>   analyzer; a classified row survives if any analyzer scores it Medium+. Classify-only, no C# change.
> - **§2a's "never removes a fact" is stale.** `ScanRunner.DropSystemNoise` removes classified facts
>   from `facts.json` unconditionally, keeping only analyzer-scored ones. Flagged for reconciliation.
>
> Result: 5,834 → 5,439 facts, survival gate passed (5/5 seeded paths, 200/200 htree names, 0 false
> positives, 48 user-home rows kept).

**Files touched**: `src/ForenSight.Modules/crossplatform/LinuxDeletedCollector.cs` (a small inline
hard-exclude check at fact-emission time) and `src/ForenSight.Modules/Resources/noise-rules.json` (new
classify-and-hide rules — no code change needed for this half, `NoiseClassifier` already matches
`full_path` via its existing `PathFields` list, confirmed by reading `NoiseClassifier.cs` line 87–89,
and is already wired centrally through `ScanRunner` → `AnalysisPostPass`, confirmed by reading
`ScanRunner.cs`'s reference to it — so the classify-and-hide half of this phase is a **pure JSON data
change**, no C# touched for it).

**Ordering constraint restated**: nothing here acts on `path_confidence: none`/`name_ambiguous` rows —
there is no path to test a glob against, and matching on `file_name` alone for a hard-exclude decision
would be exactly the name-based denylist rot `UserDeletionScope.cs`'s own doc comments warn against
(the "`Dog.png`/pet photo" reasoning, ported to Linux: a name-only rule risks silently eating a
suspect's genuinely-named file on a machine this pattern doesn't fit). Phase 3 only classifies/excludes
rows that Phase 2 successfully gave a `full_path` to.

**Hard-exclude** (never emitted — add as an early continue in the fact-emission loop, checking
`full_path` once resolved): a short, stable, small list — do not build a generic pattern-matching
framework for 2–3 entries (ponytail: no new abstraction). Candidates, justified against §2's measured
data and cross-checked against Gateway #21's own container-artifacts research so this doesn't
contradict a pending, related gateway:
- `/var/lib/docker/overlay2/l/*` — the shortnames symlink farm. Pure Docker-daemon-managed plumbing
  (a symlink to a layer diff path, not a suspect-authored artifact); this is the 124-row cluster
  identified in §2. **Justification for hard-exclude, not classify**: unlike a diff/ content file, there
  is nothing a suspect can put "in" a symlink whose target is itself Docker-generated bookkeeping — the
  §2a test ("could a suspect have put something here?") answers no.
- `/var/lib/docker/containers/*/config.v2.json` and `/var/lib/docker/containers/*/.tmp-config.v2.json*`
  — the daemon's atomic state-rewrite scratch, churns on every container lifecycle event, zero
  investigative content (the LIVE config.v2.json is a separate, already-in-scope artifact for a future
  container-artifacts collector per Gateway #21 — this rule only touches the unlinked rewrite-scratch
  copies this collector incidentally recovers as deletions).
- Podman's equivalent rootful/rootless overlay shortnames path (`/var/lib/containers/storage/overlay/l/*`,
  `~/.local/share/containers/storage/overlay/l/*`) — same reasoning, added for parity since the VM
  already runs podman (138 "Podman Container Changes" facts observed) and would otherwise produce the
  same noise shape once its own overlay churn gets deleted.

**Classify-and-hide** (new `noise-rules.json` entries, `sub: "ext4 Journal (Deleted)"`, following the
existing rule shape exactly — see `win-temp`'s own comment: "high churn... also a common place to hide
a file deliberately, which is why it is classified rather than excluded"):
- `/var/lib/docker/overlay2/*/diff/**` and `/var/lib/docker/overlay2/*/merged/**` — this is the content
  layer Gateway #21's own research names as high-value ("the webshell, the dropped miner... lands in a
  container's writable upper layer"). **Never hard-exclude this.** Classify only, exactly like `win-temp`.
- `/var/lib/docker/tmp/**`, `/var/lib/containers/storage/tmp/**` — daemon scratch, but technically
  suspect-writable in principle, so classify not exclude, matching the `/tmp` precedent below.
- `/tmp/**` and `/var/tmp/**` in general, for THIS sub-artifact specifically — high-churn but
  suspect-accessible staging, same posture as the existing `win-temp` rule. (Exclude the plan's own
  seed-script scratch, `/var/tmp/fsrecov`, from consideration when tuning these rules — it is test
  fixture leakage on the verification VM, not representative production noise, and must not shape a
  rule that then over-fires on a real case's genuine `/var/tmp` content.)

**Data-quality note carried forward, not solved here**: `size_bytes == 0` on 211 of 333 pre-Phase-2
unnamed rows is a measurement fact, not itself a noise signal — after Phase 2 resolves more names/paths,
re-check whether the size-0 rows cluster inside the hard-excluded overlay2 symlink farm (expected, since
a symlink's "size" here reflects whatever extent info the journal happened to capture, often none) or
spread elsewhere; if they spread elsewhere, that is out of this phase's scope and should be flagged, not
silently absorbed into a filtering rule that wasn't designed for it.

**Tests** (synthetic, `LinuxDeletedRecoveryTests.cs` plus a `NoiseClassifier`-focused xUnit case if one
doesn't already parametrize by rule file — check `tests/ForenSight.Tests` for the existing
`NoiseClassifier` test file and follow its pattern rather than inventing a new one):
1. A fabricated deleted inode resolving to `/var/lib/docker/overlay2/l/ABCDEFGHIJKLMNOPQRST` — assert
   absent from `LinuxDeletedCollector.Collect`'s output entirely (hard-exclude).
2. One resolving to `/var/lib/docker/overlay2/<id>/diff/home/user/secret.txt` — assert **present**,
   `noise_class == "system-churn"` after the classifier pass, `full_path` intact.
3. One resolving to `/home/alice/Documents/report.docx` — assert untouched, no noise stamp, not excluded.

**Real-host verification**: `tools/vm-seed/verify-linux-module.sh crossplatform.deletedfiles`. Success
metric, using Phase 2's post-carving baseline as the "before": report the exact count of rows now
hard-excluded (expect roughly the 124-symlink cluster plus the 3 `.tmp-config.v2.json`/`config.v2.json`
rows already seen, i.e. on the order of 130 fewer total facts, not just fewer `none` rows), the exact
count now `noise_class: system-churn` (the overlay2 diff/merged rows, if any resolved), and confirm by
spot-checking the report's "Show N system-noise fact(s)" toggle that every hidden row is genuinely
Docker/podman churn, never a `/home/*` or other user-path row. State the final `path_confidence`
distribution (none / name_only / partial / complete_journal / complete_live_matched / name_ambiguous)
against the original 337-row baseline.

Update `docs/MODULE-INTELLIGENCE-PASS.md`'s `ext4 Journal (Deleted)` entry to a final "done" state with
the before/after table (mirror the XFS amendment's own real-host-findings table style). Append the
verification run to `docs/LINUX-VM-PROGRESS.md`. Update `docs/FEATURES-LIVE-TRIAGE.md` §7 to describe
the noise posture (hard-exclude vs. classify, matching how that doc would describe any other module's
disclosed filtering behaviour).

**Commit**: `fix(linux): filter ext4 deleted-file noise (docker/podman overlay churn) per CLAUDE.md §2a`

---

### Phase 4 — Column intelligence: plain-language labels for the report — ✅ DONE 2026-09-12

> Built as specified, with the field list taken from what the artifact actually emits rather than the
> plan's guess: all 14 varying fields are labelled (`inode`, `mode_octal`, `links_count`,
> `path_confidence`, `path_note`, `path_exists_now`, `name_candidates`, `full_path`,
> `deleted_time_utc`, `modified_utc`, `accessed_utc`, `changed_utc`, plus the shared `file_name` and
> `size_bytes`). `recoverable`, `source` and `extents` needed none — they are constant or 100% empty
> and the table drops them automatically. `path_confidence` WAS added: prettify yields the same
> string, but relying on that left the column silently dependent on the key never being renamed.
>
> Verified by extracting the label map from the shipped `report.html` of a real-host run and
> confirming each key resolves. **Not visually confirmed in a browser** — the report renders its
> tables client-side from the injected JSON, so no `<th>` exists in the file to assert against.

**Files touched**: `src/report-template/src/modules/field-labels.js` only (plus the manual Vite rebuild
+ `template.html` copy step CLAUDE.md documents — `cd src/report-template && npm run build && cp
dist/template.html ../ForenSight.Core/Resources/template.html`).

**Why this is nearly free**: confirmed by reading `facts-table.js` and `data.js` that the report's
facts-table rendering is already fully generic — columns are auto-derived from whatever fields a fact
carries, constant-value columns auto-drop once there's more than one row (already cited in
`MODULE-INTELLIGENCE-PASS.md` as covering `ext4`'s own `links_count`/`recoverable`/`source` fields),
and `prettify()` already turns `full_path` → "Full Path" and `deleted_time_utc` → "Deleted Time UTC"
reasonably on its own. **No new UI component, no new render path, no data-contract change** — this
phase is a handful of `FIELD_LABELS` map entries for parity with how the Windows `$MFT` tier is labeled
(`path: "File Path"`, `deleted_utc: "Deleted"`), plus labels for the two fields Phase 2 introduces.

**What to add to `FIELD_LABELS`**:
- `full_path: "File Path"` (consistency with the existing `path: "File Path"` entry used elsewhere —
  today `full_path` falls back to `prettify()`'s "Full Path", which is acceptable but inconsistent
  with how the Windows tier's `$MFT` deleted-record view labels the same concept)
- `deleted_time_utc: "Deleted"` (consistency with the existing `deleted_utc: "Deleted"` entry — different
  key, same concept, currently unlabeled and falls back to "Deleted Time UTC")
- `inode: "Inode Number"`
- `mode_octal: "Permissions (Octal)"`
- `path_confidence: "Path Confidence"` (prettify already produces this; add explicitly only if the
  build-subagent finds the auto-generated form reads awkwardly in the real report — check before adding)
- `name_candidates: "Possible Names"` (new field from Phase 2)
- `path_note: "Recovery Note"`

**No VALUE_LABELS entries are needed** — `path_confidence`'s values (`complete_journal`,
`name_ambiguous`, etc.) are short and self-explanatory as rendered text; do not build a
decode-to-prose map for them without evidence a real reader found them unclear (ponytail: don't
solve a problem that hasn't been observed).

**Tests**: none in the xUnit sense — this is presentation-only JS with no existing test harness in
this codebase for that layer (confirmed: the only verification path CLAUDE.md documents for the report
is building it and looking at it). The "test" is the real-host verification below.

**Real-host verification**: after Phases 1–3 have landed and the template has been rebuilt, re-run
`tools/vm-seed/verify-linux-module.sh crossplatform.deletedfiles` (or reuse Phase 3's own run's
`report.html` if the template was rebuilt before that run) and open the `ext4 Journal (Deleted)` table.
Confirm every column header reads in plain language, no raw `snake_case` key is visible, and the
`name_ambiguous` rows (if any survived Phase 3's filtering) show their candidate names legibly.

**Commit**: `feat(report): plain-language column labels for ext4 deleted-file recovery fields`

---

### Phase 5 — Content export ("and it can recover that") — DECISION NEEDED, do not build yet

The user's literal ask ("recover the deleted files in linux too and it can recover that") reads as
wanting recovered file **bytes**, not just metadata rows. §0 already established why this is outside
what Gateway #11 cleared: **no deleted-file tier in this codebase writes recovered bytes to `--output`
today** — that capability exists exactly once, in `CarvingModule` (Gateway #12), which writes to
`--output/carved/` with hashing and its own neutral fact shape. Even Windows' `$MFT` tier, built two
gateways ago and the most mature of the four OS tiers, only inlines *resident* content (data physically
stored inside the small MFT record itself, capped at 4 KiB) and explicitly punts non-resident cluster
content to "the carving tier (#12)" in its own doc comment.

**What's actually achievable on ext4, measured**: content recovery is rare here regardless of this
decision. ext4 zeroes a deleted inode's extent tree in the *live* inode on unlink (this is *why* the
journal tier exists at all — it's recovering the *pre-delete* copy of the inode-table block, before that
zeroing happened) — but the copy recovered from the journal is itself often already a post-delete state
if dtime and the extent-zeroing landed in the same journaled transaction, which the measured data
confirms: **0 of 337 rows show `recoverable: true`** on this host. XFS has the identical ceiling
(disclosed, extents freed on unlink) and its own amendment flags an unresolved bug in its *existing*
extent-read path before extent recovery could even be trusted there. **btrfs is the only Linux tier
where content genuinely comes back** (proven against real bytes on the raw device), because btrfs is
copy-on-write and doesn't free extents the same way — and even btrfs's shipped collector only emits a
`disk_bytenr`/offset *fact*, it does not write bytes to `--output` either.

**Two options to put in front of the user, not a default chosen here**:

1. **Ship Phases 1–4 without content export.** This matches what every triage-class tool this codebase
   has researched actually does — OUTRIDER (N/A on Linux), KAPE, Velociraptor all collect-and-parse
   metadata and hand deep recovery to a lab tool; none of them export bytes on-scene either. Matches the
   Gateway #11/#12 boundary as designed. Recommended if "recover" is read as "recover the *evidence that
   a file existed and where*", which is what path/name resolution actually delivers.
2. **Treat it as a Gateway #12 amendment**: a new source class inside (or beside) `CarvingModule` —
   "known-extent recovery" rather than signature-carving — that reads the specific extent list a
   `recoverable: true` ext4/XFS/btrfs fact already publishes and writes those bytes to
   `--output/carved/` with the same hashing/neutral-fact idiom #12 already established, Lab-mode +
   opt-in + elevation-gated exactly like #12's existing carve. Given the near-zero `recoverable: true`
   rate measured on ext4 specifically, the practical payoff of this option is concentrated almost
   entirely in the btrfs tier, not ext4 — worth saying plainly rather than oversized as an "ext4 content
   recovery" feature. This is its own round, requires the user's explicit Gateway Rule sign-off (a new
   capability, not a filtering/schema change), and should not be bundled into the commits above.

**Re-measured 2026-09-12, after Phases 1–3 landed** — the estimate above was drawn from 337 rows; it
now rests on 5,573, a 16× larger sample from the same host after the journal-coverage fix:

| Signal | Count |
|---|---|
| `recoverable: true` | **0 of 5,573** |
| `extents` non-empty | **0 of 5,573** |
| `size_bytes > 0` (so the metadata IS substantive) | 2,795 of 5,573 |

So on ext4 the practical payoff of Phase 5 is not merely small, it is **zero**: there is no extent
list to export bytes from, on any row, because ext4 zeroes the extent tree on unlink and the journal's
copy of the inode block has usually already recorded that. Option 2 would ship a content-export path
that, on this filesystem, exports nothing. Its real value sits in the **btrfs** tier, and it should be
scoped and named as btrfs work if it is taken up at all.

**This plan does not choose between them.** Hand this back to the user as an explicit decision point
before any Phase 5 code is written.

## 5. Seed script changes — summary

- `tools/vm-seed/seed-linux-ext4-path-recovery.sh`: **extend, don't replace.** Add an htree-sized
  directory scenario (Phase 2). The existing nested-path DEL/LIVE set already covers "deep nested path."
- Docker-style churn scenario: **not needed as a seed addition** — occurs continuously and organically
  on the VM already (measured in §2); seeding a synthetic version would only complicate reconciliation.
  `tools/vm-seed/seed-linux-containers.sh` already exists for Gateway #21's own (separate, not-yet-built)
  container-artifacts module and is not this plan's concern.
- A file-then-its-directory deletion scenario (named in the task brief as one to consider): **not
  separately needed** — Phase 2's slack-scan technique operates identically regardless of whether a
  file's own dirent or its parent directory's dirent is the one recovered from slack; the existing
  nested DEL set already deletes files at up to 4 directory levels, and no part of the Phase 2 design
  depends on whether the directory itself later got deleted too. Flagged here explicitly as a
  considered-and-declined addition, not an oversight.

## 6. Doc updates by phase (summary)

| Doc | Updated by |
|---|---|
| `docs/LINUX-VM-PROGRESS.md` | Phases 1, 2, 3 — each appends its dated real-host verification entry |
| `docs/MODULE-INTELLIGENCE-PASS.md` | Phase 2 (filename-fill-rate number), Phase 3 (final done-state table) |
| `docs/FEATURES-LIVE-TRIAGE.md` §7 | Phase 2 (algorithm description + ceilings), Phase 3 (noise posture) |
| `docs/report-data-contract.md` | Not touched — it documents the injection/transport contract (gzip+base64 islands), not per-module field schemas; nothing in this plan changes that contract |
| `docs/FEATURES-LAB-MODE.md` | Only if Phase 5 is later approved and built (content-recovery capability) |

## 7. Open questions / risks for the main session to resolve with the user

1. **Phase 5 decision (§0, §4 Phase 5)** — ship without content export, or treat as a Gateway #12
   amendment in a later round? This plan takes no position and flags it as required before any Phase 5
   code is written.
2. **Inode-reuse corroboration depth (§3.2)** — the file_type-vs-S_IFMT check is the only corroboration
   Phase 2 builds; the transaction-adjacency tiebreaker is explicitly deferred pending measured collision
   rates from the real-host run. If the main session wants the stronger signal built regardless of what
   Phase 2's verification shows, say so before Phase 2 starts — it changes the data structures threaded
   through the journal walk (transaction/sequence tracking), which is cheaper to design in from the start
   than to retrofit.
3. **htree false-positive risk (§3.4)** — Phase 2 is written to *conditionally* claim the htree ceiling
   lifted, pending the new seed scenario's real-host result. If that result is dirty, Phase 2's commit
   should still land (the core slack-carving win is real and measured independently of htree) but the
   class doc's ceiling list should say "htree leaf blocks: lifted; htree index blocks: guarded/excluded"
   rather than "lifted" outright — this is a wording call for whoever writes the final commit, not a
   blocker.

## Top-3 risks (condensed)

1. **Silent name misattribution from inode reuse** — mitigated by §3.1's file_type corroboration + §3.3's
   ambiguous-collision reporting, but the corroboration is single-signal (file_type only) by design;
   residual risk is a wrong name surviving because file_type happened to agree by chance (7 possible
   values, not a strong filter alone). This is disclosed, not eliminated — same posture the codebase
   already takes for `complete_live_matched`.
2. **htree index-block false positives** — addressed by a real-host test gate (§3.4), not by assumption;
   if the gate fails, the fallback (an explicit index-block guard) is scoped but not pre-built.
3. **Hard-exclude scope creep** — the plan deliberately keeps the hard-exclude list to 2–3 measured,
   justified glob patterns (§Phase 3) rather than a broad denylist, specifically to avoid contradicting
   Gateway #21's own finding that `overlay2/*/diff/` is high-value evidence. A build subagent under time
   pressure could be tempted to exclude the whole `overlay2/` tree for a bigger noise-reduction number —
   this must not happen; the diff/merged split is load-bearing, not cosmetic.
