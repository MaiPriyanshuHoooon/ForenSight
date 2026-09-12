# Plan — six fixes, 2026-09-10

Planned by Fable 5. No implementation code in this document. Ordered by dependency: item 1 is
independent and highest-value; items 2/3 are independent small report-frontend fixes; item 4 is
independent collector work; item 5 is independent analyzer work; item 6 depends on nothing here but
touches the same two report-frontend files as item 3 (different functions — no conflict, but build
item 3 first so item 6's diff is against a settled file).

**Read before starting:** `CLAUDE.md` "The Forensic Relevance Standard" (§1, §2, §2a, §2b, §2c, §4),
`docs/NOISE-REDUCTION-PLAYBOOK.md`, `docs/MODULE-INTELLIGENCE-PASS.md` Phase 3 section,
`docs/MACOS-VM-PROGRESS.md`. **Item 1 was revised 2026-09-10 against a real operator report
(`/Users/priyanshu/Desktop/ForenSight-Reports/lab_testCase4/facts.json`) that superseded the stale
2026-09-06 VM baseline the rest of this intro still references for process/role context — read
Item 1's own revision note first, its numbers are the current ones.** Do not re-derive the Phase 3
figures cited elsewhere in this plan, and do not run the macOS VM sweep yourself; the main session
owns that per the playbook's §0 role split.

**No new Gateway Review is required for items 1, 2, 3, 5, 6.** All are filtering/schema/UI changes
to modules whose gateways are already approved. **Item 4 has one explicitly out-of-scope sub-piece
(code-signature/notarization verification) that WOULD need its own Gateway Review if built — this
plan does not build it.** See item 4's §(e).

---

## Item 1 — FSEvents noise (macOS)

> **BUILT (`b244ca8`), then EXTENDED 2026-09-13 by a measured round two.** This item's own bucket D
> deferred `Library/Application Support/` with "measure it in a round two rather than guess a
> catch-all rule now". That round ran against the newest elevated sweep (`lab_testCase9`,
> 2026-09-12): the residual was **160,920** rows, not the 10,600-13,000 projected here, and
> **99,286 of them (62%) were application-bundle interiors** — a bucket this plan never sampled,
> because the sweep it was written against had no app update in it. Three new rules took
> 160,920 → ~37,300. Details and the false-positive check:
> `docs/MODULE-INTELLIGENCE-PASS.md` §"Phase 3 round two".
>
> **Also superseded here: every "CLASSIFIED ONLY, never dropped" claim.** Per `CLAUDE.md` §2a as
> rewritten 2026-09-13, classified system noise is REMOVED from both `facts.json` and `report.html`
> by `ScanRunner.DropSystemNoise`. Classification's only remaining privilege is that a row an
> analyzer scored Medium or above survives the rule that matched it.

> **REVISED 2026-09-10, against a real report, not a stale sweep.** The original version of this
> item was planned against the 2026-09-06 VM baseline (199,290 FSEvents facts). The operator's real
> report four days later (`/Users/priyanshu/Desktop/ForenSight-Reports/lab_testCase4/facts.json`,
> 1.18 GB, confirmed directly: `grep -c '"SubArtifact": "macOS FSEvents"'` → **1,370,460**, 91% of
> the scan's 1,510,562 total facts) shows the real shape of the problem is much larger, and the
> original three-prefix hard-exclude list was measured as rounding error against it. This section is
> rewritten end to end against the real numbers. Sections 2–6 of this plan are untouched and remain
> correct as written.

### (a) What tier-1/open-source tools do — unchanged from the original pass, still holds

No tier-one or open-source tool aggregates FSEvents by path or maintains a curated noise-path list —
Nicole Ibrahim's `FSEventsParser` and mac_apt's `fsevents.py` both emit one row per raw event with no
deduplication; Velociraptor's `MacOS.Forensics.FSEvents` offers `PathRegex`/`FlagsRegex`/time-box
filters but not per-path merging. This pass is original engineering, not a copied technique — see the
original citations, still valid: https://github.com/nicoleibrahim/FSEventsParser ,
https://github.com/ydkhatri/mac_apt/blob/master/plugins/fsevents.py ,
https://docs.velociraptor.app/artifact_references/pages/macos.forensics.fsevents/ ,
https://www.crowdstrike.com/en-us/blog/using-os-x-fsevents-discover-deleted-malicious-artifact/.

### (b) The measured baseline — real numbers, replacing the stale 2026-09-06 figures

Measured directly against the real report by the coordinator, and independently re-verified in this
revision (the top-line 1,370,460 count re-confirmed by direct `grep -c` above; the path-format finding
in (c)0 below independently re-confirmed by streaming the file):

| | Count |
|---|---:|
| **macOS FSEvents raw facts** | **1,370,460** (91% of 1,510,562 total facts in this scan) |
| Distinct `(path)` values (i.e. the ceiling on what aggregation alone can reach) | **668,094** |
| **Aggregation alone: 1,370,460 → 668,094 — a 2.05x reduction.** | Necessary, nowhere near sufficient. |
| Already `noise_class`-stamped by the two existing unscoped rules (`mac-caches`, `mac-private-var-folders`) | 626,577 raw events — **still fully present in the payload.** Hidden ≠ cheap: this is exactly why aggregation must run BEFORE classification, not instead of it. |
| **Simulated final result, aggregation + a reasoned hard-exclude/classify rule set (this section, not the original one)** | **~10,600–13,000 rows, ~105–130x** — see (c) for the exact rule set and why it differs from a flat prefix list. |

**Restated honestly, correcting the original version's framing:** aggregation is the *2x*, not the
*primary fix*. The other *~60x* has to come from hard-exclude and classify-and-hide rules reasoned
about individually per bucket, which is the bulk of this revision.

### (c)0 — CRITICAL implementation trap, verified directly on the real file: FSEvents paths carry NO leading slash

Streamed and confirmed independently (200,000 consecutive `macOS FSEvents` rows checked, zero carried
a leading `/`):
```
Library/Preferences/SystemConfiguration/com.apple.AutoWake.plist
Users/priyanshu/Library/Biome/tmp/.tmp.6qIcZp8HzM
private/var/root/Library/Containers/com.apple.geod/Data/tmp/...
```
This is a real, documented property of the FSEvents on-disk format (paths are stored relative to the
volume root — the format itself never carries a leading slash), and this collector passes that raw
path straight through with no normalization. **Any hard-exclude prefix check written with a leading
slash (`"/private/var/db/"`) silently matches zero rows.** Per the Real-Host Verification Gate, this
is invisible: no exception, no test failure, a plausible-looking "no rows matched, nothing here"
result — precisely the FSEvents-parser-rejects-DLS3-silently failure mode this file has already hit
twice.

**Every hard-exclude prefix specified below is written and MUST be implemented without a leading
slash** (`"private/var/db/"`, not `"/private/var/db/"`). This is orthogonal to the EXISTING
`noise-rules.json`/`NoiseClassifier` glob mechanism, which is **not** affected by this trap — its
`CompiledRule.Compile` fast path (`NoiseClassifier.cs` lines 643–658) already strips the glob's
leading `**/` into a `Prefix` with no leading slash (confirmed by reading the code: `Prefix =
glob[3..^2]`), so the two existing shipped rules (`mac-caches`, `mac-private-var-folders`) already
match no-leading-slash FSEvents paths correctly today. The trap is specifically for any **new,
hand-written `StartsWith` check added directly inside `FsEventsCollector.cs`** for the hard-exclude
step below — that code has no such safety net, and it is new code being written in this pass.

**Required implementation discipline, non-negotiable:** every new hard-exclude prefix constant added
in step 2 below must ship with an assertion that it removes a **non-zero** count on a real sweep
before being called done — mirrored in the unit test (§(d)) and the real-host check (§(e)). "It
compiled and the count went down" is not sufficient; "it compiled, the count went down, AND I can name
how many rows each individual rule removed" is the bar, matching this file's own existing disclosure
idiom (`context.Footprint.Record` after every skip).

### (c)1 — Step 1: aggregate to one row per `(volume, path)` — unchanged design, reframed as 2x not "the fix"

Design is unchanged from the original pass — this remains correct and is the necessary foundation
everything else in this section is measured against:

**Where:** `src/ForenSight.Modules/macos/FsEventsCollector.cs`, in `Collect()` — accumulate every
parsed record across every file into a dictionary keyed by `(volume, path)`, emit one `Fact` per key
after all files are read, instead of the current one-`Fact`-per-record `ToFact` call.

**Per-key accumulator:** `rawFlagsUnion` (OR-accumulated), `firstEventId`/`lastEventId` (running
min/max), `recordCount`, `lastIsDirectory` (from the highest `EventId`), `createdSeen`/`removedSeen`
booleans, `sourceFiles` (`HashSet<string>`), `lastDlsVersion`.

**Emitted fact per key:** `path`, `item_type` (`"File"`/`"Directory"`, decoded from
`lastIsDirectory`), `event_flags_decoded` (`FsEventsParser.DecodeFlags(rawFlagsUnion)` — reuse as-is,
decoding a unioned bitmask already lists every flag name that appeared), `event_flags_raw` (hex of the
union), `record_count`, `first_event_id`/`last_event_id`, `created_then_deleted` (`"Yes"` when both
`createdSeen && removedSeen`, else omitted — never `"No"`), `source_log_files` (joined, capped and
disclosed if large), `volume`, `dls_version` (of the last record), `risk_indicator` (ordered lookup:
created-then-deleted → deleted → known user-content root via `Common.DocumentRoots.LabelFor` → null).

**Nothing invented, nothing lost below the path level** — same reasoning as before: `record_count`,
the flag union, and the event-id span are exact aggregates over the complete stream; per-event rows
are not kept separately, mirroring the auditd/sudo precedent (§2c: decode sub-records into the merged
row, don't also keep them as rows).

**Interaction with the separate report-scale plan, restated:** this still happens at collection,
before `facts.json` is written — flag to whoever owns that plan that FSEvents contributes one row per
distinct path to `facts.json` after this item, not one row per event, and that even after aggregation
the ceiling is **668,094** rows on this real host, not the low tens-of-thousands the original version
of this plan assumed. Steps 2–3 below are what gets it under that ceiling.

### (c)2 — Step 2/3: reasoned buckets, built from the real per-path composition — replaces the original flat list

The coordinator's own simulation cut the aggregated 668,094 down to 10,621 by applying 25 fragments in
sequence and was explicit that the fragment *list* was chosen to find the ceiling, not to dictate
policy. Read individually against real sampled paths on this host (samples pulled directly from the
real `facts.json` during this revision, not assumed), the buckets sort into four different treatments,
not one flat hard-exclude list. **The four judgment calls the coordinator asked for are answered
inline, in place, rather than as a separate list at the end.**

**A — Hard-exclude at collection (§2a: not suspect-writable without an existing privilege-escalation,
or provably machine-generated bookkeeping with no authored content, confirmed by real sampling):**

| Bucket | Real evidence | Call and why |
|---|---|---|
| `private/var/db/` | Root-owned OS state databases. | **Hard-exclude.** Unchanged reasoning from the original pass. |
| `private/var/root/` | Root's own home directory. | **Hard-exclude.** Same reasoning as `/var/db` — not suspect-writable without root already. |
| `System/Library/` (broadened from the original's narrower `AssetsV2`-only prefix — measured on this host at 1,802 aggregated rows, small either way) | Apple-managed OS resources on the read-only-ish System side. | **Hard-exclude.** |
| `Library/Application Support/AddressBook/` | Sampled: 100% of inspected rows are `Sources/<GUID>/Metadata/<GUID>:ABInfo.abcdi` — Apple's own Contacts database bookkeeping, not a contact's content. **This is the single largest identified bucket by raw event count (357,093 of 1,370,460 raw events — 26% of the whole artifact).** | **Hard-exclude.** A person's actual contacts are a different, dedicated artifact (if not already collected, that's a separate module question, out of scope here) — FSEvents churn about the database's own internal bookkeeping files is pure meta-noise, same class as the already-solved Spotlight-generation duplication from round one. |
| `Library/Application Support/Knowledge/` | Exactly `knowledgeC.db`/`-wal`/`-shm`/`-journal` — **this is the SAME file `MacExecutionUsageCollector`'s "App Usage" sub-artifact already reads and sessionizes properly.** | **Hard-exclude.** FSEvents about a file another collector already parses correctly is provably redundant, not lost evidence — the App Usage sub-artifact is the place this activity is actually represented. |
| `Library/Application Support/CrashReporter/` | Crash dumps. | **Hard-exclude** — CLAUDE.md's own EXCLUDE list names "generic system crash dumps" explicitly. |
| `Library/Biome/` | Sampled: 100% Apple's own on-device-intelligence internals — `compute/sessions/.../bookmarks/{client,server}/com.apple.{proactived,duetexpertd,corespotlightd,ModelCatalogAgent}/...`, `streams/restricted/{Siri.Remembers.AudioHistory,Autonaming.Messages.MessageIds,App.DocumentInteraction}/...`, `tmp/.tmp.*`, `sync/pendingBatches/*.ORC`. | **Hard-exclude the FSEvents churn about Biome's own storage** — a person cannot "hide" anything by writing into the OS's own behavioral tracker's internal files, so this is OS-talking-to-itself by the §2a test. **But flag prominently, per the coordinator's own instinct:** the stream names sampled here (`Autonaming.Messages.MessageIds`, `Siri.Remembers.AudioHistory`, `App.DocumentInteraction`) are exactly the kind of on-device pattern-of-life data APOLLO (Sarah Edwards) is built to parse from Biome/CoreDuet. **Biome's actual CONTENT is a real, distinct forensic artifact family that this codebase does not currently collect at all, and deserves its own proposal and its own Gateway Review** — that is a genuinely new artifact family (a new binary-format/database parser), not something to build inside an FSEvents cleanup pass. Recorded here as a forward pointer, not built. |
| `opt/homebrew/` | Measured on THIS real, current host: only **10** aggregated rows remain by the time this rule is reached in the chain (far smaller than the stale 2,786-raw-event figure the original plan cited from the 2026-09-06 baseline). | **Hard-exclude, low priority** — matches the existing `SystemPathExclusions.DependencyCacheFragments` precedent (package-manager runtime state), now confirmed negligible in volume on real data, so this is a cheap, safe inclusion rather than a load-bearing one. |
| `node_modules/`, `.npm/`, `.cache/`, `.dotnet/`, `.nuget/` | Machine-generated dependency-manager trees. | **Hard-exclude** — exactly the existing `SystemPathExclusions.DependencyCacheFragments` reasoning ("nobody authored these files"), just extended to FSEvents. **Reuse that list's fragments directly rather than re-deriving them** (see (c)4). |
| `Library/Logs/CrashReporter/` | Same as the `Application Support/CrashReporter` bucket above, a second location for the same artifact type. | **Hard-exclude**, same reasoning. |
| Apple-bundle-id sandboxed containers — `Containers/com.apple.*/` and `Group Containers/group.com.apple.*/` | Measured by extracting the bundle-id segment for every real `Containers/` row on this host and ranking by frequency: dominated by `com.apple.Batteries.BatteriesAvocadoWidgetExtension` (1,751), `com.apple.geod` (1,663), `com.apple.photolibraryd` (894), `com.apple.mediastream.mstreamd` (781), `com.apple.corerecents.recentsd` (619), `com.apple.wallpaper.agent`, `com.apple.routined`, `com.apple.UsageTrackingAgent`, dozens more `com.apple.*` widget/daemon/Siri-metrics containers. | **Hard-exclude, scoped to the `com.apple.*` bundle-id namespace specifically — not the whole `Containers/`/`Group Containers/` tree.** This is the native-signal answer to judgment call 3 below (§(c)3). |

**B — Explicitly reuse an EXISTING rule mechanism rather than inventing a new denylist (§2b: prefer a
native/already-curated signal over a fresh hand-built list) — see (c)4 for exact wiring:**

- **Browser-internal plumbing.** Sampled every distinct third-level subfolder under
  `Application Support/BraveSoftware/Brave-Browser/`: dominated by `Local State` (5,128), `IndexedDB`
  (3,037), `Service Worker` (993), `Preferences` (948), `Network Persistent State` (855),
  `WebStorage` (478), `BraveWallet/<version>` (the extension's own versioned component folders, 408
  each — not the wallet's key material), `Cookies-journal` (312), `TransportSecurity` (237),
  `ads_service`, `Local Extension Settings`, `adblock_cache`. This is the exact class of file
  `SystemPathExclusions.BrowserInternalFragments` was already written to exclude for other modules —
  **extend that shared list** (a handful of new fragments: `service worker`, `indexeddb`,
  `webstorage`, `network persistent state`, `local state`, `ads_service`, `local extension
  settings`, `-journal` suffix) and reuse it for FSEvents rather than writing a second, parallel
  Brave/Chrome-specific list. **Do not exclude the browser's own `Cookies`/`History`/`Bookmarks`/
  `Login Data` files this way** — those are the files the browser module reads as primary evidence,
  and an FSEvents record of when one was last written is a legitimate corroborating timeline signal
  that must stay visible.
- **Music-production/creative-app vendor churn.** `Containers/`/`Application Support/` rows for
  `Native Instruments` (2,030), `GForce` (1,776), `iZotope` (731), `MeldaProduction` (711),
  `Universal Audio` (515), `Line 6` (503), `Kilohearts` (152), `Avid` (152), and `iwallpaper`
  (`com.macosgame.iwallpaper`, also seen directly under `Containers/`) are **already named,
  already-reasoned-about vendor rules in `noise-rules.json` today** (`mac-doc-avid`,
  `mac-doc-gforce`, `mac-doc-izotope`, `mac-doc-meldaproduction`, `mac-doc-helix-native` [Line 6],
  `mac-doc-ngl-logs`, `mac-doc-iwallpaper`, `mac-doc-audio-plugins`, `mac-doc-spitfireaudio`,
  `mac-doc-ilifemediabrowser`) — currently scoped `sub: "Document Content"` only. **Add a sibling
  entry per existing rule with the same `glob` and `sub: "macOS FSEvents"`** rather than widening
  `NoiseRule.Sub` to accept a list (that's a schema change rippling through `CompiledRule`/
  serialization for a problem a duplicate row solves just as well, and more safely). This is a
  reuse-first fix, not a new judgment call — the vendor-noise decision for these exact directories
  was already made; this only extends its reach to a second sub-artifact.

**C — Explicitly NOT touched — visible, no rule at all, because these are the exact artifact classes
CLAUDE.md's Forensic Relevance Standard §1 names as HIGH PRIORITY:**

Sampled directly under `Library/Application Support/`: **`Bitcoin`** (340 raw rows — a Bitcoin Core
wallet data directory), **`Exodus`** (102 — a crypto wallet app), **`VeraCrypt`** (183 — encrypted
container tooling), **`Signal`** (229) and **`Telegram Desktop`** (143) — messaging clients,
**`TorBrowser-Data`** (186), **`Tunnelblick`** (270 — VPN config), **`qBittorrent`** (413 — torrent
client), **`Dropbox`** (2,757), **`OneDrive`** (188), **`CloudDocs`** (2,772 — iCloud Drive).
**None of these gets a rule, of either kind, in this pass.** This directly answers judgment call 1
below: any blanket rule over `Application Support` would have hidden FSEvents activity about a
Bitcoin wallet, a VeraCrypt container, and a Signal/Telegram message store — exactly the outcome the
coordinator's warning was pointing at, now confirmed by real sampling rather than guessed at.

**D — Classify-and-hide (§2a: suspect-writable, high-churn, but not safe to remove from `facts.json`
entirely) — the remaining large buckets:**

| Bucket | Why classify, not hard-exclude |
|---|---|
| `private/var/folders/` | **Unchanged from the existing shipped rule (`mac-private-var-folders`) — do not touch it, do not promote it to hard-exclude.** This is macOS's per-process `$TMPDIR`; every sandboxed app's own temp files, and this very ForenSight run's own `forensight-osartifacts-integrity-*` scratch directories, land here — confirmed directly in this host's own sampled paths. It is the textbook §2a "could a suspect have put something here" YES case, at real volume (this was the single largest bucket in the coordinator's simulation at 369,266 aggregated rows). It is already correctly classified today; this item's only obligation to it is making sure the aggregated `Fact` this step 1 now emits still carries a `path` field the existing rule can match (it does — same field name, same shape). |
| Non-Apple-bundle-id sandboxed containers — `Containers/com.microsoft.Word/`, `Containers/com.docker.docker/`, `Containers/com.adobe.accmac.ACCFinderSync/`, and any other third-party bundle id under `Containers/`/`Group Containers/` | This is judgment call 3, answered: unlike the Apple-namespace containers (hard-excluded above), a third-party app's own sandbox container **can** hold something worth seeing — Word's container can hold autosave/recovery copies of a document, Docker's holds a record of what containers ran. Real sampling also surfaced `Group Containers/group.com.apple.iCloudDrive/File Provider Storage/DownloadStage/content-*.jpg` — actual staged iCloud Drive file content — inside what would otherwise look like pure Apple daemon plumbing, which is exactly why the exclusion is scoped to the `com.apple.*` **bundle-id namespace**, a native, OS-assigned structural signal (§2b), rather than to the whole `Containers/` directory name. |
| The remainder of `Library/Application Support/` not otherwise named above (Steam, VMware Fusion, `com.apple.wallpaper`, `com.apple.sharedfilelist`, `com.apple.TCC`, `com.apple.ProtectedCloudStorage`, `FileProvider`, this developer's own `AvaloniaUI`/`Claude`/`Code`/`Microsoft`/`Google` entries, etc.) | **Not addressed in this pass at all — left fully visible, unclassified.** After the named hard-excludes (AddressBook/Knowledge/CrashReporter) and the reused browser/vendor rules are applied, re-measure what's actually left in this bucket on the real host before writing anything further. Per the Linux round-two precedent in the playbook ("11,570 → 11,570 — there is no meaningful system noise left to filter"), the correct response to an unmeasured residual bucket is to measure it in a round two, not to guess a catch-all rule now. |

**Explicitly declined, with reasoning — judgment call 4:** `.claude/` (895 rows in the coordinator's
simulation) and `private/tmp/claude-*` (3,019 rows) are **this specific operator's own dev tooling
running on their daily-driver machine** (this very Claude Code session, and this very ForenSight
project's own build/test scratch dirs) — not a property of a forensic target. Writing a hard-exclude
or classify rule keyed on `.claude` or a `claude-` temp-directory fragment would be building policy
around one machine's development environment, exactly the trap this repo's own "VM is not the target
spec" principle exists to prevent (build for what a real target looks like; detect variants from data,
never bake in the host's own quirks). **No rule is written for this bucket.** It will remain visible
in a re-run of this same development machine — that is correct, not a bug, and is a known, named,
disclosed exception to the acceptance number in §(e) below, not silently absorbed into it.

**Also explicitly not re-examined in this revision, because they were never in question:** the two
existing unscoped rules `mac-caches` and `mac-private-var-folders` stay exactly as they are — this
revision only adds new rules and reasons about new buckets, it does not touch what was already
working.

### (c)3 — The four judgment calls, answered directly

1. **`~/Library/Application Support` (35,289 aggregated rows in the coordinator's ceiling
   measurement)** — **not a blanket exclude.** Answered above in buckets A (AddressBook/Knowledge/
   CrashReporter, confirmed pure Apple bookkeeping by direct sampling), B (browser-plumbing and
   vendor-noise fragments, reusing existing shared lists), C (explicit never-touch list — Bitcoin,
   VeraCrypt, Signal, Telegram, Tor, Dropbox, OneDrive, CloudDocs, qBittorrent, Tunnelblick, Exodus),
   and D (everything else, left unclassified pending a round two measurement). A single rule over
   this whole path was never on the table once real sampling showed what actually lives there.
2. **`~/Library/Biome`** — hard-exclude the FSEvents churn about it now (OS-talking-to-itself, by
   direct sampling: 100% Apple internals, no authored content), **and separately flag its actual
   content as a real, currently-uncollected forensic artifact family** (APOLLO-class pattern-of-life
   data) that deserves its own proposal and Gateway Review — not built here, not silently dropped
   either, named explicitly as follow-on work.
3. **`~/Library/Containers` and `Group Containers`** — split by the bundle-id namespace, a native
   structural signal: `com.apple.*` hard-excluded (confirmed by frequency ranking: dominated by
   Apple's own widget/daemon/Siri/battery/photo-pipeline containers), everything else
   classify-and-hide (confirmed by sampling to include real third-party app state — Word, Docker,
   Adobe — and even genuine iCloud Drive staged file content nested one level deeper inside an
   Apple-namespaced Group Container).
4. **`private/tmp` + `.claude`** — no rule of either kind. This is the operator's own dev-machine
   contamination, explicitly and by name excluded from generalization per "VM is not the target
   spec," and will remain visible on a re-run of this specific machine as a known, disclosed
   exception.

### (c)4 — Where this actually gets wired, precisely

- **New file-local hard-exclude list in `FsEventsCollector.cs`** (a `private static readonly
  string[] HardExcludedPathPrefixes`, checked with ordinal `StartsWith` against the **no-leading-
  slash** raw path before a record is even added to the per-key accumulator dictionary in step 1):
  `private/var/db/`, `private/var/root/`, `System/Library/`, `Library/Application Support/
  AddressBook/`, `Library/Application Support/Knowledge/`, `Library/Application Support/
  CrashReporter/`, `Library/Logs/CrashReporter/`, `Library/Biome/`, `opt/homebrew/`, `node_modules/`,
  `.npm/`, `.cache/`, `.dotnet/`, `.nuget/` (the last five: pull the exact fragment spellings from
  `SystemPathExclusions.DependencyCacheFragments` rather than retyping them, so the two lists cannot
  drift). Plus a **bundle-id-aware check**, not a plain prefix: for any path matching
  `Users/*/Library/{Containers,Group Containers}/{group.}?<bundle-id>/...` or
  `private/var/root/Library/Containers/<bundle-id>/...`, extract `<bundle-id>` (strip the optional
  `group.` prefix) and hard-exclude only when it starts with `com.apple.`.
- **New `noise-rules.json` entries** (both changes are additive, `sub`-scoped, and do not touch the
  two existing unscoped rules): (1) extend `SystemPathExclusions.BrowserInternalFragments` with the
  handful of new fragments named in bucket B, then add ONE new rule,
  `{"id": "mac-fsevents-browser-plumbing", "os": "MacOS", "sub": "macOS FSEvents", "glob":
  "**/<fragment>/**", ...}` per fragment (or, cheaper, a single rule per already-existing fragment
  reused directly if the glob shape allows a shared prefix — implementer's call, but do not duplicate
  the fragment strings themselves into a second list); (2) for every existing `mac-doc-*` vendor rule
  named in bucket B, add a sibling entry with the identical `glob` and `sub: "macOS FSEvents"`.
- **Do not** add any of the above to `SystemPathExclusions.cs`'s existing `MacPrefixes` list directly
  — that list is consumed by file-scanning/content-extraction/carving modules, and several of the new
  FSEvents-only exclusions (AddressBook, Knowledge, Biome, CrashReporter) are not something those
  other modules should also start skipping without their own separate review.

### (d) Test to add — extends the original spec, adds the trap assertion

Same synthetic-record test file as originally specified (`FsEventsAggregationTests.cs`), covering the
same six cases (multi-record merge, `created_then_deleted` true/false, hard-exclude/classify
carve-outs) — **plus, mandatory, per the trap in (c)0:**
7. A synthetic record whose path is `"private/var/db/somefile"` (no leading slash, matching the real
   on-disk shape) → asserts it produces **zero** facts. A parallel assertion using
   `"/private/var/db/somefile"` (WITH a leading slash) should be added specifically to prove the test
   itself would catch a leading-slash regression — i.e. deliberately write the wrong-shape test input
   once and confirm it still gets excluded only if the implementation correctly normalizes, or
   document that the implementation intentionally does NOT accept a leading-slash input (matching what
   the collector actually emits) so this variant is expected to NOT match and stay visible — either
   way, this assertion must exist and must be checked against what `FsEventsParser`/`FsEventsCollector`
   actually emit on a real host, not assumed.
8. A synthetic `Containers/com.apple.geod/...` path → zero facts (Apple bundle-id namespace,
   hard-excluded). A synthetic `Containers/com.microsoft.Word/...` path → one fact, unclassified by
   the hard-exclude step (still eligible for classify-and-hide downstream, per bucket D).
9. A synthetic `Library/Application Support/AddressBook/Sources/.../ABInfo.abcdi` path → zero facts.
   A synthetic `Library/Application Support/Bitcoin/wallet.dat`-shaped path → one fact, fully visible,
   no noise_class — the explicit "must survive" case for bucket C.

### (e) Real-host verification — updated acceptance number

```bash
sudo dotnet run --project src/ForenSight.Cli -- scan --module crossplatform.deletedfiles \
  --module macos.artifacts.lab --target / --output ./verify-fsevents \
  --case-number 2026-CF-TEST --license <path-to-license> --lab
python3 -c "
import json
d = json.load(open('./verify-fsevents/facts.json'))
fse = [f for f in d if f['SubArtifact'] == 'macOS FSEvents']
print('total rows in facts.json (post-aggregation, post-hard-exclude):', len(fse))
print('visible (no noise_class):', sum(1 for f in fse if not f['Fields'].get('noise_class')))
print('created_then_deleted=Yes:', sum(1 for f in fse if f['Fields'].get('created_then_deleted') == 'Yes'))
# per-rule removal must each be non-zero — check the footprint log's disclosed counts, not just the total
"
```
**Required acceptance number, stated by the coordinator and adopted here: visible FSEvents rows must
drop from 1,370,460 to under ~15,000 on a re-run of this same machine.** Two things must both be true,
not just the total: (1) **every individual hard-exclude prefix and every new/extended noise rule must
show a non-zero removal count** in the footprint log — a rule that removes zero rows on the real host
is either wrong (leading-slash trap) or was solving a problem that doesn't exist on this host, and
either way must be investigated, not shipped silently; (2) the disclosed, expected exception in
§(c)2's declined bucket 4 (`.claude`/`private/tmp/claude-*`, ~3,914 rows on this specific host) is
allowed to remain visible and must be named in the verification writeup as a known, deliberate
non-reduction — do not describe the final number as "everything possible was filtered" when this
operator-specific residue is knowingly left in. Report the real before/after in
`docs/MACOS-VM-PROGRESS.md`'s round-two entry, including the per-rule breakdown, not just the total.

**Must survive, named — verify these are STILL VISIBLE, by name and count, before calling this
done:** every FSEvents row under `Bitcoin`, `Exodus`, `VeraCrypt`, `Signal`, `Telegram Desktop`,
`TorBrowser-Data`, `Tunnelblick`, `qBittorrent`, `Dropbox`, `OneDrive`, `CloudDocs`, and
`~/Library/Mobile Documents` — none of these has a rule written against it in this revision, and the
verification pass must positively confirm that remains true on the real host, not just assume it from
the design.


## Item 2 — Shell history order (newest first)

### Root cause (traced, not guessed)

`src/report-template/src/modules/facts-table.js`, the sort block at lines 706–729. When a table has
**no** row carrying a parseable `*_utc` timestamp (`anyDated` is false) and no `DEFAULT_SOURCE_FIELD`
and no `format` field, the `if (anyDated || defaultSource || anyFormat)` guard at line 718 is false
and the whole sort is **skipped** — rows stay in `facts.json`'s emission order. Shell history without
`EXTENDED_HISTORY` (the common case — confirmed on the dev host: 1,118 of the dev host's zsh commands
carry no timestamp at all) never sets `timestamp_utc` at all
(`MacShellHistoryCollector.BuildHistoryFacts`, `if (anyTimestamp) fields["timestamp_utc"] = ...`), so
`anyDated` is false and the table falls through to raw emission order — which is **oldest-first**,
because `sequence` is assigned ascending (`(i + 1).ToString()`) over `parsed`, which itself is built
by iterating `JoinContinuations(lines).TakeLast(MaxLinesPerFile)` in file order (oldest line first
among the kept tail).

When a shell history file DOES carry `timestamp_utc` (EXTENDED_HISTORY on), `anyDated` is true and
the existing `byRecency` sort at line 723 already sorts newest-first correctly — **this half of the
bug is already fixed by existing code**. The fix below only needs to cover the untimestamped case.

### Decision — fix in the report table's fallback sort, not at collection

Fixing at collection (reversing `sequence` to descending, or reversing the emitted list) would only
fix shell history, and would make the collector's own doc comment
("`sequence` is ... this ran after that ... order matches the position in time") read backwards for
anyone reading `facts.json` directly, which is the authoritative record. The report is a *display*
of `facts.json`, and `facts.json`'s own row order should stay the true event order — displays should
carry their own presentation. Also, per the task brief's preference: fixing in the report table
covers **every future untimestamped-but-ordered artifact**, not just shell history, because the
`sequence` field convention is generic (verified: it is currently emitted by **only**
`MacShellHistoryCollector.BuildHistoryFacts`, shared by Linux via delegation — grep confirms no other
collector uses a field named `sequence` today, so this fallback rule cannot misfire on anything that
exists yet, and is a small, generically-useful addition for the next collector that adopts the same
convention).

### Implementation

**File:** `src/report-template/src/modules/facts-table.js`.

1. Add a new detector alongside `anyDated`/`defaultSource`/`anyFormat` (near line 716–717):
   ```js
   const anySequence = facts.some((f) => f.Fields?.sequence != null && f.Fields.sequence !== "" && !Number.isNaN(Number(f.Fields.sequence)));
   ```
2. Widen the sort guard at line 718: `if (anyDated || defaultSource || anyFormat || anySequence) {`.
3. Add a tie-break comparator, used only when a row has no recency (`a.ts == null`) — i.e. it must
   run **after** `byRecency` in the chain so a mixed dataset (some rows timestamped, some not) still
   sorts dated rows correctly and only uses sequence to order the undated remainder:
   ```js
   const bySequenceDesc = (a, b) => {
     const as = Number(a.fact.Fields?.sequence);
     const bs = Number(b.fact.Fields?.sequence);
     if (Number.isNaN(as) || Number.isNaN(bs)) return 0;
     return bs - as; // descending — highest sequence (newest) first
   };
   ```
   and extend the `rowEntries.sort(...)` chain at line 725–728 to:
   ```js
   rowEntries.sort((a, b) =>
     (defaultSource ? pinned(a.fact) - pinned(b.fact) : 0) ||
     byRecency(a, b) ||
     (anySequence ? bySequenceDesc(a, b) : 0) ||
     (anyFormat ? formatRank(a.fact) - formatRank(b.fact) : 0));
   ```
4. Update the `orderNote` at lines 911–914 so the page states the rule honestly when it's
   sequence-based rather than clock-based (the report already states its ordering rule on the page,
   per the task brief — this must stay true):
   ```js
   const orderNote = [
     defaultSource ? `${defaultSource} (default browser) first` : null,
     anyDated ? "newest first" : (anySequence ? "most recent entry first (file order, no timestamps recorded)" : null),
   ].filter(Boolean).join(", ");
   ```

**Do not touch** `ShellHistoryFileReader.cs`, `LinuxShellHistoryCollector.cs`,
`MacShellHistoryCollector.cs`, or the `sequence` field's own ascending assignment — the collector-side
meaning of `sequence` (oldest = 1) is correct and must stay stable for anything reading `facts.json`
directly (exports, future tooling).

### Test to add

`src/report-template` currently has no visible JS unit-test harness referenced elsewhere in this
plan — check `src/report-template/package.json` for an existing test runner before adding one. If
one exists, add a test asserting: given facts with `sequence: "1".."5"` and no `*_utc` field, the
rendered row order is 5,4,3,2,1. If no JS test runner exists in this repo, do not introduce one for
a ~10-line change — instead add a synthetic case to whatever xUnit coverage already exists for
`MacShellHistoryCollector`/`LinuxShellHistoryCollector` asserting `sequence` is assigned ascending
(protects the *input* to this report-side fix from silently flipping), and verify the report-side
behavior manually in the real-host check below.

### Real-host verification

Open a real generated `report.html` (any recent `vm-results/macos/.../report.html`, or generate a
fresh one) for a host whose `.zsh_history`/`.bash_history` has no `EXTENDED_HISTORY` timestamps (the
dev host qualifies — confirmed 1,118 untimestamped zsh commands). Confirm: (1) the Shell Command
History table's top row is the operator's most recently run command (cross-check against
`history | tail -1` on that machine, or the last line of the raw `.zsh_history` file), (2) the
timezone/order note under the table header reads the new sequence-based text, (3) a table for an
artifact that DOES carry timestamps (e.g. Browsing History) is visually unchanged (still newest-first
by clock, not by sequence — this artifact has no `sequence` field at all so `anySequence` is false
for it and the new code path never engages).

---

## Item 3 — Pagination First/Last buttons

### Design

`src/report-template/src/modules/facts-table.js`, lines 805–838. Add "« First" and "Last »" buttons
around the existing Prev/Next, using the exact same `pageButton` helper (line 810) so styling,
`hover-glow`, and the `disabled:opacity-40` state are free. UI.md token compliance is automatic
because `pageButton` already uses the locked `border-border-rest`/`text-text-secondary` tokens — no
new class needed.

### Implementation

1. Add two more `pageButton` calls next to the existing two (line 806–807):
   ```js
   const firstBtn = pageButton("« First", () => setPage(0));
   const prevBtn = pageButton("‹ Prev", () => setPage(page - 1));
   const nextBtn = pageButton("Next ›", () => setPage(page + 1));
   const lastBtn = pageButton("Last »", () => setPage(Number.MAX_SAFE_INTEGER)); // setPage already clamps to pageCount - 1
   ```
2. Update the `pager` container (line 808) to include them in order:
   ```js
   const pager = el("div", { class: "no-print flex items-center gap-2 mt-3" }, [firstBtn, prevBtn, pageLabel, nextBtn, lastBtn]);
   ```
3. Update `setPage` (lines 825–838) to also disable the new buttons at the ends:
   ```js
   firstBtn.disabled = page === 0;
   prevBtn.disabled = page === 0;
   nextBtn.disabled = page >= pageCount - 1;
   lastBtn.disabled = page >= pageCount - 1;
   ```
   (add these two new lines beside the existing `prevBtn.disabled`/`nextBtn.disabled` lines).

No other change needed: `setPage`'s existing clamp (`Math.min(Math.max(0, next), pageCount - 1)`,
line 827) already makes `setPage(Number.MAX_SAFE_INTEGER)` land exactly on the last page without a
special case, and `pager.classList.toggle("hidden", ...)` (line 837) already hides the whole pager
(all four buttons) when there's only one page. The `no-print` class on `pager` already covers the new
buttons — nothing in the `beforeprint`/`afterprint` flush logic (lines 892–906) references button
count, only `matchedEntries`, so it is unaffected. The view-lifecycle `enter`/`exit` hooks (lines
944–972) reset `page = 0` on exit and call `setPage(page)`/`applyFilters()` on re-entry, which already
re-disables all four buttons correctly with no change needed there.

### Test to add

No existing JS test harness confirmed (see item 2) — skip a dedicated test for a 10-line, purely
presentational diff; this is exactly the class of change item 2's "if no runner exists, don't add
one for a small change" reasoning also covers. Verify manually per below.

### Real-host verification

Open any generated `report.html` for a sub-artifact with more than one page of rows (e.g. macOS
Spotlight Store, or the file activity timeline on the Windows verify sweep — anything over 250 rows
at `PAGE_SIZE`). Click "Last »" and confirm it jumps to the final page and both "Last »" and "Next ›"
become disabled there; click "« First" from any page and confirm it returns to page 1 with "« First"
and "‹ Prev" disabled. Confirm the print path is unaffected: `Cmd+P` / print-preview on that page
should still show every matched row across the exhibit (unchanged from before this item), not just
the visible page.

---

## Item 4 — "Downloads Without Source URL" (macOS quarantine)

### (a) What tier-1/open-source tools do — measured, with citations

- **`LSQuarantineTypeNumber`** (present in the `LSQuarantineEvent` table this collector already
  queries, but **not currently selected** — the `SELECT` at
  `MacExecutionUsageCollector.cs` lines 272–277 omits it entirely) has a confirmed, documented enum,
  cross-checked against the real archived Apple SDK header:
  `0 = kLSQuarantineTypeWebDownload`, `1 = kLSQuarantineTypeOtherDownload`,
  `2 = kLSQuarantineTypeEmailAttachment`, `3 = kLSQuarantineTypeInstantMessageAttachment`,
  `4 = kLSQuarantineTypeCalendarEventAttachment`, `5 = kLSQuarantineTypeOtherAttachment`.
  https://nixhacker.com/security-protection-in-macos-1/ ,
  https://github.com/phracker/MacOSX-SDKs/blob/master/MacOSX10.6.sdk/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/LaunchServices.framework/Versions/A/Headers/LSQuarantine.h
  A later value, `LSQuarantineTypeSandboxed`, also circulates for newer macOS per plaso's parser —
  the enum is not frozen at 6 on modern hosts:
  https://plaso.readthedocs.io/en/latest/_modules/plaso/parsers/sqlite_plugins/ls_quarantine.html
- **`com.apple.quarantine` xattr** is confirmed colon-separated `flags(hex);timestamp(hex);agent;UUID`
  (worked example: `00C1;607842eb;Brave;F643CD5F-6071-46AB-83AB-390BA944DEC5`).
  https://karol-mazurek.medium.com/snake-apple-vii-antivirus-0a57acc10185 ,
  https://eclecticlight.co/2021/12/11/explainer-quarantine/
- **`com.apple.metadata:kMDItemWhereFroms`** is confirmed as a binary plist array of URL strings —
  download URL then referrer, e.g. the Webex.dmg example at
  https://dfir.ch/posts/macos_extended_attributes/ . Not every browser writes it — Firefox historically
  did not: https://bugzilla.mozilla.org/show_bug.cgi?id=337051 .
- **UUID xattr ↔ `LSQuarantineEventIdentifier` DB row correlation is a real, documented technique**
  (Eclectic Light Company: https://eclecticlight.co/2017/12/11/xattr-com-apple-quarantine-the-quarantine-flag/ ;
  Magnet's own blog on why AXIOM added extended-attribute parsing — "more context as to how a file
  arrived on the system... whether via web download or AirDrop":
  https://www.magnetforensics.com/blog/what-upcoming-mac-artifacts-and-features-you-can-expect/).
  **But it is not universal practice**: AutoMacTC's quarantine module
  (`mod_quarantines_v102.py`, verified via a direct fork mirror since CrowdStrike's original repo
  URL now 404s: https://github.com/shmz/automactc/blob/master/modules/mod_quarantines_v102.py) reads
  **only** the DB — it never walks the filesystem for the xattr and never performs this correlation.
  **Conclusion: DB-only collection (this collector's current architecture) is itself a legitimate,
  precedented baseline. The xattr/WhereFroms correlation is a value-add AXIOM does, not something
  every tool does — treat it as optional enrichment, not a defect that this module is missing it.**

### (b) The decision

**Do the cheap, high-value DB-only enrichment now. Defer the filesystem xattr/WhereFroms
correlation. Explicitly decline code-signature/notarization verification.**

Reasoning against the Forensic Relevance Standard:

1. **`LSQuarantineTypeNumber` is already-collected-but-unused data being thrown away.** The query
   already reads this table; adding one column to the `SELECT` and decoding it is the single
   highest-value, lowest-risk change here — it turns "Downloads Without Source URL" from four bare
   columns into a table with a real classification (web download vs. AirDrop-adjacent vs. email vs.
   IM vs. calendar attachment vs. other), at zero new I/O and zero new risk.
2. **The xattr/WhereFroms correlation is a genuinely new mechanism, not a fix to this module's
   existing query.** `LSQuarantineEvent` carries **no local file path column** — there is nothing in
   this table to join a file's xattr back to, except by *independently walking the filesystem*
   looking for files carrying `com.apple.quarantine`, decoding each one's UUID, and matching it
   against `LSQuarantineEventIdentifier`. That is a filesystem walk with a new native-interop
   dependency (there is no `getxattr`/`listxattr` reader anywhere in `src/ForenSight.Modules/common/`
   today — confirmed by directory listing), not a query-shape change. **This plan does not build it.**
   It is flagged below as a candidate for its own, focused follow-up — not because it's a new
   *artifact family* (it's still "download provenance," the same family this module's gateway
   already covers) but because it is a materially bigger, riskier change (new P/Invoke surface, a
   filesystem walk correlated against a DB previously read standalone) than "fix an under-used
   sub-artifact," and deserves its own real-host measurement pass before being designed in detail.
   **No new Gateway Review is required if it is built later** — same artifact family, extending an
   approved module — but it should get its own planning pass, not be bundled into this one.
3. **Code-signature/notarization verification is explicitly declined, and DOES need its own Gateway
   Review if ever proposed.** Gateway #15 modules may not spawn child processes
   (`OsArtifactsCliIntegrityTests.No_gateway15_module_spawns_a_child_process`), which rules out
   shelling to `codesign`/`spctl`. The only remaining route — hand-parsing the Mach-O
   `LC_CODE_SIGNATURE` superblob (CDHash, embedded CMS/PKCS7 certificate chain) directly — is a
   substantial new binary-format parser, comparable in scope to a new artifact family
   ("Code Signature / Notarization Verification"), not an extension of quarantine parsing. This is
   out of scope for this item and is **not** covered by the existing gateway's "extending doesn't
   need re-approval" carve-out — it would need its own Gateway Review, per the brief's own framing of
   what counts as "genuinely new."

### (c) Implementation — DB-only enrichment

**File:** `src/ForenSight.Modules/macos/MacExecutionUsageCollector.cs`.

1. **Widen the `SELECT`** at lines 271–277 to add `LSQuarantineTypeNumber`:
   ```sql
   SELECT LSQuarantineTimeStamp, LSQuarantineAgentBundleIdentifier, LSQuarantineAgentName,
          LSQuarantineDataURLString, LSQuarantineOriginURLString, LSQuarantineTypeNumber
   FROM LSQuarantineEvent
   ORDER BY LSQuarantineTimeStamp DESC
   LIMIT {RowCap};
   ```
   Read it in `ReadQuarantineAsync` (around line 279–286) as `reader.IsDBNull(5) ? (int?)null :
   reader.GetInt32(5)`.

2. **Add a decoder** (new `private static string? QuarantineTypeLabel(int? typeNumber)` near
   `DownloadCategory`, same file):
   ```csharp
   internal static string? QuarantineTypeLabel(int? typeNumber) => typeNumber switch
   {
       0 => "Web Download",
       1 => "Other Download",
       2 => "Email Attachment",
       3 => "Instant Message Attachment",
       4 => "Calendar Event Attachment",
       5 => "Other Attachment",
       null => null,
       _ => $"Unrecognized type {typeNumber}", // e.g. LSQuarantineTypeSandboxed on newer macOS — never guessed at, disclosed as unrecognized rather than silently mapped
   };
   ```

3. **Add an "Arrival Method" derived field**, reusing the SAME bundle-id/agent-name data already on
   every row (`responsible_app_bundle_id`, `responsible_app_name`) — no new I/O:
   ```csharp
   internal static string? ArrivalMethod(string? bundleId, string? appName)
   {
       if (string.Equals(bundleId, "com.apple.sharingd", StringComparison.OrdinalIgnoreCase))
           return "AirDrop";
       if (string.Equals(bundleId, "com.apple.Safari", StringComparison.OrdinalIgnoreCase))
           return "Safari";
       if (bundleId?.StartsWith("com.google.Chrome", StringComparison.OrdinalIgnoreCase) == true)
           return "Chrome";
       if (bundleId?.Contains("firefox", StringComparison.OrdinalIgnoreCase) == true)
           return "Firefox";
       if (string.Equals(bundleId, "com.apple.MobileSMS", StringComparison.OrdinalIgnoreCase))
           return "Messages";
       if (string.Equals(bundleId, "com.apple.mail", StringComparison.OrdinalIgnoreCase))
           return "Mail";
       // Unknown/absent bundle id is itself a signal worth naming plainly, not guessing at —
       // e.g. curl/wget do not set com.apple.quarantine by default at all, so a file that arrived
       // via a CLI tool typically has NO row here in the first place; a row that exists with no
       // agent identity is unusual and should read as such, not as "AirDrop-like".
       return string.IsNullOrWhiteSpace(bundleId) && string.IsNullOrWhiteSpace(appName)
           ? "Unknown (no agent identity recorded)"
           : null; // falls back to responsible_app / responsible_app_name already on the row
   }
   ```
   **Verify the exact bundle ids on the real host before locking this list** — `com.apple.sharingd`
   for AirDrop is asserted in this plan from general macOS knowledge, not from a citation found
   during this research pass; confirm it against a real AirDropped file's quarantine row on the dev
   Mac (or accept `responsible_app_name`/`responsible_app` as the fallback display, which already
   exist and are already correct regardless of whether this lookup table is complete).

4. **Add both new fields to the `SubQuarantineNoUrl` fact** (the `Dictionary` literal at lines
   293–300):
   ```csharp
   ["arrival_type"] = QuarantineTypeLabel(typeNumber),
   ["arrival_method"] = ArrivalMethod(bundleId, appName),
   ```
   and to the `SubQuarantine` fact (lines 307–323) as well, for symmetry — the type number is present
   on every row regardless of whether a URL exists.

5. **§4C column pruning — do not add a "Risk Indicator" column for now.** The measured, cited
   evidence (`DiscloseMissingUrls`'s own comment, corroborated independently in
   `MACOS-VM-PROGRESS.md`: "`Downloads Without Source URL` was never a defect... AirDrop is the
   largest contributor... this round's independent recount... agreed almost exactly") shows this
   panel's rows are legitimately provenance-thin, not suspicious by default — most are AirDrop.
   Inventing a risk signal from `arrival_type`/`arrival_method` alone would be a heuristic dressed as
   a finding, which Severity's checksum-only-promotion rule (UI.md) exists to prevent generalizing
   into other fields. Leave severity/risk scoring to a future analyzer pass if a real triage need
   emerges; this item's job is turning an empty-looking panel into a classified one, not scoring it.

6. **`sender_name` was already pruned in round one** (`MACOS-VM-PROGRESS.md`, step 3, commit
   `299747c`) — do not re-add it or re-investigate; it is settled.

### (d) Test to add

`tests/ForenSight.Tests` — extend whatever existing test exercises
`MacExecutionUsageCollector.ReadQuarantineAsync` against a synthetic in-memory `LSQuarantineEvent`
table (the file's own doc comment confirms this pattern already exists: "unit-testable against a
synthetic in-memory DB carrying the real `LSQuarantineEvent` schema"). Add rows covering:
`LSQuarantineTypeNumber` = 0, 1, and an unrecognized value (e.g. 9) → assert `arrival_type` decodes to
`"Web Download"`, `"Other Download"`, and `"Unrecognized type 9"` respectively (never silently
dropped or mapped to a guess). Add a pure unit test for `ArrivalMethod` covering AirDrop/Safari/
unknown-agent cases directly (it's a pure function, no I/O — test it standalone per this codebase's
existing convention for pure helpers in this file).

### (e) Real-host verification

```bash
sudo dotnet run --project src/ForenSight.Cli -- scan --module macos.artifacts \
  --target / --output ./verify-quarantine --case-number 2026-CF-TEST --license <path> --lab
python3 -c "
import json
d = json.load(open('./verify-quarantine/facts.json'))
rows = [f for f in d if f['SubArtifact'] == 'Downloads Without Source URL']
print('rows:', len(rows))
from collections import Counter
print(Counter(f['Fields'].get('arrival_type') for f in rows))
print(Counter(f['Fields'].get('arrival_method') for f in rows))
"
```
Confirm every row now carries a non-null `arrival_type` (the field is present on every real row per
the schema — a null here would mean the SQL/column-index change is wrong) and that the
`arrival_method` distribution roughly matches the already-measured agent breakdown (AirDrop via
`sharingd` was 466 of 1,212 on the original measurement host — expect a similar majority share on
whatever host this is re-verified against, not necessarily the exact number).

---

## Item 5 — PII Aadhaar false positives

### (a) What's already built (read before changing anything)

This module has more false-positive defense already in place than the brief assumes — confirm this
before adding anything, so no duplicate mechanism gets built:

- `PiiEngine.AadhaarPattern` (line 386–388) already anchors the leading digit to `[2-9]` — **the
  UIDAI "never starts with 0 or 1" rule is already correctly implemented**, not missing.
  Confirmed: UIDAI reserves 0/1 as the first digit for future numbering-space expansion
  (https://en.wikipedia.org/wiki/Aadhaar , cross-checked at
  https://www.geeksforgeeks.org/dsa/how-to-check-aadhar-number-is-valid-or-not-using-regular-expression/).
  **No change needed here.**
- `\b...\b` word-boundary isolation is already enforced by the regex itself. **No change needed.**
- GUID-fragment suppression already runs for Aadhaar (`PiiEngine.cs` lines 534, 542–546) — a 12-digit
  run that is a substring of a matched RFC-4122 GUID is already rejected. **No change needed.**
- `IsPlaceholderDigitRun` already rejects all-one-repeated-digit runs ("000000000000",
  "111111111111", etc.) for Aadhaar (line 552–553). **No change needed for this specific case** — see
  (c)2 below for the one gap in it (sequential runs).
- **`ConfidenceTier` (`KeywordHashAnalyzerModule.cs`, lines 641–699) already implements proximity-
  keyword context detection**, including Aadhaar's exact keyword list: `"aadhaar", "aadhar", "uidai",
  "uid", "आधार"` (line 643) — matching the brief's own requested keyword list almost verbatim. **This
  already exists and must be reused, not rebuilt** — it is currently wired as a purely informational
  badge (`confidenceTier` field), never affecting severity. The fix below promotes this existing
  signal into the severity decision for one PII kind; it does not add a new proximity mechanism.
- Verhoeff confirmed as UIDAI's actual algorithm:
  https://singhprashant.in/writing/verhoeff-algorithm-aadhaar-validation ,
  corroborated at https://m2pfintech.com/blog/validate-aadhaar-numbers-using-the-verhoeff-algorithm-in-flutter/.
  Already correctly implemented (`Checksums.Verhoeff`, `Checksums.cs` line 72–89). **No change
  needed.**
- False-positive framing confirmed from a PII-detection-specific source: "the naive regex... matches
  10 billion possible numbers, including order IDs, transaction references, phone numbers... Verhoeff
  validation reduces false positives from billions of possible matches to essentially zero for random
  numeric strings" — https://crewcheck.in/learn/data-types/aadhaar-detection. Also notable: Microsoft
  Presidio ships an Aadhaar recognizer but disables India-specific recognizers **by default specifically
  to avoid false positives** (https://microsoft.github.io/presidio/faq/) — i.e. a major PII toolkit's
  own answer to this exact problem is "don't run it unscoped by default," which is closer to this
  plan's severity-downgrade approach than to a stricter regex.

### (b) The actual gap — why noise survives despite all of the above

Traced in `KeywordHashAnalyzerModule.cs` line 203:
```csharp
var severity = hit.ChecksumValid || CredentialKinds.Contains(hit.Kind) ? Severity.High : Severity.Medium;
```
Every Aadhaar-shaped match is **at minimum `Severity.Medium`**, whether or not its Verhoeff check
passed. Two compounding effects make this specific to Aadhaar and specifically bad:

1. **`Severity.Medium` (or above) is invisible to `NoiseClassifier` entirely** — not just exempt from
   the volume cap. `NoiseClassifier.Classify` (line 145): `if (fact.Severity is not null and not
   Severity.Low) { result.Add(fact); continue; }` — a Medium+ fact skips every path-based noise rule,
   the content-noise check, and the stale-date check, unconditionally. A Verhoeff-failing Aadhaar hit
   sitting inside a system log or cache file is therefore **never even eligible** for the noise toggle
   that already exists and would otherwise hide it, regardless of location.
2. **`Fact.Classification == FactClassification.ThreatAnomaly` (all PII Hit facts) also bypasses
   `ReportBudget`'s volume cap** (`ReportBudget.cs` line 245: `fact.Severity is not null and not
   Severity.Low || fact.Classification == FactClassification.ThreatAnomaly` — note the `||`, so this
   exempts PII Hit facts from the cap regardless of severity). This means severity alone does not
   reduce the report's overall row budget for these facts — but it is exactly the mechanism that
   controls whether the noise toggle can reach them, which is the actual, fixable lever here.

Aadhaar is the one PII kind where this matters because its checksum accepts **only ~90%** of random
runs are rejected (per this codebase's own comment, `Checksums.cs` line 79 — meaning ~10% of
*genuinely random* 12-digit `[2-9]`-leading runs still pass Verhoeff by chance), and its shape is the
loosest of the Indian identifiers in this file (a bare 12-digit run with optional grouping — no label
prefix required in the pattern itself, unlike `BankAccount`'s mandatory `a/c`/`acct` prefix or
`Ifsc`'s narrow 4-letter+literal-`0`+6-alphanumeric shape). Every other Indian PII kind in this file
is either checksum-gated by a real cryptographic check (`Gstin` has `Checksums.Gstin`), narrow enough
by shape alone to have a low natural false-positive rate (`Ifsc`, `IndianPan`'s fixed
`AAAAA9999A` letter/digit pattern), or already requires a label prefix inside the regex itself
(`BankAccount`). **This is why the fix is scoped to `PiiKind.IndianAadhaar` only** — widening it to
every Indian PII kind would be treating a per-kind judgment call as a pattern to apply mechanically,
which §2b explicitly warns against.

### (c) The decision — three changes, all scoped to Aadhaar, all additive (nothing is dropped)

**1. Tiered severity, consistent with UI.md's "Medium→High promotion is always a checksum, never a
heuristic" rule** — this fix does not violate that rule: it only ever *demotes* using a heuristic
(context absence), never *promotes* using one; the High tier still requires the checksum exactly as
today, with a checksum-plus-context requirement layered on top of it.

**File:** `src/ForenSight.Modules/analyzers/KeywordHashAnalyzerModule.cs`.

- Hoist the "nearby" proximity check out of `ConfidenceTier` (lines 677–699) into a standalone,
  reusable helper — do not duplicate the keyword-scanning logic:
  ```csharp
  private static bool HasProximityContext(PiiHit hit, string sourceText)
  {
      if (!ProximityKeywords.TryGetValue(hit.Kind, out var words)) return false;
      var window = ContextSnippet(sourceText, hit.Offset, hit.MatchedValue.Length) ?? "";
      return words.Any(w => window.Contains(w, StringComparison.OrdinalIgnoreCase));
  }
  ```
  and rewrite `ConfidenceTier` (line 692) to call it: `var nearby = HasProximityContext(hit,
  sourceText);` — same output, no behavior change to the existing badge, just de-duplicated.
- Replace the severity line (203) with a kind-aware helper:
  ```csharp
  private static Severity SeverityFor(PiiHit hit, string sourceText)
  {
      if (hit.Kind == PiiKind.IndianAadhaar)
      {
          if (!hit.ChecksumValid) return Severity.Low; // never dropped — see (2) below
          return HasProximityContext(hit, sourceText) ? Severity.High : Severity.Medium;
      }
      return hit.ChecksumValid || CredentialKinds.Contains(hit.Kind) ? Severity.High : Severity.Medium;
  }
  ```
  and call `var severity = SeverityFor(hit, value);` in place of line 203's inline ternary. Every
  other `PiiKind` is byte-for-byte unchanged behavior.

**Effect, mechanically:** a Verhoeff-failing Aadhaar-shaped hit becomes `Severity.Low`, which makes it
(for the first time) eligible for `NoiseClassifier`'s existing path-based rules — a false positive
sitting inside a system cache/log directory that already has a noise rule (e.g. the existing
`mac-caches`/Windows `WinSxS` families) is now hidden behind the same one-click toggle every other
system-noise fact already uses, **without deleting it**: `facts.json` keeps it, the report keeps it
one click away, and its `checksumValid: false` and `confidenceTier` fields stay exactly as they are
today so an examiner who does open the toggle can still see exactly why it's there and how much to
trust it. A Verhoeff-failing hit in a genuine user-content path is unaffected by any noise rule and
stays visible, just at Low severity instead of Medium — still visible, correctly deprioritized.

**2. One additional Stage-1 shape guard: reject sequential digit runs, alongside the existing
repeated-digit guard.** `IsPlaceholderDigitRun` already rejects "000000000000"/"111111111111"-style
filler; it does not reject "234567890123"-style sequential filler, which is an equally common
placeholder/test-data pattern and equally never a real issued Aadhaar number.

**File:** `src/ForenSight.Modules/analyzers/PiiEngine.cs`. Add near `IsPlaceholderDigitRun` (grep for
its definition — used at line 552 for Aadhaar and line 522 for cards):
```csharp
/// <summary>Ascending or descending run of consecutive digits ("234567890123", "987654321098") —
/// placeholder/test data, never an issued identifier, the same class IsPlaceholderDigitRun already
/// rejects for a run of one repeated digit.</summary>
internal static bool IsSequentialDigitRun(string value)
{
    var digits = value.Where(char.IsAsciiDigit).Select(c => c - '0').ToArray();
    if (digits.Length < 4) return false;
    var ascending = true;
    var descending = true;
    for (var i = 1; i < digits.Length; i++)
    {
        if (digits[i] != (digits[i - 1] + 1) % 10) ascending = false;
        if (digits[i] != (digits[i - 1] - 1 + 10) % 10) descending = false;
    }
    return ascending || descending;
}
```
Add `|| IsSequentialDigitRun(m.Value)` to the existing Aadhaar rejection check at line 552 (`if
(IsPlaceholderDigitRun(m.Value)) continue;` becomes `if (IsPlaceholderDigitRun(m.Value) ||
IsSequentialDigitRun(m.Value)) continue;`). **Scope this to Aadhaar only in this pass** — do not also
wire it into the card check at line 522 without separately confirming a sequential 16-digit card
number is equally implausible; that's a defensible follow-up, not part of this focused diff.

**3. File-location scoping — no new mechanism needed, confirm it now works as an emergent effect of
(1).** The brief asks whether PII hits are correctly scoped to user files vs. system files. Traced:
`BuildPiiFinding` already stamps `["path"] = SourcePath(source)` (the artifact's own path) on every
PII Hit fact — the data needed for location scoping already exists on the fact. Before this item, it
was moot for Aadhaar specifically because Medium severity made every Aadhaar hit invisible to
`NoiseClassifier`'s path rules regardless of location (see (b)1). After change (1), a Low-severity
(checksum-failing) Aadhaar hit automatically becomes eligible for every existing generic path-based
noise rule (the same ones item 1 extends for FSEvents) — **no new rule is required for this item**,
only confirm on the real host that it actually fires (see (d)/(e) below). A High/Medium
(checksum-passing) Aadhaar hit stays visible regardless of path, which is correct: a real,
checksum-confirmed Aadhaar number is meaningful evidence wherever it is found, and hiding it by
location would be exactly the kind of silent evidence loss this codebase's doctrine forbids.

**Other Indian PII kinds — explicitly decided, not changed:**

| Kind | Same false-positive class? | Decision |
|---|---|---|
| `IndianPan` | Narrow fixed shape (`AAAAA9999A`), no checksum implemented, but the letter+digit mix makes random-string collision far rarer than a bare 12-digit run. | **No change.** Revisit only if a real sweep measures actual PAN false positives — none has been reported. |
| `Gstin` | Has a real `Checksums.Gstin` validator already. | **No change.** Already checksum-gated like a "good" case. |
| `Ifsc` | Narrow shape (4 letters + literal `0` + 6 alphanumeric), no checksum, but the fixed literal `0` in position 5 is itself a strong structural filter. | **No change.** |
| `BankAccount` | Regex already requires a label prefix (`a/c`/`acc(t\|ount)?`/`no.`/`#`) in the match itself — context is structurally mandatory, not optional. | **No change** — this kind already has the property item 5 is adding to Aadhaar. |
| `UpiId` | Already gated by an NPCI PSP-handle allowlist (`UpiPspHandles.Contains(...)`, line 466). | **No change.** |
| `CreditCard`, `Phone` | Already narrow-shaped (13-19 digit card networks with IIN plausibility; asymmetric length rules for phone per the file's own "PRECISION ROUND 2" history) and not the artifact named in the brief. | **No change in this pass** — out of scope; the brief asked to keep this diff focused. |

### (d) Test to add

`tests/ForenSight.Tests` — extend the existing `PiiEngine`/`Checksums` test coverage (grep for
existing Aadhaar tests first — this codebase clearly already has fixture-driven PII tests given the
detail in the source comments):
1. A Verhoeff-**valid** Aadhaar-shaped value with `"aadhaar"` in the surrounding text →
   `SeverityFor` returns `High`.
2. The same value with no proximity keyword nearby → `SeverityFor` returns `Medium`.
3. A Verhoeff-**failing** Aadhaar-shaped value → `SeverityFor` returns `Low`, and it is still present
   in the returned `PiiHit` list (never dropped) with `ChecksumValid == false`.
4. `IsSequentialDigitRun("234567890123")` → true; `IsSequentialDigitRun("987654321098")` → true (both
   directions); a real-shaped non-sequential value → false; confirm it does not misfire on a
   Verhoeff-valid real-looking test fixture value.
5. An end-to-end test through `NoiseClassifier.Classify`: a synthetic Low-severity, Verhoeff-failing
   PII Hit fact whose `path` matches an existing system-noise rule → comes back with `noise_class`
   set. The same fact with a user-content path → comes back unclassified (still visible). This is the
   test that actually proves (c)3's "no new mechanism needed" claim is true rather than assumed.

### (e) Real-host verification

This module's inputs are text extracted from documents/logs on the host, not something that can be
manufactured cleanly on a real Mac/Windows/Linux box without planting synthetic test documents (which
the standing instruction in this environment says not to do without asking first). **Verification
route:** run the existing test suite (`dotnet test tests/ForenSight.Tests -c Release`) and confirm
green; then, if a real prior sweep's `facts.json` is available (e.g. the Windows or Linux baseline
already captured for other rounds), replay it in Python:
```python
import json
d = json.load(open("<some-existing-real-facts.json>"))
aadhaar = [f for f in d if f["Fields"].get("entityType") == "IN_AADHAAR"]
print("total Aadhaar hits:", len(aadhaar))
print("checksum-failing:", sum(1 for f in aadhaar if f["Fields"].get("checksumValid") == "False"))
```
against the OLD build to get the real "how many would move to Low" baseline for whatever host has
already been swept (Windows/Linux hosts can carry Aadhaar-shaped noise too — the mechanism is
OS-agnostic even though the identifier is India-specific), then rebuild and re-run the same scan to
confirm the checksum-failing count moved from Medium to Low and, where their path matches an existing
noise rule, picked up `noise_class`. If no host in this environment has ever produced a real Aadhaar
hit, say so plainly and rely on the unit tests in (d) — do not fabricate one.

---

## Item 6 — Filter bar must show every entity

### (a) How tier-1 forensic UIs handle high-cardinality facets

Magnet AXIOM's filter panel, X-Ways' filter bar, and Autopsy's tree-based faceting all share the same
shape for a field with many distinct values: a short, count-sorted "most common" list rendered
immediately, with the long tail reachable through a **search-within-the-facet** control rather than
by rendering every value as a standing widget — i.e. the same "sorted by count, top N visible,
type-to-narrow for the rest" pattern this plan proposes below. (This is general knowledge about
faceted-search UI conventions rather than something with a single citable forensic-tool doc — say so
plainly rather than over-cite a pattern that is genuinely industry-standard UI practice, not a
forensic-specific technique.)

### (b) The gap, traced exactly

`src/report-template/src/modules/data.js`, `qualifyingCategoricalFields` (lines 219–277). For a field
in `HIGH_VALUE_FILTER_FIELDS` (includes `entity_hits`, `entityType`, `matchKind`, `listName` — the
fields Document Text Extraction and Keyword Hits actually filter by) whose distinct-value count
exceeds `HIGH_VALUE_FIELD_MAX_DISTINCT` (24), only `sorted.slice(0, TOP_VALUE_CHIPS)` (top 15) is ever
kept (line 273) — the rest is **permanently discarded from this array**, not merely hidden; the
`omitted` count is the only trace that more exist. `categoricalFilter`
(`facts-table.js` lines 213–273) then renders exactly what it's given plus a static "+N more not
shown — use the search box" note (line 236–239) — there is no path back to the omitted values as
filter chips at all today.

### (c) The decision — keep two arrays, decouple the chart from the filter bar

**Do not remove the existing top-15-for-the-mini-chart behavior** — `componentStrip`'s donut/bar/
treemap chart (`facts-table.js` lines 355–388) already sizes itself off `picked.counts.length` and a
chart with hundreds of segments is unreadable regardless of this item; that part of the design is
correct today and out of scope. **Only the filter-bar chip control needs the full list**, and it
needs it lazily, not eagerly rendered.

**File:** `src/report-template/src/modules/data.js`.

1. In `qualifyingCategoricalFields`, at both truncation sites — the file-extension block (lines
   224–231) and the generic per-column block (lines 269–274) — additionally retain the **full**
   sorted array on the pick object, alongside the existing truncated `counts` (which stays as-is,
   unchanged, still consumed by the chart):
   ```js
   // byExtension block, replace the else-if branch:
   : { field: "file_name", label: "file type", readValue: fileExtensionOf, counts: sorted.slice(0, TOP_VALUE_CHIPS),
       allCounts: sorted, omitted: byExtension.counts.size - TOP_VALUE_CHIPS });
   ```
   ```js
   // generic block, replace the else-if branch:
   } else if (highValue) {
     out.push({ field: col, counts: sorted.slice(0, TOP_VALUE_CHIPS), allCounts: sorted, omitted: counts.size - TOP_VALUE_CHIPS });
   }
   ```
   `allCounts` is `undefined` on every pick that didn't truncate (small fields, and the two blocks
   above when they didn't hit the ceiling) — that's fine, the consumer below falls back to `counts`.

**File:** `src/report-template/src/modules/facts-table.js`.

2. Where controls are built (lines 626–637), pass the full array through, and build the color map off
   the full label set (not just the top 15) so a lazily-revealed chip gets a stable, pre-assigned
   color instead of `categoricalColorFor(i)`'s positional fallback:
   ```js
   const controls = picks.map((pick) => ({
     pick,
     readValue: pickValueOf(pick),
     control: categoricalFilter(
       pickLabel(pick),
       pick.counts,
       categoricalColorMap((pick.allCounts ?? pick.counts).map(([l]) => l)),
       pick.omitted ?? 0,
       pick.allCounts,
     ),
   }));
   ```

3. Change `categoricalFilter`'s signature and `render` (lines 213–262) to build the extra chips
   **lazily, on first click of a new "Show all N" control** — never eagerly, and never rebuilt on
   subsequent clicks:
   ```js
   function categoricalFilter(fieldLabel, countsDesc, colorMap, omitted = 0, allCountsDesc = null) {
     const state = { value: null };
     const buttons = [];
     let onChange = () => {};
     let expanded = false; // guards the lazy build below — never rebuild once expanded

     function sync() { for (const { btn, value } of buttons) btn.setAttribute("aria-pressed", String(state.value === value)); }
     function select(value) { state.value = value; sync(); onChange(); }

     function makeChip(entry, i) {
       const [label, count] = entry;
       const shown = entry.display ?? label;
       const color = colorMap?.get(label) ?? categoricalColorFor(i);
       const btn = el("button", { type: "button", class: "filter-chip inline-flex items-center gap-1.5",
         "aria-pressed": String(state.value === label), title: shown === label ? null : label,
         onClick: () => select(state.value === label ? null : label) },
         [el("span", { class: "w-2 h-2 rounded-full shrink-0", style: `background:${color}` }), el("span", {}, shown), el("span", { class: "mono text-text-muted" }, count.toLocaleString())]);
       buttons.push({ btn, value: label });
       return btn;
     }

     function render({ includeAll }) {
       const chips = [];
       if (includeAll) {
         const allBtn = el("button", { type: "button", class: "filter-chip", "aria-pressed": String(state.value === null), onClick: () => select(null) }, "All");
         buttons.push({ btn: allBtn, value: null });
         chips.push(allBtn);
       }
       countsDesc.forEach((entry, i) => chips.push(makeChip(entry, i)));

       if (omitted > 0 && allCountsDesc) {
         const extraContainer = el("div", { class: "hidden w-full max-h-64 overflow-y-auto flex flex-wrap gap-2 p-2 mt-1 border border-border-rest rounded-lg" });
         const searchBox = el("input", { type: "search", placeholder: "Type to filter…",
           class: "hidden w-full mb-1 bg-bg-tertiary/40 border border-border-rest rounded-lg px-2 py-1 text-[12px] text-text-primary",
           onInput: (e) => {
             const q = e.target.value.toLowerCase();
             for (const node of extraContainer.children)
               node.classList.toggle("hidden", q !== "" && !node.textContent.toLowerCase().includes(q));
           } });
         const expandBtn = el("button", { type: "button", class: "filter-chip text-[11px]",
           onClick: () => {
             if (!expanded) {
               expanded = true;
               const frag = document.createDocumentFragment();
               countsDesc.length;
               allCountsDesc.slice(countsDesc.length).forEach((entry, i) => frag.appendChild(makeChip(entry, countsDesc.length + i)));
               extraContainer.appendChild(frag);
               searchBox.classList.remove("hidden");
               extraContainer.classList.remove("hidden");
             } else {
               extraContainer.classList.toggle("hidden");
               searchBox.classList.toggle("hidden");
             }
           } }, `Show all ${allCountsDesc.length.toLocaleString()} ›`);
         chips.push(expandBtn);
         chips.push(el("div", { class: "w-full" }, [searchBox, extraContainer]));
       }
       return el("div", { class: "flex flex-wrap items-center gap-2" }, chips);
     }

     return { state, fieldLabel, render, reset: () => select(null), onChange(fn) { onChange = fn; } };
   }
   ```

**DOM budget, stated explicitly:** zero extra DOM nodes at page load and at initial view-open beyond
today's top-15 chips — the expander button is the only new eager node per qualifying field. The full
remainder (`allCountsDesc.length - countsDesc.length` chips, which for Keyword Hits/Document Text
Extraction could be in the low thousands) is built exactly once, only after an investigator explicitly
clicks "Show all N", and never rebuilt on subsequent clicks (`expanded` guard) or across
`onViewLifecycle` enter/exit — `control.reset()` already calls `sync()`, which iterates the shared
`buttons` array by reference, so lazily-added chips participate correctly in reset/print without any
change to the `filterBar`/`componentStrip`/lifecycle code that consumes `control`. **If a real sweep's
distinct-entity count for Keyword Hits/Document Text Extraction turns out to be in the tens of
thousands rather than low thousands, measure the actual click-to-render time on that real host before
deciding whether to add pagination/virtualization inside the expander — do not pre-build that
complexity now (YAGNI) for a scale that hasn't been measured.**

**Print path:** unaffected — printing reads `matchedEntries` (the filtered facts), never the filter
chips themselves; the chips are an input control, not report content, and were never printed before
this change either.

### (d) Test to add

No existing JS test harness confirmed for this directory (see item 2's note) — verify manually per
below rather than introducing a new test framework for this change alone. If a JS test runner is
later added for other reasons, the two things worth asserting are: (1) clicking "Show all N" adds
exactly `allCountsDesc.length - countsDesc.length` new chip buttons and does so exactly once even if
clicked to expand/collapse repeatedly; (2) selecting a lazily-added chip filters the table exactly the
same way selecting a top-15 chip does (same `select`/`onChange` path).

### (e) Real-host verification

Generate a report against a real host with a Keyword Hits or Document Text Extraction result set
carrying more than 15 distinct `matchKind`/`entityType`/`listName` values (any of the existing macOS/
Windows/Linux `vm-results/` sweeps with a nontrivial PII/keyword hit count should qualify — check
counts first). Confirm: the filter bar shows the top 15 chips plus a "Show all N" control stating the
correct total; clicking it reveals a scrollable panel with every remaining distinct value, sorted by
count; typing into the "Type to filter…" box narrows the revealed panel without touching the top-15
row; clicking any revealed chip filters the table exactly like a top-15 chip; navigating away from the
view and back (sidebar click to another module and back) leaves the expanded panel and its selection
state consistent, not rebuilt or duplicated (open the browser dev tools element inspector and count
chip buttons before/after navigating away and back — the count must not change).

---

## Summary — dependency order to build in

1. **Item 1 (FSEvents)** — independent, highest value, needs a real macOS sweep to verify (main
   session's role per the playbook).
2. **Item 2 (shell history order)** and **Item 3 (pagination)** — independent of each other and of
   everything else; both touch `facts-table.js` but in disjoint functions (the row-sort block vs. the
   pager block) — build and verify separately, in either order, before item 6 touches the same file
   again.
3. **Item 4 (quarantine enrichment)** — independent collector change.
4. **Item 5 (Aadhaar severity)** — independent analyzer change.
5. **Item 6 (filter bar)** — build last among the report-frontend items since it's the largest diff to
   `facts-table.js`/`data.js`; rebasing it against items 2/3's already-landed changes to the same files
   is cheaper than the reverse.

**Needs the user's approval before coding, flagged explicitly:**
- Item 1's bundle-id-namespace split for `Containers`/`Group Containers` (§1(c)2 bucket A/D,
  judgment call 3) — hard-excludes `com.apple.*` sandboxed containers, classifies everything else.
  Confirm this is the intended boundary before it's built.
- Item 1's decision to leave the remaining `~/Library/Application Support` tail (bucket D) entirely
  unaddressed pending a round-two measurement, rather than writing a catch-all rule now.
- Item 1's decision NOT to write any rule for `.claude`/`private/tmp/claude-*` (judgment call 4) —
  confirm the operator agrees this operator-specific dev-tooling residue should stay visible on this
  machine rather than be special-cased away.
- Item 1's flag that `~/Library/Biome`'s actual content is a real, currently-uncollected forensic
  artifact family (APOLLO-class pattern-of-life data) worth its own future proposal and Gateway
  Review — this plan only hard-excludes the FSEvents *churn* about it, it does not collect it.
- Item 4 explicitly declines two possible extensions (filesystem xattr/WhereFroms correlation, code-
  signature/notarization verification) — confirm this scoping is acceptable before a future session
  proposes either as its own item.
