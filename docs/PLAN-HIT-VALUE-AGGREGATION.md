# Plan: one matched value is one row (hit aggregation by value)

Operator ask, 2026-11-14 (HANDOFF-ROUND8 §2.1): "One email shown in many different photos, one number shown in many photos: if the matched value comes again and again, even though the file name is different or the pic is slightly different, but the match is the same, we need to fix this." One matched value is one row, listing every place it was seen, in the Gallery and in the PII, Keyword and Regex hit tables.

Measured on `/Volumes/exFAT/ForenSight-runs/2026-11-14-round7/sweep/2026-CF-1117/facts.json`, streamed with python. Planned by Opus 5.5.

**Operator decisions (2026-11-18):** the operator said "continue" after the plan was delivered, so the recommended defaults below were adopted: option B, the `scoredAt` rescue, the strip loaded from `thumbs/`, bare and +91 numbers kept separate, repeated searches folded with a count. Any of these can be reversed on request.

## 1. Today

A hit's key is `HitKey(Kind, Value, ModuleId, SubArtifact, Where, FieldName, List)` (KeywordHashAnalyzerModule.cs:1033).
- `Where` is the file's SHA-256, else its path, else `fact:<index>` (L1052).
- So each different file is its own hit. Each pathless record (Spotlight, browser) is its own hit, and so is each field within it.
- `+917903315754`: 816 PII hits, all Low, 0 paths, 9 distinct snippets. The value sits in `contact_phone_numbers` and again in `other_properties` of the same records.
- Spotlight hits never have a path, because `SourcePathFields` (L1360) does not include `reconstructed_path`.

## 2. Grouping key (decision)

| Option | Key | Hits |
|---|---|---|
| Today | value, kind, list, module, sub-artifact, where, field | 26,232 |
| A | drop where | 7,845 |
| **B (chosen)** | **drop where and field: value, kind, list, module, sub-artifact** | **5,946** |
| C | value, kind, list (across all modules) | 5,724 |

**Why B and not C.**
- C saves only 222 rows.
- C would mix sources. The preview trust check (`ThumbnailStage.RefusePreview`) decides from the hit's source module whether its paths may be opened.
- The correlation `listOnly` rule reads `sourceSubArtifact` (CorrelationEngine.cs:416).
- The verdict's `DocText` and `TypedTerm` checks read `sourceSubArtifact` (CorrelationVerdict.cs:197-198).
- Under B every occurrence in a group shares the source module and sub-artifact, so all of these stay valid.
- The report merges across sources by value anyway: the old Hits-in-context view keys on value already, and the Gallery will after §8.

**Value normalisation stays as `NormValue`.** Email and UPI are lowercased, phone and similar numbers keep digits only, IBAN is uppercased with spaces removed, list hits are lowercased. A bare 10-digit number and its `91…` twin stay separate (37 pairs on this case).

### Modelled counts (2026-CF-1117)

| Hit type | Source sub-artifact | Today | After |
|---|---|---|---|
| PII | Spotlight Store | 21,549 | 3,159 |
| PII | Document Content | 3,873 | 2,492 |
| PII | Browsing History | 247 | 132 |
| Keyword | Document Content | 165 | 10 |
| Regex | Document Content | 141 | 56 |
| Keyword | Spotlight Store | 71 | 10 |
| Regex | Spotlight Store | 46 | 21 |
| All 21 sub-artifacts | | 26,232 | 5,946 |

- By hit type: PII 25,796 → 5,820, Keyword 236 → 20, Regex 200 → 84.
- `+917903315754`: 816 hits → 1, listing 816 records and 1,204 occurrences.
- Gallery: 233 tiles → 135 value cards, up to 10 photos per card.
- Severity after (PII): High 48 → 23, Medium 507 → 254, Low 25,241 → 5,565.
- The 5,000-row report cap hides about 17,000 PII hits today; after, both PII tables fit (2,492 and 3,328 rows).
- No group has more than 109 paths on this case.

## 3. Headline (strongest occurrence wins)

- **Rating stays per occurrence.** `HitRater.RatePii` and `RateList` are called once per occurrence with that record's own user-file flag and path, so "outside a user file drops one tier" still applies to each occurrence. `Track` only compares results. The finding is rebuilt from the winning occurrence, so `path`, `sourceSubArtifact`, `fieldName`, `contextSnippet` and `severity_basis` all describe that occurrence.
- **Ordering.** Higher severity, then higher confidence, then (new) a user-file occurrence over a non-user one.
- **Fix: pass the user-file flag on every call.** The regex call (L445) and the PII call (L476) do not pass it today. Pass `userFile` (regex: `userFile || typed`).
- **The co-occurrence lift moves into the rating.**
  - `coTerms` = distinct whole-word terms of list *l* across all fields of this record (`fieldMatches[factIndex]`).
  - Pass it to `RateList` where 0 is passed today, whole-word lists only.
  - `RateList` then gives Confirmed, plus one tier in a user file, capped at High, text "N distinct list terms in the same file" — identical to `CoOccurrenceTier` plus L586-601.
  - Delete that loop. The lifted occurrence becomes the headline.
  - Narrowing: the count is per record, not pooled across records sharing one path. Document text is one record per file, so nothing changes there.
- **Ceiling.** If a non-user occurrence out-rates a user-file one (only when confidence differs), the headline names the non-user file, which could drop a verdict `keyword` / `fin-number` row. The §10 replay must show the verdict unchanged; if it moves, add `inUserFile`.

## 4. Evidence kept (nothing lost)

Each group keeps a per-place record keyed by today's `WhereKey` (SHA, path, or `fact:i`): `{ Path, Records, Count, Pages, Sev }`.

| Field | Meaning |
|---|---|
| `occurrenceCount` | Total occurrences across all places. A byte-identical copy (same SHA at another path) is listed but not counted again. |
| `pathCount` | Distinct paths, including copies. **No cap** (`MaxAlsoPaths` deleted). |
| `alsoFoundAt` | Every other path, `"; "`-joined, never "and N more". `ScanRunner.AlsoFoundAtPaths` unchanged. |
| `recordCount` | Distinct pathless places (`fact:i`). |
| `records` | Record ids of pathless places: first of `record_id`, `item_id`, `url`, as `item_id 189312980`. Records with no id are counted and keep their snippet. |
| `occurrences` (JSON) | One entry per place: `{at, field, offset, page, sev, snippet}`. First 25 per place kept; every place listed. |
| `pages` / `firstPage` | Pages within the headline's place. |
| `scoredAt` (new) | Paths whose own occurrence was Medium+, other than the headline, including byte-identical copies of such a place. Feeds the rescue (§5). |

## 5. Rescue

- **Medium+ rescue.** `ScanRunner.cs:1748-1749` reads `scoredAt` instead of `alsoFoundAt`, so a path is saved only when its own occurrence was Medium+ (keeps M-FINDING-2). Today 450 paths are saved; `alsoFoundAt` would save 153 more Low ones. The `same_content_as` fallback (L1782) stays.
- **`NoiseClassifier.PathsWithFindings` (L306-316) is unchanged.** No severity bar, and `alsoFoundAt` is now complete.
- **Pathless records are still not rescued by a hit**, as today (needs Spotlight path support, §11).

## 6. Correlation

Hit projections join on `path` only (CorrelationTable.cs:1287-1289); the flagged-file chains (L399, 413, 522, 535) need one event per file. In `CorrelationEngine.Observe` (L247-252), after `ObserveProjection(fact, index, proj, noisy)`:

```csharp
// a value hit names every file it was seen in; each joins its own chains, as one hit per file did before
if (fact.ModuleId == "analyzers.keywordhash" && f.GetValueOrDefault("alsoFoundAt") is { Length: > 0 } also)
    foreach (var p in ScanRunner.AlsoFoundAtPaths(also))
        ObserveProjection(fact with { Fields = new Dictionary<string, string?>(f) { ["path"] = p } }, index, proj, noisy);
```

All events keep the same record index. Known change: byte-identical copies now also join chains. The verdict scores presence (`a.Rows > 0`), so only "+N more" text shrinks.

## 7. Previews (Gallery "seen in N photos")

In `ThumbnailStage.Attach` (Core/ThumbnailStage.cs:204-228), for each Medium+ hit: take the first `MaxStrip = 12` image-extension paths from `alsoFoundAt`, check each with `RefusePreview(fact, p, onTargetVolume)`, queue in `byPath` with a marked index (`~i`), each path rendered once. On assignment (L250-262) marked entries become `ThumbnailStrip = [{"path","file","w","h"}]` (JSON); the `Thumbnail` prefix keeps it hidden by the drawer's `PREVIEW_KEY`. Strip images load from `thumbs/`, not embedded in `report.html`.

## 8. Report (report-frontend)

- `next/screens/gallery-model.js:11-28`: tile key `kind|normalised value`; include records with `ThumbnailStrip` and no headline picture (cover = first strip image); `t.strip` = headline pictures + `ThumbnailStrip` entries, de-duplicated by file; `t.photos = strip.length`, `t.places = sum of pathCount || 1`.
- `next/views/archetypes/hits-gallery.js` `hitTile` (~L52-70): "seen in N photos" / "N files" when > 1; up to 6 small images, click zooms with that image's path as title.
- `next/screens/gallery.js:37`: footer "One card per matched value; its strip shows every picture it was seen in."
- `next/views/archetypes/hits-in-context.js:11`: each hit under every one of its paths (`[x.path, ...alsoFoundAt]`).
- `modules/alt-views/hits-in-context.js:21`: places = `num(pathCount) + num(recordCount) || 1`.
- `modules/field-labels.js:31-36`: `pathCount` → "Files"; add `recordCount` "Records", `records` "Found In Records", `scoredAt` "Also At (Medium or above)"; `occurrences` → "Each Place (where, field, page, context)"; add `occurrences` to `JSON_LISTS` (L183): `(x) => x.snippet != null && [x.at, x.field, x.page && "p." + x.page, x.snippet].filter(Boolean).join(" · ")`.

## 9. C# change list (analyzer-dev)

`src/ForenSight.Modules/analyzers/KeywordHashAnalyzerModule.cs`:
1. **L1033-1034 `HitKey`:** `HitKey(Kind, Value, ModuleId, SubArtifact, List)`.
2. **L1036-1047 `HitAgg`:** keep `Index, Count, Sev, Conf, Shown, User, Paths, Seen`; add `ShownWhere`, `Dictionary<string, Place> Places` (`Place { string? Path; int N; SortedSet<int> Pages; Severity Sev; }`), `Records` + set, `Scored` + set; drop group-wide `Pages`.
3. **L1049:** keep `MaxOccurrences = 25` (per place); delete `MaxAlsoPaths`.
4. **Near L1052:** keep `WhereKey`; add `RecordRef(Fact)`.
5. **L1073-1095 `Track(…, string where, …)`:** headline test `sev > g.Sev || sev == g.Sev && (conf > g.Conf || conf == g.Conf && user && !g.User)`, set `ShownWhere`; add every path uncapped, `RecordRef` when pathless; existing place with a different path = byte-identical copy (list, don't count); else increment `place.N` and `g.Count`, record page, raise `place.Sev`, add to `Scored` when Medium+, append to `Occ` while `place.N <= 25` with `at` and `field`.
6. **L425-478 `Track` calls:** new key, pass `WhereKey(fact, factIndex)`; pass `userFile` for regex (`|| typed`) and PII; compute per-record `coTerms` for whole-word lists.
7. **L586-601:** delete the co-occurrence loop (and `listSeverity` if unused).
8. **L1137-1167 `CoalesceHits`:** copies from `sha:` places in Document Content (Medium+ places' copies go into `Scored`); write §4 fields; footprint "one finding per distinct value per artifact; N occurrences across M places carried on it."; update the summary comments at L329-331 and L1029-1032.

Other files: `ScanRunner.cs:1748` reads `scoredAt`; `CorrelationEngine.cs:247-252` per §6; `ThumbnailStage.cs` per §7; `docs/HIT-SEVERITY-RULES.md` §3 one line; CLAUDE.md §2c one bullet; HANDOFF-ROUND8.

## 10. Tests

`tests/ForenSight.Tests/Functional/HitAggregationTests.cs`:
- `Same_email_in_40_different_photos_is_one_hit_listing_every_path` (pathCount 40, 39 in alsoFoundAt, occurrenceCount 40, 40 occurrences each with `at`).
- Replace `Pathless_records_are_each_their_own_place…` with `Pathless_value_in_382_records_and_two_fields_is_one_hit_with_record_ids` (recordCount 382, 382 ids, occurrenceCount 764; co-occurrence never pools across records).
- `Strongest_occurrence_is_the_headline_and_a_user_file_lifts_it` (both orders).
- `Equal_severity_prefers_the_user_file_occurrence` (PII and regex).
- `Same_value_in_two_source_sub_artifacts_stays_two_hits` (pins B).
- `ScoredAt_lists_only_medium_plus_occurrences`.
- Adjust `Byte_identical_copies…` (1 hit, pathCount 3, occurrenceCount 4), the keyword co-occurrence test (3 hits, "3 distinct list terms", alpha headline three.pdf, pathCount 2); rename `Copies_past_the_listed_cap…` → `All_paths_are_listed_uncapped` (201, no "more").

Other: `NoiseDropScoredFloorTests` (alsoFoundAt-only stays dropped; scoredAt kept); correlation flagged-file chain from an `alsoFoundAt` path; `ThumbnailStage` strip (refused and `.txt` excluded). Filter: `KeywordHash|HitAggregation|HitRater|NoiseDropScoredFloor|Correlation|Brief|Tripwire|ContentIdentity|Thumbnail`.

Report `npm test`: `test/gallery-model.test.mjs` (same value, two pictures → 1 tile, strip 2; strip-only record makes a tile); `field-json-lists.test.mjs` (`occurrences` lines); `alt-views-logic.test.mjs` (places = pathCount + recordCount).

**Gate (main session):** round-8 sweep vs 2026-CF-1117 (PII ~5,820, Keyword ~20, Regex ~84); verdict unchanged here and on the seeded Windows/Linux VM runs (SEIZE 77 / 62); correlation finding counts not lower; Gallery by eye.

## 11. Open / separate

- Spotlight hits ignore `reconstructed_path`: never rated as user files, never rescue their own row. Separate ticket.
