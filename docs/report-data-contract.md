# Report Data Contract

> Consumed by `src/report-template` (Vite + `vite-plugin-singlefile` -> `dist/template.html`).
> Produced by `core-backend`'s report generator. This doc is the seam between the two --
> implement injection against it **verbatim**; if a shape here can't be produced as-is,
> change this doc and re-sync, don't silently diverge.

## The injection token

`template.html` contains exactly one placeholder, a `<script>` tag with a fixed `id`:

```html
<script id="forensight-data" type="application/json">__FORENSIGHT_DATA_JSON__</script>
```

The generator does a **plain string replace** of the literal token `__FORENSIGHT_DATA_JSON__`
with the payload, **gzip-compressed and base64-encoded**:

```
JsonSerializer.SerializeToUtf8Bytes(payload, default encoder)
  -> GZipStream(CompressionLevel.Optimal)
  -> Convert.ToBase64String
```

`System.Text.Json`'s default encoder escapes `<`, `>`, `&`, and `'` as `\uXXXX`, so a data value
containing literal `</script>` cannot break out of the tag -- **do not switch to
`JavaScriptEncoder.UnsafeRelaxedJsonEscaping`** for this call site. The base64 wrapper is a
*second, stronger* belt on the same guarantee, not a replacement for it: base64's alphabet is
`[A-Za-z0-9+/=]`, so `<`, `>`, `&`, `'` and `"` are **structurally impossible** in the injected
text rather than merely escaped by an encoder someone could later swap out.

**Why compressed.** The browser cannot paint anything until it has read and `JSON.parse`d the
*entire* island, so the island's size is the report's time-to-first-paint. Measured on a real
macOS Lab Mode report: a 96,860,877-byte island became 11,923,929 bytes gzipped and 15,898,572
base64 -- a 6.09x reduction (`CompressionLevel.SmallestSize` gave 15,552,360 in 2,658 ms against
Optimal's 945 ms: 2.2% smaller for 2.8x the time, so Optimal wins).

The frontend reads it via `document.getElementById('forensight-data').textContent` and decodes it
with **built-in Web APIs only** -- `atob` -> `Blob` -> `DecompressionStream('gzip')` ->
`Response.text()` -> `JSON.parse` (`readInjectedData()` in `data.js`). All four are local,
`file://`-safe and involve no network; do not introduce a decompression library. `readInjectedData()`
is therefore **async** and returns a memoized promise -- every caller must `await` it. Never
`innerHTML`, never a global `window.__DATA__` variable (keeps exactly one seam, and survives the
file being viewed source-only).

**Un-injected template state:** if the token is still literally present (build/preview opened
without a generator pass) or the content fails to decode/`JSON.parse`, the report renders a clear
"Template preview -- no data injected" state instead of a blank or broken page. The token is not
valid base64, so it fails at `atob` and lands in the same `try/catch` a corrupt payload would;
so does a browser with no `DecompressionStream`, which needs no separate fallback path. This is
the contract's own self-test -- open `dist/template.html` straight from a `vite build` and you
should see that state, not a JS exception.

## Root shape

```jsonc
{
  "ScanMetadata": { /* see below */ },
  "Facts": [ /* Fact[], see below */ ],
  "FootprintEntries": [ /* FootprintEntry[], see below */ ]
}
```

All property names are **PascalCase**, matching `System.Text.Json`'s default naming policy
(`null` -- i.e. unmodified C# member names), the same convention already used by
`ForenSightJsonContext` in `src/ForenSight.Core/ForenSightJson.cs` for `Fact` and
`FootprintEntry`. Do not add a `PropertyNamingPolicy` (e.g. camelCase) to the serializer options
used for this payload -- the frontend parser assumes PascalCase throughout.

### `ScanMetadata` (new -- does not exist as a C# type yet)

| Field | Type | Notes |
|---|---|---|
| `ToolVersion` | `string` | e.g. `"1.0.0"`. Informational only. |
| `CaseNumber` | `string \| null` | Chain-of-custody case identifier, e.g. `"2026-CF-0042"`. Optional -- null/empty when not set. Pure metadata: never affects module selection, entitlement, or scope. |
| `ScanStartUtc` | `string` (ISO-8601, `DateTimeOffset` `"O"` format) | Scan wall-clock start. |
| `ScanEndUtc` | `string` (ISO-8601) | Scan wall-clock end. Used with `ScanStartUtc` to compute the elapsed-time axis for the footprint timeline chart. |
| `HostOs` | `string` | `"Windows"` \| `"MacOS"` \| `"Linux"` \| `"Unknown"`. **Action item for core-backend:** `HostOs` (`src/ForenSight.Core/HostOs.cs`) currently has no `[JsonConverter(typeof(JsonStringEnumConverter<HostOs>))]` attribute like `FactClassification`/`FootprintKind` do, so it would serialize as a raw int today. Add the same converter attribute (or convert to string when building the DTO) before wiring this up -- the frontend only ever parses the string form. |
| `PrivilegeLevel` | `string` | Free text, e.g. `"Elevated (root)"` / `"Standard (unprivileged)"` -- mirrors the phrasing collectors already write into `FootprintEntry.Detail` for elevation records (see `MacOsMetricsCollector`), so the header statement and the footprint log agree instead of restating privilege two different ways. |
| `ModulesRun` | `{ "Id": string, "DisplayName": string }[]` | One entry per collector module that ran, e.g. `{"Id": "crossplatform.osmetrics", "DisplayName": "OS Artifacts"}` -- sourced from `ICollectorModule.Id` / `.DisplayName` via the `ModuleRegistry`. **Both fields required**: the frontend never hardcodes a module id -> display-name lookup (same "registry is the only source of truth" rule the backend already follows for OS gating), it only ever renders what this array gives it. |
| `TargetPath` | `string` | The `--target` the scan actually read, verbatim. Rendered in the Scan Integrity metadata card so the report states its own scope. |
| `ScanTemplateId` | `string \| null` | Id of the Gateway #18 scan template the run expanded from (`--template`, or the GUI's template step), or `null` when modules were selected individually. The frontend renders `null` as "None — modules selected individually", never a bare dash. |
| `ItemsProcessed` | `number` (int64) | **A11/A12 scan-stat header.** `ProgressBroadcaster.Snapshot.ItemsProcessed` captured at scan end -- the tool's own real telemetry counter, incremented by collectors/analyzers as work happened. It counts artifact records and matched files each module actually examined and emitted. It is **NOT** a count of enumerated filesystem paths: ForenSight does not measure an enumerated-path total, and no second counter may be derived from this one and relabelled as one (a fabricated statistic in an evidence document is worse than a missing one). |
| `Hits` | `number` (int64) | `ProgressBroadcaster.Snapshot.Hits` captured at scan end -- the real count of IoC/alert flags analyzers raised. A genuinely distinct counter from `ItemsProcessed`, not a rename of it. |
| `Settings` | `ScanSetting[]` | **A11 scan-settings table**, see below. |
| `FactsFileSha256` | `string \| null` | Lowercase-hex SHA-256 of the `facts.json` written beside this report, computed from the **bytes actually persisted**, after the write and before the report is generated — never from the in-memory fact list, which would attest to something that was never on disk. `null` only when the file could not be hashed, which is disclosed in the footprint log; the frontend then states the absence rather than omitting the provenance line silently. |
| `FactsFileFactCount` | `number` (int64) | Number of facts in that `facts.json` — the **complete, untrimmed** count, taken before the Gateway #19 report volume budget is applied, so it is normally larger than `Facts.length` in this payload. `facts.json` is **JSON Lines** — one compact `Fact` object per line, no enclosing array — so this number is also its line count (`wc -l`), and any line-based or streaming tool can read the complete record without loading a 1.18 GB file whole. |
| `FootprintEntryTotalCount` | `number` (int64) | Number of entries in the `footprint.json` written beside this report — the **complete, untrimmed** count, taken before `FootprintBudget` is applied, so it is normally larger than `FootprintEntries.length` in this payload. `scan-integrity.js` renders THIS number in the honest-footprint disclosure, never the length of the trimmed array. `0` only on a payload written by a generator predating the field. |

**Why these two exist.** The printed exhibit defaults to a SUMMARY (see `print-modes.js`): printing
every row of a real scan runs to four figures of pages — 57,989 facts measured on one Linux sweep,
~1,700 pages — which nobody reads and which took long enough to render that a first attempt was
abandoned. Omitting rows is only defensible if the omission is *stated and verifiable*, so the
summary exhibit cites the complete record by fact count and hash instead of reproducing it. These
fields are what make that citation checkable; do not render a summary exhibit without them.

**Elapsed time is deliberately NOT a field.** It is `ScanEndUtc - ScanStartUtc`, computed by the
frontend (`dom.js`'s `fmtDuration`). Do not add a redundant stored duration -- two representations
of the same measurement can disagree.

### `ScanSetting` (inside `ScanMetadata.Settings`)

```jsonc
{ "Name": "BitLocker recovery-key read", "State": "On (inert)", "Note": "The flag was accepted but is inert on MacOS: …" }
```

Produced by `ScanSettings.Describe(CollectionContext)` (`src/ForenSight.Core/ScanSettings.cs`), one
entry per collection toggle the build exposes -- currently 10, in a fixed order. All three fields are
non-null strings.

- `State` is a **fixed three-value vocabulary**, `ScanSettings.StateOn` / `StateInert` / `StateOff`:
  `"On"` | `"On (inert)"` | `"Off"`. The frontend maps these to badge colors
  (accent-cyan / warning-amber / muted) via an exact-match lookup and falls back to the `Off` styling
  for an unrecognised value -- it never parses `Note` to infer state. `"On (inert)"` means the
  operator passed the flag but it could do nothing on this host or in this mode (e.g.
  `--bitlocker-recovery-key` on macOS, `--screenshot` off macOS, `--content-extraction` without
  `--lab`); it exists so an accepted-but-inert flag never renders as a bare `"On"` implying it did
  something.
- **Every toggle is emitted on every scan, including the OFF ones -- that is the entire point of the
  table.** It answers the question the footprint log cannot: *what did the tool NOT look for?* A
  settings list filtered down to what ran is just the footprint log again. `Note` on an `Off` row
  states plainly that the thing was never attempted, so "no encrypted files were found" and "the
  tool never looked for encrypted files" stay distinguishable on the stand.
- **No secret-bearing input is ever included.** `Describe` reads only `CollectionContext`, which by
  construction holds no credentials; `--license` (a path), `--index-passphrase` and
  `--index-license-bound` are CLI/export-time concerns that never reach it. `SidecarBaseDirectory`
  is likewise excluded -- it is a tool-media path, already disclosed once in the footprint log, not
  a collection setting.

### `Facts[]` -- mirrors `Fact.cs` exactly

```jsonc
{
  "ModuleId": "crossplatform.osmetrics",
  "SubArtifact": "Saved Wi-Fi Passwords",
  "Classification": "SystemContextMetric",   // or "ThreatAnomaly"
  "Fields": { "ssid": "CorpGuest", "password": "hunter2-guest-key" },  // ordered, values may be null
  "Severity": null   // or "Low" | "Medium" | "High" | "CriticalFde" | "CriticalIoc"
}
```

- `Classification` is the `JsonStringEnumConverter<FactClassification>` string form already
  emitted by `ForenSightJsonContext` -- no change needed on the backend side.
- `Fields` values are **attacker-controlled strings** (app names, SSIDs, raw `last` output,
  cleartext Wi-Fi keys pulled from Keychain/`netsh`/`.nmconnection`). The frontend treats every
  value as plain text (`textContent`, never `innerHTML`) and additionally masks any field named
  `password` (case-insensitive key match) behind a reveal control -- see UI.md's "sensitive
  material" note in the facts explorer. No backend change needed for this; it's a frontend
  rendering rule keyed on field name.
- `Severity` (`JsonStringEnumConverter<Severity>` string form, `src/ForenSight.Core/Fact.cs`) is
  the real 4-UI-tier field -- **this shipped with Gateways #4-6 (keyword/hash matching,
  encryption/FDE, live IoC)**; the "known schema gap" note that used to live here is stale and
  removed. Collectors never set it (it stays `null` on every collector-emitted fact); only an
  analyzer sets it, always alongside `Classification: "ThreatAnomaly"`. `CriticalFde` /
  `CriticalIoc` are two distinct finding CLASSES on the single Critical UI
  tier, not two more tiers on top of Low/Medium/High (see the enum's own doc comment). The
  frontend's tier resolution (`src/report-template/src/modules/theme.js`'s `severityTier`) reads
  `Severity` when present and only falls back to the old Classification-based heuristic
  (`ThreatAnomaly` -> High, `SystemContextMetric` -> Low) for facts where `Severity` is
  null/absent -- i.e. every collector-only fact, and any older payload predating this field.
- `Fields.ThumbnailBase64` / `Fields.ThumbnailMime` (Gateway #16, `src/ForenSight.Core/ThumbnailStage.cs`)
  are an optional PAIR inside the ordinary `Fields` dictionary, not new top-level `Fact`
  properties -- no `Fact.cs`/`ForenSightJsonContext` change was needed. `ThumbnailStage` runs
  post-analyzer, pre-write and attaches them only to facts with `Severity` in
  `{High, CriticalFde, CriticalIoc}` **and** a `Fields.path` that resolves to a decodable image
  under its size/dimension caps. `ThumbnailBase64` is raw base64 (no `data:` prefix);
  `ThumbnailMime` is `"image/jpeg"` or `"image/png"` and is always present together with it. Both
  keys are **absent, not null**, on every non-qualifying or undecodable fact -- the frontend
  (`critical-hits.js`) checks for presence before rendering an `<img>`, never sets a blind `src`.

### `FootprintEntries[]` -- mirrors `FootprintEntry.cs` exactly

```jsonc
{
  "TimestampUtc": "2026-07-15T14:32:07.4210000+00:00",
  "Kind": "Elevation",   // "CliChild" | "Elevation" | "Network" | "Other"
  "ModuleId": "crossplatform.osmetrics",
  "Detail": "Saved Wi-Fi Passwords: privilege at time of attempt = elevated (root)."
}
```

Rendered **verbatim** in scan order (the array's own order is the chronological order -- the
frontend does not re-sort) in the footprint log section, and also drives the footprint-by-kind
chart and the timeline scatter (`TimestampUtc` minus `ScanMetadata.ScanStartUtc` gives each
entry's elapsed-time position).

**This array is BUDGETED, `footprint.json` is not.** `FootprintBudget` (`ReportBudget.cs`) groups
entries by `(ModuleId, Kind, normalized Detail template)` and, past 50 repetitions of one template,
carries only that group's **first and last occurrence verbatim** plus one synthesized
count-only entry standing in for the rest (CLAUDE.md §2c -- one act is one row; a real report had
27,155 rows for one OCR-spawn line). A distinct template can therefore never vanish entirely.
Synthesized entries are ordinary `FootprintEntry` objects with the repeated group's `ModuleId`/
`Kind` and the second occurrence's `TimestampUtc`, so nothing downstream needs to special-case
them. Use `ScanMetadata.FootprintEntryTotalCount`, never `FootprintEntries.length`, whenever the
UI states how many side effects the scan caused.

## What the frontend deliberately does NOT ask for

- No severity tier invented client-side beyond the `Severity` -> Classification fallback chain
  documented above -- a fact with no `Severity` and `Classification: "SystemContextMetric"` is
  never promoted to Medium/High/Critical by any frontend heuristic.
- No aggregate counts (facts-per-module, footprint-per-kind, etc.) -- the frontend computes
  every chart/table grouping from the raw `Facts`/`FootprintEntries` arrays. Keeps the contract
  small and the backend from having to keep two representations in sync.
- No pre-formatted display strings (no `"3 facts"`, no localized dates) -- raw ISO timestamps
  and raw counts only; formatting is a frontend concern.
