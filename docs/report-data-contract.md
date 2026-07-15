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
with the output of `System.Text.Json` serialization (`JsonSerializer.Serialize(...)`, default
encoder). `System.Text.Json`'s default encoder escapes `<`, `>`, `&`, and `'` as `\uXXXX`, so a
data value containing literal `</script>` cannot break out of the tag -- **do not switch to
`JavaScriptEncoder.UnsafeRelaxedJsonEscaping`** for this call site, that guarantee depends on
the default encoder.

The frontend reads it via `document.getElementById('forensight-data').textContent` and
`JSON.parse`s it at load -- never `innerHTML`, never a global `window.__DATA__` variable (keeps
exactly one seam, and survives the file being viewed source-only).

**Un-injected template state:** if the token is still literally present (build/preview opened
without a generator pass) or the content fails to `JSON.parse`, the report renders a clear
"Template preview -- no data injected" state instead of a blank or broken page. This is the
contract's own self-test -- open `dist/template.html` straight from a `vite build` and you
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
| `ScanStartUtc` | `string` (ISO-8601, `DateTimeOffset` `"O"` format) | Scan wall-clock start. |
| `ScanEndUtc` | `string` (ISO-8601) | Scan wall-clock end. Used with `ScanStartUtc` to compute the elapsed-time axis for the footprint timeline chart. |
| `HostOs` | `string` | `"Windows"` \| `"MacOS"` \| `"Linux"` \| `"Unknown"`. **Action item for core-backend:** `HostOs` (`src/ForenSight.Core/HostOs.cs`) currently has no `[JsonConverter(typeof(JsonStringEnumConverter<HostOs>))]` attribute like `FactClassification`/`FootprintKind` do, so it would serialize as a raw int today. Add the same converter attribute (or convert to string when building the DTO) before wiring this up -- the frontend only ever parses the string form. |
| `PrivilegeLevel` | `string` | Free text, e.g. `"Elevated (root)"` / `"Standard (unprivileged)"` -- mirrors the phrasing collectors already write into `FootprintEntry.Detail` for elevation records (see `MacOsMetricsCollector`), so the header statement and the footprint log agree instead of restating privilege two different ways. |
| `ModulesRun` | `{ "Id": string, "DisplayName": string }[]` | One entry per collector module that ran, e.g. `{"Id": "crossplatform.osmetrics", "DisplayName": "OS Artifacts / Operating System Metrics"}` -- sourced from `ICollectorModule.Id` / `.DisplayName` via the `ModuleRegistry`. **Both fields required**: the frontend never hardcodes a module id -> display-name lookup (same "registry is the only source of truth" rule the backend already follows for OS gating), it only ever renders what this array gives it. |

### `Facts[]` -- mirrors `Fact.cs` exactly

```jsonc
{
  "ModuleId": "crossplatform.osmetrics",
  "SubArtifact": "Saved Wi-Fi Passwords",
  "Classification": "SystemContextMetric",   // or "ThreatAnomaly"
  "Fields": { "ssid": "CorpGuest", "password": "hunter2-guest-key" }  // ordered, values may be null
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
- **Known schema gap, documented rather than worked around:** `Fact` has no severity field --
  only the two-way `Classification` split. This phase every fact is `SystemContextMetric`
  (Gateway Review #1's OS-metrics collectors don't score). The frontend's classification badge
  maps `SystemContextMetric` -> the locked "Low / informational" slate token and
  `ThreatAnomaly` -> the locked "High" rose token as a conservative default, since there is
  nowhere yet to read a real Low/Medium/High/Critical tier from. When the analyzer layer starts
  emitting scored `ThreatAnomaly` facts, add a `Severity` field to `Fact` (or a parallel
  analyzer-output type) and this doc + the frontend's badge mapping need a follow-up pass
  together -- don't let severity get silently inferred client-side from anything else.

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

## What the frontend deliberately does NOT ask for

- No `Severity` on `Fact` (see gap note above) -- not invented client-side.
- No aggregate counts (facts-per-module, footprint-per-kind, etc.) -- the frontend computes
  every chart/table grouping from the raw `Facts`/`FootprintEntries` arrays. Keeps the contract
  small and the backend from having to keep two representations in sync.
- No pre-formatted display strings (no `"3 facts"`, no localized dates) -- raw ISO timestamps
  and raw counts only; formatting is a frontend concern.
