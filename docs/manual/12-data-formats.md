# 12 — Data formats

The machine-readable shapes ForenSight produces: the JSON the report front-end consumes (12.1), and the common field vocabulary every platform's artifacts share (12.2).

## 12.1 Report data contract

> Consumed by `src/report-template` (Vite + `vite-plugin-singlefile` -> `dist/template.html`).
> Produced by `core-backend`'s report generator. This doc is the seam between the two --
> implement injection against it **verbatim**; if a shape here can't be produced as-is,
> change this doc and re-sync, don't silently diverge.

### The injection token

`template.html` contains exactly one placeholder, a `<script>` tag with a fixed `id`:

```html
<script id="forensight-data" type="application/json">__FORENSIGHT_DATA_JSON__</script>
```

The generator does a **plain string replace** of the literal token `__FORENSIGHT_DATA_JSON__` --
still exactly one textual substitution point, but what it expands to is now **several islands**:
the shell, then one facts island per module.

```html
<script id="forensight-data" type="application/json">{gzip+base64 ReportShell}</script>
<script id="forensight-data-m0" type="application/json">{gzip+base64 Fact[] for module 0}</script>
<script id="forensight-data-m1" type="application/json">{gzip+base64 Fact[] for module 1}</script>
```

The injected text opens and closes those extra tags itself; the template's own trailing
`</script>` closes the last one. Every `<` in the injected text is the generator's own -- **no data
value can contribute one**, see below.

Each island is compressed and encoded the same way:

```
JsonSerializer.SerializeToUtf8Bytes(value, default encoder)
  -> GZipStream(CompressionLevel.Optimal)
  -> Convert.ToBase64String
```

`System.Text.Json`'s default encoder escapes `<`, `>`, `&`, and `'` as `\uXXXX`, so a data value
containing literal `</script>` cannot break out of the tag -- **do not switch to
`JavaScriptEncoder.UnsafeRelaxedJsonEscaping`** for this call site. The base64 wrapper is a
*second, stronger* belt on the same guarantee, not a replacement for it: base64's alphabet is
`[A-Za-z0-9+/=]`, so `<`, `>`, `&`, `'` and `"` are **structurally impossible** in the injected
text rather than merely escaped by an encoder someone could later swap out. This holds island by
island, and a test asserts it against `report.html`'s raw bytes for every one of them.

**Why compressed.** The browser cannot paint anything until it has read and `JSON.parse`d an
island, so island size is the report's time-to-first-paint. Measured on a real macOS Lab Mode
report: a 96,860,877-byte island became 11,923,929 bytes gzipped and 15,898,572 base64 -- a 6.09x
reduction (`CompressionLevel.SmallestSize` gave 15,552,360 in 2,658 ms against Optimal's 945 ms:
2.2% smaller for 2.8x the time, so Optimal wins).

**Why split per module.** Compression makes the payload smaller; it does not stop the browser
having to parse *all* of it before painting *any* of it. Splitting does: the shell island carries
only what the Dashboard, the sidebar and the view skeleton need, and a module's facts are decoded
the first time one of its views is opened. Measured on a real macOS Live report (9,756 facts):
the shell island is 17,888 base64 bytes against 264,144 for the four module islands, and the
Dashboard paints 26-38 ms after navigation start.

The frontend reads each island via `document.getElementById(id).textContent` and decodes it with
**built-in Web APIs only** -- `atob` -> `Blob` -> `DecompressionStream('gzip')` ->
`Response.text()` -> `JSON.parse` (`data.js`). All four are local, `file://`-safe and involve no
network; do not introduce a decompression library. `readInjectedData()` (the shell) and
`readModuleFacts(moduleId)` (one module) are therefore **async** and each returns a memoized
promise -- every caller must `await` it. Never `innerHTML`, never a global `window.__DATA__`
variable (keeps exactly one seam, and survives the file being viewed source-only).

**A module island that fails to decode must be reported, never rendered as nothing.** An empty
view is a legitimate forensic result -- a module that collected nothing -- so a silently blank one
is indistinguishable from a broken read. `lazy-views.js` renders an explicit "this section could
not be loaded / is NOT empty" card instead. Only the *shell* island is allowed to degrade quietly,
into the template-preview state below.

**Un-injected template state:** if the token is still literally present (build/preview opened
without a generator pass) or the shell content fails to decode/`JSON.parse`, the report renders a
clear "Template preview -- no data injected" state instead of a blank or broken page. The token is
not valid base64, so it fails at `atob` and lands in the same `try/catch` a corrupt payload would;
so does a browser with no `DecompressionStream`, which needs no separate fallback path. This is
the contract's own self-test -- open `dist/template.html` straight from a `vite build` and you
should see that state, not a JS exception.

### Root shape

The shell island (`#forensight-data`):

```jsonc
{
  "ScanMetadata": { /* see below, including SubArtifactStats */ },
  "FootprintEntries": [ /* FootprintEntry[], see below */ ],
  "Truncations": [ /* FactTruncation[] — Gateway #19, usually absent/empty */ ],
  "ModuleIslands": [ { "ModuleId": "macos.artifacts", "ElementId": "forensight-data-m0" } ]
}
```

**There is no `Facts` array here.** `ModuleIslands` is the manifest: one entry per module that
produced facts, in collection order, naming the script element carrying that module's facts. Each
of those islands decodes to a plain `Fact[]` -- nothing else, no wrapper object:

```jsonc
[ { "ModuleId": "...", "SubArtifact": "...", "Classification": "...", "Fields": {}, "Severity": null } ]
```

A module that ran and collected nothing has **no island at all** -- it appears in
`ScanMetadata.ModulesRun` and not in `ModuleIslands`. That is an empty fact list, not an error;
`readModuleFacts` resolves to `[]` for it without complaint.

All property names are **PascalCase**, matching `System.Text.Json`'s default naming policy
(`null` -- i.e. unmodified C# member names), the same convention already used by
`ForenSightJsonContext` in `src/ForenSight.Core/ForenSightJson.cs` for `Fact` and
`FootprintEntry`. Do not add a `PropertyNamingPolicy` (e.g. camelCase) to the serializer options
used for this payload -- the frontend parser assumes PascalCase throughout.

#### `ScanMetadata` (`ScanMetadata` in `src/ForenSight.Core/ReportGenerator.cs`)

| Field | Type | Notes |
|---|---|---|
| `ToolVersion` | `string` | The version of the build that actually produced this report, read from the assembly by `BuildInfo.ToolVersion` (never a literal), e.g. `"0.9.0"`, or `"unknown"` when the assembly carries no version. **Evidentiary, not informational:** NIST CFTT validation is per-version and a Daubert challenge turns on which version produced a report. |
| `InstalledVersion` | `string \| null` | The version named by the tool medium's `current` pointer (ship plan §4.1) — the INSTALLED version, which is a different question from `ToolVersion`, the build that ran. `null` when the run was not launched from an update-managed medium (a dev build out of `bin/`, or a stick laid out by hand with no `versions/`/`current`), which is the ordinary case today. The frontend renders `null` as the house dash, with the adjacent `VersionPointerState` row saying why there is no version to name — never an error and never a fabricated version. |
| `VersionPointerState` | `string` | One plain sentence relating `ToolVersion` to `InstalledVersion`: `"Not an update-managed medium"`, `"Matches the running build"`, or `"MISMATCH — pointer names <installed>, this report was produced by <running>"`. A mismatch is legitimate (the operator launched `versions/1.0.0/ForenSight` directly while `current` says `1.1.0`) and is therefore disclosed rather than prevented; the footprint log carries the full explanation under `update`. Forced rollbacks below the signed `min_rollback_version` floor are **not** repeated here — they are already replayed into `footprint.json` from the medium's `update-disclosure.log`. |
| `CaseNumber` | `string \| null` | Chain-of-custody case identifier, e.g. `"2026-CF-0042"`. Optional -- null/empty when not set. Pure metadata: never affects module selection, entitlement, or scope. |
| `ScanStartUtc` | `string` (ISO-8601, `DateTimeOffset` `"O"` format) | Scan wall-clock start. |
| `ScanEndUtc` | `string` (ISO-8601) | Scan wall-clock end. Used with `ScanStartUtc` to compute the elapsed-time axis for the footprint timeline chart. |
| `HostOs` | `string` | `"Windows"` \| `"MacOS"` \| `"Linux"` \| `"Unknown"`. **Action item for core-backend:** `HostOs` (`src/ForenSight.Core/HostOs.cs`) currently has no `[JsonConverter(typeof(JsonStringEnumConverter<HostOs>))]` attribute like `FactClassification`/`FootprintKind` do, so it would serialize as a raw int today. Add the same converter attribute (or convert to string when building the DTO) before wiring this up -- the frontend only ever parses the string form. |
| `PrivilegeLevel` | `string` | Free text, e.g. `"Administrator"` (Windows), `"root"` (macOS, Linux) or `"Standard user"` -- mirrors the phrasing collectors already write into `FootprintEntry.Detail` for elevation records (see `MacOsMetricsCollector`), so the header statement and the footprint log agree instead of restating privilege two different ways. |
| `ModulesRun` | `{ "Id": string, "DisplayName": string, "IncompleteReason": string \| null, "NotRun": bool, "IsAnalyzer": bool }[]` | One entry per collector module the operator SELECTED, in selected order, then one per analyzer that completed (`IsAnalyzer: true`), e.g. `{"Id": "crossplatform.osmetrics", "DisplayName": "OS Artifacts", "IncompleteReason": null, "NotRun": false, "IsAnalyzer": false}` -- sourced from `ICollectorModule.Id` / `.DisplayName` via the `ModuleRegistry`. **`Id` and `DisplayName` required**: the frontend never hardcodes a module id -> display-name lookup (same "registry is the only source of truth" rule the backend already follows for OS gating), it only ever renders what this array gives it. **Every selected collector is listed, whatever happened to it** — a module missing from this array is invisible in the report. **`IncompleteReason`** is `null` for a module that ran to completion (including one that ran cleanly and produced no facts) and otherwise is a plain-language sentence: **failed** (`Collection failed — <ExceptionType>: <message>.` then how many facts were collected before the failure, or that nothing was), **operator-skipped** mid-run (`Operator skipped this module…`), or **never started**. **`NotRun`** is `true` only for a never-started module — superseded (`Not run: covered by '<superset display name>' which was also selected — its facts are in that module.`) or refused by the dispatch-time licence re-check (`Not run: not entitled by the current licence.`); consumers branch on this flag, never on the sentence's wording. "Modules run" counts and exports (`scan-integrity.js`, the content index's `modules_run`) exclude `NotRun` entries. A collector with no facts still gets a sidebar row (badge `0`), a Level-2 view and a Modules-overview tile ("No facts"); the view states that no facts from it are in the report and that an empty result and a broken collector look the same (pointing at the footprint log), and when `IncompleteReason` is set shows it first as an amber "Incomplete" / "Not run" warning. An analyzer with no findings gets none of these (operators select collectors, not analyzers). Never render a module with a non-null reason as a clean run. A failed analyzer is not listed. |
| `TargetPath` | `string` | The `--target` the scan actually read, verbatim. Rendered in the Scan Integrity metadata card so the report states its own scope. |
| `ScanTemplateId` | `string \| null` | Id of the Gateway #18 scan template the run expanded from (`--template`, or the GUI's template step), or `null` when modules were selected individually. The frontend renders `null` as "None — modules selected individually", never a bare dash. |
| `ItemsProcessed` | `number` (int64) | **A11/A12 scan-stat header.** `ProgressBroadcaster.Snapshot.ItemsProcessed` captured at scan end -- the tool's own real telemetry counter, incremented by collectors/analyzers as work happened. It counts artifact records and matched files each module actually examined and emitted. It is **NOT** a count of enumerated filesystem paths: ForenSight does not measure an enumerated-path total, and no second counter may be derived from this one and relabelled as one (a fabricated statistic in an evidence document is worse than a missing one). |
| `Hits` | `number` (int64) | `ProgressBroadcaster.Snapshot.Hits` captured at scan end -- the real count of IoC/alert flags analyzers raised. A genuinely distinct counter from `ItemsProcessed`, not a rename of it. |
| `Settings` | `ScanSetting[]` | **A11 scan-settings table**, see below. |
| `FactsFileSha256` | `string \| null` | Lowercase-hex SHA-256 of the `facts.json` written beside this report, computed **in-stream** over the exact byte chunks handed to the OS for that file, in write order, before the report is generated — never from the in-memory fact list. It attests the bytes WRITTEN; the file is **not** read back. The only on-disk check is that the hashed byte count equals the closed file's length; on a mismatch the in-stream digest is discarded and the file is read from disk and hashed instead, and the footprint log says which happened. Anyone can re-hash the file (`shasum -a 256 facts.json`) to confirm it. `null` only when the file could not be hashed, which is disclosed in the footprint log; the frontend then states the absence rather than omitting the provenance line silently. |
| `FactsFileFactCount` | `number` (int64) | Number of facts in that `facts.json` — the **complete, untrimmed** count, taken before the Gateway #19 report volume budget is applied, so it is normally larger than `Facts.length` in this payload. `facts.json` is **JSON Lines** — one compact `Fact` object per line, no enclosing array — so this number is also its line count (`wc -l`), and any line-based or streaming tool can read the complete record without loading a 1.18 GB file whole. |
| `SubArtifactStats` | `SubArtifactStat[]` | **Precomputed per (module, sub-artifact) counts** — the narrow carve-out to the "no aggregate counts" rule below. See its own section. |
| `FootprintEntryTotalCount` | `number` (int64) | Number of entries in the `footprint.json` written beside this report — the **complete, untrimmed** count, taken before `FootprintBudget` is applied, so it is normally larger than `FootprintEntries.length` in this payload. `scan-integrity.js` renders THIS number in the honest-footprint disclosure, never the length of the trimmed array. `0` only on a payload written by a generator predating the field. |
| `DisplayTimeZone` | `string \| null` | IANA zone id the report opens in, e.g. `"Asia/Kolkata"` — chosen by the investigator (`--timezone`, or the GUI's Case setup), defaulting to the system zone of the machine running ForenSight. **Display only.** `dom.js` converts each instant with `Intl.DateTimeFormat({ timeZone })` (the browser carries the tz database, so C# never converts a fact) and labels it with the zone and offset; every sub-module header has a one-click switch to UTC, one shared state behind every toggle. `fact.Fields`, `facts.json`, `case.sqlite` and CSV/JSON export keep the collected UTC strings. Table search indexes both the chosen-zone and UTC spellings. `null` (a payload predating the field) keeps the old behaviour: UTC first, switchable to the viewer's own zone. An id the browser does not know leaves the report in UTC, and Scan Integrity says so rather than naming the zone. A UTC choice renders as plain `UTC` with no second toggle state. |
| `CaseDatabaseFile` | `string \| null` | `"case.sqlite"` when the run exported its final fact list as SQLite beside the report (on by default; `--no-db` or the GUI checkbox declines it), else `null`. Same facts as `facts.json`, after system-noise removal: table `facts(seq, module_id, sub_artifact, classification, fields_json, severity)`. |
| `CaseDatabaseBytes` | `number` (int64) | Size of that file; `0` when none. |
| `HashManifestFile` | `string \| null` | `"SHA256SUMS.txt"` — the manifest the run writes LAST, after this report: one `<sha256>  <relative/path>` line per regular file (sorted, never listing itself), verifiable with `shasum -a 256 -c SHA256SUMS.txt` / `sha256sum -c`. An entry it could not hash, or did not enter (link, pipe/socket/device, another mounted device, a snapshot mount), is an `UNREADABLE  <path>  (<reason>)` line, which the verifiers report as an improperly formatted line. The field names the file the run INTENDS to write: the report is generated first, so it cannot confirm the manifest exists. It hashes `report.html` too, so its own hash cannot appear in the report. `null` on payloads predating it. |
| `EvidenceSource` | `object \| null` | What the report describes (Gateways #26/#27; section 12.2): `{ Kind: "Computer"\|"AndroidPhone"\|"iPhone", Model, Manufacturer, OsVersion, Identifier, ConnectedVia, ExtractionType }`, every member but `Kind`/`ExtractionType` nullable. A phone's `Model`/`OsVersion` come from discovery and are filled from its `Device` fact when discovery could not read them. The report renders a **device card** in place of the machine summary when `Kind` is not `Computer`, and a Communications view over `Messages`/`Call Log`. `null` on payloads predating the field — the report then treats it as a computer scan. The same record is the one row of `case.sqlite`'s `evidence_source` table. |

**Why these two exist.** The printed exhibit defaults to a SUMMARY (see `print-modes.js`): printing
every row of a real scan runs to four figures of pages — 57,989 facts measured on one Linux sweep,
~1,700 pages — which nobody reads and which took long enough to render that a first attempt was
abandoned. Omitting rows is only defensible if the omission is *stated and verifiable*, so the
summary exhibit cites the complete record by fact count and hash instead of reproducing it. These
fields are what make that citation checkable; do not render a summary exhibit without them.

**Elapsed time is deliberately NOT a field.** It is `ScanEndUtc - ScanStartUtc`, computed by the
frontend (`dom.js`'s `fmtDuration`). Do not add a redundant stored duration -- two representations
of the same measurement can disagree.

#### `SubArtifactStat` (inside `ScanMetadata.SubArtifactStats`)

```jsonc
{ "ModuleId": "macos.artifacts", "SubArtifact": "App Usage", "Count": 5000, "CompleteCount": 41231,
  "Low": 5000, "Medium": 0, "High": 0, "Critical": 0, "HasMatchKind": false }
```

One entry per (module, sub-artifact) that produced facts, in **collection order** — modules in
first-seen order, sub-artifacts in first-seen order within a module. That is the order the sidebar
and every chart narrate in; it is not sorted.

Filled in by `ReportGenerator.WriteAsync` from the facts it is actually shipping, **never by a
caller**, so it can never describe a different fact set than the module islands do. The four tier
counts sum to `Count` and resolve severity **exactly** the way `theme.js`'s `severityTier` does,
Classification fallback included (`Severity` when present; otherwise `ThreatAnomaly` -> High,
`SystemContextMetric` -> Low) — `CriticalFde`/`CriticalIoc` both land in `Critical`, never a fifth
tier.

`Count` is the number of facts this sub-artifact carries **in this exhibit**, after the Gateway #19
report volume budget trimmed it, and the four tier counts sum to it. `CompleteCount` is the number
of facts it **actually produced**, before that budget — equal to `Count` when nothing was trimmed,
and larger when it was. Both are present on every stat. Summed across every stat, `CompleteCount`
equals `ScanMetadata.FactsFileFactCount`, which is what makes it the number to render for "facts
collected": summing `Count` told the operator 51,270 on a real scan that collected 345,803. A
sub-artifact the budget trimmed to zero carried facts still gets a row, with `Count: 0` and a true
`CompleteCount` (no module island exists for it — its facts are in `facts.json`).

`HasMatchKind` is true when any fact in that sub-artifact carries a `matchKind` field. It is a
property of the **data**, not a display rule: `main.js`'s document-hit reshape moves match records
between modules, so it needs to know which islands to decode together, and this lets it do so
without hardcoding an analyzer module list.

#### `FactTruncation` (inside the shell's `Truncations`)

```jsonc
{ "ModuleId": "crossplatform.piianalyzer", "SubArtifact": "PII Hit", "Carried": 5000, "Total": 13219,
  "PerSource": null, "View": "document" }
```

One entry per (module, sub-artifact) **partition** that the Gateway #19 report volume budget
trimmed — absent for a partition nothing was dropped from. `Carried`/`Total` describe **that
partition only**. `ReportGenerator.Summarize` builds `SubArtifactStat.CompleteCount` as the
sub-artifact's carried `Count` plus the sum of `Total - Carried` over EVERY truncation sharing its
(module, sub-artifact) — so a sub-artifact split into several partitions, some untrimmed (no record),
still reports its true complete count.

`PerSource` is a plain-text note, `null` unless the trimmed table draws on two or more sources. The
budget splits a table fairly across its sources, and each source keeps its newest rows. The source
is named by the first grouping field the facts carry: `browser` first, then `thread_id` (a phone
chat). A `browser` note lists every source, e.g. `"Safari 2,475 of 10,000; Chrome 50 of 50"`. A
`thread_id` note is one sentence, e.g. `"split across 414 chats: every chat keeps its newest
messages, up to 12 per chat; 300 chat(s) shown in full"`. Listing all 414 chats would be
unreadable. The footprint log carries this note. The front-end does not render it.

`View` is `null` for an ordinary sub-artifact. It is `"document"` when the partition is hits an
analyzer attributed to a file the content-extraction module opened (`Fields.sourceModuleId ==
"crossplatform.contentextraction"`) — `main.js`'s document-hit reshape moves exactly those rows
into the "Document Extraction" view, so the budget caps them separately and tags the split so the
front-end can attribute each truncation to the view it actually describes. **A consumer rendering a
per-view "showing X of Y" banner must select the truncation(s) for the rows THAT VIEW shows** — the
document partition(s) for "Document Extraction" (there can be one per analyzer that produced
document hits; sum them), the `View: null` partition for an analyzer's own view (e.g. "PII Hit") —
never the pre-split whole-sub-artifact count.

The content-extraction module's own sub-artifact ("Document Content") is partitioned the same way
when it exceeds the cap: `View: "no-findings"` covers files with no SURVIVING document hit (path not
in any carried document-hit `Fields.path`) — exactly the rows the "Files With No Findings" view
shows, so that view's banner reads this record. `View: "with-hits"` (`Carried: 0`) records the files
that do have a surviving hit: they are shown as their hit rows under "Document Extraction", their
bodies are not carried, and they remain in `facts.json`. No view renders the `"with-hits"` record; it
exists so the complete count and the footprint disclosure add up. A content sub-artifact under the
cap carries everything and emits neither record. This is what fixed a real bug: a 13,348-fact "PII Hit"
sub-artifact capped as one group at 5,000, then reshaped by `main.js` into 4,599 document hits and
401 analyzer hits, left the 401-row "PII Hit" view showing a "5,000 of 13,348" banner that described
neither view.

#### `ScanSetting` (inside `ScanMetadata.Settings`)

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

#### `Fact` (the module islands' element type) -- mirrors `Fact.cs` exactly

Each `#forensight-data-mN` island is a bare array of these, all sharing that island's `ModuleId`.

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
  value as plain text (`textContent`, never `innerHTML`) and shows every value in full -- there is
  no masking and no reveal control anywhere, on screen or in the CSV/JSON exports.
- **Recovered secrets (Gateway #29).** `key_hex` (Recovered Encryption Keys), `value` where `kind` is Seed phrase, Wallet private key or Private key block (Memory Pattern Hits) are verbatim in `facts.json`, `case.sqlite` and the report, shown in full. Rows carry `key_type`, `algorithm`, `key_bits`, `key_fingerprint` (`sha256:` plus 16 hex), `unlocks`, `unlocks_reason`, `confidence` (Weak, Plausible, Validated, Confirmed), `dump_offset`, `occurrences`, `other_offsets`, `dump_sha256`, `dump_relative_path`, `export_file`, `export_sha256`, `rsa_modulus_bits`, `rsa_public_fingerprint`, `record_count`. Unattributed AES keys are one row with `record_count`; `Memory Key Scan Summary` carries `unattributed_aes_count` and `unattributed_export_file`.
- **Wallet secrets** (sub-artifacts `Wallet Contents` and `Browser Wallet Extensions`; on an iPhone, `Wallet Contents` from the keychain). Fields carry the secret in clear text in `facts.json`, `case.sqlite` and the report, shown in full. `seed_phrase` is the recovery phrase; `private_keys` (Ethereum keystore, browser vault) and `master_private_key` (Electrum) are the keys; `has_seed_phrase` is `True` or `False`. `decryption_source` says how the secret was obtained: `plaintext` (the wallet had no password), `operator-password` (a password from `--wallet-password-file` unlocked it) or `ios_keychain`. A wallet left locked carries `crack_hash` (the Hashcat line), `crack_hash_mode` (for example `-m 26600`) and `crack_hash_file` (the path under `wallet-hashes/`) instead. `wallet_format` names the file type: `electrum_json`, `electrum_encrypted`, `ethereum_keystore`, `bitcoin_core_sqlite`, `bitcoin_core_bdb_legacy`, `exodus_inventory`, `ios_keychain` or a generic probe. Browser wallet rows add `extension_id`, `product_name`, `browser`, `profile`, `vault_present`, `vault_kdf_algorithm`, `vault_kdf_iterations`, `eth_addresses`, `sol_addresses`, `account_labels` and `network_hosts`. iPhone keychain rows add `keychain_service`, `keychain_account`, `keychain_access_group`, and `keychain_secret` for a secret that is not a recovery phrase. The `Seed Phrases` sub-artifact (one row per distinct phrase) keeps the full phrase in `matchedValue`, with `phraseId`, `wordCount`, `occurrenceCount`, `locationCount`, `sourceApp`, `timestamp_utc` and `alsoFoundAt` (every further place it was found).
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
- **Hit previews** (Gateway #16, amended 2026-11-12; `src/ForenSight.Core/ThumbnailStage.cs`,
  `ReportBudget.InlineThumbnails`). These are optional keys inside the ordinary `Fields` dictionary,
  so no `Fact.cs`/`ForenSightJsonContext` change was needed. They apply only to facts with `Severity`
  Medium, High, CriticalFde or CriticalIoc. Every key is **absent, never null**, when it does not
  apply.
  - `ThumbnailFile`: the preview's path relative to the report folder, always `thumbs/<20 hex>.jpg`
    or `.png`. It is set on every fact whose file rendered: an image hit with a `path` (Medium only
    when the file has an image extension), or a PDF hit whose page the signed `pdf-render` helper
    rendered (Gateway #16 §A.1; one JPEG per PDF page). The value is in facts.json, case.sqlite and
    report.html. Several facts on one file (or one PDF page) share one preview.
  - `ThumbnailMime`: `image/jpeg` or `image/png`. Always present together with `ThumbnailFile`.
  - `ThumbnailBase64`: raw base64, no `data:` prefix. It is in **report.html only**: at most 500
    facts, most severe first, newest within a tier, also bound by a 64 MB budget. facts.json and
    case.sqlite never carry it.
  - `ThumbnailSourceWidth` / `ThumbnailSourceHeight`: the source image's pixel size, as integer
    strings. For a PDF hit, the rendered page's pixel size (equal to the preview's).
  - `matchRegion`: `x,y,w,h[;x,y,w,h…]` in source pixels. When it
    is present the tile draws a box at `region / ThumbnailSourceWidth|Height` × the displayed size.
    Produced today only for PDF hits (PdfPig letter boxes, one per text line, touching boxes merged);
    absent on a scanned/OCR-only page or a rotated page. OCR image boxes are still open.
  - `snippetMatchStart` / `snippetMatchLength`: UTF-16 offset and length of the match inside
    `contextSnippet`, so `snippet.slice(start, start + length)` is the match. They are set on any
    Medium+ hit with both `contextSnippet` and `matchedValue` when the match is found in the snippet.
    `offset` (existing) indexes the full source text, not the snippet.

  **Gallery rule (front-end):**
  - If `ThumbnailBase64` is present, render `data:${ThumbnailMime};base64,…`.
  - Otherwise, if `ThumbnailFile` is present **and starts with `thumbs/`**, render
    `<img src="./${ThumbnailFile}">` with an `onerror` that falls back to the snippet card ("preview
    not inline — open report.html beside its thumbs/ folder"), as carved pictures already do. Never
    use any other value as a `src`: a report must not issue a request outside its folder.
  - Otherwise draw the snippet card from `contextSnippet` + `snippetMatchStart`/`Length`. A PDF hit
    lands here whenever the helper is not provisioned, not in the signed manifest, or could not
    locate/render the page (the footprint says which).
  - Hide `ThumbnailBase64`, `ThumbnailMime`, `ThumbnailFile`, `ThumbnailSource*` and `snippetMatch*`
    from field lists, the same way the two thumbnail keys already are.

#### Carving sub-artifacts (`crossplatform.carving`)

Rendered by `modules/carved-files.js`, not the generic table, for every `Recovered *` group
(`Pictures`, `Documents`, `Archives`, `Databases`, `Media`); `Carving Summary` uses the generic table.

- `Recovered *` row keys: `format`, `relative_path` (relative to the report folder; the page builds `./carved/...` hrefs, no `data:` URIs), `size_bytes`, `offset`, `sha256`, `md5`. Optional: `dimensions`, `camera`, `taken`, `contents`, `name_inside_file`, `compressed_on`, `occurrence_count`, `other_offsets`, `reassembled`, `fragment_offsets`, `hash_match`. Added by the NTFS name merge: `original_name`, `original_path`, `deleted_utc`, `user_account`, `name_ceiling`, `name_applies_to` (only when `occurrence_count > 1`), `name_not_attributed`.
- `Carving Summary` rows: per format `format`, `headers_found`, `failed_validation`, `not_relevant`, `duplicates`, `kept`, `why_dropped`; one surface row `surface_verdict`, `zero_percent`, `high_entropy_percent`, `swept_percent`, `stride_bytes`.
- Pictures use `<img loading="lazy">` with an `onerror` fallback ("preview unavailable - report.html is not next to its carved/ folder"); 120 rows are drawn per "Show more".

#### macOS App Usage sub-artifacts (`macos.artifacts`, 2026-11-13 round 5)

All values are strings. `Severity` is null on all three (collector facts).

**`App Usage`** keeps only `/app/usage`: one fact per **sitting** (one app's focus records less than 300 s apart with the screen never off between them; runs under 10 s in front are not listed). New fields: `focused_seconds` (time in front, not span), `span_seconds`, `record_count`, `raw_records` (JSON `[[startIso,endIso],...]`, every merged record), `local_day` (`yyyy-MM-dd` in the record's own `ZSECONDSFROMGMT`), `utc_offset_minutes`, `crosses_midnight` (`yes`/`no`; listed once, on the day it started), `after_midnight_seconds` (focused seconds between 00:00 and 05:00 local), `category` (`Productivity`/`Developer`/`Browsers`/`Social`/`Entertainment`/`Other`), `category_source` (`app-declared` from the app's `LSApplicationCategoryType`, `ForenSight table`, or `none`). Kept: `app`, `bundle_id`, `vendor`, `start_utc`, `end_utc`, `start_local_hour` (now from the record's own offset, not the host zone). **Removed:** `duration_seconds`, `segment_count`, `interaction`. The Android `App Usage` rows are unchanged (they carry no `focused_seconds`).

**`App Usage Day`** (new): one fact per local day. `local_day`; `first_use_utc` / `last_use_utc` (clipped to the day); `ran_past_midnight`; `total_seconds` (all time in front that day, brief runs included); `sitting_count`; `brief_activation_count` (runs under 10 s, one per run, not per record); `screen_sessions` (device-level, any app, 5 min gap or screen off); `hourly_seconds` (JSON `{bundleId:[24 ints]}`, seconds per local hour; a sitting crossing midnight is split into the hours and days it truly falls in); `brief_activations` (JSON `[{bundle_id,start,end}]`, every raw record of every sub-10 s run, verbatim). Listed in `CorrelationTable.NotAnAct`.

**`App Intents`** (new): one fact per `/app/intents` row. `intent` (`Messages` / `Calls` / `Media` / `Unspecified`), `time_utc`, `local_day`, `utc_offset_minutes`. Projected in the correlation engine as a Communicated act, exact time. These rows never appear in `App Usage`.

Streams read but not emitted, with per-stream row counts in the footprint: `/notification/usage`, `/discoverability/signals`, `/knowledge-sync-*`, and any other stream; `/display/isBacklit` is read only to break sittings.

#### Phone plain-check findings (`analyzers.keywordhash`, on `mobile.*` source facts)

Single-record signals. Severity is set by the analyzer only; collectors are untouched. Every one carries `sourceModuleId` (`mobile.android` / `mobile.ios`), `sourceSubArtifact`, `record_id` (the source row id) and a plain-language `summary`.

- `Hash Match` over a message attachment: `sourceSubArtifact` = `Messages`, `matchKind` = `hash`, `sha256` (the one matched attachment hash; the message's `;`-separated `attachment_sha256` is split and each part checked), `listOrSet`, `record_id`, `direction`, `counterpart`, `timestamp_utc`. `path` and `md5` are absent. Severity is the known-bad set's (High by default). Known-good sets suppress as for files.
- `Phone Watchlist Hit` (High): `watchKind` (`phone number` / `UPI id` / `IMEI`), `matchedValue` (as written in the operator's list), `listName` (the entry label, else the file name), `fieldName` (the source field), `sourceSubArtifact`, `record_id`, `direction`, `counterpart`, `timestamp_utc`. Wording: "In contact with a watchlisted <kind>" when `fieldName` is `counterpart` / `phone_numbers` / `phone_number` / `identifier`; "A message mentions a watchlisted <kind>" when it is `body`; "This device carries a watchlisted IMEI" on `Device`. A number is also tried as every separator-delimited sub-run ("9876543210 15:30"), and a trunk-0 number is not assumed Indian. Only Bitcoin and Ethereum wallets can match; other wallet lines are counted as rejected in the footprint. IMEI entries are checked on iPhone `Device` only (the Android Device fact has no IMEI) and the footprint says so per platform. Wallets in the same file feed the existing `Crypto Address Watchlist Hit` (same two wordings), and never replace an entry already on a crypto-addresses list.
- `Known Stalkerware Package` (High, `mobile.android` `Installed Applications` only): `package`, `application`, `stalkerwareName`, `listType`, `installer`, `installed_on`, `record_id`.
- Aggregated hits (2026-11-13, `KeywordHashAnalyzerModule.Track` / `CoalesceHits`): `PII Hit`, `Keyword Hit` and `Regex Hit` are ONE fact per (file content, normalised value, kind, list, field, artifact), never one per occurrence or page. Email and UPI are lower-cased, phone / card / Aadhaar / IMEI / ICCID are digits only, IBAN is space-stripped and upper-cased, keyword and regex values are lower-cased; wallet addresses and keys stay case-exact. The fact carries, only when it applies: `occurrenceCount` (absent when 1), `pages` (compact, "1–3, 7"; PDF `text_content` only), `firstPage`, `occurrences` (JSON array `[{offset, page|null, snippet}]`, first 25 occurrences; `occurrenceCount` is the full number), and for byte-identical copies (same `source_doc_sha256`) `pathCount` plus `alsoFoundAt` ("; "-joined other paths, `path` is the copy the headline was built from). Severity is the strongest occurrence, never a sum, and the 3+ distinct list terms step-up counts distinct terms. PDF `text_content` now holds a form feed (U+000C) before each page, which is how pages are derived.
- `PII Hit` `pii:SeedPhrase`: `matchedValue` and `contextSnippet` show the full phrase; High with a valid BIP-39 checksum when the valid window is the whole run of wordlist words or seed/recovery/phrase context is near; Medium otherwise (a 4-bit checksum passes by chance 1 time in 16 per window). The hit also carries `offset`, `matchLength` (the matched phrase length) and, on phone facts, `record_id`, so the Communications view re-marks the span in the message body. The finding and the source record both keep the phrase verbatim in facts.json, case.sqlite and report.html.

Operator files (offline, SHA-256 and entry count in the footprint; absent or unreadable = "NOT RUN" line worded accordingly, only on a phone scan; the stalkerware line says Android packages only, iOS bundle ids are not checked): `<sidecar>/mobile/watchlist.txt` (typed lines `phone:`, `upi:`, `imei:`, `wallet:`, optional `,label`) and `<sidecar>/mobile/stalkerware-ioc.yaml` (the Echap `ioc.yaml`). Hashsets are the existing `hashsets/known-bad`.

#### Phone visualisations (front-end only, no payload change)

When the scan holds `mobile.*` `Call Log` or `Messages` facts, four views join the top of the sidebar (after Dashboard, Correlation, Device, Communications): **Person timeline**, **Call network**, **Calls** and **Money in and out**; the Correlation page also gains three key visuals when no rule linked anything. Computer scans never show them. They read the injected facts only (`src/report-template/src/modules/phone-data.js`), so no C# or schema change:

- People are keyed by the last 10 digits of a number (alphanumeric sender ids by their upper-cased text) and labelled with `counterpart_name`, else the saved Contacts name for that key, else the raw number.
- Channels come from `Call Log.app` (Phone first, then WhatsApp, Instagram, FaceTime, then any other app by count); person-to-person `Messages` are the extra `SMS` channel. Alphanumeric senders are left out of the person views.
- Money is read from `Messages` whose `counterpart` is an alphanumeric sender id (bank/UPI text): amount, debit or credit, payee written in the text. It belongs to the sender id, never to an address-book person; OTP and promotional texts are never money; a repeat of the same sender, direction and amount inside 15 minutes counts once.
- Night calls are calls between 00:00 and 05:59 in the report's display zone.
- The phone correlation line counts `COR-PH*` rules from `Correlation Coverage.rules`: "checked" are the rules that had data, "no data" those whose status says `0 rows`, `not evaluable` or `did not run`.

#### Correlation sub-artifacts (`analyzers.correlation`)

Rendered by the **Correlation** view (`modules/correlation*.js`, sidebar entry under Dashboard, `#correlation`), and
also listed under Modules like any other module. The engine is a post-pass, not a registered module, so `ModulesRun`
never names it; `data.js`'s `resolveModules` labels the undeclared id `"Correlation records"`. No new payload section exists:
the view reads ordinary facts from the islands (decision record `docs/decisions/correlation-engine.md` §3.8-3.10).

- **`Correlated Finding`** (ThreatAnomaly, `Severity` set by the engine, tiered by `theme.js` like any fact). Fields:
  `title`, `rule_id`, `finding_id`, `triage_group`, `first_act_utc`, `last_act_utc`, `accounts` (`"; "`-joined),
  `completeness`, `sources`, `steps`, `evidence` (one line per step, `\n`-joined), `other_explanations` (`\n`-joined),
  `label`. `steps` is a JSON string, an array of `{step, module, sub_artifact, act_utc, last_act_utc?, time_kind,
  item, process, parent, account, link_type, join_key, join_value, record_count, signal}`; `time_kind` is
  `exact|list|range|bound|undated` and `link_type` is `identity|record|value|sidebyside|null`. The view draws
  `value`/`sidebyside` links dashed (matched on a shared value, not an identifier) and places undated steps at
  `ScanStartUtc` ("acquired"). `rule_id: "COR-UNLINKED-01"` is the unlinked-signals listing: it is shown as its own
  table, not as a finding (its `steps` carry only `step, module, sub_artifact, act_utc, time_kind, item, account`).
- **`finding_refs`** on any cited fact: comma-joined `finding_id`s. The record drawer shows the cited rows from the same
  (module, sub-artifact) as the step, and "Open in Filter Search" calls `openFilterSearch(finding_id)`
  (`filter-search.js`): a literal search (smart match off) listing every row that cites the finding plus the finding.
- **`Activity Day`** (SystemContextMetric): `account` (`"Unattributed"` when the act names none), `day_utc`
  (`YYYY-MM-DD`), `total_acts`, `quarter_hour_counts` (96 comma-joined integers, UTC quarter-hours from `day_utc`
  00:00). Each non-zero quarter becomes an instant and is moved onto the display zone's wall clock in the browser
  (`dom.js` `displayParts`, following the report's zone/UTC toggle); C# never converts. Quarter-hours keep +05:30 and
  +05:45 exact. The calendar, the hour heatmap and the storyline's machine-activity bars all count these buckets.
  - **Quiet hours** (`correlation-activity.js` `quietHours`): a display-zone hour of day under 5% of the busiest hour,
    over every account, judged only with at least 200 acts. `MIN_EVENTS`/`QUIET_SHARE` mirror
    `OsArtifactRiskAnalyzer.MinimumSessionsForBaseline`/`QuietHourShare`; `tests/fixtures/quiet-hours/cases.json` is
    read by both the C# test and `test/correlation-activity.test.mjs`. An active cell in a quiet hour is "unusual",
    judged per day; a step in a quiet hour gets an "unusual hour" mark. The engine's own `quiet_hours_note` uses the
    machine's zone, so the two agree whenever the display zone is the machine's.
  - **Silent stretch**: 3 or more zero-count display-zone days with an active day on both sides. Display only, never a
    finding, worded exactly "No records — the PC was off, or records were removed; this view alone cannot tell which".
- **`Triage Verdict`** (one fact, `Severity` null, `Classification` SystemContextMetric; decision record `docs/decisions/triage-verdict.md` §6.9). Computed once in C#; the report and GUI never re-score. Fields (all strings; JSON fields are strings holding JSON):
  `verdict` (`SEIZE`|`REVIEW`|`LOW`), `verdict_text` (one of three fixed strings), `override` (`critical_ioc`|`seize_on_match`|empty), `score` (0-100),
  `lenses` (`[{key,name,state:assessed|partial|unassessed,state_note,score,raw,capped,indicators:[{id,label,class:H|A|P|X,pts,rows,superseded_by?,finding_ids[],cited:[{module,sub_artifact,text}]}]}]`, fixed order compromise, concealment, data, money, content; a superseded indicator is listed with `pts` 0 and `superseded_by`),
  `reasons` (`[{reason_id,lens,class,pts,text,finding_ids[],modules[]}]`, at most 5, `reason_id` = indicator id), `tier_explanation`, `actions` (`[{level:act|info,text,reason_id?,source_ref?}]`),
  `handling_flags` (`{fde_volumes[],running_encryptors[]}`), `confidence` (`Strong`|`Moderate`|`Weak`|empty on LOW), `confidence_modules` (comma-joined collector ids), `not_examined` (JSON array of lines), `caveat`, `points_table_sha256`, `label`, `finding_id` (`TRIAGE-VERDICT-01#1`).
  Up to three cited records per scoring indicator carry `TRIAGE-VERDICT-01#<indicator id>` in `finding_refs`. `Correlation Coverage.rules` gains `TRIAGE-VERDICT-01` (`evaluated, <tier> <score>`). No verdict is emitted for a phone-only scan (status `not evaluated: phone-only scan`).
- **`Correlation Coverage`** (one fact): `rules` (JSON array of `{rule_id, name, status, found, checked?}`; `checked` is a plain-language count of what the rule considered, e.g. "163 code messages received; 0 sent on", omitted when the rule has none), `facts_observed`,
  `dated_acts_counted`, `linked_findings`, `unlinked_signals`, `bursts`, `listing_note`, `subartifacts_projected`,
  `subartifacts_not_an_act`, `subartifacts_deferred_w2`, `deferred_w2_facts_seen`, `unknown_subartifacts`,
  `reference_time_utc`, `quiet_hours_note`, `checked_span` ("YYYY-MM-DD \u2192 YYYY-MM-DD", first and last dated act, UTC), `checked_sources` (semicolon-separated "<sub-artifact> <dated acts>", largest first). Rendered as the coverage card; its absence is stated, never shown as blank.

**Page-wide filter.** The Activity card's From/To (display-zone days), presets and account select drive one state
read by the findings list (a finding is in range when any step is), Flow ("outside the filter" steps faded), Storyline
(drag to set dates), calendar, heatmap and Programs (a program is kept when one of its record instants is in range and,
for an account, when a record names it; the hidden count is stated). Network endpoints are live sockets with no
history, so the filter does not apply there, and the card says so.

**Machine Summary page (`#machine-summary`, `correlation-machine.js`), computed in the browser (§3.10).** It sits after
Correlation in the sidebar and has its own date/account filter (Programs only) and zone switch.
- *What we concluded about this machine* (`machine-conclusions.js`, opens the page; no new payload section, nothing
  collected): six sections in order, each a list of plain-language lines (severity badge, tag, linked sentence) built
  from facts already carried. `buildConclusions({facts, modules, truncations})` is pure; `renderConclusions` uses
  `textContent` only, a solid fill (no blur) and a 1-column grid at 390px.
  1. *Encryption*: `analyzers.encryption` facts with Severity `CriticalFde` (labelled "Full-disk encryption", Critical
     tier), `Encrypted Container*` / `Potential Encrypted Container*` (one count line, confirmed = High), `EFS Encrypted File`
     and `Encrypted Archive`; plus one state line per `crossplatform.encryption` `FDE Volume State`
     (`os_provider` BitLocker/FileVault/LUKS, `volume`, `fde_active`) not already covered by a Critical line.
  2. *Live threats*: facts with Severity `CriticalIoc` (labelled "Live indicator": `Known-Bad Process Image`,
     `C2 Endpoint Match`), then `YARA Hit`, `Hash Match`, `Hash Match (Conflict)` counts at their highest tier.
     Critical stays one tier; the tag, not a fifth colour, separates the FDE and IoC classes.
  3. *Correlated findings*: a count line per `triage_group`, then the top 5 findings by tier (not `COR-UNLINKED-01`,
     not `COR-POSTURE-01`), each opening that finding on the Correlation page.
  4. *Concealment posture*: the `Correlated Finding` with `rule_id` `COR-POSTURE-01`: its tier, `posture_score`, and each
     evidence step as a signal line; `not_examined` (comma-separated module ids, shown by display name) becomes the
     section note and a "Not examined" line. No finding: "None found" when `Correlation Coverage.rules` holds
     `COR-POSTURE-01` and its status is not "not evaluable"/"did not run"/"0 rows"; otherwise "Not assessed".
  5. *Evidence not on this disk* ("Seize or request before leaving"): `analyzers.correlation` /
     `Off-host Evidence` facts, fields `item_kind` (vm|container|cloud), `item`, `location`, `reason`, `source_module`,
     `source_sub_artifact`, `source_path`. Unscored, so the badge reads "No score"; a line opens Filter Search on `item`.
  6. *Not examined*: collector modules in `ModulesRun` with `NotRun` or an `IncompleteReason`, the trimmed tables from
     `Truncations` (one summary line), and the posture `not_examined` list. Analyzers are skipped (operators do not select them).
  An empty section reads "None found", or "Not assessed" when no module that answers it ran (no fact from it and no
  listed run without a failure reason; for 3 to 5, no `analyzers.correlation` fact). It is never blank.
- A pack finding carries `rule_source` (`hq-pack:<file>@<sha8>`, absent on built-ins); the finding card shows it as
  "Rule source: HQ pack <file>@<sha8>".
- *Programs*: one row per program leaf name from every fact carrying FrequencyStacker's `execution_sources` (plus
  `UserAssist`), with `times_seen_in_scan`, `run_count`, the folder, the sources and the latest `*_utc` instant; every
  program is listed, 25 a page. *Signed* is the worst `signature_status` (`Trusted` → signed, `Unsigned`, `Untrusted` →
  invalid signature) found on the record itself or on ANY fact in the scan naming the same drive-less normalised path or
  SHA-1/SHA-256; `Unreadable`/`NotApplicable`/absent → "not checked". System binaries are mostly "not checked" because
  `ExecutionSignerRule` drops vendor-signed vendor-folder rows as noise, so their verdict never reaches the output.
- *Network endpoints* (`correlation-endpoints.js`): a program → remote map (one compact "listening :p …" node per
  program) and a table of EVERY `Network Connections` fact (Program, PID, Local, Remote, State, Threat match), sortable,
  filterable by state and "only flagged", 25 a page. A remote is coloured by the highest tier of any analyzer fact whose
  `sourceSubArtifact` is `Network Connections` with that `remote_address`, or by a finding citing the connection.
- Both cards read `Truncations` for the (module, sub-artifact) pairs they used and state "Built from … X of Y" when any
  was trimmed.

**Checks line.** Coverage and the unlinked-signals table are folded into one line at the bottom of the Correlation page
("Checks: N rules · found · no match · not evaluable · unlinked signals", each rule in exactly one bucket) that opens
both; print shows them open.

**Graph tab** uses `force-graph` 1.51.4, an npm dependency bundled into `template.html` by Vite; it fetches nothing.

#### `FootprintEntries[]` -- mirrors `FootprintEntry.cs` exactly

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

### Content identity (2026-11-14, `docs/manual/13-architecture.md` §13.7a)

Content Extraction hashes each candidate that shares a size with another once (SHA-256), and reads **one file per content**. Every other byte-identical file is reported as a light `Document Content` row, so the row count still equals the file count but the text appears once.

- **Copy row fields:** `path`, `directory`, `format`, `source_doc_sha256`, `same_content_as` (the first copy found in sweep order, whose row carries the text), `extraction_method` = "identical to an earlier file, not re-read", `sensitive`, `source_root`. No `text_content`. Copy rows are never `Severity`-scored by the collector.
- **Labels:** `source_doc_sha256` "File SHA-256", `sha256` "SHA-256", `same_content_as` "Same Content As". A copy shares its `source_doc_sha256` with its first copy; two paths with the same value hold identical bytes.
- **Hits:** a keyword, regex or PII hit in the text is ONE finding. Its `pathCount` and `alsoFoundAt` list the first copy and every copy path (first 200, then "and N more"). A copy row has `entity_hits=yes` exactly when its first copy does, so noise handling treats the pair alike.
- **Repeat after a failed first copy:** if the first copy's extraction timed out or threw, each copy reads its own body, so a copy row never inherits a transient failure.
- **YARA:** one scan per distinct digest among the candidates; the verdict (and each hit) is repeated on every copy's own path.
- **Correlation:** `File Hash` and `Document Content` rows join through the content-hash slot with the `JoinKeys.Sha256` normaliser (64 hex digits, lower case, never the all-zero digest). Identical copies at other paths therefore link in the graph. `Document Content` is a projected `FileSeen` row with no act time and `NoCount`, so it feeds chains but never the activity counts.
- **Content index:** a copy row is indexed with its first copy's text appended, so a search finds the copy's path.
- **Footprint:** one `Content Extraction: content identity` line per run: files hashed and seconds, distinct contents, copies not re-extracted (light rows, withheld, read in full), bytes not re-read, OCR runs avoided, unique-size files not pre-hashed.

### Hash Collected Files (opt-in, `--hash-collected`)

Off by default. When on, `NamedFileHasher` runs once, after system activity is excluded and before `facts.json`, `case.sqlite`, `hashes/` and the report are written. It adds fields to the artifacts that name a file, adds `Artifact Store` rows to `hashes/<module>.csv`, and can add late `Hash Match` findings. Phone scans never run it. When off, none of the fields below exist and the `Hash Collected Files` scan setting reads `Off`.

**Fields stamped on an artifact** (new keys; `md5` and `sha256` are not reused because the report labels them "Extracted Content SHA-256"). Only an artifact that names a file (resolved through `FactFilePaths`) is stamped. Stamping copies the artifact; the collector's own fields are unchanged.

| Key | Label | Value |
|---|---|---|
| `file_md5` | File MD5 | Lowercase hex, 32 digits. Present only when the file was read, or its digest was reused |
| `file_sha256` | File SHA-256 | Lowercase hex, 64 digits. Same rule |
| `file_hashed_path` | File Read for Hash | The absolute path that was opened. On a skip it carries the path that was named |
| `file_hashed_size_bytes` | Size Hashed | Decimal bytes read. Not written when the digest was reused or the file was skipped |
| `file_hashed_utc` | Hashed At | ISO 8601 round-trip UTC time at the end of the read. Same rule as the size |
| `file_hash_status` | File Hash Status | One of the strings below |

`file_hash_status` values, exactly as written by the code:

| Status | Digest fields present | Meaning |
|---|---|---|
| `Hashed` | Yes | The file was read in full and did not change during the read |
| `Hashed — may be a later file of the same name` | Yes | As `Hashed`, on a macOS FSEvents row whose decoded flags include `Removed`: the record is a deletion and a file of that name exists now |
| `Hashed earlier in this scan (<module id> / <artifact type>)` | Yes (md5, sha256, path only) | Another artifact (File Hash, Binary Integrity and so on) already carried a digest for the same path; the file was not read again |
| `Not hashed — over the 500 MB limit` | No | The file is larger than 500 MB |
| `Not hashed — access denied or file locked` | No | The open or the type check was refused |
| `Not hashed — changed while being read` | No | Size, modification time or change time differed before and after the read, or the bytes read did not equal the size. The digest was discarded |
| `Not hashed — read stalled (timed out)` | No | No data arrived for 15 seconds, or the device was skipped after two stalls |
| `Not hashed — cloud-only placeholder` | No | A macOS dataless file, or a Windows file with the Offline or recall attributes. Reading it would download it |
| `Not hashed — on a network share` | No | The path is on a network location |
| `Not hashed — the pass stopped before this file` | No | More worker threads were abandoned than there are workers, or the pass was stopped, before the file was reached |

A file that is gone, a folder, a pipe, socket or device, a link, this scan's own output or tool medium, or a file on another volume than the selected one is not stamped. The artifact keeps no `file_hash_status`; the count by reason is in the Scan Activity Log (module `scan`, line "Hash Collected Files, files not read"). An artifact that already carried its own digest (File Hash, Binary Integrity, Document Content and the other types `HashExport` maps) is not re-read and is counted as "already carried their own digest".

**`hashes/<module-id>.csv`.** A stamped artifact is listed with the standard columns. Its Object Hashed is "file named by this record, read in full at its path after collection (final-list hash pass)", or "file named by this record; digest taken earlier in this scan by another module (final-list hash pass)" for a reused digest; File Path is `file_hashed_path`. Each artifact store a module parsed (the file named by `source_file`, `source_log_files` split on `; `, `source_db`, `store`, `store_path`, `config_source`, `resume_source`, `registry_source`, `task_file`, `log_path`, `config_source_file`, `hostconfig_source_file` or `oci_spec_source_file`) is read once and written as one row per module and file, after that module's artifacts:

| Column | Value |
|---|---|
| Artifact Type | `Artifact Store` |
| Object Hashed | `artifact store this module parsed, read in full at its path (final-list hash pass)` |
| File Path | The store path |
| File Size (bytes) | Bytes read |
| MD5, SHA-256 | The digests |

A store is never stamped onto the artifacts parsed from it: one journald file can feed thousands of rows. `hashes/README.txt` describes the pass. An artifact store whose read was skipped has no row.

**Late `Hash Match` findings.** If a known-bad hashset was already loaded by the keyword and hash analyser, the new digests are matched against it, and each match is a `Hash Match` (or `Hash Match (Conflict)`) finding from `analyzers.keywordhash`, with the fields of any other hash match (`sourceModuleId`, `sourceSubArtifact`, `matchKind`, `listOrSet`, `path`, `md5`, `sha256`, `conflictNote`, `seize_on_match`) plus two more:

- `named_by_count`: how many artifacts named this file. One finding is raised per distinct file, not per artifact; `sourceModuleId` and `sourceSubArtifact` come from the first artifact that named it.
- `found_by`: always `Hash Collected Files`.

`path` is the absolute path that was read. These findings are added after correlation, so they are not linked to other artifacts, and YARA candidacy was not widened by this pass. When no known-bad set was loaded the Scan Activity Log says the new digests were not matched. Scan end time (`ScanEndUtc`) is set after this pass, so it includes the hashing time.

### What the frontend deliberately does NOT ask for

- No severity tier invented client-side beyond the `Severity` -> Classification fallback chain
  documented above -- a fact with no `Severity` and `Classification: "SystemContextMetric"` is
  never promoted to Medium/High/Critical by any frontend heuristic.
- No aggregate counts **beyond `ScanMetadata.SubArtifactStats`** -- the frontend still computes
  every other chart/table grouping from the real facts. Keeps the contract small and the backend
  from having to keep two representations in sync.

  **The carve-out, and why it is exactly this narrow.** Per-module islands only buy a fast first
  paint if the Dashboard and the sidebar can render without decoding any of them — and both are
  built from per-sub-artifact counts and a severity mix, which previously meant walking every
  fact. Those numbers, and only those, are now precomputed. The rule's original reasoning (don't
  keep two representations that can disagree) is honoured by construction rather than waived:
  `SubArtifactStats` is derived inside `ReportGenerator.WriteAsync` from the very list it is about
  to split into islands, so there is no second source to drift from, and its tier resolution is
  specified above to match `theme.js` exactly.

  **Footprint-by-kind is deliberately NOT precomputed**, though it sits in the same family. The
  whole (budgeted) `FootprintEntries` array already rides in the shell island, so the frontend can
  tally it without touching a module island — precomputing it would add a second representation
  for no first-paint gain, which is the thing this rule exists to prevent.
- No pre-formatted display strings (no `"3 facts"`, no localized dates) -- raw ISO timestamps
  and raw counts only; formatting is a frontend concern.

### Amendment 2026-11-20 (wording pass)

- `PrivilegeLevel` is now `"Administrator"` on Windows, `"root"` on macOS and Linux, or `"Standard user"`.
- Module display names changed: `"Keyword Hits"` is `"Keyword Matches"`; the Live tiers are `"<OS> Artifacts"` and the Lab tiers are `"<Name> (Lab)"` (for example `"Event Logs (Lab)"`).
- `IncompleteReason` wording: `"Not run: included in <module>."` (superseded), `"Not run: not covered by the current licence."`, `"Stopped by operator at <time>; <n> artifacts collected before the stop are in this report."` and `"Completed with errors: <Type>: <message>. ..."`. The `"Not run: "` prefix is unchanged.
- Scan setting names are Title Case (for example `"Hash All Files"`, `"Worker Threads"`); states `"On"`, `"On (inert)"` and `"Off"` are unchanged.
- The Scan Activity Log line `System-noise drop: N fact` keeps its prefix; the run identity line now begins `"Scan identity (...)"` and the old `"Run identity (...)"` form is still parsed.

**Amendment 2026-11-20 (wording pass).** Each correlated-finding step gains `link_label` (plain words for `join_key`, for example "same file", "same hash", "same account name"; composites read "same file and same address"), and each finding gains `triage_group_label` (plain group name). `join_key` and `triage_group` are unchanged. The fixed label string is now "Investigative lead, not a conclusion". Rule names are Title Case, step names are short acts, and the Triage Assessment area names are Compromise, Data Hiding and Removal, Data Movement, Money and Cryptocurrency and Content Matches. The status substrings "not evaluable", "did not run", "0 rows" and "not applicable" are unchanged.

---

## 12.2 Common fields — one vocabulary for laptop and phone artifacts

**Status:** adopted 2026-10-26 with Gateways #26 (Android) and #27 (iPhone).

ForenSight has **one** `Fact` schema (`src/ForenSight.Core/Fact.cs`): `ModuleId`, `SubArtifact`,
`Classification`, `Fields`, `Severity`. A phone scan emits exactly that shape, so every analyzer,
`facts.json`, `case.sqlite`, the correlation engine and the report work unchanged.

What a single schema does **not** give for free is *the same names for the same thing*. This document
is that contract. When a concept exists on more than one platform, it uses the sub-artifact name and the
field names below, on every platform. A later AI or cross-case layer can then ask *"every message to
+91 98xxx 44102, on the laptop and the phone"* as one query over `sub_artifact = 'Messages' AND
counterpart = …`, instead of one query per collector.

### Rules

1. **Names are `snake_case`**, plain English, no OS field names (CLAUDE.md §4A). Times end in `_utc`
   and hold ISO-8601 UTC (`2026-10-25T21:14:03Z`). Durations end in `_seconds`. Sizes end in `_bytes`.
2. **Reuse before you invent.** A sub-artifact that already exists on the laptop keeps its laptop name
   on the phone: `Installed Applications` (not "Installed Apps"), `Browsing History` (not "Browser
   History"). The gateway catalogues used the short names; this document overrides them.
3. **A field that means the same thing has the same name**, even when the source calls it something
   else (`ZSERVICE_PROVIDER`, `CallLog.Calls.TYPE`, `chat.service_name` all become `app` / `direction`).
4. **Decode, don't echo** (§4A/§4B). `direction` is a word, never an Android `TYPE` integer; Core Data
   seconds-since-2001 become `_utc` instants. Where the raw value matters for verification, it may ride
   along as `raw_*` (e.g. `raw_type`), never instead of the decoded value.
5. **Provenance on every phone fact:** `source` names the path that produced the row —
   `collector app` (the Kotlin agent), `adb` (the per-artifact ADB fallback, Gateway #26 §4),
   `adb + collector app` (the Android `Device` row when both contributed), `encrypted backup` (iPhone), or
   `lockdown` (the iPhone `Device` row, read live from the phone's lockdown service). An investigator can
   always say *how* a row was read.
6. **Collectors never score.** A `risk_indicator` is a decoded fact ("Sideloaded + can read SMS"),
   never a severity.
7. **`record_id` on every row that has one:** the source store's own row id (Android provider `_id`, iOS
   `ROWID` / `Z_PK`). It is how an examiner finds the exact row again in the source database when
   verifying a fact; it is not a join key.

### The evidence source (one per scan)

Not a fact: it is `ScanMetadata.EvidenceSource` in the report and the one-row `evidence_source` table in
`case.sqlite`. Same shape for every scan (`src/ForenSight.Core/EvidenceSource.cs`).

| Field | Computer | Android phone | iPhone |
|---|---|---|---|
| `kind` | `Computer` | `AndroidPhone` | `iPhone` |
| `model` | host name | "Samsung Galaxy A54 5G" | "iPhone 13" |
| `manufacturer` | — | samsung | Apple |
| `os_version` | OS description | "Android 14" | "iOS 18.1" |
| `identifier` | machine name | ADB serial | UDID |
| `connected_via` | "Live host" | "USB (ADB)" / "ADB + Collector app v1.0" | "USB (encrypted backup)" |
| `extraction_type` | "Live triage" / "Lab" | "Logical" | "Logical" |

### Shared sub-artifacts

#### `Device` — not an act (context)

`model`, `manufacturer`, `os_version`, `serial`, `identifier`, `device_name`, `build_fingerprint`,
`security_patch`, `phone_number`, `imei`, `sim_operator`, `timezone`, `connected_via`, `extraction_type`,
`source`, plus per platform:

| Field | Platform | Meaning |
|---|---|---|
| `sdk_level` | Android | API level (`34`), from `ro.build.version.sdk`. |
| `product_code` | Android | The maker's model code (`SM-A546E`), next to the marketing name in `model`. |
| `sim_state` | Android | `gsm.sim.state` as the phone reports it (`READY`, `ABSENT`, `LOADED,ABSENT` for dual SIM). |
| `bootloader_locked` | Android | `true` when verified boot is green, `false` when orange (unlocked); empty otherwise. |
| `root_indicators` | Android | Decoded root signs: known root-manager packages, `ro.debuggable`/`ro.secure`/test-keys, unlocked bootloader; `none found` otherwise. Curated list, not exhaustive. |
| `device_owner`, `profile_owner` | Android | Device owner / work-profile owners from `dumpsys device_policy`. UNVERIFIED on hardware. |
| `jailbreak_indicators` | iPhone | Known jailbreak apps (Cydia, Sileo, Zebra, Filza, unc0ver, Dopamine…) among the backup's app list; curated, not exhaustive. |
| `mdm_profiles`, `supervised` | iPhone | Installed configuration profiles (MDM enrolment flagged) and supervision, from the backup's profile store; `not in this backup` when the store was not backed up. |
| `airplane_mode` | Android | `true`/`false` at scan time — the checklist asks for it on. |
| `build_version` | iPhone | iOS build (`22B83`), more precise than `os_version`. |
| `product_type` | iPhone | Apple's hardware id (`iPhone14,5`), from which `model` is named. |

`os_version` and `model` here are what `EvidenceSource.EnrichFrom` reads to fill the report header.

#### `Messages` — act: message sent / received (Exact)

| Field | Meaning |
|---|---|
| `timestamp_utc` | When the message was sent (outgoing) or received (incoming). |
| `direction` | `incoming` · `outgoing` · `draft` · `failed` · `queued` |
| `counterpart` | The other party's address exactly as stored: phone number, e-mail, short code ("VK-HDFCBK"). |
| `counterpart_name` | Contact name for `counterpart`, when the address book has one. |
| `body` | The text. Never truncated in `facts.json`. |
| `app` | `SMS` · `MMS` · `iMessage` · `RCS` · `WhatsApp` (iPhone, from the backup) |
| `thread_id` | Conversation id — the report groups bubbles by it. |
| `read` | `true` / `false`. |
| `read_utc` | When it was read, where the platform records it. |
| `chat_name` | A group conversation's name (iMessage group), kept apart from `counterpart_name`. |
| `subscription_id` | The phone's subscription id for the SIM that carried it (Android); not a slot number. |
| `attachment_count`, `attachment_names`, `attachment_sha256` | MMS parts / iMessage attachments; hashes `;`-separated in part order. The hash-set analyzer checks each part (see `12-data-formats.md`, phone plain checks). |
| `sent_by_sender_utc` | Incoming only: when the sender's phone sent it (SMS `date_sent`), next to the received time in `timestamp_utc`. |
| `record_count` | Rows merged into this one (an MMS and its parts are one act, §2c). |
| `chat_type` | WhatsApp: `one-to-one` · `group` · `broadcast list` · `status` · `channel` (or `other (chat type N)`). |
| `message_type` | WhatsApp: `Text`, `Image`, `Video`, `Voice or audio`, `Contact card`, `Location`, `Link`, `Document`, `GIF`, `Sticker`, `Deleted for everyone`, or `other (type N)` for a code not corroborated. |
| `attachment_path`, `attachment_type`, `attachment_size_bytes`, `media_title`, `duration_seconds` | WhatsApp media referenced from the message row: the stored path (relative to the app container), mime type, size, title or caption, audio/video length. The media file itself is never opened. |
| `gps_latitude`, `gps_longitude` | WhatsApp location messages only. |
| `shared_contact`, `shared_contact_numbers` | WhatsApp contact card: the name and the numbers in its vCard. |
| `starred`, `deleted`, `chat_hidden`, `chat_archived` | WhatsApp, emitted only when `true`. `deleted` = deleted for everyone: the row is kept, its text is whatever the app left. |
| `whatsapp_id` | WhatsApp address that did not resolve to a number (a privacy id); empty when `counterpart` is a number. |
| `source` | Provenance (rule 5). |

#### `Call Log` — act: call (Exact)

`timestamp_utc`, `direction` (`incoming` · `outgoing` · `missed` · `rejected` · `blocked` ·
`voicemail`), `counterpart`, `counterpart_name`, `duration_seconds`, `answered` (`true`/`false`),
`app` (`Phone`, `FaceTime`, `WhatsApp`, … — the VoIP provider where the platform records it),
`subscription_id` (the phone's subscription id for the SIM that carried it — not a slot number),
`location` (the place the phone's own geocoder gave the number, e.g. "Mumbai, India" — about the number,
not where the phone was), `source`. WhatsApp calls (iPhone) add `call_type` (`voice` · `video`), `group_call` (`true`), `participants` (`; `-separated numbers of a group call; `counterpart` is empty for it) and `whatsapp_id` (an unresolved privacy id).

`direction` is `unknown` (Messages and Call Log) when the platform's type code is one ForenSight does not
know; the code itself is kept in `raw_type`.

#### `Contacts` — not an act; join keys phone / e-mail

`name`, `phone_numbers` (`;`-separated, as stored), `emails` (`;`-separated), `organisation`,
`account_type` (`com.google`, `com.whatsapp` — shows which apps sync this contact), `times_contacted`,
`last_contacted_utc`, `starred` (`true` when the owner marked the contact a favourite), `source`.

#### `Installed Applications` — act: application installed (Exact on Android, Bound on iPhone)

Laptop collectors already emit this sub-artifact; phones use the same name and these fields:
`application` (display label), `package` (Android package / iOS bundle id), `version`, `installed_on`
(UTC), `last_update_utc`, `installer` (`Play Store`, `ADB / sideloaded`, `App Store`, an OEM store…),
`install_type` (`user` / `preinstalled`), `granted_permissions`, `risk_indicator`, `launchable` (Android: `true` when it has a launcher icon a person
can tap; empty when the launcher query was refused), `enabled` (Android: `false` when the app is disabled),
`data_coverage` (on every phone row: what this scan read of the app's own data. iPhone: `parsed — <database>`,
`in the backup, no parser yet (N files)` or `not in the backup`, with the reason where known, e.g. Signal;
Android: the app sandbox is not reachable), `source`.

#### `Browsing History` — act: page visited (Exact)

Same name and core fields as the laptop browsers: `url`, `title`, `visit_time_utc`, `visit_count`,
`browser`, plus `record_count` when identical reloads were merged (§2c), `source`.

#### `Accounts` — join key e-mail / phone (Android: messaging accounts; iPhone: accounts still signed in)

`account_name`, `account_type` (`com.google`, `com.whatsapp`, `com.samsung.android.mobileservice`…),
`application`, `source`. iPhone adds `owning_app` (the app that created the account), `created_utc` (when it
was added), `status` (`signed in`, `signed out`, `needs re-authentication`, plus `hidden in Settings`) and `services` (`; `-separated: the calendar, contacts, Find My… bindings that hang off the sign-in).
Username-less placeholders and service bindings that repeat their parent sign-in are not emitted; a binding with its own username (an iMessage or FaceTime registration) is its own row.

#### `Contact Interactions` — act: contact with a person or group (Range, iPhone)

One row per app, kind, direction and person or group, merged from the system's own per-event record (§2c).
`app` (`WhatsApp`, `Snapchat`, `Gmail`, `Messages`, `Phone`… or the bundle id), `bundle_id`, `kind` (`message`,
`call`, or `other (mechanism N)` for codes ForenSight has not decoded), `direction` (`incoming` · `outgoing` ·
`other`), `counterpart` (number, e-mail or handle), `counterpart_name` (the display name the app held),
`chat_name` (the group or conversation name; an outgoing group message names no single `counterpart` and is counted once, an incoming one keeps its sender beside it), `first_utc`,
`last_utc`, `times_utc` (every event start, `; `-separated, oldest first), `record_count` (events merged), `source`.

#### `Notes` — act: note written (Range created..modified, iPhone)

`title`, `body` (the note text; empty for a locked note or one whose text could not be decoded), `attachment_count`
(images and files placed inside the note; their content is not read), `folder`, `account` (`iCloud` or the on-device store),
`created_utc`, `modified_utc`, `locked` (`true`/`false`), `deleted` (`true` when marked for deletion or in Recently Deleted),
`record_id`, `source`.

#### `Calendar` — act: event (Range)

`title`, `start_utc`, `end_utc`, `all_day` (`true`/`false`), `location`, `description`, `organizer`,
`attendees`, `account_name`, `account_type` (which app or account owns the calendar), `deleted` (`true`
when the provider still holds an event marked deleted, otherwise empty), `source`.

#### `App Usage` — act: application used (Range)

`application`, `package`, `start_utc`, `end_utc`, `duration_seconds`, `source`.

#### `Media` — act: photo / video taken (Exact)

`path`, `file_name`, `size_bytes`, `mime_type`, `taken_utc`, `modified_utc`, `dimensions` (`4000x3000`),
`album` (the MediaStore bucket: `Camera`, `Screenshots`, `WhatsApp Images`), `gps_latitude`,
`gps_longitude`, `sha256` (Phase 3), `source`. (A `camera` make/model field is NOT emitted yet; it needs
EXIF, which is Phase 3.)

#### `Photos` — act: photo / video taken or saved into the camera roll (Exact, iPhone)

`file_name`, `original_file_name` (only when it differs), `folder`, `kind` (Photo / Video), `type` (Screenshot, Live Photo,
Screen recording...), `timestamp_utc` (the act time: capture time for a Camera shot, else when it reached the library), `taken_utc`, `added_utc`, `gps_latitude`, `gps_longitude` (same names as `Media`; empty when
the phone recorded no location), `origin` (only for shared or other-source items), `hidden`, `favorite`, `deleted`, `deleted_utc` (Recently Deleted), `saved_by` (the app that
saved it, with its bundle id), `name_warning` (only when a name holds hidden direction/format characters, shown as `<U+202E>` tags; the names themselves are kept verbatim), `record_id`, `source`.

#### `iPhone Wi-Fi Networks` — act: manual join (Exact), network removed from the list (Exact), iPhone

One row per network. Same names as macOS `Saved Wi-Fi Networks` where they fit: `ssid`, `security_type`, `bssid` (all access points, `; `-joined), `first_seen_utc`,
`last_connected_utc`, `connect_mode`, `user_joined_utc`, `auto_joined_utc`, `how_it_was_added`, `hidden_network`. Plus `status` (Saved on the phone / Removed from the phone's list /
Private-address record only), `captive_portal`, `removed_utc`, `gps_latitude`/`gps_longitude`/`location_utc` (the recorded place of the access point last joined), `private_mac_address`,
`record_count`, `source`. Only `user_joined_utc` (a person chose the network) and `removed_utc` project as acts; an automatic join is the phone reconnecting by itself. No password: the phone keeps it in the keychain.

#### `Bluetooth Devices` — not an act

`name`, `address`, `device_type`, `source`.

#### `Crash Logs` — not an act

`process`, `timestamp_utc`, `timestamp_local`, `crash_type`, `file_name`, `source`.

`timestamp_utc` comes only from the report's own header, which carries the zone (an iOS `.ips` JSON first
line, or a `Date/Time:` line). A date taken from the FILE NAME is the phone's local time with no zone, so it
goes in `timestamp_local` (`yyyy-MM-ddTHH:mm:ss`, no `Z`) and `timestamp_utc` stays empty.

### Adding a field

Add it here first, in the same commit as the collector that emits it. If two platforms already emit the
concept under different names, rename one — a vocabulary with synonyms is the failure this file exists
to prevent.
