using System.IO.Compression;
using System.Reflection;
using System.Text.Json;
using System.Text.Json.Serialization.Metadata;

namespace ForenSight.Core;

/// <summary>One collector module the operator selected, for the report header. See 12-data-formats.md.
/// <paramref name="IncompleteReason"/> is null when the module ran to completion, and otherwise says
/// why it is partial, empty or absent — failed, skipped, superseded or not entitled. Every selected
/// collector is credited, because a module missing from this list is invisible in the report.
/// <paramref name="NotRun"/> is true when it was never started (superseded or not entitled);
/// <paramref name="IsAnalyzer"/> marks an analyzer, which the operator does not select.</summary>
public sealed record ModuleRun(string Id, string DisplayName, string? IncompleteReason = null, bool NotRun = false, bool IsAnalyzer = false)
{
    /// <summary>Opening words of the human IncompleteReason sentence for a NotRun module.</summary>
    public const string NotRunPrefix = "Not run: ";
}

/// <summary>One module's facts island: the module id and the script element carrying its facts.</summary>
public sealed record ReportModuleIsland(string ModuleId, string ElementId);

/// <summary>One on-demand part: rows of an artifact type past the start-up limit, decoded only when a screen needs them. View is set for document matches and document text (see <see cref="FactTruncation"/>).</summary>
public sealed record ReportOverflowPart(string ModuleId, string SubArtifact, string ElementId, int Count, string? View = null);

/// <summary>
/// Precomputed per (module, sub-artifact) counts and severity mix. The narrow carve-out to
/// 12-data-formats.md's "no aggregate counts precomputed" rule: the Dashboard and the sidebar
/// need these numbers to paint, and deriving them client-side means parsing every module island
/// first — which is exactly the wait per-module islands exist to remove. Nothing else is
/// precomputed; every other grouping is still derived from the real facts.
/// Tiers mirror theme.js's severityTier EXACTLY, fallback included, so the two cannot disagree.
/// </summary>
public sealed record SubArtifactStat(
    string ModuleId,
    string SubArtifact,
    /// Facts this sub-artifact carries IN THIS EXHIBIT, on-demand parts included.
    int Count,
    /// Facts this sub-artifact actually produced, BEFORE the report budget. Equal to
    /// <see cref="Count"/> when nothing was trimmed; otherwise the complete figure, so the
    /// dashboard states what the scan collected rather than what survived the exhibit's budget.
    /// Summed across every stat this equals ScanMetadata.FactsFileFactCount.
    int CompleteCount,
    int Low,
    int Medium,
    int High,
    int Critical,
    /// True when any fact here carries a `matchKind` field — a property of the DATA, not a display
    /// rule. The front-end's document-hit reshape moves match records between modules, so it needs
    /// to know which islands to decode together without hardcoding an analyzer module list.
    bool HasMatchKind);

/// <summary>
/// Scan header block. Field shapes are fixed by docs/manual/12-data-formats.md (§ScanMetadata) —
/// the report frontend parses these names verbatim. <see cref="HostOs"/> serializes as its
/// string name via the converter on the enum; the DateTimeOffsets serialize in ISO-8601 "O"
/// round-trip form (the same form <see cref="FootprintEntry.TimestampUtc"/> already uses).
/// </summary>
public sealed record ScanMetadata(
    string ToolVersion,
    string? CaseNumber,
    DateTimeOffset ScanStartUtc,
    DateTimeOffset ScanEndUtc,
    HostOs HostOs,
    string PrivilegeLevel,
    List<ModuleRun> ModulesRun,
    string TargetPath,
    string? ScanTemplateId,
    long ItemsProcessed,
    long Hits,
    List<ScanSetting> Settings,
    /// SHA-256 of the facts.json written beside this report, and the number of facts in it.
    /// The printed exhibit is deliberately a SUMMARY by default — printing every row of a large
    /// scan runs to four figures of pages, which nobody reads and no printer should be asked for.
    /// What makes that honest rather than lossy is this pair: the complete record is on disk, and
    /// the exhibit names it and its hash, so any omission is verifiable rather than silent.
    /// Null/0 only if facts.json could not be hashed (disclosed in the footprint log when so).
    string? FactsFileSha256 = null,
    long FactsFileFactCount = 0,
    /// Number of entries in the footprint.json written beside this report — the COMPLETE count,
    /// taken before FootprintBudget trims the exhibit, so it is normally larger than
    /// FootprintEntries.Length in this payload. Same "exhibit count vs. complete count" honesty
    /// FactsFileFactCount already carries for facts.json; the Scan Integrity view renders this
    /// number, never the length of the trimmed array.
    long FootprintEntryTotalCount = 0,
    /// Precomputed per (module, sub-artifact) counts, filled in by ReportGenerator.WriteAsync from
    /// the facts it is actually shipping — never by a caller, so it can never describe a different
    /// fact set than the islands do.
    List<SubArtifactStat>? SubArtifactStats = null,
    /// The version the tool medium's `current` pointer names — the INSTALLED version, which is not
    /// necessarily ToolVersion (the build that actually ran). Null when this run was not launched from
    /// an update-managed medium, which is the ordinary case for a dev build or a hand-laid-out stick.
    string? InstalledVersion = null,
    /// Plain sentence relating ToolVersion to InstalledVersion — matches, mismatches, or no medium at
    /// all. CFTT validation is per-version and Daubert turns on which build produced the report, so a
    /// build launched directly out of a version folder while the pointer named another is a fact an
    /// examiner must be able to see rather than reconstruct.
    string? VersionPointerState = null,
    /// IANA zone the report opens in (e.g. "Asia/Kolkata"); the report converts instants with Intl. Display only — facts stay UTC.
    string? DisplayTimeZone = null,
    /// File name of the case database exported beside the report ("case.sqlite"), and its size; null/0 when not exported.
    string? CaseDatabaseFile = null,
    long CaseDatabaseBytes = 0,
    /// File name of the SHA-256 manifest written beside the report after every other output file; null when none.
    string? HashManifestFile = null,
    /// What this report describes: the computer, or a phone read over USB (Gateways #26/#27). The same
    /// shape for both, so the report's header card and any later cross-case query read one record.
    EvidenceSource? EvidenceSource = null);

/// <summary>
/// The boot island: everything the report shell needs before a single fact is decoded — the
/// header block (with its precomputed counts), the footprint log, any budget truncations, and the
/// manifest naming each module's own facts island.
/// </summary>
public sealed record ReportShell(
    ScanMetadata ScanMetadata,
    List<FootprintEntry> FootprintEntries,
    List<FactTruncation>? Truncations,
    List<ReportModuleIsland> ModuleIslands,
    List<ReportOverflowPart>? OverflowParts = null);

/// <summary>Root object injected into the report's data island. PascalCase per the contract.</summary>
public sealed record ReportPayload(
    ScanMetadata ScanMetadata,
    List<Fact> Facts,
    List<FootprintEntry> FootprintEntries,
    /// Gateway #19 §4 Option C: sub-artifacts whose facts did not all fit the report's volume budget.
    /// Empty on an ordinary scan. The frontend renders one banner per entry stating carried/total;
    /// the omitted facts are in facts.json, which is always complete.
    List<FactTruncation>? Truncations = null,
    /// Rows past the start-up limit, embedded as on-demand parts (see <see cref="ReportOverflowPart"/>).
    IReadOnlyList<Fact>? Overflow = null);

/// <summary>
/// Injects a scan's data into the embedded single-file HTML report shell
/// (Resources/template.html, built from src/report-template — see Resources/README.md) and
/// writes report.html into the scan's --output directory (the only permitted persistent write).
///
/// The template carries exactly one placeholder token; injection is a single plain string
/// replace, using the DEFAULT JavaScriptEncoder (via <see cref="ForenSightJsonContext"/>). What
/// gets substituted is SEVERAL islands, not one: a small <see cref="ReportShell"/> (header block
/// with precomputed counts, footprint log, truncations, and the manifest naming each module's
/// island) followed by one island per module carrying that module's facts. The browser cannot
/// paint until it has parsed an island, so the Dashboard now waits on the small one only and a
/// module's facts are decoded the first time one of its views is opened. The default encoder
/// escapes '&lt;' as <, so an attacker-controlled fact value containing "&lt;/script&gt;"
/// cannot break out of the data island — do NOT switch this to UnsafeRelaxedJsonEscaping
/// (12-data-formats.md §"The injection token").
///
/// That JSON is then GZIPPED AND BASE64'd before injection, and the front-end decodes it with the
/// built-in `DecompressionStream("gzip")` (no library, no network — see 12-data-formats.md).
/// Measured on a real macOS Lab report: a 96,860,877-byte island became 11,923,929 bytes gzipped
/// and 15,898,572 base64, a 6.09x reduction, because the browser cannot paint anything until it
/// has read and JSON.parse'd the WHOLE blob — no amount of front-end laziness fixes a 93 MB one.
///
/// The XSS property gets STRONGER, not weaker: base64's alphabet is [A-Za-z0-9+/=], so '&lt;' is
/// structurally impossible in the injected text rather than merely escaped by an encoder that
/// someone could later swap out. The encoder rule above still stands as the second belt.
/// </summary>
public static class ReportGenerator
{
    /// <summary>Placeholder token, occurring exactly once in the built template.</summary>
    public const string DataToken = "__FORENSIGHT_DATA_JSON__";

    private const string ResourceName = "ForenSight.Core.Resources.template.html";

    /// <summary>The report's data island is machine-read by the front-end and never by a human, so
    /// indenting it is pure weight: measured on a real macOS report, the pretty-printed blob was
    /// 22,988,439 bytes and the same data compact is 17,771,166 — 22.7% of the file spent on
    /// whitespace nobody reads.
    ///
    /// CLONED from <see cref="ForenSightJsonContext"/>'s options rather than declared as a second
    /// source-gen context, so the encoder cannot drift. That matters: the class doc above depends on
    /// the DEFAULT JavaScriptEncoder escaping '&lt;' as \u003C, which is what stops an
    /// attacker-controlled fact value containing "&lt;/script&gt;" from breaking out of the island.
    /// Copying the options carries that guarantee by construction; a hand-written duplicate would
    /// only carry it by someone remembering to.
    ///
    /// This does NOT touch facts.json, which stays indented — un-indenting that file changes its
    /// bytes and therefore its hash, which is the operator's call.</summary>
    private static readonly JsonSerializerOptions CompactOptions =
        new(ForenSightJsonContext.Default.Options) { WriteIndented = false };

    /// <summary>Element id of each per-module facts island: this prefix plus the module's index.</summary>
    private const string ModuleIslandPrefix = "forensight-data-m";

    /// <summary>Unpacked JSON bytes per island. Chromium cannot hold one string over about 512 MB, and a smaller block also keeps each decode short.</summary>
    internal static int IslandBytes = 48 * 1024 * 1024; // tests lower it

    /// <summary>Render <paramref name="payload"/> into report.html inside <paramref name="outputDirectory"/>.</summary>
    public static async Task WriteAsync(string outputDirectory, ReportPayload payload, CancellationToken cancellationToken)
    {
        var template = LoadTemplate();
        // The token must occur exactly once: 0 means a broken/stale template (injection
        // silently no-ops), 2+ means a duplicated island (two data blobs, undefined frontend).
        var halves = template.Split(DataToken);
        var tokenCount = halves.Length - 1;
        if (tokenCount != 1)
            throw new InvalidOperationException(
                $"Report template must contain '{DataToken}' exactly once but found {tokenCount}. " +
                "Rebuild the template as described in Resources/README.md.");

        // Module order is first-seen fact order, which is collection order — the same order the
        // sidebar and every chart already narrate in. Not sorted.
        var byModule = new List<KeyValuePair<string, List<Fact>>>();
        var moduleIndex = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (var fact in payload.Facts)
        {
            if (!moduleIndex.TryGetValue(fact.ModuleId, out var at))
            {
                at = byModule.Count;
                moduleIndex[fact.ModuleId] = at;
                byModule.Add(new(fact.ModuleId, new List<Fact>()));
            }
            byModule[at].Value.Add(fact);
        }

        // The shell names every island and is written first, so the islands are packed before it.
        var islands = new List<ReportModuleIsland>(byModule.Count);
        var packed = new List<(string Id, string Data)>();
        string Add(string data) { var id = ModuleIslandPrefix + packed.Count.ToString(System.Globalization.CultureInfo.InvariantCulture); packed.Add((id, data)); return id; }
        foreach (var (moduleId, facts) in byModule)
            foreach (var (data, _) in Pack(facts, cancellationToken))
                islands.Add(new ReportModuleIsland(moduleId, Add(data)));

        var parts = new List<ReportOverflowPart>();
        var hitPaths = payload.Overflow is { Count: > 0 } ? ReportBudget.DocumentHitPaths(payload.Facts.Concat(payload.Overflow)) : new HashSet<string>();
        foreach (var g in (payload.Overflow ?? Array.Empty<Fact>()).GroupBy(f => (f.ModuleId, f.SubArtifact, View: ReportBudget.ViewOf(f, hitPaths))))
            foreach (var (data, count) in Pack(g, cancellationToken))
                parts.Add(new ReportOverflowPart(g.Key.ModuleId, g.Key.SubArtifact, Add(data), count, g.Key.View));

        // A table whose left-out rows all ride along as parts is complete in this file, so the counts include them and it is not listed as trimmed.
        var embedded = parts.GroupBy(p => (p.ModuleId, p.SubArtifact, p.View)).ToDictionary(g => g.Key, g => g.Sum(p => p.Count));
        var trimmed = payload.Truncations?.Where(t => t.Total - t.Carried > embedded.GetValueOrDefault((t.ModuleId, t.SubArtifact, t.View))).ToList();
        var leftOut = (payload.Overflow ?? Array.Empty<Fact>()).ToLookup(f => f.ModuleId);
        var shell = new ReportShell(
            payload.ScanMetadata with { SubArtifactStats = Summarize(byModule.Select(m => KeyValuePair.Create(m.Key, m.Value.Concat(leftOut[m.Key]))), trimmed) },
            payload.FootprintEntries,
            trimmed,
            islands,
            parts.Count == 0 ? null : parts);

        // One textual substitution point still. The token sits INSIDE the template's own
        // <script id="forensight-data"> tag, so the injected text closes that tag and opens one
        // more per island; the template's own trailing </script> closes the last. Every '<' here
        // is ours — the payloads themselves are base64, whose alphabet cannot express one.
        // Written piece by piece, so a large report is never held as one string.
        await using var html = new StreamWriter(Path.Combine(outputDirectory, "report.html"), append: false);
        await html.WriteAsync(halves[0].AsMemory(), cancellationToken);
        await html.WriteAsync(GzipBase64(Serialize(shell)).AsMemory(), cancellationToken);
        foreach (var (id, data) in packed)
        {
            await html.WriteAsync($"</script>\n<script id=\"{id}\" type=\"application/json\">".AsMemory(), cancellationToken);
            await html.WriteAsync(data.AsMemory(), cancellationToken);
        }
        await html.WriteAsync(halves[1].AsMemory(), cancellationToken);
    }

    /// <summary>Packs facts as one or more gzip+base64 JSON arrays of about <see cref="IslandBytes"/> each, in order.</summary>
    private static IEnumerable<(string Data, int Count)> Pack(IEnumerable<Fact> facts, CancellationToken ct)
    {
        var type = (JsonTypeInfo<Fact>)CompactOptions.GetTypeInfo(typeof(Fact));
        using var json = new MemoryStream();
        var n = 0;
        foreach (var fact in facts)
        {
            json.WriteByte(n++ == 0 ? (byte)'[' : (byte)',');
            JsonSerializer.Serialize(json, fact, type);
            if (json.Length < IslandBytes) continue;
            ct.ThrowIfCancellationRequested();
            yield return (Close(), n);
            json.SetLength(0);
            n = 0;
        }
        if (n > 0) yield return (Close(), n);
        string Close() { json.WriteByte((byte)']'); return GzipBase64(json.GetBuffer().AsSpan(0, (int)json.Length)); }
    }

    // SerializeToUtf8Bytes, not Serialize: gzip wants bytes, and a 97 MB report's JSON as a
    // string is ~194 MB of UTF-16 that would then be re-encoded to UTF-8 anyway.
    private static byte[] Serialize<T>(T value) =>
        JsonSerializer.SerializeToUtf8Bytes(value, (JsonTypeInfo<T>)CompactOptions.GetTypeInfo(typeof(T)));

    /// <summary>Per (module, sub-artifact) counts and severity mix for the boot island. Severity mix
    /// and Count describe the facts in THIS exhibit; CompleteCount comes from the truncation record,
    /// whose Total is the pre-budget group size, so the dashboard can state what the scan actually
    /// collected instead of what the budget left behind.</summary>
    private static List<SubArtifactStat> Summarize(
        IEnumerable<KeyValuePair<string, IEnumerable<Fact>>> byModule, List<FactTruncation>? truncations)
    {
        // Facts dropped per (module, sub-artifact), summed over its partitions (View) — a
        // partitioned sub-artifact has several truncation records, and each only accounts for its own.
        var dropped = new Dictionary<(string, string), int>();
        foreach (var t in truncations ?? new List<FactTruncation>())
            dropped[(t.ModuleId, t.SubArtifact)] = dropped.GetValueOrDefault((t.ModuleId, t.SubArtifact)) + (t.Total - t.Carried);

        var stats = new List<SubArtifactStat>();
        foreach (var (moduleId, facts) in byModule)
        {
            // Sub-artifact order is first-seen order too — the order collectors ran them in.
            var order = new List<string>();
            var tally = new Dictionary<string, int[]>(StringComparer.Ordinal);
            var hasMatchKind = new HashSet<string>(StringComparer.Ordinal);
            foreach (var fact in facts)
            {
                if (!tally.TryGetValue(fact.SubArtifact, out var counts))
                {
                    counts = new int[5];
                    tally[fact.SubArtifact] = counts;
                    order.Add(fact.SubArtifact);
                }
                counts[0]++;
                counts[1 + TierOf(fact)]++;
                if (fact.Fields.ContainsKey("matchKind")) hasMatchKind.Add(fact.SubArtifact);
            }
            foreach (var sub in order)
            {
                var c = tally[sub];
                stats.Add(new SubArtifactStat(moduleId, sub, c[0],
                    c[0] + (dropped.Remove((moduleId, sub), out var lost) ? lost : 0),
                    c[1], c[2], c[3], c[4], hasMatchKind.Contains(sub)));
            }
        }

        // A sub-artifact the budget trimmed to nothing has no island and so no row above — it would
        // vanish from the dashboard entirely. Today's budget always carries at least one fact, so this
        // is a guard, not a live path; the facts are in facts.json either way.
        foreach (var ((moduleId, sub), lost) in dropped)
            stats.Add(new SubArtifactStat(moduleId, sub, 0, lost, 0, 0, 0, 0, false));
        return stats;
    }

    /// <summary>0=Low, 1=Medium, 2=High, 3=Critical — the same resolution theme.js's severityTier
    /// does, Classification fallback included, so the precomputed mix matches what the tables show.</summary>
    private static int TierOf(Fact fact) => fact.Severity switch
    {
        Severity.Low => 0,
        Severity.Medium => 1,
        Severity.High => 2,
        Severity.CriticalFde or Severity.CriticalIoc => 3,
        _ => fact.Classification == FactClassification.ThreatAnomaly ? 2 : 0,
    };

    /// <summary>Gzip then base64, the wrapper the front-end's `DecompressionStream("gzip")` undoes.
    /// <see cref="CompressionLevel.Optimal"/> over SmallestSize on the measured numbers: on the real
    /// 96,860,877-byte island SmallestSize gave 15,552,360 base64 bytes in 2,658 ms against Optimal's
    /// 15,898,572 in 945 ms — 2.2% smaller for 2.8x the time, on a file already 6x under the old one.
    /// Both land far under the 20 MB ceiling; the cheaper one wins.</summary>
    private static string GzipBase64(ReadOnlySpan<byte> utf8Json)
    {
        using var compressed = new MemoryStream(utf8Json.Length / 4);
        using (var gzip = new GZipStream(compressed, CompressionLevel.Optimal, leaveOpen: true))
            gzip.Write(utf8Json);
        return Convert.ToBase64String(compressed.GetBuffer(), 0, (int)compressed.Length);
    }

    private static string LoadTemplate()
    {
        var assembly = typeof(ReportGenerator).Assembly;
        using var stream = assembly.GetManifestResourceStream(ResourceName)
            ?? throw new InvalidOperationException(
                $"Unable to load the embedded report template '{ResourceName}'. Rebuild the template as described in Resources/README.md.");
        using var reader = new StreamReader(stream);
        return reader.ReadToEnd();
    }
}
