using Microsoft.Data.Sqlite;
using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.MacOS;

/// <summary>
/// macOS Execution/Usage sub-collector for Gateway #15 phase-2a
/// (docs/decisions/filesystem-system-artifacts.md §1.2 row "Execution / usage"): the
/// <c>knowledgeC.db</c> app-usage/focus event store and the <c>QuarantineEventsV2</c>
/// download-provenance store — both real SQLite databases (verified on this dev host, not
/// guessed), read via the SAME safe-open idiom Browser Artifacts already established
/// (<see cref="BrowserSqliteAcquisition"/>: immutable read-only open on a closed/checkpointed DB,
/// scratch-copy-then-open on a live WAL-mode DB — never a read-write open of the on-target path,
/// never a stray <c>-wal</c>/<c>-shm</c> left next to the source). This still reads the on-target
/// file via a standard file API (no macOS raw-volume-bypass route exists in this codebase yet),
/// so it MAY touch <c>atime</c> on it — disclosed at the <see cref="MacArtifactsModule"/> level
/// rather than claimed absent here (an earlier "no atime mutation" claim on this line was
/// empirically false: the Gateway #15 integrity test observed the QuarantineEventsV2 DB's atime
/// move on read).
/// </summary>
internal static class MacExecutionUsageCollector
{
    private const string SubUsage = "App Usage";
    private const string SubUsageDay = "App Usage Day";
    private const string SubIntents = "App Intents";
    private const string SubQuarantine = "Download Provenance (Quarantine)";
    // Split panel, not a split artifact: the same LSQuarantineEvent table, separated by whether the
    // downloading application recorded a source URL. Kept apart because the URL-derived columns
    // (file name, extension, type, domain) are meaningful for one group and structurally empty for
    // the other — merged, the panel is mostly blank cells and the reader cannot tell "no data" from
    // "not applicable". The counts and the reason are stated in the footprint.
    private const string SubQuarantineNoUrl = "Downloads Without Source URL";
    private const int RowCap = 100_000;

    // Excluded knowledgeC streams that record what a person did; named in the footprint as a follow-up.
    private static readonly HashSet<string> PersonActStreams = new(StringComparer.Ordinal) { "/app/webUsage", "/media/nowPlaying", "/safari/history" };
    // Same-app focus records this close are one sitting (PLAN round 5: screen stayed on in >=91% of gaps under 5 min, 9-76% above).
    internal const int SittingGapSeconds = 300;
    // A run with less time in front than this is a brief activation, not a listed sitting (PLAN: 343 of 1,170 runs, 0.22% of time).
    internal const int BriefInteractionSeconds = 10;
    // Display window for "after midnight" is 00:00-05:00 local, fixed, separate from the analyzer's data-driven quiet hours (operator, 2026-11-13).
    internal const int AfterMidnightEndHour = 5;

    private static readonly string[] AppRoots =
    {
        "/Applications", "/System/Applications", "/System/Applications/Utilities",
    };

    public static async Task<IReadOnlyList<Fact>> CollectAsync(
        string moduleId, string scratchDir, CollectionContext context, CancellationToken ct)
    {
        if (context.HostOs != HostOs.MacOS)
            return Array.Empty<Fact>();

        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if (string.IsNullOrEmpty(home))
            return Array.Empty<Fact>();

        var facts = new List<Fact>();

        await SubArtifactRunner.RunAsync(moduleId, context, facts, SubUsage,
            () => CollectKnowledgeCAsync(moduleId, scratchDir, home, context, ct), ct);
        await SubArtifactRunner.RunAsync(moduleId, context, facts, SubQuarantine,
            () => CollectQuarantineAsync(moduleId, scratchDir, home, context, ct), ct);

        return facts;
    }

    // ---- knowledgeC.db (ZOBJECT: ZSTREAMNAME/ZVALUESTRING/ZSTARTDATE/ZENDDATE, Core Data epoch) -----

    private static async Task<IReadOnlyList<Fact>> CollectKnowledgeCAsync(
        string moduleId, string scratchDir, string home, CollectionContext context, CancellationToken ct)
    {
        var path = Path.Combine(home, "Library", "Application Support", "Knowledge", "knowledgeC.db");
        using var conn = await BrowserSqliteAcquisition.OpenAsync(path, scratchDir, moduleId, SubUsage, context.Footprint, ct, SqliteGuard.BudgetFor(context.LabMode));
        if (conn is null)
            return Array.Empty<Fact>();
        var roots = AppRoots.Append(Path.Combine(home, "Applications"));
        return await ReadKnowledgeCAsync(conn, moduleId, ct, context.Footprint, DeclaredCategories(roots));
    }

    /// <summary>Bundle id to the app's own LSApplicationCategoryType, from Info.plist one level under each root (no child process).</summary>
    internal static Dictionary<string, string?> DeclaredCategories(IEnumerable<string> roots)
    {
        var map = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
        foreach (var root in roots)
        {
            IEnumerable<string> apps;
            try { apps = Directory.Exists(root) ? Directory.EnumerateDirectories(root, "*.app").ToList() : Array.Empty<string>(); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { continue; }
            foreach (var app in apps)
            {
                try
                {
                    var plist = Path.Combine(app, "Contents", "Info.plist");
                    if (!File.Exists(plist))
                        continue;
                    using var fs = new FileStream(plist, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                    if (PlistReader.ParseAny(BoundedFileReader.ReadAllBytesCapped(fs, 4 * 1024 * 1024)) is Dictionary<string, object?> d
                        && d.GetValueOrDefault("CFBundleIdentifier") is string id && id.Length > 0)
                        map.TryAdd(id, d.GetValueOrDefault("LSApplicationCategoryType") as string);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException or System.Xml.XmlException) { }
            }
        }
        return map;
    }

    /// <summary>One <c>/app/intents</c> donation with its source app and the interaction's own fields (null when the schema lacks them).</summary>
    internal readonly record struct IntentRow(string? Value, DateTimeOffset Start, int OffsetMinutes, string? Bundle, string? Class, string? Verb, long? Direction);

    /// <summary>The intent rows plus what the read itself dropped or could not do, for the footprint.</summary>
    internal sealed record IntentRead(List<IntentRow> Rows, int NoStart, bool DirectionUnavailable, bool Truncated);

    // Text, blob or out-of-range cells read as null rather than throwing.
    private static double? Dbl(SqliteDataReader r, int i)
    {
        if (r.IsDBNull(i)) return null;
        return r.GetValue(i) switch { double d => d, long l => l, string t when double.TryParse(t, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out var x) => x, _ => null };
    }

    private static long? Int(SqliteDataReader r, int i) => Dbl(r, i) is { } d && !double.IsNaN(d) && Math.Abs(d) < 9e18 ? (long)d : null;

    private static string? Str(SqliteDataReader r, int i) => r.IsDBNull(i) ? null : r.GetValue(i) as string;

    /// <summary>Joins the intent rows to their source app and structured metadata; an older or synthetic schema falls back to the bare rows (no direction).</summary>
    private static async Task<IntentRead> ReadIntentRowsAsync(SqliteConnection conn, List<UsageRow> bare, CancellationToken ct)
    {
        if (bare.Count == 0) return new(new(), 0, false, false);
        try
        {
            using var c = conn.CreateCommand();
            c.CommandText =
                $"""
                SELECT o.ZVALUESTRING, o.ZSTARTDATE, o.ZSECONDSFROMGMT, s.ZBUNDLEID,
                       m.Z_DKINTENTMETADATAKEY__INTENTCLASS, m.Z_DKINTENTMETADATAKEY__INTENTVERB,
                       m.Z_DKINTENTMETADATAKEY__DIRECTION
                FROM ZOBJECT o LEFT JOIN ZSOURCE s ON s.Z_PK = o.ZSOURCE LEFT JOIN ZSTRUCTUREDMETADATA m ON m.Z_PK = o.ZSTRUCTUREDMETADATA
                WHERE o.ZSTREAMNAME = '/app/intents' AND o.ZSTARTDATE IS NOT NULL
                ORDER BY o.ZSTARTDATE DESC LIMIT {RowCap};
                """;
            var rows = new List<IntentRow>();
            int read = 0, noStart = 0;
            using var r = await c.ExecuteReaderAsync(ct);
            while (await r.ReadAsync(ct))
            {
                read++;
                if (BrowserSqliteAcquisition.FromMacAbsoluteTime(Dbl(r, 1)) is not { } start) { noStart++; continue; }
                rows.Add(new IntentRow(Str(r, 0), start, Dbl(r, 2) is { } off && Math.Abs(off) < 1e7 ? (int)off / 60 : 0, Str(r, 3), Str(r, 4), Str(r, 5), Int(r, 6)));
            }
            return new(rows, noStart, false, read >= RowCap);
        }
        catch (Exception ex) when (ex is SqliteException or InvalidCastException or FormatException or InvalidOperationException)
        {
            var rows = bare.Where(b => b.Start is not null).Select(b => new IntentRow(b.Value, b.Start!.Value, (b.OffsetSeconds ?? 0) / 60, null, null, null, null)).ToList();
            return new(rows, bare.Count - rows.Count, true, false);
        }
    }

    private static readonly string[] AlarmClasses = { "MTUpdateAlarmIntent", "MTCreateAlarmIntent", "CreateAlarmIntent" };

    /// <summary>
    /// One person's burst of the same act in one app is one row (donations under <see cref="SittingGapSeconds"/> apart merge, every
    /// time kept in <c>raw_times</c>). Incoming donations (interaction direction 2) are another party's act and are dropped, counted per app.
    /// Direction is read from the interaction (the act), never from the writing app; a missing direction is kept.
    /// </summary>
    internal static string AddIntentBursts(List<Fact> facts, string moduleId, List<IntentRow> rows)
    {
        if (rows.Count == 0) return $"{SubIntents}: 0 /app/intents row(s).";
        var incoming = new SortedDictionary<string, long>(StringComparer.Ordinal);
        var kept = new List<IntentRow>();
        foreach (var r in rows)
        {
            if (r.Direction == 2) incoming[r.Bundle ?? "(no app)"] = incoming.GetValueOrDefault(r.Bundle ?? "(no app)") + 1;
            else kept.Add(r);
        }
        var bursts = new List<(IntentRow First, List<DateTimeOffset> Times)>();
        foreach (var g in kept.GroupBy(r => (r.Bundle, r.Class ?? r.Value, r.Direction)))
        {
            (IntentRow First, List<DateTimeOffset> Times)? cur = null;
            foreach (var r in g.OrderBy(x => x.Start))
            {
                if (cur is { } c && (r.Start - c.Times[^1]).TotalSeconds <= SittingGapSeconds) c.Times.Add(r.Start);
                else { if (cur is { } done) bursts.Add(done); cur = (r, new List<DateTimeOffset> { r.Start }); }
            }
            if (cur is { } last) bursts.Add(last);
        }
        foreach (var (f, times) in bursts.OrderByDescending(b => b.Times[0]))
            facts.Add(new Fact(moduleId, SubIntents, FactClassification.SystemContextMetric, new Dictionary<string, string?>
            {
                ["intent"] = f.Class is not null && AlarmClasses.Contains(f.Class) ? "Alarm" : f.Value ?? "Unspecified",
                ["action"] = f.Verb,
                ["app"] = BundleIdNames.FriendlyName(f.Bundle),
                ["bundle_id"] = f.Bundle,
                ["direction"] = f.Direction switch { 1 => "Outgoing (the person acted)", 0 => "Unspecified by the app", _ => null },
                ["time_utc"] = times[0].ToString("O"),
                ["last_time_utc"] = times[^1].ToString("O"),
                ["record_count"] = times.Count.ToString(),
                ["raw_times"] = System.Text.Json.JsonSerializer.Serialize(times.Select(t => t.ToString("O"))),
                ["local_day"] = DayOf(times[0], f.OffsetMinutes),
                ["utc_offset_minutes"] = f.OffsetMinutes.ToString(),
            }));
        var inc = incoming.Count == 0 ? "none" : string.Join(", ", incoming.Select(kv => $"{kv.Key} ({kv.Value:N0})"));
        return $"{SubIntents}: {rows.Count:N0} /app/intents donation(s) became {bursts.Count:N0} burst row(s) " +
               $"(same app, intent and direction under {SittingGapSeconds}s apart merge; every time kept in raw_times); " +
               $"{incoming.Values.Sum():N0} incoming donation(s) dropped as another party's act (interaction direction 2, per app: {inc}); " +
               "donations with no direction field are kept; direction 0 is Apple's \"unspecified\", kept and labelled so.";
    }

    /// <summary>One raw <c>ZOBJECT</c> row before sittings are built.</summary>
    internal readonly record struct UsageRow(string Stream, string? Value, DateTimeOffset? Start, DateTimeOffset? End, int? OffsetSeconds = null, long? IntValue = null);

    /// <summary>One merged run of a single app's focus records.</summary>
    internal sealed record Run(string? Bundle, List<(DateTimeOffset Start, DateTimeOffset End)> Records, int OffsetMinutes)
    {
        public DateTimeOffset Start => Records[0].Start;
        public DateTimeOffset End => Records.Max(r => r.End);
        public double FocusedSeconds => Union.Sum(r => (r.End - r.Start).TotalSeconds);

        /// <summary>The records merged where they overlap or nest, so time in front is counted once.</summary>
        public List<(DateTimeOffset Start, DateTimeOffset End)> Union
        {
            get
            {
                var u = new List<(DateTimeOffset Start, DateTimeOffset End)>();
                foreach (var (s, e) in Records.OrderBy(r => r.Start))
                    if (u.Count > 0 && s <= u[^1].End) u[^1] = (u[^1].Start, e > u[^1].End ? e : u[^1].End);
                    else u.Add((s, e));
                return u;
            }
        }
    }

    private static int OffsetMinutesOf(UsageRow r) =>
        r.OffsetSeconds is { } s ? s / 60 : (int)TimeZoneInfo.Local.GetUtcOffset(r.Start ?? DateTimeOffset.UtcNow).TotalMinutes;

    // True when the screen went off in [from, to): a walk-away, so the next record is a new sitting.
    private static bool ScreenOffBetween(List<DateTimeOffset> offStarts, DateTimeOffset from, DateTimeOffset to)
    {
        int lo = 0, hi = offStarts.Count;
        while (lo < hi) { var mid = (lo + hi) / 2; if (offStarts[mid] < from) lo = mid + 1; else hi = mid; }
        return lo < offStarts.Count && offStarts[lo] < to;
    }

    /// <summary>
    /// Builds runs of one app's focus records: a record joins the open run when it starts within
    /// <see cref="SittingGapSeconds"/> of the run's end and the screen did not go off in between.
    /// Every record stays in its run, so nothing is discarded.
    /// </summary>
    internal static List<Run> BuildRuns(IEnumerable<UsageRow> usage, List<DateTimeOffset> offStarts)
    {
        var runs = new List<Run>();
        var gap = TimeSpan.FromSeconds(SittingGapSeconds);
        foreach (var group in usage.Where(r => r.Start is not null).GroupBy(r => r.Value))
        {
            Run? open = null;
            foreach (var row in group.OrderBy(r => r.Start!.Value))
            {
                var start = row.Start!.Value;
                var end = row.End is { } e && e >= start ? e : start;
                if (open is not null)
                {
                    var openEnd = open.End;
                    if (start - openEnd <= gap && (start <= openEnd || !ScreenOffBetween(offStarts, openEnd, start)))
                    {
                        open.Records.Add((start, end));
                        continue;
                    }
                    runs.Add(open);
                }
                open = new Run(group.Key, new() { (start, end) }, OffsetMinutesOf(row));
            }
            if (open is not null)
                runs.Add(open);
        }
        return runs;
    }

    private sealed class DayAcc
    {
        public readonly Dictionary<string, double[]> Hourly = new(StringComparer.Ordinal);
        public readonly List<object> Brief = new();
        public DateTimeOffset? First, Last;
        public bool RanPastMidnight;
        public int ScreenSessions;
        public double Total;
        public int Sittings, BriefCount;

        public static DayAcc Of(IDictionary<string, DayAcc> days, string key) =>
            days.TryGetValue(key, out var a) ? a : days[key] = new DayAcc();
    }

    private static string DayOf(DateTimeOffset utc, int offsetMinutes) => utc.AddMinutes(offsetMinutes).ToString("yyyy-MM-dd");

    // Splits [start,end) across local hours; returns seconds in the after-midnight window and credits the day accumulators.
    private static double Spread(IDictionary<string, DayAcc> days, string bundle, DateTimeOffset start, DateTimeOffset end, int offMin)
    {
        double afterMidnight = 0;
        var cursor = start;
        while (cursor < end)
        {
            var local = cursor.UtcDateTime.AddMinutes(offMin);
            var hourEndLocal = new DateTime(local.Year, local.Month, local.Day, local.Hour, 0, 0, DateTimeKind.Unspecified).AddHours(1);
            var pieceEnd = new DateTimeOffset(DateTime.SpecifyKind(hourEndLocal.AddMinutes(-offMin), DateTimeKind.Utc));
            var crossesDay = hourEndLocal.Hour == 0 && pieceEnd < end;
            if (pieceEnd > end) pieceEnd = end;
            var secs = (pieceEnd - cursor).TotalSeconds;
            var key = local.ToString("yyyy-MM-dd");
            var acc = DayAcc.Of(days, key);
            if (!acc.Hourly.TryGetValue(bundle, out var cells)) acc.Hourly[bundle] = cells = new double[24];
            cells[local.Hour] += secs;
            acc.Total += secs;
            acc.First = acc.First is null || cursor < acc.First ? cursor : acc.First;
            acc.Last = acc.Last is null || pieceEnd > acc.Last ? pieceEnd : acc.Last;
            if (crossesDay) acc.RanPastMidnight = true;
            if (local.Hour < AfterMidnightEndHour) afterMidnight += secs;
            cursor = pieceEnd;
        }
        return afterMidnight;
    }

    /// <summary>
    /// Pure query+column-mapping logic against an already-open connection — unit-testable against a
    /// synthetic in-memory DB carrying the real <c>ZOBJECT</c> schema.
    ///
    /// Only <c>/app/usage</c> becomes App Usage: one fact per SITTING (one app's focus records less
    /// than <see cref="SittingGapSeconds"/> apart with the screen never off between them), with the
    /// duration being time in front, not span. Runs under <see cref="BriefInteractionSeconds"/> are not
    /// listed but still count in every total and travel verbatim on the per-day fact, so all raw
    /// records survive. <c>/app/intents</c> is its own sub-artifact. Sync, Siri-signal and
    /// notification streams are hard-excluded with per-stream counts in the footprint;
    /// <c>/display/isBacklit</c> is read only to break sittings.
    /// </summary>
    internal static async Task<IReadOnlyList<Fact>> ReadKnowledgeCAsync(
        SqliteConnection conn, string moduleId, CancellationToken ct,
        FootprintLog? footprint = null, IReadOnlyDictionary<string, string?>? declaredCategories = null)
    {
        var usage = new List<UsageRow>();
        var intents = new List<UsageRow>();
        var offStarts = new List<DateTimeOffset>();
        var excluded = new SortedDictionary<string, long>(StringComparer.Ordinal);
        int read = 0, noStart = 0;
        using var cmd = conn.CreateCommand();
        // Only the used streams are read, so an excluded stream can never eat the row cap; the rest are only counted.
        cmd.CommandText =
            $"""
            SELECT ZSTREAMNAME, ZVALUESTRING, ZSTARTDATE, ZENDDATE, ZSECONDSFROMGMT, ZVALUEINTEGER
            FROM ZOBJECT
            WHERE ZSTREAMNAME IN ('/app/usage', '/app/intents', '/display/isBacklit')
            ORDER BY ZSTARTDATE DESC
            LIMIT {RowCap};
            """;
        using (var reader = await cmd.ExecuteReaderAsync(ct))
        {
            while (await reader.ReadAsync(ct))
            {
                read++;
                var stream = reader.GetString(0);
                var row = new UsageRow(stream, reader.IsDBNull(1) ? null : reader.GetString(1),
                    reader.IsDBNull(2) ? null : BrowserSqliteAcquisition.FromMacAbsoluteTime(reader.GetDouble(2)),
                    reader.IsDBNull(3) ? null : BrowserSqliteAcquisition.FromMacAbsoluteTime(reader.GetDouble(3)),
                    reader.IsDBNull(4) ? null : (int)reader.GetDouble(4),
                    reader.IsDBNull(5) ? null : reader.GetInt64(5));
                switch (stream)
                {
                    case "/app/usage" when row.Start is null: noStart++; break;
                    case "/app/usage": usage.Add(row); break;
                    case "/app/intents": intents.Add(row); break;
                    case "/display/isBacklit":
                        if (row.IntValue == 0 && row.Start is { } off) offStarts.Add(off);
                        break;
                }
            }
        }
        var intentRead = await ReadIntentRowsAsync(conn, intents, ct);
        var intentRows = intentRead.Rows;
        cmd.CommandText = """
            SELECT ZSTREAMNAME, COUNT(*) FROM ZOBJECT
            WHERE ZSTREAMNAME IS NOT NULL AND ZSTREAMNAME NOT IN ('/app/usage', '/app/intents', '/display/isBacklit')
            GROUP BY ZSTREAMNAME;
            """;
        using (var reader = await cmd.ExecuteReaderAsync(ct))
            while (await reader.ReadAsync(ct))
            {
                var stream = reader.GetString(0);
                var name = stream.StartsWith("/knowledge-sync-", StringComparison.Ordinal) ? "/knowledge-sync-*" : stream;
                excluded[name] = excluded.GetValueOrDefault(name) + reader.GetInt64(1);
            }
        var personActs = excluded.Keys.Where(PersonActStreams.Contains).ToList();
        offStarts.Sort();

        var days = new SortedDictionary<string, DayAcc>(StringComparer.Ordinal);
        var facts = new List<Fact>();
        var runs = BuildRuns(usage, offStarts);
        var listed = new List<(Run Run, double After)>();
        var briefRuns = 0;
        foreach (var run in runs)
        {
            var bundle = run.Bundle ?? "(no bundle id)";
            double after = 0;
            foreach (var (s, e) in run.Union)   // one app's runs never overlap each other, so no hourly cell can pass 3,600 s
                after += Spread(days, bundle, s, e, run.OffsetMinutes);
            if (run.FocusedSeconds < BriefInteractionSeconds)
            {
                briefRuns++;
                var d = DayAcc.Of(days, DayOf(run.Start, run.OffsetMinutes));
                d.BriefCount++;
                foreach (var (s, e) in run.Records)
                    d.Brief.Add(new { bundle_id = bundle, start = s.ToString("O"), end = e.ToString("O") });
            }
            else
            {
                DayAcc.Of(days, DayOf(run.Start, run.OffsetMinutes)).Sittings++;
                listed.Add((run, after));
            }
        }

        foreach (var (run, after) in listed.OrderByDescending(x => x.Run.Start))
        {
            var (cat, src) = BundleIdNames.Category(run.Bundle, declaredCategories?.GetValueOrDefault(run.Bundle ?? ""));
            var lastEnd = run.End;
            facts.Add(new Fact(moduleId, SubUsage, FactClassification.SystemContextMetric, new Dictionary<string, string?>
            {
                ["app"] = BundleIdNames.FriendlyName(run.Bundle),
                ["bundle_id"] = run.Bundle,   // raw id, so an app outside the friendly-name table still names itself
                ["vendor"] = BundleIdNames.Vendor(run.Bundle),
                ["category"] = cat,
                ["category_source"] = src,
                ["start_utc"] = run.Start.ToString("O"),
                ["end_utc"] = lastEnd.ToString("O"),
                ["focused_seconds"] = ((long)Math.Round(run.FocusedSeconds)).ToString(),
                ["span_seconds"] = ((long)(lastEnd - run.Start).TotalSeconds).ToString(),
                ["record_count"] = run.Records.Count.ToString(),
                ["raw_records"] = System.Text.Json.JsonSerializer.Serialize(run.Records.Select(r => new[] { r.Start.ToString("O"), r.End.ToString("O") })),
                ["local_day"] = DayOf(run.Start, run.OffsetMinutes),
                ["utc_offset_minutes"] = run.OffsetMinutes.ToString(),
                ["crosses_midnight"] = DayOf(run.Start, run.OffsetMinutes) != DayOf(lastEnd, run.OffsetMinutes) ? "yes" : "no",
                ["after_midnight_seconds"] = ((long)Math.Round(after)).ToString(),
                // Local to the record's OWN offset, not the host's zone: "unusual hours" is about the person who used this Mac.
                ["start_local_hour"] = run.Start.UtcDateTime.AddMinutes(run.OffsetMinutes).Hour.ToString("00"),
            }));
        }

        // Device-level screen sessions: any app's records chained by the same 5-minute / screen-off rule.
        var screenSessions = 0;
        DateTimeOffset? sessEnd = null;
        foreach (var r in usage.Where(r => r.Start is not null).OrderBy(r => r.Start!.Value))
        {
            var s = r.Start!.Value;
            var e = r.End is { } x && x >= s ? x : s;
            if (sessEnd is null || (s > sessEnd.Value && (s - sessEnd.Value > TimeSpan.FromSeconds(SittingGapSeconds) || ScreenOffBetween(offStarts, sessEnd.Value, s))))
            {
                screenSessions++;
                var key = DayOf(s, OffsetMinutesOf(r));
                DayAcc.Of(days, key).ScreenSessions++;
            }
            if (sessEnd is null || e > sessEnd) sessEnd = e;
        }

        foreach (var (day, acc) in days.Reverse())
            facts.Add(new Fact(moduleId, SubUsageDay, FactClassification.SystemContextMetric, new Dictionary<string, string?>
            {
                ["local_day"] = day,
                ["first_use_utc"] = acc.First?.ToString("O"),
                ["last_use_utc"] = acc.Last?.ToString("O"),
                ["ran_past_midnight"] = acc.RanPastMidnight ? "yes" : "no",
                ["total_seconds"] = ((long)Math.Round(acc.Total)).ToString(),
                ["sitting_count"] = acc.Sittings.ToString(),
                ["brief_activation_count"] = acc.BriefCount.ToString(),
                ["screen_sessions"] = acc.ScreenSessions.ToString(),
                ["hourly_seconds"] = System.Text.Json.JsonSerializer.Serialize(
                    acc.Hourly.ToDictionary(kv => kv.Key, kv => kv.Value.Select(v => (long)Math.Round(v)).ToArray())),
                ["brief_activations"] = System.Text.Json.JsonSerializer.Serialize(acc.Brief),
            }));

        var intentLine = AddIntentBursts(facts, moduleId, intentRows)
            + (intentRead.NoStart > 0 ? $" {intentRead.NoStart:N0} /app/intents row(s) dropped (start time missing or out of range)." : "")
            + (intentRead.DirectionUnavailable ? " /app/intents direction unavailable (schema) — incoming not filtered." : "")
            + (intentRead.Truncated ? $" Truncated: the /app/intents query hit its own {RowCap:N0}-row cap, so older donations are not read." : "");

        footprint?.Record(FootprintKind.Other, moduleId,
            (read >= RowCap ? $"The {RowCap:N0}-record limit was reached. Only the newest {RowCap:N0} /app/usage, /app/intents and /display/isBacklit records were read; older ones are not in these totals. " : "") +
$"{SubUsage}: {usage.Count:N0} app focus records (/app/usage) with a start time became {runs.Count:N0} runs. " +
$"{noStart:N0} more records were dropped for having no start time. The runs are {listed.Count:N0} listed sitting(s) " +
$"(same-app records under {SittingGapSeconds} s apart with no screen-off between; duration is time in front, not span), " +
$"and {briefRuns:N0} brief activation(s) under {BriefInteractionSeconds} s that are counted in every total and shown on the '{SubUsageDay}' artifacts " +
$"({days.Count:N0} day(s), {screenSessions:N0} screen session(s)). {intentLine} " +
$"{offStarts.Count:N0} screen-off interval(s) from /display/isBacklit were read to split sittings and are not reported. " +
"Streams not read (row counts): " + (excluded.Count == 0 ? "none" : string.Join(", ", excluded.Select(kv => $"{kv.Key} ({kv.Value:N0})"))) + ". " +
(personActs.Count == 0 ? "" : $"{string.Join(", ", personActs)} record a person's activity (web use, media played, Safari visits) and are not collected by this module. ") +
"macOS keeps about four weeks of knowledgeC, so an empty earlier period does not show the Mac was unused.");
        return facts;
    }

    // ---- QuarantineEventsV2 (LSQuarantineEvent, Core Data / same Mac-absolute epoch as above) -------

    private static async Task<IReadOnlyList<Fact>> CollectQuarantineAsync(
        string moduleId, string scratchDir, string home, CollectionContext context, CancellationToken ct)
    {
        // Verified real path on a live macOS host: lives under Preferences (a naming holdover — it
        // is a genuine SQLite database despite the ".../Preferences/..." path), NOT under
        // "Application Support/Quarantine" as an unverified guess might assume.
        var path = Path.Combine(home, "Library", "Preferences", "com.apple.LaunchServices.QuarantineEventsV2");
        using var conn = await BrowserSqliteAcquisition.OpenAsync(path, scratchDir, moduleId, SubQuarantine, context.Footprint, ct, SqliteGuard.BudgetFor(context.LabMode));
        if (conn is null)
            return Array.Empty<Fact>();

        var facts = (await ReadQuarantineAsync(conn, moduleId, ct, MacQuarantineNames.Read(home, context, moduleId, ct))).ToList();
        var airDrop = MacAirDropHistory.FromDownloads(moduleId, facts);
        DiscloseMissingUrls(moduleId, context, facts);
        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"AirDrop History: {airDrop.Sum(f => int.Parse(f.Fields["item_count"]!, System.Globalization.CultureInfo.InvariantCulture)):N0} items received by AirDrop were read from the macOS download history and listed as {airDrop.Count:N0} transfers (items under 10 seconds apart are one transfer). " +
            $"They are not repeated in the download lists. {airDrop.Count(f => f.Fields["file_names"] is not null):N0} of these transfers have file names. " +
            "The history itself records no name, so names come from the tag macOS leaves on each received file still in Downloads, Desktop, Documents, Movies, Music, Pictures or Trash. A received file that was deleted, moved elsewhere or stripped of its tag stays unnamed, and a file unpacked from a received archive can carry the same tag. The sender is not recorded. " +
            "Sent transfers come from the system log, which keeps only recent days and hides the names of sent files.");
        return facts.Concat(airDrop).ToList();
    }

    /// <summary>
    /// States, in the report, how much of the download-provenance picture this database does not
    /// contain — because a mostly-empty "Downloaded From" column otherwise reads as a tool failure
    /// when it is in fact the artifact's own limit.
    ///
    /// macOS records a quarantine event for every downloaded file, but the URL fields are written
    /// by the DOWNLOADING APPLICATION, and many never write them. Measured on the verification
    /// host: 1,212 of 1,238 events carry no data URL. The largest single contributor is AirDrop
    /// (466 events via <c>sharingd</c>), which has no URL to record by nature — a transfer from
    /// another device is not a download from a site. The rest are browsers and messaging clients
    /// that logged the event without the source. The sibling columns are no help either: on that
    /// same host <c>LSQuarantineOriginTitle</c>, <c>LSQuarantineSenderName</c> and
    /// <c>LSQuarantineSenderAddress</c> are empty in ALL 1,238 rows and <c>LSQuarantineOriginAlias</c>
    /// is NULL throughout, so there is no fallback column holding the URL — it was never written.
    ///
    /// A missing URL is therefore evidence of absence in the database, not evidence the file was not
    /// downloaded. The event itself, its timestamp and the responsible application remain sound.
    /// </summary>
    private static void DiscloseMissingUrls(string moduleId, CollectionContext context, IReadOnlyList<Fact> facts)
    {
        if (facts.Count == 0)
            return;

        var missing = facts.Count(f => f.SubArtifact == SubQuarantineNoUrl);
        if (missing == 0)
            return;

        var topAgents = facts
            .Where(f => f.SubArtifact == SubQuarantineNoUrl)
            .GroupBy(f => f.Fields.GetValueOrDefault("responsible_app_name") ?? "unknown application")
            .OrderByDescending(g => g.Count())
            .Take(5)
            .Select(g => $"{EncryptionScan.Sanitize(g.Key)} ({g.Count()})");

        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"{SubQuarantine}: {missing} of {facts.Count} downloads have no source URL. They are listed in a separate '{SubQuarantineNoUrl}' panel without the URL columns. " +
"The URL is filled in by the downloading application and many never write it. AirDrop transfers have none and are listed under AirDrop History. " +
"Origin title, sender name, sender address and origin alias were checked and are empty. " +
$"The event still records a file arriving and the application that brought it in. Most affected: {string.Join(", ", topAgents)}. " +
"The browser's own history and download store, collected by the Browser Artifacts module, can supply the origin.");
    }

    /// <summary>Pure query+column-mapping logic against an already-open connection — unit-testable
    /// against a synthetic in-memory DB carrying the real <c>LSQuarantineEvent</c> schema.</summary>
    internal static async Task<IReadOnlyList<Fact>> ReadQuarantineAsync(SqliteConnection conn, string moduleId, CancellationToken ct,
        IReadOnlyDictionary<string, List<string>>? names = null)
    {
        var facts = new List<Fact>();
        using var cmd = conn.CreateCommand();
        cmd.CommandText =
            $"""
            SELECT LSQuarantineTimeStamp, LSQuarantineAgentBundleIdentifier, LSQuarantineAgentName,
                   LSQuarantineDataURLString, LSQuarantineOriginURLString, LSQuarantineTypeNumber,
                   LSQuarantineEventIdentifier
            FROM LSQuarantineEvent
            ORDER BY LSQuarantineTimeStamp DESC
            LIMIT {RowCap};
            """;
        using var reader = await cmd.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            var dataUrl = reader.IsDBNull(3) ? null : reader.GetString(3);
            var originUrl = reader.IsDBNull(4) ? null : reader.GetString(4);
            var bundleId = reader.IsDBNull(1) ? null : reader.GetString(1);
            var quarantinedUtc = reader.IsDBNull(0) ? null : BrowserSqliteAcquisition.FromMacAbsoluteTime(reader.GetDouble(0))?.ToString("O");
            var appName = reader.IsDBNull(2) ? null : reader.GetString(2);
            var typeNumber = reader.IsDBNull(5) ? (int?)null : reader.GetInt32(5);
            var arrivalType = QuarantineTypeLabel(typeNumber);
            var arrivalMethod = ArrivalMethod(bundleId, appName);

            if (string.IsNullOrEmpty(dataUrl) && string.IsNullOrEmpty(originUrl))
            {
                // No URL was ever written, so the URL-derived columns are omitted entirely rather
                // than emitted empty. The event itself — a file arrived, at this time, brought in
                // by this application — is still sound evidence and is reported in full.
                var files = !reader.IsDBNull(6) ? names?.GetValueOrDefault(reader.GetString(6)) : null;
                facts.Add(new Fact(moduleId, SubQuarantineNoUrl, FactClassification.SystemContextMetric,
                    new Dictionary<string, string?>
                    {
                        ["quarantined_utc"] = quarantinedUtc,
                        ["file_name"] = files is null ? null : string.Join("; ", files.Select(p => EncryptionScan.Sanitize(Path.GetFileName(p)))),
                        ["file_path"] = files is null ? null : string.Join("; ", files.Select(p => EncryptionScan.Sanitize(p))),
                        ["responsible_app_bundle_id"] = bundleId,
                        ["responsible_app_name"] = appName,
                        ["responsible_app"] = BundleIdNames.FriendlyName(bundleId),
                        ["arrival_type"] = arrivalType,
                        ["arrival_method"] = arrivalMethod,
                    }));
                continue;
            }

            var fileName = FileNameFromUrl(dataUrl);
            var extension = fileName is null ? null : Path.GetExtension(fileName).ToLowerInvariant();

            facts.Add(new Fact(moduleId, SubQuarantine, FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["quarantined_utc"] = quarantinedUtc,
                    ["responsible_app_bundle_id"] = bundleId,
                    ["responsible_app_name"] = appName,
                    ["responsible_app"] = BundleIdNames.FriendlyName(bundleId),
                    ["downloaded_from_url"] = dataUrl,
                    ["origin_url"] = originUrl,
                    // Derived from the URLs above purely so the report can group and count. Never
                    // inferred from another column, and never filled in with a guess.
                    ["file_name"] = fileName,
                    ["file_extension"] = string.IsNullOrEmpty(extension) ? null : extension,
                    ["file_type"] = DownloadCategory(extension),
                    ["domain"] = DomainOf(dataUrl),
                    ["origin_domain"] = DomainOf(originUrl),
                    ["arrival_type"] = arrivalType,
                    ["arrival_method"] = arrivalMethod,
                }));
        }
        return facts;
    }

    /// <summary>Decodes <c>LSQuarantineTypeNumber</c> against Apple's archived
    /// <c>LSQuarantine.h</c> enum. Present on every row regardless of whether a source URL exists,
    /// so it is the cheapest classification available for the no-URL panel. A value outside the
    /// documented 0-5 range (e.g. the newer <c>LSQuarantineTypeSandboxed</c>) is disclosed as
    /// unrecognized rather than silently mapped to a guess.</summary>
    internal static string? QuarantineTypeLabel(int? typeNumber) => typeNumber switch
    {
        0 => "Web Download",
        1 => "Other Download",
        2 => "Email Attachment",
        3 => "Instant Message Attachment",
        4 => "Calendar Event Attachment",
        5 => "Other Attachment",
        null => null,
        _ => $"Unrecognized type {typeNumber}",
    };

    /// <summary>The CHANNEL a file arrived by — the question <c>LSQuarantineTypeNumber</c> cannot
    /// answer (it says "Web Download", not "AirDrop vs Safari"). Deliberately a category and never
    /// an app name: <c>responsible_app</c> already carries that, and repeating it would be the
    /// redundant column §4C says to prune. Always populated, so this never becomes a mostly-empty
    /// column. Browser identity is tested against BundleIdNames' own browser list rather than a
    /// second copy here — a measured miss on a real host, where Brave (the machine's actual
    /// browser) fell through a hand-written list and left 82% of rows blank.</summary>
    internal static string ArrivalMethod(string? bundleId, string? appName)
    {
        // Matched on the AGENT NAME as well as the bundle id: measured on a real host, all 466
        // AirDrop rows stored agent name 'sharingd' with a NULL bundle id, so a bundle-id-only
        // test missed every one of them and reported the machine's whole AirDrop history as
        // "Other Application".
        if (IsAgent(bundleId, appName, "com.apple.sharingd", "sharingd"))
            return "AirDrop";
        if (IsAgent(bundleId, appName, "com.apple.MobileSMS", "Messages"))
            return "Messages";
        if (IsAgent(bundleId, appName, "com.apple.mail", "Mail"))
            return "Mail";
        if (BundleIdNames.IsBrowser(bundleId))
            return "Browser Download";
        // curl/wget do not write com.apple.quarantine by default, so a CLI-fetched file usually has
        // NO row here at all; a row that exists with no agent identity is itself worth naming.
        if (string.IsNullOrWhiteSpace(bundleId) && string.IsNullOrWhiteSpace(appName))
            return "Unknown (no agent identity recorded)";
        var vendor = BundleIdNames.Vendor(bundleId);
        return vendor is null ? "Other Application" : $"Other Application ({vendor})";
    }

    /// <summary>True when this quarantine row's agent is the named app, by bundle id OR by the
    /// bare agent name — LSQuarantineEvent populates one, the other, or both.</summary>
    private static bool IsAgent(string? bundleId, string? appName, string bundle, string name) =>
        string.Equals(bundleId, bundle, StringComparison.OrdinalIgnoreCase)
        || string.Equals(appName, name, StringComparison.OrdinalIgnoreCase);

    /// <summary>The downloaded file's name, taken from the URL PATH only — a query string routinely
    /// carries its own dots and would otherwise be mistaken for an extension
    /// (<c>…/pdf2doc.zip?order=file_oci16…</c> is a .zip, not a .zip?order file). Percent-decoded,
    /// because real download URLs escape spaces (<c>Mayank%208.2.pdf</c>). Null for anything that
    /// is not an absolute http(s) URL, and for a final path segment with no extension — those are
    /// API endpoints far more often than files, and naming one would invent a downloaded file.</summary>
    internal static string? FileNameFromUrl(string? url)
    {
        if (string.IsNullOrWhiteSpace(url) || !Uri.TryCreate(url, UriKind.Absolute, out var uri))
            return null;
        if (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps)
            return null;

        string name;
        try { name = Path.GetFileName(Uri.UnescapeDataString(uri.AbsolutePath)); }
        catch (UriFormatException) { return null; }

        // An extension is required, because a trailing path segment without one is an API endpoint
        // far more often than a file: "…/downloads?name=2202232304" would otherwise be reported as
        // a downloaded file literally named "downloads". Declining to name it is the honest answer.
        if (string.IsNullOrEmpty(name) || string.IsNullOrEmpty(Path.GetExtension(name)))
            return null;

        // A segment carrying a directory separator or control character is hostile input, not a
        // filename — this string only ever labels a report row, but it is never let through raw.
        return EncryptionScan.Sanitize(name).Replace('/', '_').Replace('\\', '_');
    }

    /// <summary>Host of an absolute http(s) URL, for frequency analysis of where downloads came
    /// from. Null when there is no URL to reduce.</summary>
    internal static string? DomainOf(string? url) =>
        !string.IsNullOrWhiteSpace(url) && Uri.TryCreate(url, UriKind.Absolute, out var uri)
        && (uri.Scheme == Uri.UriSchemeHttp || uri.Scheme == Uri.UriSchemeHttps)
            ? uri.Host
            : null;

    /// <summary>
    /// Groups a download by what its extension says it is, so a reviewer can sort a thousand
    /// quarantine rows into "what could execute" versus "what is just a document". Classification
    /// only — the categories name a file's KIND, and which kinds deserve alarm is decided by the
    /// analyzer layer, not here.
    ///
    /// An unknown extension returns null rather than a catch-all bucket: an empty cell reads as
    /// "not classified", where "Other" would read as "classified, and found unremarkable".
    /// </summary>
    internal static string? DownloadCategory(string? extension) => extension switch
    {
        null or "" => null,
        ".dmg" or ".iso" or ".img" or ".sparseimage" or ".sparsebundle" or ".cdr" => "Disk Image",
        ".pkg" or ".mpkg" or ".msi" or ".deb" or ".rpm" => "Installer",
        ".app" or ".exe" or ".bin" or ".dll" or ".dylib" or ".so" or ".jar" => "Executable",
        ".sh" or ".bash" or ".zsh" or ".command" or ".py" or ".rb" or ".pl" or ".ps1" or ".bat"
            or ".cmd" or ".vbs" or ".scpt" or ".applescript" or ".js" => "Script",
        ".zip" or ".tar" or ".gz" or ".tgz" or ".bz2" or ".xz" or ".7z" or ".rar" or ".zst" => "Archive",
        ".crx" or ".xpi" or ".safariextz" => "Browser Extension",
        ".pdf" or ".doc" or ".docx" or ".xls" or ".xlsx" or ".ppt" or ".pptx" or ".rtf" or ".txt"
            or ".csv" or ".odt" or ".pages" or ".numbers" or ".key" or ".epub" => "Document",
        ".jpg" or ".jpeg" or ".png" or ".gif" or ".bmp" or ".tiff" or ".webp" or ".heic" or ".svg" => "Image",
        ".mp4" or ".mov" or ".avi" or ".mkv" or ".webm" or ".mp3" or ".wav" or ".flac" or ".m4a" => "Media",
        ".torrent" => "Torrent",
        ".ovpn" or ".mobileconfig" or ".p12" or ".pem" or ".cer" => "Configuration / Certificate",
        _ => null,
    };
}
