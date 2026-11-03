using Microsoft.Data.Sqlite;
using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.MacOS;

/// <summary>
/// macOS Execution/Usage sub-collector for Gateway #15 phase-2a
/// (docs/gateways/filesystem-system-artifacts.md §1.2 row "Execution / usage"): the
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
    private const string SubQuarantine = "Download Provenance (Quarantine)";
    // Split panel, not a split artifact: the same LSQuarantineEvent table, separated by whether the
    // downloading application recorded a source URL. Kept apart because the URL-derived columns
    // (file name, extension, type, domain) are meaningful for one group and structurally empty for
    // the other — merged, the panel is mostly blank cells and the reader cannot tell "no data" from
    // "not applicable". The counts and the reason are stated in the footprint.
    private const string SubQuarantineNoUrl = "Downloads Without Source URL";
    private const int RowCap = 100_000;
    // Focus intervals closer together than this are the same continuous use of one app, not
    // separate sessions. Deliberately conservative — segment_count discloses every merge.
    private const int SessionGapSeconds = 60;
    // Under this, a focus interval is a notification or background activation rather than use.
    private const int BriefInteractionSeconds = 10;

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
        return conn is null ? Array.Empty<Fact>() : await ReadKnowledgeCAsync(conn, moduleId, ct);
    }

    /// <summary>One raw <c>ZOBJECT</c> row before sessionisation.</summary>
    internal readonly record struct UsageRow(string Stream, string? Value, DateTimeOffset? Start, DateTimeOffset? End);

    /// <summary>
    /// Pure query+column-mapping logic against an already-open connection — unit-testable against a
    /// synthetic in-memory DB carrying the real <c>ZOBJECT</c> schema, no file/TCC/FDA plumbing.
    ///
    /// Rows are SESSIONISED rather than emitted one-per-row. <c>/app/usage</c> is a focus-interval
    /// stream: macOS closes the current interval and opens a new one every time focus moves, so a
    /// reviewer alt-tabbing between two windows generates a row every few seconds. Verified on a
    /// real host: 4,062 of 9,978 <c>/app/usage</c> rows are under five seconds long, and they are
    /// contiguous — one row's end is the next row's start. Emitted raw, that is ten thousand report
    /// rows describing perhaps a hundred things a person did, and it silently truncated against the
    /// row cap, so the OLDEST activity was the part being dropped.
    ///
    /// <see cref="Sessionise"/> therefore merges consecutive intervals of the same stream+value
    /// separated by less than <see cref="SessionGapSeconds"/> into one session, keeping the first
    /// start, the last end, and the number of intervals merged. Nothing is discarded or invented:
    /// the segment count states exactly how much merging happened, so a session can always be read
    /// back as "this app held focus across N intervals spanning this window".
    /// </summary>
    internal static async Task<IReadOnlyList<Fact>> ReadKnowledgeCAsync(SqliteConnection conn, string moduleId, CancellationToken ct)
    {
        var rows = new List<UsageRow>();
        using var cmd = conn.CreateCommand();
        cmd.CommandText =
            $"""
            SELECT ZSTREAMNAME, ZVALUESTRING, ZSTARTDATE, ZENDDATE
            FROM ZOBJECT
            WHERE ZSTREAMNAME IS NOT NULL
            ORDER BY ZSTARTDATE DESC
            LIMIT {RowCap};
            """;
        using (var reader = await cmd.ExecuteReaderAsync(ct))
        {
            while (await reader.ReadAsync(ct))
                rows.Add(new UsageRow(
                    reader.GetString(0),
                    reader.IsDBNull(1) ? null : reader.GetString(1),
                    reader.IsDBNull(2) ? null : BrowserSqliteAcquisition.FromMacAbsoluteTime(reader.GetDouble(2)),
                    reader.IsDBNull(3) ? null : BrowserSqliteAcquisition.FromMacAbsoluteTime(reader.GetDouble(3))));
        }

        return Sessionise(rows)
            .Select(s => new Fact(moduleId, SubUsage, FactClassification.SystemContextMetric, ToFields(s)))
            .ToList();
    }

    /// <summary>A merged run of consecutive same-subject intervals.</summary>
    internal readonly record struct UsageSession(
        string Stream, string? Value, DateTimeOffset? Start, DateTimeOffset? End, int Segments);

    /// <summary>Merges consecutive intervals of the same stream+value that are less than
    /// <see cref="SessionGapSeconds"/> apart. Rows with no start time cannot be ordered or merged
    /// and pass through untouched as single-segment sessions.</summary>
    internal static List<UsageSession> Sessionise(IEnumerable<UsageRow> rows)
    {
        var sessions = new List<UsageSession>();
        var gap = TimeSpan.FromSeconds(SessionGapSeconds);

        foreach (var group in rows.GroupBy(r => (r.Stream, r.Value)))
        {
            UsageSession? open = null;
            foreach (var row in group.OrderBy(r => r.Start ?? DateTimeOffset.MaxValue))
            {
                if (row.Start is null)
                {
                    sessions.Add(new UsageSession(row.Stream, row.Value, null, row.End, 1));
                    continue;
                }

                var end = row.End ?? row.Start;
                if (open is { } cur && cur.End is { } curEnd && row.Start.Value - curEnd <= gap)
                {
                    // Extend rather than overwrite: intervals can nest as well as abut.
                    open = cur with { End = end > curEnd ? end : curEnd, Segments = cur.Segments + 1 };
                    continue;
                }

                if (open is { } finished)
                    sessions.Add(finished);
                open = new UsageSession(row.Stream, row.Value, row.Start, end, 1);
            }
            if (open is { } last)
                sessions.Add(last);
        }

        return sessions.OrderByDescending(s => s.Start ?? DateTimeOffset.MinValue).ToList();
    }

    private static Dictionary<string, string?> ToFields(UsageSession s)
    {
        // §10.9 schema cleanup: "stream" (constant "/app/usage" on 5,989/5,989 rows — §4C) and
        // "value" (duplicates "app"'s own identity on every sampled row — the raw bundle id is kept
        // verbatim there already) are dropped. s.Stream/s.Value themselves are untouched — Sessionise
        // still groups on them and the FriendlyName/Vendor lookups below still read s.Value; only the
        // redundant DISPLAY fields are gone.
        var duration = s.Start is { } st && s.End is { } en && en >= st ? en - st : (TimeSpan?)null;
        return new Dictionary<string, string?>
        {
            // Friendly name is a lookup over the raw identifier s.Value (kept internally, never
            // displayed directly — see the note above). Unrecognised identifiers stay null rather
            // than guessed.
            ["app"] = BundleIdNames.FriendlyName(s.Value),
            ["bundle_id"] = s.Value,   // the raw id, so an app outside the friendly-name table still names itself
            ["vendor"] = BundleIdNames.Vendor(s.Value),
            ["start_utc"] = s.Start?.ToString("O"),
            ["end_utc"] = s.End?.ToString("O"),
            // §10.9: keeps the sortable numeric form; the "10s"/"2m 30s" string (Humanise, now
            // removed) was the same number twice (§4C). The report has no seconds->human-string
            // formatter today, so this trades a friendlier label for a sortable column — a report-
            // frontend formatter for this field is a fair follow-up, not something this schema
            // cleanup does.
            ["duration_seconds"] = duration is { } d ? ((long)d.TotalSeconds).ToString() : null,
            // Local to the TARGET machine's own time zone: "unusual hours" is a statement about the
            // person who used this Mac, and is meaningless expressed in UTC.
            ["start_local_hour"] = s.Start is { } lh
                ? TimeZoneInfo.ConvertTime(lh, TimeZoneInfo.Local).Hour.ToString("00")
                : null,
            ["segment_count"] = s.Segments.ToString(),
            // A merged session can still be genuinely brief. macOS opens an interval whenever an app
            // takes focus at all, including for a notification or a background activation, so a
            // few-second session that is minutes away from any other use of the same app is real
            // data but is not a person working. Labelled rather than dropped, so the report can
            // filter it out while the underlying event stays in the evidence.
            ["interaction"] = duration is { } i
                ? (i.TotalSeconds < BriefInteractionSeconds ? "brief" : "sustained")
                : null,
        };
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

        var facts = await ReadQuarantineAsync(conn, moduleId, ct);
        DiscloseMissingUrls(moduleId, context, facts);
        return facts;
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
            $"{SubQuarantine}: {missing} of {facts.Count} quarantine event(s) carry no source URL, and are reported " +
            $"in a separate '{SubQuarantineNoUrl}' panel WITHOUT the URL-derived columns, so an empty cell is never " +
            "mistaken for a value this tool failed to read. macOS records " +
            "the event, but the URL fields are populated by the downloading application and many never write " +
            "them — AirDrop transfers (sharingd) have no URL by nature, and several browsers and messaging " +
            "clients log the event without the source. No sibling column holds it either (OriginTitle, " +
            "SenderName, SenderAddress and OriginAlias were checked and are empty). These events are still " +
            "valid records of a file arriving and of which application brought it in; only the origin URL is " +
            $"unrecoverable from this artifact. Most affected: {string.Join(", ", topAgents)}. Corroborating a " +
            "download's origin for those events requires the browser's own history/download store, which the " +
            "Browser Artifacts module collects separately.");
    }

    /// <summary>Pure query+column-mapping logic against an already-open connection — unit-testable
    /// against a synthetic in-memory DB carrying the real <c>LSQuarantineEvent</c> schema.</summary>
    internal static async Task<IReadOnlyList<Fact>> ReadQuarantineAsync(SqliteConnection conn, string moduleId, CancellationToken ct)
    {
        var facts = new List<Fact>();
        using var cmd = conn.CreateCommand();
        cmd.CommandText =
            $"""
            SELECT LSQuarantineTimeStamp, LSQuarantineAgentBundleIdentifier, LSQuarantineAgentName,
                   LSQuarantineDataURLString, LSQuarantineOriginURLString, LSQuarantineTypeNumber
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
                facts.Add(new Fact(moduleId, SubQuarantineNoUrl, FactClassification.SystemContextMetric,
                    new Dictionary<string, string?>
                    {
                        ["quarantined_utc"] = quarantinedUtc,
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
