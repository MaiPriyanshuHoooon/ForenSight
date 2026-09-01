using ForenSight.Core;

namespace ForenSight.Modules.Windows;

/// <summary>
/// Gateway #20 (docs/gateways/windows-event-logs.md) — Windows Event Log (EVTX) collector, shared by
/// both the Live tier (<c>windows.eventlogs</c>, 8 curated channels + curated event IDs) and the Lab
/// tier (<c>windows.eventlogs.lab</c>, every <c>*.evtx</c> file actually present, every record). All
/// reading goes through <see cref="WindowsHiveAccess.TryReadFileBytes"/> (raw-volume-first, disclosed
/// standard-API fallback, §6.2) — measured on the VM (§0 of the gateway) that <c>[IO.File]::Open</c>
/// on a live <c>Security.evtx</c> is refused, so the raw route is the only reliable path in. Parsing
/// itself is <see cref="EvtxParser"/>, the hand-rolled bounded parser (Option C).
///
/// COLLECTOR-type: emits FACTS only — <see cref="Fact.Severity"/> stays null for every fact here,
/// including 1102/104 log-clearing (Log Tampering), which is a neutral fact for the analyzer layer to
/// score, never a collector judgment call.
/// </summary>
internal static class EventLogsCollector
{
    // Disclosed per-channel record cap for Live (§6 Q4) — newest-first once curated-ID filtering has
    // narrowed the set, not a cap on the raw parse itself (curated matches can be sparse in a large
    // channel, so the whole channel must be scanned before "newest N curated" can be known).
    private const int LiveRecordCapPerChannel = 5_000;

    // Hostile-input backstop for the RAW parse itself (§4.3 — a crafted or absurdly bloated .evtx
    // must not turn one file into an unbounded parse), used for BOTH tiers. This is NOT the Live
    // per-channel disclosed cap above: EvtxParser walks chunks oldest-first (on-disk order), so
    // capping the RAW parse to LiveRecordCapPerChannel would silently keep only the OLDEST records
    // and — worse — apply that truncation BEFORE curated-ID filtering, which can zero out an entire
    // sub-artifact bucket whose matches happen to sit in newer chunks (caught on the VM: capping the
    // raw parse at 5,000 read only the oldest 5,000 of Security's ~24,600 records, oldest-chunk-first,
    // and NONE of the "Logon Events" curated IDs happened to fall in that oldest slice — Live silently
    // reported zero Logon Events despite the channel holding thousands). The disclosed newest-N
    // selection (§6 Q4) MUST run against the FULL parse, after curated filtering — see CollectChannel.
    private const int MaxRawRecordsPerFile = 2_000_000;

    public static IReadOnlyList<Fact> CollectLive(
        string moduleId, CollectionContext context, WindowsRawVolumeReader? raw, CancellationToken ct)
    {
        if (context.HostOs != HostOs.Windows)
            return Array.Empty<Fact>();

        var logsDir = LogsDirectory();
        WindowsHiveAccess.DiscloseHostRootedEnumeration(moduleId, context, "Event Logs", logsDir);

        var facts = new List<Fact>();
        foreach (var channel in EventLogChannels.Live)
        {
            ct.ThrowIfCancellationRequested();
            facts.AddRange(CollectChannel(moduleId, context, raw, logsDir, channel, includeRawXml: false,
                curatedOnly: true, disclosedCap: LiveRecordCapPerChannel, dismissedByChannel: null, ct));
            context.Progress.ReportItems(facts.Count); // per channel, so the live view actually moves
        }
        return facts;
    }

    /// <summary>
    /// Lab tier: no hardcoded 213-channel list (version-brittle — the exact channel set differs across
    /// Windows builds/roles) — instead enumerate every <c>*.evtx</c> file ACTUALLY PRESENT under
    /// <c>System32\winevt\Logs</c>, exactly like <see cref="PrefetchCollector"/>/
    /// <see cref="ScheduledTasksCollector"/> already do for their own artifact trees. Every record from
    /// every channel is emitted (no curated-ID filter), and Lab gets the bounded raw-XML field per
    /// record (§6 Q3).
    /// </summary>
    public static IReadOnlyList<Fact> CollectLab(
        string moduleId, CollectionContext context, WindowsRawVolumeReader? raw, CancellationToken ct)
    {
        if (context.HostOs != HostOs.Windows)
            return Array.Empty<Fact>();

        var logsDir = LogsDirectory();
        WindowsHiveAccess.DiscloseHostRootedEnumeration(moduleId, context, "Event Logs Lab", logsDir);

        IReadOnlyList<string> files;
        try
        {
            if (!Directory.Exists(logsDir))
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"Event Logs Lab: '{logsDir}' does not exist on this host — skipped.");
                return Array.Empty<Fact>();
            }
            files = Directory.EnumerateFiles(logsDir, "*.evtx").ToList();
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
        {
            context.Footprint.Record(FootprintKind.Elevation, moduleId,
                $"Event Logs Lab: listing '{logsDir}' failed ({ex.GetType().Name}) — likely unelevated. Skipped.");
            return Array.Empty<Fact>();
        }

        var facts = new List<Fact>();
        var dismissedByChannel = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (var file in files)
        {
            ct.ThrowIfCancellationRequested();
            var channel = EventLogChannels.FileNameToChannel(Path.GetFileNameWithoutExtension(file));
            facts.AddRange(CollectChannel(moduleId, context, raw, logsDir, channel, includeRawXml: true,
                curatedOnly: false, disclosedCap: 0, dismissedByChannel, ct));
            context.Progress.ReportItems(facts.Count); // 213 channels and minutes long — report as we go
        }

        DiscloseDismissed(moduleId, context, dismissedByChannel);
        return facts;
    }

    /// <summary>Gateway #19 §6.3 constraint 2 — the dismissal is counted and disclosed for the
    /// sub-artifact it applies to, with the per-channel breakdown inside one entry rather than ~180
    /// separate lines. Silence here means nothing was dismissed.</summary>
    private static void DiscloseDismissed(string moduleId, CollectionContext context, Dictionary<string, int> dismissedByChannel)
    {
        var total = dismissedByChannel.Values.Sum();
        if (total == 0)
            return;

        var top = dismissedByChannel.OrderByDescending(kv => kv.Value).Take(8)
            .Select(kv => $"{kv.Key} ({kv.Value:N0})");
        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"Event Logs Lab / 'Event Record': {total:N0} record(s) across {dismissedByChannel.Count:N0} " +
            "channel(s) were DISMISSED AT COLLECTION and are not in facts.json — their event IDs are not " +
            "in the investigative target set (see EventLogChannels.IsHighValueRecord). This keys on what " +
            "each record IS — its own event ID — never on which channel it came from, and every record " +
            "that maps to a finding bucket (logon, process execution, account change, service install, " +
            "RDP, task, and 1102/104 log clearing) was kept regardless of the set. Largest contributors: " +
            $"{string.Join(", ", top)}. Re-run with --all-event-ids to collect every record from every " +
            "channel instead.");
    }

    private static string LogsDirectory() => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "winevt", "Logs");

    /// <param name="disclosedCap">The Live-tier §6 Q4 disclosed per-channel cap, applied AFTER curated-
    /// ID filtering (newest-first) — meaningless when <paramref name="curatedOnly"/> is false (Lab
    /// never caps). The RAW parse itself always uses the separate, generous
    /// <see cref="MaxRawRecordsPerFile"/> hostile-input backstop — never this value; see that
    /// constant's doc for why conflating the two was a real bug.</param>
    /// <param name="dismissedByChannel">Lab-tier only: receives this channel's count of records
    /// dismissed by the §6.3 target set, for the single roll-up disclosure. Null on the Live tier,
    /// which curates by <see cref="Bucket"/> under its own gateway-locked channel list instead.</param>
    private static IReadOnlyList<Fact> CollectChannel(
        string moduleId, CollectionContext context, WindowsRawVolumeReader? raw, string logsDir, string channel,
        bool includeRawXml, bool curatedOnly, int disclosedCap, Dictionary<string, int>? dismissedByChannel,
        CancellationToken ct)
    {
        var sub = curatedOnly ? "Event Logs" : "Event Logs Lab";
        var path = Path.Combine(logsDir, EventLogChannels.ChannelToFileName(channel));

        // §5.3 / §7: every channel absent from the target is DISCLOSED as absent, never silently
        // skipped — this is a footprint line (evidentiary process note), not a Fact (no evidence to
        // report about a channel that never existed on this host).
        if (!File.Exists(path))
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{sub}: channel '{channel}' — '{path}' does not exist on this host. Absent, not skipped: " +
                "this channel was never enabled/rolled, or the file was purged. No records to report.");
            return Array.Empty<Fact>();
        }

        var bytes = WindowsHiveAccess.TryReadFileBytes(moduleId, context, raw, path);
        if (bytes is null)
            return Array.Empty<Fact>(); // already disclosed by TryReadFileBytes

        EvtxParser.ParseResult? parsed;
        try
        {
            // Always the FULL parse (bounded only by the hostile-input backstop) — the disclosed
            // Live per-channel cap is applied below, AFTER curated-ID filtering, never here.
            parsed = EvtxParser.Parse(bytes, includeRawXml, MaxRawRecordsPerFile);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{sub}: channel '{channel}' — '{path}' failed to parse ({ex.GetType().Name}: {ex.Message}). Skipped.");
            return Array.Empty<Fact>();
        }
        if (parsed is null)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{sub}: channel '{channel}' — '{path}' does not match the EVTX file-header signature. Not an EVTX file, or corrupt beyond the header. Skipped.");
            return Array.Empty<Fact>();
        }

        var facts = new List<Fact>();
        facts.Add(BuildLogIntegrityFact(moduleId, sub, channel, parsed));

        IEnumerable<EvtxParser.EventRecord> records = parsed.Records;
        if (curatedOnly)
            records = records.Where(r => Bucket(channel, r.EventId) is not null);

        // §6 Q4: disclosed cap, NEWEST-first — taken after curated-ID filtering (a cap applied before
        // filtering could silently drop every curated match in a channel dominated by non-curated
        // noise). "Newest" is decided by RecordId, NOT by position: EVTX chunks are a circular buffer
        // and Security/System/Application default to overwrite-oldest-in-place, so on any log that has
        // wrapped — the normal state of a real seized machine — physical chunk 0 holds the NEWEST
        // records and the tail of the parse order is the OLDEST. Taking the tail there would hand the
        // report the oldest N while the disclosure below says "newest N": a false statement about
        // evidence. RecordId is monotonic for the log's lifetime and survives the wrap.
        var materialized = records.ToList();

        // Gateway #19 §6 targeted collection, Lab tier. A record survives if it maps to a finding
        // bucket OR its event ID is in the investigative target set; everything else is dismissed here
        // and never becomes a Fact. Keeping the Bucket test first is what makes constraint 4 hold —
        // 1102/104 log clearing is bucketed, so it can never be dismissed by the target set.
        if (!curatedOnly && dismissedByChannel is not null && !context.AllEventIdsOptIn)
        {
            var before = materialized.Count;
            materialized = materialized
                .Where(r => Bucket(channel, r.EventId) is not null || EventLogChannels.IsHighValueRecord(channel, r.EventId))
                .ToList();
            if (before > materialized.Count)
                dismissedByChannel[channel] = before - materialized.Count;
        }

        var capped = curatedOnly && materialized.Count > disclosedCap;
        var selected = capped ? SelectNewest(materialized, disclosedCap) : materialized;
        if (capped)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{sub}: channel '{channel}' — {materialized.Count:N0} curated-event-ID records found, " +
                $"capped to the newest {disclosedCap:N0} for this report. The channel is NOT fully " +
                "represented above the cap; re-run in Lab Mode for the full timeline.");

        var fourSixEightEightMissingCmdLine = 0;
        var fourSixEightEightTotal = 0;
        foreach (var r in selected)
        {
            var bucket = curatedOnly ? Bucket(channel, r.EventId)! : (Bucket(channel, r.EventId) ?? "Event Record");
            facts.Add(ToFact(moduleId, bucket, channel, r));

            if (r.EventId == 4688 && string.Equals(channel, "Security", StringComparison.Ordinal))
            {
                fourSixEightEightTotal++;
                if (!r.EventData.ContainsKey("CommandLine"))
                    fourSixEightEightMissingCmdLine++;
            }
        }

        // §6 Q2: a blank CommandLine column must never be read as "nothing ran" — disclose the
        // audit-policy dependency whenever the channel yielded 4688s without it.
        if (fourSixEightEightMissingCmdLine > 0)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{sub}: {fourSixEightEightMissingCmdLine:N0} of {fourSixEightEightTotal:N0} '4688' Process " +
                "Execution events on this host carry NO CommandLine field. This is audit-policy-dependent " +
                "(\"Include command line in process creation events\" is usually OFF by default) — a blank " +
                "command line means the setting was off, NOT that nothing ran.");

        return facts;
    }

    /// <summary>The newest <paramref name="cap"/> records BY RecordId — never by position. Split out
    /// so the ordering rule that the disclosure text depends on is directly testable against a
    /// wrapped log, which a real host will not reliably produce on demand.</summary>
    internal static List<EvtxParser.EventRecord> SelectNewest(List<EvtxParser.EventRecord> records, int cap) =>
        records.OrderBy(r => r.RecordId).TakeLast(cap).ToList();

    private static Fact BuildLogIntegrityFact(string moduleId, string sub, string channel, EvtxParser.ParseResult parsed)
    {
        // MagicValid guards this the same way the records-CRC line below already does. Without it,
        // never-written preallocated chunk slots past the declared count (all-zero, so no magic and no
        // CRC) get counted as CRC FAILURES — a false tamper signal, in an evidence document, on ~25%
        // of a clean machine's channels. They are absence of data, not corruption; counted separately.
        var badHeaderChunks = parsed.Chunks.Where(c => c.MagicValid && !c.HeaderCrcValid).Select(c => c.ChunkIndex).ToList();
        var unwrittenChunks = parsed.Chunks.Count(c => !c.MagicValid);
        var badRecordsChunks = parsed.Chunks.Where(c => c.MagicValid && !c.RecordsCrcValid).Select(c => c.ChunkIndex).ToList();
        var totalMalformed = parsed.Chunks.Sum(c => c.MalformedRecordSpans);

        return new Fact(moduleId, "Log Integrity", FactClassification.SystemContextMetric,
            new Dictionary<string, string?>
            {
                ["channel"] = channel,
                ["declared_chunk_count"] = parsed.FileHeader.DeclaredChunkCount.ToString(),
                ["chunks_present"] = parsed.Chunks.Count.ToString(),
                ["file_header_crc_valid"] = parsed.FileHeader.HeaderCrcValid.ToString(),
                ["file_dirty_flag"] = parsed.FileHeader.Dirty.ToString(),
                ["file_full_flag"] = parsed.FileHeader.Full.ToString(),
                ["records_parsed"] = parsed.Records.Count.ToString(),
                ["malformed_record_spans"] = totalMalformed.ToString(),
                // §6 Q5: parse-and-disclose dirty/failed-CRC chunks — name every affected chunk so a
                // truncated result is never mistaken for a clean one.
                ["chunks_with_bad_header_crc"] = badHeaderChunks.Count == 0 ? null : string.Join(",", badHeaderChunks),
                ["chunks_with_bad_records_crc"] = badRecordsChunks.Count == 0 ? null : string.Join(",", badRecordsChunks),
                ["unwritten_chunk_slots"] = unwrittenChunks.ToString(),
                // Circular-buffer state: when oldest != 0 the log has WRAPPED, so physical chunk order
                // is no longer chronological. Ordering is done by RecordId regardless; this is here so
                // the analyst can see the wrap rather than infer it.
                ["oldest_chunk_number"] = parsed.FileHeader.OldestChunkNumber.ToString(),
                ["current_chunk_number"] = parsed.FileHeader.CurrentChunkNumber.ToString(),
                ["log_has_wrapped"] = (parsed.FileHeader.OldestChunkNumber > 0).ToString(),
                ["trailing_partial_chunk_bytes"] = parsed.FileHeader.TrailingPartialChunkBytes.ToString(),
                ["record_cap_hit"] = parsed.RecordCapHit.ToString(),
            });
    }

    private static Fact ToFact(string moduleId, string subArtifact, string channelFromPath, EvtxParser.EventRecord r)
    {
        var fields = new Dictionary<string, string?>
        {
            ["record_id"] = r.RecordId.ToString(),
            ["time_created_utc"] = r.TimeCreatedUtc.ToString("O"),
            ["event_id"] = r.EventId.ToString(),
            ["event_id_qualifiers"] = r.EventIdQualifiers?.ToString(),
            ["provider"] = r.Provider,
            ["provider_guid"] = r.ProviderGuid,
            ["channel"] = r.Channel ?? channelFromPath,
            ["computer"] = r.Computer,
            ["user_sid"] = r.UserSid,
            ["process_id"] = r.ProcessId?.ToString(),
            ["thread_id"] = r.ThreadId?.ToString(),
            ["level"] = r.Level?.ToString(),
            ["task"] = r.Task?.ToString(),
            ["keywords"] = r.KeywordsHex,
            ["raw_xml"] = r.RawXml,
        };
        foreach (var (k, v) in r.EventData)
            fields[$"data_{k}"] = v;

        return new Fact(moduleId, subArtifact, FactClassification.SystemContextMetric, fields);
    }

    /// <summary>
    /// Curated-ID → sub-artifact bucket, gateway §5.2 — checked against (channel, event id) rather
    /// than bare id to avoid any cross-channel collision in this narrow 8-channel curated set (e.g. a
    /// TaskScheduler-only id colliding numerically with an unrelated channel's own numbering). Returns
    /// null for anything not in the curated set — Live drops those; Lab buckets them as the generic
    /// "Event Record" catch-all (see <see cref="CollectChannel"/>).
    /// </summary>
    internal static string? Bucket(string channel, int eventId)
    {
        switch (channel)
        {
            case "Security":
                if (eventId is 4624 or 4625 or 4634 or 4647 or 4648 or 4672 or 4776) return "Logon Events";
                if (eventId is 4720 or 4722 or 4726 or 4728 or 4732 or 4756) return "Account Changes";
                if (eventId is 4697) return "Service Installs";
                if (eventId is 4688) return "Process Execution";
                if (eventId is 1102) return "Log Tampering";
                return null;
            case "System":
                if (eventId is 7045 or 7034 or 7036) return "Service Installs";
                if (eventId == 20001 || eventId == 1006 || (eventId >= 2003 && eventId <= 2102)) return "Device Events";
                if (eventId == 104) return "Log Tampering";
                return null;
            case "Microsoft-Windows-PowerShell/Operational":
            case "Windows PowerShell":
                if (eventId is 4104 or 4103) return "Process Execution";
                return null;
            case "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational":
                if (eventId == 1149) return "RDP Sessions";
                return null;
            case "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational":
                if (eventId is 21 or 22 or 23 or 24 or 25) return "RDP Sessions";
                return null;
            case "Microsoft-Windows-TaskScheduler/Operational":
                if (eventId is 106 or 140 or 141 or 200 or 201) return "Task Events";
                return null;
            default:
                return null;
        }
    }
}
