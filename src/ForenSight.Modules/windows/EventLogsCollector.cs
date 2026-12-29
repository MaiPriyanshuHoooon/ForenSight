using ForenSight.Core;

namespace ForenSight.Modules.Windows;

/// <summary>
/// Gateway #20 (docs/decisions/windows-event-logs.md) — Windows Event Log (EVTX) collector, shared by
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

    // D-RDP: the one channel whose 21-25 events fire for a LOCAL console session exactly as they do
    // for a real RDP one — the channel name alone cannot tell RDP from Interactive, only the record's
    // own Address field can (see the relabel in CollectChannel and ConsolidateInteractiveSessions).
    private const string LsmChannel = "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational";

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
        return PostProcess(moduleId, context, facts);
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
                    $"Event Logs (Lab): the Windows event log folder was not found. '{logsDir}' does not exist on this host; skipped.");
                return Array.Empty<Fact>();
            }
            files = Directory.EnumerateFiles(logsDir, "*.evtx").ToList();
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
        {
            context.Footprint.Record(FootprintKind.Elevation, moduleId,
                $"Event Logs (Lab): the event log folder could not be listed (probably not elevated). Listing '{logsDir}' failed ({ex.GetType().Name}); skipped.");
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
        return PostProcess(moduleId, context, facts);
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
            $"{total:N0} event records were excluded as system activity (Event Logs (Lab)). They came from {dismissedByChannel.Count:N0} " +
            "channel(s), were dropped at collection and are not in facts.json — their event IDs are not " +
            "in the investigative target set (see EventLogChannels.IsHighValueRecord). This keys on what " +
            "each record is — its own event ID — never on which channel it came from, and every record " +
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
                $"{sub}: the '{channel}' event log was not found on this computer. '{path}' does not exist on this host. Absent, not skipped: " +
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
                $"{sub}: the '{channel}' event log could not be read and was skipped. '{path}' failed to parse ({ex.GetType().Name}: {ex.Message}).");
            return Array.Empty<Fact>();
        }
        if (parsed is null)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{sub}: the '{channel}' event log is not a valid event log file and was skipped. '{path}' does not match the EVTX file-header signature (not an EVTX file, or corrupt beyond the header).");
            return Array.Empty<Fact>();
        }

        var facts = new List<Fact>();
        facts.Add(BuildLogIntegrityFact(moduleId, sub, channel, parsed));

        IEnumerable<EvtxParser.EventRecord> records = parsed.Records;
        if (curatedOnly)
            records = records.Where(r => BucketOf(channel, r) is not null);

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
                .Where(r => BucketOf(channel, r) is not null || EventLogChannels.IsHighValueRecord(channel, r.EventId))
                .ToList();
            if (before > materialized.Count)
                dismissedByChannel[channel] = before - materialized.Count;
        }

        var capped = curatedOnly && materialized.Count > disclosedCap;
        var selected = capped ? SelectNewest(materialized, disclosedCap) : materialized;
        if (capped)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{sub}: the '{channel}' event log was only partly reported. {materialized.Count:N0} curated-event-ID records found, " +
                $"capped to the newest {disclosedCap:N0} for this report. The channel is not fully " +
                "represented above the cap; re-run in Lab Mode for the full timeline.");

        var fourSixEightEightMissingCmdLine = 0;
        var fourSixEightEightTotal = 0;
        foreach (var r in selected)
        {
            var bucket = curatedOnly ? BucketOf(channel, r)! : (BucketOf(channel, r) ?? "Event Record");
            // D-RDP label: LSM (see LsmChannel) fires 21-25 for a LOCAL console session too, not just
            // RDP — "RDP Sessions" is reserved for a record whose OWN Address names a real remote
            // one; LOCAL, or no Address at all (a shape this exhibit never showed), reads as local.
            if (bucket == "RDP Sessions" && string.Equals(channel, LsmChannel, StringComparison.Ordinal))
                bucket = IsRemoteLsmAddress(r.EventData.GetValueOrDefault("Address")) ? "RDP Sessions" : "Interactive Sessions";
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
                $"{sub}: {fourSixEightEightMissingCmdLine:N0} of {fourSixEightEightTotal:N0} program-start events have no command line. The '4688' Process " +
                "Execution events on this host carry no CommandLine field. This is audit-policy-dependent " +
                "(\"Include command line in process creation events\" is usually off by default) — a blank " +
                "command line means the setting was off, not that nothing ran.");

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

    /// <summary>The three §2c aggregations this collector applies to its own facts, in the only order
    /// they compose: session lifecycle first (so a stacked row is a stacked SESSION, not a stacked
    /// 4624), then repetition stacking, then script-block reassembly.</summary>
    private static IReadOnlyList<Fact> PostProcess(string moduleId, CollectionContext context, List<Fact> facts)
    {
        var sessions = ConsolidateLogonSessions(moduleId, context, facts);
        var stacked = StackRepeatedLogons(moduleId, context.Footprint, sessions);
        var episodes = ConsolidateInteractiveSessions(moduleId, context.Footprint, stacked);
        return ConsolidateScriptBlocks(moduleId, context.Footprint, episodes);
    }

    /// <summary>Named field + column for each step of one RDP/Interactive session episode.</summary>
    private static readonly Dictionary<string, string> LsmStepField = new(StringComparer.Ordinal)
    {
        ["21"] = "logon_time_utc",
        ["22"] = "shell_start_time_utc",
        ["24"] = "disconnect_time_utc",
        ["25"] = "reconnect_time_utc",
        ["23"] = "logoff_time_utc",
    };

    /// <summary>
    /// D-RDP §2c: one logon episode — 21 (logon) → 22 (shell start) → any 24/25 (disconnect/
    /// reconnect) → 23 (logoff) — is one act by the person at the keyboard, not four/five. Correlated
    /// on SessionID AND ORDER, never SessionID alone: Windows reuses a SessionID across many separate
    /// episodes over the lifetime of the log (measured on the real host: 34 SessionIDs, 204 episodes,
    /// ~6 each), so a flat group-by SessionID would collapse 204 real logon episodes into 34 rows and
    /// erase which happened when. A 21 for a SessionID that already has one open starts a NEW episode
    /// (the old one never got a clean 23, e.g. a crash) rather than being folded into it; a 23 closes
    /// the episode outright. A 22/23/24/25 with no open episode for its SessionID (the log's visible
    /// window starts mid-episode) stands alone, unmerged — every raw event still reaches facts.json.
    ///
    /// Nothing is discarded: the merged row keeps every field of every absorbed record (first non-null
    /// wins, as ConsolidateLogonSessions), lists the step timestamps by name, and computes duration
    /// from logon to logoff when both are present.
    /// </summary>
    internal static IReadOnlyList<Fact> ConsolidateInteractiveSessions(
        string moduleId, FootprintLog footprint, IReadOnlyList<Fact> facts)
    {
        var openEpisode = new Dictionary<string, int>(StringComparer.Ordinal);
        var result = new List<Fact>(facts.Count);
        var absorbed = 0;
        var episodeCount = 0;

        foreach (var fact in facts)
        {
            if (fact.SubArtifact is not ("RDP Sessions" or "Interactive Sessions")
                || fact.Fields.GetValueOrDefault("data_SessionID") is not { Length: > 0 } sessionId
                || fact.Fields.GetValueOrDefault("event_id") is not { } eventId
                || !LsmStepField.TryGetValue(eventId, out var stepField))
            {
                result.Add(fact);
                continue;
            }

            var at = fact.Fields.GetValueOrDefault("time_created_utc");

            if (eventId != "21" && openEpisode.TryGetValue(sessionId, out var openIndex))
            {
                // A step of the CURRENTLY OPEN episode for this SessionID.
                absorbed++;
                var into = new Dictionary<string, string?>(result[openIndex].Fields);
                foreach (var (k, v) in fact.Fields)
                    if (!string.IsNullOrEmpty(v) && string.IsNullOrEmpty(into.GetValueOrDefault(k)))
                        into[k] = v;

                var ids = (into.GetValueOrDefault("session_events") ?? string.Empty).Split(',');
                if (!ids.Contains(eventId))
                    into["session_events"] = string.Join(",", ids.Append(eventId).OrderBy(x => x, StringComparer.Ordinal));
                into[stepField] = at;
                if (at is { Length: > 0 })
                {
                    if (string.CompareOrdinal(at, into.GetValueOrDefault("first_event_utc")) < 0) into["first_event_utc"] = at;
                    if (string.CompareOrdinal(at, into.GetValueOrDefault("last_event_utc")) > 0) into["last_event_utc"] = at;
                }
                into["record_count"] = (int.Parse(into["record_count"]!) + 1).ToString();
                result[openIndex] = result[openIndex] with { Fields = into };

                // 23 (logoff) closes the episode outright — anything further for this SessionID is a
                // new act, not a straggler of this one.
                if (eventId == "23")
                    openEpisode.Remove(sessionId);
                continue;
            }

            // Either a genuine 21 (always starts a fresh episode, even over a stale unclosed one —
            // the old row is left exactly as it stood, honestly missing a logoff), or a 22/23/24/25
            // with no open episode for its SessionID (the log's visible window starts mid-episode).
            // Either way this record seeds its OWN row; only a 21 is tracked as an OPEN episode that
            // later steps can merge into.
            var seeded = new Dictionary<string, string?>(fact.Fields)
            {
                ["session_events"] = eventId,
                ["first_event_utc"] = at,
                ["last_event_utc"] = at,
                ["record_count"] = "1",
                [stepField] = at,
            };
            if (eventId == "21")
            {
                episodeCount++;
                openEpisode[sessionId] = result.Count;
            }
            result.Add(fact with { Fields = seeded });
        }

        for (var i = 0; i < result.Count; i++)
        {
            if (result[i].Fields.GetValueOrDefault("logon_time_utc") is not { Length: > 0 } logonAt
                || result[i].Fields.GetValueOrDefault("logoff_time_utc") is not { Length: > 0 } logoffAt
                || !DateTimeOffset.TryParse(logonAt, out var logon) || !DateTimeOffset.TryParse(logoffAt, out var logoff))
                continue;
            var fields = new Dictionary<string, string?>(result[i].Fields) { ["duration"] = FormatDuration(logoff - logon) };
            result[i] = result[i] with { Fields = fields };
        }

        if (absorbed > 0)
            footprint.Record(FootprintKind.Other, moduleId,
                $"{absorbed + episodeCount:N0} remote-desktop log entries were combined into {episodeCount:N0} sign-in sessions (RDP Sessions). LSM 21-25 record(s) describe " +
                $"{episodeCount:N0} logon episode(s) and are reported as one row each — logon, shell start, any " +
                "disconnect/reconnect, and logoff are steps of one act by the person at the keyboard, tied " +
                "together by the OS's own SessionID and closed by the episode's own 23 (logoff). The merged row " +
                "keeps every field of every record it absorbed, lists the step timestamps by name plus " +
                "duration (logon to logoff), and carries record_count. Correlated on SessionID and order, never " +
                "SessionID alone — the OS reuses a SessionID across many separate episodes.");

        return result;
    }

    /// <summary>Short human duration for a session's logon-to-logoff span.</summary>
    private static string FormatDuration(TimeSpan span)
    {
        if (span < TimeSpan.Zero) span = TimeSpan.Zero;
        if (span.TotalDays >= 1) return $"{(int)span.TotalDays}d {span.Hours}h {span.Minutes}m";
        if (span.TotalHours >= 1) return $"{(int)span.TotalHours}h {span.Minutes}m";
        if (span.TotalMinutes >= 1) return $"{(int)span.TotalMinutes}m {span.Seconds}s";
        return $"{span.Seconds}s";
    }

    /// <summary>Event ids that are steps in ONE logon session's lifecycle, and the EventData field
    /// that names that session for each. Windows keys 4672 on SubjectLogonId and the rest on
    /// TargetLogonId — using one field for all four merged nothing, because every 4672 record on the
    /// measured host had no TargetLogonId at all.</summary>
    private static readonly Dictionary<string, string> LogonSessionKeyField = new(StringComparer.Ordinal)
    {
        ["4624"] = "data_TargetLogonId",  // logon
        ["4634"] = "data_TargetLogonId",  // logoff
        ["4647"] = "data_TargetLogonId",  // user-initiated logoff
        ["4672"] = "data_SubjectLogonId", // special privileges assigned to the new logon
    };

    /// <summary>Collapse one logon session's lifecycle records into a single row (CLAUDE.md §2c).
    ///
    /// A single logon writes 4624 (logon), then 4672 (special privileges assigned) an instant later
    /// for any account with admin-equivalent rights, then 4634/4647 when the session ends. They are
    /// four steps of one act, and Windows itself ties them together with a Logon ID — the same shape
    /// as auditd's (timestamp, serial), and keyed on the OS's own identifier rather than a guess.
    /// Measured on the real Windows 11 host: 7,900 lifecycle records for 2,016 sessions, 3.9x.
    ///
    /// 4625 (failed logon) and 4648 (explicit-credential logon) are deliberately NOT merged. A failed
    /// logon opens no session, and a run-as inside an existing session is a separate act by the person
    /// at the keyboard — merging it into the session it was launched from would hide it.
    ///
    /// Nothing is discarded: the merged row keeps every field of every record it absorbed (the first
    /// non-null value per field wins, so 4624's rich identity fields survive 4634's sparse ones),
    /// lists the ids it merged, brackets the session in time, and carries record_count.</summary>
    private static IReadOnlyList<Fact> ConsolidateLogonSessions(
        string moduleId, CollectionContext context, List<Fact> facts)
    {
        var merged = new Dictionary<(string Sub, string LogonId), int>();
        var result = new List<Fact>(facts.Count);
        var absorbed = 0;

        foreach (var fact in facts)
        {
            var eventId = fact.Fields.GetValueOrDefault("event_id");
            if (eventId is null
                || !LogonSessionKeyField.TryGetValue(eventId, out var keyField)
                || fact.Fields.GetValueOrDefault(keyField) is not { Length: > 0 } logonId)
            {
                result.Add(fact);
                continue;
            }

            var key = (fact.SubArtifact, logonId);
            if (!merged.TryGetValue(key, out var index))
            {
                var seeded = new Dictionary<string, string?>(fact.Fields)
                {
                    ["logon_id"] = logonId,
                    ["session_events"] = eventId,
                    ["first_event_utc"] = fact.Fields.GetValueOrDefault("time_created_utc"),
                    ["last_event_utc"] = fact.Fields.GetValueOrDefault("time_created_utc"),
                    ["record_count"] = "1",
                };
                merged[key] = result.Count;
                result.Add(fact with { Fields = seeded });
                continue;
            }

            absorbed++;
            var into = new Dictionary<string, string?>(result[index].Fields);
            foreach (var (k, v) in fact.Fields)
            {
                // First non-null wins: 4624 carries the identity fields and 4634 carries almost none,
                // so a later sparse record must never blank what an earlier rich one established.
                if (!string.IsNullOrEmpty(v) && string.IsNullOrEmpty(into.GetValueOrDefault(k)))
                    into[k] = v;
            }
            var ids = (into.GetValueOrDefault("session_events") ?? string.Empty).Split(',');
            if (!ids.Contains(eventId))
                into["session_events"] = string.Join(",", ids.Append(eventId).OrderBy(x => x, StringComparer.Ordinal));
            var at = fact.Fields.GetValueOrDefault("time_created_utc");
            if (at is { Length: > 0 })
            {
                if (into.GetValueOrDefault("first_event_utc") is not { Length: > 0 } fe || string.CompareOrdinal(at, fe) < 0) into["first_event_utc"] = at;
                if (into.GetValueOrDefault("last_event_utc") is not { Length: > 0 } le || string.CompareOrdinal(at, le) > 0) into["last_event_utc"] = at;
            }
            into["record_count"] = (int.Parse(into["record_count"]!) + 1).ToString();
            result[index] = result[index] with { Fields = into };
        }

        if (absorbed > 0)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{absorbed + merged.Count:N0} sign-in log entries were combined into {merged.Count:N0} sessions (Logon Events). Session-lifecycle record(s) describe {merged.Count:N0} " +
                "logon session(s) and are reported as one row each. Windows writes 4624 (logon), then 4672 " +
                "(special privileges assigned) an instant later, then 4634/4647 at logoff — four steps of one " +
                "act, tied together by the OS's own Logon ID. The merged row keeps every field of every record " +
                "it absorbed, lists them in session_events, brackets the session with first/last_event_utc and " +
                "carries record_count. 4625 (failed logon) and 4648 (explicit-credential logon) are not merged: " +
                "a failed logon opens no session, and a run-as inside a session is a separate act.");

        return result;
    }

    /// <summary>
    /// Step 10 — repetition stacking for Logon Events, the
    /// same CLAUDE.md §2c rule as UsnJrnlCollector's folder bursts, keyed on repetition instead of a
    /// folder. Measured on the 2026-09-05 Windows 11 host: 3,314 rows describing 517 distinct shapes,
    /// and 2,146 of those rows were TWO shapes repeated ~1,073 times each — the same sshd account
    /// logging in from the same process, over and over. An examiner reading that table is scrolling
    /// past a thousand copies of one sentence.
    ///
    /// The key is what makes two rows the same act repeated: the event(s), WHO (account name and SID),
    /// the logon TYPE, the process that asked, and where from (workstation and IP). Change any one of
    /// those and it is a different act and a different row — never stacked across accounts, never
    /// across logon types, never across source addresses.
    ///
    /// NEVER STACKED: a FAILED logon (4625, or any record Windows marked Audit Failure). Ten failures
    /// then a success IS the brute-force signature, and stacking it would erase exactly the cadence
    /// that proves it. Every absorbed timestamp is kept in occurrence_times_utc for the same reason —
    /// the count answers "how often", the list answers "when", and the second question is the one that
    /// separates a nightly scheduled job from someone working at 03:00.
    /// </summary>
    internal static IReadOnlyList<Fact> StackRepeatedLogons(
        string moduleId, FootprintLog footprint, IReadOnlyList<Fact> facts)
    {
        var stacks = new Dictionary<string, int>(StringComparer.Ordinal);
        var times = new Dictionary<int, List<string>>();
        var result = new List<Fact>(facts.Count);
        var absorbed = 0;

        foreach (var fact in facts)
        {
            if (RepetitionKey(fact) is not { } key)
            {
                result.Add(fact);
                continue;
            }

            var at = fact.Fields.GetValueOrDefault("time_created_utc");
            if (!stacks.TryGetValue(key, out var index))
            {
                stacks[key] = result.Count;
                times[result.Count] = at is { Length: > 0 } ? new List<string> { at } : new List<string>();
                result.Add(fact with
                {
                    Fields = new Dictionary<string, string?>(fact.Fields)
                    {
                        ["occurrence_count"] = "1",
                        ["first_event_utc"] = fact.Fields.GetValueOrDefault("first_event_utc") ?? at,
                        ["last_event_utc"] = fact.Fields.GetValueOrDefault("last_event_utc") ?? at,
                    },
                });
                continue;
            }

            absorbed++;
            var into = new Dictionary<string, string?>(result[index].Fields);
            // First non-null wins, exactly as in ConsolidateLogonSessions: a later sparse record must
            // never blank a field an earlier richer one established.
            foreach (var (k, v) in fact.Fields)
                if (!string.IsNullOrEmpty(v) && string.IsNullOrEmpty(into.GetValueOrDefault(k)))
                    into[k] = v;

            into["occurrence_count"] = (int.Parse(into["occurrence_count"]!) + 1).ToString();
            // record_count stays truthful across both merges: it counts EVTX records, not rows.
            if (into.GetValueOrDefault("record_count") is { Length: > 0 } rc
                && fact.Fields.GetValueOrDefault("record_count") is { Length: > 0 } add)
                into["record_count"] = (int.Parse(rc) + int.Parse(add)).ToString();

            var first = fact.Fields.GetValueOrDefault("first_event_utc") ?? at;
            var last = fact.Fields.GetValueOrDefault("last_event_utc") ?? at;
            if (first is { Length: > 0 } && (into.GetValueOrDefault("first_event_utc") is not { Length: > 0 } f0 || string.CompareOrdinal(first, f0) < 0))
                into["first_event_utc"] = first;
            if (last is { Length: > 0 } && (into.GetValueOrDefault("last_event_utc") is not { Length: > 0 } l0 || string.CompareOrdinal(last, l0) > 0))
                into["last_event_utc"] = last;
            if (at is { Length: > 0 })
                times[index].Add(at);

            result[index] = result[index] with { Fields = into };
        }

        foreach (var (index, stampList) in times)
        {
            var fields = new Dictionary<string, string?>(result[index].Fields);
            if (fields.GetValueOrDefault("occurrence_count") == "1")
            {
                // A shape that happened once is not a stack. Drop the bookkeeping so the column does
                // not appear on rows it says nothing about.
                fields.Remove("occurrence_count");
                result[index] = result[index] with { Fields = fields };
                continue;
            }
            stampList.Sort(StringComparer.Ordinal);
            fields["occurrence_times_utc"] = string.Join(", ", stampList);
            result[index] = result[index] with { Fields = fields };
        }

        if (absorbed > 0)
            footprint.Record(FootprintKind.Other, moduleId,
                $"{absorbed:N0} repeated sign-in entries were merged into earlier ones (Logon Events). Row(s) repeated a shape another row already carries and were " +
                $"stacked into it — {facts.Count:N0} row(s) became {result.Count:N0}. Two rows are the same " +
                "shape only when the event(s), the target account name and SID, the logon type, the source " +
                "process and the workstation/IP are all identical; change any one and it stays its own row. " +
                "The stacked row carries occurrence_count, brackets the repetitions with first/last_event_utc, " +
                "and lists every absorbed timestamp in occurrence_times_utc, so the cadence survives in full. " +
                "A failed logon (4625, or any record Windows marked Audit Failure) is never stacked: ten " +
                "failures followed by a success is the brute-force signature, and stacking would erase it.");

        return result;
    }

    /// <summary>The repetition key for one Logon Events row, or null when the row must never be
    /// stacked — anything that is not a logon row, and every failed logon. Newline-joined because no
    /// account name, SID, process path, workstation or IP can contain one, so two different shapes
    /// can never collide on a key.</summary>
    private static string? RepetitionKey(Fact fact)
    {
        if (!string.Equals(fact.SubArtifact, "Logon Events", StringComparison.Ordinal))
            return null;

        var ids = fact.Fields.GetValueOrDefault("session_events") ?? fact.Fields.GetValueOrDefault("event_id");
        if (ids is null || ids.Split(',').Contains("4625"))
            return null;
        if (string.Equals(fact.Fields.GetValueOrDefault("audit_result"), "Audit Failure", StringComparison.Ordinal))
            return null;

        return string.Join("\n", ids,
            fact.Fields.GetValueOrDefault("data_TargetUserName"),
            fact.Fields.GetValueOrDefault("data_TargetUserSid"),
            fact.Fields.GetValueOrDefault("logon_type"),
            fact.Fields.GetValueOrDefault("data_ProcessName"),
            fact.Fields.GetValueOrDefault("data_WorkstationName"),
            fact.Fields.GetValueOrDefault("data_IpAddress"));
    }

    /// <summary>
    /// Step 11 — reassemble PowerShell script blocks. This
    /// is an EVIDENCE fix that happens to reduce volume, not a noise rule.
    ///
    /// Windows splits ONE script across up to 50 4104 records, and says so itself in the record:
    /// ScriptBlockId names the script, MessageNumber the fragment's position and MessageTotal how many
    /// there are. Measured on the 2026-09-05 host: 836 fragments carrying 101 distinct scripts, one of
    /// them split 27 ways. The report showed 836 rows of truncated PowerShell nobody could read.
    ///
    /// Merged in MessageNumber order into one script_text. A script whose fragments are INCOMPLETE —
    /// the log wrapped and took some away — is still emitted, with fragments_missing naming exactly
    /// which numbers are absent, because a partial script is evidence and silently presenting it as
    /// whole would not be.
    /// </summary>
    internal static IReadOnlyList<Fact> ConsolidateScriptBlocks(
        string moduleId, FootprintLog footprint, IReadOnlyList<Fact> facts)
    {
        var blocks = new Dictionary<(string Sub, string Id), int>();
        var fragments = new Dictionary<int, List<(int Number, string Text)>>();
        var result = new List<Fact>(facts.Count);
        var absorbed = 0;

        foreach (var fact in facts)
        {
            if (fact.Fields.GetValueOrDefault("event_id") != "4104"
                || fact.Fields.GetValueOrDefault("data_ScriptBlockId") is not { Length: > 0 } id)
            {
                result.Add(fact);
                continue;
            }

            var number = int.TryParse(fact.Fields.GetValueOrDefault("data_MessageNumber"), out var n) ? n : 1;
            var text = fact.Fields.GetValueOrDefault("data_ScriptBlockText") ?? string.Empty;
            var key = (fact.SubArtifact, id);

            if (!blocks.TryGetValue(key, out var index))
            {
                blocks[key] = result.Count;
                fragments[result.Count] = new List<(int, string)> { (number, text) };
                result.Add(fact with
                {
                    Fields = new Dictionary<string, string?>(fact.Fields)
                    {
                        ["first_event_utc"] = fact.Fields.GetValueOrDefault("time_created_utc"),
                        ["last_event_utc"] = fact.Fields.GetValueOrDefault("time_created_utc"),
                        ["record_count"] = "1",
                    },
                });
                continue;
            }

            absorbed++;
            var into = new Dictionary<string, string?>(result[index].Fields);
            foreach (var (k, v) in fact.Fields)
                if (!string.IsNullOrEmpty(v) && string.IsNullOrEmpty(into.GetValueOrDefault(k)))
                    into[k] = v;
            var at = fact.Fields.GetValueOrDefault("time_created_utc");
            if (at is { Length: > 0 })
            {
                if (into.GetValueOrDefault("first_event_utc") is not { Length: > 0 } fe || string.CompareOrdinal(at, fe) < 0) into["first_event_utc"] = at;
                if (into.GetValueOrDefault("last_event_utc") is not { Length: > 0 } le || string.CompareOrdinal(at, le) > 0) into["last_event_utc"] = at;
            }
            into["record_count"] = (int.Parse(into["record_count"]!) + 1).ToString();
            fragments[index].Add((number, text));
            result[index] = result[index] with { Fields = into };
        }

        foreach (var (index, parts) in fragments)
        {
            parts.Sort((a, b) => a.Number.CompareTo(b.Number));
            var fields = new Dictionary<string, string?>(result[index].Fields);
            fields["script_text"] = string.Concat(parts.Select(x => x.Text));
            fields["fragment_count"] = parts.Count.ToString();
            // The fragment's own position is meaningless on a merged row and actively misleading
            // ("1 of 27" beside the whole script), so it goes; the id stays as the join key.
            fields.Remove("data_MessageNumber");
            fields.Remove("data_ScriptBlockText");

            if (int.TryParse(fields.GetValueOrDefault("data_MessageTotal"), out var total) && total > parts.Count)
            {
                var present = parts.Select(x => x.Number).ToHashSet();
                fields["fragments_missing"] = string.Join(", ",
                    Enumerable.Range(1, total).Where(i => !present.Contains(i)));
            }
            result[index] = result[index] with { Fields = fields };
        }

        if (absorbed > 0)
            footprint.Record(FootprintKind.Other, moduleId,
                $"{absorbed + fragments.Count:N0} PowerShell script log entries were combined into {fragments.Count:N0} scripts (Process Execution). PowerShell '4104' script-block record(s) " +
                $"are {fragments.Count:N0} script(s) and are reported as one row each. Windows splits a single " +
                "script across up to 50 records and names the split itself — ScriptBlockId identifies the " +
                "script, MessageNumber the fragment's place in it, MessageTotal how many there are — so the " +
                "fragments are reassembled in MessageNumber order into one readable script_text, keyed on the " +
                "OS's own identifier rather than a guess. The merged row carries fragment_count and " +
                "record_count, brackets the script with first/last_event_utc, and keeps every other field of " +
                "every record it absorbed. Where the log had already wrapped and fragments are gone, the row " +
                "is still reported and fragments_missing names exactly which numbers are absent — a partial " +
                "script is evidence, and presenting it as whole would not be.");

        return result;
    }

    internal static Fact ToFact(string moduleId, string subArtifact, string channelFromPath, EvtxParser.EventRecord r)
    {
        var fields = new Dictionary<string, string?>
        {
            ["record_id"] = r.RecordId.ToString(),
            ["time_created_utc"] = r.TimeCreatedUtc?.ToString("O"),
            ["event_id"] = r.EventId.ToString(),
            // Dropped, Rule 4C: event_id_qualifiers (filled on 6% of records on the real Windows 11
            // host and its only value there was "0"), provider_guid (one guid per provider name, so
            // it restates the column beside it), and thread_id (an internal handle ID, which 4C names).
            ["provider"] = r.Provider,
            ["channel"] = r.Channel ?? channelFromPath,
            ["computer"] = r.Computer,
            ["user_sid"] = r.UserSid,
            ["process_id"] = r.ProcessId?.ToString(),
            // §4A: decoded, not dumped. The wire value is a number 0-5 whose meaning is fixed by
            // Windows, so a reader should not have to know that "4" means Information.
            ["level"] = DecodeLevel(r.Level),
            ["task"] = r.Task?.ToString(),
            ["keywords"] = r.KeywordsHex,
            // §4B: the one forensically decisive bit inside that hex mask. Whether an audited action
            // SUCCEEDED or FAILED is the difference between a logon and a break-in attempt, and it was
            // previously legible only to a reader who knew 0x8020…/0x8010… by sight.
            ["audit_result"] = DecodeAuditResult(r.KeywordsHex),
            ["raw_xml"] = r.RawXml,
        };
        foreach (var (k, v) in r.EventData)
            fields[$"data_{k}"] = v;

        // §4A: the two fields that answer "did a PERSON log on here?" ship as a bare number and a raw
        // SID. Both are fixed, documented Windows values, so decode them rather than making the reader
        // know that 5 means a service and S-1-5-96-0-1 is the font driver host. The decoded account
        // kind is also what NoiseClassifier hides OS-created principals on.
        if (fields.GetValueOrDefault("data_LogonType") is { Length: > 0 } logonType)
            fields["logon_type"] = DecodeLogonType(logonType);
        if (Common.WindowsPrincipals.Describe(
                fields.GetValueOrDefault("data_TargetUserSid"),
                fields.GetValueOrDefault("data_TargetUserName")) is { } accountKind)
            fields["account_type"] = accountKind;

        // D-RDP / §1b: LSM's <User> is the ACTOR who logged on; user_sid above is the WRITER (LSM
        // always runs as SYSTEM, S-1-5-18) and names nobody who was ever at the keyboard.
        if (subArtifact == SubInstalls)
            AddInstallFields(fields, r);

        if ((subArtifact is "RDP Sessions" or "Interactive Sessions")
            && fields.GetValueOrDefault("data_User") is { Length: > 0 } lsmUser)
            fields["user_account"] = lsmUser;

        return new Fact(moduleId, subArtifact, FactClassification.SystemContextMetric, fields);
    }

    /// <summary>Windows' fixed logon types, decoded with the raw number kept alongside (§4A). Type 3
    /// and 10 carry the note an examiner needs: they are the remote ones, and 3 is what lateral
    /// movement looks like. An unknown value is reported verbatim rather than guessed at.</summary>
    private static string DecodeLogonType(string raw) => raw switch
    {
        "0" => "0 - System (the OS itself, at boot)",
        "2" => "2 - Interactive (a person at this machine's keyboard)",
        "3" => "3 - Network (remote access to a share or service; also the lateral-movement type)",
        "4" => "4 - Batch (a scheduled task)",
        "5" => "5 - Service (a service starting under its own account)",
        "7" => "7 - Unlock (a person unlocking the screen)",
        "8" => "8 - Network with cleartext credentials",
        "9" => "9 - New credentials (runas /netonly)",
        "10" => "10 - Remote interactive (RDP)",
        "11" => "11 - Cached interactive (a person, authenticated from cached credentials)",
        "12" => "12 - Cached remote interactive (RDP, cached credentials)",
        "13" => "13 - Cached unlock",
        _ => raw,
    };

    /// <summary>The Windows event level, by its documented fixed meaning. Unknown values are reported
    /// verbatim rather than guessed at or blanked.</summary>
    private static string? DecodeLevel(long? level) => level switch
    {
        null => null,
        0 => "Log Always",
        1 => "Critical",
        2 => "Error",
        3 => "Warning",
        4 => "Information",
        5 => "Verbose",
        _ => level.Value.ToString(),
    };

    /// <summary>Audit success/failure out of the Keywords mask. Only the two audit bits are decoded —
    /// every other bit in that mask is provider-defined and has no general meaning, so guessing at one
    /// would be exactly the fail-open this parser avoids elsewhere. Null when neither bit is set (a
    /// non-audit channel), which is an honest absence rather than a claim of success.</summary>
    private static string? DecodeAuditResult(string? keywordsHex)
    {
        if (string.IsNullOrEmpty(keywordsHex)
            || !ulong.TryParse(keywordsHex.AsSpan(keywordsHex.StartsWith("0x", StringComparison.OrdinalIgnoreCase) ? 2 : 0),
                               System.Globalization.NumberStyles.HexNumber, null, out var keywords))
            return null;

        const ulong AuditSuccess = 0x0020_0000_0000_0000;
        const ulong AuditFailure = 0x0010_0000_0000_0000;
        return (keywords & AuditSuccess) != 0
            ? ((keywords & AuditFailure) != 0 ? "Audit Success, Audit Failure" : "Audit Success")
            : (keywords & AuditFailure) != 0 ? "Audit Failure" : null;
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
                // Partition/Diagnostic 1006 and DriverFrameworks 2003-2102 never lived in System; the USB collector owns those channels.
                if (eventId == 20001) return "Device Events";
                if (eventId == 104) return "Log Tampering";
                return null;
            case "Microsoft-Windows-PowerShell/Operational":
            case "Windows PowerShell":
                if (eventId is 4104 or 4103) return "Process Execution";
                return null;
            case "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational":
                if (eventId == 1149) return "RDP Sessions";
                return null;
            case LsmChannel:
                if (eventId is 21 or 22 or 23 or 24 or 25) return "RDP Sessions";
                return null;
            case "Microsoft-Windows-TaskScheduler/Operational":
                if (eventId is 106 or 140 or 141 or 200 or 201) return "Task Events";
                return null;
            default:
                return null;
        }
    }

    internal const string SubInstalls = "Application Installs and Removals";

    // Application-channel ids are reused by unrelated providers, so MsiInstaller is matched by provider too.
    internal static string? BucketOf(string channel, EvtxParser.EventRecord r) =>
        channel == "Application"
            ? r.EventId is 1033 or 1034 && string.Equals(r.Provider, "MsiInstaller", StringComparison.OrdinalIgnoreCase) ? SubInstalls : null
            : Bucket(channel, r.EventId);

    /// <summary>MsiInstaller 1033 (installed) and 1034 (removed): name, version, language, status, manufacturer, as one string array or as separate Data items.</summary>
    private static void AddInstallFields(Dictionary<string, string?> fields, EvtxParser.EventRecord r)
    {
        var data = r.EventData.Where(kv => kv.Key == "Data" || kv.Key.StartsWith("Data_", StringComparison.Ordinal)).Select(kv => kv.Value ?? "").ToList();
        if (data.Count > 0 && data[0].Contains('\0')) data = data[0].Split('\0').ToList();
        string? At(int i) => i < data.Count && data[i].Trim() is { Length: > 0 } v && v != "(NULL)" ? v : null;
        foreach (var key in fields.Keys.Where(k => k.StartsWith("data_Data", StringComparison.Ordinal)).ToList())
            fields.Remove(key);   // replaced by the named fields below
        fields["application"] = At(0);
        fields["action"] = r.EventId == 1034 ? "Removed" : "Installed";
        fields["version"] = At(1);
        fields["publisher"] = At(4);
        fields["result"] = At(3) switch { "0" => "Successful", null => null, var code => $"Failed (code {code})" };
    }

    /// <summary>D-RDP: true only when the LSM record's own <c>Address</c> names something other than
    /// the local console — never guessed from the channel, never from the writer SID (§1b).</summary>
    internal static bool IsRemoteLsmAddress(string? address) =>
        !string.IsNullOrWhiteSpace(address) && !string.Equals(address, "LOCAL", StringComparison.OrdinalIgnoreCase);
}
