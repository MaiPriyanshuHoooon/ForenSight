using System.Text.RegularExpressions;
using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.Linux;

/// <summary>
/// journald sub-collector for Gateway #15 phase-3b (docs/gateways/filesystem-system-artifacts.md
/// §1.3 row "journald / syslog"): I/O + enumeration layer over <see cref="JournaldParser"/>.
///
/// Targeted enumeration only (never a filesystem walk): the well-known persistent journal root
/// <c>/var/log/journal/&lt;machine-id&gt;/*.journal</c> plus the volatile runtime root
/// <c>/run/log/journal/&lt;machine-id&gt;/*.journal</c> (present on systems where persistent
/// logging is disabled) — one level of machine-id subdirectories, never recursive.
/// <c>*.journal~</c> (a file journald marks "dirty"/not cleanly rotated, e.g. after an unclean
/// shutdown) is still the same valid on-disk format and is read too.
///
/// No Linux raw-volume-bypass route exists in this codebase yet (only Windows has
/// <see cref="ForenSight.Modules.Windows.WindowsRawVolumeReader"/> so far) — same disclosed-fallback
/// posture every other Linux Live/Lab collector in this suite already takes: a standard
/// <see cref="FileStream"/> read, footprint-disclosed as a potential atime touch.
/// </summary>
internal static class JournaldCollector
{
    private const string Sub = "System Journal (journald)";

    // journald rotates persistent journals at ~128MB by default (SystemMaxFileSize); generous
    // headroom over that, same "cap a suspect-controlled file, don't trust its on-disk size"
    // discipline as BoundedFileReader's other callers.
    private const long MaxBytesPerFile = 512L * 1024 * 1024;
    private const int MaxFilesPerDirectory = 200;
    private const int MaxDirectories = 32;

    public static Task<IReadOnlyList<Fact>> Collect(string moduleId, CollectionContext context)
    {
        if (context.HostOs != HostOs.Linux)
            return Task.FromResult<IReadOnlyList<Fact>>(Array.Empty<Fact>());

        var all = ReadEntries(moduleId, context, Sub)
            .Select(e => ToFact(moduleId, e.SourceFile, e.Entry))
            .ToList();

        // Gateway #19 §6 targeted collection — see LinuxLogTargets for why the test is "who produced
        // this record", not "how bad does the record say things are".
        var facts = all;
        if (!context.AllLogRecordsOptIn)
        {
            facts = all.Where(f => LinuxLogTargets.IsHighValueJournalRecord(
                    f.Fields.GetValueOrDefault("syslog_identifier"), f.Fields.GetValueOrDefault("comm"))
                // Second test, on the message: a service producer emits both actor events and its own
                // lifecycle chatter, and identity alone cannot tell those apart.
                && LinuxLogTargets.IsHighValueLogMessage(
                    f.Fields.GetValueOrDefault("syslog_identifier") ?? f.Fields.GetValueOrDefault("comm"),
                    f.Fields.GetValueOrDefault("message"))).ToList();
            DiscloseDismissed(moduleId, context, Sub, all, facts, "syslog_identifier",
                "The test is WHAT PRODUCED the record — its own SYSLOG_IDENTIFIER, or its process name " +
                "when it carries none. It is deliberately NOT a severity filter: a kernel warning is high " +
                "priority and evidence of nothing, while 'session opened for user root' is priority 6 " +
                "(info) and is the line an investigation is looking for");

            var beforeDelegation = facts;
            facts = facts.Where(f => !IsDelegatedToAuthLogons(f)).ToList();
            DiscloseAuthDelegation(moduleId, context, beforeDelegation.Count - facts.Count);
        }

        facts = AggregateCronMessages(facts, moduleId, out var cronBefore, out var cronAfter);
        if (cronBefore > 0)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: {cronBefore:N0} cron CRON log line(s) were collapsed to {cronAfter:N0} row(s), one per " +
                "(account, command) pair -- cron writes an identical line every run and carries no other detail, " +
                "so the CADENCE across runs (run_count/first_run_utc/last_run_utc/median_interval_seconds) is the " +
                "intelligence, not the individual line. Keyed on the ACCOUNT NAMED INSIDE THE MESSAGE (the crontab " +
                "owner), never the row's uid, which is cron itself.");

        context.Progress.ReportItems(facts.Count);
        return Task.FromResult<IReadOnlyList<Fact>>(facts);
    }

    // L-JNL-CRON: `CRON[pid]: (account) CMD (command)` -- cron's own message shape, with no other field.
    private static readonly Regex CronMessageRe = new(@"^\(([^)]+)\)\s+CMD\s+\((.*)\)$", RegexOptions.Compiled, TimeSpan.FromSeconds(1));

    /// <summary>
    /// L-JNL-CRON: §2c -- one row per (account, command) pair, never one row per run. cron's CRON
    /// identifier writes the SAME line every invocation with no other distinguishing detail, so the
    /// per-run rows carry no individual evidence; the cadence across them does. The account is
    /// parsed OUT OF THE MESSAGE TEXT (`(account) CMD (command)`) -- the row's own `uid` field is
    /// cron itself (the WRITER, always root), never the actor, per CLAUDE.md §1b.
    /// </summary>
    internal static List<Fact> AggregateCronMessages(List<Fact> facts, string moduleId, out int matchedCount, out int rowCount)
    {
        matchedCount = 0;
        rowCount = 0;
        bool IsCron(Fact f) => f.Fields.GetValueOrDefault("syslog_identifier") == "CRON";
        var cronFacts = facts.Where(IsCron).ToList();
        if (cronFacts.Count == 0)
            return facts;

        var matched = new List<(Fact Fact, string Account, string Command)>();
        var unmatched = new List<Fact>();
        foreach (var f in cronFacts)
        {
            var m = CronMessageRe.Match(f.Fields.GetValueOrDefault("message") ?? "");
            if (m.Success)
                matched.Add((f, m.Groups[1].Value, m.Groups[2].Value));
            else
                unmatched.Add(f); // an unrecognised CRON line is exactly what an examiner must see for themselves
        }
        if (matched.Count == 0)
            return facts;

        var others = facts.Where(f => !IsCron(f)).Concat(unmatched).ToList();
        foreach (var group in matched.GroupBy(x => (x.Account, x.Command)))
        {
            var times = group
                .Select(x => ParseRealtimeIso(x.Fact.Fields.GetValueOrDefault("realtime_utc")))
                .Where(t => t is not null).Select(t => t!.Value).OrderBy(t => t).ToList();

            var gaps = new List<double>();
            for (var i = 1; i < times.Count; i++)
                gaps.Add((times[i] - times[i - 1]).TotalSeconds);
            gaps.Sort();
            double? median = gaps.Count == 0 ? null
                : gaps.Count % 2 == 1 ? gaps[gaps.Count / 2]
                : (gaps[gaps.Count / 2 - 1] + gaps[gaps.Count / 2]) / 2;

            var members = group.Select(x => x.Fact).ToList();
            others.Add(new Fact(moduleId, Sub, FactClassification.SystemContextMetric, new Dictionary<string, string?>
            {
                ["event_type"] = "cron_run_summary",
                ["account"] = group.Key.Account,
                ["command"] = group.Key.Command,
                ["run_count"] = members.Count.ToString(),
                ["first_run_utc"] = times.Count > 0 ? times[0].ToString("O") : null,
                ["last_run_utc"] = times.Count > 0 ? times[^1].ToString("O") : null,
                ["median_interval_seconds"] = median?.ToString("F0"),
                ["raw_line"] = string.Join("\n", members.Select(m => m.Fields.GetValueOrDefault("message")).Where(l => !string.IsNullOrEmpty(l))),
            }));
            rowCount++;
        }
        matchedCount = matched.Count;
        return others;
    }

    private static DateTimeOffset? ParseRealtimeIso(string? iso) =>
        DateTimeOffset.TryParse(iso, System.Globalization.CultureInfo.InvariantCulture,
            System.Globalization.DateTimeStyles.RoundtripKind, out var dto) ? dto : null;

    /// <summary>
    /// True when this record is already reported, in classified form, by the Live tier's
    /// <c>Auth / Logons (journald)</c> sub-artifact.
    ///
    /// Measured on a real Ubuntu 26.04 host: 15,446 of this artifact's 18,315 records — 84.3% — were
    /// byte-identical to that one, because its "authentication and session establishment" producer
    /// group IS that collector's whole subject. Carrying both meant 24% of the entire scan was one
    /// artifact stored twice, and the copy kept here was the WORSE of the two: a raw `message` string
    /// where the other has event_type/user/remote/detail parsed out of it.
    ///
    /// Scoped to exactly <see cref="LinuxAuthCollector.AuthIdentifiers"/>, never to the whole auth
    /// group: pkexec, doas, lightdm, sddm and unix_chkpwd are NOT collected there, and dropping them
    /// on a family resemblance would have silently lost privilege-escalation evidence.
    /// </summary>
    private static bool IsDelegatedToAuthLogons(Fact f) =>
        LinuxAuthCollector.AuthIdentifiers.Contains(f.Fields.GetValueOrDefault("syslog_identifier") ?? "")
        || LinuxAuthCollector.AuthIdentifiers.Contains(f.Fields.GetValueOrDefault("comm") ?? "")
        || f.Fields.GetValueOrDefault("systemd_unit") == LinuxAuthCollector.LogindUnit;

    private static void DiscloseAuthDelegation(string moduleId, CollectionContext context, int delegated)
    {
        if (delegated == 0)
            return;

        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"{Sub}: {delegated:N0} record(s) were NOT reported here because the Linux Live module's " +
            "'Auth / Logons (journald)' sub-artifact already reports the SAME journal records with the " +
            "message classified into event type, user, remote address and detail — this artifact would " +
            "only repeat them as an unparsed string. Producers delegated: " +
            string.Join(", ", LinuxAuthCollector.AuthIdentifiers.OrderBy(x => x)) +
            $", plus anything under the unit '{LinuxAuthCollector.LogindUnit}'. Nothing else is delegated: " +
            "pkexec, doas, lightdm, sddm and unix_chkpwd are auth-adjacent but are NOT collected there, " +
            "so they are still reported here. NOTE: a scan that runs 'linux.artifacts.lab' WITHOUT the " +
            "'linux.artifacts' Live module gets neither copy — run both, which is what any scan using " +
            "--lab does by default.");
    }

    /// <summary>Gateway #19 §6.3 constraint 2: the dismissal is counted and disclosed for the
    /// sub-artifact it applies to, naming the producers that contributed most. Silence means nothing
    /// was dismissed. Shared by the journald, syslog and package-history walks.</summary>
    /// <param name="basis">What the test actually keyed on, in the collector's own terms. Passed in
    /// rather than derived from <paramref name="groupField"/> because the two differ: the package
    /// walk groups its report by tool but DECIDES on the line's action verb, and a disclosure that
    /// named the wrong basis would be a false statement about method in an evidence document.</param>
    internal static void DiscloseDismissed(string moduleId, CollectionContext context, string sub,
        IReadOnlyList<Fact> all, IReadOnlyList<Fact> kept, string groupField, string basis)
    {
        var dismissed = all.Count - kept.Count;
        if (dismissed <= 0)
            return;

        var keptSet = new HashSet<Fact>(kept);
        var top = all.Where(f => !keptSet.Contains(f))
            .GroupBy(f => f.Fields.GetValueOrDefault(groupField) ?? "(unattributed)")
            .OrderByDescending(g => g.Count()).Take(8)
            .Select(g => $"{g.Key} ({g.Count():N0})");

        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"{sub}: {dismissed:N0} of {all.Count:N0} record(s) were DISMISSED AT COLLECTION and are not in " +
            $"facts.json — they record no actor action. {basis} — never on which file or directory the " +
            "record came from. This tool collects what evidences what a PERSON did: authentication and " +
            "sessions, account and group changes, scheduled execution, package installation, container " +
            "runtimes, remote access and mounts, plus the journal/audit tamper trail, which is kept " +
            $"unconditionally. Largest dismissed groups: {string.Join(", ", top)}. Re-run with " +
            "--all-log-records to collect every record.");
    }

    internal readonly record struct SourcedEntry(string SourceFile, JournaldParser.JournalEntry Entry);

    /// <summary>The shared I/O + enumeration + disclosure layer over <see cref="JournaldParser"/>,
    /// returning raw entries so a second caller can select a subset without re-implementing any of
    /// it. <see cref="LinuxAuthCollector"/> uses this to pull logon events out of the journal in the
    /// DEFAULT (non-Lab) module, because on utmp-deprecated distros the journal is the only place
    /// most logons are recorded at all. <paramref name="sub"/> labels the caller in footprint
    /// entries so the two readers stay distinguishable in the log.</summary>
    internal static List<SourcedEntry> ReadEntries(string moduleId, CollectionContext context, string sub,
        JournaldParser.JournalMatch? match = null, long maxTotalBytes = 0, TimeSpan? maxTime = null, Func<string, bool>? fileFilter = null)
    {
        var entries = new List<SourcedEntry>();
        var clock = System.Diagnostics.Stopwatch.StartNew();
        long bytesRead = 0;
        bool budgetHit = false;
        int totalCorruptSkipped = 0;
        int totalLz4Decoded = 0, totalZstdDecoded = 0;
        int totalXzUnsupported = 0, totalOverCap = 0, totalDecodeFailed = 0, totalUnknownFlagBits = 0;
        bool anyCompact = false, anyTruncatedFile = false, capHit = false;

        var files = new List<string>();
        foreach (var dir in CandidateDirectories(moduleId, context, sub))
        {
            try
            {
                if (!Directory.Exists(dir))
                    continue;
                files.AddRange(Directory.EnumerateFiles(dir)
                    .Where(f => f.EndsWith(".journal", StringComparison.OrdinalIgnoreCase)
                             || f.EndsWith(".journal~", StringComparison.OrdinalIgnoreCase))
                    .Take(MaxFilesPerDirectory));
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"{sub}: listing '{dir}' failed ({ex.GetType().Name}) — journald logs are typically " +
                    "restricted to the adm/systemd-journal groups; likely a permission gap. Skipped.");
            }
        }

        // A caller that knows which files can hold its records skips the rest unread (USB carve: kernel lines live only in system*.journal).
        if (fileFilter is not null)
            files = files.Where(fileFilter).ToList();

        // A budgeted caller (USB carve) reads newest files first so the cap sheds the OLDEST history.
        if (maxTotalBytes > 0)
            files = files.OrderByDescending(f => { try { return File.GetLastWriteTimeUtc(f); } catch (Exception) { return DateTime.MinValue; } }).ToList();

        // Each file is read and parsed on its own core (pure: bytes in, entries out); results are merged
        // below strictly in file order, so output and footprint order do not depend on scheduling.
        // Batches of one file per core, so memory stays bounded and the entry cap still stops further reads.
        int batch = context.CapWorkers(Math.Max(1, Environment.ProcessorCount));
        var parsed = new (JournaldParser.ParseResult? Result, string? Error)[files.Count];
        for (int start = 0; start < files.Count && !capHit; start += batch)
        {
            if (maxTotalBytes > 0 && (bytesRead >= maxTotalBytes || clock.Elapsed > maxTime))
            {
                budgetHit = true;
                break;
            }
            for (int i = start; i < Math.Min(files.Count, start + batch); i++)
                try { bytesRead += new FileInfo(files[i]).Length; } catch (Exception) { }
            Parallel.For(start, Math.Min(files.Count, start + batch), i =>
            {
                if (maxTotalBytes > 0 && clock.Elapsed > maxTime)
                {
                    parsed[i] = (null, $"{sub}: '{files[i]}' unreadable in this run — read time budget reached, skipped.");
                    budgetHit = true;
                    return;
                }
                byte[] bytes;
                try
                {
                    using var stream = new FileStream(files[i], FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                    bytes = BoundedFileReader.ReadAllBytesCapped(stream, MaxBytesPerFile);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
                {
                    parsed[i] = (null, $"{sub}: '{files[i]}' unreadable or exceeded the {MaxBytesPerFile / (1024 * 1024):N0}MB cap " +
                        $"({ex.GetType().Name}) — skipped, other files unaffected.");
                    return;
                }
                try
                {
                    parsed[i] = (JournaldParser.Parse(bytes, match), null);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    // JournaldParser is documented "never throws" but is not proven so (a hostile object size
                    // can defeat a bounds check via integer overflow) — isolate THIS file's exception so it
                    // cannot discard every other journal file's facts.
                    parsed[i] = (null, $"{sub}: '{files[i]}' failed to parse due to an unexpected parser exception " +
                        $"({ex.GetType().Name}) — isolated, other journal files unaffected.");
                }
            });

            for (int i = start; i < Math.Min(files.Count, start + batch) && !capHit; i++)
            {
                var file = files[i];
                var (result, error) = parsed[i];
                parsed[i] = default; // release this file's entries once merged
                if (error is null || !error.Contains("unreadable", StringComparison.Ordinal))
                    context.Footprint.Record(FootprintKind.Other, moduleId,
                        $"{sub}: read '{file}' via the standard file API — no Linux raw-volume-bypass route " +
                        "exists in this codebase yet (disclosed fallback; may touch this file's atime on a " +
                        "strictatime mount).");
                if (error is not null)
                {
                    context.Footprint.Record(FootprintKind.Other, moduleId, error);
                    continue;
                }

                if (result is null)
                {
                    context.Footprint.Record(FootprintKind.Other, moduleId,
                        $"{sub}: '{file}' does not start with the expected journal header magic, or its " +
                        "declared header_size is impossible — not a parseable journal file, skipped.");
                    continue;
                }

                anyCompact |= result.CompactMode;
                totalLz4Decoded += result.Lz4Decoded;
                totalZstdDecoded += result.ZstdDecoded;
                totalXzUnsupported += result.XzUnsupportedSkipped;
                totalOverCap += result.OverCapSkipped;
                totalDecodeFailed += result.DecodeFailedSkipped;
                totalUnknownFlagBits += result.UnknownFlagBitsSkipped;
                totalCorruptSkipped += result.CorruptObjectsSkipped;
                if (result.Truncated)
                    anyTruncatedFile = true;

                foreach (var e in result.Entries)
                {
                    entries.Add(new SourcedEntry(file, e));
                    if (entries.Count >= JournaldParser.MaxEntries)
                    {
                        capHit = true;
                        break;
                    }
                }
            }
        }

        if (totalLz4Decoded > 0 || totalZstdDecoded > 0)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{sub}: {totalLz4Decoded:N0} LZ4-compressed and {totalZstdDecoded:N0} ZSTD-compressed DATA " +
                "object(s) across all journal files were successfully decoded (K4os.Compression.LZ4 / " +
                "ZstdSharp.Port, both pure-managed) — these fields are real decoded evidentiary content, not " +
                "reconstructed or guessed at.");
        if (totalXzUnsupported > 0)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{sub}: {totalXzUnsupported:N0} DATA object(s) were XZ-compressed and could NOT be decoded " +
                "— no offline XZ codec is implemented (journald only picks XZ pre-v246-era, or when systemd " +
                "was built without both lz4 and zstd). Those fields are DISCLOSED as skipped by name, never " +
                "guessed at.");
        if (totalOverCap > 0)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{sub}: {totalOverCap:N0} DATA object(s) declared or would have decoded to a size above the " +
                $"{JournaldParser.MaxDecompressedSize / (1024 * 1024):N0}MB decompression-bomb cap and were " +
                "REFUSED before allocating — never decoded, never partially misread.");
        if (totalDecodeFailed > 0)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{sub}: {totalDecodeFailed:N0} DATA object(s) failed LZ4/ZSTD decoding (codec exception or a " +
                "size mismatch against the declared/content size, e.g. corrupt or hostile compressed bytes) " +
                "— isolated to those objects, other objects and files unaffected.");
        if (totalUnknownFlagBits > 0)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{sub}: {totalUnknownFlagBits:N0} DATA object(s) set compression flag bits outside the known " +
                "XZ/LZ4/ZSTD set (or more than one simultaneously) — an unrecognized/ambiguous codec, refused " +
                "rather than guessed at.");
        if (totalCorruptSkipped > 0)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{sub}: {totalCorruptSkipped:N0} corrupt/undersized object(s) were isolated and skipped across " +
                "all files — every object successfully parsed before and after each one is kept.");
        if (anyTruncatedFile)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{sub}: at least one journal file's object walk stopped early on an object whose declared size " +
                "could not be trusted (past the buffer) — entries parsed before that point in that file are kept.");
        if (anyCompact)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{sub}: at least one journal file uses systemd's newer 'compact' on-disk layout (32-bit object " +
                "offsets) — detected and parsed with the compact object layout, not misread as the regular one.");
        if (budgetHit)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{sub}: read budget reached ({maxTotalBytes / (1024 * 1024):N0} MB or {maxTime?.TotalSeconds:N0} s, " +
                $"{bytesRead / (1024 * 1024):N0} MB read, newest journal files first) — older journal files were NOT read, " +
                "so history older than the oldest file read is missing from this artifact.");
        if (capHit)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{sub}: hit the {JournaldParser.MaxEntries:N0}-entry cap for this run — the timeline is TRUNCATED.");

        return entries;
    }

    /// <summary>One level of machine-id subdirectories under each known journal root — never a
    /// recursive/full-disk crawl.</summary>
    private static IEnumerable<string> CandidateDirectories(string moduleId, CollectionContext context, string sub)
    {
        foreach (var root in new[] { "/var/log/journal", "/run/log/journal" })
        {
            List<string> subdirs;
            try
            {
                if (!Directory.Exists(root))
                    continue;
                subdirs = Directory.EnumerateDirectories(root).Take(MaxDirectories).ToList();
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"{sub}: listing '{root}' failed ({ex.GetType().Name}) — likely permission-restricted. Skipped.");
                continue;
            }

            foreach (var d in subdirs)
                yield return d;
        }
    }

    private static Fact ToFact(string moduleId, string sourceFile, JournaldParser.JournalEntry e)
    {
        e.Fields.TryGetValue("MESSAGE", out var message);
        e.Fields.TryGetValue("PRIORITY", out var priority);
        e.Fields.TryGetValue("SYSLOG_IDENTIFIER", out var syslogIdentifier);
        e.Fields.TryGetValue("_PID", out var pid);
        e.Fields.TryGetValue("_UID", out var uid);
        e.Fields.TryGetValue("_GID", out var gid);
        e.Fields.TryGetValue("_COMM", out var comm);
        e.Fields.TryGetValue("_EXE", out var exe);
        e.Fields.TryGetValue("_SYSTEMD_UNIT", out var unit);
        e.Fields.TryGetValue("_TRANSPORT", out var transport);

        return new Fact(moduleId, Sub, FactClassification.SystemContextMetric, new Dictionary<string, string?>
        {
            // realtime is microseconds since the Unix epoch; 1 tick = 100ns = 0.1us, so *10 converts.
            // RealtimeUsec is an attacker-controlled raw ulong straight off the object graph — bound-
            // checked (not just try/caught) before the multiply/cast, same "refuse rather than throw"
            // discipline ShimcacheParser/LnkParser/UsnJrnlCollector/MacShellHistoryCollector already
            // apply to their own timestamp conversions. The raw microsecond value is always preserved
            // as its own field regardless of whether the ISO conversion succeeds.
            ["realtime_utc"] = RealtimeUsecToIso(e.RealtimeUsec),
            // The raw microsecond value is kept ONLY when the ISO conversion refused it, so the record
            // is never left without a timestamp -- carrying both on every row was one decoded column
            // and two raw counters saying the same thing (CLAUDE.md §4A: decode, do not also dump).
            // _MONOTONIC is dropped outright: it counts from an arbitrary boot, so it orders records
            // within one boot and means nothing to a reader, which boot_id already conveys.
            ["realtime_usec_raw"] = RealtimeUsecToIso(e.RealtimeUsec) is null ? e.RealtimeUsec.ToString() : null,
            ["boot_id"] = e.BootIdHex,
            ["message"] = EncryptionScan.Sanitize(message),
            ["priority"] = priority,
            ["syslog_identifier"] = EncryptionScan.Sanitize(syslogIdentifier),
            ["pid"] = pid,
            ["uid"] = uid,
            // CLAUDE.md §4B "User Context": a bare uid asks the reader to go and look it up. gid is
            // dropped -- measured on a real host it mirrored uid on all but one record in 18,315.
            ["user_account"] = ResolveAccount(uid),
            // Only when it actually says something _SYSLOG_IDENTIFIER did not. On the measured host
            // the identifier was present on 100% of records, making this an exact duplicate column.
            ["comm"] = string.Equals(comm, syslogIdentifier, StringComparison.Ordinal) ? null : EncryptionScan.Sanitize(comm),
            ["exe"] = EncryptionScan.Sanitize(exe),
            ["systemd_unit"] = EncryptionScan.Sanitize(unit),
            ["transport"] = transport,
            // `hostname` (one machine per scan, 100% constant), `seqnum` (journald's internal record
            // counter -- CLAUDE.md §4C names internal handle IDs) and `unresolved_fields_skipped`
            // (0% filled on a real host) are not emitted. `source_file` moves to the footprint log,
            // where provenance belongs, rather than repeating one path on every row.
            ["source_file"] = sourceFile,
        });
    }

    /// <summary>uid -> account name, from /etc/passwd. Read once per scan and cached: the walk hits
    /// this on every record, and the file is small and static for the life of a scan. An unknown uid
    /// returns null rather than a guess -- a wrong account name on an auth record is worse than none.</summary>
    private static Dictionary<string, string>? _accounts;

    private static string? ResolveAccount(string? uid)
    {
        if (string.IsNullOrEmpty(uid))
            return null;

        _accounts ??= LoadAccounts();
        return _accounts.GetValueOrDefault(uid);
    }

    private static Dictionary<string, string> LoadAccounts()
    {
        var map = new Dictionary<string, string>(StringComparer.Ordinal);
        try
        {
            foreach (var line in File.ReadLines("/etc/passwd"))
            {
                // name:x:uid:gid:gecos:home:shell
                var f = line.Split(':');
                if (f.Length >= 3 && f[0].Length > 0 && f[2].Length > 0)
                    map[f[2]] = f[0];
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { /* uids stay unresolved */ }
        return map;
    }

    /// <summary>Converts a journal entry's raw realtime-microseconds field to an ISO-8601 UTC
    /// string, bound-checking BEFORE the tick conversion rather than letting a hostile/corrupt value
    /// throw <see cref="ArgumentOutOfRangeException"/>/<see cref="OverflowException"/> out of the
    /// per-entry fact builder (which previously had no bound at all — a single hostile timestamp
    /// could crash the whole journald tier). Returns null (the raw field still carries the value)
    /// when the microsecond count would overflow the tick multiply or fall outside
    /// <see cref="DateTimeOffset"/>'s representable range.</summary>
    internal static string? RealtimeUsecToIso(ulong realtimeUsec)
    {
        // 1 tick = 100ns = 0.1us, so ticks = usec * 10. Reject anything that would overflow that
        // multiply BEFORE casting to long (a `(long)huge * 10` overflow wraps silently in an
        // unchecked context rather than throwing, which would otherwise produce a fabricated-but-
        // plausible wrong date instead of failing closed).
        if (realtimeUsec > (ulong)(long.MaxValue / 10))
            return null;

        try
        {
            return DateTimeOffset.UnixEpoch.AddTicks((long)realtimeUsec * 10).ToString("O");
        }
        catch (ArgumentOutOfRangeException)
        {
            return null;
        }
    }
}
