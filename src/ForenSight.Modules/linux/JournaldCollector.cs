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

        var facts = ReadEntries(moduleId, context, Sub)
            .Select(e => ToFact(moduleId, e.SourceFile, e.Entry))
            .ToList();

        context.Progress.ReportItems(facts.Count);
        return Task.FromResult<IReadOnlyList<Fact>>(facts);
    }

    internal readonly record struct SourcedEntry(string SourceFile, JournaldParser.JournalEntry Entry);

    /// <summary>The shared I/O + enumeration + disclosure layer over <see cref="JournaldParser"/>,
    /// returning raw entries so a second caller can select a subset without re-implementing any of
    /// it. <see cref="LinuxAuthCollector"/> uses this to pull logon events out of the journal in the
    /// DEFAULT (non-Lab) module, because on utmp-deprecated distros the journal is the only place
    /// most logons are recorded at all. <paramref name="sub"/> labels the caller in footprint
    /// entries so the two readers stay distinguishable in the log.</summary>
    internal static List<SourcedEntry> ReadEntries(string moduleId, CollectionContext context, string sub)
    {
        var entries = new List<SourcedEntry>();
        int totalCompressedSkipped = 0, totalCorruptSkipped = 0;
        bool anyCompact = false, anyTruncatedFile = false, capHit = false;

        foreach (var dir in CandidateDirectories(moduleId, context, sub))
        {
            if (capHit)
                break;

            List<string> files;
            try
            {
                if (!Directory.Exists(dir))
                    continue;
                files = Directory.EnumerateFiles(dir)
                    .Where(f => f.EndsWith(".journal", StringComparison.OrdinalIgnoreCase)
                             || f.EndsWith(".journal~", StringComparison.OrdinalIgnoreCase))
                    .Take(MaxFilesPerDirectory)
                    .ToList();
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"{sub}: listing '{dir}' failed ({ex.GetType().Name}) — journald logs are typically " +
                    "restricted to the adm/systemd-journal groups; likely a permission gap. Skipped.");
                continue;
            }

            foreach (var file in files)
            {
                if (entries.Count >= JournaldParser.MaxEntries)
                {
                    capHit = true;
                    break;
                }

                byte[] bytes;
                try
                {
                    using var stream = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                    context.Footprint.Record(FootprintKind.Other, moduleId,
                        $"{sub}: read '{file}' via the standard file API — no Linux raw-volume-bypass route " +
                        "exists in this codebase yet (disclosed fallback; may touch this file's atime on a " +
                        "strictatime mount).");
                    bytes = BoundedFileReader.ReadAllBytesCapped(stream, MaxBytesPerFile);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
                {
                    context.Footprint.Record(FootprintKind.Other, moduleId,
                        $"{sub}: '{file}' unreadable or exceeded the {MaxBytesPerFile / (1024 * 1024):N0}MB cap " +
                        $"({ex.GetType().Name}) — skipped, other files unaffected.");
                    continue;
                }

                JournaldParser.ParseResult? result;
                try
                {
                    result = JournaldParser.Parse(bytes);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    // JournaldParser is documented "never throws" but is not actually proven so (a
                    // hostile object size can defeat a bounds check via integer overflow — see the
                    // ulong-arithmetic fix in JournaldParser itself). Isolate THIS ONE file's
                    // exception here so it can't unwind through RunTier and discard every OTHER
                    // journal file's already-parsed facts too — the same per-file isolation this
                    // method already applies around the FileStream read a few lines up.
                    context.Footprint.Record(FootprintKind.Other, moduleId,
                        $"{sub}: '{file}' failed to parse due to an unexpected parser exception " +
                        $"({ex.GetType().Name}) — isolated, other journal files unaffected.");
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
                totalCompressedSkipped += result.CompressedDataObjectsSkipped;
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

        if (totalCompressedSkipped > 0)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{sub}: {totalCompressedSkipped:N0} DATA object(s) across all journal files were " +
                "XZ/LZ4/ZSTD-compressed and could NOT be decoded — no offline XZ/LZ4/ZSTD codec is available " +
                "in this build (System.IO.Compression covers GZip/Deflate/Brotli/ZLib only). Those fields are " +
                "DISCLOSED as skipped, never guessed at. Short human-readable fields (the common case for " +
                "syslog-style messages) fall below journald's per-object compression threshold and are " +
                "unaffected — this is a genuine partial parse, not a silent gap.");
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
        e.Fields.TryGetValue("_HOSTNAME", out var hostname);
        e.Fields.TryGetValue("_SYSTEMD_UNIT", out var unit);
        e.Fields.TryGetValue("_TRANSPORT", out var transport);

        return new Fact(moduleId, Sub, FactClassification.SystemContextMetric, new Dictionary<string, string?>
        {
            ["seqnum"] = e.Seqnum.ToString(),
            // realtime is microseconds since the Unix epoch; 1 tick = 100ns = 0.1us, so *10 converts.
            // RealtimeUsec is an attacker-controlled raw ulong straight off the object graph — bound-
            // checked (not just try/caught) before the multiply/cast, same "refuse rather than throw"
            // discipline ShimcacheParser/LnkParser/UsnJrnlCollector/MacShellHistoryCollector already
            // apply to their own timestamp conversions. The raw microsecond value is always preserved
            // as its own field regardless of whether the ISO conversion succeeds.
            ["realtime_utc"] = RealtimeUsecToIso(e.RealtimeUsec),
            ["realtime_usec_raw"] = e.RealtimeUsec.ToString(),
            ["monotonic_usec"] = e.MonotonicUsec.ToString(),
            ["boot_id"] = e.BootIdHex,
            ["message"] = EncryptionScan.Sanitize(message),
            ["priority"] = priority,
            ["syslog_identifier"] = EncryptionScan.Sanitize(syslogIdentifier),
            ["pid"] = pid,
            ["uid"] = uid,
            ["gid"] = gid,
            ["comm"] = EncryptionScan.Sanitize(comm),
            ["exe"] = EncryptionScan.Sanitize(exe),
            ["hostname"] = EncryptionScan.Sanitize(hostname),
            ["systemd_unit"] = EncryptionScan.Sanitize(unit),
            ["transport"] = transport,
            ["unresolved_fields_skipped"] = e.UnresolvedFieldsSkipped == 0 ? null : e.UnresolvedFieldsSkipped.ToString(),
            ["source_file"] = sourceFile,
        });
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
