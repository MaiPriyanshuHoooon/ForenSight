using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;
using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.Mobile.Ios;

/// <summary>
/// The sysdiagnose's .logarchive read with the Mac's own <c>log show --archive</c> (macOS host only), through a few curated predicates
/// — never a full dump. Approach follows MacUnifiedLogCollector; the tracev3 format is not decoded in-process on any OS.
/// </summary>
internal static class IosUnifiedLog
{
    internal const string LogBinary = "/usr/bin/log";
    private const int MaxRowsPerPass = 300;

    /// <summary>One curated predicate. PerPath passes fold to one row per distinct program path instead of per message.</summary>
    /// <remarks>Heavy: the predicate cannot use the process index, so 'log show' decodes every record (~2 min on a 24 h archive) and the pass is split into time slices; an indexed pass takes under a second whole and only slows down when sliced.</remarks>
    internal sealed record Pass(string Name, string EventClass, string Predicate, string Why, bool PerPath = false, bool Heavy = false);

    // Built from the SAME stock list the ps check uses, plus the App Store container and the kernel; a jailbreak component is matched even inside a stock root.
    private static readonly string UnusualStock = string.Join(" OR ", IosParsers.StockRoots.Append(IosParsers.AppStoreRoot).Select(r => $"processImagePath BEGINSWITH \"{r}\""))
        + " OR processImagePath == \"/kernel\" OR processImagePath == \"\"";

    // Prefixes only: ENDSWITH clauses per binary name tripled the pass time (90 s to over 5 min) on the real archive; a rootful binary inside a stock root is caught by ps and shutdown instead.
    private static readonly string JailbreakMatch = string.Join(" OR ", IosPosture.JailbreakPrefixes.Select(x => $"processImagePath BEGINSWITH \"{x}\""));

    internal static readonly Pass[] Passes =
    {
        new("profile-mdm", "Configuration profile / MDM",
            "(process == \"profiled\" OR process == \"mdmd\" OR process == \"mdmclient\" OR process == \"teslad\") AND (eventMessage CONTAINS[c] \"install\" OR eventMessage CONTAINS[c] \"enroll\" " +
            "OR eventMessage CONTAINS[c] \"removing profile\" OR eventMessage CONTAINS[c] \"removed profile\" OR eventMessage CONTAINS[c] \"MDM payload\") " +
            "AND NOT (eventMessage CONTAINS \"No MDM installation found\" OR eventMessage BEGINSWITH \"Could not read\" OR eventMessage BEGINSWITH \"Profile Settings\" OR eventMessage BEGINSWITH \"Profile Restrictions\")",
            "a configuration profile or MDM enrolment is how a phone is redirected through a hostile proxy/VPN or controlled remotely"),
        new("app-install", "App install or removal",
            "(process == \"installd\" OR process == \"installcoordinationd\" OR process == \"appstored\") AND (eventMessage CONTAINS[c] \"uninstall\" OR eventMessage CONTAINS \"Install successful\" OR eventMessage CONTAINS[c] \"installed\")",
            "the installer's own record of an app arriving or leaving; the unified log keeps it longer than mobile_installation.log in some captures"),
        new("exploit-surface-crash", "Exploit-surface crash",
            "(process == \"ReportCrash\" AND (eventMessage CONTAINS \"BlastDoor\" OR eventMessage CONTAINS \"IMTranscoder\" OR eventMessage CONTAINS \"com.apple.WebKit\" OR eventMessage CONTAINS \"mediaserverd\" " +
            "OR eventMessage CONTAINS \"imagent\" OR eventMessage CONTAINS \"CommCenter\" OR eventMessage CONTAINS \"MobileSMS\")) OR (process == \"launchd\" AND (eventMessage CONTAINS \"SIGSEGV\" " +
            "OR eventMessage CONTAINS \"SIGBUS\" OR eventMessage CONTAINS \"SIGILL\" OR eventMessage CONTAINS \"SIGTRAP\" OR eventMessage CONTAINS \"SIGABRT\"))",
            "zero-click chains crash the message, image and web parsers before they succeed; a memory-fault crash of one is worth a look"),
        new("unusual-path-process", "Unusual-path process",
            "NOT (" + UnusualStock + ") OR (" + JailbreakMatch + ")",
            "any log writer whose program image sits outside the stock roots and the App Store container, or is a known jailbreak component, is a program the OS did not ship", PerPath: true, Heavy: true),
    };

    internal sealed class Acc
    {
        public long Rows;
        public DateTimeOffset? Last;
        public readonly Dictionary<string, Row> ByKey = new(StringComparer.Ordinal);
        public bool Truncated;
    }

    internal sealed class Row
    {
        public DateTimeOffset First, Last;
        public long Count;
        public string Process = "", Path = "", Subsystem = "", Category = "", MessageType = "", Message = "";
        public long Pid;
    }

    private static readonly Regex Uuid = new(@"[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}", RegexOptions.Compiled);
    private static readonly Regex Digits = new(@"\d+", RegexOptions.Compiled);

    /// <summary>Folds one ndjson line into the pass's rows. Never throws: one bad line must not end the pass.</summary>
    internal static void AddLine(Pass pass, Acc acc, string line, DateTimeOffset? before = null)
    {
        if (!line.StartsWith('{'))
            return;
        try
        {
            using var doc = JsonDocument.Parse(line);
            var r = doc.RootElement;
            string S(string n) => r.TryGetProperty(n, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() ?? "" : "";
            var path = EncryptionScan.Sanitize(S("processImagePath"));
            if (path.Length == 0)
                return;
            if (!ForenSight.Modules.MacOS.MacUnifiedLogCollector.TryTime(S("timestamp"), out var when))
                return;
            // A slice's --end is inclusive; the next slice owns its boundary instant, so nothing is counted twice.
            if (when >= before)
                return;
            acc.Rows++;
            acc.Last = when;
            var message = S("eventMessage");
            var key = pass.PerPath
                ? Uuid.Replace(path, "<UUID>")
                : string.Join('|', path, S("subsystem"), Digits.Replace(Uuid.Replace(message, "<UUID>"), "N"));
            if (!acc.ByKey.TryGetValue(key, out var row))
            {
                if (acc.ByKey.Count >= MaxRowsPerPass)
                {
                    acc.Truncated = true;
                    return;
                }
                acc.ByKey[key] = row = new Row
                {
                    First = when, Last = when, Path = path, Process = path[(path.LastIndexOf('/') + 1)..], Subsystem = S("subsystem"), Category = S("category"),
                    MessageType = S("messageType"), Message = message.Length > 400 ? message[..400] : message,
                    Pid = r.TryGetProperty("processID", out var p) && p.TryGetInt64(out var pid) ? pid : 0,
                };
            }
            row.Count++;
            if (when < row.First) row.First = when;
            if (when > row.Last) row.Last = when;
        }
        catch (JsonException) { /* a truncated line is skipped */ }
    }

    /// <summary>The archive's first and last instant from 'log stats', or null when it cannot be read (the passes then run unsliced).</summary>
    internal static async Task<(DateTime Start, DateTime End)?> SpanAsync(string archiveDir, string moduleId, FootprintLog footprint, string logBinary, CancellationToken ct)
    {
        try
        {
            var r = await ProcessRunner.RunAsync(logBinary, new[] { "stats", "--archive", archiveDir }, moduleId, PhoneFacts.UnifiedLogEvents, footprint, ct, TimeSpan.FromMinutes(2));
            DateTime? Read(string key) => r.StdOut.Split('\n').Select(l => l.Trim()).FirstOrDefault(l => l.StartsWith(key, StringComparison.Ordinal)) is { } l
                && DateTime.TryParseExact(Regex.Replace(l[key.Length..].Trim(), @"\s+", " "), "ddd MMM d HH:mm:ss yyyy", CultureInfo.InvariantCulture, DateTimeStyles.None, out var t) ? t : null;
            return r.ExitCode == 0 && Read("start:") is { } a && Read("end:") is { } b && b > a ? (a, b) : null;
        }
        catch (Exception ex) when (ex is TimeoutException or InvalidOperationException or System.ComponentModel.Win32Exception or IOException) { return null; }
    }

    /// <summary>Folds one pass's per-slice rows into one: slices are in time order, so the earliest MaxRowsPerPass keys are the ones an unsliced pass would have kept.</summary>
    internal static Acc Merge(IReadOnlyList<Acc> slices)
    {
        var merged = new Acc { Rows = slices.Sum(a => a.Rows), Last = slices.Select(a => a.Last).LastOrDefault(l => l is not null), Truncated = slices.Any(a => a.Truncated) };
        foreach (var slice in slices)
            foreach (var (key, row) in slice.ByKey)
            {
                if (!merged.ByKey.TryGetValue(key, out var have))
                {
                    merged.ByKey[key] = row;
                    continue;
                }
                have.Count += row.Count;
                if (row.First < have.First) have.First = row.First;
                if (row.Last > have.Last) have.Last = row.Last;
            }
        if (merged.ByKey.Count > MaxRowsPerPass)
        {
            foreach (var key in merged.ByKey.OrderBy(kv => kv.Value.First).Skip(MaxRowsPerPass).Select(kv => kv.Key).ToList())
                merged.ByKey.Remove(key);
            merged.Truncated = true;
        }
        return merged;
    }

    public static async Task<List<Fact>> RunAsync(string moduleId, string archiveDir, string sourceRel, FootprintLog footprint, int parallel, CancellationToken ct,
        string logBinary = LogBinary, TimeSpan? passTimeout = null)
    {
        var timeout = passTimeout ?? TimeSpan.FromMinutes(6);
        parallel = Math.Max(1, parallel);
        // 'log show' decodes on one core, so the heavy pass is cut into time slices run side by side (8 slices: 121 s → 88 s on a real 24 h iOS 26 archive, same 27 events).
        var span = parallel > 1 && Passes.Any(p => p.Heavy) ? await SpanAsync(archiveDir, moduleId, footprint, logBinary, ct) : null;
        var cuts = span is { } sp ? Enumerable.Range(1, parallel - 1).Select(i => sp.Start + (sp.End - sp.Start) * i / parallel).Select(t => new DateTime(t.Ticks - t.Ticks % TimeSpan.TicksPerSecond)).Distinct().ToList() : new List<DateTime>();
        var slices = cuts.Count + 1;
        footprint.Record(FootprintKind.Other, moduleId, span is { } s2
            ? $"Sysdiagnose unified log: the archive spans {s2.Start:yyyy-MM-dd HH:mm:ss} to {s2.End:yyyy-MM-dd HH:mm:ss} (this computer's local time, from 'log stats'); the heavy unusual-path pass is read in {slices} time slice(s) (the indexed passes whole), up to {parallel} 'log show' at once."
            : $"Sysdiagnose unified log: each pass is read whole ({(parallel > 1 ? "'log stats' could not give the archive's time span" : "one worker")}); up to {parallel} 'log show' at once.");

        int SlicesOf(Pass p) => p.Heavy ? slices : 1;
        var accs = Passes.ToDictionary(p => p, p => Enumerable.Range(0, SlicesOf(p)).Select(_ => new Acc()).ToArray());
        var notes = Passes.ToDictionary(p => p, p => new string[SlicesOf(p)]);
        // Per pass: from its first slice starting to its last slice ending, so a pass queued behind others is not charged for the wait.
        var clocks = Passes.ToDictionary(p => p, _ => new System.Diagnostics.Stopwatch());
        var took = Passes.ToDictionary(p => p, _ => TimeSpan.Zero);
        using var gate = new SemaphoreSlim(parallel);
        await Task.WhenAll(Passes.SelectMany(pass => Enumerable.Range(0, SlicesOf(pass)).Select(async i =>
        {
            await gate.WaitAsync(ct);
            lock (clocks[pass]) if (!clocks[pass].IsRunning) clocks[pass].Start();
            var acc = accs[pass][i];
            var own = pass.Heavy ? cuts : new List<DateTime>();
            DateTimeOffset? before = i < own.Count ? new DateTimeOffset(own[i]) : null;
            var args = new List<string> { "show", "--archive", archiveDir, "--style", "ndjson" };
            if (i > 0) args.AddRange(new[] { "--start", own[i - 1].ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture) });
            if (i < own.Count) args.AddRange(new[] { "--end", own[i].ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture) });
            args.AddRange(new[] { "--predicate", pass.Predicate });
            var where = own.Count > 0 ? $" (slice {i + 1} of {slices})" : "";
            try
            {
                var r = await ProcessRunner.RunAsync(logBinary, args, moduleId, PhoneFacts.UnifiedLogEvents, footprint, ct, timeout, stdoutLineSink: line => AddLine(pass, acc, line, before));
                if (r.ExitCode != 0)
                    notes[pass][i] = $" 'log show'{where} exited {r.ExitCode} — parsing whatever it emitted.";
            }
            catch (TimeoutException) { notes[pass][i] = $" TRUNCATED BY TIMEOUT{where} after {timeout.TotalSeconds:0} s — only that slice's oldest rows were read{(acc.Last is { } l ? $", its coverage ends at {l.ToUniversalTime():O}" : "")}."; }
            catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or IOException)
            {
                notes[pass][i] = $" 'log show'{where} could not run ({ex.GetType().Name}) — keeping the rows read before the failure.";
            }
            finally
            {
                gate.Release();
                lock (clocks[pass]) if (clocks[pass].Elapsed > took[pass]) took[pass] = clocks[pass].Elapsed;
            }
        })));

        var merged = new Dictionary<Pass, Acc>();
        foreach (var pass in Passes)
        {
            var acc = merged[pass] = Merge(accs[pass]);
            footprint.Record(FootprintKind.Other, moduleId,
                $"Sysdiagnose unified log pass '{pass.Name}' ({pass.EventClass}): {acc.Rows:N0} matched row(s) → {acc.ByKey.Count:N0} distinct event(s) in {took[pass].TotalSeconds:0.0} s" +
                (acc.Truncated ? $"; capped at {MaxRowsPerPass} distinct events, later ones were not kept" : "") + $".{string.Concat(notes[pass].Where(n => n is not null))} Kept because {pass.Why}. Predicate: {pass.Predicate}");
        }

        var facts = new List<Fact>();
        foreach (var pass in Passes)
            foreach (var row in merged[pass].ByKey.Values.OrderBy(x => x.First))
                facts.Add(PhoneFacts.Make(moduleId, PhoneFacts.UnifiedLogEvents, new()
                {
                    ["timestamp_utc"] = PhoneFacts.Utc(row.First),
                    ["last_seen_utc"] = row.Count > 1 ? PhoneFacts.Utc(row.Last) : null,
                    ["event_class"] = pass.PerPath && IosParsers.ClassifyPath(row.Path) == IosParsers.PathClass.Jailbreak ? "Jailbreak component" : pass.EventClass,
                    ["process_name"] = row.Process,
                    ["image_path"] = IosParsers.CanonicalPath(row.Path),
                    ["image_path_raw"] = IosParsers.CanonicalPath(row.Path) != row.Path ? row.Path : null,
                    ["process_id"] = row.Pid.ToString(CultureInfo.InvariantCulture),
                    ["subsystem"] = row.Subsystem.Length > 0 ? row.Subsystem : null,
                    ["category"] = row.Category.Length > 0 ? row.Category : null,
                    ["message_type"] = row.MessageType.Length > 0 ? row.MessageType : null,
                    ["event_message"] = pass.PerPath ? null : row.Message,
                    ["record_count"] = row.Count.ToString(CultureInfo.InvariantCulture),
                    ["source"] = IosParsers.SysdiagSource,
                    ["source_file"] = sourceRel,
                }));
        return facts;
    }
}
