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
    internal sealed record Pass(string Name, string EventClass, string Predicate, string Why, bool PerPath = false);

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
            "any log writer whose program image sits outside the stock roots and the App Store container, or is a known jailbreak component, is a program the OS did not ship", PerPath: true),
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
    internal static void AddLine(Pass pass, Acc acc, string line)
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

    public static async Task<List<Fact>> RunAsync(string moduleId, string archiveDir, string sourceRel, FootprintLog footprint, int parallel, CancellationToken ct,
        string logBinary = LogBinary, TimeSpan? passTimeout = null)
    {
        var timeout = passTimeout ?? TimeSpan.FromMinutes(6);
        var accs = Passes.ToDictionary(p => p, _ => new Acc());
        using var gate = new SemaphoreSlim(Math.Max(1, Math.Min(parallel, Passes.Length)));
        await Task.WhenAll(Passes.Select(async pass =>
        {
            await gate.WaitAsync(ct);
            var acc = accs[pass];
            var clock = System.Diagnostics.Stopwatch.StartNew();
            var note = "";
            try
            {
                var r = await ProcessRunner.RunAsync(logBinary, new[] { "show", "--archive", archiveDir, "--style", "ndjson", "--predicate", pass.Predicate },
                    moduleId, PhoneFacts.UnifiedLogEvents, footprint, ct, timeout, stdoutLineSink: line => AddLine(pass, acc, line));
                if (r.ExitCode != 0)
                    note = $" 'log show' exited {r.ExitCode} — parsing whatever it emitted.";
            }
            catch (TimeoutException) { note = $" TRUNCATED BY TIMEOUT after {timeout.TotalSeconds:0} s — only the oldest rows were read{(acc.Last is { } l ? $", coverage ends at {l.ToUniversalTime():O}" : "")}."; }
            catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or IOException)
            {
                note = $" 'log show' could not run ({ex.GetType().Name}) — keeping the rows read before the failure.";
            }
            finally { gate.Release(); }
            footprint.Record(FootprintKind.Other, moduleId,
                $"Sysdiagnose unified log pass '{pass.Name}' ({pass.EventClass}): {acc.Rows:N0} matched row(s) → {acc.ByKey.Count:N0} distinct event(s) in {clock.Elapsed.TotalSeconds:0.0} s" +
                (acc.Truncated ? $"; capped at {MaxRowsPerPass} distinct events, later ones were not kept" : "") + $".{note} Kept because {pass.Why}. Predicate: {pass.Predicate}");
        }));

        var facts = new List<Fact>();
        foreach (var pass in Passes)
            foreach (var row in accs[pass].ByKey.Values.OrderBy(x => x.First))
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
