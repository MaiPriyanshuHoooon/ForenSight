using System.Globalization;
using System.Text.RegularExpressions;

namespace ForenSight.Modules.MacOS;

/// <summary>
/// Pure parsers for the macOS §8.2 logical volatile-state collector
/// (docs/decisions/ram-acquisition.md §6 Q3). Every method is validated against output captured on
/// this Apple-Silicon dev host — the ONLY hardware-verifiable path in the RAM module (Apple Silicon
/// has no physical-image path). No I/O here, so the parsing is unit-checkable against fixtures.
/// </summary>
internal static class MacOsVolatileStateParsers
{
    private static readonly Regex PageSizeRe = new(@"page size of (\d+) bytes", RegexOptions.Compiled | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));

    /// <summary>`vm_stat` → (pageSizeBytes, ordered key→page-count). Lines are "Key:  12345." —
    /// value is the digit run before the trailing period. Returns page size 0 if the header is
    /// missing (caller still gets whatever rows parsed).</summary>
    public static (long PageSize, IReadOnlyDictionary<string, long> Pages) ParseVmStat(string stdout)
    {
        long pageSize = 0;
        var pages = new Dictionary<string, long>(StringComparer.Ordinal);
        foreach (var raw in stdout.Split('\n'))
        {
            var line = raw.Trim();
            if (line.Length == 0)
                continue;
            if (pageSize == 0)
            {
                var m = PageSizeRe.Match(line);
                if (m.Success && long.TryParse(m.Groups[1].Value, out var ps))
                {
                    pageSize = ps;
                    continue;
                }
            }
            var colon = line.IndexOf(':');
            if (colon <= 0)
                continue;
            var key = line[..colon].Trim().Trim('"');
            var valPart = line[(colon + 1)..].Trim().TrimEnd('.').Trim();
            if (long.TryParse(valPart, NumberStyles.Integer, CultureInfo.InvariantCulture, out var v))
                pages[key] = v;
        }
        return (pageSize, pages);
    }

    private static readonly Regex MemPressureHasRe = new(@"has (\d+) \((\d+) pages with a page size of (\d+)\)", RegexOptions.Compiled | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));
    private static readonly Regex MemPressureFreeRe = new(@"free percentage:\s*(\d+)%", RegexOptions.Compiled | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));

    /// <summary>`memory_pressure -Q` → (totalBytes, pages, pageSize, freePercent). Any field that
    /// isn't present stays null.</summary>
    public static (long? TotalBytes, long? Pages, long? PageSize, int? FreePercent) ParseMemoryPressure(string stdout)
    {
        long? total = null, pages = null, pageSize = null;
        int? freePct = null;
        var has = MemPressureHasRe.Match(stdout);
        if (has.Success)
        {
            total = long.Parse(has.Groups[1].Value, CultureInfo.InvariantCulture);
            pages = long.Parse(has.Groups[2].Value, CultureInfo.InvariantCulture);
            pageSize = long.Parse(has.Groups[3].Value, CultureInfo.InvariantCulture);
        }
        var free = MemPressureFreeRe.Match(stdout);
        if (free.Success)
            freePct = int.Parse(free.Groups[1].Value, CultureInfo.InvariantCulture);
        return (total, pages, pageSize, freePct);
    }

    private static readonly Regex SwapRe = new(
        @"total\s*=\s*([\d.]+\w?)\s+used\s*=\s*([\d.]+\w?)\s+free\s*=\s*([\d.]+\w?)",
        RegexOptions.Compiled | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));

    /// <summary>`sysctl vm.swapusage` → (total, used, free, encrypted). Values kept as the raw
    /// unit-suffixed strings ("14336.00M") the OS emits — no lossy re-scaling of evidence.</summary>
    public static (string? Total, string? Used, string? Free, bool Encrypted)? ParseSwapUsage(string stdout)
    {
        var m = SwapRe.Match(stdout);
        if (!m.Success)
            return null;
        return (m.Groups[1].Value, m.Groups[2].Value, m.Groups[3].Value,
            stdout.Contains("(encrypted)", StringComparison.Ordinal));
    }

    /// <summary>`system_profiler SPHardwareDataType` → ordered "Key: Value" pairs (indented block).
    /// Bounded to the memory/identity fields we surface; unknown keys pass through so the report is
    /// faithful without a hardcoded allow-list drifting from the OS output.</summary>
    public static IReadOnlyDictionary<string, string> ParseHardware(string stdout)
    {
        var map = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var raw in stdout.Split('\n'))
        {
            var line = raw.Trim();
            var colon = line.IndexOf(':');
            if (colon <= 0 || colon == line.Length - 1)
                continue;
            var key = line[..colon].Trim();
            var val = line[(colon + 1)..].Trim();
            if (key.Length > 0 && val.Length > 0 && !map.ContainsKey(key))
                map[key] = val;
        }
        return map;
    }

    /// <summary>`vmmap --summary &lt;pid&gt;` → the TOTAL row's first four size tokens
    /// (virtual, resident, dirty, swapped), kept as raw unit-suffixed strings ("831.7M"). Null if no
    /// TOTAL row (permission-denied / non-existent PID output).</summary>
    public static (string Virtual, string Resident, string Dirty, string Swapped)? ParseVmmapTotal(string stdout)
    {
        foreach (var raw in stdout.Split('\n'))
        {
            var line = raw.Trim();
            if (!line.StartsWith("TOTAL", StringComparison.Ordinal))
                continue;
            var tokens = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            // tokens[0] = "TOTAL", then VIRTUAL, RESIDENT, DIRTY, SWAPPED, ...
            if (tokens.Length >= 5)
                return (tokens[1], tokens[2], tokens[3], tokens[4]);
        }
        return null;
    }

    /// <summary>One `ps -axo pid=,rss=,comm=` row → (pid, rssKb, command). Null on a malformed line.</summary>
    public static (int Pid, long RssKb, string Command)? ParsePsRssLine(string line)
    {
        var trimmed = line.Trim();
        if (trimmed.Length == 0)
            return null;
        var tokens = trimmed.Split((char[]?)null, 3, StringSplitOptions.RemoveEmptyEntries);
        if (tokens.Length < 3)
            return null;
        if (!int.TryParse(tokens[0], out var pid) || !long.TryParse(tokens[1], out var rss))
            return null;
        return (pid, rss, tokens[2]);
    }
}
