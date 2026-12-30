using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.MacOS;

/// <summary>Applications installed on this Mac, and applications that left traces but are no longer found. macOS records no uninstall date.</summary>
internal static class MacAppHistoryCollector
{
    public const string Sub = "Application Installs and Removals";
    public const string RemovedSub = "Removed Applications";
    private const string HistoryPath = "/Library/Receipts/InstallHistory.plist";
    private const string NotFound = "No longer found";

    public static IReadOnlyList<Fact> Collect(string moduleId, CollectionContext context, IReadOnlyList<Fact> soFar)
    {
        if (context.HostOs != HostOs.MacOS)
            return Array.Empty<Fact>();
        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var present = PresentApps(new[] { "/Applications", "/System/Applications", "/System/Library/CoreServices", Path.Combine(home, "Applications"), Path.Combine(home, "Downloads"), Path.Combine(home, "Desktop") });

        var installs = new List<Fact>();
        try
        {
            if (File.Exists(HistoryPath))
                using (var s = ReadOnlyOpen.Open(HistoryPath))
                    installs.AddRange(FromHistory(moduleId, PlistReader.ParseAny(BoundedFileReader.ReadAllBytesCapped(s))));
            else
                context.Footprint.Record(FootprintKind.Other, moduleId, $"{Sub}: '{HistoryPath}' is not present; install dates were not read.");
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId, $"{Sub}: '{HistoryPath}' could not be read ({ex.GetType().Name}); install dates are missing.");
        }

        var traces = new List<(string Bundle, string? LastUsed, string Source)>();
        foreach (var f in soFar.Where(f => f.SubArtifact == "App Usage"))
            if (f.Fields.GetValueOrDefault("bundle_id") is { Length: > 0 } b)
                traces.Add((b, f.Fields.GetValueOrDefault("end_utc"), "App Usage"));
        try
        {
            var saved = Path.Combine(home, "Library", "Saved Application State");
            if (Directory.Exists(saved))
                foreach (var d in new DirectoryInfo(saved).EnumerateDirectories("*.savedState"))
                    traces.Add((Path.GetFileNameWithoutExtension(d.Name), d.LastWriteTimeUtc.ToString("O"), "Saved Application State"));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId, $"{Sub}: the Saved Application State folder could not be listed ({ex.GetType().Name}).");
        }

        // with no application folder readable, every trace would look like a removed application
        var missing = present.Count == 0 ? Array.Empty<Fact>() : Missing(moduleId, traces, present);
        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"{Sub}: {installs.Count:N0} installed package{(installs.Count == 1 ? "" : "s")} listed from the macOS install history, and {missing.Count:N0} application{(missing.Count == 1 ? "" : "s")} with usage traces but no copy in the Applications, Downloads or Desktop folders. " +
            "macOS keeps no uninstall date, so the last use is given instead. An application run from another folder, a disk image or another drive is also listed as no longer found. " +
            "Apple's own packages are not listed. An application copied into Applications by hand leaves no install record.");
        return installs.Concat(missing).ToList();
    }

    /// <summary>One row per package name: first and latest install, and how many times it was installed or updated.</summary>
    internal static IReadOnlyList<Fact> FromHistory(string moduleId, object? plist)
    {
        var rows = (plist as IEnumerable<object?> ?? []).OfType<IDictionary<string, object?>>()
            .Select(d => (Name: d.TryGetValue("displayName", out var n) ? n as string : null, Version: d.TryGetValue("displayVersion", out var v) ? v as string : null,
                Date: d.TryGetValue("date", out var t) ? Utc(t) : null, By: d.TryGetValue("processName", out var p) ? p as string : null,
                Ids: (d.TryGetValue("packageIdentifiers", out var i) ? i as IEnumerable<object?> : null)?.OfType<string>().ToList() ?? []))
            .Where(r => !string.IsNullOrWhiteSpace(r.Name) && r.Date is not null && r.Ids.Any(i => !i.StartsWith("com.apple.", StringComparison.OrdinalIgnoreCase)));
        return rows.GroupBy(r => r.Name!, StringComparer.OrdinalIgnoreCase).Select(g =>
        {
            var last = g.MaxBy(r => r.Date)!;
            return new Fact(moduleId, Sub, FactClassification.SystemContextMetric, new Dictionary<string, string?>
            {
                ["application"] = EncryptionScan.Sanitize(last.Name!), ["action"] = "Installed", ["time_created_utc"] = last.Date!.Value.ToString("O"),
                ["first_installed_utc"] = g.Min(r => r.Date)!.Value.ToString("O"), ["install_count"] = g.Count().ToString(),
                ["version"] = string.IsNullOrWhiteSpace(last.Version) ? null : EncryptionScan.Sanitize(last.Version), ["last_used_utc"] = null,
                ["package_id"] = EncryptionScan.Sanitize(string.Join(", ", last.Ids.Take(5))), ["source"] = last.By is null ? "Install history" : $"Install history ({EncryptionScan.Sanitize(last.By)})",
            });
        }).OrderByDescending(f => f.Fields["time_created_utc"], StringComparer.Ordinal).ToList();
    }

    /// <summary>Applications with a usage trace whose bundle id, or a parent of it, is not installed.</summary>
    internal static IReadOnlyList<Fact> Missing(string moduleId, IEnumerable<(string Bundle, string? LastUsed, string Source)> traces, IReadOnlySet<string> present) =>
        traces.Where(t => t.Bundle.Contains('.') && !t.Bundle.StartsWith("com.apple.", StringComparison.OrdinalIgnoreCase)
                && !present.Any(p => t.Bundle.Equals(p, StringComparison.OrdinalIgnoreCase) || t.Bundle.StartsWith(p + ".", StringComparison.OrdinalIgnoreCase)))
            .GroupBy(t => t.Bundle, StringComparer.OrdinalIgnoreCase)
            .Select(g => new Fact(moduleId, RemovedSub, FactClassification.SystemContextMetric, new Dictionary<string, string?>
            {
                ["application"] = BundleIdNames.FriendlyName(g.Key) ?? EncryptionScan.Sanitize(g.Key), ["action"] = NotFound, ["time_created_utc"] = null,
                ["first_installed_utc"] = null, ["install_count"] = null, ["version"] = null, ["last_used_utc"] = g.Max(t => t.LastUsed),
                ["package_id"] = EncryptionScan.Sanitize(g.Key), ["source"] = string.Join(", ", g.Select(t => t.Source).Distinct()),
            })).OrderByDescending(f => f.Fields["last_used_utc"], StringComparer.Ordinal).ToList();

    private static DateTime? Utc(object? v) => v switch
    {
        DateTime d => d.ToUniversalTime(),
        DateTimeOffset o => o.UtcDateTime,
        string s when DateTimeOffset.TryParse(s, System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.AssumeUniversal, out var o) => o.UtcDateTime,
        _ => null,
    };

    private static HashSet<string> PresentApps(IEnumerable<string> roots)
    {
        var ids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        void Scan(string dir, int depth)
        {
            try
            {
                foreach (var d in Directory.EnumerateDirectories(dir))
                {
                    if (!d.EndsWith(".app", StringComparison.OrdinalIgnoreCase)) { if (depth < 2) Scan(d, depth + 1); continue; }
                    var info = Path.Combine(d, "Contents", "Info.plist");
                    if (!File.Exists(info)) continue;
                    try
                    {
                        using var s = ReadOnlyOpen.Open(info);
                        if (PlistReader.ParseAny(BoundedFileReader.ReadAllBytesCapped(s)) is IDictionary<string, object?> p && p.TryGetValue("CFBundleIdentifier", out var id) && id is string { Length: > 0 } b) ids.Add(b);
                    }
                    catch (Exception ex) when (ex is not OperationCanceledException) { }   // one unreadable bundle never stops the list
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        }
        foreach (var r in roots.Where(Directory.Exists)) Scan(r, 0);
        return ids;
    }
}
