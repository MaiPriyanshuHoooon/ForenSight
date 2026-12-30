using System.Globalization;
using ForenSight.Core;

namespace ForenSight.Modules.MacOS;

/// <summary>AirDrop transfers from two sources: received items in the download history (years), and transfers either way in the system log (recent days).</summary>
internal static class MacAirDropHistory
{
    public const string Sub = "AirDrop History";
    private static readonly TimeSpan SameTransfer = TimeSpan.FromSeconds(10);

    /// <summary>Takes the AirDrop rows out of the download list and returns them as one row per transfer (items under 10 s apart).</summary>
    internal static List<Fact> FromDownloads(string moduleId, List<Fact> downloads)
    {
        var items = downloads.Where(f => f.Fields.GetValueOrDefault("arrival_method") == "AirDrop" && !f.Fields.ContainsKey("downloaded_from_url") && Time(f, "quarantined_utc") is not null)
            .OrderBy(f => Time(f, "quarantined_utc")).ToList();
        var taken = items.ToHashSet(ReferenceEqualityComparer.Instance);
        downloads.RemoveAll(taken.Contains);
        var rows = new List<Fact>();
        for (int start = 0, i = 1; i <= items.Count; i++)
        {
            if (i < items.Count && Time(items[i], "quarantined_utc") - Time(items[i - 1], "quarantined_utc") < SameTransfer)
                continue;
            rows.Add(Row(moduleId, items[start].Fields["quarantined_utc"], items[i - 1].Fields["quarantined_utc"], "Received", (i - start).ToString(CultureInfo.InvariantCulture), null, null, "Download history",
                Names(items.Skip(start).Take(i - start), "file_name"), Names(items.Skip(start).Take(i - start), "file_path")));
            start = i;
        }
        rows.Reverse();
        return rows;
    }

    /// <summary>System-log transfers not already listed from the download history.</summary>
    internal static IReadOnlyList<Fact> FromLog(string moduleId, IReadOnlyList<Fact> facts)
    {
        var known = facts.Where(f => f.SubArtifact == Sub).Select(f => (First: Time(f, "transfer_time_utc"), Last: Time(f, "last_item_utc"))).ToList();
        return facts.Where(f => f.SubArtifact == "Unified Logs" && f.Fields.GetValueOrDefault("event") == "AirDrop Transfer" && f.Fields.GetValueOrDefault("direction") is { Length: > 0 }
                && Time(f, "event_time") is { } t && !(f.Fields["direction"] == "Received" && known.Any(k => t > k.First - SameTransfer && t < k.Last + SameTransfer)))
            .Select(f => Row(moduleId, f.Fields["event_time"], null, f.Fields["direction"], null, f.Fields.GetValueOrDefault("approx_size"), f.Fields.GetValueOrDefault("outcome"), "System log")).ToList();
    }

    private static Fact Row(string moduleId, string? time, string? last, string? direction, string? items, string? size, string? result, string source, string? names = null, string? paths = null) =>
        new(moduleId, Sub, FactClassification.SystemContextMetric, new Dictionary<string, string?>
        {
            ["transfer_time_utc"] = time, ["last_item_utc"] = last, ["direction"] = direction, ["file_names"] = names, ["item_count"] = items, ["approx_size"] = size, ["result"] = result, ["source"] = source, ["file_paths"] = paths,
        });

    private static string? Names(IEnumerable<Fact> items, string field) =>
        items.Select(f => f.Fields.GetValueOrDefault(field)).Where(v => v is not null).ToList() is { Count: > 0 } all ? string.Join("; ", all) : null;

    private static DateTimeOffset? Time(Fact f, string key) =>
        DateTimeOffset.TryParse(f.Fields.GetValueOrDefault(key), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var t) ? t : null;
}
