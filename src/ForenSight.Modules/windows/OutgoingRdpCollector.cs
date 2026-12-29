using ForenSight.Core;
using ForenSight.Modules.Common;
using Registry;

namespace ForenSight.Modules.Windows;

/// <summary>Computers each user connected TO with Remote Desktop, from the client history in their NTUSER.DAT.</summary>
internal static class OutgoingRdpCollector
{
    public const string Sub = "Outgoing RDP Connections";
    private const string ClientKey = @"Software\Microsoft\Terminal Server Client";
    private const int MaxHosts = 1_000;

    public static IReadOnlyList<Fact> Collect(string moduleId, CollectionContext context, WindowsRawVolumeReader? raw, CancellationToken ct)
    {
        if (context.HostOs != HostOs.Windows || !OperatingSystem.IsWindows())
            return Array.Empty<Fact>();
        var facts = new List<Fact>();
        foreach (var (user, hive) in WindowsOsMetricsCollector.EnumerateUserHives(moduleId, context, raw, Sub, ct))
            facts.AddRange(FromHive(moduleId, user, hive));
        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"{Sub}: {facts.Count:N0} remote computer{(facts.Count == 1 ? " was" : "s were")} listed from each user's NTUSER.DAT (Terminal Server Client). " +
            "Only the built-in Remote Desktop app writes this history, and a user can clear it, so an empty list does not show that no connection was made. " +
            "The time is when the saved entry was last written, usually the latest connection with a changed user name. It is not a list of every session.");
        return facts;
    }

    /// <summary>Servers\(host)\UsernameHint plus the Default\MRUn list (MRU0 is the most recent), one row per host.</summary>
    internal static IReadOnlyList<Fact> FromHive(string moduleId, string user, RegistryHive hive)
    {
        var rows = new Dictionary<string, Dictionary<string, string?>>(StringComparer.OrdinalIgnoreCase);
        Dictionary<string, string?>? Row(string? host)
        {
            host = host is null ? "" : EncryptionScan.Sanitize(host).Trim();
            if (host.Length == 0) return null;
            if (!rows.TryGetValue(host, out var r))
            {
                if (rows.Count >= MaxHosts) return null;
                rows[host] = r = new() { ["remote_computer"] = host, ["signed_in_as"] = null, ["user"] = user, ["last_saved_utc"] = null, ["recent_position"] = null, ["direction"] = "Outgoing" };
            }
            return r;
        }

        foreach (var server in hive.GetKey(ClientKey + @"\Servers")?.SubKeys ?? [])
        {
            if (Row(server.KeyName) is not { } r) continue;
            var hint = server.Values.FirstOrDefault(v => v.ValueName.Equals("UsernameHint", StringComparison.OrdinalIgnoreCase))?.ValueData;
            r["signed_in_as"] = string.IsNullOrWhiteSpace(hint) ? null : EncryptionScan.Sanitize(hint);
            r["last_saved_utc"] = server.LastWriteTime?.UtcDateTime.ToString("O");
        }
        foreach (var v in hive.GetKey(ClientKey + @"\Default")?.Values ?? [])
            if (v.ValueName.StartsWith("MRU", StringComparison.OrdinalIgnoreCase) && int.TryParse(v.ValueName.AsSpan(3), out var n) && Row(v.ValueData) is { } r)
                r["recent_position"] = (n + 1).ToString();
        return rows.Values.Select(f => new Fact(moduleId, Sub, FactClassification.SystemContextMetric, f)).ToList();
    }
}
