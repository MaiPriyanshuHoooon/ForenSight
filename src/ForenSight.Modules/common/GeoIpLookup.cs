using System.Net;
using ForenSight.Core;

namespace ForenSight.Modules.Common;

/// <summary>One resolved network-owner row: where the block is registered and who runs it.</summary>
internal readonly record struct GeoIpRow(string? Country, string? Asn, string? Organisation);

/// <summary>
/// OPTIONAL offline IP → country / ASN / network-owner lookup for the Live/IoC socket table. Same
/// USB-sidecar model as <see cref="OuiLookup"/>, and for the same reason: automatic GeoIP is
/// normally a web-API call, and this tool makes no outbound request on a seized machine
/// (offline-first, Planning.md §3-4). The table is a file the operator provisions onto the tool
/// media — a MaxMind GeoLite2 / IP2Location LITE style export — so the enrichment is a local
/// lookup, never a network one. Absent table → the fields are simply omitted and disclosed.
///
/// File shape: CSV, one entry per line, <c>CIDR,country,asn,organisation</c> — e.g.
/// <c>8.8.8.0/24,US,AS15169,Google LLC</c>. Trailing fields may be blank. Lines starting with '#'
/// and blank lines are skipped. IPv4 and IPv6 CIDRs are both accepted.
/// </summary>
internal static class GeoIpLookup
{
    private const long MaxBytes = 256L * 1024 * 1024; // a full country+ASN export is large; still bounded
    private const int MaxLines = 4_000_000;

    /// <summary>Loaded table. IPv4 rules are bucketed by first octet so a lookup scans one bucket
    /// rather than the whole export — a real GeoLite2 IPv4 table is ~400k rows and the socket table
    /// can be several hundred endpoints.</summary>
    internal sealed class Table
    {
        public readonly Dictionary<int, List<(IPNetwork Net, GeoIpRow Row)>> V4 = new();
        public readonly List<(IPNetwork Net, GeoIpRow Row)> V6 = new();
        public int Count;
        public bool IsEmpty => Count == 0;
    }

    public static string FilePath(CollectionContext context) =>
        Path.Combine(context.SidecarBaseDirectory, "geoip", "geoip.csv");

    /// <summary>Loads the optional table, or an empty one (disclosed) when absent/oversized/unreadable.
    /// Never throws.</summary>
    public static Table Load(string moduleId, CollectionContext context)
    {
        var table = new Table();
        var path = FilePath(context);
        try
        {
            var info = new FileInfo(path);
            if (!info.Exists)
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"No country lookup table was found, so remote addresses show no country. The GeoIP/ASN table is missing from ForenSight media ('{path}'); remote endpoints are reported " +
                    "as raw addresses with no country, ASN or network-owner attribution. ForenSight does not " +
                    "fall back to an online GeoIP service: that would be an outbound request from the seized " +
                    "machine. A blank location column means 'not looked up', never 'unknown location'.");
                return table;
            }
            if (info.Length > MaxBytes)
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"The country lookup table '{Path.GetFileName(path)}' was not loaded. It exceeds the {MaxBytes / (1024 * 1024)}MB cap.");
                return table;
            }

            var lineCount = 0;
            foreach (var raw in File.ReadLines(path))
            {
                if (++lineCount > MaxLines)
                {
                    context.Footprint.Record(FootprintKind.Other, moduleId,
                        $"The country lookup table '{Path.GetFileName(path)}' was only partly loaded. It exceeds the {MaxLines:N0}-line cap and was truncated at that point.");
                    break;
                }
                var line = raw.Trim();
                if (line.Length == 0 || line.StartsWith('#'))
                    continue;

                var parts = line.Split(',');
                if (parts.Length < 2 || !IPNetwork.TryParse(parts[0].Trim(), out var net))
                    continue;

                var row = new GeoIpRow(
                    Blank(parts[1]),
                    parts.Length > 2 ? Blank(parts[2]) : null,
                    parts.Length > 3 ? Blank(string.Join(",", parts[3..])) : null);

                if (net.BaseAddress.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
                {
                    var bucket = net.BaseAddress.GetAddressBytes()[0];
                    if (!table.V4.TryGetValue(bucket, out var list))
                        table.V4[bucket] = list = new List<(IPNetwork, GeoIpRow)>();
                    list.Add((net, row));
                }
                else
                {
                    table.V6.Add((net, row));
                }
                table.Count++;
            }

            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"Loaded the country lookup table '{Path.GetFileName(path)}' with {table.Count:N0} network block{(table.Count == 1 ? "" : "s")}. " +
                "It was read from the tool media, read-only. Every country/ASN attribution below came from this local file; no " +
                "network lookup of any kind was performed. The attributions are only as current as the file.");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"The country lookup table '{Path.GetFileName(path)}' could not be read ({ex.GetType().Name}), " +
                "country/ASN attribution omitted for all endpoints.");
        }
        return table;
    }

    /// <summary>Longest-prefix match for <paramref name="ip"/>, or null when the table holds no
    /// block containing it. Never fabricates an attribution.</summary>
    public static GeoIpRow? Resolve(Table table, IPAddress ip)
    {
        var candidates = ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork
            ? (table.V4.TryGetValue(ip.GetAddressBytes()[0], out var bucket) ? bucket : null)
            : table.V6;
        if (candidates is null)
            return null;

        GeoIpRow? best = null;
        var bestPrefix = -1;
        foreach (var (net, row) in candidates)
            if (net.PrefixLength > bestPrefix && net.Contains(ip))
                (best, bestPrefix) = (row, net.PrefixLength);
        return best;
    }

    private static string? Blank(string s) => s.Trim() is { Length: > 0 } v ? v : null;
}
