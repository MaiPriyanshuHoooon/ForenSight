using System.Net;
using ForenSight.Core;

namespace ForenSight.Modules.Common;

/// <summary>
/// The post-collection pass that makes the Live/IoC socket table readable on its own.
///
/// A raw socket row is a protocol, two endpoints and a PID. An investigator reading it has to
/// cross-reference the process table by hand to learn what program owns the connection and what
/// launched that program, and cross-reference nothing at all to learn where the remote address is —
/// the address is the only thing on the row. Three joins fix that, all of them over data this run
/// already has or over a file on the tool media:
///
///  * <b>Owning process</b> — PID joined against this same run's Process Snapshot for the owning
///    command and its PPID. This also REPLACES the escaped, truncated command name `lsof` emits
///    ("code\x20H"); the process table's kernel-verified image gives the real one.
///  * <b>Country / ASN / network owner</b> — an OPTIONAL offline sidecar table
///    (<see cref="GeoIpLookup"/>). Never an online GeoIP service: that would be an outbound
///    request from the seized machine.
///  * <b>Reverse DNS (PTR)</b> — OPT-IN only (<see cref="CollectionContext.ReverseDnsOptIn"/>),
///    because a PTR lookup IS network traffic originating from the target, observable by whoever
///    runs its resolver. Off by default and footprint-disclosed either way. The raw address is
///    never replaced — the hostname is an ADDITIONAL field beside it.
/// </summary>
internal static class LiveNetworkEnrichment
{
    private const string SocketSubArtifact = "Network Connections";
    private const string ProcessSubArtifact = "Process Snapshot";

    /// <summary>Bounded so a host with thousands of sockets cannot turn an opt-in into a DNS flood.</summary>
    private const int MaxReverseDnsLookups = 256;
    private static readonly TimeSpan ReverseDnsTimeout = TimeSpan.FromSeconds(2);

    public static async Task<IReadOnlyList<Fact>> ApplyAsync(
        string moduleId, IReadOnlyList<Fact> facts, CollectionContext context, CancellationToken ct)
    {
        if (!facts.Any(f => f.SubArtifact == SocketSubArtifact))
            return facts;

        var processes = facts
            .Where(f => f.SubArtifact == ProcessSubArtifact)
            .GroupBy(f => f.Fields.GetValueOrDefault("pid"))
            .Where(g => !string.IsNullOrEmpty(g.Key))
            .ToDictionary(g => g.Key!, g => g.First(), StringComparer.Ordinal);

        var geo = GeoIpLookup.Load(moduleId, context);
        var ptr = await ResolveHostnamesAsync(moduleId, facts, context, ct);

        var enriched = new List<Fact>(facts.Count);
        var joined = 0;
        foreach (var fact in facts)
        {
            if (fact.SubArtifact != SocketSubArtifact)
            {
                enriched.Add(fact);
                continue;
            }

            var fields = new Dictionary<string, string?>(fact.Fields);

            var pid = fields.GetValueOrDefault("pid");
            if (pid is { Length: > 0 } && processes.TryGetValue(pid, out var proc))
            {
                fields["ppid"] = proc.Fields.GetValueOrDefault("ppid");
                // The process table's image is kernel-verified where the collector could get it;
                // prefer it over the escaped short name lsof/netstat reported for the same PID.
                var image = proc.Fields.GetValueOrDefault("image");
                if (!string.IsNullOrEmpty(image))
                    fields["owner_command"] = Path.GetFileName(image);
                joined++;
            }
            // Whatever the owning command ended up being, it reaches the report decoded — `lsof`
            // writes any byte outside its printable set as \xHH, so a real name arrives as
            // "code\x20H" and the reader is shown the transport encoding, not the evidence.
            if (fields.GetValueOrDefault("owner_command") is { Length: > 0 } cmd)
                fields["owner_command"] = TextEscapes.Decode(cmd);

            var (remoteIp, _) = ParseHost(fields.GetValueOrDefault("remote_address"));
            if (remoteIp is not null)
            {
                if (GeoIpLookup.Resolve(geo, remoteIp) is { } row)
                {
                    fields["remote_geo"] = row.Country;
                    fields["remote_asn"] = row.Asn;
                    fields["remote_network_owner"] = row.Organisation;
                }
                if (ptr.TryGetValue(remoteIp.ToString(), out var host))
                    fields["remote_host"] = host;
            }

            enriched.Add(fact with { Fields = fields });
        }

        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"Linked {joined:N0} network connection{(joined == 1 ? "" : "s")} to the program that owns each. The match used this run's own process list, for the owning " +
            "command and its parent PID. The join is by PID within one snapshot — a PID that exited and was " +
            "reused between the two reads would join to the wrong process, which is inherent to any live " +
            "socket→process attribution and is why the raw PID is kept on the row.");

        return enriched;
    }

    private static async Task<Dictionary<string, string>> ResolveHostnamesAsync(
        string moduleId, IReadOnlyList<Fact> facts, CollectionContext context, CancellationToken ct)
    {
        var resolved = new Dictionary<string, string>(StringComparer.Ordinal);
        if (!context.ReverseDnsOptIn)
        {
            context.Footprint.Record(FootprintKind.Network, moduleId,
                "Host names were not looked up because --reverse-dns was not set. No name-resolution " +
                "query left this host. A blank hostname column therefore means 'not looked up', not 'no " +
                "reverse record exists'.");
            return resolved;
        }

        var targets = facts
            .Where(f => f.SubArtifact == SocketSubArtifact)
            .Select(f => ParseHost(f.Fields.GetValueOrDefault("remote_address")).Ip)
            .Where(ip => ip is not null && !IPAddress.IsLoopback(ip) && !ip.Equals(IPAddress.Any) && !ip.Equals(IPAddress.IPv6Any))
            .Select(ip => ip!)
            .DistinctBy(ip => ip.ToString())
            .Take(MaxReverseDnsLookups)
            .ToList();

        context.Footprint.Record(FootprintKind.Network, moduleId,
            $"Looked up host names for {targets.Count} remote address{(targets.Count == 1 ? "" : "es")} over the network. They were submitted for PTR " +
            "resolution from the target machine, using whatever resolver that machine is configured to use. " +
            "Each lookup is outbound network traffic the operator initiated and cannot recall; it is visible " +
            $"to that resolver and to anything on the path, and may appear in the target's own logs. Capped " +
            $"at {MaxReverseDnsLookups} distinct addresses. Timestamp: {DateTimeOffset.UtcNow:O}. The raw IP " +
            "address is retained on every row — a resolved hostname is an additional column, never a " +
            "replacement, and a PTR record is asserted by the address block's owner, not verified.");

        foreach (var ip in targets)
        {
            if (ct.IsCancellationRequested)
                break;
            try
            {
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
                timeout.CancelAfter(ReverseDnsTimeout);
                var entry = await Dns.GetHostEntryAsync(ip.ToString(), timeout.Token);
                if (!string.IsNullOrWhiteSpace(entry.HostName) && entry.HostName != ip.ToString())
                    resolved[ip.ToString()] = EncryptionScan.Sanitize(entry.HostName);
            }
            catch (Exception ex) when (ex is System.Net.Sockets.SocketException or OperationCanceledException or ArgumentException)
            {
                // No PTR record, resolver unreachable, or timed out — that address simply has no
                // hostname column. Never a throw, never a fabricated name.
            }
        }
        return resolved;
    }

    /// <summary>Host half of an endpoint string, in every form the three OS collectors emit:
    /// "1.2.3.4:443", "[fe80::1]:443", and macOS netstat's dotted "172.20.10.3.55976".</summary>
    internal static (IPAddress? Ip, int? Port) ParseHost(string? endpoint)
    {
        if (string.IsNullOrWhiteSpace(endpoint))
            return (null, null);
        var s = endpoint.Trim();

        if (s.StartsWith('['))
        {
            var close = s.IndexOf(']');
            if (close > 0)
            {
                var rest = s[(close + 1)..];
                int? bp = rest.StartsWith(':') && int.TryParse(rest[1..], out var b) ? b : null;
                return (IPAddress.TryParse(s[1..close], out var bip) ? bip : null, bp);
            }
        }

        var lastColon = s.LastIndexOf(':');
        if (lastColon > 0 && int.TryParse(s[(lastColon + 1)..], out var p1) && IPAddress.TryParse(s[..lastColon], out var ip1))
            return (ip1, p1);

        var lastDot = s.LastIndexOf('.');
        if (lastDot > 0 && int.TryParse(s[(lastDot + 1)..], out var p2) && IPAddress.TryParse(s[..lastDot], out var ip2))
            return (ip2, p2);

        return (IPAddress.TryParse(s, out var ip3) ? ip3 : null, null);
    }
}
