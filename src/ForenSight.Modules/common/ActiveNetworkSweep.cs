using System.Buffers.Binary;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using ForenSight.Core;

namespace ForenSight.Modules.Common;

internal static class ActiveNetworkSweep
{
    private const int MaxSweptAddresses = 1024;
    private const int MinAllowedPrefixLength = 24;
    private const int MaxHostRangePrefixLength = 30;
    private const int DiscardPort = 9;
    private static readonly TimeSpan SettleDelay = TimeSpan.FromMilliseconds(1500);

    internal readonly record struct SweptSubnet(string Cidr, string InterfaceName)
    {
        public override string ToString() => $"{Cidr} on {InterfaceName}";
    }

    internal readonly record struct SweepOutcome(bool Ran, IReadOnlyList<SweptSubnet> Subnets, int DatagramsSent, string? SkippedReason);

    public static async Task<IReadOnlyList<Fact>> CollectConnectedDevicesAsync(
        CollectionContext context,
        string moduleId,
        Func<Task<IReadOnlyList<Fact>?>> readPassiveArpCache,
        CancellationToken ct)
    {
        var pre = await readPassiveArpCache();
        if (pre is null)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                "The ARP cache could not be read before the sweep. The passive_arp_cache/active_sweep provenance diff cannot " +
                "be trusted for this pass; any device reported below is conservatively tagged " +
                "passive_arp_cache rather than risking a false active_sweep attribution.");

        var outcome = await RunAsync(context, moduleId, ct);
        if (!outcome.Ran)
            return pre is null ? Array.Empty<Fact>() : Tag(pre, "passive_arp_cache");

        var post = await readPassiveArpCache();
        if (post is null)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                "The ARP cache could not be read again after the sweep. It cannot be confirmed which devices, if any, the " +
                "sweep surfaced; falling back to the pre-sweep snapshot only.");
            return pre is null ? Array.Empty<Fact>() : Tag(pre, "passive_arp_cache");
        }

        return pre is null ? Tag(post, "passive_arp_cache") : MergeAndTag(pre, post);
    }

    internal static IReadOnlyList<Fact> MergeAndTag(IReadOnlyList<Fact> pre, IReadOnlyList<Fact> post)
    {
        var preKeys = pre.Select(ArpKey).ToHashSet();
        var merged = new List<Fact>(Tag(pre, "passive_arp_cache"));
        merged.AddRange(Tag(post.Where(f => !preKeys.Contains(ArpKey(f))), "active_sweep"));
        return merged;
    }

    private static (string? Ip, string? Mac) ArpKey(Fact f) =>
        (f.Fields.GetValueOrDefault("ip"), f.Fields.GetValueOrDefault("mac"));

    private static IReadOnlyList<Fact> Tag(IEnumerable<Fact> facts, string discoveryMethod) =>
        facts.Select(f => f with { Fields = new Dictionary<string, string?>(f.Fields) { ["discovery_method"] = discoveryMethod } })
             .ToList();

    internal static async Task<SweepOutcome> RunAsync(
        CollectionContext context, string moduleId, CancellationToken ct,
        Func<(IReadOnlyList<IPAddress> Targets, IReadOnlyList<SweptSubnet> Subnets, bool SawTooWide, bool SawNoHostRange)>? forcedEnumeration = null,
        Func<IReadOnlyList<IPAddress>, CancellationToken, Task<(int Attempted, int Accepted)>>? forcedProbeSender = null)
    {
        if (!context.ActiveNetworkSweepOptIn)
            return Skip(context, moduleId, "flag off — --active-network-sweep was not set");

        if (context.LabMode)
            return Skip(context, moduleId,
                "non-live target — Lab Mode targets a mounted image/export, not the live host; sweeping " +
                "would check the examiner's own LAN and misattribute discovered devices to the seized device");

        var (targets, subnets, sawTooWide, sawNoHostRange) = forcedEnumeration is not null
            ? forcedEnumeration()
            : EnumerateTargets();

        if (targets.Count == 0)
        {
            if (sawTooWide)
                return Skip(context, moduleId,
                    "prefix too wide — every eligible interface's subnet is wider than /24 (would record too " +
                    "many packets); refused, not attempted");
            if (sawNoHostRange)
                return Skip(context, moduleId,
                    "no usable host range — every eligible interface's subnet is /31 or /32 (point-to-point " +
                    "sized, no other host addresses to check)");
            return Skip(context, moduleId,
                "no eligible interface — no Up Ethernet/Wi-Fi interface with a non-link-local IPv4 " +
                "/24-to-/30 address was found (VPN/tunnel/virtual interfaces are never eligible, allowlist, " +
                "not blacklist)");
        }

        if (targets.Count > MaxSweptAddresses)
            return Skip(context, moduleId,
                $"cap exceeded — {targets.Count} candidate addresses exceeds the {MaxSweptAddresses}-address " +
                "hard cap (belt-and-suspenders alongside the /24 prefix limit)");

        var (attempted, accepted) = forcedProbeSender is not null
            ? await forcedProbeSender(targets, ct)
            : await SendProbesAsync(targets, ct);

        if (attempted == 0)
            return Skip(context, moduleId,
                "no datagram attempted — the local IP stack refused to create the UDP socket (sandbox/" +
                "entitlement denial, or IPv4 unavailable) or the run was cancelled before the first check; " +
                "zero addresses were checked, so nothing was sent onto the LAN and no device in this pass " +
                "may be attributed to the sweep");

        var subnetList = string.Join(", ", subnets.Select(s => s.ToString()));
        context.Footprint.Record(FootprintKind.Network, moduleId,
            $"Network sweep ran on {subnetList}. {attempted} address{(attempted == 1 ? " was" : "es were")} " +
            $"checked on port {DiscardPort} (discard, no reply read), of which {accepted} UDP datagram{(accepted == 1 ? "" : "s")} were " +
            $"accepted by the local IP stack and {attempted - accepted} were refused by it (EHOSTUNREACH/ENOBUFS " +
            "— the normal result when a neighbour entry for that address already exists but is unresolved, e.g. " +
            "from an earlier sweep in this same investigation). Each attempted address causes the local IP " +
            "stack to ask for that address unless the send failed before reaching the wire, so checked addresses " +
            "are potentially observable by anything on that LAN segment. No reverse-DNS or other name " +
            "resolution was performed. This also causes the seized host's own ARP/neighbour cache to gain or " +
            $"refresh an entry — resolved or (incomplete) — for each of the {attempted} checked address{(attempted == 1 ? "" : "es")} " +
            $"across {subnetList}; any entry left (incomplete) is a non-answering address ForenSight itself " +
            "created and is not evidence of prior target activity. Any device tagged active_sweep in the " +
            "resulting artifacts is one that first appeared in the cache during or after this window — that is " +
            "temporal correlation with the sweep, not proof the sweep caused it; ordinary background traffic " +
            $"in the same ~1.5s window would be indistinguishable. Timestamp: {DateTimeOffset.UtcNow:O}.");

        await Task.Delay(SettleDelay, ct);

        return new SweepOutcome(true, subnets, accepted, null);
    }

    private static SweepOutcome Skip(CollectionContext context, string moduleId, string reason)
    {
        context.Footprint.Record(FootprintKind.Network, moduleId,
            $"Network sweep did not run: {reason}. Passive ARP-cache read is the only connected-device " +
            "surface for this pass.");
        return new SweepOutcome(false, Array.Empty<SweptSubnet>(), 0, reason);
    }

    private static async Task<(int Attempted, int Accepted)> SendProbesAsync(IReadOnlyList<IPAddress> targets, CancellationToken ct)
    {
        var payload = new byte[] { 0 };
        var attempted = 0;
        var accepted = 0;
        try
        {
            using var socket = new UdpClient(AddressFamily.InterNetwork);
            foreach (var target in targets)
            {
                if (ct.IsCancellationRequested)
                    break;
                try
                {
                    attempted++;
                    await socket.SendAsync(payload, new IPEndPoint(target, DiscardPort), ct);
                    accepted++;
                }
                catch (SocketException)
                {
                }
                catch (OperationCanceledException)
                {
                    break;
                }
            }
        }
        catch (Exception)
        {
        }
        return (attempted, accepted);
    }

    private static (IReadOnlyList<IPAddress> Targets, IReadOnlyList<SweptSubnet> Subnets, bool SawTooWide, bool SawNoHostRange) EnumerateTargets()
    {
        var targets = new List<IPAddress>();
        var subnets = new List<SweptSubnet>();
        var sawTooWide = false;
        var sawNoHostRange = false;

        NetworkInterface[] interfaces;
        try
        {
            interfaces = NetworkInterface.GetAllNetworkInterfaces();
        }
        catch (NetworkInformationException)
        {
            return (targets, subnets, sawTooWide, sawNoHostRange);
        }

        foreach (var nic in interfaces)
        {
            if (nic.OperationalStatus != OperationalStatus.Up)
                continue;
            if (nic.NetworkInterfaceType is not (NetworkInterfaceType.Ethernet or NetworkInterfaceType.Wireless80211))
                continue;

            IPInterfaceProperties props;
            try
            {
                props = nic.GetIPProperties();
            }
            catch (NetworkInformationException)
            {
                continue;
            }

            foreach (var ua in props.UnicastAddresses)
            {
                if (ua.Address.AddressFamily != AddressFamily.InterNetwork)
                    continue;
                if (IsLinkLocal(ua.Address))
                    continue;

                if (ua.PrefixLength < MinAllowedPrefixLength)
                {
                    sawTooWide = true;
                    continue;
                }
                if (ua.PrefixLength > MaxHostRangePrefixLength)
                {
                    sawNoHostRange = true;
                    continue;
                }

                var cidr = ComputeCidr(ua.Address, ua.PrefixLength);
                if (subnets.Any(s => s.Cidr == cidr))
                    continue;

                subnets.Add(new SweptSubnet(cidr, nic.Name));
                targets.AddRange(EnumerateHosts(ua.Address, ua.PrefixLength));
            }
        }

        return (targets, subnets, sawTooWide, sawNoHostRange);
    }

    private static bool IsLinkLocal(IPAddress address)
    {
        var b = address.GetAddressBytes();
        return b.Length == 4 && b[0] == 169 && b[1] == 254;
    }

    private static uint ToUInt32(IPAddress address) => BinaryPrimitives.ReadUInt32BigEndian(address.GetAddressBytes());

    private static IPAddress FromUInt32(uint value)
    {
        Span<byte> bytes = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(bytes, value);
        return new IPAddress(bytes);
    }

    internal static string ComputeCidr(IPAddress address, int prefixLength)
    {
        var mask = prefixLength == 0 ? 0u : 0xFFFFFFFFu << (32 - prefixLength);
        var network = ToUInt32(address) & mask;
        return $"{FromUInt32(network)}/{prefixLength}";
    }

    internal static IEnumerable<IPAddress> EnumerateHosts(IPAddress address, int prefixLength)
    {
        if (prefixLength is < MinAllowedPrefixLength or > MaxHostRangePrefixLength)
            yield break;

        var mask = 0xFFFFFFFFu << (32 - prefixLength);
        var self = ToUInt32(address);
        var network = self & mask;
        var broadcast = network | ~mask;

        for (var host = network + 1; host < broadcast; host++)
            if (host != self)
                yield return FromUInt32(host);
    }
}
