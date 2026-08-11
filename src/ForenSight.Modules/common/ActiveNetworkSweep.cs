using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using ForenSight.Core;

namespace ForenSight.Modules.Common;

/// <summary>
/// OS-agnostic implementation of the Live/IoC §0.2 active subnet sweep (docs/gateways/live-ioc.md
/// §6 Q2, LOCKED). No raw ARP crafting: it sends one UDP datagram per candidate host to a closed
/// discard port so the OS's own IP stack performs ARP resolution as a side effect, then hands the
/// re-read of the passive ARP cache back to the caller for diffing. Never reads a reply. Never
/// performs reverse-DNS or any other name resolution — LAN-local only (locked constraint).
///
/// Shared by all three per-OS Live/IoC collectors — each keeps owning its own passive-cache read
/// + parser (<c>CollectArpAsync</c>/<c>CollectArp</c>); this type owns only the flag/eligibility
/// gate, the probe emission, the settle wait, and the pre/post diff + <c>discovery_method</c>
/// tagging that is identical regardless of OS.
/// </summary>
internal static class ActiveNetworkSweep
{
    private const int MaxSweptAddresses = 1024;
    private const int MinAllowedPrefixLength = 24;
    private const int DiscardPort = 9;
    private static readonly TimeSpan SettleDelay = TimeSpan.FromMilliseconds(1500);

    internal readonly record struct SweepOutcome(bool Ran, IReadOnlyList<string> SubnetsCidr, int DatagramsSent, string? SkippedReason);

    /// <summary>
    /// Runs the whole sub-artifact: reads the passive ARP cache via <paramref name="readPassiveArpCache"/>
    /// once as the pre-sweep baseline, and — only when the flag is on, the target is the live host,
    /// and at least one eligible /24-or-narrower IPv4 interface exists — probes the subnet(s), waits
    /// for the cache to settle, re-reads the SAME passive path, and diffs. Every fact returned carries
    /// a <c>discovery_method</c> field: <c>passive_arp_cache</c> for anything present before the sweep,
    /// <c>active_sweep</c> for anything that only appeared afterward. Always footprint-discloses why
    /// the sweep ran or was skipped — never a silent no-op.
    /// </summary>
    public static async Task<IReadOnlyList<Fact>> CollectConnectedDevicesAsync(
        CollectionContext context,
        string moduleId,
        Func<Task<IReadOnlyList<Fact>>> readPassiveArpCache,
        CancellationToken ct)
    {
        var pre = await readPassiveArpCache();

        var outcome = await RunAsync(context, moduleId, ct);
        if (!outcome.Ran)
            return Tag(pre, "passive_arp_cache");

        var post = await readPassiveArpCache();
        return MergeAndTag(pre, post);
    }

    /// <summary>Everything <see cref="CollectConnectedDevicesAsync"/> does with a pre- and
    /// post-sweep passive read, pulled out so it is unit-testable with synthetic facts instead of
    /// a real probe run. A device present pre-sweep stays <c>passive_arp_cache</c> even if it is
    /// also in <paramref name="post"/>; only a device that is NEW in <paramref name="post"/> is
    /// <c>active_sweep</c> — an entry that legitimately vanished between reads is not dropped.</summary>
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

    /// <summary>Gate + probe stage only (no ARP read). Always footprint-logs the outcome —
    /// which reason it skipped for, or the CIDR(s)/datagram count/timestamp when it ran.</summary>
    internal static async Task<SweepOutcome> RunAsync(CollectionContext context, string moduleId, CancellationToken ct)
    {
        if (!context.ActiveNetworkSweepOptIn)
            return Skip(context, moduleId, "flag off — --active-network-sweep was not set");

        if (context.LabMode)
            return Skip(context, moduleId,
                "non-live target — Lab Mode targets a mounted image/export, not the live host; sweeping " +
                "would probe the examiner's own LAN and misattribute discovered devices to the seized device");

        var (targets, subnets, sawEligibleInterface) = EnumerateTargets(context, moduleId);

        if (targets.Count == 0)
            return Skip(context, moduleId, sawEligibleInterface
                ? "prefix too wide — every eligible interface's subnet is wider than /24 (would emit too " +
                  "many packets); refused, not attempted"
                : "no eligible interface — no Up, non-loopback, non-tunnel, non-link-local IPv4 interface " +
                  "with a /24-or-narrower prefix was found");

        if (targets.Count > MaxSweptAddresses)
            return Skip(context, moduleId,
                $"cap exceeded — {targets.Count} candidate addresses exceeds the {MaxSweptAddresses}-address " +
                "hard cap (belt-and-suspenders alongside the /24 prefix limit)");

        var sent = await SendProbesAsync(targets, ct);

        await Task.Delay(SettleDelay, ct);

        context.Footprint.Record(FootprintKind.Network, moduleId,
            $"Live/IoC active sweep RAN: subnet(s) {string.Join(", ", subnets)} swept, {sent} UDP datagram(s) " +
            $"emitted to port {DiscardPort} (discard, no reply read) — these packets reached machines beyond " +
            "the seized host and are observable by anything on that LAN segment. No reverse-DNS or other " +
            $"name resolution was performed. Timestamp: {DateTimeOffset.UtcNow:O}.");

        return new SweepOutcome(true, subnets, sent, null);
    }

    private static SweepOutcome Skip(CollectionContext context, string moduleId, string reason)
    {
        context.Footprint.Record(FootprintKind.Network, moduleId,
            $"Live/IoC active sweep NOT run — {reason}. Passive ARP-cache read is the only connected-device " +
            "surface for this pass.");
        return new SweepOutcome(false, Array.Empty<string>(), 0, reason);
    }

    private static async Task<int> SendProbesAsync(IReadOnlyList<IPAddress> targets, CancellationToken ct)
    {
        var payload = new byte[] { 0 };
        var sent = 0;
        try
        {
            using var socket = new UdpClient(AddressFamily.InterNetwork);
            foreach (var target in targets)
            {
                try
                {
                    await socket.SendAsync(payload, new IPEndPoint(target, DiscardPort), ct);
                    sent++;
                }
                catch (SocketException)
                {
                    // One unreachable/refused host degrades that one probe, never the sweep (§4).
                }
            }
        }
        catch (SocketException)
        {
            // Socket could not be created at all (e.g. sandboxed/no network capability) — degrade
            // to whatever was already sent (0) rather than throw.
        }
        return sent;
    }

    private static (IReadOnlyList<IPAddress> Targets, IReadOnlyList<string> Subnets, bool SawEligibleInterface) EnumerateTargets(
        CollectionContext context, string moduleId)
    {
        var targets = new List<IPAddress>();
        var subnets = new List<string>();
        var sawEligibleInterface = false;

        NetworkInterface[] interfaces;
        try
        {
            interfaces = NetworkInterface.GetAllNetworkInterfaces();
        }
        catch (NetworkInformationException)
        {
            return (targets, subnets, sawEligibleInterface);
        }

        foreach (var nic in interfaces)
        {
            if (nic.OperationalStatus != OperationalStatus.Up)
                continue;
            if (nic.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel or NetworkInterfaceType.Ppp)
                continue;
            if (nic.Name.StartsWith("utun", StringComparison.OrdinalIgnoreCase) ||
                nic.Name.StartsWith("tun", StringComparison.OrdinalIgnoreCase))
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

                sawEligibleInterface = true;

                if (ua.PrefixLength < MinAllowedPrefixLength || ua.PrefixLength > 32)
                    continue;

                var cidr = ComputeCidr(ua.Address, ua.PrefixLength);
                if (subnets.Contains(cidr))
                    continue; // already queued via another interface sharing the subnet

                subnets.Add(cidr);
                targets.AddRange(EnumerateHosts(ua.Address, ua.PrefixLength));
            }
        }

        return (targets, subnets, sawEligibleInterface);
    }

    private static bool IsLinkLocal(IPAddress address)
    {
        var b = address.GetAddressBytes();
        return b.Length == 4 && b[0] == 169 && b[1] == 254;
    }

    private static uint ToUInt32(IPAddress address)
    {
        var b = address.GetAddressBytes();
        return (uint)((b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3]);
    }

    private static IPAddress FromUInt32(uint value) =>
        new(new[] { (byte)(value >> 24), (byte)(value >> 16), (byte)(value >> 8), (byte)value });

    // internal (not private): lets a synthetic test cover the CIDR/host-range math directly,
    // without needing a real NetworkInterface — see ActiveNetworkSweepTests.
    internal static string ComputeCidr(IPAddress address, int prefixLength)
    {
        var mask = prefixLength == 0 ? 0u : 0xFFFFFFFFu << (32 - prefixLength);
        var network = ToUInt32(address) & mask;
        return $"{FromUInt32(network)}/{prefixLength}";
    }

    internal static IEnumerable<IPAddress> EnumerateHosts(IPAddress address, int prefixLength)
    {
        if (prefixLength is < MinAllowedPrefixLength or > 30)
            yield break; // /31 and /32 have no usable other-host range

        var mask = 0xFFFFFFFFu << (32 - prefixLength);
        var self = ToUInt32(address);
        var network = self & mask;
        var broadcast = network | ~mask;

        for (var host = network + 1; host < broadcast; host++)
            if (host != self)
                yield return FromUInt32(host);
    }
}
