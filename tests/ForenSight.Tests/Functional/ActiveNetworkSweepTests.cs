using System.Net;
using ForenSight.Core;
using ForenSight.Modules.Common;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Self-checks for the A8 active-network-sweep helper (docs/gateways/live-ioc.md §6 Q2, LOCKED).
/// Covers the flag/Lab-Mode gate (deterministic, no network), the CIDR/host-range math
/// (deterministic, no network), and the pre/post diff + <c>discovery_method</c> tagging contract
/// (deterministic, synthetic facts) — none of these touch a real socket or interface. Real-probe
/// behavior (does it actually reach devices beyond the passive cache) is verified separately on
/// the real dev host per the CLAUDE.md Real-Host Verification Gate, not re-asserted here.
/// </summary>
public sealed class ActiveNetworkSweepTests
{
    private static CollectionContext NewContext(bool activeSweep, bool labMode) => new()
    {
        TargetPath = "/unused",
        OutputDirectory = "/unused",
        Progress = new ProgressBroadcaster(),
        Footprint = new FootprintLog(),
        SidecarBaseDirectory = "/unused",
        ActiveNetworkSweepOptIn = activeSweep,
        LabMode = labMode,
    };

    [Fact]
    public async Task Flag_off_skips_and_discloses_the_reason_never_silent()
    {
        var ctx = NewContext(activeSweep: false, labMode: false);
        var outcome = await ActiveNetworkSweep.RunAsync(ctx, "test.module", CancellationToken.None);

        Assert.False(outcome.Ran);
        Assert.Contains("flag off", outcome.SkippedReason);
        var entries = ctx.Footprint.Snapshot();
        Assert.Single(entries);
        Assert.Equal(FootprintKind.Network, entries[0].Kind);
        Assert.Contains("NOT run", entries[0].Detail);
        Assert.Contains("flag off", entries[0].Detail);
    }

    [Fact]
    public async Task Lab_mode_skips_even_with_the_flag_on_and_discloses_why()
    {
        var ctx = NewContext(activeSweep: true, labMode: true);
        var outcome = await ActiveNetworkSweep.RunAsync(ctx, "test.module", CancellationToken.None);

        Assert.False(outcome.Ran);
        Assert.Contains("non-live target", outcome.SkippedReason);
        Assert.Contains("Lab Mode", ctx.Footprint.Snapshot().Single().Detail);
    }

    [Fact]
    public void ComputeCidr_masks_a_host_address_down_to_its_network_address()
    {
        Assert.Equal("192.168.1.0/24", ActiveNetworkSweep.ComputeCidr(IPAddress.Parse("192.168.1.55"), 24));
        Assert.Equal("10.0.0.0/8", ActiveNetworkSweep.ComputeCidr(IPAddress.Parse("10.20.30.40"), 8));
        Assert.Equal("192.168.1.128/25", ActiveNetworkSweep.ComputeCidr(IPAddress.Parse("192.168.1.200"), 25));
    }

    [Fact]
    public void EnumerateHosts_on_a_slash24_excludes_network_broadcast_and_self()
    {
        var hosts = ActiveNetworkSweep.EnumerateHosts(IPAddress.Parse("192.168.1.55"), 24).ToList();

        Assert.Equal(253, hosts.Count); // 254 usable minus self
        Assert.DoesNotContain(hosts, h => h.Equals(IPAddress.Parse("192.168.1.0")));   // network
        Assert.DoesNotContain(hosts, h => h.Equals(IPAddress.Parse("192.168.1.255"))); // broadcast
        Assert.DoesNotContain(hosts, h => h.Equals(IPAddress.Parse("192.168.1.55")));  // self
        Assert.Contains(hosts, h => h.Equals(IPAddress.Parse("192.168.1.1")));
        Assert.Contains(hosts, h => h.Equals(IPAddress.Parse("192.168.1.254")));
    }

    [Fact]
    public void EnumerateHosts_on_slash31_or_slash32_yields_nothing_no_usable_other_host_range()
    {
        Assert.Empty(ActiveNetworkSweep.EnumerateHosts(IPAddress.Parse("192.168.1.1"), 31));
        Assert.Empty(ActiveNetworkSweep.EnumerateHosts(IPAddress.Parse("192.168.1.1"), 32));
    }

    [Fact]
    public void MergeAndTag_keeps_pre_existing_entries_passive_and_tags_only_new_ones_active()
    {
        var known = new Fact("test.module", "Connected Devices (ARP)", FactClassification.SystemContextMetric,
            new Dictionary<string, string?> { ["ip"] = "192.168.1.10", ["mac"] = "AA:BB:CC:DD:EE:01" });
        var newlyDiscovered = new Fact("test.module", "Connected Devices (ARP)", FactClassification.SystemContextMetric,
            new Dictionary<string, string?> { ["ip"] = "192.168.1.55", ["mac"] = "AA:BB:CC:DD:EE:99" });

        var pre = new List<Fact> { known };
        var post = new List<Fact> { known, newlyDiscovered };

        var merged = ActiveNetworkSweep.MergeAndTag(pre, post);

        Assert.Equal(2, merged.Count);
        var knownResult = Assert.Single(merged, f => f.Fields["ip"] == "192.168.1.10");
        Assert.Equal("passive_arp_cache", knownResult.Fields["discovery_method"]);
        var newResult = Assert.Single(merged, f => f.Fields["ip"] == "192.168.1.55");
        Assert.Equal("active_sweep", newResult.Fields["discovery_method"]);
    }

    [Fact]
    public void MergeAndTag_never_drops_a_pre_sweep_entry_even_if_absent_from_the_post_read()
    {
        var flaky = new Fact("test.module", "Connected Devices (ARP)", FactClassification.SystemContextMetric,
            new Dictionary<string, string?> { ["ip"] = "192.168.1.10", ["mac"] = "AA:BB:CC:DD:EE:01" });

        var merged = ActiveNetworkSweep.MergeAndTag(pre: new List<Fact> { flaky }, post: new List<Fact>());

        var only = Assert.Single(merged);
        Assert.Equal("passive_arp_cache", only.Fields["discovery_method"]);
    }

    [Fact]
    public async Task CollectConnectedDevicesAsync_tags_passive_only_when_sweep_does_not_run()
    {
        var ctx = NewContext(activeSweep: false, labMode: false);
        var passiveFacts = new List<Fact>
        {
            new("test.module", "Connected Devices (ARP)", FactClassification.SystemContextMetric,
                new Dictionary<string, string?> { ["ip"] = "192.168.1.10", ["mac"] = "AA:BB:CC:DD:EE:01" }),
        };

        var result = await ActiveNetworkSweep.CollectConnectedDevicesAsync(
            ctx, "test.module", () => Task.FromResult<IReadOnlyList<Fact>>(passiveFacts), CancellationToken.None);

        var fact = Assert.Single(result);
        Assert.Equal("passive_arp_cache", fact.Fields["discovery_method"]);
        Assert.Equal("192.168.1.10", fact.Fields["ip"]);
    }
}
