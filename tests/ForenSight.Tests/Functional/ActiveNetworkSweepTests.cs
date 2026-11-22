using System.Net;
using ForenSight.Core;
using ForenSight.Modules.Common;
using Xunit;

namespace ForenSight.Tests.Functional;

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
        Assert.Contains("not run", entries[0].Detail);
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

        Assert.Equal(253, hosts.Count);
        Assert.DoesNotContain(hosts, h => h.Equals(IPAddress.Parse("192.168.1.0")));
        Assert.DoesNotContain(hosts, h => h.Equals(IPAddress.Parse("192.168.1.255")));
        Assert.DoesNotContain(hosts, h => h.Equals(IPAddress.Parse("192.168.1.55")));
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
            ctx, "test.module", () => Task.FromResult<IReadOnlyList<Fact>?>(passiveFacts), CancellationToken.None);

        var fact = Assert.Single(result);
        Assert.Equal("passive_arp_cache", fact.Fields["discovery_method"]);
        Assert.Equal("192.168.1.10", fact.Fields["ip"]);
    }

    [Fact]
    public async Task CollectConnectedDevicesAsync_default_posture_facts_match_the_passive_read_field_for_field()
    {
        var ctx = NewContext(activeSweep: false, labMode: false);
        var passiveFacts = new List<Fact>
        {
            new("test.module", "Connected Devices (ARP)", FactClassification.SystemContextMetric,
                new Dictionary<string, string?> { ["ip"] = "192.168.1.10", ["mac"] = "AA:BB:CC:DD:EE:01", ["hostname"] = "printer" }),
            new("test.module", "Connected Devices (ARP)", FactClassification.SystemContextMetric,
                new Dictionary<string, string?> { ["ip"] = "192.168.1.20", ["mac"] = "AA:BB:CC:DD:EE:02", ["hostname"] = null }),
        };

        var result = await ActiveNetworkSweep.CollectConnectedDevicesAsync(
            ctx, "test.module", () => Task.FromResult<IReadOnlyList<Fact>?>(passiveFacts), CancellationToken.None);

        Assert.Equal(passiveFacts.Count, result.Count);
        for (var i = 0; i < passiveFacts.Count; i++)
        {
            Assert.Equal(passiveFacts[i].ModuleId, result[i].ModuleId);
            Assert.Equal(passiveFacts[i].SubArtifact, result[i].SubArtifact);
            Assert.Equal(passiveFacts[i].Classification, result[i].Classification);
            Assert.Equal(passiveFacts[i].Fields.Count + 1, result[i].Fields.Count);
            foreach (var (key, value) in passiveFacts[i].Fields)
                Assert.Equal(value, result[i].Fields[key]);
            Assert.Equal("passive_arp_cache", result[i].Fields["discovery_method"]);
        }
    }

    [Fact]
    public async Task CollectConnectedDevicesAsync_stays_passive_only_when_lab_mode_and_flag_are_both_on()
    {
        var ctx = NewContext(activeSweep: true, labMode: true);
        var passiveFacts = new List<Fact>
        {
            new("test.module", "Connected Devices (ARP)", FactClassification.SystemContextMetric,
                new Dictionary<string, string?> { ["ip"] = "192.168.1.10", ["mac"] = "AA:BB:CC:DD:EE:01" }),
        };

        var result = await ActiveNetworkSweep.CollectConnectedDevicesAsync(
            ctx, "test.module", () => Task.FromResult<IReadOnlyList<Fact>?>(passiveFacts), CancellationToken.None);

        var fact = Assert.Single(result);
        Assert.Equal("passive_arp_cache", fact.Fields["discovery_method"]);
    }

    [Fact]
    public void MergeAndTag_tags_a_reused_ip_with_a_new_mac_as_a_genuinely_new_active_entry()
    {
        var original = new Fact("test.module", "Connected Devices (ARP)", FactClassification.SystemContextMetric,
            new Dictionary<string, string?> { ["ip"] = "192.168.1.10", ["mac"] = "AA:BB:CC:DD:EE:01" });
        var sameIpDifferentMac = new Fact("test.module", "Connected Devices (ARP)", FactClassification.SystemContextMetric,
            new Dictionary<string, string?> { ["ip"] = "192.168.1.10", ["mac"] = "AA:BB:CC:DD:EE:99" });

        var merged = ActiveNetworkSweep.MergeAndTag(pre: new List<Fact> { original }, post: new List<Fact> { original, sameIpDifferentMac });

        Assert.Equal(2, merged.Count);
        var originalResult = Assert.Single(merged, f => f.Fields["mac"] == "AA:BB:CC:DD:EE:01");
        Assert.Equal("passive_arp_cache", originalResult.Fields["discovery_method"]);
        var newResult = Assert.Single(merged, f => f.Fields["mac"] == "AA:BB:CC:DD:EE:99");
        Assert.Equal("active_sweep", newResult.Fields["discovery_method"]);
    }

    [Fact]
    public async Task RunAsync_records_footprint_naming_the_cidr_and_datagram_count_when_probes_are_sent()
    {
        var ctx = NewContext(activeSweep: true, labMode: false);
        var targets = new List<IPAddress> { IPAddress.Parse("192.0.2.10"), IPAddress.Parse("192.0.2.11"), IPAddress.Parse("192.0.2.12") };

        var outcome = await ActiveNetworkSweep.RunAsync(ctx, "test.module", CancellationToken.None,
            forcedEnumeration: () => (targets, new List<ActiveNetworkSweep.SweptSubnet> { new("192.0.2.0/24", "en0") }, false, false),
            forcedProbeSender: (t, _) => Task.FromResult((t.Count, t.Count)));

        Assert.True(outcome.Ran);
        Assert.Equal(3, outcome.DatagramsSent);
        var entry = Assert.Single(ctx.Footprint.Snapshot());
        Assert.Equal(FootprintKind.Network, entry.Kind);
        Assert.Contains("192.0.2.0/24 on en0", entry.Detail);
        Assert.Contains("3 addresses were checked", entry.Detail);
        Assert.Contains("3 UDP datagrams were accepted", entry.Detail);
        Assert.Contains("ran", entry.Detail);
    }

    [Fact]
    public async Task RunAsync_records_the_disclosure_before_the_settle_delay_even_when_cancellation_fires_mid_delay()
    {
        var ctx = NewContext(activeSweep: true, labMode: false);
        var targets = new List<IPAddress> { IPAddress.Parse("192.0.2.10") };
        using var cts = new CancellationTokenSource();

        var task = ActiveNetworkSweep.RunAsync(ctx, "test.module", cts.Token,
            forcedEnumeration: () => (targets, new List<ActiveNetworkSweep.SweptSubnet> { new("192.0.2.0/24", "en0") }, false, false),
            forcedProbeSender: (t, _) =>
            {
                cts.Cancel();
                return Task.FromResult((t.Count, t.Count));
            });

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => task);

        var entry = Assert.Single(ctx.Footprint.Snapshot());
        Assert.Equal(FootprintKind.Network, entry.Kind);
        Assert.Contains("192.0.2.0/24", entry.Detail);
        Assert.Contains("1 address was checked", entry.Detail);
        Assert.Contains("1 UDP datagram were accepted", entry.Detail);
    }

    [Fact]
    public async Task RunAsync_prefix_too_wide_skip_reports_that_reason_and_not_no_host_range()
    {
        var ctx = NewContext(activeSweep: true, labMode: false);
        var outcome = await ActiveNetworkSweep.RunAsync(ctx, "test.module", CancellationToken.None,
            forcedEnumeration: () => (Array.Empty<IPAddress>(), Array.Empty<ActiveNetworkSweep.SweptSubnet>(), true, false));

        Assert.False(outcome.Ran);
        Assert.Contains("prefix too wide", outcome.SkippedReason);
        Assert.DoesNotContain("no usable host range", outcome.SkippedReason);
        var entry = Assert.Single(ctx.Footprint.Snapshot());
        Assert.Contains("prefix too wide", entry.Detail);
    }

    [Fact]
    public async Task RunAsync_no_host_range_skip_reports_that_reason_and_not_prefix_too_wide()
    {
        var ctx = NewContext(activeSweep: true, labMode: false);
        var outcome = await ActiveNetworkSweep.RunAsync(ctx, "test.module", CancellationToken.None,
            forcedEnumeration: () => (Array.Empty<IPAddress>(), Array.Empty<ActiveNetworkSweep.SweptSubnet>(), false, true));

        Assert.False(outcome.Ran);
        Assert.Contains("no usable host range", outcome.SkippedReason);
        Assert.DoesNotContain("prefix too wide", outcome.SkippedReason);
        var entry = Assert.Single(ctx.Footprint.Snapshot());
        Assert.Contains("no usable host range", entry.Detail);
    }

    [Fact]
    public async Task RunAsync_when_both_too_wide_and_no_host_range_are_seen_prefix_too_wide_takes_priority()
    {
        var ctx = NewContext(activeSweep: true, labMode: false);
        var outcome = await ActiveNetworkSweep.RunAsync(ctx, "test.module", CancellationToken.None,
            forcedEnumeration: () => (Array.Empty<IPAddress>(), Array.Empty<ActiveNetworkSweep.SweptSubnet>(), true, true));

        Assert.Contains("prefix too wide", outcome.SkippedReason);
    }

    [Fact]
    public async Task RunAsync_no_eligible_interface_skip_when_neither_prefix_flag_was_seen()
    {
        var ctx = NewContext(activeSweep: true, labMode: false);
        var outcome = await ActiveNetworkSweep.RunAsync(ctx, "test.module", CancellationToken.None,
            forcedEnumeration: () => (Array.Empty<IPAddress>(), Array.Empty<ActiveNetworkSweep.SweptSubnet>(), false, false));

        Assert.False(outcome.Ran);
        Assert.Contains("no eligible interface", outcome.SkippedReason);
        var entry = Assert.Single(ctx.Footprint.Snapshot());
        Assert.Contains("no eligible interface", entry.Detail);
    }

    [Fact]
    public async Task RunAsync_refuses_when_the_1024_address_hard_cap_is_exceeded_and_never_sends_a_probe()
    {
        var ctx = NewContext(activeSweep: true, labMode: false);
        var tooMany = Enumerable.Range(0, 1025).Select(_ => (IPAddress)IPAddress.Parse("192.0.2.1")).ToList();

        var outcome = await ActiveNetworkSweep.RunAsync(ctx, "test.module", CancellationToken.None,
            forcedEnumeration: () => (tooMany, new List<ActiveNetworkSweep.SweptSubnet> { new("10.0.0.0/22", "en0") }, false, false),
            forcedProbeSender: (_, _) => throw new InvalidOperationException("must not probe once the hard cap is tripped"));


        Assert.False(outcome.Ran);
        Assert.Contains("cap exceeded", outcome.SkippedReason);
        Assert.Contains("1024", outcome.SkippedReason);
        var entry = Assert.Single(ctx.Footprint.Snapshot());
        Assert.Contains("cap exceeded", entry.Detail);
    }

    [Fact]
    public async Task RunAsync_discloses_every_probed_address_even_when_the_stack_refuses_most_of_the_sends()
    {
        var ctx = NewContext(activeSweep: true, labMode: false);
        var targets = Enumerable.Range(3, 13).Select(i => IPAddress.Parse($"172.20.10.{i}")).ToList();

        var outcome = await ActiveNetworkSweep.RunAsync(ctx, "test.module", CancellationToken.None,
            forcedEnumeration: () => (targets, new List<ActiveNetworkSweep.SweptSubnet> { new("172.20.10.0/28", "en0") }, false, false),
            forcedProbeSender: (t, _) => Task.FromResult((t.Count, 1)));

        Assert.True(outcome.Ran);
        var entry = Assert.Single(ctx.Footprint.Snapshot());
        Assert.Contains("13 addresses were checked", entry.Detail);
        Assert.Contains("1 UDP datagram were accepted", entry.Detail);
        Assert.Contains("12 were refused", entry.Detail);
        Assert.Contains("for each of the 13 checked addresses", entry.Detail);
    }

    [Fact]
    public void EnumerateHosts_on_slash8_or_slash16_yields_nothing_prefix_too_wide_to_enumerate()
    {
        Assert.Empty(ActiveNetworkSweep.EnumerateHosts(IPAddress.Parse("10.0.0.5"), 8));
        Assert.Empty(ActiveNetworkSweep.EnumerateHosts(IPAddress.Parse("172.16.5.5"), 16));
    }

    [Fact]
    public async Task CollectConnectedDevicesAsync_failed_pre_read_yields_nothing_and_discloses_the_failure()
    {
        var ctx = NewContext(activeSweep: false, labMode: false);

        var result = await ActiveNetworkSweep.CollectConnectedDevicesAsync(
            ctx, "test.module", () => Task.FromResult<IReadOnlyList<Fact>?>(null), CancellationToken.None);

        Assert.Empty(result);
        Assert.Contains(ctx.Footprint.Snapshot(), e => e.Detail.Contains("ARP cache could not be read before the sweep"));
    }

    [Fact]
    public void MergeAndTag_is_never_asked_to_diff_against_a_failed_read_the_caller_short_circuits_first()
    {
        var known = new Fact("test.module", "Connected Devices (ARP)", FactClassification.SystemContextMetric,
            new Dictionary<string, string?> { ["ip"] = "192.168.1.10", ["mac"] = "AA:BB:CC:DD:EE:01" });

        var merged = ActiveNetworkSweep.MergeAndTag(pre: new List<Fact>(), post: new List<Fact> { known });

        var only = Assert.Single(merged);
        Assert.Equal("active_sweep", only.Fields["discovery_method"]);
    }

    [Fact]
    public async Task RunAsync_zero_attempted_probes_skips_instead_of_claiming_a_run()
    {
        var ctx = NewContext(activeSweep: true, labMode: false);
        var targets = new List<IPAddress> { IPAddress.Parse("192.0.2.10") };

        var outcome = await ActiveNetworkSweep.RunAsync(ctx, "test.module", CancellationToken.None,
            forcedEnumeration: () => (targets, new List<ActiveNetworkSweep.SweptSubnet> { new("192.0.2.0/24", "en0") }, false, false),
            forcedProbeSender: (_, _) => Task.FromResult((0, 0)));

        Assert.False(outcome.Ran);
        Assert.Equal(0, outcome.DatagramsSent);
        Assert.Contains("no datagram attempted", outcome.SkippedReason);
        var entry = Assert.Single(ctx.Footprint.Snapshot());
        Assert.DoesNotContain("RAN", entry.Detail);
    }

    [Fact]
    public async Task RunAsync_records_the_ran_disclosure_with_the_true_partial_count_when_the_prober_recovers_from_a_non_socket_exception()
    {
        var ctx = NewContext(activeSweep: true, labMode: false);
        var targets = new List<IPAddress>
        {
            IPAddress.Parse("192.0.2.10"), IPAddress.Parse("192.0.2.11"), IPAddress.Parse("192.0.2.12"),
        };

        var outcome = await ActiveNetworkSweep.RunAsync(ctx, "test.module", CancellationToken.None,
            forcedEnumeration: () => (targets, new List<ActiveNetworkSweep.SweptSubnet> { new("192.0.2.0/24", "en0") }, false, false),
            forcedProbeSender: async (t, _) =>
            {
                var attempted = 0;
                var accepted = 0;
                try
                {
                    foreach (var target in t)
                    {
                        attempted++;
                        if (attempted == 2)
                            throw new ObjectDisposedException("socket");
                        accepted++;
                        await Task.Yield();
                    }
                }
                catch (ObjectDisposedException)
                {
                }
                return (attempted, accepted);
            });

        Assert.True(outcome.Ran);
        Assert.Equal(1, outcome.DatagramsSent);
        var entry = Assert.Single(ctx.Footprint.Snapshot());
        Assert.Contains("ran", entry.Detail);
        Assert.Contains("2 addresses were checked", entry.Detail);
        Assert.Contains("1 UDP datagram were accepted", entry.Detail);
    }
}
