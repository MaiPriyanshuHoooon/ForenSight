using ForenSight.Core;
using ForenSight.Modules.Common;
using Xunit;

namespace ForenSight.Tests.Functional;

public sealed class ExternalIpProbeTests
{
    private static CollectionContext NewContext(bool externalIp) => new()
    {
        TargetPath = "/unused",
        OutputDirectory = "/unused",
        Progress = new ProgressBroadcaster(),
        Footprint = new FootprintLog(),
        SidecarBaseDirectory = "/unused",
        ExternalIpOptIn = externalIp,
    };

    [Fact]
    public async Task Flag_off_makes_no_request_and_discloses_that_it_was_deliberate()
    {
        var ctx = NewContext(externalIp: false);

        // No network stub needed: the guard returns before any HttpClient is constructed, so a
        // machine that IS online must still produce a null here — that is the whole point of net-1.
        Assert.Null(await ExternalIpProbe.TryGetAsync("test.module", "External IP", ctx, CancellationToken.None));

        var entry = Assert.Single(ctx.Footprint.Snapshot());
        Assert.Equal(FootprintKind.Network, entry.Kind);
        Assert.Contains("was not run", entry.Detail);
        Assert.Contains("--external-ip", entry.Detail);
        Assert.Contains("No outbound request", entry.Detail);
        // The blank must never read as a finding about the target.
        Assert.Contains("not a finding", entry.Detail);
        Assert.DoesNotContain("ipify", entry.Detail);
    }

    [Fact]
    public void Settings_table_reports_the_lookup_off_by_default_and_on_when_opted_in()
    {
        Assert.Equal(ScanSettings.StateOff,
            ScanSettings.Describe(NewContext(externalIp: false))
                .Single(s => s.Name.StartsWith("External IP Lookup", StringComparison.Ordinal)).State);

        Assert.Equal(ScanSettings.StateOn,
            ScanSettings.Describe(NewContext(externalIp: true))
                .Single(s => s.Name.StartsWith("External IP Lookup", StringComparison.Ordinal)).State);
    }
}
