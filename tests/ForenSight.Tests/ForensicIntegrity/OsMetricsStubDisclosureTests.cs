using ForenSight.Core;
using ForenSight.Modules.Crossplatform;
using Xunit;

namespace ForenSight.Tests.ForensicIntegrity;

/// <summary>
/// The OS Artifacts module is registered and selectable on all three OSes, but only the macOS
/// sub-collector is built. On the Windows VM (2026-08-15) it therefore ran, returned zero facts and
/// wrote NOTHING to the footprint — so the report showed an empty OS Artifacts section that reads as
/// "this machine has no installed applications, users or network configuration". A stub and a bare
/// host must never look the same. This pins the disclosure for every OS whose sub-collector is a stub.
/// </summary>
public sealed class OsMetricsStubDisclosureTests
{
    [Theory]
    [InlineData(HostOs.Windows)]
    [InlineData(HostOs.Linux)]
    public async Task An_unimplemented_os_metrics_sub_collector_says_so_instead_of_returning_a_silent_zero(HostOs hostOs)
    {
        var footprint = new FootprintLog();
        var context = new CollectionContext
        {
            TargetPath = hostOs == HostOs.Windows ? "C:" : "/",
            OutputDirectory = Path.GetTempPath(),
            Progress = new ProgressBroadcaster(),
            Footprint = footprint,
            HostOs = hostOs,
        };

        var facts = await new OsMetricsModule().CollectAsync(context, CancellationToken.None);

        Assert.Empty(facts);
        var disclosure = Assert.Single(footprint.Snapshot(), e => e.Detail.Contains("NOT IMPLEMENTED"));
        Assert.Contains("NOT a finding about the target", disclosure.Detail);
    }
}
