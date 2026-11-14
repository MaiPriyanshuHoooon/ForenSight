using ForenSight.Core;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>The process-wide iCloud materialization switch: set once on macOS, never touched elsewhere, failure disclosed not thrown.</summary>
public sealed class DatalessMaterializationTests
{
    [Fact]
    public void The_policy_call_is_made_exactly_once_on_macOS_however_many_scans_run()
    {
        var calls = 0;
        var policy = new DatalessMaterialization(isMacOS: true, () => { Interlocked.Increment(ref calls); return 0; });
        var lines = Enumerable.Range(0, 16).AsParallel().Select(_ => policy.Disable()).ToList();
        Assert.Equal(1, calls);
        Assert.All(lines, l => Assert.Equal("macOS: dataless (cloud-only) file materialization disabled for this process — no read can trigger an iCloud download.", l));
    }

    [Fact]
    public void Off_macOS_it_is_a_no_op()
    {
        var calls = 0;
        var policy = new DatalessMaterialization(isMacOS: false, () => { calls++; return 0; });
        Assert.Null(policy.Disable());
        Assert.Equal(0, calls);
    }

    [Fact]
    public void A_failed_call_is_disclosed_and_the_scan_continues()
    {
        var policy = new DatalessMaterialization(isMacOS: true, () => 22);
        Assert.StartsWith("macOS: FAILED to disable dataless (cloud-only) file materialization (setiopolicy_np errno 22)", policy.Disable());
        Assert.Contains("unavailable", new DatalessMaterialization(true, () => throw new EntryPointNotFoundException()).Disable());
    }

    [Fact]
    public void The_real_call_succeeds_on_this_mac()
    {
        if (!OperatingSystem.IsMacOS()) { Assert.Null(DatalessMaterialization.Process.Disable()); return; }
        Assert.StartsWith("macOS: dataless (cloud-only) file materialization disabled", DatalessMaterialization.Process.Disable());
    }
}
