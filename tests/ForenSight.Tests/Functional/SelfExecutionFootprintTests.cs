using ForenSight.Core;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Planning.md §4 honest-footprint disclosure. The macOS branch shipped for months as a
/// "no census has been run" placeholder; these assert the real 2026-08-27 census reached the
/// report and, just as importantly, that the paragraph still names what it could NOT verify.
/// </summary>
public sealed class SelfExecutionFootprintTests
{
    private static string Detail()
    {
        var footprint = new FootprintLog();
        ScanRunner.RecordSelfExecutionFootprint(footprint, "/some/target");
        return Assert.Single(footprint.Snapshot(), e => e.ModuleId == "scan").Detail;
    }

    [Fact]
    public void MacOS_names_the_unified_log_as_the_execution_record()
    {
        if (!OperatingSystem.IsMacOS())
            return; // this census text only makes a claim about macOS hosts

        var detail = Detail();
        Assert.DoesNotContain("no equivalent census has been run", detail);
        Assert.Contains("UNIFIED LOG", detail);
        // The recovery command an examiner would actually run.
        Assert.Contains("log show --predicate", detail);
        Assert.Contains("/var/db/diagnostics", detail);
    }

    [Fact]
    public void MacOS_still_names_what_the_census_could_not_verify()
    {
        if (!OperatingSystem.IsMacOS())
            return;

        var detail = Detail();
        // A census that lists only what it found reads as a clean bill of health. It is not one.
        Assert.Contains("NOT VERIFIED", detail);
        Assert.Contains("analyticsd", detail);
        Assert.Contains("SystemPolicyConfiguration", detail);
        Assert.Contains(".fseventsd", detail);
        Assert.Contains("NOT a claim that they are clean", detail);
    }

    [Fact]
    public void Every_host_discloses_where_the_traces_land()
    {
        // True on all three censused branches: the operator must know the traces land on the
        // RUNNING machine, which on a live triage is the evidence itself.
        if (OperatingSystem.IsMacOS() || OperatingSystem.IsWindows() || OperatingSystem.IsLinux())
            Assert.Contains("these traces land on the machine this process RUNS on", Detail());
    }
}
