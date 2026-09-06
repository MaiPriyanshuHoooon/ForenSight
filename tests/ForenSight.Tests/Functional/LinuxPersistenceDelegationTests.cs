using ForenSight.Core;
using ForenSight.Modules.Linux;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Step 7 of the Linux round-one noise pass (2026-09-06): crossplatform.liveioc's Persistence
/// (Live Snapshot) systemd-unit rows delegate to linux.artifacts' own dedicated systemd-unit
/// collector when it is also in the run — same ModuleIdsInRun idiom as the Podman Upper Layer
/// delegation. /etc/systemd/system does not exist on this dev host, so CollectPersistence's other
/// sub-scans (autostart, cron, shell profiles) naturally return nothing here regardless of the
/// delegation decision — these tests assert the decision itself, not real unit-file content.
/// </summary>
public sealed class LinuxPersistenceDelegationTests
{
    private static CollectionContext Ctx(FootprintLog footprint, System.Collections.Generic.HashSet<string> moduleIdsInRun, bool labMode = true) => new()
    {
        TargetPath = "/tmp",
        OutputDirectory = Path.GetTempPath(),
        Progress = new ProgressBroadcaster(),
        Footprint = footprint,
        HostOs = HostOs.Linux,
        ModuleIdsInRun = moduleIdsInRun,
        LabMode = labMode,
    };

    [Fact]
    public void Systemd_unit_rows_stand_down_when_linux_artifacts_also_ran()
    {
        var footprint = new FootprintLog();
        var ctx = Ctx(footprint, new() { "crossplatform.liveioc", "linux.artifacts" });

        LinuxLiveIocCollector.CollectPersistence("crossplatform.liveioc", ctx);

        Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("Persistence (Live Snapshot)")
            && e.Detail.Contains("Systemd Unit") && e.Detail.Contains(LinuxLiveIocCollector.SystemdUnitOwnerModule));
    }

    /// <summary>The fallback is ALWAYS "emit the full set", never "emit nothing" — a scan that
    /// selects crossplatform.liveioc WITHOUT linux.artifacts must still get the systemd-unit surface.</summary>
    [Fact]
    public void Systemd_unit_rows_are_collected_here_when_linux_artifacts_did_not_run()
    {
        var footprint = new FootprintLog();
        var ctx = Ctx(footprint, new() { "crossplatform.liveioc" });

        LinuxLiveIocCollector.CollectPersistence("crossplatform.liveioc", ctx);

        Assert.DoesNotContain(footprint.Snapshot(), e => e.Detail.Contains("Systemd Unit' rows are NOT collected"));
    }

    /// <summary>linux.artifacts runs on EVERY scan including plain Live Triage (it is not a Lab-tier
    /// module), so unlike the Podman delegation this has no "only in combined sweeps" exception.</summary>
    [Fact]
    public void The_delegation_does_not_require_lab_mode()
    {
        var footprint = new FootprintLog();
        var ctx = Ctx(footprint, new() { "crossplatform.liveioc", "linux.artifacts" }, labMode: false);

        LinuxLiveIocCollector.CollectPersistence("crossplatform.liveioc", ctx);

        Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains(LinuxLiveIocCollector.SystemdUnitOwnerModule));
    }
}
