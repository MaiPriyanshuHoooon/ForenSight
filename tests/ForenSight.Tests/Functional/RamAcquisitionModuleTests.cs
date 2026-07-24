using ForenSight.Core;
using ForenSight.Modules.Crossplatform;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Self-checks for Gateway #7 Per-OS RAM Acquisition (docs/gateways/ram-acquisition.md, Option C)
/// at the module-dispatch level: the §6 Q6 opt-in gate, runtime OS gating, the honest
/// "acquirer not provisioned" degrade on Windows/Linux (the real state of every host right now —
/// no AVML/WinPmem binary is checked into this repo), and the macOS honest-unsupported physical
/// path + real §8.2 logical volatile-state collection (this dev host IS Apple Silicon, so that
/// branch is hardware-verified, not a fixture).
/// </summary>
public sealed class RamAcquisitionModuleTests
{
    [Fact]
    public async Task OptIn_off_returns_zero_facts_and_discloses_the_skip()
    {
        using var target = new TempDirectory();
        using var output = new TempDirectory();
        using var sidecar = new TempDirectory();
        var footprint = new FootprintLog();
        var module = new RamAcquisitionModule();

        var facts = await module.CollectAsync(Context(target, output, sidecar, footprint, HostOsDetector.Current, captureRam: false), CancellationToken.None);

        Assert.Empty(facts);
        Assert.Contains(footprint.Snapshot(), e =>
            e.Detail.Contains("capture NOT run") && e.Detail.Contains("opt-in only"));
    }

    [Fact]
    public async Task Unsupported_host_returns_empty_before_any_opt_in_check_or_disclosure()
    {
        using var target = new TempDirectory();
        using var output = new TempDirectory();
        using var sidecar = new TempDirectory();
        var footprint = new FootprintLog();
        var module = new RamAcquisitionModule();

        // Even with the flag ON, an unsupported host (HostOs.Unknown isn't in SupportedOs) must
        // short-circuit to empty before ever touching the opt-in/disclosure logic — same runtime
        // OS-gating precedent as every other collector module (§4).
        var facts = await module.CollectAsync(Context(target, output, sidecar, footprint, HostOs.Unknown, captureRam: true), CancellationToken.None);

        Assert.Empty(facts);
        Assert.Empty(footprint.Snapshot());
    }

    [Fact]
    public async Task Windows_forced_with_no_acquirer_provisioned_degrades_honestly_never_throws()
    {
        using var target = new TempDirectory();
        using var output = new TempDirectory();
        using var sidecar = new TempDirectory(); // empty — no acquirers/winpmem.exe anywhere
        var footprint = new FootprintLog();
        var module = new RamAcquisitionModule();

        var facts = await module.CollectAsync(Context(target, output, sidecar, footprint, HostOs.Windows, captureRam: true), CancellationToken.None);

        var manifest = Assert.Single(facts, f => f.SubArtifact == "RAM Capture Manifest");
        Assert.Equal("true", manifest.Fields["degraded"]);
        Assert.Equal("false", manifest.Fields["driver_or_module_loaded"]);
        Assert.Contains("not provisioned", manifest.Fields["degraded_reason"]);
        Assert.Null(manifest.Fields["destination_path"]);
        Assert.Null(manifest.Fields["byte_count"]);
        Assert.Null(manifest.Fields["sha256"]);
        // Never a throw, never a fake image — nothing landed under --output.
        Assert.Empty(Directory.GetFileSystemEntries(output.Path));
    }

    [Fact]
    public async Task Linux_forced_with_no_acquirer_provisioned_degrades_honestly_never_throws()
    {
        using var target = new TempDirectory();
        using var output = new TempDirectory();
        using var sidecar = new TempDirectory(); // empty — no acquirers/avml anywhere
        var footprint = new FootprintLog();
        var module = new RamAcquisitionModule();

        var facts = await module.CollectAsync(Context(target, output, sidecar, footprint, HostOs.Linux, captureRam: true), CancellationToken.None);

        var manifest = Assert.Single(facts, f => f.SubArtifact == "RAM Capture Manifest");
        Assert.Equal("true", manifest.Fields["degraded"]);
        Assert.Equal("false", manifest.Fields["driver_or_module_loaded"]);
        Assert.Contains("not provisioned", manifest.Fields["degraded_reason"]);
        Assert.Empty(Directory.GetFileSystemEntries(output.Path));
    }

    [Fact]
    public async Task MacOs_real_run_emits_the_honest_unsupported_manifest_and_real_82_logical_facts()
    {
        using var target = new TempDirectory();
        using var output = new TempDirectory();
        using var sidecar = new TempDirectory();
        var footprint = new FootprintLog();
        var module = new RamAcquisitionModule();

        var facts = await module.CollectAsync(Context(target, output, sidecar, footprint, HostOsDetector.Current, captureRam: true), CancellationToken.None);

        if (HostOsDetector.Current != HostOs.MacOS)
            return; // this assertion only makes sense on the real hardware-verified OS (this dev host)

        var manifest = Assert.Single(facts, f => f.SubArtifact == "RAM Capture Manifest");
        Assert.Equal("MacOS", manifest.Fields["os"]);
        Assert.Contains("physical RAM image not supported on Apple Silicon", manifest.Fields["mechanism"]);
        Assert.Equal("true", manifest.Fields["degraded"]);
        Assert.Equal("false", manifest.Fields["driver_or_module_loaded"]);
        Assert.Contains("not supported on this platform", manifest.Fields["degraded_reason"]);
        Assert.Null(manifest.Fields["destination_path"]);

        // The §8.2 logical volatile-state collector is the macOS DELIVERABLE and is real on this
        // Apple-Silicon host — these facts must come from an actual vm_stat/memory_pressure/
        // sysctl/system_profiler run, not a stub.
        Assert.Contains(facts, f => f.SubArtifact == "Memory Statistics");

        // §0.1: collectors never score.
        Assert.All(facts, f => Assert.Null(f.Severity));

        // No physical image file — the macOS path never writes anything under --output.
        Assert.Empty(Directory.GetFileSystemEntries(output.Path));
    }

    // ---- helpers ----

    private static CollectionContext Context(
        TempDirectory target, TempDirectory output, TempDirectory sidecar, FootprintLog footprint, HostOs os, bool captureRam) =>
        new()
        {
            TargetPath = target.Path,
            OutputDirectory = output.Path,
            Progress = new ProgressBroadcaster(),
            Footprint = footprint,
            SidecarBaseDirectory = sidecar.Path,
            HostOs = os,
            CaptureRamOptIn = captureRam,
        };
}
