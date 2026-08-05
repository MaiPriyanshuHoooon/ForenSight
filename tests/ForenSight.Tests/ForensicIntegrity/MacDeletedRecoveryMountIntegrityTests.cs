using ForenSight.Core;
using ForenSight.Modules.Crossplatform;
using Xunit;

namespace ForenSight.Tests.ForensicIntegrity;

/// <summary>
/// Planning.md §19 forensic-integrity assertions for the Gateway #11 amendment's opt-in APFS
/// FileVault snapshot mount-and-diff tier (docs/gateways/deleted-file-recovery-filevault-
/// amendment.md §10), exercised IN-PROCESS against <see cref="MacDeletedCollector.MountOneSnapshotAndDiffAsync"/>
/// directly — not via a CLI subprocess like this suite's other fixtures. Reaching this tier
/// through the public <c>CollectAsync</c> entry point needs root (the elevation gate at the top
/// of <c>CollectAsync</c> is unconditional), and its success path needs a real macOS host with a
/// real local Time Machine snapshot — neither is available/safe on an unelevated CI host, and
/// this suite must NEVER shell out to a real <c>mount_apfs</c> (needs sudo, mutates live mount
/// state). What IS safely, deterministically testable everywhere: the "mount attempt fails"
/// degrade path — proving it touches nothing on the synthetic target and always removes its own
/// mountpoint directory, even though the mount itself never succeeded.
/// </summary>
[Collection("CliIntegrity")] // serialized with the other integrity fixtures — avoids a sibling
// out-of-process fixture's transient temp-dir churn racing this test's outer-temp before/after diff.
public sealed class MacDeletedRecoveryMountIntegrityTests : IAsyncLifetime
{
    private readonly string _scratchRoot =
        Path.Combine(Path.GetTempPath(), "forensight-mount-integrity-" + Guid.NewGuid().ToString("N"));

    private string _targetDir = null!;
    private string _outputDir = null!;
    private string _evidenceFile = null!;

    public async Task InitializeAsync()
    {
        _targetDir = Path.Combine(_scratchRoot, "target");
        _outputDir = Path.Combine(_scratchRoot, "output");
        Directory.CreateDirectory(_targetDir);
        Directory.CreateDirectory(_outputDir);

        // Synthetic fixture file only — no real case data (test-engineer mandate). Its path also
        // doubles as the fake "live mount point" the diff logic would compare against.
        _evidenceFile = Path.Combine(_targetDir, "evidence.txt");
        await File.WriteAllTextAsync(_evidenceFile, "synthetic fixture content, not real evidence\n");

        // Let filesystem timestamp granularity settle before the "before" snapshot.
        await Task.Delay(1100);
    }

    public Task DisposeAsync()
    {
        try { Directory.Delete(_scratchRoot, recursive: true); }
        catch { /* best-effort cleanup of our own scratch dir */ }
        return Task.CompletedTask;
    }

    /// <summary>
    /// The headline Priority-5 assertion: even when the mount attempt itself fails, the module (a)
    /// never touches the synthetic target (size/atime/mtime/ctime all unchanged, no new files),
    /// (b) creates its mountpoint scratch directory ONLY under --output (never under the target),
    /// and (c) removes that directory before returning — the `finally` holds on the failure path,
    /// not just the success path.
    ///
    /// Skipped on any host where <c>/sbin/mount_apfs</c> actually exists (real macOS): calling
    /// this method there would shell out to the REAL binary, which the test-engineering
    /// constraints for this gateway explicitly forbid regardless of elevation (needs sudo, would
    /// touch live host mount state even on a permission-denied failure). Exercised instead on any
    /// host where that path is absent — <c>SafeRunAsync</c>'s own binary-not-found guard fails the
    /// "mount" before any process is ever spawned, which is itself a real, legitimate degrade path
    /// this module must handle cleanly.
    /// </summary>
    [Fact]
    public async Task Mount_failure_path_never_touches_the_target_and_always_removes_its_mountpoint_directory()
    {
        if (File.Exists("/sbin/mount_apfs"))
            return; // real macOS: would shell out to the real binary — forbidden by this gateway's test constraints.

        var before = FileStat.Capture(_evidenceFile);
        var outerTempBefore = SnapshotTopLevel(Path.GetTempPath(), _scratchRoot);

        var footprint = new FootprintLog();
        var context = new CollectionContext
        {
            TargetPath = _targetDir,
            OutputDirectory = _outputDir,
            Progress = new ProgressBroadcaster(),
            Footprint = footprint,
            HostOs = HostOs.MacOS,
        };

        var facts = await MacDeletedCollector.MountOneSnapshotAndDiffAsync(
            "crossplatform.deletedfiles", context, _targetDir, null, "synthetic-snapshot-name", CancellationToken.None);

        Assert.Empty(facts);

        // (a) target completely untouched — no write, no timestamp mutation.
        var after = FileStat.Capture(_evidenceFile);
        Assert.Equal(before, after);
        Assert.Equal(new[] { "evidence.txt" }, Directory.GetFileSystemEntries(_targetDir).Select(Path.GetFileName));

        // (b) + (c): the mountpoint dir only ever lives under --output, and is gone by the time
        // this returns — the finally ran even though the mount attempt failed.
        Assert.Empty(Directory.GetFileSystemEntries(_outputDir));

        // No stray scratch directory leaked anywhere else either (OS temp, minus our own root).
        var outerTempAfter = SnapshotTopLevel(Path.GetTempPath(), _scratchRoot);
        Assert.Equal(outerTempBefore, outerTempAfter);

        // The failure is disclosed, not swallowed silently.
        Assert.Contains(footprint.Snapshot(), e =>
            e.Detail.Contains("mount") && (e.Detail.Contains("FAILED") || e.Detail.Contains("not found at its expected absolute path")));
    }

    private static HashSet<string> SnapshotTopLevel(string dir, string exclude) =>
        Directory.EnumerateFileSystemEntries(dir)
            .Where(e => !string.Equals(e, exclude, StringComparison.Ordinal))
            .Select(Path.GetFileName)
            .Where(n => n is not null)
            .Select(n => n!)
            .Where(n => !n.StartsWith("clr-debug-pipe-", StringComparison.Ordinal))
            .Where(n => !n.StartsWith("dotnet-diagnostic-", StringComparison.Ordinal))
            .ToHashSet(StringComparer.Ordinal);
}
