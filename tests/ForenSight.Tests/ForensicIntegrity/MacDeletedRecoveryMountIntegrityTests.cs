using ForenSight.Core;
using ForenSight.Modules.Crossplatform;
using Xunit;

namespace ForenSight.Tests.ForensicIntegrity;

/// <summary>
/// Planning.md §19 forensic-integrity assertions for the Gateway #11 amendment's opt-in APFS
/// FileVault snapshot mount-and-diff tier (docs/decisions/deleted-file-recovery-filevault-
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

        var (facts, truncated) = await MacDeletedCollector.MountOneSnapshotAndDiffAsync(
            "crossplatform.deletedfiles", context, _targetDir, null, "synthetic-snapshot-name",
            TimeSpan.FromMinutes(5), new HashSet<string>(StringComparer.Ordinal), CancellationToken.None);

        Assert.Empty(facts);
        Assert.False(truncated);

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
            .Where(n => !string.Equals(n, TempDirectory.SandboxName, StringComparison.Ordinal))
            .Where(n => !n.StartsWith("clr-debug-pipe-", StringComparison.Ordinal))
            .Where(n => !n.StartsWith("dotnet-diagnostic-", StringComparison.Ordinal))
            .ToHashSet(StringComparer.Ordinal);

    // ---- WalkAndDiffSnapshot: the walk/diff core exercised DIRECTLY against two real directories,
    // no mount_apfs, no root — this is the coverage the self-skipping test above cannot provide on
    // real macOS (F1/F2/F10 would NOT have been caught without these).

    /// <summary>F1: a directory symlink inside the "snapshot" pointing OUTSIDE it (simulating a
    /// mounted external drive) must never be followed — nothing under it may ever be reported,
    /// whether or not it happens to be absent from "live" too.</summary>
    [Fact]
    public void WalkAndDiffSnapshot_never_follows_a_directory_symlink_out_of_the_snapshot()
    {
        if (OperatingSystem.IsWindows())
            return; // symlink creation semantics differ; POSIX fixture.

        var root = Path.Combine(Path.GetTempPath(), "forensight-walkdiff-f1-" + Guid.NewGuid().ToString("N"));
        var snapshotDir = Path.Combine(root, "snapshot");
        var liveDir = Path.Combine(root, "live");
        var externalDir = Path.Combine(root, "external-mounted-drive"); // stands in for a DIFFERENT live volume
        Directory.CreateDirectory(snapshotDir);
        Directory.CreateDirectory(liveDir);
        Directory.CreateDirectory(externalDir);

        // One genuine deletion, directly in the snapshot (present in snapshot, absent live).
        File.WriteAllText(Path.Combine(snapshotDir, "genuinely-deleted.txt"), "x");

        // A directory symlink inside the snapshot pointing OUTSIDE it, at files that are NOT part of
        // this volume's snapshot at all.
        File.WriteAllText(Path.Combine(externalDir, "unrelated.txt"), "x");
        Directory.CreateSymbolicLink(Path.Combine(snapshotDir, "archive"), externalDir);

        try
        {
            var result = MacDeletedCollector.WalkAndDiffSnapshot(
                "crossplatform.deletedfiles", snapshotDir, liveDir, snapshotDir, "synthetic-snapshot",
                TimeSpan.FromMinutes(5), new HashSet<string>(StringComparer.Ordinal), CancellationToken.None);

            var paths = result.Facts.Select(f => f.Fields["path"]).ToList();
            Assert.Contains("/genuinely-deleted.txt", paths);
            Assert.DoesNotContain(paths, p => p!.Contains("unrelated", StringComparison.Ordinal));
            Assert.DoesNotContain(paths, p => p!.Contains("archive", StringComparison.Ordinal));
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    /// <summary>F2: a live path under an unreadable (no-execute) parent directory is genuinely still
    /// there — File.Exists/Directory.Exists would collapse the EACCES into `false` and fabricate a
    /// deletion. WalkAndDiffSnapshot must emit NO fact for it and count it as undeterminable instead.</summary>
    [Fact]
    public void WalkAndDiffSnapshot_emits_no_fact_when_the_live_parent_is_unreadable()
    {
        if (OperatingSystem.IsWindows() || Environment.IsPrivilegedProcess)
            return; // POSIX permission fixture; root bypasses the permission check entirely.

        var root = Path.Combine(Path.GetTempPath(), "forensight-walkdiff-f2-" + Guid.NewGuid().ToString("N"));
        var snapshotDir = Path.Combine(root, "snapshot");
        var liveDir = Path.Combine(root, "live");
        Directory.CreateDirectory(Path.Combine(snapshotDir, "blocked"));
        File.WriteAllText(Path.Combine(snapshotDir, "blocked", "secret.txt"), "x"); // present in the snapshot

        var liveBlocked = Path.Combine(liveDir, "blocked");
        Directory.CreateDirectory(liveBlocked);
        File.WriteAllText(Path.Combine(liveBlocked, "secret.txt"), "still here, just unreadable"); // STILL LIVE

        try
        {
            File.SetUnixFileMode(liveBlocked, UnixFileMode.None); // no read, no execute: EACCES on any lookup inside

            var result = MacDeletedCollector.WalkAndDiffSnapshot(
                "crossplatform.deletedfiles", snapshotDir, liveDir, snapshotDir, "synthetic-snapshot",
                TimeSpan.FromMinutes(5), new HashSet<string>(StringComparer.Ordinal), CancellationToken.None);

            Assert.Empty(result.Facts); // under-report, never fabricate
            Assert.True(result.Undeterminable > 0);
        }
        finally
        {
            File.SetUnixFileMode(liveBlocked, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            Directory.Delete(root, recursive: true);
        }
    }

    /// <summary>F10: the SAME shared reportedPaths set across two calls (simulating two snapshots,
    /// newest-first) must dedupe — the older "snapshot" must not re-report a path the newer one
    /// already reported.</summary>
    [Fact]
    public void WalkAndDiffSnapshot_deduplicates_the_same_path_across_two_calls_sharing_reportedPaths()
    {
        var root = Path.Combine(Path.GetTempPath(), "forensight-walkdiff-f10-" + Guid.NewGuid().ToString("N"));
        var newerSnap = Path.Combine(root, "newer");
        var olderSnap = Path.Combine(root, "older");
        var liveDir = Path.Combine(root, "live");
        Directory.CreateDirectory(newerSnap);
        Directory.CreateDirectory(olderSnap);
        Directory.CreateDirectory(liveDir);
        File.WriteAllText(Path.Combine(newerSnap, "deleted.txt"), "x");
        File.WriteAllText(Path.Combine(olderSnap, "deleted.txt"), "x"); // same relative path, both snapshots

        try
        {
            var reported = new HashSet<string>(StringComparer.Ordinal);
            var newerResult = MacDeletedCollector.WalkAndDiffSnapshot(
                "crossplatform.deletedfiles", newerSnap, liveDir, newerSnap, "newer-snapshot",
                TimeSpan.FromMinutes(5), reported, CancellationToken.None);
            var olderResult = MacDeletedCollector.WalkAndDiffSnapshot(
                "crossplatform.deletedfiles", olderSnap, liveDir, olderSnap, "older-snapshot",
                TimeSpan.FromMinutes(5), reported, CancellationToken.None);

            Assert.Single(newerResult.Facts);
            Assert.Empty(olderResult.Facts); // already reported by the newer snapshot — not duplicated
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }
}
