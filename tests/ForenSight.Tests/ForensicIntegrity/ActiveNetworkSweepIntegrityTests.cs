using System.Net;
using ForenSight.Core;
using ForenSight.Modules.Common;
using Xunit;

namespace ForenSight.Tests.ForensicIntegrity;

public sealed class ActiveNetworkSweepIntegrityTests
{
    private static CollectionContext NewContext(bool activeSweep, bool labMode, string targetDir, string outputDir) => new()
    {
        TargetPath = targetDir,
        OutputDirectory = outputDir,
        Progress = new ProgressBroadcaster(),
        Footprint = new FootprintLog(),
        SidecarBaseDirectory = outputDir,
        ActiveNetworkSweepOptIn = activeSweep,
        LabMode = labMode,
    };

    [Fact]
    public async Task RunAsync_across_every_gate_outcome_writes_nothing_and_mutates_no_timestamp_in_the_target_or_output_directory()
    {
        var scratchRoot = Path.Combine(Path.GetTempPath(), "forensight-activesweep-integrity-" + Guid.NewGuid().ToString("N"));
        var targetDir = Path.Combine(scratchRoot, "target");
        var outputDir = Path.Combine(scratchRoot, "output");
        Directory.CreateDirectory(targetDir);
        Directory.CreateDirectory(outputDir);
        var markerPath = Path.Combine(targetDir, "evidence.txt");
        await File.WriteAllTextAsync(markerPath, "synthetic fixture content, not real evidence\n");

        try
        {
            await Task.Delay(1100);
            var before = FileStat.Capture(markerPath);

            await ActiveNetworkSweep.RunAsync(
                NewContext(activeSweep: false, labMode: false, targetDir, outputDir), "test.module", CancellationToken.None);

            await ActiveNetworkSweep.RunAsync(
                NewContext(activeSweep: true, labMode: true, targetDir, outputDir), "test.module", CancellationToken.None);

            var forcedTargets = new List<IPAddress> { IPAddress.Parse("192.0.2.10"), IPAddress.Parse("192.0.2.11") };
            await ActiveNetworkSweep.RunAsync(
                NewContext(activeSweep: true, labMode: false, targetDir, outputDir), "test.module", CancellationToken.None,
                forcedEnumeration: () => (forcedTargets, new List<ActiveNetworkSweep.SweptSubnet> { new("192.0.2.0/24", "en0") }, false, false),
                forcedProbeSender: (targets, _) => Task.FromResult((targets.Count, targets.Count)));

            var after = FileStat.Capture(markerPath);

            Assert.Equal(before, after);
            Assert.Equal(new[] { "evidence.txt" }, Directory.GetFiles(targetDir).Select(Path.GetFileName));
            Assert.Empty(Directory.GetFileSystemEntries(outputDir));
        }
        finally
        {
            Directory.Delete(scratchRoot, recursive: true);
        }
    }
}
