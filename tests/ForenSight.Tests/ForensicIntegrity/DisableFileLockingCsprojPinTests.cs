using System.Runtime.InteropServices;
using ForenSight.Modules.Common;
using Xunit;

namespace ForenSight.Tests.ForensicIntegrity;

/// <summary>
/// The target-read lock problem is fixed by <see cref="UnlockedFileReader"/> — a per-handle
/// <c>open(2)</c> on Unix — NOT by the process-wide <c>System.IO.DisableFileLocking</c> switch that
/// an earlier round shipped in the Cli/Gui csprojs. That switch also stripped advisory
/// serialization from the tool's OWN writes (report.html, facts.json, the licence high-water mark),
/// where two runs sharing an output directory would interleave into a torn evidence report instead
/// of failing loudly. These tests pin both halves: the global hammer stays out, and the scoped
/// reader genuinely does what the hammer was brought in for.
/// </summary>
public class TargetReadLockingTests
{
    [Theory]
    [InlineData("src/ForenSight.Cli/ForenSight.Cli.csproj")]
    [InlineData("src/ForenSight.Gui/ForenSight.Gui.csproj")]
    public void Shipping_projects_do_not_reintroduce_the_process_wide_file_locking_switch(string relativeCsprojPath)
    {
        var csproj = Path.Combine(RepoRoot(), relativeCsprojPath);
        Assert.True(File.Exists(csproj), $"expected project file at {csproj}");

        Assert.DoesNotContain("System.IO.DisableFileLocking", File.ReadAllText(csproj));
    }

    [Fact]
    public void Unlocked_reader_reads_a_file_another_handle_holds_exclusively()
    {
        using var dir = new TempDirectory();
        var path = Path.Combine(dir.Path, "History");
        var expected = new byte[] { 0x53, 0x51, 0x4C, 0x69, 0x74, 0x65, 0x20, 0x66 };
        File.WriteAllBytes(path, expected);

        using var exclusive = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None);

        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
            Assert.Throws<IOException>(() => new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete));

        using var stream = UnlockedFileReader.OpenRead(path);
        var actual = new byte[expected.Length];
        stream.ReadExactly(actual);

        Assert.Equal(expected, actual);
    }

    private static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "ForenSight.sln")))
            dir = dir.Parent;
        Assert.NotNull(dir);
        return dir!.FullName;
    }
}
