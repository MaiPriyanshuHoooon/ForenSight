using System.Runtime.InteropServices;
using ForenSight.Modules.Common;
using Xunit;

namespace ForenSight.Tests.ForensicIntegrity;

/// <summary>Pins that the process-wide DisableFileLocking hammer stays out of the shipping csprojs, and pins UnlockedFileReader's real per-OS ceiling.</summary>
/// <remarks>Unix reads through an exclusive handle via open(2); Windows cannot and throws IOException, which callers disclose — asserting otherwise would encode a fix that does not exist.</remarks>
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
    public void Unlocked_reader_reads_through_an_exclusive_handle_on_unix_and_is_denied_on_windows()
    {
        using var dir = new TempDirectory();
        var path = Path.Combine(dir.Path, "History");
        var expected = new byte[] { 0x53, 0x51, 0x4C, 0x69, 0x74, 0x65, 0x20, 0x66 };
        File.WriteAllBytes(path, expected);

        using var exclusive = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None);

        if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
        {
            Assert.Throws<IOException>(() => UnlockedFileReader.OpenRegular(path));
            return;
        }

        Assert.Throws<IOException>(() => new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete));

        using var stream = UnlockedFileReader.OpenRegular(path);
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
