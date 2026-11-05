using ForenSight.Core;
using ForenSight.Modules.Mobile.Ios;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>The refused-output rules and the failed-run footprint search, over synthetic temp folders only.</summary>
public sealed class OutputRefusalAndFootprintSearchTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "fs-m1-" + Guid.NewGuid().ToString("N"));
    public void Dispose() { try { Directory.Delete(_root, true); } catch (IOException) { } }

    private string Put(string relative, DateTime? at = null)
    {
        var f = Path.Combine(_root, relative.Replace('/', Path.DirectorySeparatorChar));   // native separators, so the returned path compares equal on Windows
        Directory.CreateDirectory(Path.GetDirectoryName(f)!);
        File.WriteAllText(f, "{}");
        if (at is { } t) File.SetLastWriteTimeUtc(f, t);
        return f;
    }

    [Fact]
    public void A_refused_output_root_is_never_searched()
    {
        var since = DateTime.UtcNow.AddMinutes(-1);
        Assert.Null(ScanRunner.FindPartialFootprint("/", "Applications", since));
        Assert.Null(ScanRunner.FindPartialFootprint(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Desktop", since));
    }

    [Fact]
    public void Only_this_runs_case_folder_and_one_run_stamp_level_are_searched()
    {
        var since = DateTime.UtcNow.AddMinutes(-1);
        Put("OTHER-CASE/footprint.json");
        Put("SYN-1/deep/er/footprint.json");
        Put("SYN-1/footprint.json", since.AddHours(-1));   // an older run's
        Assert.Null(ScanRunner.FindPartialFootprint(_root, "SYN-1", since));
        var stamped = Put("SYN-1/20261106T000000Z/footprint.json");
        Assert.Equal(stamped, ScanRunner.FindPartialFootprint(_root, "SYN-1", since));
        Assert.Null(ScanRunner.FindPartialFootprint(_root, null, since));
        Assert.Null(ScanRunner.FindPartialFootprint(_root, "MISSING", since));
    }

    [Theory]
    [InlineData("/Volumes")]
    [InlineData("/mnt")]
    [InlineData("/media")]
    [InlineData("/System/Volumes/Data")]
    [InlineData("/System/Volumes")]
    [InlineData("/System")]
    public void Mount_areas_and_their_ancestors_are_refused(string path) => Assert.NotNull(RunIdentity.RefuseOutput(path));

    [Theory]
    [InlineData("/Volumes/EVIDENCE/cases")]
    [InlineData("/mnt/usb/cases")]
    public void A_folder_on_a_mounted_drive_is_accepted(string path) => Assert.Null(RunIdentity.RefuseOutput(path));

    [Fact]
    public void A_case_variant_of_a_users_folder_is_refused_where_the_filesystem_ignores_case()
    {
        if (OperatingSystem.IsLinux()) return;   // ext4 is case-sensitive: /users is a different folder
        Assert.NotNull(RunIdentity.RefuseOutput(OperatingSystem.IsWindows() ? "C:\\users" : "/users"));
    }

    [Fact]
    public void A_symlink_to_a_home_folder_is_refused()
    {
        if (OperatingSystem.IsWindows()) return;   // symlink creation needs a privilege there
        Directory.CreateDirectory(_root);
        var link = Path.Combine(_root, "looks-harmless");
        File.CreateSymbolicLink(link, Environment.GetFolderPath(Environment.SpecialFolder.UserProfile));
        Assert.NotNull(RunIdentity.RefuseOutput(link));
        Assert.Null(RunIdentity.RefuseOutput(Path.Combine(_root, "real-out")));
    }

    private sealed class NoSeek(byte[] b) : MemoryStream(b) { public override bool CanSeek => false; public override long Length => throw new NotSupportedException(); }

    [Fact]
    public void A_non_seekable_backup_stream_is_refused_before_its_length_is_read() =>
        Assert.Throws<InvalidDataException>(() => BackupDecryptor.DecryptCbcTo(new byte[32], new NoSeek(new byte[32]), Stream.Null, null));
}
