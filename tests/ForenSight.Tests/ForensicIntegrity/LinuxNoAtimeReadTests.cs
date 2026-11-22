using System.Text.RegularExpressions;
using ForenSight.Modules.Common;
using Xunit;

namespace ForenSight.Tests.ForensicIntegrity;

/// <summary>Linux target reads must go through ReadOnlyOpen (O_NOATIME) so a sweep never trips relatime.</summary>
public class LinuxNoAtimeReadTests
{
    [Fact]
    public void ReadOnlyOpen_helpers_leave_atime_unchanged_when_atime_is_older_than_mtime()
    {
        if (!OperatingSystem.IsLinux()) return; // O_NOATIME is Linux-only

        var path = Path.Combine(Path.GetTempPath(), "fs-noatime-" + Guid.NewGuid().ToString("N"));
        try
        {
            File.WriteAllText(path, "line1\nline2\n");
            var atime = DateTime.UtcNow.AddDays(-3);
            File.SetLastWriteTimeUtc(path, DateTime.UtcNow.AddDays(-1)); // atime < mtime: the relatime trigger
            File.SetLastAccessTimeUtc(path, atime);
            var before = File.GetLastAccessTimeUtc(path);

            Assert.Equal(new[] { "line1", "line2" }, ReadOnlyOpen.ReadLines(path).ToArray());
            Assert.Equal("line1\nline2\n", ReadOnlyOpen.ReadAllText(path));
            Assert.Equal(12, ReadOnlyOpen.ReadAllBytes(path).Length);
            Assert.Equal(2, ReadOnlyOpen.ReadAllLines(path).Length);
            Assert.Equal("line1", ReadOnlyOpen.ReadLines(path).Take(1).Single());

            Assert.Equal(before, File.GetLastAccessTimeUtc(path));
        }
        finally { File.Delete(path); }
    }

    // Exact trimmed line content -> reason it may stay a plain read.
    private static readonly Dictionary<string, string> AllowedPlainReads = new()
    {
        ["foreach (var line in File.ReadLines(mounts))"] = "mounts is the constant /proc/mounts",
        ["? File.ReadLines(path) // procfs/sysfs: plain read by design"] = "ReadTargetLines branch taken only for /proc and /sys",
        ["using var stream = synthetic ? new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete) : ReadOnlyOpen.Open(path); // procfs: plain open"] = "plain branch only for /proc and /sys",
        ["using var _ = File.OpenRead(path);"] = "whiteout probe: open only, never reads, and must see the raw ENXIO",
    };

    [Fact]
    public void Linux_collectors_read_target_files_only_through_ReadOnlyOpen()
    {
        var dir = Path.Combine(RepoRoot(), "src", "ForenSight.Modules", "linux");
        var plain = new Regex(@"File\.(ReadLines|ReadAllText|ReadAllLines|ReadAllBytes|OpenRead)\(|new FileStream\([^)]*FileMode\.Open, FileAccess\.Read");
        var offenders = new List<string>();
        foreach (var file in Directory.EnumerateFiles(dir, "*.cs"))
        {
            var n = 0;
            foreach (var raw in File.ReadLines(file))
            {
                n++;
                var line = raw.Trim();
                if (line.StartsWith("//") || !plain.IsMatch(line)) continue;
                if (line.Contains("\"/proc") || line.Contains("\"/sys")) continue;
                if (AllowedPlainReads.ContainsKey(line)) continue;
                offenders.Add($"{Path.GetFileName(file)}:{n}: {line}");
            }
        }
        Assert.True(offenders.Count == 0, "Plain target reads (use ReadOnlyOpen):\n" + string.Join("\n", offenders));
    }

    private static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "ForenSight.sln")))
            dir = dir.Parent;
        return dir?.FullName ?? throw new InvalidOperationException("repo root not found");
    }
}
