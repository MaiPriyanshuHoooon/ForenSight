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
        // Raw block devices / volumes: no file atime to touch.
        ["using var vol = new FileStream(volumePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);"] = "raw volume (Windows NTFS path)",
        ["openHashWorkerStream: () => new FileStream(volumePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite),"] = "raw volume (Windows NTFS path)",
        ["using var dev = new FileStream(openDevice, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);"] = "raw device, macOS only",
        ["using var dev = new FileStream(device, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);"] = "raw block device (ext4/btrfs/xfs deleted-file readers)",
        ["using var stream = new FileStream(device, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);"] = "raw block device first sector",
        // Operator-supplied sidecar inputs and the tool's own scratch/output: not target files.
        ["foreach (var raw in File.ReadLines(path))"] = "sidecar OUI / GeoIP tables shipped with the tool",
        ["var externalJson = File.ReadAllText(overridePath);"] = "operator catalogue override sidecar",
        ["await using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 1 << 20,"] = "memory-acquirer sidecar binary",
        ["using (var src = new FileStream(sidecarPath!, FileMode.Open, FileAccess.Read))"] = "memory-acquirer sidecar binary",
        ["using (var src = new FileStream(Path.Combine(sidecarBaseDirectory, SidecarFolder, slot, file), FileMode.Open, FileAccess.Read, FileShare.Read))"] = "PDF-render sidecar helper",
        ["using (var fs = new FileStream(copy, FileMode.Open, FileAccess.Read, FileShare.Read))"] = "hash of the tool's own scratch copy",
        ["var bytes = await File.ReadAllBytesAsync(raw, ct);"] = "tool's own PDF-render scratch output",
        ["await using var fs = new FileStream("] = "hash of the tool's own RAM image output (ImageHasher)",
        ["using var stream = new FileStream(filePath, FileMode.Open, FileAccess.Read,"] = "Windows-only Authenticode verification",
        // Constant procfs/sysfs reads.
        ["using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);"] = "TryReadMeminfo, only ever called with /proc/meminfo",
        ["var value = File.ReadAllText(flag).Trim();"] = "sysfs queue/rotational flag",
        ["try { backingFiles.Add(File.ReadAllText(loop).Trim()); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { complete = false; }"] = "sysfs loop/backing_file",
    };

    private static readonly Regex PlainRead = new(
        @"File\.(ReadLines|ReadAllText|ReadAllLines|ReadAllBytes|OpenRead|OpenText|Open|ReadLinesAsync|ReadAllTextAsync|ReadAllLinesAsync|ReadAllBytesAsync)\(" +
        @"|new FileStream\(|new StreamReader\((path|\w*Path)\b");

    [Fact]
    public void Linux_capable_collectors_read_target_files_only_through_ReadOnlyOpen()
    {
        var offenders = new List<string>();
        foreach (var sub in new[] { "linux", "crossplatform", "common" })
        foreach (var file in Directory.EnumerateFiles(Path.Combine(RepoRoot(), "src", "ForenSight.Modules", sub), "*.cs"))
        {
            if (Path.GetFileName(file) == "ReadOnlyOpen.cs" || Path.GetFileName(file) == "UnlockedFileReader.cs") continue; // the helpers themselves
            var n = 0;
            foreach (var raw in File.ReadLines(file))
            {
                n++;
                var line = raw.Trim();
                if (line.StartsWith("//") || !PlainRead.IsMatch(line)) continue;
                if (line.Contains("ReadOnlyOpen.") || line.Contains("UnlockedFileReader.")) continue;
                if (line.Contains("FileMode.Create") || line.Contains("FileAccess.Write")) continue; // a write, not a target read
                if (line.Contains("\"/proc") || line.Contains("\"/sys")) continue;
                if (AllowedPlainReads.ContainsKey(line)) continue;
                offenders.Add($"{sub}/{Path.GetFileName(file)}:{n}: {line}");
            }
        }
        Assert.True(offenders.Count == 0, "Plain target reads (use ReadOnlyOpen):\n" + string.Join("\n", offenders));
    }

    [Fact]
    public void Fallback_scope_counts_only_its_own_flow_and_discloses_on_throw()
    {
        if (!OperatingSystem.IsLinux()) return; // disclosure is Linux-only
        var log = new ForenSight.Core.FootprintLog();
        using (var outer = ReadOnlyOpen.BeginFallbackScope(log, "m.outer"))
        {
            using (var inner = ReadOnlyOpen.BeginFallbackScope(log, "m.inner"))
                ReadOnlyOpen.NoteFallback();
            Assert.Equal(1, outer.Count); // a nested scope also counts toward its parent
        }
        Assert.Single(log.Snapshot(), e => e.ModuleId == "m.inner");
        Assert.Single(log.Snapshot(), e => e.ModuleId == "m.outer");

        // Two modules in parallel: each is told only its own count, and a throw still discloses.
        var log2 = new ForenSight.Core.FootprintLog();
        var gate = new Barrier(2);
        Task Module(string id, int n, bool boom) => Task.Run(async () =>
        {
            using var _ = ReadOnlyOpen.BeginFallbackScope(log2, id);
            gate.SignalAndWait();
            for (var i = 0; i < n; i++) { ReadOnlyOpen.NoteFallback(); await Task.Yield(); }
            if (boom) throw new InvalidOperationException();
        });
        var a = Module("m.a", 3, boom: true);
        var b = Module("m.b", 5, boom: false);
        Assert.ThrowsAsync<InvalidOperationException>(() => a).GetAwaiter().GetResult();
        b.GetAwaiter().GetResult();
        Assert.Contains(log2.Snapshot(), e => e.ModuleId == "m.a" && e.Detail.StartsWith("3 file(s)"));
        Assert.Contains(log2.Snapshot(), e => e.ModuleId == "m.b" && e.Detail.StartsWith("5 file(s)"));
    }

    [Fact]
    public void ReadOnlyOpen_counts_a_fallback_for_a_non_EPERM_noatime_failure_when_plain_open_works()
    {
        if (!OperatingSystem.IsLinux()) return;
        // /proc rejects O_NOATIME on some kernels (not EPERM-specific); either outcome must keep the read working and the count must match what Open reported.
        var before = ReadOnlyOpen.NoAtimeFallbackCount;
        using var s = ReadOnlyOpen.Open("/proc/self/stat", out var fellBack);
        Assert.Equal(fellBack ? before + 1 : before, ReadOnlyOpen.NoAtimeFallbackCount);
    }

    [Fact]
    public void ReadOnlyOpen_refuses_directory_and_fifo_with_the_File_exception_types()
    {
        if (!OperatingSystem.IsLinux()) return;
        var dir = Path.Combine(Path.GetTempPath(), "fs-ro-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            Assert.Throws<UnauthorizedAccessException>(() => ReadOnlyOpen.Open(dir));

            var fifo = Path.Combine(dir, "pipe");
            var mk = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("mkfifo") { ArgumentList = { fifo } })!;
            mk.WaitForExit();
            Assert.Equal(0, mk.ExitCode);
            var t = Task.Run(() => Assert.Throws<IOException>(() => ReadOnlyOpen.Open(fifo)));
            Assert.True(t.Wait(TimeSpan.FromSeconds(10)), "opening a FIFO must not block");

            Assert.Throws<FileNotFoundException>(() => ReadOnlyOpen.Open(Path.Combine(dir, "missing")));

            var link = Path.Combine(dir, "link"); // symlinks stay followed (resolv.conf style)
            var real = Path.Combine(dir, "real");
            File.WriteAllText(real, "x");
            File.CreateSymbolicLink(link, real);
            using var s = ReadOnlyOpen.Open(link);
            Assert.Equal(1, s.Length);
        }
        finally { Directory.Delete(dir, recursive: true); }
    }

    private static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "ForenSight.sln")))
            dir = dir.Parent;
        return dir?.FullName ?? throw new InvalidOperationException("repo root not found");
    }
}
