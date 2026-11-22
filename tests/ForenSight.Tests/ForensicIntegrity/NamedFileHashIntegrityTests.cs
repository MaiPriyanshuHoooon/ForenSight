using System.Diagnostics;
using ForenSight.Core;
using ForenSight.Modules.Common;
using Xunit;

namespace ForenSight.Tests.ForensicIntegrity;

/// <summary>Hash Collected Files reads target bytes: it must not change a file's times, must not wait on a pipe, and must not open this scan's own output.</summary>
public sealed class NamedFileHashIntegrityTests
{
    private sealed class Emitter(params Fact[] facts) : ICollectorModule
    {
        public string Id => "test.emitter";
        public string DisplayName => "Emitter";
        public IReadOnlySet<HostOs> SupportedOs { get; } = new HashSet<HostOs> { HostOs.Windows, HostOs.MacOS, HostOs.Linux };
        public Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken cancellationToken) => Task.FromResult<IReadOnlyList<Fact>>(facts);
    }

    private static Fact Download(string path) => new("test.emitter", "Downloads", FactClassification.SystemContextMetric, new Dictionary<string, string?> { ["target_path"] = path });

    private static Task<ScanRunResult> RunAsync(string target, string output, params Fact[] facts) =>
        ScanRunner.RunAsync(new Emitter(facts), Array.Empty<IAnalyzerModule>(), target, output, false, new ProgressBroadcaster(), new FootprintLog(), CancellationToken.None,
            licenseGate: UnenforcedLicenseGate.Instance, displayTimeZone: "UTC", saveCaseDatabase: false, hashCollectedFiles: true, namedFileHasher: NamedFileHasher.Run);

    private static string Skips(ScanRunResult r) => r.FootprintEntries.Single(e => e.Detail.StartsWith("Hash Collected Files, files not read", StringComparison.Ordinal)).Detail;

    [Fact]
    public async Task Reading_a_file_does_not_change_its_modification_or_change_time()
    {
        if (OperatingSystem.IsWindows())
            return;
        using var scratch = new TempDirectory();
        var target = Directory.CreateDirectory(Path.Combine(scratch.Path, "target")).FullName;
        var file = Path.Combine(target, "evidence.bin");
        File.WriteAllBytes(file, new byte[200_000]);
        var before = FileStat.Capture(file);

        var result = await RunAsync(target, Path.Combine(scratch.Path, "out"), Download(file));

        Assert.True(result.Facts.Single().Fields.ContainsKey("file_sha256"));
        var after = FileStat.Capture(file);
        Assert.Equal(before.MtimeEpoch, after.MtimeEpoch);
        Assert.Equal(before.CtimeEpoch, after.CtimeEpoch);
        Assert.Equal(before.SizeBytes, after.SizeBytes);
        if (OperatingSystem.IsLinux())
            Assert.Equal(before.AtimeEpoch, after.AtimeEpoch); // O_NOATIME
    }

    [Fact]
    public async Task A_named_pipe_is_never_waited_on_and_is_counted_as_special()
    {
        if (OperatingSystem.IsWindows())
            return;
        using var scratch = new TempDirectory();
        var target = Directory.CreateDirectory(Path.Combine(scratch.Path, "target")).FullName;
        var fifo = Path.Combine(target, "pipe");
        var psi = new ProcessStartInfo("/usr/bin/mkfifo") { UseShellExecute = false };
        psi.ArgumentList.Add(fifo);
        using (var p = Process.Start(psi)!) p.WaitForExit();
        Assert.True(File.Exists(fifo));

        var run = RunAsync(target, Path.Combine(scratch.Path, "out"), Download(fifo));
        Assert.True(await Task.WhenAny(run, Task.Delay(TimeSpan.FromSeconds(30))) == run, "the pass waited on a pipe");
        var result = await run;

        Assert.False(result.Facts.Single().Fields.ContainsKey("file_sha256"));
        Assert.Contains("pipe, socket or device = 1", Skips(result));
    }

    [Fact]
    public async Task A_file_inside_this_scans_own_output_folder_is_never_opened()
    {
        using var scratch = new TempDirectory();
        var target = Directory.CreateDirectory(Path.Combine(scratch.Path, "target")).FullName;
        var output = Path.Combine(scratch.Path, "out");
        var own = Path.Combine(output, "2026-CF-0042", "report.html");
        Directory.CreateDirectory(Path.GetDirectoryName(own)!);
        File.WriteAllText(own, "own output");

        var result = await RunAsync(target, output, Download(own));

        Assert.False(result.Facts.Single().Fields.ContainsKey("file_sha256"));
        Assert.Contains("this scan's own output, tool medium or snapshot = 1", Skips(result));
    }

    [Fact]
    public async Task The_pass_writes_nothing_beside_the_output_folder()
    {
        using var scratch = new TempDirectory();
        var target = Directory.CreateDirectory(Path.Combine(scratch.Path, "target")).FullName;
        var file = Path.Combine(target, "a.bin");
        File.WriteAllText(file, "a");
        var before = Directory.EnumerateFileSystemEntries(target, "*", SearchOption.AllDirectories).Order().ToList();

        await RunAsync(target, Path.Combine(scratch.Path, "out"), Download(file));

        Assert.Equal(before, Directory.EnumerateFileSystemEntries(target, "*", SearchOption.AllDirectories).Order().ToList());
    }
}
