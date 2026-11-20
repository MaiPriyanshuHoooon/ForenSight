using ForenSight.Core;
using ForenSight.Modules.Common;
using ForenSight.Modules.Search;
using Xunit;

namespace ForenSight.Tests.ForensicIntegrity;

// Operator decision 2026-10-02: run scratch lives on the output media and is gone when the run ends.
public sealed class ScratchRootTests
{
    private static readonly HashSet<HostOs> AllOs = new() { HostOs.Windows, HostOs.MacOS, HostOs.Linux };

    // Writes a working copy into scratch and leaves it there, so only ScanRunner's purge can remove it.
    private sealed class ScratchWriter(CancellationTokenSource? cancel = null) : ICollectorModule
    {
        public string? Written;
        public string Id => "test.scratchwriter";
        public string DisplayName => "Scratch writer";
        public IReadOnlySet<HostOs> SupportedOs => AllOs;

        public Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken cancellationToken)
        {
            var dir = context.NewScratchPath("forensight-test-scratch");
            Directory.CreateDirectory(dir);
            Written = Path.Combine(dir, "History");
            File.WriteAllText(Written, "copy of target data");
            cancel?.Cancel();
            cancellationToken.ThrowIfCancellationRequested();
            return Task.FromResult<IReadOnlyList<Fact>>(Array.Empty<Fact>());
        }
    }

    private sealed class ScratchSeer : IAnalyzerModule
    {
        public string? Seen;
        public string Id => "test.scratchseer";
        public string DisplayName => "Scratch seer";

        public Task<IReadOnlyList<Fact>> AnalyzeAsync(AnalysisContext context, CancellationToken cancellationToken)
        {
            Seen = context.ScratchDirectory;
            return Task.FromResult<IReadOnlyList<Fact>>(Array.Empty<Fact>());
        }
    }

    [Fact]
    public async Task Scratch_is_under_the_output_folder_and_gone_after_a_successful_run()
    {
        using var tmp = new TempDirectory();
        var target = Directory.CreateDirectory(Path.Combine(tmp.Path, "target")).FullName;
        var output = Path.Combine(tmp.Path, "output");
        var writer = new ScratchWriter();
        var seer = new ScratchSeer();
        var footprint = new FootprintLog();

        await ScanRunner.RunAsync(new ICollectorModule[] { writer }, new IAnalyzerModule[] { seer },
            target, output, labMode: false, new ProgressBroadcaster(), footprint, CancellationToken.None,
            licenseGate: UnenforcedLicenseGate.Instance);

        var root = CollectionContext.ScratchRootFor(output);
        Assert.StartsWith(root + Path.DirectorySeparatorChar, writer.Written);
        Assert.Equal(root, seer.Seen);
        Assert.False(Directory.Exists(root), "scratch root survived a successful run");
        Assert.True(File.Exists(Path.Combine(output, "report.html")));
        Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("Temporary working copies are kept in", StringComparison.Ordinal));
        Assert.DoesNotContain(footprint.Snapshot(), e => e.Detail.Contains("could not be deleted at the end of the scan", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Scratch_is_gone_after_a_cancelled_run()
    {
        using var tmp = new TempDirectory();
        var target = Directory.CreateDirectory(Path.Combine(tmp.Path, "target")).FullName;
        var output = Path.Combine(tmp.Path, "output");
        using var cts = new CancellationTokenSource();
        var writer = new ScratchWriter(cts);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => ScanRunner.RunAsync(
            new ICollectorModule[] { writer }, Array.Empty<IAnalyzerModule>(),
            target, output, labMode: false, new ProgressBroadcaster(), new FootprintLog(), cts.Token,
            licenseGate: UnenforcedLicenseGate.Instance));

        Assert.NotNull(writer.Written);
        Assert.False(Directory.Exists(CollectionContext.ScratchRootFor(output)), "scratch root survived a cancelled run");
        Assert.True(File.Exists(Path.Combine(output, "footprint.json")));
    }

    [Fact]
    public void A_scratch_root_that_cannot_be_deleted_is_disclosed_not_swallowed()
    {
        if (OperatingSystem.IsWindows() || Environment.IsPrivilegedProcess) return; // relies on POSIX dir permissions
        using var tmp = new TempDirectory();
        var output = Directory.CreateDirectory(Path.Combine(tmp.Path, "output")).FullName;
        var root = CollectionContext.ScratchRootFor(output);
        Directory.CreateDirectory(Path.Combine(root, "forensight-test-scratch-x"));
        var footprint = new FootprintLog();
        File.SetUnixFileMode(output, UnixFileMode.UserRead | UnixFileMode.UserExecute); // rmdir of the root now fails
        try
        {
            ScanRunner.PurgeScratch(root, footprint);
        }
        finally
        {
            File.SetUnixFileMode(output, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }

        Assert.True(Directory.Exists(root));
        Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("could not be deleted at the end of the scan", StringComparison.Ordinal)
                                                  && e.Detail.Contains(root, StringComparison.Ordinal));
    }

    [Fact]
    public async Task The_content_index_never_writes_a_plaintext_file()
    {
        using var tmp = new TempDirectory();
        var output = Directory.CreateDirectory(Path.Combine(tmp.Path, "output")).FullName;
        var fact = new Fact("crossplatform.contentextraction", "Document Content", FactClassification.SystemContextMetric,
            new Dictionary<string, string?> { ["path"] = "/x/a.txt", ["text_content"] = "PLAINTEXT_CANARY_7731" });
        var metadata = new ScanMetadata("1.0.0", null, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, HostOsDetector.Current,
            "Standard", new List<ModuleRun>(), output, null, 0, 0, new List<ScanSetting>());

        await ContentIndexExporter.WithPassphrase("pw").ExportAsync(new[] { fact }, metadata, output, new FootprintLog(), CancellationToken.None);

        // The sealed index is the only file written, and nowhere does the canary appear in clear.
        var written = Directory.EnumerateFileSystemEntries(output, "*", SearchOption.AllDirectories).ToList();
        Assert.Equal(new[] { Path.Combine(output, ContentIndexExporter.FileName) }, written);
        Assert.DoesNotContain("PLAINTEXT_CANARY_7731", System.Text.Encoding.UTF8.GetString(File.ReadAllBytes(written[0])));
        var opened = ContentIndexEnvelope.Open(File.ReadAllBytes(written[0]), "pw", null, null);
        Assert.True(opened.Ok);
        Assert.Contains("PLAINTEXT_CANARY_7731", System.Text.Encoding.UTF8.GetString(opened.Plaintext!)); // serialize carried the data
    }

    [Fact]
    public async Task Tesseract_is_spawned_with_its_temp_pointed_at_the_scratch_root()
    {
        if (OperatingSystem.IsWindows()) return; // stub is a POSIX shell script
        using var tmp = new TempDirectory();
        var sidecar = Path.Combine(tmp.Path, "sidecar");
        var dir = Path.Combine(sidecar, "ocr", OcrSidecarRunner.PlatformSidecarDirectories()[0]);
        Directory.CreateDirectory(dir);
        Directory.CreateDirectory(Path.Combine(sidecar, "ocr", "tessdata"));
        File.WriteAllText(Path.Combine(sidecar, "ocr", "tessdata", "eng.traineddata"), "x");
        var envLog = Path.Combine(tmp.Path, "env.txt");
        var exe = Path.Combine(dir, "tesseract");
        File.WriteAllText(exe, "#!/bin/sh\nprintf '%s|%s|%s\\n' \"$TMPDIR\" \"$TMP\" \"$TEMP\" >> '" + envLog + "'\n");
        File.SetUnixFileMode(exe, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        var ctx = new CollectionContext
        {
            TargetPath = tmp.Path, OutputDirectory = Path.Combine(tmp.Path, "out"), Progress = new ProgressBroadcaster(),
            Footprint = new FootprintLog(), SidecarBaseDirectory = sidecar,
        };
        var image = Path.Combine(tmp.Path, "a.png");
        File.WriteAllBytes(image, new byte[] { 1, 2, 3 });

        await OcrSidecarRunner.OcrImageAsync("t", image, ctx, CancellationToken.None);

        var lines = File.ReadAllLines(envLog);
        Assert.NotEmpty(lines);
        var root = ctx.ScratchDirectory;
        Assert.All(lines, l => Assert.Equal($"{root}|{root}|{root}", l));
    }
}
