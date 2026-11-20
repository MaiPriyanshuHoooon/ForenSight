using System.Diagnostics;
using ForenSight.Core;
using ForenSight.Gui.Models;
using ForenSight.Gui.ViewModels;
using ForenSight.Modules;
using ForenSight.Modules.Crossplatform;
using ForenSight.Tests.ForensicIntegrity;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>--no-ocr: documents still extracted, images and scanned PDFs skipped and counted, OCR sidecar never reached.</summary>
[Collection("RealWindowsVolume")]
public sealed class ContentExtractionNoOcrTests
{
    private const string OffLine = "Text recognition (OCR) was turned off with --no-ocr. 1 image(s) and 1 scanned PDF(s) were not read for text";

    private static CollectionContext NewContext(string target, bool ocr) => new()
    {
        TargetPath = target,
        OutputDirectory = Path.Combine(Path.GetTempPath(), "forensight-tests-fake-output-" + Guid.NewGuid().ToString("N")),
        Progress = new ProgressBroadcaster(),
        Footprint = new FootprintLog(),
        HostOs = HostOsDetector.Current,
        LabMode = true,
        ContentExtractionEnabled = true,
        OcrEnabled = ocr,
        // Never provisioned: any call into OcrSidecarRunner leaves an "OCR SKIPPED" footprint line.
        SidecarBaseDirectory = Path.Combine(Path.GetTempPath(), "forensight-tests-empty-sidecar-" + Guid.NewGuid().ToString("N")),
    };

    private static void Plant(string dir)
    {
        File.WriteAllText(Path.Combine(dir, "memo.txt"), "The codeword is PINEAPPLE-EXPRESS-42.");
        File.WriteAllBytes(Path.Combine(dir, "report.pdf"), ContentExtractionModuleTests.BuildMinimalPdfBytes("Hello Forensic World quarterly"));
        File.WriteAllBytes(Path.Combine(dir, "scan.pdf"), ContentExtractionModuleTests.BuildMinimalPdfBytes(""));
        File.WriteAllBytes(Path.Combine(dir, "photo.png"), Convert.FromBase64String(
            "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=="));
    }

    [Fact]
    public async Task Ocr_off_extracts_documents_skips_images_and_scans_and_never_reaches_the_sidecar()
    {
        using var dir = new TempDirectory();
        Plant(dir.Path);
        var context = NewContext(dir.Path, ocr: false);

        var facts = await new ContentExtractionModule().CollectAsync(context, CancellationToken.None);
        var footprint = context.Footprint.Snapshot();

        Assert.Contains(facts, f => f.Fields["path"]!.EndsWith("memo.txt") && f.Fields["text_content"]!.Contains("PINEAPPLE"));
        Assert.Contains(facts, f => f.Fields["path"]!.EndsWith("report.pdf") && f.Fields["text_content"]!.Contains("Forensic"));
        Assert.DoesNotContain(facts, f => f.Fields.TryGetValue("path", out var p) && p!.EndsWith("photo.png"));
        var scan = Assert.Single(facts, f => f.Fields["path"]!.EndsWith("scan.pdf"));
        Assert.Contains("OCR turned off", scan.Fields["extraction_error"]);
        Assert.Contains(footprint, e => e.Detail.Contains(OffLine, StringComparison.Ordinal));
        Assert.DoesNotContain(footprint, e => e.Detail.Contains("OCR skipped", StringComparison.Ordinal));
        Assert.DoesNotContain(footprint, e => e.Detail.Contains("OCR timing", StringComparison.Ordinal));
        Assert.DoesNotContain(footprint, e => e.Detail.Contains("tesseract is spawned", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Ocr_on_is_unchanged_and_says_nothing_about_turning_it_off()
    {
        using var dir = new TempDirectory();
        Plant(dir.Path);
        var context = NewContext(dir.Path, ocr: true);

        var facts = await new ContentExtractionModule().CollectAsync(context, CancellationToken.None);
        var footprint = context.Footprint.Snapshot();

        Assert.Contains(facts, f => f.Fields["path"]!.EndsWith("memo.txt"));
        Assert.Contains(footprint, e => e.Detail.Contains("OCR skipped", StringComparison.Ordinal));
        Assert.DoesNotContain(footprint, e => e.Detail.Contains("Text recognition (OCR) was turned off", StringComparison.Ordinal));
        Assert.DoesNotContain(facts, f => f.Fields.TryGetValue("extraction_error", out var e) && e is not null && e.Contains("OCR turned off"));
    }

    [Fact]
    public void Scan_settings_record_the_ocr_switch()
    {
        var on = NewContext(".", ocr: true);
        var off = NewContext(".", ocr: false);
        var inert = off with { ContentExtractionEnabled = false };

        static ScanSetting Row(CollectionContext c) => Assert.Single(ScanSettings.Describe(c), s => s.Name.StartsWith("OCR", StringComparison.Ordinal));
        Assert.Equal(ScanSettings.StateOn, Row(on).State);
        Assert.Equal(ScanSettings.StateOff, Row(off).State);
        Assert.Contains("--no-ocr", Row(off).Note, StringComparison.Ordinal);
        Assert.Equal(ScanSettings.StateInert, Row(inert).State);
    }

    [Fact]
    public void Gui_checkbox_drives_the_same_switch_and_is_only_available_with_document_extraction_in_lab()
    {
        var vm = new ModuleSelectionViewModel(new ModuleRegistry().RegisterDefaults());
        var option = vm.Modules.Single(m => m.Id == "crossplatform.contentextraction").Options
            .Single(o => o.Name.Contains("OCR of Images", StringComparison.Ordinal));

        Assert.True(option.IsOn); // ticked by default
        vm.SetLabMode(true);
        Assert.False(option.IsAvailable);
        vm.ContentExtraction = true;
        Assert.True(option.IsAvailable);

        option.IsOn = false;
        Assert.False(vm.Ocr);
        var session = new ScanSession { Ocr = vm.Ocr };
        Assert.False(session.Ocr); // LiveScanViewModel passes session.Ocr as ScanRunner's ocr argument

        session.Reset();
        Assert.True(session.Ocr);
        vm.ResetForNewScan();
        Assert.True(vm.Ocr);
    }
}

/// <summary>The real CLI binary: --no-ocr reaches the module, and without --lab --content-extraction it is noted as inert.</summary>
[Collection("CliIntegrity")]
[Trait("RequiresBoundMedia", "true")]
public sealed class ContentExtractionNoOcrCliTests
{
    [Fact]
    public async Task No_ocr_flag_is_parsed_and_threaded_to_the_scan()
    {
        using var dir = new TempDirectory();
        var corpus = Directory.CreateDirectory(Path.Combine(dir.Path, "corpus")).FullName;
        File.WriteAllText(Path.Combine(corpus, "memo.txt"), "The codeword is PINEAPPLE-EXPRESS-42.");
        File.WriteAllBytes(Path.Combine(corpus, "photo.png"), Convert.FromBase64String(
            "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=="));
        var license = await DevLicense.IssueAsync(Path.Combine(dir.Path, "test.forensight"));

        var (code, _, _, footprint) = await RunAsync(dir.Path, corpus, license, "on", "--lab", "--content-extraction", "--no-ocr");
        Assert.Equal(0, code);
        Assert.Contains("Text recognition (OCR) was turned off with --no-ocr. 1 image(s) and 0 scanned PDF(s)", footprint, StringComparison.Ordinal);

        var (code2, _, stderr2, _) = await RunAsync(dir.Path, corpus, license, "inert", "--no-ocr");
        Assert.Equal(0, code2);
        Assert.Contains("--no-ocr has no effect without --lab --content-extraction", stderr2, StringComparison.Ordinal);
    }

    private static async Task<(int Code, string StdOut, string StdErr, string Footprint)> RunAsync(
        string root, string corpus, string license, string name, params string[] extra)
    {
        var output = CaseOutput.Folder(root, name);
        var psi = new ProcessStartInfo("dotnet") { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false };
        foreach (var a in new[] { FindTriageDll(), "scan", "--module", "crossplatform.contentextraction", "--target", corpus,
                     "--output", CaseOutput.Root(output), "--case-number", CaseOutput.Number, "--license", license,
                     "--sidecar", Path.Combine(root, "sidecar") }.Concat(extra))
            psi.ArgumentList.Add(a);
        psi.Environment["DOTNET_ROLL_FORWARD"] = "LatestMajor";
        using var proc = Process.Start(psi)!;
        using var cts = new CancellationTokenSource(TimeSpan.FromMinutes(3));
        var so = proc.StandardOutput.ReadToEndAsync(cts.Token);
        var se = proc.StandardError.ReadToEndAsync(cts.Token);
        await proc.WaitForExitAsync(cts.Token);
        var fp = Path.Combine(output, "footprint.json");
        return (proc.ExitCode, await so, await se, File.Exists(fp) ? await File.ReadAllTextAsync(fp) : "");
    }

    private static string FindTriageDll()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "ForenSight.sln")))
            dir = dir.Parent;
        return Directory.EnumerateFiles(Path.Combine(dir!.FullName, "src", "ForenSight.Cli", "bin"), "forensight.dll", SearchOption.AllDirectories)
            .OrderByDescending(File.GetLastWriteTimeUtc).First();
    }
}
