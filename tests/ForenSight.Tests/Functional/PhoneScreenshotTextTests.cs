using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using ForenSight.Modules.Common;
using ForenSight.Modules.Mobile;
using ForenSight.Modules.Mobile.Android;
using ForenSight.Modules.Mobile.Ios;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>Phone screenshot OCR: only Photos' screenshots are read, the text becomes one row each, and a seed phrase in it reaches the seed-phrase analyzer. OCR itself is a fake here.</summary>
[Collection("ScreenshotOcrRunner")]
public sealed class PhoneScreenshotTextTests : IDisposable
{
    private const string Password = "test-password-1";
    private const string Numbered = "wallet backup\n1. legal\n2. winner\n3. thank\n4. year\n5. wave\n6. sausage\n7. worth\n8. useful\n9. legal\n10. winner\n11. thank\n12. yellow\nkeep it safe";

    private readonly Func<string, string, CollectionContext, CancellationToken, Task<OcrSidecarRunner.OcrResult>> _runner = ScreenshotOcr.Runner;
    private readonly List<string> _ocrd = new();

    public PhoneScreenshotTextTests() =>
        ScreenshotOcr.Runner = (_, file, _, _) =>
        {
            lock (_ocrd) _ocrd.Add(Path.GetFileName(file));
            return Task.FromResult(new OcrSidecarRunner.OcrResult(Numbered, 91, false, null));
        };

    public void Dispose() => ScreenshotOcr.Runner = _runner;

    private const string PhotoSql = """
        CREATE TABLE ZADDITIONALASSETATTRIBUTES (Z_PK INTEGER PRIMARY KEY, ZASSET INTEGER, ZORIGINALFILENAME TEXT, ZIMPORTEDBYDISPLAYNAME TEXT, ZIMPORTEDBYBUNDLEIDENTIFIER TEXT);
        CREATE TABLE ZASSET (Z_PK INTEGER PRIMARY KEY, ZFILENAME TEXT, ZDIRECTORY TEXT, ZKIND INTEGER, ZKINDSUBTYPE INTEGER, ZISDETECTEDSCREENSHOT INTEGER, ZDATECREATED REAL, ZADDEDDATE REAL,
            ZLATITUDE REAL, ZLONGITUDE REAL, ZHIDDEN INTEGER, ZFAVORITE INTEGER, ZTRASHEDSTATE INTEGER, ZTRASHEDDATE REAL);
        INSERT INTO ZASSET VALUES (1, 'IMG_0001.HEIC', 'DCIM/100APPLE', 0, 0, 0, 700000000, 700000000, 0, 0, 0, 0, 0, NULL);
        INSERT INTO ZASSET VALUES (2, 'IMG_0002.PNG', 'DCIM/100APPLE', 0, 10, 1, 700000300, 700000300, 0, 0, 0, 0, 0, NULL);
        INSERT INTO ZASSET VALUES (3, 'IMG_0003.PNG', 'DCIM/100APPLE', 0, 0, 1, 700000400, 700000400, 0, 0, 0, 0, 0, NULL);
        INSERT INTO ZASSET VALUES (4, 'IMG_0004.PNG', 'DCIM/100APPLE', 0, 10, 1, 700000500, 700000500, 0, 0, 0, 0, 0, NULL);
        """;

    private static (List<Fact> Facts, string Footprint) Parse(Action<CollectionContext, string>? _ = null, bool optIn = true, bool lab = false, bool ocr = true)
    {
        using var dir = new TempDirectory();
        var backupDir = Path.Combine(dir.Path, "backup");
        IosBackupFixture.Build(backupDir, Password, extra: new[]
        {
            ("CameraRollDomain", "Media/PhotoData/Photos.sqlite", IosBackupFixture.SqliteBytes(PhotoSql)),
            ("CameraRollDomain", "Media/DCIM/100APPLE/IMG_0001.HEIC", new byte[] { 1, 2, 3 }),
            ("CameraRollDomain", "Media/DCIM/100APPLE/IMG_0002.PNG", new byte[] { 0x89, 0x50, 0x4E, 0x47, 1 }),
            ("CameraRollDomain", "Media/DCIM/100APPLE/IMG_0003.PNG", new byte[] { 0x89, 0x50, 0x4E, 0x47, 2 }),
        });
        var footprint = new FootprintLog();
        var context = new CollectionContext
        {
            TargetPath = "ios:x", OutputDirectory = Path.Combine(dir.Path, "out"), Progress = new ProgressBroadcaster(), Footprint = footprint,
            Device = new DeviceTarget(TargetKind.IosDevice, MobileIosTests.Udid), OcrScreenshotsOptIn = optIn, LabMode = lab, OcrEnabled = ocr,
        };
        var parsed = new IosPhoneModule().ParseBackup(context, backupDir, Password);
        return (parsed.Facts, string.Join("\n", footprint.Snapshot().Select(e => e.Detail)));
    }

    [Fact]
    public void Only_photos_screenshots_in_the_backup_are_read_and_the_rest_is_counted()
    {
        var (facts, log) = Parse();
        var rows = facts.Where(f => f.SubArtifact == "Screenshot Text").OrderBy(f => f.Fields["file_name"]).ToList();
        Assert.Equal(new[] { "IMG_0002.PNG", "IMG_0003.PNG" }, rows.Select(r => r.Fields["file_name"])); // 0001 is a photo; 0004 is a screenshot missing from the backup
        Assert.All(rows, r => Assert.Null(r.Severity));
        var row = rows[0].Fields;
        Assert.Equal("CameraRollDomain/Media/DCIM/100APPLE/IMG_0002.PNG", row["path"]);
        Assert.Equal(Numbered, row["ocr_text"]);
        Assert.Matches("^[0-9a-f]{64}$", row["sha256"]);
        Assert.StartsWith("Tesseract OCR", row["ocr_engine"]);
        Assert.NotNull(row["taken_utc"]);
        Assert.Contains("3 screenshots found; 2 read with OCR, 2 held text (one row each) and 0 held none; 1 not read because the picture is not in the backup", log);
    }

    [Fact]
    public void Live_triage_without_the_flag_reads_nothing_and_says_so_and_lab_reads_by_default()
    {
        var (off, offLog) = Parse(optIn: false);
        Assert.DoesNotContain(off, f => f.SubArtifact == "Screenshot Text");
        Assert.Contains("not selected (Live Triage reads screenshot text only with --ocr-screenshots", offLog);
        Assert.Equal(2, Parse(optIn: false, lab: true).Facts.Count(f => f.SubArtifact == "Screenshot Text"));
        var (noOcr, noOcrLog) = Parse(lab: true, ocr: false);
        Assert.DoesNotContain(noOcr, f => f.SubArtifact == "Screenshot Text");
        Assert.Contains("OCR was turned off with --no-ocr", noOcrLog);
    }

    [Fact]
    public async Task A_seed_phrase_in_ocr_text_surfaces_as_a_validated_seed_phrase_row()
    {
        using var t = new TempDirectory();
        var facts = Parse().Facts.Where(f => f.SubArtifact == "Screenshot Text").Take(1).ToList();
        var ctx = new AnalysisContext { Facts = facts, Progress = new ProgressBroadcaster(), Footprint = new FootprintLog(), SidecarBaseDirectory = t.Path };
        var found = await new KeywordHashAnalyzerModule().AnalyzeAsync(ctx, CancellationToken.None);
        var hit = Assert.Single(found, x => x.SubArtifact == "Seed Phrases");
        Assert.Equal(("12", "True", "Screenshot Text"), (hit.Fields["wordCount"], hit.Fields["checksumValid"], hit.Fields["sourceSubArtifact"]));
    }

    [Theory]
    [InlineData("backup:\n1 legal 2 winner 3 thank 4 year 5 wave 6 sausage 7 worth 8 useful 9 legal 10 winner 11 thank 12 yellow\nend", true)]
    [InlineData("backup:\r\n01) legal\r\n02) winner\r\n03) thank\r\n04) year\r\n05) wave\r\n06) sausage\r\n07) worth\r\n08) useful\r\n09) legal\r\n10) winner\r\n11) thank\r\n12) yellow\r\n", true)]
    [InlineData("legal winner thank year wave sausage worth useful legal winner thank yellow and 2026 invoices\n", true)]
    [InlineData("Your Recovery Phrase\n\n1. legal\n\n3. thank\n\n5. wave\n\n7. worth\n\n9. legal\n\n11. thank\n\n2. winner\n\n4. year\n\n6. sausage\n\n8. useful\n\n10. winner\n\n12. yellow\n", true)]   // real tesseract output of a two-column wallet screen
    [InlineData("1. legal\n2. winner\n3. thank\n4. year\n5. wave\n6. sausage\n7. worth\n8. useful\n9. legal\n10. winner\n11. thank\n12. zoo\nwallet backup", false)]
    public void Seed_phrase_walk_tolerates_newlines_and_list_numbers(string text, bool valid)
    {
        var hits = PiiEngine.FindMatches("ocr_text", text).Where(h => h.Kind == PiiKind.SeedPhrase).ToList();
        var hit = Assert.Single(hits);
        Assert.Equal(valid, hit.ChecksumValid);
    }

    [Fact]
    public async Task Unreadable_and_empty_screenshots_are_counted_and_never_throw()
    {
        using var t = new TempDirectory();
        var good = Path.Combine(t.Path, "a.png"); var empty = Path.Combine(t.Path, "b.png"); var bad = Path.Combine(t.Path, "c.png"); var slow = Path.Combine(t.Path, "d.png");
        foreach (var p in new[] { good, empty, bad, slow }) File.WriteAllBytes(p, new byte[] { 1, 2, 3, (byte)p[^5] });
        ScreenshotOcr.Runner = async (_, file, _, ct) => Path.GetFileName(file) switch
        {
            "a.png" => new OcrSidecarRunner.OcrResult("hello 123", 80, false, null),
            "b.png" => new OcrSidecarRunner.OcrResult("  \n ", null, false, null),
            "c.png" => new OcrSidecarRunner.OcrResult(null, null, false, "tesseract/tessdata not provisioned on sidecar"),
            _ => await NeverAnswers(ct),
        };
        var saved = ScreenshotOcr.PerImageBudget;
        ScreenshotOcr.PerImageBudget = TimeSpan.FromMilliseconds(200);
        try
        {
            var context = new CollectionContext { TargetPath = "x", OutputDirectory = t.Path, Progress = new ProgressBroadcaster(), Footprint = new FootprintLog(), OcrScreenshotsOptIn = true };
            var shots = new[] { good, empty, bad, slow }.Select(p => new ScreenshotOcr.Shot(p, Path.GetFileName(p), "/p/" + Path.GetFileName(p), null, "test")).ToList();
            var (rows, line) = await ScreenshotOcr.RunAsync("mobile.test", "Phone", context, shots, 0, "n/a", 1, CancellationToken.None);
            Assert.Equal("a.png", Assert.Single(rows).Fields["file_name"]);
            Assert.Contains("5 screenshots found; 2 read with OCR, 1 held text (one row each) and 1 held none", line);
            Assert.Contains("3 could not be read (1 could not be copied, 2 failed", line);
            Assert.Contains("OCR tool is not on the sidecar", line);
        }
        finally { ScreenshotOcr.PerImageBudget = saved; }
    }

    private static async Task<OcrSidecarRunner.OcrResult> NeverAnswers(CancellationToken ct)
    {
        await Task.Delay(Timeout.Infinite, ct);
        return default;
    }

    [Theory]
    [InlineData("/storage/emulated/0/DCIM/Screenshots/Screenshot_1.png", true)]
    [InlineData("/storage/emulated/0/Pictures/Screenshots/a.jpg", true)]
    [InlineData("/storage/emulated/0/DCIM/Screenshots2/a.jpg", false)]
    [InlineData("/storage/emulated/0/DCIM/Camera/a.jpg", false)]
    [InlineData("/storage/emulated/0/DCIM/Screenshots/../../Android/data/x/secret.png", false)]
    [InlineData("-o/DCIM/Screenshots/a.png", false)]
    [InlineData(null, false)]
    public void Android_reads_only_the_screenshots_folders(string? path, bool expected) =>
        Assert.Equal(expected, AndroidPhoneModule.IsScreenshotPath(path));
}
