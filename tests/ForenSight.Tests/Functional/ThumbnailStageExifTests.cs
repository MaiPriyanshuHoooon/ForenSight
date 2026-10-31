using ForenSight.Core;
using ForenSight.Tests.ForensicIntegrity;
using SixLabors.ImageSharp;
using SixLabors.ImageSharp.Metadata.Profiles.Exif;
using SixLabors.ImageSharp.PixelFormats;
using Xunit;

namespace ForenSight.Tests.Functional;

public sealed class ThumbnailStageExifTests : IDisposable
{
    // Not about the 10 s render watchdog; a loaded CI runner can starve it (see ThumbnailStageTests).
    private readonly TimeSpan _deadline = ThumbnailStage.RenderDeadline;
    public ThumbnailStageExifTests() => ThumbnailStage.RenderDeadline = TimeSpan.FromSeconds(120);
    public void Dispose() => ThumbnailStage.RenderDeadline = _deadline;

    private static Fact Flagged(string path, Severity? severity = Severity.High) =>
        severity is null
            ? new Fact("test.module", "Files", FactClassification.SystemContextMetric,
                new Dictionary<string, string?> { ["path"] = path })
            : new Fact("test.module", "Hash Set Match", FactClassification.ThreatAnomaly,
                new Dictionary<string, string?> { ["path"] = path, ["reason"] = "synthetic" }, severity);

    private static string WriteJpegWithExif(string dir, string name, Action<ExifProfile>? configureExif)
    {
        var path = Path.Combine(dir, name);
        using var img = new Image<Rgb24>(300, 200, new Rgb24(10, 200, 255));
        if (configureExif is not null)
        {
            img.Metadata.ExifProfile = new ExifProfile();
            configureExif(img.Metadata.ExifProfile);
        }
        img.SaveAsJpeg(path);
        return path;
    }

    [Fact]
    public void FlaggedImage_WithExif_SurfacesMakeModelOwnerAndSerial()
    {
        using var dir = new TempDirectory();
        var path = WriteJpegWithExif(dir.Path, "device.jpg", profile =>
        {
            profile.SetValue(ExifTag.Make, "Apple");
            profile.SetValue(ExifTag.Model, "iPhone 15 Pro");
            profile.SetValue(ExifTag.OwnerName, "Jane Investigator");
            profile.SetValue(ExifTag.SerialNumber, "F2LZK1ABCD");
        });

        var result = ThumbnailStage.Attach(new[] { Flagged(path) }, new FootprintLog(), CancellationToken.None);

        Assert.Equal("Apple", result[0].Fields[ThumbnailStage.ExifMakeField]);
        Assert.Equal("iPhone 15 Pro", result[0].Fields[ThumbnailStage.ExifModelField]);
        Assert.Equal("Jane Investigator", result[0].Fields[ThumbnailStage.ExifOwnerNameField]);
        Assert.Equal("F2LZK1ABCD", result[0].Fields[ThumbnailStage.ExifSerialNumberField]);
    }

    [Fact]
    public void ImageWithNoExifProfile_SurfacesNoExifKeys_AndDoesNotThrow()
    {
        using var dir = new TempDirectory();
        var path = WriteJpegWithExif(dir.Path, "no-exif.jpg", configureExif: null);

        var ex = Record.Exception(() =>
            ThumbnailStage.Attach(new[] { Flagged(path) }, new FootprintLog(), CancellationToken.None));

        Assert.Null(ex);
        var result = ThumbnailStage.Attach(new[] { Flagged(path) }, new FootprintLog(), CancellationToken.None);
        Assert.DoesNotContain(ThumbnailStage.ExifMakeField, result[0].Fields.Keys);
        Assert.DoesNotContain(ThumbnailStage.ExifModelField, result[0].Fields.Keys);
        Assert.DoesNotContain(ThumbnailStage.ExifOwnerNameField, result[0].Fields.Keys);
        Assert.DoesNotContain(ThumbnailStage.ExifSerialNumberField, result[0].Fields.Keys);
    }

    [Fact]
    public void ImageWithEmptyExifProfile_SurfacesNoExifKeys()
    {
        using var dir = new TempDirectory();
        var path = WriteJpegWithExif(dir.Path, "empty-exif.jpg", profile => { });

        var result = ThumbnailStage.Attach(new[] { Flagged(path) }, new FootprintLog(), CancellationToken.None);

        Assert.DoesNotContain(ThumbnailStage.ExifMakeField, result[0].Fields.Keys);
        Assert.DoesNotContain(ThumbnailStage.ExifModelField, result[0].Fields.Keys);
        Assert.DoesNotContain(ThumbnailStage.ExifOwnerNameField, result[0].Fields.Keys);
        Assert.DoesNotContain(ThumbnailStage.ExifSerialNumberField, result[0].Fields.Keys);
    }

    [Fact]
    public void OverLongExifValue_IsTruncatedAt256Characters()
    {
        using var dir = new TempDirectory();
        var overLong = new string('A', 400);
        var path = WriteJpegWithExif(dir.Path, "long-owner.jpg", profile =>
            profile.SetValue(ExifTag.OwnerName, overLong));

        var result = ThumbnailStage.Attach(new[] { Flagged(path) }, new FootprintLog(), CancellationToken.None);

        var owner = result[0].Fields[ThumbnailStage.ExifOwnerNameField];
        Assert.NotNull(owner);
        Assert.Equal(256, owner!.Length);
        Assert.Equal(new string('A', 256), owner);
    }

    [Fact]
    public void ExifValueAtExactly256Characters_IsNotTruncated()
    {
        using var dir = new TempDirectory();
        var exact = new string('B', 256);
        var path = WriteJpegWithExif(dir.Path, "exact-owner.jpg", profile =>
            profile.SetValue(ExifTag.OwnerName, exact));

        var result = ThumbnailStage.Attach(new[] { Flagged(path) }, new FootprintLog(), CancellationToken.None);

        Assert.Equal(exact, result[0].Fields[ThumbnailStage.ExifOwnerNameField]);
    }

    [Fact]
    public void ExifValueWithControlCharactersAndNewlines_IsSanitized()
    {
        using var dir = new TempDirectory();
        var hostile = "Acme\nCorp\twith\rcontrolbytes";
        var path = WriteJpegWithExif(dir.Path, "hostile-make.jpg", profile =>
            profile.SetValue(ExifTag.Make, hostile));

        var result = ThumbnailStage.Attach(new[] { Flagged(path) }, new FootprintLog(), CancellationToken.None);

        var make = result[0].Fields[ThumbnailStage.ExifMakeField];
        Assert.NotNull(make);
        Assert.DoesNotContain(make!, char.IsControl);
        Assert.Contains('�', make);
        Assert.Contains("Acme", make);
        Assert.Contains("Corp", make);
    }

    [Fact]
    public void ExifValueThatIsOnlyWhitespace_IsOmittedEntirely()
    {
        using var dir = new TempDirectory();
        var path = WriteJpegWithExif(dir.Path, "blank-owner.jpg", profile =>
            profile.SetValue(ExifTag.OwnerName, "   "));

        var result = ThumbnailStage.Attach(new[] { Flagged(path) }, new FootprintLog(), CancellationToken.None);

        Assert.DoesNotContain(ThumbnailStage.ExifOwnerNameField, result[0].Fields.Keys);
    }

    [Fact]
    public void MalformedExifSegment_DoesNotThrow_AndFactIsUnmodifiedOrDegraded()
    {
        using var dir = new TempDirectory();
        var basePath = Path.Combine(dir.Path, "base.jpg");
        using (var img = new Image<Rgb24>(300, 200, new Rgb24(10, 200, 255)))
            img.SaveAsJpeg(basePath);
        var baseBytes = File.ReadAllBytes(basePath);

        var garbageExif = new byte[] { 0xDE, 0xAD, 0xBE, 0xEF, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00 };
        var app1Payload = new List<byte>();
        app1Payload.AddRange("Exif\0\0"u8.ToArray());
        app1Payload.AddRange(garbageExif);
        var segmentLength = app1Payload.Count + 2;

        var corrupted = new List<byte>();
        corrupted.Add(0xFF);
        corrupted.Add(0xD8);
        corrupted.Add(0xFF);
        corrupted.Add(0xE1);
        corrupted.Add((byte)(segmentLength >> 8));
        corrupted.Add((byte)(segmentLength & 0xFF));
        corrupted.AddRange(app1Payload);
        corrupted.AddRange(baseBytes.Skip(2));

        var path = Path.Combine(dir.Path, "corrupt-exif.jpg");
        File.WriteAllBytes(path, corrupted.ToArray());

        List<Fact>? result = null;
        var ex = Record.Exception(() =>
            result = ThumbnailStage.Attach(new[] { Flagged(path) }, new FootprintLog(), CancellationToken.None));

        Assert.Null(ex);
        Assert.NotNull(result);
        Assert.Single(result!);
    }

    [Fact]
    public void MediumSeverityFact_WithFullExifData_SurfacesNoExifFields()
    {
        using var dir = new TempDirectory();
        var path = WriteJpegWithExif(dir.Path, "medium-severity.jpg", profile =>
        {
            profile.SetValue(ExifTag.Make, "OnePlus");
            profile.SetValue(ExifTag.Model, "OnePlus Nord CE 2");
        });

        var result = ThumbnailStage.Attach(new[] { Flagged(path, Severity.Medium) }, new FootprintLog(), CancellationToken.None);

        Assert.DoesNotContain(ThumbnailStage.ExifMakeField, result[0].Fields.Keys);
        Assert.DoesNotContain(ThumbnailStage.ExifModelField, result[0].Fields.Keys);
    }

    [Fact]
    public void LowSeverityFact_WithFullExifData_SurfacesNoExifFields()
    {
        using var dir = new TempDirectory();
        var path = WriteJpegWithExif(dir.Path, "low-severity.jpg", profile =>
            profile.SetValue(ExifTag.Make, "Apple"));

        var result = ThumbnailStage.Attach(new[] { Flagged(path, Severity.Low) }, new FootprintLog(), CancellationToken.None);

        Assert.DoesNotContain(ThumbnailStage.ExifMakeField, result[0].Fields.Keys);
    }

    [Fact]
    public void UnscoredCollectorFact_WithFullExifData_SurfacesNoExifFields()
    {
        using var dir = new TempDirectory();
        var path = WriteJpegWithExif(dir.Path, "unscored.jpg", profile =>
            profile.SetValue(ExifTag.Make, "Apple"));

        var result = ThumbnailStage.Attach(new[] { Flagged(path, severity: null) }, new FootprintLog(), CancellationToken.None);

        Assert.DoesNotContain(ThumbnailStage.ExifMakeField, result[0].Fields.Keys);
    }

    [Theory]
    [InlineData(Severity.High)]
    [InlineData(Severity.CriticalFde)]
    [InlineData(Severity.CriticalIoc)]
    public void QualifyingSeverities_WithExifData_AllSurfaceExifFields(Severity severity)
    {
        using var dir = new TempDirectory();
        var path = WriteJpegWithExif(dir.Path, $"qualifying-{severity}.jpg", profile =>
            profile.SetValue(ExifTag.Make, "Apple"));

        var result = ThumbnailStage.Attach(new[] { Flagged(path, severity) }, new FootprintLog(), CancellationToken.None);

        Assert.Equal("Apple", result[0].Fields[ThumbnailStage.ExifMakeField]);
    }

    [Fact]
    public void ReadingExifData_DoesNotMutateTimestamps()
    {
        using var dir = new TempDirectory();
        var path = WriteJpegWithExif(dir.Path, "exif-timestamps.jpg", profile =>
        {
            profile.SetValue(ExifTag.Make, "Apple");
            profile.SetValue(ExifTag.Model, "iPhone 15 Pro");
        });
        var before = FileStat.Capture(path);

        var result = ThumbnailStage.Attach(new[] { Flagged(path) }, new FootprintLog(), CancellationToken.None);
        Assert.Equal("Apple", result[0].Fields[ThumbnailStage.ExifMakeField]);

        var after = FileStat.Capture(path);
        Assert.Equal(before.SizeBytes, after.SizeBytes);
        Assert.Equal(before.MtimeEpoch, after.MtimeEpoch);
        Assert.Equal(before.CtimeEpoch, after.CtimeEpoch);
    }
}
