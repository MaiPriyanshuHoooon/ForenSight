using ForenSight.Core;
using SixLabors.ImageSharp;
using SixLabors.ImageSharp.PixelFormats;
using Xunit;

namespace ForenSight.Tests.ForensicIntegrity;

/// <summary>Audit V1: a hit's path can be device data (a cookie path, a URL), so a preview opens only a file its own module read, locally, on the selected volume.</summary>
public sealed class HitPreviewPathTrustTests
{
    private static Fact Hit(string path, string source) => new("analyzers.keywordhash", "PII Hit", FactClassification.ThreatAnomaly,
        new Dictionary<string, string?> { ["path"] = path, ["sourceModuleId"] = source, ["matchedValue"] = "4111111111111111" }, Severity.High);

    [Fact]
    public void Untrusted_source_network_and_off_volume_paths_are_refused_before_any_open_and_counted()
    {
        using var dir = new TempDirectory();
        using var output = new TempDirectory();
        var jpg = Path.Combine(dir.Path, "real.jpg");
        using (var img = new Image<Rgb24>(16, 16)) img.SaveAsJpeg(jpg);
        var offVolume = Path.Combine(Path.GetPathRoot(dir.Path)!, "elsewhere-" + Guid.NewGuid().ToString("N"), "x.jpg");
        var pdfRequests = 0;
        PdfPageRenderDelegate renderer = (q, _, _, _, _, _) => { pdfRequests += q.Count; return q.Select(_ => new PdfRenderResult(null, 0, 0, null, "x")).ToArray(); };
        var footprint = new FootprintLog();

        var result = ThumbnailStage.Attach(new[]
        {
            Hit(jpg, "crossplatform.browserartifacts"),                      // a cookie row naming a real file: its module never read it
            Hit("//attacker.example/s/a.pdf", "crossplatform.contentextraction"),
            Hit(@"\\attacker.example\s\a.pdf", "crossplatform.contentextraction"),
            Hit(offVolume, "crossplatform.contentextraction"),
            Hit(jpg, "crossplatform.contentextraction"),                     // control: the one legitimate preview
        }, footprint, output.Path, 2, CancellationToken.None, renderer, dir.Path, p => p.StartsWith(dir.Path, StringComparison.Ordinal));

        Assert.Equal(0, pdfRequests);
        Assert.All(result.Take(4), f => Assert.DoesNotContain(ThumbnailStage.FileField, f.Fields.Keys));
        Assert.Contains(ThumbnailStage.FileField, result[4].Fields.Keys);
        var line = Assert.Single(footprint.Snapshot(), e => e.Detail.Contains("Previews refused")).Detail;
        Assert.Contains("1 matches whose source module did not itself read that file", line);
        Assert.Contains("2 matches whose path is not a local, fully-qualified path", line);
        Assert.Contains("1 matches whose path is not on the selected volume", line);
        Assert.DoesNotContain(footprint.Snapshot(), e => e.Detail.Contains("attacker.example"));
    }
}
