using ForenSight.Gui.Models;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// A stick assembled without its reference folders scans happily and records the omission only in
/// footprint.json — read after the fact, if at all. These pin the pre-scan readout that makes it
/// visible instead.
/// </summary>
public sealed class SidecarStatusTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "forensight-sidecar-" + Guid.NewGuid().ToString("N"));

    public SidecarStatusTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch (IOException) { }
    }

    private void Populate(string sub, string file = "data.txt")
    {
        var d = Path.Combine(_dir, sub);
        Directory.CreateDirectory(d);
        File.WriteAllText(Path.Combine(d, file), "x");
    }

    [Fact]
    public void An_empty_directory_reports_everything_missing_and_names_the_folder()
    {
        var s = SidecarStatus.Describe(_dir);

        Assert.Contains("No reference data found", s);
        Assert.Contains(_dir, s);
        Assert.Contains("keyword lists", s);
        Assert.Contains("hash sets", s);
    }

    [Fact]
    public void A_partial_set_names_what_is_used_and_what_is_missing()
    {
        Populate("keywords");
        Populate("hashsets");

        var s = SidecarStatus.Describe(_dir);

        Assert.Contains("using", s);
        Assert.Contains("Missing:", s);
        Assert.Contains("YARA rules", s);
    }

    [Fact]
    public void A_complete_set_reports_no_gap()
    {
        foreach (var d in new[] { "keywords", "keywords-regex", "hashsets", "yara-rules", "ocr", "oui", "crypto-addresses" })
            Populate(d);

        var s = SidecarStatus.Describe(_dir);

        Assert.Contains("All sets present", s);
        Assert.DoesNotContain("Missing:", s);
    }

    /// <summary>OCR keeps its binary in a per-platform subdirectory and its language data in
    /// tessdata, so a top-level-only count would report a provisioned OCR tree as absent.</summary>
    [Fact]
    public void Data_nested_in_subdirectories_still_counts_as_present()
    {
        Directory.CreateDirectory(Path.Combine(_dir, "ocr", "linux-arm64"));
        File.WriteAllText(Path.Combine(_dir, "ocr", "linux-arm64", "tesseract"), "x");

        Assert.DoesNotContain("OCR", SidecarStatus.Describe(_dir).Split("Missing:").Last());
    }

    [Fact]
    public void A_directory_that_does_not_exist_does_not_throw()
    {
        var s = SidecarStatus.Describe(Path.Combine(_dir, "nope"));

        Assert.Contains("No reference data found", s);
    }
}
