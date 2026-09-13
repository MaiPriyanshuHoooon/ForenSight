using ForenSight.Core;
using ForenSight.Modules.Crossplatform;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// D-OCRFAIL: when the sidecar has no tesseract binary/tessdata, every image/PDF this run touches
/// fails with the IDENTICAL "tesseract/tessdata not provisioned on sidecar" error — a sidecar-wide
/// condition, not a per-file one. Before this fix ContentExtractionModule.DropTextlessFacts kept
/// every one of those rows individually (IsCoverageGap treats "not provisioned" as a per-file gap),
/// which on the real Windows sweep was 8,211 of 12,349 Document Content rows — one row and one
/// footprint line per image, all saying the same sentence. docs/ANALYSIS-WINDOWS-NOISE-R2.md §2.3.
///
/// A per-file OCR failure (a specific image that genuinely timed out, or an incompatible sidecar
/// binary) must still survive per file — only the sidecar-wide "nothing to OCR with" case collapses.
/// </summary>
public sealed class OcrNotProvisionedAggregationTests
{
    private const string NotProvisioned = "tesseract/tessdata not provisioned on sidecar";

    private static Fact OcrFact(string root, string error) => new(
        "crossplatform.contentextraction", "Document Content", FactClassification.SystemContextMetric,
        new Dictionary<string, string?> { ["source_root"] = root, ["format"] = "image", ["extraction_error"] = error });

    [Fact]
    public void Many_not_provisioned_rows_in_one_source_root_collapse_to_one_summary_row()
    {
        var facts = Enumerable.Range(0, 50).Select(_ => OcrFact("Downloads", NotProvisioned)).ToList();
        var footprint = new FootprintLog();

        var kept = ContentExtractionModule.DropTextlessFacts(facts, NewContext(footprint), "crossplatform.contentextraction");

        var row = Assert.Single(kept);
        Assert.Equal("50", row.Fields["ocr_not_provisioned_count"]);
        Assert.Equal("Downloads", row.Fields["source_root"]);
        Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("50", StringComparison.Ordinal) &&
            e.Detail.Contains("not provisioned", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Not_provisioned_rows_collapse_separately_per_source_root()
    {
        var facts = Enumerable.Range(0, 30).Select(_ => OcrFact("Downloads", NotProvisioned))
            .Concat(Enumerable.Range(0, 20).Select(_ => OcrFact("Pictures", NotProvisioned)))
            .ToList();

        var kept = ContentExtractionModule.DropTextlessFacts(facts, NewContext(new FootprintLog()), "crossplatform.contentextraction");

        Assert.Equal(2, kept.Count);
        Assert.Equal("30", Assert.Single(kept, r => r.Fields["source_root"] == "Downloads").Fields["ocr_not_provisioned_count"]);
        Assert.Equal("20", Assert.Single(kept, r => r.Fields["source_root"] == "Pictures").Fields["ocr_not_provisioned_count"]);
    }

    [Fact]
    public void A_genuine_per_file_ocr_failure_is_not_swept_into_the_not_provisioned_bucket()
    {
        var facts = new[]
        {
            OcrFact("Downloads", NotProvisioned),
            OcrFact("Downloads", "tesseract exited 1: page exceeded size cap"),
            OcrFact("Downloads", "TimeoutException: OCR invocation exceeded 60s"),
        };

        var kept = ContentExtractionModule.DropTextlessFacts(facts, NewContext(new FootprintLog()), "crossplatform.contentextraction");

        // One collapsed "not provisioned" summary row, plus the two genuine per-file failures kept as-is.
        Assert.Equal(3, kept.Count);
        Assert.Single(kept, r => r.Fields.ContainsKey("ocr_not_provisioned_count"));
        Assert.Single(kept, r => r.Fields["extraction_error"] == "tesseract exited 1: page exceeded size cap");
        Assert.Single(kept, r => r.Fields["extraction_error"] == "TimeoutException: OCR invocation exceeded 60s");
    }

    private static CollectionContext NewContext(FootprintLog footprint) => new()
    {
        TargetPath = Path.GetTempPath(),
        OutputDirectory = Path.GetTempPath(),
        Progress = new ProgressBroadcaster(),
        Footprint = footprint,
    };
}
