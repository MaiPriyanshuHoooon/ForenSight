using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using ForenSight.Modules.Windows;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// docs/ANALYSIS-WINDOWS-NOISE-R2.md §2.3 rows 3-4: W-VENDORROOT and W-INSTALLROOT re-applied to
/// crossplatform.contentextraction's "Document Content" facts, which carry an ABSOLUTE OS path (with
/// drive letter) rather than the volume-relative form the timeline/journal collectors use.
/// </summary>
// On Windows these build the real volume's full $MFT index; run in parallel on a multi-million-file
// CI disk they starve each other past the hang detector. One at a time, still on the real volume.
[Collection("RealWindowsVolume")]
public sealed class DocumentContentWindowsRulesTests
{
    private static Fact DocFact(string path) => new(
        "crossplatform.contentextraction", "Document Content", FactClassification.SystemContextMetric,
        new Dictionary<string, string?> { ["path"] = path, ["text_content"] = "some text" });

    private static CollectionContext NewContext(string target) => new()
    {
        TargetPath = target,
        OutputDirectory = target,
        HostOs = HostOs.Windows,
        Progress = new ProgressBroadcaster(),
        Footprint = new FootprintLog(),
    };

    [Fact]
    public void A_document_under_Program_Files_is_stamped_system_noise()
    {
        var facts = new List<Fact> { DocFact(@"C:\Program Files\Zoom\readme.txt") };
        var result = DocumentContentWindowsRules.Apply(facts, NewContext(@"C:\"), "crossplatform.contentextraction", CancellationToken.None);

        var fact = Assert.Single(result);
        Assert.Equal(NoiseClassifier.ClassSystemNoise, fact.Fields[NoiseClassifier.NoiseClassField]);
        Assert.Contains("W-VENDORROOT", fact.Fields[NoiseClassifier.NoiseReasonField]);
    }

    [Fact]
    public void A_document_under_ProgramData_is_stamped_not_hard_excluded()
    {
        // ProgramData is user-writable -- classify-then-drop, never a hard exclude, so the row still
        // exists to be examined against the Medium+ survival net.
        var facts = new List<Fact> { DocFact(@"C:\ProgramData\Vendor\notes.txt") };
        var result = DocumentContentWindowsRules.Apply(facts, NewContext(@"C:\"), "crossplatform.contentextraction", CancellationToken.None);

        var fact = Assert.Single(result); // still present -- stamped, not removed
        Assert.Equal(NoiseClassifier.ClassSystemNoise, fact.Fields[NoiseClassifier.NoiseClassField]);
    }

    [Fact]
    public void A_user_document_is_never_touched()
    {
        var facts = new List<Fact> { DocFact(@"C:\Users\alice\Documents\ledger.xlsx") };
        var result = DocumentContentWindowsRules.Apply(facts, NewContext(@"C:\"), "crossplatform.contentextraction", CancellationToken.None);

        var fact = Assert.Single(result);
        Assert.False(fact.Fields.ContainsKey(NoiseClassifier.NoiseClassField));
        Assert.Same(facts[0], fact);
    }

    [Fact]
    public void A_non_Document_Content_fact_is_never_touched_even_under_Program_Files()
    {
        var other = new Fact("crossplatform.contentextraction", "PII Hit", FactClassification.ThreatAnomaly,
            new Dictionary<string, string?> { ["path"] = @"C:\Program Files\Zoom\readme.txt" });
        var result = DocumentContentWindowsRules.Apply(new List<Fact> { other }, NewContext(@"C:\"),
            "crossplatform.contentextraction", CancellationToken.None);

        Assert.Same(other, Assert.Single(result));
    }
}
