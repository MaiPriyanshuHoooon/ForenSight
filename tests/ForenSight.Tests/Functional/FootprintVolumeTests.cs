using ForenSight.Core;
using ForenSight.Modules.Common;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// The footprint log is an evidence document, and its own volume has to stay bounded by the number of
/// DECISIONS a walk made, never by the number of records it examined.
///
/// This exists because a real Windows sweep wrote a 123 MB footprint.json: the servicing-suppression
/// disclosure sat inside the $MFT record loop, so once the first artifact was suppressed every one of
/// the volume's 184,174 records appended another copy of the same sentence. Nothing failed — the file
/// was valid, the disclosure was correct, and there were simply 184,173 too many of them.
/// </summary>
public sealed class FootprintVolumeTests
{
    [Fact]
    public void One_walk_over_many_suppressed_records_produces_ONE_disclosure()
    {
        var log = new FootprintLog();
        var tally = new ServicingArtifactFilter.Tally();

        // Stand in for the walk: 50,000 records, every one a servicing artifact.
        for (var i = 0; i < 50_000; i++)
            tally.ShouldSuppress($"Package~31bf3856ad364e35~arm64~~10.0.26100.{i}.cat", filterServicing: true);

        // The disclosure belongs AFTER the walk, once — this is the shape the collectors must use.
        if (tally.Describe("File Activity Timeline", kept: 0) is { } disclosure)
            log.Record(FootprintKind.Other, "test", disclosure);

        var entries = log.Snapshot();
        Assert.Single(entries);
        Assert.Contains("50,000 suppressed", entries[0].Detail);
    }

    [Fact]
    public void Nothing_suppressed_means_no_disclosure_at_all()
    {
        // Gateway #19 Q6: the ABSENCE of a notice has to be meaningful, so an empty tally must stay
        // silent rather than emit a "0 suppressed" line.
        var tally = new ServicingArtifactFilter.Tally();
        tally.ShouldSuppress("holiday-photo.jpg", filterServicing: true);

        Assert.Null(tally.Describe("File Activity Timeline", kept: 1));
    }
}
