using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>PII hits that are machinery (test cards, decimal fractions, counters, number lists) never reach Medium; a real hit in a user document does.</summary>
public sealed class PiiNoiseRulesTests
{
    private static async Task<IReadOnlyList<Fact>> Run(string path, string text)
    {
        using var t = new TempDirectory();
        var fact = new Fact("crossplatform.contentextraction", "Document Content", FactClassification.SystemContextMetric, new Dictionary<string, string?> { ["path"] = path, ["text_content"] = text });
        var ctx = new AnalysisContext { Facts = new[] { fact }, Progress = new ProgressBroadcaster(), Footprint = new FootprintLog(), SidecarBaseDirectory = t.Path };
        return (await new KeywordHashAnalyzerModule().AnalyzeAsync(ctx, CancellationToken.None)).Where(x => x.SubArtifact == "PII Hit").ToList();
    }

    [Theory]
    [InlineData("Card number 4111 1111 1111 1111", "pii:CreditCard")]
    [InlineData("Test card: 5500 0000 0000 0004 exp 12/30", "pii:CreditCard")]
    public async Task Known_test_card_in_a_user_document_is_Low_not_dropped(string text, string kind)
    {
        var f = await Run("/Users/a/Downloads/bank-statement.txt", text);
        var hit = Assert.Single(f, x => x.Fields["matchKind"] == kind);
        Assert.Equal(Severity.Low, hit.Severity);
    }

    [Fact]
    public async Task Real_card_in_a_user_document_stays_above_Low()
    {
        var f = await Run("/Users/a/Downloads/bank-statement.txt", "Card number 4539 1488 0343 6467 expiry 12/29");
        Assert.Contains(f, x => x.Fields["matchKind"] == "pii:CreditCard" && x.Severity >= Severity.Medium);
    }

    [Theory]
    [InlineData("<PARAM id=\"ADSRDecay\" value=\"16.4605827331543\"/> and more text to pass length")]
    [InlineData("see https://help.example.com/hc/en-us/articles/4539148803436 for details on this topic")]
    public async Task Card_shaped_digits_in_a_fraction_or_url_id_are_Low_and_stamped_noise(string text)
    {
        var f = await Run("/Users/a/Downloads/notes.txt", text);
        Assert.All(f.Where(x => x.Fields["matchKind"] == "pii:CreditCard"), h => { Assert.Equal(Severity.Low, h.Severity); Assert.Equal("system-noise", h.Fields["noise_class"]); });
    }

    [Fact]
    public async Task Unlabelled_counter_is_not_an_IMEI_but_a_labelled_one_is_kept()
    {
        var bad = await Run("/Library/Logs/x.txt", "ifId:9 queueId:0 Enable:0 LastQueueEnable:439405018325250 ns LastQueueDisable:1");
        Assert.All(bad.Where(x => x.Fields["matchKind"] == "pii:Imei"), h => Assert.Equal("system-noise", h.Fields["noise_class"]));
        var good = await Run("/Users/a/Documents/phone.txt", "Seized handset IMEI: 356938035643809 recorded");
        Assert.Contains(good, x => x.Fields["matchKind"] == "pii:Imei" && x.Fields["noise_class"] is null);
    }

    [Fact]
    public async Task Embedding_floats_are_not_coordinates_but_a_labelled_position_is()
    {
        var bad = await Run("/Users/a/Library/Application Support/Code/User/x.json", "{\"embedding\":[0.008680164,-0.029709088,0.061547272,0.004991094,-0.040125284,0.02225725]}");
        Assert.All(bad.Where(x => x.Fields["matchKind"] == "pii:GpsCoordinates"), h => Assert.Equal("system-noise", h.Fields["noise_class"]));
        var good = await Run("/Users/a/Documents/trip.txt", "Meeting point latitude, longitude: 28.613939, 77.209021 near the gate");
        Assert.Contains(good, x => x.Fields["matchKind"] == "pii:GpsCoordinates" && x.Fields["noise_class"] is null);
    }

    [Fact]
    public async Task Email_in_an_IDE_extension_folder_is_not_rated_as_a_user_document()
    {
        var f = await Run("/Users/a/.antigravity/extensions/x/AUTHORS.txt", "Maintainer contact: someone.real@gmail.com for questions about this package");
        Assert.All(f.Where(x => x.Fields["matchKind"] == "pii:Email"), h => Assert.True(h.Severity <= Severity.Low));
    }
}
