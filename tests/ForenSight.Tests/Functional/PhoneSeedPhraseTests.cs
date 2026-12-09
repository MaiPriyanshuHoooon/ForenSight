using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>A BIP-39 phrase in any phone text field (Notes, SMS, WhatsApp, both platforms) reaches a seed-phrase hit; a bad checksum never reaches High.</summary>
public sealed class PhoneSeedPhraseTests
{
    private const string Twelve = "legal winner thank year wave sausage worth useful legal winner thank yellow";
    private const string BadTwelve = "legal winner thank year wave sausage worth useful legal winner thank zoo";
    private const string TwentyFour = "letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic bless";

    public static IEnumerable<object[]> Sources() =>
        from src in new[] { ("mobile.ios", "Notes", "body"), ("mobile.ios", "Messages", "body"), ("mobile.ios", "WhatsApp Messages", "body"),
                            ("mobile.android", "Messages", "body"), ("mobile.android", "WhatsApp Messages", "body") }
        from phrase in new[] { Twelve, TwentyFour }
        select new object[] { src.Item1, src.Item2, src.Item3, phrase };

    private static async Task<IReadOnlyList<Fact>> Run(string module, string sub, string field, string text)
    {
        using var t = new TempDirectory();
        var fact = new Fact(module, sub, FactClassification.SystemContextMetric, new Dictionary<string, string?> { ["record_id"] = "1", [field] = text });
        var ctx = new AnalysisContext { Facts = new[] { fact }, Progress = new ProgressBroadcaster(), Footprint = new FootprintLog(), SidecarBaseDirectory = t.Path };
        return await new KeywordHashAnalyzerModule().AnalyzeAsync(ctx, CancellationToken.None);
    }

    [Theory]
    [MemberData(nameof(Sources))]
    public async Task Valid_phrase_is_a_High_checksum_validated_hit(string module, string sub, string field, string phrase)
    {
        var f = await Run(module, sub, field, $"wallet backup: {phrase} keep safe");
        var hit = Assert.Single(f, x => x.SubArtifact == "Seed Phrases");
        Assert.Equal(Severity.High, hit.Severity);
        Assert.Equal((phrase.Split(' ').Length).ToString(), hit.Fields["wordCount"]);
        Assert.Equal("True", hit.Fields["checksumValid"]);
        Assert.Equal(sub, hit.Fields["sourceSubArtifact"]);
    }

    [Theory]
    [InlineData("mobile.ios", "Notes")]
    [InlineData("mobile.android", "Messages")]
    [InlineData("mobile.ios", "WhatsApp Messages")]
    public async Task Bad_checksum_run_is_never_High(string module, string sub)
    {
        var f = await Run(module, sub, "body", $"backup: {BadTwelve} end");
        Assert.DoesNotContain(f, x => x.SubArtifact == "PII Hit" && x.Fields["matchKind"] == "pii:SeedPhrase" && x.Severity >= Severity.Medium);
    }

    [Fact]
    public async Task Same_phrase_in_a_note_and_a_laptop_file_is_one_row_listing_both_places()
    {
        using var t = new TempDirectory();
        var facts = new[]
        {
            new Fact("mobile.ios", "Notes", FactClassification.SystemContextMetric, new Dictionary<string, string?> { ["record_id"] = "3", ["modified_utc"] = "2026-01-02T03:04:05Z", ["body"] = $"backup {Twelve} end" }),
            new Fact("crossplatform.contentextraction", "Document Content", FactClassification.SystemContextMetric, new Dictionary<string, string?> { ["path"] = "/home/a/seed.txt", ["text_content"] = $"recovery phrase: {Twelve}" }),
        };
        var ctx = new AnalysisContext { Facts = facts, Progress = new ProgressBroadcaster(), Footprint = new FootprintLog(), SidecarBaseDirectory = t.Path };
        var f = await new KeywordHashAnalyzerModule().AnalyzeAsync(ctx, CancellationToken.None);
        var row = Assert.Single(f, x => x.SubArtifact == "Seed Phrases");
        Assert.Equal("2", row.Fields["locationCount"]);
        Assert.Equal("12", row.Fields["wordCount"]);
        Assert.NotNull(row.Fields["alsoFoundAt"]);
        Assert.Contains(Twelve, string.Join("|", row.Fields.Values)); // shown in full since 554ff9d9 removed all secret masking
    }
}
