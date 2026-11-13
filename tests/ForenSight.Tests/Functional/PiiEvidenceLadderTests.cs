using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>One test per rung of the PII evidence ladder (2026-11-11). Synthetic values only.</summary>
public sealed class PiiEvidenceLadderTests
{
    private const string UserDoc = "/Users/x/Documents/notes.txt";
    private const string BraveDb = "/Users/x/Library/Application Support/BraveSoftware/Brave-Browser/Default/History";
    private const string ValidCard = "4539578763621486";           // Luhn-valid, not a documented test number
    private const string Usdt = "0xdAC17F958D2ee523a2206206994597C13D831ec7";

    private static async Task<IReadOnlyList<Fact>> Run(string content, string path, string module = "crossplatform.contentextraction")
    {
        var facts = new List<Fact> { new(module, "Document Content", FactClassification.SystemContextMetric, new Dictionary<string, string?> { ["path"] = path, ["text_content"] = content }) };
        var ctx = new AnalysisContext { Facts = facts, Progress = new ProgressBroadcaster(), Footprint = new FootprintLog(), SidecarBaseDirectory = "/nonexistent-sidecar" };
        return await new KeywordHashAnalyzerModule().AnalyzeAsync(ctx, CancellationToken.None);
    }

    private static Fact Hit(IReadOnlyList<Fact> f, string kind) => Assert.Single(f, x => x.SubArtifact == "PII Hit" && x.Fields["matchKind"] == "pii:" + kind);

    [Fact]
    public async Task Shape_only_is_Low()
    {
        var h = Hit(await Run("mail me at someone@example.org", BraveDb), "Email");
        Assert.Equal(Severity.Low, h.Severity);
        Assert.Contains("failed check", h.Fields["severity_basis"]);   // example.org is a placeholder domain
    }

    [Fact]
    public async Task Contact_detail_in_a_user_file_is_Medium_else_Low()
    {
        foreach (var (text, kind) in new[] { ("mail me at priya.nair@gmail.com", "Email"), ("call +91 98765 43210 now", "Phone") })
        {
            var u = Hit(await Run(text, UserDoc), kind);
            Assert.Equal(Severity.Medium, u.Severity);
            Assert.StartsWith("contact detail · ", u.Fields["severity_basis"]);
            Assert.EndsWith(" · user document", u.Fields["severity_basis"]);
            Assert.Equal(Severity.Low, Hit(await Run(text, BraveDb), kind).Severity);
        }
    }

    [Fact]
    public async Task Known_public_value_is_Low_even_in_a_user_file()
    {
        var h = Hit(await Run($"token contract {Usdt}", UserDoc), "EthereumAddress");
        Assert.Equal(Severity.Low, h.Severity);
        Assert.Equal("known public value", h.Fields["severity_basis"]);
    }

    [Fact]
    public async Task Known_test_card_is_Low()
    {
        var h = Hit(await Run("card 4111111111111111 charged", UserDoc), "CreditCard");
        Assert.Equal(Severity.Low, h.Severity);
    }

    [Fact]
    public async Task Confirmed_card_outside_a_user_file_is_one_tier_lower()
    {
        var h = Hit(await Run($"card {ValidCard} charged", BraveDb, "crossplatform.browser"), "CreditCard");
        Assert.Equal(Severity.Medium, h.Severity);
        Assert.Equal("financial identifier · confirmed · not in a user file", h.Fields["severity_basis"]);
        Assert.Equal("True", h.Fields["checksumValid"]);
    }

    [Fact]
    public async Task Validated_card_without_a_label_is_Medium_and_with_one_High_in_a_user_file()
    {
        Assert.Equal(Severity.Medium, Hit(await Run($"ref {ValidCard} charged", UserDoc), "CreditCard").Severity);
        var h = Hit(await Run($"card {ValidCard} charged", UserDoc), "CreditCard");
        Assert.Equal(Severity.High, h.Severity);
        Assert.Equal("financial identifier · confirmed · user document", h.Fields["severity_basis"]);
    }

    [Fact]
    public async Task Usable_secret_is_High_in_a_user_file_and_Medium_outside()
    {
        const string key = "AKIAIOSFODNN7EXAMPLQ";
        Assert.Equal(Severity.High, Hit(await Run($"aws_access_key_id = {key}", UserDoc), "CloudAccessKey").Severity);
        Assert.Equal(Severity.Medium, Hit(await Run($"aws_access_key_id = {key}", BraveDb, "crossplatform.browser"), "CloudAccessKey").Severity);
    }

    [Fact]
    public async Task Crypto_watchlist_match_stays_High()
    {
        using var dir = new TempDirectory();
        Directory.CreateDirectory(Path.Combine(dir.Path, "crypto-addresses"));
        File.WriteAllText(Path.Combine(dir.Path, "crypto-addresses", "case.high.txt"), "1BoatSLRHtKNngkdXEeobR76b53LETtpyT\n");
        var facts = new List<Fact> { new("crossplatform.contentextraction", "Document Content", FactClassification.SystemContextMetric, new Dictionary<string, string?> { ["path"] = BraveDb, ["text_content"] = "send to 1BoatSLRHtKNngkdXEeobR76b53LETtpyT" }) };
        var ctx = new AnalysisContext { Facts = facts, Progress = new ProgressBroadcaster(), Footprint = new FootprintLog(), SidecarBaseDirectory = dir.Path };
        var findings = await new KeywordHashAnalyzerModule().AnalyzeAsync(ctx, CancellationToken.None);
        Assert.Contains(findings, f => f.SubArtifact == "Crypto Address Watchlist Hit" && f.Severity == Severity.High);
    }
}
