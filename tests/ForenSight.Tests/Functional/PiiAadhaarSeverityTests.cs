using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// PLAN-FIXES-2026-09-10 item 5: a Verhoeff-failing Aadhaar-shaped hit was stuck at
/// <c>Severity.Medium</c>, which made it invisible to every <see cref="NoiseClassifier"/> path rule
/// regardless of location. Aadhaar now drops to <c>Severity.Low</c> on a failing checksum (never
/// dropped from the fact set) so it becomes eligible for the SAME existing noise toggle every other
/// system-noise fact already uses. Synthetic, checksum-computed values only — never a real Aadhaar.
/// </summary>
public sealed class PiiAadhaarSeverityTests
{
    private const string Sidecar = "/nonexistent-sidecar";

    // Verhoeff-valid synthetic 12-digit values (computed against Checksums.Verhoeff, not sampled
    // from any real document). Not a placeholder run, not a sequential run.
    private const string ValidAadhaar = "234598761231";
    // Same digit population, last digit changed so Verhoeff fails.
    private const string InvalidAadhaar = "234598761230";

    private static async Task<IReadOnlyList<Fact>> AnalyzeAsync(string content, string? path = null)
    {
        var fields = new Dictionary<string, string?> { ["content"] = content };
        fields["path"] = path ?? "/Users/x/Documents/a.txt";   // a user file unless a test says otherwise
        var facts = new List<Fact> { new("crossplatform.filecategory", "Notes", FactClassification.SystemContextMetric, fields) };
        var context = new AnalysisContext { Facts = facts, Progress = new ProgressBroadcaster(), Footprint = new FootprintLog(), SidecarBaseDirectory = Sidecar };
        return await new KeywordHashAnalyzerModule().AnalyzeAsync(context, CancellationToken.None);
    }

    [Fact]
    public async Task Checksum_valid_Aadhaar_near_a_proximity_keyword_is_Medium_in_a_user_file()
    {
        var findings = await AnalyzeAsync($"Aadhaar number on file: {ValidAadhaar}");
        var hit = Assert.Single(findings, f => f.SubArtifact == "PII Hit" && f.Fields["matchKind"] == "pii:IndianAadhaar");
        Assert.Equal(Severity.Medium, hit.Severity);
    }

    [Fact]
    public async Task Checksum_valid_Aadhaar_with_no_proximity_keyword_is_only_Plausible_so_Low()
    {
        var findings = await AnalyzeAsync($"order reference {ValidAadhaar} confirmed");
        var hit = Assert.Single(findings, f => f.SubArtifact == "PII Hit" && f.Fields["matchKind"] == "pii:IndianAadhaar");
        Assert.Equal(Severity.Low, hit.Severity);   // Verhoeff alone passes 1 in 10 random numbers
    }

    [Fact]
    public async Task Checksum_failing_Aadhaar_drops_to_Low_but_is_never_dropped_from_the_fact_set()
    {
        var findings = await AnalyzeAsync($"Aadhaar number on file: {InvalidAadhaar}");
        var hit = Assert.Single(findings, f => f.SubArtifact == "PII Hit" && f.Fields["matchKind"] == "pii:IndianAadhaar");
        Assert.Equal(Severity.Low, hit.Severity);
        Assert.Equal("False", hit.Fields["checksumValid"]);
    }

    [Theory]
    [InlineData("234567890123", true)]  // ascending
    [InlineData("987654321098", true)]  // descending
    [InlineData(ValidAadhaar, false)] // real-shaped, Verhoeff-valid fixture must not misfire
    public void IsSequentialDigitRun_flags_only_ascending_or_descending_runs(string value, bool expected)
    {
        Assert.Equal(expected, PiiEngine.IsSequentialDigitRun(value));
    }

    [Fact]
    public async Task Sequential_digit_run_is_never_reported_as_an_Aadhaar_hit_at_all()
    {
        var findings = await AnalyzeAsync("Aadhaar number on file: 234567890123");
        Assert.DoesNotContain(findings, f => f.SubArtifact == "PII Hit" && f.Fields["matchKind"] == "pii:IndianAadhaar");
    }

    /// <summary>Proves (c)3's "no new mechanism needed" claim: a Low-severity, checksum-failing
    /// Aadhaar hit becomes eligible for the SAME path-based noise rule every other system-noise fact
    /// uses (win-winsxs, an existing OS-agnostic-by-sub, Windows-scoped rule), purely because it is
    /// now Low severity — nothing in NoiseClassifier itself changed.</summary>
    [Fact]
    public async Task Low_severity_Aadhaar_hit_in_a_system_noise_path_is_classified_hidden()
    {
        var findings = await AnalyzeAsync($"Aadhaar number on file: {InvalidAadhaar}", @"C:\Windows\WinSxS\amd64_foo\cache.log");
        var hit = Assert.Single(findings, f => f.SubArtifact == "PII Hit" && f.Fields["matchKind"] == "pii:IndianAadhaar");
        Assert.Equal(Severity.Low, hit.Severity);

        var classified = NoiseClassifier.Classify(new[] { hit }, HostOs.Windows, null, Sidecar, new FootprintLog());
        Assert.Equal(NoiseClassifier.ClassSystemChurn, classified[0].Fields[NoiseClassifier.NoiseClassField]);
    }

    // Superseded deliberately. Downgrading to Low made these eligible for PATH rules, but 643 of the
    // 768 real hits sat in user paths no path rule reaches, so they all stayed on screen — which was
    // the actual complaint. A failing checksum is now noise by its own merit, independent of path.
    // A Verhoeff-VALID hit in the same place stays visible; that is the pairing that matters.
    [Fact]
    public async Task Checksum_failing_Aadhaar_in_a_user_content_path_is_hidden_but_a_valid_one_is_not()
    {
        var failing = await AnalyzeAsync($"Aadhaar number on file: {InvalidAadhaar}", @"C:\Users\alex\Desktop\notes.txt");
        var failingHit = Assert.Single(failing, f => f.SubArtifact == "PII Hit" && f.Fields["matchKind"] == "pii:IndianAadhaar");
        var classifiedFailing = NoiseClassifier.Classify(new[] { failingHit }, HostOs.Windows, null, Sidecar, new FootprintLog());
        Assert.Equal(NoiseClassifier.ClassSystemNoise, classifiedFailing[0].Fields[NoiseClassifier.NoiseClassField]);

        var valid = await AnalyzeAsync($"Aadhaar number on file: {ValidAadhaar}", @"C:\Users\alex\Desktop\notes.txt");
        var validHit = Assert.Single(valid, f => f.SubArtifact == "PII Hit" && f.Fields["matchKind"] == "pii:IndianAadhaar");
        var classifiedValid = NoiseClassifier.Classify(new[] { validHit }, HostOs.Windows, null, Sidecar, new FootprintLog());
        Assert.Null(classifiedValid[0].Fields.GetValueOrDefault(NoiseClassifier.NoiseClassField));
    }

    // The operator's complaint was volume, not ranking: 643 of 768 real hits failed Verhoeff and sat
    // in user paths no existing path rule could reach, so downgrading alone left them all on screen.
    // A failing checksum now classifies the row as noise wherever it sits — hidden by default, still
    // in facts.json, still one click away.
    [Fact]
    public async Task Checksum_failing_Aadhaar_is_classified_as_noise_wherever_it_sits()
    {
        var findings = await AnalyzeAsync($"Aadhaar number on file: {InvalidAadhaar}", "/Users/x/Downloads/receipt.pdf");
        var hit = Assert.Single(findings, f => f.SubArtifact == "PII Hit" && f.Fields["matchKind"] == "pii:IndianAadhaar");
        Assert.Equal(NoiseClassifier.ClassSystemNoise, hit.Fields[NoiseClassifier.NoiseClassField]);
        Assert.Contains("Verhoeff", hit.Fields[NoiseClassifier.NoiseReasonField]);
    }

    [Fact]
    public async Task Checksum_valid_Aadhaar_is_never_classified_as_noise()
    {
        var findings = await AnalyzeAsync($"Aadhaar number on file: {ValidAadhaar}", "/Users/x/Downloads/receipt.pdf");
        var hit = Assert.Single(findings, f => f.SubArtifact == "PII Hit" && f.Fields["matchKind"] == "pii:IndianAadhaar");
        Assert.Null(hit.Fields.GetValueOrDefault(NoiseClassifier.NoiseClassField));
    }
}
