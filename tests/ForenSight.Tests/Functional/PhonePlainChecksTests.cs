using System.Security.Cryptography;
using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>Phone plain checks: attachment hashes, identifier watchlist, BIP-39 severity/masking, Echap stalkerware list.</summary>
public sealed class PhonePlainChecksTests
{
    private const string Mnemonic = "legal winner thank year wave sausage worth useful legal winner thank yellow";
    private static readonly string BadSha = Convert.ToHexString(SHA256.HashData("bad-attachment"u8.ToArray())).ToLowerInvariant();
    private static readonly string GoodSha = Convert.ToHexString(SHA256.HashData("fine-attachment"u8.ToArray())).ToLowerInvariant();

    private static Fact Phone(string module, string sub, params (string, string)[] f) =>
        new(module, sub, FactClassification.SystemContextMetric, f.ToDictionary(x => x.Item1, x => (string?)x.Item2));

    private static async Task<(IReadOnlyList<Fact> Findings, FootprintLog Log)> Run(string sidecar, params Fact[] facts)
    {
        var log = new FootprintLog();
        var ctx = new AnalysisContext { Facts = facts, Progress = new ProgressBroadcaster(), Footprint = log, SidecarBaseDirectory = sidecar };
        return (await new KeywordHashAnalyzerModule().AnalyzeAsync(ctx, CancellationToken.None), log);
    }

    private static string Sidecar(TempDirectory t, string rel, string content)
    {
        var p = Path.Combine(t.Path, rel);
        Directory.CreateDirectory(Path.GetDirectoryName(p)!);
        File.WriteAllText(p, content);
        return t.Path;
    }

    private static string Footprint(FootprintLog log) => string.Join("\n", log.Snapshot().Select(e => e.Detail));

    // ---- 1. attachment hashes ----
    [Fact]
    public async Task Attachment_sha256_on_a_known_bad_hashset_emits_a_Hash_Match_naming_sha_and_record()
    {
        using var t = new TempDirectory();
        Sidecar(t, "hashsets/known-bad/bad.txt", BadSha + "\n");
        var msg = Phone("mobile.android", "Messages", ("record_id", "77"), ("direction", "incoming"), ("counterpart", "+14155550123"), ("attachment_sha256", GoodSha + ";" + BadSha));
        var (f, log) = await Run(t.Path, msg);
        var hit = Assert.Single(f, x => x.SubArtifact == "Hash Match");
        Assert.Equal("mobile.android", hit.Fields["sourceModuleId"]);
        Assert.Equal("Messages", hit.Fields["sourceSubArtifact"]);
        Assert.Equal(BadSha, hit.Fields["sha256"]);
        Assert.Equal("77", hit.Fields["record_id"]);
        Assert.Equal("incoming", hit.Fields["direction"]);
        Assert.Equal("+14155550123", hit.Fields["counterpart"]);
        Assert.Contains("Phone attachment hashes: 2", Footprint(log));
    }

    [Fact]
    public async Task Clean_attachment_hash_emits_nothing_and_no_hashset_is_disclosed_as_not_run()
    {
        using var t = new TempDirectory();
        var msg = Phone("mobile.ios", "Messages", ("record_id", "1"), ("attachment_sha256", BadSha));
        var (f, log) = await Run(t.Path, msg);
        Assert.DoesNotContain(f, x => x.SubArtifact == "Hash Match");
        Assert.Contains("Phone attachment hashes: NOT RUN", Footprint(log));
    }

    // ---- 2. watchlist ----
    private const string Watch = "phone:+91 98765 43210,mule A\nphone:+14155550123\nupi:Scammer.One@okaxis\nimei:356938035643809\nwallet:0x742d35Cc6634C0532925a3b844Bc454e4438f44e,wallet X\n";

    [Fact]
    public async Task Watchlisted_number_is_matched_across_Indian_formats_and_E164_exactly()
    {
        using var t = new TempDirectory();
        Sidecar(t, "mobile/watchlist.txt", Watch);
        var (f, log) = await Run(t.Path,
            Phone("mobile.ios", "Call Log", ("record_id", "1"), ("counterpart", "09876543210")),
            Phone("mobile.android", "Messages", ("record_id", "2"), ("direction", "incoming"), ("counterpart", "+919876543210")),
            Phone("mobile.android", "Messages", ("record_id", "3"), ("counterpart", "+14155550123")),
            Phone("mobile.android", "Messages", ("record_id", "4"), ("counterpart", "+24155550123")),
            Phone("mobile.android", "Messages", ("record_id", "5"), ("counterpart", "9876543211")));
        var hits = f.Where(x => x.SubArtifact == "Phone Watchlist Hit").ToList();
        Assert.Equal(new[] { "1", "2", "3" }, hits.Select(h => h.Fields["record_id"]!).OrderBy(x => x));
        Assert.All(hits, h => Assert.Equal(Severity.High, h.Severity));
        Assert.Equal("In contact with a watchlisted phone number", hits[0].Fields["summary"]);
        Assert.Contains("sha256=", Footprint(log));
    }

    [Fact]
    public async Task Watchlisted_upi_and_imei_match_in_bodies_and_a_bad_luhn_imei_does_not()
    {
        using var t = new TempDirectory();
        Sidecar(t, "mobile/watchlist.txt", Watch);
        var (f, _) = await Run(t.Path,
            Phone("mobile.android", "Messages", ("record_id", "1"), ("body", "pay to scammer.one@OKAXIS now")),
            Phone("mobile.android", "Messages", ("record_id", "2"), ("body", "pay to someone.else@okaxis now")),
            Phone("mobile.android", "Device", ("record_id", "3"), ("imei", "356938035643809")),
            Phone("mobile.android", "Device", ("record_id", "4"), ("imei", "356938035643808")));
        var hits = f.Where(x => x.SubArtifact == "Phone Watchlist Hit").ToDictionary(h => h.Fields["record_id"]!);
        Assert.Equal(new[] { "1", "3" }, hits.Keys.OrderBy(k => k));
        Assert.Equal("UPI id", hits["1"].Fields["watchKind"]);
        Assert.Equal("This device carries a watchlisted IMEI", hits["3"].Fields["summary"]);
    }

    [Fact]
    public async Task Watchlisted_wallet_in_a_message_reuses_the_crypto_watchlist_path()
    {
        using var t = new TempDirectory();
        Sidecar(t, "mobile/watchlist.txt", Watch);
        var (f, _) = await Run(t.Path, Phone("mobile.android", "Messages", ("record_id", "9"), ("body", "send to 0x742d35Cc6634C0532925a3b844Bc454e4438f44e please")));
        var hit = Assert.Single(f, x => x.SubArtifact == "Crypto Address Watchlist Hit");
        Assert.Equal("In contact with a watchlisted crypto wallet", hit.Fields["summary"]);
        Assert.Equal("wallet X", hit.Fields["listName"]);
    }

    [Fact]
    public async Task Absent_watchlist_and_stalkerware_files_are_disclosed_as_not_run_on_a_phone_scan_only()
    {
        using var t = new TempDirectory();
        var (_, phoneLog) = await Run(t.Path, Phone("mobile.android", "Messages", ("body", "hi")));
        var text = Footprint(phoneLog);
        Assert.Contains("Phone watchlist: NOT RUN", text);
        Assert.Contains("Stalkerware list: NOT RUN", text);
        var (_, pcLog) = await Run(t.Path, Phone("windows.artifacts", "Prefetch", ("path", "x")));
        Assert.DoesNotContain("Phone watchlist", Footprint(pcLog));
    }

    // ---- 3. BIP-39 ----
    [Fact]
    public async Task Checksummed_seed_phrase_is_High_and_masked_everywhere()
    {
        using var t = new TempDirectory();
        var (f, log) = await Run(t.Path, Phone("mobile.ios", "Messages", ("record_id", "1"), ("body", $"my backup: {Mnemonic} dont share")));
        var hit = Assert.Single(f, x => x.SubArtifact == "PII Hit" && x.Fields["matchKind"] == "pii:SeedPhrase");
        Assert.Equal(Severity.High, hit.Severity);
        Assert.Equal("legal … yellow (12 words, middle withheld)", hit.Fields["matchedValue"]);
        Assert.DoesNotContain("sausage", string.Join("|", hit.Fields.Values));
        Assert.DoesNotContain("sausage", Footprint(log));
    }

    [Fact]
    public async Task Seed_phrase_without_a_valid_checksum_is_Medium()
    {
        using var t = new TempDirectory();
        const string bad = "legal winner thank year wave sausage worth useful legal winner thank zoo";
        var (f, _) = await Run(t.Path, Phone("mobile.ios", "Messages", ("body", $"note: {bad}")));
        var hit = Assert.Single(f, x => x.SubArtifact == "PII Hit" && x.Fields["matchKind"] == "pii:SeedPhrase");
        Assert.Equal(Severity.Medium, hit.Severity);
        Assert.Equal("False", hit.Fields["checksumValid"]);
    }

    [Fact]
    public void Embedded_wordlist_is_the_official_bip39_english_list()
    {
        using var s = typeof(KeywordHashAnalyzerModule).Assembly.GetManifestResourceStream(
            typeof(KeywordHashAnalyzerModule).Assembly.GetManifestResourceNames().Single(n => n.EndsWith("bip39-english.txt")))!;
        // SHA-256 of bitcoin/bips bip-0039/english.txt, checked 2026-10-29.
        Assert.Equal("2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda", Convert.ToHexString(SHA256.HashData(s)).ToLowerInvariant());
    }

    // ---- 4. stalkerware ----
    private const string Ioc = """
        - name: TheTruthSpy
          names:
          - Copy9
          type: stalkerware
          packages:
          - com.systemservice  # note
          - com.fone
          certificates:
          - 31A6ECECD97CF39BC4126B8745CD94A7C30BF81C
          websites:
          - copy9.com
        - name: HelloSpy
          type: stalkerware
          packages:
          - com.hellospy.app
        """;

    [Fact]
    public async Task Installed_package_on_the_stalkerware_list_is_High_with_the_list_name()
    {
        using var t = new TempDirectory();
        Sidecar(t, "mobile/stalkerware-ioc.yaml", Ioc);
        var (f, log) = await Run(t.Path,
            Phone("mobile.android", "Installed Applications", ("record_id", "5"), ("package", "com.systemservice"), ("application", "System Service")),
            Phone("mobile.android", "Installed Applications", ("package", "com.hellospy.app")),
            Phone("mobile.android", "Installed Applications", ("package", "com.android.chrome")),
            Phone("mobile.ios", "Installed Applications", ("package", "com.fone")));
        var hits = f.Where(x => x.SubArtifact == "Known Stalkerware Package").ToList();
        Assert.Equal(2, hits.Count);
        var first = hits.Single(h => h.Fields["package"] == "com.systemservice");
        Assert.Equal(Severity.High, first.Severity);
        Assert.Equal("TheTruthSpy", first.Fields["stalkerwareName"]);
        var text = Footprint(log);
        Assert.Contains("3 package name(s) loaded", text);
        Assert.Contains("1 certificate hash(es) were NOT matched", text);
        Assert.Contains("sha256=", text);
    }
}
