using System.Text;
using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>One assertion per row of docs/HIT-SEVERITY-RULES.md: confidence (checks passed) x sensitivity gives the tier, location shifts it. Synthetic values only.</summary>
public sealed class HitSeverityRulesTests
{
    private const Severity L = Severity.Low, M = Severity.Medium, H = Severity.High;
    private const string Aadhaar = "234598761231";   // Verhoeff-valid synthetic
    private const string Card = "4539578763621486";   // Luhn-valid, Visa IIN, not a documented test number

    private static HitRating Rate(PiiKind kind, string value, string around, bool user = true, bool known = false, string? path = null, string? field = null, bool? checksum = null)
    {
        var text = around.Replace("{v}", value);
        var valid = checksum ?? kind switch
        {
            PiiKind.CreditCard or PiiKind.Imei or PiiKind.SimIccid => Checksums.Luhn(value),
            PiiKind.IndianAadhaar => Checksums.Verhoeff(value),
            PiiKind.BitcoinAddress => value.StartsWith("bc1") ? Checksums.Bech32Checksum(value) : Checksums.Base58CheckBitcoin(value),
            PiiKind.TronAddress => Checksums.Base58CheckBitcoin(value),
            PiiKind.EthereumAddress => Checksums.Eip55(value),
            PiiKind.Iban => Checksums.IbanMod97(value),
            PiiKind.Gstin => Checksums.Gstin(value),
            _ => false,
        };
        return HitRater.RatePii(new PiiHit(kind, value, text.IndexOf(value, StringComparison.Ordinal), valid), text, field, path, user, known);
    }

    private static void Expect(HitRating r, Severity sev, HitConf conf) { Assert.Equal(conf, r.Conf); Assert.Equal(sev, r.Severity); }

    [Fact]
    public void Ladder_matrix_is_exactly_the_documented_table_and_never_reaches_Critical()
    {
        Severity[][] user = { new[] { L, M, H, H }, new[] { L, L, M, H }, new[] { L, L, M, H }, new[] { L, L, M, M }, new[] { L, L, L, M } };
        foreach (HitSens s in Enum.GetValues<HitSens>())
            foreach (HitConf c in Enum.GetValues<HitConf>())
            {
                Assert.Equal(user[(int)s][(int)c], HitRater.Tier(s, c, true));
                Assert.Equal(user[(int)s][(int)c] == L ? L : user[(int)s][(int)c] - 1, HitRater.Tier(s, c, false));   // outside a user file: one tier down
                Assert.True(HitRater.Tier(s, c, true) <= H);
            }
    }

    // ---- phones -----------------------------------------------------------------------------------

    [Theory]
    [InlineData("reach me on {v}", "+91 98765 43210", true, "Validated", Severity.Medium)]        // valid country code, length and plan
    [InlineData("mobile: {v}", "+91 98765 43210", true, "Confirmed", Severity.Medium)]            // + label word
    [InlineData("reach me on {v}", "+91 98765 43210", false, "Validated", Severity.Low)]          // not in a user file
    [InlineData("call {v}", "+1 415 867 5309", true, "Confirmed", Severity.Medium)]               // NANP plan valid
    [InlineData("see {v}", "98104 27365", true, "Plausible", Severity.Low)]                       // national form, no label
    [InlineData("Mobile: {v}", "98104 27365", true, "Validated", Severity.Medium)]                // national form + label
    [InlineData("call {v}", "+1 212 555 0142", true, "Weak", Severity.Low)]                       // fictional 555-01xx range
    [InlineData("call {v}", "9876543210", true, "Weak", Severity.Low)]                            // sequential
    [InlineData("call {v}", "9000000000", true, "Weak", Severity.Low)]                            // repeated digits
    [InlineData("call {v}", "+999 123 456 789", true, "Weak", Severity.Low)]                      // no such country code
    [InlineData("call {v}", "(212) 123-4567", true, "Weak", Severity.Low)]                        // exchange cannot start with 1
    [InlineData("on {v}", "2024-01-15", true, "Weak", Severity.Low)]                              // a date
    [InlineData("build {v}", "10.0.19041.1234", true, "Weak", Severity.Low)]                      // a version
    public void Phone_rows(string around, string value, bool user, string conf, Severity sev) => Expect(Rate(PiiKind.Phone, value, around, user), sev, Enum.Parse<HitConf>(conf));

    // ---- emails -----------------------------------------------------------------------------------

    [Theory]
    [InlineData("write to {v}", "priya.nair@gmail.com", true, "Validated", Severity.Medium)]      // real TLD + consumer mailbox
    [InlineData("write to {v}", "priya.nair@gmail.com", false, "Validated", Severity.Low)]
    [InlineData("write to {v}", "j.smith@acme-corp.com", true, "Plausible", Severity.Low)]        // valid but unlabelled corporate
    [InlineData("contact: {v}", "j.smith@acme-corp.com", true, "Validated", Severity.Medium)]
    [InlineData("write to {v}", "someone@example.org", true, "Weak", Severity.Low)]               // example domain
    [InlineData("write to {v}", "user@company.test", true, "Weak", Severity.Low)]
    [InlineData("write to {v}", "noreply@github.com", true, "Weak", Severity.Low)]                // vendor
    [InlineData("write to {v}", "a1b2c3d4e5f6a7b8c9d0e1f2@o12.ingest.sentry.io", true, "Weak", Severity.Low)]   // machine id
    [InlineData("write to {v}", "bob@nonexistent.zzz", true, "Weak", Severity.Low)]               // not a TLD
    [InlineData("write to {v}", "xxxxxxx@gmail.com", true, "Weak", Severity.Low)]                 // masked
    public void Email_rows(string around, string value, bool user, string conf, Severity sev) => Expect(Rate(PiiKind.Email, value, around, user), sev, Enum.Parse<HitConf>(conf));

    // ---- cards ------------------------------------------------------------------------------------

    [Fact]
    public void Card_rows()
    {
        Expect(Rate(PiiKind.CreditCard, Card, "card {v} charged"), H, HitConf.Confirmed);                 // Luhn + IIN + context
        Expect(Rate(PiiKind.CreditCard, Card, "ref {v} charged"), M, HitConf.Validated);                  // no context
        Expect(Rate(PiiKind.CreditCard, Card, "card {v} charged", user: false), M, HitConf.Confirmed);    // one tier down
        Expect(Rate(PiiKind.CreditCard, "4539578763621487", "card {v}"), L, HitConf.Weak);                // Luhn fails
        Expect(Rate(PiiKind.CreditCard, "4111111111111111", "card {v}", known: true), L, HitConf.Weak);   // documented test card
        Expect(Rate(PiiKind.CreditCard, Card, "visa {v} exp 09/29"), H, HitConf.Confirmed);
    }

    // ---- secrets ----------------------------------------------------------------------------------

    [Fact]
    public void Secret_rows()
    {
        Expect(Rate(PiiKind.CloudAccessKey, "AKIAIOSFODNN7EXAMPLE", "aws_access_key_id = {v}"), L, HitConf.Weak);              // the documented example key
        Expect(Rate(PiiKind.CloudAccessKey, "AKIAZ7Q3MV5XK2JHD8PB", "aws_access_key_id = {v}"), H, HitConf.Confirmed);
        Expect(Rate(PiiKind.CloudAccessKey, "AKIAZ7Q3MV5XK2JHD8PB", "aws_access_key_id = {v}", user: false), M, HitConf.Confirmed);
        Expect(Rate(PiiKind.CloudAccessKey, "AKIAXXXXXXXXXXXXXXXX", "key {v}"), L, HitConf.Weak);                                // placeholder
        Expect(Rate(PiiKind.ApiKeySecret, "ghp_Zk3Qp9Xv2LmN8bT5rY7wC1dF4gH6jK0sA2eU", "token {v}"), H, HitConf.Confirmed);       // known prefix + entropy (+ label)
        Expect(Rate(PiiKind.ApiKeySecret, "ghp_" + new string('x', 36), "token {v}"), L, HitConf.Weak);                          // placeholder
        Expect(Rate(PiiKind.ApiKeySecret, "sk-ui-strings-json_b486fa9f26edec62eaed413983", "see {v}"), L, HitConf.Weak);                  // prose-like, not random
        Expect(Rate(PiiKind.ApiKeySecret, "api_key = \"k9Xz2LmQ8vR4tYb7WcN1dF5gH3jK6sA0\"", "{v}", path: "/Users/x/proj/.env"), H, HitConf.Confirmed);
        Expect(Rate(PiiKind.ApiKeySecret, "api_key = YOUR_API_KEY_HERE_1234567890", "{v}"), L, HitConf.Weak);
        Expect(Rate(PiiKind.PaymentGatewayKey, "sk_live_" + "Zk3Qp9Xv2LmN8bT5rY7wC1dF", "{v}"), H, HitConf.Validated);
        Expect(Rate(PiiKind.PaymentGatewayKey, "sk_test_" + "Zk3Qp9Xv2LmN8bT5rY7wC1dF", "{v}"), M, HitConf.Plausible);          // sandbox
        Expect(Rate(PiiKind.PaymentGatewayKey, "pk_live_" + "Zk3Qp9Xv2LmN8bT5rY7wC1dF", "{v}"), L, HitConf.Weak);                // publishable: public by design
        Expect(Rate(PiiKind.DatabaseCredential, "postgres://app:S3cr3tPassw0rd!x@db.internal.corp:5432/app", "{v}"), H, HitConf.Confirmed);
        Expect(Rate(PiiKind.DatabaseCredential, "postgres://user:password@localhost/db", "{v}"), L, HitConf.Weak);
    }

    [Fact]
    public void Private_key_rows()
    {
        var header = "-----BEGIN RSA PRIVATE KEY-----";
        Expect(Rate(PiiKind.PrivateKeyBlock, header, "a doc quoting {v} as an example"), M, HitConf.Plausible);                    // header only
        var body = string.Concat(Enumerable.Repeat("MIIEowIBAAKCAQEAxK9v2LmQ8vR4tYb7WcN1dF5gH3jK6sA0\n", 5));
        Expect(Rate(PiiKind.PrivateKeyBlock, header, "{v}\n" + body + "-----END RSA PRIVATE KEY-----"), H, HitConf.Validated);       // full body
        Expect(Rate(PiiKind.PrivateKeyBlock, header, "{v}\n" + body + "-----END RSA PRIVATE KEY-----", path: "/Users/x/.ssh/id_rsa"), H, HitConf.Confirmed);
    }

    [Fact]
    public void Jwt_rows_are_capped_at_Medium()
    {
        string B64(string s) => Convert.ToBase64String(Encoding.UTF8.GetBytes(s)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        var real = B64("{\"alg\":\"HS256\",\"typ\":\"JWT\"}") + "." + B64("{\"user\":\"a\",\"exp\":1900000000}") + ".c2lnbmF0dXJlc2lnbmF0dXJl";
        Expect(Rate(PiiKind.Jwt, real, "Authorization: Bearer {v}"), M, HitConf.Confirmed);
        var sample = B64("{\"alg\":\"HS256\",\"typ\":\"JWT\"}") + "." + B64("{\"sub\":\"1234567890\",\"name\":\"John Doe\"}") + ".c2lnbmF0dXJlc2lnbmF0dXJl";
        Expect(Rate(PiiKind.Jwt, sample, "{v}"), L, HitConf.Weak);                                                          // jwt.io sample
    }

    [Fact]
    public void Seed_phrase_rows()
    {
        var twelve = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        Expect(Rate(PiiKind.SeedPhrase, twelve, "recovery phrase: {v}", checksum: true), H, HitConf.Validated);                     // 12 words + wallet context
        Expect(Rate(PiiKind.SeedPhrase, twelve, "directions {v}", checksum: true), M, HitConf.Plausible);                           // 1-in-16 by chance, no context
        Expect(Rate(PiiKind.SeedPhrase, twelve, "recovery phrase: {v}", checksum: false), L, HitConf.Weak);
        var twentyFour = string.Join(' ', Enumerable.Repeat("abandon", 23)) + " art";
        Expect(Rate(PiiKind.SeedPhrase, twentyFour, "backup {v}", checksum: true), H, HitConf.Confirmed);
    }

    // ---- national IDs -----------------------------------------------------------------------------

    [Fact]
    public void National_id_rows()
    {
        Expect(Rate(PiiKind.IndianAadhaar, "2345 9876 1231", "Aadhaar: {v}"), H, HitConf.Confirmed);                // Verhoeff + label + grouped
        Expect(Rate(PiiKind.IndianAadhaar, Aadhaar, "Aadhaar: {v}"), M, HitConf.Validated);                          // Verhoeff + label
        Expect(Rate(PiiKind.IndianAadhaar, Aadhaar, "order {v} shipped"), L, HitConf.Plausible);                      // Verhoeff alone is 1 in 10
        Expect(Rate(PiiKind.IndianAadhaar, "234598761230", "Aadhaar: {v}"), L, HitConf.Weak);                         // Verhoeff fails
        Expect(Rate(PiiKind.IndianPan, "ABCPK1234D", "PAN: {v} name: Asha"), H, HitConf.Confirmed);
        Expect(Rate(PiiKind.IndianPan, "ABCPK1234D", "ref {v} ok"), L, HitConf.Plausible);
        Expect(Rate(PiiKind.UsSsn, "078-05-1120", "SSN {v}"), L, HitConf.Weak);                                      // the Woolworth wallet SSN
        Expect(Rate(PiiKind.UsSsn, "512-34-6789", "SSN {v}"), M, HitConf.Validated);
        Expect(Rate(PiiKind.Gstin, "29AAGCB7383J1Z4", "GSTIN {v} invoice", checksum: true), M, HitConf.Confirmed);    // registry id, capped at Medium
        Expect(Rate(PiiKind.Gstin, "29AAGCB7383J1Z4", "GSTIN {v}", checksum: false), L, HitConf.Weak);
        Expect(Rate(PiiKind.Passport, "A1234567", "passport no {v} nationality Indian"), M, HitConf.Validated);
        Expect(Rate(PiiKind.Passport, "A1234567", "ref {v}"), L, HitConf.Weak);
    }

    // ---- financial identifiers --------------------------------------------------------------------

    [Fact]
    public void Financial_rows()
    {
        const string Btc = "1BoatSLRHtKNngkdXEeobR76b53LETtpyT";
        Expect(Rate(PiiKind.BitcoinAddress, Btc, "send to {v}"), M, HitConf.Validated);
        Expect(Rate(PiiKind.BitcoinAddress, Btc, "wallet address {v}"), H, HitConf.Confirmed);
        Expect(Rate(PiiKind.BitcoinAddress, Btc + "x", "wallet {v}", checksum: false), L, HitConf.Weak);
        Expect(Rate(PiiKind.BitcoinAddress, Btc, "wallet address {v}", known: true), L, HitConf.Weak);
        Expect(Rate(PiiKind.EthereumAddress, "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed", "to {v}"), M, HitConf.Validated);       // EIP-55 mixed case
        Expect(Rate(PiiKind.EthereumAddress, "0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed", "to {v}"), L, HitConf.Weak);              // single case proves nothing
        Expect(Rate(PiiKind.Iban, "GB29 NWBK 6016 1331 9268 19", "pay {v}"), M, HitConf.Validated);
        Expect(Rate(PiiKind.Iban, "GB29 NWBK 6016 1331 9268 19", "IBAN {v}"), H, HitConf.Confirmed);
        Expect(Rate(PiiKind.UpiId, "arjun.mehta@okhdfcbank", "pay {v}"), L, HitConf.Plausible);
        Expect(Rate(PiiKind.UpiId, "arjun.mehta@okhdfcbank", "UPI: {v}"), M, HitConf.Validated);
        Expect(Rate(PiiKind.UpiId, "9876543210@ybl", "UPI {v}"), L, HitConf.Weak);                                                   // sequential mobile number
        Expect(Rate(PiiKind.UpiId, "98xxxxxxxx@ybl", "UPI {v}"), L, HitConf.Weak);                                                   // masked
        Expect(Rate(PiiKind.Cvv, "cvv 123", "card 4539 5787 6362 1486 {v}"), M, HitConf.Validated);   // card context, financial tier
    }

    // ---- technical identifiers --------------------------------------------------------------------

    [Fact]
    public void Technical_rows_never_exceed_Medium()
    {
        Expect(Rate(PiiKind.IpAddress, "8.8.8.8", "dns {v}"), L, HitConf.Plausible);
        Expect(Rate(PiiKind.IpAddress, "8.8.8.8", "ssh to {v}"), L, HitConf.Validated);                                             // an IP is never above Low on its own
        Expect(Rate(PiiKind.IpAddress, "192.168.1.5", "ssh to {v}"), L, HitConf.Weak);                                               // private
        Expect(Rate(PiiKind.IpAddress, "203.0.113.9", "ssh to {v}"), L, HitConf.Weak);                                               // documentation range
        Expect(Rate(PiiKind.MacAddress, "3c:21:9c:17:70:96", "mac address {v}"), M, HitConf.Confirmed);
        Expect(Rate(PiiKind.MacAddress, "01:00:5e:00:00:fb", "mac address {v}"), L, HitConf.Weak);                                   // multicast
        Expect(Rate(PiiKind.GpsCoordinates, "12.971599, 77.594566", "lat/lon {v}"), M, HitConf.Confirmed);
        Expect(Rate(PiiKind.GpsCoordinates, "12.9, 77.5", "{v}"), L, HitConf.Weak);                                                  // coarse
        Expect(Rate(PiiKind.Imei, "356938035643809", "IMEI {v}"), M, HitConf.Confirmed);                                             // Luhn + TAC prefix + label
        Expect(Rate(PiiKind.Imei, "356938035643808", "IMEI {v}"), L, HitConf.Weak);
    }

    // ---- operator lists ---------------------------------------------------------------------------

    [Fact]
    public void Keyword_list_rows()
    {
        HitRating Kw(bool whole, bool user, int co = 0) => HitRater.RateList(false, M, whole, "hawala", "a note about hawala", 13, "/Users/x/n.txt", user, co);
        Assert.Equal(M, Kw(true, true).Severity);          // whole-word term in a user file
        Assert.Equal(L, Kw(true, false).Severity);         // outside a user file
        Assert.Equal(L, Kw(false, true).Severity);         // substring match is only Plausible
        Assert.Equal(H, HitRater.CoOccurrenceTier(HitConf.Validated, true, M, 3));
        Assert.Null(HitRater.CoOccurrenceTier(HitConf.Validated, true, M, 2));
        Assert.Null(HitRater.CoOccurrenceTier(HitConf.Validated, false, M, 5));
        Assert.Null(HitRater.CoOccurrenceTier(HitConf.Plausible, true, M, 5));
        Assert.Equal(L, HitRater.RateList(false, L, true, "x", "x", 0, null, true, 0).Severity);   // a Low list stays Low
    }

    [Theory]
    [InlineData("password=S3cretPass99", "/Users/x/app/settings.ini", true, Severity.High, "Confirmed")]   // credential line in a config file
    [InlineData("password: hunter2x", "/Users/x/notes.md", true, Severity.High, "Validated")]              // mixed classes, no config context
    [InlineData("password=S3cretPass99", "/Users/x/app/settings.ini", false, Severity.Medium, "Confirmed")]
    [InlineData("password=changeme", "/Users/x/app/settings.ini", true, Severity.Low, "Weak")]              // placeholder
    [InlineData("password=${DB_PASSWORD}", "/Users/x/app/settings.ini", true, Severity.Low, "Weak")]        // variable reference
    [InlineData("password=getpass()", "/Users/x/app/run.py", true, Severity.Low, "Weak")]                   // code
    public void Credential_regex_rows(string matched, string path, bool user, Severity sev, string conf)
    {
        var r = HitRater.RateList(true, H, false, matched, "x " + matched, 2, path, user, 0);
        Assert.Equal(Enum.Parse<HitConf>(conf), r.Conf); Assert.Equal(sev, r.Severity);
    }

    [Fact]
    public void Credential_in_a_url_query_is_a_link_not_a_stored_credential()
    {
        var text = "https://zoom.us/j/123?pwd=QlRFYkd3SGZxbEdWMkNEKzNwSW9FQT09";
        var r = HitRater.RateList(true, H, false, "pwd=QlRFYkd3SGZxbEdWMkNEKzNwSW9FQT09", text, text.IndexOf("pwd", StringComparison.Ordinal), null, true, 0);
        Assert.Equal(L, r.Severity); Assert.Equal(HitConf.Weak, r.Conf);
    }

    [Fact]
    public void Generic_regex_list_needs_a_label_to_stay_Medium()
    {
        var labelled = HitRater.RateList(true, M, false, "MH12AB3456", "Registration No: MH12AB3456", 17, "/Users/x/a.txt", true, 0);
        Assert.Equal(M, labelled.Severity); Assert.Equal(HitConf.Validated, labelled.Conf);
        var bare = HitRater.RateList(true, M, false, "MH12AB3456", "went past MH12AB3456 today", 10, "/Users/x/a.txt", true, 0);
        Assert.Equal(L, bare.Severity); Assert.Equal(HitConf.Plausible, bare.Conf);
    }

    // ---- stamping of case-linked findings ----------------------------------------------------------

    [Fact]
    public void Case_linked_findings_get_a_confidence_and_keep_their_severity()
    {
        Fact F(string sub, Severity sev, params (string, string)[] kv) => new("analyzers.keywordhash", sub, FactClassification.ThreatAnomaly, kv.ToDictionary(x => x.Item1, x => (string?)x.Item2), sev);
        var sha = HitRater.Stamp(F("Hash Match", H, ("sha256", "ab")));
        Assert.Equal(H, sha.Severity); Assert.StartsWith("confirmed: exact SHA-256", sha.Fields["confidence"]);
        Assert.StartsWith("validated: exact MD5", HitRater.Stamp(F("Hash Match", H, ("md5", "ab"))).Fields["confidence"]);
        Assert.StartsWith("confirmed", HitRater.Stamp(F("Crypto Address Watchlist Hit", H)).Fields["confidence"]);
        var c2 = HitRater.Stamp(new("analyzers.liveioc", "C2 Endpoint Match", FactClassification.ThreatAnomaly, new Dictionary<string, string?>(), Severity.CriticalIoc));
        Assert.Equal(Severity.CriticalIoc, c2.Severity); Assert.StartsWith("confirmed: ESTABLISHED", c2.Fields["confidence"]);
        Assert.StartsWith("validated: connection attempt", HitRater.Stamp(new("analyzers.liveioc", "C2 Endpoint Match", FactClassification.ThreatAnomaly, new Dictionary<string, string?>(), H)).Fields["confidence"]);
        Assert.StartsWith("plausible", HitRater.Stamp(new("analyzers.encryption", "Potential Encrypted Container (heuristic — not confirmable)", FactClassification.ThreatAnomaly, new Dictionary<string, string?>(), M)).Fields["confidence"]);
        var corr = new Fact("analyzers.correlation", "Hash Match", FactClassification.ThreatAnomaly, new Dictionary<string, string?>(), H);
        Assert.Same(corr, HitRater.Stamp(corr));   // the correlation island is never touched
    }

    // ---- end to end through the analyzer ----------------------------------------------------------

    [Fact]
    public async Task Analyzer_emits_confidence_and_basis_and_rates_a_fake_phone_below_a_real_one()
    {
        var facts = new List<Fact> { new("crossplatform.contentextraction", "Document Content", FactClassification.SystemContextMetric, new Dictionary<string, string?>
            { ["path"] = "/Users/x/Documents/contacts.txt", ["text_content"] = "Mobile: +91 98765 43210\nfake +1 212 555 0142 card 4539578763621486 key AKIAZ7Q3MV5XK2JHD8PB" }) };
        var ctx = new AnalysisContext { Facts = facts, Progress = new ProgressBroadcaster(), Footprint = new FootprintLog(), SidecarBaseDirectory = "/nonexistent-sidecar" };
        var hits = await new KeywordHashAnalyzerModule().AnalyzeAsync(ctx, CancellationToken.None);
        Assert.All(hits.Where(h => h.SubArtifact == "PII Hit"), h => { Assert.False(string.IsNullOrEmpty(h.Fields["confidence"])); Assert.False(string.IsNullOrEmpty(h.Fields["severity_basis"])); });
        Assert.Equal(M, hits.Single(h => h.Fields["matchedValue"] == "+91 98765 43210").Severity);
        Assert.Equal(L, hits.Single(h => h.Fields["matchedValue"] == "+1 212 555 0142").Severity);
        Assert.Equal(H, hits.Single(h => h.Fields["matchKind"] == "pii:CreditCard").Severity);
        Assert.Equal(H, hits.Single(h => h.Fields["matchKind"] == "pii:CloudAccessKey").Severity);
        Assert.Contains("Luhn + IIN + length", hits.Single(h => h.Fields["matchKind"] == "pii:CreditCard").Fields["confidence"]);
    }
}
