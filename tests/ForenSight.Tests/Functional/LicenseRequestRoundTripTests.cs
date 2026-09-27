using System.Text.Json;
using ForenSight.Modules.Licensing;
using ForenSight.Tests.ForensicIntegrity;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// The customer→vendor licence round trip (ship plan §2.2 L1/L2/L3): `license request` writes a
/// request, `license issue` validates it and signs a licence bound to the fingerprint IN THE FILE, and
/// the issuance ledger records it. Every fingerprint here is synthetic — a real customer fingerprint
/// never belongs in a test fixture, and neither does real case data.
/// </summary>
public sealed class LicenseRequestRoundTripTests
{
    private const string Fingerprint = "3169bd4ebd54a1e7b605e49bd29bde671b8c730f5f48ad2b94483f8959b00c32";
    private const string OtherFingerprint = "deadbeefbd54a1e7b605e49bd29bde671b8c730f5f48ad2b94483f8959b00c32";

    private static string Request(
        string fingerprint = Fingerprint, string schema = "forensight-license-request/1",
        string medium = "Samsung PSSD T7, 500.11 GB, USB", string hostOs = "Darwin 25.2.0 Arm64",
        string toolVersion = "0.9.0", string requestedUtc = "2026-09-22T10:14:00+00:00") =>
        $$"""
        {"schema":"{{schema}}","fingerprint":"{{fingerprint}}","medium":"{{medium}}",
         "host_os":"{{hostOs}}","tool_version":"{{toolVersion}}","requested_utc":"{{requestedUtc}}"}
        """;

    // ---- L1: what `license request` writes ----

    [Fact]
    public void A_request_built_for_a_readable_medium_parses_back_with_every_field_intact()
    {
        var medium = new LicenseService.MediumIdentity(
            Fingerprint, "Samsung PSSD T7, 500.11 GB, USB", "macOS ioreg IOUSBHostDevice, bsd_name disk5", null);

        var (parsed, error) = LicenseService.ParseRequest(
            LicenseService.BuildRequestJson(medium, "Darwin 25.2.0 Arm64", "0.9.0"));

        Assert.Null(error);
        Assert.Equal(Fingerprint, parsed!.Fingerprint);
        Assert.Equal("Samsung PSSD T7, 500.11 GB, USB", parsed.Medium);
        Assert.Equal("Darwin 25.2.0 Arm64", parsed.HostOs);
        Assert.Equal("0.9.0", parsed.ToolVersion);
    }

    [Fact]
    public void A_request_carries_no_raw_serial_and_no_nonce()
    {
        // The whole privacy claim made to the customer: a one-way hash and a device model leave site.
        // The nonce was deliberately dropped (see LicenseRequestFile) — assert it stays dropped, so
        // nobody reintroduces a field that looks like a security control and is not one.
        var json = LicenseService.BuildRequestJson(
            new LicenseService.MediumIdentity(Fingerprint, "PSSD T7", "src", null), "os", "0.9.0");
        using var doc = JsonDocument.Parse(json);
        Assert.False(doc.RootElement.TryGetProperty("nonce", out _));
        Assert.DoesNotContain("S6XPNS0T722830R", json, StringComparison.Ordinal);
        Assert.Equal(
            new[] { "schema", "fingerprint", "medium", "host_os", "tool_version", "requested_utc" },
            doc.RootElement.EnumerateObject().Select(p => p.Name).ToArray());
    }

    [Fact]
    public void A_request_cannot_be_built_without_a_fingerprint()
    {
        // Q5/§2.1a: an unreadable serial is a hard failure. No placeholder, no fallback fingerprint —
        // a request built from "unknown" would mint a licence bound to nothing anyone owns.
        Assert.ThrowsAny<ArgumentException>(() => LicenseService.BuildRequestJson(
            new LicenseService.MediumIdentity(null, null, "macOS ioreg", "no serial published"), "os", "0.9.0"));
    }

    [Fact]
    public void An_over_long_description_is_trimmed_at_write_time_rather_than_rejected_at_issue_time()
    {
        var json = LicenseService.BuildRequestJson(
            new LicenseService.MediumIdentity(Fingerprint, new string('x', 4000), "src", null), "os", "0.9.0");
        var (parsed, error) = LicenseService.ParseRequest(json);
        Assert.Null(error);
        Assert.Equal(256, parsed!.Medium.Length);
    }

    // ---- L2: the request file is untrusted input ----

    [Theory]
    [InlineData("not json at all")]
    [InlineData("{}")]
    [InlineData("[]")]
    [InlineData("null")]
    public void Malformed_json_is_rejected_with_a_reason_never_coerced(string json)
    {
        var (parsed, error) = LicenseService.ParseRequest(json);
        Assert.Null(parsed);
        Assert.False(string.IsNullOrWhiteSpace(error));
    }

    [Fact]
    public void An_unrecognised_schema_is_rejected()
    {
        var (parsed, error) = LicenseService.ParseRequest(Request(schema: "attacker/1"));
        Assert.Null(parsed);
        Assert.Contains("schema", error!, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("")]                                                                  // empty
    [InlineData("NOTHEX")]                                                            // wrong shape
    [InlineData("3169bd4ebd54a1e7b605e49bd29bde671b8c730f5f48ad2b94483f8959b00c3")]   // 63 chars
    [InlineData("3169bd4ebd54a1e7b605e49bd29bde671b8c730f5f48ad2b94483f8959b00c322")] // 65 chars
    [InlineData("3169BD4EBD54A1E7B605E49BD29BDE671B8C730F5F48AD2B94483F8959B00C32")]  // uppercase
    [InlineData("3169bd4ebd54a1e7b605e49bd29bde671b8c730f5f48ad2b94483f8959b00cZZ")]  // non-hex tail
    public void Only_64_lowercase_hex_is_accepted_as_a_fingerprint(string fingerprint)
    {
        // Uppercase matters: LicenseGate compares the bound fingerprint to a lowercase hex string, so
        // an uppercase one would sign a licence that can never validate on any device.
        var (parsed, error) = LicenseService.ParseRequest(Request(fingerprint: fingerprint));
        Assert.Null(parsed);
        Assert.Contains("fingerprint", error!, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Descriptive_fields_may_not_be_empty_over_long_or_carry_control_characters()
    {
        Assert.Null(LicenseService.ParseRequest(Request(medium: " ")).Request);
        Assert.Null(LicenseService.ParseRequest(Request(hostOs: "")).Request);
        Assert.Null(LicenseService.ParseRequest(Request(medium: new string('x', 257))).Request);
        Assert.Null(LicenseService.ParseRequest(Request(medium: @"line1\u0007bell")).Request);
    }

    [Theory]
    [InlineData(@"\u001b[2KSamsung T7")] // ANSI escape: redraws the line the operator is reading
    [InlineData(@"Samsung ‮BSU 7T")] // right-to-left override: reorders it in place
    public void A_medium_that_could_rewrite_the_operators_screen_is_rejected(string medium)
    {
        // `license issue` prints this string on the screen where an irreversible decision is made.
        // A value that renders as something other than itself must never reach that prompt.
        var (parsed, error) = LicenseService.ParseRequest(Request(medium: medium));
        Assert.Null(parsed);
        Assert.Contains("control or text-direction", error!, StringComparison.Ordinal);
    }

    [Fact]
    public void A_request_may_not_choose_its_own_tier_or_expiry()
    {
        // A hostile request that tries to smuggle entitlements: the extra keys are ignored outright,
        // and the issued licence carries only what the VENDOR'S flags said.
        var hostile = $$"""
        {"schema":"forensight-license-request/1","fingerprint":"{{Fingerprint}}","medium":"m",
         "host_os":"o","tool_version":"v","requested_utc":"2026-09-22T10:14:00+00:00",
         "feature_tier":"FULL","le_verified":true,"expiry_utc":"2099-01-01T00:00:00+00:00","days":36500}
        """;
        var (parsed, error) = LicenseService.ParseRequest(hostile);
        Assert.Null(error);
        Assert.NotNull(parsed);

        var bundle = DevLicense.BundlePath;
        var json = LicenseService.IssueForFingerprint(bundle, parsed!.Fingerprint, "LIVE", "Cust", 30);
        var payload = PayloadOf(json);
        Assert.Equal("LIVE", payload.GetProperty("feature_tier").GetString());
        Assert.False(payload.TryGetProperty("le_verified", out _));
        Assert.True(payload.GetProperty("expiry_utc").GetDateTimeOffset() < DateTimeOffset.UtcNow.AddDays(31));
    }

    [Fact]
    public void Issuing_binds_to_the_fingerprint_in_the_request_not_this_host()
    {
        var json = LicenseService.IssueForFingerprint(
            DevLicense.BundlePath, OtherFingerprint, "LAB", "Delhi Police Cyber Cell", 365);
        Assert.Equal(OtherFingerprint, PayloadOf(json).GetProperty("bound_fingerprint").GetString());
    }

    [Fact]
    public void Issuing_refuses_a_fingerprint_that_is_not_64_lowercase_hex()
    {
        // Defence in depth: ParseRequest already filters these, but IssueForFingerprint is public and
        // must not sign a malformed binding for any caller.
        Assert.Throws<ArgumentException>(() =>
            LicenseService.IssueForFingerprint(DevLicense.BundlePath, "nope", "LAB", "X", 30));
    }

    [Fact]
    public void Only_LIVE_and_LAB_can_be_issued_and_both_are_in_the_sealed_table()
    {
        Assert.Equal(new[] { "LIVE", "LAB" }, LicenseService.KnownTiers.ToArray());
        Assert.All(LicenseService.KnownTiers, t => Assert.Contains(t, DevProvisioning.DefaultTable().Tiers.Keys));
    }

    // ---- L3: the issuance ledger ----

    [Fact]
    public void The_ledger_appends_and_never_rewrites_an_existing_row()
    {
        var dir = Directory.CreateTempSubdirectory("forensight-ledger").FullName;
        try
        {
            var ledger = Path.Combine(dir, "issuance-ledger.csv");
            LicenseService.AppendLedger(ledger, "Customer A", "LAB", Fingerprint,
                "Samsung PSSD T7, 500.11 GB, USB", DateTimeOffset.UtcNow.AddDays(365), "0.9.0");
            var afterFirst = File.ReadAllText(ledger);

            LicenseService.AppendLedger(ledger, "Customer B", "LIVE", OtherFingerprint,
                "SanDisk Cruzer, 61.5 GB, removable", DateTimeOffset.UtcNow.AddDays(30), "0.9.1");
            var afterSecond = File.ReadAllText(ledger);

            Assert.StartsWith(afterFirst, afterSecond, StringComparison.Ordinal); // strictly appended
            var lines = afterSecond.Split('\n', StringSplitOptions.RemoveEmptyEntries);
            Assert.Equal(3, lines.Length); // header + two rows
            Assert.StartsWith("issued_utc,licensee,tier,bound_fingerprint,medium,expiry_utc,tool_version", lines[0], StringComparison.Ordinal);
            Assert.Contains("Customer A", lines[1], StringComparison.Ordinal);
            Assert.Contains(Fingerprint, lines[1], StringComparison.Ordinal);
            Assert.Contains("Customer B", lines[2], StringComparison.Ordinal);
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public void The_ledger_neutralises_spreadsheet_formula_injection_from_an_emailed_request()
    {
        // 'medium' arrives in a file from outside, and the vendor opens this CSV in Excel.
        var dir = Directory.CreateTempSubdirectory("forensight-ledger-csv").FullName;
        try
        {
            var ledger = Path.Combine(dir, "l.csv");
            LicenseService.AppendLedger(ledger, "=SUM(1)", "LAB", Fingerprint,
                "=cmd|'/c calc'!A1", DateTimeOffset.UtcNow, "0.9.0");
            var row = File.ReadAllText(ledger).Split('\n')[1];
            Assert.Contains("\"'=cmd|'/c calc'!A1\"", row, StringComparison.Ordinal);
            Assert.Contains("\"'=SUM(1)\"", row, StringComparison.Ordinal);
            Assert.DoesNotContain(",=", row, StringComparison.Ordinal);
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public void The_default_ledger_sits_beside_the_licence_being_written()
    {
        var path = LicenseService.DefaultLedgerPathFor(Path.Combine(Path.GetTempPath(), "a", "license.forensight"));
        Assert.Equal(Path.Combine(Path.GetTempPath(), "a", "issuance-ledger.csv"), path);
    }

    private static JsonElement PayloadOf(string licenseJson)
    {
        using var doc = JsonDocument.Parse(licenseJson);
        var payload = Convert.FromBase64String(doc.RootElement.GetProperty("payload_b64").GetString()!);
        return JsonDocument.Parse(payload).RootElement.Clone();
    }
}
