using System.Text;
using System.Text.Json;
using ForenSight.Core;
using ForenSight.Modules.Licensing;
using ForenSight.Tests.ForensicIntegrity;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Golden parity between the iPhone issuer (tools/ios-license-issuer/LicenseCore, Swift/CryptoKit) and the
/// field verifier. The Swift tests read and write the same fixtures under Resources/ios-issuer. DEV key only.
/// Regenerate the C# side with FORENSIGHT_REGEN_IOS_GOLDEN=1 (then rerun the Swift tests with the same var).
/// </summary>
public sealed class IosIssuerGoldenTests
{
    private const string Serial = "IOS-ISSUER-GOLDEN-SERIAL";
    private const string Licensee = "Ünïcode & <Co> 'x' + `y` \"q\" \\ é 😀 =SUM";

    private static string Dir => Path.Combine(AppContext.BaseDirectory, "Resources", "ios-issuer");
    private static string SourceDir => Path.GetFullPath(Path.Combine(
        AppContext.BaseDirectory, "..", "..", "..", "Resources", "ios-issuer"));
    private static bool Regen => Environment.GetEnvironmentVariable("FORENSIGHT_REGEN_IOS_GOLDEN") == "1";

    private static DevProvisioning.Bundle DevBundle => DevProvisioning.LoadBundle(DevLicense.BundlePath);

    private static LicenseAnchor DevAnchor()
    {
        var b = DevBundle;
        var table = JsonSerializer.SerializeToUtf8Bytes(DevProvisioning.DefaultTable(), LicensingJsonContext.Default.EntitlementTable);
        return new LicenseAnchor(Convert.FromBase64String(b.PublicB64),
            LicenseCrypto.Seal(Convert.FromBase64String(b.ContentKeyB64), table));
    }

    private static async Task<LicenseDecision> Verify(string json)
    {
        using var dir = new TempDirectory();
        var path = Path.Combine(dir.Path, "license.forensight");
        await File.WriteAllTextAsync(path, json);
        var gate = await LicenseGate.CreateAsync(path, new FootprintLog(), DevAnchor(), CancellationToken.None,
            () => Task.FromResult(new SerialReadResult(Serial, "golden test serial")));
        return gate.Decision;
    }

    private static byte[] PayloadOf(string licenceJson) =>
        Convert.FromBase64String(LicenseCodec.TryParseFile(licenceJson)!.PayloadB64);

    [Fact]
    public async Task Csharp_golden_licence_is_valid_and_its_payload_bytes_are_what_this_build_serialises()
    {
        if (Regen)
        {
            var issued = new DateTimeOffset(2026, 11, 13, 9, 30, 15, TimeSpan.Zero).AddTicks(1234500);
            var json = DevProvisioning.IssueLicense(DevBundle, "LAB", Licensee, 3650,
                DeviceFingerprint.Compute(Serial), DeviceFingerprint.ComputeBytes(Serial), issued);
            File.WriteAllText(Path.Combine(SourceDir, "csharp-issued.forensight"), json);
        }
        var golden = File.ReadAllText(Path.Combine(SourceDir, "csharp-issued.forensight"));
        var payload = PayloadOf(golden);
        Assert.Equal(payload, LicenseCodec.PayloadBytes(LicenseCodec.ParsePayload(payload)));

        var d = await Verify(golden);
        Assert.True(d.IsValid, d.FailureReason);
        Assert.Equal(Licensee, d.Licensee);
        Assert.Equal(DeviceFingerprint.Compute(Serial), d.BoundFingerprint);
    }

    [Theory]
    [InlineData("swift-reissued.forensight")]   // Swift re-signs the C# golden's exact inputs
    [InlineData("swift-random.forensight")]     // Swift's real path: fresh key material + nonce
    public async Task Swift_issued_licence_passes_the_field_verifier(string file)
    {
        var json = File.ReadAllText(Path.Combine(Dir, file));
        var d = await Verify(json);
        Assert.True(d.IsValid, d.FailureReason);
        Assert.Equal("LAB", d.Tier);
        Assert.Equal(Licensee, d.Licensee);
        Assert.Contains("crossplatform.carving", d.AllowedModuleIds); // the content key unwrapped
        if (file == "swift-reissued.forensight")
            Assert.Equal(PayloadOf(File.ReadAllText(Path.Combine(Dir, "csharp-issued.forensight"))), PayloadOf(json));
    }

    [Fact]
    public async Task A_swift_licence_does_not_verify_on_another_device()
    {
        var json = File.ReadAllText(Path.Combine(Dir, "swift-random.forensight"));
        using var dir = new TempDirectory();
        var path = Path.Combine(dir.Path, "license.forensight");
        await File.WriteAllTextAsync(path, json);
        var gate = await LicenseGate.CreateAsync(path, new FootprintLog(), DevAnchor(), CancellationToken.None,
            () => Task.FromResult(new SerialReadResult(Serial + "-OTHER", "other stick")));
        Assert.False(gate.Decision.IsValid);
    }

    private static readonly (string Name, string Json)[] RequestInputs = BuildRequestInputs();

    private static (string, string)[] BuildRequestInputs()
    {
        const string fp = "3169bd4ebd54a1e7b605e49bd29bde671b8c730f5f48ad2b94483f8959b00c32";
        string R(string schema = "\"forensight-license-request/1\"", string f = "\"" + fp + "\"",
                 string medium = "\"Samsung PSSD T7, 500.11 GB, USB\"", string os = "\"Darwin 25.2.0 Arm64\"",
                 string ver = "\"0.9.0\"", string at = "\"2026-09-22T10:14:00+00:00\"", string extra = "") =>
            $"{{\"schema\":{schema},\"fingerprint\":{f},\"medium\":{medium},\"host_os\":{os},\"tool_version\":{ver},\"requested_utc\":{at}{extra}}}";
        var list = new List<(string, string)>
        {
            ("valid", R()),
            ("unknown field ignored", R(extra: ",\"nonce\":\"abc\"")),
            ("duplicate key last wins (bad)", R(extra: ",\"fingerprint\":\"nothex\"")),
            ("duplicate key last wins (good)", R(f: "\"nothex\"", extra: $",\"fingerprint\":\"{fp}\"")),
            ("wrong schema", R(schema: "\"forensight-license-request/2\"")),
            ("schema absent", R(schema: "null")),
            ("uppercase fingerprint", R(f: "\"" + fp.ToUpperInvariant() + "\"")),
            ("short fingerprint", R(f: "\"" + fp[..63] + "\"")),
            ("fingerprint number", R(f: "123")),
            ("medium empty", R(medium: "\"\"")),
            ("medium whitespace", R(medium: "\"  \\u00a0 \"")),
            ("medium null", R(medium: "null")),
            ("medium 256", R(medium: "\"" + new string('m', 256) + "\"")),
            ("medium 257", R(medium: "\"" + new string('m', 257) + "\"")),
            ("medium 255 + emoji (257 units)", R(medium: "\"" + new string('m', 255) + "😀\"")),
            ("medium ansi escape", R(medium: "\"PSSD\\u001b[2J\"")),
            ("medium rtl override", R(medium: "\"PSSD\\u202eT7\"")),
            ("medium zero width joiner", R(medium: "\"PSSD\\u200dT7\"")),
            ("medium C1 control", R(medium: "\"PSSD\\u0085T7\"")),
            ("medium supplementary format char", R(medium: "\"PSSD\\udb40\\udc01T7\"")),
            ("medium lone surrogate", R(medium: "\"PSSD\\ud800\"")),
            ("medium unicode fine", R(medium: "\"Ünï 😀 PSSD\"")),
            ("tool_version object", R(ver: "{}")),
            ("requested missing", $"{{\"schema\":\"forensight-license-request/1\",\"fingerprint\":\"{fp}\",\"medium\":\"m\",\"host_os\":\"o\",\"tool_version\":\"v\"}}"),
            ("requested null", R(at: "null")),
            ("requested default", R(at: "\"0001-01-01T00:00:00+00:00\"")),
            ("requested default via offset", R(at: "\"0001-01-01T01:00:00+01:00\"")),
            ("case-sensitive names", R().Replace("\"schema\"", "\"Schema\"")),
            ("trailing comma", R(extra: ",")),
            ("array", "[1]"),
            ("null", "null"),
            ("not json", "hello"),
            ("comment", R() + " // x"),
        };
        foreach (var at in new[]
                 {
                     "2026-09-22", "2026-09-22T10:14", "2026-09-22T10:14:00", "2026-09-22T10:14:00Z",
                     "2026-09-22T10:14:00z", "2026-09-22t10:14:00Z", "2026-09-22 10:14:00Z", "2026-09-22T10:14:00+05",
                     "2026-09-22T10:14:00+0530", "2026-09-22T10:14:00+05:30", "2026-09-22T10:14:00.1234567890123456Z",
                     "2026-09-22T10:14:00.12345678901234567Z", "2026-09-22T10:14:00.Z", "2026-09-22T24:00:00Z",
                     "2026-09-22T23:59:60Z", "2026-02-29T00:00:00Z", "2024-02-29T00:00:00Z", "2026-09-22T10:14:00+14:00",
                     "2026-09-22T10:14:00+14:01", "2026-09-22T10:14:00+15:00", "0001-01-01T00:00:00+01:00",
                     "9999-12-31T23:59:59-01:00", "2026-9-22", "+2026-09-22", "2026-09-22T10Z", "2026-09-22T10:14Z",
                     " 2026-09-22T10:14:00Z", "2026-09-22T10:14:00\\u005a", "2026-09-22T10:14:00-00:00",
                     "2026-09-22T10:14:00+05:3", "0000-01-01T00:00:00Z", "2026-13-01T00:00:00Z", "2026-09-22Z",
                 })
            list.Add(($"date {at}", R(at: $"\"{at}\"")));
        return list.ToArray();
    }

    [Fact]
    public void Request_validation_parity_table_matches_LicenseRequestCodec()
    {
        var cases = RequestInputs.Select(c => new RequestCase(c.Name, c.Json, LicenseRequestCodec.TryParse(c.Json).Request is not null)).ToArray();
        var path = Path.Combine(SourceDir, "request-cases.json");
        if (Regen)
            File.WriteAllText(path, JsonSerializer.Serialize(cases, new JsonSerializerOptions { WriteIndented = true }), new UTF8Encoding(false));
        var stored = JsonSerializer.Deserialize<RequestCase[]>(File.ReadAllText(path))!;
        Assert.Equal(cases, stored);
        Assert.Contains(stored, c => c.Ok);
        Assert.Contains(stored, c => !c.Ok);
    }

    public sealed record RequestCase(string Name, string Json, bool Ok);
}
