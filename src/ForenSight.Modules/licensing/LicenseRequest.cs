using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace ForenSight.Modules.Licensing;

/// <summary>
/// The customer→vendor licence request (ship plan §2.2 L1). Written by `triage license request` on the
/// medium the tool will live on, emailed to the vendor, consumed by `triage license issue` (L2).
///
/// It carries NO secret: <see cref="Fingerprint"/> is already the salted SHA-256 of the controller
/// serial, so the raw serial never leaves the customer's site (§15.3). It also carries NO authority —
/// tier, expiry and the LE flag come from the vendor's own CLI flags at issue time, never from this
/// file. See <see cref="LicenseRequestCodec.TryParse"/>: this arrives by email from outside the trust
/// boundary and is validated field by field before a single byte of it reaches the signing path.
///
/// There is deliberately no nonce. The plan's sketch showed one; it would protect nothing here. Offline
/// issuance has no replay channel — a request is unsigned, so anyone who could replay one could equally
/// mint a fresh nonce, and re-issuing against the same fingerprint only ever produces a licence for the
/// medium the customer already holds. An unused field in a signature-adjacent format is a liability:
/// the next reader mistakes it for a security control.
/// </summary>
internal sealed record LicenseRequestFile(
    [property: JsonPropertyName("schema")] string Schema,
    [property: JsonPropertyName("fingerprint")] string Fingerprint,
    [property: JsonPropertyName("medium")] string Medium,
    [property: JsonPropertyName("host_os")] string HostOs,
    [property: JsonPropertyName("tool_version")] string ToolVersion,
    [property: JsonPropertyName("requested_utc")] DateTimeOffset RequestedUtc);

/// <summary>Read/write + trust-boundary validation for <see cref="LicenseRequestFile"/>.</summary>
internal static class LicenseRequestCodec
{
    public const string Schema = "forensight-license-request/1";

    // A field the operator will read on a console and that lands in the issuance ledger. Capped so a
    // hostile file cannot flood either, and control characters are refused rather than stripped.
    private const int MaxFieldLength = 256;

    /// <summary>Shape a descriptive field to what <see cref="TryParse"/> will accept.</summary>
    public static string Fit(string value)
    {
        var v = new string(value.Where(c => !IsDisplayHazard(c)).ToArray()).Trim();
        if (v.Length == 0)
            return "not reported";
        return v.Length <= MaxFieldLength ? v : v[..MaxFieldLength].TrimEnd();
    }

    public static string Write(LicenseRequestFile request) =>
        JsonSerializer.Serialize(request, LicensingJsonContext.Default.LicenseRequestFile);

    /// <summary>
    /// Parse and validate an untrusted request file. Returns the request, or null plus the reason —
    /// never a coerced or partially-defaulted request. Every field is checked against the shape this
    /// tool writes; anything else is refused, because the only thing worse than refusing a legitimate
    /// customer's request is signing a licence bound to a fingerprint someone else chose.
    /// </summary>
    public static (LicenseRequestFile? Request, string? Error) TryParse(string json)
    {
        LicenseRequestFile? r;
        try
        {
            r = JsonSerializer.Deserialize(json, LicensingJsonContext.Default.LicenseRequestFile);
        }
        catch (JsonException ex)
        {
            return (null, $"not valid JSON in the ForenSight licence-request shape ({ex.Message}).");
        }
        if (r is null)
            return (null, "the request file deserialised to null.");

        if (r.Schema != Schema)
            return (null, $"unrecognised schema '{Describe(r.Schema)}' — expected '{Schema}'. This is not a " +
                          "ForenSight licence request, or it was produced by an incompatible version.");
        if (!IsFingerprint(r.Fingerprint))
            return (null, "the fingerprint is not 64 lowercase hex characters. A licence must bind to a real " +
                          "device fingerprint; nothing else is signed.");
        foreach (var (name, value) in new[]
                 { ("medium", r.Medium), ("host_os", r.HostOs), ("tool_version", r.ToolVersion) })
        {
            if (string.IsNullOrWhiteSpace(value))
                return (null, $"the '{name}' field is empty.");
            if (value.Length > MaxFieldLength)
                return (null, $"the '{name}' field is longer than {MaxFieldLength} characters.");
            if (value.Any(IsDisplayHazard))
                return (null, $"the '{name}' field contains control or text-direction characters.");
        }
        if (r.RequestedUtc == default)
            return (null, "the 'requested_utc' timestamp is missing or unset.");

        return (r, null);
    }

    /// <summary>
    /// A character that can rewrite what the operator SEES in the confirmation summary rather than
    /// only what it says: C0/C1 controls (an ANSI escape could redraw the tier or the fingerprint
    /// line) and Unicode format characters (a right-to-left override reorders a line in place). The
    /// `license issue` prompt is where an irreversible decision is made off a printed line, so the
    /// only fields that reach it are ones that render as themselves.
    /// </summary>
    private static bool IsDisplayHazard(char c) =>
        char.IsControl(c) || System.Globalization.CharUnicodeInfo.GetUnicodeCategory(c)
            == System.Globalization.UnicodeCategory.Format;

    /// <summary>Exactly 64 lowercase hex characters — the shape <see cref="DeviceFingerprint.Compute"/>
    /// emits. Case is NOT normalised: an uppercase fingerprint would hash-compare unequal at the gate,
    /// so accepting it here would mint a licence that can never validate.</summary>
    public static bool IsFingerprint(string? s) =>
        s is { Length: 64 } && s.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f');

    // Only ever used to quote an already-rejected value back at the operator.
    private static string Describe(string? s) =>
        s is null ? "(absent)" : new string(s.Where(c => !char.IsControl(c)).Take(64).ToArray());
}

/// <summary>
/// The vendor's append-only issuance ledger (ship plan §2.2 L3). The signing station is air-gapped and
/// there is no revocation and no online check (§2.4), so this CSV is the ONLY record that a given
/// licence was ever issued — the answer to "we never received our licence", and the only way to know
/// which fingerprints are in the field. Rows are appended and never rewritten.
/// </summary>
internal static class IssuanceLedger
{
    public const string DefaultFileName = "issuance-ledger.csv";

    private const string Header =
        "issued_utc,licensee,tier,le_verified,bound_fingerprint,medium,expiry_utc,tool_version";

    public static void Append(
        string ledgerPath, DateTimeOffset issuedUtc, string licensee, string tier, bool leVerified,
        string fingerprint, string medium, DateTimeOffset expiryUtc, string toolVersion)
    {
        var dir = Path.GetDirectoryName(Path.GetFullPath(ledgerPath));
        if (!string.IsNullOrEmpty(dir))
            Directory.CreateDirectory(dir);

        var row = new StringBuilder();
        if (!File.Exists(ledgerPath))
            row.Append(Header).Append('\n');
        row.Append(string.Join(',', new[]
        {
            Csv(issuedUtc.ToUniversalTime().ToString("u", CultureInfo.InvariantCulture)),
            Csv(licensee),
            Csv(tier),
            Csv(leVerified ? "yes" : "no"),
            Csv(fingerprint),
            Csv(medium),
            Csv(expiryUtc.ToUniversalTime().ToString("u", CultureInfo.InvariantCulture)),
            Csv(toolVersion),
        })).Append('\n');

        // Append mode, never a read-modify-write: an existing row is not reachable from this code path.
        using var stream = new FileStream(ledgerPath, FileMode.Append, FileAccess.Write, FileShare.Read);
        using var writer = new StreamWriter(stream, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        writer.Write(row.ToString());
    }

    /// <summary>
    /// Quote a field for CSV, and neutralise spreadsheet formula injection. The medium and licensee
    /// strings originate in a file the vendor received by email, and this ledger is opened in Excel or
    /// LibreOffice; a value beginning '=', '+', '-', '@' or a tab is executed as a formula there. The
    /// leading apostrophe is the standard mitigation and keeps the value readable.
    /// </summary>
    private static string Csv(string value)
    {
        var v = new string(value.Where(c => !char.IsControl(c)).ToArray());
        if (v.Length > 0 && v[0] is '=' or '+' or '-' or '@')
            v = "'" + v;
        return '"' + v.Replace("\"", "\"\"") + '"';
    }
}
