using System.Text.RegularExpressions;
using ForenSight.Core;

namespace ForenSight.Modules.Analyzers;

/// <summary>
/// Operator-supplied phone watchlist (numbers, UPI ids, IMEIs, wallets), one typed-line file at
/// <c>&lt;sidecar&gt;/mobile/watchlist.txt</c>: <c>phone:+919876543210</c>, <c>upi:name@bank</c>,
/// <c>imei:356938035643809</c>, <c>wallet:0x…</c>, optional <c>,label</c>; '#' comments. Offline, exact match.
/// </summary>
internal sealed class PhoneWatchlist
{
    public const string Subdir = "mobile", FileName = "watchlist.txt";
    private readonly Dictionary<string, (string Kind, string Value, string Label)> _entries = new(StringComparer.Ordinal);
    public List<(string Address, string Label)> Wallets { get; } = new();
    public string? Path { get; private set; }
    public int Rejected { get; private set; }
    public int RejectedWallets { get; private set; }
    public int ImeiCount { get; private set; }
    public bool ReadFailed { get; private set; }
    public int Count => _entries.Values.Select(e => e.Value + "|" + e.Kind).Distinct().Count() + Wallets.Count;
    public bool Present => Path is not null;
    public bool HasScannable => _entries.Count > 0;

    // Bounded, \b-style lookarounds, with a timeout: message bodies are untrusted.
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(1);   // a busy machine must not drop a match (see PhoneKeys)
    private static readonly Regex PhoneRx = new(@"(?<!\d)\+?\d(?:[ \-.]?\d){7,14}(?!\d)", RegexOptions.Compiled, Timeout);
    private static readonly Regex UpiRx = new(@"(?<![A-Za-z0-9._\-])[A-Za-z0-9._\-]{2,64}@[A-Za-z][A-Za-z0-9]{1,31}(?![A-Za-z0-9@])", RegexOptions.Compiled, Timeout);
    // Only shapes the PII engine can detect (BTC, ETH) can ever match; others are counted as rejected.
    private static readonly Regex WalletRx = new(@"^(0x[0-9a-fA-F]{40}|bc1[a-z0-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})$", RegexOptions.Compiled, Timeout);
    private static readonly Regex ImeiRx = new(@"(?<!\d)\d{15}(?!\d)", RegexOptions.Compiled, Timeout);

    /// <summary>Digits-only keys: Indian numbers (+91 / 91 / bare 10 digits) by their last 10; a trunk-0 national number as "t:"; anything else by full E.164 digits.
    /// +91 and +44 numbers also carry their "t:" national form so "07700 900123" meets "+44 7700 900123"; empty when not a plausible number.</summary>
    public static string[] PhoneKeys(string raw)
    {
        var s = raw.Trim();
        var plus = s.StartsWith('+');
        var d = new string(s.Where(char.IsAsciiDigit).ToArray());
        if (!plus && d.StartsWith("00")) { plus = true; d = d[2..]; }
        if (d.Length is < 8 or > 15) return Array.Empty<string>();
        if (d.Length == 12 && d.StartsWith("91")) return new[] { "in:" + d[2..], "t:" + d[2..] };
        if (plus) return d.StartsWith("44") && d.Length >= 11 ? new[] { "e:" + d, "t:" + d[2..] } : new[] { "e:" + d };
        if (d.Length == 10) return new[] { "in:" + d, "t:" + d };
        if (d.Length == 11 && d[0] == '0') return new[] { "t:" + d[1..] };
        return new[] { "e:" + d };
    }

    public static PhoneWatchlist Load(AnalysisContext context, string moduleId)
    {
        var w = new PhoneWatchlist();
        var path = System.IO.Path.Combine(context.SidecarBaseDirectory, Subdir, FileName);
        if (!File.Exists(path)) return w;
        try
        {
            foreach (var raw in File.ReadLines(path))
            {
                var line = raw.Trim();
                if (line.Length == 0 || line.StartsWith('#')) continue;
                var colon = line.IndexOf(':');
                if (colon <= 0) { w.Rejected++; continue; }
                var kind = line[..colon].Trim().ToLowerInvariant();
                var rest = line[(colon + 1)..].Split(',', 2);
                var value = rest[0].Trim();
                var label = rest.Length > 1 ? rest[1].Trim() : "";
                switch (kind)
                {
                    case "phone" when PhoneKeys(value) is { Length: > 0 } ks: foreach (var k in ks) w._entries["p|" + k] = ("phone number", value, label); break;
                    case "upi" when value.Contains('@'): w._entries["u|" + value.ToLowerInvariant()] = ("UPI id", value, label); break;
                    case "imei" when value.Length == 15 && value.All(char.IsAsciiDigit) && Checksums.Luhn(value): w._entries["i|" + value] = ("IMEI", value, label); w.ImeiCount++; break;
                    case "wallet" when WalletRx.IsMatch(value): w.Wallets.Add((value, label)); break;
                    case "wallet": w.RejectedWallets++; break;
                    default: w.Rejected++; break;
                }
            }
            w.Path = path;
            SidecarPaths.DisclosureLoad(context, moduleId, "phone watchlist", path, w.Count);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            w.ReadFailed = true;
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"Phone watchlist: '{path}' could not be read — {ex.GetType().Name}. NO number, UPI id or IMEI was checked in this run.");
        }
        return w;
    }

    private static readonly string[] Fields = { "counterpart", "phone_numbers", "phone_number", "body", "imei", "identifier" };

    /// <summary>Every distinct watchlist entry named in this mobile fact's identifier and body fields, with the field it came from.</summary>
    public IEnumerable<(string Kind, string Value, string Label, string Field)> MatchFact(Fact fact)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var field in Fields)
        {
            if (!fact.Fields.TryGetValue(field, out var text) || string.IsNullOrEmpty(text)) continue;
            foreach (var key in Keys(text))
                if (_entries.TryGetValue(key, out var e) && seen.Add(e.Kind + "|" + e.Value))
                    yield return (e.Kind, e.Value, e.Label, field);
        }
    }

    private static IEnumerable<string> Keys(string text)
    {
        var found = new List<string>();
        try
        {
            foreach (Match m in PhoneRx.Matches(text)) AddPhoneKeys(m.Value, found);
            foreach (Match m in UpiRx.Matches(text)) found.Add("u|" + m.Value.ToLowerInvariant());
            foreach (Match m in ImeiRx.Matches(text)) if (Checksums.Luhn(m.Value)) found.Add("i|" + m.Value);
        }
        catch (RegexMatchTimeoutException) { } // untrusted text: a pathological value is skipped, never thrown
        return found;
    }

    // A run like "9876543210 15" (number then a time) is also tried as every separator-delimited sub-run, so the number itself still keys.
    private static void AddPhoneKeys(string run, List<string> found)
    {
        var tokens = Regex.Split(run, @"[ \-.]");
        for (var i = 0; i < tokens.Length; i++)
        {
            var sb = new System.Text.StringBuilder();
            for (var j = i; j < tokens.Length; j++)
            {
                sb.Append(j == i ? tokens[j] : " " + tokens[j]);
                if (sb.Length > 17) break;
                foreach (var k in PhoneKeys(sb.ToString())) found.Add("p|" + k);
            }
        }
    }

    /// <summary>"In contact with" only for a counterpart/contact field; a body mention is only a mention.</summary>
    public static string Summary(string subArtifact, string field, string kind) =>
        subArtifact == "Device" ? $"This device carries a watchlisted {kind}"
        : field == "body" ? $"A message mentions a watchlisted {kind}"
        : $"In contact with a watchlisted {kind}";

    public Fact BuildHit(string analyzerId, Fact source, (string Kind, string Value, string Label, string Field) m) =>
        new(analyzerId, "Phone Watchlist Hit", FactClassification.ThreatAnomaly,
            new Dictionary<string, string?>
            {
                ["summary"] = Summary(source.SubArtifact, m.Field, m.Kind),
                ["sourceModuleId"] = source.ModuleId,
                ["sourceSubArtifact"] = source.SubArtifact,
                ["matchKind"] = "phone-watchlist",
                ["watchKind"] = m.Kind,
                ["matchedValue"] = m.Value,
                ["listName"] = m.Label.Length > 0 ? m.Label : FileName,
                ["fieldName"] = m.Field,
                ["record_id"] = source.Fields.GetValueOrDefault("record_id"),
                ["direction"] = source.Fields.GetValueOrDefault("direction"),
                ["counterpart"] = source.Fields.GetValueOrDefault("counterpart"),
                ["timestamp_utc"] = source.Fields.GetValueOrDefault("timestamp_utc"),
            },
            Severity.High);
}

/// <summary>
/// Echap stalkerware-indicators <c>ioc.yaml</c> (AssoEchap/stalkerware-indicators), supplied by the operator at
/// <c>&lt;sidecar&gt;/mobile/stalkerware-ioc.yaml</c>; never fetched. A minimal line reader for its fixed shape:
/// <c>- name:</c> opens an entry, <c>type:</c> is a scalar, <c>packages:</c> / <c>certificates:</c> are item lists.
/// </summary>
internal sealed class StalkerwareList
{
    public const string Subdir = "mobile", FileName = "stalkerware-ioc.yaml";
    private readonly Dictionary<string, (string Name, string Type)> _packages = new(StringComparer.OrdinalIgnoreCase);
    public string? Path { get; private set; }
    public int Entries { get; private set; }
    public int Certificates { get; private set; }
    public int PackageCount => _packages.Count;
    public bool ReadFailed { get; private set; }
    public bool Present => Path is not null;

    public static StalkerwareList Load(AnalysisContext context, string moduleId)
    {
        var l = new StalkerwareList();
        var path = System.IO.Path.Combine(context.SidecarBaseDirectory, Subdir, FileName);
        if (!File.Exists(path)) return l;
        try
        {
            string name = "", type = "stalkerware", key = "";
            foreach (var raw in File.ReadLines(path))
            {
                var line = raw.TrimEnd();
                var t = line.Trim();
                if (t.Length == 0 || t.StartsWith('#')) continue;
                if (t.StartsWith("- name:", StringComparison.Ordinal) && line[0] == '-')
                {
                    name = Scalar(t[7..]); type = "stalkerware"; key = ""; l.Entries++;
                }
                else if (t.StartsWith("- ", StringComparison.Ordinal))
                {
                    var item = Scalar(t[2..]);
                    if (key == "packages" && item.Length > 0) l._packages[item] = (name, type);
                    else if (key == "certificates") l.Certificates++;
                }
                else if (t.EndsWith(':') && !t.Contains(' ')) key = t[..^1];
                else if (t.StartsWith("type:", StringComparison.Ordinal)) type = Scalar(t[5..]);
                else key = "";
            }
            l.Path = path;
            SidecarPaths.DisclosureLoad(context, moduleId, "stalkerware indicator list", path, l.PackageCount);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            l.ReadFailed = true;
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"Stalkerware list: '{path}' could not be read — {ex.GetType().Name}. NO installed package was checked in this run.");
        }
        return l;
    }

    private static string Scalar(string s)
    {
        var i = s.IndexOf(" #", StringComparison.Ordinal);
        if (i >= 0) s = s[..i];
        return s.Trim().Trim('"', '\'');
    }

    public Fact? Check(string analyzerId, Fact app)
    {
        if (app.ModuleId != "mobile.android" || app.SubArtifact != "Installed Applications") return null;
        if (!app.Fields.TryGetValue("package", out var pkg) || string.IsNullOrEmpty(pkg) || !_packages.TryGetValue(pkg.Trim(), out var e)) return null;
        return new(analyzerId, "Known Stalkerware Package", FactClassification.ThreatAnomaly,
            new Dictionary<string, string?>
            {
                ["summary"] = $"Known stalkerware package: {e.Name}",
                ["sourceModuleId"] = app.ModuleId,
                ["sourceSubArtifact"] = app.SubArtifact,
                ["matchKind"] = "stalkerware-package",
                ["package"] = pkg,
                ["application"] = app.Fields.GetValueOrDefault("application"),
                ["stalkerwareName"] = e.Name,
                ["listType"] = e.Type,
                ["listName"] = FileName,
                ["installer"] = app.Fields.GetValueOrDefault("installer"),
                ["installed_on"] = app.Fields.GetValueOrDefault("installed_on"),
                ["record_id"] = app.Fields.GetValueOrDefault("record_id"),
            },
            Severity.High);
    }
}
