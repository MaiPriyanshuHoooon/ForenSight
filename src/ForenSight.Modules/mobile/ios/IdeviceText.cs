namespace ForenSight.Modules.Mobile.Ios;

/// <summary>Parsers for libimobiledevice's text output.</summary>
internal static class IdeviceText
{
    /// <summary><c>idevice_id -l</c>: one UDID per line.</summary>
    public static IReadOnlyList<string> ParseUdids(string text) =>
        text.Split('\n').Select(l => l.Trim()).Where(l => l.Length > 0 && !l.Contains(' ')).Distinct().ToArray();

    /// <summary><c>ideviceinfo</c> plain output: <c>Key: Value</c> per top-level line. Indented lines
    /// (nested dictionaries) are skipped; the identity keys are all top-level.</summary>
    public static IReadOnlyDictionary<string, string> ParseInfo(string text)
    {
        var map = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var raw in text.Split('\n'))
        {
            if (raw.Length == 0 || char.IsWhiteSpace(raw[0]))
                continue;
            var colon = raw.IndexOf(": ", StringComparison.Ordinal);
            if (colon <= 0)
                continue;
            map[raw[..colon]] = raw[(colon + 2)..].TrimEnd('\r');
        }
        return map;
    }

    /// <summary>Why lockdownd refused, worded for an operator (from ideviceinfo's stderr).</summary>
    public static (string State, string Action) DescribeLockdownError(string stderr)
    {
        var s = stderr.ToLowerInvariant();
        if (s.Contains("pairing dialog") || s.Contains("pairing_dialog") || s.Contains("-19"))
            return ("Waiting for \"Trust\"", "Unlock the iPhone and tap \"Trust\"");
        if (s.Contains("password protected") || s.Contains("-17") || s.Contains("passcode"))
            return ("Locked", "Unlock the iPhone with its passcode");
        if (s.Contains("user denied") || s.Contains("-18"))
            return ("Trust was refused", "Unplug, replug, and tap \"Trust\" on the iPhone");
        if (s.Contains("invalid hostid") || s.Contains("-21") || s.Contains("not paired"))
            return ("Not trusted by this computer", "Unlock the iPhone and tap \"Trust\"");
        return ("Not reachable", "Unlock the iPhone and tap \"Trust\"");
    }

    /// <summary>"iPhone14,5" → "iPhone 13". Unknown identifiers are returned unchanged, which is still
    /// exact — Apple's own identifier — just less friendly.</summary>
    public static string ModelName(string? productType, string? fallback = null)
    {
        if (string.IsNullOrWhiteSpace(productType))
            return fallback ?? "iPhone";
        return Models.TryGetValue(productType, out var name) ? name : productType;
    }

    private static readonly Dictionary<string, string> Models = new(StringComparer.Ordinal)
    {
        ["iPhone10,1"] = "iPhone 8", ["iPhone10,4"] = "iPhone 8",
        ["iPhone10,2"] = "iPhone 8 Plus", ["iPhone10,5"] = "iPhone 8 Plus",
        ["iPhone10,3"] = "iPhone X", ["iPhone10,6"] = "iPhone X",
        ["iPhone11,2"] = "iPhone XS", ["iPhone11,4"] = "iPhone XS Max", ["iPhone11,6"] = "iPhone XS Max",
        ["iPhone11,8"] = "iPhone XR",
        ["iPhone12,1"] = "iPhone 11", ["iPhone12,3"] = "iPhone 11 Pro", ["iPhone12,5"] = "iPhone 11 Pro Max",
        ["iPhone12,8"] = "iPhone SE (2nd generation)",
        ["iPhone13,1"] = "iPhone 12 mini", ["iPhone13,2"] = "iPhone 12",
        ["iPhone13,3"] = "iPhone 12 Pro", ["iPhone13,4"] = "iPhone 12 Pro Max",
        ["iPhone14,4"] = "iPhone 13 mini", ["iPhone14,5"] = "iPhone 13",
        ["iPhone14,2"] = "iPhone 13 Pro", ["iPhone14,3"] = "iPhone 13 Pro Max",
        ["iPhone14,6"] = "iPhone SE (3rd generation)",
        ["iPhone14,7"] = "iPhone 14", ["iPhone14,8"] = "iPhone 14 Plus",
        ["iPhone15,2"] = "iPhone 14 Pro", ["iPhone15,3"] = "iPhone 14 Pro Max",
        ["iPhone15,4"] = "iPhone 15", ["iPhone15,5"] = "iPhone 15 Plus",
        ["iPhone16,1"] = "iPhone 15 Pro", ["iPhone16,2"] = "iPhone 15 Pro Max",
        ["iPhone17,3"] = "iPhone 16", ["iPhone17,4"] = "iPhone 16 Plus",
        ["iPhone17,1"] = "iPhone 16 Pro", ["iPhone17,2"] = "iPhone 16 Pro Max",
        ["iPhone17,5"] = "iPhone 16e",
    };
}
