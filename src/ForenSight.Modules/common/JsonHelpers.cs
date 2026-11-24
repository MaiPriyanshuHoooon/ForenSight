using System.Text.Json;
using System.Text.RegularExpressions;
using ForenSight.Core;

namespace ForenSight.Modules.Common;

/// <summary>Tiny null-safe JSON accessors shared by every browser sub-collector that reads a
/// vendor JSON store (Chromium Preferences/Bookmarks, Firefox extensions.json/sessionstore).</summary>
internal static class JsonHelpers
{
    public static string? GetString(JsonElement element, string property) =>
        element.ValueKind == JsonValueKind.Object && element.TryGetProperty(property, out var value) &&
        value.ValueKind == JsonValueKind.String
            ? value.GetString()
            : null;

    public static bool? GetBool(JsonElement element, string property) =>
        element.ValueKind == JsonValueKind.Object && element.TryGetProperty(property, out var value) &&
        (value.ValueKind == JsonValueKind.True || value.ValueKind == JsonValueKind.False)
            ? value.GetBoolean()
            : null;

    public const int DefaultMaxFieldLength = 512;
    public const string RedactedMarker = "[redacted — value matched private-key/seed/extended-key shape]";

    // Round-2 audit finding: Cap bounded VOLUME, not SHAPE — a raw private key/xprv/mnemonic is
    // shorter than the cap meant to contain it, so it passed through untouched. Round-3: the
    // round-2 regexes both over- and under-fired — [xyzt]prv missed uprv/vprv (BIP-49/84
    // testnet), \b...\b can't anchor after "0x" (x is a word char, so a 0x-prefixed private key
    // was invisible), and an 8-lowercase-word regex flagged ordinary prose labels. Fixed below.
    private static readonly Regex ExtendedKeyPrefixRe = new(@"\b[xyzuvt]prv[0-9A-Za-z]{20,}\b", RegexOptions.Compiled);
    // Non-word lookarounds (not \b) so an optional "0x"/"0X" prefix never hides the boundary;
    // {62,} with no upper bound catches 62/64/65/66/128-hex keys in one pattern.
    private static readonly Regex Hex64Re = new(@"(?<![0-9a-zA-Z])(?:0[xX])?[0-9a-fA-F]{62,}(?![0-9a-zA-Z])", RegexOptions.Compiled);
    private static readonly char[] MnemonicSeparators = { ' ', '\t', '-', '_', ',', '\r', '\n' };
    private const int MinMnemonicWordRun = 8;
    // Word -> its position in the wordlist. A set would answer "is this a BIP-39 word", which is all
    // the redactor below needs, but the PII engine's seed-phrase detector has to VALIDATE a mnemonic
    // and that means knowing each word's 11-bit index. One dictionary serves both.
    private static readonly Lazy<Dictionary<string, int>> Bip39Words = new(LoadBip39Wordlist);

    private static Dictionary<string, int> LoadBip39Wordlist()
    {
        using var stream = typeof(JsonHelpers).Assembly.GetManifestResourceStream("ForenSight.Modules.Resources.bip39-english.txt")
            ?? throw new InvalidOperationException("Embedded BIP-39 wordlist not found.");
        using var reader = new StreamReader(stream);
        var map = new Dictionary<string, int>(2048, StringComparer.OrdinalIgnoreCase);
        string? line;
        while ((line = reader.ReadLine()) is not null)
            if (line.Trim() is { Length: > 0 } w)
                map.TryAdd(w, map.Count);
        return map;
    }

    /// <summary>True if <paramref name="word"/> is on the embedded BIP-39 English wordlist. Exposed
    /// so the PII engine's seed-phrase detector reuses this one loaded copy instead of shipping a
    /// second wordlist of its own.</summary>
    public static bool IsBip39Word(string word) => word.Length > 0 && Bip39Words.Value.ContainsKey(word);

    /// <summary>The word's 0-2047 index in the embedded BIP-39 English wordlist, or -1. The index is
    /// the word's 11 bits of the mnemonic, so this is what makes checksum validation possible.</summary>
    public static int Bip39Index(string word) => Bip39Words.Value.TryGetValue(word, out var i) ? i : -1;

    // A contiguous run of >= MinMnemonicWordRun words that are ALL real BIP-39 wordlist entries
    // (case/separator-insensitive) — deliberately excludes "the/a/of/to/and/for/from/with" etc.,
    // so ordinary prose essentially never strings 8 of them together by chance; a real 12/15/
    // 18/21/24-word mnemonic always clears this on the first (and only) run.
    private static bool LooksLikeMnemonic(string value)
    {
        var run = 0;
        foreach (var w in value.Split(MnemonicSeparators, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            run = Bip39Words.Value.ContainsKey(w) ? run + 1 : 0;
            if (run >= MinMnemonicWordRun)
                return true;
        }
        return false;
    }

    /// <summary>True if <paramref name="value"/> matches a private-key/seed/extended-key SHAPE,
    /// regardless of length. Deliberately narrow: [xyzuvt]prv only (never xpub/ypub/zpub), a
    /// 62+ hex-char run with or without a "0x" prefix (never a 40-hex/"0x…" address), a real
    /// BIP-39 word run (never ordinary free-text prose — see docs/decisions/file-category.md §5
    /// for the WIF base58 ceiling this detector deliberately does not chase).</summary>
    public static bool LooksLikeSecret(string value, out string shapeClass)
    {
        if (ExtendedKeyPrefixRe.IsMatch(value)) { shapeClass = "extended private key (xprv/yprv/zprv/tprv/uprv/vprv)"; return true; }
        if (Hex64Re.IsMatch(value)) { shapeClass = "raw private-key hex"; return true; }
        if (LooksLikeMnemonic(value)) { shapeClass = "BIP-39 seed phrase"; return true; }
        shapeClass = "";
        return false;
    }

    /// <summary>The A3 security-audit choke point: every wallet-deep-parse Fact value built from
    /// untrusted JSON/wallet content routes through this (or <see cref="SafeScalar"/>) before it
    /// reaches a Fact. Rejects by SHAPE first (never silently — one footprint line names the field
    /// and the matched shape class, and the field lands as <see cref="RedactedMarker"/>, not null,
    /// so a redaction stays distinguishable from an absent field), then caps by length.</summary>
    public static string? Cap(string? value, int maxLength, string fieldName, string moduleId, FootprintLog footprint)
    {
        if (value is null)
            return null;
        if (LooksLikeSecret(value, out var shapeClass))
        {
            footprint.Record(FootprintKind.Other, moduleId, $"Wallet deep parse: redacted field '{fieldName}' — value matched a {shapeClass} shape.");
            return RedactedMarker;
        }
        return value.Length <= maxLength ? value : value[..maxLength] + "…(truncated)";
    }

    /// <summary>Scalar-only JSON echo, shape-checked and capped. Never <c>JsonElement.ToString()</c>/
    /// <c>GetRawText()</c> an object/array — that copies an arbitrary raw JSON subtree, including
    /// nested secrets, straight into a Fact verbatim (the A3 security-audit BLOCKING 1 root cause).</summary>
    public static string? SafeScalar(JsonElement element, string fieldName, string moduleId, FootprintLog footprint, int maxLength = DefaultMaxFieldLength) => element.ValueKind switch
    {
        JsonValueKind.String => Cap(element.GetString(), maxLength, fieldName, moduleId, footprint),
        JsonValueKind.Number => Cap(element.GetRawText(), maxLength, fieldName, moduleId, footprint),
        JsonValueKind.True or JsonValueKind.False => element.GetRawText(),
        _ => null, // object/array/null/undefined — never echoed raw
    };

    /// <summary>Bounded recursive walk over every node in a JSON document, visiting each node with
    /// the property name it was reached through (null for the root or an array item). One shared
    /// walker for every "find/collect something anywhere in this untrusted JSON" caller.</summary>
    public static void Walk(JsonElement root, int maxNodes, Action<JsonElement, string?> visit)
    {
        var budget = maxNodes;
        Go(root, null);

        void Go(JsonElement node, string? propertyName)
        {
            if (budget-- <= 0)
                return;
            visit(node, propertyName);
            if (node.ValueKind == JsonValueKind.Object)
                foreach (var p in node.EnumerateObject())
                    Go(p.Value, p.Name);
            else if (node.ValueKind == JsonValueKind.Array)
                foreach (var item in node.EnumerateArray())
                    Go(item, null);
        }
    }
}
