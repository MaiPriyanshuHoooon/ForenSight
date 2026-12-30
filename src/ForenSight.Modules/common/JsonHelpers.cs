using System.Text.Json;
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

    // Word -> its position in the wordlist. A set would answer "is this a BIP-39 word", but the PII
    // engine's seed-phrase detector has to VALIDATE a mnemonic and that means knowing each word's
    // 11-bit index. One dictionary serves both.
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

    /// <summary>A real phrase is random, so its words hardly ever repeat; "true false true" and the published sample phrases do not reach eight different ones.</summary>
    public static bool Bip39WordsVaried(IReadOnlyCollection<int> indexes) => indexes.Distinct().Count() >= 8;

    /// <summary>Length cap for a Fact value built from untrusted JSON/wallet content. The tool shows
    /// every value it collects — this no longer redacts secret shapes, it only bounds volume so a
    /// pathological value cannot blow up a Fact. <paramref name="fieldName"/>/<paramref name="moduleId"/>/
    /// <paramref name="footprint"/> are kept for call-site compatibility and a truncation note.</summary>
    public static string? Cap(string? value, int maxLength, string fieldName, string moduleId, FootprintLog footprint)
    {
        if (value is null)
            return null;
        if (value.Length <= maxLength)
            return value;
        footprint.Record(FootprintKind.Other, moduleId, $"Wallet deep parse: field '{fieldName}' truncated to {maxLength} characters.");
        return value[..maxLength] + "…(truncated)";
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
