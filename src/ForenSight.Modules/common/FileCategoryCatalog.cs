using System.Text.Json;
using ForenSight.Core;

namespace ForenSight.Modules.Common;

/// <summary>
/// Loads the File Category Scanner catalog (docs/decisions/file-category.md §5 #3): an embedded
/// JSON resource compiled into the single-file binary for Live Triage, with an optional Lab-Mode
/// external override merged in on top. Parsed via <see cref="JsonDocument"/> (the same
/// reflection-free, NativeAOT-safe idiom every other arbitrary-JSON reader in this codebase uses
/// — Preferences/Bookmarks in ChromiumBrowserCollector, system_profiler output in
/// MacOsMetricsCollector — rather than adding a new source-generated DTO type for one catalog).
/// </summary>
internal static class FileCategoryCatalog
{
    private const string EmbeddedResourceName = "ForenSight.Modules.Resources.file-categories.json";

    /// <summary>
    /// ponytail: an external catalog path is looked up via an environment variable rather than
    /// a first-class CLI option — this module has no dedicated flag in ForenSight.Cli, and
    /// wiring one through CollectionContext/Program.cs for a single Lab-Mode module isn't
    /// justified yet. Upgrade path: a real "--catalog <path>" scan option if Lab Mode grows more
    /// per-module override needs than just this one.
    /// </summary>
    private const string LabOverrideEnvVar = "FORENSIGHT_FILECATEGORY_CATALOG_OVERRIDE";

    // L2: the override path is operator-supplied Lab-Mode input, not target data, but it's
    // still an unbounded read before this cap — a few MB is generous headroom for a legitimate
    // rule-file (the whole embedded catalog is ~35KB) and stops a huge/planted override file
    // from forcing a large in-memory ReadAllText/JsonDocument.Parse allocation (same "check an
    // untrusted size before trusting it" discipline as BoundedFileReader).
    private const long MaxOverrideBytes = 8 * 1024 * 1024;

    /// <summary>
    /// Embedded catalog only in Live Triage. In Lab Mode, if
    /// <see cref="LabOverrideEnvVar"/> points at a readable JSON file in the same schema, its
    /// rules are UNIONED onto the embedded set (gateway §5 #3 "override/merge") — a bad or
    /// missing override degrades to embedded-only rather than failing the module (§4).
    /// </summary>
    public static IReadOnlyList<FileCategoryRule> Load(string moduleId, CollectionContext context)
    {
        var rules = new List<FileCategoryRule>(ParseCatalog(ReadEmbedded()));

        if (!context.LabMode)
            return rules;

        var overridePath = Environment.GetEnvironmentVariable(LabOverrideEnvVar);
        if (string.IsNullOrWhiteSpace(overridePath))
            return rules;

        try
        {
            var overrideLength = new FileInfo(overridePath).Length;
            if (overrideLength > MaxOverrideBytes)
                throw new IOException(
                    $"'{overridePath}' is {overrideLength:N0} bytes, exceeding the {MaxOverrideBytes / (1024 * 1024)}MB size cap for a catalogue override — not read.");

            var externalJson = File.ReadAllText(overridePath);
            var externalRules = ParseCatalog(externalJson);
            rules.AddRange(externalRules);
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"File Categories: Lab Mode external catalogue override merged {externalRules.Count} rule{(externalRules.Count == 1 ? "" : "s")} from '{overridePath}'.");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"File Categories: Lab Mode catalogue override at '{overridePath}' failed to load — " +
                $"{ex.GetType().Name}: {ex.Message}. Falling back to the embedded catalogue only.");
        }

        return rules;
    }

    private static string ReadEmbedded()
    {
        var assembly = typeof(FileCategoryCatalog).Assembly;
        using var stream = assembly.GetManifestResourceStream(EmbeddedResourceName)
            ?? throw new InvalidOperationException($"Embedded catalogue '{EmbeddedResourceName}' not found.");
        using var reader = new StreamReader(stream);
        return reader.ReadToEnd();
    }

    /// <summary>The embedded catalog alone, for analyzers that need program names (no context, no override).</summary>
    internal static IReadOnlyList<FileCategoryRule> BuiltIn() => ParseCatalog(ReadEmbedded());

    internal static List<FileCategoryRule> ParseCatalog(string json)
    {
        var rules = new List<FileCategoryRule>();
        using var doc = JsonDocument.Parse(json);
        if (!doc.RootElement.TryGetProperty("categories", out var categories))
            return rules;

        foreach (var categoryEl in categories.EnumerateArray())
        {
            var category = JsonHelpers.GetString(categoryEl, "category");
            if (category is null || !categoryEl.TryGetProperty("rules", out var ruleArray))
                continue;

            foreach (var r in ruleArray.EnumerateArray())
                rules.Add(ParseRule(category, r));
        }

        return rules;
    }

    private static FileCategoryRule ParseRule(string category, JsonElement r) => new(
        Category: category,
        App: JsonHelpers.GetString(r, "app") ?? "(unnamed)",
        Os: ParseOs(JsonHelpers.GetString(r, "os")),
        Root: ParseRoot(JsonHelpers.GetString(r, "root")),
        SystemBase: JsonHelpers.GetString(r, "systemBase"),
        RelativePath: JsonHelpers.GetString(r, "relativePath"),
        FileMask: JsonHelpers.GetString(r, "fileMask"),
        Recursive: JsonHelpers.GetBool(r, "recursive") ?? false,
        EntryKind: JsonHelpers.GetString(r, "entryKind") == "directory" ? RuleEntryKind.Directory : RuleEntryKind.File,
        MatchType: JsonHelpers.GetString(r, "matchType") ?? "path",
        SignatureId: JsonHelpers.GetString(r, "signature"),
        RemovableEligible: JsonHelpers.GetBool(r, "removableEligible") ?? false);

    private static RuleOs ParseOs(string? value) => value switch
    {
        "windows" => RuleOs.Windows,
        "macos" => RuleOs.MacOS,
        "linux" => RuleOs.Linux,
        _ => RuleOs.Any,
    };

    private static RuleRoot ParseRoot(string? value) => value switch
    {
        "system" => RuleRoot.System,
        "removable" => RuleRoot.Removable,
        _ => RuleRoot.Home,
    };
}
