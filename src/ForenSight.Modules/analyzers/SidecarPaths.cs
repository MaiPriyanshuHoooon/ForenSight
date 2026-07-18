using System.Security.Cryptography;
using ForenSight.Core;

namespace ForenSight.Modules.Analyzers;

/// <summary>
/// Sidecar folder resolution for the Keyword Hits + Hash Matching engine
/// (docs/gateways/keyword-hash.md §5 #3/#9). Every list/hashset/rule file is local to the tool's
/// own media — resolved relative to <see cref="AnalysisContext.SidecarBaseDirectory"/> (the
/// running binary's directory by default, same USB-sidecar model as
/// <c>FileCategoryCatalog</c>'s Lab-Mode override), NEVER a hardcoded absolute path and NEVER a
/// network location. A missing folder degrades to "no lists/sets of that kind" — never a throw
/// (§4 runtime-shape gating, applied to sidecar data instead of OS).
/// </summary>
internal static class SidecarPaths
{
    public static string KeywordsDir(AnalysisContext context) => Path.Combine(context.SidecarBaseDirectory, "keywords");
    public static string KeywordsRegexDir(AnalysisContext context) => Path.Combine(context.SidecarBaseDirectory, "keywords-regex");
    public static string HashsetsDir(AnalysisContext context) => Path.Combine(context.SidecarBaseDirectory, "hashsets");
    public static string YaraRulesDir(AnalysisContext context) => Path.Combine(context.SidecarBaseDirectory, "yara-rules");
    public static string YaraBinaryDir(AnalysisContext context) => Path.Combine(context.SidecarBaseDirectory, "yara");

    /// <summary>Every regular file directly under <paramref name="dir"/>, or empty if the folder
    /// doesn't exist — never throws (a bare sidecar tree, or none at all, is a normal shape).</summary>
    public static IReadOnlyList<string> ListFiles(string dir)
    {
        try
        {
            return Directory.Exists(dir) ? Directory.GetFiles(dir).OrderBy(f => f, StringComparer.Ordinal).ToArray() : Array.Empty<string>();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return Array.Empty<string>();
        }
    }

    /// <summary>
    /// Records a loaded sidecar file's chain-of-custody disclosure (name + its own SHA-256 +
    /// entry count) to the footprint log, per gateway §5 #3: "Every loaded file's name + SHA-256
    /// + dataset currency stamp -> footprint log" — makes a match run reproducible.
    /// </summary>
    public static void DisclosureLoad(AnalysisContext context, string moduleId, string kind, string path, int entryCount)
    {
        string hash;
        try
        {
            using var stream = File.OpenRead(path);
            hash = Convert.ToHexString(SHA256.HashData(stream)).ToLowerInvariant();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            hash = $"(unreadable: {ex.GetType().Name})";
        }

        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"Keyword/Hash: loaded {kind} '{Path.GetFileName(path)}' — sha256={hash}, {entryCount} entr{(entryCount == 1 ? "y" : "ies")}.");
    }
}
