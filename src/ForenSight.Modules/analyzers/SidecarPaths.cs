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
    public static string HashsetsDir(string sidecarBaseDirectory) => Path.Combine(sidecarBaseDirectory, "hashsets");
    public static string HashsetsDir(AnalysisContext context) => HashsetsDir(context.SidecarBaseDirectory);
    public static string YaraRulesDir(AnalysisContext context) => Path.Combine(context.SidecarBaseDirectory, "yara-rules");
    public static string YaraBinaryDir(AnalysisContext context) => Path.Combine(context.SidecarBaseDirectory, "yara");

    // Live IoC (docs/gateways/live-ioc.md task instruction #1): process-image/persistence-target
    // HASH indicators deliberately reuse the SAME hashsets/known-bad|known-good folders as the
    // Gateway #4 file engine above — a malicious hash is a malicious hash whether it was found on
    // disk or as a running process image, so one shared set is the smaller, honest design (no
    // "ioc/hashsets/" duplicate folder an operator would have to keep in sync). Only the fact TYPES
    // that have no Gateway #4 analog — C2 IPs, C2 domains, filename patterns — get a new "ioc/"
    // folder-per-kind, mirroring the keywords/hashsets folder-per-kind convention already in use.
    public static string IocC2IpsDir(AnalysisContext context) => Path.Combine(context.SidecarBaseDirectory, "ioc", "c2-ips");
    public static string IocC2DomainsDir(AnalysisContext context) => Path.Combine(context.SidecarBaseDirectory, "ioc", "c2-domains");
    public static string IocFilenamePatternsDir(AnalysisContext context) => Path.Combine(context.SidecarBaseDirectory, "ioc", "filename-patterns");

    /// <summary>Operator flag: a list file named "&lt;name&gt;[.high].seize.&lt;ext&gt;" is seize-on-match (a hit forces the SEIZE verdict). Strips the ".seize" stem token; the list name is unchanged.</summary>
    public static string StripSeize(string stem, out bool seize)
    {
        seize = stem.EndsWith(".seize", StringComparison.OrdinalIgnoreCase);
        return seize ? stem[..^".seize".Length] : stem;
    }

    /// <summary>Every regular file directly under <paramref name="dir"/>, or empty if the folder
    /// doesn't exist — never throws (a bare sidecar tree, or none at all, is a normal shape).
    ///
    /// Filesystem metadata twins are skipped, not parsed. The sidecar ships on exFAT/FAT USB media,
    /// where macOS writes an AppleDouble "._&lt;name&gt;" resource fork beside EVERY file it touches —
    /// so on the tool's own medium each hashset/rule file has a 4 KB twin. Handing those to the
    /// loaders made a real run log 'known-good index ._nsrl-modern-minimal.hashidx was REJECTED …
    /// re-run tools/provision-sidecar.py', telling the operator their index was corrupt when it was
    /// fine. A false alarm about evidence tooling is its own kind of wrong.</summary>
    public static IReadOnlyList<string> ListFiles(string dir)
    {
        try
        {
            return Directory.Exists(dir)
                ? Directory.GetFiles(dir)
                    .Where(f => !SidecarBase.IsFilesystemMetadata(Path.GetFileName(f)))
                    .OrderBy(f => f, StringComparer.Ordinal).ToArray()
                : Array.Empty<string>();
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
        => DisclosureLoad(context.Footprint, context.SidecarDigests, moduleId, kind, path, entryCount);

    public static void DisclosureLoad(FootprintLog footprint, SidecarDigests? digests, string moduleId, string kind, string path, int entryCount)
    {
        // Once per scan, shared across analyzers and usually finished before analysis begins.
        var hash = digests?.Get(path).GetAwaiter().GetResult() ?? SidecarDigests.Compute(path);

        footprint.Record(FootprintKind.Other, moduleId,
            $"Keyword/Hash: loaded {kind} '{Path.GetFileName(path)}' — sha256={hash}, {entryCount} entr{(entryCount == 1 ? "y" : "ies")}.");
    }
}
