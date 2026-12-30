namespace ForenSight.Core;

/// <summary>
/// Post-analysis triage of extracted document content, by OUTCOME rather than by file type.
///
/// The problem it solves, measured on a real 2,812-file scan: 1,881 of the extracted facts were
/// plaintext, and 1,339 of ~1,990 plaintext-ish files on the same host sat inside a code project
/// (a package.json/.git/requirements.txt within a few levels up). Their bodies — lockfiles,
/// changelogs, vendored licence text — dominated the table and bloated the report to 16 MB, while
/// carrying no evidentiary value.
///
/// WHY IT IS NOT AN EXTENSION FILTER. Refusing to open <c>.json</c>/<c>.txt</c>/<c>.md</c> would be
/// the obvious fix and is the wrong one twice over. Gateway #19 rejected collection-time category
/// exclusion because a dependency directory is a documented hiding place, and a blind spot created
/// at collection can never be undone later. And a plain text file is exactly where an API key, a
/// private key or a wallet address turns up — the highest-value thing this module finds. So every
/// file is still opened, still read and still matched. What changes is only what survives into the
/// exhibit AFTER the analyzer has had its say:
///
///   * A file that produced ANY hit is untouched, wherever it lives. A planted key inside
///     node_modules/ is found and shown exactly as if it sat on the Desktop.
///   * A file that produced NO hit AND sits under a known dependency/build directory is dropped
///     from the exhibit and counted in the footprint log — noise proven by outcome, not assumed
///     from its path.
///   * A structured-data/config file that produced NO hit keeps its fact but has its stored body
///     trimmed to a short excerpt. Matching already ran over the full text, so this costs no
///     coverage; it only stops a 20 KB lockfile body being embedded in the report to no purpose.
///
/// This runs AFTER analysis for that reason — "did this file yield anything?" is not a question the
/// collector can answer, and the collector is forbidden from judging (§0.1). Nothing here is a
/// severity decision either; it is prominence, the same posture Gateway #19 takes with noise.
/// </summary>
public static class ContentSignalStage
{
    /// <summary>SubArtifact emitted by the content-extraction collector.</summary>
    private const string DocumentContent = "Document Content";

    /// <summary>Stored body kept for a structured/config file that yielded nothing. Long enough to
    /// show an examiner what the file is; far short of embedding it.</summary>
    private const int LowSignalExcerptChars = 600;

    /// <summary>Path fragments that mark machine-managed dependency, build and cache trees. Matched
    /// case-insensitively against the whole path, and used ONLY to break a tie for a file that
    /// already produced zero hits — never on its own.</summary>
    private static readonly string[] DependencyDirectoryMarkers =
    {
        "/node_modules/", "/site-packages/", "/dist-packages/", "/.venv/", "/venv/",
        "/vendor/", "/Pods/", "/.git/", "/.gradle/", "/.cargo/registry/", "/.nuget/packages/",
        "/Python.framework/", "/Contents/Frameworks/", "/System/Library/Frameworks/",
        "/bower_components/", "/.tox/", "/target/debug/", "/target/release/",
        "/build/intermediates/", "/DerivedData/", "/__pycache__/",
    };

    /// <summary>Formats whose bodies are structured data rather than prose — safe to store as an
    /// excerpt when they yielded nothing, since nobody reads a lockfile in a forensic exhibit.</summary>
    private static readonly HashSet<string> StructuredDataFormats =
        new(StringComparer.OrdinalIgnoreCase) { "text" };

    /// <summary>"No match" only means something when Keyword Matches finished; after a crash, or when it was not selected, it is false for every file.</summary>
    public static bool MatchingRan(IEnumerable<ModuleRun> modulesRun) =>
        modulesRun.Any(m => m.Id == "analyzers.keywordhash" && m.IncompleteReason is null);

    public static IReadOnlyList<Fact> Apply(IReadOnlyList<Fact> facts, FootprintLog footprint)
    {
        // Every path any hit pointed at. This is only possible because keyword/regex/PII findings now
        // carry the source path — before that fix a hit could not be tied back to its file at all,
        // and this whole stage would have had nothing to key on.
        var pathsWithHits = new HashSet<string>(StringComparer.Ordinal);
        foreach (var fact in facts)
        {
            if (!fact.SubArtifact.EndsWith("Hit", StringComparison.Ordinal))
                continue;
            if (fact.Fields.TryGetValue("path", out var hitPath) && !string.IsNullOrWhiteSpace(hitPath))
                pathsWithHits.Add(hitPath);
        }

        var result = new List<Fact>(facts.Count);
        var droppedByFormat = new Dictionary<string, int>(StringComparer.Ordinal);
        var trimmed = 0;
        long charsReclaimed = 0;

        foreach (var fact in facts)
        {
            if (fact.SubArtifact != DocumentContent
                || !fact.Fields.TryGetValue("path", out var path) || string.IsNullOrWhiteSpace(path)
                || pathsWithHits.Contains(path))
            {
                result.Add(fact);
                continue;
            }

            var format = fact.Fields.GetValueOrDefault("format") ?? "";

            if (IsInDependencyDirectory(path))
            {
                droppedByFormat[format.Length > 0 ? format : "unknown"] =
                    droppedByFormat.GetValueOrDefault(format.Length > 0 ? format : "unknown") + 1;
                continue;
            }

            var body = fact.Fields.GetValueOrDefault("text_content");
            if (StructuredDataFormats.Contains(format) && body is { Length: > LowSignalExcerptChars })
            {
                charsReclaimed += body.Length - LowSignalExcerptChars;
                trimmed++;
                var fields = new Dictionary<string, string?>(fact.Fields, StringComparer.Ordinal)
                {
                    ["text_content"] = body[..LowSignalExcerptChars],
                    ["truncated"] = "True",
                    ["body_trimmed_reason"] =
                        "structured or configuration file with no keyword or pattern match. The full text was " +
                        "read and matched; only the stored copy is shortened",
                };
                result.Add(fact with { Fields = fields });
                continue;
            }

            result.Add(fact);
        }

        if (droppedByFormat.Count > 0)
        {
            var breakdown = string.Join(", ", droppedByFormat.OrderByDescending(kv => kv.Value).Select(kv => $"{kv.Key}={kv.Value}"));
            footprint.Record(FootprintKind.Other, "crossplatform.contentextraction",
                $"Content Extraction: {droppedByFormat.Values.Sum()} extracted files were left out of the report " +
                $"({breakdown}). Each is in a dependency, build or cache folder and has no keyword or pattern match. " +
                "Every file was still opened, read and matched. A file in such a folder that matches anything is kept.");
        }

        if (trimmed > 0)
            footprint.Record(FootprintKind.Other, "crossplatform.contentextraction",
                $"Content Extraction: {trimmed} structured or configuration files with no match had their stored text " +
                $"shortened to {LowSignalExcerptChars} characters (about {charsReclaimed:N0} characters not in the " +
                "report). Matching ran over the full text before the trim, so no match was lost.");

        return result;
    }

    private static bool IsInDependencyDirectory(string path)
    {
        var normalized = path.Replace('\\', '/');
        foreach (var marker in DependencyDirectoryMarkers)
            if (normalized.Contains(marker, StringComparison.OrdinalIgnoreCase))
                return true;
        return false;
    }
}
