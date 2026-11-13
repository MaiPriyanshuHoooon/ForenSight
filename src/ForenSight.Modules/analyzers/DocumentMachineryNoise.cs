using System.Text.RegularExpressions;
using ForenSight.Core;

namespace ForenSight.Modules.Analyzers;

/// <summary>
/// D1 of docs/PLAN-SYSTEM-NOISE-FILTERING.md §14 (operator decision 3, 2026-11-14): an extracted Document
/// Content row inside a tool-managed macOS tree that produced NO entity, PII, keyword or regex hit.
/// A row with a hit is never touched (the hit is its own fact and the row stays beside it), and an
/// analyzer score of Medium or above rescues the row through the classifier's severity guard.
/// Deliberately NOT here: Skype/Microsoft/Dropbox/Notion/Adobe app data (chat and sync stores a person uses).
/// </summary>
internal static class DocumentMachineryNoise
{
    internal const string Code_ = "doc-machinery-no-hit";

    // Editor and Chromium profile internals, editor/assistant/IDE tool homes, OS identity daemon state, app-bundle interiors, user logs.
    private static readonly Regex Machinery = new(
        @"^/Users/[^/]+/(?:"
        + @"Library/Application Support/(?:Code|Antigravity|csdevkit|Cursor|Windsurf|BraveSoftware|Google/Chrome|Microsoft Edge|Chromium)/"
        + @"|Library/Logs/"
        + @"|Library/IdentityServices/"
        + @"|\.(?:vscode|antigravity|cursor|windsurf)/extensions/"
        + @"|\.claude/plugins/|\.cache/|\.arduinoIDE/|\.ServiceHub/"
        + @").*|^/Users/[^/]+/.*\.app/Contents/",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);

    internal static (string Code, string Reason)? Code(Fact fact)
    {
        if (!string.Equals(fact.SubArtifact, "Document Content", StringComparison.Ordinal))
            return null;
        if (fact.Fields.GetValueOrDefault(NoiseClassifier.EntityHitsField) != "none")
            return null;
        var path = fact.Fields.GetValueOrDefault("path")?.Replace('\\', '/');
        if (string.IsNullOrEmpty(path) || !Machinery.IsMatch(path))
            return null;
        return (Code_, "[doc-machinery-no-hit] A document body inside a tool-managed tree (editor or browser profile internals, tool home, OS identity daemon state, application bundle interior, user logs) that yielded no entity, PII, keyword or regex hit. A row with a hit is never matched, and a row an analyzer scored Medium or above is kept.");
    }
}
