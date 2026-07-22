using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Source-level tripwire (Gateway #4 precedent — <c>Severity.CriticalCsam</c> is "reserved for the
/// separately gated §7 CSAM module", docs/gateways/keyword-hash.md §0.3 / Fact.cs doc comment) for
/// EVERY analyzer currently in the codebase, not just Live IoC's own runtime "never emits it"
/// checks (<c>LiveIocAnalyzerTests.CriticalCsam_and_CriticalFde_are_never_emitted_by_this_analyzer</c>,
/// <c>EncryptionDetectionTests.SeverityAnalyzer_maps_states_to_tiers_and_never_emits_CriticalCsam</c>,
/// <c>KeywordHashAnalyzerTests</c>'s equivalent). A runtime test only proves the analyzer under
/// test doesn't emit it FOR THE FIXTURES EXERCISED; this scans every <c>.cs</c> file under
/// <c>src/</c> for the literal construction pattern <c>Severity.CriticalCsam</c> outside a doc
/// comment, so a NEW analyzer (or a careless edit to an existing one) that starts constructing a
/// Fact with this severity fails the build immediately — the §7 CSAM module doesn't exist yet, so
/// today the correct count is exactly zero.
/// </summary>
public sealed class CriticalCsamTripwireTests
{
    [Fact]
    public void Severity_CriticalCsam_is_never_constructed_anywhere_in_src_outside_a_doc_comment()
    {
        var srcRoot = Path.Combine(FindRepoRoot(), "src");
        var offenders = new List<string>();

        foreach (var file in Directory.EnumerateFiles(srcRoot, "*.cs", SearchOption.AllDirectories))
        {
            // bin/obj can contain generated/copied artifacts under some SDKs — source only.
            if (file.Contains($"{Path.DirectorySeparatorChar}bin{Path.DirectorySeparatorChar}") ||
                file.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}"))
                continue;

            var lineNum = 0;
            foreach (var line in File.ReadLines(file))
            {
                lineNum++;
                var trimmed = line.TrimStart();
                if (trimmed.StartsWith("//", StringComparison.Ordinal)) // covers "///" doc comments too
                    continue;
                if (line.Contains("Severity.CriticalCsam", StringComparison.Ordinal))
                    offenders.Add($"{Path.GetRelativePath(srcRoot, file)}:{lineNum}: {line.Trim()}");
            }
        }

        Assert.True(offenders.Count == 0,
            "Severity.CriticalCsam was constructed outside a doc comment — reserved for the separately " +
            "gated §7 CSAM module, which does not exist yet:\n" + string.Join('\n', offenders));
    }

    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "ForenSight.sln")))
            dir = dir.Parent;
        if (dir is null)
            throw new InvalidOperationException("Could not locate repo root (ForenSight.sln) above " + AppContext.BaseDirectory);
        return dir.FullName;
    }
}
