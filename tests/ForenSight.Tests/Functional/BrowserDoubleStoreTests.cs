using ForenSight.Core;
using ForenSight.Modules.Crossplatform;
using Microsoft.Data.Sqlite;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// D-DOUBLE-BROWSER: BrowserArtifactsModule.StampDefaultBrowser rewrites every fact AFTER the
/// sub-collectors already published it live via SubArtifactRunner — the exact L-FINDING-4/e603b1c
/// mechanism (see LiveIocNoDoubleStoreTests), but here EVERY browser fact is rewritten, not just
/// two sub-artifacts. `fact with { Fields = ... }` is a new instance; ScanRunner's by-reference
/// de-dup then stores both the pre-stamp original and the post-stamp rewrite. MEASURED on the real
/// W9 sweep: Cookies 3,838 = 1,919x2, History 4,668 = 2,334x2, Extensions 136 = 68x2 (Windows);
/// Cookies 198 = 99x2, History 62 = 31x2, Extensions 26 = 13x2, Bookmarks 8 = 4x2, Top Sites
/// 20 = 10x2 (Linux) — docs/ANALYSIS-WINDOWS-NOISE-R2.md §3.
///
/// Asserts the INVARIANT the same way LiveIocNoDoubleStoreTests does: reproduce ScanRunner's exact
/// union (published-by-reference plus whatever the module returns that was not already published),
/// not the current call sites, so a fourth sub-artifact added later fails here too.
/// </summary>
public sealed class BrowserDoubleStoreTests
{
    [Fact]
    public async Task Browsing_history_reaches_the_store_once_even_though_the_module_stamps_every_fact_afterward()
    {
        using var home = new TempDirectory();
        var profileDir = Path.Combine(home.Path, "AppData", "Local", "Google", "Chrome", "User Data", "Default");
        Directory.CreateDirectory(profileDir);
        File.WriteAllText(Path.Combine(profileDir, "Preferences"), "{}");

        var historyPath = Path.Combine(profileDir, "History");
        await using (var conn = new SqliteConnection($"Data Source={historyPath}"))
        {
            await conn.OpenAsync();
            await using var create = conn.CreateCommand();
            create.CommandText = "CREATE TABLE urls (url TEXT, title TEXT, visit_count INTEGER, last_visit_time INTEGER);";
            await create.ExecuteNonQueryAsync();
            await using var insert = conn.CreateCommand();
            insert.CommandText = "INSERT INTO urls VALUES ('https://example.invalid/', 'Example', 1, 13300000000000000);";
            await insert.ExecuteNonQueryAsync();
        }

        var published = new List<Fact>();
        using var scratch = new TempDirectory();
        var context = new CollectionContext
        {
            TargetPath = scratch.Path,
            OutputDirectory = scratch.Path,
            Progress = new ProgressBroadcaster(),
            Footprint = new FootprintLog(),
            HostOs = HostOs.Windows,
            HomeDirectoryOverride = home.Path,
            PublishFacts = batch => published.AddRange(batch),
        };

        var returned = await new BrowserArtifactsModule().CollectAsync(context, CancellationToken.None);

        // ScanRunner's exact union: everything published live, plus whatever the module returns
        // that is not ALREADY one of those same instances (by reference).
        var seen = new HashSet<Fact>(ReferenceEqualityComparer.Instance);
        var stored = new List<Fact>();
        foreach (var f in published)
            if (seen.Add(f)) stored.Add(f);
        foreach (var f in returned)
            if (seen.Add(f)) stored.Add(f);

        // Published live, so the scan screen's per-sub-artifact count moves while the module runs.
        Assert.Contains(published, f => f.SubArtifact == "Browsing History");
        var history = stored.Where(f => f.SubArtifact == "Browsing History").ToList();
        Assert.Single(history);
        // The row that survives must be the STAMPED copy, not a pre-stamp leftover.
        Assert.True(history[0].Fields.ContainsKey("is_default_browser"));
    }
}
