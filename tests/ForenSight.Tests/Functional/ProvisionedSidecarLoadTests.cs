using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using ForenSight.Modules.Common;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Real-Host Verification Gate (CLAUDE.md) applied to §17 sidecar provisioning. Every other
/// hashset test builds its own synthetic fixture, so all of them pass against a sidecar tree that
/// is empty, mis-shaped, or absent — a provisioned database and no database look identical to a
/// green suite. This asserts the PRODUCTION loader reads the ACTUALLY-PROVISIONED files written by
/// `tools/provision-sidecar.py`.
///
/// Skips cleanly when the tree is absent (it is .gitignore'd — 78 MB of downloaded data is not
/// committed), so CI and a fresh clone stay green. A skip means UNVERIFIED, not passed.
/// </summary>
/// <summary>Serialized against <see cref="KeywordHashFixRoundTests"/>: those tests mutate
/// HashsetLoader's STATIC MaxHashsetFileBytes/MaxHashsetEntries seams down to 16 bytes / 5 entries,
/// which would make this test's real 76 MB read look oversized and skip. Same collection => never
/// concurrent.</summary>
[Collection("HashsetLoaderStaticCaps")]
public sealed class ProvisionedSidecarLoadTests
{
    private static string? SidecarRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "ForenSight.sln")))
            dir = dir.Parent;
        var root = dir is null ? null : Path.Combine(dir.FullName, "sidecar");
        return root is not null && Directory.Exists(root) ? root : null;
    }

    [Fact]
    public void Provisioned_known_bad_hashset_loads_through_the_production_loader()
    {
        var root = SidecarRoot();
        if (root is null) return; // not provisioned on this machine — see tools/provision-sidecar.py

        var file = Path.Combine(root, "hashsets", "known-bad", "abusech-malwarebazaar-sha256.txt");
        Assert.True(File.Exists(file), $"sidecar/ exists but the known-bad hashset is missing: {file}");

        var footprint = new FootprintLog();
        var context = new AnalysisContext
        {
            Facts = Array.Empty<Fact>(),
            Progress = new ProgressBroadcaster(),
            Footprint = footprint,
            SidecarBaseDirectory = root,
        };

        var sets = HashsetLoader.LoadAll(context, "test.provisioning");
        var knownBad = sets.Where(s => !s.KnownGood).ToList();

        Assert.NotEmpty(knownBad);
        var mb = Assert.Single(knownBad, s => s.Name.Contains("malwarebazaar", StringComparison.OrdinalIgnoreCase));

        // The real dump is ~1.1M distinct SHA-256. A tiny count means the file parsed as garbage
        // (e.g. the CSV quoting/leading-space bug the provisioning script was fixed for).
        Assert.Equal(HashAlgoKind.Sha256, mb.Algo);
        Assert.True(mb.Entries.Count > 500_000,
            $"only {mb.Entries.Count} entries parsed — the export shape likely changed, re-run the provisioning script");
        Assert.All(mb.Entries, e => Assert.Equal(32, e.Hash.Length)); // SHA-256 = 32 bytes

        // The loader must have hit the 5M cap check without truncating; a truncation disclosure here
        // would mean the shipped set is silently incomplete.
        Assert.DoesNotContain(footprint.Snapshot(), e => e.Detail.Contains("safety cap", StringComparison.OrdinalIgnoreCase));

        // §5 #3 chain of custody: the load is disclosed with the file's own SHA-256.
        Assert.Contains(footprint.Snapshot(), e =>
            e.Detail.Contains("abusech-malwarebazaar-sha256.txt", StringComparison.Ordinal) &&
            e.Detail.Contains("sha256=", StringComparison.Ordinal));
    }

    [Fact]
    public void Provisioned_oui_table_loads_and_resolves_a_known_prefix()
    {
        var root = SidecarRoot();
        if (root is null) return;

        var footprint = new FootprintLog();
        var context = new CollectionContext
        {
            TargetPath = root,
            OutputDirectory = root,
            Progress = new ProgressBroadcaster(),
            Footprint = footprint,
            SidecarBaseDirectory = root,
        };

        var map = OuiLookup.Load("test.provisioning", context);
        Assert.True(map.Count > 30_000, $"only {map.Count} OUI prefixes loaded — expected ~40k from IEEE");
    }
}
