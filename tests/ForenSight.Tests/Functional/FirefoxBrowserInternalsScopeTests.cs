using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using ForenSight.Modules.Windows;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// W-BROWSERINT (docs/ANALYSIS-WINDOWS-NOISE-R2.md §1.4/§2.1/§2.2): inside the Firefox ROAMING
/// profile root, a subdirectory already named as browser-internal plumbing by
/// SystemPathExclusions.ContainsBrowserInternalFragment is machinery, not the user's browsing.
/// Loose files directly at the profile root (tabnotes.sqlite, logins.db, credentialstate.sqlite)
/// must NEVER match — that is the false-positive case this rule was built around.
/// </summary>
public sealed class FirefoxBrowserInternalsScopeTests
{
    private const string Marker = @"Users\alice\AppData\Roaming\Mozilla\Firefox\Profiles\abc123.default-release";

    [Theory]
    [InlineData(Marker + @"\safebrowsing\allowlist.pset", true)]
    [InlineData(Marker + @"\datareporting\glean\db\data.safe.bin", true)]
    [InlineData(Marker + @"\storage\safebrowsing-journal", true)] // "-journal" fragment: a SQLite rollback sidecar
    // ---- false positives: loose files directly at the profile root must never match ----
    [InlineData(Marker + @"\tabnotes.sqlite", false)]
    [InlineData(Marker + @"\logins.db", false)]
    [InlineData(Marker + @"\credentialstate.sqlite", false)]
    [InlineData(Marker + @"\places.sqlite", false)]
    [InlineData(Marker, false)] // the root itself
    [InlineData(Marker + "extra", false)] // no boundary — a sibling name that merely starts the same
    public void IsUnder_matches_only_a_plumbing_subdirectory_never_a_loose_root_file(string path, bool expected) =>
        Assert.Equal(expected, FirefoxBrowserInternalsScope.IsUnder(path, new[] { Marker }));

    [Fact]
    public void No_markers_resolved_means_nothing_matches() =>
        Assert.False(FirefoxBrowserInternalsScope.IsUnder(Marker + @"\safebrowsing\x", Array.Empty<string>()));

    private static Fact TimelineFact(string path) => new(
        "windows.artifacts.lab", "File Activity Timeline", FactClassification.SystemContextMetric,
        new Dictionary<string, string?> { ["path"] = path, ["file_name"] = Path.GetFileName(path) });

    [Fact]
    public void TryStamp_marks_a_row_under_a_plumbing_subdirectory_as_system_noise()
    {
        var stamped = 0;
        var fact = FirefoxBrowserInternalsScope.TryStamp(
            TimelineFact(Marker + @"\crashpad\reports\report.dmp"), new[] { Marker }, ref stamped);

        Assert.Equal(1, stamped);
        Assert.Equal(NoiseClassifier.ClassSystemNoise, fact.Fields[NoiseClassifier.NoiseClassField]);
        Assert.Contains("browser-internal plumbing", fact.Fields[NoiseClassifier.NoiseReasonField]);
    }

    [Fact]
    public void TryStamp_never_touches_a_loose_evidence_file_at_the_profile_root()
    {
        var stamped = 0;
        var fact = FirefoxBrowserInternalsScope.TryStamp(
            TimelineFact(Marker + @"\logins.db"), new[] { Marker }, ref stamped);

        Assert.Equal(0, stamped);
        Assert.False(fact.Fields.ContainsKey(NoiseClassifier.NoiseClassField));
    }

    [Fact]
    public void TryStamp_leaves_an_unrelated_row_completely_untouched()
    {
        var stamped = 0;
        var fact = TimelineFact(@"Users\alice\Desktop\ransom_note.txt");
        var result = FirefoxBrowserInternalsScope.TryStamp(fact, new[] { Marker }, ref stamped);

        Assert.Equal(0, stamped);
        Assert.Same(fact, result);
    }

    // ---- Resolve: end-to-end against a real fixture home tree -----------------------------------

    [Fact]
    public void Resolve_derives_the_Roaming_marker_from_the_users_own_profiles_ini()
    {
        using var volume = new TempDirectory();
        var userHome = Path.Combine(volume.Path, "Users", "alice");
        var roamingRoot = Path.Combine(userHome, "AppData", "Roaming", "Mozilla", "Firefox");
        var profileDir = Path.Combine(roamingRoot, "Profiles", "abc123.default-release");
        Directory.CreateDirectory(profileDir);
        File.WriteAllText(Path.Combine(roamingRoot, "profiles.ini"),
            """
            [Profile0]
            Name=default
            IsRelative=1
            Path=Profiles/abc123.default-release
            Default=1
            """);

        var context = new CollectionContext
        {
            TargetPath = volume.Path,
            OutputDirectory = volume.Path,
            Progress = new ProgressBroadcaster(),
            Footprint = new FootprintLog(),
        };

        var markers = FirefoxBrowserInternalsScope.Resolve("windows.artifacts", context, volume.Path);

        var marker = Assert.Single(markers);
        Assert.Equal(Path.Combine("Users", "alice", "AppData", "Roaming", "Mozilla", "Firefox", "Profiles",
            "abc123.default-release"), marker);
    }

    [Fact]
    public void Resolve_contributes_nothing_for_a_user_with_no_profiles_ini()
    {
        using var volume = new TempDirectory();
        Directory.CreateDirectory(Path.Combine(volume.Path, "Users", "bob", "AppData", "Roaming", "Mozilla", "Firefox"));

        var context = new CollectionContext
        {
            TargetPath = volume.Path,
            OutputDirectory = volume.Path,
            Progress = new ProgressBroadcaster(),
            Footprint = new FootprintLog(),
        };

        Assert.Empty(FirefoxBrowserInternalsScope.Resolve("windows.artifacts", context, volume.Path));
    }

    [Fact]
    public void Resolve_returns_nothing_for_a_null_volume_root()
    {
        var context = new CollectionContext
        {
            TargetPath = Path.GetTempPath(),
            OutputDirectory = Path.GetTempPath(),
            Progress = new ProgressBroadcaster(),
            Footprint = new FootprintLog(),
        };
        Assert.Empty(FirefoxBrowserInternalsScope.Resolve("windows.artifacts", context, null));
    }
}
