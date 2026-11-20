using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using ForenSight.Modules.Windows;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// W-FFLOCAL (docs/ANALYSIS-WINDOWS-NOISE-R2.md §2.1/§2.2): Firefox's LOCAL profile directory
/// (AppData\Local\Mozilla\Firefox\Profiles\&lt;dir&gt;) is the disposable cache/telemetry store; the
/// Roaming twin at the same profile leaf is where the user's actual browser data lives. Classify-
/// then-drop, resolved per real user from that user's OWN Roaming profiles.ini — reusing
/// FirefoxBrowserCollector's existing validated ini reader, never a second one.
/// </summary>
public sealed class FirefoxLocalProfileScopeTests
{
    private const string Marker = @"Users\alice\AppData\Local\Mozilla\Firefox\Profiles\abc123.default-release";

    [Theory]
    [InlineData(Marker + @"\cache2\entries\0123456789ABCDEF", true)]
    [InlineData(Marker, true)]
    [InlineData(Marker + "extra", false)] // no boundary -- a sibling name that merely starts the same
    [InlineData(@"Users\alice\AppData\Roaming\Mozilla\Firefox\Profiles\abc123.default-release\places.sqlite", false)]
    public void IsUnder_matches_only_the_marker_and_its_boundary(string path, bool expected) =>
        Assert.Equal(expected, FirefoxLocalProfileScope.IsUnder(path, new[] { Marker }));

    [Fact]
    public void No_markers_resolved_means_nothing_matches() =>
        Assert.False(FirefoxLocalProfileScope.IsUnder(Marker + @"\cache2\x", Array.Empty<string>()));

    private static Fact TimelineFact(string path) => new(
        "windows.artifacts.lab", "File Activity Timeline", FactClassification.SystemContextMetric,
        new Dictionary<string, string?> { ["path"] = path, ["file_name"] = Path.GetFileName(path) });

    [Fact]
    public void TryStamp_marks_a_row_under_the_marker_as_system_noise()
    {
        var stamped = 0;
        var fact = FirefoxLocalProfileScope.TryStamp(
            TimelineFact(Marker + @"\cache2\entries\deadbeef"), new[] { Marker }, ref stamped);

        Assert.Equal(1, stamped);
        Assert.Equal(NoiseClassifier.ClassSystemNoise, fact.Fields[NoiseClassifier.NoiseClassField]);
        Assert.Contains("Firefox local profile", fact.Fields[NoiseClassifier.NoiseReasonField]);
    }

    [Fact]
    public void TryStamp_never_touches_a_row_under_the_Roaming_twin()
    {
        var stamped = 0;
        var roamingPath = @"Users\alice\AppData\Roaming\Mozilla\Firefox\Profiles\abc123.default-release\places.sqlite";
        var fact = FirefoxLocalProfileScope.TryStamp(TimelineFact(roamingPath), new[] { Marker }, ref stamped);

        Assert.Equal(0, stamped);
        Assert.False(fact.Fields.ContainsKey(NoiseClassifier.NoiseClassField));
    }

    [Fact]
    public void TryStamp_leaves_an_unrelated_row_completely_untouched()
    {
        var stamped = 0;
        var fact = TimelineFact(@"Users\alice\Desktop\ransom_note.txt");
        var result = FirefoxLocalProfileScope.TryStamp(fact, new[] { Marker }, ref stamped);

        Assert.Equal(0, stamped);
        Assert.Same(fact, result); // untouched — not even a new Fact instance
    }

    // ---- Resolve: end-to-end against a real fixture home tree -----------------------------------

    [Fact]
    public void Resolve_derives_the_Local_marker_from_the_users_own_Roaming_profiles_ini()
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

        var footprint = new FootprintLog();
        var context = new CollectionContext
        {
            TargetPath = volume.Path,
            OutputDirectory = volume.Path,
            Progress = new ProgressBroadcaster(),
            Footprint = footprint,
        };

        var markers = FirefoxLocalProfileScope.Resolve("windows.artifacts", context, volume.Path);

        var marker = Assert.Single(markers);
        Assert.Equal(Path.Combine("Users", "alice", "AppData", "Local", "Mozilla", "Firefox", "Profiles",
            "abc123.default-release"), marker);
    }

    [Fact]
    public void Resolve_contributes_nothing_for_a_user_with_no_profiles_ini()
    {
        using var volume = new TempDirectory();
        Directory.CreateDirectory(Path.Combine(volume.Path, "Users", "bob", "AppData", "Roaming", "Mozilla", "Firefox"));
        // profiles.ini deliberately absent.

        var context = new CollectionContext
        {
            TargetPath = volume.Path,
            OutputDirectory = volume.Path,
            Progress = new ProgressBroadcaster(),
            Footprint = new FootprintLog(),
        };

        Assert.Empty(FirefoxLocalProfileScope.Resolve("windows.artifacts", context, volume.Path));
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
        Assert.Empty(FirefoxLocalProfileScope.Resolve("windows.artifacts", context, null));
    }
}
