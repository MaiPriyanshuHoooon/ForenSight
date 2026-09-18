using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using ForenSight.Modules.Windows;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// W-INSTALLROOT (docs/ANALYSIS-WINDOWS-NOISE-R2.md orchestrator table): a path under an
/// InstallLocation Windows' own Uninstall registry keys record is classify-then-drop, GUARDED
/// against a hostile installer claiming a volume root, a profile root, AppData itself, or a
/// user-content root as its InstallLocation.
/// </summary>
public sealed class InstallRootScopeTests
{
    // ---- the guard: this is the whole point of this rule ----

    [Theory]
    [InlineData(@"Users\x\Documents", true)] // THE regression this rule exists to prevent
    [InlineData(@"Users\x\Desktop", true)]
    [InlineData(@"Users\x\Downloads", true)]
    [InlineData(@"Users\x\Pictures", true)]
    [InlineData(@"Users\x\Videos", true)]
    [InlineData(@"Users\x\Music", true)]
    [InlineData(@"Users\x\OneDrive", true)]
    [InlineData(@"Users\x", true)] // bare profile root -- ancestor of everything above
    [InlineData("Users", true)]
    [InlineData("", true)] // volume root
    [InlineData(@"Users\x\AppData", true)]
    [InlineData(@"Users\x\AppData\Roaming", true)]
    [InlineData(@"Users\x\AppData\Local", true)]
    [InlineData(@"Users\x\AppData\LocalLow", true)]
    // ---- safe: real, narrow install locations must NOT be rejected ----
    [InlineData(@"Program Files\Zoom\bin", false)]
    [InlineData(@"Program Files (x86)\Movavi", false)]
    [InlineData(@"Users\x\AppData\Local\Programs\SomeVendor", false)]
    [InlineData(@"Users\x\AppData\Roaming\SomeVendor\App", false)]
    public void IsUnsafeInstallLocation_rejects_only_the_broad_shapes(string location, bool expectedUnsafe) =>
        Assert.Equal(expectedUnsafe, InstallRootScope.IsUnsafeInstallLocation(location));

    [Fact]
    public void A_hostile_InstallLocation_of_Users_x_Documents_filters_nothing()
    {
        // The exact scenario the task's guard exists to stop: a malicious/broken installer records
        // "C:\Users\x\Documents" as its InstallLocation. Normalize must refuse to turn it into a marker.
        Assert.Null(InstallRootScope.Normalize(@"C:\Users\x\Documents"));
        Assert.Null(InstallRootScope.Normalize(@"C:\Users\x\Documents\"));
    }

    [Fact]
    public void Normalize_strips_the_drive_letter_and_trailing_separator_from_a_safe_location()
    {
        Assert.Equal(@"Program Files\Zoom\bin", InstallRootScope.Normalize(@"C:\Program Files\Zoom\bin\"));
        Assert.Equal(@"Program Files\Zoom\bin", InstallRootScope.Normalize(@"C:\Program Files\Zoom\bin"));
    }

    [Fact]
    public void Normalize_returns_null_for_empty_or_whitespace_input()
    {
        Assert.Null(InstallRootScope.Normalize(null));
        Assert.Null(InstallRootScope.Normalize(""));
        Assert.Null(InstallRootScope.Normalize("   "));
    }

    // ---- IsUnder / TryStamp ----

    private const string Marker = @"Program Files\Zoom\bin";

    [Theory]
    [InlineData(Marker + @"\Zoom.exe", true)]
    [InlineData(Marker, true)]
    [InlineData(Marker + "extra", false)] // no boundary
    [InlineData(@"Users\x\Documents\report.docx", false)]
    public void IsUnder_matches_only_the_marker_and_its_boundary(string path, bool expected) =>
        Assert.Equal(expected, InstallRootScope.IsUnder(path, new[] { Marker }));

    private static Fact TimelineFact(string path) => new(
        "windows.artifacts.lab", "File Activity Timeline", FactClassification.SystemContextMetric,
        new Dictionary<string, string?> { ["path"] = path, ["file_name"] = Path.GetFileName(path) });

    [Fact]
    public void TryStamp_marks_a_row_under_a_safe_install_root_as_system_noise()
    {
        var stamped = 0;
        var fact = InstallRootScope.TryStamp(TimelineFact(Marker + @"\Zoom.exe"), new[] { Marker }, ref stamped);
        Assert.Equal(1, stamped);
        Assert.Equal(NoiseClassifier.ClassSystemNoise, fact.Fields[NoiseClassifier.NoiseClassField]);
    }

    [Fact]
    public void TryStamp_never_touches_user_content_because_the_guard_already_kept_it_out_of_the_markers()
    {
        // Simulates the guard having done its job upstream: Documents was never resolved into a
        // marker in the first place, so even a row deep inside it is untouched.
        var stamped = 0;
        var fact = TimelineFact(@"Users\x\Documents\ledger.xlsx");
        var result = InstallRootScope.TryStamp(fact, Array.Empty<string>(), ref stamped);
        Assert.Equal(0, stamped);
        Assert.Same(fact, result);
    }
}
