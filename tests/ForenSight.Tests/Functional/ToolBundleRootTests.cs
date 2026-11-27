using ForenSight.Gui.Models;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// The Licensing tab defaulted to "license.forensight beside the binary". On a real stick the binary
/// is four levels below the folder the operator was told to put the licence in
/// (ForenSight/osx-arm64/ForenSight.app/Contents/MacOS), so it reported Unlicensed with a valid
/// licence sitting right there — then copied a second one down into the child folder on import,
/// which is why the wrong-looking path kept reporting Valid afterwards.
///
/// These pin WHERE the bundle root is found from, for each shipped layout.
/// </summary>
public sealed class ToolBundleRootTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "forensight-bundle-" + Guid.NewGuid().ToString("N"));

    public ToolBundleRootTests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        try { Directory.Delete(_root, recursive: true); } catch (IOException) { }
    }

    private string Make(params string[] segments)
    {
        var p = Path.Combine(new[] { _root }.Concat(segments).ToArray());
        Directory.CreateDirectory(p);
        return p;
    }

    [Fact]
    public void The_macos_gui_finds_the_root_four_levels_up_through_the_app_bundle()
    {
        var binary = Make("osx-arm64", "ForenSight.app", "Contents", "MacOS");

        Assert.Equal(_root, ToolBundle.ResolveRoot(binary));
    }

    [Theory]
    [InlineData("win-x64")]
    [InlineData("linux-x64")]
    [InlineData("osx-x64")]
    [InlineData("win-arm64")]
    [InlineData("linux-arm64")]
    public void A_gui_beside_its_rid_folder_finds_the_root_one_level_up(string rid)
    {
        var binary = Make(rid);

        Assert.Equal(_root, ToolBundle.ResolveRoot(binary));
    }

    [Fact]
    public void The_cli_finds_the_root_from_its_own_subfolder()
    {
        var binary = Make("linux-x64", "cli");

        Assert.Equal(_root, ToolBundle.ResolveRoot(binary));
    }

    /// <summary>A single-RID copy made by hand has no sibling RID folders; the activation README and
    /// the provisioned directories are what identify it.</summary>
    [Theory]
    [InlineData("cases")]
    [InlineData("sidecar")]
    public void A_provisioned_directory_identifies_a_hand_made_copy(string marker)
    {
        var binary = Make("cli");
        Directory.CreateDirectory(Path.Combine(_root, marker));

        Assert.Equal(_root, ToolBundle.ResolveRoot(binary));
    }

    [Fact]
    public void The_activation_readme_identifies_a_hand_made_copy()
    {
        var binary = Make("cli");
        File.WriteAllText(Path.Combine(_root, "README-LICENSE-ACTIVATION.txt"), "x");

        Assert.Equal(_root, ToolBundle.ResolveRoot(binary));
    }

    [Fact]
    public void The_installation_guide_identifies_a_hand_made_copy()
    {
        var binary = Make("cli");
        File.WriteAllText(Path.Combine(_root, "ForenSight-Installation-Guide.pdf"), "x");

        Assert.Equal(_root, ToolBundle.ResolveRoot(binary));
    }

    /// <summary>No bundle around it — a dev build, a loose binary — behaves exactly as before rather
    /// than walking up into someone's home directory and calling that the tool medium.</summary>
    [Fact]
    public void A_loose_binary_falls_back_to_its_own_directory()
    {
        var alone = Path.Combine(Path.GetTempPath(), "forensight-loose-" + Guid.NewGuid().ToString("N"), "a", "b");
        Directory.CreateDirectory(alone);
        try
        {
            Assert.Equal(alone, ToolBundle.ResolveRoot(alone));
        }
        finally
        {
            try { Directory.Delete(Path.GetDirectoryName(Path.GetDirectoryName(alone))!, recursive: true); } catch (IOException) { }
        }
    }

    [Fact]
    public void A_missing_directory_does_not_throw()
    {
        var gone = Path.Combine(_root, "does-not-exist", "deeper");

        Assert.Equal(gone, ToolBundle.ResolveRoot(gone));
    }

    /// <summary>The operator's real stick, as found: an old build had copied the licence INTO the app
    /// bundle, and a single-tier search took that nearer match for the root.</summary>
    [Fact]
    public void A_stray_licence_inside_the_app_does_not_make_the_app_the_root()
    {
        var binary = Make("osx-arm64", "ForenSight.app", "Contents", "MacOS");
        File.WriteAllText(Path.Combine(binary, "license.forensight"), "{}");
        File.WriteAllText(Path.Combine(_root, "license.forensight"), "{}");
        Make("win-x64"); Make("cases"); Make("sidecar");

        Assert.Equal((_root, true), ToolBundle.Resolve(binary));
    }

    /// <summary>A stray licence in an OS folder is a weak signal; the folder holding the OS folders wins.</summary>
    [Fact]
    public void A_stray_licence_in_an_os_folder_does_not_outrank_the_bundle()
    {
        var binary = Make("linux-x64", "cli");
        File.WriteAllText(Path.Combine(_root, "linux-x64", "license.forensight"), "{}");
        Make("win-x64");

        Assert.Equal(_root, ToolBundle.ResolveRoot(binary));
    }

    /// <summary>An Applications install has no bundle around it. The fallback is beside the .app, never
    /// inside it: a file written into a .app breaks its signature and macOS then calls it damaged.</summary>
    [Fact]
    public void An_app_with_no_bundle_falls_back_beside_the_app_never_inside_it()
    {
        var applications = Make("Applications");
        var binary = Make("Applications", "ForenSight.app", "Contents", "MacOS");

        Assert.Equal((applications, false), ToolBundle.Resolve(binary));
    }

    /// <summary>"cases" is a generic name a home folder may well have. The shipped activation README is
    /// more specific, so a package unpacked under that home still resolves to itself.</summary>
    [Fact]
    public void A_home_folder_with_its_own_cases_does_not_capture_a_package_inside_it()
    {
        Make("cases"); // the "home" has an unrelated cases folder
        var package = Make("Downloads", "ForenSight-0.9.2-osx-arm64");
        File.WriteAllText(Path.Combine(package, "README-LICENSE-ACTIVATION.txt"), "x");
        var binary = Make("Downloads", "ForenSight-0.9.2-osx-arm64", "cli");

        Assert.Equal(package, ToolBundle.ResolveRoot(binary));
    }

    /// <summary>Real-host check against an actual stick (CLAUDE.md real-host gate). Opt-in: set
    /// FORENSIGHT_TEST_STICK to the stick's ForenSight folder.</summary>
    [Fact]
    [Trait("RequiresRealHost", "true")]
    public void A_real_stick_resolves_to_its_forensight_folder()
    {
        var stick = Environment.GetEnvironmentVariable("FORENSIGHT_TEST_STICK");
        if (string.IsNullOrEmpty(stick))
            return;
        var binary = Path.Combine(stick, "osx-arm64", "ForenSight.app", "Contents", "MacOS");

        Assert.Equal((Path.GetFullPath(stick).TrimEnd('/'), true), ToolBundle.Resolve(binary));
    }

    /// <summary>cases/ is the shipped destination; without it the exhibit still lands on the tool
    /// medium, never on the machine under investigation.</summary>
    [Fact]
    public void Output_prefers_cases_and_falls_back_to_the_root()
    {
        Assert.Equal(ToolBundle.Root, ToolBundle.DefaultOutputDirectory());
    }
}
