using System.Reflection;
using ForenSight.Core;
using ForenSight.Modules.Crossplatform;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Profile discovery (docs/gateways/browser-artifacts.md §4/§5 #7): given a fake home
/// directory laid out like a real Chrome/Opera/Firefox install, every real profile is found
/// and nothing else is. <see cref="ChromiumBrowserCollector"/>'s DiscoverRoots/
/// DiscoverProfileDirs and <see cref="FirefoxBrowserCollector"/>'s FirefoxRoot/
/// DiscoverProfileDirs are private static pure functions of (HostOs, home) with no OS-level
/// side effects — invoked here via reflection (BindingFlags bypass, same established pattern
/// as ModuleRegistryTests/ProcessRunnerArgvTests) since <see cref="BrowserHomes"/> itself
/// resolves the REAL current-user home with no injection seam, and pointing the real pipeline
/// at a fake home would otherwise require either a production-code seam or writing fixture
/// files into the developer's actual home directory (unacceptable — risks clobbering a real
/// browser profile). This reflection route needs zero production changes.
/// </summary>
public sealed class BrowserProfileDiscoveryTests
{
    [Fact]
    public void Chromium_discovers_default_and_secondary_profiles_ignores_non_profile_dirs_and_finds_flat_opera_layout()
    {
        using var home = new TempDirectory();

        // Windows-shaped multi-profile layout — the exact "Chrome User Data/Default + Profile 1"
        // shape named by the test brief. DiscoverRoots/DiscoverProfileDirs are pure path-string
        // logic with no OS-specific runtime calls, so exercising the Windows branch on this
        // macOS test host still validates the folder-name/tree-shape logic faithfully: both the
        // fixture below and the production code build paths via Path.Combine on the SAME host
        // CLR, so the separators always agree on both sides of the comparison.
        var chromeUserData = Path.Combine(home.Path, "AppData", "Local", "Google", "Chrome", "User Data");
        var defaultProfile = Path.Combine(chromeUserData, "Default");
        var profile1 = Path.Combine(chromeUserData, "Profile 1");
        Directory.CreateDirectory(defaultProfile);
        Directory.CreateDirectory(profile1);
        File.WriteAllText(Path.Combine(defaultProfile, "Preferences"), "{}");
        File.WriteAllText(Path.Combine(profile1, "Preferences"), "{}");

        // A directory that looks like it might be a profile by name alone must NOT be picked
        // up — DiscoverProfileDirs only accepts literally "Default" or "Profile *".
        var notAProfile = Path.Combine(chromeUserData, "System Profile");
        Directory.CreateDirectory(notAProfile);
        File.WriteAllText(Path.Combine(notAProfile, "Preferences"), "{}");

        // Opera/Opera GX are flat (no "User Data" multi-profile nesting) per the approval rider.
        var operaRoot = Path.Combine(home.Path, "AppData", "Roaming", "Opera Software", "Opera Stable");
        Directory.CreateDirectory(operaRoot);
        File.WriteAllText(Path.Combine(operaRoot, "Preferences"), "{}");

        var discovered = DiscoverChromiumProfiles(HostOs.Windows, home.Path);

        Assert.Contains(discovered, p => p.Browser == "Chrome" && p.ProfileDir == defaultProfile);
        Assert.Contains(discovered, p => p.Browser == "Chrome" && p.ProfileDir == profile1);
        Assert.DoesNotContain(discovered, p => p.ProfileDir == notAProfile);
        Assert.Contains(discovered, p => p.Browser == "Opera" && p.ProfileDir == operaRoot);

        // Rooted at the injected home — never a hardcoded absolute path (§4).
        Assert.All(discovered, p => Assert.StartsWith(home.Path, p.ProfileDir));
    }

    [Fact]
    public void Chromium_skips_a_browser_root_that_does_not_exist_on_this_home_without_throwing()
    {
        using var home = new TempDirectory(); // no browser installed at all under this fake home

        var discovered = DiscoverChromiumProfiles(HostOs.MacOS, home.Path);

        Assert.Empty(discovered);
    }

    [Fact]
    public void Firefox_discovers_every_profile_listed_in_profiles_ini_relative_and_absolute_paths()
    {
        using var home = new TempDirectory();
        var firefoxRoot = Path.Combine(home.Path, "Library", "Application Support", "Firefox");
        Directory.CreateDirectory(firefoxRoot);

        var relProfileDir = Path.Combine("Profiles", "abc123.default-release");
        // IsRelative=0 absolute paths in profiles.ini ARE legitimate (some install layouts
        // write one even for the default profile) — placed IN-TREE here to exercise that real
        // case distinctly from the out-of-tree REJECTION case covered by its own dedicated
        // test below (security-audit M1: path traversal / profile-provenance spoof).
        var absProfileDir = Path.Combine(firefoxRoot, "CustomAbsolute");
        Directory.CreateDirectory(Path.Combine(firefoxRoot, relProfileDir));
        Directory.CreateDirectory(absProfileDir);

        // A section for a profile whose directory was never created must be silently skipped
        // (Directory.Exists gate in DiscoverProfileDirs), not throw.
        var iniContent =
            $"""
            [Profile1]
            Name=default
            IsRelative=1
            Path={relProfileDir.Replace('\\', '/')}
            Default=1

            [Profile0]
            Name=custom
            IsRelative=0
            Path={absProfileDir}

            [Profile2]
            Name=ghost
            IsRelative=1
            Path=Profiles/does-not-exist

            [General]
            StartWithLastProfile=1
            """;
        File.WriteAllText(Path.Combine(firefoxRoot, "profiles.ini"), iniContent);

        var (discovered, _) = DiscoverFirefoxProfiles(HostOs.MacOS, home.Path);

        Assert.Equal(2, discovered.Count);
        Assert.Contains(Path.Combine(firefoxRoot, relProfileDir), discovered);
        Assert.Contains(absProfileDir, discovered);
        Assert.All(discovered, d => Assert.StartsWith(home.Path, d));
    }

    [Fact]
    public void Firefox_with_no_profiles_ini_yields_no_profiles_without_throwing()
    {
        using var home = new TempDirectory();
        Directory.CreateDirectory(Path.Combine(home.Path, "Library", "Application Support", "Firefox"));

        var (discovered, _) = DiscoverFirefoxProfiles(HostOs.MacOS, home.Path);

        Assert.Empty(discovered);
    }

    // ---- security-audit M1: profiles.ini is suspect-controlled data. A planted absolute
    // (IsRelative=0) or "../"-relative Path= must not let discovery escape firefoxRoot — that
    // would read an arbitrary directory (/etc, another user's profile) and misattribute it as
    // "the current user's Firefox profile" in the report, and silently bypass the elevation
    // split. Both attack shapes must be rejected + logged; a legitimate in-tree profile in the
    // same ini must still be discovered. -------------------------------------------------------
    [Fact]
    public void Firefox_rejects_profiles_ini_paths_that_escape_firefox_root_and_logs_footprint()
    {
        using var home = new TempDirectory();
        var firefoxRoot = Path.Combine(home.Path, "Library", "Application Support", "Firefox");
        Directory.CreateDirectory(firefoxRoot);

        var legitRelDir = Path.Combine("Profiles", "legit.default-release");
        Directory.CreateDirectory(Path.Combine(firefoxRoot, legitRelDir));

        // Attack 1: IsRelative=0 absolute path pointing completely outside firefoxRoot.
        var outOfTreeAbs = Path.Combine(Path.GetTempPath(), "forensight-traversal-target-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(outOfTreeAbs);

        // Attack 2: IsRelative=1 with "../../../" walking back out of firefoxRoot (3 levels:
        // Library/Application Support/Firefox) into an arbitrary sibling under home.
        var outOfTreeRel = Path.Combine("..", "..", "..", "EscapedViaRelative").Replace('\\', '/');
        Directory.CreateDirectory(Path.Combine(home.Path, "EscapedViaRelative"));

        try
        {
            var iniContent =
                $"""
                [Profile0]
                Name=legit
                IsRelative=1
                Path={legitRelDir.Replace('\\', '/')}

                [Profile1]
                Name=escaped-absolute
                IsRelative=0
                Path={outOfTreeAbs}

                [Profile2]
                Name=escaped-relative
                IsRelative=1
                Path={outOfTreeRel}
                """;
            File.WriteAllText(Path.Combine(firefoxRoot, "profiles.ini"), iniContent);

            var (discovered, footprint) = DiscoverFirefoxProfiles(HostOs.MacOS, home.Path);

            // Only the legitimate in-tree profile survives — both escapes are rejected, not
            // silently followed.
            Assert.Equal(new[] { Path.Combine(firefoxRoot, legitRelDir) }, discovered);

            var rejections = footprint.Snapshot().Where(e => e.Detail.Contains("rejected profiles.ini Path")).ToList();
            Assert.Equal(2, rejections.Count);
            Assert.Contains(rejections, e => e.Detail.Contains(outOfTreeAbs));
            Assert.Contains(rejections, e => e.Detail.Contains(outOfTreeRel));
        }
        finally
        {
            try { Directory.Delete(outOfTreeAbs, recursive: true); } catch { /* best-effort cleanup */ }
        }
    }

    // ---- fixed: EPERM profile ROOT is now caught (DiscoverProfileDirs materializes
    // Directory.GetDirectories inside a try/catch(UnauthorizedAccessException/IOException)
    // before yielding, so a permission-denied root skips cleanly instead of throwing) --------
    [Fact]
    public void Chromium_root_dir_enumeration_denied_by_permissions_should_not_throw()
    {
        if (!OperatingSystem.IsMacOS() && !OperatingSystem.IsLinux())
            return; // chmod-based permission denial isn't meaningful on Windows via this API

        using var home = new TempDirectory();
        var chromeUserData = Path.Combine(home.Path, "AppData", "Local", "Google", "Chrome", "User Data");
        Directory.CreateDirectory(chromeUserData);
        File.SetUnixFileMode(chromeUserData, UnixFileMode.None); // simulate an EPERM profile root

        try
        {
            var ex = Record.Exception(() => DiscoverChromiumProfiles(HostOs.Windows, home.Path));
            Assert.Null(ex); // currently fails: throws UnauthorizedAccessException instead
        }
        finally
        {
            File.SetUnixFileMode(chromeUserData, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }
    }

    // ---- reflection plumbing ------------------------------------------------------------
    private static List<(string Browser, string ProfileDir, string? CacheDir)> DiscoverChromiumProfiles(HostOs os, string home)
    {
        var type = typeof(ChromiumBrowserCollector);
        var discoverRoots = type.GetMethod("DiscoverRoots", BindingFlags.NonPublic | BindingFlags.Static)
            ?? throw new MissingMethodException(type.FullName, "DiscoverRoots");
        var discoverProfileDirs = type.GetMethod("DiscoverProfileDirs", BindingFlags.NonPublic | BindingFlags.Static)
            ?? throw new MissingMethodException(type.FullName, "DiscoverProfileDirs");

        var roots = (System.Collections.IEnumerable)discoverRoots.Invoke(null, new object?[] { os, home })!;
        var result = new List<(string, string, string?)>();
        foreach (var root in roots)
        {
            var profiles = (IEnumerable<(string Browser, string ProfileDir, string? CacheDir)>)
                discoverProfileDirs.Invoke(null, new object?[] { root })!;
            result.AddRange(profiles);
        }
        return result;
    }

    private static (List<string> Discovered, FootprintLog Footprint) DiscoverFirefoxProfiles(HostOs os, string home)
    {
        var type = typeof(FirefoxBrowserCollector);
        // FirefoxRoots (plural) since Linux needs the snap and Flatpak roots alongside ~/.mozilla.
        var rootMethod = type.GetMethod("FirefoxRoots", BindingFlags.NonPublic | BindingFlags.Static)
            ?? throw new MissingMethodException(type.FullName, "FirefoxRoots");
        var roots = ((IEnumerable<string>)rootMethod.Invoke(null, new object?[] { os, home })!).ToList();
        Assert.NotEmpty(roots);

        var discoverMethod = type.GetMethod("DiscoverProfileDirs", BindingFlags.NonPublic | BindingFlags.Static)
            ?? throw new MissingMethodException(type.FullName, "DiscoverProfileDirs");
        var footprint = new FootprintLog();
        var discovered = roots
            .SelectMany(r => (IEnumerable<string>)discoverMethod.Invoke(null, new object?[] { r, "test.crossplatform.browser", footprint })!)
            .ToList();
        return (discovered, footprint);
    }
}
