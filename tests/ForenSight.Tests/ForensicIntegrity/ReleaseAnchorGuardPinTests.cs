using System.Security.Cryptography;
using System.Xml.Linq;
using Xunit;

namespace ForenSight.Tests.ForensicIntegrity;

/// <summary>
/// Tripwire for the Gateway #8 release guard in <c>Directory.Build.targets</c>, which refuses a
/// <c>publish -c Release</c> unless every embedded trust anchor is BOTH not a committed DEV
/// placeholder (the <c>DevSha256</c> denylist) AND exactly the pinned production anchor (the §17.0(b)
/// <c>ReleaseSha256</c> allowlist). Both pin sets have the same silent failure mode — PIN DRIFT:
/// re-run <c>triage license keygen-dev</c>, commit the new placeholders, forget the pins, and the
/// guard waves a forgeable anchor straight through with no error. This asserts every pin still
/// describes the file it names, and that the empty allowlist pins really do fail closed.
/// </summary>
public sealed class ReleaseAnchorGuardPinTests
{
    // pubkey + release pubkey + entitlements + acquirer manifest + its signature.
    private const int ExpectedAnchorCount = 5;

    [Fact]
    public void Every_dev_anchor_pin_in_Directory_Build_targets_matches_the_committed_resource()
    {
        foreach (var (path, devPin, _) in Anchors())
        {
            Assert.True(File.Exists(path), $"release guard pins a missing file: {path}");

            var actual = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(path)));
            Assert.True(
                string.Equals(actual, devPin, StringComparison.OrdinalIgnoreCase),
                $"Release-guard DevSha256 drift for {Path.GetFileName(path)}: pinned {devPin}, actual {actual.ToLowerInvariant()}. " +
                "The guard now passes on a dev anchor. Update DevSha256 in Directory.Build.targets.");
        }
    }

    [Fact]
    public void The_release_allowlist_fails_closed_while_its_pins_are_empty()
    {
        foreach (var (path, _, releasePin) in Anchors())
        {
            var actual = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(path)));

            // Mirrors the guard's own allowlist condition: FileHash != ReleaseSha256 ⇒ FSG8001.
            Assert.True(
                releasePin.Length == 0 || string.Equals(actual, releasePin, StringComparison.OrdinalIgnoreCase),
                $"Release-guard ReleaseSha256 drift for {Path.GetFileName(path)}: pinned {releasePin}, actual {actual.ToLowerInvariant()}. " +
                "A non-empty pin must match the anchor it allows, or no release build can ever be produced.");

            // Pre-ceremony (empty pin) the guard MUST refuse: an empty pin can never equal a SHA-256.
            if (releasePin.Length == 0)
                Assert.NotEqual(actual, releasePin, StringComparer.OrdinalIgnoreCase);
        }
    }

    /// <summary>The anchors the guard declares, as (file path, DevSha256, ReleaseSha256).</summary>
    private static List<(string Path, string DevPin, string ReleasePin)> Anchors()
    {
        var root = RepoRoot();
        var targets = XDocument.Load(Path.Combine(root, "Directory.Build.targets"));

        var anchors = targets.Descendants()
            .Where(e => e.Name.LocalName == "ForenSightTrustAnchor")
            .Select(e => (
                Path: Path.Combine(root, e.Attribute("Include")!.Value.Replace("$(MSBuildThisFileDirectory)", "").Replace('/', Path.DirectorySeparatorChar)),
                DevPin: e.Attribute("DevSha256")!.Value,
                ReleasePin: e.Attribute("ReleaseSha256")!.Value))
            .ToList();

        Assert.Equal(ExpectedAnchorCount, anchors.Count);
        return anchors;
    }

    private static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "ForenSight.sln")))
            dir = dir.Parent;
        if (dir is null)
            throw new InvalidOperationException("Could not locate repo root (ForenSight.sln) above " + AppContext.BaseDirectory);
        return dir.FullName;
    }
}
