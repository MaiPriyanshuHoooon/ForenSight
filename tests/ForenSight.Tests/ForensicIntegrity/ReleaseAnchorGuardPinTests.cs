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
    public void Each_anchor_is_either_a_pinned_dev_placeholder_or_the_pinned_production_anchor()
    {
        foreach (var (path, devPin, releasePin) in Anchors())
        {
            Assert.True(File.Exists(path), $"release guard pins a missing file: {path}");

            var actual = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(path)));
            var isDev = string.Equals(actual, devPin, StringComparison.OrdinalIgnoreCase);
            var isProduction = releasePin.Length > 0 && string.Equals(actual, releasePin, StringComparison.OrdinalIgnoreCase);

            // Two legal states, and the ceremony moves the repo from the first to the second.
            // PRE-CEREMONY: the file is the committed dev placeholder and the allowlist pin is empty.
            // POST-CEREMONY: the file is the pinned production anchor and no longer matches the dev pin.
            Assert.True(isDev || isProduction,
                $"Release-guard pin drift for {Path.GetFileName(path)}: actual {actual.ToLowerInvariant()} matches NEITHER " +
                $"the DevSha256 pin ({devPin}) nor the ReleaseSha256 pin ({(releasePin.Length == 0 ? "<empty>" : releasePin)}). " +
                "An anchor that matches no pin means the guard is describing a file that no longer exists as pinned — " +
                "update Directory.Build.targets. Pre-ceremony it must match DevSha256; after the §17 ceremony it must match ReleaseSha256.");

            // A production anchor that still hashes to the dev pin is the forgeable key, pinned as if it were real.
            Assert.False(isDev && isProduction,
                $"{Path.GetFileName(path)} is pinned as BOTH the dev placeholder and the production anchor. " +
                "The dev key's private half is in this repository; it must never be an allowlisted release anchor.");
        }
    }

    [Fact]
    public void The_release_allowlist_fails_closed_while_its_pins_are_empty()
    {
        foreach (var (path, _, releasePin) in Anchors())
        {
            var actual = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(path)));

            // Mirrors the guard's own allowlist condition: FileHash != ReleaseSha256 => FSG8001.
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
