using System.Security.Cryptography;
using System.Xml.Linq;
using Xunit;

namespace ForenSight.Tests.ForensicIntegrity;

/// <summary>
/// Tripwire for the Gateway #8 release guard in <c>Directory.Build.targets</c>, which refuses a
/// <c>publish -c Release</c> whose embedded trust anchor still hashes to a committed DEV placeholder.
/// The guard is a hash denylist, so its one silent failure mode is PIN DRIFT: re-run
/// <c>triage license keygen-dev</c>, commit the new placeholders, forget the pins, and the guard
/// waves the forgeable dev anchor straight through a release publish with no error. This asserts
/// every pin still matches the file it claims to describe.
/// </summary>
public sealed class ReleaseAnchorGuardPinTests
{
    [Fact]
    public void Every_dev_anchor_pin_in_Directory_Build_targets_matches_the_committed_resource()
    {
        var root = RepoRoot();
        var targets = XDocument.Load(Path.Combine(root, "Directory.Build.targets"));

        var anchors = targets.Descendants()
            .Where(e => e.Name.LocalName == "ForenSightTrustAnchor")
            .Select(e => (Include: e.Attribute("Include")!.Value, Pin: e.Attribute("DevSha256")!.Value))
            .ToList();

        Assert.Equal(4, anchors.Count); // pubkey + entitlements + acquirer manifest + its signature

        foreach (var (include, pin) in anchors)
        {
            var path = Path.Combine(root, include.Replace("$(MSBuildThisFileDirectory)", "").Replace('/', Path.DirectorySeparatorChar));
            Assert.True(File.Exists(path), $"release guard pins a missing file: {path}");

            var actual = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(path)));
            Assert.True(
                string.Equals(actual, pin, StringComparison.OrdinalIgnoreCase),
                $"Release-guard pin drift for {Path.GetFileName(path)}: pinned {pin}, actual {actual.ToLowerInvariant()}. " +
                "The guard now passes on a dev anchor. Update DevSha256 in Directory.Build.targets.");
        }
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
