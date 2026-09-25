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
        foreach (var (path, devPin, releasePin, denylistExempt) in Anchors())
        {
            Assert.True(File.Exists(path), $"release guard pins a missing file: {path}");

            var actual = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(path)));
            var isDev = string.Equals(actual, devPin, StringComparison.OrdinalIgnoreCase);
            var isProduction = releasePin.Length > 0 && string.Equals(actual, releasePin, StringComparison.OrdinalIgnoreCase);

            // The COMMITTED state must always be the dev placeholder: the suite signs licences with
            // the committed dev bundle and verifies them against whatever is embedded here, so a
            // production anchor in the working tree turns 61 tests red. It reaches the tree only
            // while a release is being staged -- `./run-ceremony.sh --install-anchors` -- and
            // `git checkout src/ForenSight.Modules/Resources/` puts it back. This assertion exists
            // because exactly that was committed by a careless `git add -A` and shipped on main.
            Assert.True(isDev,
                $"{Path.GetFileName(path)} is NOT the committed dev anchor. If you were staging a " +
                "release, restore it:  git checkout src/ForenSight.Modules/Resources/");

            Assert.True(isDev || isProduction,
                $"Release-guard pin drift for {Path.GetFileName(path)}: actual {actual.ToLowerInvariant()} matches NEITHER " +
                $"the DevSha256 pin ({devPin}) nor the ReleaseSha256 pin ({(releasePin.Length == 0 ? "<empty>" : releasePin)}). " +
                "An anchor that matches no pin means the guard is describing a file that no longer exists as pinned — " +
                "update Directory.Build.targets. Pre-ceremony it must match DevSha256; after the §17 ceremony it must match ReleaseSha256.");

            // Exempt anchors are legitimately both: the acquirer manifest is content-addressed by the
            // acquirer binaries, so dev and production produce identical bytes. Its .sig is not exempt.
            if (denylistExempt)
                continue;

            // A production anchor that still hashes to the dev pin is the forgeable key, pinned as if it were real.
            Assert.False(isDev && isProduction,
                $"{Path.GetFileName(path)} is pinned as BOTH the dev placeholder and the production anchor. " +
                "The dev key's private half is in this repository; it must never be an allowlisted release anchor.");
        }
    }

    [Fact]
    public void No_release_pin_ever_allowlists_the_dev_anchor()
    {
        foreach (var (path, devPin, releasePin, denylistExempt) in Anchors())
        {
            // The acquirer manifest is identical in dev and production, so its two pins are equal by
            // construction. It carries no key material; the .sig is what the release key signs.
            if (denylistExempt)
                continue;

            if (releasePin.Length == 0)
            {
                // An empty pin can never equal a SHA-256, so the guard refuses every release: fail-closed.
                var actual = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(path)));
                Assert.NotEqual(actual, releasePin, StringComparer.OrdinalIgnoreCase);
                continue;
            }

            // After the §17 ceremony the repository keeps the DEV anchors and the PRODUCTION pins, so a
            // dev machine cannot publish a release — only the signing station, which swaps the real
            // anchors in. The one thing that must never happen is the dev key being allowlisted.
            Assert.False(string.Equals(releasePin, devPin, StringComparison.OrdinalIgnoreCase),
                $"{Path.GetFileName(path)}: ReleaseSha256 equals DevSha256. The dev key's private half is in " +
                "this repository; allowlisting it as the production anchor would let anyone forge a licence.");
        }
    }

    /// <summary>The anchors the guard declares, as (file path, DevSha256, ReleaseSha256, DenylistExempt).</summary>
    private static List<(string Path, string DevPin, string ReleasePin, bool DenylistExempt)> Anchors()
    {
        var root = RepoRoot();
        var targets = XDocument.Load(Path.Combine(root, "Directory.Build.targets"));

        var anchors = targets.Descendants()
            .Where(e => e.Name.LocalName == "ForenSightTrustAnchor")
            .Select(e => (
                Path: Path.Combine(root, e.Attribute("Include")!.Value.Replace("$(MSBuildThisFileDirectory)", "").Replace('/', Path.DirectorySeparatorChar)),
                DevPin: e.Attribute("DevSha256")!.Value,
                ReleasePin: e.Attribute("ReleaseSha256")!.Value,
                DenylistExempt: string.Equals(e.Attribute("DenylistExempt")?.Value, "true", StringComparison.OrdinalIgnoreCase)))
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
