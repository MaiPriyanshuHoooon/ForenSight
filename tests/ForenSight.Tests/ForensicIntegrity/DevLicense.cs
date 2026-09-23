using ForenSight.Core;
using ForenSight.Modules.Licensing;

namespace ForenSight.Tests.ForensicIntegrity;

/// <summary>
/// Test helper: mint a VALID dev licence bound to THIS host's tool-media fingerprint, so the
/// out-of-process CLI integrity fixtures can satisfy the §15 launch gate (docs/gateways/licensing.md
/// §7 Q7 — no module runs without a valid licence). The licence is signed by the committed DEV
/// provisioning bundle, whose public half is embedded in the forensight.dll under test, so the licence the
/// out-of-process CLI verifies matches its embedded anchor. The in-test fingerprint read and the CLI's
/// fingerprint read resolve to the same physical disk → the binding matches.
/// </summary>
internal static class DevLicense
{
    public static string BundlePath => Path.Combine(AppContext.BaseDirectory, "Resources", "dev-provisioning.json");

    /// <summary>The §17.0(a) RELEASE bundle — signs update-bundle manifests and the acquirer manifest.</summary>
    public static string ReleaseBundlePath => Path.Combine(AppContext.BaseDirectory, "Resources", "dev-release-provisioning.json");

    /// <summary>Issue a valid licence to <paramref name="licensePath"/>. Default FULL tier so every
    /// module is entitled. Returns the path for convenience.</summary>
    public static async Task<string> IssueAsync(string licensePath, string tier = "FULL", bool leVerified = false)
    {
        var json = await LicenseService.IssueDevAsync(
            BundlePath, tier, leVerified, licensee: "integration-test", validityDays: 365,
            new FootprintLog(), CancellationToken.None);
        if (json is null)
            throw new InvalidOperationException(
                "Could not mint a test licence — this host's controller serial is unreadable, so the CLI integrity " +
                "tests cannot pass the §15 launch gate on this machine.");
        await File.WriteAllTextAsync(licensePath, json);
        return licensePath;
    }
}
