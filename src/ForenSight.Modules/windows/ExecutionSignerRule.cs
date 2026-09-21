using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.Windows;

/// <summary>
/// R3-2 (docs/ANALYSIS-WINDOWS-NOISE-R3.md §2) — the signer filter CLAUDE.md §1 has always required
/// on Amcache and Shimcache: *"Amcache/Shimcache (filtered to non-standard/user binaries)"*.
/// Round two built the Authenticode fields as a measurement prerequisite and deliberately shipped no
/// rule. This is that rule, built on the measurement.
///
/// THE RULE NEEDS BOTH HALVES, and which half is doing the work matters:
///
/// - The SIGNER describes the OBJECT — §1b-legal, the only kind of field a filter may key on. A
///   <c>Trusted</c> Authenticode signature is the vendor asserting this is their own unmodified binary.
/// - The PATH alone must NEVER decide it. docs/ANALYSIS-WINDOWS-NOISE-R2.md settled that for artifacts
///   of EXECUTION: *"Deliberately NOT Program Files — real, launchable software is kept visible."* A
///   suspect running stock software is still a thing they did.
///
/// So only the INTERSECTION is dropped: the vendor's own signed binary, sitting where the OS puts
/// vendor payload. Either signal on its own keeps the row.
///
/// MEASURED on the W11 real-host sweep (`C:\ForenSight\out\W11-VERIFY`):
/// Amcache 1,397 rows -> 751 dropped, 646 kept. Shimcache 668 rows -> 64 dropped, 604 kept.
/// What survives, counted: every Unsigned (383) and Untrusted (25) row WHEREVER it sits; every
/// Unreadable signature (390) — an unreadable signature is a reason to look, not to hide; all 190
/// rows under \Users; every row with no resolved path at all; and Shimcache's 295 packaged-app
/// (MSIX/APPX) descriptor rows, which name no file on disk so the rule cannot reach them.
///
/// CLASSIFY-then-drop, not hard-exclude (§2a): these are execution artifacts, so a stamped row that
/// an analyzer scores Medium or above still survives on its own merits.
/// </summary>
internal static class ExecutionSignerRule
{
    /// <summary>Stamp the intersection of "vendor-signed" and "sits in a vendor payload root".</summary>
    public static IReadOnlyList<Fact> Apply(
        IReadOnlyList<Fact> facts, CollectionContext context, string moduleId, string subArtifact)
    {
        if (context.KeepServicingArtifactsOptIn)
        {
            Disclose(context, moduleId, subArtifact, 0, optedOut: true);
            return facts;
        }

        var stamped = 0;
        var result = new List<Fact>(facts.Count);
        foreach (var fact in facts)
        {
            if (!string.Equals(fact.Fields.GetValueOrDefault("signature_status"), "Trusted", StringComparison.Ordinal)
                || !MetadataNoiseRules.IsUnderVendorPayloadRoot(VolumeRelative(fact.Fields.GetValueOrDefault("path"))))
            {
                result.Add(fact);
                continue;
            }

            stamped++;
            var fields = new Dictionary<string, string?>(fact.Fields)
            {
                [NoiseClassifier.NoiseClassField] = NoiseClassifier.ClassSystemNoise,
                [NoiseClassifier.NoiseReasonField] =
                    "a Trusted Authenticode signature AND a path under Program Files, Program Files (x86) "
                    + "or ProgramData — the vendor's own unmodified binary, where the OS puts vendor payload "
                    + "(R3-2). Neither signal alone would have been enough.",
            };
            result.Add(fact with { Fields = fields });
        }

        Disclose(context, moduleId, subArtifact, stamped, optedOut: false);
        return result;
    }

    private static void Disclose(CollectionContext context, string moduleId, string subArtifact, int stamped, bool optedOut) =>
        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"{subArtifact}: R3-2 stamped {stamped:N0} record(s) carrying BOTH a Trusted Authenticode "
            + "signature AND a path under Program Files, Program Files (x86) or ProgramData — the vendor's "
            + "own signed binary sitting where Windows puts vendor payload. BOTH halves are required and "
            + "that is the point: the signature describes the OBJECT, which is the only kind of field a "
            + "filter may key on, while the path alone must never decide an EXECUTION artifact, because "
            + "real launchable software a suspect ran is kept visible. So an Unsigned or Untrusted binary "
            + "under Program Files is KEPT, a Trusted binary under a user's own folder is KEPT, and a "
            + "record whose signature could not be read at all is KEPT — an unreadable signature is a "
            + "reason to look, not to hide. Classify-then-drop, not a hard exclude: a stamped row an "
            + "analyzer scores Medium or above survives anyway."
            + (optedOut ? " SKIPPED this run: --keep-servicing-artifacts is set, so the count is 0 by opt-out, not because nothing matched." : string.Empty));

    /// <summary>Amcache records an absolute path with a drive letter; the shared rule works in
    /// volume-relative form, exactly as DocumentContentWindowsRules does for the content walk.</summary>
    private static string? VolumeRelative(string? path)
    {
        if (string.IsNullOrEmpty(path))
            return path;
        return path.Length >= 2 && char.IsLetter(path[0]) && path[1] == ':' ? path[2..].TrimStart('\\') : path;
    }
}
