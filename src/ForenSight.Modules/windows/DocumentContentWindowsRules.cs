using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.Windows;

/// <summary>
/// Windows-only classify-then-drop rules for <c>crossplatform.contentextraction</c>'s "Document
/// Content" facts (docs/ANALYSIS-WINDOWS-NOISE-R2.md §2.3 rows 3-4): the content walk builds its
/// candidate list from an absolute OS path (unlike the timeline/journal collectors, which already
/// work in volume-relative form), so both W-VENDORROOT and W-INSTALLROOT are re-applied here rather
/// than assumed to already cover this walk. CLASSIFY-then-drop, not hard-exclude, for both — a
/// document under Program Files or an installed app's own folder is still suspect-writable, so a
/// Medium+ scored hit inside it (a real PII/keyword match) survives CLAUDE.md §2a's net.
/// </summary>
internal static class DocumentContentWindowsRules
{
    private const string Sub = "Document Content";

    public static List<Fact> Apply(List<Fact> facts, CollectionContext context, string moduleId, CancellationToken ct)
    {
        using var raw = WindowsRawVolumeReader.TryOpen(moduleId, context);
        var installRootMarkers = InstallRootScope.Resolve(moduleId, context, raw, ct);

        var vendorRootStamped = 0;
        var installRootStamped = 0;
        var result = new List<Fact>(facts.Count);
        foreach (var fact in facts)
        {
            if (fact.SubArtifact != Sub)
            {
                result.Add(fact);
                continue;
            }

            var relative = VolumeRelative(fact.Fields.GetValueOrDefault("path"));
            if (MetadataNoiseRules.IsUnderVendorPayloadRoot(relative))
            {
                vendorRootStamped++;
                result.Add(Stamp(fact,
                    "under Program Files, Program Files (x86) or ProgramData — Windows' own reserved " +
                    "vendor-payload roots (W-VENDORROOT)."));
                continue;
            }

            if (InstallRootScope.IsUnder(relative, installRootMarkers))
            {
                installRootStamped++;
                result.Add(Stamp(fact,
                    "under a guarded InstallLocation Windows' own Uninstall registry keys record " +
                    "(W-INSTALLROOT)."));
                continue;
            }

            result.Add(fact);
        }

        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"{Sub}: W-VENDORROOT stamped {vendorRootStamped:N0} record(s) whose path's first component (after " +
            "the drive letter) is Program Files, Program Files (x86) or ProgramData. Classify-then-drop, not a " +
            "hard exclude — ProgramData is user-writable, so a Medium+ scored hit inside it still survives.");
        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"{Sub}: W-INSTALLROOT stamped {installRootStamped:N0} record(s) under a guarded InstallLocation " +
            "Windows' own Uninstall registry keys record. Classify-then-drop, guarded the same way as the " +
            "timeline's W-INSTALLROOT (a hostile InstallLocation cannot claim a volume/profile/user-content root).");

        return result;
    }

    /// <summary>Strips a leading drive letter (<c>C:\Program Files\...</c> -&gt; <c>Program Files\...</c>)
    /// so the same volume-relative checks the timeline/journal use apply here unchanged.</summary>
    private static string? VolumeRelative(string? path)
    {
        if (string.IsNullOrEmpty(path))
            return path;
        return path.Length >= 2 && char.IsLetter(path[0]) && path[1] == ':' ? path[2..].TrimStart('\\') : path;
    }

    private static Fact Stamp(Fact fact, string reason)
    {
        var fields = new Dictionary<string, string?>(fact.Fields)
        {
            [NoiseClassifier.NoiseClassField] = NoiseClassifier.ClassSystemNoise,
            [NoiseClassifier.NoiseReasonField] = reason,
        };
        return fact with { Fields = fields };
    }
}
