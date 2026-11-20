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
internal sealed class DocumentContentWindowsRules
{
    private const string Sub = "Document Content";

    private readonly IReadOnlyList<string> _installRootMarkers;
    private int _vendorRootStamped;
    private int _installRootStamped;

    private DocumentContentWindowsRules(IReadOnlyList<string> installRootMarkers) =>
        _installRootMarkers = installRootMarkers;

    /// <summary>Resolve the install-root markers ONCE, before the content walk starts, so the
    /// per-fact rule below can run inside the walk. This exists because the rules have to be applied
    /// BEFORE a fact is published: ScanRunner de-duplicates published facts by REFERENCE, and a
    /// stamped fact is a new instance, so stamping after publication stored the unstamped original
    /// alongside it and only the stamped copy was ever dropped. Measured on the W11 real-host sweep:
    /// 5,454 records were stamped and 1,019 vendor-root rows shipped anyway, with 286 paths present
    /// TWICE — once stamped, once not. The rule was effectively inert. Returns null off Windows.</summary>
    public static DocumentContentWindowsRules? CreateIfWindows(CollectionContext context, string moduleId, CancellationToken ct)
    {
        if (context.HostOs != HostOs.Windows || !OperatingSystem.IsWindows())
            return null;
        using var raw = WindowsRawVolumeReader.TryOpen(moduleId, context);
        return new DocumentContentWindowsRules(InstallRootScope.Resolve(moduleId, context, raw, ct));
    }

    /// <summary>Classify one fact — the stamped fact, or the original untouched. Safe to call from
    /// the content walk's parallel loop.</summary>
    public Fact Classify(Fact fact)
    {
        if (fact.SubArtifact != Sub)
            return fact;

        var relative = VolumeRelative(fact.Fields.GetValueOrDefault("path"));
        if (MetadataNoiseRules.IsUnderVendorPayloadRoot(relative))
        {
            Interlocked.Increment(ref _vendorRootStamped);
            return Stamp(fact,
                "under Program Files, Program Files (x86) or ProgramData — Windows' own reserved " +
                "vendor-payload roots (W-VENDORROOT).");
        }

        if (InstallRootScope.IsUnder(relative, _installRootMarkers))
        {
            Interlocked.Increment(ref _installRootStamped);
            return Stamp(fact,
                "under a guarded InstallLocation Windows' own Uninstall registry keys record " +
                "(W-INSTALLROOT).");
        }

        return fact;
    }

    /// <summary>Batch form, kept for the tests that drive these rules directly.</summary>
    public static List<Fact> Apply(List<Fact> facts, CollectionContext context, string moduleId, CancellationToken ct)
    {
        var rules = CreateIfWindows(context, moduleId, ct)
                    ?? new DocumentContentWindowsRules(System.Array.Empty<string>());
        var result = facts.Select(rules.Classify).ToList();
        rules.Disclose(context, moduleId);
        return result;
    }

    public void Disclose(CollectionContext context, string moduleId)
    {
        var vendorRootStamped = _vendorRootStamped;
        var installRootStamped = _installRootStamped;
        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"{Sub}: {vendorRootStamped:N0} program-folder entries were excluded as system activity. Vendor folder rule classified {vendorRootStamped:N0} record(s) whose path's first component (after " +
            "the drive letter) is Program Files, Program Files (x86) or ProgramData. Classify-then-drop, not a " +
            "hard exclude — ProgramData is user-writable, so a Medium+ scored hit inside it still survives.");
        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"{Sub}: {installRootStamped:N0} program-install folder entries were excluded as system activity. Install folder rule classified {installRootStamped:N0} record(s) under a guarded InstallLocation " +
            "Windows' own Uninstall registry keys record. Classify-then-drop, guarded the same way as the " +
            "timeline's Install folder rule (a hostile InstallLocation cannot claim a volume/profile/user-content root).");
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
