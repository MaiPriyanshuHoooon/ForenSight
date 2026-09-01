using System.Text.RegularExpressions;

namespace ForenSight.Modules.Common;

/// <summary>
/// Recognises Windows **component-store / servicing** artifacts by their file name, so the three
/// whole-volume NTFS walks ($MFT timeline, $MFT deleted-record walk, $UsnJrnl) can leave them out of
/// the fact set.
///
/// WHY THIS IS NOT THE PATH DENYLIST GATEWAY #19 REJECTED. Gateway #19 §1 rejected suppressing by
/// *location* ("a rule suppresses it because of WHERE it sits, which does not survive
/// cross-examination") and endorsed the tier-one alternative: FTK/EnCase/X-Ways reduce volume with
/// KFF/NSRL known-good filtering, because that "suppresses a file because it is PROVABLY an
/// unmodified OS/vendor file". This filter is the same class of signal, available without a hash set:
/// a name like <c>Microsoft-NXT-Infrastructure-Desktop-merged-Package~31bf3856ad364e35~arm64~~10.0.26100.1742.cat</c>
/// carries Microsoft's own public key token, and <c>.cat</c>/<c>.manifest</c>/<c>.mum</c> are emitted
/// only by Windows servicing. It is a statement about WHAT the file is, not where it lives — which is
/// exactly the distinction §1 drew. It is also why these walks carry no path field to match on
/// anyway: they record $MFT entries, not resolved paths.
///
/// WHY IT MATTERS, measured on the 2026-09-01 Windows sweep (683,569 facts):
///   - NTFS $MFT (Deleted): 199,945 of 200,000 records (99.97%) were .cat/.manifest/.mum. The module
///     exists to recover deleted USER content, and its 200,000 cap was consumed by servicing churn
///     before the walk ever reached a user document. That is a correctness failure, not a volume one.
///   - File Activity Timeline: 62.4% of 310,672. NTFS $UsnJrnl: 54.2% of 165,837.
///
/// NOTHING IS SILENTLY HIDDEN. Every collector using this discloses the exact suppressed count and
/// the reason in the footprint log, and <c>--keep-servicing-artifacts</c> turns the filter off so a
/// run can always produce the unfiltered set.
/// </summary>
public static class ServicingArtifactFilter
{
    /// <summary>Extensions emitted only by Windows servicing / side-by-side / MUI resource machinery.
    /// <c>.cat</c> security catalogues, <c>.manifest</c>/<c>.mum</c> component and update manifests,
    /// <c>.mui</c> localised resource stubs, <c>.cdf-ms</c> compiled definition files.</summary>
    private static readonly HashSet<string> ServicingExtensions =
        new(StringComparer.OrdinalIgnoreCase) { ".cat", ".manifest", ".mum", ".mui", ".cdf-ms" };

    /// <summary>The component-store name shape: <c>...~&lt;16-hex public key token&gt;~&lt;arch&gt;~~&lt;version&gt;</c>.
    /// The token is the publisher's strong-name key (Microsoft's is 31bf3856ad364e35), so this matches
    /// a vendor-signed component identity rather than a directory.</summary>
    private static readonly Regex ComponentIdentity = new(
        @"~[0-9a-f]{16}~[a-z0-9]+~", RegexOptions.IgnoreCase | RegexOptions.Compiled | RegexOptions.CultureInvariant);

    /// <summary>Side-by-side store folder identities, e.g. <c>amd64_microsoft-windows-...</c>.</summary>
    private static readonly Regex SxsIdentity = new(
        @"^(amd64|arm64|wow64|x86|msil)_[a-z0-9\.\-]+_[0-9a-f]{16}_", RegexOptions.IgnoreCase | RegexOptions.Compiled | RegexOptions.CultureInvariant);

    /// <summary>Scratch directories THIS tool creates while extracting document/attachment bodies.
    /// They showed up in the deleted-record walk of the measured sweep as recovered "evidence" —
    /// self-contamination, and excluded regardless of whether the servicing filter is on.</summary>
    private const string OwnScratchPrefix = "forensight-content-scratch-";

    /// <summary>True when this tool created the artifact itself. Never reportable as evidence.</summary>
    public static bool IsOwnArtifact(string? fileName) =>
        fileName is not null && fileName.StartsWith(OwnScratchPrefix, StringComparison.OrdinalIgnoreCase);

    /// <summary>True when the name identifies a Windows servicing/component-store artifact.</summary>
    public static bool IsServicingArtifact(string? fileName)
    {
        if (string.IsNullOrEmpty(fileName))
            return false;

        var dot = fileName.LastIndexOf('.');
        if (dot >= 0 && ServicingExtensions.Contains(fileName[dot..]))
            return true;

        return ComponentIdentity.IsMatch(fileName) || SxsIdentity.IsMatch(fileName);
    }

    /// <summary>Counts what a walk suppressed, so the footprint can state it exactly.</summary>
    public sealed class Tally
    {
        public int Servicing { get; private set; }
        public int OwnArtifacts { get; private set; }
        public int Suppressed => Servicing + OwnArtifacts;

        /// <summary>True when this record should NOT become a fact. <paramref name="filterServicing"/>
        /// false keeps servicing artifacts (the <c>--keep-servicing-artifacts</c> opt-out); this tool's
        /// own scratch is dropped either way.</summary>
        public bool ShouldSuppress(string? fileName, bool filterServicing)
        {
            if (IsOwnArtifact(fileName))
            {
                OwnArtifacts++;
                return true;
            }
            if (filterServicing && IsServicingArtifact(fileName))
            {
                Servicing++;
                return true;
            }
            return false;
        }

        /// <summary>The footprint sentence for this walk, or null when nothing was suppressed —
        /// so the ABSENCE of a disclosure is itself meaningful (Gateway #19 Q6).</summary>
        public string? Describe(string subArtifact, int kept)
        {
            if (Suppressed == 0)
                return null;

            var parts = new List<string>();
            if (Servicing > 0)
                parts.Add($"{Servicing:N0} Windows component-store/servicing artifact(s) " +
                          "(.cat/.manifest/.mum/.mui/.cdf-ms, or a vendor component identity such as " +
                          "'~31bf3856ad364e35~arm64~~10.0.26100.1742' in the name)");
            if (OwnArtifacts > 0)
                parts.Add($"{OwnArtifacts:N0} scratch item(s) created by ForenSight itself during this run");

            return $"{subArtifact}: {kept:N0} record(s) reported; {Suppressed:N0} suppressed — " +
                   string.Join(" and ", parts) + ". Suppression is by WHAT the file provably is (a " +
                   "vendor-signed servicing artifact), never by where it sits — the tier-one known-good " +
                   "posture (FTK/EnCase KFF), not a path denylist. Re-run with --keep-servicing-artifacts " +
                   "to report them.";
        }
    }
}
