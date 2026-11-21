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
    /// The arch segment may be DOTTED for a cross-architecture package —
    /// <c>Microsoft-Windows-MediaPlayer-Package~31bf3856ad364e35~arm64.x86~~</c> — so the character
    /// class has to admit '.'; without it those names leaked into the deleted-record walk as
    /// recovered "evidence" on the 2026-09-05 host.
    private static readonly Regex ComponentIdentity = new(
        @"~[0-9a-f]{16}~[a-z0-9.]+~", RegexOptions.IgnoreCase | RegexOptions.Compiled | RegexOptions.CultureInvariant);

    /// <summary>Side-by-side store folder identities, e.g. <c>amd64_microsoft-windows-...</c>.</summary>
    /// The architecture prefix may be DOTTED for a cross-architecture component —
    /// <c>arm64.x86_microsoft-windows-onecore-ras-base-vpn_31bf3856ad364e35_10.0.26100.9168_none_5dd9…</c>
    /// — which the single-arch anchor missed entirely: measured on the 2026-09-05 host those names were
    /// a large share of what survived this filter and reached the deleted-record walk as "evidence".
    private static readonly Regex SxsIdentity = new(
        @"^(amd64|arm64|wow64|x86|msil)(\.(amd64|arm64|wow64|x86|msil))?_[a-z0-9._\-]+_[0-9a-f]{16}_", RegexOptions.IgnoreCase | RegexOptions.Compiled | RegexOptions.CultureInvariant);

    /// <summary>Step 18 of docs/PLAN-SYSTEM-NOISE-FILTERING.md §7.7. The tool's own CLI binary, once
    /// extracted/executed on a target, leaves USN journal churn on itself: 17 <c>$UsnJrnl</c> rows on
    /// the measured host, always paired 1:1 with <c>createdump.exe</c> (the generic .NET crash-dump
    /// helper). Only this exact name is excluded — <c>createdump.exe</c> stays fully in scope, since it
    /// is generic evidence that could point at ANY managed process, including a malicious one, on a
    /// real target. This is portable, not a VM-specific patch: any real deployment leaves the same
    /// self-contamination on its own extracted/executed binary, so a customer's real case hits the
    /// identical shape this VM did.</summary>
    /// The published binary was renamed triage.exe -> forensight.exe (2026-09-13): the exe name is what
    /// lands in Prefetch, EDR alerts and the Authenticode subject on a target, and "triage" identified
    /// no product and could collide with another vendor's tool. BOTH names are excluded — a case worked
    /// with an older build has triage.exe in its journal, and that self-contamination must still be
    /// recognised as ours rather than reported as evidence.
    private static readonly string[] OwnBinaryNames = { "forensight.exe", "triage.exe" };

    /// <summary>True when this tool created the artifact itself. Never reportable as evidence.</summary>
    /// <summary>True when this tool created the artifact itself: its own binary, or a scratch dir THIS run created
    /// (<paramref name="runScratchNames"/> = CollectionContext.ScratchNamesCreated — unguessable GUID names, never a pattern).</summary>
    public static bool IsOwnArtifact(string? fileName, IReadOnlyDictionary<string, byte>? runScratchNames = null) =>
        fileName is not null
        && (runScratchNames?.ContainsKey(fileName) == true
            || OwnBinaryNames.Contains(fileName, StringComparer.OrdinalIgnoreCase));

    /// <summary>True when <paramref name="path"/> has a <c>.forensight-scratch</c> component directly followed by a
    /// scratch dir THIS run created — files inside carry arbitrary names (a copied <c>History</c>), so only the
    /// resolved parent chain can attribute them. A look-alike folder from anywhere else is never matched.</summary>
    public static bool IsInOwnScratch(string? path, IReadOnlyDictionary<string, byte>? runScratchNames)
    {
        if (string.IsNullOrEmpty(path) || runScratchNames is not { Count: > 0 })
            return false;
        var parts = path.Split('/', '\\');
        for (var i = 0; i + 1 < parts.Length; i++)
            if (string.Equals(parts[i], ForenSight.Core.CollectionContext.ScratchFolderName, StringComparison.OrdinalIgnoreCase)
                && runScratchNames.ContainsKey(parts[i + 1]))
                return true;
        return false;
    }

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
    public sealed class Tally(IReadOnlyDictionary<string, byte>? runScratchNames = null)
    {
        public int Servicing { get; private set; }
        public int OwnArtifacts { get; private set; }
        public int Framework { get; private set; }
        public int MachineNamed { get; private set; }
        public int AppAsset { get; private set; }
        public int ScratchDirectories { get; private set; }
        public int Suppressed => Servicing + OwnArtifacts + Framework + MachineNamed + AppAsset + ScratchDirectories;

        /// <summary>True when this record should NOT become a fact, decided on the NAME alone — so it
        /// can be asked before a parent chain has been resolved, and applies to an unlocated record
        /// exactly as to a located one. <paramref name="filterServicing"/> false keeps both the
        /// servicing artifacts and the framework payload (the <c>--keep-servicing-artifacts</c>
        /// opt-out); this tool's own scratch is dropped either way.</summary>
        public bool ShouldSuppress(string? fileName, bool filterServicing)
        {
            if (IsOwnArtifact(fileName, runScratchNames))
            {
                OwnArtifacts++;
                return true;
            }
            if (!filterServicing)
                return false;
            if (IsServicingArtifact(fileName))
            {
                Servicing++;
                return true;
            }
            if (MetadataNoiseRules.IsFrameworkArtifact(fileName))
            {
                Framework++;
                return true;
            }
            if (MetadataNoiseRules.IsMachineGeneratedName(fileName))
            {
                MachineNamed++;
                return true;
            }
            return false;
        }

        /// <summary>A deleted DIRECTORY record that holds nothing and is named nothing — see
        /// <see cref="MetadataNoiseRules.IsEmptyScratchDirectory"/>. Only the deleted-record walk asks
        /// this: it is the only one of the three that carries a record's directory flag and size.</summary>
        public bool ShouldSuppressScratchDirectory(string? fileName, bool isDirectory, long? sizeBytes, bool filterServicing)
        {
            if (!filterServicing || !MetadataNoiseRules.IsEmptyScratchDirectory(fileName, isDirectory, sizeBytes))
                return false;
            ScratchDirectories++;
            return true;
        }

        /// <summary>The second, PATH-DEPENDENT half of the check, asked once a record's parent chain
        /// has been resolved: an asset extension is application payload under a vendor/app root and
        /// evidence under a user folder, so it cannot be decided from the name. An unresolved path
        /// keeps the record. See <see cref="MetadataNoiseRules.IsApplicationAsset"/>.</summary>
        public bool ShouldSuppressAsset(string? fileName, string? path, bool filterServicing)
        {
            // Our own scratch contents are suppressed whatever the opt-out, like IsOwnArtifact.
            if (IsInOwnScratch(path, runScratchNames))
            {
                OwnArtifacts++;
                return true;
            }
            if (!filterServicing || !MetadataNoiseRules.IsApplicationAsset(fileName, path))
                return false;
            AppAsset++;
            return true;
        }

        /// <summary>The footprint sentence for this walk, or null when nothing was suppressed —
        /// so the ABSENCE of a disclosure is itself meaningful (Gateway #19 Q6).</summary>
        public string? Describe(string subArtifact, int kept)
        {
            if (Suppressed == 0)
                return null;

            var parts = new List<string>();
            if (Servicing > 0)
                parts.Add($"{Servicing:N0} Windows component-store/servicing artifact{(Servicing == 1 ? "" : "s")} " +
                          "(.cat/.manifest/.mum/.mui/.cdf-ms, or a vendor component identity such as " +
                          "'~31bf3856ad364e35~arm64~~10.0.26100.1742' in the name)");
            if (Framework > 0)
                parts.Add($"{Framework:N0} framework/build artifact{(Framework == 1 ? "" : "s")} (.dll/.winmd/.pdb/.pckgdep/.metadata/" +
                          ".pri/.pak/.regtrans-ms/.log1/.log2, or a machine-generated temp name such as " +
                          "'APPX1A2B.tmp' or '~0123456789abcdef.tmp')");
            if (MachineNamed > 0)
                parts.Add($"{MachineNamed:N0} machine-named artifact{(MachineNamed == 1 ? "" : "s")} (an MSIX/MRT resource qualifier such as " +
                          "'Square150x150Logo.scale-200.png' or 'AppList.targetsize-96_altform-unplated.png', a " +
                          "bare BCP-47 language-tag resource folder such as 'zh-TW', a hex cache-shard identity " +
                          "such as '51574BC0', a numbered bundler chunk such as '24.js', or a Windows Update " +
                          "component-database cabinet such as 'DesktopTargetCompDB_sk-SK.xml.cab')");
            if (ScratchDirectories > 0)
                parts.Add($"{ScratchDirectories:N0} empty machine-made directory record{(ScratchDirectories == 1 ? "" : "s")} — a directory of zero " +
                          "bytes whose whole name is one or two characters ('f', 'r', 'n'). A directory has no " +
                          "$DATA stream, so nothing can be recovered from one; the only evidence a deleted " +
                          "directory carries is its name, and a folder a person named is longer than two " +
                          "characters and is always kept");
            if (AppAsset > 0)
                parts.Add($"{AppAsset:N0} installed-application asset file{(AppAsset == 1 ? "" : "s")} (.js/.css/.svg/.xml/.json/.png/" +
                          ".data/.sig/.sccd/.table/.pb/.ttf/.wav resolving under Program Files, ProgramData, " +
                          "a walked \\Windows subtree, or a profile's AppData — never under a user's own folders)");
            if (OwnArtifacts > 0)
                parts.Add($"{OwnArtifacts:N0} scratch item{(OwnArtifacts == 1 ? "" : "s")} created by ForenSight itself during this run " +
                          "(the forensight-*-scratch-<guid> working directories this run created under its .forensight-scratch " +
                          "root and their contents, matched by this run's own GUID names, or ForenSight's own forensight.exe binary " +
                          "— generic .NET crash-dump helpers such as createdump.exe are not suppressed here, " +
                          "since they could point at any managed process on a real target)");

            return $"{subArtifact}: {kept:N0} record{(kept == 1 ? "" : "s")} reported; {Suppressed:N0} suppressed — " +
                   string.Join("; ", parts) + ". Suppression is by what the file provably is — a " +
                   "vendor-signed servicing artifact, a compiled library or build output, a name the machine " +
                   "generated by its own convention, an empty machine-made directory, or an installed " +
                   "application's own asset — never by where it sits alone, and never by whether the record's " +
                   "path resolved: an unlocated record is always kept. The application's presence is reported " +
                   "in full by Installed Applications, the module whose job that is; this walk reports " +
                   "documents and user artifacts, not the framework files an app shipped with. Files hidden " +
                   "here are still hashed and scanned for malware in full — that pipeline keeps a separate " +
                   "exclusion list. Re-run with --keep-servicing-artifacts to report them.";
        }
    }
}
