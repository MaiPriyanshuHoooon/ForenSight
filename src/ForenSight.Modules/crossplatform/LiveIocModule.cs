using ForenSight.Core;
using ForenSight.Modules.Common;
using ForenSight.Modules.Linux;
using ForenSight.Modules.MacOS;
using ForenSight.Modules.Windows;

namespace ForenSight.Modules.Crossplatform;

/// <summary>
/// Live System Artifacts &amp; IoC Radar — Gateway Review #6 (docs/gateways/live-ioc.md), USER-
/// APPROVED 2026-07-19, Option C (Q1–Q7 locked in its §6). This is the COLLECTOR half only —
/// facts are strictly neutral (§0.1 layer table): process/socket/ARP/persistence/binary-header
/// state, never a severity verdict. The IoC-scoring analyzer (list matching, path-evasion/magic-
/// mismatch severity, the distinct <c>Critical-IoC</c> class, the <c>ioc/</c> sidecar folder) is a
/// SEPARATE follow-up round — this module does not import or reference it.
///
/// One registry-visible parent module that fans out to a per-OS sub-collector, mirroring
/// OsMetricsModule/EncryptionDetectionModule's shape. §6 Q7 LOCKED: all three OS families ship in
/// v1 — macOS is the ONLY hardware-verified path (dev host); Windows/Linux are fixture-tested real
/// code behind the same runtime OS gate, honestly labeled as such in their own file docs.
///
/// Every fact this module emits is a POINT-IN-TIME snapshot of a running machine (§0 framing) —
/// the parent stamps one snapshot timestamp + non-reproducibility disclosure per run rather than
/// per sub-artifact, since all sub-artifacts here share the same collection pass.
/// </summary>
public sealed class LiveIocModule : ICollectorModule
{
    public string Id => "crossplatform.liveioc";
    public string DisplayName => "Live System";

    public IReadOnlySet<HostOs> SupportedOs { get; } =
        new HashSet<HostOs> { HostOs.Windows, HostOs.MacOS, HostOs.Linux };

    public async Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken cancellationToken)
    {
        // Runtime OS gate (§4): return empty cleanly on an unsupported host, never throw.
        if (!SupportedOs.Contains(context.HostOs))
            return Array.Empty<Fact>();


        // §0 framing: every process/socket/ARP read below is a snapshot of a running machine, not
        // a reproducible disk read — re-collecting a second later legitimately differs. Standard
        // live-response doctrine, disclosed once per run rather than per fact.
        context.Footprint.Record(FootprintKind.Other, Id,
            $"Live System reads a running computer at one moment, so it cannot be repeated exactly. Snapshot timestamp = {DateTimeOffset.UtcNow:O}. Process/socket/ARP/persistence " +
            "state below is a point-in-time read of a running system — it is not reproducible by design " +
            "(live-response doctrine), unlike ForenSight's on-disk artifact reads.");

        // WHOSE running system, though. Live/IoC can only ever read the machine executing this
        // process; there is no live state on a mounted volume or a disk image. When --target names
        // media rather than this host, every process, socket, ARP entry and persistence item below
        // describes the EXAMINER'S WORKSTATION, and a report headed with a case number and that
        // target path invites exactly the opposite reading. Saying "a running system" is not enough
        // — it has to say which one (docs/PRIORITY-BUILD.md X2).
        if (IsTargetSeparateMedia(context.TargetPath))
        {
            context.Footprint.Record(FootprintKind.Other, Id,
                $"Live System describes this computer, not the target. --target ('{context.TargetPath}') is not the machine this process is running on. " +
                "Live state cannot be read from mounted media or an image, so every process, network " +
                "connection, ARP entry and persistence item in this module describes the examiner's " +
                "workstation, not the target. They are not evidence about the target and must not be " +
                "reported as such. Only ForenSight's on-disk artifact modules actually read the target.");
        }

        var facts = await CollectSnapshotAsync(context, cancellationToken);

        // "What launched this?" is a chain, not a ppid. Resolved once here, so all three OS
        // collectors get the same lineage column from one implementation.
        facts = Common.ProcessLineage.Apply(facts);

        // Socket rows arrive as protocol + endpoints + PID. The owning command, its parent, and any
        // attribution for the remote address are joins over what this same run already collected
        // (plus an optional offline GeoIP table) — done once here rather than three times per OS.
        return await LiveNetworkEnrichment.ApplyAsync(Id, facts, context, cancellationToken);
    }

    /// <summary>
    /// Whether --target names media other than the running host. Deliberately a conservative path
    /// test rather than a device-id comparison: <c>DriveInfo.GetDrives()</c> is verified unreliable
    /// on macOS (CLAUDE.md — it omits /System/Volumes/Data and reports unmounted volumes), and this
    /// only drives a disclosure, never what gets collected. A false negative just means the reader
    /// keeps the older, vaguer wording; it never suppresses a fact.
    /// </summary>
    internal static bool IsTargetSeparateMedia(string? targetPath)
    {
        if (string.IsNullOrWhiteSpace(targetPath))
            return false;

        string full;
        try
        {
            full = Path.GetFullPath(targetPath);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return false;
        }

        if (OperatingSystem.IsWindows())
        {
            // A different drive letter than the one Windows itself is installed on.
            var targetRoot = Path.GetPathRoot(full);
            var systemRoot = Path.GetPathRoot(Environment.GetFolderPath(Environment.SpecialFolder.System));
            return !string.IsNullOrEmpty(targetRoot) && !string.IsNullOrEmpty(systemRoot)
                   && !string.Equals(targetRoot, systemRoot, StringComparison.OrdinalIgnoreCase);
        }

        // Unix: the conventional mount points for removable/attached media. Everything else is
        // treated as the live host, so an ordinary "-t /" or "-t /home/x" run reads unchanged.
        string[] mediaRoots = ["/Volumes/", "/media/", "/mnt/", "/run/media/"];
        return mediaRoots.Any(r => full.StartsWith(r, StringComparison.Ordinal));
    }

    private async Task<IReadOnlyList<Fact>> CollectSnapshotAsync(
        CollectionContext context, CancellationToken cancellationToken)
    {

        // The Windows branch is deliberately NOT part of the switch below: WindowsLiveIocCollector
        // is [SupportedOSPlatform("windows")]-attributed (see its file doc for why), and
        // `OperatingSystem.IsWindows()` combined with the HostOs check IS the platform-compat
        // analyzer's recognized guard form for a direct (non-lambda-wrapped) call — the switch
        // arm form is not.
        if (context.HostOs == HostOs.Windows && OperatingSystem.IsWindows())
            return await WindowsLiveIocCollector.CollectAsync(Id, context, cancellationToken);

        return context.HostOs switch
        {
            HostOs.MacOS => await MacOsLiveIocCollector.CollectAsync(Id, context, cancellationToken),
            HostOs.Linux => await ReadOnlyOpen.WithFallbackDisclosure(context.Footprint, Id, () => LinuxLiveIocCollector.CollectAsync(Id, context, cancellationToken)),
            _ => Array.Empty<Fact>(),
        };
    }
}
