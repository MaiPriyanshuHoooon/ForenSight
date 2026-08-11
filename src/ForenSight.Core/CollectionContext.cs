namespace ForenSight.Core;

/// <summary>
/// Run-scoped inputs and sinks handed to a collector. One-directional: the collector
/// READS <see cref="TargetPath"/> and pushes results/telemetry into these sinks. Nothing
/// here flows back toward the target (Planning.md §2.4).
/// </summary>
public sealed class CollectionContext
{
    /// <summary>The target volume/path to read (read-only). Resolve OS locations via
    /// <c>Environment.GetFolderPath</c>, never hardcoded absolute paths (§3).</summary>
    public required string TargetPath { get; init; }

    /// <summary>The report output directory — the ONLY location a collector may write to.</summary>
    public required string OutputDirectory { get; init; }

    /// <summary>Live Triage (default) vs Lab Mode (§2.4). Live does fast metadata/hash only;
    /// Lab unlocks heavy analysis meant to run later at HQ.</summary>
    public bool LabMode { get; init; }

    /// <summary>Real-telemetry sink. Collectors push actual item/hit counts and phase changes.</summary>
    public required ProgressBroadcaster Progress { get; init; }

    /// <summary>Side-effect disclosure sink. Collectors record every spawned PID, elevation
    /// used, raw-volume handle, and CLI child so the report can embed it (§4).</summary>
    public required FootprintLog Footprint { get; init; }

    /// <summary>The detected host OS, for convenience inside a collector. Defaults to the
    /// live-detected host; init-settable so tests can pin a specific OS without a real host.</summary>
    public HostOs HostOs { get; init; } = HostOsDetector.Current;

    /// <summary>Base directory of the tool's own sidecar data (keywords/, hashsets/, yara/ …) —
    /// the USB-sidecar model, same default and meaning as <see cref="AnalysisContext.SidecarBaseDirectory"/>.
    /// A collector consults this ONLY for read-only tool-media lookups (e.g. the MAG24 size
    /// prefilter derived from loaded known-bad hashsets); it is never a target path.</summary>
    public string SidecarBaseDirectory { get; init; } = AppContext.BaseDirectory;

    /// <summary>Opt-in for the Encryption/FDE §9.2 file-triage stage (docs/gateways/encryption-fde.md
    /// §4 Option C): when true, the File Category walk additionally reads the EFS/attribute bit,
    /// archive encryption bit, and Shannon-entropy of its unclassified large residue. OFF by
    /// default so File Category's behaviour (and its no-atime posture) is byte-identical unless the
    /// operator explicitly enables it (CLI <c>--encryption-file-triage</c>).</summary>
    public bool EncryptionFileTriageEnabled { get; init; }

    /// <summary>Opt-in for the Encryption/FDE §9.3 BitLocker recovery-key read (Windows-only,
    /// docs/gateways/encryption-fde.md §5 #7 / §6 Q2): reads a REAL secret the OS already holds
    /// (never cracks). OFF by default → protector presence/type only. Elevation is a runtime
    /// requirement disclosed in the report, not enforced here (CLI <c>--bitlocker-recovery-key</c>).</summary>
    public bool BitLockerRecoveryKeyOptIn { get; init; }

    /// <summary>Opt-in flag for the Live/IoC §0.2 active subnet discovery (docs/gateways/live-ioc.md
    /// §6 Q2, LOCKED). OFF by default — passive ARP-cache read is always what runs otherwise. When
    /// set AND the target is the live host (never in <see cref="LabMode"/>) AND at least one eligible
    /// /24-or-narrower IPv4 interface is Up, <c>ActiveNetworkSweep</c> sends one UDP datagram per
    /// candidate host to a closed discard port (no raw ARP crafting, no reply read, no reverse-DNS),
    /// waits ~1.5s for the cache to settle, then re-reads the SAME passive path and diffs — every
    /// "Connected Devices (ARP)" fact carries a <c>discovery_method</c> of <c>passive_arp_cache</c> or
    /// <c>active_sweep</c>. Every run/skip is footprint-disclosed, including the CIDR(s) swept and
    /// datagram count when it runs (CLI <c>--active-network-sweep</c>).</summary>
    public bool ActiveNetworkSweepOptIn { get; init; }

    /// <summary>Opt-in for the Live/IoC §0.2 desktop screenshot (docs/gateways/live-ioc.md §6 Q5).
    /// OFF by default. macOS is the only v1-implemented capture path (`screencapture`, output-folder
    /// only); Windows/Linux accept the flag but disclose it as inert in v1 (CLI <c>--screenshot</c>).</summary>
    public bool ScreenshotOptIn { get; init; }

    /// <summary>Opt-in for the §8 RAM Acquisition module (docs/gateways/ram-acquisition.md §6 Q6).
    /// OFF by default — RAM capture NEVER runs in the default fast pass: it is slow (multi-GB), loads
    /// a kernel driver/module on Windows/Linux, and needs a capacity-checked external destination.
    /// When false the module returns empty; when true it captures a physical image (Windows/Linux,
    /// via a vendored acquirer) or collects logical volatile state (macOS — no physical image on
    /// Apple Silicon). This is the ONLY module that cannot be zero-footprint on the target, so §4
    /// honest footprint disclosure governs it (CLI <c>--capture-ram</c>).</summary>
    public bool CaptureRamOptIn { get; init; }

    /// <summary>Opt-in for the §9 Document + OCR Content Extraction module (docs/gateways/
    /// doc-ocr-content-extraction.md §6, LOCKED). OFF by default — even in Lab Mode, this module is
    /// a no-op unless explicitly enabled: it opens every supported document/image body under
    /// <see cref="TargetPath"/> and, for OCR, shells out to a sidecar CLI (CLI <c>--content-extraction</c>).</summary>
    public bool ContentExtractionEnabled { get; init; }

    /// <summary>Opt-in for the §12 Unallocated-Space Carving module (docs/gateways/unallocated-carving.md
    /// Option D). OFF by default and Lab-Mode-ONLY: signature carving is slow, false-positive-heavy, and
    /// filename-free, so it never runs in the default fast pass — only under BOTH <see cref="LabMode"/> and
    /// this flag (CLI <c>--carve-unallocated</c>). Writes carved bodies only to <c>--output/carved/</c>.</summary>
    public bool CarveUnallocatedOptIn { get; init; }

    /// <summary>Opt-in: carve ONLY the filesystem's free extents instead of the whole surface (Gateway #12
    /// "allocation-map-guided free-space-only scanning"). OFF by default and deliberately so — it is much
    /// faster but it scans LESS, skipping file slack, volume slack and partially-overwritten allocated
    /// regions, so making it the default would silently shrink the recovery surface. When the volume's
    /// allocation map cannot be read the carver FALLS BACK to the full surface and discloses why; it never
    /// degrades to a partial scan. CLI <c>--carve-free-space-only</c>, needs <c>--carve-unallocated</c> too.</summary>
    public bool CarveFreeSpaceOnly { get; init; }

    /// <summary>Opt-in for the Gateway #11 amendment's APFS FileVault snapshot mount-and-diff
    /// (docs/gateways/deleted-file-recovery-filevault-amendment.md §10). OFF by default, NOT folded
    /// into <see cref="LabMode"/> — mirrors <see cref="CaptureRamOptIn"/> (CLI <c>--recover-filevault-snapshots</c>).</summary>
    public bool RecoverFileVaultSnapshotsOptIn { get; init; }

    /// <summary>Per-RUN "already footprint-disclosed this run" set for the §9 OCR sidecar tier's
    /// Gateway #7 M1 binary-hash disclosure (<c>OcrSidecarRunner</c>). Deliberately scoped to ONE
    /// <see cref="CollectionContext"/> (one scan), not a process-static field — a GUI/test harness
    /// that runs multiple scans in the same process must still disclose the sidecar binary's SHA-256
    /// on EVERY scan, not just the first one in the process's lifetime. Lazily populated; nothing
    /// outside the content-extraction OCR path touches it.</summary>
    public System.Collections.Concurrent.ConcurrentDictionary<string, bool> DisclosedSidecarBinaries { get; } = new();
}
