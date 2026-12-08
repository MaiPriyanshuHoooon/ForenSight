namespace ForenSight.Core;

/// <summary>
/// Run-scoped inputs and sinks handed to a collector. One-directional: the collector
/// READS <see cref="TargetPath"/> and pushes results/telemetry into these sinks. Nothing
/// here flows back toward the target (Planning.md §2.4).
/// </summary>
public sealed record CollectionContext
{
    /// <summary>The target volume/path to read (read-only). Resolve OS locations via
    /// <c>Environment.GetFolderPath</c>, never hardcoded absolute paths (§3).</summary>
    public required string TargetPath { get; init; }

    /// <summary>The phone this run reads (Gateways #26/#27), or null for a computer scan. When set,
    /// <see cref="TargetPath"/> is its CLI spelling (<c>android:&lt;serial&gt;</c>) and only modules whose
    /// <see cref="ICollectorModule.TargetKind"/> matches run.</summary>
    public DeviceTarget? Device { get; init; }

    /// <summary>The iPhone owner's existing backup password, when the phone already has one (Gateway #27 §8).
    /// Held in memory only; never logged, never written to the footprint or the report. Null = none known,
    /// in which case a phone that already encrypts its backups is not backed up and that is disclosed.</summary>
    public RedactedSecret? IosBackupPassword { get; init; }

    /// <summary>The phone data categories the operator chose (<see cref="PhoneDataCategories"/> ids). Null = every category.</summary>
    public IReadOnlySet<string>? PhoneCategories { get; init; }

    /// <summary>What this run reads — <see cref="TargetKind.Computer"/> unless <see cref="Device"/> is set.</summary>
    public TargetKind TargetKind => Device?.Kind ?? TargetKind.Computer;

    /// <summary>The report output directory — the ONLY location a collector may write to.</summary>
    public required string OutputDirectory { get; init; }

    /// <summary>Name of the per-run scratch root inside <see cref="OutputDirectory"/>; ScanRunner deletes it at run end.</summary>
    public const string ScratchFolderName = ".forensight-scratch";

    /// <summary>This run's scratch root — on the operator's output media, never the target's temp folder.</summary>
    public string ScratchDirectory => ScratchRootFor(OutputDirectory);

    /// <summary>The scratch root ScanRunner creates and purges for an output directory.</summary>
    public static string ScratchRootFor(string outputDirectory) => Path.Combine(outputDirectory, ScratchFolderName);

    /// <summary>Every scratch dir name <see cref="NewScratchPath"/> handed out THIS run — shared by each per-module
    /// <c>with</c> copy, so self-suppression matches this run's unguessable names, never a volume-wide pattern.</summary>
    public System.Collections.Concurrent.ConcurrentDictionary<string, byte> ScratchNamesCreated { get; init; } =
        new(StringComparer.OrdinalIgnoreCase);

    /// <summary>A fresh, not-yet-created path under <see cref="ScratchDirectory"/> named <paramref name="prefix"/>-&lt;guid&gt;.</summary>
    public string NewScratchPath(string prefix)
    {
        var name = prefix + "-" + Guid.NewGuid().ToString("N");
        ScratchNamesCreated.TryAdd(name, 0); // registered before creation, so a concurrent walk can't see it unregistered
        return Path.Combine(ScratchDirectory, name);
    }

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

    /// <summary>Every collector module id selected for THIS run, so a collector can delegate an
    /// artifact to a sibling module that reports it better rather than reporting it twice.
    ///
    /// The rule this exists for: one artifact, one module. Measured on the real Windows 11 host,
    /// <c>windows.artifacts :: Scheduled Tasks</c> and <c>crossplatform.liveioc :: Persistence</c>
    /// reported the SAME 236 scheduled tasks — a 100% overlap, with the Persistence copy carrying 4
    /// columns against the other's 10. The Linux pass hit the same shape between journald and
    /// auth.log, but both lived in one module and could see each other; these are separate modules,
    /// so the run's composition has to be visible for the poorer copy to stand down.
    ///
    /// Empty when a caller did not supply it, which means NO delegation happens and both collectors
    /// report — duplicated evidence, never missing evidence, if this is ever wired up wrong.</summary>
    public IReadOnlySet<string> ModuleIdsInRun { get; init; } = new HashSet<string>(StringComparer.Ordinal);

    /// <summary>
    /// Publish facts to the run's store the moment they exist, instead of when the collector returns.
    ///
    /// A collector's return value reaches the store in one lump at the end of CollectAsync, so a
    /// module that runs for half an hour contributes nothing to the live fact count for half an hour
    /// and then adds tens of thousands at once. On the live scan screen that is indistinguishable
    /// from a hung scan, which is the thing an operator standing over a seized machine most needs to
    /// be able to rule out.
    ///
    /// Publishing is OPTIONAL and additive: a collector may publish, return, or both. ScanRunner
    /// de-duplicates by reference identity, so a fact that was published and is then also returned in
    /// the collector's list is stored exactly once. Publishing a REWRITTEN copy of an
    /// already-published fact would store both — rewrite before you publish, not after.
    ///
    /// Never null in a real run; the no-op default keeps every direct-construction test working
    /// unchanged.</summary>
    public Action<IReadOnlyList<Fact>> PublishFacts { get; init; } = static _ => { };

    /// <summary>Base directory of the tool's own sidecar data (keywords/, hashsets/, yara/ …) —
    /// the USB-sidecar model, same default and meaning as <see cref="AnalysisContext.SidecarBaseDirectory"/>.
    /// A collector consults this ONLY for read-only tool-media lookups (e.g. the MAG24 size
    /// prefilter derived from loaded known-bad hashsets); it is never a target path.</summary>
    public string SidecarBaseDirectory { get; init; } = AppContext.BaseDirectory;

    /// <summary>Opt-in for the Encryption/FDE §9.2 file-triage stage (docs/decisions/encryption-fde.md
    /// §4 Option C): when true, the File Category walk additionally reads the EFS/attribute bit,
    /// archive encryption bit, and Shannon-entropy of its unclassified large residue. OFF by
    /// default so File Category's behaviour (and its no-atime posture) is byte-identical unless the
    /// operator explicitly enables it (CLI <c>--encryption-file-triage</c>).</summary>
    public bool EncryptionFileTriageEnabled { get; init; }

    /// <summary>Opt-in for the Encryption/FDE §9.3 BitLocker recovery-key read (Windows-only,
    /// docs/decisions/encryption-fde.md §5 #7 / §6 Q2): reads a REAL secret the OS already holds
    /// (never cracks). OFF by default → protector presence/type only. Elevation is a runtime
    /// requirement disclosed in the report, not enforced here (CLI <c>--bitlocker-recovery-key</c>).</summary>
    public bool BitLockerRecoveryKeyOptIn { get; init; }

    public bool ActiveNetworkSweepOptIn { get; init; }

    /// <summary>Opt-in for Live/IoC reverse-DNS (PTR) resolution of remote socket endpoints. OFF by
    /// default: a PTR lookup is outbound network traffic ORIGINATING FROM THE TARGET, using the
    /// target's own resolver — egress the operator cannot recall, visible to that resolver and
    /// possibly logged by the suspect's own infrastructure. Same posture as
    /// <see cref="ActiveNetworkSweepOptIn"/>/<see cref="ExternalIpOptIn"/>. When false, the socket
    /// table discloses that hostnames were deliberately not sought (CLI <c>--reverse-dns</c>).</summary>
    public bool ReverseDnsOptIn { get; init; }

    /// <summary>Opt-in for the Live/IoC External IP lookup (net-1; amends docs/decisions/
    /// os-artifacts-metrics.md §5 decision #2 from attempt-by-default to opt-in). OFF by default —
    /// it is the only outbound request the tool makes, and on a seized machine it is an egress the
    /// operator never authorised and cannot recall. When false the probe emits nothing and discloses
    /// that the external IP was deliberately not sought (CLI <c>--external-ip</c>).</summary>
    public bool ExternalIpOptIn { get; init; }

    /// <summary>Opt-in for the Live/IoC §0.2 desktop screenshot (docs/decisions/live-ioc.md §6 Q5).
    /// OFF by default. macOS is the only v1-implemented capture path (`screencapture`, output-folder
    /// only); Windows/Linux accept the flag but disclose it as inert in v1 (CLI <c>--screenshot</c>).</summary>
    public bool ScreenshotOptIn { get; init; }

    /// <summary>Opt-in for the §8 RAM Acquisition module (docs/decisions/ram-acquisition.md §6 Q6).
    /// OFF by default — RAM capture NEVER runs in the default fast pass: it is slow (multi-GB), loads
    /// a kernel driver/module on Windows/Linux, and needs a capacity-checked external destination.
    /// When false the module returns empty; when true it captures a physical image (Windows/Linux,
    /// via a vendored acquirer) or collects logical volatile state (macOS — no physical image on
    /// Apple Silicon). This is the ONLY module that cannot be zero-footprint on the target, so §4
    /// honest footprint disclosure governs it (CLI <c>--capture-ram</c>).</summary>
    public bool CaptureRamOptIn { get; init; }

    /// <summary>Gateway #29: after a RAM capture, scan the image for encryption keys and secret patterns (CLI <c>--scan-memory-keys</c>, implied by <c>--lab</c> with <c>--capture-ram</c>). Never true without <see cref="CaptureRamOptIn"/>.</summary>
    public bool ScanMemoryKeysOptIn { get; init; }


    /// <summary>Phone scans: read the text out of the phone's screenshots with the bundled OCR (CLI <c>--ocr-screenshots</c>); Lab Mode turns it on by itself.</summary>
    public bool OcrScreenshotsOptIn { get; init; }

    /// <summary>Candidate wallet passwords the operator supplied (CLI <c>--wallet-password-file</c>, one per line). The wallet deep parse tries each against encrypted vaults/keystores to recover the seed or private key on scene; empty means decryption is skipped and a lab-crackable hash is exported instead.</summary>
    public IReadOnlyList<string> WalletPasswords { get; init; } = Array.Empty<string>();

    /// <summary>Gateway #29 seam: a module that finishes its volatile work early hands ScanRunner the rest as a hot task here; it runs beside siblings and ScanRunner awaits it before analysis. Shared by every per-module copy of this context.</summary>
    public System.Collections.Concurrent.ConcurrentQueue<(string ModuleId, string DisplayName, Task<IReadOnlyList<Fact>> Work)> Continuations { get; } = new();

    /// <summary>Opt-in for the §9 Document + OCR Content Extraction module (docs/decisions/
    /// doc-ocr-content-extraction.md §6, LOCKED). OFF by default — even in Lab Mode, this module is
    /// a no-op unless explicitly enabled: it opens every supported document/image body under
    /// <see cref="TargetPath"/> and, for OCR, shells out to a sidecar CLI (CLI <c>--content-extraction</c>).</summary>
    public bool ContentExtractionEnabled { get; init; }

    /// <summary>OCR inside Content Extraction (CLI <c>--no-ocr</c> turns it off). Default true; off skips images and scanned PDF pages and never spawns the OCR sidecar.</summary>
    public bool OcrEnabled { get; init; } = true;

    /// <summary>Opt-in for the §12 Unallocated-Space Carving module (docs/decisions/unallocated-carving.md
    /// Option D). OFF by default and Lab-Mode-ONLY: signature carving is slow, false-positive-heavy, and
    /// filename-free, so it never runs in the default fast pass — only under BOTH <see cref="LabMode"/> and
    /// this flag (CLI <c>--carve-unallocated</c>, free space only, or <c>--carve-whole-disk</c>). Writes carved bodies only to <c>--output/carved/</c>.</summary>
    public bool CarveUnallocatedOptIn { get; init; }

    /// <summary>Widen carving from free space (the default scope) to the WHOLE surface — allocated clusters,
    /// file slack and volume slack as well as free extents. OFF by default: free space is where deleted
    /// bodies live and is far faster to sweep. CLI <c>--carve-whole-disk</c>, which also turns carving on by
    /// itself (ScanRunner folds it into <see cref="CarveUnallocatedOptIn"/>). With it off, an unreadable
    /// allocation map still FAILS OPEN to the full surface and the footprint says so.</summary>
    public bool CarveWholeDisk { get; init; }

    /// <summary>Opt-in for the Gateway #11 amendment's APFS FileVault snapshot mount-and-diff
    /// (docs/decisions/deleted-file-recovery-filevault-amendment.md §10). OFF by default, NOT folded
    /// into <see cref="LabMode"/> — mirrors <see cref="CaptureRamOptIn"/> (CLI <c>--recover-filevault-snapshots</c>).</summary>
    public bool RecoverFileVaultSnapshotsOptIn { get; init; }

    /// <summary>Opt-in for the Gateway #15 amendment W8 raw export of pagefile.sys/hiberfil.sys/
    /// swapfile.sys (docs/decisions/filesystem-system-artifacts-page-hibernation-amendment.md §8.1).
    /// OFF by default, NOT folded into <see cref="LabMode"/> alone — mirrors
    /// <see cref="RecoverFileVaultSnapshotsOptIn"/> (CLI <c>--recover-memory-swap-files</c>), needs
    /// BOTH <see cref="LabMode"/> and this flag: a genuinely large, evidentially sensitive export of
    /// every process's paged/hibernated memory content, never run without explicit request.</summary>
    public bool RecoverMemorySwapFilesOptIn { get; init; }

    /// <summary>Home directory to resolve user-rooted artifacts under, instead of the live
    /// process's own. Null (the default) means "use the real host", which is what every shipped
    /// entry point does — there is no CLI or GUI switch for this.
    ///
    /// It exists because the alternative is worse: a test that wants a synthetic home has to
    /// mutate the process-global HOME environment variable, and xUnit runs classes in parallel, so
    /// that races every other test reading the real home. That is not hypothetical — it produced
    /// intermittent failures in three unrelated real-host tests. An explicit field keeps each scan
    /// hermetic instead.</summary>
    public string? HomeDirectoryOverride { get; init; }

    /// <summary>Opt-in for Lab-Mode uncapped hashing (docs/decisions/keyword-hash.md §5 #6). OFF by
    /// default: Live Triage caps a promoted hash read at 500MB so one huge file cannot stall an
    /// on-scene pass. When true the cap is lifted and every candidate is hashed whatever its size
    /// (CLI <c>--hash-all</c>, requires <see cref="LabMode"/>).</summary>
    public bool HashAllOptIn { get; init; }

    /// <summary>Hash Collected Files (CLI <c>--hash-collected</c>): after collection, every file the final results name, and each artifact store a module parsed, is read once for MD5 and SHA-256. Off by default, available in Live Triage and Lab Mode.</summary>
    public bool HashCollectedFilesOptIn { get; init; }

    /// <summary>
    /// Which roots the Lab-Mode <c>--hash-all</c> malware sweep may walk.
    /// EMPTY (the default) means every fixed volume
    /// on the host — the widest, slowest, most complete answer.
    ///
    /// A root is any directory, not only a volume mount point: <c>/Users</c> and <c>/Applications</c>
    /// are the useful unit on macOS, where they are ordinary top-level directories rather than
    /// separate volumes. Whatever is listed here is walked at full depth.
    ///
    /// Scoping exists because the realistic on-scene case is a seized drive attached to the
    /// examiner's own machine, or a suspicion that only ever concerned user space: sweeping the
    /// whole host alongside it is pure cost. It is NOT a relevance filter, and it must never be
    /// described as one — a scoped run's silence about an unscanned root is silence, not a
    /// clearance, which is why <c>ForenSight.Modules.Common.HighValueHashTargets</c> names every
    /// root it did and did not sweep in the footprint log.
    /// </summary>
    public IReadOnlyList<string> HashScopeRoots { get; init; } = Array.Empty<string>();

    /// <summary>CLI <c>--content-scope</c>: narrows Document Text (content extraction) to these roots
    /// instead of the whole target. A COST control like <see cref="HashScopeRoots"/>, never a relevance
    /// filter — the module names what it left out in the footprint log.</summary>
    public IReadOnlyList<string> ContentScopeRoots { get; init; } = Array.Empty<string>();

    /// <summary>CLI <c>--deleted-scope</c>: report only deleted files whose ORIGINAL location lay under these
    /// folders. An output filter, not a speed control — recovery still reads the whole volume; files whose
    /// original location was never recorded are kept, and every filtered count is disclosed.</summary>
    public IReadOnlyList<string> DeletedScopeRoots { get; init; } = Array.Empty<string>();

    /// <summary>CLI <c>--hide-unknown-deleted</c>: drop deleted-file records no tier could resolve an
    /// original folder for, instead of reporting them alongside the ones it could. OFF by default —
    /// on the Windows VM sweep 5,619 such rows were kept alongside the --deleted-scope filter.
    /// Independent of <see cref="DeletedScopeRoots"/>; the hidden count is disclosed either way.</summary>
    public bool HideUnknownLocationDeleted { get; init; }

    /// <summary>Opt-OUT for the name-based machine-generated-file suppression the three whole-volume
    /// NTFS walks apply — Windows component-store/servicing artifacts
    /// (<c>ForenSight.Modules.Common.ServicingArtifactFilter</c>) plus framework/build payload and
    /// installed-application assets (<c>ForenSight.Modules.Common.MetadataNoiseRules</c>). FALSE by
    /// default, i.e. all three are suppressed: measured on a real sweep the servicing artifacts alone
    /// were 99.97% of the deleted-record walk, consuming its entire 200,000 cap before it reached a
    /// single user document, and the framework/asset families were a further 46% of what remained.
    /// Set true (CLI <c>--keep-servicing-artifacts</c>) to report them all, when the servicing stack
    /// or an application's own payload is itself the subject of the examination.</summary>
    public bool KeepServicingArtifactsOptIn { get; init; }

    /// <summary>Opt-OUT for the Gateway #24 §7 collection scope the three NTFS record walks apply
    /// (<c>ForenSight.Modules.Common.NtfsCollectionScope</c>). FALSE by default, i.e. an operating-system
    /// volume is walked only under the roots that record an actor's actions — user profiles, the volume
    /// root, program installs, and the specific Windows subtrees that hold execution, persistence,
    /// registry, event-log and device evidence. Everything else under \Windows is vendor payload.
    /// A volume with no \Windows\System32 is a data volume and is walked in FULL regardless. Set true
    /// (CLI <c>--all-filesystem-records</c>) to enumerate every record on the volume. The roots actually
    /// walked are always listed verbatim in the footprint log (§7.2).</summary>
    public bool AllFilesystemRecordsOptIn { get; init; }

    /// <summary>Opt-OUT for the USER-DELETED-ONLY posture of the $MFT deleted-record walk
    /// (<c>ForenSight.Modules.Common.UserDeletionScope</c>, operator decision 2026-09-05). FALSE by
    /// default, i.e. the walk reports what a PERSON deleted: records under \Windows, \Program Files,
    /// \Program Files (x86), \ProgramData and \System Volume Information are dropped, and an
    /// unlocated record survives only when its name is a user document, script or archive type.
    /// Measured on a real Windows 11 host, an untouched machine still produced tens of thousands of
    /// deleted records that were purely Windows Update and the component store removing their own
    /// files. Set true (CLI <c>--include-system-deletions</c>) to report every deleted record whoever
    /// deleted it — necessary when an intruder's staging inside a system tree is the subject of the
    /// examination, because this mode does NOT report that.</summary>
    public bool IncludeSystemDeletionsOptIn { get; init; }

    /// <summary>Opt-OUT for the container-log security-indicator ruleset
    /// (<c>ForenSight.Modules.Linux.ContainerLogRules</c>), which formally supersedes Gateway #21 §7
    /// Q1's "Lab = full logs" by operator decision 2026-09-02. FALSE by default, i.e. a container's
    /// stdout/stderr line is collected only when it matches an enumerated security indicator
    /// (credential exposure, auth failure, privilege escalation, container escape, shell execution,
    /// web attack, persistence, exfiltration, error/fault), and matching lines are then capped at
    /// 5,000 per container, oldest first. Set true (CLI <c>--all-container-logs</c>) to collect every
    /// line uncapped. Container identity, lifecycle, image, bind mounts, privilege/network posture,
    /// volumes, the writable upper layer and its whiteouts are collected in FULL either way.</summary>
    public bool AllContainerLogsOptIn { get; init; }

    /// <summary>Opt-OUT for the Lab-tier event-log target set
    /// (<c>ForenSight.Modules.Windows.EventLogChannels.IsHighValueRecord</c>). FALSE by default, i.e.
    /// the Lab tier collects only records whose event ID an investigation actually reads: measured on
    /// a real host, platform chatter (app-install, notification and state-repository plumbing) was the
    /// bulk of the generic "Event Record" bucket. Set true (CLI <c>--all-event-ids</c>) to collect
    /// every record from every channel, when the platform's own behaviour is the subject of the exam.
    /// Records that map to a finding bucket — including 1102/104 log clearing — are collected either
    /// way.</summary>
    public bool AllEventIdsOptIn { get; init; }

    /// <summary>Opt-OUT for the Linux log target sets
    /// (<c>ForenSight.Modules.Linux.LinuxLogTargets</c>). FALSE by default, i.e. the journald,
    /// syslog and package-history walks collect only records that evidence an ACTOR ACTION —
    /// authentication and sessions, account and group changes, scheduled execution, package
    /// installation, container runtimes, remote access, mounts, plus the journal/audit tamper trail.
    /// Set true (CLI <c>--all-log-records</c>) to collect every line, when the system's own behaviour
    /// is the subject of the examination.</summary>
    public bool AllLogRecordsOptIn { get; init; }

    /// <summary>Per-RUN "already footprint-disclosed this run" set for the §9 OCR sidecar tier's
    /// Gateway #7 M1 binary-hash disclosure (<c>OcrSidecarRunner</c>). Deliberately scoped to ONE
    /// <see cref="CollectionContext"/> (one scan), not a process-static field — a GUI/test harness
    /// that runs multiple scans in the same process must still disclose the sidecar binary's SHA-256
    /// on EVERY scan, not just the first one in the process's lifetime. Lazily populated; nothing
    /// outside the content-extraction OCR path touches it.</summary>
    public System.Collections.Concurrent.ConcurrentDictionary<string, bool> DisclosedSidecarBinaries { get; } = new();

    /// <summary>Per-scan memo for expensive, immutable work that several modules need — today the NTFS
    /// $MFT path index, which seven Windows modules each rebuilt from scratch, costing minutes apiece
    /// on a multi-million-file volume. Scoped to ONE scan for the same reason as
    /// <see cref="DisclosedSidecarBinaries"/>: a GUI session runs several scans, and an index kept
    /// across them could name clusters a file has since moved off. Values are <c>object</c> because
    /// Core cannot see Modules' types; <see cref="Lazy{T}"/> makes concurrent first callers build once.</summary>
    public System.Collections.Concurrent.ConcurrentDictionary<string, Lazy<object>> ScanMemo { get; } = new();

    /// <summary>How many collectors this run allowed at once and why (e.g. "1 (auto: target disk is
    /// rotational — HDD)"). Null outside ScanRunner; <see cref="ScanSettings.Describe"/> reports it.</summary>
    public (int Cap, string Reason)? ParallelModules { get; init; }

    /// <summary>Worker threads for a module's inner CPU/IO loops (hashing, YARA lanes). ScanRunner sets the resolved
    /// value; contexts built outside it keep the old fixed default of up to 4.</summary>
    public int Workers { get; init; } = Math.Clamp(Environment.ProcessorCount, 1, 4);

    /// <summary>The operator's explicit --workers value only; null = auto, so core-scaled loops keep their own formula.</summary>
    public int? WorkerCap { get; init; }

    /// <summary>The worker count this run used and why, for the report. Null outside ScanRunner.</summary>
    public (int Cap, string Reason)? WorkerThreads { get; init; }

    /// <summary>A core-scaled loop's own degree, lowered to the operator's --workers when one was given.</summary>
    public int CapWorkers(int formula) => WorkerCap is { } c ? Math.Min(formula, c) : formula;
}

/// <summary>A secret carried through a record. Its <see cref="ToString"/> is <c>&lt;redacted&gt;</c>, so a record's
/// generated ToString (a log line, an exception message, a debugger tooltip) can never print it.</summary>
public sealed class RedactedSecret
{
    public RedactedSecret(string value) => Value = value;

    /// <summary>The secret itself. Read it only where it is used, never to log or display it.</summary>
    public string Value { get; }

    public override string ToString() => "<redacted>";
}
