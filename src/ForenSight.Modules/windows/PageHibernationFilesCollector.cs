using System.Text;
using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.Windows;

/// <summary>
/// Live-tier metadata sub-collector for Gateway #15 amendment W8 (docs/gateways/
/// filesystem-system-artifacts-page-hibernation-amendment.md §8.1/§8.2, Option B): presence/size/
/// $STANDARD_INFORMATION create-modify MACB for <c>pagefile.sys</c>, <c>hiberfil.sys</c> and
/// <c>swapfile.sys</c>. NO CONTENT IS READ (§Q2) — every field comes from
/// <see cref="WindowsRawVolumeReader.TryResolveMetadata(string,CollectionContext,string,out bool)"/>,
/// which resolves the $MFT path/entry index only (walk-first — see that reader's own remarks; never
/// forces a full $MFT parse just to check whether one is possible).
///
/// These three files are NOT one artifact (§0 of the amendment) — they differ in location/on-disk
/// form — but they share the exact same raw-route-only, no-standard-API-fallback posture: they are
/// locked while Windows runs, and there is no legitimate fallback that would not either fail or touch
/// atime. A null <see cref="WindowsRawVolumeReader"/> OR a $MFT index that failed to build (surfaced via
/// that method's <c>indexUnavailable</c> out param) means the presence of all three is UNKNOWN this
/// run, not "absent" — this collector returns an empty result set in either case rather than fabricate
/// a false-negative "not present" fact, mirroring every other phase-1a/1c sub-collector's convention.
/// </summary>
internal static class PageHibernationFilesCollector
{
    private const string Sub = "Page & Hibernation Files";

    /// <summary>One candidate file this run should attempt to resolve: its report name, the absolute
    /// Windows path to resolve, the volume/drive letter it belongs to, whether that path came from a
    /// registry-declared configuration (pagefile.sys) rather than a fixed OS-managed location, and
    /// whether it is anchored to the HOST'S OWN BOOT VOLUME (hiberfil.sys, swapfile.sys, and a
    /// system-managed "?:" pagefile.sys always are — an explicit-drive pagefile.sys entry is not,
    /// since it names its own volume directly).</summary>
    internal readonly record struct CandidateFile(
        string FileName, string AbsolutePath, string Volume, bool ConfiguredViaRegistry, bool BootVolumeAnchored);

    /// <summary>One decoded <c>PagingFiles</c> multi-string entry: <c>"&lt;path&gt; &lt;initial&gt;
    /// &lt;max&gt;"</c>, sizes optional (a system-managed pagefile's real-host value is observed as the
    /// bare path with no trailing numbers at all). <see cref="SystemManaged"/> is true for the literal
    /// <c>"?:"</c> placeholder — Windows' own notation for "the boot volume, size managed by the OS",
    /// the DEFAULT configuration on a stock install, not an edge case.</summary>
    internal readonly record struct PagingFileEntry(string RawPath, string? DriveLetter, bool SystemManaged);

    /// <summary>Everything <see cref="ResolveCandidates"/> derives from the SYSTEM hive, shared by the
    /// Live metadata collector and the Lab export collector (each still opens its own hive read — they
    /// are separate module instances/readers, so there is no cross-module sharing here, only shared
    /// CODE).</summary>
    internal readonly record struct CandidateResolution(
        IReadOnlyList<CandidateFile> Candidates,
        // null = HibernateEnabled not present in the registry (NOT the same as disabled — a stock
        // Windows 10/11 host was measured with hibernation fully available, hiberfil.sys present, and
        // NO HibernateEnabled value at all). true/false = the value was read and decoded.
        bool? HibernateEnabled);

    /// <summary>Decode a REG_MULTI_SZ's raw bytes into its individual strings. Deliberately NOT
    /// <c>KeyValue.ValueData</c>: for a MULTI-entry value that high-level string joins every entry with
    /// a single space (EZ Registry 2026.5.0's own <c>VkCellRecord.ValueData</c> RegMultiSz case does
    /// <c>string.Join(" ", text.Split('\0'))</c>), which collapses the boundary between two configured
    /// pagefiles into one ambiguous run of tokens. Splitting <c>ValueDataRaw</c> ourselves preserves
    /// each entry — needed for the "multiple entries (multi-volume pagefile config)" case the gateway's
    /// own §8.3 test matrix calls for.</summary>
    internal static List<string> DecodeMultiString(byte[]? raw)
    {
        var result = new List<string>();
        if (raw is null || raw.Length == 0)
            return result;
        foreach (var part in Encoding.Unicode.GetString(raw).Split('\0'))
            if (part.Length > 0)
                result.Add(part);
        return result;
    }

    /// <summary>Parse decoded <c>PagingFiles</c> entries into <see cref="PagingFileEntry"/>. Pure and
    /// unit-testable without a hive: single entry, multiple entries, and a malformed/unparseable path
    /// (no colon at all) all degrade to a best-effort entry rather than throwing.</summary>
    internal static List<PagingFileEntry> ParsePagingFiles(IReadOnlyList<string> rawEntries, string? bootDrive)
    {
        var result = new List<PagingFileEntry>();
        foreach (var raw in rawEntries)
        {
            var trimmed = raw.Trim();
            if (trimmed.Length == 0)
                continue;
            // Sizes are OPTIONAL: the real-host measured value for a system-managed pagefile is the
            // bare path with no trailing "<initial> <max>" tokens at all — not the 3-token shape the
            // gateway doc's own §Q1 describes as the general MULTI_SZ entry format. Only the path is
            // used by this collector; initial/max sizes are parsed by nothing here (unused today).
            var path = trimmed.Split(' ', StringSplitOptions.RemoveEmptyEntries) is { Length: > 0 } tokens
                ? tokens[0] : trimmed;
            var systemManaged = path.StartsWith("?:", StringComparison.Ordinal);
            // F5 (security audit): require an actual LETTER before path[1]==':' — otherwise a
            // malformed registry value like "\:\x" or "::x" flows a control/punctuation character
            // into candidate.Volume, which later becomes part of an export FILE NAME
            // ("pagefile-\.sys", or "::x" -> an NTFS alternate-data-stream name). No resolution
            // behavior changes: AbsolutePath still carries the raw path either way; only the derived
            // "volume" LABEL is now guaranteed to be a real drive letter or the boot-drive fallback.
            var hasDriveLetter = path.Length >= 2 && path[1] == ':' && char.IsLetter(path[0]);
            var drive = systemManaged
                ? bootDrive
                : (hasDriveLetter ? char.ToUpperInvariant(path[0]).ToString() : null);
            result.Add(new PagingFileEntry(path, drive, systemManaged));
        }
        return result;
    }

    /// <summary>The real boot-volume drive letter — the HOST's own, independent of
    /// <see cref="CollectionContext.TargetPath"/> (finding 5: hiberfil.sys/swapfile.sys always live on
    /// the boot volume per §Q1, never on whatever <c>--target</c> names). Reads the live
    /// <see cref="Environment.SpecialFolder.Windows"/> path, same signal
    /// <see cref="WindowsHiveAccess.IsTargetHostBootVolume"/> already trusts elsewhere in this suite.
    /// Falls back to the scanned target's own drive only when that path resolves to nothing (a non-
    /// Windows host, e.g. this suite's own test/dev environment) — never silently wrong on a real
    /// Windows host, where <see cref="Environment.GetFolderPath"/> always answers for real.</summary>
    internal static string ResolveBootDrive(string hostWindowsDir, string? targetPath) =>
        WindowsHiveAccess.DriveLetterOf(hostWindowsDir)?.ToString()
        ?? RawVolume.DriveLetter(targetPath ?? string.Empty)
        ?? "C";

    /// <summary>Resolve the candidate absolute paths for all three files plus the registry's
    /// HibernateEnabled tri-state.</summary>
    internal static CandidateResolution ResolveCandidates(string moduleId, CollectionContext context, WindowsRawVolumeReader raw)
    {
        var bootDrive = ResolveBootDrive(Environment.GetFolderPath(Environment.SpecialFolder.Windows), context.TargetPath);
        var candidates = new List<CandidateFile>();

        var systemPath = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "config", "SYSTEM");
        var hive = WindowsHiveAccess.TryOpenHive(moduleId, context, raw, systemPath, Sub);

        List<PagingFileEntry> pagingEntries = new();
        bool? hibernateEnabled = null;
        if (hive is not null)
        {
            // ResolveCurrentControlSet never returns null (it falls back to "ControlSet001", disclosed,
            // rather than fail the whole tier) — no null check needed on its result.
            var controlSet = WindowsHiveAccess.ResolveCurrentControlSet(hive, moduleId, context);

            var memMgmtKey = hive.GetKey($@"{controlSet}\Control\Session Manager\Memory Management");
            var pagingFilesValue = memMgmtKey?.Values
                .FirstOrDefault(v => v.ValueName.Equals("PagingFiles", StringComparison.OrdinalIgnoreCase));
            pagingEntries = ParsePagingFiles(DecodeMultiString(pagingFilesValue?.ValueDataRaw), bootDrive);

            var powerKey = hive.GetKey($@"{controlSet}\Control\Power");
            var hibernateValue = powerKey?.Values
                .FirstOrDefault(v => v.ValueName.Equals("HibernateEnabled", StringComparison.OrdinalIgnoreCase));
            // REG_DWORD, decoded from ValueDataRaw directly rather than KeyValue.ValueData: EZ Registry
            // 2026.5.0's own RegDword case reads BitConverter.ToUInt32(array, 0) against the record's
            // FULL data block rather than the value's own offset within it — ValueDataRaw is already
            // correctly sliced, so decoding it ourselves avoids trusting that path.
            if (hibernateValue?.ValueDataRaw is { Length: >= 4 } dwordBytes)
                hibernateEnabled = BitConverter.ToUInt32(dwordBytes, 0) != 0;
            // hibernateValue is null (the value does not exist) => hibernateEnabled stays null, meaning
            // NOT CONFIRMED — measured on a real host with hibernation fully available and hiberfil.sys
            // present, HibernateEnabled was simply absent. Absent must never be read as "disabled".
        }

        if (pagingEntries.Count == 0)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: the paging file location was assumed, not read from the registry. The 'PagingFiles' value was not found, empty or unreadable — falling back to a " +
                $"boot-volume guess ('{bootDrive}:\\pagefile.sys'). This location is not registry-" +
                "confirmed; the guess is disclosed as such in the artefact itself.");
            candidates.Add(new CandidateFile("pagefile.sys", $@"{bootDrive}:\pagefile.sys", bootDrive,
                ConfiguredViaRegistry: false, BootVolumeAnchored: true));
        }
        else
        {
            foreach (var entry in pagingEntries)
            {
                var drive = entry.DriveLetter ?? bootDrive;
                var absPath = entry.SystemManaged ? $@"{drive}:\pagefile.sys" : entry.RawPath;
                candidates.Add(new CandidateFile("pagefile.sys", absPath, drive,
                    ConfiguredViaRegistry: true, BootVolumeAnchored: entry.SystemManaged));
            }
        }

        candidates.Add(new CandidateFile("hiberfil.sys", $@"{bootDrive}:\hiberfil.sys", bootDrive,
            ConfiguredViaRegistry: false, BootVolumeAnchored: true));
        candidates.Add(new CandidateFile("swapfile.sys", $@"{bootDrive}:\swapfile.sys", bootDrive,
            ConfiguredViaRegistry: false, BootVolumeAnchored: true));

        return new CandidateResolution(candidates, hibernateEnabled);
    }

    /// <summary>Whether <paramref name="candidate"/> can be safely resolved against the volume THIS
    /// raw reader is opened against, and — if not — why. Pure decision, split out from
    /// <see cref="Collect"/> so it is directly unit-testable: a boot-volume-anchored file
    /// (hiberfil.sys/swapfile.sys/system-managed pagefile.sys) needs the SCANNED volume to actually be
    /// the host's own boot volume (<paramref name="isBootVolumeScanned"/>, from
    /// <see cref="WindowsHiveAccess.IsTargetHostBootVolume"/> — handles a volume mounted as a
    /// directory, which a bare drive-letter compare cannot see); an explicit-drive pagefile.sys entry
    /// only needs its OWN named drive to match the scanned volume's drive letter. Finding 5's fix: a
    /// naive "boot drive == scanned drive" comparison made this guard permanently unreachable, because
    /// the boot drive used to BE the scanned drive by construction.</summary>
    internal static (bool SameVolume, string? NotCheckedReason) EvaluateVolumeMatch(
        CandidateFile candidate, bool isBootVolumeScanned, string? scannedDrive)
    {
        if (candidate.BootVolumeAnchored)
        {
            return isBootVolumeScanned
                ? (true, null)
                : (false, "this file always lives on the host's own boot volume, and the volume being " +
                          "scanned is not that boot volume");
        }

        // F3 (security audit): FAIL CLOSED when the scanned drive letter cannot be resolved (e.g.
        // `--target \?\Volume{GUID}\`, which TryOpen can legitimately open via the volume GUID path
        // even though RawVolume.DriveLetter returns null for it — WindowsRawVolumeReader.cs's own
        // resolution tries the GUID route FIRST). The old `scannedDrive is null => same volume` default
        // meant an explicit-drive PagingFiles entry was ALWAYS declared a match whenever the scan
        // target had no bare drive letter — exactly backwards for a guard whose only job is refusing
        // to resolve the wrong volume's file. Unresolvable is "not checked", never "checked and matched".
        if (scannedDrive is null)
            return (false, "the volume being scanned has no resolvable drive letter (e.g. it was opened " +
                          $"by volume GUID), so the registry-named volume '{candidate.Volume}:' cannot be " +
                           "safely compared against it");
        if (string.Equals(candidate.Volume, scannedDrive, StringComparison.OrdinalIgnoreCase))
            return (true, null);
        return (false, $"the registry names volume '{candidate.Volume}:', not the volume being scanned ('{scannedDrive}:')");
    }

    /// <summary>Below this size a "present" hiberfil.sys is treated as effectively absent — a genuine
    /// hibernation file is comparable to installed RAM (hundreds of MB to multiple GB); a near-empty
    /// file under this bound is not usable memory evidence even though a directory entry exists.
    /// Shared by <see cref="DiscrepancyNote"/> (§Q5) and the <c>memory_evidence_relevance</c> field
    /// below (finding 4: relevance is a statement about the FILE, not the registry flag).</summary>
    private const long NearZeroHiberfilBytes = 1024 * 1024;

    private const string PagefileNote =
        "Contains paged-out virtual memory content from any process that ran on this host — chat text, " +
        "decrypted document buffers, credentials, URLs. Raw and uncompressed on disk. Content is not " +
        "read at this tier; see the Lab-Mode export (--recover-memory-swap-files) for the raw bytes.";

    private const string SwapfileNote =
        "Modern/UWP app suspend-to-disk paging (Windows 8+). Raw and uncompressed on disk. Content is " +
        "not read at this tier; see the Lab-Mode export (--recover-memory-swap-files) for the raw bytes.";

    private const string HiberfilNote =
        "Contains a compressed full physical-memory image captured at the moment of hibernation. " +
        "Content is not read or decompressed at this tier; see the Lab-Mode export " +
        "(--recover-memory-swap-files) for the still-compressed raw bytes.";

    private const string MemoryEvidenceRelevance =
        "If live RAM acquisition is unavailable on this host, this file may be the only memory evidence obtainable.";

    /// <param name="resolutionOverride">Test-only seam, same purpose as
    /// <see cref="PageHibernationExportCollector.Collect"/>'s identical parameter: skips
    /// <see cref="ResolveCandidates"/> (which needs a real SYSTEM hive) so the walk-first metadata path
    /// is testable against a synthetic volume without also synthesizing a registry hive. Always null in
    /// production — the real caller (<c>WindowsArtifactsModule</c>) omits it.</param>
    public static IReadOnlyList<Fact> Collect(
        string moduleId, CollectionContext context, WindowsRawVolumeReader? raw, CancellationToken ct,
        CandidateResolution? resolutionOverride = null)
    {
        if (context.HostOs != HostOs.Windows)
            return Array.Empty<Fact>();

        if (raw is null)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: not run because the disk could not be read directly. The raw-volume reader is unavailable this run (see its own disclosed " +
                "reason above, e.g. not elevated). pagefile.sys/hiberfil.sys/swapfile.sys are locked " +
                "while Windows runs and have no legitimate standard-API fallback (it would either fail " +
                "or mutate atime), so the presence of all three is unknown this run, not absent — no " +
                "fact is fabricated.");
            return Array.Empty<Fact>();
        }

        var resolution = resolutionOverride ?? ResolveCandidates(moduleId, context, raw);
        var hostWindowsDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        var isBootVolumeScanned = WindowsHiveAccess.IsTargetHostBootVolume(context.TargetPath, hostWindowsDir);
        var scannedDrive = RawVolume.DriveLetter(context.TargetPath);

        var facts = new List<Fact>();
        foreach (var candidate in resolution.Candidates)
        {
            ct.ThrowIfCancellationRequested();

            var (sameVolume, notCheckedReason) = EvaluateVolumeMatch(candidate, isBootVolumeScanned, scannedDrive);
            WindowsRawVolumeReader.FileRecordMetadata? metadata = null;
            if (sameVolume)
            {
                // Walk-first via ResolveRecord (§ WindowsRawVolumeReader) — the full $MFT index is only
                // built if the walk itself needs it, never proactively just to check index health.
                metadata = raw.TryResolveMetadata(moduleId, context, candidate.AbsolutePath, out var indexUnavailable);
                if (indexUnavailable)
                {
                    // Finding 2 (unchanged intent): a broken $MFT index means presence of all three files
                    // is UNKNOWN this run, not absent — discard any facts already built and disclose once.
                    context.Footprint.Record(FootprintKind.Other, moduleId,
                        $"{Sub}: not run because the volume's file table could not be read. This volume's $MFT index is unavailable (see the raw-volume reader's " +
                        "own disclosed reason above, e.g. a damaged table). Presence of all three files is " +
                        "unknown this run, not absent — no artefact is fabricated.");
                    return Array.Empty<Fact>();
                }
            }

            var fields = new Dictionary<string, string?>
            {
                ["file_name"] = candidate.FileName,
                ["volume"] = candidate.Volume + ":",
                // F2 (security audit, blocking): the REGISTRY, not this collector, decides which file
                // is actually read (PagingFiles can name anything) — configured_path makes that
                // substitution VISIBLE rather than hidden behind the fixed literal in file_name. A
                // hostile/misconfigured PagingFiles pointing pagefile.sys at some other file is now a
                // fact readers can see and challenge, not a silent mislabel.
                ["configured_path"] = candidate.AbsolutePath,
                // §4C: a tri-state column, never mixed with prose — "unknown" carries its reason in
                // the separate not_checked_reason field instead.
                ["present"] = !sameVolume ? "unknown" : metadata is not null ? "true" : "false",
                ["not_checked_reason"] = notCheckedReason,
                ["size_bytes"] = metadata?.SizeBytes.ToString(),
                ["created_utc"] = IsoOrNull(metadata?.CreatedUtc),
                ["modified_utc"] = IsoOrNull(metadata?.ModifiedUtc),
                ["configured_via_registry"] = candidate.ConfiguredViaRegistry ? "true" : "false",
                ["evidentiary_note"] = candidate.FileName switch
                {
                    "pagefile.sys" => PagefileNote,
                    "hiberfil.sys" => HiberfilNote,
                    _ => SwapfileNote,
                },
            };

            if (candidate.FileName == "hiberfil.sys")
            {
                fields["hibernation_enabled_per_registry"] = resolution.HibernateEnabled switch
                {
                    true => "true",
                    false => "false",
                    null => "not confirmed (registry value absent)",
                };

                // Finding 4: relevance is a statement about the FILE (is there a plausibly-real memory
                // image on disk?), not the registry flag — HibernateEnabled was measured ABSENT on a
                // real host that had a 1.7 GB hiberfil.sys and full hibernation support, which silently
                // dropped this sentence under the old (HibernateEnabled == true) condition.
                if (metadata?.SizeBytes is { } sz && sz >= NearZeroHiberfilBytes)
                    fields["memory_evidence_relevance"] = MemoryEvidenceRelevance;

                if (DiscrepancyNote(resolution.HibernateEnabled, sameVolume ? metadata?.SizeBytes : null) is { } note)
                    fields["hibernation_configuration_discrepancy"] = note;
            }

            facts.Add(new Fact(moduleId, Sub, FactClassification.SystemContextMetric, fields));
        }

        return facts;
    }

    private static string? IsoOrNull(DateTimeOffset? dt) => dt?.UtcDateTime.ToString("O");

    /// <summary>§Q5's discrepancy decision, split out as a pure function so the tri-state (enabled /
    /// disabled / not-confirmed) cross-check is directly unit-testable. <paramref name="hibernateEnabled"/>
    /// null means the registry value is ABSENT — measured on a real host with hibernation fully
    /// available and no HibernateEnabled value at all, so null must fire NOTHING (never read as
    /// "disabled", which would raise a false anomaly on a totally normal machine).
    /// <paramref name="sizeBytesOnScannedVolume"/> is null when hiberfil.sys is absent, unreadable, OR
    /// lives on a volume this raw reader cannot check — any of which is "not confirmed present",
    /// exactly like an absent file for this check's purpose.</summary>
    internal static string? DiscrepancyNote(bool? hibernateEnabled, long? sizeBytesOnScannedVolume)
    {
        if (hibernateEnabled != true)
            return null; // disabled, or not confirmed — no anomaly to name either way
        if (sizeBytesOnScannedVolume is { } size && size >= NearZeroHiberfilBytes)
            return null; // enabled AND a plausibly-real file is present — expected state
        return "HibernateEnabled=1 in the registry, but hiberfil.sys is absent or under 1 MB — this can " +
               "show the file was recently cleared (powercfg /h off then /h on, or manual deletion), " +
               "removing memory evidence.";
    }
}
