using System.Security.Cryptography;
using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.Windows;

/// <summary>
/// Lab-tier, opt-in raw export sub-collector for Gateway #15 amendment W8 (docs/gateways/
/// filesystem-system-artifacts-page-hibernation-amendment.md §8.1/§8.2, Option B): streams
/// <c>pagefile.sys</c>/<c>hiberfil.sys</c>/<c>swapfile.sys</c> byte-for-byte to
/// <c>--output/memory-artifacts/</c> via <see cref="WindowsRawVolumeReader.OpenFileStream"/> — the ONE
/// raw-route-only path, since a locked system file has no legitimate standard-API fallback.
///
/// Double-gated (mirrors <c>CarvingModule</c>'s <c>LabMode</c>/<c>CarveUnallocatedOptIn</c>
/// shape): needs BOTH <see cref="CollectionContext.LabMode"/> AND
/// <see cref="CollectionContext.RecoverMemorySwapFilesOptIn"/> — this is a genuinely large (up to
/// full-RAM-size), evidentially sensitive export of every process's paged/hibernated memory content,
/// never run by default.
///
/// <c>hiberfil.sys</c> is exported STILL Xpress-Huffman COMPRESSED (§6 of the amendment) — this suite
/// does not implement that decoder; the fact discloses downstream tools that do.
///
/// Every written file is complete BY CONSTRUCTION: bytes always land at <c>&lt;name&gt;.partial</c>
/// first, and a <c>finally</c> deletes that partial file on EVERY exit path that did not reach a
/// verified-complete <see cref="File.Move"/> — a cancelled scan, an out-of-band exception
/// (<c>OverflowException</c>, a disposed stream, …) or a caught I/O failure all clean up the same way,
/// so a file that exists at the final name is never a truncated one wearing a complete one's name.
/// </summary>
internal static class PageHibernationExportCollector
{
    private const string Sub = "Page & Hibernation Files — Export";
    private const string ExportSubdir = "memory-artifacts";
    private const int CopyBufferBytes = 1024 * 1024;

    // A small headroom margin over the exact byte count, matching the spirit of RamCapacityCheck's own
    // RawOverhead (1.02) — leaves room for filesystem block rounding on the destination without
    // demanding a materially larger margin for what is otherwise an exact-size copy (unlike a RAM
    // image, there is no compression/estimation uncertainty here).
    private const double RequiredBytesMargin = 1.02;

    // Third real-host round: all three files are LIVE OS-managed, not just pagefile.sys — hiberfil.sys
    // was byte-stable across two consecutive exports and then changed on the third (Fast Startup
    // rewrites it on shutdown), and swapfile.sys was only stable because it was unused on that VM.
    // Composed once and appended to every file's note rather than duplicated per branch.
    private const string LiveAcquisitionNonReproducibilityNote =
        "not reproducible: this is a live OS-managed file the operating system may rewrite at any time " +
        "(hiberfil.sys by Fast Startup/hibernation, pagefile.sys by the running memory manager, " +
        "swapfile.sys by suspended UWP apps) — a differing SHA-256 across two acquisitions of the same " +
        "file is expected live-acquisition behaviour, not evidence of tampering. Measured across three " +
        "consecutive exports on one VM with no reboot: pagefile.sys hashed differently every run; " +
        "hiberfil.sys was byte-stable for two runs then changed on the third; swapfile.sys stayed " +
        "stable only since it was unused (16 MB, all zeros) on that host — an active swapfile.sys " +
        "should be expected to drift the same way.";

    // Real-host finding: a 32 MB slice of an exported pagefile.sys carried 322 AV-engine markers and
    // live-looking malicious URLs/threat names that are Windows Defender's OWN in-memory signature
    // database, paged out like any other process's memory — not suspect activity. hiberfil.sys carries
    // the same risk (a full memory snapshot including the AV engine); swapfile.sys does not get this
    // note since it holds suspended-app data, not the AV engine's resident definitions.
    private const string AvSignatureDatabaseCaveat =
        "caution for downstream analysis: a running antivirus engine's in-memory signature database " +
        "(known-bad URLs, malware family names, threat taxonomy) is paged out into this file by the OS " +
        "like any other process's memory, so a keyword/YARA/IOC sweep of this export will surface " +
        "known-bad-looking strings that are the security product's own definitions, not " +
        "activity. Measured: a 32 MB slice of one exported pagefile.sys carried 322 AV-engine markers " +
        "(mpengine/MpAsDesc/mpasdesc.dll/mpevmsg.dll) alongside live-looking indicators — " +
        "'http://45.93.20.61:5466/api/h', 'http://safa-hospital.com/wp-includes/file.exe', a " +
        "*.deepinspectionsystem.online URL, 'http://spoofer.sytes.net' — plus Microsoft threat names " +
        "(Backdoor:Win64/CobaltStrikeLoader.CT!dha, Behavior:Win32/Dexphot.F, Backdoor:Win64/Bedep.B) " +
        "that are Windows Defender's own definition data. Corroborate any hit from this export against " +
        "another source before treating it as evidence.";

    /// <param name="resolutionOverride">Test-only seam: when supplied, skips
    /// <see cref="PageHibernationFilesCollector.ResolveCandidates"/> (which needs a real SYSTEM hive
    /// resolvable through <paramref name="raw"/>'s $MFT) and uses this resolution directly, so the
    /// write path (F6, security audit) is testable against a synthetic volume without also having to
    /// synthesize a registry hive. Always null in production — every real caller (<c>WindowsArtifactsLabModule</c>)
    /// omits it.</param>
    public static IReadOnlyList<Fact> Collect(
        string moduleId, CollectionContext context, WindowsRawVolumeReader? raw, CancellationToken ct,
        PageHibernationFilesCollector.CandidateResolution? resolutionOverride = null)
    {
        if (context.HostOs != HostOs.Windows)
            return Array.Empty<Fact>();

        if (!context.LabMode)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: not run because Lab Mode is off. This is a Lab-tier opt-in export, never the default " +
                "triage path.");
            return Array.Empty<Fact>();
        }
        if (!context.RecoverMemorySwapFilesOptIn)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: not run because --recover-memory-swap-files was not set. Opt-in only: " +
                "this can export up to full-RAM-size content (paged/hibernated memory of every process " +
                "that ran on this host), never run without explicit request.");
            return Array.Empty<Fact>();
        }
        if (raw is null)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: not run because the disk could not be read directly. The raw-volume reader is unavailable this run (see its own disclosed " +
                "reason above). These files are locked while Windows runs and have no legitimate " +
                "standard-API fallback, so nothing can be exported this run.");
            return Array.Empty<Fact>();
        }
        if (raw.EntryIndex(moduleId, context) is null)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: not run because the volume's file table could not be read. This volume's $MFT index is unavailable (see the raw-volume reader's " +
                "own disclosed reason above). Nothing can be exported this run.");
            return Array.Empty<Fact>();
        }

        // F1 (security audit, blocking): a multi-GB export to --output when --output sits on the SAME
        // VOLUME as the target consumes unallocated space and overwrites deleted-file evidence on the
        // volume under examination — while the Live sibling is simultaneously reporting $MFT metadata
        // about that same volume. One footprint entry, before any bytes are written, modelled on
        // MemoryAcquirerRunner's identical same-volume disclosure for RAM images.
        var sameVolumeAsTarget = WindowsVolumeIdentity.OnSameVolumeOrNull(context.OutputDirectory, context.TargetPath);
        context.Footprint.Record(FootprintKind.Other, moduleId, sameVolumeAsTarget switch
        {
            true => $"{Sub}: the report folder is on the same volume as the scan target. The --output destination ('{context.OutputDirectory}') is on the " +
                    $"same volume as the scan target ('{context.TargetPath}'). Up to several GB of memory-" +
                    "artifact content will be written to the volume under examination: that consumes " +
                    "unallocated space and will overwrite deleted-file evidence on it, while this run's " +
                    "Live tier reports $MFT metadata about that same volume. Correct and expected when " +
                    "testing on the examiner's own machine; on a seized machine point --output at external " +
                    "media instead.",
            false => $"{Sub}: the --output destination ('{context.OutputDirectory}') is on a different " +
                     $"volume from the scan target ('{context.TargetPath}') — exported content is written " +
                     "to external media, and the target volume is not written to.",
            null => $"{Sub}: could not determine whether the --output destination " +
                    $"('{context.OutputDirectory}') is on the same volume as the scan target " +
                    $"('{context.TargetPath}'). Treat the export destination as possibly on-target; this " +
                    "is reported as unknown rather than assumed off-target.",
        });

        var resolution = resolutionOverride ?? PageHibernationFilesCollector.ResolveCandidates(moduleId, context, raw);
        var hostWindowsDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        var isBootVolumeScanned = WindowsHiveAccess.IsTargetHostBootVolume(context.TargetPath, hostWindowsDir);
        var scannedDrive = RawVolume.DriveLetter(context.TargetPath);
        // More than one candidate can share a file_name (a multi-volume pagefile.sys config) — export
        // each under a disambiguated name so a second write never silently overwrites the first.
        var nameCounts = resolution.Candidates.GroupBy(c => c.FileName).ToDictionary(g => g.Key, g => g.Count());

        var facts = new List<Fact>();
        var destDir = Path.Combine(context.OutputDirectory, ExportSubdir);

        foreach (var candidate in resolution.Candidates)
        {
            ct.ThrowIfCancellationRequested();

            var (sameVolume, notCheckedReason) = PageHibernationFilesCollector.EvaluateVolumeMatch(candidate, isBootVolumeScanned, scannedDrive);
            if (!sameVolume)
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"{Sub}: {candidate.FileName} was not exported. Reason: {notCheckedReason}. Exporting it would risk " +
                    "resolving the wrong volume's file.");
                continue;
            }

            var metadata = raw.TryResolveMetadata(moduleId, context, candidate.AbsolutePath);
            if (metadata is null)
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"{Sub}: {candidate.FileName} was not found on '{candidate.Volume}:', so nothing was exported.");
                continue;
            }

            using var sourceStream = raw.OpenFileStream(moduleId, context, candidate.AbsolutePath);
            if (sourceStream is null)
            {
                // Already disclosed by OpenFileStream itself (RecordFallback) — no legitimate fallback
                // exists for these files, so nothing further is attempted.
                continue;
            }

            var exportFileName = ExportFileName(candidate, nameCounts[candidate.FileName]);

            // Finding 3: sized against the SAME sourceStream.Length the copy loop is about to read —
            // not metadata.SizeBytes (a different field off the same $MFT record, EZ's GetFileSize(),
            // which our own test fixture already flags as an unreliable "fallback only" size for a
            // record shape this reader might resolve differently than the $DATA-run length below).
            var requiredBytes = checked((long)(sourceStream.Length * RequiredBytesMargin));
            var availableBytes = RamCapacityCheck.AvailableFreeBytes(context.OutputDirectory);
            if (availableBytes < 0)
            {
                // Finding 9: an indeterminate free-space probe must refuse, not silently proceed —
                // RamCapacityCheck's own contract says the caller discloses and refuses rather than guess.
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"{Sub}: {candidate.FileName} was not exported. Free space at --output could not be " +
                    "determined. Refusing rather than risk an undetected truncation.");
                facts.Add(RefusalFact(moduleId, candidate.FileName, candidate.AbsolutePath,
                    "Free space at --output could not be determined; refused rather than risk truncation."));
                continue;
            }
            if (availableBytes < requiredBytes)
            {
                var reason = $"Insufficient free space at --output: {requiredBytes:N0} bytes needed " +
                             $"(source is {sourceStream.Length:N0} bytes, +{(RequiredBytesMargin - 1) * 100:F0}% headroom), " +
                             $"{availableBytes:N0} available. Refused before writing any bytes.";
                context.Footprint.Record(FootprintKind.Other, moduleId, $"{Sub}: {candidate.FileName} was not exported. '{candidate.FileName}' {reason}");
                facts.Add(RefusalFact(moduleId, candidate.FileName, candidate.AbsolutePath, reason));
                continue;
            }

            Directory.CreateDirectory(destDir);
            var destPath = Path.Combine(destDir, exportFileName);
            var partialPath = destPath + ".partial";
            var started = DateTimeOffset.UtcNow;
            long byteCount = 0;
            var sha256Hex = string.Empty;
            var moved = false;
            try
            {
                using (var destStream = new FileStream(partialPath, FileMode.Create, FileAccess.Write, FileShare.None))
                    (byteCount, sha256Hex) = CopyWithHash(sourceStream, destStream, ct);

                // Finding 3's missing backstop: TryReadFile has exactly this assertion (WindowsRawVolumeReader.cs
                // ~329-334) — a short read must never be handed back as a complete file just because its
                // (wrong) hash is internally consistent with the bytes actually copied.
                if (byteCount != sourceStream.Length)
                {
                    var reason = $"export produced {byteCount:N0} bytes but the source stream reports " +
                                 $"{sourceStream.Length:N0} — refusing rather than emit a truncated file " +
                                 "masquerading as complete.";
                    context.Footprint.Record(FootprintKind.Other, moduleId, $"{Sub}: {candidate.FileName} was not exported. '{candidate.FileName}' {reason}");
                    facts.Add(RefusalFact(moduleId, candidate.FileName, candidate.AbsolutePath, reason));
                }
                else
                {
                    File.Move(partialPath, destPath, overwrite: true);
                    moved = true;

                    var isHiberfil = candidate.FileName == "hiberfil.sys";
                    var isPagefile = candidate.FileName == "pagefile.sys";

                    // Shared clause composed once (see the constants' own comments for why), not
                    // duplicated per branch — the earlier version of this note carried the
                    // non-reproducibility caveat inline on the pagefile branch only.
                    var noteParts = new List<string>
                    {
                        isHiberfil
                            ? "Exported still Xpress-Huffman compressed — ForenSight does not decompress it in-" +
                              "process. Decode with hibr2bin (MoonSols Windows Memory Toolkit), Volatility3's " +
                              "windows.hibernation plugin, or mount directly via MemProcFS before analysis."
                            : "Exported raw and uncompressed — ready for direct string/keyword analysis or " +
                              "memory-carving tools.",
                        LiveAcquisitionNonReproducibilityNote,
                    };
                    if (isHiberfil || isPagefile)
                        noteParts.Add(AvSignatureDatabaseCaveat);

                    facts.Add(new Fact(moduleId, Sub, FactClassification.SystemContextMetric, new Dictionary<string, string?>
                    {
                        ["file_name"] = candidate.FileName,
                        // F2 (security audit, blocking): the REGISTRY decides which file this actually
                        // is (PagingFiles can name anything) — source_path makes the resolved path part
                        // of the evidentiary record, so a substituted/hostile PagingFiles value is
                        // visible in the fact and chain-of-custody, not hidden behind the fixed
                        // file_name literal.
                        ["source_path"] = candidate.AbsolutePath,
                        ["exported_relative_path"] = Path.Combine(ExportSubdir, exportFileName),
                        ["sha256"] = sha256Hex,
                        ["byte_count"] = byteCount.ToString(),
                        ["export_started_utc"] = started.UtcDateTime.ToString("O"),
                        ["export_completed_utc"] = DateTimeOffset.UtcNow.UtcDateTime.ToString("O"),
                        ["still_compressed"] = isHiberfil ? "true" : "false",
                        ["evidentiary_note"] = string.Join(" ", noteParts),
                    }));
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                var reason = $"export failed mid-stream ({ex.GetType().Name}: {ex.Message})";
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"{Sub}: {candidate.FileName} was not exported. '{candidate.FileName}' {reason} — the partial file was removed; nothing " +
                    "evidentiary was left behind.");
                facts.Add(RefusalFact(moduleId, candidate.FileName, candidate.AbsolutePath, reason));
            }
            finally
            {
                // The ONE cleanup path for every exit that did not reach a verified-complete Move:
                // cancellation, the short-read refusal above, the caught I/O failure, or anything else
                // (OverflowException, ObjectDisposedException, …) that escapes this try. A file that
                // exists at destPath is therefore complete by construction, never a partial write.
                if (!moved)
                {
                    try { File.Delete(partialPath); }
                    catch (Exception ex)
                    {
                        // F4 (security audit, medium): a failed delete here leaves an UNHASHED,
                        // UNLISTED file containing raw paged/hibernated memory — credentials, decrypted
                        // buffers, private keys — sitting in the case folder with no fact and no other
                        // trace. Must be discoverable from the footprint log, not just by listing the
                        // directory by hand.
                        context.Footprint.Record(FootprintKind.Other, moduleId,
                            $"{Sub}: an incomplete export file could not be deleted. Failed to remove the incomplete or refused partial export '{partialPath}' " +
                            $"({ex.GetType().Name}: {ex.Message}) — it may still contain raw memory content " +
                            "and should be located and removed manually.");
                    }
                }
            }
        }

        return facts;
    }

    /// <summary>The export file name for one candidate: disambiguated with its volume when more than
    /// one candidate shares a <c>FileName</c> (a multi-volume pagefile.sys config), so a second write
    /// never silently overwrites the first. Split out as its own pure function so the disambiguation
    /// FORMULA is directly unit-testable without a live volume/registry.</summary>
    internal static string ExportFileName(PageHibernationFilesCollector.CandidateFile candidate, int candidatesWithSameName) =>
        candidatesWithSameName > 1
            ? $"{Path.GetFileNameWithoutExtension(candidate.FileName)}-{candidate.Volume}{Path.GetExtension(candidate.FileName)}"
            : candidate.FileName;

    private static Fact RefusalFact(string moduleId, string fileName, string sourcePath, string reason) =>
        new(moduleId, Sub, FactClassification.SystemContextMetric, new Dictionary<string, string?>
        {
            ["file_name"] = fileName,
            ["source_path"] = sourcePath,
            ["export_refused_reason"] = reason,
        });

    /// <summary>Single-pass copy + SHA-256, hashed WHILE writing rather than re-read afterward — the
    /// source here is a raw-volume stream that can be multiple GB, so a second pass to hash the
    /// persisted file (the pattern <c>ImageHasher</c> uses for the RAM Acquisition module, where an
    /// external acquirer process does the writing) would double the read cost for no benefit: this
    /// collector owns the copy loop itself, so hashing inline costs nothing extra. Internal (not
    /// private) so it is directly unit-testable as the pure stream-to-stream function it is.</summary>
    internal static (long ByteCount, string Sha256Hex) CopyWithHash(Stream source, Stream destination, CancellationToken ct)
    {
        using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var buffer = new byte[CopyBufferBytes];
        long total = 0;
        int read;
        while ((read = source.Read(buffer, 0, buffer.Length)) > 0)
        {
            ct.ThrowIfCancellationRequested();
            destination.Write(buffer, 0, read);
            sha.AppendData(buffer, 0, read);
            total += read;
        }
        return (total, Convert.ToHexString(sha.GetHashAndReset()).ToLowerInvariant());
    }
}
