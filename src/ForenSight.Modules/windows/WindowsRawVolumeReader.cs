using System.Buffers.Binary;
using System.Text;
using ForenSight.Core;
using ForenSight.Modules.Common;
using ForenSight.Modules.Crossplatform;
using MFT;
using MFT.Attributes;
using MFT.Other;

namespace ForenSight.Modules.Windows;

/// <summary>
/// Windows raw-volume/sector reader — the FOUNDATION of Gateway #15 (docs/gateways/
/// filesystem-system-artifacts.md §6.2, locked). Opens <c>\\.\C:</c> read-only and reads NTFS
/// structures directly off the volume, which:
///   • bypasses Windows file locks entirely (<c>$MFT</c>, live registry hives and active EVTX are
///     unopenable through the file API on a running system — no VSS, per the Gateway #1 lock), and
///   • SATISFIES the §3 no-timestamp-mutation rule rather than merely disclosing it: a sector read
///     never routes through the file API, so no artifact's atime/mtime/ctime is touched.
///
/// This is a REUSABLE PRIMITIVE, not a collector — it registers nothing and emits no facts. Browser
/// Artifacts and File Category are also waiting on it (docs/WHATS-LEFT.md #1-1), so the
/// API is deliberately generic: "give me the bytes of this absolute Windows path" / "give me $MFT as
/// a stream".
///
/// <para><b>Contract — a null return is a FALLBACK signal, never a skip.</b> Every method returns
/// null instead of throwing. Null means "the raw path was unavailable; the caller must now take the
/// DISCLOSED standard-API path" — exactly the honest posture <c>FileCategoryEngine</c> already takes
/// for its atime caveat. Null must NEVER be read as "silently drop this artifact": §6.2 keeps the
/// standard-API route alive as a disclosed fallback, not as an optional extra. Every degrade rung
/// writes a <see cref="FootprintLog"/> entry so the report can name which route the evidence came
/// from.</para>
///
/// <para><b>No P/Invoke by design.</b> .NET's <see cref="FileStream"/> already issues
/// <c>CreateFileW</c> with the share flags a raw volume handle needs — <c>MftDeletedCollector</c>
/// proves the plain managed open works on <c>\\.\C:</c>. Adding a <c>CreateFile</c> interop layer
/// would buy nothing, and <c>FILE_FLAG_NO_BUFFERING</c> would COST something: it forces both offset
/// and length sector-alignment on every read, for no benefit at record granularity. Keeping this
/// interop-free also keeps the file portable C# — no <c>[SupportedOSPlatform]</c>/CA1416 guard is
/// needed, the OS gate is a plain early return.</para>
///
/// <para>ponytail: buffered reads via FileStream. If the later Lab-tier full-volume timeline
/// measures the read path as the bottleneck, the upgrade is a <c>CreateFile</c> P/Invoke with
/// <c>FILE_FLAG_NO_BUFFERING</c> plus sector-aligned bounce buffers — do it only against a
/// measurement, not on principle.</para>
///
/// <para>Elevation, not SeBackupPrivilege: a raw volume handle needs an ELEVATED token.
/// <c>SeBackupPrivilege</c> governs <c>FILE_FLAG_BACKUP_SEMANTICS</c> per-file opens, a different
/// technique that raw access makes unnecessary. The check is
/// <see cref="Environment.IsPrivilegedProcess"/>, the signal already used across this codebase.</para>
/// </summary>
internal sealed class WindowsRawVolumeReader : IDisposable
{
    /// <summary>Hard cap on a single reassembled file, in the spirit of <see cref="BoundedFileReader"/>:
    /// an MFT record's declared size is attacker-controlled data off a seized volume, so a record
    /// claiming a 2 TB $DATA stream must not become a 2 TB allocation. 256 MB clears every artifact
    /// this suite reads (prefetch KBs, Amcache/NTUSER low MBs, a large SOFTWARE hive ~100 MB, EVTX
    /// tens of MB) with headroom.
    /// ponytail: whole-file-into-memory with a cap. If a genuinely huge artifact ever needs reading,
    /// hand the caller <see cref="OpenRunStream"/> and let it stream instead of raising this number.</summary>
    public const long MaxFileBytes = 256L * 1024 * 1024;

    // The ScanMemo key every module sharing one volume's full $MFT index memoizes under.
    private const string ScanMemoIndexKeyPrefix = "ntfs-mft-index|";

    // Stream, not FileStream: the only reason this was ever FileStream is that TryOpen's real route
    // constructs one — every actual use (RawVolume.ReadAt, RunStream's ctor, Dispose) is plain Stream
    // API. Widened so ForTesting below can hand in a MemoryStream-backed synthetic volume.
    private readonly Stream _volume;
    private readonly NtfsBootSector _geometry;
    private readonly string _volumePath;

    // Parsed registry hives, scoped to this reader (one module run) so they are freed when the module ends.
    internal System.Collections.Concurrent.ConcurrentDictionary<string, Registry.RegistryHive> ParsedHives { get; } = new(StringComparer.OrdinalIgnoreCase);

    // Parsed ONCE per instance, never per call (the $MFT parse is the expensive part). Null +
    // _indexAttempted == true means the parse was tried and failed — do not retry it per lookup.
    private Dictionary<string, FileRecord>? _pathIndex;
    private bool _indexAttempted;

    // Entry-number -> FILE record, built alongside _pathIndex. OpenNamedStream needs this to resolve
    // $ATTRIBUTE_LIST extension records by MFT entry number (they carry no reconstructable path of
    // their own — only the base record does).
    private Dictionary<uint, FileRecord>? _entryIndex;
    private Dictionary<uint, FileRecord>? _freeDirectoryIndex;

    // The 16-cluster compression-unit assumption is disclosed once per scan, not once per artifact.
    private bool _compressionUnitDisclosed;

    // Directory-index walk (see ResolveRecord/TryWalkDirectoryIndex): each disclosed once per reader,
    // not once per lookup — a scan can probe dozens of optional paths through the same reader.
    private bool _walkUsedDisclosed;
    private bool _walkFallbackDisclosed;

    private WindowsRawVolumeReader(Stream volume, NtfsBootSector geometry, string volumePath, bool shareIndexAcrossScan = false)
    {
        _volume = volume;
        _geometry = geometry;
        _volumePath = volumePath;
        _shareIndexAcrossScan = shareIndexAcrossScan;
    }

    // Only real volumes share: every ForTesting volume is named "test-volume", so sharing by name
    // would hand one synthetic volume's index to another within the same test context.
    private readonly bool _shareIndexAcrossScan;

    /// <summary>Test-only observability: true once this reader has built the full $MFT index (via
    /// <see cref="PathIndex"/>/<see cref="BuildIndexes"/>). Lets a test prove the directory-index walk
    /// resolved or missed a lookup WITHOUT forcing that expensive build — the entire point of the
    /// walk. Not read by any non-test code.</summary>
    internal bool DebugFullIndexBuilt => _indexAttempted;

    /// <summary>Test-only: resolve a path via ONLY the directory-index walk, bypassing
    /// <see cref="ResolveRecord"/>'s "full index already built, don't bother walking" shortcut — used
    /// by the real-host equivalence test to compare the walk's answer against the full index's,
    /// independent of whichever one <see cref="ResolveRecord"/> would actually pick. Returns the FULL
    /// outcome (Resolved/NotFound/StructuralFailure + reason), not just a nullable record — a caller
    /// that collapses NotFound and StructuralFailure into the same "null" can't tell a genuine
    /// correctness miss from a safe, disclosed fallback, which is exactly the distinction the real-host
    /// test needs to fail on the first and merely report the second.</summary>
    internal DirectoryWalkResult DebugResolveViaWalkOnly(string windowsAbsolutePath) =>
        TryWalkDirectoryIndex(windowsAbsolutePath);

    /// <summary>Test-only: resolve a path via ONLY the full $MFT index (building it if not already
    /// built), for the same real-host comparison as <see cref="DebugResolveViaWalkOnly"/>.</summary>
    internal FileRecord? DebugResolveViaFullIndexOnly(string moduleId, CollectionContext context, string windowsAbsolutePath) =>
        LookupInPathIndex(moduleId, context, windowsAbsolutePath, out _);

    /// <summary>Test-only construction that bypasses the whole <see cref="TryOpen"/> degrade ladder
    /// (OS gate, elevation, volume resolution, $Boot parse) so a unit test can drive
    /// <see cref="OpenFileStream"/>/<see cref="TryResolveMetadata"/> against a synthetic in-memory
    /// volume instead of a real elevated NTFS volume — the ONLY way to prove the &gt;256 MB streaming
    /// path (Gateway #15 W8 §8.3) without a real host. Not reachable outside the test assembly
    /// (<c>InternalsVisibleTo</c>); changes no behavior of the real <see cref="TryOpen"/> path.</summary>
    internal static WindowsRawVolumeReader ForTesting(Stream volume, NtfsBootSector geometry, string? sharedVolumeName = null) =>
        sharedVolumeName is null
            ? new(volume, geometry, "test-volume")
            : new(volume, geometry, sharedVolumeName, shareIndexAcrossScan: true);

    // ---- open: the degrade ladder ---------------------------------------------------------------

    /// <summary>
    /// Open the raw volume backing <c>context.TargetPath</c>. Returns null — never throws — at every
    /// rung: wrong OS, unprivileged, no resolvable drive letter, not NTFS, or the open itself failing.
    /// Each null is footprint-disclosed. A null caller falls back to the disclosed standard-API path.
    /// </summary>
    public static WindowsRawVolumeReader? TryOpen(string moduleId, CollectionContext context)
    {
        // Rung 1 — runtime OS gate (§4: runtime, never a build-time #if). Empty/null cleanly elsewhere.
        if (context.HostOs != HostOs.Windows)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                "The disk was not read directly: this is not a Windows computer. The raw NTFS sector reader " +
                "is Windows-only; macOS/Linux artifact collection uses its own per-OS path. No handle was " +
                "opened and no error was raised.");
            return null;
        }

        // Rung 2 — elevation. Raw \\.\X: needs an elevated token (NOT SeBackupPrivilege).
        if (!Environment.IsPrivilegedProcess)
        {
            context.Footprint.Record(FootprintKind.Elevation, moduleId,
                "The disk was not read directly: Administrator rights are needed. A raw volume handle (\\\\.\\X:) requires an elevated " +
                "process token and this process is unprivileged. Re-run elevated for lock-bypassing, " +
                "atime-preserving reads of $MFT / registry hives / EVTX. Until then callers read those " +
                "artifacts through the standard file API, which cannot open locked files and may update " +
                "atime unless NtfsDisableLastAccessUpdate is set — that fallback is disclosed by the " +
                "caller, not silently skipped. No handle was opened.");
            return null;
        }

        // Rung 3 — resolve the VOLUME that actually holds the target. Ask the OS rather than reading
        // the drive letter off the path: a volume mounted as a directory ('C:\evidence-mnt') spells
        // "C" but is a different disk, and deriving \\.\C: from it opened a raw handle on the
        // EXAMINER'S boot disk and served its bytes as the evidence's (VM, 2026-08-15). The volume
        // GUID device path addresses the right disk in both cases.
        var volumePath = RawVolume.DevicePath(context.TargetPath);
        if (volumePath is null)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"The disk was not read directly: no volume was found for the target. Target " +
                $"'{context.TargetPath}'. Raw access is addressed per-volume, so a target with no " +
                "resolvable local volume (e.g. a UNC path) has no raw route; the caller falls back to " +
                "the disclosed standard-API path.");
            return null;
        }

        FileStream? volume = null;
        try
        {
            // FileShare.ReadWrite: the volume is in active use by the running OS; anything stricter
            // fails. Read-only access — no write is ever issued to the target volume (§3).
            volume = new FileStream(volumePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);

            // Rung 4 — NTFS check. The raw reader parses NTFS structures only; on FAT32/exFAT/ReFS
            // the BPB fields at these offsets mean something else entirely and would be walked as
            // garbage. Reject cleanly instead.
            var boot = RawVolume.ReadAt(volume, 0, 512);
            var geometry = boot is null ? null : NtfsBootSector.TryParse(boot);
            if (geometry is null)
            {
                volume.Dispose();
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"'{volumePath}' was not read directly: it is not an NTFS volume. It was opened and immediately closed; sector 0 is not a " +
                    "valid NTFS $Boot (wrong OEM ID or out-of-range geometry). The raw reader is NTFS-only " +
                    "in v1 (FAT32/exFAT/ReFS are not parsed), so it declined rather than misread the " +
                    "volume. The caller falls back to the disclosed standard-API path. Nothing was written.");
                return null;
            }

            context.Footprint.Record(FootprintKind.Elevation, moduleId,
                $"Opened '{volumePath}' for direct, read-only disk reading. Raw volume handle: read-only, " +
                $"FileShare.ReadWrite, elevated token; {geometry.BytesPerCluster}-byte clusters, " +
                $"{geometry.RecordSize}-byte FILE records, $MFT at LCN {geometry.MftLcn}). Sector reads " +
                "bypass the file API entirely: no artifact's atime/mtime/ctime is touched ( satisfied, " +
                "not merely disclosed) and OS file locks do not apply. No write is ever issued to the volume.");
            return new WindowsRawVolumeReader(volume, geometry, volumePath, shareIndexAcrossScan: true);
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            volume?.Dispose();
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"'{volumePath}' could not be opened for direct disk reading. {ex.GetType().Name}: {ex.Message}; " +
                "no raw handle is available. The caller falls back to the disclosed standard-API path " +
                "rather than skipping the artifact.");
            return null;
        }
    }

    // ---- $MFT ------------------------------------------------------------------------------------

    /// <summary>
    /// The volume's <c>$MFT</c> as a seekable read-only stream, reassembled across its (possibly
    /// fragmented) cluster runs. Hand this straight to the Lab-tier timeline parser
    /// (<c>new Mft(stream, recoverFromSlack)</c>) — nothing is buffered into memory. Returns null if
    /// FILE record 0 will not parse.
    /// </summary>
    public Stream? OpenMftStream()
    {
        var runs = MftDataRuns();
        if (runs is null)
            return null;
        // $MFT's own length isn't known independently of its record; the run total IS its allocated
        // size, which is what a record walker wants.
        // $MFT is fully initialized by definition — every record it covers has been written.
        //
        // Read-ahead, fixed size. MFT.Mft pulls one ~1 KiB record per Read, and every Read here is an
        // unbuffered seek + raw-device read, so the index build cost one device round trip per FILE
        // record on the volume. Measured on a GitHub windows-latest runner, whose C: carries the full
        // SDK/toolchain image: the OS Artifacts real-host run went past the 10-minute hang detector.
        // A 1 MiB window turns ~1,000 round trips into one. Still streaming, still bounded — the MFT
        // itself is never loaded whole by this stream.
        return new BufferedStream(
            OpenRunStream(runs, length: long.MaxValue, initializedLength: long.MaxValue), MftReadAheadBytes);
    }

    private const int MftReadAheadBytes = 1 << 20;

    /// <summary>
    /// Read the whole body of an absolute Windows path (e.g. <c>C:\Windows\System32\config\SYSTEM</c>)
    /// off the raw volume, bypassing any file lock and touching no timestamp. Returns null on any
    /// failure — the caller then takes its disclosed standard-API fallback.
    /// </summary>
    /// <remarks>
    /// Path resolution and record parsing are delegated to Eric Zimmerman's MIT <c>MFT</c> package
    /// per Gateway #15 §6.3 — this method only turns the resolved record's cluster runs back into
    /// bytes. Every degrade rung discloses which artifacts fell back, so a report can never imply
    /// raw-route provenance for something actually read through the file API.
    /// </remarks>
    public byte[]? TryReadFile(string moduleId, CollectionContext context, string windowsAbsolutePath)
    {
        var record = ResolveRecord(moduleId, context, windowsAbsolutePath, out var indexUnavailable);
        if (indexUnavailable)
            return null; // already disclosed once by PathIndex
        if (record is null)
        {
            RecordFallback(moduleId, context, windowsAbsolutePath,
                "no allocated $MFT record resolves to that path on this volume (the file does not exist, " +
                "or its path could not be reconstructed from the record's parent chain)");
            return null;
        }

        // $ATTRIBUTE_LIST means this file's attributes are spread over MULTIPLE FILE records, and
        // MFT.Mft does NOT merge extension records into the base record — it exposes only
        // GetDirectoryContents/GetFullParentPath. So the $DATA visible HERE would hold just the FIRST
        // fragment's cluster runs while its ActualSize reports the WHOLE file, and reassembling that
        // yields a silently TRUNCATED body presented as complete. This used to refuse outright rather
        // than be fooled; it now takes the multi-fragment route instead, which is the same machinery
        // $UsnJrnl:$J already needed — it follows the list, merges the fragments, and still refuses on
        // a VCN gap. Refusing cost more than it protected: on a real host (2026-09-02) it was why
        // Security.evtx, Windows PowerShell.evtx and Microsoft-Windows-PowerShell%4Operational.evtx
        // had NO raw route at all, and being OS-locked they had no file-API route either — the three
        // highest-value channels in the event log, empty by both routes.
        if (record.Attributes.Any(a => a.AttributeType == AttributeType.AttributeList))
            return TryReadViaAttributeList(moduleId, context, windowsAbsolutePath);

        // The unnamed $DATA stream is the file body; named streams are ADS and not what was asked for.
        var data = record.Attributes.OfType<Data>().FirstOrDefault(a => string.IsNullOrEmpty(a.Name));
        if (data is null)
        {
            RecordFallback(moduleId, context, windowsAbsolutePath,
                "its $MFT record carries no unnamed $DATA attribute");
            return null;
        }

        // Resident body: the file was small enough to live inside the MFT record itself. Already
        // bounded by the record size, so no cap check is needed.
        if (data.ResidentData is { Data: { } resident })
            return resident;

        var nonResident = data.NonResidentData;
        if (nonResident is null)
        {
            RecordFallback(moduleId, context, windowsAbsolutePath, "its $DATA attribute is neither resident nor non-resident");
            return null;
        }

        // Compressed $DATA is DECODED below (see ReadCompressed) rather than refused — that refusal is
        // what left 135 OS-locked *.evtx, Security/System/Application among them, with no route at all.
        // Everything else still refuses: EFS needs keys, and a Sparse-without-Compressed shape has not
        // been verified here. Exact equality, so a mixed flag set (Compressed|Encrypted) falls out to
        // the refusal. Reassembling the runs of any of these anyway would hand the caller
        // plausible-looking WRONG bytes, which is worse than falling back. (EZ's DataRun drops the
        // sparse marker — a sparse run arrives as offset 0 — so the attribute flag is the only
        // reliable signal, and it is checked BEFORE the runs are accumulated.)
        var isCompressed = data.AttributeDataFlag == AttributeDataFlag.Compressed;
        if (data.AttributeDataFlag != 0 && !isCompressed)
        {
            RecordFallback(moduleId, context, windowsAbsolutePath,
                $"its $DATA is {data.AttributeDataFlag} — raw cluster reassembly does not de-sparse or " +
                "decrypt, and returning the raw clusters would be silently wrong");
            return null;
        }

        // A $DATA fragment that does not start at VCN 0 is, by definition, not the head of the
        // stream — same truncation trap as $ATTRIBUTE_LIST, caught independently.
        if (nonResident.StartingVirtualClusterNumber != 0)
        {
            RecordFallback(moduleId, context, windowsAbsolutePath,
                $"its $DATA fragment starts at VCN {nonResident.StartingVirtualClusterNumber}, not 0 — " +
                "this is a continuation fragment, so the bytes before it are in another FILE record");
            return null;
        }

        var actualSize = (long)nonResident.ActualSize;
        if (actualSize < 0 || actualSize > MaxFileBytes)
        {
            RecordFallback(moduleId, context, windowsAbsolutePath,
                $"its $MFT record declares a {actualSize:N0}-byte $DATA stream, over the " +
                $"{MaxFileBytes / (1024 * 1024)}MB raw-read cap. A record's declared size is " +
                "attacker-controlled data off the seized volume, so it is refused rather than allocated");
            return null;
        }

        // Accumulate to absolute LCNs before handing them to the run stream (see AccumulateRuns).
        // For an uncompressed attribute a zero-delta run — AccumulateRuns' sparse signal — cannot
        // legitimately occur; for a compressed one it is exactly how a unit's tail padding arrives.
        var runs = AccumulateRuns(nonResident.DataRuns);
        if (runs.Count == 0)
        {
            RecordFallback(moduleId, context, windowsAbsolutePath, "its $DATA cluster-run list is empty or corrupt");
            return null;
        }

        try
        {
            if (isCompressed)
                return ReadCompressed(moduleId, context, windowsAbsolutePath, runs, actualSize, (long)nonResident.InitializedSize);

            using var stream = OpenRunStream(runs, actualSize, (long)nonResident.InitializedSize);

            // COVERAGE CHECK — the contract's load-bearing assertion. RunStream.Length is
            // min(actualSize, bytes the runs actually cover), and the ctor drops runs that fail its
            // own overflow guards, so anything short here means the runs do not describe the whole
            // file. Returning that would hand the caller a truncated body indistinguishable from a
            // complete one: neither a raw success nor a disclosed fallback, which defeats §6.2.
            if (stream.Length < actualSize)
            {
                RecordFallback(moduleId, context, windowsAbsolutePath,
                    $"its $DATA cluster runs cover only {stream.Length:N0} of the {actualSize:N0} bytes the " +
                    "record declares, so the raw route can only produce a truncated body");
                return null;
            }

            var body = BoundedFileReader.ReadAllBytesCapped(stream, MaxFileBytes);

            // Backstop: a short volume read cannot masquerade as a complete file.
            if (body.Length != actualSize)
            {
                RecordFallback(moduleId, context, windowsAbsolutePath,
                    $"the raw read returned {body.Length:N0} bytes where the record declares {actualSize:N0}");
                return null;
            }
            return body;
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
        {
            RecordFallback(moduleId, context, windowsAbsolutePath,
                $"reading its clusters off the raw volume failed ({ex.GetType().Name}: {ex.Message})");
            return null;
        }
    }

    // ---- Gateway #15 amendment W6, store-file fallback (2026-09-08 real-host round) --------------
    //
    // The catalog file confirmed on the real VM turned out to be an ALLOCATED-BUT-UNINITIALIZED
    // placeholder (InitializedSize 0 — see TryGetInitializedSize below), so VssEnumerationCollector
    // falls through to reading VSS STORE files directly. A store file is hundreds of MB to GB, so
    // neither TryReadFile (whole-file, capped at 256 MB, refuses anything larger) nor OpenFileStream
    // (uncapped streaming, meant for exporting a whole pagefile-sized file) fit "read just the 16 KB
    // header" — hence TryReadFilePrefix below, a third narrowly-scoped sibling. This mirrors the
    // existing duplication between TryReadFile and OpenFileStream in this same file (each has its own
    // refusal posture for a reason, per their own doc comments) rather than reworking either shared
    // method, which the coordinator explicitly asked not to touch this round.

    /// <summary>
    /// Read up to <paramref name="maxBytes"/> bytes from the START of an absolute Windows path's
    /// unnamed $DATA. Unlike <see cref="TryReadFile"/>, the file's TOTAL declared size is never
    /// checked against <see cref="MaxFileBytes"/> — only the amount actually read is bounded — so a
    /// multi-hundred-MB VSS store file is never refused just for being large; only its header is
    /// wanted. Unlike <see cref="OpenFileStream"/>, this never hands back an open stream: it reads the
    /// prefix eagerly and returns a byte[], the same disclosed-on-failure contract as every other
    /// targeted read here. Refuses (disclosed, never throws) on the same shapes <see cref="TryReadFile"/>
    /// refuses — Sparse/Encrypted, a non-zero starting VCN, an empty run list, a multi-fragment
    /// $ATTRIBUTE_LIST — since guessing at any of those for an unfamiliar artifact (a VSS store's
    /// internal layout is not confirmed the way $MFT/$UsnJrnl are) risks silently-wrong bytes over a
    /// disclosed empty result.
    /// </summary>
    public byte[]? TryReadFilePrefix(string moduleId, CollectionContext context, string windowsAbsolutePath, int maxBytes)
    {
        var record = ResolveRecord(moduleId, context, windowsAbsolutePath, out var indexUnavailable);
        if (indexUnavailable)
            return null; // already disclosed once by PathIndex
        if (record is null)
        {
            RecordFallback(moduleId, context, windowsAbsolutePath,
                "no allocated $MFT record resolves to that path on this volume");
            return null;
        }

        if (record.Attributes.Any(a => a.AttributeType == AttributeType.AttributeList))
        {
            RecordFallback(moduleId, context, windowsAbsolutePath,
                "its attributes span an $ATTRIBUTE_LIST (multiple FILE records) — unexpected for this " +
                "artifact and not attempted by this narrow prefix-read route");
            return null;
        }

        var data = record.Attributes.OfType<Data>().FirstOrDefault(a => string.IsNullOrEmpty(a.Name));
        if (data is null)
        {
            RecordFallback(moduleId, context, windowsAbsolutePath, "its $MFT record carries no unnamed $DATA attribute");
            return null;
        }

        if (data.ResidentData is { Data: { } resident })
            return resident.Length <= maxBytes ? resident : resident[..maxBytes];

        var nonResident = data.NonResidentData;
        if (nonResident is null)
        {
            RecordFallback(moduleId, context, windowsAbsolutePath, "its $DATA attribute is neither resident nor non-resident");
            return null;
        }

        if (data.AttributeDataFlag != 0)
        {
            RecordFallback(moduleId, context, windowsAbsolutePath,
                $"its $DATA is {data.AttributeDataFlag} — this prefix-read route does not de-sparse, " +
                "decompress or decrypt, and returning raw clusters would be silently wrong");
            return null;
        }

        if (nonResident.StartingVirtualClusterNumber != 0)
        {
            RecordFallback(moduleId, context, windowsAbsolutePath,
                $"its $DATA fragment starts at VCN {nonResident.StartingVirtualClusterNumber}, not 0 — " +
                "this is a continuation fragment, so the bytes before it are in another FILE record");
            return null;
        }

        var runs = AccumulateRuns(nonResident.DataRuns);
        if (runs.Count == 0)
        {
            RecordFallback(moduleId, context, windowsAbsolutePath, "its $DATA cluster-run list is empty or corrupt");
            return null;
        }

        try
        {
            using var stream = OpenRunStream(runs, (long)nonResident.ActualSize, (long)nonResident.InitializedSize);
            var toRead = (int)Math.Min(maxBytes, stream.Length);
            var buffer = new byte[toRead];
            var read = 0;
            while (read < toRead)
            {
                var n = stream.Read(buffer, read, toRead - read);
                if (n == 0)
                    break;
                read += n;
            }
            return read == toRead ? buffer : buffer[..read]; // a short prefix is still disclosed by its own caller comparing lengths, never masqueraded as full
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
        {
            RecordFallback(moduleId, context, windowsAbsolutePath,
                $"reading its leading clusters off the raw volume failed ({ex.GetType().Name}: {ex.Message})");
            return null;
        }
    }

    /// <summary>DIAGNOSTIC/DECISION signal, no content read: a resolved path's unnamed non-resident
    /// $DATA InitializedSize — the NTFS field that decides whether "reads back all zero" means
    /// "allocated but never written" (InitializedSize 0, reads as zero by NTFS's own semantics — not a
    /// reader defect) or "content was genuinely written and happens to be zero". Null when the path
    /// does not resolve, carries no unnamed $DATA, or the $DATA is resident (a resident attribute has
    /// no such gap by definition — the record only ever holds exactly what was written).</summary>
    internal long? TryGetInitializedSize(string moduleId, CollectionContext context, string windowsAbsolutePath)
    {
        var record = ResolveRecord(moduleId, context, windowsAbsolutePath, out _);
        if (record is null)
            return null;
        var data = record.Attributes.OfType<Data>().FirstOrDefault(a => string.IsNullOrEmpty(a.Name));
        return data?.NonResidentData is { } nr ? (long)nr.InitializedSize : null;
    }

    /// <summary>
    /// List the FILE names directly inside <paramref name="windowsAbsoluteDirectoryPath"/> (one level,
    /// not recursive) — built from the SAME $MFT path index every targeted read in this class already
    /// uses, so it costs no separate parse and needs no new directory-listing capability. This is how
    /// Gateway #15 amendment W6 enumerates VSS store files (<c>{store-GUID}{3808876b-...}</c>) without
    /// hardcoding a filename and without the SYSTEM-ACL problem a standard <c>Directory.GetFiles</c>
    /// would hit on <c>System Volume Information</c> — unlike WindowsHiveAccess.
    /// DiscloseHostRootedEnumeration's gap (Prefetch/Tasks/Run-keys build their listing from THIS
    /// PROCESS's own special folders), this walks the TARGET volume's own $MFT index, so it has no
    /// host-rooted-enumeration caveat. Returns null only when the index itself is unavailable
    /// (disclosed once by PathIndex); an empty list is a genuine "nothing there". Names are returned in
    /// the index's own NORMALIZED (upper-case) form, not the on-disk case — fine for this caller's
    /// case-insensitive suffix match, and re-resolves identically through <see cref="NormalizePath"/>
    /// on any subsequent read.
    /// </summary>
    internal IReadOnlyList<string>? ListDirectory(string moduleId, CollectionContext context, string windowsAbsoluteDirectoryPath)
    {
        var index = PathIndex(moduleId, context);
        if (index is null)
            return null; // already disclosed once by PathIndex

        var dirKey = NormalizePath(windowsAbsoluteDirectoryPath) ?? string.Empty; // null (volume root) -> empty prefix
        var prefix = dirKey.Length == 0 ? string.Empty : dirKey + "\\";

        var names = new List<string>();
        foreach (var path in index.Keys)
        {
            if (!path.StartsWith(prefix, StringComparison.Ordinal))
                continue;
            var rest = path[prefix.Length..];
            if (rest.Length == 0 || rest.Contains('\\'))
                continue; // not a direct child — either the directory's own record or a grandchild
            names.Add(rest);
        }
        return names;
    }

    // ---- arbitrary-path streaming (Gateway #15 W8, no MaxFileBytes cap) ---------------------------

    /// <summary>
    /// Open an absolute Windows path's unnamed $DATA as a seekable READ-ONLY STREAM over its raw
    /// cluster runs — <see cref="OpenMftStream"/>'s streaming shape generalized to an ARBITRARY
    /// resolved path, built for Gateway #15 W8 (docs/gateways/filesystem-system-artifacts-page-
    /// hibernation-amendment.md §8.1): <c>pagefile.sys</c>/<c>hiberfil.sys</c> routinely exceed
    /// <see cref="TryReadFile"/>'s 256 MB <see cref="MaxFileBytes"/> cap, and this streams instead of
    /// materializing a multi-GB file in memory at all.
    /// </summary>
    /// <remarks>
    /// Refusal posture on the SINGLE-record path below DIFFERS from <see cref="TryReadFile"/> on
    /// purpose: Compressed or Encrypted $DATA is refused (disclosed) rather than guessed at — that
    /// path exists to stream raw clusters directly, not to decompress, so it never attempts an LZNT1
    /// decode even for a Compressed attribute (that decode fully materializes the file in memory,
    /// which is exactly what this method exists to avoid for a large single-record file). Sparse is
    /// ALLOWED — <c>pagefile.sys</c> is commonly sparse, and <see cref="RunStream"/> already
    /// zero-fills a sparse run regardless of whether the $DATA attribute also carries the Sparse flag
    /// (permitted explicitly below, unlike <c>TryReadFile</c>'s stricter "only Compressed alone"
    /// allowance).
    ///
    /// A file whose attributes span an $ATTRIBUTE_LIST — NOT expected for any of pagefile.sys/
    /// hiberfil.sys/swapfile.sys, plain root files with no alternate data streams — delegates to
    /// <see cref="OpenNamedStream"/> instead of re-deriving its multi-fragment walk. That path does
    /// NOT share this method's refusal posture: it DECODES a Compressed multi-fragment stream (bounded
    /// to <see cref="MaxFileBytes"/> for that decode) rather than refusing it, since decoding onto a
    /// single small named stream (its one real caller, <c>$UsnJrnl:$J</c>) is a fundamentally different
    /// size class than an uncapped multi-GB stream. If one of these three files is ever found to
    /// genuinely carry an $ATTRIBUTE_LIST, this delegation's behavior — and cap — is
    /// <c>OpenNamedStream</c>'s, not this method's.
    /// </remarks>
    public Stream? OpenFileStream(string moduleId, CollectionContext context, string windowsAbsolutePath)
    {
        var record = ResolveRecord(moduleId, context, windowsAbsolutePath, out var indexUnavailable);
        if (indexUnavailable)
            return null; // already disclosed once by PathIndex
        if (record is null)
        {
            RecordFallback(moduleId, context, windowsAbsolutePath,
                "no allocated $MFT record resolves to that path on this volume");
            return null;
        }

        if (record.Attributes.Any(a => a.AttributeType == AttributeType.AttributeList))
            return OpenNamedStream(moduleId, context, windowsAbsolutePath, streamName: string.Empty)?.Stream;

        var data = record.Attributes.OfType<Data>().FirstOrDefault(a => string.IsNullOrEmpty(a.Name));
        if (data is null)
        {
            RecordFallback(moduleId, context, windowsAbsolutePath, "its $MFT record carries no unnamed $DATA attribute");
            return null;
        }

        if (data.ResidentData is { Data: { } resident })
            return new MemoryStream(resident, writable: false);

        var nonResident = data.NonResidentData;
        if (nonResident is null)
        {
            RecordFallback(moduleId, context, windowsAbsolutePath, "its $DATA attribute is neither resident nor non-resident");
            return null;
        }

        // Compressed or Encrypted refused (disclosed); Sparse explicitly allowed — see the class remarks
        // above. RunStream zero-fills a sparse run regardless of this flag, so it is not checked here.
        if ((data.AttributeDataFlag & (AttributeDataFlag.Compressed | AttributeDataFlag.Encrypted)) != 0)
        {
            RecordFallback(moduleId, context, windowsAbsolutePath,
                $"its $DATA is {data.AttributeDataFlag} — streaming raw clusters does not decompress or " +
                "decrypt, and returning the raw clusters would be silently wrong");
            return null;
        }

        if (nonResident.StartingVirtualClusterNumber != 0)
        {
            RecordFallback(moduleId, context, windowsAbsolutePath,
                $"its $DATA fragment starts at VCN {nonResident.StartingVirtualClusterNumber}, not 0 — " +
                "this is a continuation fragment, so the bytes before it are in another FILE record");
            return null;
        }

        var actualSize = (long)nonResident.ActualSize;
        if (actualSize < 0)
        {
            RecordFallback(moduleId, context, windowsAbsolutePath, "its $MFT record declares a negative $DATA size");
            return null;
        }

        // Deliberately NO MaxFileBytes check here — the entire point of this method (§8.1) is to
        // stream a file too large for TryReadFile's in-memory cap. RunStream itself never allocates
        // more than one read-buffer's worth at a time.
        var runs = AccumulateRuns(nonResident.DataRuns);
        if (runs.Count == 0)
        {
            RecordFallback(moduleId, context, windowsAbsolutePath, "its $DATA cluster-run list is empty or corrupt");
            return null;
        }

        var stream = OpenRunStream(runs, actualSize, (long)nonResident.InitializedSize);
        if (stream.Length < actualSize)
        {
            stream.Dispose();
            RecordFallback(moduleId, context, windowsAbsolutePath,
                $"its $DATA cluster runs cover only {stream.Length:N0} of the {actualSize:N0} bytes the " +
                "record declares, so the raw route can only stream a truncated body");
            return null;
        }
        return stream;
    }

    /// <summary>One resolved FILE record's metadata, with NO content read — the Live-tier fact for
    /// <c>pagefile.sys</c>/<c>hiberfil.sys</c>/<c>swapfile.sys</c> (Gateway #15 W8 §Q2: "no content is
    /// read for the Live-tier fact") comes from here, never from <see cref="OpenFileStream"/>.</summary>
    /// <param name="SizeBytes">The file's $DATA size (0 for a record with no unnamed $DATA, e.g. a
    /// directory — not expected for these three files but handled rather than thrown).</param>
    public readonly record struct FileRecordMetadata(
        long SizeBytes, DateTimeOffset? CreatedUtc, DateTimeOffset? ModifiedUtc);

    /// <summary>Resolve <paramref name="windowsAbsolutePath"/> to its $MFT record's size ($DATA) and
    /// $STANDARD_INFORMATION create/modify MACB — the same source <see cref="MftTimelineCollector"/>
    /// reads, reused rather than re-derived. Returns null when the path does not resolve on this
    /// volume (the file is absent, or this reader's $MFT index itself is unavailable — the caller
    /// already knows which via <see cref="PathIndex"/>'s own disclosure/<see cref="EntryIndex"/>).</summary>
    public FileRecordMetadata? TryResolveMetadata(string moduleId, CollectionContext context, string windowsAbsolutePath)
    {
        // Either outcome of ResolveRecord — no route at all, or a clean miss — is null here, and both
        // mean the same thing to this caller: no metadata. Only TryReadFile's caller needs to tell them
        // apart (to know whether to disclose a per-artifact fallback message).
        var record = ResolveRecord(moduleId, context, windowsAbsolutePath, out _);
        return record is null ? null : ToFileRecordMetadata(record);
    }

    /// <summary>Same as <see cref="TryResolveMetadata(string,CollectionContext,string)"/> but surfaces
    /// <c>indexUnavailable</c> — for a caller (e.g. <c>PageHibernationFilesCollector</c>) that must tell
    /// "confirmed absent" apart from "the $MFT index could not be built" WITHOUT forcing that build
    /// itself just to ask; ResolveRecord's own walk-first route answers that for free in the common case.</summary>
    public FileRecordMetadata? TryResolveMetadata(string moduleId, CollectionContext context, string windowsAbsolutePath, out bool indexUnavailable)
    {
        var record = ResolveRecord(moduleId, context, windowsAbsolutePath, out indexUnavailable);
        return record is null ? null : ToFileRecordMetadata(record);
    }

    /// <summary>The record → metadata mapping <see cref="TryResolveMetadata"/> applies, split out so
    /// it is directly unit-testable against a synthetic <see cref="FileRecord"/> without a live volume
    /// (mirrors <c>MftTimelineCollector.ToFact</c>'s identical testability rationale).</summary>
    internal static FileRecordMetadata ToFileRecordMetadata(FileRecord record)
    {
        long size = 0;
        try { size = record.IsDirectory() ? 0 : (long)record.GetFileSize(); }
        catch { /* a hostile $DATA must not kill this lookup — size stays 0, same posture as MftTimelineCollector.SizeOrNull */ }

        var si = record.Attributes.OfType<StandardInfo>().FirstOrDefault();
        return new FileRecordMetadata(size, si?.CreatedOn, si?.ContentModifiedOn);
    }

    /// <summary>Read the body of a file whose attributes span extension FILE records. The unnamed
    /// $DATA is simply the stream whose name is empty, so this delegates to
    /// <see cref="OpenNamedStream"/> — the $ATTRIBUTE_LIST-following resolver already built and
    /// real-host-verified for <c>$UsnJrnl:$J</c> — rather than growing a second copy of it.</summary>
    private byte[]? TryReadViaAttributeList(string moduleId, CollectionContext context, string windowsAbsolutePath)
    {
        var handle = OpenNamedStream(moduleId, context, windowsAbsolutePath, streamName: string.Empty);
        if (handle is null)
            return null; // already disclosed by OpenNamedStream

        using var stream = handle.Value.Stream;
        if (stream.Length > MaxFileBytes)
        {
            RecordFallback(moduleId, context, windowsAbsolutePath,
                $"its multi-record $DATA reassembles to {stream.Length:N0} bytes, over the " +
                $"{MaxFileBytes / (1024 * 1024)}MB raw-read cap");
            return null;
        }

        try
        {
            var body = BoundedFileReader.ReadAllBytesCapped(stream, MaxFileBytes);
            // Same backstop as the single-record path: a short volume read must not masquerade as a
            // complete file. OpenNamedStream already checked the runs against the declared size.
            if (body.LongLength != stream.Length)
            {
                RecordFallback(moduleId, context, windowsAbsolutePath,
                    $"the raw read of its multi-record $DATA returned {body.Length:N0} bytes where its " +
                    $"cluster runs cover {stream.Length:N0}");
                return null;
            }
            return body;
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
        {
            RecordFallback(moduleId, context, windowsAbsolutePath,
                $"reading its multi-record $DATA off the raw volume failed ({ex.GetType().Name}: {ex.Message})");
            return null;
        }
    }

    /// <summary>A resolved named-stream read: the stream itself plus the byte offset (in the stream's
    /// own logical coordinates) where the first non-sparse data begins. A caller bounding its own read
    /// (e.g. <c>UsnJrnlCollector.ReadCapped</c>) uses the offset to skip straight past a leading sparse
    /// hole instead of allocating a buffer for bytes it already knows are zero.</summary>
    public readonly record struct NamedStreamHandle(Stream Stream, long FirstNonSparseOffset);

    /// <summary>
    /// Open a NAMED alternate data stream of an absolute Windows path (e.g. Gateway #15 phase-1c's
    /// <c>$Extend\$UsnJrnl</c> file's own <c>:$J</c> stream) as a seekable read-only stream over its
    /// raw cluster runs — the $UsnJrnl-shaped sibling of <see cref="OpenMftStream"/>. Unlike
    /// <see cref="TryReadFile"/> (a bounded in-memory byte[] of the file's UNNAMED $DATA), this hands
    /// back a STREAM: a named stream like <c>$UsnJrnl:$J</c> is realistically hundreds of MB to
    /// multiple GB and must not be materialized whole here — the caller bounds its own read.
    /// </summary>
    /// <remarks>
    /// <c>$Extend\$UsnJrnl</c> ALWAYS carries an $ATTRIBUTE_LIST (its <c>:$J</c> data lives in
    /// extension FILE records, not the base record), so this follows the list rather than refusing on
    /// it — see <see cref="ResolveStreamFragments"/>. Sparse is now ALLOWED (RunStream zero-fills it);
    /// Compressed/Encrypted are still refused, since raw cluster math cannot undo either. The other
    /// refuse-rather-than-guess checks from <see cref="TryReadFile"/> still apply, adapted to a
    /// multi-fragment stream: VCN contiguity across fragments in place of a single non-zero-start
    /// check, and coverage checked against the MERGED run list.
    /// </remarks>
    public NamedStreamHandle? OpenNamedStream(string moduleId, CollectionContext context, string windowsAbsolutePath, string streamName)
    {
        var record = ResolveRecord(moduleId, context, windowsAbsolutePath, out var indexUnavailable);
        if (indexUnavailable)
            return null; // already disclosed once by PathIndex
        if (record is null)
        {
            RecordFallback(moduleId, context, windowsAbsolutePath,
                "no allocated $MFT record resolves to that path on this volume");
            return null;
        }

        var fragments = ResolveStreamFragments(moduleId, context, windowsAbsolutePath, streamName, record);
        if (fragments is null)
            return null; // already disclosed by ResolveStreamFragments

        // A single resident fragment (the only shape possible with no $ATTRIBUTE_LIST, and the common
        // case for a small named stream) — hand back its bytes directly, no run reassembly needed.
        if (fragments.Count == 1 && fragments[0].ResidentData is { Data: { } resident })
            return new NamedStreamHandle(new MemoryStream(resident, writable: false), FirstNonSparseOffset: 0);

        var tuples = new List<(ulong StartVcn, ulong EndVcn, IReadOnlyList<DataRun> DataRuns)>(fragments.Count);
        long actualSize = 0;
        long initializedSize = 0;
        var anyCompressed = false;
        foreach (var frag in fragments.OrderBy(f => f.NonResidentData?.StartingVirtualClusterNumber ?? 0))
        {
            // Encrypted still refused outright — raw cluster math cannot undo EFS. Sparse is allowed
            // (AccumulateRuns marks it and RunStream zero-fills it below) and so is Compressed, which
            // is decoded in full below rather than streamed.
            if ((frag.AttributeDataFlag & AttributeDataFlag.Encrypted) != 0)
            {
                RecordFallback(moduleId, context, windowsAbsolutePath,
                    $"its {StreamLabel(streamName)} stream is {frag.AttributeDataFlag} — raw cluster reassembly does " +
                    "not decrypt, and returning the raw clusters would be silently wrong");
                return null;
            }
            anyCompressed |= (frag.AttributeDataFlag & AttributeDataFlag.Compressed) != 0;

            var nonResident = frag.NonResidentData;
            if (nonResident is null)
            {
                RecordFallback(moduleId, context, windowsAbsolutePath,
                    $"its {StreamLabel(streamName)} stream mixes a resident fragment with non-resident ones — raw " +
                    "reassembly across extension records does not handle that");
                return null;
            }

            tuples.Add((nonResident.StartingVirtualClusterNumber, nonResident.EndingVirtualClusterNumber, nonResident.DataRuns));

            // NTFS records ActualSize/AllocatedSize/InitializedSize ONLY in the attribute instance
            // that starts at VCN 0; every extension fragment carries zero there. Taking the last
            // fragment's value therefore declared a 0-byte stream for any genuinely multi-fragment
            // $DATA — on a real host (2026-09-02) that was Windows PowerShell.evtx (492 cluster runs)
            // and Microsoft-Windows-PowerShell%4Operational.evtx (485), both refused as unreadable.
            // Fragments are ordered by StartVcn and MergeOrderedFragments requires the first at 0.
            if (nonResident.StartingVirtualClusterNumber == 0)
            {
                actualSize = (long)nonResident.ActualSize;
                initializedSize = (long)nonResident.InitializedSize;
            }
        }

        var merged = MergeOrderedFragments(tuples, out var gapAtExpectedVcn);
        if (merged is null)
        {
            // VCN-contiguity is the multi-fragment analog of TryReadFile's "starts at VCN 0" check: a
            // gap here means a fragment is MISSING (a record this parser could not resolve, or one
            // $ATTRIBUTE_LIST simply doesn't list), and splicing across it would fabricate a spliced-
            // together stream that never existed on disk. Refuse rather than guess.
            RecordFallback(moduleId, context, windowsAbsolutePath,
                $"its {StreamLabel(streamName)} stream's fragments are not contiguous in VCN space (expected the " +
                $"next fragment to start at VCN {gapAtExpectedVcn}) — refusing rather than splice a gap");
            return null;
        }

        if (actualSize < 0)
        {
            RecordFallback(moduleId, context, windowsAbsolutePath, $"its {StreamLabel(streamName)} stream declares a negative size");
            return null;
        }
        if (merged.Count == 0)
        {
            RecordFallback(moduleId, context, windowsAbsolutePath, $"its {StreamLabel(streamName)} stream's cluster-run list is empty or corrupt");
            return null;
        }

        // A compressed named stream is decoded whole into memory instead of streamed: LZNT1 is a
        // unit-at-a-time codec, and the only named stream this suite reads ($UsnJrnl:$J) is sparse,
        // never compressed — so the bounded in-memory decode is all this shape has to carry.
        if (anyCompressed)
        {
            if (actualSize > MaxFileBytes)
            {
                RecordFallback(moduleId, context, windowsAbsolutePath,
                    $"its {StreamLabel(streamName)} stream is Compressed and declares {actualSize:N0} bytes, over the " +
                    $"{MaxFileBytes / (1024 * 1024)}MB raw-read cap — decompression needs the whole stream " +
                    "in memory, so it is refused rather than allocated");
                return null;
            }
            try
            {
                var plain = ReadCompressed(moduleId, context, windowsAbsolutePath, merged, actualSize, initializedSize);
                return plain is null ? null : new NamedStreamHandle(new MemoryStream(plain, writable: false), 0);
            }
            catch (OperationCanceledException) { throw; }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
            {
                RecordFallback(moduleId, context, windowsAbsolutePath,
                    $"reading its compressed {StreamLabel(streamName)} clusters off the raw volume failed " +
                    $"({ex.GetType().Name}: {ex.Message})");
                return null;
            }
        }

        var stream = OpenRunStream(merged, actualSize, initializedSize);
        // Same coverage-check contract as TryReadFile, adapted to the MERGED list: the runs must cover
        // the WHOLE declared size across every fragment, or this would silently hand back a truncated
        // stream indistinguishable from a complete one.
        if (stream.Length < actualSize)
        {
            stream.Dispose();
            RecordFallback(moduleId, context, windowsAbsolutePath,
                $"its {StreamLabel(streamName)} stream's cluster runs cover only {stream.Length:N0} of the {actualSize:N0} " +
                "declared bytes — the raw route can only produce a truncated body");
            return null;
        }
        return new NamedStreamHandle(stream, stream.FirstNonSparseOffset);
    }

    /// <summary>Resolve every fragment of a NAMED stream attribute: the base record's own matching
    /// <c>Data</c> attribute when there is no $ATTRIBUTE_LIST, or every extension-record <c>Data</c>
    /// attribute the list references when there is. Returns null (already disclosed) if a referenced
    /// extension record cannot be resolved.</summary>
    /// <remarks>
    /// Real-host verification (2026-08-21) found EZ's own decode of an $ATTRIBUTE_LIST's content —
    /// <c>AttributeList.AttributeInformations</c> — EMPTY against a genuine 136-byte RESIDENT list
    /// with real '$J' entries. <c>AttributeList</c> exposes <c>ContentOffset</c>/
    /// <c>AttributeContentLength</c> (confirmed correct — they diagnosed exactly this) but never the
    /// underlying content bytes (its one constructor takes <c>rawBytes</c> and does not retain them),
    /// so this hand-parses the list's raw content off a FRESH read of the base record
    /// (<see cref="TryResolveViaHandParsedAttributeList"/>) rather than trust
    /// <c>AttributeInformations</c>. The EZ walk is kept as a fallback only for the one shape not
    /// hand-decoded — a NON-resident list (see <see cref="FindAttributeListContent"/>) — so a future
    /// EZ fix or an untested shape still degrades to something rather than nothing.
    /// </remarks>
    private List<Data>? ResolveStreamFragments(string moduleId, CollectionContext context,
        string windowsAbsolutePath, string streamName, FileRecord record)
    {
        var attributeList = record.Attributes.OfType<AttributeList>().FirstOrDefault();
        if (attributeList is null)
        {
            var data = record.Attributes.OfType<Data>().FirstOrDefault(a => string.Equals(a.Name ?? string.Empty, streamName, StringComparison.Ordinal));
            if (data is null)
            {
                RecordFallback(moduleId, context, windowsAbsolutePath, $"its $MFT record carries no {StreamLabel(streamName)} data stream");
                return null;
            }
            return new List<Data> { data };
        }

        var handParsed = TryResolveViaHandParsedAttributeList(moduleId, context, windowsAbsolutePath, streamName, record, out bool attempted);
        // attempted == true means the hand-parse got real content and made a FINAL call (success or a
        // disclosed refusal) — do NOT also try EZ's AttributeInformations, which is confirmed broken
        // for exactly this shape and would just re-fail with a less informative message.
        if (attempted)
            return handParsed;

        return ResolveViaEzAttributeInformations(moduleId, context, windowsAbsolutePath, streamName, attributeList);
    }

    /// <summary>Hand-parse the base record's OWN $ATTRIBUTE_LIST content (re-read fresh off the raw
    /// volume — see the class remarks on <see cref="ResolveStreamFragments"/> for why EZ's decode
    /// can't be trusted here) into (type, name, MFT entry) entries, then resolve every entry naming
    /// <paramref name="streamName"/> through <see cref="ResolveFragmentsFromEntries"/> — the SAME
    /// per-entry resolution the EZ-sourced path uses, since extension records themselves parse fine
    /// through EZ (the bug is isolated to <c>AttributeList</c>'s own content decode, not general
    /// attribute parsing). <paramref name="attempted"/> is false only when the hand-parse could not
    /// even get content (e.g. a non-resident list, not decoded here) — the caller then tries the EZ
    /// path instead of treating that as a final answer.</summary>
    private List<Data>? TryResolveViaHandParsedAttributeList(string moduleId, CollectionContext context,
        string windowsAbsolutePath, string streamName, FileRecord record, out bool attempted)
    {
        attempted = false;
        var raw = ReadRawFileRecord(record.EntryNumber);
        if (raw is null || MftDeletedCollector.ParseRecord(raw, record.EntryNumber) is null)
            return null; // couldn't even re-read/fix up the base record — let the EZ path have a try

        var content = FindAttributeListContent(raw, out bool resident, out int declaredContentLength);
        if (content is null)
            return null; // non-resident list (not hand-decoded) or malformed bounds — let the EZ path have a try

        attempted = true;
        var entries = ParseAttributeListEntries(content);
        var matches = entries.Where(e => e.AttributeType == 0x80 && string.Equals(e.Name, streamName, StringComparison.Ordinal))
            .Select(e => e.MftEntryNumber).ToList();
        if (matches.Count == 0)
        {
            var namesSeen = entries.Select(e => string.IsNullOrEmpty(e.Name) ? "(unnamed)" : e.Name).Distinct().ToList();
            RecordFallback(moduleId, context, windowsAbsolutePath,
                $"its $ATTRIBUTE_LIST carries no {StreamLabel(streamName)} stream entries — the hand-parsed list " +
                $"parsed to {entries.Count} entr{(entries.Count == 1 ? "y" : "ies")} naming " +
                $"[{string.Join(", ", namesSeen)}], and the list attribute itself is " +
                $"{(resident ? "RESIDENT" : "NON-RESIDENT")} (declared content length {declaredContentLength:N0} bytes)");
            return null;
        }
        return ResolveFragmentsFromEntries(moduleId, context, windowsAbsolutePath, streamName, matches);
    }

    /// <summary>Fallback: EZ's own <c>AttributeList.AttributeInformations</c> decode, kept only for the
    /// one shape the hand-parse doesn't attempt (a non-resident list). Confirmed unreliable for a
    /// resident one (real-host, see <see cref="ResolveStreamFragments"/>'s remarks) — do not expect
    /// this to succeed where the hand-parse already gave up.</summary>
    private List<Data>? ResolveViaEzAttributeInformations(string moduleId, CollectionContext context,
        string windowsAbsolutePath, string streamName, AttributeList attributeList)
    {
        var entryNumbers = new List<uint>();
        foreach (var info in attributeList.AttributeInformations)
        {
            if (!string.Equals(info.Name, streamName, StringComparison.Ordinal))
                continue;
            if (info.EntryInfo is not { } entryInfo)
            {
                RecordFallback(moduleId, context, windowsAbsolutePath,
                    $"its $ATTRIBUTE_LIST names a {StreamLabel(streamName)} entry with no entry-info to resolve it by");
                return null;
            }
            entryNumbers.Add(entryInfo.MftEntryNumber);
        }
        if (entryNumbers.Count == 0)
        {
            // Name what the list actually held: "no $J entries" is indistinguishable between a volume
            // that genuinely has none and a parser that read the list wrong (exactly what happened
            // here — see ResolveStreamFragments's remarks).
            var seen = attributeList.AttributeInformations
                .Select(i => string.IsNullOrEmpty(i.Name) ? "(unnamed)" : i.Name).Distinct().ToList();
            RecordFallback(moduleId, context, windowsAbsolutePath,
                $"its $ATTRIBUTE_LIST carries no {StreamLabel(streamName)} stream entries — the EZ-decoded list " +
                $"parsed to {attributeList.AttributeInformations.Count} entr(ies) naming [{string.Join(", ", seen)}], " +
                $"and the list attribute itself is {(attributeList.IsResident ? "RESIDENT" : "NON-RESIDENT")} " +
                $"(declared content length {attributeList.AttributeContentLength:N0} bytes). A hand-parse of the " +
                "same list was already tried first and could not get usable content either (this reader's " +
                "own non-resident-attribute-list gap, not a property of the volume)");
            return null;
        }
        return ResolveFragmentsFromEntries(moduleId, context, windowsAbsolutePath, streamName, entryNumbers);
    }

    /// <summary>Resolve a list of MFT entry numbers (already filtered to <paramref name="streamName"/>,
    /// from either the hand-parsed or EZ-decoded $ATTRIBUTE_LIST) to their extension records' matching
    /// <c>Data</c> attribute via <see cref="_entryIndex"/>. Shared by both sources: an extension
    /// record's own attributes parse fine through EZ regardless of which route found its entry number
    /// — the confirmed EZ bug is isolated to decoding the LIST's content, not to general attribute
    /// parsing. Dedupes entry numbers (one may legitimately point back at the base record itself).
    /// Returns null (disclosed) if any referenced record or its data attribute cannot be found.</summary>
    private List<Data>? ResolveFragmentsFromEntries(string moduleId, CollectionContext context,
        string windowsAbsolutePath, string streamName, IEnumerable<uint> entryNumbers)
    {
        var fragments = new List<Data>();
        var seen = new HashSet<uint>();
        foreach (var entryNumber in entryNumbers)
        {
            if (!seen.Add(entryNumber))
                continue; // one entry may legitimately point back at the base record itself
            var extRecord = ResolveExtensionRecord(entryNumber);
            if (extRecord is null)
            {
                RecordFallback(moduleId, context, windowsAbsolutePath,
                    $"its $ATTRIBUTE_LIST references FILE record {entryNumber} for the {StreamLabel(streamName)} " +
                    "stream, which was not found in this volume's $MFT");
                return null;
            }
            var extData = extRecord.Attributes.OfType<Data>().FirstOrDefault(a => string.Equals(a.Name ?? string.Empty, streamName, StringComparison.Ordinal));
            if (extData is null)
            {
                RecordFallback(moduleId, context, windowsAbsolutePath,
                    $"its $ATTRIBUTE_LIST references FILE record {entryNumber} for the {StreamLabel(streamName)} " +
                    "stream, but that record carries no such data attribute");
                return null;
            }
            fragments.Add(extData);
        }
        return fragments;
    }

    /// <summary>Resolve one $MFT entry number to its FILE record without requiring the whole
    /// <see cref="_entryIndex"/> to have been built — the directory-index walk's $ATTRIBUTE_LIST
    /// sibling needs exactly one extension record, not the whole table. Prefers
    /// <see cref="_entryIndex"/> when it already exists (e.g. another lookup forced the full build);
    /// otherwise reads and fixup-corrects that one record directly off the raw volume. Never throws —
    /// any parse failure degrades to null, same as a genuinely missing entry.</summary>
    private FileRecord? ResolveExtensionRecord(uint entryNumber)
    {
        if (_entryIndex is not null)
            return _entryIndex.TryGetValue(entryNumber, out var indexed) ? indexed : null;

        var raw = ReadRawFileRecord(entryNumber);
        if (raw is null || !TryFixupRecord(raw, out _) || !IsRecordInUse(raw))
            return null;
        try { return new FileRecord(raw, (int)((long)entryNumber * _geometry.RecordSize), recoverFromSlack: false); }
        catch (OperationCanceledException) { throw; }
        catch { return null; }
    }

    /// <summary>Read raw FILE record <paramref name="entryNumber"/> off the reassembled $MFT stream —
    /// record N lives at byte offset <c>N * RecordSize</c>. Returns null (never throws) on any bounds
    /// or short-read failure. Callers still need <see cref="MftDeletedCollector.ParseRecord"/> to
    /// validate the "FILE" magic and apply the update-sequence fixup before trusting the bytes.</summary>
    private byte[]? ReadRawFileRecord(uint entryNumber)
    {
        // Unbuffered: OpenMftStream's 1 MiB read-ahead made every single-record read a 1 MiB device read.
        var runs = MftDataRuns();
        if (runs is null)
            return null;
        using var mftStream = OpenRunStream(runs, length: long.MaxValue, initializedLength: long.MaxValue);
        long offset = (long)entryNumber * _geometry.RecordSize;
        if (offset < 0 || offset + _geometry.RecordSize > mftStream.Length)
            return null;
        mftStream.Seek(offset, SeekOrigin.Begin);
        var buf = new byte[_geometry.RecordSize];
        int read = 0;
        while (read < buf.Length)
        {
            int n = mftStream.Read(buf, read, buf.Length - read);
            if (n <= 0)
                break;
            read += n;
        }
        return read == buf.Length ? buf : null;
    }

    /// <summary>Locate the (at most one) $ATTRIBUTE_LIST (type <c>0x20</c>) attribute on a fixup-
    /// corrected FILE record and return its CONTENT bytes. Only the RESIDENT case is hand-decoded —
    /// the real-host case that motivated this (see <see cref="ResolveStreamFragments"/>'s remarks) was
    /// a 136-byte resident list, and NTFS keeps small lists resident. A non-resident list falls through
    /// to null so the caller can try the EZ-based path instead of guessing at undecoded run data.</summary>
    private static byte[]? FindAttributeListContent(byte[] fixedUpRecord, out bool resident, out int declaredContentLength)
    {
        resident = false;
        declaredContentLength = 0;
        if (fixedUpRecord.Length < 0x16)
            return null;
        int pos = BinaryPrimitives.ReadUInt16LittleEndian(fixedUpRecord.AsSpan(0x14, 2));
        while (pos + 8 <= fixedUpRecord.Length)
        {
            uint type = BinaryPrimitives.ReadUInt32LittleEndian(fixedUpRecord.AsSpan(pos, 4));
            if (type == 0xFFFFFFFF)
                break;
            int attrLen = (int)BinaryPrimitives.ReadUInt32LittleEndian(fixedUpRecord.AsSpan(pos + 4, 4));
            if (attrLen <= 0 || pos + attrLen > fixedUpRecord.Length)
                break; // corrupt declared length — refuse rather than loop past the record

            if (type == 0x20) // $ATTRIBUTE_LIST
            {
                bool nonResident = fixedUpRecord[pos + 8] != 0;
                resident = !nonResident;
                var attr = fixedUpRecord.AsSpan(pos, attrLen);
                if (!nonResident)
                {
                    if (attr.Length < 0x18)
                        return null;
                    int contentLen = (int)BinaryPrimitives.ReadUInt32LittleEndian(attr.Slice(0x10, 4));
                    int contentOffset = BinaryPrimitives.ReadUInt16LittleEndian(attr.Slice(0x14, 2));
                    declaredContentLength = contentLen;
                    if (contentLen < 0 || contentOffset < 0 || contentOffset + contentLen > attr.Length)
                        return null;
                    return attr.Slice(contentOffset, contentLen).ToArray();
                }
                // ponytail: non-resident $ATTRIBUTE_LIST content isn't hand-decoded — not observed on a
                // real host (the one seen was 136B resident). Add a DecodeDataRuns + cluster read here
                // (mirroring FindNamedNonResidentData-style logic) if a real volume ever shows one.
                if (attr.Length >= 0x38)
                    declaredContentLength = (int)Math.Clamp(BinaryPrimitives.ReadInt64LittleEndian(attr.Slice(0x30, 8)), 0, int.MaxValue);
                return null;
            }
            pos += attrLen;
        }
        return null;
    }

    /// <summary>One decoded $ATTRIBUTE_LIST entry: which attribute type, its name (empty for unnamed
    /// attributes like $STANDARD_INFORMATION), the low-48-bit MFT entry number of the FILE record
    /// actually holding that attribute instance, and that record's SEQUENCE at the time the list entry
    /// was written (the base file reference's top 16 bits) — needed to tell a still-valid extension
    /// record from one whose slot was reused since (the directory-attribute-list walk's own version of
    /// the $I30 index's stale-entry check).</summary>
    internal readonly record struct AttributeListEntry(uint AttributeType, string Name, uint MftEntryNumber, ushort BaseSequence);

    /// <summary>Hand-parse a $ATTRIBUTE_LIST attribute's CONTENT bytes into its entries, per the
    /// documented ATTRIBUTE_LIST_ENTRY layout: type(4) @0x00, entry length(2) @0x04, name length in
    /// chars(1) @0x06, name offset(1) @0x07, starting VCN(8) @0x08, base file reference(8, low 48 bits
    /// = MFT entry)(8) @0x10, attribute id(2) @0x18, name (UTF-16) @0x1A if present. Walks by each
    /// entry's own declared length, bounds-checked; a zero/absurd length refuses (stops) rather than
    /// loops — this is the EZ <c>AttributeList.AttributeInformations</c> replacement, see
    /// <see cref="ResolveStreamFragments"/>'s remarks for why EZ's own decode can't be trusted.</summary>
    internal static List<AttributeListEntry> ParseAttributeListEntries(ReadOnlySpan<byte> content)
    {
        var entries = new List<AttributeListEntry>();
        int pos = 0;
        while (pos + 8 <= content.Length)
        {
            uint attrType = BinaryPrimitives.ReadUInt32LittleEndian(content.Slice(pos, 4));
            ushort entryLength = BinaryPrimitives.ReadUInt16LittleEndian(content.Slice(pos + 4, 2));
            if (entryLength < 0x1A || pos + entryLength > content.Length)
                break; // zero/absurd/out-of-bounds entry length — refuse rather than loop
            byte nameLenChars = content[pos + 6];
            byte nameOffset = content[pos + 7];
            ulong baseRef = BinaryPrimitives.ReadUInt64LittleEndian(content.Slice(pos + 0x10, 8));
            uint mftEntryNumber = (uint)(baseRef & 0x0000_FFFF_FFFF_FFFF); // low 48 bits, same convention used throughout this suite
            ushort baseSequence = (ushort)(baseRef >> 48);
            string name = string.Empty;
            if (nameLenChars > 0 && pos + nameOffset + nameLenChars * 2 <= pos + entryLength)
                name = Encoding.Unicode.GetString(content.Slice(pos + nameOffset, nameLenChars * 2));
            entries.Add(new AttributeListEntry(attrType, name, mftEntryNumber, baseSequence));
            pos += entryLength;
        }
        return entries;
    }

    /// <summary>Accumulate one attribute's EZ <c>DataRun</c> list into absolute (length, LCN) pairs.
    /// EZ exposes <c>ClusterOffset</c> as the raw signed delta from the previous run's LCN — but it
    /// DROPS the sparse marker, so an NTFS sparse run (encoded with a zero-size offset field) arrives
    /// indistinguishable from "delta 0" unless caught here. NTFS never encodes a real run at a zero
    /// delta (two runs at the same LCN is physically meaningless, and a first run at LCN 0 would be
    /// the boot sector), so <c>ClusterOffset == 0</c> is treated as sparse and given RunStream's
    /// negative-LCN zero-fill sentinel rather than accumulated as a real cluster.</summary>
    internal static List<(long LengthClusters, long StartLcn)> AccumulateRuns(IReadOnlyList<DataRun> dataRuns)
    {
        var runs = new List<(long LengthClusters, long StartLcn)>(dataRuns.Count);
        long lcn = 0;
        foreach (var run in dataRuns)
        {
            if (run.ClusterOffset == 0)
            {
                runs.Add(((long)run.ClustersInRun, -1)); // sparse — RunStream zero-fills a negative StartLcn
                continue;
            }
            lcn += run.ClusterOffset;
            if (lcn < 0)
                break; // corrupt run list — stop rather than seek to a negative volume offset
            runs.Add(((long)run.ClustersInRun, lcn));
        }
        return runs;
    }

    /// <summary>Concatenate ALREADY-ORDERED (by StartVcn) $ATTRIBUTE_LIST fragments' accumulated LCN
    /// runs into one list, refusing (returns null) on any VCN gap between fragments — each fragment's
    /// own DataRuns reset their LCN delta from 0 (a separate NTFS attribute instance), unlike the
    /// VCN space they jointly cover, which must be contiguous or a fragment is silently missing. Pure
    /// function over plain tuples (no EZ FileRecord/AttributeList needed) so this merge/contiguity
    /// math is unit-testable without a real $MFT.</summary>
    internal static List<(long LengthClusters, long StartLcn)>? MergeOrderedFragments(
        IReadOnlyList<(ulong StartVcn, ulong EndVcn, IReadOnlyList<DataRun> DataRuns)> orderedFragments,
        out ulong? gapAtExpectedVcn)
    {
        gapAtExpectedVcn = null;
        var merged = new List<(long LengthClusters, long StartLcn)>();
        ulong expectedVcn = 0;
        foreach (var frag in orderedFragments)
        {
            if (frag.StartVcn != expectedVcn)
            {
                gapAtExpectedVcn = expectedVcn;
                return null;
            }
            merged.AddRange(AccumulateRuns(frag.DataRuns));
            expectedVcn = frag.EndVcn + 1;
        }
        return merged;
    }

    // ---- single-path resolution: directory-index walk before the whole-$MFT parse -----------------
    //
    // Measured on a real Windows 11 ARM64 host (118 GB NTFS, 353k FILE records): resolving ONE hive
    // path via PathIndex/BuildIndexes cost 66.5s reading $MFT + 26.4s parsing it — 93s so that OS
    // Metrics or Document Text Home Discovery could open 3-4 registry hives. Every module paid that
    // once per scan (ScanMemo memoizes it for the REST of the scan, not the first caller), and every
    // xUnit test that builds a fresh CollectionContext paid it again — the Windows CI job's slowest
    // tests were exactly this.
    //
    // The fix walks $I30 from the volume root one path component at a time, the same way `dir` would,
    // instead of parsing every FILE record on the volume up front. It is strictly a SPEED change:
    // every structural uncertainty (a directory shape this walk does not parse, a corrupt block, a
    // stale index entry) falls back to the untouched full-index route, so correctness never regresses
    // — see TryWalkDirectoryIndex's remarks for exactly which shapes those are.

    /// <summary>Resolve one absolute Windows path to its $MFT FILE record — the single choke point
    /// every targeted read in this class routes through instead of touching <see cref="PathIndex"/>
    /// directly. Tries <see cref="TryWalkDirectoryIndex"/> first; only builds the full index when the
    /// walk cannot answer for certain, or when the full index already exists (this instance already
    /// built it, or a shared scan memo did) and reusing it is strictly cheaper than walking again.
    /// </summary>
    /// <param name="indexUnavailable">True when there is no route to this path at all — the full
    /// index was needed and could not be built. Already disclosed by <see cref="PathIndex"/>; the
    /// caller returns null without a further disclosure. False for every other outcome, including a
    /// clean "not found" — most callers here probe several optional paths, and a miss is not a
    /// failure.</param>
    private FileRecord? ResolveRecord(string moduleId, CollectionContext context, string windowsAbsolutePath, out bool indexUnavailable)
    {
        // The full index already exists (this reader already built it, or another module sharing this
        // scan's volume did) — PathIndex returns it without reparsing, so just use it. Walking again
        // would only cost more for no benefit once the whole table is already in memory.
        if (_indexAttempted || (_shareIndexAcrossScan && context.ScanMemo.TryGetValue(ScanMemoIndexKeyPrefix + _volumePath, out var memo) && memo.IsValueCreated))
            return LookupInPathIndex(moduleId, context, windowsAbsolutePath, out indexUnavailable);

        DirectoryWalkResult walk;
        try
        {
            walk = TryWalkDirectoryIndex(windowsAbsolutePath);
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex)
        {
            // Attacker-controlled data off a seized volume drives this walk — a hostile/corrupt
            // directory must degrade to the full-index fallback, never throw out of this reader.
            walk = new DirectoryWalkResult(DirectoryWalkOutcome.StructuralFailure, null,
                $"the walk raised {ex.GetType().Name}: {ex.Message}");
        }

        if (walk.Outcome != DirectoryWalkOutcome.StructuralFailure)
        {
            if (!_walkUsedDisclosed)
            {
                _walkUsedDisclosed = true;
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"Files on '{_volumePath}' are located one path at a time. Single paths are resolved by walking the NTFS " +
                    "directory index ($I30) from the volume root, one path component at a time, instead " +
                    "of parsing every FILE record on the volume up front. The full $MFT index is built " +
                    "only if a lookup hits a directory shape this walk does not handle.");
            }
            indexUnavailable = false;
            return walk.Record; // Resolved -> the record; NotFound -> null, no index build needed
        }

        if (!_walkFallbackDisclosed)
        {
            _walkFallbackDisclosed = true;
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"The quick file lookup on '{_volumePath}' was replaced by a full scan of the file table. The directory-index walk fell back to building the " +
                $"full $MFT index ({walk.Reason}). Every single-path lookup this run pays the full parse " +
                "from here on; correctness is unaffected, only the speed benefit of the targeted walk is " +
                "lost for this volume.");
        }
        return LookupInPathIndex(moduleId, context, windowsAbsolutePath, out indexUnavailable);
    }

    /// <summary>The pre-existing whole-index lookup, unchanged: build (or reuse) the full $MFT index
    /// via <see cref="PathIndex"/> and look the path up in it.</summary>
    private FileRecord? LookupInPathIndex(string moduleId, CollectionContext context, string windowsAbsolutePath, out bool indexUnavailable)
    {
        var index = PathIndex(moduleId, context);
        if (index is null)
        {
            indexUnavailable = true;
            return null;
        }
        indexUnavailable = false;
        var key = NormalizePath(windowsAbsolutePath);
        return key is not null && index.TryGetValue(key, out var record) ? record : null;
    }

    /// <summary>internal, not private: <see cref="DebugResolveViaWalkOnly"/> hands the whole outcome to
    /// the real-host equivalence test, which must distinguish a genuine miss from a disclosed, safe
    /// fallback.</summary>
    internal enum DirectoryWalkOutcome { Resolved, NotFound, StructuralFailure }

    internal readonly record struct DirectoryWalkResult(DirectoryWalkOutcome Outcome, FileRecord? Record, string? Reason);

    /// <summary>
    /// Resolve one absolute path by walking the NTFS directory index ($I30) from the volume root
    /// (FILE record 5), one path component at a time — the targeted alternative to
    /// <see cref="BuildIndexes"/>'s whole-$MFT parse. A LINEAR SCAN of every LIVE INDX block in a
    /// directory's $INDEX_ALLOCATION, rather than a proper B+-tree descent by collation order, is
    /// deliberate: every directory this suite reads is small enough that the difference is noise.
    /// </summary>
    /// <remarks>
    /// Returns <see cref="DirectoryWalkOutcome.StructuralFailure"/> the moment anything is outside what
    /// this walk parses — a compressed/encrypted $INDEX_ALLOCATION, a missing/non-decodable
    /// $BITMAP:$I30, a non-resident directory $ATTRIBUTE_LIST, an "INDX"-signed block whose
    /// update-sequence fixup fails, two live candidates both genuinely naming this directory as their
    /// parent, or a candidate whose own $FILE_NAME could not be verified because ITS $FILE_NAME lives in
    /// an extension record this safety check does not chase — so the caller falls back to the full index
    /// rather than silently under-resolving or misattributing. A directory whose $INDEX_ROOT/
    /// $INDEX_ALLOCATION/$BITMAP are split across extension records via its OWN resident
    /// $ATTRIBUTE_LIST is followed, not refused (real-host C:\Windows\System32-shaped directories do
    /// this). A directory that parses CLEANLY with the wanted name simply absent returns
    /// <see cref="DirectoryWalkOutcome.NotFound"/> instead: most callers here probe several optional
    /// paths, and forcing the full build on every miss would erase the entire saving this exists for.
    /// </remarks>
    private DirectoryWalkResult TryWalkDirectoryIndex(string windowsAbsolutePath)
    {
        var components = SplitComponents(windowsAbsolutePath);
        if (components is null || components.Length == 0)
            return new DirectoryWalkResult(DirectoryWalkOutcome.NotFound, null, null); // the volume root itself is never a lookup target

        var dirEntry = RootDirectoryEntry;
        var dirRaw = ReadRawFileRecord(dirEntry);
        if (dirRaw is null)
            return Structural($"could not read the root directory's FILE record ({RootDirectoryEntry})");
        if (!TryFixupRecord(dirRaw, out var rootFixupReason))
            return Structural(rootFixupReason!);

        for (var i = 0; i < components.Length; i++)
        {
            var name = components[i];
            var candidates = TryFindChildInDirectory(dirRaw, dirEntry, name, out var structuralReason);
            if (structuralReason is not null)
                return Structural(structuralReason);

            FileRecord? accepted = null;
            byte[]? acceptedRaw = null;
            var acceptedEntry = 0u;

            // B1/B2 safety net: every candidate this directory's index names for `name` is tried, not
            // just the first — a stale entry (freed block ahead of the live one, or a slot since reused
            // for something else) does not end the search while later candidates remain. Only a
            // completed scan with no valid match is a clean miss.
            foreach (var candidate in candidates)
            {
                var rawOriginal = ReadRawFileRecord(candidate.EntryNumber);
                if (rawOriginal is null)
                    return Structural($"the directory index names FILE record {candidate.EntryNumber} for " +
                        $"'{name}' but it could not be read off the volume");

                // M1: EZ's FileRecord constructor applies its OWN fixup, so it needs the UNFIXED bytes —
                // handing it the already-fixed buffer re-applies the fixup and reports FixupOk=false.
                var unfixed = (byte[])rawOriginal.Clone();
                if (!TryFixupRecord(rawOriginal, out var childFixupReason))
                    return Structural(childFixupReason!);
                var fixedRaw = rawOriginal;

                if (ReadRecordSequence(fixedRaw) != candidate.SequenceNumber || !IsRecordInUse(fixedRaw))
                    continue; // stale index entry (reused slot, or no longer in use) — try the next candidate

                FileRecord ezRecord;
                try { ezRecord = new FileRecord(unfixed, (int)((long)candidate.EntryNumber * _geometry.RecordSize), recoverFromSlack: false); }
                catch (OperationCanceledException) { throw; }
                catch { continue; } // would not parse — treat as stale rather than trust an unreadable candidate

                // The safety net that makes B2 impossible even with a wrong/absent $BITMAP: only accept
                // a candidate whose OWN $FILE_NAME actually names THIS directory as its parent and
                // carries THIS name. A stale entry pointing at a record since reused (same slot, same
                // sequence — rename/move keeps both) fails this and is skipped, never misattributed.
                var namesThisChild = NameAttributes(ezRecord).Any(fi =>
                    fi.ParentMftRecord is { } parent && parent.MftEntryNumber == dirEntry &&
                    string.Equals(fi.FileName, name, StringComparison.OrdinalIgnoreCase));
                if (!namesThisChild)
                {
                    // A candidate that carries its OWN $ATTRIBUTE_LIST may keep its $FILE_NAME in an
                    // extension record this check never reads (EZ's FileRecord only sees the base
                    // record's own attributes) — "no match" there is INCONCLUSIVE, not stale, and
                    // treating it as stale would turn a real file into a false NotFound (the class of
                    // bug the real-host equivalence test exists to catch). Bail to the full index rather
                    // than guess.
                    if (ezRecord.Attributes.OfType<AttributeList>().Any())
                        return Structural($"FILE record {candidate.EntryNumber} for '{name}' carries its own " +
                            "$ATTRIBUTE_LIST and none of its base record's $FILE_NAME attributes verify it — " +
                            "its real name may live in an extension record this safety check does not follow");
                    continue; // genuinely stale: this record's own $FILE_NAME set doesn't name this child
                }

                if (accepted is not null)
                    return Structural($"'{name}' names more than one live FILE record in this directory " +
                        $"({acceptedEntry} and {candidate.EntryNumber}) — ambiguous, not walked");

                accepted = ezRecord;
                acceptedRaw = fixedRaw;
                acceptedEntry = candidate.EntryNumber;
            }

            if (accepted is null)
                return new DirectoryWalkResult(DirectoryWalkOutcome.NotFound, null, null);

            var isLastComponent = i == components.Length - 1;
            if (isLastComponent)
            {
                // M2: BuildPathIndex (the full-index route) never keys a directory under its own path —
                // only files — so the walk must agree: a last component that IS a directory is a clean
                // miss here too, not a resolve of the directory's own FILE record.
                if (accepted.IsDirectory())
                    return new DirectoryWalkResult(DirectoryWalkOutcome.NotFound, null, null);
                return new DirectoryWalkResult(DirectoryWalkOutcome.Resolved, accepted, null);
            }

            if (!accepted.IsDirectory())
                return new DirectoryWalkResult(DirectoryWalkOutcome.NotFound, null, null); // the path treats a file as a directory

            dirEntry = acceptedEntry;
            dirRaw = acceptedRaw!;
        }

        return Structural("unreachable — components.Length > 0 always returns from inside the loop");

        static DirectoryWalkResult Structural(string reason) => new(DirectoryWalkOutcome.StructuralFailure, null, reason);
    }

    /// <summary>The $I30-named index attributes found on ONE FILE record (base or extension): the
    /// $INDEX_ROOT content, the raw (still-attribute-headered) $INDEX_ALLOCATION bytes, the $BITMAP
    /// content if resident or its raw attribute bytes if not, and whether this record ALSO carries its
    /// own $ATTRIBUTE_LIST (an extension record with a nested list is a shape this walk refuses, not
    /// something it chases further).</summary>
    private readonly record struct I30ScanResult(
        byte[]? IndexRootContent, byte[]? IndexAllocationAttribute,
        byte[]? BitmapResidentContent, byte[]? BitmapNonResidentAttribute, bool HasAttributeList);

    /// <summary>Hand-scan one fixup-corrected FILE record's attributes for every $I30-named
    /// $INDEX_ROOT/$INDEX_ALLOCATION/$BITMAP instance IT carries directly (never follows an
    /// $ATTRIBUTE_LIST itself — the caller does that, over possibly several records). Hand-parsed
    /// rather than via MFT.Attributes.IndexRoot: that class's own IndexEntries decode discards each
    /// entry's OWN file reference (the child this walk needs) and keeps only the $FILE_NAME key's
    /// PARENT reference instead — fine for what it was written for, useless here. $INDEX_ALLOCATION's
    /// and $BITMAP's non-resident headers ARE trusted from the library (via their own raw-bytes
    /// constructors below) — that part is the same generic non-resident-attribute parse every other
    /// attribute in this file already relies on, not the specialized (and here, wrong-fit) index-entry
    /// decode.</summary>
    private static I30ScanResult ScanI30Attributes(byte[] fixedUpRecord)
    {
        byte[]? indexRootContent = null;
        byte[]? indexAllocationAttribute = null;
        byte[]? bitmapResidentContent = null;
        byte[]? bitmapNonResidentAttribute = null;
        var hasAttributeList = false;

        var firstAttr = BinaryPrimitives.ReadUInt16LittleEndian(fixedUpRecord.AsSpan(0x14, 2));
        var pos = (int)firstAttr;
        while (pos + 8 <= fixedUpRecord.Length)
        {
            var type = BinaryPrimitives.ReadUInt32LittleEndian(fixedUpRecord.AsSpan(pos, 4));
            if (type == 0xFFFFFFFF)
                break;
            var attrLen = (int)BinaryPrimitives.ReadUInt32LittleEndian(fixedUpRecord.AsSpan(pos + 4, 4));
            if (attrLen <= 0 || pos + attrLen > fixedUpRecord.Length)
                break;

            if (type == 0x20) // $ATTRIBUTE_LIST — the caller decides whether/how to follow it
            {
                hasAttributeList = true;
            }
            else if ((type == 0x90 || type == 0xA0 || type == 0xB0) && attrLen > 0x0C)
            {
                var nonResident = fixedUpRecord[pos + 8];
                var nameLenChars = fixedUpRecord[pos + 9];
                var nameOffset = BinaryPrimitives.ReadUInt16LittleEndian(fixedUpRecord.AsSpan(pos + 0x0A, 2));
                var attrName = nameLenChars > 0 && pos + nameOffset + nameLenChars * 2 <= pos + attrLen
                    ? Encoding.Unicode.GetString(fixedUpRecord.AsSpan(pos + nameOffset, nameLenChars * 2))
                    : string.Empty;
                if (string.Equals(attrName, "$I30", StringComparison.Ordinal))
                {
                    if (type == 0xA0) // $INDEX_ALLOCATION is always non-resident by NTFS's own design
                    {
                        indexAllocationAttribute = fixedUpRecord.AsSpan(pos, attrLen).ToArray();
                    }
                    else if (nonResident == 0) // resident $INDEX_ROOT / resident $BITMAP (the common case)
                    {
                        var contentOffset = BinaryPrimitives.ReadUInt16LittleEndian(fixedUpRecord.AsSpan(pos + 0x14, 2));
                        var contentLen = (int)BinaryPrimitives.ReadUInt32LittleEndian(fixedUpRecord.AsSpan(pos + 0x10, 4));
                        if (contentOffset >= 0 && contentLen >= 0 && contentOffset + contentLen <= attrLen)
                        {
                            var content = fixedUpRecord.AsSpan(pos + contentOffset, contentLen).ToArray();
                            if (type == 0x90) indexRootContent = content;
                            else bitmapResidentContent = content; // 0xB0
                        }
                    }
                    else // type == 0xB0, non-resident: a big directory's $BITMAP can spill off-record
                    {
                        bitmapNonResidentAttribute = fixedUpRecord.AsSpan(pos, attrLen).ToArray();
                    }
                }
            }
            pos += attrLen;
        }
        return new I30ScanResult(indexRootContent, indexAllocationAttribute, bitmapResidentContent, bitmapNonResidentAttribute, hasAttributeList);
    }

    /// <summary>Read a non-resident $BITMAP:$I30's actual content bytes off the volume via its own
    /// cluster runs — the bitmap is tiny (one bit per INDX block) even for a huge directory, so this is
    /// a bounded, single small read, the same shape as every other non-resident-attribute reconstruction
    /// in this file.</summary>
    private byte[]? ReadNonResidentBitmapContent(byte[] bitmapAttribute, out string? structuralReason)
    {
        structuralReason = null;
        MFT.Attributes.Bitmap bitmap;
        try { bitmap = new MFT.Attributes.Bitmap(bitmapAttribute); }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex) { structuralReason = $"$BITMAP:$I30 would not parse ({ex.GetType().Name})"; return null; }

        var nonResident = bitmap.NonResidentData;
        if (nonResident is null)
        {
            structuralReason = "$BITMAP:$I30 has no non-resident data (unexpected NTFS shape)";
            return null;
        }
        var runs = AccumulateRuns(nonResident.DataRuns);
        if (runs.Count == 0)
        {
            structuralReason = "$BITMAP:$I30's cluster-run list is empty or corrupt";
            return null;
        }
        var actualSize = (long)nonResident.ActualSize;
        if (actualSize <= 0 || actualSize > MaxFileBytes)
        {
            structuralReason = $"$BITMAP:$I30 declares an implausible size ({actualSize:N0} bytes)";
            return null;
        }
        using var stream = OpenRunStream(runs, actualSize, long.MaxValue);
        if (stream.Length < actualSize)
        {
            structuralReason = "$BITMAP:$I30's cluster runs do not cover its declared size";
            return null;
        }
        var content = new byte[actualSize];
        var read = 0;
        while (read < content.Length)
        {
            var n = stream.Read(content, read, content.Length - read);
            if (n <= 0)
                break;
            read += n;
        }
        if (read != content.Length)
        {
            structuralReason = "a short read reconstructing $BITMAP:$I30's content off its cluster runs";
            return null;
        }
        return content;
    }

    /// <summary>Find every child index entry named <paramref name="name"/> within a directory's $I30
    /// index: its $INDEX_ROOT entries, then — if present — every LIVE INDX block of its
    /// $INDEX_ALLOCATION, in file order (a linear scan, not a B+-tree descent; see
    /// <see cref="TryWalkDirectoryIndex"/>'s remarks). If the base record ALSO carries an
    /// $ATTRIBUTE_LIST, every $I30-named instance it names in EXTENSION records is gathered too — a
    /// large/heavily-fragmented directory (a busy real-host C:\Windows\System32, not a fresh VM's) can
    /// split $INDEX_ROOT/$INDEX_ALLOCATION/$BITMAP off the base record entirely, and a
    /// $INDEX_ALLOCATION whose own mapping pairs don't fit one FILE record can itself be split across
    /// several attribute instances at different starting VCNs, chained by the list. Returns EVERY
    /// index-entry match, not just the first — a freed block can carry a case-insensitively-matching
    /// stale entry ahead of the live one (B1/B2), and the caller, not this method, decides which
    /// candidate (if any) is actually live. An empty list with no <paramref name="structuralReason"/> is
    /// a clean miss; a non-null reason means this directory's shape is outside what this walk parses and
    /// the caller should fall back to the full index.</summary>
    private List<(uint EntryNumber, ushort SequenceNumber)> TryFindChildInDirectory(
        byte[] dirRaw, uint dirEntryNumber, string name, out string? structuralReason)
    {
        // Parse each directory's index ONCE per scan; re-scanning \Windows for every Prefetch/LNK read was the cost.
        var listing = _directoryListings.GetOrAdd((dirEntryNumber, ReadRecordSequence(dirRaw)), _ =>
        {
            var map = new Dictionary<string, List<(uint EntryNumber, ushort SequenceNumber)>>(StringComparer.OrdinalIgnoreCase);
            ScanDirectoryIndex(dirRaw, dirEntryNumber, map, out var reason);
            return (map, reason);
        });
        structuralReason = listing.Reason;
        if (!listing.Map.TryGetValue(name, out var found))
            return new();
        if (structuralReason is null && found.Contains(UnrepresentableReference))
            structuralReason = "an INDEX_ENTRY's file reference sets bits above the " +
                "32-bit entry number this reader represents — refusing to truncate it";
        return new List<(uint, ushort)>(found);
    }

    private static readonly (uint EntryNumber, ushort SequenceNumber) UnrepresentableReference = (uint.MaxValue, ushort.MaxValue);

    private readonly System.Collections.Concurrent.ConcurrentDictionary<(uint Entry, ushort Sequence),
        (Dictionary<string, List<(uint EntryNumber, ushort SequenceNumber)>> Map, string? Reason)> _directoryListings = new();

    private void ScanDirectoryIndex(
        byte[] dirRaw, uint dirEntryNumber, Dictionary<string, List<(uint EntryNumber, ushort SequenceNumber)>> candidates,
        out string? structuralReason)
    {
        structuralReason = null;
        if (!IsRecordDirectory(dirRaw))
        {
            structuralReason = "expected a directory FILE record but its flags say otherwise";
            return;
        }

        var baseAttrs = ScanI30Attributes(dirRaw);
        var indexRootContent = baseAttrs.IndexRootContent;
        var bitmapResidentContent = baseAttrs.BitmapResidentContent;
        var bitmapNonResidentAttribute = baseAttrs.BitmapNonResidentAttribute;
        var indexAllocationInstances = new List<byte[]>();
        if (baseAttrs.IndexAllocationAttribute is not null)
            indexAllocationInstances.Add(baseAttrs.IndexAllocationAttribute);

        if (baseAttrs.HasAttributeList)
        {
            var listContent = FindAttributeListContent(dirRaw, out _, out _);
            if (listContent is null)
            {
                structuralReason = "directory record carries a NON-RESIDENT $ATTRIBUTE_LIST — its index " +
                    "attributes may be split across extension records via a list this walk does not decode";
                return;
            }

            var seenEntries = new HashSet<uint> { dirEntryNumber }; // already scanned, above
            foreach (var entry in ParseAttributeListEntries(listContent))
            {
                if (entry.AttributeType is not (0x90 or 0xA0 or 0xB0) || !string.Equals(entry.Name, "$I30", StringComparison.Ordinal))
                    continue;
                if (!seenEntries.Add(entry.MftEntryNumber))
                    continue; // duplicate list entry, or one that (unusually) names the base record again

                var extRaw = ReadRawFileRecord(entry.MftEntryNumber);
                if (extRaw is null)
                {
                    structuralReason = $"the directory's $ATTRIBUTE_LIST names FILE record {entry.MftEntryNumber} " +
                        "for $I30 but it could not be read off the volume";
                    return;
                }
                if (!TryFixupRecord(extRaw, out var extFixupReason))
                {
                    structuralReason = extFixupReason;
                    return;
                }
                // The list's own version of the $I30 stale-entry check: a slot the list still points at
                // may since have been reused for something unrelated.
                if (ReadRecordSequence(extRaw) != entry.BaseSequence)
                {
                    structuralReason = $"the directory's $ATTRIBUTE_LIST references FILE record " +
                        $"{entry.MftEntryNumber} for $I30, but that record's sequence has since changed — the slot was reused";
                    return;
                }

                var extAttrs = ScanI30Attributes(extRaw);
                if (extAttrs.HasAttributeList)
                {
                    structuralReason = $"extension FILE record {entry.MftEntryNumber} itself carries a nested " +
                        "$ATTRIBUTE_LIST — not followed";
                    return;
                }
                indexRootContent ??= extAttrs.IndexRootContent;
                if (extAttrs.IndexAllocationAttribute is not null)
                    indexAllocationInstances.Add(extAttrs.IndexAllocationAttribute);
                bitmapResidentContent ??= extAttrs.BitmapResidentContent;
                bitmapNonResidentAttribute ??= extAttrs.BitmapNonResidentAttribute;
            }
        }

        if (indexRootContent is null)
        {
            structuralReason = "directory record has no $INDEX_ROOT:$I30 attribute (including via its $ATTRIBUTE_LIST)";
            return;
        }
        if (indexRootContent.Length < 32)
        {
            structuralReason = "$INDEX_ROOT content is too short to hold its own header";
            return;
        }

        // $INDEX_ROOT content layout: IndexedAttributeType(4) CollationType(4) IndexBlockSize(4)
        // ClustersPerBlock(4) [16 bytes], then the INDEX_HEADER: OffsetToFirstEntry(4)
        // TotalSizeOfEntries(4) AllocatedSize(4) Flags(1)+pad(3), both offsets below relative to that
        // INDEX_HEADER's own start.
        var indexBlockSize = BinaryPrimitives.ReadInt32LittleEndian(indexRootContent.AsSpan(8, 4));
        const int headerStart = 16;
        var offsetToFirst = BinaryPrimitives.ReadInt32LittleEndian(indexRootContent.AsSpan(headerStart, 4));
        var totalSize = BinaryPrimitives.ReadInt32LittleEndian(indexRootContent.AsSpan(headerStart + 4, 4));
        var entriesStart = headerStart + offsetToFirst;
        var entriesEnd = headerStart + totalSize;
        if (entriesStart < 0 || entriesEnd > indexRootContent.Length || entriesStart > entriesEnd)
        {
            structuralReason = "$INDEX_ROOT header declares an out-of-bounds index-entry range";
            return;
        }

        if (!CollectIndexEntries(indexRootContent, entriesStart, entriesEnd, candidates, out structuralReason))
            return;

        if (indexAllocationInstances.Count == 0)
            return; // complete: everything this directory has fit inside $INDEX_ROOT alone

        if (indexBlockSize <= 0 || indexBlockSize > 1024 * 1024)
        {
            structuralReason = $"$INDEX_ROOT declares an implausible index-record size ({indexBlockSize:N0} bytes)";
            return;
        }

        // Usually exactly one $INDEX_ALLOCATION instance. On a directory large/fragmented enough that
        // its own mapping-pairs list doesn't fit one FILE record, NTFS splits it into several instances
        // at different StartingVCNs, chained by the $ATTRIBUTE_LIST gathered above — merge them back into
        // one ordered run list the same way ResolveStreamFragments already does for a split $DATA.
        var fragments = new List<(ulong StartVcn, ulong EndVcn, IReadOnlyList<DataRun> DataRuns)>();
        var declaredActualSize = 0L;
        foreach (var attrBytes in indexAllocationInstances)
        {
            IndexAllocation instance;
            try { instance = new IndexAllocation(attrBytes); }
            catch (OperationCanceledException) { throw; }
            catch (Exception ex) { structuralReason = $"$INDEX_ALLOCATION would not parse ({ex.GetType().Name})"; return; }

            if ((instance.AttributeDataFlag & (AttributeDataFlag.Compressed | AttributeDataFlag.Encrypted)) != 0)
            {
                structuralReason = $"$INDEX_ALLOCATION is {instance.AttributeDataFlag} — this walk does not decode that";
                return;
            }
            var nonResidentInstance = instance.NonResidentData;
            if (nonResidentInstance is null)
            {
                structuralReason = "$INDEX_ALLOCATION has no non-resident data (unexpected NTFS shape)";
                return;
            }
            fragments.Add((nonResidentInstance.StartingVirtualClusterNumber, nonResidentInstance.EndingVirtualClusterNumber, nonResidentInstance.DataRuns));
            declaredActualSize = Math.Max(declaredActualSize, (long)nonResidentInstance.ActualSize); // every fragment repeats the whole stream's own size
        }

        fragments.Sort((a, b) => a.StartVcn.CompareTo(b.StartVcn));
        var runs = MergeOrderedFragments(fragments, out var gapAtVcn);
        if (runs is null)
        {
            structuralReason = $"$INDEX_ALLOCATION's fragments do not cover a contiguous VCN range (gap at VCN {gapAtVcn})";
            return;
        }
        if (runs.Count == 0)
        {
            structuralReason = "$INDEX_ALLOCATION's cluster-run list is empty or corrupt";
            return;
        }

        // B1/B2: NTFS reuses a freed INDX block lazily, and the freed block keeps both its "INDX"
        // signature and its stale entries until overwritten. $BITMAP:$I30 is the ONLY authoritative
        // "is this block still live" signal — without it, a stale entry in a freed block is
        // indistinguishable from a live one by signature alone, so this bails to the full index rather
        // than risk exactly that. Resident is the common case; non-resident (a big directory) is read
        // off its own runs instead of being treated as absent.
        var bitmapContent = bitmapResidentContent;
        if (bitmapContent is null && bitmapNonResidentAttribute is not null)
        {
            bitmapContent = ReadNonResidentBitmapContent(bitmapNonResidentAttribute, out var bitmapReadReason);
            if (bitmapContent is null)
            {
                structuralReason = bitmapReadReason;
                return;
            }
        }
        if (bitmapContent is null)
        {
            structuralReason = "$INDEX_ALLOCATION is present but $BITMAP:$I30 is missing — cannot tell a live INDX block from a freed one";
            return;
        }

        var actualSize = declaredActualSize;
        if (actualSize <= 0 || actualSize > MaxFileBytes)
        {
            structuralReason = $"$INDEX_ALLOCATION declares an implausible size ({actualSize:N0} bytes)";
            return;
        }

        using var stream = OpenRunStream(runs, actualSize, long.MaxValue);
        if (stream.Length < actualSize)
        {
            structuralReason = "$INDEX_ALLOCATION's cluster runs do not cover its declared size";
            return;
        }

        var block = new byte[indexBlockSize];
        for (long offset = 0; offset + indexBlockSize <= stream.Length; offset += indexBlockSize)
        {
            var blockIndex = offset / indexBlockSize;
            var byteIndex = (int)(blockIndex / 8);
            var bitIndex = (int)(blockIndex % 8);
            if (byteIndex >= bitmapContent.Length || (bitmapContent[byteIndex] & (1 << bitIndex)) == 0)
                continue; // $BITMAP says this block is FREE — skip it, stale entries and all (B1/B2)

            stream.Position = offset;
            var read = 0;
            while (read < indexBlockSize)
            {
                var n = stream.Read(block, read, indexBlockSize - read);
                if (n <= 0)
                    break;
                read += n;
            }
            if (read != indexBlockSize)
            {
                structuralReason = $"a short read at INDX block offset {offset:N0} in $INDEX_ALLOCATION";
                return;
            }

            // $BITMAP already excluded every freed block above; a LIVE block missing the "INDX"
            // signature is unexpected but still tolerated as empty rather than treated as corruption.
            if (block[0] != (byte)'I' || block[1] != (byte)'N' || block[2] != (byte)'D' || block[3] != (byte)'X')
                continue;

            var usaOffset = BinaryPrimitives.ReadUInt16LittleEndian(block.AsSpan(4, 2));
            var usaCount = BinaryPrimitives.ReadUInt16LittleEndian(block.AsSpan(6, 2));
            if (!NtfsFixup.Apply(block, usaOffset, usaCount))
            {
                structuralReason = $"INDX block at offset {offset:N0} has a valid signature but a failed " +
                    "update-sequence fixup — the volume's copy is torn or corrupt";
                return;
            }

            // Block header: "INDX"(4) UsaOffset/Count(4) LogFileSequenceNumber(8) ThisBlockVcn(8) = 0x18,
            // then the same INDEX_HEADER shape as $INDEX_ROOT's, relative to ITS OWN start at 0x18.
            const int blockHeaderStart = 0x18;
            var blockOffsetToFirst = BinaryPrimitives.ReadInt32LittleEndian(block.AsSpan(blockHeaderStart, 4));
            var blockTotalSize = BinaryPrimitives.ReadInt32LittleEndian(block.AsSpan(blockHeaderStart + 4, 4));
            var blockEntriesStart = blockHeaderStart + blockOffsetToFirst;
            var blockEntriesEnd = blockHeaderStart + blockTotalSize;
            if (blockEntriesStart < 0 || blockEntriesEnd > block.Length || blockEntriesStart > blockEntriesEnd)
            {
                structuralReason = $"INDX block at offset {offset:N0} declares an out-of-bounds index-entry range";
                return;
            }

            if (!CollectIndexEntries(block, blockEntriesStart, blockEntriesEnd, candidates, out structuralReason))
                return;
        }

        return; // scanned every live block
    }

    /// <summary>Walk one node's (either $INDEX_ROOT's or one INDX block's) INDEX_ENTRY list, appending
    /// every entry whose $FILE_NAME key matches <paramref name="wantedName"/> (case-insensitively,
    /// against ANY namespace — Win32, DOS, Win32&amp;DOS, POSIX — same as NTFS itself resolves a path)
    /// to <paramref name="candidates"/>. Stops at the first corrupt entry length rather than looping
    /// past it; whatever was appended before that point still stands. Returns false (structural
    /// failure) only for a file reference this reader cannot represent (M3): a real entry's MFT number
    /// never sets bits 32-47, so a set bit there means a full 48-bit reference this reader would
    /// otherwise silently truncate into the wrong 32-bit entry number.</summary>
    private static bool CollectIndexEntries(
        ReadOnlySpan<byte> buf, int start, int end,
        Dictionary<string, List<(uint EntryNumber, ushort SequenceNumber)>> candidates, out string? structuralReason)
    {
        structuralReason = null;
        var pos = start;
        while (pos + 16 <= end && pos + 16 <= buf.Length)
        {
            var fileRef = BinaryPrimitives.ReadUInt64LittleEndian(buf.Slice(pos, 8));
            var entryLength = BinaryPrimitives.ReadUInt16LittleEndian(buf.Slice(pos + 8, 2));
            var keyLength = BinaryPrimitives.ReadUInt16LittleEndian(buf.Slice(pos + 10, 2));
            var entryFlags = BinaryPrimitives.ReadUInt16LittleEndian(buf.Slice(pos + 12, 2));
            if (entryLength < 16 || pos + entryLength > end || pos + entryLength > buf.Length)
                break; // corrupt/short entry length — stop scanning this node

            var isLastEntry = (entryFlags & 0x0002) != 0; // INDEX_ENTRY_END: no key, terminates the node
            if (!isLastEntry && keyLength >= 66)
            {
                var keyStart = pos + 16;
                if (keyStart + 66 <= buf.Length)
                {
                    var nameLenChars = buf[keyStart + 64];
                    var nameBytes = nameLenChars * 2;
                    if (nameLenChars > 0 && 66 + nameBytes <= keyLength && keyStart + 66 + nameBytes <= buf.Length)
                    {
                        var candidateName = Encoding.Unicode.GetString(buf.Slice(keyStart + 66, nameBytes));
                        if (!candidates.TryGetValue(candidateName, out var list))
                            candidates[candidateName] = list = new();
                        // A reference this reader cannot represent poisons only THAT name, as before the listing cache.
                        list.Add((fileRef & 0xFFFF_0000_0000UL) != 0
                            ? UnrepresentableReference
                            : ((uint)(fileRef & 0x0000_FFFF_FFFF_FFFFUL), (ushort)(fileRef >> 48)));
                    }
                }
            }
            pos += entryLength;
        }
        return true;
    }

    /// <summary>Split a Windows path into its walkable components, reusing <see cref="NormalizePath"/>
    /// for the drive-letter/relative-root handling so the walk and the index agree on what a path
    /// means. Null for the volume root itself (nothing to walk).</summary>
    private static string[]? SplitComponents(string path) =>
        NormalizePath(path)?.Split('\\', StringSplitOptions.RemoveEmptyEntries);

    /// <summary>Apply the update-sequence fixup to a raw FILE record buffer in place and sanity-check
    /// its "FILE" signature, via the shared <see cref="NtfsFixup"/> helper (also used for INDX blocks,
    /// below, and by <c>MftDeletedCollector</c> — one fixup implementation, not three).</summary>
    private static bool TryFixupRecord(byte[] rec, out string? failureReason)
    {
        failureReason = null;
        if (rec.Length < 0x30 || rec[0] != (byte)'F' || rec[1] != (byte)'I' || rec[2] != (byte)'L' || rec[3] != (byte)'E')
        {
            failureReason = "the record's signature is not 'FILE'";
            return false;
        }
        var usaOffset = BinaryPrimitives.ReadUInt16LittleEndian(rec.AsSpan(0x04, 2));
        var usaCount = BinaryPrimitives.ReadUInt16LittleEndian(rec.AsSpan(0x06, 2));
        if (!NtfsFixup.Apply(rec, usaOffset, usaCount))
        {
            failureReason = "its update-sequence fixup failed — the record is torn or corrupt";
            return false;
        }
        return true;
    }

    private static ushort ReadRecordSequence(byte[] rec) => BinaryPrimitives.ReadUInt16LittleEndian(rec.AsSpan(0x10, 2));
    private static bool IsRecordInUse(byte[] rec) => (BinaryPrimitives.ReadUInt16LittleEndian(rec.AsSpan(0x16, 2)) & 0x0001) != 0;
    private static bool IsRecordDirectory(byte[] rec) => (BinaryPrimitives.ReadUInt16LittleEndian(rec.AsSpan(0x16, 2)) & 0x0002) != 0;

    /// <summary>The absolute-path → FILE-record index, built once per instance from a single $MFT
    /// parse. Null (disclosed once) if the $MFT cannot be read or parsed.</summary>
    private Dictionary<string, FileRecord>? PathIndex(string moduleId, CollectionContext context)
    {
        if (_indexAttempted)
            return _pathIndex;
        _indexAttempted = true;

        MftIndexes built;
        if (_shareIndexAcrossScan)
        {
            // Set only if THIS call's factory is the one that ran — exact even when two modules race,
            // where IsValueCreated would read false for both.
            var builtHere = false;
            var memo = context.ScanMemo.GetOrAdd(ScanMemoIndexKeyPrefix + _volumePath,
                _ => new Lazy<object>(() => { builtHere = true; return BuildIndexes(moduleId, context); }));
            built = (MftIndexes)memo.Value;
            if (!builtHere && built.Path is not null)
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"Reused the file table already read for this volume. Reused this scan's $MFT index of '{_volumePath}' " +
                    $"({built.Path.Count:N0} path-resolvable files) instead of re-parsing the table — built " +
                    "once per scan and shared by every module that reads this volume.");
        }
        else
        {
            built = BuildIndexes(moduleId, context);
        }

        _pathIndex = built.Path;
        _entryIndex = built.Entry;
        _freeDirectoryIndex = built.FreeDirectories;
        return _pathIndex;
    }

    private sealed record MftIndexes(
        Dictionary<string, FileRecord>? Path,
        Dictionary<uint, FileRecord>? Entry,
        Dictionary<uint, FileRecord>? FreeDirectories);

    /// <summary>One full $MFT parse → the three indexes. Every disclosure stays here, so a shared
    /// build is disclosed exactly once, by whichever module triggered it.</summary>
    private MftIndexes BuildIndexes(string moduleId, CollectionContext context)
    {
        Dictionary<uint, FileRecord>? entryIndex = null;
        Dictionary<uint, FileRecord>? freeDirectoryIndex = null;
        Dictionary<string, FileRecord> index;
        int recordCount;
        int staleParentReferences;
        try
        {
            using var mftStream = OpenMftStream();
            if (mftStream is null)
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"The file table of '{_volumePath}' could not be read. FILE record 0 ($MFT itself) would not parse, so " +
                    "the $MFT could not be located. No artifact can be read by the raw route on this volume; " +
                    "every caller falls back to the disclosed standard-API path.");
                return new MftIndexes(null, entryIndex, freeDirectoryIndex);
            }
            // recoverFromSlack: false — slack-space recovery is Gateway #11/#12 territory and would
            // cost a large extra parse for allocated-file lookups that never need it.
            var mft = new Mft(mftStream, false);
            recordCount = mft.FileRecords.Count;

            // Parent chains are walked here rather than through the library's GetFullParentPath: that
            // method resolves names through an internal directory map the public Mft(stream, bool)
            // constructor never populates (only the file-path-based MftFile.Load does, and the $MFT is
            // read from raw sectors here, not from a file). Called on a stream-constructed Mft it
            // returns "PathUnknown" for EVERY record, which left this index EMPTY and the raw route
            // silently serving nothing — measured on the VM as "269,366 allocated FILE records, 0
            // path-resolvable files", costing every OS-locked artifact (SYSTEM/SOFTWARE/NTUSER.DAT →
            // Shimcache, Run Keys, USB history) on a live Windows host.
            //
            // This loop is INSIDE the catch below on purpose: every call in it reads attacker-
            // controlled data, and the parent walk is the classic hostile-$MFT input — a crafted
            // CYCLIC parent chain, which BuildPathIndex bounds with a visited set and a depth cap.
            var byEntry = new Dictionary<uint, FileRecord>(recordCount);
            foreach (var record in mft.FileRecords.Values)
                byEntry[record.EntryNumber] = record;
            entryIndex = byEntry; // OpenNamedStream's $ATTRIBUTE_LIST extension-record lookup
            // W-FINDING-8 part two: the library parses DELETED records into a separate dictionary that
            // nothing here ever read. Only directories are kept — this index exists solely to name a
            // parent whose own record is gone, and a deleted FILE can never be anyone's parent.
            var freeDirectories = new Dictionary<uint, FileRecord>();
            foreach (var record in mft.FreeFileRecords.Values)
                if (record.IsDirectory())
                    freeDirectories[record.EntryNumber] = record;
            freeDirectoryIndex = freeDirectories;
            index = BuildPathIndex(byEntry, recordCount, out staleParentReferences);
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex)
        {
            // Deliberately broad (§4.3 parser hardening: "every input is attacker-controlled seized-
            // device data ... parsers must be bounds-checked and fault-isolated"). A malformed $MFT
            // has been observed driving this library into an OutOfMemoryException on a sized
            // allocation, so a corrupt volume must degrade to the fallback rather than abort a scan.
            // TryReadFile is documented never to throw; this is what makes that true.
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"The file table of '{_volumePath}' could not be read. Parsing or indexing the $MFT failed " +
                $"({ex.GetType().Name}: {ex.Message}) — the table is damaged or malformed. The raw route " +
                "is unavailable for this volume; every caller falls back to the disclosed standard-API " +
                "path. The scan continues; nothing was written.");
            return new MftIndexes(null, entryIndex, freeDirectoryIndex);
        }

        // W-FINDING-8 part two, measurement only — see BuildPathIndex. Disclosed even at zero,
        // because zero is the result that says the fix does NOT need to widen past $UsnJrnl.
        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"Parent folders could not be resolved for {staleParentReferences:N0} indexed files. Of the allocated file(s) indexed from the $MFT "
            + "of '" + _volumePath + "' name a parent directory whose record now holds a different "
            + "incarnation than the reference asks for (the file reference's 16-bit sequence number does "
            + "not match the record's). This index resolves parents without checking that sequence, so "
            + "each one is a path built from a reused directory record. It is reported and not yet fixed, "
            + "on purpose: unlike $UsnJrnl — a historical log whose parents are routinely gone, where "
            + "the check is now enforced — this index is a current-state snapshot of live files, where a "
            + "stale parent should be vanishingly rare. A non-zero count here is the signal that the "
            + "sequence check has to widen to every artifact this index feeds (File Activity Timeline, "
            + "and every OS-locked read: SYSTEM/SOFTWARE/NTUSER.DAT, Shimcache, Run Keys, USB history).");

        // Tripwire for the exact failure above: a volume with records but NOTHING resolvable is a
        // broken index, not a legitimately empty one, and it degrades every caller to the standard
        // API without any single caller being able to tell. Say so once, loudly.
        if (index.Count == 0 && recordCount > 0)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"No file path could be resolved on '{_volumePath}'. The $MFT parsed to {recordCount:N0} allocated FILE " +
                "records but not one resolved to a full path, so the raw route can serve no read at all. " +
                "That combination is a defect in this reader, not a property of the volume — treat every " +
                "'was not read by the raw route' line below as unexplained, and treat any OS-locked " +
                "artifact (SYSTEM/SOFTWARE/NTUSER.DAT and everything derived from them) as missing from " +
                "this run rather than absent from the target.");

        context.Footprint.Record(FootprintKind.Elevation, moduleId,
            $"Read the file table of '{_volumePath}' directly from the disk. Parsed the $MFT in memory ({recordCount:N0} " +
            $"allocated FILE records, {index.Count:N0} path-resolvable files). Read entirely via raw " +
            "sector reads — no file was opened through the Windows file API, so no artifact's atime was " +
            "touched and OS file locks did not apply. The parse is in-memory and ephemeral; nothing was " +
            "written to the target or anywhere else.");

        // ponytail: the whole $MFT is materialized in memory (EZ's Mft holds every FileRecord) plus a
        // path string per file — fine for the bounded artifact reads this suite does, but a
        // multi-million-file volume will cost real RAM. If that bites, the upgrade is a streaming
        // record walk that keeps only the handful of requested paths instead of a full index.
        return new MftIndexes(index, entryIndex, freeDirectoryIndex);
    }

    /// <summary>Entry number → FILE record for this volume, from the SAME single $MFT parse
    /// <see cref="PathIndex"/> builds — so a caller that needs to resolve a bare MFT entry number to a
    /// path (the $UsnJrnl walk, whose records carry a parent entry number and no path of their own)
    /// gets it without a second full-table parse. Null, disclosed once, when the $MFT will not parse.
    /// Feed it to <see cref="ResolveDirectory"/>.</summary>
    public Dictionary<uint, FileRecord>? EntryIndex(string moduleId, CollectionContext context)
    {
        PathIndex(moduleId, context);
        return _entryIndex;
    }

    /// <summary>Deleted DIRECTORY records, by entry number (W-FINDING-8 part two). A historical
    /// artifact such as $UsnJrnl names parents that may since have been unlinked, so resolving one
    /// needs the record of a directory that no longer exists. Feed it to
    /// <see cref="ResolveDirectoryOfIncarnation"/>, which is the only safe way to read it — see the
    /// sequence-number reasoning there.</summary>
    public Dictionary<uint, FileRecord>? FreeDirectoryIndex(string moduleId, CollectionContext context)
    {
        PathIndex(moduleId, context);
        return _freeDirectoryIndex;
    }

    /// <summary>NTFS reserves FILE record 5 for the volume root directory — the anchor every parent
    /// chain must terminate at for a path to be considered resolved.</summary>
    private const uint RootDirectoryEntry = 5;

    /// <summary>A parent chain longer than this is a crafted/corrupt $MFT, not a real directory tree
    /// (NTFS itself stops well short of it) — refused rather than walked.</summary>
    private const int MaxParentDepth = 128;

    /// <summary>Builds the absolute-path → FILE-record index by walking each file's own $FILE_NAME
    /// parent reference up to the root directory, memoizing directory paths on the way so a deep tree
    /// costs one walk per directory rather than one per file. A chain that cycles, exceeds
    /// <see cref="MaxParentDepth"/>, hits a missing/non-directory parent, or dies on a nameless
    /// record yields NO entry for that file — refuse rather than key a record under a half-built path
    /// that would attribute one file's bytes to another's name.</summary>
    internal static Dictionary<string, FileRecord> BuildPathIndex(
        Dictionary<uint, FileRecord> byEntry, int recordCount, out int staleParentReferences)
    {
        var directoryPaths = new Dictionary<uint, string?> { [RootDirectoryEntry] = string.Empty };
        var index = new Dictionary<string, FileRecord>(recordCount, StringComparer.Ordinal);
        // W-FINDING-8 part two, MEASUREMENT ONLY — this index deliberately keeps its sequence-blind
        // behaviour for now (operator's call: fix $UsnJrnl, measure the rest). Unlike the journal,
        // this is a CURRENT-STATE snapshot of allocated files, so a live file's parent should still
        // be the same incarnation; a non-zero count here says that assumption does not hold and the
        // fix has to widen to every artifact this index feeds.
        var stale = 0;

        foreach (var record in byEntry.Values)
        {
            if (record.IsDirectory())
                continue;
            // EVERY $FILE_NAME, not just the first: a long-named file also carries a DOS 8.3 alias
            // ('AM_DEL~1.PF'), and the library's single-attribute helper may hand back either one. On
            // the VM it returned the 8.3 alias for 375 of 397 prefetch files, so callers asking for
            // the real name missed and silently fell back to the standard API. Indexing under both
            // names means a caller hits whichever form it holds.
            foreach (var fileInfo in NameAttributes(record))
            {
                var name = fileInfo.FileName;
                if (string.IsNullOrEmpty(name) || fileInfo.ParentMftRecord is not { } parentRef)
                    continue;
                if (byEntry.TryGetValue(parentRef.MftEntryNumber, out var parentRecord)
                    && parentRecord.SequenceNumber != parentRef.MftSequenceNumber)
                    stale++;
                if (ResolveDirectoryPath(parentRef.MftEntryNumber, byEntry, directoryPaths) is not { } parent)
                    continue;
                var full = NormalizePath(parent.Length == 0 ? name : parent + "\\" + name);
                if (full is not null)
                    index[full] = record; // last writer wins on a hardlink/name collision — same body either way
            }
        }
        staleParentReferences = stale;
        return index;
    }

    /// <summary>Every $FILE_NAME attribute on a record (long name, DOS 8.3 alias, POSIX name).</summary>
    private static IEnumerable<MFT.Attributes.FileInfo> NameAttributes(FileRecord record) =>
        record.Attributes.OfType<MFT.Attributes.FileName>().Select(a => a.FileInfo).Where(i => i is not null);

    /// <summary>A directory's own name for path building — the Windows/POSIX name in preference to a
    /// DOS 8.3 alias, so a built path reads the way a caller spells it.</summary>
    private static string? DirectoryName(FileRecord record)
    {
        string? fallback = null;
        foreach (var info in NameAttributes(record))
        {
            if (string.IsNullOrEmpty(info.FileName))
                continue;
            if (info.NameType != NameTypes.Dos)
                return info.FileName;
            fallback ??= info.FileName;
        }
        return fallback;
    }

    /// <summary>Resolve one directory FILE record's full path from its parent chain, memoizing every
    /// level it walks. Internal so the two whole-volume walks can resolve their own records' paths
    /// against this same hardened implementation — a cyclic parent chain is bounded by the visited set
    /// and <see cref="MaxParentDepth"/>, which is the hostile-$MFT shape that made those walks emit a
    /// bare parent record number in the first place. Seed <paramref name="memo"/> with
    /// <c>{ 5, string.Empty }</c> (entry 5 is the volume root).</summary>
    internal static string? ResolveDirectory(uint entry, Dictionary<uint, FileRecord> byEntry, Dictionary<uint, string?> memo) =>
        ResolveDirectoryPath(entry, byEntry, memo);

    /// <summary>Entry number of the NTFS volume root directory.</summary>
    internal const uint RootDirectory = RootDirectoryEntry;

    /// <summary>What <see cref="ResolveDirectoryOfIncarnation"/> did, counted for disclosure. Every
    /// field is a measurement the W-FINDING-8 decision rests on, so none of them is silent.</summary>
    internal sealed class ParentResolutionStats
    {
        /// <summary>Parents named ONLY because the deleted-directory index was consulted.</summary>
        public int ResolvedFromDeletedParent;
        /// <summary>Chains refused because the record now in that slot is a different object. Each
        /// one is a WRONG PATH that the old sequence-blind resolver would have produced.</summary>
        public int RefusedSlotReused;
        /// <summary>Of those refusals, the ones where the slot holds the very next incarnation
        /// (sequence + 1). Counted, never accepted — see the note in the resolver.</summary>
        public int RefusedNextIncarnation;
    }

    /// <summary>Resolve a parent directory to a full path, requiring the record in that slot to be the
    /// SAME INCARNATION the caller asked for, and consulting deleted directory records as well as
    /// allocated ones.
    ///
    /// WHY THE SEQUENCE CHECK IS THE POINT, not a detail: an NTFS file reference is a 48-bit entry
    /// number plus a 16-bit sequence, and NTFS bumps that sequence when it reuses a freed record. A
    /// historical artifact ($UsnJrnl) names parents as they were, so a bare entry number can now hold
    /// an unrelated directory. <see cref="ResolveDirectoryPath"/> does not check it, and this codebase
    /// has already paid for that once: MftDeletedCollector reported 387 Windows Update files inside
    /// ForenSight's own deployment folder, confidently and wrongly, because that folder had been
    /// deleted and recreated often enough to inherit the record. Refusing is the honest answer — the
    /// parent is gone, not somewhere else.
    ///
    /// ONLY AN EXACT SEQUENCE MATCH NAMES A PATH. Whether NTFS bumps the sequence on delete or on
    /// reuse varies by operation, so a record whose sequence is one past what the caller asked for
    /// MIGHT be the same object freshly unlinked — or an unrelated one. That is a guess, and a wrong
    /// guess puts a file in a folder it was never in. Those cases are counted in
    /// <see cref="ParentResolutionStats.RefusedNextIncarnation"/> so a real-host sweep can say how
    /// large the class is, and are never resolved on that basis.</summary>
    internal static string? ResolveDirectoryOfIncarnation(
        uint entry, ushort expectedSequence,
        Dictionary<uint, FileRecord> byEntry,
        Dictionary<uint, FileRecord>? freeDirectories,
        Dictionary<long, string?> memo,
        ParentResolutionStats stats)
    {
        // The volume root is never reused and carries no meaningful sequence of its own.
        if (entry == RootDirectoryEntry)
            return string.Empty;

        var key = Key(entry, expectedSequence);
        if (memo.TryGetValue(key, out var cached))
            return cached;

        var chain = new List<long>();
        var seen = new HashSet<long>();
        string? basePath = null;
        var usedDeletedParent = false;
        var current = entry;
        var wantSequence = expectedSequence;
        while (true)
        {
            if (current == RootDirectoryEntry) { basePath = string.Empty; break; }
            var stepKey = Key(current, wantSequence);
            if (memo.TryGetValue(stepKey, out var hit)) { basePath = hit; break; }
            if (!seen.Add(stepKey) || chain.Count >= MaxParentDepth) break; // cyclic or absurdly deep

            var record = PickIncarnation(current, wantSequence, byEntry, freeDirectories, stats, ref usedDeletedParent);
            if (record is null) break;
            chain.Add(stepKey);
            if (record.GetFileNameAttributeFromFileRecord()?.FileInfo?.ParentMftRecord is not { } parentRef)
                break;
            current = parentRef.MftEntryNumber;
            wantSequence = (ushort)parentRef.MftSequenceNumber;
        }

        // Walk back down, naming and memoizing each level. Once basePath is null every level below it
        // stays null — a directory whose own ancestry is unresolved has no resolved path either.
        for (var i = chain.Count - 1; i >= 0; i--)
        {
            if (basePath is not null)
            {
                var (e, s) = Unkey(chain[i]);
                var rec = byEntry.TryGetValue(e, out var alloc) && alloc.SequenceNumber == s
                    ? alloc
                    : freeDirectories is not null && freeDirectories.TryGetValue(e, out var free) && free.SequenceNumber == s
                        ? free
                        : null;
                var name = rec is null ? null : DirectoryName(rec);
                basePath = string.IsNullOrEmpty(name) ? null
                    : basePath.Length == 0 ? name : basePath + "\\" + name;
            }
            memo[chain[i]] = basePath;
        }
        if (chain.Count == 0)
            memo[key] = basePath;
        var result = memo[key];
        if (result is not null && usedDeletedParent)
            stats.ResolvedFromDeletedParent++;
        return result;
    }

    /// <summary>The record currently occupying <paramref name="entry"/> IF it is the incarnation
    /// asked for — allocated first (a live directory outranks a freed one in the same slot), then the
    /// deleted index. Anything else is a reused slot: counted, refused.</summary>
    private static FileRecord? PickIncarnation(
        uint entry, ushort wantSequence,
        Dictionary<uint, FileRecord> byEntry,
        Dictionary<uint, FileRecord>? freeDirectories,
        ParentResolutionStats stats,
        ref bool usedDeletedParent)
    {
        var hasAllocated = byEntry.TryGetValue(entry, out var allocated) && allocated.IsDirectory();
        FileRecord? deleted = null;
        var hasDeleted = freeDirectories is not null && freeDirectories.TryGetValue(entry, out deleted);
        var choice = ChooseIncarnation(
            hasAllocated, hasAllocated ? (ushort)allocated!.SequenceNumber : (ushort)0,
            hasDeleted, hasDeleted ? (ushort)deleted!.SequenceNumber : (ushort)0,
            wantSequence, out var nextIncarnation);

        if (choice == IncarnationChoice.RefusedSlotReused)
        {
            stats.RefusedSlotReused++;
            if (nextIncarnation)
                stats.RefusedNextIncarnation++;
            return null;
        }
        if (choice == IncarnationChoice.Deleted)
        {
            usedDeletedParent = true;
            return deleted;
        }
        return choice == IncarnationChoice.Allocated ? allocated : null;
    }

    internal enum IncarnationChoice { None, Allocated, Deleted, RefusedSlotReused }

    /// <summary>The whole sequence-number decision, kept free of the MFT library's types so it can be
    /// tested directly — it is the branch that decides whether a recovered file is placed in the right
    /// folder or a confidently wrong one. An ALLOCATED directory in the slot shadows a freed one (a
    /// live record outranks a freed record of the same slot); only an exact sequence match names a
    /// path; a slot holding the next incarnation is reported through <paramref name="nextIncarnation"/>
    /// for measurement and still refused.</summary>
    internal static IncarnationChoice ChooseIncarnation(
        bool hasAllocated, ushort allocatedSequence,
        bool hasDeleted, ushort deletedSequence,
        ushort wantSequence, out bool nextIncarnation)
    {
        nextIncarnation = false;
        if (hasAllocated)
        {
            if (allocatedSequence == wantSequence)
                return IncarnationChoice.Allocated;
            nextIncarnation = allocatedSequence == (ushort)(wantSequence + 1);
            return IncarnationChoice.RefusedSlotReused;
        }
        if (hasDeleted)
        {
            if (deletedSequence == wantSequence)
                return IncarnationChoice.Deleted;
            nextIncarnation = deletedSequence == (ushort)(wantSequence + 1);
            return IncarnationChoice.RefusedSlotReused;
        }
        return IncarnationChoice.None;
    }

    private static long Key(uint entry, ushort sequence) => ((long)entry << 16) | sequence;

    private static (uint Entry, ushort Sequence) Unkey(long key) =>
        ((uint)(key >> 16), (ushort)(key & 0xFFFF));

    private static string? ResolveDirectoryPath(
        uint entry, Dictionary<uint, FileRecord> byEntry, Dictionary<uint, string?> memo)
    {
        if (memo.TryGetValue(entry, out var cached))
            return cached;

        var chain = new List<uint>();
        var seen = new HashSet<uint>();
        string? basePath = null;
        for (var current = entry; ; )
        {
            if (memo.TryGetValue(current, out var hit)) { basePath = hit; break; }
            if (!seen.Add(current) || chain.Count >= MaxParentDepth) break; // cyclic or absurdly deep
            if (!byEntry.TryGetValue(current, out var record) || !record.IsDirectory()) break;
            chain.Add(current);
            if (record.GetFileNameAttributeFromFileRecord()?.FileInfo?.ParentMftRecord is not { } parentRef)
                break;
            current = parentRef.MftEntryNumber;
        }

        // Walk back down, naming and memoizing each directory. Once basePath is null every level
        // below it stays null — a directory whose own ancestry is unresolved has no resolved path.
        for (var i = chain.Count - 1; i >= 0; i--)
        {
            if (basePath is not null)
            {
                var name = DirectoryName(byEntry[chain[i]]);
                basePath = string.IsNullOrEmpty(name) ? null
                    : basePath.Length == 0 ? name : basePath + "\\" + name;
            }
            memo[chain[i]] = basePath;
        }
        if (chain.Count == 0)
            memo[entry] = basePath;
        return memo[entry];
    }

    /// <summary>Normalize a Windows path to the index's key form: drop a drive letter or a leading
    /// "." root marker, drop leading/trailing separators, upper-case (NTFS is case-insensitive).</summary>
    private static string? NormalizePath(string path)
    {
        var p = path.Trim().Replace('/', '\\');
        if (p.Length >= 2 && char.IsLetter(p[0]) && p[1] == ':')
            p = p[2..];
        else if (p.StartsWith(".\\", StringComparison.Ordinal))
            p = p[1..];
        else if (p == ".")
            p = string.Empty;
        p = p.Trim('\\');
        return p.Length == 0 ? null : p.ToUpperInvariant();
    }

    /// <summary>Disclose that one specific artifact could NOT be read by the raw route, naming it, so
    /// the report shows exactly which evidence came via the disclosed standard-API fallback. A null
    /// return is a fallback signal, never a silent skip.</summary>
    /// <summary>How a stream names itself in a disclosure: a named ADS by its own name, the unnamed
    /// $DATA (the file body) by what an examiner would call it rather than as an empty quote.</summary>
    private static string StreamLabel(string streamName) =>
        streamName.Length == 0 ? "unnamed $DATA" : $"'{streamName}'";

    private static void RecordFallback(string moduleId, CollectionContext context, string path, string reason) =>
        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"{System.IO.Path.GetFileName(path)} was not read directly from the disk; it is read through Windows instead. '{path}' was not read by the raw route — {reason}. The caller reads " +
            "this artifact through the standard Windows file API instead, which cannot open OS-locked " +
            "files and may update the artifact's atime unless NtfsDisableLastAccessUpdate is set on the " +
            "host. The artifact is not silently skipped; only its evidence route changed.");

    // Cached after the first call: FILE record 0 never moves mid-scan, and the directory-index walk
    // calls ReadRawFileRecord (and so MftDataRuns) once per path component — re-reading and re-parsing
    // record 0 every time was pure waste.
    private IReadOnlyList<(long LengthClusters, long StartLcn)>? _mftDataRuns;
    private bool _mftDataRunsAttempted;

    /// <summary>FILE record 0 is <c>$MFT</c> itself; its unnamed <c>$DATA</c> runs describe where the
    /// whole (possibly fragmented) table lives. This bootstrap parse cannot be delegated to the EZ
    /// library — that library needs the $MFT stream this method exists to produce. Reuses the record
    /// parser <c>MftDeletedCollector</c> already ships and tests rather than duplicating it.</summary>
    private IReadOnlyList<(long LengthClusters, long StartLcn)>? MftDataRuns()
    {
        if (_mftDataRunsAttempted)
            return _mftDataRuns;
        _mftDataRunsAttempted = true;

        var record0 = RawVolume.ReadAt(_volume, _geometry.MftLcn * _geometry.BytesPerCluster, _geometry.RecordSize);
        var parsed = record0 is null ? null : MftDeletedCollector.ParseRecord(record0, 0);
        _mftDataRuns = parsed?.DataRuns is { Count: > 0 } runs ? runs : null;
        return _mftDataRuns;
    }

    // ---- compressed $DATA ------------------------------------------------------------------------

    /// <summary>
    /// Clusters per NTFS compression unit. The real value is <c>2^CompressionUnitSize</c> from the
    /// non-resident attribute header, which EZ's <c>MFT</c> package does not expose (confirmed against
    /// 2026.5.1 — no such getter), and whose raw bytes it does not retain either. 16 is ASSUMED, and
    /// that assumption is disclosed in the footprint on every scan that decodes a compressed file:
    /// NTFS refuses to enable compression on a volume with clusters larger than 4 KiB and writes
    /// <c>CompressionUnitSize == 4</c> on every volume where it does, so 16 clusters / 64 KiB is the
    /// only value shipping NTFS produces. It is also STRUCTURALLY CHECKED rather than trusted:
    /// <see cref="PlanCompressionUnits"/> refuses a layout whose holes are not unit tails, and
    /// <see cref="Lznt1.Decompress"/> refuses a malformed chunk stream, so a wrong window fails loudly
    /// instead of yielding plausible-looking wrong bytes.
    /// </summary>
    private const int CompressionUnitClusters = 16;

    /// <summary>One compression unit's decode instructions, in the file's own byte coordinates.</summary>
    /// <param name="Offset">Where the unit starts — the same value in VCN space and in plaintext.</param>
    /// <param name="PresentBytes">Allocated bytes at <paramref name="Offset"/>; 0 means the whole unit
    /// is a hole and its plaintext is zeros.</param>
    /// <param name="PlainBytes">The unit's plaintext length, clipped to the file's real size.</param>
    /// <param name="Stored">True when the unit is fully allocated, i.e. NTFS found it incompressible
    /// and stored it verbatim; false when its allocated prefix is an LZNT1 stream.</param>
    internal readonly record struct CompressionUnit(long Offset, int PresentBytes, int PlainBytes, bool Stored);

    /// <summary>
    /// Turn a compressed $DATA's cluster runs into a per-unit decode plan, or null if the runs do not
    /// describe a file this route can decode. Pure function over plain tuples — no volume handle and
    /// no EZ types — so the geometry math, which is where this gets silently wrong, is unit-testable.
    /// </summary>
    /// <remarks>
    /// NTFS compresses in fixed <see cref="CompressionUnitClusters"/>-cluster windows of the VCN
    /// space. Within one window the allocated clusters come FIRST and the saved space is left as a
    /// hole at the tail, so the shape of a unit is readable off the run list alone: all clusters
    /// allocated means stored verbatim, none means a hole, a prefix means LZNT1. An allocated cluster
    /// AFTER a hole inside a unit cannot happen at the right window size, so it is the tripwire that
    /// the assumed geometry does not describe this file — refuse rather than decode at the wrong
    /// alignment.
    /// </remarks>
    internal static List<CompressionUnit>? PlanCompressionUnits(
        IReadOnlyList<(long LengthClusters, long StartLcn)> runs, int clusterSize, long actualSize,
        long initializedSize = long.MaxValue)
    {
        if (clusterSize <= 0 || clusterSize > 4096 || actualSize <= 0)
            return null;

        // One flag per VCN. Bounded by the same cap TryReadFile already applied to actualSize, plus
        // one unit of unit-alignment padding, so a corrupt run list cannot balloon this.
        var maxClusters = MaxFileBytes / clusterSize + CompressionUnitClusters;
        var allocated = new List<bool>();
        foreach (var (lengthClusters, startLcn) in runs)
        {
            if (lengthClusters <= 0 || allocated.Count + lengthClusters > maxClusters)
                return null;
            for (long i = 0; i < lengthClusters; i++)
                allocated.Add(startLcn >= 0);
        }

        // Same coverage contract as the uncompressed path: runs that do not span the declared size can
        // only produce a truncated body indistinguishable from a complete one.
        if ((long)allocated.Count * clusterSize < actualSize)
            return null;

        var plan = new List<CompressionUnit>();
        for (var first = 0; first < allocated.Count; first += CompressionUnitClusters)
        {
            var offset = (long)first * clusterSize;
            if (offset >= actualSize || offset >= initializedSize)
                break; // padded past the file's real data, or past what was ever written (reads as zeros)

            var unitClusters = Math.Min(CompressionUnitClusters, allocated.Count - first);
            var present = 0;
            while (present < unitClusters && allocated[first + present])
                present++;
            for (var i = present; i < unitClusters; i++)
                if (allocated[first + i])
                    return null; // allocated cluster after a hole — the assumed unit geometry is wrong

            // A unit is stored VERBATIM only when ALL of its clusters are allocated — NTFS writes the
            // compressed form whenever it fits in fewer than the unit's clusters, which includes a
            // final one-cluster tail that saves nothing. Real-host bytes settled this (2026-09-02):
            // the tail cluster of Microsoft-Windows-MF-MediaFoundation%4MF_DeviceProxy.evtx begins
            // 0x36 0xB5 — an LZNT1 chunk header (compressed, body 1,335 bytes) whose first literals
            // are exactly the plaintext the file API returns. Treating a partial unit as stored
            // because its clusters could hold the plaintext returns that header AS content.
            plan.Add(new CompressionUnit(offset, present * clusterSize,
                (int)Math.Min((long)CompressionUnitClusters * clusterSize, actualSize - offset),
                Stored: present == unitClusters));
        }
        return plan;
    }

    /// <summary>DIAGNOSTIC ONLY: the cluster runs and decode plan this reader derives for a file's
    /// unnamed $DATA, as text. Reads nothing off the volume beyond the $MFT parse the path index
    /// already did — it exists so a byte mismatch found by the verification oracle can be traced to
    /// the compression unit that produced it instead of guessed at.</summary>
    internal string ExplainCompression(string moduleId, CollectionContext context, string windowsAbsolutePath)
    {
        var index = PathIndex(moduleId, context);
        var key = NormalizePath(windowsAbsolutePath);
        if (index is null || key is null || !index.TryGetValue(key, out var record))
            return "no $MFT record resolves to that path";

        var data = record.Attributes.OfType<Data>().FirstOrDefault(a => string.IsNullOrEmpty(a.Name));
        if (data?.NonResidentData is not { } nonResident)
            return "no non-resident unnamed $DATA";

        var runs = AccumulateRuns(nonResident.DataRuns);
        var actualSize = (long)nonResident.ActualSize;
        var plan = PlanCompressionUnits(runs, (int)_geometry.BytesPerCluster, actualSize, (long)nonResident.InitializedSize);
        var runText = string.Join(" ", runs.Select(r => r.StartLcn < 0 ? $"{r.LengthClusters}@sparse" : $"{r.LengthClusters}@{r.StartLcn}"));
        var planText = plan is null
            ? "PLAN=REFUSED"
            : string.Join(" ", plan.Select(u => $"[{u.Offset}:{(u.PresentBytes == 0 ? "hole" : u.Stored ? "stored" : "lznt1")}:{u.PresentBytes}->{u.PlainBytes}]"));
        return $"flag={data.AttributeDataFlag} actualSize={actualSize:N0} init={nonResident.InitializedSize:N0} vcn={nonResident.StartingVirtualClusterNumber}-" +
               $"{nonResident.EndingVirtualClusterNumber} runs=[{runText}] {planText}";
    }

    /// <summary>Reassemble a compressed $DATA into its plaintext, decompressing each unit that needs
    /// it. Returns null (footprint-disclosed) if the layout or any unit's LZNT1 stream will not
    /// decode — never a partially-decoded buffer the caller could mistake for the file.</summary>
    private byte[]? ReadCompressed(string moduleId, CollectionContext context, string path,
        IReadOnlyList<(long LengthClusters, long StartLcn)> runs, long actualSize, long initializedSize)
    {
        var clusterSize = (int)_geometry.BytesPerCluster;
        var plan = PlanCompressionUnits(runs, clusterSize, actualSize, initializedSize);
        if (plan is null)
        {
            RecordFallback(moduleId, context, path,
                $"its $DATA is Compressed but its {runs.Count} cluster runs do not describe a " +
                $"{CompressionUnitClusters}-cluster-unit layout over {clusterSize}-byte clusters covering " +
                $"the declared {actualSize:N0} bytes — decoding it would be a guess at the wrong alignment");
            return null;
        }

        if (!_compressionUnitDisclosed)
        {
            _compressionUnitDisclosed = true;
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"Compressed system files on '{_volumePath}' were unpacked in memory. NTFS-compressed $DATA was decompressed " +
                $"(LZNT1) so that OS-locked compressed artifacts — Security.evtx, System.evtx and " +
                "Application.evtx among them — could be read by the raw route instead of falling back to " +
                "a file API that cannot open them. Disclosed assumption: the compression unit is taken to " +
                $"be {CompressionUnitClusters} clusters " +
                $"({CompressionUnitClusters * clusterSize / 1024} KiB), since the $MFT parser in use " +
                "does not expose the attribute header's CompressionUnitSize field. That is the only value " +
                "shipping NTFS writes (compression is refused on volumes with clusters over 4 KiB), and " +
                "any file whose run layout or LZNT1 stream contradicts it is refused and disclosed " +
                "individually rather than decoded. Nothing was written to the volume.");
        }

        var output = new byte[actualSize];
        byte[]? unit = null;
        using var stream = OpenRunStream(runs, long.MaxValue, initializedSize);
        foreach (var (offset, presentBytes, plainBytes, stored) in plan)
        {
            if (presentBytes == 0)
                continue; // whole unit is a hole; `output` is already zero there

            stream.Position = offset;
            if (stored)
            {
                stream.ReadExactly(output, (int)offset, plainBytes);
                continue;
            }

            unit ??= new byte[CompressionUnitClusters * clusterSize];
            stream.ReadExactly(unit, 0, presentBytes);

            // Decompress to the WHOLE unit, then copy only the part that belongs to the file. NTFS
            // compresses the full 64 KiB window even when the file ends inside it, so the FINAL unit's
            // stream routinely decodes to more than the file's remaining bytes — asking for only those
            // bytes made every such stream look malformed. Real-host measurement (2026-09-02): that
            // refused 21 of 180 *.evtx, Windows PowerShell.evtx and
            // Microsoft-Windows-PowerShell%4Operational.evtx among them.
            var plain = Lznt1.Decompress(unit.AsSpan(0, presentBytes), unit.Length);
            if (plain is null)
            {
                RecordFallback(moduleId, context, path,
                    $"its compressed $DATA unit at byte {offset:N0} is not a well-formed LZNT1 stream — " +
                    "returning a partly-decoded body would be silently wrong");
                return null;
            }
            plain.AsSpan(0, plainBytes).CopyTo(output.AsSpan((int)offset));
        }
        return output;
    }

    // ---- cluster runs → bytes --------------------------------------------------------------------

    /// <summary>A read-only seekable stream over a $DATA cluster-run list. Sparse runs read as zeros.
    /// Shares this reader's volume handle, so it is single-threaded and only valid until
    /// <see cref="Dispose"/>.</summary>
    /// <param name="initializedLength">The attribute's INITIALIZED size. Bytes at or after it read as
    /// zeros: those clusters are allocated but were never written, so they still hold whatever the
    /// volume's previous tenant left there. Pass <see cref="long.MaxValue"/> when every byte covered by
    /// the runs is initialized.</param>
    private RunStream OpenRunStream(IReadOnlyList<(long LengthClusters, long StartLcn)> runs, long length, long initializedLength) =>
        new RunStream(_volume, runs, _geometry.BytesPerCluster, _geometry.BytesPerSector, length, initializedLength);

    private sealed class RunStream : Stream
    {
        private readonly Stream _volume;
        private readonly long[] _runVolumeOffset;
        private readonly long[] _runByteLength;
        // Sparseness gets its OWN array rather than riding a negative _runVolumeOffset sentinel.
        // Overloading a negative offset conflated two unrelated states: a large untrusted LCN times
        // the cluster size can overflow to a negative product, which the sentinel scheme read as a
        // hole, making Read() Clear() the buffer and return FABRICATED ZEROS as file content — with
        // no volume read and no disclosure. Separate concepts, separate storage.
        private readonly bool[] _runSparse;
        private readonly long _length;

        // NTFS tracks an INITIALIZED size separately from the file size: clusters between the two are
        // allocated but never written, and the OS returns zeros for them. A raw reader that skips this
        // does not merely return wrong bytes — it returns the DELETED CONTENT OF WHATEVER FILE HELD
        // THOSE CLUSTERS BEFORE, spliced into the middle of an unrelated artifact. Measured on a real
        // host (2026-09-02): Microsoft-Windows-AppXDeployment%4Operational.evtx read back with ARM64
        // machine code at byte 131,072 where the file API returns zeros.
        private readonly long _initialized;
        // A handle on \\.\C: rejects any read whose byte offset or length is not sector-aligned with
        // ERROR_INVALID_PARAMETER ("The parameter is incorrect"). Every read is therefore widened to
        // sector bounds through _scratch and the requested slice copied out. Without this the raw
        // route only ever worked for files whose size happened to be a sector multiple: on the VM,
        // registry hives (always whole 4KiB bins) read fine while 380 of 397 prefetch files — real
        // sizes, arbitrary tails — failed on their very first read and fell back to the file API.
        private readonly int _bytesPerSector;
        private byte[] _scratch = Array.Empty<byte>();
        private long _position;

        public RunStream(Stream volume, IReadOnlyList<(long LengthClusters, long StartLcn)> runs,
            long bytesPerCluster, int bytesPerSector, long length, long initializedLength)
        {
            _volume = volume;
            _initialized = initializedLength;
            _bytesPerSector = bytesPerSector > 0 ? bytesPerSector : 512;
            var offsets = new List<long>(runs.Count);
            var lengths = new List<long>(runs.Count);
            var sparse = new List<bool>(runs.Count);
            long total = 0;
            foreach (var (lengthClusters, startLcn) in runs)
            {
                // Untrusted run list: reject a cluster count that would overflow or address past any
                // plausible volume rather than trusting it into a seek.
                if (lengthClusters <= 0 || lengthClusters > long.MaxValue / bytesPerCluster)
                    break;
                long runBytes = lengthClusters * bytesPerCluster;
                if (total > long.MaxValue - runBytes)
                    break;

                bool isSparse = startLcn < 0;
                long volumeOffset = 0;
                if (!isSparse)
                {
                    // Bound the LCN *before* multiplying, symmetrically with the length guard above.
                    if (startLcn > long.MaxValue / bytesPerCluster)
                        break;
                    volumeOffset = startLcn * bytesPerCluster;
                }

                offsets.Add(volumeOffset);
                lengths.Add(runBytes);
                sparse.Add(isSparse);
                total += runBytes;
            }
            _runVolumeOffset = offsets.ToArray();
            _runByteLength = lengths.ToArray();
            _runSparse = sparse.ToArray();
            // A record's declared real size is untrusted and may exceed what the runs actually cover.
            // The runs are the physical truth, so they cap Length — and callers MUST compare Length
            // against the declared size to detect that case rather than accept a short body.
            _length = Math.Min(length, total);

            // Where real (non-sparse) data starts, in this stream's own logical byte coordinates — a
            // sparse-tolerant sibling of the len==0 case: a caller bounding its own tail read (e.g.
            // $UsnJrnl:$J, which is commonly a multi-GB file with a multi-GB leading sparse hole) uses
            // this to skip straight past the hole instead of allocating a buffer for known zeros.
            // Falls back to _length (no real data found) if every run turned out to be sparse.
            long cursor = 0;
            FirstNonSparseOffset = _length;
            for (int i = 0; i < _runSparse.Length; i++)
            {
                if (!_runSparse[i]) { FirstNonSparseOffset = Math.Min(cursor, _length); break; }
                cursor += _runByteLength[i];
            }
        }

        public long FirstNonSparseOffset { get; }

        public override bool CanRead => true;
        public override bool CanSeek => true;
        public override bool CanWrite => false;
        public override long Length => _length;

        public override long Position
        {
            get => _position;
            set => _position = value < 0 ? throw new ArgumentOutOfRangeException(nameof(value)) : value;
        }

        // ponytail: linear scan over the run list per Read (now once per RUN visited within a call,
        // not once per call). Real $MFT/hive run lists are tens to low thousands of entries, so this
        // is nothing; if a pathologically fragmented volume ever shows up in a profile, swap in a
        // cumulative-offset array + binary search.
        //
        // FIX (2026-09-27, wip/mft-bulk-read): this used to return after the FIRST run boundary,
        // capping every call to min(count, runBytes-intra) — harmless for a single contiguous run
        // (the common case this class was written and measured against), but on a FRAGMENTED $MFT it
        // silently defeated OpenMftStream's outer BufferedStream(1 MiB): BufferedStream asks this
        // stream for a 1 MiB fill, gets back only one run's worth (as little as one cluster), and has
        // to come back for the NEXT run on the NEXT logical read — one raw-device Seek+Read PER RUN
        // instead of per ~1 MiB window. Root cause of the ~5 MB/s $MFT read measured on the real
        // Windows 11 ARM VM (118 GB volume, 353k records): confirmed by instrumenting a counting
        // Stream in place of the volume handle — a single-run synthetic $MFT already got clean 1 MiB
        // reads through BufferedStream, so the defect is specifically the per-run cap, not the
        // buffering layer. Now loops across consecutive runs (and sparse holes) within ONE call until
        // `count` bytes are assembled or the stream truly runs out, so a fragmented $MFT still gets
        // large fills — each run/hole segment costs its own device read (unavoidable: separate
        // physical runs are not contiguous on disk), but the CALLER (BufferedStream) only comes back
        // once per ~1 MiB of logical data instead of once per run.
        public override int Read(byte[] buffer, int offset, int count)
        {
            ValidateBufferArguments(buffer, offset, count);
            long remaining = _length - _position;
            if (remaining <= 0 || count <= 0)
                return 0;
            count = (int)Math.Min(count, remaining);

            int total = 0;
            while (total < count)
            {
                long walked = 0;
                int i = 0;
                for (; i < _runByteLength.Length; i++)
                {
                    if (_position < walked + _runByteLength[i])
                        break;
                    walked += _runByteLength[i];
                }
                if (i == _runByteLength.Length)
                    break; // run list exhausted before `remaining` did — inconsistent, stop here

                long intra = _position - walked;
                int want = (int)Math.Min(count - total, _runByteLength[i] - intra);
                int n;
                if (_runSparse[i])
                {
                    buffer.AsSpan(offset + total, want).Clear(); // genuine sparse hole → zeros, no volume read
                    n = want;
                }
                else
                {
                    // Throw rather than return 0: CopyTo/ReadAllBytesCapped treat 0 as clean EOF, so
                    // returning it here would silently produce a SHORT body that looks complete.
                    // TryReadFile catches IOException and discloses the fallback.
                    n = ReadSectorAligned(_runVolumeOffset[i] + intra, buffer, offset + total, want);
                    if (n <= 0)
                        throw new IOException(
                            $"raw volume read returned no data at offset {_runVolumeOffset[i] + intra} — " +
                            "the cluster run addresses past the end of the volume");
                }
                // Zero anything at or past the initialized size — see _initialized.
                if (_position >= _initialized)
                    buffer.AsSpan(offset + total, n).Clear();
                else if (_position + n > _initialized)
                {
                    var keep = (int)(_initialized - _position);
                    buffer.AsSpan(offset + total + keep, n - keep).Clear();
                }

                _position += n;
                total += n;
                // A short device read (true end of volume mid-run) or a short sparse fill means the
                // caller asked for more than this segment could give — stop rather than looping back
                // into the same exhausted spot, matching the original single-segment contract.
                if (n < want)
                    break;
            }
            return total;
        }

        /// <summary>Reads <paramref name="count"/> bytes from <paramref name="volumeOffset"/> by
        /// widening the request to sector bounds and copying the wanted slice out. Runs are
        /// cluster-aligned and cluster-length, and a cluster is a whole number of sectors, so the
        /// widened window never leaves the run it belongs to.</summary>
        private int ReadSectorAligned(long volumeOffset, byte[] buffer, int offset, int count)
        {
            long alignedOffset = volumeOffset - volumeOffset % _bytesPerSector;
            int lead = (int)(volumeOffset - alignedOffset);
            int alignedCount = checked((lead + count + _bytesPerSector - 1) / _bytesPerSector * _bytesPerSector);
            if (_scratch.Length < alignedCount)
                _scratch = new byte[alignedCount];

            _volume.Seek(alignedOffset, SeekOrigin.Begin);
            int filled = 0;
            while (filled < alignedCount)
            {
                int read = _volume.Read(_scratch, filled, alignedCount - filled);
                if (read <= 0)
                    break; // short at end of volume — report what the lead offset actually covers
                filled += read;
            }
            if (filled <= lead)
                return 0;

            int usable = Math.Min(count, filled - lead);
            _scratch.AsSpan(lead, usable).CopyTo(buffer.AsSpan(offset, usable));
            return usable;
        }

        public override long Seek(long offset, SeekOrigin origin)
        {
            long target = origin switch
            {
                SeekOrigin.Begin => offset,
                SeekOrigin.Current => _position + offset,
                SeekOrigin.End => _length + offset,
                _ => throw new ArgumentOutOfRangeException(nameof(origin)),
            };
            // Symmetric with the Position setter. MFT.Mft drives this Seek from untrusted structure
            // offsets, so a negative target must be rejected, not silently stored.
            if (target < 0)
                throw new ArgumentOutOfRangeException(nameof(offset), "cannot seek to a negative position");
            _position = target;
            return _position;
        }

        public override void Flush() { }
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    public void Dispose()
    {
        ParsedHives.Clear();
        _volume.Dispose();
    }
}
