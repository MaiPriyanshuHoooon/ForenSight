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

    private readonly FileStream _volume;
    private readonly NtfsBootSector _geometry;
    private readonly string _volumePath;

    // Parsed ONCE per instance, never per call (the $MFT parse is the expensive part). Null +
    // _indexAttempted == true means the parse was tried and failed — do not retry it per lookup.
    private Dictionary<string, FileRecord>? _pathIndex;
    private bool _indexAttempted;

    // Entry-number -> FILE record, built alongside _pathIndex. OpenNamedStream needs this to resolve
    // $ATTRIBUTE_LIST extension records by MFT entry number (they carry no reconstructable path of
    // their own — only the base record does).
    private Dictionary<uint, FileRecord>? _entryIndex;

    private WindowsRawVolumeReader(FileStream volume, NtfsBootSector geometry, string volumePath)
    {
        _volume = volume;
        _geometry = geometry;
        _volumePath = volumePath;
    }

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
                "Raw-volume reader: not opened — this is not a Windows host. The raw NTFS sector reader " +
                "is Windows-only; macOS/Linux artifact collection uses its own per-OS path. No handle was " +
                "opened and no error was raised.");
            return null;
        }

        // Rung 2 — elevation. Raw \\.\X: needs an elevated token (NOT SeBackupPrivilege).
        if (!Environment.IsPrivilegedProcess)
        {
            context.Footprint.Record(FootprintKind.Elevation, moduleId,
                "Raw-volume reader: not opened — a raw volume handle (\\\\.\\X:) requires an ELEVATED " +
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
        var volumePath = WindowsVolumeIdentity.TryGetVolumeGuidPath(context.TargetPath)?.TrimEnd('\\')
            ?? (RawVolume.DriveLetter(context.TargetPath) is { } drive ? $@"\\.\{drive}:" : null);
        if (volumePath is null)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"Raw-volume reader: not opened — could not resolve the volume holding target " +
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
                    $"Raw-volume reader: opened and immediately closed '{volumePath}' — sector 0 is not a " +
                    "valid NTFS $Boot (wrong OEM ID or out-of-range geometry). The raw reader is NTFS-only " +
                    "in v1 (FAT32/exFAT/ReFS are not parsed), so it declined rather than misread the " +
                    "volume. The caller falls back to the disclosed standard-API path. Nothing was written.");
                return null;
            }

            context.Footprint.Record(FootprintKind.Elevation, moduleId,
                $"Raw-volume reader: opened RAW volume handle '{volumePath}' (read-only, " +
                $"FileShare.ReadWrite, elevated token; {geometry.BytesPerCluster}-byte clusters, " +
                $"{geometry.RecordSize}-byte FILE records, $MFT at LCN {geometry.MftLcn}). Sector reads " +
                "bypass the file API entirely: no artifact's atime/mtime/ctime is touched ( satisfied, " +
                "not merely disclosed) and OS file locks do not apply. No write is ever issued to the volume.");
            return new WindowsRawVolumeReader(volume, geometry, volumePath);
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            volume?.Dispose();
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"Raw-volume reader: could not open '{volumePath}' ({ex.GetType().Name}: {ex.Message}) — " +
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
        return OpenRunStream(runs, length: long.MaxValue);
    }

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
        var index = PathIndex(moduleId, context);
        if (index is null)
            return null; // already disclosed once by PathIndex

        var key = NormalizePath(windowsAbsolutePath);
        if (key is null || !index.TryGetValue(key, out var record))
        {
            RecordFallback(moduleId, context, windowsAbsolutePath,
                "no allocated $MFT record resolves to that path on this volume (the file does not exist, " +
                "or its path could not be reconstructed from the record's parent chain)");
            return null;
        }

        // $ATTRIBUTE_LIST means this file's attributes are spread over MULTIPLE FILE records, and
        // MFT.Mft does NOT merge extension records into the base record — it exposes only
        // GetDirectoryContents/GetFullParentPath. So the $DATA visible here would hold just the
        // FIRST fragment's cluster runs while its ActualSize reports the WHOLE file. Reassembling
        // that yields a silently TRUNCATED body presented as complete, which is worse than falling
        // back — and it is exactly the shape of a large fragmented SOFTWARE/SYSTEM hive, i.e. the
        // primary phase-1a target. Refuse before we can be fooled.
        if (record.Attributes.Any(a => a.AttributeType == AttributeType.AttributeList))
        {
            RecordFallback(moduleId, context, windowsAbsolutePath,
                "its $MFT record uses an $ATTRIBUTE_LIST (its attributes span multiple FILE records). " +
                "The parser exposes only the base record, so the raw route could reassemble at most the " +
                "first fragment and would report it as the whole file");
            return null;
        }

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

        // Compressed/sparse/encrypted $DATA needs NTFS decompression or EFS keys that raw cluster
        // reassembly does not do. Refusing is mandatory: reassembling the runs anyway would hand the
        // caller plausible-looking WRONG bytes, which is worse than falling back. (EZ's DataRun drops
        // the sparse marker — a sparse run arrives as offset 0 — so the attribute flag is the only
        // reliable signal, and it is checked BEFORE the runs are accumulated.)
        if (data.AttributeDataFlag != 0)
        {
            RecordFallback(moduleId, context, windowsAbsolutePath,
                $"its $DATA is {data.AttributeDataFlag} — raw cluster reassembly does not decompress, " +
                "de-sparse or decrypt, and returning the raw clusters would be silently wrong");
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
        // Inert here: the AttributeDataFlag check above already refused Sparse, so a zero-delta run
        // — AccumulateRuns' sparse signal — cannot legitimately occur in this non-sparse attribute.
        var runs = AccumulateRuns(nonResident.DataRuns);
        if (runs.Count == 0)
        {
            RecordFallback(moduleId, context, windowsAbsolutePath, "its $DATA cluster-run list is empty or corrupt");
            return null;
        }

        try
        {
            using var stream = OpenRunStream(runs, actualSize);

            // COVERAGE CHECK — the contract's load-bearing assertion. RunStream.Length is
            // min(actualSize, bytes the runs actually cover), and the ctor drops runs that fail its
            // own overflow guards, so anything short here means the runs do not describe the whole
            // file. Returning that would hand the caller a truncated body indistinguishable from a
            // complete one: neither a raw success nor a disclosed fallback, which defeats §6.2.
            if (stream.Length < actualSize)
            {
                RecordFallback(moduleId, context, windowsAbsolutePath,
                    $"its $DATA cluster runs cover only {stream.Length:N0} of the {actualSize:N0} bytes the " +
                    "record declares, so the raw route can only produce a TRUNCATED body");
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
        var index = PathIndex(moduleId, context);
        if (index is null)
            return null; // already disclosed once by PathIndex

        var key = NormalizePath(windowsAbsolutePath);
        if (key is null || !index.TryGetValue(key, out var record))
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

        const AttributeDataFlag Disallowed = AttributeDataFlag.Compressed | AttributeDataFlag.Encrypted;
        var tuples = new List<(ulong StartVcn, ulong EndVcn, IReadOnlyList<DataRun> DataRuns)>(fragments.Count);
        long actualSize = 0;
        foreach (var frag in fragments.OrderBy(f => f.NonResidentData?.StartingVirtualClusterNumber ?? 0))
        {
            // Compressed/Encrypted still refused outright — raw cluster math cannot undo either.
            // Sparse is now allowed: AccumulateRuns marks it and RunStream zero-fills it below.
            if ((frag.AttributeDataFlag & Disallowed) != 0)
            {
                RecordFallback(moduleId, context, windowsAbsolutePath,
                    $"its '{streamName}' stream is {frag.AttributeDataFlag} — raw cluster reassembly does " +
                    "not decompress or decrypt, and returning the raw clusters would be silently wrong");
                return null;
            }

            var nonResident = frag.NonResidentData;
            if (nonResident is null)
            {
                RecordFallback(moduleId, context, windowsAbsolutePath,
                    $"its '{streamName}' stream mixes a resident fragment with non-resident ones — raw " +
                    "reassembly across extension records does not handle that");
                return null;
            }

            tuples.Add((nonResident.StartingVirtualClusterNumber, nonResident.EndingVirtualClusterNumber, nonResident.DataRuns));
            actualSize = (long)nonResident.ActualSize;
        }

        var merged = MergeOrderedFragments(tuples, out var gapAtExpectedVcn);
        if (merged is null)
        {
            // VCN-contiguity is the multi-fragment analog of TryReadFile's "starts at VCN 0" check: a
            // gap here means a fragment is MISSING (a record this parser could not resolve, or one
            // $ATTRIBUTE_LIST simply doesn't list), and splicing across it would fabricate a spliced-
            // together stream that never existed on disk. Refuse rather than guess.
            RecordFallback(moduleId, context, windowsAbsolutePath,
                $"its '{streamName}' stream's fragments are not contiguous in VCN space (expected the " +
                $"next fragment to start at VCN {gapAtExpectedVcn}) — refusing rather than splice a gap");
            return null;
        }

        if (actualSize < 0)
        {
            RecordFallback(moduleId, context, windowsAbsolutePath, $"its '{streamName}' stream declares a negative size");
            return null;
        }
        if (merged.Count == 0)
        {
            RecordFallback(moduleId, context, windowsAbsolutePath, $"its '{streamName}' stream's cluster-run list is empty or corrupt");
            return null;
        }

        var stream = OpenRunStream(merged, actualSize);
        // Same coverage-check contract as TryReadFile, adapted to the MERGED list: the runs must cover
        // the WHOLE declared size across every fragment, or this would silently hand back a truncated
        // stream indistinguishable from a complete one.
        if (stream.Length < actualSize)
        {
            stream.Dispose();
            RecordFallback(moduleId, context, windowsAbsolutePath,
                $"its '{streamName}' stream's cluster runs cover only {stream.Length:N0} of the {actualSize:N0} " +
                "declared bytes — the raw route can only produce a TRUNCATED body");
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
            var data = record.Attributes.OfType<Data>().FirstOrDefault(a => string.Equals(a.Name, streamName, StringComparison.Ordinal));
            if (data is null)
            {
                RecordFallback(moduleId, context, windowsAbsolutePath, $"its $MFT record carries no named '{streamName}' data stream");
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
                $"its $ATTRIBUTE_LIST carries no '{streamName}' stream entries — the HAND-PARSED list " +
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
                    $"its $ATTRIBUTE_LIST names a '{streamName}' entry with no entry-info to resolve it by");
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
                $"its $ATTRIBUTE_LIST carries no '{streamName}' stream entries — the EZ-decoded list " +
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
        if (_entryIndex is null)
        {
            RecordFallback(moduleId, context, windowsAbsolutePath,
                "its $ATTRIBUTE_LIST names extension records but this volume's FILE-record index is unavailable");
            return null;
        }
        var fragments = new List<Data>();
        var seen = new HashSet<uint>();
        foreach (var entryNumber in entryNumbers)
        {
            if (!seen.Add(entryNumber))
                continue; // one entry may legitimately point back at the base record itself
            if (!_entryIndex.TryGetValue(entryNumber, out var extRecord))
            {
                RecordFallback(moduleId, context, windowsAbsolutePath,
                    $"its $ATTRIBUTE_LIST references FILE record {entryNumber} for the '{streamName}' " +
                    "stream, which was not found in this volume's $MFT");
                return null;
            }
            var extData = extRecord.Attributes.OfType<Data>().FirstOrDefault(a => string.Equals(a.Name, streamName, StringComparison.Ordinal));
            if (extData is null)
            {
                RecordFallback(moduleId, context, windowsAbsolutePath,
                    $"its $ATTRIBUTE_LIST references FILE record {entryNumber} for the '{streamName}' " +
                    "stream, but that record carries no such data attribute");
                return null;
            }
            fragments.Add(extData);
        }
        return fragments;
    }

    /// <summary>Read raw FILE record <paramref name="entryNumber"/> off the reassembled $MFT stream —
    /// record N lives at byte offset <c>N * RecordSize</c>. Returns null (never throws) on any bounds
    /// or short-read failure. Callers still need <see cref="MftDeletedCollector.ParseRecord"/> to
    /// validate the "FILE" magic and apply the update-sequence fixup before trusting the bytes.</summary>
    private byte[]? ReadRawFileRecord(uint entryNumber)
    {
        using var mftStream = OpenMftStream();
        if (mftStream is null)
            return null;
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
    /// attributes like $STANDARD_INFORMATION), and the low-48-bit MFT entry number of the FILE record
    /// actually holding that attribute instance.</summary>
    internal readonly record struct AttributeListEntry(uint AttributeType, string Name, uint MftEntryNumber);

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
            string name = string.Empty;
            if (nameLenChars > 0 && pos + nameOffset + nameLenChars * 2 <= pos + entryLength)
                name = Encoding.Unicode.GetString(content.Slice(pos + nameOffset, nameLenChars * 2));
            entries.Add(new AttributeListEntry(attrType, name, mftEntryNumber));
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

    /// <summary>The absolute-path → FILE-record index, built once per instance from a single $MFT
    /// parse. Null (disclosed once) if the $MFT cannot be read or parsed.</summary>
    private Dictionary<string, FileRecord>? PathIndex(string moduleId, CollectionContext context)
    {
        if (_indexAttempted)
            return _pathIndex;
        _indexAttempted = true;

        Dictionary<string, FileRecord> index;
        int recordCount;
        try
        {
            using var mftStream = OpenMftStream();
            if (mftStream is null)
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"Raw-volume reader: FILE record 0 ($MFT itself) on '{_volumePath}' would not parse, so " +
                    "the $MFT could not be located. No artifact can be read by the raw route on this volume; " +
                    "every caller falls back to the disclosed standard-API path.");
                return null;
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
            _entryIndex = byEntry; // OpenNamedStream's $ATTRIBUTE_LIST extension-record lookup
            index = BuildPathIndex(byEntry, recordCount);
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
                $"Raw-volume reader: parsing or indexing the $MFT of '{_volumePath}' failed " +
                $"({ex.GetType().Name}: {ex.Message}) — the table is damaged or malformed. The raw route " +
                "is unavailable for this volume; every caller falls back to the disclosed standard-API " +
                "path. The scan continues; nothing was written.");
            return null;
        }

        // Tripwire for the exact failure above: a volume with records but NOTHING resolvable is a
        // broken index, not a legitimately empty one, and it degrades every caller to the standard
        // API without any single caller being able to tell. Say so once, loudly.
        if (index.Count == 0 && recordCount > 0)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"Raw-volume reader: the $MFT of '{_volumePath}' parsed to {recordCount:N0} allocated FILE " +
                "records but NOT ONE resolved to a full path, so the raw route can serve no read at all. " +
                "That combination is a defect in this reader, not a property of the volume — treat every " +
                "'was NOT read by the raw route' line below as unexplained, and treat any OS-locked " +
                "artifact (SYSTEM/SOFTWARE/NTUSER.DAT and everything derived from them) as MISSING from " +
                "this run rather than absent from the target.");

        context.Footprint.Record(FootprintKind.Elevation, moduleId,
            $"Raw-volume reader: parsed the $MFT of '{_volumePath}' in memory ({recordCount:N0} " +
            $"allocated FILE records, {index.Count:N0} path-resolvable files). Read entirely via raw " +
            "sector reads — no file was opened through the Windows file API, so no artifact's atime was " +
            "touched and OS file locks did not apply. The parse is in-memory and ephemeral; nothing was " +
            "written to the target or anywhere else.");

        // ponytail: the whole $MFT is materialized in memory (EZ's Mft holds every FileRecord) plus a
        // path string per file — fine for the bounded artifact reads this suite does, but a
        // multi-million-file volume will cost real RAM. If that bites, the upgrade is a streaming
        // record walk that keeps only the handful of requested paths instead of a full index.
        _pathIndex = index;
        return _pathIndex;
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
    internal static Dictionary<string, FileRecord> BuildPathIndex(Dictionary<uint, FileRecord> byEntry, int recordCount)
    {
        var directoryPaths = new Dictionary<uint, string?> { [RootDirectoryEntry] = string.Empty };
        var index = new Dictionary<string, FileRecord>(recordCount, StringComparer.Ordinal);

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
                if (ResolveDirectoryPath(parentRef.MftEntryNumber, byEntry, directoryPaths) is not { } parent)
                    continue;
                var full = NormalizePath(parent.Length == 0 ? name : parent + "\\" + name);
                if (full is not null)
                    index[full] = record; // last writer wins on a hardlink/name collision — same body either way
            }
        }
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
    private static void RecordFallback(string moduleId, CollectionContext context, string path, string reason) =>
        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"Raw-volume reader: '{path}' was NOT read by the raw route — {reason}. The caller reads " +
            "this artifact through the standard Windows file API instead, which cannot open OS-locked " +
            "files and may update the artifact's atime unless NtfsDisableLastAccessUpdate is set on the " +
            "host. The artifact is NOT silently skipped; only its evidence route changed.");

    /// <summary>FILE record 0 is <c>$MFT</c> itself; its unnamed <c>$DATA</c> runs describe where the
    /// whole (possibly fragmented) table lives. This bootstrap parse cannot be delegated to the EZ
    /// library — that library needs the $MFT stream this method exists to produce. Reuses the record
    /// parser <c>MftDeletedCollector</c> already ships and tests rather than duplicating it.</summary>
    private IReadOnlyList<(long LengthClusters, long StartLcn)>? MftDataRuns()
    {
        var record0 = RawVolume.ReadAt(_volume, _geometry.MftLcn * _geometry.BytesPerCluster, _geometry.RecordSize);
        if (record0 is null)
            return null;
        var parsed = MftDeletedCollector.ParseRecord(record0, 0);
        return parsed?.DataRuns is { Count: > 0 } runs ? runs : null;
    }

    // ---- cluster runs → bytes --------------------------------------------------------------------

    /// <summary>A read-only seekable stream over a $DATA cluster-run list. Sparse runs read as zeros.
    /// Shares this reader's volume handle, so it is single-threaded and only valid until
    /// <see cref="Dispose"/>.</summary>
    private RunStream OpenRunStream(IReadOnlyList<(long LengthClusters, long StartLcn)> runs, long length) =>
        new RunStream(_volume, runs, _geometry.BytesPerCluster, _geometry.BytesPerSector, length);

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
            long bytesPerCluster, int bytesPerSector, long length)
        {
            _volume = volume;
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

        // ponytail: linear scan over the run list per Read. Real $MFT/hive run lists are tens of
        // entries, so this is nothing; if a pathologically fragmented volume ever shows up in a
        // profile, swap in a cumulative-offset array + binary search.
        public override int Read(byte[] buffer, int offset, int count)
        {
            ValidateBufferArguments(buffer, offset, count);
            long remaining = _length - _position;
            if (remaining <= 0 || count <= 0)
                return 0;
            count = (int)Math.Min(count, remaining);

            long walked = 0;
            for (int i = 0; i < _runByteLength.Length; i++)
            {
                long runBytes = _runByteLength[i];
                if (_position >= walked + runBytes)
                {
                    walked += runBytes;
                    continue;
                }
                long intra = _position - walked;
                int n = (int)Math.Min(count, runBytes - intra);
                if (_runSparse[i])
                {
                    buffer.AsSpan(offset, n).Clear(); // genuine sparse hole → zeros, no volume read
                }
                else
                {
                    // Throw rather than return 0: CopyTo/ReadAllBytesCapped treat 0 as clean EOF, so
                    // returning it here would silently produce a SHORT body that looks complete.
                    // TryReadFile catches IOException and discloses the fallback.
                    n = ReadSectorAligned(_runVolumeOffset[i] + intra, buffer, offset, n);
                    if (n <= 0)
                        throw new IOException(
                            $"raw volume read returned no data at offset {_runVolumeOffset[i] + intra} — " +
                            "the cluster run addresses past the end of the volume");
                }
                _position += n;
                return n;
            }
            return 0;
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

    public void Dispose() => _volume.Dispose();
}
