using System.Buffers.Binary;
using System.Text;
using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.Windows;

/// <summary>
/// <c>$UsnJrnl</c> (NTFS change journal) sub-collector for Gateway #15 phase-1c (docs/gateways/
/// filesystem-system-artifacts.md §1.1/§6.5): reads <c>$Extend\$UsnJrnl</c>'s named <c>:$J</c>
/// alternate data stream and decodes every <c>USN_RECORD_V2</c>/<c>V3</c> entry — file create/
/// delete/rename/close-with-data-change events, including for files that no longer exist.
///
/// Hand-rolled per §6.5 (no external library needed — Microsoft's own fixed-layout
/// <c>USN_RECORD_V2</c>/<c>V3</c> structs, MSDN/ntifs.h documented, versioned and bounded). Applies
/// the same fail-closed, bounds-checked discipline as <c>ShimcacheParser</c>: an unrecognized
/// <c>MajorVersion</c> is rejected outright (never guessed at), a declared <c>RecordLength</c> is
/// never trusted past the buffer, and a single corrupt/hostile record is isolated — skipped without
/// discarding records already parsed before it (§4.3, doubly important on a full-journal walk).
///
/// Access pattern mirrors every other artifact in this suite: raw route first
/// (<see cref="WindowsRawVolumeReader.OpenNamedStream"/>), disclosed standard-file-API fallback
/// second. Unlike the unnamed-$DATA artifacts phase-1a/1b read, <c>$UsnJrnl:$J</c> is commonly
/// SPARSE (Windows manages it as a sparse file as the journal wraps) — the raw route refuses sparse
/// data outright (see <see cref="WindowsRawVolumeReader.OpenNamedStream"/>'s remarks) rather than
/// risk misreading it, so the standard-API fallback here is not a downgrade: the OS itself resolves
/// sparse holes correctly through the ordinary file API, where raw cluster math cannot.
/// </summary>
internal static class UsnJrnlCollector
{
    private const string Sub = "NTFS $UsnJrnl";

    // Fixed USN_RECORD header sizes (Microsoft-documented, ntifs.h). V2's two file-reference fields
    // are 8-byte DWORDLONGs; V3's are 16-byte FILE_ID_128s (ReFS support) — everything after them
    // shifts by 16 bytes accordingly. V1/V4 exist on paper but no shipping NTFS/ReFS driver emits
    // them — rejecting an unrecognized MajorVersion (FAIL CLOSED) rather than guessing a layout is
    // the exact discipline ShimcacheParser already applies to an unrecognized signature.
    private const int V2HeaderSize = 60; // through FileNameOffset, before the variable-length name
    private const int V3HeaderSize = 76;

    // Lab-tier caps: generous over any typical $UsnJrnl MaximumSize configuration (classic default
    // 32MB; many real deployments configure far larger), but still bounded — a live, still-growing
    // journal has no natural upper size this collector can trust.
    private const long MaxJournalBytes = 1024L * 1024 * 1024; // 1 GB
    private const int MaxRecords = 1_000_000;

    [Flags]
    internal enum UsnReason : uint
    {
        DataOverwrite = 0x00000001,
        DataExtend = 0x00000002,
        DataTruncation = 0x00000004,
        NamedDataOverwrite = 0x00000010,
        NamedDataExtend = 0x00000020,
        NamedDataTruncation = 0x00000040,
        FileCreate = 0x00000100,
        FileDelete = 0x00000200,
        EaChange = 0x00000400,
        SecurityChange = 0x00000800,
        RenameOldName = 0x00001000,
        RenameNewName = 0x00002000,
        IndexableChange = 0x00004000,
        BasicInfoChange = 0x00008000,
        HardLinkChange = 0x00010000,
        CompressionChange = 0x00020000,
        EncryptionChange = 0x00040000,
        ObjectIdChange = 0x00080000,
        ReparsePointChange = 0x00100000,
        StreamChange = 0x00200000,
        TransactedChange = 0x00400000,
        IntegrityChange = 0x00800000,
        DesiredStorageClassChange = 0x01000000,
        Close = 0x80000000,
    }

    /// <summary>One decoded USN_RECORD_V2/V3. Pure data holder, no I/O.</summary>
    internal sealed record UsnEntry(
        int MajorVersion, ulong FileReferenceNumber, ulong ParentFileReferenceNumber,
        long Usn, long TimestampFileTime, uint Reason, uint SourceInfo, uint FileAttributes, string FileName);

    public static IReadOnlyList<Fact> Collect(
        string moduleId, CollectionContext context, WindowsRawVolumeReader? raw, CancellationToken ct)
    {
        if (context.HostOs != HostOs.Windows)
            return Array.Empty<Fact>();

        if (raw is null)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: skipped — the raw-volume reader is unavailable this run (see its own disclosed " +
                "reason above, e.g. not elevated). Without it there is no route to attempt the standard-API " +
                "fallback either (both need the same elevated, resolvable target volume).");
            return Array.Empty<Fact>();
        }

        var drive = RawVolume.DriveLetter(context.TargetPath);
        if (drive is null)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: could not derive a drive letter from target '{context.TargetPath}' — skipped.");
            return Array.Empty<Fact>();
        }
        var usnJrnlPath = $@"{drive}:\$Extend\$UsnJrnl";

        var stream = raw.OpenNamedStream(moduleId, context, usnJrnlPath, "$J");
        var viaRaw = stream is not null;
        if (stream is null)
        {
            // Disclosed standard-API fallback (§6.2). See the class doc: this is not "less correct"
            // than the raw route for THIS artifact — $UsnJrnl:$J is commonly sparse, and the OS
            // resolves that correctly through the ordinary file API, where raw cluster math cannot.
            try
            {
                stream = new FileStream(usnJrnlPath + ":$J", FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"{Sub}: both the raw route and the standard-API fallback failed to open " +
                    $"'{usnJrnlPath}:$J' (standard API: {ex.GetType().Name}: {ex.Message}) — the change " +
                    "journal may be disabled on this volume, or it is genuinely unreadable this run. Skipped.");
                return Array.Empty<Fact>();
            }
        }

        var facts = new List<Fact>();
        try
        {
            context.Footprint.Record(viaRaw ? FootprintKind.Elevation : FootprintKind.Other, moduleId,
                $"{Sub}: reading '{usnJrnlPath}:$J' via the " +
                (viaRaw
                    ? "RAW volume route (no atime touch, bypasses the OS file lock)"
                    : "standard file API (disclosed fallback — may touch this file's atime unless " +
                      "NtfsDisableLastAccessUpdate is set)") +
                $". Bounded to the first {MaxJournalBytes / (1024 * 1024):N0}MB of journal data / " +
                $"{MaxRecords:N0} records (whichever is hit first) — a Lab-tier full-parse cap, not a " +
                "triage-scope one.");

            var (buffer, truncated) = ReadCapped(stream, MaxJournalBytes, ct);
            if (truncated)
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"{Sub}: '{usnJrnlPath}:$J' exceeds the {MaxJournalBytes / (1024 * 1024):N0}MB read cap — " +
                    "only the FIRST bytes up to the cap were scanned; the journal timeline is TRUNCATED.");

            var entries = WalkBuffer(buffer, MaxRecords, out var skipped);
            foreach (var e in entries)
                facts.Add(ToFact(moduleId, e));

            if (skipped > 0)
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"{Sub}: {skipped:N0} corrupt/unrecognized record span(s) were skipped during the walk — " +
                    "every record successfully parsed before and after each one is kept.");
        }
        finally
        {
            stream.Dispose();
        }

        context.Progress.ReportItems(facts.Count);
        return facts;
    }

    /// <summary>Read up to <paramref name="capBytes"/> of <paramref name="stream"/>, TRUNCATING
    /// (not throwing) if it is larger — a partial-but-disclosed journal timeline is more forensically
    /// useful than an all-or-nothing refusal (mirrors <c>CarvingModule.ReadTarget</c>'s same
    /// truncate-and-disclose tradeoff for a Lab-tier full-surface read).</summary>
    private static (byte[] Buffer, bool Truncated) ReadCapped(Stream stream, long capBytes, CancellationToken ct)
    {
        long total;
        try { total = stream.Length; }
        catch (Exception ex) when (ex is IOException or NotSupportedException) { total = capBytes; }

        bool truncated = total > capBytes;
        int toRead = (int)Math.Min(total > 0 ? total : capBytes, capBytes);
        var buffer = new byte[toRead];
        int read = 0;
        while (read < toRead)
        {
            ct.ThrowIfCancellationRequested();
            int n = stream.Read(buffer, read, toRead - read);
            if (n == 0)
                break;
            read += n;
        }
        if (read < toRead)
            Array.Resize(ref buffer, read);
        return (buffer, truncated);
    }

    // ---- pure parsing engine (no I/O — the tested core) -------------------------------------------

    /// <summary>Walk a $UsnJrnl:$J buffer end-to-end, emitting every USN_RECORD_V2/V3 found.
    /// Fail-closed per-record: an unrecognized MajorVersion or a RecordLength that would read past
    /// the buffer is skipped, not thrown, so one corrupt/hostile record can never discard records
    /// already parsed before it. Always terminates — every branch strictly advances the cursor.</summary>
    internal static IReadOnlyList<UsnEntry> WalkBuffer(byte[] buffer, int maxRecords, out int skipped)
    {
        var results = new List<UsnEntry>();
        skipped = 0;
        int pos = 0;
        var span = buffer.AsSpan();

        while (pos + 4 <= buffer.Length && results.Count < maxRecords)
        {
            // Sparse $J commonly has large zero-filled holes between allocated ranges (Windows
            // manages the journal as a sparse file as it wraps). A RecordLength of 0 here means
            // either genuine end-of-data or the start of such a hole — skip straight to the next
            // non-zero byte instead of stepping one byte at a time, which would be prohibitively
            // slow across a multi-MB/GB hole. IndexOfAnyExcept is the .NET vectorized primitive for
            // exactly this scan.
            if (buffer[pos] == 0 && buffer[pos + 1] == 0 && buffer[pos + 2] == 0 && buffer[pos + 3] == 0)
            {
                int next = span[pos..].IndexOfAnyExcept((byte)0);
                if (next < 0)
                    break; // rest of the buffer is all zero — nothing more to find
                pos += next;
                continue;
            }

            var entry = ParseRecord(span, pos, out int recordLength);
            if (entry is not null)
            {
                results.Add(entry);
                pos += recordLength;
            }
            else
            {
                // Garbage/corrupt nonzero bytes at this offset (bad MajorVersion, or a RecordLength
                // that would read past the buffer): advance by the USN journal's own 8-byte record
                // alignment and keep scanning. Isolates this one bad spot without aborting the walk
                // or discarding anything already parsed — the whole point of this per-record guard.
                skipped++;
                pos += 8;
            }
        }
        return results;
    }

    /// <summary>Parse ONE USN_RECORD (Microsoft-documented fixed layout) starting at
    /// <paramref name="buffer"/>[<paramref name="offset"/>]. Returns null (fail closed) if the
    /// record is not recognized or its declared bounds would read past the buffer — never throws.
    /// </summary>
    internal static UsnEntry? ParseRecord(ReadOnlySpan<byte> buffer, int offset, out int recordLength)
    {
        recordLength = 0;
        if (offset < 0 || offset + 4 > buffer.Length)
            return null;

        uint declaredLength = BinaryPrimitives.ReadUInt32LittleEndian(buffer.Slice(offset, 4));
        // Zero is the canonical "no record here" marker (end of written data / a sparse hole), not a
        // corrupt record — the caller's zero-run check handles that case before ever reaching here.
        if (declaredLength == 0)
            return null;

        // Bounds-check the DECLARED length against the buffer BEFORE trusting it for anything else
        // (§4.3: every byte here is attacker-controlled seized-device data). A real USN record never
        // approaches 64KB (FileName is capped at MAX_PATH-scale), so an absurd declared length is
        // rejected the same way a too-small or past-the-buffer one is.
        if (declaredLength < V2HeaderSize || declaredLength > 64 * 1024 || offset + declaredLength > buffer.Length)
            return null;

        int majorVersion = BinaryPrimitives.ReadUInt16LittleEndian(buffer.Slice(offset + 4, 2));
        int headerSize = majorVersion switch
        {
            2 => V2HeaderSize,
            3 => V3HeaderSize,
            // FAIL CLOSED — V1/V4 are paper-only; no shipping NTFS/ReFS driver emits them, and
            // guessing a layout for an unrecognized version is exactly the mistake ShimcacheParser
            // already refuses to make for an unrecognized signature elsewhere in this suite.
            _ => -1,
        };
        if (headerSize < 0 || declaredLength < headerSize)
            return null;

        int refSize = majorVersion == 2 ? 8 : 16; // V2: DWORDLONG; V3: FILE_ID_128
        int fileRefOffset = 8;
        int parentRefOffset = fileRefOffset + refSize;
        int usnOffset = parentRefOffset + refSize;
        int timestampOffset = usnOffset + 8;
        int reasonOffset = timestampOffset + 8;
        int sourceInfoOffset = reasonOffset + 4;
        int securityIdOffset = sourceInfoOffset + 4;
        int fileAttrOffset = securityIdOffset + 4;
        int fileNameLenOffset = fileAttrOffset + 4;
        int fileNameOffOffset = fileNameLenOffset + 2;
        // fileNameOffOffset + 2 == headerSize <= declaredLength <= buffer.Length - offset (all
        // already checked above), so every fixed-field read up to here is transitively in-bounds.

        ulong fileRef = BinaryPrimitives.ReadUInt64LittleEndian(buffer.Slice(offset + fileRefOffset, 8));
        ulong parentRef = BinaryPrimitives.ReadUInt64LittleEndian(buffer.Slice(offset + parentRefOffset, 8));
        long usn = BinaryPrimitives.ReadInt64LittleEndian(buffer.Slice(offset + usnOffset, 8));
        long timestamp = BinaryPrimitives.ReadInt64LittleEndian(buffer.Slice(offset + timestampOffset, 8));
        uint reason = BinaryPrimitives.ReadUInt32LittleEndian(buffer.Slice(offset + reasonOffset, 4));
        uint sourceInfo = BinaryPrimitives.ReadUInt32LittleEndian(buffer.Slice(offset + sourceInfoOffset, 4));
        uint fileAttributes = BinaryPrimitives.ReadUInt32LittleEndian(buffer.Slice(offset + fileAttrOffset, 4));
        ushort fileNameLength = BinaryPrimitives.ReadUInt16LittleEndian(buffer.Slice(offset + fileNameLenOffset, 2));
        ushort fileNameFieldOffset = BinaryPrimitives.ReadUInt16LittleEndian(buffer.Slice(offset + fileNameOffOffset, 2));

        // FileNameOffset/Length are ATTACKER-CONTROLLED VALUES (not structural constants like
        // headerSize above) — both must resolve strictly inside this record's own declared bounds,
        // never trusted to reach into a neighboring record or past the buffer.
        string fileName = string.Empty;
        if (fileNameFieldOffset >= headerSize && (long)fileNameFieldOffset + fileNameLength <= declaredLength)
        {
            fileName = Encoding.Unicode.GetString(buffer.Slice(offset + fileNameFieldOffset, fileNameLength));
        }

        recordLength = (int)declaredLength;
        return new UsnEntry(majorVersion, fileRef, parentRef, usn, timestamp, reason, sourceInfo, fileAttributes, fileName);
    }

    // ---- Fact mapping ------------------------------------------------------------------------------

    private static Fact ToFact(string moduleId, UsnEntry e)
    {
        // O5: shared generic decoder (ForenSight.Modules.Common.FlagsDecoder) — previously an
        // inline LINQ flag-decode here that had drifted from FsEventsParser's own divergent
        // implementation of the same "decode set [Flags] enum bits" pattern (that one also
        // surfaces any bit NOT covered by a named value as "unknown_0x...", which this call site
        // now gets for free too — reason_raw below still carries the untouched raw hex regardless).
        var reasonFlags = FlagsDecoder.Decode<UsnReason>(e.Reason);

        return new Fact(moduleId, Sub, FactClassification.SystemContextMetric,
            new Dictionary<string, string?>
            {
                ["usn"] = e.Usn.ToString(),
                ["major_version"] = e.MajorVersion.ToString(),
                ["file_name"] = e.FileName,
                // Low 48 bits = MFT record number, high 16 bits = sequence number — same convention
                // $FILE_NAME's own parent reference already uses elsewhere in this suite
                // (MftDeletedCollector.ReadFileName), so these join against MftTimelineCollector's
                // record_number/sequence_number facts from the SAME scan.
                ["mft_entry_number"] = (e.FileReferenceNumber & 0x0000_FFFF_FFFF_FFFF).ToString(),
                ["mft_sequence_number"] = (e.FileReferenceNumber >> 48).ToString(),
                ["parent_mft_entry_number"] = (e.ParentFileReferenceNumber & 0x0000_FFFF_FFFF_FFFF).ToString(),
                ["parent_mft_sequence_number"] = (e.ParentFileReferenceNumber >> 48).ToString(),
                ["timestamp_utc"] = FileTimeIso(e.TimestampFileTime),
                ["reason_raw"] = "0x" + e.Reason.ToString("x8"),
                ["reason_flags"] = reasonFlags,
                ["source_info_raw"] = "0x" + e.SourceInfo.ToString("x8"),
                ["file_attributes_raw"] = "0x" + e.FileAttributes.ToString("x8"),
            });
    }

    private static string? FileTimeIso(long ft)
    {
        if (ft <= 0) return null;
        try { return DateTime.FromFileTimeUtc(ft).ToString("O"); }
        catch (ArgumentOutOfRangeException) { return null; }
    }
}
