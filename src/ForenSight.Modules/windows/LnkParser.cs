using System.Buffers.Binary;
using System.Text;

namespace ForenSight.Modules.Windows;

/// <summary>
/// Hand-rolled parser for the Windows Shell Link (<c>.lnk</c>) binary format — Gateway #15 phase-1b
/// (docs/decisions/filesystem-system-artifacts.md §6.5, table row "1b"). No EZ <c>Lnk</c>/<c>JumpList</c>
/// library is in the offline mirror (checked <c>/Users/priyanshu/nuget-offline</c>: only <c>MFT</c>,
/// <c>Prefetch</c>, <c>Registry</c> are present) — per §6.3's fallback clause, this ships a BOUNDED,
/// defensive parser covering only:
///
///  - The fixed 76-byte <c>ShellLinkHeader</c> (MAC timestamps, file size).
///  - <c>LinkTargetIDList</c>'s DECLARED SIZE ONLY — the individual shell items inside it (the part
///    Explorer decodes to redraw icons/breadcrumbs) are deliberately NOT decoded. That is a large,
///    versioned type zoo (drive/folder/file/CLSID/delegate items, each with sub-variants) that is
///    out of scope for this pass; its presence and byte length are still recorded as a disclosed
///    reduced-scope fact, the same posture <see cref="ShimcacheParser"/> takes for unrecognized
///    Shimcache header versions.
///  - <c>LinkInfo</c> (volume serial/label, drive type, network-share UNC name, target path) — this
///    IS decoded because it is exactly the field the gateway brief asks for ("volume serial/label...
///    the network/removable-drive volume info") and its layout is simple fixed-offset ASCII/Unicode
///    strings, not a shell-item zoo.
///  - The <c>StringData</c> section (NAME_STRING/RELATIVE_PATH/WORKING_DIR/ARGUMENTS/ICON_LOCATION)
///    is NOT parsed — none of its fields were asked for and skipping it keeps the parser smaller.
///
/// Every offset read from the file is attacker-controlled (a crafted or corrupted .lnk on a seized
/// device) — every field access is bounds-checked before the read, and a garbage header/CLSID fails
/// closed (returns null) rather than guessing, mirroring <see cref="ShimcacheParser"/>'s contract.
/// Pure function, no I/O — unit-testable against synthetic/crafted byte arrays.
/// </summary>
internal static class LnkParser
{
    /// <summary>One decoded LNK / embedded-shell-link record. <see cref="TargetPath"/> is a
    /// best-effort concatenation of LinkInfo's LocalBasePath (or the network share UNC name) with
    /// CommonPathSuffix — real .lnk files do not always need a separator inserted between the two,
    /// this defensively inserts one if neither side already has it.</summary>
    public sealed record Parsed(
        DateTimeOffset? CreationTimeUtc,
        DateTimeOffset? AccessTimeUtc,
        DateTimeOffset? WriteTimeUtc,
        long FileSize,
        bool HasTargetIdList,
        int TargetIdListSize,
        string? TargetPath,
        string? DriveType,
        uint? VolumeSerialNumber,
        string? VolumeLabel,
        string? NetworkShareName);

    private static readonly Guid ShellLinkClsid = new("00021401-0000-0000-C000-000000000046");
    private const int HeaderSize = 76;

    private const uint FlagHasLinkTargetIDList = 0x0000_0001;
    private const uint FlagHasLinkInfo = 0x0000_0002;

    private const uint LinkInfoVolumeIdAndLocalBasePath = 0x0000_0001;
    private const uint LinkInfoCommonNetworkRelativeLinkAndSuffix = 0x0000_0002;

    /// <summary>Parses either a standalone <c>.lnk</c> file's bytes or an embedded shell-link record
    /// (e.g. an AutomaticDestinations JumpList numbered stream, or a slice located inside a
    /// CustomDestinations blob) — both use the identical ShellLinkHeader-first layout. Returns null
    /// (fail closed) if the header size/CLSID signature does not match — not a LNK record, or one
    /// truncated below the fixed header, never a guess.</summary>
    public static Parsed? Parse(byte[] data)
    {
        if (data.Length < HeaderSize)
            return null;

        var headerSize = BinaryPrimitives.ReadUInt32LittleEndian(data);
        if (headerSize != HeaderSize)
            return null;

        var clsid = new Guid(data.AsSpan(4, 16));
        if (clsid != ShellLinkClsid)
            return null;

        var flags = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(20));
        var creation = ReadFileTimeUtc(data.AsSpan(28, 8));
        var access = ReadFileTimeUtc(data.AsSpan(36, 8));
        var write = ReadFileTimeUtc(data.AsSpan(44, 8));
        var fileSize = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(52));

        var pos = HeaderSize;
        var hasIdList = (flags & FlagHasLinkTargetIDList) != 0;
        var idListSize = 0;
        if (hasIdList)
        {
            if (pos + 2 <= data.Length)
            {
                idListSize = BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan(pos));
                pos += 2;
                // Untrusted length — clamp to what's actually left rather than trusting it, then
                // skip past it. The clamped value is still reported (disclosed), not "corrected"
                // silently as if it were the real size.
                var clamped = Math.Min(idListSize, Math.Max(0, data.Length - pos));
                pos += clamped;
            }
            else
            {
                // Flag set but no room to even read the 2-byte size field — degrade rather than
                // fabricate a size.
                hasIdList = false;
            }
        }

        string? targetPath = null;
        string? driveType = null;
        uint? serial = null;
        string? label = null;
        string? networkShare = null;

        if ((flags & FlagHasLinkInfo) != 0 && pos < data.Length)
        {
            try
            {
                (targetPath, driveType, serial, label, networkShare) = ParseLinkInfo(data, pos);
            }
            catch (Exception ex) when (ex is ArgumentOutOfRangeException or OverflowException or IndexOutOfRangeException)
            {
                // Malformed/hostile LinkInfo offsets (§4.3) — degrade to header-only facts rather
                // than throw out of the parser.
            }
        }

        return new Parsed(creation, access, write, fileSize, hasIdList, idListSize,
            targetPath, driveType, serial, label, networkShare);
    }

    private static (string? TargetPath, string? DriveType, uint? Serial, string? Label, string? NetworkShare)
        ParseLinkInfo(byte[] data, int start)
    {
        // Fixed portion up to CommonPathSuffixOffset is 28 bytes.
        if (start < 0 || start + 28 > data.Length)
            return (null, null, null, null, null);

        var linkInfoSize = BinaryPrimitives.ReadInt32LittleEndian(data.AsSpan(start));
        // Overflow-safe (see ShimcacheParser's dataSize fix for the same pattern): `start` is already
        // known <= data.Length from the check above, so `data.Length - start` can't go negative/
        // overflow the way `start + linkInfoSize` could for a linkInfoSize near int.MaxValue.
        if (linkInfoSize < 28 || linkInfoSize > data.Length - start)
            return (null, null, null, null, null); // untrusted size — refuse rather than read past it

        var linkInfoHeaderSize = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(start + 4));
        var linkInfoFlags = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(start + 8));
        var volumeIdOffset = BinaryPrimitives.ReadInt32LittleEndian(data.AsSpan(start + 12));
        var localBasePathOffset = BinaryPrimitives.ReadInt32LittleEndian(data.AsSpan(start + 16));
        var netRelLinkOffset = BinaryPrimitives.ReadInt32LittleEndian(data.AsSpan(start + 20));
        var commonSuffixOffset = BinaryPrimitives.ReadInt32LittleEndian(data.AsSpan(start + 24));

        int? localBasePathOffsetUnicode = null;
        int? commonSuffixOffsetUnicode = null;
        if (linkInfoHeaderSize >= 0x24 && start + 36 <= data.Length)
        {
            localBasePathOffsetUnicode = BinaryPrimitives.ReadInt32LittleEndian(data.AsSpan(start + 28));
            commonSuffixOffsetUnicode = BinaryPrimitives.ReadInt32LittleEndian(data.AsSpan(start + 32));
        }

        string? driveType = null;
        uint? serial = null;
        string? label = null;
        string? basePath = null;

        if ((linkInfoFlags & LinkInfoVolumeIdAndLocalBasePath) != 0)
        {
            if (volumeIdOffset > 0)
                (driveType, serial, label) = ParseVolumeId(data, start + volumeIdOffset);

            // Offsets are relative to THIS LinkInfo structure's own start and must fall within its
            // OWN declared size (linkInfoSize) — not merely within the whole file buffer (M4: a
            // crafted .lnk could otherwise point an offset at unrelated bytes elsewhere in the file,
            // producing a fabricated-but-plausible path fragment instead of refusing).
            basePath = localBasePathOffsetUnicode is > 0
                ? ReadNullTerminatedUnicodeBounded(data, start, linkInfoSize, localBasePathOffsetUnicode.Value)
                : localBasePathOffset > 0 ? ReadNullTerminatedAnsiBounded(data, start, linkInfoSize, localBasePathOffset) : null;
        }

        string? suffix = commonSuffixOffsetUnicode is > 0
            ? ReadNullTerminatedUnicodeBounded(data, start, linkInfoSize, commonSuffixOffsetUnicode.Value)
            : commonSuffixOffset > 0 ? ReadNullTerminatedAnsiBounded(data, start, linkInfoSize, commonSuffixOffset) : null;

        string? networkShare = null;
        if ((linkInfoFlags & LinkInfoCommonNetworkRelativeLinkAndSuffix) != 0 && netRelLinkOffset > 0)
            networkShare = ParseNetworkShare(data, start + netRelLinkOffset);

        string? targetPath = Join(basePath, suffix) ?? Join(networkShare, suffix);
        return (targetPath, driveType, serial, label, networkShare);
    }

    private static string? Join(string? prefix, string? suffix)
    {
        if (prefix is null)
            return null;
        if (string.IsNullOrEmpty(suffix))
            return prefix;
        return $"{prefix.TrimEnd('\\')}\\{suffix.TrimStart('\\')}";
    }

    private static (string? DriveType, uint? Serial, string? Label) ParseVolumeId(byte[] data, int start)
    {
        if (start < 0 || start + 16 > data.Length)
            return (null, null, null);

        var size = BinaryPrimitives.ReadInt32LittleEndian(data.AsSpan(start));
        // Overflow-safe bounds check (same pattern as ShimcacheParser/ParseLinkInfo above).
        if (size < 16 || size > data.Length - start)
            return (null, null, null);

        var rawDriveType = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(start + 4));
        var driveType = rawDriveType switch
        {
            0 => "Unknown",
            1 => "No Root Directory",
            2 => "Removable",
            3 => "Fixed",
            4 => "Remote (Network)",
            5 => "CD-ROM",
            6 => "RAM Disk",
            _ => $"Unknown ({rawDriveType})",
        };
        var serial = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(start + 8));
        var labelOffset = BinaryPrimitives.ReadInt32LittleEndian(data.AsSpan(start + 12));

        // Offsets are relative to THIS VolumeID structure's own start and must fall within its OWN
        // declared size — not merely within the whole file buffer (M4, see ParseLinkInfo above).
        string? label;
        if (labelOffset == 0x14 && start + 20 <= data.Length)
        {
            var labelOffsetUnicode = BinaryPrimitives.ReadInt32LittleEndian(data.AsSpan(start + 16));
            label = ReadNullTerminatedUnicodeBounded(data, start, size, labelOffsetUnicode);
        }
        else
        {
            label = ReadNullTerminatedAnsiBounded(data, start, size, labelOffset);
        }

        return (driveType, serial, label);
    }

    private static string? ParseNetworkShare(byte[] data, int start)
    {
        if (start < 0 || start + 20 > data.Length)
            return null;

        var size = BinaryPrimitives.ReadInt32LittleEndian(data.AsSpan(start));
        // Overflow-safe bounds check (same pattern as ShimcacheParser/ParseLinkInfo above).
        if (size < 20 || size > data.Length - start)
            return null;

        var netNameOffset = BinaryPrimitives.ReadInt32LittleEndian(data.AsSpan(start + 8));
        // The ANSI NetName (the \\server\share UNC path) is always present regardless of whether the
        // optional Unicode variants (present when NetNameOffset > 0x14) also exist — we only need
        // the one, so the Unicode variant is not read. Offset must fall within THIS
        // CommonNetworkRelativeLink structure's own declared size (M4, see ParseLinkInfo above).
        return ReadNullTerminatedAnsiBounded(data, start, size, netNameOffset);
    }

    /// <summary>Reads a null-terminated ANSI string at <paramref name="offset"/> RELATIVE to
    /// <paramref name="structStart"/>, refusing (M4) if that offset falls outside the enclosing
    /// structure's OWN declared <paramref name="structSize"/> — not merely within the whole file
    /// buffer. A crafted VolumeID/CommonNetworkRelativeLink/LinkInfo could otherwise point its label/
    /// share-name/path offset at unrelated bytes elsewhere in the file, fabricating a plausible-
    /// looking-but-wrong string instead of refusing. The string's END may still run up to the
    /// structure's own boundary (clamped) or the buffer's end, whichever is smaller — a variable-
    /// length trailing string field legitimately extends to there.</summary>
    private static string? ReadNullTerminatedAnsiBounded(byte[] data, int structStart, int structSize, int offset)
    {
        if (offset <= 0 || offset >= structSize)
            return null;
        var absOffset = structStart + offset;
        var boundEnd = Math.Min(data.Length, structStart + structSize);
        if (absOffset < 0 || absOffset >= boundEnd)
            return null;
        var end = Array.IndexOf(data, (byte)0, absOffset, boundEnd - absOffset);
        if (end < 0)
            end = boundEnd;
        return Encoding.ASCII.GetString(data, absOffset, end - absOffset);
    }

    /// <summary>Unicode counterpart of <see cref="ReadNullTerminatedAnsiBounded"/> — same
    /// enclosing-structure-bounds refusal (M4).</summary>
    private static string? ReadNullTerminatedUnicodeBounded(byte[] data, int structStart, int structSize, int offset)
    {
        if (offset <= 0 || offset >= structSize)
            return null;
        var absOffset = structStart + offset;
        var boundEnd = Math.Min(data.Length, structStart + structSize);
        if (absOffset < 0 || absOffset + 1 >= boundEnd)
            return null;
        var end = absOffset;
        while (end + 1 < boundEnd && !(data[end] == 0 && data[end + 1] == 0))
            end += 2;
        return end <= absOffset ? string.Empty : Encoding.Unicode.GetString(data, absOffset, end - absOffset);
    }

    /// <summary>ShellLinkHeader's three timestamps are Win32 FILETIME values in UTC (MS-SHLLINK
    /// §2.1) — <c>FromFileTimeUtc</c>, not the local-time-converting <c>FromFileTime</c>. A zero or
    /// out-of-range value (corrupt/never-set) yields null rather than throwing.</summary>
    private static DateTimeOffset? ReadFileTimeUtc(ReadOnlySpan<byte> span)
    {
        var fileTime = BinaryPrimitives.ReadInt64LittleEndian(span);
        if (fileTime <= 0)
            return null;
        try
        {
            return new DateTimeOffset(DateTime.FromFileTimeUtc(fileTime), TimeSpan.Zero);
        }
        catch (ArgumentOutOfRangeException)
        {
            return null;
        }
    }
}
