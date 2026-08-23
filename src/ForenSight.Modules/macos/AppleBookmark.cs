namespace ForenSight.Modules.MacOS;

/// <summary>
/// Minimal reader for Apple's binary bookmark blob ("book" magic) — enough to recover a bookmark's
/// TARGET PATH, and nothing more.
///
/// Why a parser instead of scanning the blob for text: a FavoriteVolumes shared-file-list holds two
/// completely different kinds of entry — a volume that was mounted (target <c>/Volumes/&lt;name&gt;</c>)
/// and a disk-image FILE that was opened (target <c>~/Downloads/Installer.dmg</c>). Every entry ALSO
/// carries the string "/Volumes/…" internally, in its volume-path and file:// URL fields, because the
/// bookmark records the volume it resolves through. A text scan therefore reports ~10x too many rows
/// and cannot tell a USB drive from a downloaded installer. The target path is the only field that
/// separates them, and it is reachable only through the table of contents.
///
/// Format (little-endian, as implemented by Apple's CoreServices and documented by the `mac_alias`
/// project): a 4-byte "book" magic, total size, unused, header size; at the header offset a 4-byte
/// offset to the first TOC; each TOC is size/magic(0xFFFFFFFE)/id/next-offset/count followed by that
/// many 12-byte {key, offset, unused} entries; each offset points at a {length, typecode} record.
/// Key 0x1004 is the target's path components (an array of strings).
///
/// The TOC chain is the whole point here. A bookmark to a volume on PHYSICAL media carries two TOCs:
/// the target (id 1) and its properties (id 0xF000). A bookmark to a volume that was MOUNTED FROM A
/// DISK IMAGE carries additional levels — id 0xFA0 and up — describing the image file the volume was
/// served from, because resolving the bookmark means re-mounting that file first. Verified on a real
/// host across 59 bookmarks: every /Volumes entry with an 0xFA0-or-higher level named a .dmg/.img in
/// Downloads, and every entry without one was a USB drive or a local partition. That is the signal
/// that separates "a drive somebody plugged in" from "an installer somebody double-clicked".
///
/// Every offset is bounds-checked against the blob and the TOC chain is visit-capped: these bytes come
/// off the target machine and are untrusted (§0.2), so a malformed or hostile bookmark returns null
/// rather than reading out of bounds or looping forever.
/// </summary>
internal static class AppleBookmark
{
    /// <summary>What a bookmark points at. <paramref name="ImageBacked"/> means the target volume was
    /// served by a disk image rather than by physical media.</summary>
    public sealed record Target(string Path, bool ImageBacked, string? BackingFile);

    private const uint TocMagic = 0xFFFFFFFE;
    // Observed TOC ids on a real host: 0x1 (the resource), 0xF000/0xF001 (its properties) and
    // 0xFA0/0xFA1 — the latter present only on volumes served by a disk image, naming the image file.
    // 0xF000 is numerically LARGER than 0xFA0, so this is a family match, not a threshold.
    private const uint NestedResourceTocIdLow = 0xFA0;
    private const uint NestedResourceTocIdHigh = 0xFAF;
    private const uint KeyTargetPathComponents = 0x1004;
    private const int TypeString = 0x0101;
    private const int TypeArray = 0x0601;
    private const int MaxTocs = 32;          // a real bookmark has one or two
    private const int MaxComponents = 512;   // a real path has a handful
    private const int MaxStringBytes = 4096;

    /// <summary>The bookmark's target, or null if this is not a parseable bookmark or carries no
    /// target path components.</summary>
    public static Target? TryReadTarget(ReadOnlySpan<byte> blob)
    {
        if (blob.Length < 16 || !blob[..4].SequenceEqual("book"u8))
            return null;

        var totalSize = ReadUInt32(blob, 4);
        var headerSize = ReadUInt32(blob, 12);
        if (headerSize is < 16 or > int.MaxValue || headerSize > totalSize || totalSize > blob.Length)
            return null;

        string? targetPath = null;
        string? backingFile = null;
        var imageBacked = false;

        var tocOffset = ReadUInt32(blob, (int)headerSize);
        for (var visited = 0; tocOffset != 0 && visited < MaxTocs; visited++)
        {
            var tocBase = (long)headerSize + tocOffset;
            if (tocBase < 0 || tocBase + 20 > blob.Length || ReadUInt32(blob, (int)tocBase + 4) != TocMagic)
                break;

            var tocId = ReadUInt32(blob, (int)tocBase + 8);
            var nextToc = ReadUInt32(blob, (int)tocBase + 12);
            var count = ReadUInt32(blob, (int)tocBase + 16);
            if (count > (blob.Length - tocBase - 20) / 12)
                break;

            if (tocId is >= NestedResourceTocIdLow and <= NestedResourceTocIdHigh)
                imageBacked = true;

            for (var n = 0; n < count; n++)
            {
                var entry = (int)tocBase + 20 + (12 * n);
                if (ReadUInt32(blob, entry) != KeyTargetPathComponents)
                    continue;
                var components = ReadStringArray(blob, headerSize, ReadUInt32(blob, entry + 4));
                if (components is not { Count: > 0 })
                    continue;
                var path = "/" + string.Join('/', components);
                // The FIRST TOC is the resource itself; later ones are what it was mounted from.
                if (targetPath is null)
                    targetPath = path;
                else if (backingFile is null)
                {
                    backingFile = path;
                    // Corroborates the TOC-id family test above, and stands on its own: the resource
                    // is reached THROUGH a file somewhere else on disk, which is what mounting an
                    // image means. Kept as a second signal so a future TOC-id layout cannot silently
                    // reclassify every installer as physical media.
                    if (!path.StartsWith("/Volumes/", StringComparison.Ordinal))
                        imageBacked = true;
                }
                break;
            }

            tocOffset = nextToc;
        }

        return targetPath is null ? null : new Target(targetPath, imageBacked, backingFile);
    }

    private static List<string>? ReadStringArray(ReadOnlySpan<byte> blob, uint headerSize, uint offset)
    {
        if (!TryReadRecord(blob, headerSize, offset, out var typeCode, out var body) || typeCode != TypeArray)
            return null;

        var result = new List<string>();
        for (var i = 0; i + 4 <= body.Length && result.Count < MaxComponents; i += 4)
        {
            if (!TryReadRecord(blob, headerSize, ReadUInt32(body, i), out var itemType, out var item)
                || itemType != TypeString
                || item.Length > MaxStringBytes)
                return null;
            result.Add(System.Text.Encoding.UTF8.GetString(item));
        }
        return result;
    }

    private static bool TryReadRecord(
        ReadOnlySpan<byte> blob, uint headerSize, uint offset, out int typeCode, out ReadOnlySpan<byte> body)
    {
        typeCode = 0;
        body = default;
        var start = (long)headerSize + offset;
        if (start < 0 || start + 8 > blob.Length)
            return false;

        var length = ReadUInt32(blob, (int)start);
        if (start + 8 + length > blob.Length)
            return false;

        typeCode = (int)ReadUInt32(blob, (int)start + 4);
        body = blob.Slice((int)start + 8, (int)length);
        return true;
    }

    private static uint ReadUInt32(ReadOnlySpan<byte> data, int offset) =>
        BitConverter.ToUInt32(data.Slice(offset, 4));

    /// <summary>Yields every embedded bookmark blob in a shared-file-list. The blobs sit inside an
    /// NSKeyedArchiver plist as opaque NSData, so rather than walking the archive (whose string table
    /// does not contain the target path at all) this locates each "book" magic and trusts only the
    /// blob's own self-declared size, bounds-checked against the file.</summary>
    public static IEnumerable<byte[]> EnumerateBlobs(byte[] fileBytes)
    {
        for (var i = 0; i + 16 <= fileBytes.Length; i++)
        {
            if (fileBytes[i] != (byte)'b' || fileBytes[i + 1] != (byte)'o'
                || fileBytes[i + 2] != (byte)'o' || fileBytes[i + 3] != (byte)'k')
                continue;

            var size = ReadUInt32(fileBytes, i + 4);
            if (size is < 16 or > 1 << 22 || i + size > fileBytes.Length)
                continue;

            yield return fileBytes[i..(i + (int)size)];
            i += (int)size - 1;
        }
    }
}
