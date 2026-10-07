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

    /// <summary>Volume identity from a bookmark's TARGET TOC. Flags are already masked by the bookmark's own
    /// valid-mask, so a bit that is false here is either clear or not asserted; HasFlags says whether any were.</summary>
    public sealed record Volume(
        string? Path, string? Name, string? Uuid, long? Size, DateTime? CreatedUtc, bool HasFlags,
        bool Local, bool ReadOnly, bool Ejectable, bool Removable, bool Internal, bool External, bool DiskImage);

    private const uint TargetTocId = 0x1;
    private const uint KeyVolPath = 0x2002, KeyVolName = 0x2010, KeyVolUuid = 0x2011,
        KeyVolSize = 0x2012, KeyVolCreated = 0x2013, KeyVolFlags = 0x2020;
    private const double CfAbsoluteEpochToUnix = 978307200;

    /// <summary>Reads volume fields from TOC id 0x1 ONLY. TOC 0xF000 describes the boot volume the bookmark
    /// resolved through, so merging TOCs would attribute Macintosh HD's UUID and size to an external drive.</summary>
    public static Volume? TryReadVolume(ReadOnlySpan<byte> blob)
    {
        if (blob.Length < 16 || !blob[..4].SequenceEqual("book"u8))
            return null;
        var totalSize = ReadUInt32(blob, 4);
        var headerSize = ReadUInt32(blob, 12);
        if (headerSize is < 16 or > int.MaxValue || headerSize > totalSize || totalSize > blob.Length
            || headerSize + 4 > blob.Length)
            return null;

        var tocOffset = ReadUInt32(blob, (int)headerSize);
        for (var visited = 0; tocOffset != 0 && visited < MaxTocs; visited++)
        {
            var tocBase = (long)headerSize + tocOffset;
            if (tocBase + 20 > blob.Length || ReadUInt32(blob, (int)tocBase + 4) != TocMagic)
                return null;
            var count = ReadUInt32(blob, (int)tocBase + 16);
            if (count > (blob.Length - tocBase - 20) / 12)
                return null;
            if (ReadUInt32(blob, (int)tocBase + 8) != TargetTocId)
            {
                tocOffset = ReadUInt32(blob, (int)tocBase + 12);
                continue;
            }

            string? path = null, name = null, uuid = null;
            long? size = null;
            DateTime? created = null;
            ulong flags = 0, mask = 0;
            for (var n = 0; n < count; n++)
            {
                var entry = (int)tocBase + 20 + (12 * n);
                var key = ReadUInt32(blob, entry);
                if (key is not (KeyVolPath or KeyVolName or KeyVolUuid or KeyVolSize or KeyVolCreated or KeyVolFlags)
                    || !TryReadRecord(blob, headerSize, ReadUInt32(blob, entry + 4), out var type, out var body))
                    continue;
                switch (key)
                {
                    case KeyVolPath: path = AsString(type, body); break;
                    case KeyVolName: name = AsString(type, body); break;
                    case KeyVolUuid: uuid = AsString(type, body); break;
                    case KeyVolSize when body.Length == 8: size = BitConverter.ToInt64(body); break;
                    case KeyVolCreated when body.Length == 8:
                        // Big-endian CFAbsoluteTime; exFAT/FAT carry none, which decodes to 1970.
                        var secs = BitConverter.ToDouble(body.ToArray().Reverse().ToArray()) + CfAbsoluteEpochToUnix;
                        if (secs > 315532800 && secs < 4102444800) // 1980..2100
                            created = DateTimeOffset.FromUnixTimeSeconds((long)secs).UtcDateTime;
                        break;
                    case KeyVolFlags when body.Length >= 16:
                        flags = BitConverter.ToUInt64(body[..8]);
                        mask = BitConverter.ToUInt64(body.Slice(8, 8));
                        break;
                }
            }

            bool Bit(ulong b) => (mask & b) != 0 && (flags & b) != 0;
            return new Volume(path, name, uuid, size, created, mask != 0,
                Bit(0x1), Bit(0x8), Bit(0x20), Bit(0x40), Bit(0x80), Bit(0x100), Bit(0x200));
        }
        return null;
    }

    private static string? AsString(int type, ReadOnlySpan<byte> body) =>
        type == TypeString && body.Length <= MaxStringBytes ? System.Text.Encoding.UTF8.GetString(body) : null;


    /// <summary>One FavoriteVolumes shared-file-list item: its bookmark blob plus Finder's own DateLastSeen.</summary>
    public sealed record Item(byte[] Blob, DateTime? LastSeenUtc);

    private const int MaxObjects = 200_000;
    private const int MaxEntryWork = 2_000_000; // total dict entries visited per archive; real ones need ~10^4

    private static void Spend(int[] budget, int n)
    {
        budget[0] -= n;
        if (budget[0] < 0) throw new InvalidDataException("keyed-archive work budget exceeded");
    }

    private readonly record struct Uid(int Index);

    private sealed class PlistNode
    {
        public object? Scalar;        // string, long, double, byte[], Uid
        public int[]? Refs;           // array elements, or dict values
        public int[]? Keys;           // dict keys
    }

    /// <summary>Walks the NSKeyedArchiver binary plist (UID-aware, flat, no recursion) and pairs each item's
    /// Bookmark blob with its com.apple.LSSharedFileList.DateLastSeen. Returns empty when the file is not a
    /// parseable archive, so the caller falls back to EnumerateBlobs.</summary>
    public static IReadOnlyList<Item> ReadItems(byte[] file) => ReadItems(file, out _);

    /// <summary>As above; overBudget is set when a crafted archive exhausted the work budget (result is then empty).</summary>
    public static IReadOnlyList<Item> ReadItems(byte[] file, out bool overBudget)
    {
        overBudget = false;
        var budget = new[] { MaxEntryWork };
        var items = new List<Item>();
        try
        {
            var nodes = ParseBplist(file);
            if (nodes is null) return items;
            // A keyed-archive UID indexes the $objects array, not the plist's flat object table.
            int[]? objs = null;
            foreach (var root in nodes.Where(n => n.Keys is not null && n.Refs is not null))
            {
                var ix = Array.FindIndex(root.Keys!, k => nodes[k].Scalar as string == "$objects");
                if (ix >= 0) { objs = nodes[root.Refs![ix]].Refs; break; }
            }
            if (objs is null) return items;
            foreach (var n in nodes)
                if (n.Scalar is Uid u && u.Index < objs.Length)
                    n.Scalar = new Uid(objs[u.Index]);
            for (var ni = 0; ni < nodes.Count; ni++)
            {
                int? bookmark = null, props = null;
                foreach (var (k, v) in Entries(nodes, ni, budget))
                {
                    if (nodes[Deref(nodes, k)].Scalar as string == "Bookmark") bookmark = v;
                    else if (nodes[Deref(nodes, k)].Scalar as string == "CustomItemProperties") props = v;
                }
                if (bookmark is null) continue;
                var blob = AsBytes(nodes, Deref(nodes, bookmark.Value), budget);
                if (blob is null) continue;
                DateTime? seen = null;
                if (props is not null && DictGet(nodes, Deref(nodes, props.Value), "com.apple.LSSharedFileList.DateLastSeen", budget) is { } dref
                    && DictGet(nodes, Deref(nodes, dref), "NS.time", budget) is { } tref
                    && nodes[Deref(nodes, tref)].Scalar is double cf && cf > -978307200 && cf < 4102444800 - CfAbsoluteEpochToUnix)
                    seen = DateTimeOffset.FromUnixTimeSeconds((long)(cf + CfAbsoluteEpochToUnix)).UtcDateTime;
                items.Add(new Item(blob, seen));
            }
        }
        catch (Exception ex) when (ex is ArgumentException or IndexOutOfRangeException or InvalidDataException or OverflowException)
        {
            overBudget = budget[0] < 0;
            return Array.Empty<Item>(); // hostile/odd archive: caller falls back to the blob scan
        }
        return items;
    }

    private static int Deref(List<PlistNode> nodes, int i) => nodes[i].Scalar is Uid u ? u.Index : i;

    // Plain dict entries, or the NSKeyedArchiver form {NS.keys:[uid..], NS.objects:[uid..]}.
    private static List<(int Key, int Val)> Entries(List<PlistNode> nodes, int dict, int[] budget)
    {
        var res = new List<(int, int)>();
        var d = nodes[dict];
        if (d.Keys is null || d.Refs is null) return res;
        Spend(budget, d.Keys.Length);
        int? kArr = null, oArr = null;
        for (var i = 0; i < d.Keys.Length; i++)
        {
            res.Add((d.Keys[i], d.Refs[i]));
            var name = nodes[d.Keys[i]].Scalar as string;
            if (name == "NS.keys") kArr = d.Refs[i];
            else if (name == "NS.objects") oArr = d.Refs[i];
        }
        if (kArr is { } ka && oArr is { } oa && nodes[Deref(nodes, ka)].Refs is { } ks && nodes[Deref(nodes, oa)].Refs is { } os)
        {
            Spend(budget, Math.Min(ks.Length, os.Length)); // a hostile archive can point every dict at one huge shared array
            for (var i = 0; i < Math.Min(ks.Length, os.Length); i++)
                res.Add((ks[i], os[i]));
        }
        return res;
    }

    private static int? DictGet(List<PlistNode> nodes, int dict, string key, int[] budget)
    {
        foreach (var (k, v) in Entries(nodes, dict, budget))
            if (nodes[Deref(nodes, k)].Scalar as string == key) return v;
        return null;
    }

    private static byte[]? AsBytes(List<PlistNode> nodes, int i, int[] budget)
    {
        if (nodes[i].Scalar is byte[] b) return b;
        return DictGet(nodes, i, "NS.data", budget) is { } r && nodes[Deref(nodes, r)].Scalar is byte[] b2 ? b2 : null;
    }

    private static List<PlistNode>? ParseBplist(byte[] d)
    {
        if (d.Length < 40 || !d.AsSpan(0, 8).SequenceEqual("bplist00"u8)) return null;
        var t = d.Length - 32;
        int offSize = d[t + 6], refSize = d[t + 7];
        var count = BigEnd(d, t + 8, 8);
        var offTable = BigEnd(d, t + 24, 8);
        if (offSize is < 1 or > 8 || refSize is < 1 or > 8 || count > MaxObjects || offTable + count * (ulong)offSize > (ulong)t)
            return null;

        var nodes = new List<PlistNode>((int)count);
        for (var i = 0; i < (int)count; i++)
        {
            var o = (int)BigEnd(d, (int)offTable + i * offSize, offSize);
            if (o < 8 || o >= t) throw new InvalidDataException();
            int marker = d[o], hi = marker >> 4, lo = marker & 0xF, pos = o + 1;
            long len = lo;
            if (hi is 0x4 or 0x5 or 0x6 or 0xA or 0xD && lo == 0xF)
            {
                var sz = 1 << (d[pos] & 0xF);
                len = (long)BigEnd(d, pos + 1, sz);
                pos += 1 + sz;
            }
            if (len < 0 || len > d.Length) throw new InvalidDataException();
            var n = new PlistNode();
            switch (hi)
            {
                case 0x1: n.Scalar = lo <= 3 ? (long)BigEnd(d, pos, 1 << lo) : null; break; // 128-bit ints are not needed
                case 0x2: n.Scalar = lo == 3 ? BitConverter.Int64BitsToDouble((long)BigEnd(d, pos, 8)) : null; break;
                case 0x3: n.Scalar = BitConverter.Int64BitsToDouble((long)BigEnd(d, pos, 8)); break;
                case 0x4: n.Scalar = d.AsSpan(pos, (int)len).ToArray(); break;
                case 0x5: n.Scalar = System.Text.Encoding.ASCII.GetString(d, pos, (int)len); break;
                case 0x6: n.Scalar = System.Text.Encoding.BigEndianUnicode.GetString(d, pos, (int)len * 2); break;
                case 0x8: n.Scalar = new Uid((int)BigEnd(d, pos, lo + 1)); break;
                case 0xA: n.Refs = Refs(d, pos, (int)len, refSize, count); break;
                case 0xD:
                    n.Keys = Refs(d, pos, (int)len, refSize, count);
                    n.Refs = Refs(d, pos + (int)len * refSize, (int)len, refSize, count);
                    break;
            }
            nodes.Add(n);
        }
        return nodes;
    }

    private static int[] Refs(byte[] d, int pos, int n, int refSize, ulong count)
    {
        if (pos < 0 || pos + (long)n * refSize > d.Length) throw new InvalidDataException();
        var r = new int[n];
        for (var i = 0; i < n; i++)
        {
            var v = BigEnd(d, pos + i * refSize, refSize);
            if (v >= count) throw new InvalidDataException();
            r[i] = (int)v;
        }
        return r;
    }

    private static ulong BigEnd(byte[] d, int pos, int size)
    {
        if (size > 8 || pos < 0 || pos + size > d.Length) throw new InvalidDataException();
        ulong v = 0;
        for (var i = 0; i < size; i++) v = (v << 8) | d[pos + i];
        return v;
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
