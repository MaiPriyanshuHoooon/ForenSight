using System.Text;

namespace ForenSight.Modules.Common;

/// <summary>
/// Minimal reader for Apple's binary property list format (<c>bplist00</c>) — used by Safari's
/// <c>Downloads.plist</c>, <c>Bookmarks.plist</c>, <c>TopSites.plist</c>. Implemented in-process
/// per docs/decisions/browser-artifacts.md §5 #6 ("Safari file parsing is in-process... no
/// shell-out") — a `plutil` shell-out is explicitly not the chosen path.
///
/// Covers the subset bplist actually uses in these files: null/bool, integers, reals, dates,
/// data, ASCII/UTF-16 strings, arrays, dicts. UID and set object types are not needed by any
/// artifact in scope and decode to null. The input is untrusted target data (§0.2): every
/// offset/length is bounds-checked; malformed input throws a contained
/// <see cref="InvalidDataException"/> rather than reading/writing out of bounds.
/// </summary>
internal static class BinaryPlist
{
    /// <summary>An NSKeyedArchiver object reference (bplist type 0x8), returned only when the caller opts in
    /// with <c>decodeUids</c> — the iPhone backup's Manifest.db file records are keyed archives.</summary>
    public readonly record struct Uid(long Value);

    private static bool LooksLikeXml(byte[] data)
    {
        var probe = Encoding.ASCII.GetString(data, 0, Math.Min(data.Length, 64)).TrimStart();
        return probe.StartsWith("<?xml", StringComparison.Ordinal) || probe.StartsWith("<plist", StringComparison.Ordinal);
    }

    public static object? Parse(byte[] data) => Parse(data, decodeUids: false);

    public static object? Parse(byte[] data, bool decodeUids)
    {
        // Apple ships BOTH plist encodings and the same filename can be either — Safari's
        // Downloads/Bookmarks/TopSites are binary, while its AppExtensions/WebExtensions
        // Extensions.plist are XML on a real host. Dispatch on the actual bytes rather than
        // assuming, so a caller never gets an empty result purely because of the encoding.
        if (LooksLikeXml(data))
            return XmlPlist.Parse(data);

        if (data.Length < 40 || Encoding.ASCII.GetString(data, 0, 8) != "bplist00")
            throw new InvalidDataException("Not a bplist00 file (bad magic).");

        // Trailer: 6 bytes unused, offsetIntSize(1), objectRefSize(1), numObjects(8, BE),
        // topObject(8, BE), offsetTableOffset(8, BE) — the final 32 bytes of the file.
        var trailer = data.AsSpan(data.Length - 32, 32);
        int offsetIntSize = trailer[6];
        int objectRefSize = trailer[7];
        long numObjects = ReadBigEndianUInt(trailer.Slice(8, 8));
        long topObject = ReadBigEndianUInt(trailer.Slice(16, 8));
        long offsetTableOffset = ReadBigEndianUInt(trailer.Slice(24, 8));

        // numObjects drives a `new long[numObjects]` allocation below — 8 bytes/entry, an 8x
        // amplification over the claimed count. Bounding it only by `data.Length` (bytes) still
        // lets a small-but-hostile file claim a huge object count; the offset table itself must
        // physically fit inside the file (each entry is offsetIntSize bytes), which is the real
        // ceiling on how many objects a file of this size could ever legitimately declare, plus
        // a flat sanity cap far above anything a real Downloads/Bookmarks/TopSites.plist needs.
        const int maxPlausibleObjects = 2_000_000; // -> 16MB worst-case long[], trivial
        if (offsetIntSize is < 1 or > 8 || objectRefSize is < 1 or > 8 ||
            numObjects < 0 || numObjects > data.Length || numObjects > maxPlausibleObjects ||
            topObject < 0 || topObject >= numObjects ||
            offsetTableOffset < 0 || offsetTableOffset >= data.Length ||
            offsetTableOffset + numObjects * (long)offsetIntSize > data.Length)
            throw new InvalidDataException("Malformed bplist00 trailer.");

        var offsetTable = new long[numObjects];
        for (var i = 0; i < numObjects; i++)
        {
            var pos = offsetTableOffset + (long)i * offsetIntSize;
            RequireRange(pos, offsetIntSize, data.Length);
            offsetTable[i] = ReadBigEndianUInt(data.AsSpan((int)pos, offsetIntSize));
        }

        var reader = new Reader(data, offsetTable, objectRefSize, decodeUids);
        return reader.ReadObject((int)topObject, depth: 0);
    }

    private sealed class Reader(byte[] data, long[] offsetTable, int objectRefSize, bool decodeUids)
    {
        // Guards against a maliciously self-referential object graph turning parsing into
        // unbounded recursion — untrusted-input defense per §0.2.
        private const int MaxDepth = 64;

        // MaxDepth alone bounds recursion DEPTH but not FAN-OUT: an array/dict of N refs that
        // all point at the same next-level container re-expands ~N times at every one of up to
        // MaxDepth levels, i.e. O(N^depth) total ReadObject calls from a file of size O(N) —
        // exponential blowup with no cycle required. A flat, whole-parse work budget (tied to
        // the real object count, not to depth) is what actually stops that: once every object
        // has been "visited" a small constant number of times, further work must be a hostile
        // re-expansion, not a legitimate large-but-flat plist.
        private const int MaxVisitsPerObject = 64;
        private long _remainingVisits = Math.Max(1024L, offsetTable.Length * MaxVisitsPerObject);

        public object? ReadObject(int objectIndex, int depth)
        {
            if (--_remainingVisits < 0)
                throw new InvalidDataException("bplist parse exceeded its object-visit budget (probably a hostile, widely self-referential object graph).");
            if (depth > MaxDepth)
                throw new InvalidDataException("bplist object graph too deep.");
            if (objectIndex < 0 || objectIndex >= offsetTable.Length)
                throw new InvalidDataException("bplist object index out of range.");

            var offset = offsetTable[objectIndex];
            RequireRange(offset, 1, data.Length);
            byte marker = data[offset];
            int type = marker >> 4;
            int lowNibble = marker & 0x0F;

            switch (type)
            {
                case 0x0: // null/bool/fill
                    return lowNibble switch { 0x0 => null, 0x8 => false, 0x9 => true, _ => null };
                case 0x1: // int
                    {
                        // CFBinaryPlist: 1/2/4-byte integers are UNSIGNED; only 8/16-byte are signed
                        // two's complement (matches Apple's CFBinaryPList.c and Python plistlib's
                        // signed=byteCount>4). Reading a 1-byte value as signed turned Wi-Fi 5GHz
                        // channels 149/153/157/161/165 into -107/-103/-99/-95/-91.
                        int size = 1 << lowNibble;
                        RequireRange(offset + 1, size, data.Length);
                        var span = data.AsSpan((int)offset + 1, size);
                        return size <= 4 ? ReadBigEndianUInt(span) : ReadSignedBigEndian(span);
                    }
                case 0x2: // real
                    {
                        int size = 1 << lowNibble;
                        RequireRange(offset + 1, size, data.Length);
                        var bytes = data.AsSpan((int)offset + 1, size).ToArray();
                        Array.Reverse(bytes); // big-endian -> little-endian for BitConverter
                        return size == 4 ? BitConverter.ToSingle(bytes) : (double)BitConverter.ToDouble(bytes.Length == 8 ? bytes : PadTo8(bytes));
                    }
                case 0x3: // date — 8-byte big-endian double, seconds since 2001-01-01 UTC (Apple epoch)
                    {
                        RequireRange(offset + 1, 8, data.Length);
                        var bytes = data.AsSpan((int)offset + 1, 8).ToArray();
                        Array.Reverse(bytes);
                        var seconds = BitConverter.ToDouble(bytes);
                        var appleEpoch = new DateTimeOffset(2001, 1, 1, 0, 0, 0, TimeSpan.Zero);
                        try { return appleEpoch.AddSeconds(seconds); }
                        catch (ArgumentOutOfRangeException) { return null; }
                    }
                case 0x4: // data (opaque bytes) — length-only summary, never emitted as content by callers
                    {
                        var (len, dataStart) = ReadCountAndDataStart(offset, lowNibble);
                        RequireRange(dataStart, len, data.Length);
                        return data.AsSpan((int)dataStart, (int)len).ToArray();
                    }
                case 0x5: // ASCII string
                    {
                        var (len, dataStart) = ReadCountAndDataStart(offset, lowNibble);
                        RequireRange(dataStart, len, data.Length);
                        return Encoding.ASCII.GetString(data, (int)dataStart, (int)len);
                    }
                case 0x6: // UTF-16BE string
                    {
                        var (charCount, dataStart) = ReadCountAndDataStart(offset, lowNibble);
                        var byteLen = charCount * 2;
                        RequireRange(dataStart, byteLen, data.Length);
                        var bytes = data.AsSpan((int)dataStart, (int)byteLen).ToArray();
                        return Encoding.BigEndianUnicode.GetString(bytes);
                    }
                case 0x8: // UID — null unless the caller decodes keyed archives
                    {
                        if (!decodeUids)
                            return null;
                        var len = lowNibble + 1;
                        RequireRange(offset + 1, len, data.Length);
                        return new Uid(ReadBigEndianUInt(data.AsSpan((int)offset + 1, len)));
                    }
                case 0xA: // array
                case 0xC: // set (treated the same as an array — order-insensitive but harmless here)
                    {
                        var (count, refsStart) = ReadCountAndDataStart(offset, lowNibble);
                        var list = new List<object?>((int)Math.Min(count, 4096));
                        for (var i = 0; i < count; i++)
                        {
                            var refOffset = refsStart + i * objectRefSize;
                            RequireRange(refOffset, objectRefSize, data.Length);
                            var childIndex = (int)ReadBigEndianUInt(data.AsSpan((int)refOffset, objectRefSize));
                            list.Add(ReadObject(childIndex, depth + 1));
                        }
                        return list;
                    }
                case 0xD: // dict
                    {
                        var (count, keysStart) = ReadCountAndDataStart(offset, lowNibble);
                        var valuesStart = keysStart + count * objectRefSize;
                        var dict = new Dictionary<string, object?>((int)Math.Min(count, 4096));
                        for (var i = 0; i < count; i++)
                        {
                            var keyRefOffset = keysStart + i * objectRefSize;
                            var valRefOffset = valuesStart + i * objectRefSize;
                            RequireRange(keyRefOffset, objectRefSize, data.Length);
                            RequireRange(valRefOffset, objectRefSize, data.Length);
                            var keyIndex = (int)ReadBigEndianUInt(data.AsSpan((int)keyRefOffset, objectRefSize));
                            var valIndex = (int)ReadBigEndianUInt(data.AsSpan((int)valRefOffset, objectRefSize));
                            var key = ReadObject(keyIndex, depth + 1)?.ToString() ?? $"#{keyIndex}";
                            dict[key] = ReadObject(valIndex, depth + 1);
                        }
                        return dict;
                    }
                default:
                    return null;
            }
        }

        /// <summary>Reads a bplist "fill count" — the low nibble is the count unless it's 0xF,
        /// meaning an out-of-line int object follows immediately holding the real count.
        /// Returns (count, offset of the data/refs that follow).</summary>
        private (long Count, long DataStart) ReadCountAndDataStart(long markerOffset, int lowNibble)
        {
            if (lowNibble != 0x0F)
                return (lowNibble, markerOffset + 1);

            RequireRange(markerOffset + 1, 1, data.Length);
            byte intMarker = data[markerOffset + 1];
            int intSize = 1 << (intMarker & 0x0F);
            RequireRange(markerOffset + 2, intSize, data.Length);
            var count = ReadBigEndianUInt(data.AsSpan((int)markerOffset + 2, intSize));
            return (count, markerOffset + 2 + intSize);
        }

        private static byte[] PadTo8(byte[] littleEndian4Bytes)
        {
            // Real values are always 4 or 8 bytes in bplist; this defends a malformed size only.
            var padded = new byte[8];
            Array.Copy(littleEndian4Bytes, padded, Math.Min(littleEndian4Bytes.Length, 8));
            return padded;
        }
    }

    private static long ReadSignedBigEndian(ReadOnlySpan<byte> bytes)
    {
        long value = 0;
        foreach (var b in bytes)
            value = (value << 8) | b;
        // Sign-extend for the common 1/2/4-byte cases (8-byte ints are already full-width).
        var bits = bytes.Length * 8;
        if (bits < 64 && (value & (1L << (bits - 1))) != 0)
            value -= 1L << bits;
        return value;
    }

    private static long ReadBigEndianUInt(ReadOnlySpan<byte> bytes)
    {
        long value = 0;
        foreach (var b in bytes)
            value = (value << 8) | b;
        return value;
    }

    private static void RequireRange(long offset, long length, long bufferLength)
    {
        if (offset < 0 || length < 0 || offset + length > bufferLength)
            throw new InvalidDataException("bplist00 offset/length out of range.");
    }
}
