namespace ForenSight.Modules.Common;

/// <summary>
/// Minimal bencode reader for torrent-client resume stores (qBittorrent .fastresume, Transmission
/// .resume, uTorrent resume.dat). Every one of those is a suspect-controlled file, so this is
/// written as a defensive parser first and a convenience second: depth is capped, every declared
/// length is checked against the remaining buffer BEFORE it is trusted, and any malformed byte
/// raises <see cref="InvalidDataException"/> for the caller's normal skip-and-log path.
///
/// Deliberately NOT a general bencode library — it decodes into object/dictionary/list/long/byte[]
/// and stops. Nothing here re-encodes, and nothing writes.
/// </summary>
internal static class Bencode
{
    private const int MaxDepth = 16;

    /// <summary>Decodes one bencode value from the front of <paramref name="data"/>.</summary>
    public static object Decode(ReadOnlySpan<byte> data)
    {
        int position = 0;
        var value = DecodeValue(data, ref position, depth: 0);
        return value;
    }

    /// <summary>Convenience: decode and return the root dictionary, or throw if it isn't one.</summary>
    public static Dictionary<string, object> DecodeDictionary(ReadOnlySpan<byte> data) =>
        Decode(data) as Dictionary<string, object>
            ?? throw new InvalidDataException("Bencode root is not a dictionary.");

    private static object DecodeValue(ReadOnlySpan<byte> data, ref int position, int depth)
    {
        if (depth > MaxDepth)
            throw new InvalidDataException($"Bencode nesting exceeded {MaxDepth} levels — refusing to recurse further.");
        if (position >= data.Length)
            throw new InvalidDataException("Bencode ended mid-value.");

        return data[position] switch
        {
            (byte)'i' => DecodeInteger(data, ref position),
            (byte)'l' => DecodeList(data, ref position, depth),
            (byte)'d' => DecodeDictionary(data, ref position, depth),
            >= (byte)'0' and <= (byte)'9' => DecodeByteString(data, ref position),
            _ => throw new InvalidDataException($"Unexpected bencode type byte 0x{data[position]:x2} at offset {position}."),
        };
    }

    private static long DecodeInteger(ReadOnlySpan<byte> data, ref int position)
    {
        position++; // 'i'
        int end = data[position..].IndexOf((byte)'e');
        if (end < 0)
            throw new InvalidDataException($"Unterminated bencode integer at offset {position}.");
        var text = System.Text.Encoding.ASCII.GetString(data.Slice(position, end));
        if (!long.TryParse(text, System.Globalization.NumberStyles.AllowLeadingSign,
                System.Globalization.CultureInfo.InvariantCulture, out var value))
            throw new InvalidDataException($"Malformed bencode integer '{text}' at offset {position}.");
        position += end + 1;
        return value;
    }

    private static byte[] DecodeByteString(ReadOnlySpan<byte> data, ref int position)
    {
        int colon = data[position..].IndexOf((byte)':');
        if (colon < 0)
            throw new InvalidDataException($"Unterminated bencode string length at offset {position}.");
        var lengthText = System.Text.Encoding.ASCII.GetString(data.Slice(position, colon));
        if (!int.TryParse(lengthText, System.Globalization.NumberStyles.None,
                System.Globalization.CultureInfo.InvariantCulture, out var length))
            throw new InvalidDataException($"Malformed bencode string length '{lengthText}' at offset {position}.");

        position += colon + 1;
        // The declared length is suspect-controlled: check it against what is actually left before
        // slicing, or a planted "999999999:" turns into an out-of-range crash instead of a skip.
        if (length > data.Length - position)
            throw new InvalidDataException(
                $"Bencode string at offset {position} declares {length:N0} bytes but only {data.Length - position:N0} remain.");

        var value = data.Slice(position, length).ToArray();
        position += length;
        return value;
    }

    private static List<object> DecodeList(ReadOnlySpan<byte> data, ref int position, int depth)
    {
        position++; // 'l'
        var items = new List<object>();
        while (position < data.Length && data[position] != (byte)'e')
            items.Add(DecodeValue(data, ref position, depth + 1));
        if (position >= data.Length)
            throw new InvalidDataException("Unterminated bencode list.");
        position++; // 'e'
        return items;
    }

    private static Dictionary<string, object> DecodeDictionary(ReadOnlySpan<byte> data, ref int position, int depth)
    {
        position++; // 'd'
        var map = new Dictionary<string, object>(StringComparer.Ordinal);
        while (position < data.Length && data[position] != (byte)'e')
        {
            var key = System.Text.Encoding.UTF8.GetString(DecodeByteString(data, ref position));
            var value = DecodeValue(data, ref position, depth + 1);
            map[key] = value; // last-wins: a duplicate key is malformed but not worth losing the file over
        }
        if (position >= data.Length)
            throw new InvalidDataException("Unterminated bencode dictionary.");
        position++; // 'e'
        return map;
    }

    // ---- typed accessors: a missing or wrong-typed key is normal in a suspect file, never a throw ----

    public static string? Text(this Dictionary<string, object> map, string key) =>
        map.TryGetValue(key, out var v) && v is byte[] bytes ? System.Text.Encoding.UTF8.GetString(bytes) : null;

    public static long? Number(this Dictionary<string, object> map, string key) =>
        map.TryGetValue(key, out var v) && v is long value ? value : null;

    public static Dictionary<string, object>? Map(this Dictionary<string, object> map, string key) =>
        map.TryGetValue(key, out var v) ? v as Dictionary<string, object> : null;

    public static byte[]? Raw(this Dictionary<string, object> map, string key) =>
        map.TryGetValue(key, out var v) ? v as byte[] : null;
}
