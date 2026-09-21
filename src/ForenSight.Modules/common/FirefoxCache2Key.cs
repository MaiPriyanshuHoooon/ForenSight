using System.Buffers.Binary;

namespace ForenSight.Modules.Common;

/// <summary>
/// W-FINDING-5. Reads the cached request URL and fetch metadata out of a Firefox HTTP cache v2
/// entry — every current Firefox profile's &lt;profile&gt;/cache2/entries/&lt;SHA1&gt; files. This
/// artifact was NOT parsed at all before: `Cache (Metadata)` returned two rows on the real Windows
/// 11 host, both from Edge, while that host's Firefox profile held <b>19,499 entries totalling
/// 1.06 GB</b> that nothing in the tool had ever looked at.
///
/// It matters beyond volume. A cache entry proves content was actually FETCHED, and it survives a
/// history wipe — `places.sqlite` can be cleared or the profile's history deleted while cache2 sits
/// untouched on disk. The sibling Chromium reader is <see cref="SimpleCacheKey"/>.
///
/// LAYOUT — established empirically against eight random real entries from that host, not from
/// documentation. The metadata lives at the END of the file:
///
///   last 4 bytes        uint32 BE   offset of the metadata section
///   at that offset:
///     byte[2 * ceil(dataSize / 262144)]   per-chunk hashes (dataSize == the metadata offset)
///     uint32 BE                            hash of the metadata header
///     uint32 BE  version        (3 and 4 both observed on one profile)
///     uint32 BE  fetchCount
///     uint32 BE  lastFetched    (Unix seconds)
///     uint32 BE  lastModified   (Unix seconds)
///     uint32 BE  frecency
///     uint32 BE  expirationTime (Unix seconds)
///     uint32 BE  keySize
///     uint32 BE  flags
///     byte[keySize] key, NUL-terminated
///
/// THE KEY IS NOT A BARE URL. Observed forms, all from that profile:
///   "O^partitionKey=%28https%2Cwhatsapp.com%29,:https://web.whatsapp.com/emoji/..."
///   "O^partitionKey=%28https%2Cgoogle.co.in%29,~1772893965,:https://www.google.co.in/log?..."
///   "a,~1774591327,:https://incoming.telemetry.mozilla.org/submit/..."
///   "O^partitionKey=%28https%2Cgoogle.com%29,a,~FETCH,:https://ssl.gstatic.com/ui/v1/..."
/// It is a comma-terminated tag list, then ':', then the URI. Every tag value that could contain a
/// colon is percent-encoded, so the FIRST ':' is the separator — verified true on all eight.
///
/// Only the tail of the file is ever read: two short reads, never the response body. On a 1 GB
/// cache that is the difference between seconds and minutes.
/// </summary>
internal static class FirefoxCache2Key
{
    /// <summary>Firefox's cache chunk size; the per-chunk hash array ahead of the header is sized
    /// from it, so getting this wrong misaligns every field after it.</summary>
    private const int ChunkBytes = 262144;

    private const int HeaderBytes = 32;       // eight uint32 fields
    private const int HeaderHashBytes = 4;
    private const int MaxKeyBytes = 8 * 1024; // a key is a URL plus tags; past this it is corrupt or hostile

    /// <summary>One parsed entry. Null fields are absent rather than zero — a cache entry that has
    /// never been re-fetched legitimately carries a zero timestamp, and reporting that as 1970 would
    /// be a fabricated date.</summary>
    internal readonly record struct Entry(
        string Url, string? PartitionKey, uint FetchCount,
        DateTime? LastFetchedUtc, DateTime? LastModifiedUtc, DateTime? ExpiresUtc, bool Anonymous);

    /// <summary>Parses one cache2 entry file. Returns null for anything that is not a readable
    /// entry — an index file, a truncated write, a hostile file. Never throws.</summary>
    public static Entry? Read(string path)
    {
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var length = stream.Length;
            if (length < 4) return null;

            Span<byte> tail = stackalloc byte[4];
            stream.Seek(-4, SeekOrigin.End);
            if (stream.Read(tail) != 4) return null;
            long metadataOffset = BinaryPrimitives.ReadUInt32BigEndian(tail);
            // The metadata offset IS the data size, so it must sit inside the file with room for a
            // header behind it. A file that fails this is not a cache2 entry.
            if (metadataOffset < 0 || metadataOffset > length - HeaderBytes) return null;

            var chunkHashBytes = (int)((metadataOffset + ChunkBytes - 1) / ChunkBytes) * 2;
            var headerStart = metadataOffset + chunkHashBytes + HeaderHashBytes;
            if (headerStart + HeaderBytes > length) return null;

            Span<byte> header = stackalloc byte[HeaderBytes];
            stream.Seek(headerStart, SeekOrigin.Begin);
            if (stream.Read(header) != HeaderBytes) return null;

            var fetchCount = BinaryPrimitives.ReadUInt32BigEndian(header[4..8]);
            var lastFetched = BinaryPrimitives.ReadUInt32BigEndian(header[8..12]);
            var lastModified = BinaryPrimitives.ReadUInt32BigEndian(header[12..16]);
            var expiration = BinaryPrimitives.ReadUInt32BigEndian(header[20..24]);
            var keySize = BinaryPrimitives.ReadUInt32BigEndian(header[24..28]);
            if (keySize == 0 || keySize > MaxKeyBytes) return null;
            if (headerStart + HeaderBytes + keySize > length) return null;

            var keyBytes = new byte[keySize];
            if (stream.Read(keyBytes, 0, keyBytes.Length) != keyBytes.Length) return null;
            var key = System.Text.Encoding.UTF8.GetString(keyBytes).TrimEnd('\0');

            var colon = key.IndexOf(':');
            if (colon < 0 || colon + 1 >= key.Length) return null;
            var url = key[(colon + 1)..];
            if (!url.StartsWith("http", StringComparison.OrdinalIgnoreCase)) return null;

            var tags = key[..colon];
            return new Entry(url, ExtractPartitionKey(tags), fetchCount,
                FromUnix(lastFetched), FromUnix(lastModified), FromUnix(expiration),
                Anonymous: tags.Split(',').Any(t => t == "a"));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return null;
        }
    }

    /// <summary>The TOP-LEVEL site this resource was loaded under, which is the forensically
    /// interesting half: it says which page the person was on, not merely which CDN served a sprite.
    /// Firefox writes it percent-encoded as "partitionKey=%28https%2Cexample.com%29".</summary>
    private static string? ExtractPartitionKey(string tags)
    {
        const string marker = "partitionKey=";
        var i = tags.IndexOf(marker, StringComparison.Ordinal);
        if (i < 0) return null;
        var value = tags[(i + marker.Length)..];
        var comma = value.IndexOf(',');
        if (comma >= 0) value = value[..comma];
        value = Uri.UnescapeDataString(value).Trim('(', ')');
        // "https,example.com" -> "example.com"; leave anything unexpected exactly as found.
        var parts = value.Split(',');
        return parts.Length >= 2 ? parts[1] : (value.Length > 0 ? value : null);
    }

    /// <summary>Zero means "never", not 1970. The epoch guard the Linux pass added for Firefox
    /// cookies (L-FINDING-6) applies just as much here.</summary>
    private static DateTime? FromUnix(uint seconds) =>
        seconds == 0 ? null : DateTimeOffset.FromUnixTimeSeconds(seconds).UtcDateTime;
}
