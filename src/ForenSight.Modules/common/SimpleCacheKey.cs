namespace ForenSight.Modules.Common;

/// <summary>
/// Reads the cached request URL out of a Chromium "Simple Cache" entry file — the format every
/// current Chrome/Brave/Edge/Opera/Vivaldi profile uses under &lt;profile&gt;/Cache/Cache_Data.
///
/// Layout verified byte-for-byte against a real Brave entry on this host:
///   offset 0  uint64  magic  = 0xFCFB6D1BA7725C30
///   offset 8  uint32  version
///   offset 12 uint32  key_length
///   offset 16 uint32  key_hash
///   offset 20 byte[key_length] key
///
/// The key is not always a bare URL. Since network-partitioned caching, it is prefixed with the
/// partition triple — e.g. "1/0/_dk_https://kaspersky.com https://kaspersky.com https://tip.
/// kaspersky.com/ui/lookup?..." — so the request URL is the LAST space-separated token. Nothing
/// but the header and key is read; response bodies are never touched.
/// </summary>
internal static class SimpleCacheKey
{
    private const ulong Magic = 0xFCFB6D1BA7725C30UL;
    private const int HeaderBytes = 20;

    // A key is a URL; anything far past a sane URL length is a corrupt/hostile header, not an entry.
    private const int MaxKeyBytes = 8 * 1024;

    /// <summary>The request URL for a cache entry file, or null if the file is not a readable
    /// Simple Cache entry. Never throws on malformed or hostile input.</summary>
    public static string? ReadUrl(string path)
    {
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            Span<byte> header = stackalloc byte[HeaderBytes];
            if (stream.Read(header) != HeaderBytes)
                return null;
            if (BitConverter.ToUInt64(header[..8]) != Magic)
                return null;

            var keyLength = BitConverter.ToUInt32(header[12..16]);
            if (keyLength == 0 || keyLength > MaxKeyBytes || keyLength > stream.Length - HeaderBytes)
                return null;

            var key = new byte[keyLength];
            if (stream.Read(key, 0, key.Length) != key.Length)
                return null;

            var text = System.Text.Encoding.UTF8.GetString(key);
            var lastSpace = text.LastIndexOf(' ');
            return lastSpace >= 0 ? text[(lastSpace + 1)..] : text;
        }
        catch (IOException) { return null; }
        catch (UnauthorizedAccessException) { return null; }
    }
}
