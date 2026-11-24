using System.Buffers.Binary;
using System.Text;

namespace ForenSight.Modules.Common;

/// <summary>One cookie's METADATA only — never the value (docs/decisions/browser-artifacts.md §5 #4).</summary>
internal sealed record SafariCookieRecord(
    string? Url,
    string? Name,
    string? Path,
    bool Secure,
    bool HttpOnly,
    DateTimeOffset? CreationUtc,
    DateTimeOffset? ExpiryUtc,
    bool ValuePresent);

/// <summary>
/// Minimal reader for Safari's <c>Cookies.binarycookies</c> format — metadata only, per the
/// documented (widely reverse-engineered) layout: <c>"cook"</c> magic, big-endian page count
/// and page sizes, then that many pages, each holding a little-endian record table. Implemented
/// in-process (§5 #6, no shell-out). Input is untrusted target data: every offset/length is
/// bounds-checked; a malformed page/record is skipped rather than crashing the parse.
/// </summary>
internal static class SafariBinaryCookies
{
    private static readonly byte[] Magic = "cook"u8.ToArray();
    private static readonly DateTimeOffset MacEpoch = new(2001, 1, 1, 0, 0, 0, TimeSpan.Zero);

    public static IReadOnlyList<SafariCookieRecord> Parse(byte[] data)
    {
        var results = new List<SafariCookieRecord>();
        if (data.Length < 8 || !data.AsSpan(0, 4).SequenceEqual(Magic))
            throw new InvalidDataException("Not a Cookies.binarycookies file (bad magic).");

        int pageCount = BinaryPrimitives.ReadInt32BigEndian(data.AsSpan(4, 4));
        if (pageCount < 0 || pageCount > 100_000)
            throw new InvalidDataException($"Implausible binarycookies page count: {pageCount}.");

        var pageSizes = new int[pageCount];
        var headerEnd = 8 + pageCount * 4;
        RequireRange(8, pageCount * 4L, data.Length);
        for (var i = 0; i < pageCount; i++)
            pageSizes[i] = BinaryPrimitives.ReadInt32BigEndian(data.AsSpan(8 + i * 4, 4));

        var cursor = headerEnd;
        foreach (var pageSize in pageSizes)
        {
            if (pageSize < 0 || cursor + (long)pageSize > data.Length)
                break; // truncated/corrupt file — stop rather than misread past the buffer
            try
            {
                ParsePage(data, cursor, pageSize, results);
            }
            catch (InvalidDataException)
            {
                // One malformed page never aborts the whole cookie store — skip and continue.
            }
            cursor += pageSize;
        }

        return results;
    }

    private static void ParsePage(byte[] data, int pageOffset, int pageSize, List<SafariCookieRecord> results)
    {
        // Page layout (little-endian): 4-byte header (0x00000100), 4-byte cookie count,
        // then that many 4-byte record offsets (relative to pageOffset).
        RequireRange(pageOffset, 8, data.Length);
        int cookieCount = BinaryPrimitives.ReadInt32LittleEndian(data.AsSpan(pageOffset + 4, 4));
        if (cookieCount < 0 || cookieCount > 100_000)
            throw new InvalidDataException("Implausible cookie count in page.");

        RequireRange(pageOffset + 8, cookieCount * 4L, data.Length);
        for (var i = 0; i < cookieCount; i++)
        {
            int recordOffset = pageOffset + BinaryPrimitives.ReadInt32LittleEndian(data.AsSpan(pageOffset + 8 + i * 4, 4));
            try
            {
                var record = ParseRecord(data, recordOffset, pageOffset + pageSize);
                if (record is not null)
                    results.Add(record);
            }
            catch (InvalidDataException)
            {
                // One malformed record never drops the whole page.
            }
        }
    }

    private static SafariCookieRecord? ParseRecord(byte[] data, int recordOffset, int pageEnd)
    {
        RequireRange(recordOffset, 56, data.Length);
        int recordSize = BinaryPrimitives.ReadInt32LittleEndian(data.AsSpan(recordOffset, 4));
        if (recordSize <= 0 || recordOffset + recordSize > pageEnd)
            throw new InvalidDataException("Cookie record size out of range.");

        int flags = BinaryPrimitives.ReadInt32LittleEndian(data.AsSpan(recordOffset + 8, 4));
        int urlOffset = BinaryPrimitives.ReadInt32LittleEndian(data.AsSpan(recordOffset + 16, 4));
        int nameOffset = BinaryPrimitives.ReadInt32LittleEndian(data.AsSpan(recordOffset + 20, 4));
        int pathOffset = BinaryPrimitives.ReadInt32LittleEndian(data.AsSpan(recordOffset + 24, 4));
        int valueOffset = BinaryPrimitives.ReadInt32LittleEndian(data.AsSpan(recordOffset + 28, 4));

        double expiry = BitConverter.Int64BitsToDouble(BinaryPrimitives.ReadInt64LittleEndian(data.AsSpan(recordOffset + 40, 8)));
        double creation = BitConverter.Int64BitsToDouble(BinaryPrimitives.ReadInt64LittleEndian(data.AsSpan(recordOffset + 48, 8)));

        var recordEnd = recordOffset + recordSize;
        var url = ReadNullTerminatedUtf8String(data, recordOffset + urlOffset, recordEnd);
        var name = ReadNullTerminatedUtf8String(data, recordOffset + nameOffset, recordEnd);
        var path = ReadNullTerminatedUtf8String(data, recordOffset + pathOffset, recordEnd);
        // Value is intentionally never read into a string — metadata-only per gateway §5 #4.
        var valuePresent = valueOffset > 0 && recordOffset + valueOffset < recordEnd;

        return new SafariCookieRecord(
            url, name, path,
            Secure: (flags & 0x1) != 0,
            HttpOnly: (flags & 0x4) != 0,
            CreationUtc: SafeAddSeconds(creation),
            ExpiryUtc: SafeAddSeconds(expiry),
            ValuePresent: valuePresent);
    }

    private static DateTimeOffset? SafeAddSeconds(double seconds)
    {
        if (double.IsNaN(seconds) || double.IsInfinity(seconds))
            return null;
        try { return MacEpoch.AddSeconds(seconds); }
        catch (ArgumentOutOfRangeException) { return null; }
    }

    private static string? ReadNullTerminatedUtf8String(byte[] data, int offset, int hardLimit)
    {
        if (offset <= 0 || offset >= data.Length || offset >= hardLimit)
            return null;
        var end = offset;
        var limit = Math.Min(hardLimit, data.Length);
        while (end < limit && data[end] != 0)
            end++;
        return end > offset ? Encoding.UTF8.GetString(data, offset, end - offset) : null;
    }

    private static void RequireRange(long offset, long length, long bufferLength)
    {
        if (offset < 0 || length < 0 || offset + length > bufferLength)
            throw new InvalidDataException("Cookies.binarycookies offset/length out of range.");
    }
}
