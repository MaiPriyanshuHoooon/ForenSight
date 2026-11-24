using System.Buffers.Binary;
using System.Text;
using ForenSight.Modules.Common;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// SafariBinaryCookies is a from-scratch reader for Safari's <c>Cookies.binarycookies</c>
/// format — hand-builds a single-page, single-record cookies file byte-for-byte (matching the
/// documented widely-reverse-engineered layout) and asserts the parser reads it correctly,
/// AND (docs/decisions/browser-artifacts.md §5 #4) that the cookie's value is never surfaced as
/// a string anywhere in the parsed record — only a presence flag.
/// </summary>
public sealed class SafariBinaryCookiesTests
{
    [Fact]
    public void Parses_a_single_cookie_record_and_never_surfaces_the_value_bytes()
    {
        var file = BuildSingleCookieFile(
            url: "example.com", name: "session_id", path: "/", value: "SUPER-SECRET-COOKIE-VALUE",
            secure: true, httpOnly: false, creationSeconds: 0, expirySeconds: 3600);

        var records = SafariBinaryCookies.Parse(file);

        var record = Assert.Single(records);
        Assert.Equal("example.com", record.Url);
        Assert.Equal("session_id", record.Name);
        Assert.Equal("/", record.Path);
        Assert.True(record.Secure);
        Assert.False(record.HttpOnly);
        Assert.True(record.ValuePresent);
        Assert.Equal(new DateTimeOffset(2001, 1, 1, 0, 0, 0, TimeSpan.Zero), record.CreationUtc);
        Assert.Equal(new DateTimeOffset(2001, 1, 1, 1, 0, 0, TimeSpan.Zero), record.ExpiryUtc);

        // SafariCookieRecord structurally has no string/byte value property at all — this
        // assertion is the belt to that structural guarantee's suspenders: even if a future
        // edit added one, it must not carry the plaintext.
        var recordText = record.ToString();
        Assert.DoesNotContain("SUPER-SECRET-COOKIE-VALUE", recordText);
    }

    [Fact]
    public void Rejects_a_bad_magic_without_throwing_an_unrelated_exception_type()
    {
        var bad = Encoding.ASCII.GetBytes("not-a-binarycookies-file-000000");
        Assert.Throws<InvalidDataException>(() => SafariBinaryCookies.Parse(bad));
    }

    [Fact]
    public void A_truncated_page_is_skipped_rather_than_reading_out_of_bounds()
    {
        var file = BuildSingleCookieFile("a.com", "n", "/", "v", false, false, 0, 100);
        // Truncate mid-page: the page-size table still claims the original size, but the bytes
        // are gone — untrusted-input defense (§0.2) must degrade gracefully, not crash.
        var truncated = file[..(file.Length - 20)];

        var records = SafariBinaryCookies.Parse(truncated);

        Assert.Empty(records);
    }

    /// <summary>Hand-builds a minimal valid Cookies.binarycookies file: "cook" magic, one page
    /// containing exactly one cookie record, matching the documented big-endian header /
    /// little-endian page layout.</summary>
    private static byte[] BuildSingleCookieFile(
        string url, string name, string path, string value,
        bool secure, bool httpOnly, double creationSeconds, double expirySeconds)
    {
        var urlBytes = Encoding.UTF8.GetBytes(url + "\0");
        var nameBytes = Encoding.UTF8.GetBytes(name + "\0");
        var pathBytes = Encoding.UTF8.GetBytes(path + "\0");
        var valueBytes = Encoding.UTF8.GetBytes(value + "\0");

        const int headerSize = 56; // fixed record header consumed up to the string offsets
        var urlOffset = headerSize;
        var nameOffset = urlOffset + urlBytes.Length;
        var pathOffset = nameOffset + nameBytes.Length;
        var valueOffset = pathOffset + pathBytes.Length;
        var recordSize = valueOffset + valueBytes.Length;

        var record = new byte[recordSize];
        WriteInt32LE(record, 0, recordSize);
        int flags = (secure ? 0x1 : 0) | (httpOnly ? 0x4 : 0);
        WriteInt32LE(record, 8, flags);
        WriteInt32LE(record, 16, urlOffset);
        WriteInt32LE(record, 20, nameOffset);
        WriteInt32LE(record, 24, pathOffset);
        WriteInt32LE(record, 28, valueOffset);
        WriteDoubleLE(record, 40, expirySeconds);
        WriteDoubleLE(record, 48, creationSeconds);
        Array.Copy(urlBytes, 0, record, urlOffset, urlBytes.Length);
        Array.Copy(nameBytes, 0, record, nameOffset, nameBytes.Length);
        Array.Copy(pathBytes, 0, record, pathOffset, pathBytes.Length);
        Array.Copy(valueBytes, 0, record, valueOffset, valueBytes.Length);

        // Page: 4-byte header (0x00000100 per the documented format), 4-byte cookie count,
        // then that many 4-byte record offsets (relative to the page start), then the records.
        const int pageHeaderSize = 8;
        var recordOffsetInPage = pageHeaderSize + 4; // one entry in the offsets table
        var page = new byte[recordOffsetInPage + record.Length];
        WriteInt32LE(page, 0, 0x00000100);
        WriteInt32LE(page, 4, 1); // cookie count
        WriteInt32LE(page, 8, recordOffsetInPage);
        Array.Copy(record, 0, page, recordOffsetInPage, record.Length);

        var file = new List<byte>();
        file.AddRange("cook"u8.ToArray());
        var pageCountBytes = new byte[4];
        BinaryPrimitives.WriteInt32BigEndian(pageCountBytes, 1);
        file.AddRange(pageCountBytes);
        var pageSizeBytes = new byte[4];
        BinaryPrimitives.WriteInt32BigEndian(pageSizeBytes, page.Length);
        file.AddRange(pageSizeBytes);
        file.AddRange(page);
        return file.ToArray();
    }

    private static void WriteInt32LE(byte[] buffer, int offset, int value) =>
        BinaryPrimitives.WriteInt32LittleEndian(buffer.AsSpan(offset, 4), value);

    private static void WriteDoubleLE(byte[] buffer, int offset, double value) =>
        BinaryPrimitives.WriteInt64LittleEndian(buffer.AsSpan(offset, 8), BitConverter.DoubleToInt64Bits(value));
}
