using System.Buffers.Binary;
using System.Reflection;
using System.Text;
using ForenSight.Modules.Common;
using ForenSight.Modules.Crossplatform;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// W-FINDING-5 — Firefox's cache2 entry format, which this tool had never parsed. `Cache (Metadata)`
/// returned two rows on the real Windows 11 host, both Edge, while that host's Firefox profile held
/// 19,499 entries totalling 1.06 GB.
///
/// The layout under test was established EMPIRICALLY against eight random real entries from that
/// host, not from documentation — including the detail that cost a first attempt: a per-chunk hash
/// array of 2 bytes per 262,144-byte chunk sits between the metadata offset and the header, so a
/// reader that seeks straight to the header misaligns every field after it. These fixtures are
/// synthetic, built to that verified layout.
/// </summary>
public sealed class FirefoxCache2KeyTests
{
    private const int ChunkBytes = 262144;

    /// <summary>Builds one entry exactly as Firefox lays it out.</summary>
    private static byte[] Entry(string key, int dataSize, uint fetchCount, uint lastFetched,
                                uint lastModified = 0, uint expiration = 0, uint version = 3)
    {
        var keyBytes = Encoding.UTF8.GetBytes(key);
        var chunkHashBytes = (dataSize + ChunkBytes - 1) / ChunkBytes * 2;
        var body = new List<byte>();
        body.AddRange(new byte[dataSize]);                 // the cached response body
        body.AddRange(new byte[chunkHashBytes]);           // per-chunk hashes
        body.AddRange(new byte[4]);                        // metadata header hash

        void U32(uint v) { var b = new byte[4]; BinaryPrimitives.WriteUInt32BigEndian(b, v); body.AddRange(b); }
        U32(version); U32(fetchCount); U32(lastFetched); U32(lastModified);
        U32(0); U32(expiration); U32((uint)keyBytes.Length); U32(0);
        body.AddRange(keyBytes);
        body.Add(0);                                       // the key is NUL-terminated
        var tail = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(tail, (uint)dataSize); // metadata offset == data size
        body.AddRange(tail);
        return body.ToArray();
    }

    private static FirefoxCache2Key.Entry? Read(byte[] bytes)
    {
        var path = Path.Combine(Path.GetTempPath(), "ff-cache2-" + Guid.NewGuid().ToString("N"));
        File.WriteAllBytes(path, bytes);
        try { return FirefoxCache2Key.Read(path); }
        finally { File.Delete(path); }
    }

    [Theory]
    // Every key shape observed on the real host, verbatim. The key is a comma-terminated tag list,
    // then ':', then the URI — and every tag value that could contain a colon is percent-encoded,
    // which is what makes "first colon" the correct separator on all of them.
    [InlineData("O^partitionKey=%28https%2Cwhatsapp.com%29,:https://web.whatsapp.com/emoji/v1/16/0/2/sprite/a/40/53.webp",
                "https://web.whatsapp.com/emoji/v1/16/0/2/sprite/a/40/53.webp", "whatsapp.com")]
    [InlineData("O^partitionKey=%28https%2Cgoogle.co.in%29,~1772893965,:https://www.google.co.in/log?format=json",
                "https://www.google.co.in/log?format=json", "google.co.in")]
    [InlineData("a,~1774591327,:https://incoming.telemetry.mozilla.org/submit/firefox-desktop/newtab/1/abc",
                "https://incoming.telemetry.mozilla.org/submit/firefox-desktop/newtab/1/abc", null)]
    [InlineData("O^partitionKey=%28https%2Cgoogle.com%29,a,~FETCH,:https://ssl.gstatic.com/ui/v1/icons/volume.svg",
                "https://ssl.gstatic.com/ui/v1/icons/volume.svg", "google.com")]
    public void The_url_and_partition_key_are_read_from_every_real_key_shape(string key, string url, string? partition)
    {
        var entry = Read(Entry(key, dataSize: 4096, fetchCount: 2, lastFetched: 1_777_332_019));

        Assert.NotNull(entry);
        Assert.Equal(url, entry!.Value.Url);
        Assert.Equal(partition, entry.Value.PartitionKey);
    }

    /// <summary>The chunk-hash array is sized from the DATA size, so an entry big enough to span two
    /// chunks shifts the header by two more bytes. This is the alignment detail a first attempt got
    /// wrong, and it produced field values that looked plausible — fetchCount 196,608, timestamps in
    /// 1985 and 2058 — rather than failing outright.</summary>
    [Theory]
    [InlineData(0)]            // no data at all: zero chunks, zero hash bytes
    [InlineData(131)]          // one chunk
    [InlineData(ChunkBytes)]   // exactly one chunk
    [InlineData(ChunkBytes + 1)] // two chunks
    public void The_header_stays_aligned_across_chunk_boundaries(int dataSize)
    {
        var entry = Read(Entry("a,:https://example.com/x", dataSize, fetchCount: 7, lastFetched: 1_777_332_019));

        Assert.NotNull(entry);
        Assert.Equal("https://example.com/x", entry!.Value.Url);
        Assert.Equal(7u, entry.Value.FetchCount);
        Assert.Equal(new DateTime(2026, 4, 27, 23, 20, 19, DateTimeKind.Utc), entry.Value.LastFetchedUtc);
    }

    /// <summary>Zero means "never", not 1970 — the same epoch guard L-FINDING-6 added for Firefox
    /// cookies. Reporting an unset timestamp as 1970-01-01 is a fabricated date.</summary>
    [Fact]
    public void An_unset_timestamp_is_null_and_never_1970()
    {
        var entry = Read(Entry("a,:https://example.com/x", 4096, fetchCount: 0, lastFetched: 0, expiration: 0));

        Assert.NotNull(entry);
        Assert.Null(entry!.Value.LastFetchedUtc);
        Assert.Null(entry.Value.ExpiresUtc);
    }

    /// <summary>The 'a' tag marks an anonymous load.</summary>
    [Fact]
    public void The_anonymous_tag_is_decoded()
    {
        Assert.True(Read(Entry("a,:https://example.com/x", 4096, 1, 1_777_332_019))!.Value.Anonymous);
        Assert.False(Read(Entry(":https://example.com/x", 4096, 1, 1_777_332_019))!.Value.Anonymous);
    }

    [Theory]
    // Not a cache2 entry at all, truncated, or a key that is not a URL — every one an ordinary shape
    // for a live cache directory being read underneath a running browser. Null, never a throw.
    [InlineData(new byte[0])]
    [InlineData(new byte[] { 0x00, 0x01, 0x02 })]
    [InlineData(new byte[] { 0xFF, 0xFF, 0xFF, 0xFF })]   // offset past the end of the file
    public void Malformed_input_returns_null_rather_than_throwing(byte[] bytes) => Assert.Null(Read(bytes));

    /// <summary>Live Triage is the on-scene mode and must stay in minutes. Walking 10,000 cache2
    /// entries measured ~1.2 minutes per profile on the real Windows 11 host — reading one entry is
    /// two seeks and two short reads, so the cost is per FILE and a real profile holds tens of
    /// thousands. Live takes a bounded sample; Lab takes the full walk. If these two ever become the
    /// same number, an on-scene pass has quietly absorbed a minute per browser profile.</summary>
    [Fact]
    public void The_live_triage_entry_cap_is_well_below_the_lab_one()
    {
        var live = typeof(FirefoxBrowserCollector)
            .GetField("CacheEntryCapLiveTriage", BindingFlags.NonPublic | BindingFlags.Static)!.GetRawConstantValue();
        var lab = typeof(FirefoxBrowserCollector)
            .GetField("RowCap", BindingFlags.NonPublic | BindingFlags.Static)!.GetRawConstantValue();

        Assert.True((int)live! < (int)lab!, $"live cap {live} must be below the lab cap {lab}");
    }

    [Fact]
    public void A_key_whose_uri_is_not_http_is_refused()
    {
        Assert.Null(Read(Entry("a,:about:blank", 4096, 1, 1_777_332_019)));
        Assert.Null(Read(Entry("no-colon-at-all", 4096, 1, 1_777_332_019)));
    }
}
