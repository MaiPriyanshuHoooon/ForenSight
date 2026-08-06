using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using ForenSight.Modules.Analyzers;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Cross-language contract test for the `.hashidx` format that <see cref="MappedFileHashSetStore"/>
/// mmaps at scan time and `tools/provision-sidecar.py` writes at HQ.
///
/// WHY THIS EXISTS: the hash RECORDS are endian-neutral by construction (a SHA-256 is an opaque
/// 32-byte sequence, sorted and compared bytewise, identical on x64 and ARM64). The HEADER is not —
/// it carries a u32 width and a u64 count that drive the binary search's offset math. If Python's
/// writer and C#'s reader ever disagree on byte order there, the header parses to a garbage count
/// and the search silently reads the wrong offsets — no exception, just wrong answers. That is a
/// **silent correctness failure**, so it gets a test that crosses the actual language boundary
/// rather than two implementations of the same assumption.
///
/// The fixture `Resources/nsrl-fixture.hashidx` was written BY the Python provisioner (1,000
/// deterministic SHA-256s). If the header contract breaks in either direction, this test fails.
/// </summary>
public sealed class HashIndexEndiannessTests
{
    private static string FixturePath => Path.Combine(AppContext.BaseDirectory, "Resources", "nsrl-fixture.hashidx");

    private static byte[] FixtureMember(int i) =>
        SHA256.HashData(Encoding.UTF8.GetBytes($"forensight-nsrl-fixture-{i}"));

    [Fact]
    public void Python_written_index_is_read_correctly_by_the_dotnet_store()
    {
        Assert.True(File.Exists(FixturePath), $"missing fixture: {FixturePath}");

        using var store = MappedFileHashSetStore.TryOpen(FixturePath, knownGood: true);
        Assert.NotNull(store);

        // If the u64 count were byte-swapped, this would not be 1000 — it would be astronomically
        // wrong, and TryOpen's exact-file-size check would already have rejected the file.
        Assert.Equal(1000, store!.Count);

        // Every member must be found — proves the offset math AND that Python's `sorted(bytes)`
        // ordering matches .NET's SequenceCompareTo.
        for (var i = 0; i < 1000; i++)
            Assert.True(store.Contains(FixtureMember(i)), $"member {i} not found in the Python-written index");

        // A non-member must not be found (guards against a degenerate always-true search).
        Assert.False(store.Contains(SHA256.HashData(Encoding.UTF8.GetBytes("not-in-the-set"))));
    }

    [Fact]
    public void Header_integers_are_little_endian_on_disk_regardless_of_host()
    {
        var header = new byte[MappedFileHashSetStore.HeaderBytes];
        using (var fs = File.OpenRead(FixturePath))
            Assert.Equal(header.Length, fs.Read(header));

        Assert.Equal("FSHIDX01", Encoding.ASCII.GetString(header, 0, 8));
        Assert.Equal(32u, BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(8, 4)));
        Assert.Equal(1000ul, BinaryPrimitives.ReadUInt64LittleEndian(header.AsSpan(16, 8)));

        // The bytes on disk are asserted directly, so this fails if a future edit swaps the writer
        // to native order on a little-endian dev box and it happens to still "work" locally.
        Assert.Equal(new byte[] { 32, 0, 0, 0 }, header.AsSpan(8, 4).ToArray());
        Assert.Equal(new byte[] { 0xE8, 0x03, 0, 0, 0, 0, 0, 0 }, header.AsSpan(16, 8).ToArray()); // 1000 LE
    }

    [Fact]
    public void A_truncated_or_alien_index_is_refused_not_misread()
    {
        using var dir = new TempDirectory();

        var truncated = Path.Combine(dir.Path, "truncated.hashidx");
        var all = File.ReadAllBytes(FixturePath);
        File.WriteAllBytes(truncated, all.AsSpan(0, all.Length - 32).ToArray()); // one record short
        Assert.Null(MappedFileHashSetStore.TryOpen(truncated, knownGood: true));

        var alien = Path.Combine(dir.Path, "alien.hashidx");
        var swapped = all.ToArray();
        BinaryPrimitives.WriteUInt64BigEndian(swapped.AsSpan(16, 8), 1000); // header written big-endian
        File.WriteAllBytes(alien, swapped);
        Assert.Null(MappedFileHashSetStore.TryOpen(alien, knownGood: true));

        var wrongMagic = Path.Combine(dir.Path, "wrong.hashidx");
        var bad = all.ToArray();
        bad[7] = (byte)'9'; // FSHIDX09 — a future format version
        File.WriteAllBytes(wrongMagic, bad);
        Assert.Null(MappedFileHashSetStore.TryOpen(wrongMagic, knownGood: true));
    }
}
