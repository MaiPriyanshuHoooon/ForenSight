namespace ForenSight.Modules.Analyzers;

/// <summary>
/// Bloom filter front for the mapped-sorted-index hashset tier (docs/decisions/keyword-hash.md
/// §4 Option C / §5 #7): "an in-memory Bloom/prefix filter in front so misses (the overwhelming
/// majority) never touch the mapping." Keys here are ALREADY cryptographic hashes (MD5/SHA256),
/// which are uniformly distributed by construction — so instead of computing extra hash
/// functions, the filter's k index positions are derived directly by double-hashing two 4-byte
/// slices already present in the key (Kirsch-Mitzenmacher double hashing), the same "don't hash
/// what's already a hash" shortcut hashdeep-style tools rely on. Needs keys >= 8 bytes (true for
/// both MD5 and SHA256).
/// </summary>
internal sealed class BloomFilter
{
    private readonly byte[] _bits;
    private readonly int _bitCount;
    private readonly int _hashCount;

    public BloomFilter(int expectedItems, double falsePositiveRate = 0.01)
    {
        expectedItems = Math.Max(1, expectedItems);
        var bitCount = (int)Math.Ceiling(-(expectedItems * Math.Log(falsePositiveRate)) / (Math.Log(2) * Math.Log(2)));
        _bitCount = Math.Max(64, bitCount);
        _hashCount = Math.Max(1, (int)Math.Round(_bitCount / (double)expectedItems * Math.Log(2)));
        _bits = new byte[(_bitCount + 7) / 8];
    }

    public void Add(ReadOnlySpan<byte> key)
    {
        var (h1, h2) = Seeds(key);
        for (var i = 0; i < _hashCount; i++)
            SetBit(IndexFor(h1, h2, i));
    }

    public bool MightContain(ReadOnlySpan<byte> key)
    {
        var (h1, h2) = Seeds(key);
        for (var i = 0; i < _hashCount; i++)
        {
            if (!GetBit(IndexFor(h1, h2, i)))
                return false; // a single unset bit is a definite miss — never touch the mapping
        }
        return true; // "might contain" — the caller still confirms against the real sorted index
    }

    private int IndexFor(uint h1, uint h2, int i) => (int)((h1 + (uint)i * h2) % (uint)_bitCount);

    private static (uint H1, uint H2) Seeds(ReadOnlySpan<byte> key)
    {
        if (key.Length < 8)
            throw new ArgumentException("BloomFilter keys must be at least 8 bytes (MD5/SHA256 both qualify).", nameof(key));
        var h1 = BitConverter.ToUInt32(key[..4]);
        var h2 = BitConverter.ToUInt32(key.Slice(4, 4)) | 1u; // force odd — avoids a degenerate all-even stride
        return (h1, h2);
    }

    private void SetBit(int index) => _bits[index >> 3] |= (byte)(1 << (index & 7));
    private bool GetBit(int index) => (_bits[index >> 3] & (1 << (index & 7))) != 0;
}
