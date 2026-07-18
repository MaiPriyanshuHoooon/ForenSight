using System.IO.MemoryMappedFiles;

namespace ForenSight.Modules.Analyzers;

/// <summary>Set-membership lookup over one hashset's raw hash bytes. Pure computation — no
/// target/network access (docs/gateways/keyword-hash.md §5 #7 tiered store).</summary>
internal interface IHashSetStore : IDisposable
{
    bool Contains(ReadOnlySpan<byte> hash);
}

/// <summary>Small-tier store (docs/gateways/keyword-hash.md §5 #7: "&lt;= ~2M entries -> in-memory
/// hash set"). Hex-string keyed — simplest correct representation; at this tier the string
/// allocation per lookup is immaterial next to the O(1) win over a linear scan.</summary>
internal sealed class InMemoryHashSetStore : IHashSetStore
{
    private readonly HashSet<string> _hex;

    public InMemoryHashSetStore(IEnumerable<byte[]> hashes) =>
        _hex = new HashSet<string>(hashes.Select(h => Convert.ToHexString(h)), StringComparer.OrdinalIgnoreCase);

    public bool Contains(ReadOnlySpan<byte> hash) => _hex.Contains(Convert.ToHexString(hash));

    public void Dispose() { }
}

/// <summary>
/// Large-tier store (gateway §5 #7: "larger -> memory-mapped pre-sorted binary index + Bloom/
/// prefix front -> tens of MB resident, not [the full set's raw size]"). Sorts the hash list once
/// at load, writes it as fixed-width records into an ANONYMOUS memory-mapped segment (backed by
/// the system paging file, not a real file — nothing is written to the target OR to a temp path
/// on the host disk, keeping this strictly in-memory per Planning.md §3's ephemeral-state rule)
/// and binary-searches it. A <see cref="BloomFilter"/> sits in front so the overwhelming-majority
/// miss case never touches the mapping at all.
/// </summary>
internal sealed class MappedSortedHashSetStore : IHashSetStore
{
    private readonly MemoryMappedFile _mmf;
    private readonly MemoryMappedViewAccessor _accessor;
    private readonly int _width;
    private readonly long _count;
    private readonly BloomFilter _bloom;
    private readonly byte[] _scratch;

    private MappedSortedHashSetStore(MemoryMappedFile mmf, MemoryMappedViewAccessor accessor, int width, long count, BloomFilter bloom)
    {
        _mmf = mmf;
        _accessor = accessor;
        _width = width;
        _count = count;
        _bloom = bloom;
        _scratch = new byte[width];
    }

    public static MappedSortedHashSetStore Build(IReadOnlyList<byte[]> hashes, int width)
    {
        var sorted = hashes.Where(h => h.Length == width).OrderBy(h => h, ByteArrayComparer.Instance).ToList();

        var bloom = new BloomFilter(Math.Max(1, sorted.Count));
        foreach (var h in sorted)
            bloom.Add(h);

        var capacity = Math.Max(1L, (long)sorted.Count * width); // CreateNew requires capacity > 0
        var mmf = MemoryMappedFile.CreateNew(null, capacity, MemoryMappedFileAccess.ReadWrite);
        using (var writer = mmf.CreateViewAccessor(0, capacity, MemoryMappedFileAccess.Write))
        {
            var offset = 0L;
            foreach (var h in sorted)
            {
                writer.WriteArray(offset, h, 0, width);
                offset += width;
            }
        }

        var reader = mmf.CreateViewAccessor(0, capacity, MemoryMappedFileAccess.Read);
        return new MappedSortedHashSetStore(mmf, reader, width, sorted.Count, bloom);
    }

    public bool Contains(ReadOnlySpan<byte> hash)
    {
        if (hash.Length != _width || _count == 0)
            return false;
        if (!_bloom.MightContain(hash))
            return false; // definite miss — the mapping is never touched for the common case

        long lo = 0, hi = _count - 1;
        while (lo <= hi)
        {
            var mid = lo + (hi - lo) / 2;
            _accessor.ReadArray(mid * _width, _scratch, 0, _width);
            var cmp = CompareBytes(_scratch, hash);
            if (cmp == 0)
                return true;
            if (cmp < 0)
                lo = mid + 1;
            else
                hi = mid - 1;
        }
        return false;
    }

    private static int CompareBytes(ReadOnlySpan<byte> a, ReadOnlySpan<byte> b) => a.SequenceCompareTo(b);

    public void Dispose()
    {
        _accessor.Dispose();
        _mmf.Dispose();
    }

    private sealed class ByteArrayComparer : IComparer<byte[]>
    {
        public static readonly ByteArrayComparer Instance = new();
        public int Compare(byte[]? x, byte[]? y) => x!.AsSpan().SequenceCompareTo(y!);
    }
}

/// <summary>Picks the in-memory vs mapped tier by entry count (gateway §5 #7's "~2M entries"
/// cutoff) and builds the store for one loaded hashset.</summary>
internal static class HashSetStoreFactory
{
    private const int InMemoryThreshold = 2_000_000;

    public static IHashSetStore Build(LoadedHashset set)
    {
        if (set.Entries.Count <= InMemoryThreshold)
            return new InMemoryHashSetStore(set.Entries.Select(e => e.Hash));

        var width = set.Algo == HashAlgoKind.Md5 ? 16 : 32;
        return MappedSortedHashSetStore.Build(set.Entries.Select(e => e.Hash).ToList(), width);
    }
}
