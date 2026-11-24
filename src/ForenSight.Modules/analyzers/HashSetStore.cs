using System.Buffers.Binary;
using System.IO.MemoryMappedFiles;
using ForenSight.Core;

namespace ForenSight.Modules.Analyzers;

/// <summary>Set-membership lookup over one hashset's raw hash bytes. Pure computation — no
/// target/network access (docs/decisions/keyword-hash.md §5 #7 tiered store).</summary>
internal interface IHashSetStore : IDisposable
{
    bool Contains(ReadOnlySpan<byte> hash);
}

/// <summary>Small-tier store (docs/decisions/keyword-hash.md §5 #7: "&lt;= ~2M entries -> in-memory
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

/// <summary>
/// H1 tier (gateway §5 #7's deferred "USB-file-backed mmap store"): a READ-ONLY memory map over a
/// pre-sorted index file built at HQ by <c>tools/provision-sidecar.py</c>. This is the only store
/// that can serve an NSRL-scale set — RDS 2026.06.1 Modern Minimal is 72,877,109 distinct SHA-256,
/// which as <c>byte[]</c> objects plus <see cref="MappedSortedHashSetStore"/>'s in-memory
/// <c>OrderBy().ToList()</c> is ~4 GB and OOMs a live target. Here the sort already happened
/// offline, so load is O(1): map the file, binary-search it. Resident cost is the pages actually
/// probed, not the set.
///
/// It also removes a footprint problem the anonymous-mapping tier has: <c>CreateNew(null, …)</c> is
/// backed by the system paging file, so a 2.3 GB set means 2.3 GB of writes to the HOST disk.
/// Mapping a read-only file on the tool's own USB writes nothing anywhere.
///
/// ---- BYTE ORDER ----
/// The records need no byte-order handling AT ALL, by construction: a SHA-256/MD5 is a byte
/// SEQUENCE, not an integer. It is written, sorted, and compared as raw bytes with an ordinal
/// (lexicographic) comparison — <see cref="ReadOnlySpan{T}.SequenceCompareTo"/> — which yields the
/// identical ordering on x64 and ARM64. The offline sorter must use the same ordinal byte order
/// (Python's <c>bytes</c> sort and .NET's SequenceCompareTo agree: unsigned, left-to-right).
///
/// The HEADER is the only part carrying multi-byte integers, so it is the only endianness risk, and
/// it is pinned explicitly LITTLE-ENDIAN via <see cref="BinaryPrimitives"/> on both read and write.
/// <c>BitConverter</c> / <c>MemoryMappedViewAccessor.Read&lt;T&gt;</c> are deliberately NOT used for
/// header fields — both are host-endian by definition and would read garbage on a big-endian host.
/// Every RID we ship (win-x64, osx-arm64, osx-x64, linux-x64) is little-endian today, so this costs
/// nothing now and is simply correct if that ever stops being true.
/// </summary>
internal sealed class MappedFileHashSetStore : IHashSetStore
{
    // "FSHIDX" + format version. ASCII bytes — no endianness. Bump the version on any layout change
    // so an old index file is refused rather than misread. v2 adds a first-two-bytes offset table
    // between the header and the records; v1 files stay readable (they just search the full range).
    private static ReadOnlySpan<byte> MagicV1 => "FSHIDX01"u8;
    private static ReadOnlySpan<byte> MagicV2 => "FSHIDX02"u8;
    internal const int HeaderBytes = 32; // keeps the 32-byte SHA-256 records naturally aligned

    // 65,536 slots (one per leading 2 bytes), each a u32 index of the first record with that
    // prefix-or-higher. 256 KB — small enough to stay resident permanently, which is the point:
    // it replaces the ~17 widest binary-search probes, the ones that always miss the page cache.
    internal const int PrefixSlots = 65536;
    internal const int PrefixTableBytes = PrefixSlots * sizeof(uint);

    private readonly MemoryMappedFile _mmf;
    private readonly MemoryMappedViewAccessor _accessor;
    private readonly int _width;
    private readonly long _count;
    private readonly long _recordsAt;
    private readonly uint[]? _prefix;   // null for a v1 index — search spans the whole file
    private readonly byte[] _scratch;

    public string Name { get; }
    public bool KnownGood { get; }
    public Severity Severity { get; }
    public bool Seize { get; }

    private MappedFileHashSetStore(MemoryMappedFile mmf, MemoryMappedViewAccessor accessor,
                                   int width, long count, long recordsAt, uint[]? prefix,
                                   string name, bool knownGood, Severity severity, bool seize)
    {
        _mmf = mmf;
        _accessor = accessor;
        _width = width;
        _count = count;
        _recordsAt = recordsAt;
        _prefix = prefix;
        _scratch = new byte[width];
        Name = name;
        KnownGood = knownGood;
        Severity = severity;
        Seize = seize && !knownGood;
    }

    /// <summary>Opens a `.hashidx` file, or returns null if it is missing/short/not ours/malformed —
    /// a bad index degrades to "this set is not loaded" and is disclosed by the caller, never a
    /// throw (§4 runtime-shape gating applied to sidecar data).</summary>
    public static MappedFileHashSetStore? TryOpen(string path, bool knownGood)
    {
        try
        {
            var info = new FileInfo(path);
            if (!info.Exists || info.Length < HeaderBytes)
                return null;

            Span<byte> header = stackalloc byte[HeaderBytes];
            using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                if (fs.Read(header) != HeaderBytes)
                    return null;
            }

            var isV2 = header[..8].SequenceEqual(MagicV2);
            if (!isV2 && !header[..8].SequenceEqual(MagicV1))
                return null;

            // Explicit little-endian — never BitConverter (host-endian).
            var width = BinaryPrimitives.ReadUInt32LittleEndian(header[8..12]);
            var count = BinaryPrimitives.ReadUInt64LittleEndian(header[16..24]);

            if (width is not (16 or 32))
                return null; // only MD5 / SHA-256 record widths exist
            if (count == 0)
                return null;

            // The file must be exactly the size its own header claims: a truncated index would
            // otherwise binary-search into unmapped space or silently under-report.
            var recordsAt = HeaderBytes + (isV2 ? PrefixTableBytes : 0);
            var expected = recordsAt + (long)count * width;
            if (info.Length != expected)
                return null;

            // A v2 table indexes records by position, so it cannot describe more than uint.MaxValue
            // of them. Refuse rather than truncate the slot values into nonsense.
            if (isV2 && count > uint.MaxValue)
                return null;

            // 64-bit only: a 2.3 GB view cannot be mapped in a 32-bit address space. Every shipped
            // RID is 64-bit; refusing is honest, mapping half the file would not be.
            if (!Environment.Is64BitProcess && expected > int.MaxValue)
                return null;

            var mmf = MemoryMappedFile.CreateFromFile(path, FileMode.Open, mapName: null, 0,
                                                      MemoryMappedFileAccess.Read);
            var accessor = mmf.CreateViewAccessor(0, expected, MemoryMappedFileAccess.Read);

            uint[]? prefix = null;
            if (isV2)
            {
                // Read the whole table once, explicitly little-endian (never Read<uint>, which is
                // host-endian). A slot that points past the record count means a corrupt or
                // mis-built table — refuse the file rather than search outside it.
                var raw = new byte[PrefixTableBytes];
                accessor.ReadArray(HeaderBytes, raw, 0, PrefixTableBytes);
                prefix = new uint[PrefixSlots];
                var previous = 0u;
                for (var i = 0; i < PrefixSlots; i++)
                {
                    var slot = BinaryPrimitives.ReadUInt32LittleEndian(raw.AsSpan(i * sizeof(uint), sizeof(uint)));
                    if (slot > count || slot < previous)
                    {
                        accessor.Dispose();
                        mmf.Dispose();
                        return null; // non-monotonic or out-of-range: not a table we can trust
                    }
                    prefix[i] = slot;
                    previous = slot;
                }
            }

            var (name, severity, seize) = HashsetLoader.ParseListStem(Path.GetFileNameWithoutExtension(path), ForenSight.Core.Severity.High);   // same stem rules as the text loader
            return new MappedFileHashSetStore(mmf, accessor, (int)width, (long)count, recordsAt, prefix, name, knownGood, severity, seize);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            return null;
        }
    }

    /// <summary>Entry count, for the caller's chain-of-custody disclosure.</summary>
    public long Count => _count;

    public bool Contains(ReadOnlySpan<byte> hash)
    {
        if (hash.Length != _width)
            return false;

        // Ordinal byte comparison over raw hash bytes — architecture-independent by construction.
        long lo = 0, hi = _count - 1;

        // v2: the leading two bytes select a ~1,100-record window straight from the resident table,
        // so the search starts where a plain binary search would only arrive after ~17 probes —
        // and those are exactly the probes that land on cold, widely-scattered pages. Measured on
        // the 72.9M-entry index over USB, a full-range search runs ~1,350 lookups/sec.
        if (_prefix is not null)
        {
            var slot = (hash[0] << 8) | hash[1];
            lo = _prefix[slot];
            hi = (slot + 1 < PrefixSlots ? _prefix[slot + 1] : _count) - 1;
        }

        while (lo <= hi)
        {
            var mid = lo + (hi - lo) / 2;
            _accessor.ReadArray(_recordsAt + mid * _width, _scratch, 0, _width);
            var cmp = _scratch.AsSpan().SequenceCompareTo(hash);
            if (cmp == 0)
                return true;
            if (cmp < 0)
                lo = mid + 1;
            else
                hi = mid - 1;
        }
        return false;
    }

    public void Dispose()
    {
        _accessor.Dispose();
        _mmf.Dispose();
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
