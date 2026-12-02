using System.Collections.Concurrent;
using System.Diagnostics;

namespace ForenSight.Modules.MemKeys;

internal sealed class KeyAgg
{
    public required byte[] Key;
    public byte[] PreContext = Array.Empty<byte>();
    public long Count;
    public readonly List<long> Offsets = new();
}

internal sealed class RsaAgg
{
    public required RsaKey Key;
    public long Count;
    public readonly List<long> Offsets = new();
}

internal sealed record ScanStats(DumpFormat Format, long BytesScanned, long ZeroBytesSkipped, double Seconds, int Workers, string? Problem);

/// <summary>One pass over the image: AES schedules, RSA keys and (optionally) text patterns, fed by the same chunks.</summary>
internal sealed class MemoryScanEngine
{
    private const int MaxOffsets = 16;
    public readonly ConcurrentDictionary<string, KeyAgg> Aes = new();
    public readonly ConcurrentDictionary<string, RsaAgg> Rsa = new();
    public PatternScanner? Patterns;

    public async Task<ScanStats> RunAsync(string path, int workers, CancellationToken ct, int chunkSize = DumpReader.ChunkSize)
    {
        var clock = Stopwatch.StartNew();
        var format = DumpReader.Detect(path);
        long zero = 0, scanned = 0;
        var (_, problem) = await DumpReader.RunAsync(path, format, workers, seg =>
        {
            var buf = seg.Buffer.AsSpan(0, seg.Length);
            Interlocked.Add(ref scanned, seg.Length - seg.CarryLength);
            var z = AesSchedule.Scan(buf, Math.Max(0, seg.CarryLength - 239), (i, key) =>
            {
                var hex = Convert.ToHexString(key);
                var agg = Aes.GetOrAdd(hex, _ => new KeyAgg { Key = key, PreContext = seg.Buffer.AsSpan(Math.Max(0, i - 64), Math.Min(64, i)).ToArray() });
                lock (agg) Note(agg.Offsets, ref agg.Count, seg.BaseAddress + i);
            });
            Interlocked.Add(ref zero, z);
            RsaFinder.Scan(buf, seg.CarryLength > 0 ? Math.Max(0, seg.CarryLength - RsaFinder.MaxKeyBytes + 1) : 0, (i, key) =>
            {
                var agg = Rsa.GetOrAdd(key.PublicFingerprint, _ => new RsaAgg { Key = key });
                lock (agg) Note(agg.Offsets, ref agg.Count, seg.BaseAddress + i);
            });
            Patterns?.ScanSegment(seg);
        }, ct, chunkSize);
        return new ScanStats(format, scanned, zero, clock.Elapsed.TotalSeconds, workers, problem);
    }

    // A slice-boundary rescan finds the same address again; only a new address counts as another occurrence.
    private static void Note(List<long> offsets, ref long count, long addr)
    {
        if (offsets.Contains(addr)) return;
        count++;
        if (offsets.Count < MaxOffsets) offsets.Add(addr);
    }
}
