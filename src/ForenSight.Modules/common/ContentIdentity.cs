using System.Collections.Concurrent;
using System.Security.Cryptography;
using ForenSight.Core;

namespace ForenSight.Modules.Common;

/// <summary>
/// Scan-wide content identity (docs/manual/13-architecture.md §13.7a): every file's SHA-256 is computed ONCE per scan and
/// shared by Content Extraction, OCR, File Hash and the analyzers, so a byte-identical copy is recognised and not
/// re-read. SHA-256 only, through <see cref="ReadOnlyOpen"/> (O_NOATIME on Linux). Held in <c>context.ScanMemo</c>.
/// </summary>
internal sealed class ContentIdentity
{
    private const int BufferSize = 80 * 1024;

    // (size, mtime) is the validity stamp: a changed file is re-hashed, never served a stale digest.
    private readonly record struct Stamp(long Size, long MtimeTicks);
    private sealed record Entry(Stamp Stamp, string? Sha256);

    private readonly ConcurrentDictionary<string, Lazy<Task<Entry>>> _byPath = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, byte> _timedOut = new(StringComparer.Ordinal);
    private long _hashed, _hashTicks, _bytesHashed, _bytesNotReread, _uniqueSizeSkipped, _ocrAvoided;

    /// <summary>Per-file wall-clock bound on every wait for a hash, the same 120s the extractor gives one file.</summary>
    internal TimeSpan Deadline { get; init; } = TimeSpan.FromSeconds(120);

    public static ContentIdentity For(CollectionContext context) =>
        (ContentIdentity)context.ScanMemo.GetOrAdd(nameof(ContentIdentity), _ => new Lazy<object>(() => new ContentIdentity())).Value;

    /// <summary>The file's size and mtime now (a stat, never a content read); null when it cannot be stat'ed.</summary>
    private static Stamp? StampOf(string path)
    {
        try
        {
            var info = new FileInfo(path);
            return info.Exists ? new Stamp(info.Length, info.LastWriteTimeUtc.Ticks) : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return null; }
    }

    /// <summary>SHA-256 (lower-case hex) of <paramref name="path"/>, hashed at most once per (size, mtime); null when unreadable or its read exceeded <see cref="Deadline"/>.</summary>
    public async Task<string?> Sha256Async(string path, CancellationToken ct)
    {
        if (_timedOut.ContainsKey(path)) return null;   // a read that already blocked is never waited on again this scan
        var now = StampOf(path);
        if (now is null) return null;
        while (true)
        {
            // The shared hash never takes one caller's token, so a cancelled caller cannot leave a cancelled task cached for the next.
            var lazy = _byPath.GetOrAdd(path, p => new Lazy<Task<Entry>>(() => HashAsync(p, now.Value, CancellationToken.None)));
            Entry entry;
            try { entry = await lazy.Value.WaitAsync(Deadline, ct); }
            catch (TimeoutException)
            {
                // ponytail: a blocked synchronous read cannot be killed; its thread stays parked until the read returns or the process exits.
                _timedOut.TryAdd(path, 0);
                _byPath.TryRemove(new KeyValuePair<string, Lazy<Task<Entry>>>(path, lazy));   // never left cached as in-flight
                return null;
            }
            catch when (lazy.Value.IsFaulted || lazy.Value.IsCanceled)
            {
                _byPath.TryRemove(new KeyValuePair<string, Lazy<Task<Entry>>>(path, lazy));   // a failed hash is retried next call, never served
                throw;
            }
            if (entry.Stamp != now)
            {
                _byPath.TryRemove(new KeyValuePair<string, Lazy<Task<Entry>>>(path, lazy));   // size or mtime moved: hash again
                continue;
            }
            if (entry.Sha256 is null)
                _byPath.TryRemove(new KeyValuePair<string, Lazy<Task<Entry>>>(path, lazy));   // unreadable is retried next call, never cached
            return entry.Sha256;
        }
    }

    /// <summary>The digest already taken for this file, if one finished and the file still has the size and mtime it had then; never reads the file.</summary>
    public string? CachedSha256(string path) =>
        _byPath.TryGetValue(path, out var lazy) && lazy.IsValueCreated && lazy.Value.IsCompletedSuccessfully && lazy.Value.Result is { Sha256: { } sha } e && StampOf(path) == e.Stamp ? sha : null;

    private async Task<Entry> HashAsync(string path, Stamp stamp, CancellationToken ct)
    {
        var start = System.Diagnostics.Stopwatch.GetTimestamp();
        try
        {
            // Off the caller's thread: a pre-pass hashes many files in parallel and the read is synchronous.
            var sha = await Task.Run(() =>
            {
                using var stream = ReadOnlyOpen.Open(path);
                using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                var buffer = new byte[BufferSize];
                int read;
                while ((read = stream.Read(buffer, 0, buffer.Length)) > 0)
                {
                    ct.ThrowIfCancellationRequested();
                    hash.AppendData(buffer, 0, read);
                }
                return Convert.ToHexString(hash.GetHashAndReset()).ToLowerInvariant();
            }, ct);
            Interlocked.Increment(ref _hashed);
            Interlocked.Add(ref _bytesHashed, stamp.Size);
            return new Entry(stamp, sha);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return new Entry(stamp, null);
        }
        finally { Interlocked.Add(ref _hashTicks, System.Diagnostics.Stopwatch.GetTimestamp() - start); }
    }

    /// <summary>Deposits a digest another collector computed anyway, taken from a stamp read BEFORE it hashed.</summary>
    public void Record(string path, string sha256, long size, long mtimeTicks) =>
        _byPath[path] = new Lazy<Task<Entry>>(Task.FromResult(new Entry(new Stamp(size, mtimeTicks), sha256)));

    /// <summary>Stat before hashing, for <see cref="Record"/>: (size, mtime ticks), or null.</summary>
    public static (long Size, long MtimeTicks)? StatBeforeHash(string path) => StampOf(path) is { } s ? (s.Size, s.MtimeTicks) : null;

    /// <summary>What <see cref="PlanAsync"/> decided for one sweep.</summary>
    internal sealed record Plan(IReadOnlyDictionary<string, string> LeaderOf, IReadOnlyDictionary<string, string> ShaOf, int Distinct, int Hashed);

    /// <summary>
    /// Hashes only the candidates that share a size with another candidate (a unique size cannot be a copy, so those files cost
    /// no extra read), then names, in candidate order, the first file of each content as its leader, preferring a file
    /// <paramref name="preferLeader"/> accepts (a user's own copy) so the headline hit is rated there. Returns copy path -> leader path.
    /// </summary>
    public async Task<Plan> PlanAsync(IReadOnlyList<string> candidates, Func<string, long, bool> eligible, int workers, CancellationToken ct,
        Func<string, bool>? preferLeader = null)
    {
        var sizes = new (string Path, long Size)?[candidates.Count];
        Parallel.For(0, candidates.Count, new ParallelOptions { MaxDegreeOfParallelism = Math.Max(1, workers), CancellationToken = ct }, i =>
        {
            if (StampOf(candidates[i]) is { } s && eligible(candidates[i], s.Size)) sizes[i] = (candidates[i], s.Size);
        });

        var sizeCount = new Dictionary<long, int>();
        foreach (var s in sizes)
            if (s is { } v) sizeCount[v.Size] = sizeCount.GetValueOrDefault(v.Size) + 1;
        var toHash = sizes.Where(s => s is { } v && sizeCount[v.Size] > 1).Select(s => s!.Value.Path).ToList();
        var unique = sizes.Count(s => s is { } v && sizeCount[v.Size] == 1);
        Interlocked.Add(ref _uniqueSizeSkipped, unique);

        var shaByPath = new ConcurrentDictionary<string, string>(StringComparer.Ordinal);
        await Parallel.ForEachAsync(toHash, new ParallelOptions { MaxDegreeOfParallelism = Math.Max(1, workers), CancellationToken = ct },
            async (path, token) => { if (await Sha256Async(path, token) is { } sha) shaByPath[path] = sha; });

        var leaders = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var path in toHash)   // candidate order, so the leader never depends on thread timing
            if (shaByPath.TryGetValue(path, out var sha)
                && (leaders.TryAdd(sha, path) || (preferLeader is not null && !preferLeader(leaders[sha]) && preferLeader(path))))
                leaders[sha] = path;
        var leaderOf = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var path in toHash)
            if (shaByPath.TryGetValue(path, out var sha) && leaders[sha] != path)
                leaderOf[path] = leaders[sha];
        return new Plan(leaderOf, shaByPath, leaders.Count, toHash.Count);
    }

    public void NoteOcrAvoided() => Interlocked.Increment(ref _ocrAvoided);

    /// <summary>A copy's body was not opened for extraction: its size counts as bytes not re-read.</summary>
    public void NoteCopySkipped(long size) => Interlocked.Add(ref _bytesNotReread, size);

    /// <summary>Counters for the one footprint line: files hashed, bytes not re-read, OCR runs avoided, unique sizes skipped, hash seconds, reads that exceeded the deadline.</summary>
    public (long Hashed, long BytesNotReread, long OcrAvoided, long UniqueSizeSkipped, double HashSeconds, long BytesHashed, int TimedOut) Counters() =>
        (Interlocked.Read(ref _hashed), Interlocked.Read(ref _bytesNotReread), Interlocked.Read(ref _ocrAvoided),
         Interlocked.Read(ref _uniqueSizeSkipped), (double)Interlocked.Read(ref _hashTicks) / System.Diagnostics.Stopwatch.Frequency, Interlocked.Read(ref _bytesHashed),
         _timedOut.Count);
}
