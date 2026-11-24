using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using ForenSight.Core;
using ForenSight.Modules.Analyzers;

namespace ForenSight.Modules.Common;

/// <summary>
/// Hash Collected Files (docs/manual/13-architecture.md §13.7a): after system activity is excluded, reads each regular file the final results name and each artifact
/// store a module parsed, once, and stamps MD5 and SHA-256. The only code that opens target files for this pass. Never follows a link, never opens a pipe,
/// socket or device, never reads a cloud-only placeholder, never leaves the selected volume, never reads this scan's own output or tool medium.
/// </summary>
public static class NamedFileHasher
{
    private const long MaxBytes = 500L * 1024 * 1024;
    private const int Chunk = 81920;
    private const int StallsToSkipDevice = 2;
    private const string Module = "scan";

    // ponytail: fixed 15 s without a chunk; a setting only if a slow but healthy medium ever needs longer.
    internal static TimeSpan StallAfter { get; set; } = TimeSpan.FromSeconds(15);

    private enum Skip { Gone, Folder, Special, Link, Own, OtherVolume, Network, OverCap, Denied, Changed, Stalled, Cloud, Stopped }

    // Skips that are stamped on the artifact (the operator can see them on the row); the rest are counted in the Scan Activity Log only.
    private static readonly IReadOnlyDictionary<Skip, string> Stamped = new Dictionary<Skip, string>
    {
        [Skip.OverCap] = "Not hashed — over the 500 MB limit",
        [Skip.Denied] = "Not hashed — access denied or file locked",
        [Skip.Changed] = "Not hashed — changed while being read",
        [Skip.Stalled] = "Not hashed — read stalled (timed out)",
        [Skip.Cloud] = "Not hashed — cloud-only placeholder",
        [Skip.Network] = "Not hashed — on a network share",
        [Skip.Stopped] = "Not hashed — the pass stopped before this file",
    };

    private static readonly IReadOnlyDictionary<Skip, string> Names = new Dictionary<Skip, string>
    {
        [Skip.Gone] = "no longer present", [Skip.Folder] = "folder", [Skip.Special] = "pipe, socket or device", [Skip.Link] = "symbolic link or reparse point (not followed)",
        [Skip.Own] = "this scan's own output, tool medium or snapshot", [Skip.OtherVolume] = "not on the selected volume", [Skip.Network] = "network share",
        [Skip.OverCap] = "over the 500 MB limit", [Skip.Denied] = "access denied or locked", [Skip.Changed] = "changed while being read", [Skip.Stalled] = "read stalled (timed out)",
        [Skip.Cloud] = "cloud-only placeholder", [Skip.Stopped] = "pass stopped early",
    };

    private sealed class Probe
    {
        public string Path = "";
        public Skip? Fail;
        public long Dev;
        public ulong Ino;
        public long Size;
    }

    private sealed class Digest
    {
        public Skip? Fail;
        public string Md5 = "", Sha256 = "";
        public long Size;
        public DateTime Utc;
        public string ReadPath = "";
    }

    /// <summary>Runs the pass over the final artifacts. Stamped artifacts are copies; the input list is never mutated.</summary>
    public static NamedFileHashResult Run(IReadOnlyList<Fact> facts, Func<Fact, ObjectDigest?> existingDigest, CollectionContext ctx,
        IReadOnlyDictionary<string, Lazy<object>>? scanMemo, CancellationToken ct)
    {
        var clock = Stopwatch.StartNew();
        var os = ctx.HostOs;
        var cmp = os == HostOs.Windows ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
        var workers = Math.Max(1, ctx.Workers);
        using var atime = ReadOnlyOpen.BeginFallbackScope(ctx.Footprint, Module);

        // ---- 1. what the final list names ----
        var objectOf = new string?[facts.Count];
        var seeded = new Dictionary<string, (ObjectDigest Digest, string From)>(cmp);
        var storesByModule = new Dictionary<string, HashSet<string>>(StringComparer.Ordinal);
        var alreadyDigested = 0;
        for (var i = 0; i < facts.Count; i++)
        {
            var f = facts[i];
            var existing = existingDigest(f);
            foreach (var n in FactFilePaths.Resolve(f, os, ctx.TargetPath))
            {
                if (n.IsStore)
                {
                    if (!storesByModule.TryGetValue(f.ModuleId, out var set))
                        storesByModule[f.ModuleId] = set = new HashSet<string>(cmp);
                    set.Add(n.Path);
                }
                else if (existing is null && objectOf[i] is null)
                    objectOf[i] = n.Path;
            }
            if (existing is null)
                continue;
            alreadyDigested++;
            if (existing is { Md5: not null, Sha256: not null, Path: { } ep } && FactFilePaths.Accept(ep, os) is { } accepted)
                seeded.TryAdd(accepted, (existing.Value, $"{f.ModuleId} / {f.SubArtifact}"));
        }

        var toRead = new List<string>();
        var index = new Dictionary<string, int>(cmp);
        void Want(string p) { if (index.TryAdd(p, toRead.Count)) toRead.Add(p); }
        foreach (var p in objectOf)
            if (p is not null && !seeded.ContainsKey(p))
                Want(p);
        foreach (var set in storesByModule.Values)
            foreach (var p in set)
                Want(p);

        // ---- 2. probe: exclusions, lstat, type, size ----
        var ownPaths = OwnRunPaths.For(ctx);
        var boundary = MountBoundary.For(ctx.TargetPath, os);
        var mediaRoot = SafeFull(() => ToolMedium.Root());
        var sidecarRoot = SafeFull(() => ctx.SidecarBaseDirectory);
        var probes = new Probe[toRead.Count];
        var probeState = RunWatched(toRead.Count, workers, (i, tick) =>
        {
            tick();
            var pr = Classify(toRead[i], os, ownPaths, boundary, mediaRoot, sidecarRoot, cmp);
            return () => probes[i] = pr;
        }, i => probes[i] = new Probe { Path = toRead[i], Fail = Skip.Stalled }, ct, out var probeStopped, out var probeAbandoned);
        ct.ThrowIfCancellationRequested();
        for (var i = 0; i < probes.Length; i++)
            probes[i] ??= new Probe { Path = toRead[i], Fail = probeState[i] == 2 ? Skip.Stalled : Skip.Stopped };

        // ---- 3. one read per file: aliases (same device and inode, e.g. a firmlinked path) share it ----
        var groups = new Dictionary<string, List<int>>(StringComparer.Ordinal);
        var reps = new List<int>();
        for (var i = 0; i < probes.Length; i++)
        {
            if (probes[i].Fail is not null)
                continue;
            var key = os == HostOs.Windows || probes[i].Ino == 0 ? "p:" + (os == HostOs.Windows ? probes[i].Path.ToUpperInvariant() : probes[i].Path) : $"i:{probes[i].Dev}:{probes[i].Ino}";
            if (!groups.TryGetValue(key, out var members))
            {
                groups[key] = members = new List<int>();
                reps.Add(i);
            }
            members.Add(i);
        }
        // HDD-friendly order: by device and inode on Unix, by path on Windows.
        var order = os == HostOs.Windows
            ? reps.OrderBy(r => probes[r].Path, StringComparer.OrdinalIgnoreCase).ToList()
            : reps.OrderBy(r => probes[r].Dev).ThenBy(r => probes[r].Ino).ToList();
        var digests = new Digest[order.Count];
        var stallsByDevice = new ConcurrentDictionary<long, int>();
        var skippedDevices = new ConcurrentDictionary<long, bool>();
        long bytesRead = 0;
        var readState = RunWatched(order.Count, workers, (k, tick) =>
        {
            var pr = probes[order[k]];
            if (skippedDevices.ContainsKey(pr.Dev))
                return () => digests[k] = new Digest { Fail = Skip.Stalled };
            var d = ReadOne(pr, os, tick, ct);
            if (d.Fail is null)
                Interlocked.Add(ref bytesRead, d.Size);
            ctx.Progress.ReportItems(1);
            return () => digests[k] = d;
        }, k =>
        {
            digests[k] = new Digest { Fail = Skip.Stalled };
            if (stallsByDevice.AddOrUpdate(probes[order[k]].Dev, 1, (_, n) => n + 1) >= StallsToSkipDevice)
                skippedDevices[probes[order[k]].Dev] = true;
        }, ct, out var readStopped, out var readAbandoned);
        for (var k = 0; k < digests.Length; k++)
            digests[k] ??= new Digest { Fail = Skip.Stopped };
        ct.ThrowIfCancellationRequested();

        // path index -> digest (aliases resolve through their group's representative)
        var repPosition = order.Select((r, k) => (r, k)).ToDictionary(t => t.r, t => t.k);
        var groupDigest = new Digest?[probes.Length];
        foreach (var members in groups.Values)
            foreach (var m in members)
                groupDigest[m] = digests[repPosition[members[0]]];

        // ---- 4. stamp artifacts, collect findings input ----
        var result = new Fact[facts.Count];
        var perType = new SortedDictionary<string, int>(StringComparer.Ordinal);
        var skipPaths = new Dictionary<Skip, HashSet<string>>();
        void CountSkip(Skip s, string p)
        {
            if (!skipPaths.TryGetValue(s, out var set))
                skipPaths[s] = set = new HashSet<string>(cmp);
            set.Add(p);
        }
        for (var i = 0; i < probes.Length; i++)
        {
            var fail = probes[i].Fail ?? groupDigest[i]?.Fail;
            if (fail is { } s)
                CountSkip(s, probes[i].Path);
        }
        var named = new Dictionary<int, (Fact First, int Count)>();
        int stamped = 0, reused = 0;
        for (var i = 0; i < facts.Count; i++)
        {
            result[i] = facts[i];
            if (objectOf[i] is not { } path)
                continue;
            var fields = new Dictionary<string, string?>(facts[i].Fields);
            if (seeded.TryGetValue(path, out var hit))
            {
                fields["file_md5"] = hit.Digest.Md5;
                fields["file_sha256"] = hit.Digest.Sha256;
                fields["file_hashed_path"] = hit.Digest.Path ?? path;
                fields["file_hash_status"] = $"Hashed earlier in this scan ({hit.From})";
                reused++;
            }
            else
            {
                var pi = index[path];
                var d = groupDigest[pi];
                var fail = probes[pi].Fail ?? d?.Fail;
                if (fail is { } s)
                {
                    if (!Stamped.TryGetValue(s, out var text))
                        continue;
                    fields["file_hashed_path"] = path;
                    fields["file_hash_status"] = text;
                }
                else
                {
                    fields["file_md5"] = d!.Md5;
                    fields["file_sha256"] = d.Sha256;
                    fields["file_hashed_path"] = d.ReadPath;
                    fields["file_hashed_size_bytes"] = d.Size.ToString(CultureInfo.InvariantCulture);
                    fields["file_hashed_utc"] = d.Utc.ToString("O", CultureInfo.InvariantCulture);
                    fields["file_hash_status"] = facts[i].Fields.GetValueOrDefault("event_flags_decoded") is { } flags && flags.Contains("Removed", StringComparison.Ordinal)
                        ? "Hashed — may be a later file of the same name"
                        : "Hashed";
                    named[pi] = named.TryGetValue(pi, out var n) ? (n.First, n.Count + 1) : (facts[i], 1);
                }
            }
            result[i] = facts[i] with { Fields = fields };
            stamped++;
            var type = $"{facts[i].ModuleId} / {facts[i].SubArtifact}";
            perType[type] = perType.GetValueOrDefault(type) + 1;
        }

        // ---- 5. artifact stores, once per module ----
        var stores = new List<StoreHash>();
        foreach (var (module, set) in storesByModule.OrderBy(kv => kv.Key, StringComparer.Ordinal))
            foreach (var p in set.OrderBy(x => x, StringComparer.Ordinal))
                if (groupDigest[index[p]] is { Fail: null } d)
                    stores.Add(new StoreHash(module, p, d.Size, d.Md5, d.Sha256));

        // ---- 6. late matching against a set the analysers already loaded ----
        var findings = new List<Fact>();
        var matchLine = "Matching: no known-bad hashset was loaded for this scan, so the new digests were not matched. A digest that is not matched is not a non-match.";
        if (scanMemo is not null && scanMemo.TryGetValue(nameof(HashMatcher), out var lazy) && lazy.IsValueCreated && lazy.Value is HashMatcher { HasAnySets: true } matcher)
        {
            var files = named.Select(kv => (Path: groupDigest[kv.Key]!.ReadPath, groupDigest[kv.Key]!.Md5, groupDigest[kv.Key]!.Sha256, kv.Value.First, NamedBy: kv.Value.Count))
                .GroupBy(t => t.Path, cmp).Select(g => g.First()).OrderBy(t => t.Path, StringComparer.Ordinal);
            findings = KeywordHashAnalyzerModule.MatchLateDigests(matcher, files);
            matchLine = $"Matching: {named.Count:N0} newly read file{(named.Count == 1 ? "" : "s")} checked against the hashsets already loaded for this scan; {findings.Count:N0} known-bad match{(findings.Count == 1 ? "" : "es")} added as findings. " +
                "Findings from this pass are not correlated with other artifacts, and YARA candidacy was not widened by it.";
        }

        // ---- 7. Scan Activity Log ----
        var seconds = Math.Max(clock.Elapsed.TotalSeconds, 0.001);
        var readFiles = digests.Count(d => d.Fail is null);
        ctx.Footprint.Record(FootprintKind.Other, Module,
            $"Hash Collected Files: {readFiles:N0} file{(readFiles == 1 ? "" : "s")} read in full ({bytesRead:N0} bytes, {bytesRead / 1048576.0 / seconds:N1} MB/s) in {seconds:F1} s with {workers} worker{(workers == 1 ? "" : "s")}. " +
            $"{stamped:N0} artifact{(stamped == 1 ? "" : "s")} stamped with File MD5 and File SHA-256 or a File Hash Status; {stores.Select(s => (s.ModuleId, s.Path)).Distinct().Count():N0} artifact store file{(stores.Count == 1 ? "" : "s")} hashed once each and listed in hashes/; " +
            $"{reused:N0} artifact{(reused == 1 ? "" : "s")} reused a digest taken earlier in this scan; {alreadyDigested:N0} already carried their own digest and were not read again. " +
            "Directories were never hashed. Each file was opened without following a link, its type was checked on the open handle, and a pipe, socket or device was never read.");
        ctx.Footprint.Record(FootprintKind.Other, Module,
            "Hash Collected Files, files not read: " + string.Join("; ", Enum.GetValues<Skip>().Select(s => $"{Names[s]} = {skipPaths.GetValueOrDefault(s)?.Count ?? 0:N0}")) + ". " +
            "Counts are distinct paths. A file with no digest has not been checked and is not recorded as a non-match.");
        if (perType.Count > 0)
            ctx.Footprint.Record(FootprintKind.Other, Module, "Hash Collected Files, artifacts stamped by type: " + string.Join("; ", perType.Select(kv => $"{kv.Key} = {kv.Value:N0}")) + ".");
        ctx.Footprint.Record(FootprintKind.Other, Module,
            OperatingSystem.IsLinux()
                ? $"Hash Collected Files, access time: reads opened with O_NOATIME so the access time is not updated; {atime.Count:N0} file{(atime.Count == 1 ? "" : "s")} fell back to a normal open because the process neither owns the file nor holds CAP_FOWNER, and may have had the access time updated. Modification and change times are not changed by a read."
                : "Hash Collected Files, access time: this operating system has no read that leaves the access time alone, so a file read by this pass may show a later access time. Modification and change times are not changed by a read. The pass records each file's modification and change time before and after the read.");
        ctx.Footprint.Record(FootprintKind.Other, Module, matchLine);
        if (readAbandoned + probeAbandoned > 0 || readStopped || probeStopped)
            ctx.Footprint.Record(FootprintKind.Other, Module,
                $"Hash Collected Files, stalled reads: {readAbandoned + probeAbandoned:N0} worker thread{(readAbandoned + probeAbandoned == 1 ? "" : "s")} were left blocked inside a read that did not return and were abandoned; they remain until this process exits. " +
                (readStopped || probeStopped ? "More threads were abandoned than there are workers, so the pass stopped and the remaining files were not hashed. " : "") +
                (skippedDevices.IsEmpty ? "" : $"{skippedDevices.Count:N0} device{(skippedDevices.Count == 1 ? " was" : "s were")} skipped after {StallsToSkipDevice} stalled reads."));
        return new NamedFileHashResult(result, findings, stores);
    }

    private static string? SafeFull(Func<string> get)
    {
        try { return get() is { Length: > 0 } p ? Path.GetFullPath(p) : null; }
        catch (Exception ex) when (ex is ArgumentException or IOException or UnauthorizedAccessException or NotSupportedException) { return null; }
    }

    private static bool Under(string path, string? root, StringComparer cmp) =>
        root is not null && (cmp.Equals(path, root) || path.StartsWith(root.TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar, cmp == StringComparer.Ordinal ? StringComparison.Ordinal : StringComparison.OrdinalIgnoreCase));

    private static readonly string[] Reserved = { "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9" };

    private static Probe Classify(string path, HostOs os, OwnRunPaths own, MountBoundary boundary, string? mediaRoot, string? sidecarRoot, StringComparer cmp)
    {
        var pr = new Probe { Path = path };
        string full;
        try { full = Path.GetFullPath(path); }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException) { pr.Fail = Skip.Gone; return pr; }
        if (own.IsOwn(full, count: false) || SystemPathExclusions.IsOwnReportOutput(full) || full.Contains(".forensight-snapshot-mount-", StringComparison.Ordinal)
            || Under(full, mediaRoot, cmp) || Under(full, sidecarRoot, cmp))
        { pr.Fail = Skip.Own; return pr; }
        if (PathLocality.IsRemote(full)) { pr.Fail = Skip.Network; return pr; }
        if (!boundary.ContainsPath(full)) { pr.Fail = Skip.OtherVolume; return pr; }
        if (os == HostOs.Windows && Reserved.Contains(Path.GetFileNameWithoutExtension(full), StringComparer.OrdinalIgnoreCase)) { pr.Fail = Skip.Special; return pr; }

        if (os != HostOs.Windows && HostFileStat.Lstat(full) is { } id)
        {
            pr.Dev = id.Device;
            pr.Ino = id.Inode;
            pr.Size = id.Size;
            if (id.IsSymlink) pr.Fail = Skip.Link;
            else if ((id.Mode & 0xF000) == 0x4000) pr.Fail = Skip.Folder;
            else if (!id.IsRegular) pr.Fail = Skip.Special;
            else if (OperatingSystem.IsMacOS() && HostFileStat.IsDataless(full)) pr.Fail = Skip.Cloud;
            else if (id.Size > MaxBytes) pr.Fail = Skip.OverCap;
            return pr;
        }
        try
        {
            var attrs = File.GetAttributes(full);
            // 0x40000 RecallOnOpen and 0x400000 RecallOnDataAccess: reading would download the file.
            if ((attrs & FileAttributes.Offline) != 0 || ((int)attrs & 0x40000) != 0 || ((int)attrs & 0x400000) != 0) pr.Fail = Skip.Cloud;
            else if ((attrs & FileAttributes.ReparsePoint) != 0) pr.Fail = Skip.Link;
            else if ((attrs & FileAttributes.Directory) != 0) pr.Fail = Skip.Folder;
            else if ((attrs & FileAttributes.Device) != 0) pr.Fail = Skip.Special;
            else
            {
                pr.Size = new FileInfo(full).Length;
                if (pr.Size > MaxBytes) pr.Fail = Skip.OverCap;
            }
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException) { pr.Fail = Skip.Gone; }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException) { pr.Fail = Skip.Denied; }
        return pr;
    }

    private static (long Size, long Mtime, long Ctime)? Now(string path)
    {
        if (!OperatingSystem.IsWindows() && HostFileStat.Lstat(path) is { } id)
            return (id.Size, id.MtimeNs, id.CtimeNs);
        try { var fi = new FileInfo(path); return fi.Exists ? (fi.Length, fi.LastWriteTimeUtc.Ticks, 0) : null; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return null; }
    }

    private static Digest ReadOne(Probe pr, HostOs os, Action tick, CancellationToken ct)
    {
        var d = new Digest { ReadPath = pr.Path };
        try
        {
            if (Now(pr.Path) is not { } before) { d.Fail = Skip.Gone; return d; }
            using var fs = UnlockedFileReader.OpenRegular(pr.Path);
            using var md5 = IncrementalHash.CreateHash(HashAlgorithmName.MD5);
            using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            var buffer = new byte[Chunk];
            long total = 0;
            int n;
            while ((n = fs.Read(buffer, 0, buffer.Length)) > 0)
            {
                ct.ThrowIfCancellationRequested();
                md5.AppendData(buffer, 0, n);
                sha.AppendData(buffer, 0, n);
                total += n;
                tick();
                if (total > MaxBytes) { d.Fail = Skip.OverCap; return d; }
            }
            d.Utc = DateTime.UtcNow;
            if (Now(pr.Path) is not { } after || after != before || total != before.Size) { d.Fail = Skip.Changed; return d; }
            d.Md5 = Convert.ToHexString(md5.GetHashAndReset()).ToLowerInvariant();
            d.Sha256 = Convert.ToHexString(sha.GetHashAndReset()).ToLowerInvariant();
            d.Size = total;
        }
        catch (OperationCanceledException) { throw; }
        catch (FileNotFoundException) { d.Fail = Skip.Gone; }
        catch (DirectoryNotFoundException) { d.Fail = Skip.Gone; }
        catch (IOException ex) when (ex.Message.Contains("not a regular file", StringComparison.Ordinal)) { d.Fail = Skip.Special; }
        catch (IOException ex) when (ex.Message.Contains("symbolic link", StringComparison.Ordinal) || ex.Message.Contains("reparse point", StringComparison.Ordinal)) { d.Fail = Skip.Link; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { d.Fail = Skip.Denied; }
        return d;
    }

    /// <summary>
    /// Runs <paramref name="work"/> over <paramref name="count"/> items on <paramref name="workers"/> long-lived threads. An item with no tick for <see cref="StallAfter"/>
    /// is finalised by <paramref name="onStall"/>, its thread abandoned and replaced; more abandoned threads than workers stops the pass.
    /// <paramref name="work"/> returns the commit that stores its result; the commit runs only if the monitor has not already finalised the item.
    /// Returns the per-item state (2 = finished or finalised).
    /// </summary>
    private static int[] RunWatched(int count, int workers, Func<int, Action, Action> work, Action<int> onStall, CancellationToken ct, out bool stopped, out int abandoned)
    {
        var state = new int[count];
        var slots = new List<Slot>();
        int next = -1, done = 0;
        var halt = false;
        stopped = false;
        var abandonedLocal = 0;

        void Start()
        {
            var slot = new Slot();
            lock (slots) slots.Add(slot);
            new Thread(() => Loop(slot)) { IsBackground = true }.Start();
        }

        void Loop(Slot slot)
        {
            while (!slot.Abandoned && !Volatile.Read(ref halt) && !ct.IsCancellationRequested)
            {
                var i = Interlocked.Increment(ref next);
                if (i >= count)
                    return;
                if (Interlocked.CompareExchange(ref state[i], 1, 0) != 0)
                    continue;
                Volatile.Write(ref slot.Tick, Stopwatch.GetTimestamp());
                Volatile.Write(ref slot.Current, i);
                Action? commit = null;
                try { commit = work(i, () => Volatile.Write(ref slot.Tick, Stopwatch.GetTimestamp())); }
                catch (OperationCanceledException) { }
                catch (Exception) { commit = () => { }; }
                Volatile.Write(ref slot.Current, -1);
                if (commit is not null && Interlocked.CompareExchange(ref state[i], 2, 1) == 1)
                {
                    commit();
                    Interlocked.Increment(ref done);
                }
            }
        }

        for (var w = 0; w < Math.Min(workers, Math.Max(count, 1)); w++)
            Start();
        while (Volatile.Read(ref done) < count && !ct.IsCancellationRequested)
        {
            Thread.Sleep(50);
            Slot[] snapshot;
            lock (slots) snapshot = slots.ToArray();
            foreach (var slot in snapshot)
            {
                var cur = Volatile.Read(ref slot.Current);
                if (slot.Abandoned || cur < 0 || Stopwatch.GetElapsedTime(Volatile.Read(ref slot.Tick)) < StallAfter)
                    continue;
                if (Interlocked.CompareExchange(ref state[cur], 2, 1) != 1)
                    continue;
                slot.Abandoned = true;
                onStall(cur);
                Interlocked.Increment(ref done);
                if (++abandonedLocal > workers)
                {
                    stopped = true;
                    Volatile.Write(ref halt, true);
                    break;
                }
                Start();
            }
            if (stopped)
                break;
        }
        Volatile.Write(ref halt, true);
        abandoned = abandonedLocal;
        return state;
    }

    private sealed class Slot
    {
        public long Tick;
        public int Current = -1;
        public volatile bool Abandoned;
    }
}
