using System.Security.Cryptography;
using ForenSight.Core;
using ForenSight.Modules.MacOS;
using Xunit;
using B = ForenSight.Tests.Functional.SpotlightStoreParserTests;

namespace ForenSight.Tests.ForensicIntegrity;

/// <summary>Spotlight store: parsing a synthetic per-user store leaves the volume byte-identical with unchanged timestamps and spawns no child process.</summary>
public sealed class SpotlightStoreIntegrityTests
{
    private static readonly string[] StoreFiles =
    {
        "dbStr-1.map.offsets", "dbStr-1.map.data", "dbStr-2.map.offsets", "dbStr-2.map.data", "store.db", ".store.db",
    };

    /// <summary>Writes a tiny well-formed per-user CoreSpotlight store under a synthetic home and ages its timestamps so a read-induced atime bump would show.</summary>
    private static string BuildHome(string root)
    {
        var home = Path.Combine(root, "home");
        var store = Path.Combine(home, "Library", "Metadata", "CoreSpotlight", "domain", "index.spotlightV3");
        Directory.CreateDirectory(store);

        var attrs = B.BuildAttrTable((1, "_kMDItemFileName", 0x0B, 0x4C), (2, "_kMDItemOwnerUserID", 0x07, 0x4C), (3, "kMDItemContentType", 0x0F, 0x48));
        var cats = B.BuildCatTable((1, "public.plain-text"));
        byte[] R(ulong id, ulong parent, string n, ulong uid) => B.BuildRecord(id, 0, 0, parent, 0,
            (1, B.EncodeStringValue(n + "\0")), (2, B.EncodeVarintSmall(uid)), (3, new byte[] { 1 }));
        var payload = R(20, 2, "Users", 0).Concat(R(21, 20, "gt", 501)).Concat(R(22, 21, "plan.txt", 501)).ToArray();
        var db = B.BuildStore(0x30, B.BuildDataBlock(payload));

        File.WriteAllBytes(Path.Combine(store, "dbStr-1.map.offsets"), attrs.Offsets);
        File.WriteAllBytes(Path.Combine(store, "dbStr-1.map.data"), attrs.Data);
        File.WriteAllBytes(Path.Combine(store, "dbStr-2.map.offsets"), cats.Offsets);
        File.WriteAllBytes(Path.Combine(store, "dbStr-2.map.data"), cats.Data);
        File.WriteAllBytes(Path.Combine(store, "store.db"), db);
        File.WriteAllBytes(Path.Combine(store, ".store.db"), db);

        // mtime three days old, atime one hour old: under relatime a plain read must leave atime alone, so any bump is the tool's doing.
        foreach (var f in StoreFiles)
        {
            File.SetLastWriteTimeUtc(Path.Combine(store, f), DateTime.UtcNow.AddDays(-3));
            File.SetLastAccessTimeUtc(Path.Combine(store, f), DateTime.UtcNow.AddHours(-1));
        }
        return home;
    }

    private sealed record Entry(string Kind, long Size, long Atime, long Mtime, long Ctime, string Hash);

    /// <summary>Every file and directory under the tree: stat times via the OS stat binary (test infrastructure only) plus a content hash.</summary>
    private static SortedDictionary<string, Entry> Snapshot(string root)
    {
        var map = new SortedDictionary<string, Entry>(StringComparer.Ordinal);
        foreach (var path in new[] { root }.Concat(Directory.EnumerateFileSystemEntries(root, "*", SearchOption.AllDirectories)))
        {
            var isDir = Directory.Exists(path);
            var s = FileStat.Capture(path);
            var hash = isDir ? "" : Convert.ToHexString(SHA256.HashData(TestFile.ReadAllBytesShared(path)));
            map[Path.GetRelativePath(root, path)] = new Entry(isDir ? "dir" : "file", isDir ? 0 : s.SizeBytes, s.AtimeEpoch, s.MtimeEpoch, s.CtimeEpoch, hash);
        }
        return map;
    }

    private static async Task<(IReadOnlyList<Fact> Facts, FootprintLog Log, string OutDir)> Run(string root, string home)
    {
        var outDir = Path.Combine(root, "out");
        Directory.CreateDirectory(outDir);
        var ctx = new CollectionContext
        {
            TargetPath = "/", OutputDirectory = outDir, Progress = new ProgressBroadcaster(), Footprint = new FootprintLog(),
            HostOs = HostOs.MacOS, LabMode = true, HomeDirectoryOverride = home,
        };
        return (await MacSpotlightCollector.Collect("integrity.spotlight", ctx), ctx.Footprint, outDir);
    }

    // The volume-store candidates are fixed OS paths, so an elevated run would walk the real host's index; this suite never does that.
    private static bool CanRun => OperatingSystem.IsMacOS() && !Environment.IsPrivilegedProcess;

    [Fact]
    public async Task Parsing_the_store_changes_nothing_on_the_volume_and_reaches_the_data()
    {
        if (!CanRun) return;
        using var tmp = new TempDirectory();
        var home = BuildHome(tmp.Path);
        var before = Snapshot(home);

        var (facts, _, outDir) = await Run(tmp.Path, home);

        Assert.Equal(before.Keys, Snapshot(home).Keys); // no file or directory created or deleted
        var after = Snapshot(home);
        foreach (var (rel, b) in before)
        {
            Assert.Equal(b.Hash, after[rel].Hash);
            Assert.Equal(b.Size, after[rel].Size);
            Assert.Equal(b.Mtime, after[rel].Mtime);
        }
        Assert.Empty(Directory.EnumerateFileSystemEntries(outDir)); // the collector never writes to its output directory
        var f = Assert.Single(facts, x => x.Fields.GetValueOrDefault("file_name") == "plan.txt");
        // Premise changed (finding 4): a per-user CoreSpotlight record is not volume-rooted, so no path, liveness or absence claim is made for it.
        Assert.DoesNotContain("reconstructed_path", f.Fields.Keys);
        Assert.DoesNotContain("liveness", f.Fields.Keys);
    }

    [Fact]
    public async Task Parsing_the_store_does_not_change_atime_mtime_or_ctime_of_the_store_files()
    {
        if (!CanRun) return;
        using var tmp = new TempDirectory();
        var home = BuildHome(tmp.Path);
        var store = Path.Combine(home, "Library", "Metadata", "CoreSpotlight", "domain", "index.spotlightV3");
        var before = StoreFiles.ToDictionary(n => n, n => FileStat.Capture(Path.Combine(store, n)));

        await Run(tmp.Path, home);

        foreach (var n in StoreFiles)
        {
            var a = FileStat.Capture(Path.Combine(store, n));
            Assert.True(before[n] == a, $"{n}: stat changed. before {before[n]} after {a}");
        }
    }

    [Fact]
    public async Task Parsing_the_store_spawns_no_child_process()
    {
        if (!CanRun) return;
        using var tmp = new TempDirectory();
        var (_, log, _) = await Run(tmp.Path, BuildHome(tmp.Path));
        Assert.DoesNotContain(log.Snapshot(), e => e.Kind == FootprintKind.CliChild);
        Assert.DoesNotContain(log.Snapshot(), e => e.Kind == FootprintKind.Network);
    }

    [Fact]
    public void The_spotlight_sources_contain_no_process_spawn_or_network_api()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "ForenSight.sln"))) dir = dir.Parent;
        Assert.NotNull(dir);
        var forbidden = new[] { "Process.Start", "ProcessStartInfo", "ProcessRunner", "new Process(", "/bin/sh", "/bin/zsh", "cmd.exe", "HttpClient", "Socket(" };
        foreach (var file in new[] { "SpotlightStoreParser.cs", "MacSpotlightCollector.cs" })
        {
            var text = File.ReadAllText(Path.Combine(dir!.FullName, "src", "ForenSight.Modules", "macos", file));
            foreach (var token in forbidden)
                Assert.False(text.Contains(token, StringComparison.Ordinal), $"{file} contains '{token}'");
        }
    }

    [Fact]
    public async Task A_hostile_store_is_read_without_writing_anything_and_still_discloses()
    {
        if (!CanRun) return;
        using var tmp = new TempDirectory();
        var home = BuildHome(tmp.Path);
        var store = Path.Combine(home, "Library", "Metadata", "CoreSpotlight", "domain", "index.spotlightV3");
        var bad = File.ReadAllBytes(Path.Combine(store, "store.db"));
        for (int i = 0x30; i < bad.Length; i++) bad[i] ^= 0xFF; // every block turns to noise
        File.WriteAllBytes(Path.Combine(store, "store.db"), bad);
        File.WriteAllBytes(Path.Combine(store, ".store.db"), new byte[7]);
        var before = Snapshot(home);

        var (_, log, _) = await Run(tmp.Path, home);

        Assert.Equal(before.Select(kv => (kv.Key, kv.Value.Hash)), Snapshot(home).Select(kv => (kv.Key, kv.Value.Hash)));
        Assert.Contains(log.Snapshot(), e => e.Detail.Contains("read the index file '") || e.Detail.Contains("aborted"));
    }
}
