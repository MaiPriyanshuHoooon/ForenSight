using System.Security.Cryptography;
using System.Text.Json;
using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using ForenSight.Modules.Common;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>Hash Collected Files: the path table and its tripwire, the resolver rules, and the pass end to end on synthetic files.</summary>
public sealed class NamedFileHashTests
{
    private static readonly HashSet<HostOs> AllOs = new() { HostOs.Windows, HostOs.MacOS, HostOs.Linux };

    private sealed class Emitter(params Fact[] facts) : ICollectorModule
    {
        public string Id => "test.emitter";
        public string DisplayName => "Emitter";
        public IReadOnlySet<HostOs> SupportedOs => AllOs;
        public Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken cancellationToken) =>
            Task.FromResult<IReadOnlyList<Fact>>(facts);
    }

    private static Fact F(string module, string sub, Dictionary<string, string?> fields) => new(module, sub, FactClassification.SystemContextMetric, fields);

    private static string Sha(byte[] b) => Convert.ToHexString(SHA256.HashData(b)).ToLowerInvariant();
    private static string Md5(byte[] b) => Convert.ToHexString(MD5.HashData(b)).ToLowerInvariant();

    private static async Task<(ScanRunResult Result, string Output)> RunAsync(TempDirectory scratch, bool hash, Fact[] facts, string? sidecar = null, params IAnalyzerModule[] analyzers)
    {
        var target = Directory.CreateDirectory(Path.Combine(scratch.Path, "target")).FullName;
        var output = Path.Combine(scratch.Path, "out");
        var result = await ScanRunner.RunAsync(new Emitter(facts), analyzers, target, output, labMode: false,
            new ProgressBroadcaster(), new FootprintLog(), CancellationToken.None, sidecarBaseDirectory: sidecar,
            licenseGate: UnenforcedLicenseGate.Instance, displayTimeZone: "UTC", saveCaseDatabase: false,
            hashCollectedFiles: hash, namedFileHasher: NamedFileHasher.Run);
        return (result, output);
    }

    private static string Target(TempDirectory scratch, string name, byte[] content)
    {
        var dir = Directory.CreateDirectory(Path.Combine(scratch.Path, "target")).FullName;
        var path = Path.Combine(dir, name);
        File.WriteAllBytes(path, content);
        return path;
    }

    private static Fact Download(string path) => F("test.emitter", "Downloads", new() { ["target_path"] = path });

    // ---- the path table ----

    [Fact]
    public void Every_sub_artifact_brief_is_resolved_or_listed_as_naming_no_live_file()
    {
        var dir = AppContext.BaseDirectory;
        while (dir is not null && !File.Exists(Path.Combine(dir, "ForenSight.sln")))
            dir = Path.GetDirectoryName(dir);
        using var doc = JsonDocument.Parse(File.ReadAllText(Path.Combine(dir!, "src", "report-template", "src", "modules", "sub-artifact-briefs.json")));
        var missing = doc.RootElement.EnumerateObject().Select(p => p.Name).Where(k => !FactFilePaths.IsDeclared(k)).OrderBy(k => k, StringComparer.Ordinal).ToList();
        Assert.Empty(missing);
        Assert.All(FactFilePaths.NoLiveFile.Values, reason => Assert.False(string.IsNullOrWhiteSpace(reason)));
    }

    [Theory]
    [InlineData("/Users/a/doc.txt", true)]
    [InlineData("/proc/1/mem", false)]
    [InlineData("/dev/null", false)]
    [InlineData("relative/path", false)]
    [InlineData("/a/b | /c/d", false)]
    [InlineData("(unknown)", false)]
    [InlineData("smb://host/share/f", false)]
    [InlineData("/a/b\n/c", false)]
    public void Accept_takes_one_local_path_and_nothing_else_on_unix(string raw, bool accepted) =>
        Assert.Equal(accepted, FactFilePaths.Accept(raw, HostOs.Linux) is not null);

    [Theory]
    [InlineData(@"C:\Users\a\x.txt", @"C:\Users\a\x.txt")]
    [InlineData(@"\??\C:\Windows\x.exe", @"C:\Windows\x.exe")]
    [InlineData(@"\\?\C:\Windows\x.exe", @"C:\Windows\x.exe")]
    [InlineData(@"\\server\share\x", null)]
    [InlineData(@"\\?\UNC\server\share\x", null)]
    [InlineData(@"\Device\HarddiskVolume3\x", null)]
    [InlineData(@"C:\%TEMP%\x", null)]
    public void Accept_strips_the_nt_prefixes_and_refuses_network_and_device_forms_on_windows(string raw, string? expected) =>
        Assert.Equal(expected, FactFilePaths.Accept(raw, HostOs.Windows));

    [Fact]
    public void Resolve_reads_the_object_a_uri_and_every_store_but_nothing_for_a_deleted_record_or_a_phone()
    {
        var xbel = F("linux.artifacts", "Recent Files (XBEL)", new() { ["href"] = "file:///home/a/menu%20x.png", ["source_file"] = "/home/a/.local/share/recently-used.xbel" });
        var named = FactFilePaths.Resolve(xbel, HostOs.Linux, "/").ToList();
        Assert.Contains(new FactFilePaths.Named("/home/a/menu x.png", false), named);
        Assert.Contains(new FactFilePaths.Named("/home/a/.local/share/recently-used.xbel", true), named);

        var fsevents = F("macos.artifacts.lab", "macOS FSEvents", new() { ["path"] = "Users/a/x.txt", ["volume"] = "/System/Volumes/Data", ["source_log_files"] = "/System/Volumes/Data/.fseventsd/1; /System/Volumes/Data/.fseventsd/2" });
        var fs = FactFilePaths.Resolve(fsevents, HostOs.MacOS, "/").ToList();
        Assert.Equal(3, fs.Count);
        Assert.Equal("/System/Volumes/Data/Users/a/x.txt", fs.Single(n => !n.IsStore).Path);
        Assert.Empty(FactFilePaths.Resolve(F("macos.artifacts.lab", "macOS FSEvents", new() { ["path"] = "../../etc/passwd", ["volume"] = "/System/Volumes/Data" }), HostOs.MacOS, "/").Where(n => !n.IsStore));

        Assert.Empty(FactFilePaths.Resolve(F("crossplatform.deletedfiles", "Trash (Deleted)", new() { ["content_pointer"] = "/home/a/.Trash/x" }), HostOs.Linux, "/"));
        Assert.Empty(FactFilePaths.Resolve(F("mobile.android", "Messages", new() { ["source_file"] = "/data/x.db" }), HostOs.Linux, "/"));
        Assert.Empty(FactFilePaths.Resolve(F("macos.artifacts.lab", "Spotlight Store", new() { ["liveness"] = "Gone", ["liveness_checked_at"] = "/Users/a/x" }), HostOs.MacOS, "/").Where(n => !n.IsStore));
    }

    // ---- the pass ----

    [Fact]
    public async Task Stamps_md5_and_sha256_of_a_named_file_lists_it_in_the_csv_and_leaves_unnamed_files_alone()
    {
        using var scratch = new TempDirectory();
        var bytes = "evidence bytes"u8.ToArray();
        var named = Target(scratch, "named.bin", bytes);
        var other = Target(scratch, "other.bin", "not named"u8.ToArray());
        var (result, output) = await RunAsync(scratch, true, new[] { Download(named) });

        var f = result.Facts.Single(x => x.SubArtifact == "Downloads").Fields;
        Assert.Equal(Sha(bytes), f["file_sha256"]);
        Assert.Equal(Md5(bytes), f["file_md5"]);
        Assert.Equal(Path.GetFullPath(named), Path.GetFullPath(f["file_hashed_path"]!));
        Assert.Equal(bytes.Length.ToString(), f["file_hashed_size_bytes"]);
        Assert.Equal("Hashed", f["file_hash_status"]);
        Assert.False(string.IsNullOrEmpty(f["file_hashed_utc"]));
        Assert.DoesNotContain(result.Facts, x => x.Fields.Values.Contains(other));

        var csv = File.ReadAllText(Path.Combine(output, "hashes", "test.emitter.csv"));
        Assert.Contains(Sha(bytes), csv);
        Assert.Contains("final-list hash pass", csv);
        Assert.Contains(result.FootprintEntries, e => e.Detail.StartsWith("Hash Collected Files:", StringComparison.Ordinal) && e.Detail.Contains("1 file read in full", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Off_by_default_stamps_nothing_and_reads_nothing()
    {
        using var scratch = new TempDirectory();
        var named = Target(scratch, "named.bin", "x"u8.ToArray());
        var (result, output) = await RunAsync(scratch, false, new[] { Download(named) });

        Assert.DoesNotContain(result.Facts, x => x.Fields.ContainsKey("file_sha256"));
        Assert.False(Directory.Exists(Path.Combine(output, "hashes")));
        Assert.DoesNotContain(result.FootprintEntries, e => e.Detail.StartsWith("Hash Collected Files", StringComparison.Ordinal));
    }

    [Fact]
    public async Task An_artifact_store_is_hashed_once_for_the_module_however_many_rows_name_it()
    {
        using var scratch = new TempDirectory();
        var bytes = "history file"u8.ToArray();
        var store = Target(scratch, "zsh_history", bytes);
        var rows = Enumerable.Range(0, 50).Select(i => F("test.emitter", "Shell Command History", new() { ["command"] = $"cmd {i}", ["source_file"] = store })).ToArray();
        var (result, output) = await RunAsync(scratch, true, rows);

        var csv = File.ReadAllLines(Path.Combine(output, "hashes", "test.emitter.csv"));
        Assert.Equal(2, csv.Length); // header and one store row
        Assert.Contains("artifact store this module parsed", csv[1]);
        Assert.Contains(Sha(bytes), csv[1]);
        Assert.DoesNotContain(result.Facts, x => x.Fields.ContainsKey("file_sha256")); // stores are not stamped onto rows
    }

    [Fact]
    public async Task A_digest_a_module_already_took_is_reused_not_read_again()
    {
        using var scratch = new TempDirectory();
        var bytes = "binary"u8.ToArray();
        var path = Target(scratch, "tool.bin", bytes);
        var fileHash = F("crossplatform.filecategory", "File Hash", new() { ["path"] = path, ["size_bytes"] = bytes.Length.ToString(), ["md5"] = Md5(bytes), ["sha256"] = Sha(bytes) });
        var (result, _) = await RunAsync(scratch, true, new[] { fileHash, Download(path) });

        var stamped = result.Facts.Single(x => x.SubArtifact == "Downloads").Fields;
        Assert.StartsWith("Hashed earlier in this scan (crossplatform.filecategory / File Hash)", stamped["file_hash_status"]);
        Assert.Equal(Sha(bytes), stamped["file_sha256"]);
        Assert.DoesNotContain("file_sha256", result.Facts.Single(x => x.SubArtifact == "File Hash").Fields.Keys);
    }

    [Fact]
    public async Task A_file_over_the_cap_is_not_read_and_says_so_on_the_row()
    {
        using var scratch = new TempDirectory();
        var path = Path.Combine(Directory.CreateDirectory(Path.Combine(scratch.Path, "target")).FullName, "big.bin");
        using (var fs = File.Create(path))
            fs.SetLength(501L * 1024 * 1024); // sparse where the filesystem allows
        var (result, _) = await RunAsync(scratch, true, new[] { Download(path) });

        var f = result.Facts.Single().Fields;
        Assert.Equal("Not hashed — over the 500 MB limit", f["file_hash_status"]);
        Assert.False(f.ContainsKey("file_sha256"));
    }

    [Fact]
    public async Task A_missing_file_and_a_folder_get_no_fields_and_are_counted()
    {
        using var scratch = new TempDirectory();
        var dir = Directory.CreateDirectory(Path.Combine(scratch.Path, "target", "folder")).FullName;
        var (result, _) = await RunAsync(scratch, true, new[] { Download(Path.Combine(dir, "gone.bin")), Download(dir) });

        Assert.All(result.Facts, x => Assert.False(x.Fields.ContainsKey("file_sha256")));
        var line = result.FootprintEntries.Single(e => e.Detail.StartsWith("Hash Collected Files, files not read", StringComparison.Ordinal)).Detail;
        Assert.Contains("no longer present = 1", line);
        Assert.Contains("folder = 1", line);
    }

    [Fact]
    public async Task A_symbolic_link_is_not_followed()
    {
        if (OperatingSystem.IsWindows())
            return;
        using var scratch = new TempDirectory();
        var real = Target(scratch, "real.bin", "target bytes"u8.ToArray());
        var link = Path.Combine(Path.GetDirectoryName(real)!, "link.bin");
        File.CreateSymbolicLink(link, real);
        var (result, _) = await RunAsync(scratch, true, new[] { Download(link) });

        Assert.False(result.Facts.Single().Fields.ContainsKey("file_sha256"));
        Assert.Contains("symbolic link or reparse point (not followed) = 1", result.FootprintEntries.Single(e => e.Detail.StartsWith("Hash Collected Files, files not read", StringComparison.Ordinal)).Detail);
    }

    [Fact]
    public async Task A_new_digest_is_matched_against_an_already_loaded_known_bad_set_once_per_file()
    {
        using var scratch = new TempDirectory();
        var bytes = "known bad sample"u8.ToArray();
        var path = Target(scratch, "dropper.bin", bytes);
        var sidecar = Path.Combine(scratch.Path, "sidecar");
        Directory.CreateDirectory(Path.Combine(sidecar, "hashsets", "known-bad"));
        File.WriteAllText(Path.Combine(sidecar, "hashsets", "known-bad", "unit.high.txt"), Sha(bytes) + "\n");
        var (result, _) = await RunAsync(scratch, true, new[] { Download(path), F("test.emitter", "Downloads", new() { ["target_path"] = path }) }, sidecar, new KeywordHashAnalyzerModule());

        var match = Assert.Single(result.Facts, x => x.SubArtifact == "Hash Match");
        Assert.Equal(Path.GetFullPath(path), Path.GetFullPath(match.Fields["path"]!));
        Assert.Equal("2", match.Fields["named_by_count"]);
        Assert.Equal("Hash Collected Files", match.Fields["found_by"]);
    }

    [Fact]
    public async Task Without_a_loaded_set_the_digests_are_not_matched_and_the_log_says_so()
    {
        using var scratch = new TempDirectory();
        var path = Target(scratch, "x.bin", "x"u8.ToArray());
        var (result, _) = await RunAsync(scratch, true, new[] { Download(path) });

        Assert.DoesNotContain(result.Facts, x => x.SubArtifact == "Hash Match");
        Assert.Contains(result.FootprintEntries, e => e.Detail.Contains("no known-bad hashset was loaded", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_cancelled_run_leaves_no_partial_hash_folder()
    {
        using var scratch = new TempDirectory();
        var path = Target(scratch, "x.bin", "x"u8.ToArray());
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        var target = Path.GetDirectoryName(path)!;
        var output = Path.Combine(scratch.Path, "out");
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => ScanRunner.RunAsync(new Emitter(Download(path)), Array.Empty<IAnalyzerModule>(), target, output, false,
            new ProgressBroadcaster(), new FootprintLog(), cts.Token, licenseGate: UnenforcedLicenseGate.Instance, hashCollectedFiles: true, namedFileHasher: NamedFileHasher.Run));
        Assert.False(Directory.Exists(Path.Combine(output, "hashes")));
    }
}
