using System.Diagnostics.Tracing;
using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using Xunit;
using static ForenSight.Tests.Functional.CorrelationKit;

namespace ForenSight.Tests.ForensicIntegrity;

/// <summary>Zero-footprint pillar for the verdict path: no socket, no child process, no write, no timestamp change, file names only from the sidecar.</summary>
public sealed class TriageVerdictIntegrityTests
{
    private sealed class NetListener : EventListener
    {
        public int Events;
        protected override void OnEventSourceCreated(EventSource source)
        {
            if (source.Name.StartsWith("System.Net", StringComparison.Ordinal)) EnableEvents(source, EventLevel.LogAlways, EventKeywords.All);
        }
        protected override void OnEventWritten(EventWrittenEventArgs e) => Interlocked.Increment(ref Events);
    }

    private static readonly string[] SeizeFiles =
    {
        "hashsets/known-bad/vic.seize.txt", "hashsets/known-bad/other.high.txt", "keywords/terms.seize.txt", "keywords-regex/cards.high.seize.txt", "crypto-addresses/wl.seize.txt", "ioc/c2-ips/list.txt",
    };

    private static (IReadOnlyList<Fact> Facts, IReadOnlyDictionary<string, int> Rows) Facts()
    {
        var facts = new List<Fact>
        {
            Art("Amcache", ("path", @"C:\Tools\neutral.exe"), ("key_last_write_utc", "2026-10-01T00:00:00Z")),
            Finding("analyzers.keywordhash", "Hash Match", Severity.High, ("sourceModuleId", "crossplatform.filecategory"), ("listOrSet", "vic"), ("path", "C:/Users/a/Documents/x.jpg"), ("seize_on_match", "true")),
            Finding("analyzers.yara", "YARA Hit", Severity.High, ("sourceModuleId", "crossplatform.filecategory"), ("path", "C:/Users/a/Documents/y.bin")),
        };
        return (facts, facts.GroupBy(f => f.ModuleId).ToDictionary(g => g.Key, g => g.Count()));
    }

    private static string Snapshot(string dir) =>
        string.Join("\n", Directory.EnumerateFileSystemEntries(dir, "*", SearchOption.AllDirectories).OrderBy(p => p, StringComparer.Ordinal)
            .Select(p => File.Exists(p) ? $"{p}|{FileStat.Capture(p)}" : p + "|dir"));

    private static VerdictResult? Evaluate(string sidecar)
    {
        var (facts, rows) = Facts();
        var posture = CorrelationPosture.Evaluate(facts, CryptoWatchlist.None, rows, true);
        return CorrelationVerdict.Evaluate(facts, Array.Empty<Fact>(), new Dictionary<int, string>(), posture, rows, sidecar, true, false);
    }

    [Fact]
    public void The_verdict_path_opens_no_socket_and_resolves_no_name()
    {
        using var listener = new NetListener();
        using var t = new TempDirectory();
        foreach (var rel in SeizeFiles) { var p = Path.Combine(t.Path, rel); Directory.CreateDirectory(Path.GetDirectoryName(p)!); File.WriteAllText(p, "d41d8cd98f00b204e9800998ecf8427e\n"); }
        var v = Evaluate(t.Path);
        Run(Facts().Facts, new FootprintLog(), t.Path);
        Assert.NotNull(v);
        Assert.Equal(0, listener.Events);
    }

    [Fact]
    public void The_verdict_source_references_no_network_process_or_file_api()
    {
        var text = File.ReadAllText(Path.Combine(RepoRoot(), "src", "ForenSight.Modules", "analyzers", "CorrelationVerdict.cs"));
        string[] banned =
        {
            "System.Net", "HttpClient", "Socket", "WebRequest", "TcpClient", "UdpClient", "Process.Start", "ProcessStartInfo", "ProcessRunner", "/bin/sh", "cmd.exe",
            "File.Write", "File.Create", "File.Append", "File.Delete", "File.Move", "File.Copy", "File.Open", "File.Read", "File.SetAttributes", "File.SetLastWriteTime", "File.SetLastAccessTime",
            "Directory.Create", "Directory.Delete", "FileStream", "StreamWriter", "StreamReader", "Path.GetTempPath", "Environment.SetEnvironmentVariable", "Console.Write",
        };
        foreach (var b in banned) Assert.False(text.Contains(b, StringComparison.Ordinal), $"CorrelationVerdict.cs references {b}");
    }

    [Fact]
    public void Evaluating_writes_nothing_and_leaves_every_sidecar_timestamp_alone()
    {
        using var t = new TempDirectory();
        foreach (var rel in SeizeFiles) { var p = Path.Combine(t.Path, rel); Directory.CreateDirectory(Path.GetDirectoryName(p)!); File.WriteAllText(p, "d41d8cd98f00b204e9800998ecf8427e\n"); }
        var cwd = Directory.GetCurrentDirectory();
        var cwdBefore = Directory.EnumerateFileSystemEntries(cwd).OrderBy(x => x).ToList();
        var before = Snapshot(t.Path);
        var v = Evaluate(t.Path);
        Assert.NotNull(v);
        Assert.Equal("seize_on_match", v!.Fact.Fields["override"]);
        Assert.Equal(before, Snapshot(t.Path));
        Assert.Equal(cwdBefore, Directory.EnumerateFileSystemEntries(cwd).OrderBy(x => x).ToList());
    }

    [Fact]
    public void The_verdict_never_opens_a_sidecar_file_the_flag_comes_from_the_loader_stamp()
    {
        if (OperatingSystem.IsWindows()) return;   // no unix mode bits to remove
        using var t = new TempDirectory();
        var p = Path.Combine(t.Path, "hashsets", "known-bad", "vic.seize.txt");
        Directory.CreateDirectory(Path.GetDirectoryName(p)!);
        File.WriteAllText(p, "d41d8cd98f00b204e9800998ecf8427e\n");
        File.SetUnixFileMode(p, UnixFileMode.None);   // unreadable: the verdict must not care either way
        try { Assert.Equal("seize_on_match", Evaluate(t.Path)!.Fact.Fields["override"]); }
        finally { File.SetUnixFileMode(p, UnixFileMode.UserRead | UnixFileMode.UserWrite); }
    }

    [Fact]
    public void A_sidecar_list_file_name_alone_forces_nothing_without_a_stamped_hit()
    {
        using var t = new TempDirectory();
        var p = Path.Combine(t.Path, "hashsets", "known-bad", "vic.seize.txt");
        Directory.CreateDirectory(Path.GetDirectoryName(p)!);
        File.WriteAllText(p, "d41d8cd98f00b204e9800998ecf8427e\n");
        var facts = new List<Fact> { Finding("analyzers.keywordhash", "Hash Match", Severity.High, ("sourceModuleId", "crossplatform.filecategory"), ("listOrSet", "vic"), ("path", "C:/Users/a/Documents/x.jpg")) };
        var run = Run(facts, new FootprintLog(), t.Path);
        Assert.Equal("", Assert.Single(run, f => f.SubArtifact == CorrelationVerdict.Sub).Fields["override"]);
    }

    [Fact]
    public void A_missing_or_empty_sidecar_is_a_normal_shape_and_creates_nothing()
    {
        using var t = new TempDirectory();
        var missing = Path.Combine(t.Path, "no-such-sidecar");
        Assert.Equal("seize_on_match", Evaluate(missing)!.Fact.Fields["override"]);   // the stamp is on the fact; no sidecar is needed
        Assert.False(Directory.Exists(missing));
        Assert.Empty(Directory.EnumerateFileSystemEntries(t.Path));
    }
}
