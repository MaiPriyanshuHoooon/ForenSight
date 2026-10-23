using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using Xunit;
using static ForenSight.Tests.Functional.CorrelationKit;

namespace ForenSight.Tests.Functional;

/// <summary>Zero-footprint pillar for the correlation stage: no file writes, no sockets, no child processes, and AnalysisPostPass is wired to it.</summary>
public sealed class CorrelationIntegrityTests
{
    private static string Snapshot(string dir) =>
        string.Join("\n", Directory.EnumerateFileSystemEntries(dir, "*", SearchOption.AllDirectories).OrderBy(p => p, StringComparer.Ordinal)
            .Select(p => $"{p}|{(File.Exists(p) ? new FileInfo(p).Length : -1)}|{File.GetLastWriteTimeUtc(p).Ticks}|{File.GetLastAccessTimeUtc(p).Ticks}"));

    [Fact]
    public void The_post_pass_writes_nothing_beside_its_input_and_leaves_timestamps_alone()
    {
        var sidecar = Directory.CreateTempSubdirectory("fs-corr-sidecar").FullName;
        var cwd = Directory.GetCurrentDirectory();
        try
        {
            File.WriteAllText(Path.Combine(sidecar, "probe.txt"), "x");
            var before = Snapshot(sidecar);
            var cwdBefore = Directory.EnumerateFileSystemEntries(cwd).Count();
            var fp = new FootprintLog();
            var output = AnalysisPostPass.Apply(Scenario(), HostOs.Windows, null, sidecar, fp);

            Assert.Equal(before, Snapshot(sidecar));
            Assert.Equal(cwdBefore, Directory.EnumerateFileSystemEntries(cwd).Count());
            Assert.NotEmpty(Findings(output));   // the post pass really runs correlation last
            Assert.Contains(fp.Snapshot(), e => e.ModuleId == Corr);
        }
        finally { Directory.Delete(sidecar, true); }
    }

    [Fact]
    public void Correlation_sources_reference_no_network_file_write_or_process_api()
    {
        var dir = Path.Combine(RepoRoot(), "src", "ForenSight.Modules");
        var files = new[] { Path.Combine(dir, "analyzers", "CorrelationEngine.cs"), Path.Combine(dir, "analyzers", "CorrelationTable.cs"), Path.Combine(dir, "analyzers", "CorrelationPack.cs"), Path.Combine(dir, "common", "JoinKeys.cs"), Path.Combine(dir, "analyzers", "AnalysisPostPass.cs") };
        string[] banned = { "System.Net", "HttpClient", "System.Net.Sockets", "new Socket", "WebRequest", "TcpClient", "UdpClient", "Process.Start", "ProcessStartInfo", "File.Write", "File.Create", "File.Append", "File.Delete", "File.Move", "File.Copy", "Directory.Create", "Directory.Delete", "FileStream", "StreamWriter", "Path.GetTempPath" };
        foreach (var f in files)
        {
            var text = File.ReadAllText(f);
            foreach (var b in banned) Assert.False(text.Contains(b, StringComparison.Ordinal), $"{Path.GetFileName(f)} references {b}");
        }
    }

    [Fact]
    public void An_incoming_finding_refs_field_is_stripped_so_a_forged_citation_cannot_keep_a_noise_row()
    {
        var forged = Stamp(Art("Amcache", ("path", @"C:\Windows\System32\neutral_forged.dll"), ("key_last_write_utc", "2026-10-01T00:00:00Z")));
        forged = forged with { Fields = new Dictionary<string, string?>(forged.Fields) { [ReportBudget.FindingRefsField] = "COR-CHAIN-01#deadbeef" } };
        var after = Run(new[] { forged });
        Assert.DoesNotContain(after, f => f.Fields.ContainsKey(ReportBudget.FindingRefsField));
        Assert.DoesNotContain(ScanRunner.DropSystemNoise(after.ToList(), new FootprintLog()), f => f.ModuleId == "windows.artifacts");
    }

    private sealed class ThrowingFields : IReadOnlyDictionary<string, string?>
    {
        public string? this[string key] => throw new InvalidOperationException("hostile");
        public IEnumerable<string> Keys => throw new InvalidOperationException("hostile");
        public IEnumerable<string?> Values => throw new InvalidOperationException("hostile");
        public int Count => 1;
        public bool ContainsKey(string key) => false;
        public bool TryGetValue(string key, out string? value) => throw new InvalidOperationException("hostile");
        public IEnumerator<KeyValuePair<string, string?>> GetEnumerator() => throw new InvalidOperationException("hostile");
        System.Collections.IEnumerator System.Collections.IEnumerable.GetEnumerator() => GetEnumerator();
    }

    [Fact]
    public void A_failure_inside_correlation_keeps_every_fact_and_leaves_a_footprint_line_instead_of_losing_the_scan()
    {
        var good = Art("Amcache", ("path", @"C:\Tools\neutral.exe"), ("key_last_write_utc", "2026-10-01T00:00:00Z"));
        var bad = new Fact("windows.artifacts", "BAM/DAM", FactClassification.SystemContextMetric, new ThrowingFields());
        var fp = new FootprintLog();
        var output = AnalysisPostPass.Correlate(new[] { good, bad }, "/nonexistent-sidecar", fp);
        Assert.Equal(2, output.Count);
        Assert.DoesNotContain(output, f => f.ModuleId == Corr);
        Assert.Contains(fp.Snapshot(), e => e.ModuleId == Corr && e.Detail.Contains("failed"));
    }
}
