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
        var files = new[] { Path.Combine(dir, "analyzers", "CorrelationEngine.cs"), Path.Combine(dir, "analyzers", "CorrelationTable.cs"), Path.Combine(dir, "common", "JoinKeys.cs"), Path.Combine(dir, "analyzers", "AnalysisPostPass.cs") };
        string[] banned = { "System.Net", "HttpClient", "System.Net.Sockets", "new Socket", "WebRequest", "TcpClient", "UdpClient", "Process.Start", "ProcessStartInfo", "File.Write", "File.Create", "File.Append", "File.Delete", "File.Move", "File.Copy", "Directory.Create", "Directory.Delete", "FileStream", "StreamWriter", "Path.GetTempPath" };
        foreach (var f in files)
        {
            var text = File.ReadAllText(f);
            foreach (var b in banned) Assert.False(text.Contains(b, StringComparison.Ordinal), $"{Path.GetFileName(f)} references {b}");
        }
    }
}
