using System.Text.Json;
using ForenSight.Core;
using Xunit;

namespace ForenSight.Tests.ForensicIntegrity;

/// <summary>
/// Planning.md §4: running the tool marks the machine it runs on, and that must be disclosed rather
/// than quietly omitted. A change-journal census on 2026-08-16 found the trace real and the report
/// silent about it, so this pins the disclosure to the ONE path the CLI and GUI share.
/// </summary>
public sealed class SelfExecutionFootprintTests
{
    private sealed class SilentCollector : ICollectorModule
    {
        public string Id => "crossplatform.liveioc";
        public string DisplayName => "Silent";
        public IReadOnlySet<HostOs> SupportedOs { get; } =
            new HashSet<HostOs> { HostOs.Windows, HostOs.MacOS, HostOs.Linux };

        public Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken cancellationToken)
            => Task.FromResult<IReadOnlyList<Fact>>(Array.Empty<Fact>());
    }

    private static async Task<IReadOnlyList<FootprintEntry>> RunAndReadFootprintAsync(string output, string target)
    {
        Directory.CreateDirectory(target);
        await ScanRunner.RunAsync(
            new ICollectorModule[] { new SilentCollector() }, Array.Empty<IAnalyzerModule>(),
            target, output, labMode: false, new ProgressBroadcaster(), new FootprintLog(), CancellationToken.None,
            licenseGate: UnenforcedLicenseGate.Instance);

        return JsonSerializer.Deserialize(
            await File.ReadAllTextAsync(Path.Combine(output, "footprint.json")),
            ForenSightJsonContext.Default.ListFootprintEntry)!;
    }

    [Fact]
    public async Task Every_scan_discloses_that_running_the_tool_marks_the_host()
    {
        using var scratch = new TempDirectory();
        var entries = await RunAndReadFootprintAsync(
            Path.Combine(scratch.Path, "output"), Path.Combine(scratch.Path, "target"));

        var self = Assert.Single(entries, e => e.Detail.Contains("Running this program leaves traces", StringComparison.Ordinal));

        if (OperatingSystem.IsWindows())
        {
            // Name the artifacts, or the disclosure is a shrug rather than a record.
            Assert.Contains("Prefetch", self.Detail, StringComparison.Ordinal);
            Assert.Contains("Amcache", self.Detail, StringComparison.Ordinal);
            Assert.Contains("Shimcache", self.Detail, StringComparison.Ordinal);
        }
        else if (OperatingSystem.IsLinux())
        {
            // A whole-rootfs modification census HAS been run on Linux (Ubuntu 26.04 aarch64,
            // 2026-08-17), so this branch owes the same named-artifact record Windows does — the
            // host's own logging of an elevated launch is what marks the machine.
            Assert.Contains("auth.log", self.Detail, StringComparison.Ordinal);
            Assert.Contains("journald", self.Detail, StringComparison.Ordinal);
            Assert.Contains("sudo", self.Detail, StringComparison.Ordinal);
            // The licence high-water mark goes on the tool media, never the target — the census
            // confirmed it, and saying so here stops a future reader mistaking it for a target write.
            Assert.Contains(".forensight-hwm", self.Detail, StringComparison.Ordinal);
        }
        else
        {
            // The dangerous failure here is an empty list READING as "nothing happens on this OS".
            Assert.True(self.Detail.Contains("none is stated to be clean", StringComparison.Ordinal) || self.Detail.Contains("is not a claim", StringComparison.Ordinal));
        }
    }

    [Fact]
    public async Task The_disclosure_says_where_the_traces_land_relative_to_the_evidence()
    {
        using var scratch = new TempDirectory();
        var target = Path.Combine(scratch.Path, "target");
        var entries = await RunAndReadFootprintAsync(Path.Combine(scratch.Path, "output"), target);

        var self = Assert.Single(entries, e => e.Detail.Contains("Running this program leaves traces", StringComparison.Ordinal));
        Assert.Contains(target, self.Detail, StringComparison.Ordinal);
    }
}
