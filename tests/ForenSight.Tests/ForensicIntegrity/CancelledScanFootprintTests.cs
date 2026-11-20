using System.Text.Json;
using ForenSight.Core;
using Xunit;

namespace ForenSight.Tests.ForensicIntegrity;

public sealed class CancelledScanFootprintTests
{
    private const string SweepDisclosure =
        "Active network sweep RAN on 192.0.2.0/24 — 3 address(es) probed, 3 UDP datagram(s) accepted.";

    private sealed class CancellingCollector : ICollectorModule
    {
        private readonly CancellationTokenSource _cts;

        public CancellingCollector(CancellationTokenSource cts) => _cts = cts;

        public string Id => "crossplatform.liveioc";
        public string DisplayName => "Cancelling";
        public IReadOnlySet<HostOs> SupportedOs { get; } =
            new HashSet<HostOs> { HostOs.Windows, HostOs.MacOS, HostOs.Linux };

        public Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken cancellationToken)
        {
            context.Footprint.Record(FootprintKind.Network, Id, SweepDisclosure);
            _cts.Cancel();
            cancellationToken.ThrowIfCancellationRequested();
            return Task.FromResult<IReadOnlyList<Fact>>(Array.Empty<Fact>());
        }
    }

    private sealed class DisclosingCollector : ICollectorModule
    {
        public string Id => "crossplatform.liveioc";
        public string DisplayName => "Disclosing";
        public IReadOnlySet<HostOs> SupportedOs { get; } =
            new HashSet<HostOs> { HostOs.Windows, HostOs.MacOS, HostOs.Linux };

        public Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken cancellationToken)
        {
            context.Footprint.Record(FootprintKind.Network, Id, SweepDisclosure);
            return Task.FromResult<IReadOnlyList<Fact>>(Array.Empty<Fact>());
        }
    }

    private sealed class ThrowingIndexExporter : IContentIndexExporter
    {
        public Task ExportAsync(
            IReadOnlyList<Fact> facts,
            ScanMetadata metadata,
            string outputDirectory,
            FootprintLog footprint,
            CancellationToken cancellationToken)
            => throw new IOException("sidecar index volume went away mid-export");
    }

    private static IReadOnlyList<FootprintEntry> ReadFootprintFile(string output)
    {
        var path = Path.Combine(output, "footprint.json");
        Assert.True(File.Exists(path), $"footprint.json was not written to {output} — the disclosure record was lost.");
        return JsonSerializer.Deserialize(File.ReadAllText(path), ForenSightJsonContext.Default.ListFootprintEntry)!;
    }

    [Fact]
    public async Task Cancelled_scan_writes_the_footprint_log_to_disk_marked_partial()
    {
        using var scratch = new TempDirectory();
        var target = Path.Combine(scratch.Path, "target");
        var output = Path.Combine(scratch.Path, "output");
        Directory.CreateDirectory(target);

        using var cts = new CancellationTokenSource();
        var footprint = new FootprintLog();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => ScanRunner.RunAsync(
            new ICollectorModule[] { new CancellingCollector(cts) }, Array.Empty<IAnalyzerModule>(),
            target, output, labMode: false, new ProgressBroadcaster(), footprint, cts.Token,
            licenseGate: UnenforcedLicenseGate.Instance));

        var onDisk = ReadFootprintFile(output);

        Assert.Contains(onDisk, e => e.Kind == FootprintKind.Network && e.Detail == SweepDisclosure);

        var marker = Assert.Single(onDisk, e => e.Detail.Contains("The scan was stopped before it finished"));
        Assert.Contains("This Scan Activity Log is partial", marker.Detail);
        Assert.Contains("facts.json not written", marker.Detail);
        Assert.Contains("report.html not written", marker.Detail);

        Assert.False(File.Exists(Path.Combine(output, "facts.json")));
        Assert.False(File.Exists(Path.Combine(output, "report.html")));
    }

    [Fact]
    public async Task Failed_scan_writes_the_footprint_log_to_disk_marked_partial()
    {
        using var scratch = new TempDirectory();
        var target = Path.Combine(scratch.Path, "target");
        var output = Path.Combine(scratch.Path, "output");
        Directory.CreateDirectory(target);

        var footprint = new FootprintLog();

        await Assert.ThrowsAsync<IOException>(() => ScanRunner.RunAsync(
            new ICollectorModule[] { new DisclosingCollector() }, Array.Empty<IAnalyzerModule>(),
            target, output, labMode: true, new ProgressBroadcaster(), footprint, CancellationToken.None,
            licenseGate: UnenforcedLicenseGate.Instance, indexExporter: new ThrowingIndexExporter()));

        var onDisk = ReadFootprintFile(output);

        Assert.Contains(onDisk, e => e.Kind == FootprintKind.Network && e.Detail == SweepDisclosure);

        var marker = Assert.Single(onDisk, e => e.Detail.Contains("The scan failed before it finished"));
        Assert.Contains("IOException: sidecar index volume went away mid-export", marker.Detail);
        Assert.Contains("This Scan Activity Log is partial", marker.Detail);
    }

    [Fact]
    public async Task Completed_scan_footprint_carries_no_incompleteness_marker()
    {
        using var scratch = new TempDirectory();
        var target = Path.Combine(scratch.Path, "target");
        var output = Path.Combine(scratch.Path, "output");
        Directory.CreateDirectory(target);

        await ScanRunner.RunAsync(
            new ICollectorModule[] { new DisclosingCollector() }, Array.Empty<IAnalyzerModule>(),
            target, output, labMode: false, new ProgressBroadcaster(), new FootprintLog(), CancellationToken.None,
            licenseGate: UnenforcedLicenseGate.Instance);

        var onDisk = ReadFootprintFile(output);

        Assert.Contains(onDisk, e => e.Detail == SweepDisclosure);
        Assert.DoesNotContain(onDisk, e => e.Detail.Contains("before it finished"));
        Assert.True(File.Exists(Path.Combine(output, "report.html")));
    }
}
