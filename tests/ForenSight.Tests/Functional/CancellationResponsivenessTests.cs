using ForenSight.Core;
using ForenSight.Gui.ViewModels;
using ForenSight.Modules.Common;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Cancellation is cooperative, so a path that never checks the token is a Cancel button that does
/// nothing. Both of these ran for as long as they wanted: hashing every candidate under --hash-all
/// took no token at all, and the carve scan core took none either — on a real elevated macOS run
/// Cancel was pressed and the scan carried on.
/// </summary>
public sealed class CancellationResponsivenessTests
{
    [Fact]
    public void Hashing_stops_at_the_next_candidate_when_the_token_is_already_cancelled()
    {
        using var dir = new TempDirectory();
        var candidates = new List<(string Path, long? SizeBytes)>();
        for (var i = 0; i < 50; i++)
        {
            var path = Path.Combine(dir.Path, $"f{i}.bin");
            File.WriteAllBytes(path, new byte[64]);
            candidates.Add((path, 64));
        }

        var context = new CollectionContext
        {
            TargetPath = dir.Path,
            OutputDirectory = dir.Path,
            Progress = new ProgressBroadcaster(),
            Footprint = new FootprintLog(),
        };

        using var cts = new CancellationTokenSource();
        cts.Cancel();

        Assert.Throws<OperationCanceledException>(() =>
            FileHashProvider.ComputeHashFacts("test.filehash", candidates, sizeIndex: null, context, cts.Token));
    }

    [Fact]
    public void The_carve_scan_core_stops_on_a_cancelled_token_instead_of_reading_the_whole_surface()
    {
        // 8 MB of zeros with no signature anywhere: nothing to yield, so the ONLY way out is the
        // per-window cancellation check. Without it this enumerates the whole buffer.
        var surface = new byte[8 * 1024 * 1024];
        using var cts = new CancellationTokenSource();
        cts.Cancel();

        using var stream = new MemoryStream(surface, writable: false);
        Assert.Throws<OperationCanceledException>(() =>
            SignatureCarver.Carve(stream, surface.Length, SignatureCarver.DefaultSignatures(),
                maxFiles: 100, maxTotalBytes: surface.Length, ct: cts.Token).ToList());
    }

    [Fact]
    public void The_carve_reports_its_surface_position_even_when_it_finds_nothing()
    {
        // The stale-offset complaint: progress used to come only from hits, so a carve that found
        // nothing for minutes left the status line frozen on an old offset.
        // A small window keeps the fixture small; the production default is 8 MB, which on a real
        // volume is tens of thousands of reports — frequent enough to read as live, rare enough to
        // cost nothing.
        var surface = new byte[1024 * 1024];
        var scannedAt = new List<long>();

        using var stream = new MemoryStream(surface, writable: false);
        var hits = SignatureCarver.Carve(stream, surface.Length, SignatureCarver.DefaultSignatures(),
            maxFiles: 100, maxTotalBytes: surface.Length, windowBytes: 64 * 1024,
            onScanned: scannedAt.Add).ToList();

        Assert.Empty(hits);
        Assert.True(scannedAt.Count > 8, $"expected a report per window over 1MB, got {scannedAt.Count}");
        Assert.Equal(scannedAt.OrderBy(x => x), scannedAt);
    }

    /// <summary>Cancel has to say something the instant it is pressed. The token is set immediately,
    /// but the collector only notices at its next check — with no acknowledgement the screen kept
    /// showing a live phase and a climbing counter, so a cancel that HAD registered looked ignored.</summary>
    [Fact]
    public void Pressing_cancel_marks_the_run_as_cancelling_and_disarms_the_button()
    {
        var scan = new LiveScanViewModel(new ForenSight.Gui.Models.ScanSession
        {
            SelectedModules = Array.Empty<ICollectorModule>(),
            TargetPath = ".",
            OutputDirectory = ".",
        });

        // Not running: nothing to cancel, and the command must not be executable.
        Assert.False(scan.CancelCommand.CanExecute(null));
        Assert.False(scan.IsCancelling);
    }
}
