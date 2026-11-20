using ForenSight.Gui.Models;
using ForenSight.Gui.ViewModels;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// The Live Scan screen is revisitable after a scan ends (Back / sidebar step jump to step 4,
/// added alongside stack-shaped Back navigation) — a completed scan and an actively running one
/// must never look the same. <see cref="LiveScanViewModel.StatusHeadline"/> is what both the
/// header text and the ring's animated-vs-static Classes bind to, so pinning its four terminal
/// states here is what guarantees a finished scan can't be mistaken for a live one.
/// </summary>
public sealed class LiveScanStatusHeadlineTests
{
    [Fact]
    public void While_running_the_headline_is_the_live_phase_text()
    {
        var vm = new LiveScanViewModel(new ScanSession())
        {
            IsRunning = true,
            Phase = "Collecting: Browser Data",
        };

        Assert.Equal("Collecting: Browser Data", vm.StatusHeadline);
    }

    [Fact]
    public void A_successful_finish_reads_as_scan_complete_regardless_of_the_last_phase_text()
    {
        var vm = new LiveScanViewModel(new ScanSession())
        {
            IsRunning = false,
            IsComplete = true,
            // The raw phase can be stale/mid-word at the moment IsComplete flips — StatusHeadline
            // must not just echo it.
            Phase = "Collecting: Browser Data",
        };

        Assert.Equal("Scan Complete", vm.StatusHeadline);
    }

    [Fact]
    public void An_error_reads_as_scan_failed()
    {
        var vm = new LiveScanViewModel(new ScanSession())
        {
            IsRunning = false,
            IsComplete = false,
            ErrorMessage = "InvalidOperationException: something broke",
        };

        Assert.Equal("Scan Failed", vm.StatusHeadline);
    }

    /// <summary>Cancellation sets neither IsComplete nor ErrorMessage today (it only appends a log
    /// line) — this is the fallback branch, reached by elimination, and is what stops a cancelled
    /// run from silently reading as "Scan Complete".</summary>
    [Fact]
    public void Stopped_without_completing_or_erroring_reads_as_cancelled()
    {
        var vm = new LiveScanViewModel(new ScanSession())
        {
            IsRunning = false,
            IsComplete = false,
            ErrorMessage = null,
        };

        Assert.Equal("Scan Stopped by Operator", vm.StatusHeadline);
    }

    [Fact]
    public void A5_licence_refusal_reads_as_its_own_headline_not_scan_cancelled()
    {
        var vm = new LiveScanViewModel(new ScanSession())
        {
            IsRunning = false,
            IsComplete = false,
            ErrorMessage = null,
            LicenceRefused = true,
            LicenceRefusalHeadline = "No Licence Found",
        };

        Assert.Equal("No Licence Found", vm.StatusHeadline);
    }
}
