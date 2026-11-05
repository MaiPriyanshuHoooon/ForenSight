using Avalonia;
using Avalonia.Controls;
using Avalonia.Threading;
using ForenSight.Gui.Models;
using ForenSight.Gui.ViewModels;
using ForenSight.Gui.Views;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// The operator reported the newest COLLECTING row sitting half past the bottom edge during a scan,
/// and having to scroll by hand to watch the LOG. Neither was clipping — the last row was always
/// reachable — the panels simply never followed content appended while the operator was already at
/// the bottom. These drive the real view and append the way a running scan does.
/// </summary>
[Collection("HeadlessAvalonia")] // one shared headless UI thread: parallel GUI classes starve each other's dispatcher work on slow runners
public sealed class LiveScanTailFollowTests
{
    public LiveScanTailFollowTests() => HeadlessAvaloniaBoot.Ensure();

    private static (LiveScanView View, LiveScanViewModel Vm, Window Window) Render()
    {
        var vm = new LiveScanViewModel(new ScanSession { CaseNumber = "2026-CF-0001" });
        var view = new LiveScanView { DataContext = vm };
        var window = new Window { Content = view, Width = 1000, Height = 1200 };
        window.Show();
        Dispatcher.UIThread.RunJobs();
        return (view, vm, window);
    }

    private static ScrollViewer Scroll(LiveScanView view, string name) =>
        view.FindControl<ScrollViewer>(name) ?? throw new InvalidOperationException($"{name} not found");

    /// <summary>Runs <paramref name="body"/> on the Avalonia UI thread and rethrows anything it threw —
    /// Avalonia objects have thread affinity, so a plain [Fact] body cannot touch them. Same pattern as
    /// LiveScanPanelInteractionTests.</summary>
    private static void OnUiThread(Action body)
    {
        Exception? failure = null;
        var done = new ManualResetEventSlim();
        Dispatcher.UIThread.Post(() =>
        {
            try { body(); }
            catch (Exception ex) { failure = ex; }
            done.Set();
        });
        Assert.True(done.Wait(TimeSpan.FromSeconds(120)), "the headless render did not finish within 120s");
        Assert.True(failure is null, failure?.ToString());
    }

    private static void Pump()
    {
        // Following is posted at Background priority so it lands after layout; two passes covers the
        // extent change and the scroll that answers it.
        for (var i = 0; i < 4; i++) Dispatcher.UIThread.RunJobs();
    }

    [Fact]
    public void The_collecting_table_follows_rows_appended_during_a_scan() => OnUiThread(() =>
    {
        var (view, vm, _) = Render();
        var scroll = Scroll(view, "CollectingScroll");

        for (var i = 0; i < 60; i++)
        {
            vm.Activity.Add(new ScanActivityItem { ModuleName = $"Module {i}", SubArtifact = $"Sub {i}", Count = i });
            Pump();
        }

        var maxY = Math.Max(0, scroll.Extent.Height - scroll.Viewport.Height);
        Assert.True(maxY > 0, "fixture did not overflow the panel — nothing to verify");
        Assert.True(scroll.Offset.Y >= maxY - 24,
            $"COLLECTING did not follow the newest row: offset {scroll.Offset.Y:F1} of {maxY:F1}");
    });

    [Fact]
    public void The_log_follows_lines_appended_during_a_scan() => OnUiThread(() =>
    {
        var (view, vm, _) = Render();
        var scroll = Scroll(view, "LogScroll");

        for (var i = 0; i < 120; i++)
        {
            vm.LogLines.Add($"[12:00:{i:00}] Log line {i} — long enough to wrap the panel width nicely");
            Pump();
        }

        var maxY = Math.Max(0, scroll.Extent.Height - scroll.Viewport.Height);
        Assert.True(maxY > 0, "fixture did not overflow the panel — nothing to verify");
        Assert.True(scroll.Offset.Y >= maxY - 24,
            $"LOG did not follow the newest line: offset {scroll.Offset.Y:F1} of {maxY:F1}");
    });

    // Following must never fight the operator: scrolled back to read something, new content must not
    // yank the view forward.
    [Fact]
    public void Scrolling_back_stops_the_panel_following_until_the_operator_returns_to_the_bottom() => OnUiThread(() =>
    {
        var (view, vm, _) = Render();
        var scroll = Scroll(view, "LogScroll");

        for (var i = 0; i < 120; i++) vm.LogLines.Add($"line {i}");
        Pump();

        scroll.Offset = new Vector(0, 0); // read from the top
        Pump();

        vm.LogLines.Add("a new line arrives while the operator is reading");
        Pump();
        Assert.True(scroll.Offset.Y < 24, $"LOG yanked the operator forward: offset {scroll.Offset.Y:F1}");

        // Back to the bottom re-arms it.
        scroll.Offset = new Vector(0, Math.Max(0, scroll.Extent.Height - scroll.Viewport.Height));
        Pump();
        vm.LogLines.Add("and another once they return");
        Pump();
        var maxY = Math.Max(0, scroll.Extent.Height - scroll.Viewport.Height);
        Assert.True(scroll.Offset.Y >= maxY - 24, "LOG did not resume following after returning to the bottom");
    });
}
