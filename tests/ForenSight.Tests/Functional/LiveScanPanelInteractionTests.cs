using System.Linq;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Presenters;
using Avalonia.Headless;
using Avalonia.Input;
using Avalonia.Threading;
using Avalonia.VisualTree;
using ForenSight.Gui.Models;
using ForenSight.Gui.ViewModels;
using ForenSight.Gui.Views;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Three operator-reported bugs on the live scan screen's COLLECTING and LOG panels: no copy button
/// on the activity table, the last row unreachable/clipped at the bottom of a scroll, and a selection
/// drag that does not autoscroll past the viewport edge. None of that shows up against a synthetic
/// fixture unless the real view is laid out and actually driven — this renders the real
/// <see cref="LiveScanView"/> under the headless platform and drives it the way an operator would.
/// </summary>
[Collection("HeadlessAvalonia")] // one shared headless UI thread: parallel GUI classes starve each other's dispatcher work on slow runners
public sealed class LiveScanPanelInteractionTests
{
    public LiveScanPanelInteractionTests() => HeadlessAvaloniaBoot.Ensure();

    private static LiveScanViewModel NewIdleViewModel() => new(new ScanSession { CaseNumber = "2026-CF-0001" });

    [Fact]
    public void Activity_copy_text_is_an_aligned_table_with_a_header_row_not_a_dump()
    {
        var vm = NewIdleViewModel();
        vm.Activity.Add(new ScanActivityItem { ModuleName = "Browser Data", SubArtifact = "Chrome History", Count = 42 });
        vm.Activity.Add(new ScanActivityItem { ModuleName = "OS Artifacts", SubArtifact = "Prefetch", Count = 7 });

        var text = vm.ActivityText;
        var lines = text.Split('\n');
        var header = lines[0];
        var dataLine = lines.First(l => l.Contains("Browser Data", StringComparison.Ordinal));

        Assert.Contains("Module", header);
        Assert.Contains("Artefact Type", header);
        Assert.Contains("Artefacts Collected", header);
        Assert.Contains("Chrome History", text);
        Assert.Contains("42", text);
        Assert.DoesNotContain("{", text);
        Assert.DoesNotContain("[", text);

        // Real column alignment, not just presence — the module column starts at the same offset on
        // the header row as on every data row (a case note pasted from this wants readable columns).
        Assert.Equal(header.IndexOf("Module", StringComparison.Ordinal), dataLine.IndexOf("Browser Data", StringComparison.Ordinal));
    }

    [Fact]
    public void Collecting_and_log_panels_scroll_to_a_fully_visible_last_row_and_autoscroll_on_edge_drag()
    {
        Exception? failure = null;
        var done = new ManualResetEventSlim();
        Dispatcher.UIThread.Post(() =>
        {
            try
            {
                RunPanelChecks();
            }
            catch (Exception ex) { failure = ex; }
            done.Set();
        });

        Assert.True(done.Wait(TimeSpan.FromSeconds(120)), "the headless render did not finish within 120s");
        Assert.True(failure is null, failure?.ToString());
    }

    private static void RunPanelChecks()
    {
        var vm = NewIdleViewModel();
        for (var i = 0; i < 60; i++)
            vm.Activity.Add(new ScanActivityItem { ModuleName = $"Module {i}", SubArtifact = $"Sub-artifact {i}", Count = i });
        for (var i = 0; i < 120; i++)
            vm.LogLines.Add($"[12:00:{i:00}] Log line {i} — enough text to be worth selecting");

        var view = new LiveScanView { DataContext = vm };
        // Tall enough that the outer wizard ScrollViewer never needs to scroll itself — otherwise a
        // window-relative point computed from TranslatePoint can land outside the window's own
        // bounds (off the bottom) and MouseMove silently hits nothing.
        var window = new Window { Content = view, Width = 1000, Height = 2200 };
        window.Show();
        Dispatcher.UIThread.RunJobs();

        var collectingScroll = view.FindControl<ScrollViewer>("CollectingScroll")
            ?? throw new InvalidOperationException("CollectingScroll not found in the visual tree");
        var logScroll = view.FindControl<ScrollViewer>("LogScroll")
            ?? throw new InvalidOperationException("LogScroll not found in the visual tree");

        CheckScrollsToFullyVisibleLastRow(collectingScroll, "COLLECTING");
        CheckScrollsToFullyVisibleLastRow(logScroll, "LOG");

        CheckEdgeDragAutoscrolls(view, collectingScroll, window, "COLLECTING");
        CheckEdgeDragAutoscrolls(view, logScroll, window, "LOG");
    }

    /// <summary>Issue 2: scrolled fully to the bottom, the content's rendered bottom must sit inside
    /// the ScrollViewer's own viewport height — not clipped by a ScrollViewer padding that deflates
    /// the viewport instead of extending the scrollable extent (the bug fixed here).</summary>
    private static void CheckScrollsToFullyVisibleLastRow(ScrollViewer scroll, string panel)
    {
        Dispatcher.UIThread.RunJobs();
        var maxY = Math.Max(0, scroll.Extent.Height - scroll.Viewport.Height);
        Assert.True(maxY > 0, $"{panel}: test fixture did not actually overflow the panel — nothing to verify");

        scroll.Offset = new Vector(0, maxY);
        Dispatcher.UIThread.RunJobs();

        // Measured on the LAST RENDERED ROW, translated into the ScrollViewer's own space. Both
        // weaker forms of this check passed while the panel was visibly slicing its last row: the
        // content container's Bounds exclude its Margin, which is exactly the space the fix moved the
        // padding into, so the container's bottom lands on the viewport edge either way. Only the row
        // itself shows the offset. A ScrollViewer's own top padding pushes content down inside the
        // viewport WITHOUT widening the scroll extent, so at max offset the last row still sat that
        // many pixels low — 8px of a 19px row, which is the half-row the operator reported.
        var content = (Control)scroll.Content!;
        var lastRow = content.GetVisualDescendants().OfType<Grid>()
            .LastOrDefault(g => g.Parent is ContentPresenter) as Control ?? content;
        var rowBottom = lastRow.TranslatePoint(new Point(0, lastRow.Bounds.Height), scroll)?.Y
            ?? throw new InvalidOperationException($"{panel}: content is not in the same visual tree as its ScrollViewer");
        Assert.True(rowBottom - scroll.Viewport.Height <= 0.5,
            $"{panel}: the last row's bottom sits {rowBottom - scroll.Viewport.Height:F1}px past the viewport at " +
            "max scroll — it is clipped. Vertical padding belongs on the content's Margin, which IS part " +
            "of the scrollable extent, never on the ScrollViewer itself.");
    }

    /// <summary>Issue 3: while a selection drag is held past the ScrollViewer's edge, the panel must
    /// autoscroll. Drives the real pointer pipeline (MouseDown/MouseMove, which is what actually
    /// reaches <c>LiveScanView.OnSelectionDragPointerMoved</c> and arms the timer) but pumps the
    /// scroll TICK through <see cref="LiveScanView.PumpDragAutoScrollForTest"/> rather than waiting on
    /// the real <c>DispatcherTimer</c> — confirmed elsewhere in this suite (see
    /// <c>LiveScanStreamingTests</c>/<c>LiveScanOdometerTests</c>) not to reliably tick under the
    /// headless platform.</summary>
    private static void CheckEdgeDragAutoscrolls(LiveScanView view, ScrollViewer scroll, Window window, string panel)
    {
        scroll.Offset = new Vector(0, 0);
        Dispatcher.UIThread.RunJobs();

        var topLeft = scroll.TranslatePoint(new Point(0, 0), window) ?? default;
        var insideTop = new Point(topLeft.X + 10, topLeft.Y + 10);
        var pastBottomEdge = new Point(topLeft.X + 10, topLeft.Y + scroll.Bounds.Height + 40);

        window.MouseDown(insideTop, MouseButton.Left);
        // The headless platform does not track "button still held" across separate calls the way a
        // real OS input queue does — each simulated event carries its own button state, so it has to
        // be passed again here or the move looks like a plain hover.
        window.MouseMove(pastBottomEdge, RawInputModifiers.LeftMouseButton);
        Dispatcher.UIThread.RunJobs();

        view.PumpDragAutoScrollForTest();
        Dispatcher.UIThread.RunJobs();

        Assert.True(scroll.Offset.Y > 0, $"{panel}: dragging past the bottom edge never scrolled the panel");

        window.MouseUp(pastBottomEdge, MouseButton.Left);
        Dispatcher.UIThread.RunJobs();
        var afterRelease = scroll.Offset.Y;

        // A tick after release must be a no-op — the release must have actually torn the drag down,
        // not just left the panel coasting until the pointer happens to move back inside.
        view.PumpDragAutoScrollForTest();
        Dispatcher.UIThread.RunJobs();

        Assert.Equal(afterRelease, scroll.Offset.Y, 3);
    }
}
