using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Threading;
using ForenSight.Gui.ViewModels;

namespace ForenSight.Gui.Views;

public partial class LiveScanView : UserControl
{
    public LiveScanView()
    {
        InitializeComponent();

        // Wired here rather than as XAML event attributes: a SelectableTextBlock row marks its own
        // PointerMoved e.Handled = true while it is running its own text-selection drag, and a plain
        // XAML attribute only ever gets the bubble BEFORE that flag is set — it would never see a
        // drag that started inside one of the rows. handledEventsToo: true is what lets the
        // ScrollViewer keep watching regardless.
        foreach (var scrollViewer in new[] { CollectingScroll, LogScroll })
        {
            scrollViewer.AddHandler(InputElement.PointerMovedEvent, OnSelectionDragPointerMoved,
                RoutingStrategies.Bubble, handledEventsToo: true);
            scrollViewer.AddHandler(InputElement.PointerReleasedEvent, OnSelectionDragPointerReleased,
                RoutingStrategies.Bubble, handledEventsToo: true);
            scrollViewer.AddHandler(InputElement.PointerCaptureLostEvent, OnSelectionDragPointerCaptureLost,
                RoutingStrategies.Bubble, handledEventsToo: true);
        }

        // Both panels grew under the fold. The log appended new lines off-screen, and the COLLECTING
        // table appends a row per new sub-artifact — so during a scan the newest entry sat half past
        // the bottom edge and the operator had to chase it by hand. Neither was a padding or clipping
        // fault (the last row IS reachable by scrolling); the view simply never followed the content.
        //
        // They follow the tail only while ALREADY parked at the bottom, so scrolling back to read
        // something is not yanked forward by the next thing the scan writes. Scrolling back down
        // re-arms it.
        FollowTail(LogScroll, () => _logFollowsTail, v => _logFollowsTail = v);
        FollowTail(CollectingScroll, () => _collectingFollowsTail, v => _collectingFollowsTail = v);
    }

    /// <summary>Keeps <paramref name="scroll"/> pinned to the newest content while the operator has
    /// not scrolled away from the bottom.</summary>
    private static void FollowTail(ScrollViewer scroll, Func<bool> following, Action<bool> setFollowing)
    {
        scroll.GetObservable(ScrollViewer.ExtentProperty).Subscribe(new AnonymousObserver<Size>(_ =>
        {
            if (following())
                Dispatcher.UIThread.Post(scroll.ScrollToEnd, DispatcherPriority.Background);
        }));
        scroll.GetObservable(ScrollViewer.OffsetProperty).Subscribe(new AnonymousObserver<Vector>(offset =>
        {
            // "At the bottom" with a tolerance: the extent grows a moment before the offset catches
            // up, and an exact compare would disarm following on the very first appended row.
            var maxY = Math.Max(0, scroll.Extent.Height - scroll.Viewport.Height);
            setFollowing(offset.Y >= maxY - 24);
        }));
    }

    /// <summary>True while each panel is parked at the bottom and should follow new content.</summary>
    private bool _logFollowsTail = true;
    private bool _collectingFollowsTail = true;

    /// <summary>Minimal IObserver so the two subscriptions above need no Rx dependency.</summary>
    private sealed class AnonymousObserver<T>(Action<T> onNext) : IObserver<T>
    {
        public void OnCompleted() { }
        public void OnError(Exception error) { }
        public void OnNext(T value) => onNext(value);
    }

    /// <summary>Copies the whole log to the clipboard. Done in the view rather than the view model
    /// because the clipboard hangs off the top-level window, not off the data.</summary>
    private async void OnCopyLogClicked(object? sender, Avalonia.Interactivity.RoutedEventArgs e)
    {
        if (DataContext is not LiveScanViewModel vm)
            return;

        var clipboard = TopLevel.GetTopLevel(this)?.Clipboard;
        if (clipboard is null)
        {
            vm.CopyLogLabel = "Clipboard Unavailable";
            return;
        }

        try
        {
            await clipboard.SetTextAsync(vm.LogText);
            vm.CopyLogLabel = $"Copied {vm.LogLines.Count} {(vm.LogLines.Count == 1 ? "Line" : "Lines")}";
        }
        catch (Exception ex)
        {
            // Never take the window down for a clipboard failure — say so on the button instead.
            vm.CopyLogLabel = $"Copy Failed ({ex.GetType().Name})";
        }

        await Task.Delay(TimeSpan.FromSeconds(3));
        vm.CopyLogLabel = "Copy Log";
    }

    /// <summary>Copies the COLLECTING table to the clipboard as an aligned plain-text table (see
    /// <see cref="LiveScanViewModel.ActivityText"/>) — same mechanism and revert-after-a-few-seconds
    /// behaviour as <see cref="OnCopyLogClicked"/>.</summary>
    private async void OnCopyActivityClicked(object? sender, Avalonia.Interactivity.RoutedEventArgs e)
    {
        if (DataContext is not LiveScanViewModel vm)
            return;

        var clipboard = TopLevel.GetTopLevel(this)?.Clipboard;
        if (clipboard is null)
        {
            vm.CopyActivityLabel = "Clipboard Unavailable";
            return;
        }

        try
        {
            await clipboard.SetTextAsync(vm.ActivityText);
            vm.CopyActivityLabel = $"Copied {vm.Activity.Count} {(vm.Activity.Count == 1 ? "Row" : "Rows")}";
        }
        catch (Exception ex)
        {
            vm.CopyActivityLabel = $"Copy Failed ({ex.GetType().Name})";
        }

        await Task.Delay(TimeSpan.FromSeconds(3));
        vm.CopyActivityLabel = "Copy Table";
    }

    /// <summary>Per-row Skip on the "Running now" strip. The button's own DataContext is the
    /// <see cref="ModuleChecklistItem"/>, not the view model — same reason ModuleSelectionView's
    /// per-row option toggles route through the code-behind rather than a compiled binding to a
    /// parent-level command.</summary>
    private void OnSkipRowClicked(object? sender, Avalonia.Interactivity.RoutedEventArgs e)
    {
        if (DataContext is LiveScanViewModel vm && sender is Button { DataContext: ModuleChecklistItem item } &&
            vm.SkipModuleCommand.CanExecute(item.Id))
            vm.SkipModuleCommand.Execute(item.Id);
    }

    private async void OnChooseLicenseClicked(object? sender, Avalonia.Interactivity.RoutedEventArgs e)
    {
        if (DataContext is not LiveScanViewModel vm)
            return;

        if (await OperatorPicker.PickLicenceAsync(this) is { } path)
            vm.RetryWithLicensePath(path);
    }

    // --- Drag-to-autoscroll for text selection in the COLLECTING and LOG panels -----------------
    //
    // SelectableTextBlock's own drag-select already extends past its bounds (a hit test outside the
    // control clamps to its nearest end); what it does NOT do is move the ScrollViewer, so on a long
    // panel the operator drags the mouse to the bottom edge and nothing visibly happens. This adds
    // just that: while a selection drag is held past a tracked ScrollViewer's top/bottom edge, scroll
    // it at a speed proportional to how far past the edge the pointer is. One shared timer — only one
    // such drag can be in progress at a time — started lazily on first use and torn down on release.

    private DispatcherTimer? _dragScrollTimer;
    private ScrollViewer? _dragScrollTarget;
    private double _dragScrollSpeed;

    private void OnSelectionDragPointerMoved(object? sender, PointerEventArgs e)
    {
        if (sender is not ScrollViewer scrollViewer)
            return;

        if (!e.GetCurrentPoint(scrollViewer).Properties.IsLeftButtonPressed)
        {
            StopSelectionDragAutoScroll();
            return;
        }

        var y = e.GetPosition(scrollViewer).Y;
        var overflow = y < 0 ? y : y > scrollViewer.Bounds.Height ? y - scrollViewer.Bounds.Height : 0;
        if (overflow == 0)
        {
            StopSelectionDragAutoScroll();
            return;
        }

        _dragScrollTarget = scrollViewer;
        _dragScrollSpeed = Math.Clamp(overflow, -48, 48);

        if (_dragScrollTimer is null)
        {
            _dragScrollTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(16) };
            _dragScrollTimer.Tick += OnSelectionDragScrollTick;
            _dragScrollTimer.Start();
        }
    }

    private void OnSelectionDragScrollTick(object? sender, EventArgs e)
    {
        if (_dragScrollTarget is not { } scrollViewer)
            return;

        var maxY = Math.Max(0, scrollViewer.Extent.Height - scrollViewer.Viewport.Height);
        var newY = Math.Clamp(scrollViewer.Offset.Y + _dragScrollSpeed * 0.25, 0, maxY);
        scrollViewer.Offset = new Vector(scrollViewer.Offset.X, newY);
    }

    /// <summary>Same test seam as <see cref="LiveScanViewModel.PumpForTest"/> — a DispatcherTimer does
    /// not reliably tick under the headless test platform (verified there already), so a test drives
    /// this directly instead of waiting on the real timer.</summary>
    internal void PumpDragAutoScrollForTest() => OnSelectionDragScrollTick(null, EventArgs.Empty);

    private void OnSelectionDragPointerReleased(object? sender, PointerReleasedEventArgs e) =>
        StopSelectionDragAutoScroll();

    private void OnSelectionDragPointerCaptureLost(object? sender, PointerCaptureLostEventArgs e) =>
        StopSelectionDragAutoScroll();

    private void StopSelectionDragAutoScroll()
    {
        _dragScrollTarget = null;
        if (_dragScrollTimer is null)
            return;

        _dragScrollTimer.Stop();
        _dragScrollTimer.Tick -= OnSelectionDragScrollTick;
        _dragScrollTimer = null;
    }
}
