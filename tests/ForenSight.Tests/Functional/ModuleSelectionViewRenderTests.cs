using Avalonia;
using Avalonia.Controls;
using Avalonia.VisualTree;
using Avalonia.Threading;
using ForenSight.Core;
using ForenSight.Gui.ViewModels;
using ForenSight.Gui.Views;
using ForenSight.Modules;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Renders the real module-selection screen and drives its cards. A binding whose type cast is
/// parsed at RUNTIME (a $parent[] walk with a cast) compiles clean and only throws when the control
/// it sits on is first realized — which is how a crash-on-click shipped: ticking Malware detection
/// opened its option drawer and killed the process. Nothing short of laying the view out catches it.
/// Shares <see cref="HeadlessAvaloniaBoot"/> rather than setting Avalonia up itself: a process may
/// only host one setup, so a second call passes in isolation and fails the moment another UI test
/// runs first. All UI work is posted to that boot's dispatcher thread, the only thread allowed to
/// build controls.
/// </summary>
[Collection("HeadlessAvalonia")] // one shared headless UI thread: parallel GUI classes starve each other's dispatcher work on slow runners
public sealed class ModuleSelectionViewRenderTests
{
    public ModuleSelectionViewRenderTests() => HeadlessAvaloniaBoot.Ensure();

    [Fact]
    public void Every_card_drawer_renders_without_throwing()
    {
        Exception? failure = null;
        var done = new ManualResetEventSlim();
        Dispatcher.UIThread.Post(() =>
        {
            try
            {
                var registry = new ModuleRegistry();
                ModuleRegistration.RegisterDefaults(registry);
                var vm = new ModuleSelectionViewModel(registry) { IsLabMode = true };
                var window = new Window { Content = new ModuleSelectionView { DataContext = vm }, Width = 1200, Height = 900 };
                window.Show();

                // Each of these opens a drawer that was not in the tree a moment ago.
                vm.MalwareDetection = true;
                Relayout(window);
                vm.SaveSearchIndex = true;
                Relayout(window);
                foreach (var module in vm.Modules)
                    module.IsExpanded = true;
                Relayout(window);
            }
            catch (Exception ex) { failure = ex; }
            done.Set();
        });

        Assert.True(done.Wait(TimeSpan.FromSeconds(120)), "the headless render did not finish within 120s");
        Assert.True(failure is null, failure?.ToString());
    }

    /// <summary>Every label in the product became a SelectableTextBlock so an operator can select and
    /// copy a path or a fingerprint. That control DERIVES from TextBlock, and an Avalonia bare-type
    /// selector matches the exact type only — so a theme still written as `TextBlock.caption` would
    /// silently stop styling all of them, and the whole interface would render in the default font at
    /// the default size with no error anywhere. This asserts the typography actually landed.</summary>
    [Fact]
    public void Selectable_labels_still_pick_up_the_themes_typography()
    {
        Exception? failure = null;
        var done = new ManualResetEventSlim();
        Dispatcher.UIThread.Post(() =>
        {
            try
            {
                var registry = new ModuleRegistry();
                ModuleRegistration.RegisterDefaults(registry);
                var vm = new ModuleSelectionViewModel(registry) { IsLabMode = true };
                var view = new ModuleSelectionView { DataContext = vm };
                var window = new Window { Content = view, Width = 1200, Height = 900 };
                window.Show();
                Relayout(window);

                var headings = view.GetVisualDescendants()
                    .OfType<TextBlock>()   // plain and selectable labels alike: the theme selector is :is(TextBlock)
                    .Where(t => t.Classes.Contains("sectionHeading"))
                    .ToList();

                Assert.NotEmpty(headings);
                // The theme sets sectionHeading well above the 12pt Avalonia default; if the selector
                // stopped matching, every one of these would come back at the default size.
                Assert.All(headings, h => Assert.True(h.FontSize > 14,
                    $"sectionHeading rendered at {h.FontSize}px — the theme selector is no longer matching"));
                Assert.All(headings.OfType<SelectableTextBlock>(), h => Assert.NotNull(h.SelectionBrush));
            }
            catch (Exception ex) { failure = ex; }
            done.Set();
        });

        Assert.True(done.Wait(TimeSpan.FromSeconds(120)), "the headless render did not finish within 120s");
        Assert.True(failure is null, failure?.ToString());
    }

    private static void Relayout(Window window)
    {
        window.Measure(new Size(window.Width, window.Height));
        window.Arrange(new Rect(0, 0, window.Width, window.Height));
        Dispatcher.UIThread.RunJobs();
    }
}
