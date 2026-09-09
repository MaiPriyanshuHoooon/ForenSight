using Avalonia;
using Avalonia.Controls;
using Avalonia.Headless;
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
/// Runs on its own thread with its own Avalonia setup because a process may only host one.
/// </summary>
public sealed class ModuleSelectionViewRenderTests
{
    [Fact]
    public void Every_card_drawer_renders_without_throwing()
    {
        Exception? failure = null;
        var done = new ManualResetEventSlim();
        var thread = new Thread(() =>
        {
            try
            {
                AppBuilder.Configure<ForenSight.Gui.App>()
                    .UseSkia()
                    .UseHeadless(new AvaloniaHeadlessPlatformOptions { UseHeadlessDrawing = false })
                    .SetupWithoutStarting();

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
        }) { IsBackground = true };
        thread.Start();

        Assert.True(done.Wait(TimeSpan.FromSeconds(60)), "the headless render did not finish within 60s");
        Assert.True(failure is null, failure?.ToString());
    }

    private static void Relayout(Window window)
    {
        window.Measure(new Size(window.Width, window.Height));
        window.Arrange(new Rect(0, 0, window.Width, window.Height));
        Dispatcher.UIThread.RunJobs();
    }
}
