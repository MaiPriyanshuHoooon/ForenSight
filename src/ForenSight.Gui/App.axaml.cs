using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;
using Avalonia.Threading;
using ForenSight.Gui.ViewModels;
using ForenSight.Gui.Views;

namespace ForenSight.Gui;

public partial class App : Application
{
    /// <summary>How long the splash stays up at MINIMUM. A floor, never a cap — if the registry
    /// build and the licence gate take longer than this, the splash stays up until they finish.
    /// See the comment at its use site.</summary>
    private static readonly TimeSpan MinimumSplashDuration = TimeSpan.FromMilliseconds(2500);

    public override void Initialize() => AvaloniaXamlLoader.Load(this);

    public override void OnFrameworkInitializationCompleted()
    {
        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop)
        {
            // Splash first, then the real window — building MainWindowViewModel constructs the
            // module registry and runs the licence gate (which reads the storage-media controller
            // serial), so without this the operator gets a blank screen for that whole time.
            // ShutdownMode must move off the default OnLastWindowClose: while only the splash is
            // open, closing it would otherwise exit the app before MainWindow exists.
            desktop.ShutdownMode = ShutdownMode.OnMainWindowClose;
            var splash = new SplashWindow();
            var shownAt = DateTimeOffset.UtcNow;
            splash.Show();

            // Posted, not run inline, so the splash actually paints before the slow work starts —
            // a window that is shown but never given a frame to render is just a blank rectangle.
            Dispatcher.UIThread.Post(
                async () =>
                {
                    var main = new MainWindow { DataContext = new MainWindowViewModel() };

                    // Measured on macOS, where the licence gate is cheap: the whole startup is
                    // under 300ms, so with no floor the splash would appear and vanish inside
                    // 300ms and read as a rendering glitch rather than a splash. This is the ONE
                    // deliberate delay in the product. It is a FLOOR, not a fixed duration — when
                    // the real work runs longer (Windows, where the gate spawns PowerShell to read
                    // the storage-controller serial) the splash simply stays up until it finishes,
                    // and this delay contributes nothing. It is not progress UI either: UI.md's
                    // no-artificial-delay rule governs indicators that imply a known total, which
                    // an indeterminate launch bar does not.
                    var remaining = MinimumSplashDuration - (DateTimeOffset.UtcNow - shownAt);
                    if (remaining > TimeSpan.Zero)
                        await Task.Delay(remaining);

                    desktop.MainWindow = main;
                    main.Show();
                    splash.Close();
                },
                DispatcherPriority.Background);
        }

        base.OnFrameworkInitializationCompleted();
    }
}
