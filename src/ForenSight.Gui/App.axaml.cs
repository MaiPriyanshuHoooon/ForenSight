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
    /// <summary>How long the splash stays up at minimum. See the comment at its use site.</summary>
    private static readonly TimeSpan MinimumSplashDuration = TimeSpan.FromMilliseconds(900);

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
                    // under 300ms, and a splash that appears and vanishes inside 300ms reads as a
                    // rendering glitch rather than a splash. This floor is the ONE deliberate delay
                    // in the product; it is bounded, it never applies when the real work already
                    // took longer (Windows, where the gate spawns PowerShell), and it is not
                    // progress UI — UI.md's no-artificial-delay rule governs progress indicators
                    // implying a known total, which this is not.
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
