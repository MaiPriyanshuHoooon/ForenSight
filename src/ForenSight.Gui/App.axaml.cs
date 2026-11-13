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
    private static readonly TimeSpan MinimumSplashDuration = TimeSpan.FromSeconds(5);

    public override void Initialize()
    {
        AvaloniaXamlLoader.Load(this);
        // One family for text and values; MonoFontFamily is kept only as an alias of it.
        Resources["UiFontFamily"] = Resources["MonoFontFamily"] = UiFont.ForHost();
    }

    public override void OnFrameworkInitializationCompleted()
    {
        // The licence's medium serial takes ~5 s on Windows; read it while the operator fills in the wizard.
        ForenSight.Modules.Licensing.LicenseService.PrewarmMediumRead();
        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop)
        {
            // macOS reads the Dock icon only from an .app bundle, so a raw `dotnet run` or a direct
            // launch of the build output would otherwise show the generic placeholder tile. No-op
            // on Windows (icon is in the PE) and Linux (Window.Icon sets _NET_WM_ICON).
            DesktopIcon.ApplyMacDockIcon();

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
                    // Task.Run, not inline: MainWindowViewModel's constructor registers every module,
                    // enumerates drives and kicks off the licence read, and on the UI thread that work
                    // starves the splash's indeterminate bar of frames — it visibly stalls at the start
                    // and then runs smoothly once the thread frees up. Only the Window itself is
                    // UI-thread-affine, so the view model is built off-thread and handed over here.
                    var viewModel = await Task.Run(() => new MainWindowViewModel());

                    // Measured on macOS, where the licence gate is cheap: the whole startup is
                    // under 300ms, so with no floor the splash would appear and vanish inside
                    // 300ms and read as a rendering glitch rather than a splash. Held at 5s by
                    // product decision — the splash is branding the operator is meant to see, not
                    // a loading indicator waiting on something.
                    //
                    // This is the ONE deliberate delay in the product, and it is a FLOOR, never a
                    // cap: when the real work runs longer (Windows, where the gate spawns
                    // PowerShell to read the storage-controller serial) the splash simply stays up
                    // until it finishes and this delay contributes nothing. It is not progress UI
                    // either — UI.md's no-artificial-delay rule governs indicators that imply a
                    // known total, which an indeterminate launch bar does not. Nothing about a
                    // SCAN is delayed; this is over before the operator can reach a control.
                    var remaining = MinimumSplashDuration - (DateTimeOffset.UtcNow - shownAt);
                    if (remaining > TimeSpan.Zero)
                        await Task.Delay(remaining);

                    // Built AFTER the wait, not before it. A Window is UI-thread-affine so this cannot
                    // move off-thread, and measured at 202ms it visibly stalled the bar mid-animation.
                    // Here the splash is already closing, so the same 202ms costs nothing to look at.
                    var main = new MainWindow { DataContext = viewModel };

                    desktop.MainWindow = main;
                    main.Show();
                    splash.Close();
                },
                DispatcherPriority.Background);
        }

        base.OnFrameworkInitializationCompleted();
    }
}
