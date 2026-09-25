using Avalonia;

namespace ForenSight.Gui;

internal static class Program
{
    // Avalonia entry point. No app logs/crash dumps in release builds (Planning.md §3-4):
    // UseReactiveUI/UseSkia's own diagnostics stay off, and nothing here writes to disk.
    [STAThread]
    public static void Main(string[] args)
    {
        // Before any window exists: ask for rights the way the OS expects, and exit if the operator
        // granted them, because the elevated copy is now the one running.
        if (SelfElevation.TryRelaunchElevated())
            return;

        BuildAvaloniaApp().StartWithClassicDesktopLifetime(args);
    }

    public static AppBuilder BuildAvaloniaApp()
    {
        var builder = AppBuilder.Configure<App>()
            .UsePlatformDetect()
            // Linux shells (GNOME/KDE) match a running window to its desktop entry by WM_CLASS. Left
            // at the default it is the assembly name, which matches no .desktop file, so the window
            // shows a generic tile in the dock/Alt-Tab even with the hicolor icons installed. This
            // must stay equal to the basename of assets/brand/linux/forensight.desktop.
            .With(new X11PlatformOptions { WmClass = "forensight" });
#if DEBUG
        // Trace logging only in Debug builds — release builds emit nothing (Planning.md §3-4
        // "no app logs/crash dumps/telemetry in release builds").
        builder = builder.LogToTrace();
#endif
        return builder;
    }
}
