using Avalonia;

namespace ForenSight.Gui;

internal static class Program
{
    // Avalonia entry point. No app logs/crash dumps in release builds (Planning.md §3-4):
    // UseReactiveUI/UseSkia's own diagnostics stay off, and nothing here writes to disk.
    [STAThread]
    public static void Main(string[] args) =>
        BuildAvaloniaApp().StartWithClassicDesktopLifetime(args);

    public static AppBuilder BuildAvaloniaApp()
    {
        var builder = AppBuilder.Configure<App>().UsePlatformDetect();
#if DEBUG
        // Trace logging only in Debug builds — release builds emit nothing (Planning.md §3-4
        // "no app logs/crash dumps/telemetry in release builds").
        builder = builder.LogToTrace();
#endif
        return builder;
    }
}
