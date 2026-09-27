using Avalonia.Dialogs;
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

        try
        {
            BuildAvaloniaApp().StartWithClassicDesktopLifetime(args);
        }
        catch (Exception ex) when (IsMissingDesktopStack(ex))
        {
            // A Linux target is either a desktop, where these libraries are present by definition, or
            // a headless server, where the window was never the right tool. Deliberately NOT bundled:
            // libX11 talks to the local X server and libfontconfig reads /etc/fonts, so our own copies
            // break on exactly the systems they were meant to rescue. Say which one is missing and
            // point at the CLI, instead of a stack trace the operator cannot act on.
            Console.Error.WriteLine("ForenSight cannot open a window on this machine.");
            Console.Error.WriteLine();
            Console.Error.WriteLine("  " + MissingLibrary(ex));
            Console.Error.WriteLine();
            Console.Error.WriteLine("This is normal on a server or a minimal install with no desktop.");
            Console.Error.WriteLine("Everything the window does, the command-line tool does too:");
            Console.Error.WriteLine("    ./cli/ForenSight-cli --help");
            Console.Error.WriteLine();
            Console.Error.WriteLine("On a machine that DOES have a desktop, install the graphics stack:");
            Console.Error.WriteLine("    Debian/Ubuntu   sudo apt install libx11-6 libfontconfig1 libice6 libsm6");
            Console.Error.WriteLine("    Fedora/RHEL     sudo dnf install libX11 fontconfig libICE libSM");
            Environment.ExitCode = 3;
        }
    }

    /// <summary>True when startup died because the host has no desktop libraries, rather than because
    /// ForenSight itself is broken — the two must not read the same to an operator.</summary>
    private static bool IsMissingDesktopStack(Exception ex)
    {
        for (var e = ex; e is not null; e = e.InnerException)
            if (e is DllNotFoundException)
                return true;
        return false;
    }

    private static string MissingLibrary(Exception ex)
    {
        for (var e = ex; e is not null; e = e.InnerException)
        {
            if (e is not DllNotFoundException) continue;

            // The first line names the library WE ship (libSkiaSharp); the dependency the host is
            // actually missing appears further down as "<name>: cannot open shared object file".
            // Reporting the first line sends the operator off to install something already present.
            var lines = e.Message.Split('\n');
            foreach (var line in lines)
            {
                var t = line.Trim();
                if (t.Contains("cannot open shared object file") && !t.StartsWith('/'))
                    return "Missing system library: " + t.Split(':')[0];
            }
            return lines[0].Trim();
        }
        return ex.Message;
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
        // Linux: Avalonia's own file dialog, not GTK's. GTK run as root misses the operator's icon theme
        // (every icon a missing-icon placeholder, measured on Ubuntu 26.04) and, handed the operator's HOME,
        // can write recently-used.xbel and dconf state into a home on the machine under examination.
        if (OperatingSystem.IsLinux())
            builder = builder.UseManagedSystemDialogs();
#if DEBUG
        // Trace logging only in Debug builds — release builds emit nothing (Planning.md §3-4
        // "no app logs/crash dumps/telemetry in release builds").
        builder = builder.LogToTrace();
#endif
        return builder;
    }
}
