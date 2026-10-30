using System.Diagnostics;
using System.Runtime.InteropServices;

namespace ForenSight.Gui;

/// <summary>
/// Asks for administrator rights at launch, the way the operating system expects to be asked.
///
/// WHY. ForenSight is an elevated-only tool, but nothing stops it starting unprivileged: the scan
/// completes, reports no error, and returns names-only rows for every root-gated artefact. A saved
/// Wi-Fi table with 63 networks and no connection history for any of them reads as a machine that
/// never connected to anything. The operator has to be asked before that happens, not warned after.
///
/// WINDOWS IS NOT HANDLED HERE. It is handled by app.manifest's requestedExecutionLevel, so Windows
/// raises UAC itself before a single line of managed code runs. That is what Magnet OUTRIDER does and
/// it is strictly better than anything this class could do: no relaunch, no second process.
///
/// CANCELLING IS ALLOWED. If the operator dismisses the prompt the application carries on
/// unprivileged, with the Modules screen's existing warning. Refusing to start would be worse: a
/// partial collection that SAYS it is partial still beats no collection at all.
/// </summary>
internal static class SelfElevation
{
    // Set on the elevated child so it can never prompt again, whatever happens.
    private const string AttemptedVariable = "FORENSIGHT_ELEVATION_ATTEMPTED";

    // Escape hatch for an operator who deliberately wants an unprivileged run, and for the test suite.
    private const string OptOutVariable = "FORENSIGHT_NO_ELEVATE";

    private const string Prompt =
        "ForenSight needs administrator rights to read saved Wi-Fi history, other users' files, "
        + "raw volumes and deleted-file records. Without them those artifacts are collected partially "
        + "or not at all.";

    /// <summary>Relaunches elevated and returns true when THIS process should now exit. False means
    /// carry on as we are — already elevated, opted out, cancelled, or the platform has no route.</summary>
    public static bool TryRelaunchElevated()
    {
        if (Environment.IsPrivilegedProcess) return false;
        if (Environment.GetEnvironmentVariable(OptOutVariable) == "1") return false;
        if (Environment.GetEnvironmentVariable(AttemptedVariable) == "1") return false;
        if (OperatingSystem.IsWindows()) return false;   // app.manifest already raised UAC

        var exe = Environment.ProcessPath;
        if (string.IsNullOrEmpty(exe) || !File.Exists(exe)) return false;

        // Both are needed downstream: .NET resolves the Desktop through the EFFECTIVE user once
        // elevated, so without them a finished scan writes to /var/root or /root -- a directory the
        // operator's own account cannot list. OperatorPaths reads exactly these two back.
        var home = Environment.GetEnvironmentVariable("HOME") ?? "";
        var user = Environment.UserName;

        try
        {
            return OperatingSystem.IsMacOS()
                ? RelaunchMacOs(exe, home, user)
                : OperatingSystem.IsLinux() && RelaunchLinux(exe, home, user);
        }
        catch (Exception)
        {
            // An elevation route that is missing or broken must never stop the tool starting.
            return false;
        }
    }

    /// <summary>macOS: osascript's `with administrator privileges` raises the standard authentication
    /// dialog. The supported alternative, a SMJobBless privileged helper, requires a signed bundle.</summary>
    private static bool RelaunchMacOs(string exe, string home, string user)
    {
        // NOT nohup. `do shell script` runs without a controlling terminal, and nohup's first act is
        // to detach from one -- it exits with "can't detach from console: Inappropriate ioctl for
        // device" and the application never starts. Redirecting stdin from /dev/null and
        // backgrounding is the portable equivalent, and there is no SIGHUP to survive precisely
        // because there is no terminal to close.
        // Output goes to /dev/null: a root-written log in the user-owned $TMPDIR is a target write and a symlink-clobber vector.
        // `echo $!` hands back the child's pid so this process can check it actually started.
        var argv = RelaunchArgv(exe, Environment.GetCommandLineArgs());
        var inner =
            $"{AttemptedVariable}=1 HOME={ShellQuote(home)} SUDO_USER={ShellQuote(user)} "
            + string.Join(' ', argv.Select(ShellQuote)) + " </dev/null >/dev/null 2>&1 & echo $!";

        var script = $"do shell script {AppleScriptQuote(inner)} with administrator privileges "
                     + $"with prompt {AppleScriptQuote(Prompt)}";

        // Allowed is not enough: if the elevated copy dies at startup, exiting here leaves the operator with no app at all.
        return Run("/usr/bin/osascript", new[] { "-e", script }, true, out var pid)
               && int.TryParse(pid.Trim(), out var child)
               && SurvivesStartup(child, TimeSpan.FromSeconds(3));
    }

    /// <summary>The command that restarts this app. Hosted by the dotnet muxer (`dotnet ForenSight.Gui.dll`, as an IDE
    /// may launch it), the process path is the muxer itself, and relaunching that alone prints its help and exits.</summary>
    internal static IReadOnlyList<string> RelaunchArgv(string processPath, string[] commandLine)
    {
        var muxer = Path.GetFileNameWithoutExtension(processPath).Equals("dotnet", StringComparison.OrdinalIgnoreCase);
        return [processPath, .. (muxer ? commandLine : commandLine.Skip(1))];
    }

    /// <summary>True when the process is still running after <paramref name="window"/>.</summary>
    internal static bool SurvivesStartup(int pid, TimeSpan window)
    {
        for (var end = DateTime.UtcNow + window; DateTime.UtcNow < end; Thread.Sleep(100))
            if (!IsAlive(pid)) return false;
        return IsAlive(pid);
    }

    // Signal 0 probes without signalling; EPERM means it exists but belongs to root, which is the elevated case.
    internal static bool IsAlive(int pid) => pid > 0 && (Kill(pid, 0) == 0 || Marshal.GetLastPInvokeError() == 1);

    [DllImport("libc", EntryPoint = "kill", SetLastError = true)]
    private static extern int Kill(int pid, int signal);

    /// <summary>Linux: pkexec raises the desktop's own graphical prompt. The display variables must be
    /// carried over explicitly — pkexec resets the environment, and without them the elevated process
    /// has no display to open a window on.
    ///
    /// Carrying them is NOT sufficient on Wayland, the default on Ubuntu and Fedora. Avalonia 11 draws
    /// through X11, which there means XWayland, and XWayland admits only the user who started it —
    /// XAUTHORITY does not help (Ubuntu #1723279; GParted hit the same, #1652282). So the elevated copy
    /// asked for the password, could not open a window, exited, and this process carried on
    /// UNELEVATED. The fix is GParted's own supported one: grant root the display just for the life of
    /// the elevated child, then revoke it. The grant lives in the running X server's memory only —
    /// nothing is written to disk — and is limited to the local root account.</summary>
    private static bool RelaunchLinux(string exe, string home, string user)
    {
        if (!File.Exists("/usr/bin/pkexec")) return false;

        var granted = !string.IsNullOrEmpty(Environment.GetEnvironmentVariable("DISPLAY"))
                      && File.Exists(XhostPath)
                      && Run(XhostPath, new[] { "+SI:localuser:root" });
        try
        {
            return RunPkexec(exe, home, user);
        }
        finally
        {
            // Run waits for the elevated child, so this revokes when the operator closes ForenSight.
            if (granted) Run(XhostPath, new[] { "-SI:localuser:root" });
        }
    }

    private const string XhostPath = "/usr/bin/xhost";

    private static bool RunPkexec(string exe, string home, string user)
    {
        var args = new List<string>
        {
            // Absolute: pkexec resolves a bare name through the caller's (possibly suspect-controlled) PATH.
            "/usr/bin/env",
            $"{AttemptedVariable}=1",
            $"HOME={home}",
            $"SUDO_USER={user}",
            $"DISPLAY={Environment.GetEnvironmentVariable("DISPLAY") ?? ""}",
            $"XAUTHORITY={Environment.GetEnvironmentVariable("XAUTHORITY") ?? ""}",
            $"WAYLAND_DISPLAY={Environment.GetEnvironmentVariable("WAYLAND_DISPLAY") ?? ""}",
            $"XDG_RUNTIME_DIR={Environment.GetEnvironmentVariable("XDG_RUNTIME_DIR") ?? ""}",
            exe,
        };
        return Run("/usr/bin/pkexec", args);
    }

    /// <summary>Spawns the elevation helper with an argument ARRAY (Planning.md §4: never a shell
    /// string) and reports whether the operator authorised it.</summary>
    private static bool Run(string file, IReadOnlyList<string> arguments) => Run(file, arguments, false, out _);

    private static bool Run(string file, IReadOnlyList<string> arguments, bool capture, out string stdout)
    {
        stdout = "";
        var info = new ProcessStartInfo(file) { UseShellExecute = false, RedirectStandardError = true, RedirectStandardOutput = capture };
        foreach (var a in arguments) info.ArgumentList.Add(a);

        using var process = Process.Start(info);
        if (process is null) return false;
        if (capture) stdout = process.StandardOutput.ReadToEnd();
        process.WaitForExit();

        // A non-zero exit is the operator cancelling, or no authorisation agent being present.
        // Either way this process stays alive and unprivileged rather than leaving them with nothing.
        return process.ExitCode == 0;
    }

    private static string ShellQuote(string value) => "'" + value.Replace("'", "'\\''") + "'";

    private static string AppleScriptQuote(string value) =>
        "\"" + value.Replace("\\", "\\\\").Replace("\"", "\\\"") + "\"";
}
