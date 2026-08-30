using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;

namespace ForenSight.Modules.MacOS;

/// <summary>
/// The one libproc call this tool takes: <c>proc_pidpath</c>, which asks the kernel for a PID's
/// executable path. This is the AUTHORITATIVE answer to "what binary is this process actually
/// running" — <c>ps command=</c> shows argv[0], which is whatever the parent chose to pass and is
/// therefore trivially spoofable and frequently relative.
///
/// The class doc on <see cref="MacOsLiveIocCollector"/> deferred libproc because
/// <c>proc_pidinfo</c>/<c>proc_pidfdinfo</c> return version-sensitive C STRUCTS whose field offsets
/// a forensic tool cannot afford to get wrong. That reasoning does not apply here:
/// <c>proc_pidpath</c> writes a NUL-terminated char buffer and returns the byte count — there is no
/// struct layout to get wrong, so the risk that deferred the rest of libproc is absent. Failure is
/// a non-positive return (dead process, or a process this user may not query), which degrades to
/// the argv[0] fallback, disclosed per-fact as <c>is_path_verified</c>.
/// </summary>
[SupportedOSPlatform("macos")]
internal static class MacLibProc
{
    // PROC_PIDPATHINFO_MAXSIZE from <sys/proc_info.h> — 4 * MAXPATHLEN.
    private const int ProcPidPathInfoMaxSize = 4096;

    // Classic DllImport, not LibraryImport: the source generator requires <AllowUnsafeBlocks>, and
    // turning unsafe code on across the whole Modules assembly for one call is the wrong trade.
    // Matches WindowsLiveIocInterop's existing interop style.
    [DllImport("libproc", EntryPoint = "proc_pidpath")]
    private static extern int ProcPidPath(int pid, byte[] buffer, uint bufferSize);

    /// <summary>The kernel's own executable path for <paramref name="pid"/>, or null when the
    /// kernel declines to answer. Never throws.</summary>
    public static string? TryGetExecutablePath(int pid)
    {
        try
        {
            var buffer = new byte[ProcPidPathInfoMaxSize];
            var written = ProcPidPath(pid, buffer, (uint)buffer.Length);
            if (written <= 0 || written > buffer.Length)
                return null;
            var path = Encoding.UTF8.GetString(buffer, 0, written).TrimEnd('\0');
            return path.Length == 0 ? null : path;
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or InvalidOperationException)
        {
            return null; // libproc absent/renamed on this OS build — degrade to argv[0], never throw
        }
    }
}
