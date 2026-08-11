using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace ForenSight.Modules.Common;

/// <summary>
/// Read-only open of a TARGET file that never takes an advisory lock on it.
///
/// .NET's <see cref="FileStream"/> takes a <c>flock</c> on Unix for every open regardless of the
/// requested <see cref="FileShare"/>, so a store a running browser holds fails with
/// "The process cannot access the file ... because it is being used by another process" — verified
/// on a real host against a running Brave, where it turned deleted-history recovery into a silent
/// all-zero result. Taking that lock is also an interaction with the evidence that a read-only
/// forensic reader should not perform.
///
/// The scoped remedy: on Unix obtain the descriptor from <c>open(2)</c> directly and wrap it, which
/// bypasses the runtime's locking entirely for THIS handle only. The alternative — the process-wide
/// <c>System.IO.DisableFileLocking</c> switch — also strips advisory serialization from the tool's
/// OWN writes (report.html, facts.json, the licence high-water mark), where two concurrent runs
/// sharing one output directory would silently interleave instead of failing loudly. Read paths are
/// what needed fixing, so only read paths are changed.
///
/// On Windows the runtime honours share modes properly, so the ordinary share-permissive open is
/// already correct and is what this returns.
/// </summary>
internal static class UnlockedFileReader
{
    private const int O_RDONLY = 0;
    private const int ENOENT = 2;
    private const int EACCES = 13;
    private const int EPERM = 1;
    private const int DefaultBufferSize = 81920;

    [DllImport("libc", EntryPoint = "open", SetLastError = true)]
    private static extern int SysOpen(string path, int flags);

    public static FileStream OpenRead(string path) => OpenRead(path, DefaultBufferSize);

    public static FileStream OpenRead(string path, int bufferSize)
    {
        if (OperatingSystem.IsWindows())
            return new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, bufferSize, useAsync: false);

        int fd = SysOpen(path, O_RDONLY);
        if (fd >= 0)
            return new FileStream(new SafeFileHandle((IntPtr)fd, ownsHandle: true), FileAccess.Read, bufferSize);

        int errno = Marshal.GetLastPInvokeError();
        throw errno switch
        {
            ENOENT => new FileNotFoundException($"'{path}' does not exist.", path),
            EACCES or EPERM => new UnauthorizedAccessException($"Access to '{path}' is denied (errno {errno})."),
            _ => new IOException($"open('{path}') failed with errno {errno}."),
        };
    }
}
