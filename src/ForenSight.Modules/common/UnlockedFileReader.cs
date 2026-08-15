using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace ForenSight.Modules.Common;

/// <summary>Read-only open of a TARGET file that never takes an advisory lock on it.</summary>
/// <remarks>
/// Unix: .NET flocks every FileStream open regardless of FileShare, so a live browser's store reads as locked — open(2) directly, bypassing the runtime lock for this handle only.
/// Rejected the process-wide System.IO.DisableFileLocking switch: it also unserializes the tool's OWN writes, letting two runs interleave into a torn report instead of failing loudly.
/// Windows: NOT solved here. Share modes are negotiated between openers, so a FileShare.None holder denies every later open and this throws IOException — verified on a real host 2026-08-14.
/// Callers catch that and record a footprint disclosure; recovering a hard-locked file needs a raw-volume NTFS read (Gateway #1) or VSS, neither built nor to be added without its own Gateway Review.
/// </remarks>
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
