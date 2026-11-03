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

    // O_NONBLOCK / O_NOFOLLOW differ by OS and by Linux arch.
    private static int NonBlock => OperatingSystem.IsMacOS() ? 0x4 : 0x800;
    private static int NoFollow => OperatingSystem.IsMacOS() ? 0x100
        : System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture is System.Runtime.InteropServices.Architecture.Arm64 ? 0x8000 : 0x20000;

    /// <summary>Strict open of a TARGET file: the final path component is never followed (symlink / Windows reparse point refused), a FIFO cannot block the open,
    /// and only a regular seekable file is returned (FIFO, socket, device refused) — optionally non-empty. The decision is made on the handle actually opened.</summary>
    public static FileStream OpenRegular(string path, int bufferSize = DefaultBufferSize, bool requireContent = false)
    {
        FileStream fs;
        if (OperatingSystem.IsWindows())
        {
            if (new FileInfo(path).Attributes.HasFlag(FileAttributes.ReparsePoint))
                throw new IOException($"'{path}' is a reparse point (not followed).");
            fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, bufferSize, useAsync: false);
        }
        else
        {
            int fd = SysOpen(path, O_RDONLY | NonBlock | NoFollow);
            if (fd < 0)
            {
                int errno = Marshal.GetLastPInvokeError();
                throw errno switch
                {
                    ENOENT => new FileNotFoundException($"'{path}' does not exist.", path),
                    EACCES or EPERM => new UnauthorizedAccessException($"Access to '{path}' is denied (errno {errno})."),
                    _ => new IOException($"'{path}' is a symbolic link or cannot be opened (errno {errno}); not followed."),
                };
            }
            fs = new FileStream(new SafeFileHandle((IntPtr)fd, ownsHandle: true), FileAccess.Read, bufferSize);
        }
        if (!fs.CanSeek || (requireContent && fs.Length == 0))
        {
            fs.Dispose();
            throw new IOException($"'{path}' is not a regular, non-empty file (FIFO, device or empty); not read.");
        }
        return fs;
    }

    /// <summary>Copies at most the length sampled at open (a growing or sparse file cannot extend it), refusing over <paramref name="maxBytes"/> or when the destination volume lacks room.</summary>
    public static async Task<long> CopyRegularAsync(string source, string destination, long maxBytes, CancellationToken ct)
    {
        await using var src = OpenRegular(source, requireContent: true);
        var length = src.Length;
        if (length > maxBytes)
            throw new IOException($"'{Path.GetFileName(source)}' is {length:N0} bytes, over the {maxBytes / (1024 * 1024)} MB copy cap.");
        try
        {
            if (new DriveInfo(Path.GetPathRoot(Path.GetFullPath(destination))!).AvailableFreeSpace < length + (256L << 20))
                throw new IOException($"not enough free space in the scratch area to copy '{Path.GetFileName(source)}' ({length:N0} bytes).");
        }
        catch (ArgumentException) { }
        catch (UnauthorizedAccessException) { }
        await using var dst = new FileStream(destination, FileMode.Create, FileAccess.Write, FileShare.None, 81920, useAsync: true);
        var buf = new byte[81920];
        long left = length;
        while (left > 0)
        {
            var n = await src.ReadAsync(buf.AsMemory(0, (int)Math.Min(buf.Length, left)), ct);
            if (n == 0)
                break;
            await dst.WriteAsync(buf.AsMemory(0, n), ct);
            left -= n;
        }
        return length - left;
    }
}
