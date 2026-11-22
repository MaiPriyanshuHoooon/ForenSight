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
    private const int O_NOATIME = 0x40000;
    private const int ENOENT = 2;
    private const int EACCES = 13;
    private const int EPERM = 1;
    private const int DefaultBufferSize = 81920;

    [DllImport("libc", EntryPoint = "open", SetLastError = true)]
    private static extern int SysOpen(string path, int flags);

    [DllImport("libc", EntryPoint = "fstat", SetLastError = true)]
    private static extern int SysFstat(int fd, byte[] buf);

    // macOS: plain "fstat" on x86_64 is the legacy 32-bit-inode layout (st_mode at 8); fstat64 is the 64-bit-inode layout (st_mode at 4) on both arches.
    [DllImport("libc", EntryPoint = "fstat64", SetLastError = true)]
    private static extern int SysFstat64(int fd, byte[] buf);

    // glibc before 2.33 exports fstat only as __fxstat(version, fd, buf).
    [DllImport("libc", EntryPoint = "__fxstat", SetLastError = true)]
    private static extern int SysFxstat(int version, int fd, byte[] buf);

    // O_NONBLOCK / O_NOFOLLOW / O_CLOEXEC differ by OS and by Linux arch.
    private static int NonBlock => OperatingSystem.IsMacOS() ? 0x4 : 0x800;
    private static int CloExec => OperatingSystem.IsMacOS() ? 0x1000000 : 0x80000;
    private static bool LinuxArm64 => RuntimeInformation.ProcessArchitecture is Architecture.Arm64;
    private static int NoFollow => OperatingSystem.IsMacOS() ? 0x100 : LinuxArm64 ? 0x8000 : 0x20000;

    // st_mode offset in struct stat: macOS 4 (uint16), Linux x64 24, Linux arm64 16 (uint32). Null when no fstat entry point exists.
    private static bool? IsRegularFd(int fd) => FdFileType(fd) is { } t ? t == 0x8000 : null;

    /// <summary>File-type bits (st_mode &amp; S_IFMT) of an open fd; 0 when fstat fails, null when no fstat entry point exists.</summary>
    internal static uint? FdFileType(int fd)
    {
        var buf = new byte[512];
        int rc;
        try { rc = OperatingSystem.IsMacOS() ? SysFstat64(fd, buf) : SysFstat(fd, buf); }
        catch (EntryPointNotFoundException) when (OperatingSystem.IsLinux())
        {
            try { rc = SysFxstat(LinuxArm64 ? 0 : 1, fd, buf); }
            catch (EntryPointNotFoundException) { return null; }
        }
        if (rc != 0)
            return 0;
        var mode = OperatingSystem.IsMacOS() ? BitConverter.ToUInt16(buf, 4) : BitConverter.ToUInt32(buf, LinuxArm64 ? 16 : 24);
        return (uint)(mode & 0xF000);
    }

    [DllImport("libc", EntryPoint = "close", SetLastError = true)]
    private static extern int SysClose(int fd);

    /// <summary>Strict open of a TARGET file: the final path component is never followed (symlink / Windows reparse point refused), a FIFO cannot block the open,
    /// the fd is close-on-exec, and only a regular file (fstat S_ISREG on Unix, seekable everywhere) is returned — optionally non-empty. The decision is made on the handle actually opened.</summary>
    public static FileStream OpenRegular(string path, int bufferSize = DefaultBufferSize, bool requireContent = false)
    {
        FileStream fs;
        if (OperatingSystem.IsWindows())
        {
            // GetAttributes throws FileNotFound for a missing file; FileInfo.Attributes would return -1, which reads as every flag set.
            if (File.GetAttributes(path).HasFlag(FileAttributes.ReparsePoint))
                throw new IOException($"'{path}' is a reparse point (not followed).");
            fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, bufferSize, useAsync: false);
        }
        else
        {
            int fd = SysOpen(path, O_RDONLY | NonBlock | NoFollow | CloExec | (OperatingSystem.IsLinux() ? O_NOATIME : 0));
            if (fd < 0 && OperatingSystem.IsLinux())
            {
                // O_NOATIME refused (not the owner, no CAP_FOWNER): retry plain and count it for the module's disclosure.
                fd = SysOpen(path, O_RDONLY | NonBlock | NoFollow | CloExec);
                if (fd >= 0)
                    ReadOnlyOpen.NoteFallback();
            }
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
            if (IsRegularFd(fd) == false)
            {
                SysClose(fd);
                throw new IOException($"'{path}' is not a regular file (FIFO, socket or device); not read.");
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

    // Scratch bytes reserved by copies in progress AND copies still held (released by DeleteCopy), so concurrent copies cannot each pass the free-space check against the same room.
    private static readonly Dictionary<string, long> Held = new(StringComparer.Ordinal);
    private static long _reserved;

    /// <summary>Copies an already-vetted handle from its start, at most the length sampled now (a growing or sparse file cannot extend it), refusing over
    /// <paramref name="maxBytes"/> or when the destination's own volume lacks room for it plus every copy in flight or held. The path is never reopened by name.
    /// The reservation lasts until <see cref="DeleteCopy"/>; a free-space check that cannot run is told to <paramref name="note"/>, not skipped silently.</summary>
    public static async Task CopyRegularAsync(FileStream source, string destination, long maxBytes, CancellationToken ct, Action<string>? note = null)
    {
        var length = source.Length;
        var name = Path.GetFileName(source.Name);
        if (length > maxBytes)
            throw new IOException($"'{name}' is {length:N0} bytes, over the {maxBytes / (1024 * 1024)} MB copy cap.");
        long? free = null;
        try { free = new DriveInfo(Path.GetDirectoryName(Path.GetFullPath(destination))!).AvailableFreeSpace; }
        catch (Exception ex) when (ex is ArgumentException or IOException or UnauthorizedAccessException)
        {
            note?.Invoke($"free space on the scratch volume could not be checked before copying '{name}' ({ex.GetType().Name}); copied anyway.");
        }
        long reserved;
        lock (Held)
        {
            _reserved += length - Held.GetValueOrDefault(destination);
            Held[destination] = length;
            reserved = _reserved;
        }
        try
        {
            // ponytail: conservative — held copies already on disk are counted again; exact accounting if a near-full scratch ever refuses real stores.
            if (free < reserved + (256L << 20))
                throw new IOException($"not enough free space in the scratch area to copy '{name}' ({length:N0} bytes).");
            source.Position = 0;
            await using var dst = new FileStream(destination, FileMode.Create, FileAccess.Write, FileShare.None, 81920, useAsync: true);
            var buf = new byte[81920];
            long left = length;
            while (left > 0)
            {
                var n = await source.ReadAsync(buf.AsMemory(0, (int)Math.Min(buf.Length, left)), ct);
                if (n == 0)
                    break;
                await dst.WriteAsync(buf.AsMemory(0, n), ct);
                left -= n;
            }
        }
        catch
        {
            DeleteCopy(destination);
            throw;
        }
    }

    /// <summary>Deletes a scratch copy made by <see cref="CopyRegularAsync"/> and releases its free-space reservation.</summary>
    public static void DeleteCopy(string path)
    {
        lock (Held)
            if (Held.Remove(path, out var length))
                _reserved -= length;
        try { File.Delete(path); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }
}
