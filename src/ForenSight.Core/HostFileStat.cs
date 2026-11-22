using System.Runtime.InteropServices;

namespace ForenSight.Core;

/// <summary>stat(2) without opening the file: device id, file type and (macOS) st_flags. Null = unknown (Windows, or a
/// libc without the plain stat symbol, e.g. glibc older than 2.33); callers then fall back to their name/size checks.</summary>
public static class HostFileStat
{
    [DllImport("libc", EntryPoint = "stat", SetLastError = true)]
    private static extern int Stat(string path, byte[] buffer);

    [DllImport("libc", EntryPoint = "stat$INODE64", SetLastError = true)]
    private static extern int StatDarwinX64(string path, byte[] buffer);

    // glibc < 2.33 exports only __xstat(ver, path, buf); _STAT_VER is 1 on x86_64 and 0 on arm64, same struct layout.
    [DllImport("libc", EntryPoint = "__xstat", SetLastError = true)]
    private static extern int XStat(int version, string path, byte[] buffer);

    [DllImport("libc", EntryPoint = "lstat", SetLastError = true)]
    private static extern int LStat(string path, byte[] buffer);

    [DllImport("libc", EntryPoint = "lstat$INODE64", SetLastError = true)]
    private static extern int LStatDarwinX64(string path, byte[] buffer);

    [DllImport("libc", EntryPoint = "__lxstat", SetLastError = true)]
    private static extern int LXStat(int version, string path, byte[] buffer);

    // st_dev is at offset 0 everywhere; st_mode is at 4 (Darwin, u16), 24 (Linux x86_64) or 16 (Linux arm64, generic layout).
    private static byte[]? Read(string path, bool link = false)
    {
        if (OperatingSystem.IsWindows())
            return null;
        var buffer = new byte[256];
        try
        {
            var darwinX64 = OperatingSystem.IsMacOS() && RuntimeInformation.ProcessArchitecture == Architecture.X64;
            var rc = link
                ? (darwinX64 ? LStatDarwinX64(path, buffer) : LStat(path, buffer))
                : (darwinX64 ? StatDarwinX64(path, buffer) : Stat(path, buffer));
            return rc == 0 ? buffer : null;
        }
        catch (EntryPointNotFoundException) when (OperatingSystem.IsLinux())
        {
            try
            {
                var version = RuntimeInformation.ProcessArchitecture == Architecture.X64 ? 1 : 0;
                return (link ? LXStat(version, path, buffer) : XStat(version, path, buffer)) == 0 ? buffer : null;
            }
            catch (Exception ex) when (ex is EntryPointNotFoundException or DllNotFoundException)
            {
                return null;
            }
        }
        catch (Exception ex) when (ex is EntryPointNotFoundException or DllNotFoundException)
        {
            return null;
        }
    }

    public static long? Device(string path) =>
        Read(path) is { } b ? (OperatingSystem.IsMacOS() ? BitConverter.ToInt32(b, 0) : BitConverter.ToInt64(b, 0)) : null;

    public static bool? IsRegularFile(string path)
    {
        if (Read(path) is not { } b)
            return null;
        uint mode = OperatingSystem.IsMacOS() ? BitConverter.ToUInt16(b, 4)
            : RuntimeInformation.ProcessArchitecture == Architecture.X64 ? BitConverter.ToUInt32(b, 24)
            : RuntimeInformation.ProcessArchitecture == Architecture.Arm64 ? BitConverter.ToUInt32(b, 16)
            : 0x8000; // ponytail: other Linux arches assumed regular; the zero-length guard still keeps special files unopened
        return (mode & 0xF000) == 0x8000;
    }

    // macOS marks a file whose bytes live only in the cloud (iCloud "Optimize Storage") with SF_DATALESS in st_flags.
    private const uint SfDataless = 0x4000_0000;

    // macOS stat64 layout (arm64 "stat", x64 "stat$INODE64"): st_size at 96, st_flags at 116.
    private const int DarwinStSizeOffset = 96;
    private const int DarwinStFlagsOffset = 116;

    /// <summary>macOS st_flags and st_size, self-checked against the runtime's size so a mis-bound layout fails loudly, never reads as flags 0.</summary>
    public static bool TryGetDarwinFlags(string path, out uint flags, out long size)
    {
        flags = 0;
        size = 0;
        if (!OperatingSystem.IsMacOS() || Read(path) is not { } b)
            return false;
        size = BitConverter.ToInt64(b, DarwinStSizeOffset);
        flags = BitConverter.ToUInt32(b, DarwinStFlagsOffset);
        try
        {
            if (size == new FileInfo(path).Length)
                return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        flags = 0;
        size = 0;
        return false;
    }

    /// <summary>True for a macOS cloud-only file: reading its bytes makes the OS download it (network egress and a change on the target).</summary>
    public static bool IsDataless(string path) =>
        TryGetDarwinFlags(path, out var flags, out _) && (flags & SfDataless) != 0;

    /// <summary>What lstat(2) says about a path without following a final symbolic link.</summary>
    public readonly record struct Identity(long Device, ulong Inode, uint Mode, long Size, long MtimeNs, long CtimeNs)
    {
        public bool IsRegular => (Mode & 0xF000) == 0x8000;
        public bool IsSymlink => (Mode & 0xF000) == 0xA000;
    }

    /// <summary>lstat of a path: device, inode, type, size, mtime and ctime. Null on Windows, on an unreadable path, or without a stat symbol.</summary>
    public static Identity? Lstat(string path)
    {
        if (Read(path, link: true) is not { } b)
            return null;
        var darwin = OperatingSystem.IsMacOS();
        long dev = darwin ? BitConverter.ToInt32(b, 0) : BitConverter.ToInt64(b, 0);
        uint mode = darwin ? BitConverter.ToUInt16(b, 4)
            : RuntimeInformation.ProcessArchitecture == Architecture.X64 ? BitConverter.ToUInt32(b, 24)
            : RuntimeInformation.ProcessArchitecture == Architecture.Arm64 ? BitConverter.ToUInt32(b, 16) : 0;
        if (mode == 0)
            return null;
        long Ns(int sec, int nsec) => BitConverter.ToInt64(b, sec) * 1_000_000_000L + BitConverter.ToInt64(b, nsec);
        // Darwin stat64: mtimespec at 48, ctimespec at 64; Linux x86_64 and arm64: mtime at 88, ctime at 104 (nsec 8 bytes on).
        return new Identity(dev, BitConverter.ToUInt64(b, 8), mode, BitConverter.ToInt64(b, darwin ? DarwinStSizeOffset : 48),
            darwin ? Ns(48, 56) : Ns(88, 96), darwin ? Ns(64, 72) : Ns(104, 112));
    }
}
