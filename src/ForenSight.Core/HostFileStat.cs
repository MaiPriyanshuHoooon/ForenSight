using System.Runtime.InteropServices;

namespace ForenSight.Core;

/// <summary>stat(2) on an OUTPUT-folder path for the hash manifest: device id and file type. Null = unknown (Windows, or a
/// libc without the plain stat symbol, e.g. glibc older than 2.33); callers then fall back to their name/size checks.</summary>
internal static class HostFileStat
{
    [DllImport("libc", EntryPoint = "stat", SetLastError = true)]
    private static extern int Stat(string path, byte[] buffer);

    [DllImport("libc", EntryPoint = "stat$INODE64", SetLastError = true)]
    private static extern int StatDarwinX64(string path, byte[] buffer);

    // glibc < 2.33 exports only __xstat(ver, path, buf); _STAT_VER is 1 on x86_64 and 0 on arm64, same struct layout.
    [DllImport("libc", EntryPoint = "__xstat", SetLastError = true)]
    private static extern int XStat(int version, string path, byte[] buffer);

    // st_dev is at offset 0 everywhere; st_mode is at 4 (Darwin, u16), 24 (Linux x86_64) or 16 (Linux arm64, generic layout).
    private static byte[]? Read(string path)
    {
        if (OperatingSystem.IsWindows())
            return null;
        var buffer = new byte[256];
        try
        {
            var rc = OperatingSystem.IsMacOS() && RuntimeInformation.ProcessArchitecture == Architecture.X64
                ? StatDarwinX64(path, buffer)
                : Stat(path, buffer);
            return rc == 0 ? buffer : null;
        }
        catch (EntryPointNotFoundException) when (OperatingSystem.IsLinux())
        {
            try
            {
                return XStat(RuntimeInformation.ProcessArchitecture == Architecture.X64 ? 1 : 0, path, buffer) == 0 ? buffer : null;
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
}
