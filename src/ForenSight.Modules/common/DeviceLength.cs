using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Microsoft.Win32.SafeHandles;

namespace ForenSight.Modules.Common;

/// <summary>
/// A raw block device's byte length, when the OS answers neither <see cref="Stream.Length"/> nor
/// <c>Seek(0, SeekOrigin.End)</c> (real character/block devices on every OS this ships to — measured
/// gap and fix history in docs/PLAN-ALLOCATION-MAP-NTFS-EXT4.md §4.11). Runtime-OS gated; returns -1 on
/// ANY failure (wrong platform, no handle, the ioctl itself failing) rather than throw — "length
/// unknown" is a legitimate result every caller must already degrade on.
/// </summary>
internal static class DeviceLength
{
    /// <summary>On Windows the disk ioctl first (it alone gives a volume's own length); elsewhere Stream.Length, then Seek(End), then the OS's own ioctl —
    /// via <paramref name="s"/>'s file handle directly, or, for a stream that wraps one (a device opened
    /// through <see cref="AlignedDeviceStream"/>), its inner handle. -1 when none of the three answer.</summary>
    public static long Probe(Stream s) => Probe(s, out _);

    /// <summary>Same as <see cref="Probe(Stream)"/>, plus <paramref name="source"/> naming which of the
    /// three answered (N4, security audit 2026-09-29) — "size not reported by the device" alone does not
    /// tell an investigator whether that number came from the OS's own filesystem metadata or a raw ioctl
    /// that could itself be lying about a tampered device.</summary>
    public static long Probe(Stream s, out string source)
    {
        // Windows first: .NET's Stream.Length on a volume handle reports the whole DISK's capacity (real laptop, 2026-09-30).
        if (OperatingSystem.IsWindows() && HandleOf(s) is { IsInvalid: false } wh)
        {
            try { long v = WindowsDiskLength(wh); if (v > 0) { source = "Windows ioctl (IOCTL_DISK_GET_LENGTH_INFO)"; return v; } }
            catch (Exception) { /* not a device (an image file): fall through to Stream.Length */ }
        }
        try { if (s.Length > 0) { source = "Stream.Length"; return s.Length; } } catch (Exception ex) when (ex is IOException or NotSupportedException) { }
        try { long end = s.Seek(0, SeekOrigin.End); if (end > 0) { source = "Seek(0, SeekOrigin.End)"; return end; } } catch (Exception ex) when (ex is IOException or NotSupportedException) { }

        var handle = HandleOf(s);
        if (handle is not null && !handle.IsInvalid)
        {
            try
            {
                if (OperatingSystem.IsMacOS())
                { long v = MacOsBlockDeviceLength(handle); if (v > 0) { source = "macOS ioctl (DKIOCGETBLOCKSIZE + DKIOCGETBLOCKCOUNT)"; return v; } }
                if (OperatingSystem.IsLinux())
                { long v = LinuxBlockDeviceLength(handle); if (v > 0) { source = "Linux ioctl (BLKGETSIZE64)"; return v; } }
                if (OperatingSystem.IsWindows())
                { long v = WindowsDiskLength(handle); if (v > 0) { source = "Windows ioctl (IOCTL_DISK_GET_LENGTH_INFO)"; return v; } }
            }
            catch (Exception) { /* an ioctl that throws is still "length unknown", never a crash */ }
        }
        source = "not reported by the device";
        return -1;
    }

    /// <summary>True when the handle answers the OS's block-device size ioctl, which a regular file never does. Lets callers tell a device node from an image file without a stat().</summary>
    public static bool IsBlockDevice(SafeFileHandle handle)
    {
        try
        {
            if (OperatingSystem.IsMacOS()) return MacOsBlockDeviceLength(handle) > 0;
            if (OperatingSystem.IsLinux()) return LinuxBlockDeviceLength(handle) > 0;
        }
        catch (Exception) { /* an ioctl that throws means "not provably a device" */ }
        return false;
    }

    private static SafeFileHandle? HandleOf(Stream s) => s switch
    {
        FileStream fs => fs.SafeFileHandle,
        AlignedDeviceStream ads => ads.SafeFileHandle,
        _ => null,
    };

    // ---- macOS: ioctl(fd, DKIOCGETBLOCKSIZE, &u32) then ioctl(fd, DKIOCGETBLOCKCOUNT, &u64) ----------
    // Constants verified by compiling a probe against this host's own <sys/disk.h>, not by eye.
    // ioctl is variadic and darwin-arm64 needs the padded call below to place the arg correctly on the
    // stack — real crash, real fix, real proof, all recorded in docs/PLAN-ALLOCATION-MAP-NTFS-EXT4.md §4.11.

    // internal (not private): lets a test call this directly against a REGULAR file's handle — Probe()
    // itself never reaches here for one, since Stream.Length already answers first.
    [SupportedOSPlatform("macos")]
    internal static long MacOsBlockDeviceLength(SafeFileHandle handle)
    {
        const ulong DKIOCGETBLOCKSIZE = 0x40046418;
        const ulong DKIOCGETBLOCKCOUNT = 0x40086419;

        // One 8-byte buffer for BOTH requests, even though DKIOCGETBLOCKSIZE only writes a u32 into it —
        // a mis-sized kernel write then still lands fully inside the buffer, never past it.
        ulong blockSizeBuf = 0;
        ulong blockCount = 0;
        if (Ioctl(handle, DKIOCGETBLOCKSIZE, ref blockSizeBuf) != 0) return -1;
        if (Ioctl(handle, DKIOCGETBLOCKCOUNT, ref blockCount) != 0) return -1;
        uint blockSize = (uint)blockSizeBuf; // low 32 bits — DKIOCGETBLOCKSIZE's actual output width
        if (blockSize == 0 || blockCount == 0) return -1;
        return checked((long)(blockSize * blockCount));
    }

    // ---- Linux: ioctl(fd, BLKGETSIZE64, &u64) ----------------------------------------------------
    // BLKGETSIZE64 = _IOR(0x12,114,size_t) = 0x80081272 on every 64-bit kernel (size_t is 8 bytes) —
    // the only case this codebase ships to. Same native "ioctl" entry point as macOS above, and the SAME
    // plain (unpadded) call — Linux's SysV/AAPCS ABI passes variadic args exactly like fixed ones on
    // both x64 and arm64, so the darwin-arm64 crash above does not apply here.

    // internal (not private): same reason as MacOsBlockDeviceLength above.
    [SupportedOSPlatform("linux")]
    internal static long LinuxBlockDeviceLength(SafeFileHandle handle)
    {
        const ulong BLKGETSIZE64 = 0x80081272;
        ulong bytes = 0;
        if (Ioctl(handle, BLKGETSIZE64, ref bytes) != 0) return -1;
        return bytes == 0 ? -1 : checked((long)bytes);
    }

    // Single 8-byte-buffer ioctl, gated per call so darwin-arm64 alone takes the padded path (the
    // dummy args are plain 0 — ioctl never reads x2..x7 for a single-variadic-arg call; they exist only
    // to occupy registers and push the real pointer arg onto the stack).
    private static int Ioctl(SafeFileHandle fd, ulong request, ref ulong arg) =>
        OperatingSystem.IsMacOS() && RuntimeInformation.ProcessArchitecture == Architecture.Arm64
            ? IoctlDarwinArm64Variadic(fd, request, 0, 0, 0, 0, 0, 0, ref arg)
            : IoctlDirect(fd, request, ref arg);

    // "libc" resolves correctly on both macOS and Linux (matches ReadOnlyOpen's O_NOATIME open() and
    // LinuxDeletedCollector's existing DllImport("libc") calls).
    [DllImport("libc", EntryPoint = "ioctl")]
    private static extern int IoctlDirect(SafeFileHandle fd, ulong request, ref ulong arg);

    // The darwin-arm64-only padded form: fd(x0), request(x1), six dummy longs(x2..x7), arg(stack [sp+0]).
    [DllImport("libc", EntryPoint = "ioctl")]
    private static extern int IoctlDarwinArm64Variadic(SafeFileHandle fd, ulong request,
        long pad2, long pad3, long pad4, long pad5, long pad6, long pad7, ref ulong arg);

    // ---- Windows: DeviceIoControl(IOCTL_DISK_GET_LENGTH_INFO) ------------------------------------
    // IOCTL_DISK_GET_LENGTH_INFO = CTL_CODE(FILE_DEVICE_DISK=7, 0x17, METHOD_BUFFERED, FILE_READ_ACCESS=1)
    //   = (7<<16)|(1<<14)|(0x17<<2)|0 = 0x0007405C, per <winioctl.h>'s CTL_CODE macro (verified by
    // hand-deriving the macro, unconfirmed against a compiled Windows header — no Windows host here).
    // Output is GET_LENGTH_INFORMATION { LARGE_INTEGER Length; }, a single i64 — DeviceIoControl's
    // byte[]-buffer shape matches StorageMediaProbe's existing Windows P/Invoke declaration exactly.

    // internal (not private): same reason as MacOsBlockDeviceLength above.
    [SupportedOSPlatform("windows")]
    internal static long WindowsDiskLength(SafeFileHandle handle)
    {
        const uint IOCTL_DISK_GET_LENGTH_INFO = 0x0007405C;
        var outBuf = new byte[8];
        if (!DeviceIoControl(handle, IOCTL_DISK_GET_LENGTH_INFO, null, 0, outBuf, outBuf.Length, out var returned, IntPtr.Zero) || returned < 8)
            return -1;
        long length = BitConverter.ToInt64(outBuf, 0);
        return length <= 0 ? -1 : length;
    }

    [DllImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DeviceIoControl(SafeFileHandle hDevice, uint dwIoControlCode, byte[]? lpInBuffer, int nInBufferSize,
        byte[] lpOutBuffer, int nOutBufferSize, out int lpBytesReturned, IntPtr lpOverlapped);
}
