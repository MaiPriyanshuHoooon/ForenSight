using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace ForenSight.Modules.Common;

/// <summary>
/// Shared read-only file open for every collector that reads a TARGET file's bytes (header sniff,
/// hash, zip/office/PDF extraction). CLAUDE.md's "no timestamp mutation" rule is not free on
/// Linux: relatime updates atime on a read whenever atime &lt;= mtime, atime &lt;= ctime, or atime is
/// more than 24h old — i.e. on almost every file a forensic sweep actually cares about. This opens
/// with O_NOATIME so the read never touches atime, falling back to a normal open (and counting the
/// fallback for disclosure) when the process does not own the file and lacks CAP_FOWNER — the one
/// case the kernel refuses O_NOATIME outright (EPERM).
///
/// macOS and Windows have no O_NOATIME equivalent: macOS callers must use a plain FileStream open
/// (see FileCategoryEngine's disclosure) and Windows relies on NtfsDisableLastAccessUpdate.
/// </summary>
internal static class ReadOnlyOpen
{
    // From asm-generic/fcntl.h — identical on x86-64 and arm64 (both use the asm-generic values;
    // neither arch defines its own O_NOATIME/O_CLOEXEC).
    private const int O_RDONLY = 0x0;
    private const int O_NOATIME = 0x40000;
    private const int O_CLOEXEC = 0x80000;
    private const int EPERM = 1;

    private static long _noAtimeFallbackCount;

    /// <summary>Count of reads that fell back to a normal (atime-updating) open because the process
    /// lacked ownership/CAP_FOWNER. Surfaced in the module's footprint disclosure.</summary>
    public static long NoAtimeFallbackCount => Interlocked.Read(ref _noAtimeFallbackCount);

    /// <summary>
    /// Opens <paramref name="path"/> for a read-only, share-everything read (matching every existing
    /// call site's <c>FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete</c>).
    /// On Linux this goes through O_NOATIME; on any other OS, or if O_NOATIME is refused, it is a
    /// plain <see cref="FileStream"/> open. Throws exactly what a plain FileStream open would
    /// (IOException/UnauthorizedAccessException) — callers keep their existing catch clauses.
    /// </summary>
    public static FileStream Open(string path)
    {
        if (OperatingSystem.IsLinux())
        {
            var fd = open(path, O_RDONLY | O_NOATIME | O_CLOEXEC, 0);
            if (fd >= 0)
                return new FileStream(new SafeFileHandle((IntPtr)fd, ownsHandle: true), FileAccess.Read);

            if (Marshal.GetLastPInvokeError() == EPERM)
                Interlocked.Increment(ref _noAtimeFallbackCount);
            // Any other errno (ENOENT, EACCES, …) — let the normal open surface its own exception.
        }

        return new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
    }

    /// <summary>Lazy line reader over <see cref="Open"/>; opens eagerly so open errors throw at the call like File.ReadLines. Single-pass.</summary>
    public static IEnumerable<string> ReadLines(string path) => Lines(new StreamReader(Open(path)));

    private static IEnumerable<string> Lines(StreamReader reader)
    {
        using (reader)
            while (reader.ReadLine() is { } line)
                yield return line;
    }

    public static string[] ReadAllLines(string path) => ReadLines(path).ToArray();

    public static string ReadAllText(string path)
    {
        using var reader = new StreamReader(Open(path));
        return reader.ReadToEnd();
    }

    public static byte[] ReadAllBytes(string path)
    {
        using var stream = Open(path);
        using var ms = new MemoryStream();
        stream.CopyTo(ms);
        return ms.ToArray();
    }

    /// <summary>Records one footprint line when reads since <paramref name="before"/> fell back to an atime-updating open (Linux only).</summary>
    public static void RecordFallbackDisclosure(ForenSight.Core.FootprintLog footprint, string moduleId, long before)
    {
        var n = NoAtimeFallbackCount - before;
        if (OperatingSystem.IsLinux() && n > 0)
            footprint.Record(ForenSight.Core.FootprintKind.Other, moduleId,
                $"{n:N0} file(s) this run fell back to a normal open because the process lacked ownership or CAP_FOWNER (O_NOATIME refused). Their access time may have been updated under relatime.");
    }

    /// <summary>Runs <paramref name="run"/> and discloses any atime-fallback reads it caused.</summary>
    public static async Task<T> WithFallbackDisclosure<T>(ForenSight.Core.FootprintLog footprint, string moduleId, Func<Task<T>> run)
    {
        var before = NoAtimeFallbackCount;
        var result = await run();
        RecordFallbackDisclosure(footprint, moduleId, before);
        return result;
    }

    [DllImport("libc", SetLastError = true, CharSet = CharSet.Ansi)]
    private static extern int open(string pathname, int flags, int mode);
}
