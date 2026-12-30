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
    private const int O_NONBLOCK = 0x800;
    private const int O_NOATIME = 0x40000;
    private const int O_CLOEXEC = 0x80000;
    private const uint S_IFDIR = 0x4000;
    private const uint S_IFREG = 0x8000;

    private sealed class Scope { public long Count; public Scope? Parent; }

    private static long _noAtimeFallbackCount;
    private static readonly AsyncLocal<Scope?> Current = new();

    /// <summary>Process-wide count of reads that fell back to a normal (atime-updating) open. Per-module disclosure uses <see cref="BeginFallbackScope"/>; modules run in parallel, so a delta of this global misattributes.</summary>
    public static long NoAtimeFallbackCount => Interlocked.Read(ref _noAtimeFallbackCount);

    /// <summary>Counts one fallback open against the process total and every enclosing module scope.</summary>
    internal static void NoteFallback()
    {
        Interlocked.Increment(ref _noAtimeFallbackCount);
        for (var s = Current.Value; s is not null; s = s.Parent)
            Interlocked.Increment(ref s.Count);
    }

    /// <summary>Per-module counter: fallbacks by this async flow (and the tasks it starts) are disclosed on Dispose, even when the module threw or was cancelled.</summary>
    public readonly struct FallbackScope : IDisposable
    {
        private readonly ForenSight.Core.FootprintLog _footprint;
        private readonly string _moduleId;
        private readonly Scope _scope;
        private readonly Scope? _previous;

        internal FallbackScope(ForenSight.Core.FootprintLog footprint, string moduleId)
        {
            _footprint = footprint;
            _moduleId = moduleId;
            _previous = Current.Value;
            _scope = new Scope { Parent = _previous };
            Current.Value = _scope;
        }

        /// <summary>Fallbacks counted inside this scope so far.</summary>
        public long Count => Interlocked.Read(ref _scope.Count);

        public void Dispose()
        {
            Current.Value = _previous;
            var n = Count;
            if (OperatingSystem.IsLinux() && n > 0)
                _footprint.Record(ForenSight.Core.FootprintKind.Other, _moduleId,
                    $"{n:N0} file(s) this run fell back to a normal open because the O_NOATIME open was refused (the process neither owns the file nor holds CAP_FOWNER, or the filesystem rejects the flag). Their access time may have been updated under relatime.");
        }
    }

    public static FallbackScope BeginFallbackScope(ForenSight.Core.FootprintLog footprint, string moduleId) => new(footprint, moduleId);

    /// <summary>
    /// Opens <paramref name="path"/> for a read-only, share-everything read (matching every existing
    /// call site's <c>FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete</c>).
    /// On Linux this goes through O_NOATIME; on any other OS, or if O_NOATIME is refused, it is a
    /// plain open. Throws exactly what a plain FileStream open would (IOException/UnauthorizedAccessException)
    /// — callers keep their existing catch clauses.
    /// </summary>
    public static FileStream Open(string path) => Open(path, out _);

    /// <summary>As <see cref="Open(string)"/>; <paramref name="fellBack"/> is true when O_NOATIME failed and a plain open succeeded.</summary>
    public static FileStream Open(string path, out bool fellBack)
    {
        fellBack = false;
        if (OperatingSystem.IsLinux())
        {
            // O_NONBLOCK so a FIFO cannot hang the open; it is inert on regular files, so nothing to clear afterwards.
            var fd = open(path, O_RDONLY | O_NOATIME | O_CLOEXEC | O_NONBLOCK, 0);
            if (fd < 0)
            {
                // Any O_NOATIME failure (EPERM, an fs that rejects the flag): retry plain; if that fails too, File.* below throws its own exception.
                fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK, 0);
                if (fd >= 0)
                {
                    fellBack = true;
                    NoteFallback();
                }
            }
            if (fd >= 0)
                return FromFd(path, fd);
        }

        // macOS: opening a FIFO waits forever for a writer, so anything that is not a regular file is refused before the open. A raw disk (/dev/rdiskN) is read by carving.
        if (OperatingSystem.IsMacOS() && !path.StartsWith("/dev/", StringComparison.Ordinal) && ForenSight.Core.HostFileStat.IsRegularFile(path) == false && !Directory.Exists(path))
            throw new IOException($"'{path}' is not a regular file (FIFO or socket); not read.");
        return new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
    }

    // Refuses non-regular files with the exception type File.* would throw, and never leaks the fd.
    private static FileStream FromFd(string path, int fd)
    {
        var handle = new SafeFileHandle((IntPtr)fd, ownsHandle: true);
        try
        {
            switch (UnlockedFileReader.FdFileType(fd))
            {
                case S_IFREG or null: break;
                case S_IFDIR: throw new UnauthorizedAccessException($"Access to '{path}' is denied (it is a directory).");
                default: throw new IOException($"'{path}' is not a regular file (FIFO, socket or device); not read.");
            }
            return new FileStream(handle, FileAccess.Read);
        }
        catch
        {
            handle.Dispose();
            throw;
        }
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

    /// <summary>Runs <paramref name="run"/> and discloses any atime-fallback reads it caused (also when it throws or is cancelled).</summary>
    public static async Task<T> WithFallbackDisclosure<T>(ForenSight.Core.FootprintLog footprint, string moduleId, Func<Task<T>> run)
    {
        using var scope = BeginFallbackScope(footprint, moduleId);
        return await run();
    }

    [DllImport("libc", SetLastError = true, CharSet = CharSet.Ansi)]
    private static extern int open(string pathname, int flags, int mode);
}
