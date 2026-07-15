using System.Diagnostics;
using System.Globalization;

namespace ForenSight.Tests.ForensicIntegrity;

/// <summary>
/// A point-in-time size + atime/mtime/ctime snapshot of one file, read via the platform's
/// own `stat` binary (not .NET's File.GetXxxTimeUtc) so the check is independent of any
/// quirks in how the BCL maps its CreationTime/LastAccessTime properties to the underlying
/// OS timestamp fields (notably: .NET's "CreationTime" is NOT the same thing as Unix ctime
/// — ctime is last-metadata-change time, which has no direct BCL property). This is test
/// infrastructure only; it reads metadata of synthetic fixture files, never target evidence.
/// </summary>
public sealed record FileStat(long SizeBytes, long AtimeEpoch, long MtimeEpoch, long CtimeEpoch)
{
    public static FileStat Capture(string path)
    {
        if (OperatingSystem.IsMacOS())
        {
            // BSD stat: %z size, %a atime, %m mtime, %c ctime (all epoch seconds).
            var parts = RunStat("/usr/bin/stat", "-f", "%z|%a|%m|%c", path).Split('|');
            return Parse(parts);
        }

        if (OperatingSystem.IsLinux())
        {
            // GNU stat: %s size, %X atime, %Y mtime, %Z ctime (all epoch seconds).
            var parts = RunStat("/usr/bin/stat", "-c", "%s|%X|%Y|%Z", path).Split('|');
            return Parse(parts);
        }

        // Windows fallback: no ctime concept; use BCL times (atime is frequently
        // coalesced/deferred by NTFS regardless, mtime is authoritative).
        var info = new FileInfo(path);
        return new FileStat(info.Length,
            ToEpoch(info.LastAccessTimeUtc), ToEpoch(info.LastWriteTimeUtc), ToEpoch(info.LastWriteTimeUtc));
    }

    private static FileStat Parse(string[] p) => new(
        long.Parse(p[0], CultureInfo.InvariantCulture),
        long.Parse(p[1], CultureInfo.InvariantCulture),
        long.Parse(p[2], CultureInfo.InvariantCulture),
        long.Parse(p[3], CultureInfo.InvariantCulture));

    private static long ToEpoch(DateTime utc) => (long)(utc - DateTime.UnixEpoch).TotalSeconds;

    private static string RunStat(string fileName, params string[] args)
    {
        var psi = new ProcessStartInfo(fileName)
        {
            RedirectStandardOutput = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        foreach (var a in args)
            psi.ArgumentList.Add(a);

        using var proc = Process.Start(psi)!;
        var stdout = proc.StandardOutput.ReadToEnd();
        proc.WaitForExit();
        return stdout.Trim();
    }
}
