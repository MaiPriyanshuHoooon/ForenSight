using System.Runtime.InteropServices;

namespace ForenSight.Modules.Mobile;

/// <summary>
/// Finds the phone sidecar programs: Android platform-tools <c>adb</c> (Gateway #26 §5) and the
/// libimobiledevice tools (Gateway #27 §5). They ship unchanged on the tool medium under
/// <c>&lt;sidecar&gt;/mobile/adb/&lt;rid&gt;/</c> and <c>&lt;sidecar&gt;/mobile/libimobiledevice/&lt;rid&gt;/</c>
/// (gitignored binaries). When the medium carries none, a copy on the examiner's PATH is used, and the
/// caller discloses which file ran — the sidecar copy is preferred because its version is the one the
/// release was validated against.
/// </summary>
public static class MobileTools
{
    public const string AdbFolder = "adb";
    public const string LibimobiledeviceFolder = "libimobiledevice";

    /// <summary>win-x64, osx-arm64, osx-x64, linux-x64 or linux-arm64 — the per-OS sidecar folder name.</summary>
    public static string Rid
    {
        get
        {
            var os = OperatingSystem.IsWindows() ? "win" : OperatingSystem.IsMacOS() ? "osx" : "linux";
            var arch = RuntimeInformation.OSArchitecture == Architecture.Arm64 ? "arm64" : "x64";
            return os + "-" + arch;
        }
    }

    /// <summary>False only in the test assembly: in-process tests must reach the fakes, never a real adb/idevice* (and a real phone) on PATH.</summary>
    internal static bool SearchPath { get; set; } = true;

    /// <summary>Resolves <paramref name="tool"/> (e.g. "adb", "idevicebackup2"). Returns the full path and
    /// where it came from ("sidecar" / "PATH"), or null when neither has it.</summary>
    public static (string Path, string Origin)? Resolve(string sidecarBase, string folder, string tool)
    {
        var exe = OperatingSystem.IsWindows() ? tool + ".exe" : tool;
        foreach (var dir in new[]
                 {
                     Path.Combine(sidecarBase, "mobile", folder, Rid),
                     Path.Combine(sidecarBase, "mobile", folder),
                 })
        {
            var candidate = Path.Combine(dir, exe);
            if (File.Exists(candidate))
                return (candidate, "sidecar");
        }

        if (!SearchPath)
            return null;
        foreach (var dir in (Environment.GetEnvironmentVariable("PATH") ?? "").Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries))
        {
            try
            {
                var candidate = Path.Combine(dir, exe);
                if (File.Exists(candidate))
                    return (candidate, "PATH");
            }
            catch (ArgumentException) { /* a malformed PATH entry is not a tool */ }
        }
        return null;
    }

    /// <summary>A tool's stderr/stdout cut to 300 characters for a footprint line.</summary>
    internal static string Trim(string s) => s.Length <= 300 ? s.Trim() : s[..300].Trim() + "…";

    /// <summary>A tool's progress line ("[=====   ]  45% (1.2 MB/3.4 GB)", "[ 45%] generating …") as "45% · 1.2 MB of 3.4 GB"; null without a percentage.</summary>
    public static string? ProgressText(string line)
    {
        var pct = System.Text.RegularExpressions.Regex.Match(line, @"(\d{1,3})(?:\.\d+)?\s*%");
        if (!pct.Success)
            return null;
        var size = System.Text.RegularExpressions.Regex.Match(line, @"([\d.,]+\s*[KMGT]?i?B)\s*/\s*([\d.,]+\s*[KMGT]?i?B)");
        return pct.Groups[1].Value + "%" + (size.Success ? $" · {size.Groups[1].Value} of {size.Groups[2].Value}" : "");
    }

    /// <summary>Bytes as "523.4 MB" / "1.21 GB" for the live scan readout.</summary>
    public static string Size(long bytes) => bytes switch
    {
        >= 1L << 30 => $"{bytes / (double)(1L << 30):0.00} GB",
        >= 1L << 20 => $"{bytes / (double)(1L << 20):0.0} MB",
        _ => $"{bytes / 1024.0:0} KB",
    };

    /// <summary>Reports a folder's growth once a second as "{what}: {lead}120.4 MB copied · 1,234 files{tail}" until disposed.
    /// <paramref name="lead"/> carries a tool's own percentage, <paramref name="tail"/> the file it is on; either may return "".</summary>
    public static IDisposable ReportGrowth(string folder, string what, ForenSight.Core.ProgressBroadcaster progress, Func<string>? lead = null, Func<string>? tail = null)
    {
        var busy = 0;
        return new Timer(_ =>
        {
            // A tick still walking a large backup is not overlapped by the next one.
            if (Interlocked.Exchange(ref busy, 1) == 1)
                return;
            try
            {
                long bytes = 0, files = 0;
                foreach (var f in new DirectoryInfo(folder).EnumerateFiles("*", SearchOption.AllDirectories))
                {
                    bytes += f.Length;
                    files++;
                }
                progress.SetActivity($"{what}: {lead?.Invoke()}{Size(bytes)} copied · {files:N0} files{tail?.Invoke()}");
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { /* the next tick tries again */ }
            finally { Volatile.Write(ref busy, 0); }
        }, null, TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(1));
    }

    /// <summary>The operator-facing sentence for a tool that could not be found.</summary>
    public static string Missing(string tool, string folder) =>
        $"'{tool}' was not found on the tool medium (sidecar/mobile/{folder}/{Rid}/) or on this computer's PATH, " +
        "so this part of the phone scan could not run. This is a missing tool, NOT an empty phone.";
}
