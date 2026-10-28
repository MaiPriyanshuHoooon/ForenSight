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

    /// <summary>The operator-facing sentence for a tool that could not be found.</summary>
    public static string Missing(string tool, string folder) =>
        $"'{tool}' was not found on the tool medium (sidecar/mobile/{folder}/{Rid}/) or on this computer's PATH, " +
        "so this part of the phone scan could not run. This is a missing tool, NOT an empty phone.";
}
