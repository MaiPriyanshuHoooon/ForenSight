using System.Collections.Concurrent;

namespace ForenSight.Core;

public enum FullDiskAccessStatus { Granted, Denied, Unknown }

/// <summary>macOS Full Disk Access preflight: a read-only listing of a TCC-protected folder; root does not bypass TCC.</summary>
public static class FullDiskAccess
{
    public const string SettingsUrl = "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles";

    public const string Warning =
        "Full Disk Access is OFF — Safari, browser profiles, Mail, Messages and other protected data will be missing from this scan. "
        + "Grant it to ForenSight.app itself (wherever it lives, e.g. the field SSD) in System Settings > Privacy & Security > Full Disk Access, then relaunch.";

    /// <summary>Disclosures (probe reads, settings launches) not yet in a footprint log; drained into the next scan's.</summary>
    private static readonly ConcurrentQueue<string> Pending = new();

    /// <summary>Queues a disclosure for the next <see cref="DrainInto"/>.</summary>
    public static void Disclose(string detail) => Pending.Enqueue(detail);

    /// <summary>Moves every queued disclosure into <paramref name="footprint"/>.</summary>
    public static void DrainInto(FootprintLog footprint)
    {
        while (Pending.TryDequeue(out var d)) footprint.Record(FootprintKind.Other, "scan", d);
    }

    /// <summary>Granted/Denied/Unknown for this process, always queuing what was read; non-macOS is Unknown and reads nothing.</summary>
    public static FullDiskAccessStatus Check()
    {
        if (!OperatingSystem.IsMacOS()) return FullDiskAccessStatus.Unknown;
        var (status, path) = Probe(OperatorHome());
        Disclose($"Full Disk Access preflight: read-only {(path.EndsWith("TCC.db") ? "open" : "directory listing")} of {path} -> {status}. "
                 + "Reading may update the folder's access time.");
        return status;
    }

    /// <summary>Lists ~/Library/Safari; falls back to opening the system TCC.db when that folder is absent.</summary>
    public static (FullDiskAccessStatus Status, string Path) Probe(string home)
    {
        var safari = Path.Combine(home, "Library", "Safari");
        // Opened directly, never File.Exists-gated: File.Exists reports a TCC denial as "absent".
        if (Directory.Exists(safari))
            return (Map(() => { using var e = Directory.EnumerateFileSystemEntries(safari).GetEnumerator(); e.MoveNext(); }), safari);
        return (ProbeTccDb(), TccDb);
    }

    public const string TccDb = "/Library/Application Support/com.apple.TCC/TCC.db";

    /// <summary>A 16-byte read of the system TCC.db, which only a Full Disk Access process can open.</summary>
    public static FullDiskAccessStatus ProbeTccDb() => Map(() =>
    {
        using var f = new FileStream(TccDb, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        Span<byte> buf = stackalloc byte[16];
        f.ReadExactly(buf[..Math.Min(16, (int)f.Length)]);
    });

    /// <summary>Success is Granted, a permission refusal is Denied, anything else (missing path, I/O) is Unknown.</summary>
    public static FullDiskAccessStatus Map(Action read)
    {
        try { read(); return FullDiskAccessStatus.Granted; }
        catch (UnauthorizedAccessException) { return FullDiskAccessStatus.Denied; }
        catch (Exception) { return FullDiskAccessStatus.Unknown; }
    }

    [System.Runtime.InteropServices.DllImport("libc", EntryPoint = "getpwnam")]
    private static extern IntPtr GetPwNam([System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.LPUTF8Str)] string name);

    // pw_dir from the directory service; struct passwd on 64-bit macOS puts pw_dir at offset 48.
    private static string? HomeOf(string user)
    {
        try
        {
            var p = GetPwNam(user);
            return p == IntPtr.Zero ? null : System.Runtime.InteropServices.Marshal.PtrToStringUTF8(System.Runtime.InteropServices.Marshal.ReadIntPtr(p, 48));
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException) { return null; }
    }

    // The invoking operator's home: SUDO_USER first (elevated), then HOME, then the platform's answer.
    private static string OperatorHome()
    {
        var user = Environment.GetEnvironmentVariable("SUDO_USER");
        if (Environment.IsPrivilegedProcess && !string.IsNullOrWhiteSpace(user) && user != "root"
            && HomeOf(user) is { } h && Directory.Exists(h)) return h;
        var home = Environment.GetEnvironmentVariable("HOME");
        return !string.IsNullOrWhiteSpace(home) ? home : Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
    }
}
