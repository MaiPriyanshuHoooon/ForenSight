using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;

namespace ForenSight.Modules.Windows;

/// <summary>
/// Resolves a Windows path to the VOLUME that actually holds it, rather than to its drive letter.
///
/// Why this exists: NTFS lets a whole separate volume be mounted as a DIRECTORY on another volume
/// (<c>mountvol C:\evidence-mnt\ \\?\Volume{...}\</c>) — the standard way an examiner attaches seized
/// media without burning a drive letter. Every drive-letter comparison in this suite read
/// <c>C:\evidence-mnt</c> as "the C: volume", which on the VM (2026-08-15) meant a scan of a mounted
/// evidence disk opened a raw handle on the EXAMINER'S OWN BOOT DISK, emitted no host-rooted warning
/// at all, and probed LNK targets against the examiner's live filesystem — reporting
/// <c>exists</c>/<c>missing</c> verdicts about the examiner's machine as findings about the evidence.
/// A fabricated "missing" is a claim that the suspect deleted a file. Drive letters are not volume
/// identity; the volume GUID is.
///
/// <c>GetVolumePathNameW</c> walks a path up to its real mount root (following directory mount
/// points), and <c>GetVolumeNameForVolumeMountPointW</c> turns that root into the volume's stable
/// <c>\\?\Volume{GUID}\</c> name. Callers compare those names.
/// </summary>
internal static class WindowsVolumeIdentity
{
    [SupportedOSPlatform("windows")]
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetVolumePathNameW(string lpszFileName, StringBuilder lpszVolumePathName, uint cchBufferLength);

    [SupportedOSPlatform("windows")]
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetVolumeNameForVolumeMountPointW(string lpszVolumeMountPoint, StringBuilder lpszVolumeName, uint cchBufferLength);

    /// <summary>The <c>\\?\Volume{GUID}\</c> name of the volume holding <paramref name="path"/>, or
    /// null when it cannot be determined (not Windows, empty path, a UNC/network path, a path whose
    /// volume is gone). Never throws — an unresolvable volume is a normal shape here, and callers
    /// must treat null as "unknown", never as "same volume".</summary>
    public static string? TryGetVolumeGuidPath(string? path)
    {
        // Fully-qualified only. GetVolumePathNameW happily resolves a relative or drive-relative path
        // ("/tmp", "C:", "..\x") against the PROCESS'S CURRENT DIRECTORY, so a partial target would
        // silently report whatever volume the tool happens to be running from — the opposite of an
        // answer about the evidence. Callers fall back to the drive-letter comparison for those.
        if (string.IsNullOrWhiteSpace(path) || !OperatingSystem.IsWindows() || !Path.IsPathFullyQualified(path))
            return null;

        try
        {
            var mountRoot = new StringBuilder(1024);
            if (!GetVolumePathNameW(path, mountRoot, (uint)mountRoot.Capacity))
                return null;

            var root = mountRoot.ToString();
            if (root.Length == 0)
                return null;
            if (!root.EndsWith('\\'))
                root += '\\'; // the API demands a trailing separator on the mount point

            var volumeName = new StringBuilder(1024);
            return GetVolumeNameForVolumeMountPointW(root, volumeName, (uint)volumeName.Capacity)
                ? volumeName.ToString()
                : null;
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or ArgumentException)
        {
            return null;
        }
    }

    /// <summary>True only when both paths provably sit on the SAME volume. Unknown on either side is
    /// false: for every caller here the safe answer is "treat the target as foreign media", which
    /// degrades to a disclosure, while a wrong "true" fabricates evidence about the examiner's own
    /// machine.</summary>
    public static bool OnSameVolume(string? a, string? b)
    {
        var volumeA = TryGetVolumeGuidPath(a);
        return volumeA is not null
            && string.Equals(volumeA, TryGetVolumeGuidPath(b), StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Tri-state sibling of <see cref="OnSameVolume"/> for a caller that must DISCLOSE
    /// "undeterminable" as its own state rather than collapse it into false (Gateway #15 W8 security
    /// finding F1, modelled on <c>MemoryAcquirerRunner</c>'s private cross-platform same-volume check —
    /// this is the Windows-only sibling, for Windows-only callers that don't need that class's Unix
    /// mount-point fallback). null means either path's volume could not be resolved; true/false only
    /// when BOTH resolve.</summary>
    public static bool? OnSameVolumeOrNull(string? a, string? b)
    {
        var volumeA = TryGetVolumeGuidPath(a);
        var volumeB = TryGetVolumeGuidPath(b);
        return volumeA is null || volumeB is null
            ? null
            : string.Equals(volumeA, volumeB, StringComparison.OrdinalIgnoreCase);
    }
}
