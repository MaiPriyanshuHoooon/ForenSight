namespace ForenSight.Modules.Common;

/// <summary>
/// The two primitives every raw-volume consumer needs alongside <see cref="NtfsBootSector"/>:
/// a bounded positional read, and resolving a target path to its drive letter. Shared by
/// <see cref="ForenSight.Modules.Crossplatform.MftDeletedCollector"/> and
/// <see cref="ForenSight.Modules.Windows.WindowsRawVolumeReader"/> — they were duplicated
/// verbatim before, which is exactly the drift this file exists to stop.
/// </summary>
internal static class RawVolume
{
    /// <summary>Read exactly <paramref name="count"/> bytes at <paramref name="offset"/>. Returns
    /// null if nothing could be read (seek past end of volume, I/O error), or a short buffer at the
    /// end of the volume. Never throws — a raw volume is untrusted, unreliable territory.</summary>
    public static byte[]? ReadAt(Stream s, long offset, int count)
    {
        try
        {
            s.Seek(offset, SeekOrigin.Begin);
            var buf = new byte[count];
            int read = 0;
            while (read < count)
            {
                int n = s.Read(buf, read, count - read);
                if (n == 0)
                    return read == 0 ? null : buf; // short read at end of volume
                read += n;
            }
            return buf;
        }
        catch (Exception ex) when (ex is IOException or ArgumentException) { return null; }
    }

    /// <summary>The raw DEVICE path to open for the volume actually holding <paramref name="target"/>, or
    /// null when it has no local volume (a UNC path). Prefers the volume GUID device over the drive letter:
    /// NTFS lets a whole separate volume be mounted as a DIRECTORY, so 'C:\evidence-mnt' spells "C:" while
    /// being a different disk — deriving \\.\C: from it opened a raw handle on the EXAMINER'S OWN BOOT DISK
    /// and served its bytes as the evidence's (VM, 2026-08-15, #15-10). Every caller that opens a raw volume
    /// goes through here so the two routes cannot drift apart again.</summary>
    public static string? DevicePath(string target) =>
        ForenSight.Modules.Windows.WindowsVolumeIdentity.TryGetVolumeGuidPath(target)?.TrimEnd('\\')
        ?? (DriveLetter(target) is { } drive ? $@"\\.\{drive}:" : null);

    /// <summary>The upper-case drive letter of an absolute Windows path, or null if the target has
    /// none (a UNC path, or a non-Windows path) — raw access is addressed per-volume, so a target
    /// without a letter has no raw route.</summary>
    public static string? DriveLetter(string target)
    {
        var t = target.TrimStart();
        return t.Length >= 2 && char.IsLetter(t[0]) && t[1] == ':' ? char.ToUpperInvariant(t[0]).ToString() : null;
    }
}
