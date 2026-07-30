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

    /// <summary>The upper-case drive letter of an absolute Windows path, or null if the target has
    /// none (a UNC path, or a non-Windows path) — raw access is addressed per-volume, so a target
    /// without a letter has no raw route.</summary>
    public static string? DriveLetter(string target)
    {
        var t = target.TrimStart();
        return t.Length >= 2 && char.IsLetter(t[0]) && t[1] == ':' ? char.ToUpperInvariant(t[0]).ToString() : null;
    }
}
