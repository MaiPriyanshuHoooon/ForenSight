namespace ForenSight.Modules.Linux;

// Gateway #21 §7 Q3: overlayfs whiteouts are char devices (major/minor 0/0) named for the deleted file.
// BCL-only heuristic (no lstat P/Invoke): not a dir/symlink, 0-length, and File.OpenRead fails.
internal static class LinuxWhiteoutDetector
{
    // Measured on the real seeded whiteouts: File.OpenRead throws IOException "No such device or
    // address" — errno ENXIO (6), not ENODEV. .NET puts the raw errno in HResult on Unix.
    private const int Enxio = 6;
    private const int Enodev = 19;

    public static bool LooksLikeWhiteout(string path)
    {
        try
        {
            var attrs = File.GetAttributes(path);
            if (attrs.HasFlag(FileAttributes.Directory) || attrs.HasFlag(FileAttributes.ReparsePoint))
                return false;
            if (new FileInfo(path).Length != 0)
                return false;
            using var _ = File.OpenRead(path);
            return false; // opened fine -> a genuine empty regular file, not a whiteout
        }
        catch (IOException ex) when (ex.HResult is Enxio or Enodev)
        {
            return true;
        }
        catch (IOException)
        {
            return false; // some other I/O error — never call an unexplained failure a deletion record
        }
        catch (UnauthorizedAccessException)
        {
            return false; // permission denial is not evidence of a whiteout
        }
    }
}
