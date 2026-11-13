namespace ForenSight.Modules.Common;

internal static class AppleDouble
{
    // "._x" whose real sibling "x" exists is filesystem machinery; an orphan is kept (may be the only trace x existed).
    public static bool IsTwinOfExistingFile(string path)
    {
        var name = Path.GetFileName(path);
        var dir = Path.GetDirectoryName(path);
        if (dir is null || name.Length <= 2 || !name.StartsWith("._", StringComparison.Ordinal))
            return false;
        try { return File.Exists(Path.Combine(dir, name[2..])); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return false; }
    }
}
