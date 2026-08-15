namespace ForenSight.Tests;

/// <summary>
/// A synthetic scratch directory scoped to one test, auto-deleted on Dispose. This is test
/// infrastructure, not "the target" — real collectors under test point at these directories
/// exactly as they would point at a mounted evidence volume, but the fixtures here are
/// generated fake files, never real case data.
/// </summary>
internal sealed class TempDirectory : IDisposable
{
    public string Path { get; }

    public TempDirectory()
    {
        Path = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "forensight-tests-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(Path);
    }

    public void Dispose()
    {
        try { Directory.Delete(Path, recursive: true); }
        catch { /* best-effort cleanup of our own scratch dir */ }
    }
}

/// <summary>Share-permissive fixture reads, mirroring how production reads a target file.</summary>
internal static class TestFile
{
    // File.ReadAllBytes opens with FileShare.Read, declaring it tolerates no writers — so on Windows it is refused whenever a fixture deliberately holds the DB open (a live browser). Unix never enforced this, which is why these reads passed there.
    public static byte[] ReadAllBytesShared(string path)
    {
        using var s = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        using var ms = new MemoryStream();
        s.CopyTo(ms);
        return ms.ToArray();
    }
}
