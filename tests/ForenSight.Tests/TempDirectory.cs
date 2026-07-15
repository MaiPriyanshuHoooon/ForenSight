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
