namespace ForenSight.Tests;

/// <summary>
/// A synthetic scratch directory scoped to one test, auto-deleted on Dispose. This is test
/// infrastructure, not "the target" — real collectors under test point at these directories
/// exactly as they would point at a mounted evidence volume, but the fixtures here are
/// generated fake files, never real case data.
/// </summary>
internal sealed class TempDirectory : IDisposable
{
    /// <summary>
    /// The ONE top-level temp entry the in-process tests are allowed to create.
    ///
    /// The CLI-integrity fixtures assert a scan leaves no new entry in the system temp dir — that is
    /// the zero-footprint guarantee, and it is checked by snapshotting that directory before and
    /// after the child `triage` process runs. Any test creating its own scratch dir there in parallel
    /// lands inside that snapshot and fails a fixture that did nothing wrong: the failures moved
    /// around the suite from run to run. Nesting every scratch dir under one stable, explicitly-named
    /// parent means the fixtures can ignore exactly that name (see SandboxName's use in each
    /// Snapshot… helper) without the blanket "forensight-*" filter that once blinded them to the
    /// tool's OWN leaked scratch dirs.
    /// </summary>
    public const string SandboxName = "forensight-test-sandbox";

    /// <summary>The sandbox's full path. Created on first use; left in place between tests, because
    /// its existence is what keeps it out of every before/after snapshot.</summary>
    public static string SandboxRoot { get; } = CreateSandbox();

    private static string CreateSandbox()
    {
        var root = System.IO.Path.Combine(System.IO.Path.GetTempPath(), SandboxName);
        Directory.CreateDirectory(root);
        return root;
    }

    public string Path { get; }

    public TempDirectory()
    {
        Path = System.IO.Path.Combine(SandboxRoot, "forensight-tests-" + Guid.NewGuid().ToString("N"));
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
