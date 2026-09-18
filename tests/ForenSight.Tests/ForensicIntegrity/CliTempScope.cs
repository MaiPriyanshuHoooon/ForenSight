using System.Diagnostics;

namespace ForenSight.Tests.ForensicIntegrity;

/// <summary>
/// Gives one spawned `triage` child process a PRIVATE temp directory, instead of every
/// CLI-integrity fixture snapshotting the shared OS temp dir. The shared dir is not
/// deterministic — ANY process on the host (a browser, Spotlight, another `dotnet test`) can drop
/// an entry into it at any moment; the real failure that forced this fix was a macOS/WebKit dir
/// named "BlobRegistryFiles-aT8aDMP9" that ForenSight never wrote. Pointing the CHILD's own
/// TMPDIR/TEMP/TMP at a directory nothing else on the machine writes to removes that flakiness
/// AND sharpens the assertion: a genuine stray ForenSight write can no longer hide among
/// third-party temp noise. Do not revert this back to snapshotting Path.GetTempPath().
/// </summary>
internal sealed class CliTempScope : IDisposable
{
    public string Path { get; } =
        System.IO.Path.Combine(System.IO.Path.GetTempPath(), "forensight-clitmp-" + Guid.NewGuid().ToString("N"));

    public CliTempScope() => Directory.CreateDirectory(Path);

    /// <summary>Redirect the CHILD process's idea of "temp" — Path.GetTempPath() reads TMPDIR on
    /// Unix, TEMP/TMP on Windows — without touching the test host process's own environment.</summary>
    public void Apply(ProcessStartInfo psi)
    {
        psi.Environment["TMPDIR"] = Path;
        psi.Environment["TEMP"] = Path;
        psi.Environment["TMP"] = Path;
    }

    public void Dispose()
    {
        try { Directory.Delete(Path, recursive: true); }
        catch { /* best-effort cleanup of our own scratch dir */ }
    }
}
