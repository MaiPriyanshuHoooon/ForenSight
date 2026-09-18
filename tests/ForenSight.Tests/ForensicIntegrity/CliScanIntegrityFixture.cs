using System.Diagnostics;
using Xunit;

namespace ForenSight.Tests.ForensicIntegrity;

/// <summary>
/// Runs `triage scan --module crossplatform.osmetrics` ONCE, out-of-process, against a
/// synthetic target directory, and snapshots everything the integrity tests need
/// before/after: the target directory's file list + size + atime/mtime/ctime, and the
/// top-level contents of the OS temp dir + the process's working directory (to catch a
/// stray log file written anywhere other than the declared --output directory).
///
/// One shared, expensive (real system_profiler/dscl/netstat/mount/security child-process
/// calls) run backing three separate test-class assertions (IClassFixture) — ponytail:
/// don't pay the ~seconds-to-tens-of-seconds CLI cost three times for three independent
/// checks over the same run.
/// </summary>
public sealed class CliScanIntegrityFixture : IAsyncLifetime
{
    private readonly string _scratchRoot =
        Path.Combine(Path.GetTempPath(), "forensight-integrity-" + Guid.NewGuid().ToString("N"));

    // See CliTempScope's doc: scopes the OuterTemp assertion to a dir only this fixture's child
    // process can write to, instead of the shared, nondeterministic OS temp dir.
    private readonly CliTempScope _cliTempScope = new();

    /// <summary>The private temp dir the spawned CLI was given; what the outer-temp assertion
    /// actually watches, so a failure message names the directory it really checked.</summary>
    public string CliTempDir => _cliTempScope.Path;

    public string TargetDir { get; private set; } = null!;
    public string OutputDir { get; private set; } = null!;
    public IReadOnlyList<string> SyntheticFiles { get; private set; } = Array.Empty<string>();

    public IReadOnlyDictionary<string, FileStat> TargetBefore { get; private set; } = null!;
    public IReadOnlyDictionary<string, FileStat> TargetAfter { get; private set; } = null!;

    public IReadOnlySet<string> OuterTempBefore { get; private set; } = null!;
    public IReadOnlySet<string> OuterTempAfter { get; private set; } = null!;

    public IReadOnlySet<string> WorkingDirBefore { get; private set; } = null!;
    public IReadOnlySet<string> WorkingDirAfter { get; private set; } = null!;
    public string WorkingDir { get; private set; } = null!;

    public int ExitCode { get; private set; }
    public string StdOut { get; private set; } = "";
    public string StdErr { get; private set; } = "";

    // §15 launch gate: the CLI now refuses to run any module without a valid licence. Mint one bound to
    // this host in the scratch root (off the target and off --output, so integrity assertions are
    // unaffected) and pass it via --license.
    private string _licensePath = null!;

    public async Task InitializeAsync()
    {
        TargetDir = Path.Combine(_scratchRoot, "target");
        OutputDir = CaseOutput.Folder(_scratchRoot, "output");
        Directory.CreateDirectory(TargetDir);
        Directory.CreateDirectory(OutputDir);

        // Synthetic fixture files only — no real case data (test-engineer mandate).
        var evidenceTxt = Path.Combine(TargetDir, "evidence.txt");
        var notesMd = Path.Combine(TargetDir, "notes.md");
        var subDir = Path.Combine(TargetDir, "sub");
        Directory.CreateDirectory(subDir);
        var dataBin = Path.Combine(subDir, "data.bin");

        await File.WriteAllTextAsync(evidenceTxt, "synthetic fixture content, not real evidence\n");
        await File.WriteAllTextAsync(notesMd, "# synthetic notes\nline two\n");
        await File.WriteAllBytesAsync(dataBin, new byte[] { 0x01, 0x02, 0x03, 0x04, 0x05 });

        SyntheticFiles = new[] { evidenceTxt, notesMd, dataBin };

        // Let filesystem timestamp granularity settle before the "before" snapshot so the
        // scan itself (not fixture creation) is what the "after" snapshot is measured against.
        await Task.Delay(1100);

        TargetBefore = CaptureTargetSnapshot();

        _licensePath = await DevLicense.IssueAsync(Path.Combine(_scratchRoot, "test.forensight"));

        var triageDllPath = FindTriageDll();
        WorkingDir = Path.GetDirectoryName(triageDllPath)!;
        OuterTempBefore = SnapshotTopLevel(_cliTempScope.Path);
        WorkingDirBefore = SnapshotTopLevel(WorkingDir);

        (ExitCode, StdOut, StdErr) = await RunCliAsync(triageDllPath);

        TargetAfter = CaptureTargetSnapshot();
        OuterTempAfter = SnapshotTopLevel(_cliTempScope.Path);
        WorkingDirAfter = SnapshotTopLevel(WorkingDir);
    }

    public Task DisposeAsync()
    {
        try { Directory.Delete(_scratchRoot, recursive: true); }
        catch { /* best-effort cleanup of our own scratch dir */ }
        _cliTempScope.Dispose();
        return Task.CompletedTask;
    }

    private Dictionary<string, FileStat> CaptureTargetSnapshot() =>
        SyntheticFiles.ToDictionary(f => f, FileStat.Capture);

    // Excludes only this fixture's OWN scratch root (via <paramref name="exclude"/>) and the .NET
    // runtime's diagnostics IPC artifacts (clr-debug-pipe-/dotnet-diagnostic-, which the tool never
    // emits). The sibling-fixture temp race that once justified a blanket "forensight-" filter is
    // gone — every CLI-integrity fixture now shares [Collection("CliIntegrity")] and runs serially —
    // so no "forensight-" filter here: a leaked tool scratch dir must stay VISIBLE and fail the test.
    private static HashSet<string> SnapshotTopLevel(string dir, string? exclude = null) =>
        Directory.EnumerateFileSystemEntries(dir)
            .Where(e => exclude is null || !string.Equals(e, exclude, StringComparison.Ordinal))
            .Select(Path.GetFileName)
            .Where(n => n is not null)
            .Select(n => n!)
            .Where(n => !string.Equals(n, TempDirectory.SandboxName, StringComparison.Ordinal))
            .Where(n => !n.StartsWith("clr-debug-pipe-", StringComparison.Ordinal))
            .Where(n => !n.StartsWith("dotnet-diagnostic-", StringComparison.Ordinal))
            .ToHashSet(StringComparer.Ordinal);

    /// <summary>
    /// Locates the forensight.dll built by the ForenSight.Cli ProjectReference. `dotnet test`
    /// builds every referenced project first, so this is guaranteed to exist by the time
    /// the fixture runs — whichever configuration (Debug/Release) the outer build used.
    /// </summary>
    private static string FindTriageDll()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "ForenSight.sln")))
            dir = dir.Parent;
        if (dir is null)
            throw new InvalidOperationException("Could not locate repo root (ForenSight.sln) above " + AppContext.BaseDirectory);

        var cliBinDir = Path.Combine(dir.FullName, "src", "ForenSight.Cli", "bin");
        var candidates = Directory.EnumerateFiles(cliBinDir, "forensight.dll", SearchOption.AllDirectories)
            .OrderByDescending(File.GetLastWriteTimeUtc)
            .ToList();
        if (candidates.Count == 0)
            throw new InvalidOperationException($"forensight.dll not found under {cliBinDir} — expected the ForenSight.Cli ProjectReference to have built it.");

        return candidates[0];
    }

    private async Task<(int ExitCode, string StdOut, string StdErr)> RunCliAsync(string triageDllPath)
    {
        var psi = new ProcessStartInfo("dotnet")
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
            WorkingDirectory = WorkingDir,
        };
        psi.ArgumentList.Add(triageDllPath);
        psi.ArgumentList.Add("scan");
        psi.ArgumentList.Add("--module");
        psi.ArgumentList.Add("crossplatform.osmetrics");
        psi.ArgumentList.Add("--target");
        psi.ArgumentList.Add(TargetDir);
        psi.ArgumentList.Add("--output");
        psi.ArgumentList.Add(CaseOutput.Root(OutputDir));
        // --case-number is REQUIRED by the scan command (it matches the GUI: no unattributed
        // report). Pure metadata — it changes nothing this fixture asserts on.
        psi.ArgumentList.Add("--case-number");
        psi.ArgumentList.Add(CaseOutput.Number);
        psi.ArgumentList.Add("--license");
        psi.ArgumentList.Add(_licensePath);
        // Only the .NET 9 SDK is guaranteed installed on the grading box; the app targets
        // net8.0, so it needs an explicit roll-forward to run under the net9 runtime.
        psi.Environment["DOTNET_ROLL_FORWARD"] = "LatestMajor";
        _cliTempScope.Apply(psi);

        using var proc = Process.Start(psi)!;
        using var cts = new CancellationTokenSource(TimeSpan.FromMinutes(3));
        var stdOutTask = proc.StandardOutput.ReadToEndAsync(cts.Token);
        var stdErrTask = proc.StandardError.ReadToEndAsync(cts.Token);
        await proc.WaitForExitAsync(cts.Token);
        return (proc.ExitCode, await stdOutTask, await stdErrTask);
    }
}
