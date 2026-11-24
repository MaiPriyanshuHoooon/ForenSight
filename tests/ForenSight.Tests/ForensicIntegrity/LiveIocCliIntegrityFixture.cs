using System.Diagnostics;
using Xunit;

namespace ForenSight.Tests.ForensicIntegrity;

/// <summary>
/// Runs `triage scan --module crossplatform.liveioc` out-of-process TWICE against a synthetic
/// target directory — once with <c>--screenshot</c> OFF (the default), once ON — on the REAL dev
/// host (macOS), the same "live host self-query" precedent already established by
/// <see cref="CliScanIntegrityFixture"/> (crossplatform.osmetrics) and
/// <see cref="EncryptionCliIntegrityFixture"/> (crossplatform.encryption): this module's facts
/// come from live process/socket/ARP/persistence/registry-adjacent state, never from
/// <c>--target</c>, so the synthetic target directory exists purely to prove that claim.
///
/// Proves, in one pair of real CLI runs (docs/decisions/live-ioc.md §0.2/§6):
///  - crossplatform.liveioc never reads --target — the synthetic target directory (and its one
///    marker file) is untouched (size/atime/mtime/ctime) in BOTH runs.
///  - no writes/log files anywhere outside the declared --output directory, on either run.
///  - --output contains EXACTLY the expected files: facts.json/footprint.json/report.html always,
///    plus (screenshot run only) at most one "live-ioc-screenshot-*.png" — capture is TCC-gated
///    (Screen Recording permission) so it may legitimately succeed OR be denied-and-skipped in a
///    sandboxed test runner; either outcome is a pass, but if a PNG appears it must appear ONLY
///    under --output, never in the target tree, the outer temp dir, or the CLI working directory.
/// </summary>
public sealed class LiveIocCliIntegrityFixture : IAsyncLifetime
{
    private readonly string _scratchRoot =
        Path.Combine(Path.GetTempPath(), "forensight-liveioc-integrity-" + Guid.NewGuid().ToString("N"));

    // See CliTempScope's doc: scopes the OuterTemp assertion to a dir only this fixture's child
    // process can write to, instead of the shared, nondeterministic OS temp dir.
    private readonly CliTempScope _cliTempScope = new();

    /// <summary>The private temp dir the spawned CLI was given; what the outer-temp assertion
    /// actually watches, so a failure message names the directory it really checked.</summary>
    public string CliTempDir => _cliTempScope.Path;

    public string TargetDir { get; private set; } = null!;
    public string OutputDirOff { get; private set; } = null!;
    public string OutputDirOn { get; private set; } = null!;
    public IReadOnlyList<string> SyntheticFiles { get; private set; } = Array.Empty<string>();

    public IReadOnlyDictionary<string, FileStat> TargetBefore { get; private set; } = null!;
    public IReadOnlyDictionary<string, FileStat> TargetAfterRun1 { get; private set; } = null!;
    public IReadOnlyDictionary<string, FileStat> TargetAfterRun2 { get; private set; } = null!;

    public IReadOnlySet<string> OuterTempBefore { get; private set; } = null!;
    public IReadOnlySet<string> OuterTempAfter { get; private set; } = null!;

    public string WorkingDir { get; private set; } = null!;
    public IReadOnlySet<string> WorkingDirBefore { get; private set; } = null!;
    public IReadOnlySet<string> WorkingDirAfter { get; private set; } = null!;

    public int ExitCode1 { get; private set; }
    public string StdOut1 { get; private set; } = "";
    public string StdErr1 { get; private set; } = "";
    public string FactsJson1 { get; private set; } = "";
    public string FootprintJson1 { get; private set; } = "";

    public int ExitCode2 { get; private set; }
    public string StdOut2 { get; private set; } = "";
    public string StdErr2 { get; private set; } = "";
    public string FactsJson2 { get; private set; } = "";
    public string FootprintJson2 { get; private set; } = "";

    public async Task InitializeAsync()
    {
        TargetDir = Path.Combine(_scratchRoot, "target");
        OutputDirOff = CaseOutput.Folder(_scratchRoot, "output-off");
        OutputDirOn = CaseOutput.Folder(_scratchRoot, "output-on");
        Directory.CreateDirectory(TargetDir);
        Directory.CreateDirectory(OutputDirOff);
        Directory.CreateDirectory(OutputDirOn);

        // Synthetic fixture file only — no real case data. This module never reads --target at
        // all, so it exists purely to prove that claim (an untouched-timestamps assertion).
        var evidenceTxt = Path.Combine(TargetDir, "evidence.txt");
        await File.WriteAllTextAsync(evidenceTxt, "synthetic fixture content, not real evidence\n");
        SyntheticFiles = new[] { evidenceTxt };

        await Task.Delay(1100);

        TargetBefore = SyntheticFiles.ToDictionary(f => f, FileStat.Capture);

        var triageDllPath = FindTriageDll();
        WorkingDir = Path.GetDirectoryName(triageDllPath)!;
        OuterTempBefore = SnapshotTopLevel(_cliTempScope.Path);
        WorkingDirBefore = SnapshotTopLevel(WorkingDir);

        (ExitCode1, StdOut1, StdErr1) = await RunCliAsync(triageDllPath, OutputDirOff, screenshot: false);
        TargetAfterRun1 = SyntheticFiles.ToDictionary(f => f, FileStat.Capture);

        (ExitCode2, StdOut2, StdErr2) = await RunCliAsync(triageDllPath, OutputDirOn, screenshot: true);
        TargetAfterRun2 = SyntheticFiles.ToDictionary(f => f, FileStat.Capture);

        OuterTempAfter = SnapshotTopLevel(_cliTempScope.Path);
        WorkingDirAfter = SnapshotTopLevel(WorkingDir);

        FactsJson1 = await ReadIfExists(Path.Combine(OutputDirOff, "facts.json"));
        FootprintJson1 = await ReadIfExists(Path.Combine(OutputDirOff, "footprint.json"));
        FactsJson2 = await ReadIfExists(Path.Combine(OutputDirOn, "facts.json"));
        FootprintJson2 = await ReadIfExists(Path.Combine(OutputDirOn, "footprint.json"));
    }

    public Task DisposeAsync()
    {
        try { Directory.Delete(_scratchRoot, recursive: true); }
        catch { /* best-effort cleanup of our own scratch dir */ }
        _cliTempScope.Dispose();
        return Task.CompletedTask;
    }

    private static async Task<string> ReadIfExists(string path) => File.Exists(path) ? await File.ReadAllTextAsync(path) : "";

    // No blanket "forensight-" filter: [Collection("CliIntegrity")] serializes every CLI-integrity
    // fixture (see CliIntegrityCollection.cs), so a leaked tool scratch dir stays VISIBLE here.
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

    // §15 launch gate: the CLI refuses to run any module without a valid licence. Mint one
    // bound to this host once (lazily), in the scratch root (off target + off --output), and pass it.
    private string? _licensePath;

    private async Task<(int ExitCode, string StdOut, string StdErr)> RunCliAsync(string triageDllPath, string outputDir, bool screenshot)
    {
        _licensePath ??= await DevLicense.IssueAsync(Path.Combine(_scratchRoot, "test.forensight"));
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
        psi.ArgumentList.Add("crossplatform.liveioc");
        psi.ArgumentList.Add("--target");
        psi.ArgumentList.Add(TargetDir);
        psi.ArgumentList.Add("--output");
        psi.ArgumentList.Add(CaseOutput.Root(outputDir));
        // --case-number is REQUIRED by the scan command (it matches the GUI: no unattributed
        // report). Pure metadata — it changes nothing this fixture asserts on.
        psi.ArgumentList.Add("--case-number");
        psi.ArgumentList.Add(CaseOutput.Number);
        psi.ArgumentList.Add("--license");
        psi.ArgumentList.Add(_licensePath!);
        if (screenshot)
            psi.ArgumentList.Add("--screenshot");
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
