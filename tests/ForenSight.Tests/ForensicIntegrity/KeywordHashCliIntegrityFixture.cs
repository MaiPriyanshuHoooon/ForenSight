using System.Diagnostics;
using System.Security.Cryptography;
using Xunit;

namespace ForenSight.Tests.ForensicIntegrity;

/// <summary>
/// Runs `triage scan --module crossplatform.filecategory` out-of-process TWICE against the SAME
/// synthetic HOME tree — once with no sidecar hashset provisioned, once with a known-bad hashset
/// whose size index matches exactly one of two candidate files — to prove the load-bearing
/// opt-in guarantee of the Keyword Hits + Hash Matching engine
/// (docs/decisions/keyword-hash.md §0.1/§3 MAG24, §5 #1/#6):
///
///  (a) NO hashset loaded -&gt; the collection-time hashing hook in
///      <c>FileCategoryModule</c> is a no-op (empty MAG24 size index -&gt; early return) — the walk's
///      existing no-file-body-read / no-atime posture for a Stage-1-only match is byte-for-byte
///      unchanged, and zero "File Hash" facts are emitted.
///  (b) A hashset IS loaded -&gt; ONLY the size-prefiltered candidate is promoted to a full-content
///      read (MD5/SHA256), that read is disclosed to the footprint log individually, mtime/ctime
///      stay untouched (a read never legitimately changes content or metadata-change time — atime
///      is the already-disclosed Unix `strictatime` caveat, not hard-asserted, same discipline as
///      <see cref="FileCategoryCliIntegrityFixture"/>'s Stage-2 header-read checks), and the
///      SIZE-MISMATCHED sibling file in the very same directory is never opened at all — proving
///      the MAG24 size prefilter, not "hash everything cataloged," is what actually gates the read.
///
/// Reuses the exact same $HOME-env-injection technique as
/// <see cref="FileCategoryCliIntegrityFixture"/> (FileCategoryModule resolves its own roots via
/// <c>BrowserHomes.ResolveHomeDirectories</c> and ignores `--target`) to point the walk at a
/// synthetic tree without ever touching the real developer home. `--sidecar` (new CLI flag) is
/// the separate, orthogonal seam that points BOTH the collector's MAG24 size index and the
/// analyzer's hashset/keyword loading at a synthetic sidecar tree — confirmed by inspection of
/// <c>ScanRunner.RunAsync</c>, which resolves exactly one <c>sidecar</c> value and hands it to
/// both <see cref="ForenSight.Core.CollectionContext"/> and <see cref="ForenSight.Core.AnalysisContext"/>.
///
/// Synthetic fixture files only — no real case data.
/// </summary>
public sealed class KeywordHashCliIntegrityFixture : IAsyncLifetime
{
    private readonly string _scratchRoot =
        Path.Combine(Path.GetTempPath(), "forensight-keywordhash-integrity-" + Guid.NewGuid().ToString("N"));

    // See CliTempScope's doc: scopes the OuterTemp assertion to a dir only this fixture's child
    // process can write to, instead of the shared, nondeterministic OS temp dir.
    private readonly CliTempScope _cliTempScope = new();

    /// <summary>The private temp dir the spawned CLI was given; what the outer-temp assertion
    /// actually watches, so a failure message names the directory it really checked.</summary>
    public string CliTempDir => _cliTempScope.Path;

    /// <summary>True on a non-Unix host — this fixture's HOME-env injection seam (shared with
    /// <see cref="FileCategoryCliIntegrityFixture"/>) is Unix-only; tests must skip cleanly, not
    /// fail, when true.</summary>
    public bool Skipped { get; private set; }

    public string HomeDir { get; private set; } = null!;
    public string TargetDir { get; private set; } = null!;
    public string OutputDirNoHash { get; private set; } = null!;
    public string OutputDirWithHash { get; private set; } = null!;

    /// <summary>Stage-1-only filename-glob match (Electrum catalog rule, no signature — never
    /// opened by the walk itself). Its declared size is the ONLY entry in the known-bad hashset's
    /// size index for run 2, so it is the sole candidate the MAG24 prefilter promotes.</summary>
    public string WantedPath { get; private set; } = null!;

    /// <summary>Same catalog rule, same directory, deliberately different content length so its
    /// size never appears in the known-bad hashset — the negative control proving the size
    /// prefilter, not "hash every cataloged file," gates the read.</summary>
    public string MismatchPath { get; private set; } = null!;

    public string ExpectedSha256Hex { get; private set; } = "";

    public IReadOnlyDictionary<string, FileStat> HomeBefore { get; private set; } = null!;
    public IReadOnlyDictionary<string, FileStat> HomeAfterRun1 { get; private set; } = null!;
    public IReadOnlyDictionary<string, FileStat> HomeAfterRun2 { get; private set; } = null!;

    public IReadOnlySet<string> OuterTempBefore { get; private set; } = null!;
    public IReadOnlySet<string> OuterTempAfter { get; private set; } = null!;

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
        if (!OperatingSystem.IsMacOS() && !OperatingSystem.IsLinux())
        {
            Skipped = true;
            return;
        }

        HomeDir = Path.Combine(_scratchRoot, "home");
        TargetDir = Path.Combine(_scratchRoot, "target"); // required --target arg; this module ignores it
        OutputDirNoHash = CaseOutput.Folder(_scratchRoot, "output-no-hash");
        OutputDirWithHash = CaseOutput.Folder(_scratchRoot, "output-with-hash");
        var sidecarEmptyDir = Path.Combine(_scratchRoot, "sidecar-empty");
        var sidecarWithHashDir = Path.Combine(_scratchRoot, "sidecar-with-hash");
        Directory.CreateDirectory(HomeDir);
        Directory.CreateDirectory(TargetDir);
        Directory.CreateDirectory(OutputDirNoHash);
        Directory.CreateDirectory(OutputDirWithHash);
        Directory.CreateDirectory(sidecarEmptyDir); // exists, but no hashsets/ subfolder -> empty index

        var walletsDir = Path.Combine(HomeDir, ".electrum", "wallets");
        Directory.CreateDirectory(walletsDir);

        // No digits, no '@' in either filename or content — keeps the built-in PII engine (which
        // runs unconditionally over every fact field, gateway-independent of sidecar state) from
        // producing incidental hits that would be noise for THIS fixture's hashing-only focus.
        WantedPath = Path.Combine(walletsDir, "wanted-wallet-file");
        MismatchPath = Path.Combine(walletsDir, "mismatch-wallet-file");
        var wantedBytes = "synthetic keyword-hash integrity fixture wallet content, not real key material\n"u8.ToArray();
        var mismatchBytes = "a shorter synthetic sibling\n"u8.ToArray();
        File.WriteAllBytes(WantedPath, wantedBytes);
        File.WriteAllBytes(MismatchPath, mismatchBytes);
        Assert.NotEqual(wantedBytes.Length, mismatchBytes.Length); // the negative control depends on this

        ExpectedSha256Hex = Convert.ToHexString(SHA256.HashData(wantedBytes)).ToLowerInvariant();

        // Known-bad hashset whose size index carries ONLY wantedBytes.Length — this is what makes
        // the run-2 read of MismatchPath provably a prefilter failure if it ever happened.
        var knownBadDir = Path.Combine(sidecarWithHashDir, "hashsets", "known-bad");
        Directory.CreateDirectory(knownBadDir);
        File.WriteAllText(Path.Combine(knownBadDir, "malware.txt"), $"{ExpectedSha256Hex},{wantedBytes.Length}\n");

        var trackedFiles = new[] { WantedPath, MismatchPath };

        // Let filesystem timestamp granularity settle before the "before" snapshot, same
        // discipline as the other CLI integrity fixtures.
        await Task.Delay(1100);

        HomeBefore = trackedFiles.ToDictionary(f => f, FileStat.Capture);

        var triageDllPath = FindTriageDll();
        var workingDir = Path.GetDirectoryName(triageDllPath)!;
        OuterTempBefore = SnapshotOuterTemp();

        (ExitCode1, StdOut1, StdErr1) = await RunCliAsync(triageDllPath, workingDir, OutputDirNoHash, sidecarEmptyDir);
        HomeAfterRun1 = trackedFiles.ToDictionary(f => f, FileStat.Capture);

        (ExitCode2, StdOut2, StdErr2) = await RunCliAsync(triageDllPath, workingDir, OutputDirWithHash, sidecarWithHashDir);
        HomeAfterRun2 = trackedFiles.ToDictionary(f => f, FileStat.Capture);

        OuterTempAfter = SnapshotOuterTemp();

        FactsJson1 = await ReadIfExists(Path.Combine(OutputDirNoHash, "facts.json"));
        FootprintJson1 = await ReadIfExists(Path.Combine(OutputDirNoHash, "footprint.json"));
        FactsJson2 = await ReadIfExists(Path.Combine(OutputDirWithHash, "facts.json"));
        FootprintJson2 = await ReadIfExists(Path.Combine(OutputDirWithHash, "footprint.json"));
    }

    public Task DisposeAsync()
    {
        try { Directory.Delete(_scratchRoot, recursive: true); }
        catch { /* best-effort cleanup of our own scratch dir */ }
        _cliTempScope.Dispose();
        return Task.CompletedTask;
    }

    private static async Task<string> ReadIfExists(string path) => File.Exists(path) ? await File.ReadAllTextAsync(path) : "";

    /// <summary>Same exclusion discipline as <see cref="FileCategoryCliIntegrityFixture"/>'s outer-temp
    /// snapshot — filters our own scratch root and the .NET runtime's diagnostics IPC artifacts, but
    /// NOT a blanket "forensight-": every CLI-integrity fixture now shares [Collection("CliIntegrity")]
    /// and runs serially, so the sibling temp race is gone and a leaked tool scratch dir must stay
    /// VISIBLE to fail the zero-footprint assertion.</summary>
    private HashSet<string> SnapshotOuterTemp() =>
        Directory.EnumerateFileSystemEntries(_cliTempScope.Path)
            .Select(Path.GetFileName)
            .Where(n => n is not null)
            .Select(n => n!)
            .Where(n => !string.Equals(n, Path.GetFileName(_scratchRoot), StringComparison.Ordinal))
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

    private async Task<(int ExitCode, string StdOut, string StdErr)> RunCliAsync(
        string triageDllPath, string workingDir, string outputDir, string sidecarDir)
    {
        _licensePath ??= await DevLicense.IssueAsync(Path.Combine(_scratchRoot, "test.forensight"));
        var psi = new ProcessStartInfo("dotnet")
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
            WorkingDirectory = workingDir,
        };
        psi.ArgumentList.Add(triageDllPath);
        psi.ArgumentList.Add("scan");
        psi.ArgumentList.Add("--module");
        psi.ArgumentList.Add("crossplatform.filecategory");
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
        psi.ArgumentList.Add("--sidecar");
        psi.ArgumentList.Add(sidecarDir);
        psi.Environment["DOTNET_ROLL_FORWARD"] = "LatestMajor";
        // The injection seam this whole fixture depends on: scoped to THIS child process only,
        // never the test host process (see class doc / FileCategoryCliIntegrityFixture).
        psi.Environment["HOME"] = HomeDir;
        _cliTempScope.Apply(psi);

        using var proc = Process.Start(psi)!;
        using var cts = new CancellationTokenSource(TimeSpan.FromMinutes(3));
        var stdOutTask = proc.StandardOutput.ReadToEndAsync(cts.Token);
        var stdErrTask = proc.StandardError.ReadToEndAsync(cts.Token);
        await proc.WaitForExitAsync(cts.Token);
        return (proc.ExitCode, await stdOutTask, await stdErrTask);
    }
}
