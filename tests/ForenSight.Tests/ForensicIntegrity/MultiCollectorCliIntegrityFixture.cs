using System.Diagnostics;
using Xunit;

namespace ForenSight.Tests.ForensicIntegrity;

/// <summary>
/// Runs the new multi-collector `--module` surface out-of-process, real CLI binary, THREE times
/// against the same synthetic target + synthetic HOME tree — never real case data:
///
///  (a) `--module all` — every collector <see cref="ForenSight.Core.ModuleRegistry.ForHost"/>
///      exposes for this host, in registry order (crossplatform.osmetrics, crossplatform.browser,
///      crossplatform.filecategory, crossplatform.encryption on macOS/Linux/Windows — all four are
///      registered cross-platform in <c>ModuleRegistration.RegisterDefaults</c>). Doubles as the
///      forensic-integrity gate for the new plumbing: proves the multi-collector path writes
///      nothing outside <c>--output</c> and mutates no target-tree timestamp, exactly like the
///      existing single-module <see cref="CliScanIntegrityFixture"/>.
///  (b) `--module doesnotexist` — today's existing single-unknown-id failure path (baseline).
///  (c) `--module crossplatform.osmetrics,doesnotexist` — the SAME unknown id in a comma-list
///      alongside one valid id, to prove the new list-parsing branch fails exactly the same way
///      (b) does: same exit code, same stderr message, no partial run.
///
/// The synthetic HOME-env-injection technique is shared verbatim with
/// <see cref="KeywordHashCliIntegrityFixture"/>/<see cref="FileCategoryCliIntegrityFixture"/>
/// (crossplatform.browser and crossplatform.filecategory resolve their own roots via
/// <c>BrowserHomes.ResolveHomeDirectories</c> and ignore <c>--target</c> entirely) so run (a)
/// never touches the real developer machine's actual browser profiles/home directory.
/// crossplatform.osmetrics and crossplatform.encryption are live host-state queries that read
/// neither <c>--target</c> nor <c>HOME</c> (same precedent already established by
/// <see cref="CliScanIntegrityFixture"/> and <see cref="EncryptionCliIntegrityFixture"/>).
/// </summary>
public sealed class MultiCollectorCliIntegrityFixture : IAsyncLifetime
{
    private readonly string _scratchRoot =
        Path.Combine(Path.GetTempPath(), "forensight-multicollector-integrity-" + Guid.NewGuid().ToString("N"));

    // See CliTempScope's doc: scopes the OuterTemp assertion to a dir only this fixture's child
    // process can write to, instead of the shared, nondeterministic OS temp dir.
    private readonly CliTempScope _cliTempScope = new();

    /// <summary>The private temp dir the spawned CLI was given; what the outer-temp assertion
    /// actually watches, so a failure message names the directory it really checked.</summary>
    public string CliTempDir => _cliTempScope.Path;

    /// <summary>True on a non-Unix host — the HOME-env injection seam is Unix-only; tests must
    /// skip cleanly, not fail, when true (same discipline as the other HOME-seam fixtures).</summary>
    public bool Skipped { get; private set; }

    public string HomeDir { get; private set; } = null!;
    public string TargetDir { get; private set; } = null!;
    public string SidecarDir { get; private set; } = null!;
    public string OutputDirAll { get; private set; } = null!;
    public string OutputDirUnknownSingle { get; private set; } = null!;
    public string OutputDirUnknownCommaList { get; private set; } = null!;
    public IReadOnlyList<string> SyntheticFiles { get; private set; } = Array.Empty<string>();

    public IReadOnlyDictionary<string, FileStat> TargetBefore { get; private set; } = null!;
    public IReadOnlyDictionary<string, FileStat> TargetAfter { get; private set; } = null!;

    public IReadOnlySet<string> OuterTempBefore { get; private set; } = null!;
    public IReadOnlySet<string> OuterTempAfter { get; private set; } = null!;

    public string WorkingDir { get; private set; } = null!;
    public IReadOnlySet<string> WorkingDirBefore { get; private set; } = null!;
    public IReadOnlySet<string> WorkingDirAfter { get; private set; } = null!;

    public int ExitCodeAll { get; private set; }
    public string StdOutAll { get; private set; } = "";
    public string StdErrAll { get; private set; } = "";
    public string ReportHtmlAll { get; private set; } = "";
    public string FactsJsonAll { get; private set; } = "";
    public string FootprintJsonAll { get; private set; } = "";

    // Test 13 (docs/manual/13-architecture.md §13.7a): the same `all` run at --parallel-modules 1.
    public string OutputDirAllSequential { get; private set; } = null!;
    public int ExitCodeAllSequential { get; private set; }
    public string FactsJsonAllSequential { get; private set; } = "";
    public string FootprintJsonAllSequential { get; private set; } = "";

    public int ExitCodeUnknownSingle { get; private set; }
    public string StdErrUnknownSingle { get; private set; } = "";

    public int ExitCodeUnknownCommaList { get; private set; }
    public string StdErrUnknownCommaList { get; private set; } = "";

    // M1: a comma-list naming the SAME id twice must dedupe (run once), not double its facts.
    // Seeded VirtualBox VMs/*.vmdk under the synthetic HOME → filecategory yields exactly one
    // deterministic fact for it on both macOS and Linux (the vmDisk rule is home-rooted on both).
    public string SeededVmdk { get; private set; } = null!;
    public string OutputDirDupFileCategory { get; private set; } = null!;
    public string FactsJsonDupFileCategory { get; private set; } = "";

    // M2: a separator-only spec ('-m ","') resolves to zero ids and must fail (exit 1), never
    // produce a silent, successful 0-fact report.
    public int ExitCodeSeparatorOnly { get; private set; }
    public string OutputDirSeparatorOnly { get; private set; } = null!;

    public async Task InitializeAsync()
    {
        if (!OperatingSystem.IsMacOS() && !OperatingSystem.IsLinux())
        {
            Skipped = true;
            return;
        }

        HomeDir = Path.Combine(_scratchRoot, "home");
        TargetDir = Path.Combine(_scratchRoot, "target");
        SidecarDir = Path.Combine(_scratchRoot, "sidecar"); // exists, nothing provisioned in it
        OutputDirAll = CaseOutput.Folder(_scratchRoot, "output-all");
        OutputDirAllSequential = CaseOutput.Folder(_scratchRoot, "output-all-sequential");
        OutputDirUnknownSingle = CaseOutput.Folder(_scratchRoot, "output-unknown-single");
        OutputDirUnknownCommaList = CaseOutput.Folder(_scratchRoot, "output-unknown-comma");
        OutputDirDupFileCategory = CaseOutput.Folder(_scratchRoot, "output-dup-filecategory");
        OutputDirSeparatorOnly = CaseOutput.Folder(_scratchRoot, "output-separator-only");
        Directory.CreateDirectory(HomeDir);
        Directory.CreateDirectory(TargetDir);
        Directory.CreateDirectory(SidecarDir);

        // Synthetic fixture files only — no real case data. None of the four registered
        // crossplatform collectors read --target (osmetrics/encryption query live host state,
        // browser/filecategory are HOME-rooted), so these exist purely to prove that claim.
        var evidenceTxt = Path.Combine(TargetDir, "evidence.txt");
        await File.WriteAllTextAsync(evidenceTxt, "synthetic fixture content, not real evidence\n");
        SyntheticFiles = new[] { evidenceTxt };

        // One deterministic filecategory match for the M1 dedupe run: a genuine VM disk image
        // (KDMV magic → passes the vmDisk Stage-2 signature check) under the home-rooted
        // "VirtualBox VMs" rule, which is registered identically for macOS and Linux.
        var vmDir = Path.Combine(HomeDir, "VirtualBox VMs");
        Directory.CreateDirectory(vmDir);
        SeededVmdk = Path.Combine(vmDir, "real.vmdk");
        await File.WriteAllBytesAsync(SeededVmdk, "KDMV"u8.ToArray().Concat(new byte[28]).ToArray());

        // Let filesystem timestamp granularity settle before the "before" snapshot.
        await Task.Delay(1100);

        TargetBefore = SyntheticFiles.ToDictionary(f => f, FileStat.Capture);

        var triageDllPath = FindTriageDll();
        WorkingDir = Path.GetDirectoryName(triageDllPath)!;
        OuterTempBefore = SnapshotTopLevel(_cliTempScope.Path);
        WorkingDirBefore = SnapshotTopLevel(WorkingDir);

        (ExitCodeAll, StdOutAll, StdErrAll) = await RunCliAsync(triageDllPath, "all", OutputDirAll, injectHome: true);
        (ExitCodeAllSequential, _, _) = await RunCliAsync(triageDllPath, "all", OutputDirAllSequential, injectHome: true,
            "--parallel-modules", "1");
        (ExitCodeUnknownSingle, _, StdErrUnknownSingle) =
            await RunCliAsync(triageDllPath, "doesnotexist", OutputDirUnknownSingle, injectHome: false);
        (ExitCodeUnknownCommaList, _, StdErrUnknownCommaList) =
            await RunCliAsync(triageDllPath, "crossplatform.osmetrics,doesnotexist", OutputDirUnknownCommaList, injectHome: false);

        // M1: the SAME id twice — must dedupe to a single run (single set of facts), reading the
        // seeded HOME so filecategory produces its one deterministic vmdk fact.
        (_, _, _) = await RunCliAsync(
            triageDllPath, "crossplatform.filecategory,crossplatform.filecategory", OutputDirDupFileCategory, injectHome: true);
        // M2: a separator-only spec resolves to zero ids and fails during argument resolution,
        // before ScanRunner (and its Directory.CreateDirectory on --output) is ever reached.
        (ExitCodeSeparatorOnly, _, _) = await RunCliAsync(triageDllPath, ",", OutputDirSeparatorOnly, injectHome: false);

        TargetAfter = SyntheticFiles.ToDictionary(f => f, FileStat.Capture);
        OuterTempAfter = SnapshotTopLevel(_cliTempScope.Path);
        WorkingDirAfter = SnapshotTopLevel(WorkingDir);

        var reportPath = Path.Combine(OutputDirAll, "report.html");
        ReportHtmlAll = File.Exists(reportPath) ? await File.ReadAllTextAsync(reportPath) : "";

        static string ReadIfExists(string path) => File.Exists(path) ? File.ReadAllText(path) : "";
        FactsJsonAll = ReadIfExists(Path.Combine(OutputDirAll, "facts.json"));
        FootprintJsonAll = ReadIfExists(Path.Combine(OutputDirAll, "footprint.json"));
        FactsJsonAllSequential = ReadIfExists(Path.Combine(OutputDirAllSequential, "facts.json"));
        FootprintJsonAllSequential = ReadIfExists(Path.Combine(OutputDirAllSequential, "footprint.json"));

        var dupFactsPath = Path.Combine(OutputDirDupFileCategory, "facts.json");
        FactsJsonDupFileCategory = File.Exists(dupFactsPath) ? await File.ReadAllTextAsync(dupFactsPath) : "";
    }

    public Task DisposeAsync()
    {
        try { Directory.Delete(_scratchRoot, recursive: true); }
        catch { /* best-effort cleanup of our own scratch dir */ }
        _cliTempScope.Dispose();
        return Task.CompletedTask;
    }

    // Excludes only this fixture's OWN scratch root (via <paramref name="exclude"/>) and the .NET
    // runtime's diagnostics IPC artifacts (clr-debug-pipe-/dotnet-diagnostic-, which the tool never
    // emits). It deliberately does NOT filter "forensight-" — the [Collection("CliIntegrity")]
    // serialization removed the sibling-fixture race that a blanket filter used to hide, so a leaked
    // tool scratch dir (e.g. forensight-browser-scratch-* the `all` run's browser collector creates)
    // is intentionally VISIBLE here and must fail the zero-footprint assertion.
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

    private async Task<(int ExitCode, string StdOut, string StdErr)> RunCliAsync(
        string triageDllPath, string moduleSpec, string outputDir, bool injectHome, params string[] extraArgs)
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
        psi.ArgumentList.Add(moduleSpec);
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
        psi.ArgumentList.Add(SidecarDir);
        foreach (var arg in extraArgs)
            psi.ArgumentList.Add(arg);
        psi.Environment["DOTNET_ROLL_FORWARD"] = "LatestMajor";
        // Injection seam scoped to THIS child process only, never the test host process — same
        // technique as KeywordHashCliIntegrityFixture/FileCategoryCliIntegrityFixture. Only used
        // for the "all" run: the two unknown-id runs fail during argument resolution, before any
        // collector (and therefore HOME) is ever touched.
        if (injectHome)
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
