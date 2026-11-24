using System.Diagnostics;
using System.Security.Cryptography;
using Xunit;

namespace ForenSight.Tests.ForensicIntegrity;

/// <summary>
/// Runs `triage scan --module crossplatform.filecategory` out-of-process TWICE against the SAME
/// synthetic HOME tree — once with <c>--encryption-file-triage</c> OFF (the default), once ON —
/// to prove the load-bearing opt-in guarantee of the Encryption/FDE §9.2 file-triage stage
/// (docs/decisions/encryption-fde.md §4 Option C, §5 #4):
///
///  (a) OFF -&gt; the residue sink handed to <c>FileCategoryEngine.ScanAsync</c> stays null, so the
///      walk's existing behaviour is byte-identical to a plain File Category scan: zero
///      "EFS Encrypted File" / "Archive Encryption" / "Potential Encrypted Container" facts, zero
///      file-triage footprint entries, and the size-gated-out residue candidate is never opened.
///  (b) ON -&gt; ONLY the residue candidate that clears the size gate (≥5MB, sector-multiple, no
///      known magic, high entropy) gets the bounded ≤4KB header read; that read is disclosed to
///      the footprint log by path; the size-gated-out residue sibling in the SAME directory is
///      never opened (negative control); and the already-classified VM-disk sibling picks up
///      ZERO incremental read from this stage (its atime/mtime/ctime are identical between the
///      two runs — File Category's own Stage-2 signature confirmation is the only thing that
///      ever touches it, on every run, flag or no flag).
///
/// Reuses the exact same $HOME-env-injection technique as
/// <see cref="FileCategoryCliIntegrityFixture"/> / <see cref="KeywordHashCliIntegrityFixture"/>.
/// Synthetic fixture files only — no real case data.
/// </summary>
public sealed class EncryptionFileTriageCliIntegrityFixture : IAsyncLifetime
{
    private readonly string _scratchRoot =
        Path.Combine(Path.GetTempPath(), "forensight-encryptiontriage-integrity-" + Guid.NewGuid().ToString("N"));

    // See CliTempScope's doc: scopes the OuterTemp assertion to a dir only this fixture's child
    // process can write to, instead of the shared, nondeterministic OS temp dir.
    private readonly CliTempScope _cliTempScope = new();

    /// <summary>The private temp dir the spawned CLI was given; what the outer-temp assertion
    /// actually watches, so a failure message names the directory it really checked.</summary>
    public string CliTempDir => _cliTempScope.Path;

    /// <summary>True on a non-Unix host — this fixture's HOME-env injection seam (shared with
    /// the other CLI integrity fixtures) is Unix-only; tests must skip cleanly, not fail.</summary>
    public bool Skipped { get; private set; }

    public string HomeDir { get; private set; } = null!;
    public string TargetDir { get; private set; } = null!;
    public string OutputDirOff { get; private set; } = null!;
    public string OutputDirOn { get; private set; } = null!;

    /// <summary>Genuine, small, Stage-2-CONFIRMED VM disk image (real "KDMV" header) sitting in
    /// the same recursive walk target as the residue candidates below. Never touched by the
    /// encryption file-triage stage in either run — only File Category's own pre-existing
    /// Stage-2 signature read opens it, on every run regardless of the flag.</summary>
    public string ClassifiedVmdk { get; private set; } = null!;

    /// <summary>Residue (matches no category rule — wrong extension) that clears every §5 #4
    /// gate: ≥5MB, size%512==0, no known compressed/container magic, high Shannon entropy. The
    /// ONLY file either run may promote to a bounded header read.</summary>
    public string ContainerCandidate { get; private set; } = null!;

    /// <summary>Residue sitting in the SAME directory, same "no category match" status, but
    /// below the §5 #4 minimum-size gate — the negative control proving the size gate (not
    /// "sample every residue file") is what actually gates the read.</summary>
    public string SmallResidue { get; private set; } = null!;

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
        OutputDirOff = CaseOutput.Folder(_scratchRoot, "output-off");
        OutputDirOn = CaseOutput.Folder(_scratchRoot, "output-on");
        Directory.CreateDirectory(HomeDir);
        Directory.CreateDirectory(TargetDir);
        Directory.CreateDirectory(OutputDirOff);
        Directory.CreateDirectory(OutputDirOn);

        // "VirtualBox VMs" — home-relative, recursive, regex \.(vmdk|vhd|vhdx|vdi|qcow2|ova)$,
        // signature "vmDisk" (docs/decisions/encryption-fde.md's reused File Category rule).
        var vmDir = Path.Combine(HomeDir, "VirtualBox VMs");
        Directory.CreateDirectory(vmDir);

        ClassifiedVmdk = Path.Combine(vmDir, "small.vmdk");
        File.WriteAllBytes(ClassifiedVmdk, "KDMV"u8.ToArray().Concat(new byte[28]).ToArray());

        const long fiveMb = 5L * 1024 * 1024; // == default min size, sector-multiple
        ContainerCandidate = Path.Combine(vmDir, "container.dat"); // wrong extension -> residue
        WriteRandomWithPrefix(ContainerCandidate, fiveMb, new byte[] { 0xAB, 0xCD, 0xEF, 0x12 });

        SmallResidue = Path.Combine(vmDir, "small_residue.dat"); // wrong extension, below min size
        WriteRandom(SmallResidue, 4096);

        var trackedFiles = new[] { ClassifiedVmdk, ContainerCandidate, SmallResidue };

        // Let filesystem timestamp granularity settle before the "before" snapshot, same
        // discipline as the other CLI integrity fixtures.
        await Task.Delay(1100);

        HomeBefore = trackedFiles.ToDictionary(f => f, FileStat.Capture);

        var triageDllPath = FindTriageDll();
        var workingDir = Path.GetDirectoryName(triageDllPath)!;
        OuterTempBefore = SnapshotOuterTemp();

        (ExitCode1, StdOut1, StdErr1) = await RunCliAsync(triageDllPath, workingDir, OutputDirOff, encryptionFileTriage: false);
        HomeAfterRun1 = trackedFiles.ToDictionary(f => f, FileStat.Capture);

        (ExitCode2, StdOut2, StdErr2) = await RunCliAsync(triageDllPath, workingDir, OutputDirOn, encryptionFileTriage: true);
        HomeAfterRun2 = trackedFiles.ToDictionary(f => f, FileStat.Capture);

        OuterTempAfter = SnapshotOuterTemp();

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

    /// <summary>Excludes only this fixture's OWN scratch root and the .NET runtime's diagnostics IPC
    /// artifacts. No blanket "forensight-" filter: every CLI-integrity fixture now shares
    /// [Collection("CliIntegrity")] and runs serially, so the sibling temp race that once justified
    /// it is gone — a leaked tool scratch dir must stay VISIBLE to fail the zero-footprint assertion.</summary>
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
        string triageDllPath, string workingDir, string outputDir, bool encryptionFileTriage)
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
        if (encryptionFileTriage)
            psi.ArgumentList.Add("--encryption-file-triage");
        psi.Environment["DOTNET_ROLL_FORWARD"] = "LatestMajor";
        // The injection seam this whole fixture depends on: scoped to THIS child process only,
        // never the test host process (see FileCategoryCliIntegrityFixture's class doc).
        psi.Environment["HOME"] = HomeDir;
        _cliTempScope.Apply(psi);

        using var proc = Process.Start(psi)!;
        using var cts = new CancellationTokenSource(TimeSpan.FromMinutes(3));
        var stdOutTask = proc.StandardOutput.ReadToEndAsync(cts.Token);
        var stdErrTask = proc.StandardError.ReadToEndAsync(cts.Token);
        await proc.WaitForExitAsync(cts.Token);
        return (proc.ExitCode, await stdOutTask, await stdErrTask);
    }

    private static void WriteRandom(string path, long length)
    {
        using var stream = File.Create(path);
        var buffer = new byte[81920];
        long written = 0;
        while (written < length)
        {
            RandomNumberGenerator.Fill(buffer);
            int chunk = (int)Math.Min(buffer.Length, length - written);
            stream.Write(buffer, 0, chunk);
            written += chunk;
        }
    }

    private static void WriteRandomWithPrefix(string path, long length, byte[] prefix)
    {
        WriteRandom(path, length);
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Write);
        stream.Write(prefix, 0, prefix.Length);
    }
}
