using System.Diagnostics;
using System.Text.Json;
using ForenSight.Modules.Licensing;
using Xunit;

namespace ForenSight.Tests.ForensicIntegrity;

/// <summary>
/// The load-bearing Q7 assertion (docs/decisions/licensing.md §7, LOCKED strict): a bad licence must
/// result in ZERO modules running, proven the same way every other integrity property in this suite
/// is proven — a REAL out-of-process `triage scan`, not an in-process call into the gate. Two failure
/// modes exercised here (a representative sample of the ladder LicensingTests.cs already proves
/// computes the right <c>LicenseStatus</c> for): no --license at all (Missing), and a licence whose
/// Ed25519 signature has been flipped by one byte (InvalidSignature/tampered). Both must: exit 2,
/// create NOTHING under --output (not even the directory — the CLI refuses before ScanRunner ever
/// runs), and leave the synthetic target directory completely untouched.
/// </summary>
public sealed class LicenseRefusalCliIntegrityFixture : IAsyncLifetime
{
    private readonly string _scratchRoot =
        Path.Combine(Path.GetTempPath(), "forensight-integrity-" + Guid.NewGuid().ToString("N"));

    public string TargetDir { get; private set; } = null!;
    public string WorkingDir { get; private set; } = null!;

    public int MissingLicenseExitCode { get; private set; }
    public string MissingLicenseStdErr { get; private set; } = "";
    public string MissingLicenseOutputDir { get; private set; } = null!;

    public int TamperedLicenseExitCode { get; private set; }
    public string TamperedLicenseStdErr { get; private set; } = "";
    public string TamperedLicenseOutputDir { get; private set; } = null!;

    public IReadOnlyDictionary<string, FileStat> TargetBefore { get; private set; } = null!;
    public IReadOnlyDictionary<string, FileStat> TargetAfter { get; private set; } = null!;

    public async Task InitializeAsync()
    {
        TargetDir = Path.Combine(_scratchRoot, "target");
        Directory.CreateDirectory(TargetDir);
        var evidenceTxt = Path.Combine(TargetDir, "evidence.txt");
        await File.WriteAllTextAsync(evidenceTxt, "synthetic fixture content, not real evidence\n");

        await Task.Delay(1100); // let fs timestamp granularity settle, matching CliScanIntegrityFixture
        TargetBefore = new Dictionary<string, FileStat> { [evidenceTxt] = FileStat.Capture(evidenceTxt) };

        var triageDllPath = FindTriageDll();
        WorkingDir = Path.GetDirectoryName(triageDllPath)!;

        // ---- Run 1: no --license at all -> LicenseStatus.Missing -----------------------------
        MissingLicenseOutputDir = CaseOutput.Folder(_scratchRoot, "output-missing");
        (MissingLicenseExitCode, _, MissingLicenseStdErr) =
            await RunCliAsync(triageDllPath, MissingLicenseOutputDir, licensePath: null);

        // ---- Run 2: a validly-issued licence with one signature byte flipped -----------------
        var validLicensePath = Path.Combine(_scratchRoot, "valid.forensight");
        await DevLicense.IssueAsync(validLicensePath);
        var tamperedLicensePath = Path.Combine(_scratchRoot, "tampered.forensight");
        TamperSignature(validLicensePath, tamperedLicensePath);

        TamperedLicenseOutputDir = CaseOutput.Folder(_scratchRoot, "output-tampered");
        (TamperedLicenseExitCode, _, TamperedLicenseStdErr) =
            await RunCliAsync(triageDllPath, TamperedLicenseOutputDir, tamperedLicensePath);

        TargetAfter = new Dictionary<string, FileStat> { [evidenceTxt] = FileStat.Capture(evidenceTxt) };
    }

    public Task DisposeAsync()
    {
        try { Directory.Delete(_scratchRoot, recursive: true); }
        catch { /* best-effort cleanup of our own scratch dir */ }
        return Task.CompletedTask;
    }

    /// <summary>Flip one byte of the Ed25519 signature — mirrors LicensingTests.cs's in-process
    /// tamper test, but written back out to a file for an out-of-process CLI run to consume.</summary>
    private static void TamperSignature(string sourcePath, string destPath)
    {
        var file = LicenseCodec.TryParseFile(File.ReadAllText(sourcePath))!;
        var sig = Convert.FromBase64String(file.SignatureB64);
        sig[0] ^= 0x01;
        var tampered = new LicenseFile(file.PayloadB64, Convert.ToBase64String(sig));
        File.WriteAllText(destPath, JsonSerializer.Serialize(tampered, LicensingJsonContext.Default.LicenseFile));
    }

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

    private async Task<(int ExitCode, string StdOut, string StdErr)> RunCliAsync(string triageDllPath, string outputDir, string? licensePath)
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
        psi.ArgumentList.Add(CaseOutput.Root(outputDir));
        // --case-number is REQUIRED by the scan command (it matches the GUI: no unattributed
        // report). It MUST be added unconditionally, outside the licence branch below: this fixture
        // deliberately runs the no-licence case, and omitting the case number there would make the
        // CLI fail on argument PARSING before it ever reached the licence gate — turning every
        // licence-refusal assertion into a false pass on the wrong error.
        psi.ArgumentList.Add("--case-number");
        psi.ArgumentList.Add(CaseOutput.Number);
        if (licensePath is not null)
        {
            psi.ArgumentList.Add("--license");
            psi.ArgumentList.Add(licensePath);
        }
        psi.Environment["DOTNET_ROLL_FORWARD"] = "LatestMajor";

        using var proc = Process.Start(psi)!;
        using var cts = new CancellationTokenSource(TimeSpan.FromMinutes(3));
        var stdOutTask = proc.StandardOutput.ReadToEndAsync(cts.Token);
        var stdErrTask = proc.StandardError.ReadToEndAsync(cts.Token);
        await proc.WaitForExitAsync(cts.Token);
        return (proc.ExitCode, await stdOutTask, await stdErrTask);
    }
}
