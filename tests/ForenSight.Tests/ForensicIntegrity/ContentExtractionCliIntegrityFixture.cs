using System.Diagnostics;
using Xunit;

namespace ForenSight.Tests.ForensicIntegrity;

/// <summary>
/// Runs `triage scan --module crossplatform.contentextraction` out-of-process TWICE against the
/// SAME synthetic evidence corpus (docs/decisions/doc-ocr-content-extraction.md §0.2/§6) — once
/// with neither <c>--lab</c> nor <c>--content-extraction</c> (the default), once with BOTH — to
/// prove the load-bearing double-gate guarantee this whole module hangs off:
///
///  (a) Live Triage (no <c>--lab</c>), even with <c>--content-extraction</c> passed too, is a
///      TRUE no-op: <see cref="ContentExtractionModule.CollectAsync"/> returns before touching
///      <c>--target</c> at all (verified: `if (!context.LabMode) return Array.Empty&lt;Fact&gt;();`
///      precedes every other check) — zero "Document Content" facts, zero footprint entries
///      mentioning content extraction, and EVERY corpus file's atime/mtime/ctime stays byte-for-
///      byte identical to before the run (a genuine document-body read never happens).
///  (b) `--lab --content-extraction` together DOES extract: the planted keyword+PII file is
///      opened, text_content is produced, and — because <c>KeywordHashAnalyzerModule</c> (Gateway
///      #4) runs unconditionally regardless of which collector was selected via <c>--module</c>,
///      the same precedent <see cref="KeywordHashCliIntegrityFixture"/> already established — a
///      real Keyword Hit AND a real PII Hit land in facts.json with ZERO analyzer changes, proving
///      the collector -> analyzer wiring end-to-end in a real process (§6 "the existing analyzer
///      needs zero changes").
///  (c) Even in the extraction run, an UNSUPPORTED-extension sibling file in the same directory is
///      never opened (its stat is untouched) — the module opens only what it decides to extract,
///      not everything under --target.
///  (d) The module's own ephemeral scratch dir (`forensight-content-scratch-*`, created fresh per
///      run under the OS temp dir) is fully purged by the time the process exits — no leftover
///      scratch directory survives either run.
///
/// This module (unlike FileCategory/Encryption) reads <c>--target</c> DIRECTLY (confirmed:
/// <c>ContentExtractionModule.EnumerateCandidates(context.TargetPath, ...)</c>), so no HOME-env
/// injection seam is needed — the corpus is simply the --target directory.
///
/// Synthetic fixture files only — no real case data. The "PII" string below is a well-known
/// Luhn-valid TEST card number (4111 1111 1111 1111 — a standard payment-processor test number),
/// never a real credential.
/// </summary>
public sealed class ContentExtractionCliIntegrityFixture : IAsyncLifetime
{
    private readonly string _scratchRoot =
        Path.Combine(Path.GetTempPath(), "forensight-contentextraction-integrity-" + Guid.NewGuid().ToString("N"));

    // See CliTempScope's doc: scopes the OuterTemp assertion to a dir only this fixture's child
    // process can write to, instead of the shared, nondeterministic OS temp dir.
    private readonly CliTempScope _cliTempScope = new();

    /// <summary>The private temp dir the spawned CLI was given; what the outer-temp assertion
    /// actually watches, so a failure message names the directory it really checked.</summary>
    public string CliTempDir => _cliTempScope.Path;

    public string CorpusDir { get; private set; } = null!;
    public string OutputDirOff { get; private set; } = null!;
    public string OutputDirOn { get; private set; } = null!;
    public string SidecarDir { get; private set; } = null!;

    /// <summary>The file the module SHOULD open + extract once enabled: plants a keyword (matched
    /// against a sidecar keyword list this fixture provisions) and a Luhn-valid test card number
    /// (matched by the built-in, always-on PII engine — no sidecar config needed for that half).</summary>
    public string PlantedPath { get; private set; } = null!;

    /// <summary>An unsupported extension in the SAME directory as <see cref="PlantedPath"/> — the
    /// negative control proving the module opens only what it recognizes, not "everything under
    /// --target", even once fully enabled.</summary>
    public string SiblingPath { get; private set; } = null!;

    public const string PlantedKeyword = "PINEAPPLECLI77WATCHLIST";
    public const string PlantedTestCard = "4111 1111 1111 1111";

    public IReadOnlyDictionary<string, FileStat> CorpusBefore { get; private set; } = null!;
    public IReadOnlyDictionary<string, FileStat> CorpusAfterRun1 { get; private set; } = null!;
    public IReadOnlyDictionary<string, FileStat> CorpusAfterRun2 { get; private set; } = null!;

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
        CorpusDir = Path.Combine(_scratchRoot, "corpus");
        OutputDirOff = CaseOutput.Folder(_scratchRoot, "output-off");
        OutputDirOn = CaseOutput.Folder(_scratchRoot, "output-on");
        SidecarDir = Path.Combine(_scratchRoot, "sidecar");
        Directory.CreateDirectory(CorpusDir);
        Directory.CreateDirectory(OutputDirOff);
        Directory.CreateDirectory(OutputDirOn);

        var keywordsDir = Path.Combine(SidecarDir, "keywords");
        Directory.CreateDirectory(keywordsDir);
        File.WriteAllText(Path.Combine(keywordsDir, "watchlist.txt"), PlantedKeyword + "\n");

        PlantedPath = Path.Combine(CorpusDir, "planted.txt");
        File.WriteAllText(PlantedPath,
            $"Confidential memo regarding {PlantedKeyword}. Card on file: {PlantedTestCard}.");

        // Unsupported extension (ContentExtraction.FormatFor returns null for ".bin") — never
        // recognized, so never even size-checked or opened by the module.
        SiblingPath = Path.Combine(CorpusDir, "sibling.bin");
        File.WriteAllBytes(SiblingPath, new byte[] { 0x01, 0x02, 0x03, 0x04, 0x05 });

        var trackedFiles = new[] { PlantedPath, SiblingPath };

        // Let filesystem timestamp granularity settle before the "before" snapshot, same
        // discipline as every other CLI integrity fixture in this suite.
        await Task.Delay(1100);

        CorpusBefore = trackedFiles.ToDictionary(f => f, FileStat.Capture);

        var triageDllPath = FindTriageDll();
        var workingDir = Path.GetDirectoryName(triageDllPath)!;
        OuterTempBefore = SnapshotOuterTemp();

        (ExitCode1, StdOut1, StdErr1) = await RunCliAsync(triageDllPath, workingDir, OutputDirOff, lab: false, contentExtraction: false);
        CorpusAfterRun1 = trackedFiles.ToDictionary(f => f, FileStat.Capture);

        (ExitCode2, StdOut2, StdErr2) = await RunCliAsync(triageDllPath, workingDir, OutputDirOn, lab: true, contentExtraction: true);
        CorpusAfterRun2 = trackedFiles.ToDictionary(f => f, FileStat.Capture);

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

    /// <summary>Same discipline as every other fixture sharing [Collection("CliIntegrity")]: no
    /// blanket "forensight-" filter, so this module's OWN leaked "forensight-content-scratch-*"
    /// dir (if the finally-block purge ever regressed) stays VISIBLE and fails the test.</summary>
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
        string triageDllPath, string workingDir, string outputDir, bool lab, bool contentExtraction)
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
        psi.ArgumentList.Add("crossplatform.contentextraction");
        psi.ArgumentList.Add("--target");
        psi.ArgumentList.Add(CorpusDir);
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
        if (lab)
            psi.ArgumentList.Add("--lab");
        if (contentExtraction)
            psi.ArgumentList.Add("--content-extraction");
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
