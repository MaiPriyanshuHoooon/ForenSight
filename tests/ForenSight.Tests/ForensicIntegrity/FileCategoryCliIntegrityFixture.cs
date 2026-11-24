using System.Diagnostics;
using Xunit;

namespace ForenSight.Tests.ForensicIntegrity;

/// <summary>
/// Runs `triage scan --module crossplatform.filecategory` ONCE, out-of-process, against a
/// fully synthetic HOME directory laid out to match real catalog rules
/// (docs/decisions/file-category.md's embedded file-categories.json) — never real case data.
///
/// <see cref="FileCategoryEngine"/>'s Home-rooted rules resolve via
/// <c>Environment.GetFolderPath(SpecialFolder.UserProfile)</c> (through
/// <c>BrowserHomes.ResolveHomeDirectories</c>), which on Unix reads the <c>HOME</c> environment
/// variable if the directory it names actually exists (verified empirically against this
/// runtime: an existing directory pointed to by HOME is returned as UserProfile verbatim).
/// Spawning the CLI as a genuinely separate child process with <c>HOME</c> overridden in
/// <em>that process's own environment block only</em> gives a real injection seam without ever
/// touching the developer's actual home directory and without mutating the test host process's
/// own environment (which would risk cross-test pollution under xUnit's default parallel
/// test-class execution) — a materially different, safer technique than
/// BrowserProfileDiscoveryTests' in-process reflection route, made possible here because this
/// is genuinely an out-of-process CLI run already (mirrors CliScanIntegrityFixture).
///
/// The synthetic HOME tree exercises, in ONE run:
///  - a Stage-1-only directory-presence match (Exodus wallet dir — never opened)
///  - a Stage-1-only filename-glob file match (Electrum wallet file — never opened)
///  - a Stage-2 signature-confirmed genuine match (Bitcoin Core wallet.dat, real SQLite header)
///  - a Stage-2 signature REJECTED match (a renamed-decoy .vmdk — Stage-1 still flags it by
///    extension, Stage-2 must say "no")
///  - a genuine Stage-2-confirmed VM disk image (real "KDMV" header)
///  - a reparse-point/symlink CYCLE (a directory symlinked back to its own ancestor)
///  - a reparse-point/symlink ESCAPE attempt (a symlink pointing outside HOME entirely, at a
///    real-magic decoy file the walk must never reach)
///  - an access-denied (chmod 000) subdirectory sitting alongside otherwise-matchable siblings
///  - 2,005 zero-byte keystore files in one directory, to trip the per-group 2000-match cap
///    without affecting any other category's facts
/// </summary>
public sealed class FileCategoryCliIntegrityFixture : IAsyncLifetime
{
    private readonly string _scratchRoot =
        Path.Combine(Path.GetTempPath(), "forensight-filecategory-integrity-" + Guid.NewGuid().ToString("N"));

    // See CliTempScope's doc: scopes the OuterTemp assertion to a dir only this fixture's child
    // process can write to, instead of the shared, nondeterministic OS temp dir.
    private readonly CliTempScope _cliTempScope = new();

    /// <summary>The private temp dir the spawned CLI was given; what the outer-temp assertion
    /// actually watches, so a failure message names the directory it really checked.</summary>
    public string CliTempDir => _cliTempScope.Path;

    /// <summary>A directory that exists and holds no reference data at all — the sidecar these runs
    /// are meant to have. Created under this fixture's own scratch root, so it is deleted with it.</summary>
    private string EmptySidecarDir => Path.Combine(_scratchRoot, "sidecar-empty");

    /// <summary>True on a non-Unix host — chmod-based access-denial and this fixture's HOME-env
    /// seam are only meaningful on macOS/Linux; tests must skip cleanly, not fail, when true.</summary>
    public bool Skipped { get; private set; }

    public string HomeDir { get; private set; } = null!;
    public string TargetDir { get; private set; } = null!;
    public string OutputDir { get; private set; } = null!;
    public string OutsideSecretVmdk { get; private set; } = null!;

    public string ExodusWalletDir { get; private set; } = null!;
    public string ElectrumWalletFile { get; private set; } = null!;
    public string BitcoinWalletFile { get; private set; } = null!;
    public string RealVmdk { get; private set; } = null!;
    public string DecoyVmdk { get; private set; } = null!;
    public string DeniedDir { get; private set; } = null!;
    public string DeniedVmdk { get; private set; } = null!;
    public string KeystoreDir { get; private set; } = null!;

    public IReadOnlyDictionary<string, FileStat> HomeBefore { get; private set; } = null!;
    public IReadOnlyDictionary<string, FileStat> HomeAfter { get; private set; } = null!;

    public IReadOnlySet<string> OuterTempBefore { get; private set; } = null!;
    public IReadOnlySet<string> OuterTempAfter { get; private set; } = null!;

    public int ExitCode { get; private set; }
    public string StdOut { get; private set; } = "";
    public string StdErr { get; private set; } = "";
    public string FactsJson { get; private set; } = "";
    public string FootprintJson { get; private set; } = "";

    public async Task InitializeAsync()
    {
        if (!OperatingSystem.IsMacOS() && !OperatingSystem.IsLinux())
        {
            Skipped = true;
            return;
        }

        HomeDir = Path.Combine(_scratchRoot, "home");
        TargetDir = Path.Combine(_scratchRoot, "target"); // required --target arg; this module ignores it
        OutputDir = CaseOutput.Folder(_scratchRoot, "output");
        Directory.CreateDirectory(HomeDir);
        Directory.CreateDirectory(TargetDir);
        Directory.CreateDirectory(OutputDir);

        BuildSyntheticHome();

        var trackedFiles = new[]
        {
            ExodusWalletDir, ElectrumWalletFile, BitcoinWalletFile, RealVmdk, DecoyVmdk, OutsideSecretVmdk,
        };

        // Let filesystem timestamp granularity settle before the "before" snapshot, same
        // discipline as CliScanIntegrityFixture.
        await Task.Delay(1100);

        HomeBefore = trackedFiles.ToDictionary(f => f, FileStat.Capture);

        var triageDllPath = FindTriageDll();
        var workingDir = Path.GetDirectoryName(triageDllPath)!;
        OuterTempBefore = SnapshotOuterTemp();

        (ExitCode, StdOut, StdErr) = await RunCliAsync(triageDllPath, workingDir);

        HomeAfter = trackedFiles.ToDictionary(f => f, FileStat.Capture);
        OuterTempAfter = SnapshotOuterTemp();

        var factsPath = Path.Combine(OutputDir, "facts.json");
        var footprintPath = Path.Combine(OutputDir, "footprint.json");
        FactsJson = File.Exists(factsPath) ? await File.ReadAllTextAsync(factsPath) : "";
        FootprintJson = File.Exists(footprintPath) ? await File.ReadAllTextAsync(footprintPath) : "";
    }

    public Task DisposeAsync()
    {
        // The denied dir must be made accessible again before recursive delete can remove it.
        // Guarded here too (not just in InitializeAsync) so the platform-compat analyzer can
        // see SetUnixFileMode is unreachable on Windows from THIS method's own body.
        if ((OperatingSystem.IsMacOS() || OperatingSystem.IsLinux()) && !string.IsNullOrEmpty(DeniedDir))
        {
            try
            {
                if (Directory.Exists(DeniedDir))
                    File.SetUnixFileMode(DeniedDir, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            }
            catch { /* best-effort */ }
        }

        try { Directory.Delete(_scratchRoot, recursive: true); }
        catch { /* best-effort cleanup of our own scratch dir */ }
        _cliTempScope.Dispose();
        return Task.CompletedTask;
    }

    private void BuildSyntheticHome()
    {
        // Only ever called from InitializeAsync after the Skipped gate, but restated here (not
        // just there) so the platform-compat analyzer can see the SetUnixFileMode call below is
        // unreachable on Windows from THIS method's own body, matching the established
        // per-method guard idiom (BrowserProfileDiscoveryTests' chmod-based EPERM test).
        if (!OperatingSystem.IsMacOS() && !OperatingSystem.IsLinux())
            return; // unreachable — InitializeAsync already gates this before calling in

        // ---- T1: Stage-1-only directory-presence match (Exodus wallet dir, no fileMask,
        // no signature — matched purely via a DirectoryInfo stat, never enumerated/opened). ----
        ExodusWalletDir = Path.Combine(HomeDir, WalletFixturePaths.ExodusRelativePath());
        Directory.CreateDirectory(ExodusWalletDir);

        // ---- T2: Stage-1-only filename-glob file match (Electrum, fileMask "*", no signature). ----
        var electrumDir = Path.Combine(HomeDir, ".electrum", "wallets");
        Directory.CreateDirectory(electrumDir);
        ElectrumWalletFile = Path.Combine(electrumDir, "primary-wallet");
        File.WriteAllText(ElectrumWalletFile, "synthetic electrum wallet fixture, not real key material\n");

        // ---- T3: Stage-2 signature-CONFIRMED genuine match (Bitcoin Core wallet.dat). ----
        var bitcoinDir = Path.Combine(HomeDir, WalletFixturePaths.BitcoinCoreRelativePath());
        Directory.CreateDirectory(bitcoinDir);
        BitcoinWalletFile = Path.Combine(bitcoinDir, "wallet.dat");
        File.WriteAllBytes(BitcoinWalletFile, "SQLite format 3\0"u8.ToArray().Concat(new byte[16]).ToArray());

        // ---- VM Disk Files tree: genuine match, decoy rejection, symlink cycle, symlink
        // escape, and an access-denied sibling — all under the one recursive rule
        // ("VirtualBox VMs", home-relative directly (NOT under Library) per the catalog,
        // regex \.(vmdk|vhd|vhdx|vdi|qcow2|ova)$, signature vmDisk). ---------------------------
        var vmDir = Path.Combine(HomeDir, "VirtualBox VMs");
        Directory.CreateDirectory(vmDir);

        RealVmdk = Path.Combine(vmDir, "real.vmdk");
        File.WriteAllBytes(RealVmdk, "KDMV"u8.ToArray().Concat(new byte[28]).ToArray());

        DecoyVmdk = Path.Combine(vmDir, "decoy.vmdk");
        File.WriteAllText(DecoyVmdk, "just a renamed text file, not a real VM disk image\n");

        // Symlink CYCLE: a subdirectory whose only entry links back up to an ancestor already
        // being walked. Must not loop or hang (AttributesToSkip=ReparsePoint means the walker
        // never descends into it at all).
        var cycleSub = Path.Combine(vmDir, "cycle-sub");
        Directory.CreateDirectory(cycleSub);
        Directory.CreateSymbolicLink(Path.Combine(cycleSub, "loop-back"), vmDir);

        // Symlink ESCAPE: a link pointing entirely outside HomeDir, at a directory containing a
        // real-magic decoy the walk must never reach (proves recursion doesn't follow the link
        // out of the intended tree).
        var outsideSecretDir = Path.Combine(_scratchRoot, "outside-secret");
        Directory.CreateDirectory(outsideSecretDir);
        OutsideSecretVmdk = Path.Combine(outsideSecretDir, "secret.vmdk");
        File.WriteAllBytes(OutsideSecretVmdk, "KDMV"u8.ToArray().Concat(new byte[28]).ToArray());
        Directory.CreateSymbolicLink(Path.Combine(vmDir, "escape-link"), outsideSecretDir);

        // Access-denied sibling: a real match sitting inside a directory this process cannot
        // read — the walk of `vmDir` must still find real.vmdk/decoy.vmdk, not abort (the exact
        // EPERM-abort shape already fixed once in ChromiumBrowserCollector).
        DeniedDir = Path.Combine(vmDir, "denied");
        Directory.CreateDirectory(DeniedDir);
        DeniedVmdk = Path.Combine(DeniedDir, "blocked.vmdk");
        File.WriteAllBytes(DeniedVmdk, "KDMV"u8.ToArray().Concat(new byte[28]).ToArray());
        File.SetUnixFileMode(DeniedDir, UnixFileMode.None);

        // ---- Match-cap trigger: Ethereum Keystore (fileMask "UTC--*", no signature) — 2,005
        // zero-byte files, one more than MaxMatchesPerWalkTarget (2000), isolated in its own
        // directory so the cap only ever affects THIS group's fact count. --------------------
        KeystoreDir = Path.Combine(HomeDir, WalletFixturePaths.EthereumKeystoreRelativePath());
        Directory.CreateDirectory(KeystoreDir);
        for (var i = 0; i < 2005; i++)
            File.Create(Path.Combine(KeystoreDir, $"UTC--fixture-{i:D4}")).Dispose();
    }

    /// <summary>
    /// Top-level names under the shared OS temp dir, excluding OUR OWN scratch root and ONE class
    /// of environmental noise this module cannot possibly cause: the .NET runtime's own diagnostics
    /// IPC artifacts ("clr-debug-pipe-&lt;pid&gt;-*", "dotnet-diagnostic-&lt;pid&gt;-socket") that
    /// ANY "dotnet" process — our spawned forensight.dll child, the `dotnet test` host, or an unrelated
    /// concurrent dotnet invocation — creates and tears down in this same shared temp dir purely as
    /// part of normal CLR startup, independent of anything File Category Scanner does.
    ///
    /// It deliberately does NOT filter "forensight-": every CLI-integrity fixture now shares
    /// [Collection("CliIntegrity")] and runs serially, so the sibling-scratch temp race a blanket
    /// filter used to hide is gone — and that filter also blinded this check to the tool's OWN
    /// leaked scratch dirs (forensight-browser-scratch-* etc.), i.e. exactly the stray write this
    /// assertion exists to catch. What's left after filtering is a genuine stray write.
    /// </summary>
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

    private async Task<(int ExitCode, string StdOut, string StdErr)> RunCliAsync(string triageDllPath, string workingDir)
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
        psi.ArgumentList.Add(CaseOutput.Root(OutputDir));
        // --case-number is REQUIRED by the scan command (it matches the GUI: no unattributed
        // report). Pure metadata — it changes nothing this fixture asserts on.
        psi.ArgumentList.Add("--case-number");
        psi.ArgumentList.Add(CaseOutput.Number);
        psi.ArgumentList.Add("--license");
        psi.ArgumentList.Add(_licensePath!);
        // Explicit EMPTY sidecar. These assertions are about what the walk touches with NO
        // operator reference data provisioned, and leaving --sidecar off meant "whatever happens to
        // resolve beside the binary" — which, once SidecarBase learned to find an enclosing sidecar
        // tree, became the developer's real 2 GB hashset collection. A known-bad set present turns
        // on Stage-2 hashing, which opens file bodies, which is precisely what this fixture asserts
        // does not happen. A forensic-integrity fixture must never depend on what is on the host.
        Directory.CreateDirectory(EmptySidecarDir);
        psi.ArgumentList.Add("--sidecar");
        psi.ArgumentList.Add(EmptySidecarDir);
        psi.Environment["DOTNET_ROLL_FORWARD"] = "LatestMajor";
        // The injection seam this whole fixture depends on: scoped to THIS child process only,
        // never the test host process (see class doc).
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
