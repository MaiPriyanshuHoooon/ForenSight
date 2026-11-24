using System.Diagnostics;
using System.Text;
using Microsoft.Data.Sqlite;
using Xunit;

namespace ForenSight.Tests.ForensicIntegrity;

/// <summary>
/// Runs `triage scan --module crossplatform.filecategory` out-of-process TWICE against the SAME
/// synthetic HOME (once WITHOUT <c>--lab</c>, once WITH) to prove A3's crypto-wallet deep parse
/// (docs/decisions/file-category.md §5, already-approved Gateway #3) end to end through the REAL
/// CLI: the Lab-Mode double-gate is a genuine no-op off, real facts land on, and — the whole
/// point of running this through the full pipeline instead of just in-process — no planted secret
/// (a fake seed phrase / vault ciphertext) survives all the way into report.html.
///
/// Plants, under one synthetic HOME (never real case data):
///  - a Bitcoin Core SQLite wallet.dat (real sqlite header + schema) with an "mkey" record whose
///    VALUE is a marker string that must never surface anywhere,
///  - an Electrum wallet file whose "seed" is a distinct marker string,
///  - a hand-framed LevelDB .log store at a real MetaMask extension id under a Chrome profile,
///    whose one record is a vault (data/iv/salt) shape with a distinct ciphertext marker.
///
/// Skips cleanly (not fail) on Windows — this fixture's HOME-env injection seam
/// (<c>Environment.GetFolderPath(SpecialFolder.UserProfile)</c> reading the HOME env var) is
/// Unix-only, same discipline as <see cref="FileCategoryCliIntegrityFixture"/>.
/// </summary>
public sealed class WalletDeepParseCliIntegrityFixture : IAsyncLifetime
{
    private readonly string _scratchRoot =
        Path.Combine(Path.GetTempPath(), "forensight-walletdeepparse-integrity-" + Guid.NewGuid().ToString("N"));

    // See CliTempScope's doc: scopes the OuterTemp assertion to a dir only this fixture's child
    // process can write to, instead of the shared, nondeterministic OS temp dir.
    private readonly CliTempScope _cliTempScope = new();

    /// <summary>The private temp dir the spawned CLI was given; what the outer-temp assertion
    /// actually watches, so a failure message names the directory it really checked.</summary>
    public string CliTempDir => _cliTempScope.Path;

    /// <summary>A directory that exists and holds no reference data at all — the sidecar these runs
    /// are meant to have. Created under this fixture's own scratch root, so it is deleted with it.</summary>
    private string EmptySidecarDir => Path.Combine(_scratchRoot, "sidecar-empty");

    public const string SeedMarker = "PLANTEDSEEDPHRASEMARKERshouldneverappearanywhereinoutput";
    public const string MkeyMarker = "PLANTEDMKEYVALUEMARKERshouldneverappearanywhereinoutput";
    public const string VaultCiphertextMarker = "PLANTEDVAULTCIPHERTEXTMARKERshouldneverappearanywhereinoutput";

    public bool Skipped { get; private set; }

    public string HomeDir { get; private set; } = null!;
    public string TargetDir { get; private set; } = null!;
    public string OutputDirOff { get; private set; } = null!;
    public string OutputDirOn { get; private set; } = null!;

    public string BitcoinWalletFile { get; private set; } = null!;
    public string ElectrumWalletFile { get; private set; } = null!;
    public string MetaMaskLogFile { get; private set; } = null!;
    public string MetaMaskStoreDir { get; private set; } = null!;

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
    public string ReportHtml2 { get; private set; } = "";

    public async Task InitializeAsync()
    {
        if (!OperatingSystem.IsMacOS() && !OperatingSystem.IsLinux())
        {
            Skipped = true;
            return;
        }

        HomeDir = Path.Combine(_scratchRoot, "home");
        TargetDir = Path.Combine(_scratchRoot, "target");
        OutputDirOff = CaseOutput.Folder(_scratchRoot, "output-off");
        OutputDirOn = CaseOutput.Folder(_scratchRoot, "output-on");
        Directory.CreateDirectory(HomeDir);
        Directory.CreateDirectory(TargetDir);
        Directory.CreateDirectory(OutputDirOff);
        Directory.CreateDirectory(OutputDirOn);

        BuildSyntheticHome();

        var trackedFiles = new[] { BitcoinWalletFile, ElectrumWalletFile, MetaMaskLogFile };

        // Let filesystem timestamp granularity settle before the "before" snapshot, same
        // discipline as every other CLI-integrity fixture in this suite.
        await Task.Delay(1100);

        HomeBefore = trackedFiles.ToDictionary(f => f, FileStat.Capture);

        var triageDllPath = FindTriageDll();
        var workingDir = Path.GetDirectoryName(triageDllPath)!;
        OuterTempBefore = SnapshotOuterTemp();

        (ExitCode1, StdOut1, StdErr1) = await RunCliAsync(triageDllPath, workingDir, OutputDirOff, lab: false);
        HomeAfterRun1 = trackedFiles.ToDictionary(f => f, FileStat.Capture);

        (ExitCode2, StdOut2, StdErr2) = await RunCliAsync(triageDllPath, workingDir, OutputDirOn, lab: true);
        HomeAfterRun2 = trackedFiles.ToDictionary(f => f, FileStat.Capture);

        OuterTempAfter = SnapshotOuterTemp();

        FactsJson1 = await ReadIfExists(Path.Combine(OutputDirOff, "facts.json"));
        FootprintJson1 = await ReadIfExists(Path.Combine(OutputDirOff, "footprint.json"));
        FactsJson2 = await ReadIfExists(Path.Combine(OutputDirOn, "facts.json"));
        FootprintJson2 = await ReadIfExists(Path.Combine(OutputDirOn, "footprint.json"));
        ReportHtml2 = await ReadIfExists(Path.Combine(OutputDirOn, "report.html"));
    }

    public Task DisposeAsync()
    {
        try { Directory.Delete(_scratchRoot, recursive: true); }
        catch { /* best-effort cleanup of our own scratch dir */ }
        _cliTempScope.Dispose();
        return Task.CompletedTask;
    }

    private static async Task<string> ReadIfExists(string path) => File.Exists(path) ? await File.ReadAllTextAsync(path) : "";

    private void BuildSyntheticHome()
    {
        if (!OperatingSystem.IsMacOS() && !OperatingSystem.IsLinux())
            return; // unreachable — InitializeAsync already gates this before calling in

        // ---- Bitcoin Core wallet.dat: real SQLite header + schema, "mkey" VALUE is a marker. ----
        var bitcoinDir = Path.Combine(HomeDir, WalletFixturePaths.BitcoinCoreRelativePath());
        Directory.CreateDirectory(bitcoinDir);
        BitcoinWalletFile = Path.Combine(bitcoinDir, "wallet.dat");
        BuildBitcoinCoreSqliteWallet(BitcoinWalletFile);

        // ---- Electrum wallet: plaintext JSON, "seed" is a marker. ------------------------------
        var electrumDir = Path.Combine(HomeDir, ".electrum", "wallets");
        Directory.CreateDirectory(electrumDir);
        ElectrumWalletFile = Path.Combine(electrumDir, "default_wallet");
        File.WriteAllText(ElectrumWalletFile, System.Text.Json.JsonSerializer.Serialize(new
        {
            wallet_type = "standard",
            seed_type = "segwit",
            use_encryption = false,
            keystore = new { seed = SeedMarker, xpub = "zpub6jftahH18ngZx" },
        }));

        // ---- MetaMask LevelDB store under a real Chrome profile (needs "Preferences" so
        // ChromiumBrowserCollector.DiscoverAllProfiles' LooksLikeProfile check fires). -----------
        var chromeProfileDir = OperatingSystem.IsMacOS()
            ? Path.Combine(HomeDir, "Library", "Application Support", "Google", "Chrome", "Default")
            : Path.Combine(HomeDir, ".config", "google-chrome", "Default");
        Directory.CreateDirectory(chromeProfileDir);
        File.WriteAllText(Path.Combine(chromeProfileDir, "Preferences"), "{}");

        MetaMaskStoreDir = Path.Combine(chromeProfileDir, "Local Extension Settings", "nkbihfbeogaeaoehlefnkodbefgpgknn");
        Directory.CreateDirectory(MetaMaskStoreDir);
        MetaMaskLogFile = Path.Combine(MetaMaskStoreDir, "000003.log");

        var vaultJson = System.Text.Json.JsonSerializer.Serialize(new
        {
            data = VaultCiphertextMarker,
            iv = "aaaaaaaaaaaaaaaaaaaaaaaa",
            salt = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        });
        WriteLevelDbLog(MetaMaskLogFile, new[]
        {
            (Encoding.UTF8.GetBytes("KeyringController"), Encoding.UTF8.GetBytes(vaultJson)),
        });
    }

    private static void BuildBitcoinCoreSqliteWallet(string path)
    {
        using var conn = new SqliteConnection($"Data Source={path}");
        conn.Open();
        using (var create = conn.CreateCommand())
        {
            create.CommandText = "CREATE TABLE main (key BLOB PRIMARY KEY NOT NULL, value BLOB NOT NULL);";
            create.ExecuteNonQuery();
        }

        void Insert(byte[] key, byte[] value)
        {
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "INSERT INTO main (key, value) VALUES ($k, $v);";
            cmd.Parameters.AddWithValue("$k", key);
            cmd.Parameters.AddWithValue("$v", value);
            cmd.ExecuteNonQuery();
        }

        byte[] CompactString(string s)
        {
            var bytes = Encoding.UTF8.GetBytes(s);
            return new byte[] { (byte)bytes.Length }.Concat(bytes).ToArray();
        }

        Insert(CompactString("mkey").Concat(new byte[] { 0x00 }).ToArray(), Encoding.ASCII.GetBytes(MkeyMarker));
        var nameKey = CompactString("name").Concat(CompactString("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa")).ToArray();
        Insert(nameKey, CompactString("everyday checking address"));
    }

    // Hand-frames a minimal LevelDB .log (7-byte header, one FULL-type WriteBatch) — same
    // technique WalletDeepParseTests.WriteLevelDbLog uses.
    private static void WriteLevelDbLog(string path, (byte[] Key, byte[] Value)[] records)
    {
        using var body = new MemoryStream();
        foreach (var (key, value) in records)
        {
            body.WriteByte(1); // tag: put
            var kl = Varint(key.Length); body.Write(kl); body.Write(key);
            var vl = Varint(value.Length); body.Write(vl); body.Write(value);
        }
        var batch = new byte[12 + body.Length];
        BitConverter.GetBytes(1UL).CopyTo(batch, 0);
        BitConverter.GetBytes((uint)records.Length).CopyTo(batch, 8);
        body.ToArray().CopyTo(batch, 12);

        using var file = new FileStream(path, FileMode.Create, FileAccess.Write);
        file.Write(new byte[4]);
        file.Write(BitConverter.GetBytes((ushort)batch.Length));
        file.WriteByte(1); // FULL
        file.Write(batch);
    }

    private static byte[] Varint(int n)
    {
        var bytes = new List<byte>();
        var v = (uint)n;
        while (v >= 0x80) { bytes.Add((byte)((v & 0x7F) | 0x80)); v >>= 7; }
        bytes.Add((byte)v);
        return bytes.ToArray();
    }

    /// <summary>Same discipline as every other fixture sharing [Collection("CliIntegrity")]: no
    /// blanket "forensight-" filter, so this module's OWN leaked "forensight-wallet-scratch-*" dir
    /// (if the finally-block purge in FileCategoryModule.RunWalletDeepParseAsync ever regressed)
    /// stays VISIBLE and fails the test.</summary>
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

    // §15 launch gate: the CLI refuses to run any module without a valid licence.
    private string? _licensePath;

    private async Task<(int ExitCode, string StdOut, string StdErr)> RunCliAsync(
        string triageDllPath, string workingDir, string outputDir, bool lab)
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
        if (lab)
            psi.ArgumentList.Add("--lab");
        psi.Environment["DOTNET_ROLL_FORWARD"] = "LatestMajor";
        // The injection seam this whole fixture depends on — scoped to THIS child process only.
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
