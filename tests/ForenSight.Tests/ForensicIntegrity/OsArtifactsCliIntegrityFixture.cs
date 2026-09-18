using System.Diagnostics;
using Microsoft.Data.Sqlite;
using Xunit;

namespace ForenSight.Tests.ForensicIntegrity;

/// <summary>
/// Gateway #15 (OS Filesystem &amp; System-Artifacts Suite) forensic-integrity fixture, extended
/// 2026-08-21 to also cover Gateway #20's two Event Log modules. Runs the REAL `triage scan` CLI
/// binary out-of-process, ONE run, `--lab`, naming all eight registry-visible modules —
/// <c>windows.artifacts</c>, <c>windows.artifacts.lab</c>, <c>windows.eventlogs</c>,
/// <c>windows.eventlogs.lab</c>, <c>macos.artifacts</c>, <c>macos.artifacts.lab</c>,
/// <c>linux.artifacts</c>, <c>linux.artifacts.lab</c> — against a SYNTHETIC macOS-shaped home tree.
/// Never real case data.
///
/// The seam: every user-rooted collector in this suite resolves its own root via
/// <c>Environment.GetFolderPath(SpecialFolder.UserProfile)</c>, which on Unix is <c>$HOME</c>. Injecting
/// HOME into the child process only (never the test host) points MacPersistenceCollector /
/// MacShellHistoryCollector / MacRecentItemsCollector / MacTccCollector / MacExecutionUsageCollector at
/// files this fixture created — so the collectors' REAL file-read/SQLite-open paths are genuinely
/// exercised, not runtime-gated to empty. Same technique as
/// <see cref="MultiCollectorCliIntegrityFixture"/> / <see cref="KeywordHashCliIntegrityFixture"/>.
///
/// Coverage limits, stated honestly (see the gateway doc §7 phase-0/1a notes, which already disclose
/// them): on this macOS dev host the Windows/Linux modules (now including both Event Log modules)
/// runtime-gate to empty, so their integrity contribution here is "a gated module still writes
/// nothing"; the EVTX parse path itself is covered by the real-VM-byte-validated synthetic-fixture
/// unit tests in Functional/EvtxParserTests.cs, not by this fixture. FSEvents AND Spotlight
/// (<c>macos.artifacts.lab</c>) read fixed OS locations (<c>/.fseventsd</c> + <c>/Volumes/*/
/// .fseventsd</c>; <c>/.Spotlight-V100</c> + <c>/System/Volumes/Data/.Spotlight-V100</c> +
/// <c>/Volumes/*/.Spotlight-V100</c>) — not HOME-redirectable, so both are exercised only as far
/// as this host's permissions allow (root-owned → skip+disclose; Spotlight's own real-byte-format
/// coverage lives in Functional/SpotlightStoreParserTests.cs instead).
/// </summary>
public sealed class OsArtifactsCliIntegrityFixture : IAsyncLifetime
{
    private const string ModuleSpec =
        "windows.artifacts,windows.artifacts.lab,windows.eventlogs,windows.eventlogs.lab," +
        "macos.artifacts,macos.artifacts.lab,linux.artifacts,linux.artifacts.lab," +
        "linux.containers,linux.containers.lab";

    private readonly string _scratchRoot =
        Path.Combine(Path.GetTempPath(), "forensight-osartifacts-integrity-" + Guid.NewGuid().ToString("N"));

    // See CliTempScope's doc: scopes the OuterTemp assertion to a dir only this fixture's child
    // process can write to, instead of the shared, nondeterministic OS temp dir.
    private readonly CliTempScope _cliTempScope = new();

    /// <summary>The private temp dir the spawned CLI was given; what the outer-temp assertion
    /// actually watches, so a failure message names the directory it really checked.</summary>
    public string CliTempDir => _cliTempScope.Path;

    /// <summary>True on a non-Unix host — the HOME-env injection seam is Unix-only; tests skip
    /// cleanly (not fail), matching the runtime gating discipline.</summary>
    public bool Skipped { get; private set; }

    public string HomeDir { get; private set; } = null!;
    public string TargetDir { get; private set; } = null!;
    public string SidecarDir { get; private set; } = null!;
    public string OutputDir { get; private set; } = null!;

    /// <summary>Every seeded synthetic artifact, keyed by absolute path — the full recursive tree,
    /// so a NEW file appearing anywhere under the synthetic home (a stray -wal, a recovered-hive
    /// copy, a log) is caught, not just a mutation of a file we happened to list.</summary>
    public IReadOnlyDictionary<string, FileStat> HomeBefore { get; private set; } = null!;
    public IReadOnlyDictionary<string, FileStat> HomeAfter { get; private set; } = null!;

    public IReadOnlyDictionary<string, FileStat> TargetBefore { get; private set; } = null!;
    public IReadOnlyDictionary<string, FileStat> TargetAfter { get; private set; } = null!;

    public IReadOnlySet<string> OuterTempBefore { get; private set; } = null!;
    public IReadOnlySet<string> OuterTempAfter { get; private set; } = null!;

    public string WorkingDir { get; private set; } = null!;
    public IReadOnlySet<string> WorkingDirBefore { get; private set; } = null!;
    public IReadOnlySet<string> WorkingDirAfter { get; private set; } = null!;

    public int ExitCode { get; private set; }
    public string StdOut { get; private set; } = "";
    public string StdErr { get; private set; } = "";
    public string FactsJson { get; private set; } = "";
    public string FootprintJson { get; private set; } = "";

    public string SeededLaunchAgent { get; private set; } = null!;
    public string SeededZshHistory { get; private set; } = null!;
    public string SeededSfl2 { get; private set; } = null!;
    public string SeededTccDb { get; private set; } = null!;
    public string SeededKnowledgeCDb { get; private set; } = null!;
    public string SeededQuarantineDb { get; private set; } = null!;

    public async Task InitializeAsync()
    {
        if (!OperatingSystem.IsMacOS() && !OperatingSystem.IsLinux())
        {
            Skipped = true;
            return;
        }

        HomeDir = Path.Combine(_scratchRoot, "home");
        TargetDir = Path.Combine(_scratchRoot, "target");
        SidecarDir = Path.Combine(_scratchRoot, "sidecar");
        OutputDir = CaseOutput.Folder(_scratchRoot, "output");
        Directory.CreateDirectory(HomeDir);
        Directory.CreateDirectory(TargetDir);
        Directory.CreateDirectory(SidecarDir);

        await SeedSyntheticHomeAsync();

        var evidenceTxt = Path.Combine(TargetDir, "evidence.txt");
        await File.WriteAllTextAsync(evidenceTxt, "synthetic fixture content, not real evidence\n");

        // Let filesystem timestamp granularity settle before the "before" snapshot.
        await Task.Delay(1100);

        HomeBefore = SnapshotTree(HomeDir);
        TargetBefore = SnapshotTree(TargetDir);

        var triageDllPath = FindTriageDll();
        WorkingDir = Path.GetDirectoryName(triageDllPath)!;
        OuterTempBefore = SnapshotTopLevel(_cliTempScope.Path);
        WorkingDirBefore = SnapshotTopLevel(WorkingDir);

        (ExitCode, StdOut, StdErr) = await RunCliAsync(triageDllPath);

        HomeAfter = SnapshotTree(HomeDir);
        TargetAfter = SnapshotTree(TargetDir);
        OuterTempAfter = SnapshotTopLevel(_cliTempScope.Path);
        WorkingDirAfter = SnapshotTopLevel(WorkingDir);

        var factsPath = Path.Combine(OutputDir, "facts.json");
        FactsJson = File.Exists(factsPath) ? await File.ReadAllTextAsync(factsPath) : "";
        var footprintPath = Path.Combine(OutputDir, "footprint.json");
        FootprintJson = File.Exists(footprintPath) ? await File.ReadAllTextAsync(footprintPath) : "";
    }

    public Task DisposeAsync()
    {
        try { Directory.Delete(_scratchRoot, recursive: true); }
        catch { /* best-effort cleanup of our own scratch dir */ }
        _cliTempScope.Dispose();
        return Task.CompletedTask;
    }

    // ---- synthetic artifact seeding (no real case data anywhere in here) -------------------------

    private async Task SeedSyntheticHomeAsync()
    {
        // MacPersistenceCollector: user LaunchAgents plist (XML plist path of PlistReader.ParseAny).
        var launchAgents = Path.Combine(HomeDir, "Library", "LaunchAgents");
        Directory.CreateDirectory(launchAgents);
        SeededLaunchAgent = Path.Combine(launchAgents, "com.forensight.synthetic.plist");
        await File.WriteAllTextAsync(SeededLaunchAgent,
            """
            <?xml version="1.0" encoding="UTF-8"?>
            <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
            <plist version="1.0">
            <dict>
              <key>Label</key><string>com.forensight.synthetic</string>
              <key>ProgramArguments</key>
              <array><string>/usr/bin/true</string><string>--synthetic</string></array>
              <key>RunAtLoad</key><true/>
            </dict>
            </plist>
            """);

        // MacShellHistoryCollector: zsh EXTENDED_HISTORY + plain bash/python shapes.
        SeededZshHistory = Path.Combine(HomeDir, ".zsh_history");
        await File.WriteAllTextAsync(SeededZshHistory, ": 1700000000:0;echo synthetic-zsh-command\n");
        await File.WriteAllTextAsync(Path.Combine(HomeDir, ".bash_history"), "echo synthetic-bash-command\n");
        await File.WriteAllTextAsync(Path.Combine(HomeDir, ".python_history"), "print('synthetic')\n");

        // MacRecentItemsCollector: *.sfl2 — read as a plist, path-like strings recovered.
        var sflDir = Path.Combine(HomeDir, "Library", "Application Support", "com.apple.sharedfilelist",
            "com.apple.LSSharedFileList.RecentDocuments");
        Directory.CreateDirectory(sflDir);
        SeededSfl2 = Path.Combine(sflDir, "com.forensight.synthetic.sfl2");
        await File.WriteAllTextAsync(SeededSfl2,
            """
            <?xml version="1.0" encoding="UTF-8"?>
            <plist version="1.0">
            <dict>
              <key>$objects</key>
              <array>
                <string>/Users/synthetic/Documents/synthetic-recent.txt</string>
                <string>com.forensight.synthetic.app</string>
              </array>
            </dict>
            </plist>
            """);

        // MacTccCollector (user TCC.db), MacExecutionUsageCollector (knowledgeC.db + QuarantineEventsV2)
        // — real SQLite files carrying the real schemas, so BrowserSqliteAcquisition's copy-then-open
        // path and the collectors' actual queries run for real.
        var tccDir = Path.Combine(HomeDir, "Library", "Application Support", "com.apple.TCC");
        Directory.CreateDirectory(tccDir);
        SeededTccDb = Path.Combine(tccDir, "TCC.db");
        await CreateDbAsync(SeededTccDb,
            "CREATE TABLE access (service TEXT, client TEXT, auth_value INTEGER, last_modified INTEGER);",
            "INSERT INTO access VALUES ('kTCCServiceCamera', 'com.forensight.synthetic', 2, 1700000000);");

        var knowledgeDir = Path.Combine(HomeDir, "Library", "Application Support", "Knowledge");
        Directory.CreateDirectory(knowledgeDir);
        SeededKnowledgeCDb = Path.Combine(knowledgeDir, "knowledgeC.db");
        await CreateDbAsync(SeededKnowledgeCDb,
            "CREATE TABLE ZOBJECT (ZSTREAMNAME VARCHAR, ZVALUESTRING VARCHAR, ZSTARTDATE TIMESTAMP, ZENDDATE TIMESTAMP);",
            "INSERT INTO ZOBJECT VALUES ('/app/usage', 'com.forensight.synthetic', 700000000.5, 700000060.5);");

        var prefsDir = Path.Combine(HomeDir, "Library", "Preferences");
        Directory.CreateDirectory(prefsDir);
        SeededQuarantineDb = Path.Combine(prefsDir, "com.apple.LaunchServices.QuarantineEventsV2");
        await CreateDbAsync(SeededQuarantineDb,
            """
            CREATE TABLE LSQuarantineEvent (
              LSQuarantineEventIdentifier TEXT PRIMARY KEY, LSQuarantineTimeStamp REAL,
              LSQuarantineAgentBundleIdentifier TEXT, LSQuarantineAgentName TEXT,
              LSQuarantineDataURLString TEXT, LSQuarantineSenderName TEXT,
              LSQuarantineSenderAddress TEXT, LSQuarantineTypeNumber INTEGER,
              LSQuarantineOriginTitle TEXT, LSQuarantineOriginURLString TEXT,
              LSQuarantineOriginAlias BLOB);
            """,
            "INSERT INTO LSQuarantineEvent (LSQuarantineEventIdentifier, LSQuarantineTimeStamp, " +
            "LSQuarantineAgentName, LSQuarantineDataURLString) " +
            "VALUES ('SYNTHETIC-0001', 700000000.5, 'SyntheticBrowser', 'https://example.invalid/synthetic.dmg');");
    }

    private static async Task CreateDbAsync(string path, params string[] statements)
    {
        // journal_mode stays at the default (delete), so no -wal/-shm sibling is left next to the
        // seeded file — any -wal/-shm the AFTER snapshot finds therefore came from the tool.
        await using (var conn = new SqliteConnection($"Data Source={path}"))
        {
            await conn.OpenAsync();
            foreach (var sql in statements)
            {
                await using var cmd = conn.CreateCommand();
                cmd.CommandText = sql;
                await cmd.ExecuteNonQueryAsync();
            }
        }
        SqliteConnection.ClearAllPools();
    }

    // ---- snapshots -------------------------------------------------------------------------------

    /// <summary>Full recursive file snapshot: path → size + atime/mtime/ctime. Catches an added or
    /// removed file anywhere in the tree, not merely a mutation of a pre-listed one.</summary>
    private static Dictionary<string, FileStat> SnapshotTree(string root) =>
        Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories)
            .ToDictionary(f => f, FileStat.Capture, StringComparer.Ordinal);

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

    private async Task<(int ExitCode, string StdOut, string StdErr)> RunCliAsync(string triageDllPath)
    {
        // §15 launch gate: FULL tier so the three `.lab` modules are entitled too.
        var licensePath = await DevLicense.IssueAsync(Path.Combine(_scratchRoot, "test.forensight"));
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
        psi.ArgumentList.Add(ModuleSpec);
        psi.ArgumentList.Add("--target");
        psi.ArgumentList.Add(TargetDir);
        psi.ArgumentList.Add("--output");
        psi.ArgumentList.Add(CaseOutput.Root(OutputDir));
        // --case-number is REQUIRED by the scan command (it matches the GUI: no unattributed
        // report). Pure metadata — it changes nothing this fixture asserts on.
        psi.ArgumentList.Add("--case-number");
        psi.ArgumentList.Add(CaseOutput.Number);
        psi.ArgumentList.Add("--license");
        psi.ArgumentList.Add(licensePath);
        psi.ArgumentList.Add("--sidecar");
        psi.ArgumentList.Add(SidecarDir);
        psi.ArgumentList.Add("--lab"); // unlocks the three .lab modules' Lab-Mode gate
        psi.Environment["DOTNET_ROLL_FORWARD"] = "LatestMajor";
        // Scoped to THIS child process only, never the test host — the synthetic-home seam.
        psi.Environment["HOME"] = HomeDir;
        _cliTempScope.Apply(psi);

        using var proc = Process.Start(psi)!;
        using var cts = new CancellationTokenSource(TimeSpan.FromMinutes(5));
        var stdOutTask = proc.StandardOutput.ReadToEndAsync(cts.Token);
        var stdErrTask = proc.StandardError.ReadToEndAsync(cts.Token);
        await proc.WaitForExitAsync(cts.Token);
        return (proc.ExitCode, await stdOutTask, await stdErrTask);
    }
}
