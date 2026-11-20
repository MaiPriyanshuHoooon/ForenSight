using ForenSight.Core;
using ForenSight.Modules.Crossplatform;
using ForenSight.Modules.MacOS;
using Microsoft.Data.Sqlite;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Parent-module contract tests for Browser Artifacts (docs/gateways/browser-artifacts.md):
/// the ephemeral scratch-directory lifecycle (§5 #2 — copies live only in scratch, deleted
/// before the module returns) and the runtime-OS-gating contract (§4) that every sub-collector
/// and the parent must honor.
/// </summary>
public sealed class BrowserArtifactsModuleTests
{
    [Fact]
    public async Task CollectAsync_returns_empty_and_creates_no_scratch_directory_on_an_unsupported_host()
    {
        var context = NewContext(HostOs.Unknown);
        var before = BrowserScratchDirs();

        var facts = await new BrowserArtifactsModule().CollectAsync(context, CancellationToken.None);

        Assert.Empty(facts);
        Assert.Empty(BrowserScratchDirs().Except(before)); // never even created a scratch dir for an unsupported OS
    }

    [Fact]
    public async Task CollectAsync_deletes_its_scratch_directory_after_completion_even_though_it_ran()
    {
        // Off-Windows only: the forced-Windows probe path $HOME/AppData/... does not exist here, so the scratch create-then-delete runs for real while no personal browser data is touched.
        // On a real Windows host that path IS the live user profile, so this would read actual Edge/Chrome data — banned by the no-real-user-data rule; Windows scratch lifecycle is covered by the CLI integrity fixtures' synthetic HOME instead.
        if (OperatingSystem.IsWindows())
            return;

        var context = NewContext(HostOs.Windows);
        var before = BrowserScratchDirs();

        var facts = await new BrowserArtifactsModule().CollectAsync(context, CancellationToken.None);

        Assert.Empty(facts); // no matching profiles found under this host's real (non-Windows-shaped) home
        Assert.Empty(BrowserScratchDirs().Except(before)); // the scratch dir it DID create was fully removed
    }

    [Fact]
    public async Task CollectAsync_survives_an_uncreatable_scratch_area_and_discloses_it()
    {
        using var output = new TempDirectory();
        using var home = new TempDirectory();
        File.WriteAllText(CollectionContext.ScratchRootFor(output.Path), "x"); // a FILE where the scratch root must be -> CreateDirectory throws
        var context = new CollectionContext
        {
            TargetPath = output.Path, OutputDirectory = output.Path, HomeDirectoryOverride = home.Path,
            Progress = new ProgressBroadcaster(), Footprint = new FootprintLog(),
        };

        var facts = await new BrowserArtifactsModule().CollectAsync(context, CancellationToken.None);

        Assert.Empty(facts);
        Assert.Contains(context.Footprint.Snapshot(), e => e.Detail.Contains("Scratch area"));
    }

    [Fact]
    public async Task CollectAsync_turns_a_permission_denied_browser_root_into_a_Collection_Blocked_fact_not_silence()
    {
        if (OperatingSystem.IsWindows() || Environment.IsPrivilegedProcess)
            return; // chmod 000 does not bind root/Windows

        using var output = new TempDirectory();
        using var home = new TempDirectory();
        var support = Path.Combine(home.Path, "Library", "Application Support");
        var denied = new[]
        {
            Path.Combine(support, "Google", "Chrome"),   // root exists, listing denied
            Path.Combine(support, "Firefox"),            // profiles.ini unreadable inside a 000 dir
            Path.Combine(home.Path, "Library", "Safari"),
        };
        foreach (var d in denied) Directory.CreateDirectory(d);
        Directory.CreateDirectory(Path.Combine(support, "BraveSoftware")); // parent 000: root not even stat-able
        Directory.CreateDirectory(Path.Combine(support, "BraveSoftware", "Brave-Browser"));
        var modes = denied.Append(Path.Combine(support, "BraveSoftware")).ToList();
        foreach (var d in modes) File.SetUnixFileMode(d, UnixFileMode.None);
        try
        {
            var context = new CollectionContext
            {
                TargetPath = output.Path, OutputDirectory = output.Path, HomeDirectoryOverride = home.Path,
                Progress = new ProgressBroadcaster(), Footprint = new FootprintLog(), HostOs = HostOs.MacOS,
            };

            var facts = await new BrowserArtifactsModule().CollectAsync(context, CancellationToken.None);

            var blocked = facts.Where(f => f.SubArtifact == "Collection Blocked").Select(f => f.Fields["browser"]).ToList();
            Assert.Contains("Chrome", blocked);
            Assert.Contains("Brave", blocked);
            Assert.Contains("Firefox", blocked);
            Assert.Contains("Safari", blocked);
            Assert.Equal(blocked.Count, blocked.Distinct().Count()); // one row per browser per home
            Assert.All(facts.Where(f => f.SubArtifact == "Collection Blocked"), f => Assert.Contains("Full Disk Access", f.Fields["fix"]));
            Assert.Contains(context.Footprint.Snapshot(), e => e.Detail.Contains("access denied"));
        }
        finally
        {
            foreach (var d in modes) File.SetUnixFileMode(d, (UnixFileMode)0b111_000_000);
        }
    }

    [Fact]
    public async Task Fallback_read_stamps_home_folder_discloses_wal_only_schema_and_keeps_sibling_profile()
    {
        if (OperatingSystem.IsWindows())
            return;

        using var output = new TempDirectory();
        using var home = new TempDirectory();
        File.WriteAllText(CollectionContext.ScratchRootFor(output.Path), "x"); // scratch cannot be created -> immutable fallback
        var root = Path.Combine(home.Path, ".config", "google-chrome");

        // "Profile 1": ordinary closed DB with one URL.
        var good = Directory.CreateDirectory(Path.Combine(root, "Profile 1")).FullName;
        using (var c = new SqliteConnection($"Data Source={Path.Combine(good, "History")};Pooling=False"))
        {
            c.Open();
            Exec(c, "CREATE TABLE urls(id INTEGER PRIMARY KEY,url TEXT,title TEXT,visit_count INT,last_visit_time INT);" +
                    "INSERT INTO urls(url,title,visit_count,last_visit_time) VALUES('https://example.test/','t',1,13300000000000000);");
        }

        // "Default": WAL-mode DB whose schema lives ONLY in the -wal (connection held open, autocheckpoint off).
        var walDir = Directory.CreateDirectory(Path.Combine(root, "Default")).FullName;
        using var wal = new SqliteConnection($"Data Source={Path.Combine(walDir, "History")};Pooling=False");
        wal.Open();
        Exec(wal, "PRAGMA journal_mode=WAL;PRAGMA wal_autocheckpoint=0;");
        Exec(wal, "CREATE TABLE urls(id INTEGER PRIMARY KEY,url TEXT,title TEXT,visit_count INT,last_visit_time INT);" +
                  "INSERT INTO urls(url) VALUES('https://wal-only.test/');");
        Assert.True(File.Exists(Path.Combine(walDir, "History-wal")));

        var context = new CollectionContext
        {
            TargetPath = output.Path, OutputDirectory = output.Path, HomeDirectoryOverride = home.Path,
            Progress = new ProgressBroadcaster(), Footprint = new FootprintLog(), HostOs = HostOs.Linux,
        };

        var facts = await new BrowserArtifactsModule().CollectAsync(context, CancellationToken.None);

        if (!OperatingSystem.IsMacOS())
        {
            // Linux: with no scratch copy the store is refused, never reopened by name (only macOS can read the vetted descriptor via /dev/fd).
            Assert.DoesNotContain(facts, f => f.SubArtifact == "Browsing History");
            Assert.Contains(context.Footprint.Snapshot(), e => e.Detail.Contains("not read") && e.Detail.Contains("by name is refused"));
            return;
        }
        var sibling = facts.Where(f => f.SubArtifact == "Browsing History" && f.Fields["profile"] == "Profile 1").ToList();
        Assert.Single(sibling);
        Assert.Equal(Path.GetFileName(home.Path), sibling[0].Fields["home_folder"]);
        Assert.DoesNotContain(facts, f => f.Fields.GetValueOrDefault("url") == "https://wal-only.test/"); // fallback excludes WAL-pending rows...
        Assert.Contains(context.Footprint.Snapshot(), e => e.Detail.Contains("no such table") && e.Detail.Contains("WAL")); // ...and says so
        Assert.Single(context.Footprint.Snapshot(), e => e.Detail.StartsWith("Home directory discovery: privilege")); // homes resolved once
    }

    [Fact]
    public async Task Immutable_open_handles_a_path_containing_semicolon_question_mark_and_hash()
    {
        if (OperatingSystem.IsWindows())
            return; // these characters are not valid in Windows file names

        using var dir = new TempDirectory();
        var evil = Directory.CreateDirectory(Path.Combine(dir.Path, "a;Data Source=/etc/passwd;b?c#d")).FullName;
        var db = Path.Combine(evil, "History");
        using (var c = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = db, Pooling = false }.ToString()))
        {
            c.Open();
            Exec(c, "CREATE TABLE t(x INT);INSERT INTO t VALUES(42);");
        }

        using var conn = await ForenSight.Modules.Common.BrowserSqliteAcquisition.OpenAsync(
            db, Directory.CreateDirectory(Path.Combine(dir.Path, "scratch")).FullName, "test.browser", "Browsing History", new FootprintLog(), CancellationToken.None); // a scratch area, so every OS takes the copy path (Linux refuses in-place by design)

        Assert.NotNull(conn);
        using var cmd = conn!.CreateCommand();
        cmd.CommandText = "SELECT x FROM t";
        Assert.Equal(42L, cmd.ExecuteScalar());
    }

    private static void Exec(SqliteConnection c, string sql)
    {
        using var cmd = c.CreateCommand();
        cmd.CommandText = sql;
        cmd.ExecuteNonQuery();
    }

    // ---- Safari sub-collector: runtime OS gating (§4) --------------------------------------
    [Theory]
    [InlineData(HostOs.Windows)]
    [InlineData(HostOs.Linux)]
    public async Task Safari_subcollector_returns_empty_and_clean_on_a_non_macOS_host(HostOs hostOs)
    {
        using var scratch = new TempDirectory();
        var context = NewContext(hostOs);

        var facts = await SafariBrowserCollector.CollectAsync("test.browser", scratch.Path, context, CancellationToken.None);

        Assert.Empty(facts);
        Assert.Empty(context.Footprint.Snapshot()); // clean skip — no probing, no logged side effect, no throw
    }

    private static CollectionContext NewContext(HostOs hostOs)
    {
        // Browser Artifacts never reads TargetPath (it discovers browser profile homes itself)
        // and never writes to OutputDirectory directly (the report generator does, later) — a
        // shared placeholder path is fine here, nothing under it is actually touched.
        var placeholder = Path.GetTempPath();
        return new CollectionContext
        {
            TargetPath = placeholder,
            OutputDirectory = placeholder,
            Progress = new ProgressBroadcaster(),
            Footprint = new FootprintLog(),
            HostOs = hostOs,
        };
    }

    // A set, not a count: temp is shared with every test running in parallel, and another test's own
    // scratch dir vanishing mid-assertion made a count comparison fail on win-x64 with nothing wrong.
    private static HashSet<string> BrowserScratchDirs() =>
        Directory.GetDirectories(Path.GetTempPath(), "forensight-browser-scratch-*").ToHashSet(StringComparer.Ordinal);
}
