using System.Security.Cryptography;
using System.Text.Json;
using ForenSight.Core;
using Microsoft.Data.Sqlite;
using Xunit;

namespace ForenSight.Tests.ForensicIntegrity;

/// <summary>Report display time zone, the exported case.sqlite, and the SHA256SUMS.txt manifest (operator-approved 2026-10-15).</summary>
public sealed class ReportTimeZoneDbManifestTests
{
    private static readonly HashSet<HostOs> AllOs = new() { HostOs.Windows, HostOs.MacOS, HostOs.Linux };

    // Emits facts, half stamped as system noise, and writes one body under carved/ like a carving module would.
    private sealed class StubCollector : ICollectorModule
    {
        public string Id => "test.stub";
        public string DisplayName => "Stub";
        public IReadOnlySet<HostOs> SupportedOs => AllOs;

        public async Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken cancellationToken)
        {
            var carved = Directory.CreateDirectory(Path.Combine(context.OutputDirectory, "carved"));
            await File.WriteAllBytesAsync(Path.Combine(carved.FullName, "body.bin"), new byte[] { 1, 2, 3 }, cancellationToken);
            return Enumerable.Range(0, 10).Select(i => new Fact(Id, "Rows", FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["value"] = $"row {i}",
                    ["when_utc"] = "2026-10-15T09:00:00+00:00",
                    ["noise_class"] = i % 2 == 0 ? "os-churn" : null,
                })).ToList();
        }
    }

    private static Task<ScanRunResult> RunAsync(string target, string output, string? zone = null, bool db = true) =>
        ScanRunner.RunAsync(new StubCollector(), Array.Empty<IAnalyzerModule>(), target, output, labMode: false,
            new ProgressBroadcaster(), new FootprintLog(), CancellationToken.None,
            licenseGate: UnenforcedLicenseGate.Instance, displayTimeZone: zone, saveCaseDatabase: db);

    private static (string Target, string Output) Dirs(TempDirectory scratch) =>
        (Directory.CreateDirectory(Path.Combine(scratch.Path, "target")).FullName, Path.Combine(scratch.Path, "out"));

    [Theory]
    [InlineData("Asia/Kolkata", "Asia/Kolkata")]
    [InlineData("asia/kolkata", "Asia/Kolkata")]
    [InlineData("UTC", "UTC")]
    [InlineData("Europe/London", "Europe/London")]
    [InlineData("Asia/Calcutta", "Asia/Kolkata")] // tzdata alias, what .NET reports as TimeZoneInfo.Local.Id on macOS
    [InlineData("Etc/UTC", "UTC")]
    public void Known_iana_ids_validate_and_normalise(string input, string canonical)
    {
        Assert.Null(DisplayTimeZone.Validate(input));
        Assert.Equal(canonical, DisplayTimeZone.Normalize(input));
    }

    [Theory]
    [InlineData("Mars/Olympus_Mons")]
    [InlineData("India Standard Time")]
    [InlineData("")]
    [InlineData(null)]
    public void Unknown_ids_are_refused_with_a_reason(string? input)
    {
        Assert.Null(DisplayTimeZone.Normalize(input));
        Assert.Contains("not a recognised IANA time zone", DisplayTimeZone.Validate(input));
    }

    [Fact]
    public void The_system_default_is_a_valid_iana_id_and_windows_ids_map_through_cldr()
    {
        Assert.Null(DisplayTimeZone.Validate(DisplayTimeZone.SystemId()));
        Assert.Equal("Asia/Kolkata", DisplayTimeZone.FromHostId("India Standard Time", windows: true));
        Assert.Equal("Europe/London", DisplayTimeZone.FromHostId("GMT Standard Time", windows: true));
        Assert.Equal("UTC", DisplayTimeZone.FromHostId("UTC", windows: true));
        Assert.Null(DisplayTimeZone.FromHostId("Not A Zone", windows: true));
        Assert.Equal("UTC", DisplayTimeZone.FromHostId("Etc/UTC", windows: false));
        Assert.Contains("Asia/Kolkata", DisplayTimeZone.AllIds);
        Assert.True(DisplayTimeZone.AllIds.Count > 400);
    }

    [Fact]
    public void Describe_names_the_offset()
    {
        Assert.Equal("Asia/Kolkata (UTC+05:30)", DisplayTimeZone.Describe("Asia/Kolkata"));
        Assert.Equal("UTC (UTC+00:00)", DisplayTimeZone.Describe("UTC"));
    }

    [Fact]
    public async Task Report_payload_carries_the_chosen_zone_and_facts_stay_utc()
    {
        using var scratch = new TempDirectory();
        var (target, output) = Dirs(scratch);
        var result = await RunAsync(target, output, "Asia/Kolkata");

        Assert.Equal("Asia/Kolkata", result.Metadata.DisplayTimeZone);
        using var shell = JsonDocument.Parse(ReportIsland.ShellJson(await File.ReadAllTextAsync(result.ReportPath)));
        Assert.Equal("Asia/Kolkata", shell.RootElement.GetProperty("ScanMetadata").GetProperty("DisplayTimeZone").GetString());
        Assert.Contains("2026-10-15T09:00:00+00:00", await File.ReadAllTextAsync(result.FactsPath));
    }

    [Fact]
    public async Task No_zone_defaults_to_the_system_zone()
    {
        using var scratch = new TempDirectory();
        var (target, output) = Dirs(scratch);
        var result = await RunAsync(target, output);
        Assert.Equal(DisplayTimeZone.SystemId(), result.Metadata.DisplayTimeZone);
    }

    [Fact]
    public async Task An_unknown_zone_is_refused_before_anything_is_written()
    {
        using var scratch = new TempDirectory();
        var (target, output) = Dirs(scratch);
        await Assert.ThrowsAsync<ArgumentException>(() => RunAsync(target, output, "Mars/Olympus_Mons"));
        Assert.False(Directory.Exists(output));
    }

    [Fact]
    public async Task Case_database_is_written_only_into_output_and_matches_facts_json_after_noise_drop()
    {
        using var scratch = new TempDirectory();
        var (target, output) = Dirs(scratch);
        var result = await RunAsync(target, output);

        var db = Path.Combine(output, ScanRunner.CaseDatabaseFileName);
        Assert.True(File.Exists(db));
        Assert.Empty(Directory.GetFileSystemEntries(target));
        Assert.Equal(ScanRunner.CaseDatabaseFileName, result.Metadata.CaseDatabaseFile);
        Assert.Equal(new FileInfo(db).Length, result.Metadata.CaseDatabaseBytes);
        Assert.DoesNotContain(Directory.GetFiles(output), f => f.EndsWith("-journal", StringComparison.Ordinal) || f.EndsWith("-wal", StringComparison.Ordinal));

        var factsLines = File.ReadAllLines(result.FactsPath).Count(l => l.Length > 0);
        Assert.Equal(5, factsLines); // the five noise-stamped rows were dropped
        using var connection = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = db, Mode = SqliteOpenMode.ReadOnly, Pooling = false }.ToString());
        connection.Open();
        using var count = connection.CreateCommand();
        count.CommandText = "SELECT COUNT(*) FROM facts;";
        Assert.Equal((long)factsLines, (long)count.ExecuteScalar()!);
        Assert.Equal(result.Metadata.FactsFileFactCount, factsLines);
        Assert.Contains(result.FootprintEntries, e => e.Detail.StartsWith("Case database written:", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Case_database_is_not_written_when_declined()
    {
        using var scratch = new TempDirectory();
        var (target, output) = Dirs(scratch);
        var result = await RunAsync(target, output, db: false);

        Assert.False(File.Exists(Path.Combine(output, ScanRunner.CaseDatabaseFileName)));
        Assert.Null(result.Metadata.CaseDatabaseFile);
        Assert.Contains(result.FootprintEntries, e => e.Detail.StartsWith("Case database NOT exported", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Hash_manifest_lists_every_output_file_but_itself_and_verifies()
    {
        using var scratch = new TempDirectory();
        var (target, output) = Dirs(scratch);
        await RunAsync(target, output);

        var manifest = Path.Combine(output, ScanRunner.HashManifestFileName);
        var lines = File.ReadAllLines(manifest);
        var listed = lines.Select(l =>
        {
            var m = System.Text.RegularExpressions.Regex.Match(l, "^([0-9a-f]{64})  (.+)$");
            Assert.True(m.Success, $"not sha256sum format: {l}");
            return (Hash: m.Groups[1].Value, Rel: m.Groups[2].Value);
        }).ToList();

        var onDisk = Directory.GetFiles(output, "*", SearchOption.AllDirectories)
            .Select(f => Path.GetRelativePath(output, f).Replace('\\', '/'))
            .Where(r => r != ScanRunner.HashManifestFileName)
            .OrderBy(r => r, StringComparer.Ordinal).ToList();
        Assert.Equal(onDisk, listed.Select(l => l.Rel).ToList()); // every file, sorted, manifest excluded
        Assert.Contains("carved/body.bin", onDisk);
        Assert.Contains(ScanRunner.CaseDatabaseFileName, onDisk);
        Assert.Contains("report.html", onDisk);
        foreach (var (hash, rel) in listed)
            Assert.Equal(hash, Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(Path.Combine(output, rel)))).ToLowerInvariant());
    }
}
