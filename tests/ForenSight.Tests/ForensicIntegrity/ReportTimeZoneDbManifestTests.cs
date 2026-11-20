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

    // Runs an arbitrary action against --output during collection, then returns the given facts.
    private sealed class OutputWriter(Action<string> write, params Fact[] facts) : ICollectorModule
    {
        public string Id => "test.writer";
        public string DisplayName => "Writer";
        public IReadOnlySet<HostOs> SupportedOs => AllOs;

        public Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken cancellationToken)
        {
            write(context.OutputDirectory);
            return Task.FromResult<IReadOnlyList<Fact>>(facts.Length > 0 ? facts : new[] { Row("x") });
        }
    }

    private static Fact Row(string value, Dictionary<string, string?>? extra = null, string module = "test.writer")
    {
        var fields = new Dictionary<string, string?> { ["value"] = value };
        foreach (var kv in extra ?? new()) fields[kv.Key] = kv.Value;
        return new Fact(module, "Rows", FactClassification.SystemContextMetric, fields);
    }

    private static Task<ScanRunResult> RunWithAsync(string target, string output, ICollectorModule collector) =>
        ScanRunner.RunAsync(collector, Array.Empty<IAnalyzerModule>(), target, output, labMode: false,
            new ProgressBroadcaster(), new FootprintLog(), CancellationToken.None,
            licenseGate: UnenforcedLicenseGate.Instance, displayTimeZone: "UTC", saveCaseDatabase: true);

    private static string[] Manifest(string output) => File.ReadAllLines(Path.Combine(output, ScanRunner.HashManifestFileName));

    [Fact]
    public async Task An_existing_case_database_is_never_overwritten_or_deleted()
    {
        using var scratch = new TempDirectory();
        var (target, output) = Dirs(scratch);
        var result = await RunWithAsync(target, output, new OutputWriter(o => File.WriteAllText(Path.Combine(o, "case.sqlite"), "earlier")));

        Assert.Equal("earlier", File.ReadAllText(Path.Combine(output, "case.sqlite")));
        Assert.Null(result.Metadata.CaseDatabaseFile);
        Assert.True(File.Exists(result.ReportPath));
        Assert.Contains(result.FootprintEntries, e => e.Detail.Contains("already exists and was left unchanged", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_failed_case_database_export_is_disclosed_and_the_run_still_writes_its_report()
    {
        using var scratch = new TempDirectory();
        var (target, output) = Dirs(scratch);
        // A directory named case.sqlite is not a file, so the export itself fails mid-run.
        var result = await RunWithAsync(target, output, new OutputWriter(o => Directory.CreateDirectory(Path.Combine(o, "case.sqlite"))));

        Assert.True(File.Exists(result.ReportPath));
        Assert.Null(result.Metadata.CaseDatabaseFile);
        Assert.Contains(result.FootprintEntries, e => e.Detail.StartsWith("Case database could not be saved", StringComparison.Ordinal));
        Assert.DoesNotContain("The scan failed before it finished", File.ReadAllText(result.FootprintPath));
    }

    [Fact]
    public async Task A_manifest_failure_never_fails_the_run_or_rewrites_footprint_as_terminated()
    {
        using var scratch = new TempDirectory();
        var (target, output) = Dirs(scratch);
        var result = await RunWithAsync(target, output, new OutputWriter(o => Directory.CreateDirectory(Path.Combine(o, ScanRunner.HashManifestFileName))));

        Assert.NotNull(result.HashManifestError);
        Assert.True(File.Exists(result.ReportPath));
        Assert.DoesNotContain("The scan failed before it finished", File.ReadAllText(result.FootprintPath));
        Assert.Contains("is written last", File.ReadAllText(result.FootprintPath));
    }

    [Fact]
    public async Task Manifest_reuses_digests_this_run_already_computed_and_rehashes_on_a_length_mismatch()
    {
        using var scratch = new TempDirectory();
        var (target, output) = Dirs(scratch);
        var fake = new string('a', 64);
        var result = await RunWithAsync(target, output, new OutputWriter(o =>
            {
                Directory.CreateDirectory(Path.Combine(o, "carved"));
                File.WriteAllBytes(Path.Combine(o, "carved", "known.bin"), new byte[] { 1, 2, 3 });
                File.WriteAllBytes(Path.Combine(o, "carved", "stale.bin"), new byte[] { 4, 5 });
                File.WriteAllBytes(Path.Combine(o, "carved", "other.bin"), new byte[] { 6 });
            },
            Row("k", new() { ["relative_path"] = "carved/known.bin", ["sha256"] = fake, ["size_bytes"] = "3" }, "crossplatform.carving"),
            Row("s", new() { ["relative_path"] = "carved/stale.bin", ["sha256"] = fake, ["size_bytes"] = "99" }, "crossplatform.carving"),
            // Same shape from a module that does not write output files: its sha256 describes something else, so never reused.
            Row("o", new() { ["relative_path"] = "carved/other.bin", ["sha256"] = fake, ["size_bytes"] = "1" })));

        var lines = Manifest(output);
        Assert.Contains($"{fake}  carved/known.bin", lines); // not re-read: the recorded digest was used
        var real = Convert.ToHexString(SHA256.HashData(new byte[] { 4, 5 })).ToLowerInvariant();
        Assert.Contains($"{real}  carved/stale.bin", lines);
        Assert.Contains($"{Convert.ToHexString(SHA256.HashData(new byte[] { 6 })).ToLowerInvariant()}  carved/other.bin", lines);
        Assert.Contains($"{result.Metadata.FactsFileSha256}  facts.json", lines);
    }

    [Fact]
    public async Task A_manifest_write_failure_removes_the_partial_file()
    {
        if (OperatingSystem.IsWindows() || Environment.IsPrivilegedProcess) return; // root writes through a read-only mode
        using var scratch = new TempDirectory();
        var (target, output) = Dirs(scratch);
        var result = await RunWithAsync(target, output, new OutputWriter(o =>
        {
            var path = Path.Combine(o, ScanRunner.HashManifestFileName);
            File.WriteAllText(path, "partial");
            File.SetUnixFileMode(path, UnixFileMode.UserRead);
        }));

        Assert.NotNull(result.HashManifestError);
        Assert.False(File.Exists(Path.Combine(output, ScanRunner.HashManifestFileName)));
        Assert.True(File.Exists(result.ReportPath));
        Assert.DoesNotContain("The scan failed before it finished", File.ReadAllText(result.FootprintPath));
    }

    [Fact]
    public async Task Manifest_lists_links_and_pipes_as_unreadable_without_following_or_opening_them()
    {
        if (OperatingSystem.IsWindows()) return;
        using var scratch = new TempDirectory();
        var (target, output) = Dirs(scratch);
        var outside = Path.Combine(scratch.Path, "outside.txt");
        File.WriteAllText(outside, "not part of the output");
        await RunWithAsync(target, output, new OutputWriter(o =>
        {
            File.CreateSymbolicLink(Path.Combine(o, "link.txt"), outside);
            var mkfifo = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("mkfifo") { ArgumentList = { Path.Combine(o, "pipe") } })!;
            mkfifo.WaitForExit();
        }));

        var lines = Manifest(output);
        Assert.Contains(lines, l => l.StartsWith("UNREADABLE  link.txt  (symbolic link", StringComparison.Ordinal));
        Assert.Contains(lines, l => l.StartsWith("UNREADABLE  pipe  (not a regular file", StringComparison.Ordinal));
    }

    private static Task<ScanRunResult> RunAsync(string target, string output, string? zone = null, bool db = true) =>
        ScanRunner.RunAsync(new StubCollector(),Array.Empty<IAnalyzerModule>(), target, output, labMode: false,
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
        Assert.Equal("America/New_York", DisplayTimeZone.FromHostId("Eastern Standard Time", windows: true));
        Assert.Equal("Asia/Kolkata", DisplayTimeZone.FromHostId("India Standard Time", windows: true));
        Assert.Equal("Europe/London", DisplayTimeZone.FromHostId("GMT Standard Time", windows: true));
        Assert.Equal("UTC", DisplayTimeZone.FromHostId("UTC", windows: true));
        Assert.Null(DisplayTimeZone.FromHostId("Not A Zone", windows: true));
        Assert.Equal("UTC", DisplayTimeZone.FromHostId("Etc/UTC", windows: false));
        Assert.Contains("Asia/Kolkata", DisplayTimeZone.AllIds);
        Assert.True(DisplayTimeZone.AllIds.Count > 400);
    }

    [Fact]
    public void Describe_names_standard_and_summer_offsets_from_embedded_data()
    {
        Assert.Equal("Asia/Kolkata (UTC+05:30)", DisplayTimeZone.Describe("Asia/Kolkata"));
        Assert.Equal("Asia/Kolkata (UTC+05:30)", DisplayTimeZone.Describe("Asia/Calcutta"));
        Assert.Equal("Europe/London (UTC+00:00 / +01:00 summer)", DisplayTimeZone.Describe("Europe/London"));
        Assert.Equal("America/New_York (UTC-05:00 / -04:00 summer)", DisplayTimeZone.Describe("America/New_York"));
        Assert.Equal("Asia/Kathmandu (UTC+05:45)", DisplayTimeZone.Describe("Asia/Kathmandu"));
        Assert.Equal("UTC", DisplayTimeZone.Describe("UTC"));
    }

    [Theory]
    [InlineData(":Asia/Kolkata", "Asia/Kolkata")]
    [InlineData("Asia/Kolkata", "Asia/Kolkata")]
    [InlineData("/usr/share/zoneinfo/Asia/Kolkata", "Asia/Kolkata")]
    [InlineData(":/usr/share/zoneinfo/posix/Europe/London", "Europe/London")]
    [InlineData("right/UTC", "UTC")]
    [InlineData("IST-5:30", null)] // a POSIX rule string names no zone: fall through to /etc/localtime
    [InlineData("", null)]
    [InlineData("/etc/not-zoneinfo", null)]
    public void Tz_variable_forms_parse(string tz, string? expected) =>
        Assert.Equal(expected, DisplayTimeZone.FromTzVariable(tz));

    [Fact]
    public void Zoneinfo_link_targets_name_the_zone_including_the_macos_tree() =>
        Assert.Equal("Asia/Kolkata", DisplayTimeZone.FromZoneinfoPath("/var/db/timezone/zoneinfo/Asia/Kolkata"));

    [Fact]
    public void Unresolved_system_zone_is_reported_as_unresolved_never_as_the_system_zone()
    {
        var zone = DisplayTimeZone.SystemZone();
        Assert.Null(DisplayTimeZone.Validate(zone.Id));
        if (!zone.Resolved)
            Assert.StartsWith("could not resolve the system time zone; defaulted to UTC", zone.Detail);
    }

    // Offsets and the option list must come from embedded data: a TimeZoneInfo zone lookup opens a host zone file (atime).
    [Theory]
    [InlineData("src/ForenSight.Core/DisplayTimeZone.cs")]
    [InlineData("src/ForenSight.Gui/ViewModels/TemplateSelectorViewModel.cs")]
    [InlineData("src/ForenSight.Cli/Program.cs")]
    [InlineData("src/ForenSight.Core/ScanRunner.cs")]
    public void No_host_zone_file_lookup_in_the_time_zone_path(string relativePath)
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "ForenSight.sln"))) dir = dir.Parent;
        var source = File.ReadAllText(Path.Combine(dir!.FullName, relativePath));
        foreach (var banned in new[] { "FindSystemTimeZoneById", "GetSystemTimeZones", "GetUtcOffset", "ConvertTimeBySystemTimeZoneId" })
            Assert.DoesNotContain(banned, source);
    }

    [Fact]
    public async Task Default_zone_footprint_names_the_host_path_read()
    {
        using var scratch = new TempDirectory();
        var (target, output) = Dirs(scratch);
        var result = await RunAsync(target, output);
        if (!OperatingSystem.IsWindows() && string.IsNullOrEmpty(Environment.GetEnvironmentVariable("TZ")))
            Assert.Contains(result.FootprintEntries, e => e.Detail.Contains("'/etc/localtime' — readlink only", StringComparison.Ordinal));
        Assert.Contains(result.FootprintEntries, e => e.Detail.StartsWith("Report display time zone", StringComparison.Ordinal)
            && e.Detail.Contains("no host zone file was opened to resolve them", StringComparison.Ordinal));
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
        Assert.Contains(result.FootprintEntries, e => e.Detail.StartsWith("Case database saved to the report folder:", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Case_database_is_not_written_when_declined()
    {
        using var scratch = new TempDirectory();
        var (target, output) = Dirs(scratch);
        var result = await RunAsync(target, output, db: false);

        Assert.False(File.Exists(Path.Combine(output, ScanRunner.CaseDatabaseFileName)));
        Assert.Null(result.Metadata.CaseDatabaseFile);
        Assert.Contains(result.FootprintEntries, e => e.Detail.StartsWith("Case database not exported", StringComparison.Ordinal));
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
