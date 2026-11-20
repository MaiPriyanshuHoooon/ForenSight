using ForenSight.Core;
using Xunit;

namespace ForenSight.Tests.ForensicIntegrity;

/// <summary>hashes/&lt;module-id&gt;.csv: per-module files, field-to-object mapping, de-dup, exclusions, CSV safety, manifest coverage.</summary>
public sealed class HashExportTests
{
    private static readonly HashSet<HostOs> AllOs = new() { HostOs.Windows, HostOs.MacOS, HostOs.Linux };
    private static readonly string Md5 = new('a', 32);
    private static readonly string Sha = new('b', 64);
    private static readonly string Sha2 = new('c', 64);
    private const string Header = "Artefact Type,Object Hashed,File Path,File Size (bytes),MD5,SHA-256,Record / Container";

    // Returns the given synthetic facts; touches nothing but its own output folder.
    private sealed class Emitter(params Fact[] facts) : ICollectorModule
    {
        public string Id => "test.emitter";
        public string DisplayName => "Emitter";
        public IReadOnlySet<HostOs> SupportedOs => AllOs;
        public Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken cancellationToken) =>
            Task.FromResult<IReadOnlyList<Fact>>(facts);
    }

    private static Fact F(string module, string sub, Dictionary<string, string?> fields) =>
        new(module, sub, FactClassification.SystemContextMetric, fields);

    private static Fact FileHash(string path, string sha, string module = "crossplatform.filecategory") =>
        F(module, "File Hash", new() { ["path"] = path, ["size_bytes"] = "42", ["md5"] = Md5, ["sha256"] = sha });

    private static async Task<(ScanRunResult Result, string Output)> RunAsync(TempDirectory scratch, params Fact[] facts)
    {
        var target = Directory.CreateDirectory(Path.Combine(scratch.Path, "target")).FullName;
        var output = Path.Combine(scratch.Path, "out");
        var result = await ScanRunner.RunAsync(new Emitter(facts), Array.Empty<IAnalyzerModule>(), target, output, labMode: false,
            new ProgressBroadcaster(), new FootprintLog(), CancellationToken.None,
            licenseGate: UnenforcedLicenseGate.Instance, displayTimeZone: "UTC", saveCaseDatabase: false);
        return (result, output);
    }

    private static string[] Csv(string output, string module) =>
        File.ReadAllText(Path.Combine(output, HashExport.FolderName, module + ".csv")).Split("\r\n", StringSplitOptions.RemoveEmptyEntries);

    [Fact]
    public async Task Writes_one_csv_per_hashing_module_with_plain_language_columns()
    {
        using var scratch = new TempDirectory();
        var (_, output) = await RunAsync(scratch,
            FileHash("/home/a/x.bin", Sha),
            F("crossplatform.carving", "Recovered Pictures", new()
                { ["relative_path"] = "carved/p1.jpg", ["size_bytes"] = "9", ["offset"] = "0x10", ["md5"] = Md5, ["sha256"] = Sha2, ["hash_match"] = "set-A" }),
            F("test.nohash", "Rows", new() { ["value"] = "no digest here" }));

        var fileCategory = Csv(output, "crossplatform.filecategory");
        Assert.Equal(Header, fileCategory[0]);
        Assert.Equal($"File Hash,\"target file, read in full at its path\",/home/a/x.bin,42,{Md5},{Sha},", fileCategory[1]);

        var carving = Csv(output, "crossplatform.carving");
        Assert.Equal(Header + ",Known-Bad Match", carving[0]);
        Assert.Equal($"Recovered Pictures,\"carved file body, written into this output folder\",carved/p1.jpg,9,{Md5},{Sha2},offset 0x10 on the carved surface,set-A", carving[1]);

        var files = Directory.GetFiles(Path.Combine(output, HashExport.FolderName)).Select(Path.GetFileName).Order(StringComparer.Ordinal).ToArray();
        Assert.Equal(new[] { "README.txt", "crossplatform.carving.csv", "crossplatform.filecategory.csv" }, files);
    }

    [Fact]
    public async Task Identical_rows_are_written_once_and_a_different_digest_is_its_own_row()
    {
        using var scratch = new TempDirectory();
        var (result, output) = await RunAsync(scratch, FileHash("/x", Sha), FileHash("/x", Sha), FileHash("/x", Sha2));

        Assert.Equal(3, Csv(output, "crossplatform.filecategory").Length); // header + two rows
        Assert.Contains(result.FootprintEntries, e => e.Detail.Contains("crossplatform.filecategory.csv = 2 rows", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_digest_that_is_not_of_a_file_or_byte_object_is_excluded_and_counted()
    {
        using var scratch = new TempDirectory();
        var (result, output) = await RunAsync(scratch,
            FileHash("/x", Sha),
            F("linux.ssh", "Authorized Keys", new() { ["fingerprint_sha256"] = "SHA256:abc", ["comment"] = "k" }),
            F("analyzers.keywordhash", "YARA Scan Result", new() { ["path"] = "/x", ["sha256"] = Sha, ["ruleset_sha256"] = Sha2 }));

        Assert.False(File.Exists(Path.Combine(output, HashExport.FolderName, "linux.ssh.csv")));
        Assert.False(File.Exists(Path.Combine(output, HashExport.FolderName, "analyzers.keywordhash.csv")));
        var line = Assert.Single(result.FootprintEntries, e => e.Detail.StartsWith("hashes/ written", StringComparison.Ordinal)).Detail;
        Assert.Contains("2 artefacts with a hash were left out", line);
        Assert.Contains("linux.ssh / Authorized Keys: SSH key fingerprint", line);
        Assert.Contains("analyzers.keywordhash / YARA Scan Result: restates a digest", line);
    }

    [Fact]
    public async Task Amcache_sha1_is_exported_in_its_own_column_and_only_that_csv_carries_it()
    {
        using var scratch = new TempDirectory();
        var sha1 = new string('d', 40);
        var (result, output) = await RunAsync(scratch,
            FileHash("/x", Sha),
            F("windows.artifacts", "Amcache", new() { ["path"] = @"c:\users\a\x.exe", ["size_bytes"] = "7", ["sha1"] = sha1 }),
            F("windows.artifacts", "Amcache", new() { ["path"] = @"c:\bad.exe", ["sha1"] = "too-short" }));

        var amcache = Csv(output, "windows.artifacts");
        Assert.Equal("Artefact Type,Object Hashed,File Path,File Size (bytes),MD5,SHA-256,SHA-1,Record / Container", amcache[0]);
        Assert.Equal($"Amcache,\"SHA-1 recorded by Windows Amcache (first 31,457,280 bytes of the file, not computed by this scan)\",c:\\users\\a\\x.exe,7,,,{sha1},", amcache[1]);
        Assert.Equal(2, amcache.Length); // a malformed SHA-1 is never exported
        Assert.Equal(Header, Csv(output, "crossplatform.filecategory")[0]); // no SHA-1 column where no module row can carry one
        var line = Assert.Single(result.FootprintEntries, e => e.Detail.StartsWith("hashes/ written", StringComparison.Ordinal)).Detail;
        Assert.Contains("windows.artifacts.csv = 1 row(s)", line);
        Assert.Contains("1 artefact with a hash was left out", line); // only the malformed one
        Assert.Contains("windows.artifacts / Amcache: field 'sha1' is not mapped to an object = 1", line);
    }

    [Fact]
    public void Each_emitter_maps_to_the_object_its_digest_describes()
    {
        static HashExport.Row Map(Fact f)
        {
            var row = HashExport.Map(f, out _);
            Assert.True(row.HasValue);
            return row!.Value;
        }

        var deleted = Map(F("crossplatform.deletedfiles", "NTFS $MFT (Deleted)", new()
            { ["record_number"] = "77", ["file_name"] = "a.doc", ["path"] = @"C:\u\a.doc", ["size_bytes"] = "100", ["hashed_bytes"] = "100",
              ["hash_source"] = "resident $DATA inside the MFT record", ["md5"] = Md5, ["sha256"] = Sha }));
        Assert.Equal("deleted file body (resident $DATA inside the MFT record)", deleted.ObjectHashed);
        Assert.Equal("$MFT record 77 (a.doc)", deleted.RecordOrContainer);

        var attachment = Map(F("crossplatform.contentextraction", "Document Content", new()
            { ["path"] = Path.Combine("scratch", new string('e', 32) + "_invoice.pdf"), ["container_path"] = "/home/a/mail.eml", ["source_doc_sha256"] = Sha }));
        Assert.Equal("invoice.pdf", attachment.FilePath);
        Assert.Equal("inside /home/a/mail.eml", attachment.RecordOrContainer);
        Assert.Null(attachment.Md5);

        var doc = Map(F("crossplatform.contentextraction", "Document Content", new() { ["path"] = "/home/a/r.docx", ["source_doc_sha256"] = Sha }));
        Assert.Equal("source document, read in full at its path", doc.ObjectHashed);

        var ram = Map(F("crossplatform.ramacquisition", "RAM Capture Manifest", new()
            { ["destination_path"] = "/out/mem.lime", ["byte_count"] = "8", ["sha256"] = Sha, ["md5"] = Md5 }));
        Assert.Equal(("RAM image written by this scan", "/out/mem.lime", "8"), (ram.ObjectHashed, ram.FilePath, ram.SizeBytes));

        var page = Map(F("windows.artifacts.lab", "Page & Hibernation Files — Export", new()
            { ["source_path"] = @"C:\pagefile.sys", ["exported_relative_path"] = "pagefile/pagefile.sys", ["byte_count"] = "8", ["sha256"] = Sha }));
        Assert.Equal(@"copy of C:\pagefile.sys", page.RecordOrContainer);

        var match = Map(F("analyzers.keywordhash", "Hash Match", new()
            { ["sourceModuleId"] = "crossplatform.filecategory", ["sourceSubArtifact"] = "File Hash", ["listOrSet"] = "bad.txt", ["path"] = "/x", ["sha256"] = Sha }));
        Assert.Equal(("bad.txt", "from crossplatform.filecategory / File Hash"), (match.KnownBad, match.RecordOrContainer));

        // A hash match that names no file restates its source row and is not exported.
        Assert.Null(HashExport.Map(F("analyzers.keywordhash", "Hash Match", new() { ["sha256"] = Sha }), out var why));
        Assert.Equal("restates a digest already listed under its source module", why);

        // A malformed value is never exported as a digest.
        Assert.Null(HashExport.Map(F("crossplatform.filecategory", "File Hash", new() { ["path"] = "/x", ["sha256"] = "not-hex" }), out _));
    }

    [Theory]
    [InlineData("=cmd|' /C calc'!A0", "'=cmd|' /C calc'!A0")]
    [InlineData("+1", "'+1")]
    [InlineData("-x", "'-x")]
    [InlineData("@SUM(A1)", "'@SUM(A1)")]
    [InlineData("\tx", "'\tx")]
    [InlineData("\rx", "\"'\rx\"")]
    [InlineData("a,b", "\"a,b\"")]
    [InlineData("say \"hi\"", "\"say \"\"hi\"\"\"")]
    [InlineData("line1\nline2", "\"line1\nline2\"")]
    [InlineData("/plain/path", "/plain/path")]
    [InlineData(null, "")]
    public void Cells_are_rfc4180_quoted_and_formula_neutralised(string? value, string expected) =>
        Assert.Equal(expected, HashExport.Cell(value));

    [Fact]
    public async Task A_hostile_path_is_escaped_in_the_written_csv()
    {
        using var scratch = new TempDirectory();
        var (_, output) = await RunAsync(scratch, FileHash("=HYPERLINK(\"x\"),a\r\nb", Sha));

        var text = File.ReadAllText(Path.Combine(output, HashExport.FolderName, "crossplatform.filecategory.csv"));
        Assert.Contains($",\"'=HYPERLINK(\"\"x\"\"),a\r\nb\",42,{Md5},{Sha},\r\n", text);
    }

    [Fact]
    public async Task The_manifest_lists_every_file_in_the_hashes_folder()
    {
        using var scratch = new TempDirectory();
        var (_, output) = await RunAsync(scratch, FileHash("/x", Sha), FileHash("/y", Sha2, "linux.containers.lab"));

        var manifest = File.ReadAllLines(Path.Combine(output, ScanRunner.HashManifestFileName));
        foreach (var name in new[] { "README.txt", "crossplatform.filecategory.csv", "linux.containers.lab.csv" })
            Assert.Contains(manifest, l => l.EndsWith($"  {HashExport.FolderName}/{name}", StringComparison.Ordinal) && !l.StartsWith("UNREADABLE", StringComparison.Ordinal));
    }

    [Fact]
    public async Task No_hashes_means_no_hashes_folder_and_a_disclosed_reason()
    {
        using var scratch = new TempDirectory();
        var (result, output) = await RunAsync(scratch, F("test.nohash", "Rows", new() { ["value"] = "x" }));

        Assert.False(Directory.Exists(Path.Combine(output, HashExport.FolderName)));
        Assert.Contains(result.FootprintEntries, e => e.Detail.StartsWith("hashes/ not written", StringComparison.Ordinal));
    }
}
