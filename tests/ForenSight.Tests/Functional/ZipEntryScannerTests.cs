using System.Diagnostics;
using System.IO.Compression;
using System.Text;
using ForenSight.Core;
using ForenSight.Modules.Common;
using ForenSight.Tests.ForensicIntegrity;
using Xunit;

namespace ForenSight.Tests.Functional;

public sealed class ZipEntryScannerTests
{
    private static string WriteZip(string dir, string name, IEnumerable<string> entryNames)
    {
        var path = Path.Combine(dir, name);
        using (var fs = File.Create(path))
        using (var archive = new ZipArchive(fs, ZipArchiveMode.Create))
        {
            foreach (var entryName in entryNames)
            {
                var entry = archive.CreateEntry(entryName);
                using var stream = entry.Open();
            }
        }
        return path;
    }

    [Fact]
    public void NormalZip_ListsAllEntryNamesAndCounts()
    {
        using var dir = new TempDirectory();
        var path = WriteZip(dir.Path, "normal.zip", new[] { "a.txt", "folder/b.jpg", "folder/sub/c.pdf" });

        var fact = ZipEntryScanner.Scan("test.module", path, new FootprintLog());

        Assert.NotNull(fact);
        Assert.Equal("zip", fact!.Fields["archive_format"]);
        Assert.Equal("3", fact.Fields["declared_entry_count"]);
        Assert.Equal("3", fact.Fields["listed_entry_count"]);
        Assert.Equal("False", fact.Fields["entries_truncated"]);
        var entries = fact.Fields["entries"]!.Split('\n');
        Assert.Contains("a.txt", entries);
        Assert.Contains("folder/b.jpg", entries);
        Assert.Contains("folder/sub/c.pdf", entries);
    }

    [Fact]
    public void EmptyZipArchive_ReturnsNull()
    {
        using var dir = new TempDirectory();
        var path = WriteZip(dir.Path, "empty.zip", Array.Empty<string>());

        var fact = ZipEntryScanner.Scan("test.module", path, new FootprintLog());

        Assert.Null(fact);
    }

    [Fact]
    public void NonZipFile_ReturnsNullWithoutThrowing()
    {
        using var dir = new TempDirectory();
        var path = Path.Combine(dir.Path, "notreally.zip");
        File.WriteAllBytes(path, new byte[] { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07 });

        var footprint = new FootprintLog();
        var ex = Record.Exception(() => ZipEntryScanner.Scan("test.module", path, footprint));

        Assert.Null(ex);
        Assert.Empty(footprint.Snapshot());
    }

    [Fact]
    public void ZeroByteFile_ReturnsNullWithoutOpening()
    {
        using var dir = new TempDirectory();
        var path = Path.Combine(dir.Path, "zero.zip");
        File.WriteAllBytes(path, Array.Empty<byte>());

        var fact = ZipEntryScanner.Scan("test.module", path, new FootprintLog());

        Assert.Null(fact);
    }

    [Fact]
    public void OversizedZip_IsSkippedWithoutOpeningAsArchive()
    {
        using var dir = new TempDirectory();
        var path = Path.Combine(dir.Path, "oversized.zip");
        using (var fs = File.Create(path))
            fs.SetLength(200L * 1024 * 1024 + 1);

        var footprint = new FootprintLog();
        var fact = ZipEntryScanner.Scan("test.module", path, footprint);

        Assert.Null(fact);
        Assert.Empty(footprint.Snapshot());
    }

    [Fact]
    public void MissingFile_ReturnsNullWithoutThrowing()
    {
        var path = Path.Combine(Path.GetTempPath(), $"forensight-missing-{Guid.NewGuid():N}.zip");

        var ex = Record.Exception(() => ZipEntryScanner.Scan("test.module", path, new FootprintLog()));

        Assert.Null(ex);
    }

    [Fact]
    public void EntryCountCapExceeded_TruncatesListingAndDisclosesFootprint()
    {
        using var dir = new TempDirectory();
        var names = Enumerable.Range(0, 5100).Select(i => $"file-{i}.bin");
        var path = WriteZip(dir.Path, "manyentries.zip", names);

        var footprint = new FootprintLog();
        var fact = ZipEntryScanner.Scan("test.module", path, footprint);

        Assert.NotNull(fact);
        Assert.Equal("5100", fact!.Fields["declared_entry_count"]);
        Assert.Equal("5000", fact.Fields["listed_entry_count"]);
        Assert.Equal("True", fact.Fields["entries_truncated"]);
        Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("entry-name list truncated"));
    }

    [Fact]
    public void TotalFilenameBytesCapExceeded_TruncatesAndDisclosesFootprint()
    {
        using var dir = new TempDirectory();
        var longName = new string('a', 500);
        var names = Enumerable.Range(0, 1000).Select(i => $"{i:D4}-{longName}");
        var path = WriteZip(dir.Path, "bignames.zip", names);

        var footprint = new FootprintLog();
        var fact = ZipEntryScanner.Scan("test.module", path, footprint);

        Assert.NotNull(fact);
        Assert.Equal("True", fact!.Fields["entries_truncated"]);
        var listedCount = int.Parse(fact.Fields["listed_entry_count"]!);
        Assert.True(listedCount < 1000, "the filename-bytes cap should have cut the listing off before all 1000 names were recorded");
        Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("entry-name list truncated"));
    }

    [Fact]
    public void EntryNameOverMaxLength_IsTruncatedPerEntryAndFlagsTruncation()
    {
        using var dir = new TempDirectory();
        var overLong = new string('x', 600) + ".txt";
        var path = WriteZip(dir.Path, "longname.zip", new[] { overLong });

        var fact = ZipEntryScanner.Scan("test.module", path, new FootprintLog());

        Assert.NotNull(fact);
        Assert.Equal("True", fact!.Fields["entries_truncated"]);
        var entries = fact.Fields["entries"]!.Split('\n');
        Assert.Single(entries);
        Assert.Equal(512, entries[0].Length);
    }

    [Fact]
    public void HostileEntryNames_AreCapturedAsInertStrings_NeverReachTheFilesystem()
    {
        using var dir = new TempDirectory();
        var hostileNames = new[]
        {
            "../../../../etc/passwd",
            "/etc/shadow",
            "C:\\Windows\\System32\\config\\SAM",
            "normal\nname-with-embedded-newline.txt",
            "normal\0name-with-embedded-nul.txt",
        };
        var before = SnapshotTree(dir.Path);
        var path = WriteZip(dir.Path, "hostile.zip", hostileNames);

        var fact = ZipEntryScanner.Scan("test.module", path, new FootprintLog());

        Assert.NotNull(fact);
        Assert.Equal("5", fact!.Fields["listed_entry_count"]);
        var entries = fact.Fields["entries"]!;
        Assert.Contains("etc/passwd", entries);
        Assert.Contains("etc/shadow", entries);
        Assert.Contains("SAM", entries);
        Assert.DoesNotContain(entries, char.IsControl);
        Assert.Contains('�', entries);

        var after = SnapshotTree(dir.Path);
        var newEntries = after.Except(before.Append(Path.Combine(dir.Path, "hostile.zip"))).ToList();
        Assert.Empty(newEntries);
    }

    [Fact]
    public void ManyEntriesZip_DegradesToDisclosedTruncation_InBoundedTime()
    {
        using var dir = new TempDirectory();
        var names = Enumerable.Range(0, 20_000).Select(i => $"entry-{i:D6}.dat");
        var path = WriteZip(dir.Path, "zipbombshaped.zip", names);

        var footprint = new FootprintLog();
        var sw = Stopwatch.StartNew();
        var fact = ZipEntryScanner.Scan("test.module", path, footprint);
        sw.Stop();

        Assert.NotNull(fact);
        Assert.Equal("True", fact!.Fields["entries_truncated"]);
        Assert.Equal("5000", fact.Fields["listed_entry_count"]);
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(10),
            $"scan of a {names.Count()}-entry central directory took {sw.Elapsed.TotalMilliseconds:N0}ms — truncation should keep this bounded");
    }

    [Fact]
    public void ScanningAZip_DoesNotWriteToTheDirectory_AndDoesNotMutateTimestamps()
    {
        using var dir = new TempDirectory();
        var path = WriteZip(dir.Path, "integrity.zip", new[] { "a.txt", "b.txt" });
        var before = FileStat.Capture(path);
        var beforeTree = SnapshotTree(dir.Path);

        var fact = ZipEntryScanner.Scan("test.module", path, new FootprintLog());

        var after = FileStat.Capture(path);
        var afterTree = SnapshotTree(dir.Path);

        Assert.NotNull(fact);
        Assert.Equal(beforeTree, afterTree);
        Assert.Equal(before.SizeBytes, after.SizeBytes);
        Assert.Equal(before.MtimeEpoch, after.MtimeEpoch);
        Assert.Equal(before.CtimeEpoch, after.CtimeEpoch);
    }

    [Fact]
    public void CorruptCentralDirectory_ReturnsNullWithoutThrowingOrHanging()
    {
        using var dir = new TempDirectory();
        var path = WriteZip(dir.Path, "source.zip", new[] { "a.txt" });
        var bytes = File.ReadAllBytes(path);
        for (var i = bytes.Length - 10; i < bytes.Length; i++)
            bytes[i] = 0xFF;
        var corruptPath = Path.Combine(dir.Path, "corrupt.zip");
        File.WriteAllBytes(corruptPath, bytes);

        var footprint = new FootprintLog();
        Fact? fact = null;
        var ex = Record.Exception(() => fact = ZipEntryScanner.Scan("test.module", corruptPath, footprint));

        Assert.Null(ex);
    }

    private static HashSet<string> SnapshotTree(string root) =>
        Directory.EnumerateFileSystemEntries(root, "*", SearchOption.AllDirectories).ToHashSet();
}
