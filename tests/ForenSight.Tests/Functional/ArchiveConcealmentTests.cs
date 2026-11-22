using System.IO.Compression;
using ForenSight.Core;
using ForenSight.Modules.Common;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Archive Contents concealment flags. The entry-name list is already matched against the keyword,
/// regex and PII lists by the analyzer (which walks every fact field), so nothing here re-does
/// that — these cover the shapes a word list cannot express.
/// </summary>
public sealed class ArchiveConcealmentTests
{
    private static Fact Scan(Action<ZipArchive> build)
    {
        using var directory = new TempDirectory();
        var path = Path.Combine(directory.Path, "bundle.zip");
        using (var archive = ZipFile.Open(path, ZipArchiveMode.Create))
            build(archive);

        var fact = ZipEntryScanner.Scan("test.module", path, new FootprintLog());
        Assert.NotNull(fact);
        return fact!;
    }

    private static void Add(ZipArchive archive, string name)
    {
        using var stream = archive.CreateEntry(name).Open();
        stream.WriteByte(0x41);
    }

    [Fact]
    public void A_document_named_executable_is_flagged_as_a_double_extension()
    {
        var fact = Scan(archive =>
        {
            Add(archive, "invoice.pdf.exe");
            Add(archive, "photo.jpg.scr");
            Add(archive, "ordinary.pdf");
        });

        Assert.Equal("2", fact.Fields["double_extension_count"]);
        Assert.Contains("invoice.pdf.exe", fact.Fields["double_extension_entries"]!);
        Assert.Contains("photo.jpg.scr", fact.Fields["double_extension_entries"]!);
    }

    [Fact]
    public void An_ordinary_executable_is_not_a_double_extension()
    {
        // setup.exe is not a disguise — only a document-looking inner extension makes it one,
        // and flagging every executable would bury the real signal.
        var fact = Scan(archive =>
        {
            Add(archive, "setup.exe");
            Add(archive, "notes.txt");
        });

        Assert.Equal("0", fact.Fields["double_extension_count"]);
        Assert.Null(fact.Fields["double_extension_entries"]);
    }

    [Fact]
    public void A_nested_archive_is_flagged_and_declared_unexamined()
    {
        var fact = Scan(archive =>
        {
            Add(archive, "inner.zip");
            Add(archive, "more.7z");
            Add(archive, "readme.txt");
        });

        Assert.Equal("2", fact.Fields["nested_archive_count"]);
        Assert.Equal("False", fact.Fields["nested_contents_examined"]);
        // Nesting is not descended, so the report must not imply those names were checked.
        Assert.Contains("were not listed", fact.Fields["nested_note"]!);
    }

    [Fact]
    public void An_archive_with_neither_shape_carries_no_null_noise()
    {
        var fact = Scan(archive => Add(archive, "plain.txt"));
        Assert.Null(fact.Fields["nested_archive_entries"]);
        Assert.Null(fact.Fields["nested_note"]);
        Assert.Null(fact.Fields["nested_contents_examined"]);
    }

    [Fact]
    public void Entry_names_remain_available_for_the_analyzer_to_match()
    {
        // The keyword/PII path depends on this field existing and holding the raw names; a
        // refactor that dropped or renamed it would silently end name-level archive matching.
        var fact = Scan(archive => Add(archive, "hawala ledger 2025.xlsx"));
        Assert.Contains("hawala", fact.Fields["entries"]!);
    }
}
