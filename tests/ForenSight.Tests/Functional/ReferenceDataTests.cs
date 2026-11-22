using ForenSight.Modules.Analyzers;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>Keyword edits made in the Settings card are read back by the same parser the scan uses.</summary>
public sealed class ReferenceDataTests
{
    [Fact]
    public void Add_and_remove_round_trip_through_the_scan_parser()
    {
        using var dir = new TempDirectory();
        var kw = Path.Combine(dir.Path, "keywords");
        Directory.CreateDirectory(kw);
        File.WriteAllText(Path.Combine(kw, "terms.substr.txt"), "# header\nhawala\nburner phone");   // no trailing newline

        Assert.True(ReferenceData.AddKeyword(dir.Path, "terms.substr.txt", "  dead drop ").Ok);
        Assert.False(ReferenceData.AddKeyword(dir.Path, "terms.substr.txt", "HAWALA").Ok);          // duplicate, any case
        Assert.False(ReferenceData.AddKeyword(dir.Path, "terms.substr.txt", "   ").Ok);             // empty
        Assert.Equal(new[] { "hawala", "burner phone", "dead drop" }, KeywordListLoader.ReadLines(Path.Combine(kw, "terms.substr.txt")));

        Assert.True(ReferenceData.RemoveKeyword(dir.Path, "terms.substr.txt", "Burner Phone").Ok);
        Assert.Equal(new[] { "hawala", "dead drop" }, ReferenceData.ReadKeywords(dir.Path, "terms.substr.txt"));
        Assert.Contains("# header", File.ReadAllText(Path.Combine(kw, "terms.substr.txt")));
    }

    [Fact]
    public void New_list_is_created_with_a_name_the_loader_recognises_and_listed_as_loading()
    {
        using var dir = new TempDirectory();
        Assert.True(ReferenceData.AddKeyword(dir.Path, "Case 42", "ledger").Ok);

        var info = Assert.Single(ReferenceData.List(dir.Path));
        Assert.Equal(("Keywords", "Case 42", 1, true), (info.Kind, info.Name, info.Count, info.WillLoad));
        Assert.Equal("Case 42", KeywordListLoader.ParseKeywordStem(Path.GetFileNameWithoutExtension(info.FileName)).Name);
    }

    [Theory]
    [InlineData("../evil")]
    [InlineData("a/b")]
    [InlineData("")]
    public void A_list_name_cannot_leave_the_keywords_folder(string name)
    {
        using var dir = new TempDirectory();
        Assert.False(ReferenceData.AddKeyword(dir.Path, name, "x").Ok);
        Assert.Empty(Directory.GetFiles(dir.Path, "*", SearchOption.AllDirectories));
    }

    [Fact]
    public void A_missing_sidecar_folder_is_not_created_by_an_add()
    {
        var missing = Path.Combine(Path.GetTempPath(), "fs-missing-" + Guid.NewGuid());
        Assert.False(ReferenceData.AddKeyword(missing, "x", "y").Ok);
        Assert.False(Directory.Exists(missing));
    }

    [Fact]
    public void The_scanned_volume_check_uses_the_mount_boundary_rule()
    {
        using var dir = new TempDirectory();
        Assert.True(ReferenceData.IsOnScannedVolume(Path.Combine(dir.Path, "sidecar"), new[] { dir.Path }));
        Assert.False(ReferenceData.IsOnScannedVolume(dir.Path, Array.Empty<string>()));
    }

    [Fact]
    public void Removing_a_keyword_that_is_not_listed_reports_it_and_leaves_the_file()
    {
        using var dir = new TempDirectory();
        Assert.True(ReferenceData.AddKeyword(dir.Path, "terms", "alpha").Ok);
        Assert.False(ReferenceData.RemoveKeyword(dir.Path, "terms.txt", "beta").Ok);
        Assert.Equal(new[] { "alpha" }, ReferenceData.ReadKeywords(dir.Path, "terms.txt"));
    }

    [Fact]
    public void Lists_count_hashsets_with_the_loader_and_skip_metadata_twins()
    {
        using var dir = new TempDirectory();
        var kb = Path.Combine(dir.Path, "hashsets", "known-bad");
        Directory.CreateDirectory(kb);
        File.WriteAllText(Path.Combine(kb, "bad.txt"), new string('a', 32) + "\n" + new string('b', 32) + "\n");
        File.WriteAllBytes(Path.Combine(kb, "big.hashidx"), new byte[64]);   // not a valid index: listed, not loading
        File.WriteAllText(Path.Combine(kb, "._bad.txt"), "junk");
        var rows = ReferenceData.List(dir.Path);
        Assert.Equal(new[] { "bad.txt", "big.hashidx" }, rows.Select(r => r.FileName));
        Assert.True(rows[0].WillLoad);
        Assert.False(rows[1].WillLoad);
    }
}
