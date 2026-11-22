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
    public void The_scanned_volume_check_matches_roots_and_their_children_only()
    {
        var root = Path.Combine(Path.GetTempPath(), "scanned");
        Assert.True(ReferenceData.IsUnderAny(Path.Combine(root, "sidecar"), new[] { root }));
        Assert.True(ReferenceData.IsUnderAny(root, new[] { root }));
        Assert.False(ReferenceData.IsUnderAny(root + "-other", new[] { root }));
        Assert.False(ReferenceData.IsUnderAny(root, Array.Empty<string>()));
    }
}
