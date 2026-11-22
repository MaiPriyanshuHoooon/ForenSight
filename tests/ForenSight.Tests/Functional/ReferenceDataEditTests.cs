using ForenSight.Modules.Analyzers;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>Keyword edits fail soft, validate names, and write atomically.</summary>
public sealed class ReferenceDataEditTests : IDisposable
{
    private readonly string _base = Path.Combine(Path.GetTempPath(), "fs-refdata-" + Guid.NewGuid().ToString("N"));

    public ReferenceDataEditTests() => Directory.CreateDirectory(Path.Combine(_base, "keywords"));
    public void Dispose() { try { Directory.Delete(_base, true); } catch (IOException) { } }

    [Fact]
    public void Add_then_remove_round_trips_and_leaves_no_temp_file()
    {
        Assert.True(ReferenceData.AddKeyword(_base, "Case", "alpha").Ok);
        Assert.True(ReferenceData.AddKeyword(_base, "Case.txt", "beta").Ok);
        Assert.Equal(new[] { "alpha", "beta" }, ReferenceData.ReadKeywords(_base, "Case.txt"));
        Assert.True(ReferenceData.RemoveKeyword(_base, "Case.txt", "alpha").Ok);
        Assert.Empty(Directory.GetFiles(Path.Combine(_base, "keywords"), "*.tmp"));
    }

    [Fact]
    public void Write_failure_returns_false_instead_of_throwing()
    {
        Assert.True(ReferenceData.AddKeyword(_base, "Case", "alpha").Ok);
        if (OperatingSystem.IsWindows()) return;
        var dir = Path.Combine(_base, "keywords");
        File.SetUnixFileMode(dir, UnixFileMode.UserRead | UnixFileMode.UserExecute);
        try
        {
            if (Environment.UserName == "root") return;
            var (ok, message) = ReferenceData.AddKeyword(_base, "Case.txt", "beta");
            Assert.False(ok);
            Assert.StartsWith("Unable to", message);
            Assert.False(ReferenceData.RemoveKeyword(_base, "Case.txt", "alpha").Ok);
        }
        finally { File.SetUnixFileMode(dir, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute); }
    }

    [Theory]
    [InlineData("CON")]
    [InlineData("nul")]
    [InlineData("Com1")]
    [InlineData("LPT9")]
    public void Reserved_device_names_are_refused(string name) =>
        Assert.False(ReferenceData.AddKeyword(_base, name, "x").Ok);

    [Fact]
    public void Name_and_keyword_lengths_are_capped()
    {
        Assert.False(ReferenceData.AddKeyword(_base, new string('a', 65), "x").Ok);
        Assert.False(ReferenceData.AddKeyword(_base, "Ok", new string('k', 257)).Ok);
    }

    [Fact]
    public void List_names_match_case_insensitively()
    {
        Assert.True(ReferenceData.AddKeyword(_base, "Drugs", "alpha").Ok);
        Assert.True(ReferenceData.AddKeyword(_base, "drugs", "beta").Ok);
        Assert.Single(Directory.GetFiles(Path.Combine(_base, "keywords")).Where(f => f.EndsWith(".txt", StringComparison.OrdinalIgnoreCase)).Select(f => f.ToLowerInvariant()).Distinct());
    }

    [Fact]
    public void Edit_on_a_scanned_volume_is_refused()
    {
        var roots = new[] { Path.GetPathRoot(_base)! };
        var (ok, message) = ReferenceData.AddKeyword(_base, "Case", "alpha", roots);
        Assert.False(ok);
        Assert.Contains("selected for scanning", message);
    }

    [Fact]
    public void Hash_list_count_skips_comments_blanks_and_csv_header()
    {
        var dir = Path.Combine(_base, "hashsets", "known-bad");
        Directory.CreateDirectory(dir);
        File.WriteAllText(Path.Combine(dir, "a.csv"), "sha256,size\n# note\n\n" + new string('a', 64) + ",1\n" + new string('b', 64) + ",2\n");
        var row = ReferenceData.List(_base).Single(l => l.Kind == "Known-Bad Hashes");
        Assert.Equal(2, row.Count);
    }
}
