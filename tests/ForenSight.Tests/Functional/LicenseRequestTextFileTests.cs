using System.Text;
using ForenSight.Modules.Licensing;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>The licence request is written as forensight-request.txt (web forms refuse .json) and must still parse when read back from a text file a text editor touched. Synthetic fingerprint only.</summary>
public sealed class LicenseRequestTextFileTests
{
    private const string Fingerprint = "3169bd4ebd54a1e7b605e49bd29bde671b8c730f5f48ad2b94483f8959b00c32";

    private static string Json() => LicenseService.BuildRequestJson(
        new LicenseService.MediumIdentity(Fingerprint, "Synthetic stick, 64 GB, USB", "src", null), "Test OS 1.0 X64", "0.9.0");

    private static string RoundTripThroughTxt(string content, Encoding encoding)
    {
        using var dir = new TempDirectory();
        var path = Path.Combine(dir.Path, "forensight-request.txt");
        File.WriteAllText(path, content, encoding);
        return File.ReadAllText(path); // the issue command reads with File.ReadAllTextAsync, which drops a BOM
    }

    [Theory]
    [InlineData("plain")]
    [InlineData("bom")]
    [InlineData("crlf")]
    [InlineData("bom-crlf-trailing-newline")]
    public void The_same_content_read_from_a_txt_file_still_parses(string variant)
    {
        var json = Json();
        var (content, enc) = variant switch
        {
            "plain" => (json, new UTF8Encoding(false)),
            "bom" => (json, new UTF8Encoding(true)),
            "crlf" => (json.Replace("\n", "\r\n").Replace(",\"", ",\r\n\""), new UTF8Encoding(false)),
            _ => (json.Replace(",\"", ",\r\n\"") + "\r\n", new UTF8Encoding(true)),
        };
        var (parsed, error) = LicenseService.ParseRequest(RoundTripThroughTxt(content, enc));
        Assert.Null(error);
        Assert.Equal(Fingerprint, parsed!.Fingerprint);
        Assert.Equal("Synthetic stick, 64 GB, USB", parsed.Medium);
    }

    [Fact]
    public void A_utf16_text_editor_save_also_parses_through_the_file_reader()
    {
        var (parsed, error) = LicenseService.ParseRequest(RoundTripThroughTxt(Json(), Encoding.Unicode));
        Assert.Null(error);
        Assert.Equal(Fingerprint, parsed!.Fingerprint);
    }

    [Fact]
    public void A_leading_bom_left_in_the_string_is_tolerated_or_refused_cleanly_never_thrown()
    {
        var (parsed, error) = LicenseService.ParseRequest("﻿" + Json());
        Assert.True(parsed is not null || !string.IsNullOrEmpty(error));
    }

    [Fact]
    public void A_truncated_or_non_request_txt_is_refused_with_a_reason()
    {
        var (parsed, error) = LicenseService.ParseRequest("this is not a request");
        Assert.Null(parsed);
        Assert.False(string.IsNullOrEmpty(error));
    }

    // The writers are a GUI view-model and a CLI command that cannot run headless here (they read the real USB serial), so their file name is pinned in source.
    [Theory]
    [InlineData("src/ForenSight.Gui/ViewModels/LicensingViewModel.cs")]
    public void The_gui_writes_forensight_request_txt_not_json(string rel)
    {
        var src = File.ReadAllText(Path.Combine(CorrelationKit.RepoRoot(), rel));
        Assert.Contains("\"forensight-request.txt\"", src);
        Assert.DoesNotContain("forensight-request.json", src);
    }

    [Fact]
    public void The_cli_describes_a_txt_request_and_still_accepts_older_json_ones()
    {
        var src = File.ReadAllText(Path.Combine(CorrelationKit.RepoRoot(), "src/ForenSight.Cli/Program.cs"));
        Assert.Contains("forensight-request.txt", src);
        Assert.DoesNotContain("forensight-request.json", src);
        Assert.Contains(".json from older versions", src);
        Assert.Contains("File.ReadAllTextAsync(requestPath", src); // no extension check: a .json request from an older build still reads
    }
}
