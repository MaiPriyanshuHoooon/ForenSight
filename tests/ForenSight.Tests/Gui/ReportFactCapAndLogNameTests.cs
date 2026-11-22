using ForenSight.Gui.ViewModels;
using Xunit;

namespace ForenSight.Tests.Gui;

/// <summary>The fact-cap parser is strict, and module ids inside paths are never renamed.</summary>
public sealed class ReportFactCapAndLogNameTests
{
    [Theory]
    [InlineData("250", 250)]
    [InlineData("1,000", 1000)]
    [InlineData("12,345,678", 12345678)]
    [InlineData("5,0", null)]
    [InlineData("1,00", null)]
    [InlineData(",5", null)]
    [InlineData("5,", null)]
    [InlineData("abc", null)]
    [InlineData("", null)]
    public void Cap_accepts_plain_or_correctly_grouped_digits(string text, int? expected) =>
        Assert.Equal(expected, ModuleSelectionViewModel.ParseCap(text));

    [Fact]
    public void Id_in_a_path_is_kept_and_id_in_prose_is_renamed()
    {
        const string id = "windows.artifacts";
        Assert.Equal("Wrote /out/windows.artifacts/report.html", LiveScanViewModel.ReplaceOutsidePaths("Wrote /out/windows.artifacts/report.html", id, "Windows Artifacts"));
        Assert.Equal("C:\\out\\windows.artifacts\\x", LiveScanViewModel.ReplaceOutsidePaths("C:\\out\\windows.artifacts\\x", id, "Windows Artifacts"));
        Assert.Equal("Running Windows Artifacts", LiveScanViewModel.ReplaceOutsidePaths("Running windows.artifacts", id, "Windows Artifacts"));
    }
}
