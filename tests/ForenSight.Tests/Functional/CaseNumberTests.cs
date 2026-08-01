using ForenSight.Core;
using ForenSight.Gui.ViewModels;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// The case-number rule is enforced on two surfaces (the CLI's <c>--case-number</c> and the GUI's
/// first wizard step). These pin the shared rule itself, plus the fact that the GUI really does
/// defer to it rather than carrying a second copy that could drift.
/// </summary>
public sealed class CaseNumberTests
{
    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("\t")]
    public void A_missing_case_number_is_rejected(string? value)
    {
        Assert.False(CaseNumber.IsValid(value));
        Assert.Equal("A case number is required to continue.", CaseNumber.Validate(value));
    }

    [Theory]
    [InlineData("2026/CF/0042")]
    [InlineData("2026\\CF\\0042")]
    [InlineData("CASE:42")]
    [InlineData("CASE*42")]
    [InlineData("CASE?42")]
    [InlineData("CASE\"42")]
    [InlineData("CASE<42")]
    [InlineData("CASE>42")]
    [InlineData("CASE|42")]
    public void Characters_that_would_break_an_exported_file_name_are_rejected(string value)
    {
        Assert.False(CaseNumber.IsValid(value));
        Assert.StartsWith("Invalid format", CaseNumber.Validate(value));
    }

    /// <summary>A control character is equally illegal in a file name and would be invisible in the
    /// UI, so it must not pass just because it isn't in the printable blacklist.</summary>
    [Fact]
    public void Control_characters_are_rejected()
    {
        Assert.False(CaseNumber.IsValid("2026CF"));
        Assert.False(CaseNumber.IsValid("2026\nCF"));
    }

    [Theory]
    [InlineData("2026-CF-0042")]
    [InlineData("OP GLASSHOUSE 17")]
    [InlineData("RG.2026.11")]
    [InlineData("42")]
    public void A_realistic_case_number_is_accepted(string value)
    {
        Assert.True(CaseNumber.IsValid(value));
        Assert.Null(CaseNumber.Validate(value));
    }

    /// <summary>Guards against the GUI quietly reintroducing its own copy of the rule — the exact
    /// drift that would let one surface accept what the other refuses.</summary>
    [Theory]
    [InlineData("")]
    [InlineData("2026/CF/0042")]
    [InlineData("2026-CF-0042")]
    public void The_gui_reports_exactly_what_the_shared_rule_says(string value)
    {
        var vm = new TemplateSelectorViewModel { CaseNumber = value };

        Assert.Equal(CaseNumber.Validate(value), vm.CaseNumberError);
        Assert.Equal(CaseNumber.IsValid(value), !vm.HasCaseNumberError);
    }
}
