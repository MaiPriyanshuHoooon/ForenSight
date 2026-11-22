using ForenSight.Modules.Common;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// The persistence-target signature signal. The command-line shapes here are the ones a Run key or a
/// scheduled task actually stores; the verification itself is exercised against the host it runs on,
/// so on a non-Windows machine it must degrade rather than throw.
/// </summary>
public sealed class AuthenticodeVerifierTests
{
    [Theory]
    [InlineData("\"C:\\Program Files\\App\\app.exe\" --background", @"C:\Program Files\App\app.exe")]
    [InlineData("\"C:\\Tools\\run.exe\"", @"C:\Tools\run.exe")]
    // Unquoted WITH SPACES -- the case that defeats splitting on the first space.
    [InlineData(@"C:\Program Files\Some App\run.exe", @"C:\Program Files\Some App\run.exe")]
    [InlineData(@"C:\Program Files\Some App\run.exe /silent", @"C:\Program Files\Some App\run.exe")]
    [InlineData(@"C:\Windows\system32\cmd.exe /c script.bat", @"C:\Windows\system32\cmd.exe")]
    // rundll32 runs the EXE; the .dll is its argument.
    [InlineData(@"C:\Windows\system32\rundll32.exe foo.dll,Entry", @"C:\Windows\system32\rundll32.exe")]
    [InlineData(@"C:\a\b.cmd", @"C:\a\b.cmd")]
    [InlineData(@"C:\a\evil.scr", @"C:\a\evil.scr")]
    public void The_binary_an_autostart_runs_is_pulled_out_of_its_command_line(string command, string expected) =>
        Assert.Equal(expected, AuthenticodeVerifier.ExtractExecutablePath(command));

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("\"unterminated")]
    public void A_command_line_with_no_identifiable_binary_yields_null(string? command) =>
        Assert.Null(AuthenticodeVerifier.ExtractExecutablePath(command));

    [Fact]
    public void A_name_that_merely_contains_exe_is_not_treated_as_the_boundary()
    {
        // 'notexecutable' contains "exe" -- the boundary check is what stops it being cut there.
        Assert.Equal(@"C:\tools\notexecutable\real.exe",
            AuthenticodeVerifier.ExtractExecutablePath(@"C:\tools\notexecutable\real.exe -q"));
    }

    [Fact]
    public void An_absent_binary_is_reported_as_unreadable_not_as_unsigned()
    {
        // The distinction matters: "the autostart points at nothing" is a different finding from
        // "the autostart points at an unsigned binary", and conflating them would hide the first.
        var result = AuthenticodeVerifier.Verify(@"C:\definitely\not\here\ghost.exe");
        var expected = OperatingSystem.IsWindows()
            ? AuthenticodeVerifier.SignatureStatus.Unreadable
            : AuthenticodeVerifier.SignatureStatus.NotApplicable;
        Assert.Equal(expected, result.Status);
        Assert.False(string.IsNullOrWhiteSpace(result.Detail));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public void No_path_is_not_applicable_rather_than_a_verdict(string? path) =>
        Assert.Equal(AuthenticodeVerifier.SignatureStatus.NotApplicable,
            AuthenticodeVerifier.Verify(path).Status);

    [Fact]
    public void A_signed_system_binary_in_a_user_path_is_still_flagged()
    {
        // The lesson from the real host, 2026-09-06: the planted persistence pointed at GENUINE
        // catalog-valid Microsoft binaries copied into C:\Users\Public and ...\Temp. Windows reports
        // them Valid and so do we -- correctly. A tool that reported only "signed: yes" would have
        // called that scene clean, so the location and the borrowed name must be stated too.
        var indicator = AuthenticodeVerifier.RiskIndicator(
            @"C:\Users\Public\svchost-update.exe", AuthenticodeVerifier.SignatureStatus.Trusted);

        Assert.NotNull(indicator);
        Assert.Contains("carries the name of a Windows system binary", indicator);
        Assert.Contains("user-writable", indicator);
    }

    [Fact]
    public void An_unsigned_binary_in_a_user_path_says_both_things()
    {
        var indicator = AuthenticodeVerifier.RiskIndicator(
            @"C:\Users\P\AppData\Local\Temp\updater.exe", AuthenticodeVerifier.SignatureStatus.Unsigned);
        Assert.Contains("unsigned", indicator!);
        Assert.Contains("user-writable", indicator!);
    }

    [Fact]
    public void A_trusted_binary_in_its_proper_place_raises_nothing()
    {
        Assert.Null(AuthenticodeVerifier.RiskIndicator(
            @"C:\Windows\System32\svchost.exe", AuthenticodeVerifier.SignatureStatus.Trusted));
        Assert.Null(AuthenticodeVerifier.RiskIndicator(
            null, AuthenticodeVerifier.SignatureStatus.NotApplicable));
    }

    [Fact]
    public void Verification_degrades_cleanly_off_windows_and_never_throws()
    {
        // Runtime OS gating (CLAUDE.md §4): a Windows-only facility returns an empty result on the
        // wrong platform, it does not throw and it does not blindly execute.
        var result = AuthenticodeVerifier.Verify(GetType().Assembly.Location);
        if (!OperatingSystem.IsWindows())
        {
            Assert.Equal(AuthenticodeVerifier.SignatureStatus.NotApplicable, result.Status);
            Assert.Contains("Windows", result.Detail);
        }
        else
        {
            Assert.NotEqual(AuthenticodeVerifier.SignatureStatus.NotApplicable, result.Status);
        }
    }
}
