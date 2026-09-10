using ForenSight.Gui.Models;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Where an elevated run writes its report.
///
/// The failure this pins: a completed one-hour Lab scan, launched with sudo and with HOME explicitly
/// set to the invoking user's home, wrote its entire exhibit to /var/root/Desktop/ForenSight-Reports/
/// — a directory the operator's own account cannot list. .NET resolves SpecialFolder.Desktop through
/// the effective user's passwd entry on macOS, not through HOME, so preserving HOME was necessary and
/// not sufficient. No error was raised; the operator concluded no report had been written.
/// </summary>
public sealed class OperatorPathsTests
{
    [Fact]
    public void The_operator_home_is_never_an_elevated_accounts_own_home()
    {
        foreach (var elevated in new[] { "/var/root", "/private/var/root", "/root" })
            Assert.NotEqual(elevated, Path.TrimEndingDirectorySeparator(OperatorPaths.Home));
    }

    [Fact]
    public void The_desktop_sits_under_the_operator_home_or_falls_back_to_it()
    {
        Assert.StartsWith(OperatorPaths.Home, OperatorPaths.Desktop, StringComparison.Ordinal);
        Assert.True(Directory.Exists(OperatorPaths.Desktop), $"'{OperatorPaths.Desktop}' does not exist");
    }

    /// <summary>Unelevated — the overwhelmingly common case — nothing changes: the platform's own
    /// answer is the operator's answer, and no redirect is claimed.</summary>
    [Fact]
    public void An_unelevated_run_is_left_exactly_as_the_platform_reports_it()
    {
        if (Environment.IsPrivilegedProcess)
            return; // the assertion below is about the unelevated path; see the elevated one above

        Assert.Equal(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), OperatorPaths.Home);
        Assert.False(OperatorPaths.RedirectedFromElevatedAccount);
    }
}
