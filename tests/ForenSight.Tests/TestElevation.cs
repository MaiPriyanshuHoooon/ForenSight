namespace ForenSight.Tests;

/// <summary>
/// Whether this test process is running as root. ForenSight ships elevated-only, so the suite is
/// expected to be run under sudo on a real host — but a handful of tests build their scenario out of
/// a DENIED permission (a chmod-000 directory, an execute-without-read subtree, an undeletable
/// scratch dir). Root holds CAP_DAC_OVERRIDE/CAP_DAC_READ_SEARCH and walks straight through all of
/// them, so those tests' premises are simply false when elevated and they must skip rather than fail
/// — the same reason they already skip on Windows, whose ACL model does not reproduce the POSIX
/// permission asymmetry either.
/// </summary>
internal static class TestElevation
{
    // Environment.UserName resolves via getpwuid(geteuid()) on Unix, so it tracks the EFFECTIVE user.
    public static bool IsRoot => !OperatingSystem.IsWindows()
        && string.Equals(Environment.UserName, "root", StringComparison.Ordinal);
}
