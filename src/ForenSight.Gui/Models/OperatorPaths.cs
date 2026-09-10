namespace ForenSight.Gui.Models;

/// <summary>
/// Where the PERSON running the tool keeps their files — which is not the same question as where
/// the PROCESS thinks home is, the moment the tool is elevated.
///
/// THE BUG THIS EXISTS FOR. ForenSight is an elevated-only tool. Run it with sudo and
/// <see cref="Environment.SpecialFolder.Desktop"/> resolves through the passwd entry of the
/// effective user, so it returns <c>/var/root/Desktop</c> on macOS — even when <c>HOME</c> is
/// explicitly set to the invoking user's home, which was verified on a real host: the launcher ran
/// <c>sudo env HOME=/Users/&lt;user&gt; …</c> and a completed one-hour Lab scan still wrote its
/// report to <c>/var/root/Desktop/ForenSight-Reports/</c>. The operator watched the scan finish, went
/// to their Desktop, and found nothing. The exhibit existed the whole time, in a directory their own
/// account cannot even list.
///
/// That is the worst possible shape for this failure: no error, a completed scan, a report the
/// operator concludes was never written. Preserving HOME is necessary and NOT sufficient.
///
/// RESOLUTION ORDER. <c>SUDO_USER</c> is the signal — sudo sets it to the account that invoked it,
/// and it is absent in a normal unelevated run, so nothing changes for the common case:
///   1. Not elevated, or no <c>SUDO_USER</c> → the platform's own answer, unchanged.
///   2. <c>HOME</c> points somewhere that exists and is NOT the elevated account's own home → honour
///      it; that is the launcher (or the operator) saying exactly whose home this is.
///   3. Otherwise derive it from <c>SUDO_USER</c> at the platform's conventional location.
///   4. Anything unresolved falls back to the platform's answer rather than guessing.
///
/// Read once at startup: an operator does not change identity mid-run, and re-reading per call would
/// let the answer drift between the path shown on screen and the path written to.
/// </summary>
public static class OperatorPaths
{
    /// <summary>Home directories of the elevated accounts themselves — never the operator's own.</summary>
    private static readonly string[] ElevatedHomes = { "/var/root", "/private/var/root", "/root" };

    /// <summary>The invoking operator's home directory.</summary>
    public static string Home { get; } = ResolveHome();

    /// <summary>The invoking operator's Desktop, or their home when the platform has no Desktop
    /// (a headless Linux box, a relocated profile) — a report must always land somewhere real.</summary>
    public static string Desktop { get; } = ResolveDesktop();

    /// <summary>True when the process is elevated AND the paths above were redirected away from what
    /// the platform reported. The interface says so, because a path an operator did not expect is
    /// exactly the thing they need to be told before the scan, not after.</summary>
    public static bool RedirectedFromElevatedAccount { get; } =
        Environment.IsPrivilegedProcess
        && !string.Equals(Home, Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), StringComparison.Ordinal);

    private static string ResolveHome()
    {
        var platformHome = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);

        // Not elevated through sudo: the platform's answer is the operator's answer.
        var sudoUser = Environment.GetEnvironmentVariable("SUDO_USER");
        if (!Environment.IsPrivilegedProcess || string.IsNullOrWhiteSpace(sudoUser) || sudoUser == "root")
            return platformHome;

        // The launcher sets HOME to the invoking user's home. Trust it when it is real and is not
        // the elevated account's own directory.
        var envHome = Environment.GetEnvironmentVariable("HOME");
        if (IsUsableOperatorHome(envHome))
            return envHome!;

        // sudo without HOME preserved. Derive it from the account name at the platform's conventional
        // location rather than shelling out to the directory service — this runs at startup, and a
        // child process for a path lookup is a side effect on a seized machine for no good reason.
        foreach (var root in OperatingSystem.IsMacOS() ? new[] { "/Users" } : new[] { "/home" })
        {
            var candidate = Path.Combine(root, sudoUser);
            if (IsUsableOperatorHome(candidate))
                return candidate;
        }

        return platformHome;
    }

    private static bool IsUsableOperatorHome(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
            return false;
        var full = Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
        if (ElevatedHomes.Any(h => string.Equals(full, h, StringComparison.Ordinal)))
            return false;
        try { return Directory.Exists(full); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return false; }
    }

    private static string ResolveDesktop()
    {
        var desktop = Path.Combine(Home, "Desktop");
        if (Directory.Exists(desktop))
            return desktop;

        // A platform Desktop that is not under the operator's home is the elevated account's, which is
        // the whole failure this class exists to prevent — prefer their home over a hidden directory.
        var platformDesktop = Environment.GetFolderPath(Environment.SpecialFolder.Desktop);
        return platformDesktop.StartsWith(Home, StringComparison.Ordinal) ? platformDesktop : Home;
    }
}
