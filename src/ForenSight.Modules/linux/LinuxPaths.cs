namespace ForenSight.Modules.Linux;

/// <summary>
/// Canonicalizes a Linux directory path by resolving symlinked components, so two candidate paths
/// that name the SAME directory are recognised as one and its contents are not collected twice.
///
/// <see cref="DirectoryInfo.ResolveLinkTarget"/> alone is not enough: it resolves only the FINAL
/// component. Every usr-merged distribution — Ubuntu, Debian, Fedora, Arch, i.e. effectively all of
/// them since ~2019 — ships <c>/lib</c> as a symlink to <c>usr/lib</c>, and <c>/lib/systemd/system</c>
/// is itself an ordinary directory, so resolving the full path returns it unchanged and it compares
/// unequal to <c>/usr/lib/systemd/system</c>. Measured on the real Ubuntu 26.04 host: scanning both
/// candidates produced 620 systemd-unit facts where only 319 units exist, every vendor unit appearing
/// twice — a doubled headline count in an evidence report.
/// </summary>
internal static class LinuxPaths
{
    public static string Canonicalize(string path)
    {
        try
        {
            var current = "/";
            foreach (var part in path.Split('/', StringSplitOptions.RemoveEmptyEntries))
            {
                current = Path.Combine(current, part);
                if (new DirectoryInfo(current).ResolveLinkTarget(returnFinalTarget: true)?.FullName is { } resolved)
                    current = resolved;
            }
            return current;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            // A symlink cycle, an unreadable intermediate directory, or a malformed path on a seized
            // machine: fall back to the literal path. Worst case that costs a duplicate scan, never
            // a missed one — the safe direction for a forensic collector.
            return Path.GetFullPath(path);
        }
    }
}
