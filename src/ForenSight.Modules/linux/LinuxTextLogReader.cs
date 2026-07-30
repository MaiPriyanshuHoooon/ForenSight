using System.Text;
using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.Linux;

/// <summary>
/// Shared read+cap+disclose logic for every plain-text log artifact in the Linux tier
/// (<c>auth.log</c>/<c>secure</c>, <c>syslog</c>/<c>messages</c>, <c>audit.log</c>,
/// <c>dpkg.log</c>/<c>apt history.log</c>/<c>dnf.log</c>/<c>yum.log</c>) — previously hand-copied
/// four times with divergent wording and, in two places, divergent (wrong) BEHAVIOR:
///
///  - the per-collector copies capped at <c>lines.Take(N)</c> (oldest N lines) while
///    <c>LinuxAuthCollector</c>'s own disclosure claimed the opposite ("most recent portion... was
///    read") — a real bug, not just copy drift (fixed here: newest lines are what triage cares
///    about, so this reader keeps the LAST N lines via <c>TakeLast</c>);
///  - <c>LinuxAuthCollector</c>'s catch mislabelled a routine over-size-cap file
///    (<see cref="InvalidDataException"/> from <see cref="BoundedFileReader"/>) as a permissions
///    problem — a large <c>wtmp</c>/<c>auth.log</c> on a long-lived server is a normal size issue,
///    not an ACL denial (fixed here: the two failure modes get distinct, correctly-labelled
///    disclosures).
///
/// Centralizing this one read pattern means a future artifact added to this tier inherits the fix
/// automatically instead of hand-copying the bug a fifth time.
/// </summary>
internal static class LinuxTextLogReader
{
    /// <summary>
    /// A generous cap for plain-text logs specifically (as opposed to <see cref="BoundedFileReader.MaxBytes"/>'s
    /// general 64MB default, sized for small profile-metadata files) — a busy, long-lived server's
    /// <c>auth.log</c>/<c>syslog</c>/<c>audit.log</c> legitimately grows larger than that. Mirrors
    /// <c>JournaldCollector</c>'s own explicit larger cap for its artifact type.
    /// </summary>
    public const long DefaultMaxBytes = 256L * 1024 * 1024;

    /// <summary>
    /// Reads <paramref name="path"/> fully (bounded by <paramref name="maxFileBytes"/>), splits into
    /// lines, and returns at most the NEWEST <paramref name="maxLines"/> of them (oldest lines are
    /// dropped first — they matter least for triage). Returns null (already disclosed) if the file
    /// doesn't exist or can't be read; every disclosure correctly distinguishes an over-size-cap
    /// file from a genuine permission denial.
    /// </summary>
    public static List<string>? ReadLinesCapped(
        string moduleId, CollectionContext context, string path, string sub, int maxLines,
        long maxFileBytes = DefaultMaxBytes, string? accessNote = null)
    {
        if (!File.Exists(path))
            return null;

        List<string> lines;
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var bytes = BoundedFileReader.ReadAllBytesCapped(stream, maxFileBytes);
            lines = Encoding.UTF8.GetString(bytes).Split('\n').ToList();
        }
        catch (InvalidDataException ex)
        {
            // M3: this is a routine SIZE issue (the file legitimately grew past the cap), not a
            // permissions problem — mislabeling it as "likely permission-restricted" sends an
            // examiner chasing the wrong cause.
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{sub}: '{path}' exceeded the {maxFileBytes / (1024 * 1024):N0}MB read-size cap " +
                $"({ex.Message}) — skipped; a large log file on a long-lived host is a normal size " +
                "issue, not a permissions problem.");
            return null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            context.Footprint.Record(FootprintKind.Elevation, moduleId,
                $"{sub}: '{path}' unreadable ({ex.GetType().Name}) — likely permission-restricted." +
                (accessNote is null ? "" : $" {accessNote}") + " Skipped.");
            return null;
        }

        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"{sub}: read '{path}' via a standard file API — no Linux raw-volume-bypass route exists " +
            "in this codebase yet; may touch atime on a strictatime mount." +
            (accessNote is null ? "" : $" {accessNote}"));

        if (lines.Count > maxLines)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{sub}: '{path}' has {lines.Count:N0} lines — capped at {maxLines:N0}; the most recent " +
                "portion of the file (the newest lines) was kept, oldest lines truncated first " +
                "(rotated .1/.gz siblings not walked this round).");
            return lines.TakeLast(maxLines).ToList();
        }

        return lines;
    }
}
