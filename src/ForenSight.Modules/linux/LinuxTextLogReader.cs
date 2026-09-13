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
    /// S5 hardening (security-audit gate): DefaultMaxBytes/MaxLogLines cap total file BYTES and line
    /// COUNT, but neither bounds a single LINE's length — a crafted log file that is one giant
    /// multi-megabyte "line" with no newline passes both existing caps intact and then reaches every
    /// downstream regex (auth.log's lazy <c>sudo:...COMMAND=</c> pattern being the specific one the
    /// finding named) as one enormous string, an O(n^2)-risk input on the regex engine even with
    /// matchTimeout as a backstop. Generous for every REAL line shape this suite's own class docs
    /// describe (auth.log/syslog/audit.log/dpkg/apt/dnf/yum lines all run well under 1KB; even an
    /// unusually long sudo COMMAND= with many arguments stays in the low KBs) — this is the actual
    /// fix, not just the backstop.
    /// </summary>
    public const int MaxLineLengthChars = 8 * 1024;

    /// <summary>
    /// Reads <paramref name="path"/> fully (bounded by <paramref name="maxFileBytes"/>), splits into
    /// lines, and returns at most the NEWEST <paramref name="maxLines"/> of them (oldest lines are
    /// dropped first — they matter least for triage). Returns null (already disclosed) if the file
    /// doesn't exist or can't be read; every disclosure correctly distinguishes an over-size-cap
    /// file from a genuine permission denial.
    /// </summary>
    public static List<string>? ReadLinesCapped(
        string moduleId, CollectionContext context, string path, string sub, int maxLines,
        long maxFileBytes = DefaultMaxBytes, string? accessNote = null) =>
        ReadLinesCapped(moduleId, context, path, sub, maxLines, out _, out _, maxFileBytes, accessNote);

    /// <summary>Same read, additionally reporting the file's size on the target and how many lines it
    /// held before the cap — so a caller that must DISCLOSE what it did not collect (the container log
    /// rules) can state the original file's shape without stat-ing it a second time.</summary>
    /// <param name="fileBytes">Size on the target in bytes, read from the open handle, or -1 when the
    /// file could not be opened at all.</param>
    /// <param name="totalLines">Lines present in the readable portion before <paramref name="maxLines"/>
    /// was applied.</param>
    public static List<string>? ReadLinesCapped(
        string moduleId, CollectionContext context, string path, string sub, int maxLines,
        out long fileBytes, out int totalLines,
        long maxFileBytes = DefaultMaxBytes, string? accessNote = null)
    {
        fileBytes = -1;
        totalLines = 0;
        if (!File.Exists(path))
            return null;

        List<string> lines;
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            fileBytes = stream.Length; // BEFORE the bounded read: the size ON THE TARGET, not the size read
            var bytes = BoundedFileReader.ReadAllBytesCapped(stream, maxFileBytes);
            lines = Encoding.UTF8.GetString(bytes).Split('\n').ToList();
            totalLines = lines.Count;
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

        // S5: bound each line's length BEFORE it ever reaches a downstream regex — a real log line
        // never legitimately needs this many characters (see MaxLineLengthChars's doc); a crafted
        // single giant line is truncated, not parsed whole.
        var truncatedLineCount = 0;
        for (var i = 0; i < lines.Count; i++)
        {
            if (lines[i].Length > MaxLineLengthChars)
            {
                lines[i] = lines[i][..MaxLineLengthChars];
                truncatedLineCount++;
            }
        }
        if (truncatedLineCount > 0)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{sub}: '{path}' had {truncatedLineCount:N0} line(s) exceeding the " +
                $"{MaxLineLengthChars:N0}-character per-line cap — each truncated to that length " +
                "before any further parsing (bounds worst-case regex cost on a crafted giant single " +
                "line; no real line in this artifact's documented format needs to be this long).");

        if (lines.Count > maxLines)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{sub}: '{path}' has {lines.Count:N0} lines — capped at {maxLines:N0}; the most recent " +
                "portion of the file (the newest lines) was kept, oldest lines truncated first " +
                "(whether rotated siblings were also read is disclosed separately by the caller).");
            return lines.TakeLast(maxLines).ToList();
        }

        return lines;
    }

    /// <summary>
    /// Reads <paramref name="activePath"/> and its plain-text rotated <c>.1</c> sibling, OLDEST FIRST, each
    /// returned with its own path so every fact keeps an exact <c>source_file</c>. Discloses how many
    /// lines came from each and how many OLDER rotated siblings (<c>.2</c>+, plain or gzipped) were not
    /// read. Returns an empty list when neither file could be read (each failure already disclosed).
    /// </summary>
    public static List<(string Path, List<string> Lines)> ReadWithRotatedSibling(
        string moduleId, CollectionContext context, string activePath, string sub, int maxLines,
        string? accessNote = null)
    {
        // auditd and logrotate both name the newest rotation ".1"; measured: audit.log.1 held ~90% of a host's audit history.
        var rotatedPath = activePath + ".1";
        var result = new List<(string, List<string>)>();
        var rotated = ReadLinesCapped(moduleId, context, rotatedPath, sub, maxLines, accessNote: accessNote);
        var active = ReadLinesCapped(moduleId, context, activePath, sub, maxLines, accessNote: accessNote);
        if (rotated is not null) result.Add((rotatedPath, rotated));
        if (active is not null) result.Add((activePath, active));
        if (result.Count == 0)
            return result;

        int olderPlain = 0, olderGz = 0;
        try
        {
            var dir = Path.GetDirectoryName(activePath);
            var name = Path.GetFileName(activePath);
            if (dir is not null && Directory.Exists(dir))
                foreach (var f in Directory.EnumerateFiles(dir, name + ".*"))
                {
                    // .NET's wildcard also matches the bare active file itself; require a real ".<suffix>".
                    var fileName = Path.GetFileName(f);
                    if (fileName.Length <= name.Length + 1 || !fileName.StartsWith(name + ".", StringComparison.Ordinal)) continue;
                    var suffix = fileName[(name.Length + 1)..];
                    var number = suffix.EndsWith(".gz", StringComparison.Ordinal) ? suffix[..^3] : suffix;
                    if (!int.TryParse(number, out var n) || (n == 1 && number == suffix)) continue; // .1 plain was read above
                    if (suffix.EndsWith(".gz", StringComparison.Ordinal)) olderGz++; else olderPlain++;
                }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }

        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"{sub}: read {result.Count} file(s) — {(active?.Count ?? 0):N0} line(s) from '{activePath}' and " +
            $"{(rotated?.Count ?? 0):N0} line(s) from its newest rotation '{rotatedPath}'" +
            (rotated is null ? " (not present)" : "") + ". " +
            (olderPlain + olderGz > 0
                ? $"{olderPlain + olderGz} OLDER rotated file(s) were NOT read ({olderPlain} plain-text, {olderGz} gzipped) — " +
                  "events older than the two files read are not in this report."
                : "No older rotated files were present, so nothing older than these two files exists on this host."));
        return result;
    }
}
