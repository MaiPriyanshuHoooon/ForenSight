using ForenSight.Core;

namespace ForenSight.Modules.Common;

/// <summary>
/// Shared file-reading plumbing for shell-history artifacts (<c>.zsh_history</c>,
/// <c>.bash_history</c>, <c>.python_history</c>) — O3: <c>LinuxShellHistoryCollector.TryReadLines</c>
/// was a near-verbatim copy of <c>MacShellHistoryCollector.TryReadLines</c>, differing only in
/// whether the line-count cap applied at read-time (Linux) or parse-time (macOS). The actual
/// zsh-extended/bash-timestamp-comment PARSE logic is already shared (Linux calls macOS's
/// <c>internal static</c> parse methods directly) — only the file-read-with-cap part was
/// duplicated. Capping is left to the caller's parse step (both
/// <see cref="ForenSight.Modules.MacOS.MacShellHistoryCollector"/>'s parse methods already do
/// <c>.Take(MaxLinesPerFile)</c>), so this helper returns every line — no cap here, to match the
/// posture the shared parse methods already assume.
/// </summary>
internal static class ShellHistoryFileReader
{
    public static List<string>? TryReadLines(CollectionContext context, string moduleId, string sub, string path)
    {
        if (!File.Exists(path))
            return null;
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var bytes = BoundedFileReader.ReadAllBytesCapped(stream);
            return System.Text.Encoding.UTF8.GetString(bytes).Split('\n').ToList();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{sub}: '{path}' unreadable ({ex.GetType().Name}) — skipped.");
            return null;
        }
    }
}
