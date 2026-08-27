using ForenSight.Core;

namespace ForenSight.Modules.Common;

/// <summary>Small filesystem-metadata reads shared by the File Category intelligence collectors.
/// Each was copy-pasted per collector before, with one variant quietly differing.</summary>
internal static class FileTimestamps
{
    /// <summary>Last-write time in round-trip UTC, or null when the file is absent or unreadable —
    /// a missing timestamp is normal for a suspect machine and never worth failing a collector.</summary>
    public static string? LastWriteUtc(string path)
    {
        try { return File.Exists(path) || Directory.Exists(path) ? File.GetLastWriteTimeUtc(path).ToString("O") : null; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return null; }
    }
}
