using System.Collections.Concurrent;

namespace ForenSight.Modules.Mobile;

/// <summary>Scratch copies of phone files (documents, screenshots) held until analysis finishes, keyed by SHA-256; the retention step keeps or deletes each.</summary>
internal static class PhoneCopyLedger
{
    internal sealed record Copy(string Sha, string LocalFile, string Folder, string Name);

    public const string DocumentsFolder = "documents", ScreenshotsFolder = "screenshots";

    private static readonly ConcurrentDictionary<string, Copy> BySha = new(StringComparer.Ordinal);

    public static void Register(string sha256, string localFile, string folder, string name) => BySha[folder + "|" + sha256] = new Copy(sha256, localFile, folder, name); // keyed by folder too: a document and a screenshot may share a digest

    public static IReadOnlyDictionary<string, Copy> Snapshot() => new Dictionary<string, Copy>(BySha, StringComparer.Ordinal);

    public static void Clear() => BySha.Clear();
}
