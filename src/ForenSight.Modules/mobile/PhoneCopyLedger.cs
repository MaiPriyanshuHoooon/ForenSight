using System.Collections.Concurrent;

namespace ForenSight.Modules.Mobile;

/// <summary>Scratch copies of phone files (documents, screenshots) held until analysis finishes, keyed by SHA-256; the retention step keeps or deletes each.</summary>
internal static class PhoneCopyLedger
{
    internal sealed record Copy(string LocalFile, string Folder, string Name);

    public const string DocumentsFolder = "documents", ScreenshotsFolder = "screenshots";

    private static readonly ConcurrentDictionary<string, Copy> BySha = new(StringComparer.Ordinal);

    public static void Register(string sha256, string localFile, string folder, string name) => BySha.TryAdd(sha256, new Copy(localFile, folder, name));

    public static IReadOnlyDictionary<string, Copy> Snapshot() => new Dictionary<string, Copy>(BySha, StringComparer.Ordinal);

    public static void Clear() => BySha.Clear();
}
