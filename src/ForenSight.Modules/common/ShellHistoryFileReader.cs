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
    private const byte ZshMeta = 0x83;

    /// <summary>
    /// Undoes zsh's history-file "metafication". zsh does not store <c>.zsh_history</c> as plain
    /// text: when it writes the file, any byte it treats as special — every byte with the high bit
    /// set, so every non-ASCII UTF-8 byte — is written as the marker <c>0x83</c> followed by
    /// <c>(originalByte XOR 0x20)</c>. Decoding the raw file as UTF-8 without reversing that turns
    /// every accented character, emoji and box-drawing rune into replacement boxes and stray
    /// marker bytes, which is what makes a metafied history look like corruption rather than
    /// evidence. Verified on a real host: the raw bytes <c>E2 83 B5 83 B0</c> (repeated) decode
    /// through this pass to <c>E2 95 90</c> = U+2550 "═", a box-drawing rule from pasted CLI output.
    ///
    /// A trailing lone marker (a truncated file) is emitted as-is rather than dropped — the reader
    /// never invents or discards a byte it cannot explain.
    /// </summary>
    internal static byte[] Unmetafy(byte[] bytes)
    {
        if (Array.IndexOf(bytes, ZshMeta) < 0)
            return bytes;
        var outBytes = new byte[bytes.Length];
        var n = 0;
        for (var i = 0; i < bytes.Length; i++)
        {
            if (bytes[i] == ZshMeta && i + 1 < bytes.Length)
                outBytes[n++] = (byte)(bytes[++i] ^ 0x20);
            else
                outBytes[n++] = bytes[i];
        }
        return outBytes[..n];
    }

    public static List<string>? TryReadLines(CollectionContext context, string moduleId, string sub, string path, bool unmetafy = false)
    {
        if (!File.Exists(path))
            return null;
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var bytes = BoundedFileReader.ReadAllBytesCapped(stream);
            if (unmetafy)
                bytes = Unmetafy(bytes);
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
