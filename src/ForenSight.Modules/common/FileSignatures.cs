namespace ForenSight.Modules.Common;

/// <summary>
/// Stage-2 magic-number confirm (docs/gateways/file-category.md §4 Option C, §5 #1) — a tiny
/// HAND-curated subset of headers for the file types this catalog actually flags, not a
/// libmagic-scale classifier (gateway §2: "a few dozen signatures vs. a multi-thousand-entry DB
/// we do not need"). Only ever invoked on the small set of Stage-1 name/path candidates whose
/// rule declares a <c>signature</c> id — never against the whole walked tree.
/// </summary>
internal static class FileSignatures
{
    /// <summary>Capped header read size — comfortably covers every candidate magic below.</summary>
    public const int HeaderReadBytes = 32;

    // Candidates are OR-matched: a hit against ANY listed prefix confirms the signature id.
    // "walletDb": wallet.dat-class files are Berkeley DB (legacy Bitcoin Core) or SQLite
    // (Bitcoin Core 0.21+ descriptor wallets) — magic bytes as specified in the gateway
    // (§2 baseline synthesis / Kessler's File Signatures table).
    // "vmDisk": VMDK (sparse "KDMV" or text descriptor) / VHDX container headers.
    private static readonly IReadOnlyDictionary<string, byte[][]> Magic = new Dictionary<string, byte[][]>
    {
        ["walletDb"] = new[]
        {
            "SQLite format 3\0"u8.ToArray(),
            new byte[] { 0x00, 0x00, 0x00, 0x00, 0x62, 0x31, 0x05, 0x00 }, // Berkeley DB
        },
        ["vmDisk"] = new[]
        {
            "KDMV"u8.ToArray(),                    // VMDK (hosted sparse extent)
            "# Disk DescriptorFile"u8.ToArray(),   // VMDK (text descriptor)
            "vhdxfile"u8.ToArray(),                // VHDX
        },
    };

    /// <summary>
    /// Read-only, bounded (<see cref="HeaderReadBytes"/>-byte) header check against
    /// <paramref name="signatureId"/>'s curated magic set. Returns null when the signature id
    /// is unknown or the header genuinely could not be read (locked/permission-denied/vanished
    /// file) — callers treat null as "not verified", never as "verification failed" (§0.2
    /// untrusted-input defense: a read failure on attacker-controlled input degrades this ONE
    /// candidate, it never throws out of the walk).
    /// </summary>
    public static bool? Verify(string signatureId, string path)
    {
        if (!Magic.TryGetValue(signatureId, out var candidates))
            return null;

        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            Span<byte> buffer = stackalloc byte[HeaderReadBytes];
            // A6: a single Stream.Read is only guaranteed to return AT LEAST 1 byte, not up to
            // HeaderReadBytes — a legal short read (buffering, a slow/virtual filesystem) would
            // otherwise flip a genuine match to a false "signatureVerified=false". ReadAtLeast
            // loops until the buffer is full or the stream genuinely ends; throwOnEndOfStream:
            // false so a real short file (fewer than HeaderReadBytes total) still returns its
            // actual byte count instead of throwing — same "false, not an exception" contract
            // the zero-byte/truncated-file case already relies on.
            var read = stream.ReadAtLeast(buffer, buffer.Length, throwOnEndOfStream: false);
            foreach (var magic in candidates)
            {
                if (read >= magic.Length && buffer[..magic.Length].SequenceEqual(magic))
                    return true;
            }
            return false;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }
}
