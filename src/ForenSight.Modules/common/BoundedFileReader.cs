namespace ForenSight.Modules.Common;

/// <summary>
/// Reads a suspect-controlled file fully into memory with a hard size cap — the same "check an
/// untrusted size before trusting it" discipline <see cref="MozLz4"/> already applies to its
/// declared uncompressed size. A planted multi-GB Bookmarks.plist/binarycookies/sessionstore
/// file would otherwise force an unbounded in-memory allocation (further amplified by
/// BinaryPlist's own object-table allocation) before a single byte of it is validated. These
/// files are legitimately small profile metadata, never media — 64MB is generous headroom over
/// any real one (§0.2 untrusted-input defense).
/// </summary>
internal static class BoundedFileReader
{
    public const int MaxBytes = 64 * 1024 * 1024;

    /// <summary>
    /// Reads <paramref name="stream"/> fully into a byte array, or throws
    /// <see cref="InvalidDataException"/> if it exceeds <paramref name="maxBytes"/>. Callers route
    /// that through their normal skip-and-log path (SubArtifactRunner or an explicit catch) —
    /// never let it propagate as an out-of-memory crash.
    /// </summary>
    /// <param name="stream">Any readable, length-knowing stream. Usually a <see cref="FileStream"/>,
    /// but WindowsRawVolumeReader passes a cluster-run-backed stream over the raw volume.</param>
    /// <param name="maxBytes">Cap override. Defaults to <see cref="MaxBytes"/>; the raw-volume reader
    /// passes a larger one because registry hives and EVTX legitimately exceed 64MB.</param>
    public static byte[] ReadAllBytesCapped(Stream stream, long maxBytes = MaxBytes)
    {
        if (stream.Length > maxBytes)
            throw new InvalidDataException(
                $"'{(stream as FileStream)?.Name ?? stream.GetType().Name}' is {stream.Length:N0} bytes, " +
                $"exceeding the {maxBytes / (1024 * 1024)}MB size cap for this file type — not read into memory.");

        using var mem = new MemoryStream(capacity: (int)stream.Length);
        stream.CopyTo(mem);
        return mem.ToArray();
    }
}
