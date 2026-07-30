using System.Buffers.Binary;
using System.Text;

namespace ForenSight.Modules.Windows;

/// <summary>
/// Hand-rolled parser for the <c>AppCompatCache</c> value blob (SYSTEM hive,
/// <c>ControlSet00x\Control\Session Manager\AppCompatCache</c>) — Gateway #15 §6.5 explicitly
/// calls for a HAND-parsed reader here rather than the <c>AppCompatCache</c> NuGet package (its
/// tree drags in NFluent + AlphaFS.New, both hostile to a NativeAOT single-file forensic binary).
///
/// Covers the Windows 10 ("10.0") entry format only, in its two header variants (pre-1809 and
/// 1809+ — same per-entry layout, only the header's "offset to first entry"/count-field position
/// differs). XP/Vista/7/8/8.1 use entirely different entry structures (Windows 8.x notably has a
/// real <c>InsertFlags</c> bitfield and a package-length field Windows 10 does not) and are
/// deliberately NOT attempted — an unrecognized signature returns null (FAIL CLOSED) rather than
/// guessing at a layout this class was never verified against. Layout verified against Eric
/// Zimmerman's AppCompatCacheParser source (<c>AppCompatCache.cs</c>/<c>Windows10.cs</c>) and
/// Mandiant's "Caching Out: The Value of Shimcache for Investigators".
///
/// Pure function, no I/O — the whole point being it is unit-testable against synthetic/crafted
/// byte arrays without a real Windows host (see WindowsArtifactsTests).
/// </summary>
internal static class ShimcacheParser
{
    /// <summary>One decoded AppCompatCache entry. <see cref="ExecutedHeuristic"/> is NOT a real
    /// bitfield on Windows 10 (unlike Windows 8.x's InsertFlags) — it is the last 4 bytes of the
    /// entry's opaque trailing data blob compared to 1, a heuristic Mandiant/EZ both document as
    /// unreliable in practice (real trailing values observed include 0x0000, 0x0100, 0x0200,
    /// 0x014C, 0x8664). Null means the data blob was too short to read the heuristic at all.</summary>
    public sealed record Entry(string Path, DateTimeOffset? LastModifiedUtc, bool? ExecutedHeuristic);

    // Defensive cap on the number of entries decoded from one blob. Deliberately NOT driven by any
    // attacker-controlled "count" field in the blob (same discipline as the phase-0 $MFT/data-run
    // fixes) — the loop is bounded by this constant AND by running off the end of the buffer,
    // whichever comes first.
    private const int MaxEntries = 100_000;

    private const uint HeaderWindows10Pre1809 = 0x30;
    private const uint HeaderWindows10_1809Plus = 0x34;

    /// <summary>Parse an AppCompatCache value blob. Returns null (fail closed) if the header
    /// signature is not one of the two recognized Windows 10 variants — including XP's
    /// 0xDEADBEEF, Vista/7's 0xbadc0ffe/0xBADC0FEE, and Windows 8.x's "00ts"/"10ts"-at-offset-128
    /// header, none of which this class attempts to decode.</summary>
    public static IReadOnlyList<Entry>? Parse(byte[] blob)
    {
        if (blob.Length < 4)
            return null;

        var header = BinaryPrimitives.ReadUInt32LittleEndian(blob);
        int entriesOffset = header switch
        {
            HeaderWindows10_1809Plus => 0x34,
            HeaderWindows10Pre1809 => 0x30,
            _ => -1,
        };
        if (entriesOffset < 0 || entriesOffset > blob.Length)
            return null;

        var entries = new List<Entry>();
        int pos = entriesOffset;

        while (entries.Count < MaxEntries)
        {
            if (pos + 4 > blob.Length)
                break; // no room for another entry signature — end of valid data (padding/unused space)

            var signature = Encoding.ASCII.GetString(blob, pos, 4);
            if (signature != "10ts")
                break; // stops the loop the same way EZ's parser does: not an error, just the end

            var cursor = pos + 4;
            cursor += 4; // "Unknown" — skipped, unidentified per EZ source
            if (cursor + 4 > blob.Length)
                break;
            cursor += 4; // "cache entry data size" — read by EZ but never used further; skipped here too

            if (cursor + 2 > blob.Length)
                break;
            var pathLength = BinaryPrimitives.ReadUInt16LittleEndian(blob.AsSpan(cursor));
            cursor += 2;

            if (cursor + pathLength > blob.Length)
                break; // bounds-check BEFORE allocating/decoding the string — untrusted length
            var path = StripNtPathPrefix(Encoding.Unicode.GetString(blob, cursor, pathLength));
            cursor += pathLength;

            if (cursor + 8 > blob.Length)
                break;
            var fileTime = BinaryPrimitives.ReadInt64LittleEndian(blob.AsSpan(cursor));
            cursor += 8;
            DateTimeOffset? lastModified = null;
            if (fileTime > 0)
            {
                try { lastModified = DateTimeOffset.FromFileTime(fileTime); }
                catch (ArgumentOutOfRangeException) { lastModified = null; } // corrupt timestamp — not fatal
            }

            if (cursor + 4 > blob.Length)
                break;
            var dataSize = BinaryPrimitives.ReadInt32LittleEndian(blob.AsSpan(cursor));
            cursor += 4;
            // Overflow-safe bounds check: `dataSize` is an attacker-controlled signed int32 straight
            // off the blob. The naive `cursor + dataSize > blob.Length` check can be defeated by a
            // `dataSize` near int.MaxValue — `cursor + dataSize` wraps to a negative int, so the
            // `>` comparison is false and the guard never fires, letting a later
            // `blob.AsSpan(cursor + dataSize - 4)` throw ArgumentOutOfRangeException instead of
            // failing closed. Computing `blob.Length - cursor` first can't overflow (both operands
            // are already known to be within bounds at this point), so this ordering is safe.
            if (dataSize < 0 || dataSize > blob.Length - cursor)
                break; // untrusted size — refuse rather than read past the buffer

            bool? executed = dataSize >= 4
                ? BinaryPrimitives.ReadInt32LittleEndian(blob.AsSpan(cursor + dataSize - 4)) == 1
                : null;
            cursor += dataSize;

            entries.Add(new Entry(path, lastModified, executed));
            pos = cursor;
        }

        return entries;
    }

    private static string StripNtPathPrefix(string path) =>
        path.StartsWith(@"\??\", StringComparison.Ordinal) ? path[4..] : path;
}
