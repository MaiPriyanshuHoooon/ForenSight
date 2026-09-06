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
    /// <param name="Path">The file path, or NULL when the entry names a packaged app instead — see
    /// <paramref name="Package"/>. Null is the honest answer there: a package descriptor is not a
    /// path, and reporting one in a path column is what this parser used to do wrong.</param>
    /// <param name="Package">Set instead of <paramref name="Path"/> when the entry describes an
    /// MSIX/APPX package rather than a file on disk.</param>
    public sealed record Entry(
        string? Path, DateTimeOffset? LastModifiedUtc, bool? ExecutedHeuristic, PackagedApp? Package = null);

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

            entries.Add(TryReadPackagedApp(path, out var package)
                ? new Entry(null, lastModified, executed, package)
                : new Entry(path, lastModified, executed));
            pos = cursor;
        }

        return entries;
    }

    /// <summary>
    /// A PACKAGED (MSIX/APPX) application's identity, decoded from an AppCompatCache entry whose
    /// "path" slot holds a package descriptor rather than a filesystem path. Every field here was
    /// read out of the descriptor; nothing is inferred.
    /// </summary>
    public sealed record PackagedApp(
        string PackageFamilyName, string PublisherId, string? PackageVersion,
        string? TargetOsVersion, string? Architecture, string RawDescriptor);

    /// <summary>
    /// True when an AppCompatCache "path" is really a PACKAGED-APP DESCRIPTOR — six tab-separated
    /// fields, not a filesystem path — and out-parameters the decode.
    ///
    /// WHY THIS EXISTS. Measured on the real Windows 11 ARM64 host
    /// (full-forensic-sweep-20260906T011724Z): 194 of 442 Shimcache rows, 44%, carried a raw
    /// tab-separated byte string in the column an examiner reads as the file path —
    /// <c>0000000c\t00130a3180fd0000\t000a000065f40000\taa64\tMicrosoft.MicrosoftOfficeHub\t8wekyb3d8bbwe\t</c>.
    /// That is not a parse failure: the string is decoded correctly, it simply is not a path, and the
    /// collector filed it under one anyway. This is the same class of defect as the NTFS sparse-run
    /// sentinel <c>MftDeletedCollector</c> fixed — an internal marker escaping into a column an
    /// examiner acts on.
    ///
    /// HOW THE LAYOUT WAS ESTABLISHED, rather than guessed. The decode is confirmed by
    /// CROSS-REFERENCE against this same host's ordinary path rows: descriptor
    /// <c>...\t11.2607.14.0-shaped version\taa64\tMicrosoft.WindowsNotepad\t8wekyb3d8bbwe</c> matches,
    /// field for field, the plain path row
    /// <c>C:\Program Files\WindowsApps\Microsoft.WindowsNotepad_11.2607.14.0_arm64__8wekyb3d8bbwe\...</c>
    /// — same package, same version, same architecture, same publisher. Field 2 decodes to
    /// <c>10.0.26100.0</c> and <c>10.0.22621.0</c> across the corpus, which are Windows build numbers,
    /// and field 3 holds only <c>aa64</c>/<c>014c</c>, which are the PE machine types for ARM64 and
    /// x86 on an ARM64 host that runs both.
    ///
    /// Fields, in order: a schema tag; the package version; the target OS version; the PE machine
    /// type; the package family name; the publisher id; and an optional architecture qualifier.
    /// </summary>
    internal static bool TryReadPackagedApp(string value, out PackagedApp? app)
    {
        app = null;
        // A real path never contains a tab. Requiring the exact field count as well means a stray
        // tab inside some other string shape can never be mistaken for this one.
        var f = value.Split('\t');
        if (f.Length is < 6 or > 7 || string.IsNullOrEmpty(f[4]))
            return false;

        app = new PackagedApp(
            PackageFamilyName: f[4],
            PublisherId: f[5],
            PackageVersion: DecodeQuadVersion(f[1]),
            TargetOsVersion: DecodeQuadVersion(f[2]),
            Architecture: DecodeMachineType(f[3]),
            RawDescriptor: value);
        return true;
    }

    /// <summary>Four 16-bit components packed into one 16-character hex string, most significant
    /// first: <c>000a000065f40000</c> is 10.0.26100.0. Null when the field is not that shape, which
    /// keeps a malformed descriptor from inventing a version number.</summary>
    private static string? DecodeQuadVersion(string hex)
    {
        if (hex.Length != 16)
            return null;
        var parts = new int[4];
        for (var i = 0; i < 4; i++)
        {
            if (!int.TryParse(hex.AsSpan(i * 4, 4), System.Globalization.NumberStyles.HexNumber,
                    System.Globalization.CultureInfo.InvariantCulture, out parts[i]))
                return null;
        }
        return string.Join('.', parts);
    }

    /// <summary>The PE machine type, decoded to the architecture name an examiner reads (CLAUDE.md
    /// §4A). An unknown value is reported VERBATIM rather than dropped or guessed at — a machine type
    /// this table has not seen is still evidence about what the package shipped for.</summary>
    private static string? DecodeMachineType(string hex) => hex.ToLowerInvariant() switch
    {
        "014c" => "x86",
        "8664" => "x64",
        "aa64" => "ARM64",
        "01c4" => "ARM (Thumb-2)",
        "0200" => "Itanium",
        "" => null,
        _ => hex,
    };

    private static string StripNtPathPrefix(string path) =>
        path.StartsWith(@"\??\", StringComparison.Ordinal) ? path[4..] : path;
}
