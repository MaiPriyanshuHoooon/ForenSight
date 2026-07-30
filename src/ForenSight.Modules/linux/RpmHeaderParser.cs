using System.Buffers.Binary;

namespace ForenSight.Modules.Linux;

/// <summary>
/// Pure parser for one RPM package "header blob" — the exact same binary tag/value record format
/// RPM has used since the header/region-tag redesign, regardless of which backend stores it
/// (legacy BerkeleyDB <c>Packages</c>, <c>ndb</c>, or the modern <c>rpmdb.sqlite</c>'s
/// <c>Packages.blob</c> column read here). Documented, bounded, fixed-shape layout (RPM's own
/// <c>lib/header.c</c>/<c>rpmtag.h</c>): an 8-byte magic+reserved, a 4-byte (BE) index-entry count
/// <c>il</c>, a 4-byte (BE) data-region length <c>dl</c>, <c>il</c> fixed 16-byte index entries
/// (tag/type/offset/count, all BE), followed by <c>dl</c> bytes of packed tag data.
///
/// Only the small set of tags this collector cares about are decoded (NAME/VERSION/RELEASE/ARCH —
/// STRING type; INSTALLTIME — INT32 type); any other tag is skipped without decoding its value.
/// Bounds-checked throughout and isolates one bad tag entry without discarding tags already decoded
/// from the same header (§4.3 — an RPM db pulled off a seized/hostile disk is untrusted input).
/// </summary>
internal static class RpmHeaderParser
{
    private static readonly byte[] Magic = { 0x8e, 0xad, 0xe8, 0x01, 0x00, 0x00, 0x00, 0x00 };
    private const int MaxIndexEntries = 1_000; // a real RPM header runs to a few hundred tags
    private const int MaxDataLength = 16 * 1024 * 1024; // generous headroom; real header data is KB-scale

    private const int TagName = 1000;
    private const int TagVersion = 1001;
    private const int TagRelease = 1002;
    private const int TagInstallTime = 1008;
    private const int TagArch = 1022;

    private const int TypeString = 6;
    private const int TypeI18nString = 9;
    private const int TypeInt32 = 4;

    internal sealed record RpmPackageInfo(string? Name, string? Version, string? Release, string? Arch, long? InstallTimeUtcSeconds);

    /// <summary>Decodes NAME/VERSION/RELEASE/ARCH/INSTALLTIME from a raw header blob. Returns null if
    /// the magic doesn't match or the declared il/dl are out of a sane bound (corrupt/hostile/non-RPM
    /// blob) — never throws.</summary>
    public static RpmPackageInfo? Parse(ReadOnlySpan<byte> blob)
    {
        if (blob.Length < 16 || !blob[..8].SequenceEqual(Magic))
            return null;

        int il = BinaryPrimitives.ReadInt32BigEndian(blob[8..]);
        int dl = BinaryPrimitives.ReadInt32BigEndian(blob[12..]);
        if (il < 0 || il > MaxIndexEntries || dl < 0 || dl > MaxDataLength)
            return null;

        int indexStart = 16;
        long dataStart = (long)indexStart + (long)il * 16;
        long dataEnd = dataStart + dl;
        if (dataEnd > blob.Length)
            return null; // declared region runs past the actual buffer — refuse rather than guess

        string? name = null, version = null, release = null, arch = null;
        long? installTime = null;

        for (int i = 0; i < il; i++)
        {
            try
            {
                var entry = blob.Slice(indexStart + i * 16, 16);
                int tag = BinaryPrimitives.ReadInt32BigEndian(entry);
                int type = BinaryPrimitives.ReadInt32BigEndian(entry[4..]);
                int offset = BinaryPrimitives.ReadInt32BigEndian(entry[8..]);
                if (offset < 0 || offset >= dl)
                    continue; // isolate this one bad entry, keep decoding the rest

                var value = blob.Slice((int)dataStart + offset, (int)(dl - offset));
                switch (tag)
                {
                    case TagName when type is TypeString or TypeI18nString: name = ReadCString(value); break;
                    case TagVersion when type is TypeString or TypeI18nString: version = ReadCString(value); break;
                    case TagRelease when type is TypeString or TypeI18nString: release = ReadCString(value); break;
                    case TagArch when type is TypeString or TypeI18nString: arch = ReadCString(value); break;
                    case TagInstallTime when type == TypeInt32 && value.Length >= 4:
                        installTime = BinaryPrimitives.ReadUInt32BigEndian(value);
                        break;
                }
            }
            catch (ArgumentOutOfRangeException)
            {
                // Isolate this one index entry; other already-decoded tags are kept.
            }
        }

        return new RpmPackageInfo(name, version, release, arch, installTime);
    }

    private static string ReadCString(ReadOnlySpan<byte> data)
    {
        var nul = data.IndexOf((byte)0);
        var slice = nul < 0 ? data : data[..nul];
        return System.Text.Encoding.UTF8.GetString(slice);
    }
}
