using System.Buffers.Binary;

namespace ForenSight.Modules.Common;

/// <summary>
/// The NTFS update-sequence array (USA) fixup, shared by FILE records and INDX blocks alike — both
/// carry the same "signature, then a USA-protected buffer" shape. Extracted so
/// <see cref="ForenSight.Modules.Crossplatform.MftDeletedCollector"/> and
/// <see cref="ForenSight.Modules.Windows.WindowsRawVolumeReader"/> apply the identical check instead
/// of two independent (and, until now, subtly different) copies.
/// </summary>
internal static class NtfsFixup
{
    /// <summary>The stride between update-sequence-protected sector ends is ALWAYS 512 bytes — it is
    /// baked into the on-disk format regardless of the volume's actual physical/logical sector size
    /// (verified: a 4Kn-sector volume's FILE records still carry one USA slot per 512-byte span, not
    /// one per physical sector). One of this reader's copies previously used
    /// <c>_geometry.BytesPerSector</c> as the stride, which corrupts the fixup on any 4Kn volume.</summary>
    private const int UsaStride = 512;

    /// <summary>Apply the fixup in place: the last 2 bytes of every 512-byte span are replaced with the
    /// saved originals, and must currently equal the update sequence number or the buffer is torn/
    /// corrupt. Also requires <paramref name="usaCount"/> to match the buffer's own length (one slot per
    /// 512-byte span, plus the USN slot itself) — a mismatched count is a structural doubt, not
    /// something to trust past. Returns false (buffer left partially fixed up — callers must not use it
    /// on a false return) on any bounds or count failure.</summary>
    public static bool Apply(Span<byte> buf, int usaOffset, int usaCount)
    {
        var expectedUsaCount = buf.Length / UsaStride + 1;
        if (usaCount != expectedUsaCount)
            return false;
        if (usaCount < 1 || usaOffset < 0 || usaOffset + usaCount * 2 > buf.Length)
            return false;

        var usn = BinaryPrimitives.ReadUInt16LittleEndian(buf.Slice(usaOffset, 2));
        for (var s = 0; s < usaCount - 1; s++)
        {
            var sectorEnd = (s + 1) * UsaStride - 2;
            if (sectorEnd + 2 > buf.Length)
                return false;
            if (BinaryPrimitives.ReadUInt16LittleEndian(buf.Slice(sectorEnd, 2)) != usn)
                return false; // fixup mismatch -> torn buffer
            buf.Slice(usaOffset + (s + 1) * 2, 2).CopyTo(buf.Slice(sectorEnd, 2));
        }
        return true;
    }
}
