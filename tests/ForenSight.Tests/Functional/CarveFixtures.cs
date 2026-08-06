using System.Buffers.Binary;
using ForenSight.Modules.Common;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Synthetic but STRUCTURALLY REAL carve fixtures. The carver now walks a format's own internal length
/// fields and, for PNG, verifies its CRC-32s — so a fixture made of "magic bytes + filler + footer" is
/// correctly rejected as a false positive. These builders emit files that genuinely parse, which is the
/// only kind of fixture that can exercise the engine at all.
/// </summary>
internal static class CarveFixtures
{
    /// <summary>A JPEG that walks cleanly: SOI, SOF0 frame header, SOS, entropy data, EOI.
    /// Total length is <paramref name="entropyBytes"/> + 27.</summary>
    public static byte[] Jpeg(int entropyBytes)
    {
        var ms = new MemoryStream();
        ms.Write(new byte[] { 0xFF, 0xD8 });                                              // SOI
        ms.Write(new byte[] { 0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x01, 0x00, 0x01, 0x01, 0x01, 0x11, 0x00 }); // SOF0
        ms.Write(new byte[] { 0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00 });                   // SOS
        for (int i = 0; i < entropyBytes; i++)
            ms.WriteByte((byte)(i % 251 + 1)); // 1..251, so the scan never trips over a stray 0xFF
        ms.Write(new byte[] { 0xFF, 0xD9 });                                              // EOI
        return ms.ToArray();
    }

    /// <summary>A PNG with correct per-chunk CRC-32s: signature, IHDR, one IDAT, IEND.
    /// Total length is <paramref name="idatBytes"/> + 57.</summary>
    public static byte[] Png(int idatBytes)
    {
        var ms = new MemoryStream();
        ms.Write(new byte[] { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A });

        var ihdr = new byte[13];
        BinaryPrimitives.WriteUInt32BigEndian(ihdr, 1);      // width
        BinaryPrimitives.WriteUInt32BigEndian(ihdr.AsSpan(4), 1); // height
        ihdr[8] = 8; ihdr[9] = 2;                            // 8-bit truecolour
        Chunk(ms, "IHDR"u8, ihdr);

        var idat = new byte[idatBytes];
        for (int i = 0; i < idat.Length; i++) idat[i] = (byte)(i * 31 + 7);
        Chunk(ms, "IDAT"u8, idat);
        Chunk(ms, "IEND"u8, Array.Empty<byte>());
        return ms.ToArray();
    }

    private static void Chunk(Stream s, ReadOnlySpan<byte> type, byte[] data)
    {
        Span<byte> len = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(len, (uint)data.Length);
        s.Write(len);

        var typeAndData = new byte[type.Length + data.Length];
        type.CopyTo(typeAndData);
        data.CopyTo(typeAndData, type.Length);
        s.Write(typeAndData);

        Span<byte> crc = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(crc, FormatStructure.Crc32(typeAndData));
        s.Write(crc);
    }

    /// <summary>Filler that starts no signature in the default set.</summary>
    public static byte[] Noise(int n)
    {
        var b = new byte[n];
        Array.Fill(b, (byte)0x2A); // '*'
        return b;
    }

    public static byte[] Concat(params byte[][] parts)
    {
        var result = new byte[parts.Sum(p => p.Length)];
        int o = 0;
        foreach (var p in parts) { p.CopyTo(result, o); o += p.Length; }
        return result;
    }
}
