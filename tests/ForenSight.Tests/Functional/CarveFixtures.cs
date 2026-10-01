using System.Buffers.Binary;
using System.IO.Compression;
using ForenSight.Modules.Common;
using Microsoft.Data.Sqlite;
using SixLabors.ImageSharp;
using SixLabors.ImageSharp.Formats.Png;
using SixLabors.ImageSharp.Formats.Jpeg;
using SixLabors.ImageSharp.PixelFormats;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Synthetic but STRUCTURALLY REAL carve fixtures: images are encoded by ImageSharp, archives by the BCL,
/// SQLite by Microsoft.Data.Sqlite, and the hand-built formats (PDF, 7z, WAV) carry correct offsets and
/// CRCs. The carver now accepts only on a full decode, so a "magic + filler" blob is correctly rejected.
/// </summary>
internal static class CarveFixtures
{
    private static Image<Rgba32> NoiseImage(int w, int h, int seed)
    {
        var rng = new Random(seed);
        var img = new Image<Rgba32>(w, h);
        var px = new byte[4];
        for (int y = 0; y < h; y++)
            for (int x = 0; x < w; x++) { rng.NextBytes(px); img[x, y] = new Rgba32(px[0], px[1], px[2], px[3]); }
        return img;
    }

    /// <summary>A real baseline JPEG of random pixels (<paramref name="side"/> × <paramref name="side"/>), integer-only so the bytes are identical on every CPU (ImageSharp's float FDCT is not).</summary>
    public static byte[] Jpeg(int side = 48, int seed = 1)
    {
        var rng = new Random(seed);
        var px = new byte[4];
        var planes = new int[3][];
        for (int c = 0; c < 3; c++) planes[c] = new int[side * side];
        for (int i = 0; i < side * side; i++)
        {
            rng.NextBytes(px);
            int r = px[0], g = px[1], b = px[2];
            planes[0][i] = (77 * r + 150 * g + 29 * b + 128) >> 8;
            planes[1][i] = Math.Clamp(((-43 * r - 85 * g + 128 * b + 128) >> 8) + 128, 0, 255);
            planes[2][i] = Math.Clamp(((128 * r - 107 * g - 21 * b + 128) >> 8) + 128, 0, 255);
        }

        var o = new MemoryStream();
        void W(params int[] v) { foreach (var x in v) o.WriteByte((byte)x); }
        void Seg(int marker, byte[] body) { W(0xFF, marker, (body.Length + 2) >> 8, (body.Length + 2) & 255); o.Write(body); }

        const int Q = 3;   // flat quant table: every coefficient stays inside the 10-bit AC / 11-bit DC categories
        W(0xFF, 0xD8);
        Seg(0xE0, new byte[] { (byte)'J', (byte)'F', (byte)'I', (byte)'F', 0, 1, 1, 0, 0, 1, 0, 1, 0, 0 });
        Seg(0xDB, new byte[1 + 64].Select((_, i) => (byte)(i == 0 ? 0 : Q)).ToArray());
        Seg(0xC0, new byte[] { 8, (byte)(side >> 8), (byte)side, (byte)(side >> 8), (byte)side, 3, 1, 0x11, 0, 2, 0x11, 0, 3, 0x11, 0 });
        // Fixed-length canonical codes: DC = 12 symbols at 4 bits, AC = the 162 baseline symbols at 8 bits (never all-ones).
        var acSyms = new List<int> { 0x00, 0xF0 };
        for (int r = 0; r < 16; r++) for (int sz = 1; sz <= 10; sz++) acSyms.Add(r << 4 | sz);
        var acCode = new Dictionary<int, int>();
        for (int i = 0; i < acSyms.Count; i++) acCode[acSyms[i]] = i;
        var dht = new List<byte> { 0x00 };
        for (int l = 1; l <= 16; l++) dht.Add((byte)(l == 4 ? 12 : 0));
        for (int i = 0; i < 12; i++) dht.Add((byte)i);
        Seg(0xC4, dht.ToArray());
        dht = new List<byte> { 0x10 };
        for (int l = 1; l <= 16; l++) dht.Add((byte)(l == 8 ? acSyms.Count : 0));
        foreach (var sym in acSyms) dht.Add((byte)sym);
        Seg(0xC4, dht.ToArray());
        Seg(0xDA, new byte[] { 3, 1, 0x00, 2, 0x00, 3, 0x00, 0, 63, 0 });

        // Integer DCT matrix, 2^12-scaled orthonormal basis, so a block costs only integer multiplies and shifts.
        var cm = new long[8, 8];
        for (int u = 0; u < 8; u++)
            for (int x = 0; x < 8; x++)
                cm[u, x] = (long)Math.Round((u == 0 ? Math.Sqrt(1.0 / 8) : 0.5) * Math.Cos((2 * x + 1) * u * Math.PI / 16) * 4096);
        int[] zz = {
            0, 1, 8, 16, 9, 2, 3, 10, 17, 24, 32, 25, 18, 11, 4, 5, 12, 19, 26, 33, 40, 48, 41, 34, 27, 20, 13, 6, 7, 14, 21, 28,
            35, 42, 49, 56, 57, 50, 43, 36, 29, 22, 15, 23, 30, 37, 44, 51, 58, 59, 52, 45, 38, 31, 39, 46, 53, 60, 61, 54, 47, 55, 62, 63 };

        long acc = 0; int nbits = 0;
        void Bits(int code, int len)
        {
            acc = acc << len | (uint)code & ((1u << len) - 1); nbits += len;
            while (nbits >= 8)
            {
                int b = (int)(acc >> (nbits - 8)) & 0xFF; nbits -= 8;
                o.WriteByte((byte)b); if (b == 0xFF) o.WriteByte(0);
            }
            acc &= (1L << nbits) - 1;
        }
        static int Cat(int v) { v = Math.Abs(v); int n = 0; while (v > 0) { n++; v >>= 1; } return n; }
        void Amp(int v, int cat) { if (cat > 0) Bits(v < 0 ? v + (1 << cat) - 1 : v, cat); }

        var dcPred = new int[3];
        var tmp = new long[8, 8]; var q = new int[64];
        for (int by = 0; by < (side + 7) / 8; by++)
            for (int bx = 0; bx < (side + 7) / 8; bx++)
                for (int c = 0; c < 3; c++)
                {
                    var blk = new long[8, 8];
                    for (int y = 0; y < 8; y++)
                        for (int x = 0; x < 8; x++)
                            blk[y, x] = planes[c][Math.Min(by * 8 + y, side - 1) * side + Math.Min(bx * 8 + x, side - 1)] - 128;
                    for (int u = 0; u < 8; u++)
                        for (int x = 0; x < 8; x++) { long t = 0; for (int k = 0; k < 8; k++) t += cm[u, k] * blk[k, x]; tmp[u, x] = t; }
                    for (int u = 0; u < 8; u++)
                        for (int v = 0; v < 8; v++)
                        {
                            long t = 0; for (int k = 0; k < 8; k++) t += tmp[u, k] * cm[v, k];
                            long f = (t + (1L << 23)) >> 24;
                            q[u * 8 + v] = (int)((f >= 0 ? f + Q / 2 : f - Q / 2) / Q);
                        }
                    int diff = q[0] - dcPred[c]; dcPred[c] = q[0];
                    int dcCat = Cat(diff); Bits(dcCat, 4); Amp(diff, dcCat);
                    int run = 0;
                    for (int k = 1; k < 64; k++)
                    {
                        int v = q[zz[k]];
                        if (v == 0) { run++; continue; }
                        for (; run > 15; run -= 16) Bits(acCode[0xF0], 8);
                        int ac = Cat(v); Bits(acCode[run << 4 | ac], 8); Amp(v, ac); run = 0;
                    }
                    if (run > 0) Bits(acCode[0x00], 8);
                }
        if (nbits > 0) Bits(0xFF, 8 - nbits);
        W(0xFF, 0xD9);
        return o.ToArray();
    }

    /// <summary>A real baseline JPEG carrying an EXIF block (camera make/model and capture time).</summary>
    public static byte[] JpegWithExif(int side, string make, string model, string taken, int seed = 9)
    {
        using var img = NoiseImage(side, side, seed);
        var exif = new SixLabors.ImageSharp.Metadata.Profiles.Exif.ExifProfile();
        exif.SetValue(SixLabors.ImageSharp.Metadata.Profiles.Exif.ExifTag.Make, make);
        exif.SetValue(SixLabors.ImageSharp.Metadata.Profiles.Exif.ExifTag.Model, model);
        exif.SetValue(SixLabors.ImageSharp.Metadata.Profiles.Exif.ExifTag.DateTimeOriginal, taken);
        img.Metadata.ExifProfile = exif;
        var ms = new MemoryStream();
        img.SaveAsJpeg(ms, new JpegEncoder { Quality = 90 });
        return ms.ToArray();
    }

    /// <summary>The same JPEG with its SOF0 marker rewritten to SOF2 — a progressive-coded file to be dropped.</summary>
    public static byte[] ProgressiveJpeg(int side = 48)
    {
        var b = Jpeg(side);
        for (int i = 2; i < b.Length - 1; i++)
            if (b[i] == 0xFF && b[i + 1] == 0xC0) { b[i + 1] = 0xC2; return b; }
        throw new InvalidOperationException("no SOF0");
    }

    /// <summary>A real PNG of random pixels, single IDAT at these sizes.</summary>
    public static byte[] Png(int side = 48, bool alpha = false, int seed = 1)
    {
        using var img = NoiseImage(side, side, seed);
        var ms = new MemoryStream();
        img.SaveAsPng(ms, new PngEncoder { ColorType = alpha ? PngColorType.RgbWithAlpha : PngColorType.Rgb, InterlaceMethod = PngInterlaceMode.None });
        return ms.ToArray();
    }

    /// <summary>A noise PNG of any width × height (alpha is real random alpha).</summary>
    public static byte[] PngRect(int w, int h, bool alpha, int seed = 1)
    {
        using var img = NoiseImage(w, h, seed);
        var ms = new MemoryStream();
        img.SaveAsPng(ms, new PngEncoder { ColorType = alpha ? PngColorType.RgbWithAlpha : PngColorType.Rgb, InterlaceMethod = PngInterlaceMode.None });
        return ms.ToArray();
    }

    /// <summary>A JPEG of one solid background colour with a centred block standing in for a letter/logo.</summary>
    public static byte[] TileJpeg(int side, Rgba32 bg, Rgba32 block)
    {
        using var img = new Image<Rgba32>(side, side, bg);
        for (int y = side * 3 / 10; y < side * 7 / 10; y++)
            for (int x = side * 4 / 10; x < side * 6 / 10; x++) img[x, y] = block;
        var ms = new MemoryStream();
        img.SaveAsJpeg(ms, new JpegEncoder { Quality = 90 });
        return ms.ToArray();
    }

    public static byte[] Gif(int side = 16, int seed = 1)
    {
        using var img = NoiseImage(side, side, seed);
        var ms = new MemoryStream();
        img.SaveAsGif(ms);
        return ms.ToArray();
    }

    public static byte[] Bmp(int side = 16, int seed = 1)
    {
        using var img = NoiseImage(side, side, seed);
        var ms = new MemoryStream();
        img.SaveAsBmp(ms);
        return ms.ToArray();
    }

    /// <summary>A PNG whose chunk CRCs are all correct but whose IDAT is not valid deflate.</summary>
    public static byte[] PngWithBadDeflate(int w = 8, int h = 8, int idatBytes = 100)
    {
        var idat = new byte[idatBytes];
        new Random(7).NextBytes(idat);
        return HandPng(w, h, idat);
    }

    /// <summary>A PNG that declares <paramref name="w"/> × <paramref name="h"/> with a tiny valid-CRC IDAT.</summary>
    public static byte[] HandPng(int w, int h, byte[] idat)
    {
        var ms = new MemoryStream();
        ms.Write(new byte[] { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A });
        var ihdr = new byte[13];
        BinaryPrimitives.WriteUInt32BigEndian(ihdr, (uint)w);
        BinaryPrimitives.WriteUInt32BigEndian(ihdr.AsSpan(4), (uint)h);
        ihdr[8] = 8; ihdr[9] = 2;
        Chunk(ms, "IHDR"u8, ihdr);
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

    /// <summary>A ZIP built by ZipArchive; <paramref name="stored"/> uses NoCompression (method 0).</summary>
    public static byte[] Zip(IEnumerable<(string Name, byte[] Data)> entries, bool stored = false)
    {
        var ms = new MemoryStream();
        using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
            foreach (var (name, data) in entries)
            {
                var e = zip.CreateEntry(name, stored ? CompressionLevel.NoCompression : CompressionLevel.Optimal);
                using var st = e.Open();
                st.Write(data);
            }
        return ms.ToArray();
    }

    public static byte[] Docx()
    {
        var text = System.Text.Encoding.UTF8.GetBytes("<w:document>" + string.Concat(Enumerable.Repeat("hello world ", 40)) + "</w:document>");
        return Zip(new[] { ("[Content_Types].xml", System.Text.Encoding.UTF8.GetBytes("<Types/>")), ("word/document.xml", text) });
    }

    /// <summary>A gzip member with a hand-built header carrying FNAME and MTIME.</summary>
    public static byte[] Gzip(byte[] payload, string? fname = null, uint mtime = 0)
    {
        var ms = new MemoryStream();
        ms.Write(new byte[] { 0x1F, 0x8B, 8, (byte)(fname is null ? 0 : 8) });
        Span<byte> t = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(t, mtime); ms.Write(t);
        ms.WriteByte(0); ms.WriteByte(3);
        if (fname is not null) { ms.Write(System.Text.Encoding.Latin1.GetBytes(fname)); ms.WriteByte(0); }
        using (var d = new DeflateStream(ms, CompressionLevel.Optimal, leaveOpen: true)) d.Write(payload);
        BinaryPrimitives.WriteUInt32LittleEndian(t, FormatStructure.Crc32(payload)); ms.Write(t);
        BinaryPrimitives.WriteUInt32LittleEndian(t, (uint)payload.Length); ms.Write(t);
        return ms.ToArray();
    }

    /// <summary>A real SQLite database (about 40 pages) built by Microsoft.Data.Sqlite.</summary>
    public static byte[] Sqlite()
    {
        var path = Path.Combine(Path.GetTempPath(), "fs-carve-" + Guid.NewGuid().ToString("N") + ".db");
        try
        {
            using (var c = new SqliteConnection($"Data Source={path};Pooling=False"))
            {
                c.Open();
                using var cmd = c.CreateCommand();
                cmd.CommandText = "CREATE TABLE t(id INTEGER PRIMARY KEY, v BLOB)";
                cmd.ExecuteNonQuery();
                var rng = new Random(3);
                for (int i = 0; i < 40; i++)
                {
                    var blob = new byte[3000]; rng.NextBytes(blob);
                    cmd.CommandText = "INSERT INTO t(v) VALUES($v)";
                    cmd.Parameters.Clear();
                    cmd.Parameters.AddWithValue("$v", blob);
                    cmd.ExecuteNonQuery();
                }
            }
            return File.ReadAllBytes(path);
        }
        finally { try { File.Delete(path); } catch (IOException) { } }
    }

    /// <summary>A PDF with a correct xref/startxref; <paramref name="eol"/> follows the final %%EOF.</summary>
    public static byte[] Pdf(string eol = "\n", bool incremental = false)
    {
        var sb = new System.Text.StringBuilder("%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n");
        int x1 = sb.Length;
        sb.Append($"xref\n0 2\n0000000000 65535 f \n0000000009 00000 n \ntrailer\n<< /Size 2 /Root 1 0 R >>\nstartxref\n{x1}\n%%EOF");
        if (incremental)
        {
            sb.Append('\n').Append("2 0 obj\n<< /Type /Page >>\nendobj\n");
            int x2 = sb.Length;
            sb.Append($"xref\n2 1\n0000000100 00000 n \ntrailer\n<< /Size 3 /Root 1 0 R /Prev {x1} >>\nstartxref\n{x2}\n%%EOF");
        }
        sb.Append(eol);
        return System.Text.Encoding.ASCII.GetBytes(sb.ToString());
    }

    /// <summary>A 7z with a correct signature-header CRC and NextHeaderCRC over a 16-byte next header.</summary>
    public static byte[] SevenZip()
    {
        var next = new byte[16];
        for (int i = 0; i < next.Length; i++) next[i] = (byte)(i * 13 + 5);
        next[0] = 0x01;   // a real next header starts with id 0x01 (Header) or 0x17 (EncodedHeader)
        var h = new byte[32];
        new byte[] { 0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C, 0, 4 }.CopyTo(h, 0);
        BinaryPrimitives.WriteUInt64LittleEndian(h.AsSpan(12), 0);
        BinaryPrimitives.WriteUInt64LittleEndian(h.AsSpan(20), (ulong)next.Length);
        BinaryPrimitives.WriteUInt32LittleEndian(h.AsSpan(28), FormatStructure.Crc32(next));
        BinaryPrimitives.WriteUInt32LittleEndian(h.AsSpan(8), FormatStructure.Crc32(h.AsSpan(12, 20)));
        return Concat(h, next);
    }

    /// <summary>A PCM WAV: <paramref name="dataBytes"/> of 8 kHz 16-bit mono samples.</summary>
    public static byte[] Wav(int dataBytes = 16000)
    {
        var b = new byte[44 + dataBytes];
        "RIFF"u8.CopyTo(b); BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(4), (uint)(36 + dataBytes));
        "WAVEfmt "u8.CopyTo(b.AsSpan(8));
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(16), 16);
        BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(20), 1);
        BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(22), 1);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(24), 8000);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(28), 16000);
        BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(32), 2);
        BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(34), 16);
        "data"u8.CopyTo(b.AsSpan(36)); BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(40), (uint)dataBytes);
        for (int i = 0; i < dataBytes; i++) b[44 + i] = (byte)(i * 7 + 1);
        return b;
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

    /// <summary>A surface of <paramref name="clusters"/> clusters where each (cluster, body) pair starts exactly on its cluster.</summary>
    public static byte[] AlignedSurface(int clusterBytes, int clusters, params (int Cluster, byte[] Body)[] items)
    {
        var s = Noise(clusterBytes * clusters);
        foreach (var (c, body) in items) body.CopyTo(s, c * clusterBytes);
        return s;
    }

    /// <summary>Noise long enough to pad <paramref name="len"/> bytes up to the next multiple of <paramref name="cluster"/>.</summary>
    public static byte[] PadTo(int len, int cluster) => Noise((cluster - len % cluster) % cluster);
}
