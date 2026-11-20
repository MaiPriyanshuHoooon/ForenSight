using System.Buffers.Binary;
using System.IO.Compression;

namespace ForenSight.Modules.Common;

// Image validators (chunk 1 of docs/PLAN-CARVING-PRECISION.md §4.1). Each accepts only on a full parse.
internal static partial class FormatStructure
{
    // ---- JPEG: baseline / extended-sequential Huffman only ------------------------------------------

    private sealed class HuffTable
    {
        public readonly int[] MaxCode = new int[18];
        public readonly int[] ValPtr = new int[17];
        public readonly int[] MinCode = new int[17];
        public byte[] Vals = Array.Empty<byte>();
    }

    private sealed class JpegComp { public int Id, H, V, Tq; public bool Scanned; }

    /// <summary>Bit-by-bit entropy reader: loads one byte at a time so a restart boundary is exact.</summary>
    private sealed class BitSrc
    {
        private readonly Win _w;
        private int _cur, _left;
        public int Marker = -1;
        public BitSrc(Win w) { _w = w; }

        public int Bit()
        {
            if (_left == 0)
            {
                if (Marker >= 0) return -1;
                int b = _w.Next();
                if (b < 0) return -1;
                if (b == 0xFF)
                {
                    int n = _w.Next();
                    while (n == 0xFF) n = _w.Next();
                    if (n < 0) return -1;
                    if (n != 0) { Marker = n; return -1; }
                }
                _cur = b; _left = 8;
            }
            _left--;
            return (_cur >> _left) & 1;
        }

        public int Bits(int n)
        {
            int v = 0;
            for (int i = 0; i < n; i++) { int b = Bit(); if (b < 0) return -1; v = (v << 1) | b; }
            return v;
        }

        public void Align() => _left = 0;

        /// <summary>True when every unread bit of the current byte is 1 (the standard scan padding).</summary>
        public bool PaddingIsOnes() => (_cur & ((1 << _left) - 1)) == (1 << _left) - 1;

        /// <summary>After Align: consume the marker that must follow (already seen, or read now).</summary>
        public int TakeMarker()
        {
            if (Marker >= 0) { int m = Marker; Marker = -1; return m; }
            int b = _w.Next();
            if (b != 0xFF) return -1;
            int n = _w.Next();
            while (n == 0xFF) n = _w.Next();
            return n;
        }

        /// <summary>End of scan: libjpeg-style, skips up to 64 KiB of stray pad bytes before the next real marker.</summary>
        public int TakeMarkerAfterScan()
        {
            if (Marker >= 0) { int m = Marker; Marker = -1; return m; }
            for (int skipped = 0; skipped <= 64 << 10; skipped++)
            {
                int b = _w.Next();
                if (b < 0) return -1;
                if (b != 0xFF) continue;
                int n = _w.Next();
                while (n == 0xFF) n = _w.Next();
                if (n < 0) return -1;
                if (n != 0 && n is < 0xD0 or > 0xD7) return n;
            }
            return -1;
        }
    }

    /// <summary>Symbol, -1 when the data ran out, -2 when no code matches.</summary>
    private static int HuffDecode(BitSrc br, HuffTable t)
    {
        int code = 0;
        for (int l = 1; l <= 16; l++)
        {
            int b = br.Bit();
            if (b < 0) return -1;
            code = (code << 1) | b;
            if (t.MaxCode[l] >= 0 && code <= t.MaxCode[l])
            {
                int idx = t.ValPtr[l] + code - t.MinCode[l];
                return idx >= 0 && idx < t.Vals.Length ? t.Vals[idx] : -2;
            }
        }
        return -2;
    }

    public static Verdict Jpeg(Stream s, long offset, long maxBytes)
    {
        var w = new Win(s, offset, maxBytes);
        if (w.Next() != 0xFF || w.Next() != 0xD8) return Verdict.Invalid("not a JPEG SOI");

        var dc = new HuffTable?[4];
        var ac = new HuffTable?[4];
        bool sawDqt = false, sawScan = false, anySeg = false;
        var qt = new bool[4];
        JpegComp[]? comps = null;
        int width = 0, height = 0, hmax = 1, vmax = 1, restart = 0;
        int marker = NextMarker(w);

        while (true)
        {
            if (marker < 0) return Verdict.Truncated(w.Pos, "ran off the end mid-marker");
            if (marker == 0xD9)
            {
                if (!anySeg) return Verdict.Invalid("SOI followed directly by EOI, no image");  // 4-byte FF D8 FF D9 stub
                if (comps is null || !sawScan) return Verdict.Corrupt("EOI before any scan");
                if (comps.Any(c => !c.Scanned)) return Verdict.Corrupt("a frame component was never scanned");
                return Verdict.Ok(w.Pos, "decoded every Huffman symbol to EOI", width, height, false, $"{width} × {height}");
            }
            if (marker is 0xD8 or 0x01 or 0x00 or (>= 0xD0 and <= 0xD7)) return Verdict.Corrupt("marker not valid between segments");

            anySeg = true;
            int len = w.U16BE();
            if (len < 0) return Verdict.Truncated(w.Pos, "segment header cut off");
            if (len < 2) return Verdict.Corrupt("segment length under 2");
            long segEnd = w.Pos + len - 2;
            if (segEnd > maxBytes) return Verdict.Truncated(w.Pos, "segment does not fit");

            switch (marker)
            {
                case 0xC0 or 0xC1:
                {
                    if (comps is not null) return Verdict.Corrupt("second frame header");
                    if (len < 8) return Verdict.Corrupt("short SOF");
                    int prec = w.Next(); height = w.U16BE(); width = w.U16BE(); int nf = w.Next();
                    if (nf < 0) return Verdict.Truncated(w.Pos, "SOF cut off");
                    if (prec != 8) return Verdict.Unsupported("non-8-bit JPEG");
                    if (height == 0) return Verdict.Unsupported("JPEG height 0 (height defined by a DNL segment is not supported)");
                    if (width < 1) return Verdict.Corrupt("JPEG width is zero");
                    if ((long)width * height > MaxPixels) return Verdict.Bomb("JPEG dimensions exceed the pixel cap");
                    if (nf is < 1 or > 4 || len != 8 + 3 * nf) return Verdict.Corrupt("bad component count");
                    comps = new JpegComp[nf];
                    for (int i = 0; i < nf; i++)
                    {
                        int id = w.Next(), hv = w.Next(), tq = w.Next();
                        if (tq < 0) return Verdict.Truncated(w.Pos, "SOF cut off");
                        int h = hv >> 4, v = hv & 15;
                        if (h is < 1 or > 4 || v is < 1 or > 4 || tq > 3) return Verdict.Corrupt("bad sampling factors");
                        comps[i] = new JpegComp { Id = id, H = h, V = v, Tq = tq };
                        hmax = Math.Max(hmax, h); vmax = Math.Max(vmax, v);
                    }
                    break;
                }
                case 0xC2 or 0xC3 or (>= 0xC5 and <= 0xCF):
                    return Verdict.Unsupported("progressive, lossless or arithmetic JPEG is not validated");
                case 0xC4:
                {
                    while (w.Pos < segEnd)
                    {
                        int tcth = w.Next();
                        if (tcth < 0) return Verdict.Truncated(w.Pos, "DHT cut off");
                        int tc = tcth >> 4, th = tcth & 15;
                        if (tc > 1 || th > 3) return Verdict.Corrupt("bad Huffman table id");
                        var counts = new int[17];
                        int total = 0;
                        for (int i = 1; i <= 16; i++) { int c = w.Next(); if (c < 0) return Verdict.Truncated(w.Pos, "DHT cut off"); counts[i] = c; total += c; }
                        if (total is < 1 or > 256 || w.Pos + total > segEnd) return Verdict.Corrupt("bad Huffman symbol count");
                        var t = new HuffTable { Vals = new byte[total] };
                        if (!w.Fill(t.Vals)) return Verdict.Truncated(w.Pos, "DHT cut off");
                        int code = 0, k = 0;
                        for (int l = 1; l <= 16; l++)
                        {
                            t.ValPtr[l] = k; t.MinCode[l] = code;
                            code += counts[l]; k += counts[l];
                            t.MaxCode[l] = counts[l] > 0 ? code - 1 : -1;
                            if (code > (1 << l)) return Verdict.Corrupt("over-subscribed Huffman table");
                            code <<= 1;
                        }
                        (tc == 0 ? dc : ac)[th] = t;
                    }
                    if (w.Pos != segEnd) return Verdict.Corrupt("DHT length mismatch");
                    break;
                }
                case 0xDB:
                {
                    while (w.Pos < segEnd)
                    {
                        int pqtq = w.Next();
                        if (pqtq < 0) return Verdict.Truncated(w.Pos, "DQT cut off");
                        int pq = pqtq >> 4, tq = pqtq & 15;
                        if (pq > 1 || tq > 3) return Verdict.Corrupt("bad quantisation table id");
                        w.Pos += pq == 0 ? 64 : 128;
                        qt[tq] = true; sawDqt = true;
                    }
                    if (w.Pos != segEnd) return Verdict.Corrupt("DQT length mismatch");
                    break;
                }
                case 0xDD:
                    if (len != 4) return Verdict.Corrupt("bad DRI");
                    restart = w.U16BE();
                    if (restart < 0) return Verdict.Truncated(w.Pos, "DRI cut off");
                    break;
                case 0xDA:
                {
                    if (comps is null || !sawDqt) return Verdict.Corrupt("scan before frame or quantisation tables");
                    int ns = w.Next();
                    if (ns < 1 || ns > comps.Length || len != 6 + 2 * ns) return Verdict.Corrupt("bad scan component count");
                    var sc = new JpegComp[ns]; var sdc = new HuffTable[ns]; var sac = new HuffTable[ns];
                    for (int i = 0; i < ns; i++)
                    {
                        int cs = w.Next(), tdta = w.Next();
                        if (tdta < 0) return Verdict.Truncated(w.Pos, "SOS cut off");
                        if ((tdta >> 4) > 3 || (tdta & 15) > 3) return Verdict.Corrupt("bad Huffman table selector");
                        var comp = comps.FirstOrDefault(c => c.Id == cs);
                        if (comp is null || comp.Scanned || sc.Contains(comp)) return Verdict.Corrupt("scan names an unknown or repeated component");
                        if (!qt[comp.Tq]) return Verdict.Corrupt("component uses a missing quantisation table");
                        sc[i] = comp;
                        var td = dc[tdta >> 4]; var ta = ac[tdta & 15];
                        if (td is null || ta is null) return Verdict.Corrupt("scan uses a missing Huffman table");
                        sdc[i] = td; sac[i] = ta;
                    }
                    int ss = w.Next(), se = w.Next(), ahal = w.Next();
                    if (ahal < 0) return Verdict.Truncated(w.Pos, "SOS cut off");
                    if (ss != 0 || se != 63 || ahal != 0) return Verdict.Unsupported("spectral-selection scan");

                    long mcus; int[] blocksPerMcu;
                    if (ns == 1)
                    {
                        var c = sc[0];
                        long bx = (((long)width * c.H + hmax - 1) / hmax + 7) / 8, by = (((long)height * c.V + vmax - 1) / vmax + 7) / 8;
                        mcus = bx * by; blocksPerMcu = new[] { 1 };
                    }
                    else
                    {
                        mcus = ((width + 8L * hmax - 1) / (8L * hmax)) * ((height + 8L * vmax - 1) / (8L * vmax));
                        blocksPerMcu = sc.Select(c => c.H * c.V).ToArray();
                        if (blocksPerMcu.Sum() > 10) return Verdict.Corrupt("too many blocks per MCU");
                    }

                    var br = new BitSrc(w);
                    long done = 0; int rstIdx = 0; bool overshot = false;
                    while (done < mcus)
                    {
                        if (restart > 0 && done > 0 && done % restart == 0)
                        {
                            br.Align();
                            int rm = br.TakeMarker();
                            if (rm < 0) return Verdict.Truncated(w.Pos, "ran off the end at a restart");
                            if (rm != 0xD0 + rstIdx) return Verdict.Corrupt("restart markers out of order");
                            rstIdx = (rstIdx + 1) & 7;
                        }
                        for (int ci = 0; ci < ns; ci++)
                            for (int b = 0; b < blocksPerMcu[ci]; b++)
                            {
                                int r = DecodeBlock(br, sdc[ci], sac[ci]);
                                if (r == 0) continue;
                                if (r == 1) { overshot = true; continue; }
                                return r == -1 && br.Marker < 0 ? Verdict.Truncated(w.Pos, "entropy data ended early") : Verdict.Corrupt("invalid or short Huffman coding");
                            }
                        done++;
                    }
                    bool padOk = br.PaddingIsOnes();
                    br.Align();
                    if (overshot)  // a tolerated run overshoot needs a byte-exact ending: ones padding, then FF + a real marker, no pad skipped
                    {
                        marker = br.TakeMarker();
                        if (!padOk || marker is < 0 or 0 or (>= 0xD0 and <= 0xD7)) return Verdict.Corrupt("coefficient run past the block and the scan did not end without error");
                    }
                    else marker = br.TakeMarkerAfterScan();
                    if (marker < 0) return Verdict.Corrupt("scan not followed by a marker");
                    foreach (var c in sc) c.Scanned = true;
                    sawScan = true;
                    continue;
                }
                default:
                    break; // APPn, COM and the rest are skipped by their declared length
            }
            if (w.Pos != segEnd) { if (w.Pos > segEnd) return Verdict.Corrupt("segment overrun"); w.Pos = segEnd; }
            marker = NextMarker(w);
        }
    }

    /// <summary>0 ok, 1 ok but a run overshot the block, -1 ran out of data, -2 invalid code.</summary>
    private static int DecodeBlock(BitSrc br, HuffTable dc, HuffTable ac)
    {
        int cat = HuffDecode(br, dc);
        if (cat < 0) return cat;
        if (cat > 11) return -2;
        if (cat > 0 && br.Bits(cat) < 0) return -1;
        bool over = false;
        for (int k = 1; k < 64;)
        {
            int rs = HuffDecode(br, ac);
            if (rs < 0) return rs;
            int r = rs >> 4, sz = rs & 15;
            if (sz == 0)
            {
                if (r == 15) { k += 16; over |= k > 64; continue; }  // libjpeg: a ZRL past 63 just ends the block
                break;
            }
            if (sz > 10) return -2;
            k += r; over |= k > 63;  // libjpeg pads its natural-order table for a run past 63: it reads the bits and ends the block, not an error
            if (br.Bits(sz) < 0) return -1;
            k++;
        }
        return over ? 1 : 0;
    }

    /// <summary>Reads FF xx skipping fill bytes; -1 when the data ends or the next byte is not FF.</summary>
    private static int NextMarker(Win w)
    {
        if (w.Next() != 0xFF) return -1;
        int n = w.Next();
        while (n == 0xFF) n = w.Next();
        return n;
    }

    // ---- PNG: skeleton + every chunk CRC + IHDR sanity + inflate check -------------------------------

    /// <summary>Full PNG acceptance. A walk that does not reach IEND is returned unchanged so the engine
    /// can still attempt a CRC-confirmed bifragment reassembly from its declared total.</summary>
    public static Verdict PngFull(Stream s, long offset, long maxBytes)
    {
        var v = PngSkeleton(s, offset, maxBytes);
        if (!v.Complete) return v;
        long end = v.TotalBytes;

        long pos = 8;
        int w = 0, h = 0, depth = 0, ctype = 0, interlace = 0;
        bool sawPlte = false, sawTrns = false, inIdat = false, idatDone = false;
        var idats = new List<(long Offset, long Length)>();
        long idatBytes = 0;
        var buf = new byte[64 << 10];
        while (pos < end)
        {
            var head = Read(s, offset + pos, 8);
            if (head is null) return Verdict.Truncated(pos, "chunk header unreadable");
            long len = BinaryPrimitives.ReadUInt32BigEndian(head);
            var type = head.AsSpan(4, 4).ToArray();
            uint crc = Crc32(0, type);
            long done = 0;
            while (done < len)
            {
                int n = ReadInto(s, offset + pos + 8 + done, buf, (int)Math.Min(buf.Length, len - done));
                if (n <= 0) return Verdict.Truncated(pos, "chunk data unreadable");
                crc = Crc32(crc, buf.AsSpan(0, n));
                done += n;
            }
            var stored = Read(s, offset + pos + 8 + len, 4);
            if (stored is null) return Verdict.Truncated(pos, "chunk CRC unreadable");
            if (crc != BinaryPrimitives.ReadUInt32BigEndian(stored)) return Verdict.Corrupt("chunk CRC-32 mismatch");

            bool isIdat = type.AsSpan().SequenceEqual("IDAT"u8);
            if (inIdat && !isIdat) { inIdat = false; idatDone = true; }
            if (isIdat)
            {
                if (idatDone) return Verdict.Corrupt("IDAT chunks are not consecutive");
                inIdat = true; idats.Add((offset + pos + 8, len)); idatBytes += len;
            }
            else if (type.AsSpan().SequenceEqual("IHDR"u8))
            {
                if (len != 13) return Verdict.Corrupt("bad IHDR length");
                var ih = Read(s, offset + pos + 8, 13)!;
                long uw = BinaryPrimitives.ReadUInt32BigEndian(ih), uh = BinaryPrimitives.ReadUInt32BigEndian(ih.AsSpan(4));
                depth = ih[8]; ctype = ih[9]; interlace = ih[12];
                if (uw < 1 || uh < 1 || uw > int.MaxValue || uh > int.MaxValue) return Verdict.Corrupt("bad PNG dimensions");
                if (uw * uh > MaxPixels) return Verdict.Bomb("PNG dimensions exceed the pixel cap");
                w = (int)uw; h = (int)uh;
                if (!ValidPngDepth(ctype, depth) || ih[10] != 0 || ih[11] != 0 || interlace > 1) return Verdict.Corrupt("bad IHDR fields");
            }
            else if (type.AsSpan().SequenceEqual("PLTE"u8)) sawPlte = true;
            else if (type.AsSpan().SequenceEqual("tRNS"u8)) sawTrns = true;
            pos += 12 + len;
        }
        if (idats.Count == 0) return Verdict.Corrupt("no IDAT chunk");
        if (ctype == 3 && !sawPlte) return Verdict.Corrupt("palette image without PLTE");

        int channels = ctype switch { 0 => 1, 2 => 3, 3 => 1, 4 => 2, _ => 4 };
        long bpp = (long)depth * channels;
        long expected = interlace == 0 ? PngPassBytes(w, h, bpp, out _) : Adam7Bytes(w, h, bpp);
        // deflate cannot exceed ~1032:1, so a declared size far beyond the compressed bytes is a lie or a bomb
        if (expected > (idatBytes + 1) * 1100) return Verdict.Corrupt("declared size impossible for the compressed length");
        if (expected > (1L << 30)) return Verdict.Bomb("PNG inflated size exceeds the cap");

        try
        {
            using var spliced = new SplicedStream(s, idats.ToArray());
            using var z = new ZLibStream(spliced, CompressionMode.Decompress);
            long total = 0;
            if (interlace == 0)
            {
                PngPassBytes(w, h, bpp, out long rowLen);
                if (!InflateRows(z, h, rowLen, ref total)) return Verdict.Corrupt("PNG pixel data does not inflate without error");
            }
            else
            {
                foreach (var (pw, ph) in Adam7Passes(w, h))
                {
                    if (pw == 0 || ph == 0) continue;
                    long rowLen = 1 + (pw * bpp + 7) / 8;
                    if (!InflateRows(z, ph, rowLen, ref total)) return Verdict.Corrupt("PNG pixel data does not inflate without error");
                }
            }
            if (z.Read(new byte[1], 0, 1) != 0 || total != expected) return Verdict.Corrupt("PNG inflated size differs from IHDR");
        }
        catch (InvalidDataException) { return Verdict.Corrupt("PNG deflate stream is invalid"); }

        return Verdict.Ok(end, "every chunk CRC and the pixel data verified", w, h, ctype is 4 or 6 || sawTrns, $"{w} × {h}");
    }

    /// <summary>Plan reassembly check: the stitched body must pass the full PNG validator.</summary>
    public static Verdict ConfirmPngVerdict(ReadOnlyMemory<byte> body)
    {
        if (!System.Runtime.InteropServices.MemoryMarshal.TryGetArray(body, out var seg)) return Verdict.Invalid("body is not array-backed");
        using var ms = new MemoryStream(seg.Array!, seg.Offset, seg.Count, writable: false);
        return PngFull(ms, 0, seg.Count);
    }

    public static bool ConfirmPng(ReadOnlyMemory<byte> body) => ConfirmPngVerdict(body).Complete;

    private static bool ValidPngDepth(int ctype, int depth) => ctype switch
    {
        0 => depth is 1 or 2 or 4 or 8 or 16,
        3 => depth is 1 or 2 or 4 or 8,
        2 or 4 or 6 => depth is 8 or 16,
        _ => false,
    };

    private static long PngPassBytes(long w, long h, long bpp, out long rowLen)
    {
        rowLen = 1 + (w * bpp + 7) / 8;
        return h * rowLen;
    }

    private static readonly (int X0, int Y0, int Dx, int Dy)[] Adam7 =
        { (0, 0, 8, 8), (4, 0, 8, 8), (0, 4, 4, 8), (2, 0, 4, 4), (0, 2, 2, 4), (1, 0, 2, 2), (0, 1, 1, 2) };

    private static IEnumerable<(long W, long H)> Adam7Passes(int w, int h)
    {
        foreach (var (x0, y0, dx, dy) in Adam7)
            yield return (Math.Max(0, (w - x0 + dx - 1) / dx), Math.Max(0, (h - y0 + dy - 1) / dy));
    }

    private static long Adam7Bytes(int w, int h, long bpp)
    {
        long sum = 0;
        foreach (var (pw, ph) in Adam7Passes(w, h))
            if (pw > 0 && ph > 0) sum += ph * (1 + (pw * bpp + 7) / 8);
        return sum;
    }

    private static bool InflateRows(Stream z, long rows, long rowLen, ref long total)
    {
        var scratch = new byte[64 << 10];   // a row can be 1.6 GB wide, so rows are streamed through a fixed buffer, never allocated whole
        for (long r = 0; r < rows; r++)
        {
            if (z.Read(scratch, 0, 1) != 1) return false;
            if (scratch[0] > 4) return false;
            for (long remain = rowLen - 1; remain > 0;)
            {
                int n = z.Read(scratch, 0, (int)Math.Min(scratch.Length, remain));
                if (n == 0) return false;
                remain -= n;
            }
            total += rowLen;
        }
        return true;
    }

    // ---- GIF ---------------------------------------------------------------------------------------

    public static Verdict Gif(Stream s, long offset, long maxBytes)
    {
        var w = new Win(s, offset, maxBytes);
        var hd = new byte[13];
        if (!w.Fill(hd)) return Verdict.Truncated(0, "header cut off");
        if (!(hd.AsSpan(0, 6).SequenceEqual("GIF89a"u8) || hd.AsSpan(0, 6).SequenceEqual("GIF87a"u8))) return Verdict.Invalid("not a GIF");
        int sw = BinaryPrimitives.ReadUInt16LittleEndian(hd.AsSpan(6)), sh = BinaryPrimitives.ReadUInt16LittleEndian(hd.AsSpan(8));
        if (sw < 1 || sh < 1) return Verdict.Corrupt("zero-sized logical screen");
        if ((hd[10] & 0x80) != 0) w.Pos += 3L << ((hd[10] & 7) + 1);

        int images = 0, blocks = 0; bool alpha = false;
        while (++blocks <= 100_000)
        {
            int b = w.Next();
            if (b < 0) return Verdict.Truncated(w.Pos, "no trailer before the end of the data");
            if (b == 0x3B)
                return images > 0 ? Verdict.Ok(w.Pos, "block walk reached the trailer", sw, sh, alpha, $"{sw} × {sh}")
                                  : Verdict.Corrupt("trailer with no image");
            if (b == 0x21)
            {
                int label = w.Next(); if (label < 0) return Verdict.Truncated(w.Pos, "extension cut off");
                bool first = true;
                while (true)
                {
                    int n = w.Next();
                    if (n < 0) return Verdict.Truncated(w.Pos, "sub-blocks cut off");
                    if (n == 0) break;
                    if (label == 0xF9 && first && n == 4) { int f = w.Next(); if (f < 0) return Verdict.Truncated(w.Pos, "GCE cut off"); alpha |= (f & 1) != 0; w.Pos += n - 1; }
                    else w.Pos += n;
                    first = false;
                    if (w.Pos > maxBytes) return Verdict.Truncated(w.Pos, "sub-block runs past the range");
                }
            }
            else if (b == 0x2C)
            {
                var d = new byte[9];
                if (!w.Fill(d)) return Verdict.Truncated(w.Pos, "image descriptor cut off");
                int l = BinaryPrimitives.ReadUInt16LittleEndian(d), t = BinaryPrimitives.ReadUInt16LittleEndian(d.AsSpan(2));
                int iw = BinaryPrimitives.ReadUInt16LittleEndian(d.AsSpan(4)), ih = BinaryPrimitives.ReadUInt16LittleEndian(d.AsSpan(6));
                if (iw < 1 || ih < 1 || l + iw > sw || t + ih > sh) return Verdict.Corrupt("frame lies outside the logical screen");
                if ((d[8] & 0x80) != 0) w.Pos += 3L << ((d[8] & 7) + 1);
                int lzw = w.Next();
                if (lzw < 0) return Verdict.Truncated(w.Pos, "LZW code size cut off");
                if (lzw is < 2 or > 8) return Verdict.Corrupt("bad LZW minimum code size");
                while (true)
                {
                    int n = w.Next();
                    if (n < 0) return Verdict.Truncated(w.Pos, "image data cut off");
                    if (n == 0) break;
                    w.Pos += n;
                    if (w.Pos > maxBytes) return Verdict.Truncated(w.Pos, "image data runs past the range");
                }
                images++;
            }
            else return Verdict.Corrupt("unknown GIF block");
        }
        return Verdict.Bomb("GIF block count cap");
    }

    // ---- BMP ---------------------------------------------------------------------------------------

    public static Verdict Bmp(Stream s, long offset, long maxBytes)
    {
        var hd = new byte[14 + 124];
        int got = ReadInto(s, offset, hd, (int)Math.Min(hd.Length, maxBytes));
        if (got < 26 || hd[0] != (byte)'B' || hd[1] != (byte)'M') return Verdict.Invalid("not a BMP");
        long size = BinaryPrimitives.ReadUInt32LittleEndian(hd.AsSpan(2));
        long dataOff = BinaryPrimitives.ReadUInt32LittleEndian(hd.AsSpan(10));
        uint hdr = BinaryPrimitives.ReadUInt32LittleEndian(hd.AsSpan(14));
        if (BinaryPrimitives.ReadUInt32LittleEndian(hd.AsSpan(6)) != 0) return Verdict.Invalid("reserved field is not zero");
        if (hdr is not (12 or 40 or 52 or 56 or 64 or 108 or 124)) return Verdict.Invalid("unknown DIB header size");
        if (got < 14 + hdr) return Verdict.Truncated(got, "DIB header cut off");
        long wd, ht; int planes, bpp; uint comp = 0, sizeImage = 0;
        if (hdr == 12)
        {
            wd = BinaryPrimitives.ReadUInt16LittleEndian(hd.AsSpan(18)); ht = BinaryPrimitives.ReadUInt16LittleEndian(hd.AsSpan(20));
            planes = BinaryPrimitives.ReadUInt16LittleEndian(hd.AsSpan(22)); bpp = BinaryPrimitives.ReadUInt16LittleEndian(hd.AsSpan(24));
        }
        else
        {
            wd = BinaryPrimitives.ReadInt32LittleEndian(hd.AsSpan(18)); ht = BinaryPrimitives.ReadInt32LittleEndian(hd.AsSpan(22));
            planes = BinaryPrimitives.ReadUInt16LittleEndian(hd.AsSpan(26)); bpp = BinaryPrimitives.ReadUInt16LittleEndian(hd.AsSpan(28));
            comp = BinaryPrimitives.ReadUInt32LittleEndian(hd.AsSpan(30)); sizeImage = BinaryPrimitives.ReadUInt32LittleEndian(hd.AsSpan(34));
        }
        if (wd <= 0 || ht == 0 || planes != 1 || bpp is not (1 or 4 or 8 or 16 or 24 or 32) || comp > 6) return Verdict.Invalid("implausible BMP header");
        long aht = Math.Abs(ht);
        if (wd * aht > MaxPixels) return Verdict.Bomb("BMP dimensions exceed the pixel cap");
        if (size > maxBytes) return Verdict.Truncated(got, "declared size exceeds the searchable range");
        if (dataOff >= size || dataOff < 14 + hdr) return Verdict.Invalid("pixel data offset outside the file");
        if (comp is 0 or 3 or 6)
        {
            long stride = ((wd * bpp + 31) / 32) * 4;
            if (size < dataOff + stride * aht || size > dataOff + stride * aht + stride) return Verdict.Corrupt("file size disagrees with the pixel data size");
        }
        else if (sizeImage != 0 && dataOff + sizeImage > size) return Verdict.Corrupt("pixel data overruns the file");
        if (Read(s, offset + size - 1, 1) is null) return Verdict.Truncated(got, "file ends before its declared size");

        bool alpha = false;
        if (bpp == 32)
        {
            if (hdr >= 56) alpha = BinaryPrimitives.ReadUInt32LittleEndian(hd.AsSpan(14 + 52)) != 0;
            else if (hdr == 40 && comp == 6 && got >= 14 + 40 + 16) alpha = BinaryPrimitives.ReadUInt32LittleEndian(hd.AsSpan(14 + 40 + 12)) != 0;
        }
        return Verdict.Ok(size, "DIB header and size are self-consistent", (int)wd, (int)aht, alpha,
            comp is 0 or 3 or 6 ? $"{wd} × {aht}" : $"{wd} × {aht} (compressed BMP type {comp}: header checked, pixel data not decoded)");
    }
}
