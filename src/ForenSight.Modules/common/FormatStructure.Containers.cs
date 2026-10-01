using System.Buffers.Binary;
using System.IO.Compression;
using ICSharpCode.SharpZipLib;
using ICSharpCode.SharpZipLib.Zip.Compression;

namespace ForenSight.Modules.Common;

// Container/document validators (chunk 1 of docs/PLAN-CARVING-PRECISION.md §4.1). Accept only on a full parse.
internal static partial class FormatStructure
{
    private const long MaxExpand = 512L << 20;

    /// <summary>Absolute offsets of every occurrence of <paramref name="needle"/> in [start, limit).</summary>
    internal static IEnumerable<long> FindAll(Stream s, long start, long limit, byte[] needle)
    {
        var buf = new byte[1 << 20];
        long pos = start;
        int carry = 0;
        while (pos < limit)
        {
            int want = (int)Math.Min(buf.Length - carry, limit - pos);
            if (want <= 0) yield break;
            int n = ReadSpan(s, pos, buf.AsSpan(carry, want));
            if (n <= 0) yield break;
            int have = carry + n, from = 0;
            while (true)
            {
                int idx = buf.AsSpan(from, have - from).IndexOf(needle);
                if (idx < 0) break;
                yield return pos - carry + from + idx;
                from += idx + 1;
            }
            pos += n;
            carry = Math.Min(needle.Length - 1, have);
            Array.Copy(buf, have - carry, buf, 0, carry);
        }
    }

    // ---- PDF ---------------------------------------------------------------------------------------

    private static readonly byte[] PdfEof = "%%EOF"u8.ToArray();
    private static readonly byte[] PdfMagic = "%PDF-"u8.ToArray();
    private static readonly byte[] StartXref = "startxref"u8.ToArray();

    /// <summary>Header, then the LAST %%EOF whose startxref resolves to a real xref inside the carve.</summary>
    public static Verdict Pdf(Stream s, long offset, long maxBytes)
    {
        const long window = 100L << 20;
        var hd = Read(s, offset, 8);
        if (hd is null || !hd.AsSpan(0, 5).SequenceEqual(PdfMagic) || hd[5] is not ((byte)'1' or (byte)'2') || hd[6] != (byte)'.' || hd[7] is < (byte)'0' or > (byte)'9')
            return Verdict.Invalid("not a %PDF-1.x / 2.x header");
        long limit = Math.Min(maxBytes, window);
        long best = -1; bool sawEof = false, capHit = false;
        int eofSeen = 0;
        long rel = 1;                       // relative start of buf[0]; byte 0 is our own header
        var buf = new byte[(1 << 20) + 8];
        int carry = 0;
        bool stop = false;
        while (!stop && rel + carry < limit)
        {
            int want = (int)Math.Min((1 << 20), limit - (rel + carry));
            int n = ReadSpan(s, offset + rel + carry, buf.AsSpan(carry, want));
            if (n <= 0) break;
            int have = carry + n, from = 0;
            int nextMagic = buf.AsSpan(0, have).IndexOf(PdfMagic);   // found once per buffer, refreshed only after we pass it
            while (from < have)
            {
                if (nextMagic >= 0 && nextMagic < from)
                {
                    int again = buf.AsSpan(from, have - from).IndexOf(PdfMagic);
                    nextMagic = again < 0 ? -1 : from + again;
                }
                int ie = buf.AsSpan(from, have - from).IndexOf(PdfEof);
                if (ie < 0) { stop = nextMagic >= 0; break; }   // no EOF left here: a header ahead ends the file, else refill
                if (nextMagic >= 0 && nextMagic - from < ie) { stop = true; break; }   // the next file's header: stop here
                long e = rel + from + ie;
                from += ie + 1;
                if (++eofSeen > MaxPdfEofCandidates) { capHit = true; stop = true; break; }
                long peekLen = Math.Min(2, limit - (e + 5));
                var peek = peekLen > 0 ? Read(s, offset + e + 5, (int)peekLen) ?? Array.Empty<byte>() : Array.Empty<byte>();
                long end = e + 5 + (peek.Length >= 2 && peek[0] == '\r' && peek[1] == '\n' ? 2 : peek.Length >= 1 && peek[0] is (byte)'\r' or (byte)'\n' ? 1 : 0);
                if (end > limit) { stop = true; break; }
                sawEof = true;
                if (!StartXrefResolves(s, offset, e)) continue;
                best = end;
                if (!UpdateFollows(s, offset + end, limit - end)) { stop = true; break; }
            }
            rel += have - Math.Min(4, have);
            carry = Math.Min(4, have);
            Array.Copy(buf, have - carry, buf, 0, carry);
        }
        var capNote = capHit ? $" (stopped after {MaxPdfEofCandidates:N0} %%EOF candidates)" : "";
        if (best < 0) return sawEof || capHit ? Verdict.Corrupt("no %%EOF has a startxref that resolves to an xref" + capNote) : Verdict.Truncated(0, "no %%EOF before the end of the range");
        return Verdict.Ok(best, "last %%EOF with a resolving startxref" + capNote, detail: $"PDF {(char)hd[5]}.{(char)hd[7]}" + (capHit ? $", {MaxPdfEofCandidates:N0}-candidate %%EOF cap hit" : ""));
    }

    private const int MaxPdfEofCandidates = 4096;

    private static bool StartXrefResolves(Stream s, long offset, long eof)
    {
        long lo = Math.Max(0, eof - 1024);
        var back = Read(s, offset + lo, (int)(eof - lo));
        if (back is null) return false;
        int at = back.AsSpan().LastIndexOf(StartXref);
        if (at < 0) return false;
        int i = at + StartXref.Length;
        while (i < back.Length && back[i] is (byte)' ' or (byte)'\r' or (byte)'\n') i++;
        long n = 0; int digits = 0;
        while (i < back.Length && back[i] is >= (byte)'0' and <= (byte)'9' && digits < 12) { n = n * 10 + (back[i] - '0'); i++; digits++; }
        if (digits == 0 || n >= eof) return false;
        var t = new byte[64];
        int got = ReadInto(s, offset + n, t, t.Length);
        if (got >= 4 && t.AsSpan(0, 4).SequenceEqual("xref"u8)) return true;
        // "<num> <gen> obj" whose dictionary carries /XRef
        int p = 0, parts = 0;
        while (parts < 2)
        {
            int d0 = p;
            while (p < got && t[p] is >= (byte)'0' and <= (byte)'9') p++;
            if (p == d0 || p >= got || t[p] != (byte)' ') return false;
            p++; parts++;
        }
        if (got - p < 3 || !t.AsSpan(p, 3).SequenceEqual("obj"u8)) return false;
        var dict = Read(s, offset + n + p, (int)Math.Min(1024, eof - n - p));
        return dict is not null && dict.AsSpan().IndexOf("/XRef"u8) >= 0;
    }

    /// <summary>An incremental update starts right after the previous %%EOF with an object or an xref.</summary>
    private static bool UpdateFollows(Stream s, long abs, long room)
    {
        if (room <= 0) return false;
        var t = new byte[48];
        int got = ReadInto(s, abs, t, (int)Math.Min(t.Length, room));
        int p = 0;
        while (p < got && t[p] is (byte)'\r' or (byte)'\n' or (byte)' ') p++;
        if (got - p >= 4 && t.AsSpan(p, 4).SequenceEqual("xref"u8)) return true;
        for (int parts = 0; parts < 2; parts++)
        {
            int d0 = p;
            while (p < got && t[p] is >= (byte)'0' and <= (byte)'9') p++;
            if (p == d0 || p >= got || t[p] != (byte)' ') return false;
            p++;
        }
        return got - p >= 3 && t.AsSpan(p, 3).SequenceEqual("obj"u8);
    }

    // ---- ZIP / OOXML / ODF --------------------------------------------------------------------------

    private static readonly byte[] ZipEocd = { 0x50, 0x4B, 0x05, 0x06 };

    private sealed record ZipEntry(string Name, int Flags, int Method, uint Crc, long CSize, long USize, long LhOff);

    private static readonly HashSet<string> ExecExts = new(StringComparer.Ordinal)
        { ".exe", ".dll", ".sys", ".scr", ".com", ".msi", ".cmd", ".bat", ".ps1", ".psm1", ".vbs", ".vbe", ".wsf", ".hta", ".jar", ".apk", ".sh", ".lnk" };

    public static Verdict Zip(Stream s, long offset, long maxBytes)
    {
        var sig = Read(s, offset, 4);
        if (sig is null || sig[0] != 0x50 || sig[1] != 0x4B || sig[2] != 3 || sig[3] != 4) return Verdict.Invalid("not a ZIP local header");

        // Cheap pre-check (H1): a sized first entry must be followed by another zip record, or this is a magic-only hit and the EOCD search (up to 200 MB) is never started.
        var lh0 = Read(s, offset, 30);
        if (lh0 is null) return Verdict.Truncated(0, "local header cut off");
        if ((BinaryPrimitives.ReadUInt16LittleEndian(lh0.AsSpan(6)) & 8) == 0)
        {
            long next = 30L + BinaryPrimitives.ReadUInt16LittleEndian(lh0.AsSpan(26)) + BinaryPrimitives.ReadUInt16LittleEndian(lh0.AsSpan(28)) + BinaryPrimitives.ReadUInt32LittleEndian(lh0.AsSpan(18));
            var nx = next < maxBytes ? Read(s, offset + next, 4) : null;
            if (nx is null || nx[0] != 0x50 || nx[1] != 0x4B || !(nx[2] == 3 && nx[3] == 4 || nx[2] == 1 && nx[3] == 2 || nx[2] == 5 && nx[3] == 6))
                return Verdict.Invalid("first entry is not followed by a zip record");
        }

        byte[]? eocd = null; long e = -1;
        foreach (var cand in FindAll(s, offset + 30, offset + maxBytes, ZipEocd))
        {
            var eo = Read(s, cand, 22);
            if (eo is null) break;
            if ((long)BinaryPrimitives.ReadUInt32LittleEndian(eo.AsSpan(12)) + BinaryPrimitives.ReadUInt32LittleEndian(eo.AsSpan(16)) == cand - offset)
            { eocd = eo; e = cand; break; }
        }
        if (eocd is null) return Verdict.Truncated(0, "no end-of-central-directory record whose directory points back at the start");

        long cdSize = BinaryPrimitives.ReadUInt32LittleEndian(eocd.AsSpan(12)), cdOff = BinaryPrimitives.ReadUInt32LittleEndian(eocd.AsSpan(16));
        int entriesHere = BinaryPrimitives.ReadUInt16LittleEndian(eocd.AsSpan(8)), entries = BinaryPrimitives.ReadUInt16LittleEndian(eocd.AsSpan(10));
        int comment = BinaryPrimitives.ReadUInt16LittleEndian(eocd.AsSpan(20));
        if (entries == 0xFFFF || cdSize == 0xFFFFFFFF || cdOff == 0xFFFFFFFF) return Verdict.Unsupported("ZIP64 is not validated");
        if (BinaryPrimitives.ReadUInt16LittleEndian(eocd.AsSpan(4)) != 0 || BinaryPrimitives.ReadUInt16LittleEndian(eocd.AsSpan(6)) != 0 || entriesHere != entries)
            return Verdict.Unsupported("multi-disk ZIP");
        long total = e - offset + 22 + comment;
        if (total > maxBytes) return Verdict.Truncated(0, "archive comment runs past the range");
        if (entries == 0 || cdSize > (32L << 20)) return Verdict.Corrupt("implausible central directory");

        var cd = Read(s, offset + cdOff, (int)cdSize);
        if (cd is null) return Verdict.Truncated(0, "central directory unreadable");
        var list = new List<ZipEntry>(entries);
        int p = 0;
        for (int i = 0; i < entries; i++)
        {
            if (p + 46 > cd.Length || BinaryPrimitives.ReadUInt32LittleEndian(cd.AsSpan(p)) != 0x02014B50) return Verdict.Corrupt("central directory entry is malformed");
            int nl = BinaryPrimitives.ReadUInt16LittleEndian(cd.AsSpan(p + 28)), el = BinaryPrimitives.ReadUInt16LittleEndian(cd.AsSpan(p + 30)), cl = BinaryPrimitives.ReadUInt16LittleEndian(cd.AsSpan(p + 32));
            if (p + 46 + nl + el + cl > cd.Length) return Verdict.Corrupt("central directory entry overruns");
            long cs = BinaryPrimitives.ReadUInt32LittleEndian(cd.AsSpan(p + 20)), us = BinaryPrimitives.ReadUInt32LittleEndian(cd.AsSpan(p + 24)), lh = BinaryPrimitives.ReadUInt32LittleEndian(cd.AsSpan(p + 42));
            if (cs == 0xFFFFFFFF || us == 0xFFFFFFFF || lh == 0xFFFFFFFF) return Verdict.Unsupported("ZIP64 entry");
            list.Add(new ZipEntry(System.Text.Encoding.UTF8.GetString(cd, p + 46, nl), BinaryPrimitives.ReadUInt16LittleEndian(cd.AsSpan(p + 8)),
                BinaryPrimitives.ReadUInt16LittleEndian(cd.AsSpan(p + 10)), BinaryPrimitives.ReadUInt32LittleEndian(cd.AsSpan(p + 16)), cs, us, lh));
            p += 46 + nl + el + cl;
        }
        if (p != cd.Length) return Verdict.Corrupt("central directory has trailing bytes");

        long expanded = 0, firstDataAt = -1, prevEnd = 0; int encrypted = 0;
        var buf = new byte[64 << 10];
        foreach (var en in list.OrderBy(x => x.LhOff))   // overlapping entries would let one body be inflated many times, so each must start after the previous one's data
        {
            if (en.LhOff < prevEnd) return Verdict.Corrupt("zip entries overlap");
            if (en.Method is not (0 or 8)) return Verdict.Unsupported($"compression method {en.Method}");
            var lhd = Read(s, offset + en.LhOff, 30);
            if (lhd is null || BinaryPrimitives.ReadUInt32LittleEndian(lhd) != 0x04034B50) return Verdict.Corrupt("local header missing");
            int lnl = BinaryPrimitives.ReadUInt16LittleEndian(lhd.AsSpan(26)), lel = BinaryPrimitives.ReadUInt16LittleEndian(lhd.AsSpan(28));
            int lflags = BinaryPrimitives.ReadUInt16LittleEndian(lhd.AsSpan(6));
            var lname = Read(s, offset + en.LhOff + 30, lnl);
            if (lname is null || System.Text.Encoding.UTF8.GetString(lname) != en.Name || BinaryPrimitives.ReadUInt16LittleEndian(lhd.AsSpan(8)) != en.Method)
                return Verdict.Corrupt("local header disagrees with the central directory");
            if ((lflags & 8) == 0 && (BinaryPrimitives.ReadUInt32LittleEndian(lhd.AsSpan(14)) != en.Crc
                || BinaryPrimitives.ReadUInt32LittleEndian(lhd.AsSpan(18)) != en.CSize || BinaryPrimitives.ReadUInt32LittleEndian(lhd.AsSpan(22)) != en.USize))
                return Verdict.Corrupt("local header sizes disagree with the central directory");
            long dataAt = en.LhOff + 30 + lnl + lel;
            if (firstDataAt < 0) firstDataAt = dataAt;
            if (dataAt + en.CSize > cdOff) return Verdict.Corrupt("entry data overruns the central directory");
            prevEnd = dataAt + en.CSize;
            expanded += en.USize;
            if (expanded > MaxExpand || expanded > 1000 * Math.Max(total, 1) + (1 << 20)) return Verdict.Bomb("total expanded size exceeds the cap");
            if ((en.Flags & 1) != 0) { encrypted++; continue; }
            if (en.USize > 1000 * en.CSize + 1024) return Verdict.Bomb("entry expansion ratio exceeds 1000:1");
            if (en.Method == 0 && en.USize != en.CSize) return Verdict.Corrupt("stored entry sizes differ");

            try
            {
                using var part = new SplicedStream(s, (offset + dataAt, en.CSize));
                using var inflated = en.Method == 8 ? new DeflateStream(part, CompressionMode.Decompress) : null;
                Stream src = inflated ?? (Stream)part;
                uint crc = 0; long got = 0;
                while (got <= en.USize)
                {
                    int n = src.Read(buf, 0, (int)Math.Min(buf.Length, en.USize + 1 - got));
                    if (n == 0) break;
                    crc = Crc32(crc, buf.AsSpan(0, n));
                    got += n;
                }
                if (got != en.USize || crc != en.Crc) return Verdict.Corrupt("entry content fails its CRC-32");
            }
            catch (InvalidDataException) { return Verdict.Corrupt("entry deflate stream is invalid"); }
        }

        string kind = "ZIP archive", ext = "zip";
        var names = new HashSet<string>(list.Select(x => x.Name));
        if (names.Contains("[Content_Types].xml") && names.Contains("word/document.xml")) { kind = "Word document"; ext = "docx"; }
        else if (names.Contains("[Content_Types].xml") && names.Contains("xl/workbook.xml")) { kind = "Excel workbook"; ext = "xlsx"; }
        else if (names.Contains("[Content_Types].xml") && names.Contains("ppt/presentation.xml")) { kind = "PowerPoint presentation"; ext = "pptx"; }
        else if (list[0].Name == "mimetype" && list[0].Method == 0 && list[0].CSize < 128 && (list[0].Flags & 1) == 0)
        {
            var mt = Read(s, offset + firstDataAt, (int)list[0].CSize);
            var text = mt is null ? "" : System.Text.Encoding.ASCII.GetString(mt);
            (kind, ext) = text switch
            {
                "application/vnd.oasis.opendocument.text" => ("OpenDocument text", "odt"),
                "application/vnd.oasis.opendocument.spreadsheet" => ("OpenDocument spreadsheet", "ods"),
                "application/vnd.oasis.opendocument.presentation" => ("OpenDocument presentation", "odp"),
                "application/epub+zip" => ("EPUB book", "epub"),
                _ => (kind, ext),
            };
        }
        var exes = list.Where(x => ExecExts.Contains(Path.GetExtension(x.Name).ToLowerInvariant())).Select(x => x.Name).ToList();
        string? exeText = exes.Count == 0 ? null : string.Join(", ", exes.Take(20)) + (exes.Count > 20 ? $", …+{exes.Count - 20} more" : "");
        bool rootPkg = names.Contains("manifest.json") || list.Any(x => !x.Name.Contains('/') && x.Name.EndsWith(".wms", StringComparison.OrdinalIgnoreCase));   // Chrome/VSIX/Firefox component or WMP skin
        return Verdict.Ok(total, "directory, headers and every entry CRC verified", detail:
            $"{kind}, {entries} entries" + (encrypted > 0 ? $" ({encrypted} encrypted)" : ""), ext: ext, executables: exeText, appPackage: rootPkg && exeText is null);
    }

    // ---- GZIP: full inflate + CRC32 + ISIZE ---------------------------------------------------------

    public static Verdict Gzip(Stream s, long offset, long maxBytes)
    {
        const long outCap = 256L << 20;
        long pos = 0; int member = 0;
        string? name = null; DateTime? mtime = null; string contents = "binary";
        var inBuf = new byte[64 << 10];
        var outBuf = new byte[64 << 10];
        var head = new byte[4096]; int headLen = 0;
        long totalOut = 0, totalIn = 0;

        while (true)
        {
            var hv = GzHeader(s, offset, pos, maxBytes, out long dataAt, out var fname, out var mt);
            if (hv is not null) return hv.Value;
            if (member == 0) { name = fname; mtime = mt; }

            var inf = new Inflater(true);
            long fed = 0; uint crc = 0; long outLen = 0;
            try
            {
                while (!inf.IsFinished)
                {
                    if (inf.IsNeedingInput)
                    {
                        long room = maxBytes - (dataAt + fed);
                        int n = room > 0 ? ReadInto(s, offset + dataAt + fed, inBuf, (int)Math.Min(inBuf.Length, room)) : 0;
                        if (n <= 0) return Verdict.Truncated(dataAt + fed, "deflate stream ends before its final block");
                        inf.SetInput(inBuf, 0, n);
                        fed += n;
                    }
                    int o = inf.Inflate(outBuf, 0, outBuf.Length);
                    if (o > 0)
                    {
                        crc = Crc32(crc, outBuf.AsSpan(0, o));
                        if (headLen < head.Length) { int c = Math.Min(o, head.Length - headLen); Array.Copy(outBuf, 0, head, headLen, c); headLen += c; }
                        outLen += o; totalOut += o;
                        long used = fed - inf.RemainingInput;
                        if (totalOut > outCap || outLen > (1L << 20) + 1000 * used) return Verdict.Bomb("gzip expansion exceeds the output or ratio cap");
                    }
                    else if (inf.IsNeedingDictionary) return Verdict.Corrupt("deflate stream wants a preset dictionary");
                    else if (!inf.IsNeedingInput && !inf.IsFinished) return Verdict.Corrupt("deflate stream stalled");
                }
            }
            catch (SharpZipBaseException) { return Verdict.Corrupt("deflate stream is invalid"); }

            long trailer = dataAt + fed - inf.RemainingInput;
            totalIn = trailer + 8;
            var tr = trailer + 8 <= maxBytes ? Read(s, offset + trailer, 8) : null;
            if (tr is null) return Verdict.Truncated(trailer, "gzip trailer cut off");
            if (BinaryPrimitives.ReadUInt32LittleEndian(tr) != crc || BinaryPrimitives.ReadUInt32LittleEndian(tr.AsSpan(4)) != (uint)outLen)
                return Verdict.Corrupt("gzip CRC-32 or length trailer mismatch");
            pos = trailer + 8; member++;
            var next = pos + 3 <= maxBytes && member < 64 ? Read(s, offset + pos, 3) : null;
            if (next is null || next[0] != 0x1F || next[1] != 0x8B || next[2] != 8) break;
        }

        var h = head.AsSpan(0, Math.Min(headLen, 512));
        bool siri = head.AsSpan(0, headLen).StartsWith(SiriCatalogPrefix);   // macOS Siri dialogue asset catalog: protobuf "CATPB" + version tag
        bool webCache = name is null && GzPayloadEmptyOrText(head.AsSpan(0, headLen), headLen == head.Length);
        if (headLen >= 262 && h.Slice(257, 5).SequenceEqual("ustar"u8)) contents = "tar archive";
        else if (headLen > 0 && !h.ToArray().Any(b => b == 0x7F || (b < 32 && b is not (9 or 10 or 13)))) contents = "text";
        return Verdict.Ok(pos, "inflated to the end; CRC-32 and size match", detail: contents, name: name, modified: mtime, webCache: webCache, siriCatalog: siri);
    }

    private static ReadOnlySpan<byte> SiriCatalogPrefix => new byte[] { 0x0A, 0x05, 0x43, 0x41, 0x54, 0x50, 0x42, 0x12 };

    /// <summary>True for an empty payload, or one with no NUL that is valid UTF-8 (a cut multibyte tail is tolerated when the sample was capped).</summary>
    private static bool GzPayloadEmptyOrText(ReadOnlySpan<byte> p, bool capped)
    {
        if (p.IsEmpty) return true;
        if (p.Contains((byte)0)) return false;
        if (capped) { int cut = 0; while (cut < 3 && cut < p.Length && (p[^(cut + 1)] & 0xC0) == 0x80) cut++; if (cut < p.Length && p[^(cut + 1)] >= 0xC0) p = p[..^(cut + 1)]; }
        return System.Text.Unicode.Utf8.IsValid(p);
    }

    /// <summary>Parses one gzip member header at <paramref name="pos"/>; a non-null result is the rejection.</summary>
    private static Verdict? GzHeader(Stream s, long offset, long pos, long maxBytes, out long dataAt, out string? name, out DateTime? mtime)
    {
        dataAt = 0; name = null; mtime = null;
        var w = new Win(s, offset, maxBytes) { Pos = pos };
        var h = new byte[10];
        if (!w.Fill(h)) return Verdict.Truncated(pos, "gzip header cut off");
        if (h[0] != 0x1F || h[1] != 0x8B || h[2] != 8) return Verdict.Invalid("not a gzip deflate header");
        int flg = h[3];
        if ((flg & 0xE0) != 0) return Verdict.Invalid("reserved gzip flag bits set");
        uint mt = BinaryPrimitives.ReadUInt32LittleEndian(h.AsSpan(4));
        if (mt != 0) mtime = DateTime.UnixEpoch.AddSeconds(mt);
        var hdr = new List<byte>(h);
        if ((flg & 4) != 0)
        {
            int xl = w.U16LE(); if (xl < 0) return Verdict.Truncated(pos, "FEXTRA cut off");
            hdr.Add((byte)xl); hdr.Add((byte)(xl >> 8));
            for (int i = 0; i < xl; i++) { int b = w.Next(); if (b < 0) return Verdict.Truncated(pos, "FEXTRA cut off"); hdr.Add((byte)b); }
        }
        foreach (var bit in new[] { 8, 16 })
        {
            if ((flg & bit) == 0) continue;
            var bytes = new List<byte>();
            while (true)
            {
                int b = w.Next();
                if (b < 0) return Verdict.Truncated(pos, "header string cut off");
                hdr.Add((byte)b);
                if (b == 0) break;
                bytes.Add((byte)b);
                if (bytes.Count > (bit == 8 ? 1024 : 65536)) return Verdict.Invalid("gzip header string too long");
            }
            if (bit == 8) name = System.Text.Encoding.Latin1.GetString(bytes.ToArray());
        }
        if ((flg & 2) != 0)
        {
            int hc = w.U16LE(); if (hc < 0) return Verdict.Truncated(pos, "FHCRC cut off");
            if ((Crc32(hdr.ToArray()) & 0xFFFF) != hc) return Verdict.Corrupt("gzip header CRC-16 mismatch");
        }
        dataAt = w.Pos;
        return null;
    }

    // ---- SQLite ------------------------------------------------------------------------------------

    public static Verdict Sqlite(Stream s, long offset, long maxBytes)
    {
        var h = Read(s, offset, 100);
        if (h is null || !h.AsSpan(0, 16).SequenceEqual("SQLite format 3\0"u8)) return Verdict.Invalid("not a SQLite header");
        int ps = BinaryPrimitives.ReadUInt16BigEndian(h.AsSpan(16));
        if (ps == 1) ps = 65536;
        if (ps < 512 || (ps & (ps - 1)) != 0) return Verdict.Corrupt("page size is not a power of two in 512..65536");
        if (h[18] is not (1 or 2) || h[19] is not (1 or 2) || h[21] != 64 || h[22] != 32 || h[23] != 32) return Verdict.Corrupt("SQLite format fields out of range");
        if (BinaryPrimitives.ReadUInt32BigEndian(h.AsSpan(24)) != BinaryPrimitives.ReadUInt32BigEndian(h.AsSpan(92)))
            return Verdict.Unsupported("in-header page count is not trustworthy, so the size is unknown");
        long pages = BinaryPrimitives.ReadUInt32BigEndian(h.AsSpan(28));
        if (pages < 1) return Verdict.Corrupt("zero pages");
        long total = pages * ps;
        if (total > 500L << 20) return Verdict.Bomb("database exceeds the size cap");
        if (total > maxBytes) return Verdict.Truncated(0, "declared size exceeds the searchable range");
        var p1 = Read(s, offset + 100, 1);
        if (p1 is null || p1[0] is not (0x0D or 0x05)) return Verdict.Corrupt("page 1 is not a b-tree page");
        bool autoVac = BinaryPrimitives.ReadUInt32BigEndian(h.AsSpan(52)) != 0;
        long step = Math.Max(1, (pages - 1) / 63);
        var one = new byte[1];
        for (long pg = 1, taken = 0; pg < pages && taken < 64; pg += step, taken++)
            if (!CheckSqlitePage(s, offset, pg, ps, autoVac, one)) return Verdict.Corrupt("sampled page has an impossible type");
        if (!CheckSqlitePage(s, offset, pages - 1, ps, autoVac, one)) return Verdict.Corrupt("last page unreadable or has an impossible type");
        if (Read(s, offset + total - 1, 1) is null) return Verdict.Truncated(0, "file ends before its declared size");
        return Verdict.Ok(total, "header, b-tree page types and size are consistent", detail: $"{pages:N0} pages × {ps:N0} bytes");
    }

    private static bool CheckSqlitePage(Stream s, long offset, long page, int ps, bool autoVac, byte[] one)
    {
        if (page == 0) return true;
        if (ReadInto(s, offset + page * ps, one, 1) != 1) return false;
        return one[0] is 0x00 or 0x02 or 0x05 or 0x0A or 0x0D || (autoVac && one[0] is >= 1 and <= 5);
    }

    // ---- 7-Zip -------------------------------------------------------------------------------------

    public static Verdict SevenZip(Stream s, long offset, long maxBytes)
    {
        var h = Read(s, offset, 32);
        if (h is null || !h.AsSpan(0, 6).SequenceEqual(new byte[] { 0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C }) || h[6] != 0) return Verdict.Invalid("not a 7z signature header");
        if (Crc32(h.AsSpan(12, 20)) != BinaryPrimitives.ReadUInt32LittleEndian(h.AsSpan(8))) return Verdict.Corrupt("StartHeaderCRC mismatch");
        ulong nOff = BinaryPrimitives.ReadUInt64LittleEndian(h.AsSpan(12)), nSize = BinaryPrimitives.ReadUInt64LittleEndian(h.AsSpan(20));
        if (nSize == 0) return Verdict.Invalid("empty archive");
        if (nSize > (64UL << 20) || nOff > (200UL << 20)) return Verdict.Bomb("7z header size exceeds the cap");
        long total = 32 + (long)nOff + (long)nSize;
        if (total > (200L << 20)) return Verdict.Bomb("7z archive exceeds the size cap");
        if (total > maxBytes) return Verdict.Truncated(0, "declared size exceeds the searchable range");
        var first = Read(s, offset + 32 + (long)nOff, 1);   // cheap pre-check (H1): a real next header starts with id 0x01 or 0x17
        if (first is null) return Verdict.Truncated(0, "next header unreadable");
        if (first[0] is not (0x01 or 0x17)) return Verdict.Corrupt("next header does not start with a 7z header id");
        uint crc = 0; long done = 0;
        var buf = new byte[64 << 10];
        while (done < (long)nSize)
        {
            int n = ReadInto(s, offset + 32 + (long)nOff + done, buf, (int)Math.Min(buf.Length, (long)nSize - done));
            if (n <= 0) return Verdict.Truncated(0, "next header unreadable");
            crc = Crc32(crc, buf.AsSpan(0, n));
            done += n;
        }
        if (crc != BinaryPrimitives.ReadUInt32LittleEndian(h.AsSpan(28))) return Verdict.Corrupt("NextHeaderCRC mismatch");
        return Verdict.Ok(total, "both header CRCs verified", detail: "7-Zip archive");
    }

    // ---- WAV ---------------------------------------------------------------------------------------

    public static Verdict Wav(Stream s, long offset, long maxBytes)
    {
        var h = Read(s, offset, 12);
        if (h is null || !h.AsSpan(0, 4).SequenceEqual("RIFF"u8) || !h.AsSpan(8, 4).SequenceEqual("WAVE"u8)) return Verdict.Invalid("not a RIFF/WAVE header");
        long total = (long)BinaryPrimitives.ReadUInt32LittleEndian(h.AsSpan(4)) + 8;
        if (total < 44) return Verdict.Corrupt("RIFF size too small");
        if (total > (100L << 20)) return Verdict.Bomb("WAV exceeds the size cap");
        if (total > maxBytes) return Verdict.Truncated(0, "declared size exceeds the searchable range");
        long pos = 12; int chunks = 0; bool fmtOk = false, data = false; int ch = 0, rate = 0; long byteRate = 0, dataLen = 0;
        while (pos + 8 <= total)
        {
            if (++chunks > 10_000) return Verdict.Bomb("WAV chunk count cap");
            var ck = Read(s, offset + pos, 8);
            if (ck is null) return Verdict.Truncated(pos, "chunk header unreadable");
            long len = BinaryPrimitives.ReadUInt32LittleEndian(ck.AsSpan(4));
            if (pos + 8 + len > total) return Verdict.Corrupt("chunk overruns the RIFF size");
            if (ck.AsSpan(0, 4).SequenceEqual("fmt "u8) && !fmtOk)
            {
                if (len < 16) return Verdict.Corrupt("fmt chunk too short");
                var f = Read(s, offset + pos + 8, 16);
                if (f is null) return Verdict.Truncated(pos, "fmt chunk unreadable");
                int tag = BinaryPrimitives.ReadUInt16LittleEndian(f), bits = BinaryPrimitives.ReadUInt16LittleEndian(f.AsSpan(14));
                ch = BinaryPrimitives.ReadUInt16LittleEndian(f.AsSpan(2)); rate = (int)Math.Min(BinaryPrimitives.ReadUInt32LittleEndian(f.AsSpan(4)), int.MaxValue);
                byteRate = BinaryPrimitives.ReadUInt32LittleEndian(f.AsSpan(8));
                int align = BinaryPrimitives.ReadUInt16LittleEndian(f.AsSpan(12));
                if (ch is < 1 or > 32 || rate is < 1 or > 768_000) return Verdict.Corrupt("implausible channel count or sample rate");
                if (tag == 1 && align != ch * ((bits + 7) / 8)) return Verdict.Corrupt("PCM block alignment disagrees with the format");
                fmtOk = true;
            }
            else if (ck.AsSpan(0, 4).SequenceEqual("data"u8)) { data = true; dataLen = len; }
            pos += 8 + len + (len & 1);
        }
        if (!fmtOk || !data) return Verdict.Corrupt("missing fmt or data chunk");
        if (pos != total && pos - 1 != total) return Verdict.Corrupt("chunk walk does not land on the RIFF end");
        if (Read(s, offset + total - 1, 1) is null) return Verdict.Truncated(0, "file ends before its declared size");
        long secs = byteRate > 0 ? dataLen / byteRate : 0;
        return Verdict.Ok(total, "RIFF chunk walk lands on the declared end", detail: $"{rate:N0} Hz, {ch} ch, {secs / 60} m {secs % 60} s", seconds: byteRate > 0 ? (double)dataLen / byteRate : null);
    }
}
