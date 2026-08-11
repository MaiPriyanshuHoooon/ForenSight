namespace ForenSight.Tests.Functional;

/// <summary>
/// Hand-built SQLite b-tree page images, byte by byte, independent of
/// <c>ForenSight.Modules.Common.SqliteDeletedRecords</c>'s own encoding logic — these exist so the
/// decoder tests check the production varint/serial-type/page-layout parsing against a
/// ground truth this file computes itself, not against the very code under test. Only the file
/// format's public specification (https://www.sqlite.org/fileformat2.html) is encoded here:
/// varints, serial types, the table-leaf page header, the freelist trunk-page layout, the
/// rollback-journal record stride, and the WAL header/frame layout.
/// </summary>
internal static class SqlitePageFixtures
{
    public readonly record struct Column(long SerialType, byte[] Body);

    public static Column NullColumn() => new(0, Array.Empty<byte>());
    public static Column Int8(long v) => new(1, IntBody(v, 1));
    public static Column Int16(long v) => new(2, IntBody(v, 2));
    public static Column Int24(long v) => new(3, IntBody(v, 3));
    public static Column Int32(long v) => new(4, IntBody(v, 4));
    public static Column Int48(long v) => new(5, IntBody(v, 6));
    public static Column Int64(long v) => new(6, IntBody(v, 8));
    public static Column IntZero() => new(8, Array.Empty<byte>());
    public static Column IntOne() => new(9, Array.Empty<byte>());

    public static Column Float64(double v)
    {
        var bits = BitConverter.DoubleToInt64Bits(v);
        var body = new byte[8];
        for (var i = 0; i < 8; i++)
            body[i] = (byte)(bits >> (56 - 8 * i));
        return new Column(7, body);
    }

    public static Column Text(string s)
    {
        var body = System.Text.Encoding.UTF8.GetBytes(s);
        return new Column(13 + 2 * body.Length, body);
    }

    public static Column Blob(byte[] body) => new(12 + 2 * body.Length, body);

    private static byte[] IntBody(long value, int width)
    {
        var body = new byte[width];
        for (var i = 0; i < width; i++)
            body[i] = (byte)(value >> (8 * (width - 1 - i)));
        return body;
    }

    /// <summary>SQLite's big-endian, base-128, MSB-continuation varint (up to 9 bytes) — a
    /// from-scratch encoder, not a call into the decoder it's meant to check.</summary>
    public static byte[] Varint(long value)
    {
        var v = unchecked((ulong)value);
        Span<byte> groups = stackalloc byte[10];
        var n = 0;
        if (v == 0)
        {
            groups[n++] = 0;
        }
        else
        {
            while (v > 0 && n < 9)
            {
                groups[n++] = (byte)(v & 0x7F);
                v >>= 7;
            }
        }

        var result = new byte[n];
        for (var i = 0; i < n; i++)
        {
            var group = groups[n - 1 - i];
            result[i] = i == n - 1 ? group : (byte)(group | 0x80);
        }
        return result;
    }

    public static byte[] BuildRecordPayload(params Column[] columns)
    {
        var headerBody = new List<byte>();
        foreach (var c in columns)
            headerBody.AddRange(Varint(c.SerialType));

        var headerSizeVarint = Varint(headerBody.Count + 1);
        while (Varint(headerBody.Count + headerSizeVarint.Length).Length != headerSizeVarint.Length)
            headerSizeVarint = Varint(headerBody.Count + headerSizeVarint.Length);

        var payload = new List<byte>();
        payload.AddRange(headerSizeVarint);
        payload.AddRange(headerBody);
        foreach (var c in columns)
            payload.AddRange(c.Body);
        return payload.ToArray();
    }

    /// <summary>One table-leaf cell: payload-length varint, rowid varint, record header
    /// (header-size varint + one serial-type varint per column), then the column bodies.</summary>
    public static byte[] BuildCell(long rowId, params Column[] columns)
    {
        var payload = BuildRecordPayload(columns);

        var cell = new List<byte>();
        cell.AddRange(Varint(payload.Length));
        cell.AddRange(Varint(rowId));
        cell.AddRange(payload);
        return cell.ToArray();
    }

    /// <summary>A full page-sized table-leaf (0x0d) page: header, cell-pointer array, and cells
    /// packed backward from the end of the page (real SQLite layout). <paramref name="isPage1"/>
    /// offsets everything by the 100-byte file-header prefix, matching the real format.</summary>
    public static byte[] BuildTableLeafPage(int pageSize, bool isPage1, IReadOnlyList<byte[]> cells)
    {
        var page = new byte[pageSize];
        var hdrOff = isPage1 ? 100 : 0;
        page[hdrOff] = 0x0d;
        var ncells = cells.Count;
        page[hdrOff + 3] = (byte)(ncells >> 8);
        page[hdrOff + 4] = (byte)ncells;

        var offsets = new int[ncells];
        var cursor = pageSize;
        for (var i = ncells - 1; i >= 0; i--)
        {
            cursor -= cells[i].Length;
            offsets[i] = cursor;
            Array.Copy(cells[i], 0, page, cursor, cells[i].Length);
        }

        var contentStart = cursor == 65536 ? 0 : cursor;
        page[hdrOff + 5] = (byte)(contentStart >> 8);
        page[hdrOff + 6] = (byte)contentStart;

        var ptrArrayStart = hdrOff + 8;
        for (var i = 0; i < ncells; i++)
        {
            var p = ptrArrayStart + 2 * i;
            page[p] = (byte)(offsets[i] >> 8);
            page[p + 1] = (byte)offsets[i];
        }
        return page;
    }

    /// <summary>A freelist trunk page: next-trunk pointer, declared-leaf count, then that many
    /// big-endian uint32 leaf page numbers.</summary>
    public static byte[] BuildFreelistTrunkPage(int pageSize, long nextTrunk, IReadOnlyList<long> leafPageNumbers)
    {
        var page = new byte[pageSize];
        WriteU32(page, 0, nextTrunk);
        WriteU32(page, 4, leafPageNumbers.Count);
        for (var i = 0; i < leafPageNumbers.Count; i++)
            WriteU32(page, 8 + 4 * i, leafPageNumbers[i]);
        return page;
    }

    public static byte[] BuildMainDbHeader(int pageSize, long pageCount, long freelistTrunkPage)
    {
        var h = new byte[100];
        "SQLite format 3\0"u8.ToArray().CopyTo(h, 0);
        var encodedPageSize = pageSize == 65536 ? 1 : pageSize;
        h[16] = (byte)(encodedPageSize >> 8);
        h[17] = (byte)encodedPageSize;
        WriteU32(h, 28, pageCount);
        WriteU32(h, 32, freelistTrunkPage);
        return h;
    }

    /// <summary>A rollback journal: the 512-byte header ZEROED (as it genuinely is on commit in
    /// PERSIST mode — the decoder must never trust it), then records at stride
    /// 4 (page number) + pageSize + 4 (checksum, contents irrelevant to the decoder).</summary>
    public static byte[] BuildJournalFile(int pageSize, IReadOnlyList<(long Pgno, byte[] PageImage)> records)
    {
        using var ms = new MemoryStream();
        ms.Write(new byte[512]);
        foreach (var (pgno, image) in records)
        {
            var pgnoBytes = new byte[4];
            WriteU32(pgnoBytes, 0, pgno);
            ms.Write(pgnoBytes);
            ms.Write(image);
            ms.Write(new byte[4]);
        }
        return ms.ToArray();
    }

    public static readonly byte[] JournalHeaderMagic = { 0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7 };

    public static byte[] BuildJournalFileWithRealHeader(int journalPageSize, int sectorSize, IReadOnlyList<(long Pgno, byte[] PageImage)> records)
    {
        using var ms = new MemoryStream();
        var header = new byte[sectorSize];
        JournalHeaderMagic.CopyTo(header, 0);
        WriteU32(header, 20, sectorSize);
        WriteU32(header, 24, journalPageSize);
        ms.Write(header);
        foreach (var (pgno, image) in records)
        {
            var pgnoBytes = new byte[4];
            WriteU32(pgnoBytes, 0, pgno);
            ms.Write(pgnoBytes);
            ms.Write(image);
            ms.Write(new byte[4]);
        }
        return ms.ToArray();
    }

    public const uint WalMagicChecksummed = 0x377f0682;
    public const uint WalMagicUnchecksummed = 0x377f0683;

    public static byte[] BuildWalFile(
        int pageSize, uint magic, (long Salt1, long Salt2) headerSalt,
        IReadOnlyList<(long Pgno, long Salt1, long Salt2, byte[] PageImage)> frames)
    {
        using var ms = new MemoryStream();
        var header = new byte[32];
        WriteU32(header, 0, magic);
        WriteU32(header, 4, 3007000);
        WriteU32(header, 8, pageSize);
        WriteU32(header, 12, 0);
        WriteU32(header, 16, headerSalt.Salt1);
        WriteU32(header, 20, headerSalt.Salt2);
        ms.Write(header);

        foreach (var f in frames)
        {
            var fh = new byte[24];
            WriteU32(fh, 0, f.Pgno);
            WriteU32(fh, 4, 0);
            WriteU32(fh, 8, f.Salt1);
            WriteU32(fh, 12, f.Salt2);
            ms.Write(fh);
            ms.Write(f.PageImage);
        }
        return ms.ToArray();
    }

    private static void WriteU32(byte[] buf, int offset, long value)
    {
        buf[offset] = (byte)(value >> 24);
        buf[offset + 1] = (byte)(value >> 16);
        buf[offset + 2] = (byte)(value >> 8);
        buf[offset + 3] = (byte)value;
    }
}
