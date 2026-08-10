using ForenSight.Core;

namespace ForenSight.Modules.Common;

/// <summary>Where one recovered candidate row's page image came from.</summary>
internal enum SqliteRecoverySource
{
    Journal,
    Wal,
    Freelist,
    Freeblock,
    PageGap,
}

/// <summary>SQLite record storage class, per the file-format serial-type table.</summary>
internal enum SqliteValueKind
{
    Null,
    Integer,
    Float,
    Text,
    Blob,
}

/// <summary>One decoded column value from a table-leaf cell. Boxed-free tagged union so a caller
/// can inspect <see cref="Kind"/> before touching the payload — matches the "bounds-checked,
/// never guessed at" discipline the whole decoder follows.</summary>
internal readonly struct SqliteValue
{
    public SqliteValueKind Kind { get; }
    private readonly long _integer;
    private readonly double _float;
    private readonly string? _text;
    private readonly byte[]? _blob;

    private SqliteValue(SqliteValueKind kind, long integer, double @float, string? text, byte[]? blob)
    {
        Kind = kind;
        _integer = integer;
        _float = @float;
        _text = text;
        _blob = blob;
    }

    public static readonly SqliteValue Null = new(SqliteValueKind.Null, 0, 0, null, null);
    public static SqliteValue Integer(long value) => new(SqliteValueKind.Integer, value, 0, null, null);
    public static SqliteValue Float(double value) => new(SqliteValueKind.Float, 0, value, null, null);
    public static SqliteValue Text(string value) => new(SqliteValueKind.Text, 0, 0, value, null);
    public static SqliteValue Blob(byte[] value) => new(SqliteValueKind.Blob, 0, 0, null, value);

    public long AsInteger => _integer;
    public double AsFloat => _float;
    public string? AsText => _text;
    public byte[]? AsBlob => _blob;
}

/// <summary>One candidate row recovered from a table-leaf (0x0d) page image. Schema matching
/// (does this look like a known history table?) is deliberately NOT done here — every browser
/// collector owns its own column-shape check against its own schema, over the same raw cells.</summary>
internal sealed record SqliteRecoveredCell(
    long RowId,
    IReadOnlyList<SqliteValue> Values,
    SqliteRecoverySource Source,
    long PageNumber,
    int? WalSaltGeneration);

/// <summary>
/// Decodes SQLite table-leaf (page type 0x0d) b-tree pages into raw candidate records, sourced
/// from a browser SQLite store's rollback journal, WAL, and main-DB free space (freelist leaf
/// pages, per-page freeblock chains, and the cell-pointer/cell-content gap) — the three page-image
/// sources locked by docs/gateways/browser-artifacts.md §5 #8 (deleted-record recovery, Lab-Mode
/// only). Every length/offset read is bounds-checked against the page buffer; a cell whose payload
/// spills to an overflow page is skipped and counted, never guessed at (out of scope, §-locked).
///
/// This class does ONLY the mechanical b-tree decode + free-space discovery. Schema matching
/// (which decoded shape is a Chromium `urls` row vs. noise) is each browser collector's own job,
/// over the raw <see cref="SqliteRecoveredCell"/> list this returns — the decoder has no
/// browser-specific knowledge.
///
/// The on-target path is opened read-only ONLY (<see cref="FileShare.ReadWrite"/> so a live
/// browser holding it open does not block the read); nothing here ever opens the target
/// read-write, mirrors <see cref="BrowserSqliteAcquisition"/>.
/// </summary>
internal static class SqliteDeletedRecords
{
    public const int DefaultMaxRecords = 2_000;
    private const long MaxJournalOrWalBytes = 128L * 1024 * 1024;
    private const long MaxAllocatedPagesScanned = 65_536;
    private const int MaxFreelistTrunkPages = 4_000;

    public sealed record FreelistMeasurement(int LeafPageCount, int NonZeroLeafPageCount);

    public sealed record JournalMeasurement(bool Present, long SizeBytes, int PageImagesDecoded, int PageNumbersOutOfRange, string? ReadFailure = null);

    public sealed record WalMeasurement(bool Present, long SizeBytes, int FramesDecoded, int SaltGenerations, string? ReadFailure = null);

    /// <summary>
    /// <paramref name="MainDbPresent"/> false + <paramref name="FailureReason"/> null means the
    /// store genuinely does not exist for this profile (nothing to measure, not a failure).
    /// <paramref name="FailureReason"/> non-null means at least part of the scan could not
    /// complete — either the main DB itself could not be opened/parsed at all (locked, TCC-denied,
    /// corrupt header), in which case <see cref="Freelist"/>/<see cref="Journal"/>/<see cref="Wal"/>
    /// are all their zero defaults and were never measured, or the freelist/free-space walk hit a
    /// read failure partway through, in which case <see cref="Freelist"/> may be a partial count.
    /// <see cref="Journal"/> and <see cref="Wal"/> carry their OWN <c>ReadFailure</c> for a
    /// companion-file-specific failure that leaves the main-DB measurement intact. None of these
    /// failure states may be read as "nothing recoverable" — a real-host probe with Brave running
    /// reproduced exactly the total-failure case: the main "History" file was locked by .NET's
    /// advisory Unix flock (fixed process-wide via System.IO.DisableFileLocking), and the old code
    /// folded that failure into the same all-zero shape a genuine empty result produces —
    /// indistinguishable, and wrong.
    /// </summary>
    public sealed record ScanOutcome(
        IReadOnlyList<SqliteRecoveredCell> Cells,
        int SkippedOverflowCells,
        bool RecordCapHit,
        bool MainDbPresent,
        string? FailureReason,
        FreelistMeasurement Freelist,
        JournalMeasurement Journal,
        WalMeasurement Wal);

    private static readonly FreelistMeasurement EmptyFreelist = new(0, 0);
    private static readonly JournalMeasurement EmptyJournal = new(false, 0, 0, 0);
    private static readonly WalMeasurement EmptyWal = new(false, 0, 0, 0);

    private static readonly ScanOutcome NotPresentOutcome = new(
        Array.Empty<SqliteRecoveredCell>(), 0, false, false, null, EmptyFreelist, EmptyJournal, EmptyWal);

    private static ScanOutcome FailureOutcome(string reason) => new(
        Array.Empty<SqliteRecoveredCell>(), 0, false, true, reason, EmptyFreelist, EmptyJournal, EmptyWal);

    /// <summary>
    /// Scans <paramref name="mainDbPath"/> (plus its "-journal" and "-wal" companions, derived the
    /// same way <see cref="BrowserSqliteAcquisition"/> derives "-wal"/"-shm") for recoverable
    /// table-leaf records. Never throws. A missing main DB is reported as
    /// <see cref="ScanOutcome.MainDbPresent"/> = false (nothing to measure); an unreadable/locked/
    /// corrupt main DB is reported as a non-null <see cref="ScanOutcome.FailureReason"/> — neither
    /// case is conflated with a genuine zero-recovery measurement.
    /// </summary>
    public static ScanOutcome Scan(string mainDbPath, int maxRecords = DefaultMaxRecords)
    {
        try
        {
            return ScanCore(mainDbPath, maxRecords);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return FailureOutcome($"{ex.GetType().Name}: {ex.Message}");
        }
    }

    private static ScanOutcome ScanCore(string mainDbPath, int maxRecords)
    {
        if (!File.Exists(mainDbPath))
            return NotPresentOutcome;

        byte[] header = new byte[100];
        try
        {
            using var headerStream = OpenReadOnly(mainDbPath);
            if (headerStream.Length < 100)
                return FailureOutcome($"main DB is only {headerStream.Length} byte(s) — too small to contain a valid SQLite header.");
            int readTotal = 0;
            while (readTotal < 100)
            {
                int n = headerStream.Read(header, readTotal, 100 - readTotal);
                if (n == 0)
                    return FailureOutcome("unexpected end of file while reading the 100-byte SQLite header.");
                readTotal += n;
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return FailureOutcome($"{ex.GetType().Name}: {ex.Message}");
        }

        if (header[0] != (byte)'S' || header[1] != (byte)'Q' || header[2] != (byte)'L')
            return FailureOutcome("not a valid SQLite database (bad magic bytes in the header).");

        int pageSize = (header[16] << 8) | header[17];
        if (pageSize == 1) pageSize = 65536;
        if (pageSize < 512 || pageSize > 65536 || (pageSize & (pageSize - 1)) != 0)
            return FailureOutcome($"implausible page size ({pageSize}) read from the header.");

        long declaredPageCount = ReadUInt32BE(header, 28);
        long fileLength;
        try
        {
            fileLength = new FileInfo(mainDbPath).Length;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return FailureOutcome($"{ex.GetType().Name}: {ex.Message}");
        }
        long pageCount = declaredPageCount > 0 ? declaredPageCount : fileLength / pageSize;
        if (pageCount <= 0)
            return FailureOutcome("could not determine the main DB's page count.");

        long freelistTrunk = ReadUInt32BE(header, 32);

        var cells = new List<SqliteRecoveredCell>();
        int skippedOverflow = 0;
        bool capHit = false;
        var failures = new List<string>();

        var freelist = ScanFreelist(mainDbPath, pageSize, pageCount, freelistTrunk, cells, ref skippedOverflow, maxRecords, ref capHit, failures);
        if (!capHit)
            ScanAllocatedPageFreeSpace(mainDbPath, pageSize, pageCount, cells, ref skippedOverflow, maxRecords, ref capHit, failures);

        var journalPath = mainDbPath + "-journal";
        var journal = ScanJournal(journalPath, pageSize, pageCount, cells, ref skippedOverflow, maxRecords, ref capHit);

        var walPath = mainDbPath + "-wal";
        var wal = ScanWal(walPath, cells, ref skippedOverflow, maxRecords, ref capHit);

        var freeSpaceFailure = failures.Count > 0 ? string.Join(" | ", failures) : null;

        return new ScanOutcome(cells, skippedOverflow, capHit, true, freeSpaceFailure, freelist, journal, wal);
    }

    // ---- Main-DB free space: freelist leaf pages -------------------------------------------
    private static FreelistMeasurement ScanFreelist(
        string mainDbPath, int pageSize, long pageCount, long freelistTrunk,
        List<SqliteRecoveredCell> cells, ref int skippedOverflow, int maxRecords, ref bool capHit, List<string> failures)
    {
        if (freelistTrunk <= 0 || freelistTrunk > pageCount)
            return new FreelistMeasurement(0, 0);

        int leafCount = 0, nonZeroLeafCount = 0;
        try
        {
            using var stream = OpenReadOnly(mainDbPath);
            var trunkBuffer = new byte[pageSize];
            var leafBuffer = new byte[pageSize];
            var visited = new HashSet<long>();
            long trunk = freelistTrunk;

            while (trunk > 0 && trunk <= pageCount && visited.Add(trunk) && visited.Count <= MaxFreelistTrunkPages)
            {
                if (!TryReadPage(stream, trunk, pageSize, trunkBuffer))
                    break;

                long nextTrunk = ReadUInt32BE(trunkBuffer, 0);
                long declaredLeaves = ReadUInt32BE(trunkBuffer, 4);
                int maxEntries = (pageSize - 8) / 4;
                long entries = Math.Min(Math.Max(declaredLeaves, 0), maxEntries);

                for (long i = 0; i < entries; i++)
                {
                    int off = 8 + (int)(4 * i);
                    if (off + 4 > trunkBuffer.Length)
                        break;
                    long leafPgno = ReadUInt32BE(trunkBuffer, off);
                    if (leafPgno < 1 || leafPgno > pageCount || leafPgno == trunk)
                        continue;
                    if (!TryReadPage(stream, leafPgno, pageSize, leafBuffer))
                        continue;

                    leafCount++;
                    if (IsAllZero(leafBuffer))
                        continue;
                    nonZeroLeafCount++;

                    if (cells.Count >= maxRecords)
                    {
                        capHit = true;
                        continue;
                    }
                    TryDecodeTableLeafPage(leafBuffer, leafPgno, isPage1: false, SqliteRecoverySource.Freelist, null,
                        cells, ref skippedOverflow, maxRecords);
                }
                trunk = nextTrunk;
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            failures.Add($"freelist walk: {ex.GetType().Name}: {ex.Message}");
        }

        return new FreelistMeasurement(leafCount, nonZeroLeafCount);
    }

    // ---- Main-DB free space: per-allocated-page freeblock chain + cell-ptr/content gap ------
    private static void ScanAllocatedPageFreeSpace(
        string mainDbPath, int pageSize, long pageCount,
        List<SqliteRecoveredCell> cells, ref int skippedOverflow, int maxRecords, ref bool capHit, List<string> failures)
    {
        try
        {
            using var stream = OpenReadOnly(mainDbPath);
            var buffer = new byte[pageSize];
            long budgetPages = Math.Min(pageCount, MaxAllocatedPagesScanned);

            for (long pgno = 1; pgno <= budgetPages; pgno++)
            {
                if (cells.Count >= maxRecords)
                {
                    capHit = true;
                    return;
                }
                if (!TryReadPage(stream, pgno, pageSize, buffer))
                    continue;

                int hdrOff = pgno == 1 ? 100 : 0;
                if (buffer.Length < hdrOff + 8 || buffer[hdrOff] != 0x0d)
                    continue;

                int ncells = (buffer[hdrOff + 3] << 8) | buffer[hdrOff + 4];
                int firstFreeblock = (buffer[hdrOff + 1] << 8) | buffer[hdrOff + 2];
                int cellContentStart = (buffer[hdrOff + 5] << 8) | buffer[hdrOff + 6];
                if (cellContentStart == 0) cellContentStart = 65536;

                var seenFreeblocks = new HashSet<int>();
                int freeblock = firstFreeblock;
                while (freeblock != 0 && freeblock + 4 <= buffer.Length && seenFreeblocks.Add(freeblock))
                {
                    int nextFreeblock = (buffer[freeblock] << 8) | buffer[freeblock + 1];
                    int freeblockSize = (buffer[freeblock + 2] << 8) | buffer[freeblock + 3];
                    int candidateStart = freeblock + 4;

                    if (freeblockSize > 4 && candidateStart < buffer.Length)
                        TryAddHeuristicCell(buffer, candidateStart, pgno, SqliteRecoverySource.Freeblock, cells, ref skippedOverflow);

                    freeblock = nextFreeblock;
                    if (cells.Count >= maxRecords)
                    {
                        capHit = true;
                        return;
                    }
                }

                int ptrArrayEnd = hdrOff + 8 + 2 * ncells;
                if (cellContentStart > ptrArrayEnd && ptrArrayEnd < buffer.Length)
                    TryAddHeuristicCell(buffer, ptrArrayEnd, pgno, SqliteRecoverySource.PageGap, cells, ref skippedOverflow);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            failures.Add($"free-space walk: {ex.GetType().Name}: {ex.Message}");
        }
    }

    private static void TryAddHeuristicCell(
        byte[] page, int cellStart, long pageNumber, SqliteRecoverySource source,
        List<SqliteRecoveredCell> cells, ref int skippedOverflow)
    {
        var result = TryDecodeCell(page, cellStart, out var rowId, out var values);
        if (result == CellDecodeResult.Ok)
            cells.Add(new SqliteRecoveredCell(rowId, values!, source, pageNumber, null));
        else if (result == CellDecodeResult.Overflow)
            skippedOverflow++;
    }

    // ---- Rollback journal pre-images --------------------------------------------------------
    private static JournalMeasurement ScanJournal(
        string journalPath, int pageSize, long pageCount,
        List<SqliteRecoveredCell> cells, ref int skippedOverflow, int maxRecords, ref bool capHit)
    {
        if (!File.Exists(journalPath))
            return new JournalMeasurement(false, 0, 0, 0);

        long size = SafeLength(journalPath);
        if (size == 0)
            return new JournalMeasurement(true, 0, 0, 0);

        byte[] bytes;
        try
        {
            using var stream = OpenReadOnly(journalPath);
            bytes = BoundedFileReader.ReadAllBytesCapped(stream, MaxJournalOrWalBytes);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
        {
            return new JournalMeasurement(true, size, 0, 0, $"{ex.GetType().Name}: {ex.Message}");
        }

        int stride = 4 + pageSize + 4;
        int offset = 512;
        int decoded = 0, outOfRange = 0;

        while (offset + stride <= bytes.Length)
        {
            long pgno = ReadUInt32BE(bytes, offset);
            if (pgno < 1 || pgno > pageCount)
            {
                outOfRange++;
                offset += stride;
                continue;
            }

            if (cells.Count >= maxRecords)
            {
                capHit = true;
                break;
            }

            var image = bytes.AsSpan(offset + 4, pageSize).ToArray();
            if (TryDecodeTableLeafPage(image, pgno, isPage1: pgno == 1, SqliteRecoverySource.Journal, null,
                    cells, ref skippedOverflow, maxRecords))
                decoded++;

            offset += stride;
        }

        return new JournalMeasurement(true, size, decoded, outOfRange);
    }

    // ---- WAL frame page images ---------------------------------------------------------------
    private static WalMeasurement ScanWal(
        string walPath, List<SqliteRecoveredCell> cells, ref int skippedOverflow, int maxRecords, ref bool capHit)
    {
        if (!File.Exists(walPath))
            return new WalMeasurement(false, 0, 0, 0);

        long size = SafeLength(walPath);
        if (size < 32)
            return new WalMeasurement(true, size, 0, 0);

        byte[] bytes;
        try
        {
            using var stream = OpenReadOnly(walPath);
            bytes = BoundedFileReader.ReadAllBytesCapped(stream, MaxJournalOrWalBytes);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
        {
            return new WalMeasurement(true, size, 0, 0, $"{ex.GetType().Name}: {ex.Message}");
        }

        long magic = ReadUInt32BE(bytes, 0);
        if (magic != 0x377f0682 && magic != 0x377f0683)
            return new WalMeasurement(true, size, 0, 0);

        int walPageSize = (int)ReadUInt32BE(bytes, 8);
        if (walPageSize < 512 || walPageSize > 65536)
            return new WalMeasurement(true, size, 0, 0);

        var generations = new List<(long Salt1, long Salt2)> { (ReadUInt32BE(bytes, 16), ReadUInt32BE(bytes, 20)) };
        int stride = 24 + walPageSize;
        int offset = 32;
        int decoded = 0;

        while (offset + stride <= bytes.Length)
        {
            if (cells.Count >= maxRecords)
            {
                capHit = true;
                break;
            }

            long pgno = ReadUInt32BE(bytes, offset);
            long salt1 = ReadUInt32BE(bytes, offset + 8);
            long salt2 = ReadUInt32BE(bytes, offset + 12);

            int genIndex = generations.FindIndex(g => g.Salt1 == salt1 && g.Salt2 == salt2);
            if (genIndex < 0)
            {
                generations.Add((salt1, salt2));
                genIndex = generations.Count - 1;
            }

            if (pgno >= 1)
            {
                var image = bytes.AsSpan(offset + 24, walPageSize).ToArray();
                if (TryDecodeTableLeafPage(image, pgno, isPage1: pgno == 1, SqliteRecoverySource.Wal, genIndex,
                        cells, ref skippedOverflow, maxRecords))
                    decoded++;
            }

            offset += stride;
        }

        return new WalMeasurement(true, size, decoded, generations.Count);
    }

    // ---- Table-leaf (0x0d) page decode, authoritative cell-pointer-array walk ---------------
    private static bool TryDecodeTableLeafPage(
        byte[] page, long pageNumber, bool isPage1, SqliteRecoverySource source, int? walSaltGeneration,
        List<SqliteRecoveredCell> cells, ref int skippedOverflow, int maxRecords)
    {
        int hdrOff = isPage1 ? 100 : 0;
        if (page.Length < hdrOff + 8 || page[hdrOff] != 0x0d)
            return false;

        int ncells = (page[hdrOff + 3] << 8) | page[hdrOff + 4];
        int ptrArrayStart = hdrOff + 8;

        for (int i = 0; i < ncells; i++)
        {
            if (cells.Count >= maxRecords)
                return true;

            int ptrLoc = ptrArrayStart + 2 * i;
            if (ptrLoc + 2 > page.Length)
                break;

            int cellStart = (page[ptrLoc] << 8) | page[ptrLoc + 1];
            if (cellStart <= 0 || cellStart >= page.Length)
                continue;

            var result = TryDecodeCell(page, cellStart, out var rowId, out var values);
            if (result == CellDecodeResult.Ok)
                cells.Add(new SqliteRecoveredCell(rowId, values!, source, pageNumber, walSaltGeneration));
            else if (result == CellDecodeResult.Overflow)
                skippedOverflow++;
        }

        return true;
    }

    private enum CellDecodeResult { Ok, Overflow, Invalid }

    /// <summary>Decodes one table-leaf cell starting at <paramref name="cellStart"/>: payload-length
    /// varint, rowid varint, record header (header-size varint + serial-type varints), then the
    /// column bodies. Overflow cells (payload larger than this page's local-storage limit) are
    /// reported as <see cref="CellDecodeResult.Overflow"/> and never partially read.</summary>
    private static CellDecodeResult TryDecodeCell(byte[] page, int cellStart, out long rowId, out List<SqliteValue>? values)
    {
        rowId = 0;
        values = null;
        int pos = cellStart;

        if (!TryReadVarint(page, pos, out long payloadLength, out int n1) || payloadLength < 0)
            return CellDecodeResult.Invalid;
        pos += n1;

        if (!TryReadVarint(page, pos, out long rid, out int n2))
            return CellDecodeResult.Invalid;
        pos += n2;
        rowId = rid;

        int usableSize = page.Length;
        int maxLocal = usableSize - 35;
        if (maxLocal < 0)
            return CellDecodeResult.Invalid;

        if (payloadLength > maxLocal)
            return CellDecodeResult.Overflow;

        int localSize = (int)payloadLength;
        int payloadStart = pos;
        int payloadEnd = payloadStart + localSize;
        if (payloadEnd < payloadStart || payloadEnd > page.Length)
            return CellDecodeResult.Invalid;

        if (!TryReadVarint(page, payloadStart, out long headerSize, out int hn) || headerSize < hn)
            return CellDecodeResult.Invalid;
        int headerEnd = payloadStart + (int)headerSize;
        if (headerEnd < payloadStart || headerEnd > payloadEnd)
            return CellDecodeResult.Invalid;

        var serialTypes = new List<long>();
        int hpos = payloadStart + hn;
        while (hpos < headerEnd)
        {
            if (!TryReadVarint(page, hpos, out long serialType, out int sn))
                return CellDecodeResult.Invalid;
            serialTypes.Add(serialType);
            hpos += sn;
        }
        if (hpos != headerEnd || serialTypes.Count == 0)
            return CellDecodeResult.Invalid;

        var vals = new List<SqliteValue>(serialTypes.Count);
        int dpos = headerEnd;
        foreach (var serialType in serialTypes)
        {
            if (!TryReadSerialValue(page, dpos, serialType, payloadEnd, out var value, out int len))
                return CellDecodeResult.Invalid;
            vals.Add(value);
            dpos += len;
        }
        if (dpos != payloadEnd)
            return CellDecodeResult.Invalid;

        values = vals;
        return CellDecodeResult.Ok;
    }

    private static bool TryReadSerialValue(byte[] page, int offset, long serialType, int payloadEnd, out SqliteValue value, out int length)
    {
        value = SqliteValue.Null;
        switch (serialType)
        {
            case 0: length = 0; return true;
            case 1: length = 1; return TryReadInt(page, offset, length, payloadEnd, out value);
            case 2: length = 2; return TryReadInt(page, offset, length, payloadEnd, out value);
            case 3: length = 3; return TryReadInt(page, offset, length, payloadEnd, out value);
            case 4: length = 4; return TryReadInt(page, offset, length, payloadEnd, out value);
            case 5: length = 6; return TryReadInt(page, offset, length, payloadEnd, out value);
            case 6: length = 8; return TryReadInt(page, offset, length, payloadEnd, out value);
            case 7:
                length = 8;
                if (offset + length > payloadEnd || offset + length > page.Length) { length = 0; return false; }
                long bits = 0;
                for (int i = 0; i < 8; i++) bits = (bits << 8) | page[offset + i];
                value = SqliteValue.Float(BitConverter.Int64BitsToDouble(bits));
                return true;
            case 8: length = 0; value = SqliteValue.Integer(0); return true;
            case 9: length = 0; value = SqliteValue.Integer(1); return true;
            default:
                if (serialType < 12) { length = 0; return false; }
                if (serialType % 2 == 0)
                {
                    length = (int)((serialType - 12) / 2);
                    if (length < 0 || offset + length > payloadEnd || offset + length > page.Length) { length = 0; return false; }
                    value = SqliteValue.Blob(page.AsSpan(offset, length).ToArray());
                    return true;
                }
                else
                {
                    length = (int)((serialType - 13) / 2);
                    if (length < 0 || offset + length > payloadEnd || offset + length > page.Length) { length = 0; return false; }
                    value = SqliteValue.Text(System.Text.Encoding.UTF8.GetString(page, offset, length));
                    return true;
                }
        }
    }

    private static bool TryReadInt(byte[] page, int offset, int length, int payloadEnd, out SqliteValue value)
    {
        value = SqliteValue.Null;
        if (offset + length > payloadEnd || offset + length > page.Length)
            return false;
        long v = 0;
        for (int i = 0; i < length; i++)
            v = (v << 8) | page[offset + i];
        int shift = 64 - length * 8;
        value = SqliteValue.Integer((v << shift) >> shift);
        return true;
    }

    private static bool TryReadVarint(byte[] buf, int offset, out long value, out int length)
    {
        value = 0;
        length = 0;
        if (offset < 0)
            return false;
        for (int i = 0; i < 9; i++)
        {
            if (offset + i >= buf.Length)
                return false;
            byte b = buf[offset + i];
            if (i == 8)
            {
                value = (value << 8) | b;
                length = 9;
                return true;
            }
            value = (value << 7) | (uint)(b & 0x7f);
            if ((b & 0x80) == 0)
            {
                length = i + 1;
                return true;
            }
        }
        return false;
    }

    private static bool TryReadPage(FileStream stream, long pageNumber, int pageSize, byte[] buffer)
    {
        long offset = (pageNumber - 1) * (long)pageSize;
        if (offset < 0 || offset + pageSize > stream.Length)
            return false;
        stream.Seek(offset, SeekOrigin.Begin);
        int total = 0;
        while (total < pageSize)
        {
            int n = stream.Read(buffer, total, pageSize - total);
            if (n == 0)
                return false;
            total += n;
        }
        return true;
    }

    private static bool IsAllZero(byte[] buf)
    {
        foreach (var b in buf)
            if (b != 0)
                return false;
        return true;
    }

    private static long ReadUInt32BE(byte[] buf, int offset) =>
        ((long)buf[offset] << 24) | ((long)buf[offset + 1] << 16) | ((long)buf[offset + 2] << 8) | buf[offset + 3];

    private static FileStream OpenReadOnly(string path) =>
        new(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);

    private static long SafeLength(string path)
    {
        try { return new FileInfo(path).Length; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return 0; }
    }

    private const string IncognitoStatement =
        "Private/incognito browsing sessions use an in-memory database and leave nothing in this " +
        "on-disk store regardless of Lab Mode — this measurement covers only the persistent, " +
        "on-disk profile store.";

    /// <summary>
    /// Shared measured-disclosure fields for the Lab-Mode "Recoverability Disclosure" fact (§4 of
    /// the A7 brief) — freelist zero/non-zero counts (the secure_delete tell), journal/wal
    /// presence + size, and recovered-row counts per source. Every collector wraps this into its
    /// own <see cref="Fact"/> with its own module id / sub-artifact name / browser+profile labels.
    ///
    /// A read failure (locked file, TCC denial, corrupt header) is reported as "could not read
    /// this store: &lt;reason&gt;" and every freelist/journal/wal number is OMITTED rather than
    /// printed as a measured zero — a failure must never render indistinguishably from a genuine
    /// "nothing recoverable" result (this is what a real-host probe against a locked Brave
    /// "History" caught: the old code emitted freelist_leaf_pages=0/journal_present=false exactly
    /// as it would for a real empty result).
    /// </summary>
    public static Dictionary<string, string?> BuildMeasuredDisclosureFields(
        string browserFamily, string profile, ScanOutcome outcome,
        IReadOnlyDictionary<SqliteRecoverySource, int> matchedCountsBySource)
    {
        var fields = new Dictionary<string, string?>
        {
            ["browser_family"] = browserFamily,
            ["profile"] = profile,
        };

        if (!outcome.MainDbPresent)
        {
            fields["statement"] = "No on-disk store exists for this profile — nothing to measure.";
            return fields;
        }

        if (outcome.FailureReason is { } totalFailure &&
            outcome.Freelist == EmptyFreelist && outcome.Journal == EmptyJournal && outcome.Wal == EmptyWal)
        {
            fields["read_failed"] = "true";
            fields["statement"] = $"Could not read this store: {totalFailure}. Freelist/journal/WAL were NOT " +
                                   "measured and this must not be read as a zero-recovery result — it is an " +
                                   "unresolved read failure, not evidence of an absence of deleted data.";
            return fields;
        }

        var freelist = outcome.Freelist;
        string freelistStatement = freelist.LeafPageCount == 0
            ? "main DB currently has 0 freelist pages (no free space to inspect) — this establishes no evidence " +
              "either way about whether this store zeroes freed pages."
            : freelist.NonZeroLeafPageCount == 0
                ? $"{freelist.LeafPageCount:N0} freelist leaf page(s) inspected, all {freelist.LeafPageCount:N0} had a fully " +
                  "zeroed body — this store zeroes freed pages (PRAGMA secure_delete or equivalent); no in-DB deleted rows " +
                  "are recoverable from the freelist for this profile."
                : $"{freelist.LeafPageCount:N0} freelist leaf page(s) inspected, {freelist.NonZeroLeafPageCount:N0} retained " +
                  "non-zero byte content (secure_delete appears OFF for this profile) and were decoded for candidate rows.";

        string secureDeleteInferred = freelist.LeafPageCount == 0
            ? "unknown"
            : freelist.NonZeroLeafPageCount == 0 ? "true" : "false";

        fields["freelist_leaf_pages"] = freelist.LeafPageCount.ToString();
        fields["freelist_leaf_pages_nonzero"] = freelist.NonZeroLeafPageCount.ToString();
        fields["secure_delete_inferred_active"] = secureDeleteInferred;
        fields["freelist_statement"] = freelistStatement;
        if (outcome.FailureReason is { } partialFailure)
            fields["partial_read_failure"] = partialFailure;

        fields["journal_present"] = outcome.Journal.Present.ToString();
        if (outcome.Journal.ReadFailure is { } journalFailure)
        {
            fields["journal_read_failed"] = "true";
            fields["journal_read_failure_reason"] = journalFailure;
        }
        else
        {
            fields["journal_size_bytes"] = outcome.Journal.SizeBytes.ToString();
            fields["journal_page_images_decoded"] = outcome.Journal.PageImagesDecoded.ToString();
        }

        fields["wal_present"] = outcome.Wal.Present.ToString();
        if (outcome.Wal.ReadFailure is { } walFailure)
        {
            fields["wal_read_failed"] = "true";
            fields["wal_read_failure_reason"] = walFailure;
        }
        else
        {
            fields["wal_size_bytes"] = outcome.Wal.SizeBytes.ToString();
            fields["wal_frames_decoded"] = outcome.Wal.FramesDecoded.ToString();
            fields["wal_salt_generations_seen"] = outcome.Wal.SaltGenerations.ToString();
        }

        fields["rows_matched_journal"] = matchedCountsBySource.GetValueOrDefault(SqliteRecoverySource.Journal).ToString();
        fields["rows_matched_wal"] = matchedCountsBySource.GetValueOrDefault(SqliteRecoverySource.Wal).ToString();
        fields["rows_matched_freelist"] = matchedCountsBySource.GetValueOrDefault(SqliteRecoverySource.Freelist).ToString();
        fields["rows_matched_freeblock"] = matchedCountsBySource.GetValueOrDefault(SqliteRecoverySource.Freeblock).ToString();
        fields["rows_matched_page_gap"] = matchedCountsBySource.GetValueOrDefault(SqliteRecoverySource.PageGap).ToString();
        fields["skipped_overflow_cells"] = outcome.SkippedOverflowCells.ToString();
        fields["scan_capped"] = outcome.RecordCapHit.ToString();
        fields["statement"] = IncognitoStatement;
        return fields;
    }

    /// <summary>Fix 2 companion: mirrors the "could not read this store" disclosure into the
    /// footprint log so a read failure is visible there too, not only inside the fact fields.
    /// A no-op when the store is simply absent or was read successfully.</summary>
    public static void RecordFailureFootprint(
        FootprintLog footprint, string moduleId, string subArtifact, string browserFamily, string profile, ScanOutcome outcome)
    {
        if (outcome.MainDbPresent && outcome.FailureReason is { } reason)
            footprint.Record(FootprintKind.Other, moduleId,
                $"{subArtifact} ({browserFamily}, {profile}): deleted-record recovery could not read this store — {reason}");

        if (outcome.Journal.Present && outcome.Journal.ReadFailure is { } journalReason)
            footprint.Record(FootprintKind.Other, moduleId,
                $"{subArtifact} ({browserFamily}, {profile}): rollback journal exists but could not be read — {journalReason}");

        if (outcome.Wal.Present && outcome.Wal.ReadFailure is { } walReason)
            footprint.Record(FootprintKind.Other, moduleId,
                $"{subArtifact} ({browserFamily}, {profile}): WAL exists but could not be read — {walReason}");
    }
}
