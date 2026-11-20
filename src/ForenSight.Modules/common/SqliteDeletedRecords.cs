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

/// <summary>One candidate row recovered from a table-leaf (0x0d) page image. <c>RowIdKnown</c> is
/// true ONLY when an authoritative cell-pointer walk produced the cell — journal, WAL and freelist
/// page images. Anything found by scanning free space (freeblock chains, cell-pointer/content gaps)
/// is inferred: no cell pointer vouches for where the record starts, so even a rowid that decodes
/// cleanly there may be bytes that were never a rowid. Those carry <c>RowIdKnown = false</c>, are
/// deduped on content rather than identity, and must be reported as inferred. Schema matching
/// (does this look like a known history table?) is deliberately NOT done here — every browser
/// collector owns its own column-shape check against its own schema, over the same raw cells.</summary>
internal sealed record SqliteRecoveredCell(
    long RowId,
    IReadOnlyList<SqliteValue> Values,
    SqliteRecoverySource Source,
    long PageNumber,
    int? WalSaltGeneration,
    bool RowIdKnown = true);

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
    internal const long MaxJournalOrWalBytes = 128L * 1024 * 1024;
    // Raised from 65,536 (256 MB at 4 KB): the scan is raw sequential reads, so 4 GB of pages costs seconds; past it the shortfall is disclosed.
    public const long DefaultMaxAllocatedPages = 1_048_576;
    private const int MaxFreelistTrunkPages = 4_000;

    public sealed record FreelistMeasurement(int LeafPageCount, int NonZeroLeafPageCount, bool NotScanned = false);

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
    /// advisory Unix flock (fixed via System.IO.DisableFileLocking, which the runtime consults only in
    /// the Unix FileStream implementation — on Windows it is inert and Win32 share modes govern), and the old code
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
        WalMeasurement Wal,
        int UndecodableCells = 0,
        string? PageBudgetNote = null);

    private static readonly FreelistMeasurement EmptyFreelist = new(0, 0);
    private static readonly FreelistMeasurement NotReachedFreelist = new(0, 0, NotScanned: true);
    private const int MinResyncRecordBytes = 6;
    private const int MaxRecordColumns = 2_000;
    private const int MaxCellPointersPerPage = 4_096;
    private const int MaxResyncDecodeAttempts = 8_192;
    private const int MaxResyncHeaderBytes = 64;
    private const int MinResyncColumns = 3;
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
    public static ScanOutcome Scan(string mainDbPath, CancellationToken ct, int maxRecords = DefaultMaxRecords, long maxPages = DefaultMaxAllocatedPages)
    {
        try
        {
            return ScanCore(mainDbPath, maxRecords, maxPages, ct);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return FailureOutcome($"{ex.GetType().Name}: {ex.Message}");
        }
    }

    private static ScanOutcome ScanCore(string mainDbPath, int maxRecords, long maxPages, CancellationToken ct)
    {
        if (!File.Exists(mainDbPath))
            return NotPresentOutcome;

        byte[] header = new byte[100];
        try
        {
            using var headerStream = OpenReadOnly(mainDbPath);
            if (headerStream.Length < 100)
                return FailureOutcome($"main DB is only {headerStream.Length} byte{(headerStream.Length == 1 ? "" : "s")} — too small to contain a valid SQLite header.");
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
        // A hostile header can declare more pages than the file holds; never walk past the file.
        long pageCount = declaredPageCount > 0 ? Math.Min(declaredPageCount, fileLength / pageSize) : fileLength / pageSize;
        if (pageCount <= 0)
            return FailureOutcome("could not determine the main DB's page count.");

        long freelistTrunk = ReadUInt32BE(header, 32);

        var cells = new List<SqliteRecoveredCell>();
        int skippedOverflow = 0;
        int undecodable = 0;
        bool capHit = false;
        var failures = new List<string>();

        var journalPath = mainDbPath + "-journal";
        var journal = ScanJournal(journalPath, pageSize, pageCount, cells, ref skippedOverflow, ref undecodable, maxRecords, ref capHit, ct);

        var walPath = mainDbPath + "-wal";
        var wal = ScanWal(walPath, cells, ref skippedOverflow, ref undecodable, maxRecords, ref capHit, ct);

        var notReached = new List<string>();
        string? pageBudgetNote = null;

        FreelistMeasurement freelist;
        if (capHit)
        {
            freelist = NotReachedFreelist;
            notReached.Add("freelist leaf pages");
            notReached.Add("freeblock chains and cell-pointer/content gaps of allocated pages");
        }
        else
        {
            freelist = ScanFreelist(mainDbPath, pageSize, pageCount, freelistTrunk, cells, ref skippedOverflow, ref undecodable, maxRecords, ref capHit, failures, ct);
            if (capHit)
                notReached.Add("freeblock chains and cell-pointer/content gaps of allocated pages");
            else
                ScanAllocatedPageFreeSpace(mainDbPath, pageSize, pageCount, cells, ref skippedOverflow, ref undecodable, maxRecords, ref capHit, failures, ref pageBudgetNote, maxPages, ct);
        }

        if (notReached.Count > 0)
            failures.Add($"the {maxRecords:N0}-record scan cap was reached while decoding the rollback journal and WAL, " +
                         $"so these sources were not scanned at all and their zero counts are not measurements: " +
                         $"{string.Join("; ", notReached)}");

        var freeSpaceFailure = failures.Count > 0 ? string.Join(" | ", failures) : null;

        return new ScanOutcome(cells, skippedOverflow, capHit, true, freeSpaceFailure, freelist, journal, wal, undecodable, pageBudgetNote);
    }

    // ---- Main-DB free space: freelist leaf pages -------------------------------------------
    private static FreelistMeasurement ScanFreelist(
        string mainDbPath, int pageSize, long pageCount, long freelistTrunk,
        List<SqliteRecoveredCell> cells, ref int skippedOverflow, ref int undecodable, int maxRecords, ref bool capHit, List<string> failures, CancellationToken ct)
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
                ct.ThrowIfCancellationRequested();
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
                        cells, ref skippedOverflow, ref undecodable, maxRecords);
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
        List<SqliteRecoveredCell> cells, ref int skippedOverflow, ref int undecodable, int maxRecords, ref bool capHit, List<string> failures, ref string? pageBudgetNote, long maxPages, CancellationToken ct)
    {
        try
        {
            using var stream = OpenReadOnly(mainDbPath);
            var buffer = new byte[pageSize];
            long budgetPages = Math.Min(pageCount, maxPages);
            if (budgetPages < pageCount)
                pageBudgetNote = $"scanned {budgetPages:N0} of {pageCount:N0} pages for freeblocks and page gaps (budget reached) — deleted records in the remaining pages were not examined";

            for (long pgno = 1; pgno <= budgetPages; pgno++)
            {
                ct.ThrowIfCancellationRequested();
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
                    int freeblockEnd = freeblockSize > 4 && freeblock + freeblockSize <= buffer.Length
                        ? freeblock + freeblockSize
                        : buffer.Length;

                    if (freeblockSize > 4 && candidateStart < buffer.Length)
                        ResyncRecords(buffer, candidateStart, freeblockEnd, pgno, SqliteRecoverySource.Freeblock, cells, maxRecords);

                    freeblock = nextFreeblock;
                    if (cells.Count >= maxRecords)
                    {
                        capHit = true;
                        return;
                    }
                }

                int ptrArrayEnd = hdrOff + 8 + 2 * ncells;
                int gapEnd = Math.Min(cellContentStart, buffer.Length);
                if (gapEnd > ptrArrayEnd && ptrArrayEnd < buffer.Length)
                    ResyncRecords(buffer, ptrArrayEnd, gapEnd, pgno, SqliteRecoverySource.PageGap, cells, maxRecords);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            failures.Add($"free-space walk: {ex.GetType().Name}: {ex.Message}");
        }
    }

    // ---- Rollback journal pre-images --------------------------------------------------------
    private static JournalMeasurement ScanJournal(
        string journalPath, int pageSize, long pageCount,
        List<SqliteRecoveredCell> cells, ref int skippedOverflow, ref int undecodable, int maxRecords, ref bool capHit, CancellationToken ct)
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

        int journalPageSize = pageSize;
        int headerBytes = 512;
        if (bytes.Length >= 28 &&
            bytes[0] == 0xd9 && bytes[1] == 0xd5 && bytes[2] == 0x05 && bytes[3] == 0xf9 &&
            bytes[4] == 0x20 && bytes[5] == 0xa1 && bytes[6] == 0x63 && bytes[7] == 0xd7)
        {
            long declaredSector = ReadUInt32BE(bytes, 20);
            long declaredPageSize = ReadUInt32BE(bytes, 24);
            if (declaredSector >= 512 && declaredSector <= 65536 && (declaredSector & (declaredSector - 1)) == 0)
                headerBytes = (int)declaredSector;
            if (declaredPageSize >= 512 && declaredPageSize <= 65536 && (declaredPageSize & (declaredPageSize - 1)) == 0)
                journalPageSize = (int)declaredPageSize;
        }

        int stride = 4 + journalPageSize + 4;
        int offset = headerBytes;
        int decoded = 0, outOfRange = 0;
        var image = new byte[journalPageSize];   // one page buffer for every frame; decoded cells copy their values out

        while (offset + stride <= bytes.Length)
        {
            ct.ThrowIfCancellationRequested();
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

            bytes.AsSpan(offset + 4, journalPageSize).CopyTo(image);
            if (TryDecodeTableLeafPage(image, pgno, isPage1: pgno == 1, SqliteRecoverySource.Journal, null,
                    cells, ref skippedOverflow, ref undecodable, maxRecords))
                decoded++;

            offset += stride;
        }

        return new JournalMeasurement(true, size, decoded, outOfRange);
    }

    // ---- WAL frame page images ---------------------------------------------------------------
    private static WalMeasurement ScanWal(
        string walPath, List<SqliteRecoveredCell> cells, ref int skippedOverflow, ref int undecodable, int maxRecords, ref bool capHit, CancellationToken ct)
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

        if (bytes.Length < 32)
            return new WalMeasurement(true, size, 0, 0,
                "the -wal file shrank between the size sample and the read (a live browser checkpoint-truncated it); " +
                "no frames were measured and this is not a zero-recovery result");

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
        var image = new byte[walPageSize];   // one page buffer for every frame; decoded cells copy their values out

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
                bytes.AsSpan(offset + 24, walPageSize).CopyTo(image);
                if (TryDecodeTableLeafPage(image, pgno, isPage1: pgno == 1, SqliteRecoverySource.Wal, genIndex,
                        cells, ref skippedOverflow, ref undecodable, maxRecords))
                    decoded++;
            }

            offset += stride;
        }

        return new WalMeasurement(true, size, decoded, generations.Count);
    }

    // ---- Table-leaf (0x0d) page decode, authoritative cell-pointer-array walk ---------------
    private static bool TryDecodeTableLeafPage(
        byte[] page, long pageNumber, bool isPage1, SqliteRecoverySource source, int? walSaltGeneration,
        List<SqliteRecoveredCell> cells, ref int skippedOverflow, ref int undecodable, int maxRecords)
    {
        int hdrOff = isPage1 ? 100 : 0;
        if (page.Length < hdrOff + 8 || page[hdrOff] != 0x0d)
            return false;

        int ncells = Math.Min((page[hdrOff + 3] << 8) | page[hdrOff + 4], MaxCellPointersPerPage);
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

            var result = TryDecodeCell(page, cellStart, out var rowId, out var values, out _);
            if (result == CellDecodeResult.Ok)
                cells.Add(new SqliteRecoveredCell(rowId, values!, source, pageNumber, walSaltGeneration));
            else if (result == CellDecodeResult.Overflow)
                skippedOverflow++;
            else
                undecodable++;
        }

        return true;
    }

    private enum CellDecodeResult { Ok, Overflow, Invalid }

    /// <summary>
    /// Recovers records from a region of free space that has no surviving cell boundary: a freeblock
    /// (whose own 4-byte [next, size] header physically overwrites the freed cell's payload-length and
    /// rowid varints) and the gap between the cell-pointer array and the cell content area. Because
    /// those leading bytes are destroyed, this decodes the RECORD only — header-size varint, serial
    /// types, column bodies — and never invents a rowid: every cell it produces is marked
    /// <c>RowIdKnown = false</c>, and callers must dedup it on content rather than on rowid.
    ///
    /// A candidate is accepted only on an exact structural fit: the serial-type header must consume
    /// itself precisely, the column bodies must consume the declared payload precisely, and the whole
    /// record must fit inside the free region. Nothing partially-decoded is emitted, which is what
    /// keeps a resynced row an evidentiary claim rather than a guess.
    /// </summary>
    private static void ResyncRecords(
        byte[] page, int regionStart, int regionEnd, long pageNumber, SqliteRecoverySource source,
        List<SqliteRecoveredCell> cells, int maxRecords)
    {
        if (regionStart < 0 || regionEnd > page.Length || regionEnd - regionStart < MinResyncRecordBytes)
            return;

        int offset = regionStart;
        int attempts = 0;
        while (offset < regionEnd - MinResyncRecordBytes && cells.Count < maxRecords)
        {
            if (++attempts > MaxResyncDecodeAttempts)
                return;

            if (TryDecodeCell(page, offset, out long intactRowId, out var intactValues, out int cellConsumed) == CellDecodeResult.Ok &&
                intactRowId > 0 && cellConsumed >= MinResyncRecordBytes && offset + cellConsumed <= regionEnd)
            {
                cells.Add(new SqliteRecoveredCell(intactRowId, intactValues!, source, pageNumber, null, RowIdKnown: false));
                offset += cellConsumed;
            }
            else if (TryDecodeRecordAt(page, offset, regionEnd, page.Length, out var values, out int consumed))
            {
                cells.Add(new SqliteRecoveredCell(0, values!, source, pageNumber, null, RowIdKnown: false));
                offset += consumed;
            }
            else
            {
                offset++;
            }
        }
    }

    /// <summary>Decodes a bare SQLite record (no cell header) at <paramref name="offset"/>, bounded by
    /// <paramref name="regionEnd"/>. Returns false unless the header and the bodies both close exactly.</summary>
    private static bool TryDecodeRecordAt(byte[] page, int offset, int headerLimit, int bodyLimit, out List<SqliteValue>? values, out int consumed)
    {
        values = null;
        consumed = 0;

        if (!TryReadVarint(page, offset, out long headerSize, out int hn) || headerSize < hn || headerSize > MaxResyncHeaderBytes)
            return false;

        int headerEnd = offset + (int)headerSize;
        if (headerEnd <= offset || headerEnd > headerLimit)
            return false;

        var serialTypes = new List<long>();
        int hpos = offset + hn;
        while (hpos < headerEnd)
        {
            if (!TryReadVarint(page, hpos, out long serialType, out int sn) || serialType < 0)
                return false;
            if (serialTypes.Count >= MaxRecordColumns)
                return false;
            serialTypes.Add(serialType);
            hpos += sn;
        }
        if (hpos != headerEnd || serialTypes.Count < MinResyncColumns)
            return false;

        var vals = new List<SqliteValue>(serialTypes.Count);
        int dpos = headerEnd;
        foreach (var serialType in serialTypes)
        {
            if (!TryReadSerialValue(page, dpos, serialType, bodyLimit, out var value, out int len))
                return false;
            vals.Add(value);
            dpos += len;
        }

        if (dpos > bodyLimit)
            return false;

        values = vals;
        consumed = dpos - offset;
        return consumed > 0;
    }

    /// <summary>Decodes one table-leaf cell starting at <paramref name="cellStart"/>: payload-length
    /// varint, rowid varint, record header (header-size varint + serial-type varints), then the
    /// column bodies. Overflow cells (payload larger than this page's local-storage limit) are
    /// reported as <see cref="CellDecodeResult.Overflow"/> and never partially read.</summary>
    private static CellDecodeResult TryDecodeCell(byte[] page, int cellStart, out long rowId, out List<SqliteValue>? values, out int consumed)
    {
        rowId = 0;
        values = null;
        consumed = 0;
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
            if (serialTypes.Count >= MaxRecordColumns)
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
        consumed = payloadEnd - cellStart;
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
                if (offset < 0 || offset > payloadEnd - length || offset > page.Length - length) { length = 0; return false; }
                long bits = 0;
                for (int i = 0; i < 8; i++) bits = (bits << 8) | page[offset + i];
                value = SqliteValue.Float(BitConverter.Int64BitsToDouble(bits));
                return true;
            case 8: length = 0; value = SqliteValue.Integer(0); return true;
            case 9: length = 0; value = SqliteValue.Integer(1); return true;
            default:
                length = 0;
                if (serialType < 12)
                    return false;
                long declared = (serialType - (serialType % 2 == 0 ? 12 : 13)) / 2;
                if (declared < 0 || declared > page.Length)
                    return false;
                int declaredLength = (int)declared;
                if (offset < 0 || offset > payloadEnd - declaredLength || offset > page.Length - declaredLength)
                    return false;
                length = declaredLength;
                value = serialType % 2 == 0
                    ? SqliteValue.Blob(page.AsSpan(offset, length).ToArray())
                    : SqliteValue.Text(System.Text.Encoding.UTF8.GetString(page, offset, length));
                return true;
        }
    }

    private static bool TryReadInt(byte[] page, int offset, int length, int payloadEnd, out SqliteValue value)
    {
        value = SqliteValue.Null;
        if (offset < 0 || length < 0 || offset > payloadEnd - length || offset > page.Length - length)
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

    private static FileStream OpenReadOnly(string path) => UnlockedFileReader.OpenRegular(path);

    private static long SafeLength(string path)
    {
        try { return new FileInfo(path).Length; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return 0; }
    }

    private const string IncognitoStatement =
        "Private/incognito browsing sessions leave no record in this store and cannot be recovered " +
        "from it. Only saved, on-disk browsing data is covered here. This limitation is recorded " +
        "rather than omitted from the report.";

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
    /// <summary>
    /// Runs <paramref name="sqlPrefix"/> (ending at the column an IN-list applies to) against at most
    /// <paramref name="batchSize"/> keys per statement. Recovery dedup only ever needs the live rows
    /// matching the &lt;= <see cref="DefaultMaxRecords"/> candidates it actually recovered, so this
    /// replaces the unbounded whole-table slurp that materialised every URL in a profile's history
    /// (100+ MB on a heavy profile) to answer a question about at most a couple of thousand rows.
    /// </summary>
    public static void QueryByKeys(
        Microsoft.Data.Sqlite.SqliteConnection conn, string sqlPrefix, IReadOnlyList<object> keys,
        Action<Microsoft.Data.Sqlite.SqliteDataReader> onRow, int batchSize = 500)
    {
        for (int start = 0; start < keys.Count; start += batchSize)
        {
            using var cmd = conn.CreateCommand();
            var names = new List<string>();
            for (int j = start; j < Math.Min(start + batchSize, keys.Count); j++)
            {
                var name = "@p" + (j - start);
                names.Add(name);
                cmd.Parameters.AddWithValue(name, keys[j]);
            }
            cmd.CommandText = $"{sqlPrefix} IN ({string.Join(",", names)});";
            using var reader = cmd.ExecuteReader();
            while (reader.Read())
                onRow(reader);
        }
    }

    /// <summary>Disclosure for a profile whose store could not be examined at all — the DB never
    /// opened (TCC/FDA denial, hard lock, missing file) or the recovery pass threw before it could
    /// measure anything. Emitted so that a profile ALWAYS carries a disclosure: an absent section
    /// is indistinguishable from "nothing was deleted", which is the one reading this module must
    /// never permit.</summary>
    public static Dictionary<string, string?> BuildUnexaminedDisclosureFields(
        string browserFamily, string profile, string reason) =>
        new()
        {
            ["browser_family"] = browserFamily,
            ["profile"] = profile,
            ["read_failed"] = "true",
            ["statement"] = $"Deleted-record recovery could not be completed for this profile: {reason}. " +
                             "This store was not examined. This is an unresolved read failure and must not be read as " +
                             "evidence that no deleted browsing history exists. It is recorded here rather than omitted " +
                             "from the report.",
        };

    public static Dictionary<string, string?> BuildMeasuredDisclosureFields(
        string browserFamily, string profile, ScanOutcome outcome,
        IReadOnlyDictionary<SqliteRecoverySource, int> matchedCountsBySource,
        int suppressedAsStillLive = 0)
    {
        var fields = new Dictionary<string, string?>
        {
            ["browser_family"] = browserFamily,
            ["profile"] = profile,
        };

        if (!outcome.MainDbPresent)
        {
            fields["statement"] = "No stored data exists for this profile — there was nothing to examine.";
            return fields;
        }

        if (outcome.FailureReason is { } totalFailure &&
            outcome.Freelist == EmptyFreelist && outcome.Journal == EmptyJournal && outcome.Wal == EmptyWal)
        {
            fields["read_failed"] = "true";
            fields["statement"] = $"This store could not be read: {totalFailure}. It was not examined, " +
                                   "and this must not be read as a zero-recovery result — it is an unresolved read " +
                                   "failure, not evidence that no deleted data exists. It is recorded here rather " +
                                   "than omitted from the report.";
            return fields;
        }

        var freelist = outcome.Freelist;
        if (freelist.NotScanned)
        {
            fields["deleted_data_erased_by_browser"] = "unknown";
            fields["freelist_statement"] = "This profile's free space was not examined since the result limit for the " +
                                            "profile was reached first. No conclusion about deleted rows may be drawn from " +
                                            "its absence. Recorded here rather than omitted from the report.";
        }
        else
        {
        string freelistStatement = freelist.LeafPageCount == 0
            ? "This profile had no free space available to examine. That establishes no evidence either way about " +
              "whether deleted data was retained."
            : freelist.NonZeroLeafPageCount == 0
                ? "This profile is configured to erase deleted data as it is removed, so no deleted rows remain " +
                  "recoverable from its free space. Recorded here rather than omitted from the report."
                : "This profile retains deleted data in its free space, and that space was examined for recoverable rows.";

        string secureDeleteInferred = freelist.LeafPageCount == 0
            ? "unknown"
            : freelist.NonZeroLeafPageCount == 0 ? "true" : "false";

        fields["freelist_leaf_pages"] = freelist.LeafPageCount.ToString();
        fields["freelist_leaf_pages_nonzero"] = freelist.NonZeroLeafPageCount.ToString();
        fields["deleted_data_erased_by_browser"] = secureDeleteInferred;
        fields["freelist_statement"] = freelistStatement;
        }

        if (outcome.FailureReason is { } partialFailure)
            fields["partial_read_failure"] = partialFailure;

        if (outcome.PageBudgetNote is { } budgetNote)
            fields["page_budget_note"] = budgetNote;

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
        fields["rows_matched_but_still_live"] = suppressedAsStillLive.ToString();
        fields["live_comparison_note"] = "A record is only reported as deleted when it is no longer present in the " +
                                          "browser's current data. On a machine that is still running, data changed " +
                                          "during the scan can appear as a deletion. Re-run against a powered-down or " +
                                          "imaged machine when a single record's status is decisive.";
        fields["rows_matched_note"] = "The counts above are candidate records matching this browser's history format; " +
                                       $"{suppressedAsStillLive} were excluded since the record is still present in the browser's " +
                                       "current data and is therefore not a deletion.";
        fields["journal_page_numbers_out_of_range"] = outcome.Journal.PageNumbersOutOfRange.ToString();
        fields["undecodable_cells"] = outcome.UndecodableCells.ToString();
        fields["skipped_overflow_cells"] = outcome.SkippedOverflowCells.ToString();
        fields["scan_capped"] = outcome.RecordCapHit.ToString();
        fields["statement"] = IncognitoStatement;
        return fields;
    }

    /// <summary>One line per scanned store: how long the raw recovery scan took and how much it had to read, so the slow store is identifiable from the footprint alone.</summary>
    public static void RecordScanTiming(
        FootprintLog footprint, string moduleId, string subArtifact, string browserFamily, string profile, ScanOutcome outcome, TimeSpan elapsed) =>
        footprint.Record(FootprintKind.Other, moduleId,
            $"{subArtifact} timing ({browserFamily}, {profile}): raw recovery scan took {elapsed.TotalSeconds:0.0}s — " +
            $"journal {(outcome.Journal.Present ? $"{outcome.Journal.SizeBytes:N0} bytes, {outcome.Journal.PageImagesDecoded:N0} page image{(outcome.Journal.PageImagesDecoded == 1 ? "" : "s")} decoded" : "absent")}, " +
            $"WAL {(outcome.Wal.Present ? $"{outcome.Wal.SizeBytes:N0} bytes, {outcome.Wal.FramesDecoded:N0} frame{(outcome.Wal.FramesDecoded == 1 ? "" : "s")} decoded across {outcome.Wal.SaltGenerations:N0} salt generation{(outcome.Wal.SaltGenerations == 1 ? "" : "s")}" : "absent")}, " +
            $"{outcome.Freelist.LeafPageCount:N0} freelist leaf page{(outcome.Freelist.LeafPageCount == 1 ? "" : "s")}, {outcome.Cells.Count:N0} record{(outcome.Cells.Count == 1 ? "" : "s")} recovered{(outcome.RecordCapHit ? " (record cap hit)" : "")}.");

    /// <summary>Fix 2 companion: mirrors the "could not read this store" disclosure into the
    /// footprint log so a read failure is visible there too, not only inside the fact fields.
    /// A no-op when the store is simply absent or was read successfully.</summary>
    public static void RecordFailureFootprint(
        FootprintLog footprint, string moduleId, string subArtifact, string browserFamily, string profile, ScanOutcome outcome)
    {
        if (outcome.MainDbPresent && outcome.FailureReason is { } reason)
            footprint.Record(FootprintKind.Other, moduleId,
                $"{subArtifact} ({browserFamily}, {profile}): deleted-record recovery could not read this store — {reason}");

        if (outcome.MainDbPresent && outcome.PageBudgetNote is { } budgetNote)
            footprint.Record(FootprintKind.Other, moduleId, $"{subArtifact} ({browserFamily}, {profile}): {budgetNote}");

        if (outcome.Journal.Present && outcome.Journal.ReadFailure is { } journalReason)
            footprint.Record(FootprintKind.Other, moduleId,
                $"{subArtifact} ({browserFamily}, {profile}): rollback journal exists but could not be read — {journalReason}");

        if (outcome.Wal.Present && outcome.Wal.ReadFailure is { } walReason)
            footprint.Record(FootprintKind.Other, moduleId,
                $"{subArtifact} ({browserFamily}, {profile}): WAL exists but could not be read — {walReason}");
    }
}
