using System.Reflection;
using ForenSight.Modules.Common;
using Microsoft.Data.Sqlite;
using Xunit;
using static ForenSight.Tests.Functional.SqlitePageFixtures;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Decoder-level coverage for <c>SqliteDeletedRecords</c> (A7 — browser deleted-history
/// recovery), exercised entirely through hand-built, independently-encoded page images so a
/// regression in the production varint/serial-type/page-layout logic actually fails a test
/// rather than being reasoned about from the source. Every fixture here is synthetic, built by
/// <see cref="SqlitePageFixtures"/> — never real case data.
///
/// Freelist-leaf/journal/WAL page IMAGES are the only page shapes that go through the
/// authoritative cell-pointer-array walk (<c>TryDecodeTableLeafPage</c>) — ordinary allocated
/// pages are only probed for freeblocks/the cell-ptr/content gap (their live cells are already
/// visible via the normal SQL query path, so there is no forensic value in re-decoding them).
/// Tests that need the full-serial-type walk therefore place their crafted cell on a freelist
/// leaf page, exactly as a real "deleted, page-freed" row would be found.
/// </summary>
public sealed class SqliteDeletedRecordsDecoderTests
{
    private const int PageSize = 512;

    [Fact]
    public void Decodes_every_serial_type_0_through_9_and_the_text_blob_N_forms_via_the_authoritative_walk()
    {
        var cell = BuildCell(42,
            NullColumn(),
            Int8(-5),
            Int16(1000),
            Int24(100_000),
            Int32(-100_000_000),
            Int48(123_456_789_012),
            Int64(-123_456_789_012_345),
            Float64(3.14159),
            IntZero(),
            IntOne(),
            Text("Hello"),
            Blob(new byte[] { 0xAB, 0xCD, 0xEF }));

        using var dir = new TempDirectory();
        var dbPath = BuildMainDbWithOneFreelistLeaf(dir.Path, PageSize, new[] { cell });

        var outcome = SqliteDeletedRecords.Scan(dbPath, CancellationToken.None);

        var recovered = Assert.Single(outcome.Cells);
        Assert.Equal(42, recovered.RowId);
        Assert.Equal(SqliteRecoverySource.Freelist, recovered.Source);
        var v = recovered.Values;
        Assert.Equal(12, v.Count);
        Assert.Equal(SqliteValueKind.Null, v[0].Kind);
        Assert.Equal(-5, v[1].AsInteger);
        Assert.Equal(1000, v[2].AsInteger);
        Assert.Equal(100_000, v[3].AsInteger);
        Assert.Equal(-100_000_000, v[4].AsInteger);
        Assert.Equal(123_456_789_012, v[5].AsInteger);
        Assert.Equal(-123_456_789_012_345, v[6].AsInteger);
        Assert.Equal(SqliteValueKind.Float, v[7].Kind);
        Assert.Equal(3.14159, v[7].AsFloat, 10);
        Assert.Equal(SqliteValueKind.Integer, v[8].Kind);
        Assert.Equal(0, v[8].AsInteger);
        Assert.Equal(SqliteValueKind.Integer, v[9].Kind);
        Assert.Equal(1, v[9].AsInteger);
        Assert.Equal(SqliteValueKind.Text, v[10].Kind);
        Assert.Equal("Hello", v[10].AsText);
        Assert.Equal(SqliteValueKind.Blob, v[11].Kind);
        Assert.Equal(new byte[] { 0xAB, 0xCD, 0xEF }, v[11].AsBlob);
    }

    [Fact]
    public void Truncated_page_beyond_actual_file_length_is_skipped_without_throwing_or_fabricating()
    {
        using var dir = new TempDirectory();
        var dbPath = Path.Combine(dir.Path, "History");

        // Header declares 2 pages, but the file physically contains only page 1 — the shape a
        // truncated acquisition/copy or a torn read would produce.
        var header = BuildMainDbHeader(PageSize, pageCount: 2, freelistTrunkPage: 0);
        var page1 = BuildTableLeafPage(PageSize, isPage1: true, cells: Array.Empty<byte[]>());
        var dbBytes = new byte[PageSize];
        Array.Copy(header, 0, dbBytes, 0, 100);
        Array.Copy(page1, 100, dbBytes, 100, PageSize - 100);
        File.WriteAllBytes(dbPath, dbBytes);

        var outcome = SqliteDeletedRecords.Scan(dbPath, CancellationToken.None);

        Assert.True(outcome.MainDbPresent);
        Assert.Null(outcome.FailureReason);
        Assert.Empty(outcome.Cells);
    }

    [Fact]
    public void Cell_pointer_past_end_of_page_is_skipped_without_throwing()
    {
        var validCell = BuildCell(1, Int8(9));
        var page = BuildTableLeafPage(PageSize, isPage1: false, cells: new[] { validCell });

        // Corrupt the sole cell-pointer-array entry (page bytes 8..9 on a non-page-1 leaf) to
        // point far past the end of the page.
        page[8] = 0xFF;
        page[9] = 0xF0;

        using var dir = new TempDirectory();
        var dbPath = BuildMainDbWithOneFreelistLeaf(dir.Path, PageSize, prebuiltLeafPage: page);

        var outcome = SqliteDeletedRecords.Scan(dbPath, CancellationToken.None);

        Assert.Empty(outcome.Cells);
        Assert.Equal(0, outcome.SkippedOverflowCells);
    }

    [Fact]
    public void Payload_length_exceeding_the_page_local_storage_limit_is_counted_as_overflow_not_decoded()
    {
        // A bare (payload_length, rowid) varint pair claiming a payload far larger than this
        // page could ever hold locally — no header/body bytes needed, TryDecodeCell must bail
        // out on the length check before reading anything else.
        var overflowCell = Concat(Varint(9_999), Varint(7));
        var page = BuildTableLeafPage(PageSize, isPage1: false, cells: new[] { overflowCell });

        using var dir = new TempDirectory();
        var dbPath = BuildMainDbWithOneFreelistLeaf(dir.Path, PageSize, prebuiltLeafPage: page);

        var outcome = SqliteDeletedRecords.Scan(dbPath, CancellationToken.None);

        Assert.Empty(outcome.Cells);
        Assert.Equal(1, outcome.SkippedOverflowCells);
    }

    [Fact]
    public void Payload_length_within_local_limit_but_past_page_end_is_dropped_silently_never_thrown_never_counted_as_overflow()
    {
        // payload_length (400) is under maxLocal (pageSize-35=477) so the overflow gate passes,
        // but this "cell" is placed right at the tail of the page with no real payload bytes
        // behind it — payloadStart+400 runs off the end of the page buffer itself. A different,
        // stricter bounds failure than the overflow case above; must still never throw or fabricate.
        var lyingCell = Concat(Varint(400), Varint(1));
        var page = BuildTableLeafPage(PageSize, isPage1: false, cells: new[] { lyingCell });

        using var dir = new TempDirectory();
        var dbPath = BuildMainDbWithOneFreelistLeaf(dir.Path, PageSize, prebuiltLeafPage: page);

        var outcome = SqliteDeletedRecords.Scan(dbPath, CancellationToken.None);

        Assert.Empty(outcome.Cells);
        Assert.Equal(0, outcome.SkippedOverflowCells); // Invalid, not Overflow — a different bounds failure
    }

    [Fact]
    public void Cyclic_freelist_trunk_chain_terminates_instead_of_looping_forever()
    {
        using var dir = new TempDirectory();
        var dbPath = Path.Combine(dir.Path, "History");

        var header = BuildMainDbHeader(PageSize, pageCount: 3, freelistTrunkPage: 2);
        var page1 = BuildTableLeafPage(PageSize, isPage1: true, cells: Array.Empty<byte[]>());
        var page1Combined = new byte[PageSize];
        Array.Copy(header, 0, page1Combined, 0, 100);
        Array.Copy(page1, 100, page1Combined, 100, PageSize - 100);

        // Page 2's trunk points at page 3; page 3's trunk points back at page 2 — a two-page
        // cycle with no leaves declared on either side.
        var page2 = BuildFreelistTrunkPage(PageSize, nextTrunk: 3, leafPageNumbers: Array.Empty<long>());
        var page3 = BuildFreelistTrunkPage(PageSize, nextTrunk: 2, leafPageNumbers: Array.Empty<long>());
        File.WriteAllBytes(dbPath, Concat(page1Combined, page2, page3));

        // If the cycle guard regresses, this call hangs forever rather than throwing — the test
        // itself timing out IS the failure signal, same as the production visited-set guard.
        var outcome = SqliteDeletedRecords.Scan(dbPath, CancellationToken.None);

        Assert.Equal(0, outcome.Freelist.LeafPageCount);
        Assert.Empty(outcome.Cells);
    }

    [Fact]
    public void Journal_walker_derives_page_size_from_the_main_db_walks_stride_4_plus_pagesize_plus_4_from_offset_512_and_counts_out_of_range_pages()
    {
        using var dir = new TempDirectory();
        var dbPath = Path.Combine(dir.Path, "History");
        var journalPath = dbPath + "-journal";

        var header = BuildMainDbHeader(PageSize, pageCount: 1, freelistTrunkPage: 0);
        var page1 = BuildTableLeafPage(PageSize, isPage1: true, cells: Array.Empty<byte[]>());
        var page1Combined = new byte[PageSize];
        Array.Copy(header, 0, page1Combined, 0, 100);
        Array.Copy(page1, 100, page1Combined, 100, PageSize - 100);
        File.WriteAllBytes(dbPath, page1Combined);

        var validCell = BuildCell(7, Int8(1));
        var validPageImage = BuildTableLeafPage(PageSize, isPage1: true, cells: new[] { validCell });
        var garbagePageImage = new byte[PageSize];
        Array.Fill(garbagePageImage, (byte)0xEE);

        var journalBytes = BuildJournalFile(PageSize, new (long, byte[])[]
        {
            (99, garbagePageImage), // pageCount is 1 — page 99 does not exist
            (1, validPageImage),
        });
        File.WriteAllBytes(journalPath, journalBytes);

        var outcome = SqliteDeletedRecords.Scan(dbPath, CancellationToken.None);

        Assert.True(outcome.Journal.Present);
        Assert.Equal(journalBytes.LongLength, outcome.Journal.SizeBytes);
        Assert.Equal(1, outcome.Journal.PageNumbersOutOfRange);
        Assert.Equal(1, outcome.Journal.PageImagesDecoded);
        var journalCells = outcome.Cells.Where(c => c.Source == SqliteRecoverySource.Journal).ToList();
        var recovered = Assert.Single(journalCells);
        Assert.Equal(7, recovered.RowId);
    }

    [Theory]
    [InlineData(WalMagicChecksummed)]
    [InlineData(WalMagicUnchecksummed)]
    public void Wal_walker_decodes_both_magic_variants_and_a_stale_frame_from_a_previous_salt_generation(uint magic)
    {
        using var dir = new TempDirectory();
        var dbPath = Path.Combine(dir.Path, "History");
        var walPath = dbPath + "-wal";

        var header = BuildMainDbHeader(PageSize, pageCount: 1, freelistTrunkPage: 0);
        var page1 = BuildTableLeafPage(PageSize, isPage1: true, cells: Array.Empty<byte[]>());
        var page1Combined = new byte[PageSize];
        Array.Copy(header, 0, page1Combined, 0, 100);
        Array.Copy(page1, 100, page1Combined, 100, PageSize - 100);
        File.WriteAllBytes(dbPath, page1Combined);

        var currentGenCell = BuildCell(1, Int8(11));
        var currentGenImage = BuildTableLeafPage(PageSize, isPage1: true, cells: new[] { currentGenCell });

        var staleGenCell = BuildCell(2, Int8(22));
        var staleGenImage = BuildTableLeafPage(PageSize, isPage1: true, cells: new[] { staleGenCell });

        var walBytes = BuildWalFile(PageSize, magic, headerSalt: (10, 20), frames: new (long, long, long, byte[])[]
        {
            (1, 10, 20, currentGenImage),   // matches the WAL header's own salt generation
            (1, 999, 888, staleGenImage),   // a leftover frame from a DIFFERENT, earlier salt generation
        });
        File.WriteAllBytes(walPath, walBytes);

        var outcome = SqliteDeletedRecords.Scan(dbPath, CancellationToken.None);

        Assert.True(outcome.Wal.Present);
        Assert.Equal(2, outcome.Wal.FramesDecoded);
        Assert.Equal(2, outcome.Wal.SaltGenerations);

        var walCells = outcome.Cells.Where(c => c.Source == SqliteRecoverySource.Wal).ToList();
        Assert.Contains(walCells, c => c.RowId == 1 && c.WalSaltGeneration == 0);
        // The stale-generation frame is still decoded — that is the point of reading the WAL at
        // all (recovering rows not yet checkpointed into the main DB); a checksum/salt hard gate
        // that dropped it would silently throw away exactly the data this feature exists for.
        Assert.Contains(walCells, c => c.RowId == 2 && c.WalSaltGeneration == 1);
    }

    // ---- deleted_data_erased_by_browser tri-state (bug #3) ------------------------------------
    [Fact]
    public void Secure_delete_inferred_is_unknown_when_there_are_zero_freelist_pages_to_inspect()
    {
        var outcome = SyntheticSuccessOutcome(freelist: new(0, 0));
        var fields = SqliteDeletedRecords.BuildMeasuredDisclosureFields("Chrome", "Default", outcome, EmptyMatches());
        Assert.Equal("unknown", fields["deleted_data_erased_by_browser"]);
    }

    [Fact]
    public void Secure_delete_inferred_is_true_only_when_every_inspected_freelist_page_is_fully_zero_bodied()
    {
        var outcome = SyntheticSuccessOutcome(freelist: new(5, 0));
        var fields = SqliteDeletedRecords.BuildMeasuredDisclosureFields("Chrome", "Default", outcome, EmptyMatches());
        Assert.Equal("true", fields["deleted_data_erased_by_browser"]);
    }

    [Fact]
    public void Secure_delete_inferred_is_false_when_a_non_zero_body_was_actually_observed()
    {
        var outcome = SyntheticSuccessOutcome(freelist: new(5, 2));
        var fields = SqliteDeletedRecords.BuildMeasuredDisclosureFields("Chrome", "Default", outcome, EmptyMatches());
        Assert.Equal("false", fields["deleted_data_erased_by_browser"]);
    }

    // ---- tripwire: the decoder must reach REAL recovered content, not merely "not throw" -----
    [Fact]
    public void Tripwire_a_real_deleted_row_is_actually_recovered_from_a_real_sqlite_file()
    {
        // This is the regression class CLAUDE.md's verification gate exists for: a collector
        // that silently stopped reaching real data would pass every "must not throw" test above
        // while returning nothing here. If this test goes green with an empty Cells list, the
        // decoder has regressed to exactly that silent-zero shape.
        //
        // WAL mode, deliberately: a plain rollback-mode DELETE overwrites the first 4 bytes of
        // the freed region with the freeblock's own [next, size] header (SQLite file-format
        // spec), which on a small single-row delete destroys exactly the payload-length/rowid
        // varints a fresh decode needs — confirmed empirically while writing this suite: a
        // rollback-mode version of this exact fixture left ScanAllocatedPageFreeSpace's freeblock
        // heuristic with nothing to decode. Real history stores run in WAL by default, and a
        // deleted row genuinely does survive in an earlier, not-yet-checkpointed frame there —
        // the realistic mechanism this tripwire exercises.
        using var dir = new TempDirectory();
        var dbPath = Path.Combine(dir.Path, "History");

        using var conn = new SqliteConnection($"Data Source={dbPath}");
        conn.Open();
        Exec(conn, "PRAGMA journal_mode=WAL;");
        Exec(conn, "CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, typed_count INTEGER, last_visit_time INTEGER NOT NULL, hidden INTEGER)");
        Exec(conn, "INSERT INTO urls (url, title, visit_count, typed_count, last_visit_time, hidden) VALUES ('https://example.invalid/kept', 'Kept', 1, 0, 13300000000000000, 0)");
        Exec(conn, "INSERT INTO urls (url, title, visit_count, typed_count, last_visit_time, hidden) VALUES ('https://example.invalid/tripwire-target', 'Tripwire Target', 3, 1, 13300000000000001, 0)");
        Exec(conn, "DELETE FROM urls WHERE url = 'https://example.invalid/tripwire-target'");
        Exec(conn, "INSERT INTO urls (url, title, visit_count, typed_count, last_visit_time, hidden) VALUES ('https://example.invalid/also-kept', 'Also Kept', 1, 0, 13300000000000002, 0)");
        // conn stays open: closing it here would auto-checkpoint and collapse the WAL.

        var outcome = SqliteDeletedRecords.Scan(dbPath, CancellationToken.None);

        Assert.NotEmpty(outcome.Cells);
        var foundTheDeletedUrl = outcome.Cells.Any(cell =>
            cell.Values.Any(v => v.Kind == SqliteValueKind.Text && v.AsText == "https://example.invalid/tripwire-target"));
        Assert.True(foundTheDeletedUrl, "the decoder found SOME cells but never the actual deleted row's URL — real recovery is not happening");
    }

    [Fact]
    public void TryDecodeCell_reports_Invalid_never_throws_on_the_audited_wraparound_serial_type_varint()
    {
        var poc = new byte[] { 0x8F, 0xFF, 0xFF, 0xFF, 0x7B };
        var payload = Concat(new byte[] { 0x06 }, poc);
        var cell = Concat(Varint(payload.Length), Varint(99), payload);
        var page = new byte[PageSize];
        cell.CopyTo(page, 0);

        var result = InvokeTryDecodeCell(page, 0);

        Assert.Equal("Invalid", result.ToString());
    }

    [Fact]
    public void TryDecodeCell_never_throws_across_thousands_of_random_byte_pages()
    {
        var rng = new Random(20260811);
        for (var i = 0; i < 20_000; i++)
        {
            var page = new byte[rng.Next(64, 4096)];
            rng.NextBytes(page);
            var cellStart = rng.Next(0, page.Length);
            InvokeTryDecodeCell(page, cellStart);
        }
    }

    [Fact]
    public void Freelist_leaf_with_a_flooded_cell_pointer_array_all_aimed_at_one_giant_declared_record_stays_bounded()
    {
        const int pageSize = 65536;
        var page3 = new byte[pageSize];
        page3[0] = 0x0d;
        var declaredNcells = 20000;
        page3[3] = (byte)(declaredNcells >> 8);
        page3[4] = (byte)declaredNcells;

        var cellOffset = 8300;
        const int payloadLength = 50000;
        var prefix = Concat(Varint(payloadLength), Varint(1), Varint(payloadLength));
        Array.Copy(prefix, 0, page3, cellOffset, prefix.Length);

        for (var i = 0; i < 4096; i++)
        {
            var p = 8 + 2 * i;
            page3[p] = (byte)(cellOffset >> 8);
            page3[p + 1] = (byte)cellOffset;
        }

        using var dir = new TempDirectory();
        var dbPath = BuildMainDbWithOneFreelistLeaf(dir.Path, pageSize, prebuiltLeafPage: page3);

        var sw = System.Diagnostics.Stopwatch.StartNew();
        var outcome = SqliteDeletedRecords.Scan(dbPath, CancellationToken.None);
        sw.Stop();

        // ~0.1 s alone on an M1, 3.2 s on a loaded osx-x64 runner; an uncapped regression costs minutes, so 20 s still catches it.
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(20), $"cell-pointer flood took {sw.Elapsed} — MaxCellPointersPerPage/MaxRecordColumns caps may have regressed.");
        Assert.Null(outcome.FailureReason);
    }

    [Fact]
    public void Allocated_page_gap_flood_of_a_repeating_unparseable_pattern_stays_bounded_by_the_resync_attempt_cap()
    {
        const int pageSize = 65536;
        var page2 = new byte[pageSize];
        page2[0] = 0x0d;
        for (var i = 8; i < pageSize; i++)
            page2[i] = (byte)(0x40 + i % 3);

        using var dir = new TempDirectory();
        var dbPath = Path.Combine(dir.Path, "History");
        var header = BuildMainDbHeader(pageSize, pageCount: 2, freelistTrunkPage: 0);
        var page1 = BuildTableLeafPage(pageSize, isPage1: true, cells: Array.Empty<byte[]>());
        var page1Combined = new byte[pageSize];
        Array.Copy(header, 0, page1Combined, 0, 100);
        Array.Copy(page1, 100, page1Combined, 100, pageSize - 100);
        File.WriteAllBytes(dbPath, Concat(page1Combined, page2));

        var sw = System.Diagnostics.Stopwatch.StartNew();
        var outcome = SqliteDeletedRecords.Scan(dbPath, CancellationToken.None);
        sw.Stop();

        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(3), $"page-gap resync flood took {sw.Elapsed} — MaxResyncDecodeAttempts cap may have regressed.");
        Assert.Null(outcome.FailureReason);
    }

    [Fact]
    public void Scan_with_an_already_cancelled_token_aborts_via_OperationCanceledException_rather_than_completing()
    {
        using var dir = new TempDirectory();
        var dbPath = Path.Combine(dir.Path, "History");
        var header = BuildMainDbHeader(PageSize, pageCount: 1, freelistTrunkPage: 0);
        var page1 = BuildTableLeafPage(PageSize, isPage1: true, cells: Array.Empty<byte[]>());
        var dbBytes = new byte[PageSize];
        Array.Copy(header, 0, dbBytes, 0, 100);
        Array.Copy(page1, 100, dbBytes, 100, PageSize - 100);
        File.WriteAllBytes(dbPath, dbBytes);

        using var cts = new CancellationTokenSource();
        cts.Cancel();

        Assert.Throws<OperationCanceledException>(() => SqliteDeletedRecords.Scan(dbPath, cts.Token));
    }

    [Fact]
    public void ResyncRecords_marks_an_intact_cell_found_inside_free_space_as_RowIdKnown_false_while_keeping_its_decoded_rowid()
    {
        var cellBytes = BuildCell(55, Text("https://example.invalid/resync"), Text("Title"), Int8(3));
        var page = new byte[512];
        cellBytes.CopyTo(page, 0);
        var cells = new List<SqliteRecoveredCell>();

        InvokeResyncRecords(page, 0, page.Length, 9, SqliteRecoverySource.Freeblock, cells, 10);

        var cell = Assert.Single(cells);
        Assert.Equal(55, cell.RowId);
        Assert.False(cell.RowIdKnown);
        Assert.Equal(SqliteRecoverySource.Freeblock, cell.Source);
    }

    [Fact]
    public void ResyncRecords_falls_back_to_a_bare_record_decode_with_RowId_zero_when_no_cell_header_survives()
    {
        var barePayload = BuildRecordPayload(NullColumn(), Text("https://example.invalid/bare"), Int8(1));
        var page = new byte[512];
        barePayload.CopyTo(page, 0);
        var cells = new List<SqliteRecoveredCell>();

        InvokeResyncRecords(page, 0, page.Length, 9, SqliteRecoverySource.PageGap, cells, 10);

        var cell = Assert.Single(cells);
        Assert.Equal(0, cell.RowId);
        Assert.False(cell.RowIdKnown);
        Assert.Equal(SqliteRecoverySource.PageGap, cell.Source);
    }

    [Fact]
    public void BuildUnexaminedDisclosureFields_marks_read_failed_and_never_implies_nothing_was_deleted()
    {
        var fields = SqliteDeletedRecords.BuildUnexaminedDisclosureFields("Chrome", "Default", "permission denied");

        Assert.Equal("Chrome", fields["browser_family"]);
        Assert.Equal("Default", fields["profile"]);
        Assert.Equal("true", fields["read_failed"]);
        Assert.Contains("NOT examined", fields["statement"]);
        Assert.Contains("must not be read as evidence that no deleted browsing history exists", fields["statement"]);
    }

    [Fact]
    public void Cap_hit_while_decoding_journal_and_wal_leaves_the_freelist_marked_NotScanned_not_a_measured_zero()
    {
        using var dir = new TempDirectory();
        var dbPath = Path.Combine(dir.Path, "History");
        var journalPath = dbPath + "-journal";

        var header = BuildMainDbHeader(PageSize, pageCount: 1, freelistTrunkPage: 0);
        var page1 = BuildTableLeafPage(PageSize, isPage1: true, cells: Array.Empty<byte[]>());
        var page1Combined = new byte[PageSize];
        Array.Copy(header, 0, page1Combined, 0, 100);
        Array.Copy(page1, 100, page1Combined, 100, PageSize - 100);
        File.WriteAllBytes(dbPath, page1Combined);

        var firstCell = BuildCell(1, Int8(1));
        var firstImage = BuildTableLeafPage(PageSize, isPage1: true, cells: new[] { firstCell });
        var secondCell = BuildCell(2, Int8(2));
        var secondImage = BuildTableLeafPage(PageSize, isPage1: true, cells: new[] { secondCell });

        var journalBytes = BuildJournalFile(PageSize, new (long, byte[])[] { (1, firstImage), (1, secondImage) });
        File.WriteAllBytes(journalPath, journalBytes);

        var outcome = SqliteDeletedRecords.Scan(dbPath, CancellationToken.None, maxRecords: 1);

        Assert.True(outcome.RecordCapHit);
        Assert.True(outcome.Freelist.NotScanned);

        var fields = SqliteDeletedRecords.BuildMeasuredDisclosureFields("Chrome", "Default", outcome, EmptyMatches());
        Assert.Equal("unknown", fields["deleted_data_erased_by_browser"]);
        Assert.Contains("NOT examined", fields["freelist_statement"]);
        Assert.DoesNotContain("freelist_leaf_pages", fields.Keys);
    }

    [Fact]
    public void Journal_with_a_real_512_byte_sector_header_decodes_using_the_headers_own_sector_and_page_size()
    {
        using var dir = new TempDirectory();
        var dbPath = Path.Combine(dir.Path, "History");
        var journalPath = dbPath + "-journal";

        var header = BuildMainDbHeader(PageSize, pageCount: 1, freelistTrunkPage: 0);
        var page1 = BuildTableLeafPage(PageSize, isPage1: true, cells: Array.Empty<byte[]>());
        var page1Combined = new byte[PageSize];
        Array.Copy(header, 0, page1Combined, 0, 100);
        Array.Copy(page1, 100, page1Combined, 100, PageSize - 100);
        File.WriteAllBytes(dbPath, page1Combined);

        var validCell = BuildCell(3, Int8(1));
        var validPageImage = BuildTableLeafPage(PageSize, isPage1: true, cells: new[] { validCell });

        var journalBytes = BuildJournalFileWithRealHeader(journalPageSize: PageSize, sectorSize: 512,
            records: new (long, byte[])[] { (1, validPageImage) });
        File.WriteAllBytes(journalPath, journalBytes);

        var outcome = SqliteDeletedRecords.Scan(dbPath, CancellationToken.None);

        Assert.Equal(1, outcome.Journal.PageImagesDecoded);
        var recovered = Assert.Single(outcome.Cells, c => c.Source == SqliteRecoverySource.Journal);
        Assert.Equal(3, recovered.RowId);
    }

    [Fact]
    public void Journal_with_a_4096_byte_sector_header_pads_to_the_headers_own_sector_size_not_the_512_fallback()
    {
        using var dir = new TempDirectory();
        var dbPath = Path.Combine(dir.Path, "History");
        var journalPath = dbPath + "-journal";

        var header = BuildMainDbHeader(PageSize, pageCount: 1, freelistTrunkPage: 0);
        var page1 = BuildTableLeafPage(PageSize, isPage1: true, cells: Array.Empty<byte[]>());
        var page1Combined = new byte[PageSize];
        Array.Copy(header, 0, page1Combined, 0, 100);
        Array.Copy(page1, 100, page1Combined, 100, PageSize - 100);
        File.WriteAllBytes(dbPath, page1Combined);

        var validCell = BuildCell(11, Int8(4));
        var validPageImage = BuildTableLeafPage(PageSize, isPage1: true, cells: new[] { validCell });

        var journalBytes = BuildJournalFileWithRealHeader(journalPageSize: PageSize, sectorSize: 4096,
            records: new (long, byte[])[] { (1, validPageImage) });
        File.WriteAllBytes(journalPath, journalBytes);

        var outcome = SqliteDeletedRecords.Scan(dbPath, CancellationToken.None);

        Assert.Equal(1, outcome.Journal.PageImagesDecoded);
        var recovered = Assert.Single(outcome.Cells, c => c.Source == SqliteRecoverySource.Journal);
        Assert.Equal(11, recovered.RowId);
    }

    [Fact]
    public void QueryByKeys_batches_over_500_keys_and_still_returns_every_matching_row()
    {
        using var dir = new TempDirectory();
        var dbPath = Path.Combine(dir.Path, "Batch.sqlite");
        using var conn = new SqliteConnection($"Data Source={dbPath}");
        conn.Open();
        Exec(conn, "CREATE TABLE t (id INTEGER PRIMARY KEY, val TEXT)");
        using (var tx = conn.BeginTransaction())
        {
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "INSERT INTO t (id, val) VALUES ($id, $val)";
            var idParam = cmd.CreateParameter();
            idParam.ParameterName = "$id";
            cmd.Parameters.Add(idParam);
            var valParam = cmd.CreateParameter();
            valParam.ParameterName = "$val";
            cmd.Parameters.Add(valParam);
            for (var i = 0; i < 1200; i++)
            {
                idParam.Value = (long)i;
                valParam.Value = $"v{i}";
                cmd.ExecuteNonQuery();
            }
            tx.Commit();
        }

        var keys = Enumerable.Range(0, 1200).Select(i => (object)(long)i).ToList();
        var found = new HashSet<long>();
        SqliteDeletedRecords.QueryByKeys(conn, "SELECT id, val FROM t WHERE id", keys, reader => found.Add(reader.GetInt64(0)));

        Assert.Equal(1200, found.Count);
    }

    [Fact]
    public void Disclosure_surfaces_out_of_range_pages_undecodable_cells_and_the_live_comparison_caveat()
    {
        var outcome = new SqliteDeletedRecords.ScanOutcome(
            Cells: Array.Empty<SqliteRecoveredCell>(),
            SkippedOverflowCells: 2,
            RecordCapHit: false,
            MainDbPresent: true,
            FailureReason: null,
            Freelist: new(3, 1),
            Journal: new(true, 1024, 5, 4),
            Wal: new(true, 2048, 6, 2),
            UndecodableCells: 9);

        var fields = SqliteDeletedRecords.BuildMeasuredDisclosureFields("Brave", "Default", outcome, EmptyMatches());

        Assert.Equal("4", fields["journal_page_numbers_out_of_range"]);
        Assert.Equal("9", fields["undecodable_cells"]);
        Assert.Equal("2", fields["skipped_overflow_cells"]);
        Assert.Contains("data changed during the scan can appear as a deletion", fields["live_comparison_note"]);
    }

    [Fact]
    public void Disclosure_rows_matched_note_reconciles_matched_minus_suppressed_against_the_real_host_safari_capture()
    {
        var outcome = SyntheticSuccessOutcome(freelist: new(0, 0));
        var matched = new Dictionary<SqliteRecoverySource, int> { [SqliteRecoverySource.PageGap] = 9 };

        var fields = SqliteDeletedRecords.BuildMeasuredDisclosureFields("Safari", "History.db", outcome, matched, suppressedAsStillLive: 7);

        Assert.Equal("9", fields["rows_matched_page_gap"]);
        Assert.Equal("7", fields["rows_matched_but_still_live"]);
        Assert.Contains("still present in the browser's current data", fields["rows_matched_note"]);
        Assert.Contains("7 were excluded", fields["rows_matched_note"]);
    }

    private static object InvokeTryDecodeCell(byte[] page, int cellStart)
    {
        var method = typeof(SqliteDeletedRecords).GetMethod("TryDecodeCell", BindingFlags.NonPublic | BindingFlags.Static)
            ?? throw new MissingMethodException(nameof(SqliteDeletedRecords), "TryDecodeCell");
        var args = new object?[] { page, cellStart, 0L, null, 0 };
        return method.Invoke(null, args)!;
    }

    private static void InvokeResyncRecords(
        byte[] page, int regionStart, int regionEnd, long pageNumber, SqliteRecoverySource source,
        List<SqliteRecoveredCell> cells, int maxRecords)
    {
        var method = typeof(SqliteDeletedRecords).GetMethod("ResyncRecords", BindingFlags.NonPublic | BindingFlags.Static)
            ?? throw new MissingMethodException(nameof(SqliteDeletedRecords), "ResyncRecords");
        method.Invoke(null, new object?[] { page, regionStart, regionEnd, pageNumber, source, cells, maxRecords });
    }

    // ---- fixture assembly helpers -------------------------------------------------------------
    private static string BuildMainDbWithOneFreelistLeaf(string dir, int pageSize, IReadOnlyList<byte[]>? cells = null, byte[]? prebuiltLeafPage = null)
    {
        var dbPath = Path.Combine(dir, "History");
        var header = BuildMainDbHeader(pageSize, pageCount: 3, freelistTrunkPage: 2);
        var page1 = BuildTableLeafPage(pageSize, isPage1: true, cells: Array.Empty<byte[]>());
        var page1Combined = new byte[pageSize];
        Array.Copy(header, 0, page1Combined, 0, 100);
        Array.Copy(page1, 100, page1Combined, 100, pageSize - 100);

        var page2 = BuildFreelistTrunkPage(pageSize, nextTrunk: 0, leafPageNumbers: new long[] { 3 });
        var page3 = prebuiltLeafPage ?? BuildTableLeafPage(pageSize, isPage1: false, cells: cells!);

        File.WriteAllBytes(dbPath, Concat(page1Combined, page2, page3));
        return dbPath;
    }

    private static SqliteDeletedRecords.ScanOutcome SyntheticSuccessOutcome(SqliteDeletedRecords.FreelistMeasurement freelist) =>
        new(Array.Empty<SqliteRecoveredCell>(), 0, false, true, null, freelist,
            new SqliteDeletedRecords.JournalMeasurement(false, 0, 0, 0),
            new SqliteDeletedRecords.WalMeasurement(false, 0, 0, 0));

    private static Dictionary<SqliteRecoverySource, int> EmptyMatches() => new();

    private static byte[] Concat(params byte[][] parts)
    {
        var result = new byte[parts.Sum(p => p.Length)];
        var o = 0;
        foreach (var p in parts) { p.CopyTo(result, o); o += p.Length; }
        return result;
    }

    private static void Exec(SqliteConnection conn, string sql)
    {
        using var cmd = conn.CreateCommand();
        cmd.CommandText = sql;
        cmd.ExecuteNonQuery();
    }
}
