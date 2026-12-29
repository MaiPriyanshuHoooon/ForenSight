using System.Buffers.Binary;
using System.Text;
using ForenSight.Modules.Common;
using ForenSight.Modules.Windows;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Gateway #20 (docs/decisions/windows-event-logs.md): <see cref="EvtxParser"/>, the hand-rolled EVTX/
/// BinXML parser. Builds a SYNTHETIC minimal single-chunk, single-record <c>.evtx</c> byte array from
/// scratch (never real case data — see <see cref="EvtxBuilder"/> below) with the exact byte layout
/// VERIFIED against real EVTX bytes pulled from the Windows VM before <c>EvtxParser.cs</c> was
/// written: 4096B file header (CRC32 over the first 120B), 512B chunk header (two CRC32s: header over
/// [0,120)+[128,512), records over [512,freeSpaceOffset)), <c>2A 2A 00 00</c> record framing with a
/// trailing size copy, and the BinXML fragment-header/template-instance/element/substitution shapes.
/// </summary>
public sealed class EvtxParserTests
{
    [Fact]
    public void Parses_a_synthetic_single_record_file_end_to_end()
    {
        var bytes = EvtxBuilder.BuildSingleRecordFile(
            eventId: 4624, provider: "Microsoft-Windows-Security-Auditing", channel: "Security",
            computer: "TESTHOST", processId: 4, threadId: 252,
            eventData: new (string, string)[] { ("SubjectUserName", "SYSTEM"), ("TargetUserName", "Administrator") });

        var result = EvtxParser.Parse(bytes, includeRawXml: true, maxRecordsTotal: int.MaxValue);

        Assert.NotNull(result);
        Assert.True(result!.FileHeader.HeaderCrcValid);
        Assert.Equal(1, result.FileHeader.DeclaredChunkCount);
        Assert.Single(result.Chunks);
        Assert.True(result.Chunks[0].HeaderCrcValid, "chunk header CRC did not verify");
        Assert.True(result.Chunks[0].RecordsCrcValid, "chunk records-region CRC did not verify");
        Assert.Equal(0, result.Chunks[0].MalformedRecordSpans);

        var rec = Assert.Single(result.Records);
        Assert.Equal(4624, rec.EventId);
        Assert.Equal("Microsoft-Windows-Security-Auditing", rec.Provider);
        Assert.Equal("Security", rec.Channel);
        Assert.Equal("TESTHOST", rec.Computer);
        Assert.Equal(4, rec.ProcessId);
        Assert.Equal(252, rec.ThreadId);
        Assert.Equal(2, rec.EventData.Count);
        Assert.Equal("SYSTEM", rec.EventData["SubjectUserName"]);
        Assert.Equal("Administrator", rec.EventData["TargetUserName"]);
        Assert.NotNull(rec.RawXml);
        Assert.Contains("Security-Auditing", rec.RawXml);
    }

    [Fact]
    public void Out_of_range_filetime_yields_null_time_and_no_year_one_text()
    {
        var bytes = EvtxBuilder.BuildSingleRecordFile(4624, "Prov", "Security", "H", 1, 1, []);
        // First record sits right after the file header and chunk header; its FILETIME is at +16.
        BinaryPrimitives.WriteInt64LittleEndian(bytes.AsSpan(EvtxParser.FileHeaderSize + EvtxParser.ChunkHeaderSize + 16, 8), long.MaxValue);

        var rec = Assert.Single(EvtxParser.Parse(bytes, includeRawXml: true, maxRecordsTotal: int.MaxValue)!.Records);
        Assert.Null(rec.TimeCreatedUtc);

        var fact = EventLogsCollector.ToFact("m", "Logon Events", "Security", rec);
        Assert.Null(fact.Fields["time_created_utc"]);
        Assert.DoesNotContain(fact.Fields.Values, v => v is not null && v.Contains("0001-01-01"));
    }

    [Fact]
    public void Bad_file_magic_fails_closed_rather_than_guessing()
    {
        var bytes = new byte[EvtxParser.FileHeaderSize + EvtxParser.ChunkSize];
        Encoding.ASCII.GetBytes("NotAnEvtx").CopyTo(bytes, 0);
        Assert.Null(EvtxParser.Parse(bytes, includeRawXml: false, maxRecordsTotal: int.MaxValue));
    }

    [Fact]
    public void A_flipped_byte_in_the_records_region_fails_the_records_crc_but_keeps_parsing()
    {
        var bytes = EvtxBuilder.BuildSingleRecordFile(4624, "Prov", "Security", "H", 1, 1, []);
        // Flip one byte inside the record data — the records-region CRC must catch it, and the
        // chunk walk must still isolate the effect rather than crash (§4.3, §Q5: parse-and-disclose
        // dirty/failed-CRC chunks rather than refuse).
        bytes[EvtxParser.FileHeaderSize + EvtxParser.ChunkHeaderSize + 40] ^= 0xFF;

        var result = EvtxParser.Parse(bytes, includeRawXml: false, maxRecordsTotal: int.MaxValue);

        Assert.NotNull(result);
        Assert.False(result!.Chunks[0].RecordsCrcValid, "flipped byte should have broken the records CRC");
    }

    [Fact]
    public void A_declared_record_size_that_would_read_past_the_chunk_is_refused_not_read()
    {
        var bytes = EvtxBuilder.BuildSingleRecordFile(4624, "Prov", "Security", "H", 1, 1, []);
        // Corrupt the record's declared Size field to an absurd value — must be refused (bounds-
        // checked BEFORE trusting it), never read past the chunk's own 64KB window.
        var sizeOffset = EvtxParser.FileHeaderSize + EvtxParser.ChunkHeaderSize + 4;
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(sizeOffset, 4), 0x7FFF_FFFF);

        var result = EvtxParser.Parse(bytes, includeRawXml: false, maxRecordsTotal: int.MaxValue);

        Assert.NotNull(result);
        Assert.Empty(result!.Records);
        Assert.Equal(1, result.Chunks[0].MalformedRecordSpans);
    }

    [Fact]
    public void Record_cap_is_disclosed_via_RecordCapHit_not_silently_truncated()
    {
        var bytes = EvtxBuilder.BuildMultiRecordFile(recordCount: 5);
        var result = EvtxParser.Parse(bytes, includeRawXml: false, maxRecordsTotal: 3);

        Assert.NotNull(result);
        Assert.Equal(3, result!.Records.Count);
        Assert.True(result.RecordCapHit);
    }

    /// <summary>Windows-only tripwire (CLAUDE.md's Real-Host Verification Gate): a collector whose
    /// EVTX candidate path never resolves on a real Windows host is BROKEN, not legitimately empty.
    /// Skips cleanly off-Windows — it asserts nothing about a platform that has no
    /// <c>winevt\Logs</c> directory at all.</summary>
    [Fact]
    public void At_least_one_curated_live_channel_path_resolves_on_a_real_windows_host()
    {
        if (!OperatingSystem.IsWindows())
            return; // this tripwire only makes a claim about Windows hosts

        var windowsDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        var logsDir = Path.Combine(windowsDir, "System32", "winevt", "Logs");
        Assert.True(Directory.Exists(logsDir), $"'{logsDir}' does not exist on this Windows host — the EVTX candidate root itself is missing.");

        var anyResolved = EventLogChannels.Live.Any(ch => File.Exists(Path.Combine(logsDir, EventLogChannels.ChannelToFileName(ch))));
        Assert.True(anyResolved,
            "NONE of the 8 curated Live-tier channel files resolved under " + logsDir +
            " — every candidate path failed, which means this collector is BROKEN on this host, not legitimately reading an empty log set.");
    }
}

/// <summary>Hand-rolled EVTX byte-array BUILDER for tests — the inverse of <see cref="EvtxParser"/>,
/// emitting the exact same byte layout it decodes (verified against real VM bytes). Deliberately
/// minimal: one template per file (no backward-referenced/cached template instances), no nested
/// UserData BinXML — <see cref="EvtxParserTests"/> exercises those against the parser's own bounds/
/// cap logic directly (corrupted bytes), not by round-tripping every shape through this builder.
/// Never real case data — every byte here is synthesized.</summary>

public sealed class EvtxMultiChunkTests
{
    // B2 regression. EVTX chunks are a circular buffer: once a channel wraps, physical chunk 0 holds
    // the NEWEST records. Taking the TAIL of parse order there returns the OLDEST while the report
    // says "newest N" — a false statement about evidence. Ordering must come from RecordId.
    [Fact]
    public void On_a_wrapped_log_the_newest_records_are_chosen_by_record_id_not_chunk_position()
    {
        // Physical chunk 0 = records 9001-9010 (newest), physical chunk 1 = records 1-10 (oldest).
        var file = EvtxBuilder.WrapChunks(
            [EvtxBuilder.RecordsForChunk(9001, 10), EvtxBuilder.RecordsForChunk(1, 10)],
            oldestChunkNumber: 1);

        var parsed = EvtxParser.Parse(file, includeRawXml: false, maxRecordsTotal: int.MaxValue);
        Assert.NotNull(parsed);
        Assert.Equal(20, parsed!.Records.Count);

        // Parse order is physical, so the tail is the OLDEST — this is exactly the trap.
        Assert.Equal(10UL, parsed.Records[^1].RecordId);

        var newest = EventLogsCollector.SelectNewest(parsed.Records.ToList(), 10);
        Assert.All(newest, r => Assert.True(r.RecordId >= 9001,
            $"record {r.RecordId} is not among the newest 10 — selection fell back to physical order"));
    }

    [Fact]
    public void A_wrapped_log_is_visible_in_the_file_header_diagnostics()
    {
        var file = EvtxBuilder.WrapChunks(
            [EvtxBuilder.RecordsForChunk(9001, 2), EvtxBuilder.RecordsForChunk(1, 2)],
            oldestChunkNumber: 1);

        var parsed = EvtxParser.Parse(file, includeRawXml: false, maxRecordsTotal: int.MaxValue);

        Assert.Equal(1UL, parsed!.FileHeader.OldestChunkNumber);
    }

    // A2 regression: the old builder sized N chunks but only ever wrote chunk 0, so "one bad chunk
    // does not cost every other chunk's facts" was asserted nowhere.
    [Fact]
    public void One_corrupt_chunk_does_not_discard_the_other_chunks_records()
    {
        var file = EvtxBuilder.WrapChunks(
            [EvtxBuilder.RecordsForChunk(1, 5), EvtxBuilder.RecordsForChunk(101, 5)]);

        // Destroy chunk 0's magic — it becomes an unreadable slot, chunk 1 must survive intact.
        file[EvtxParser.FileHeaderSize] = 0xFF;

        var parsed = EvtxParser.Parse(file, includeRawXml: false, maxRecordsTotal: int.MaxValue);

        Assert.Equal(5, parsed!.Records.Count);
        Assert.All(parsed.Records, r => Assert.True(r.RecordId >= 101));
        Assert.False(parsed.Chunks[0].MagicValid);
        Assert.True(parsed.Chunks[1].MagicValid);
    }

    // A1 regression: an unwritten preallocated slot has no magic and no CRC. Counting it as a CRC
    // FAILURE puts a false tamper signal in an evidence document.
    [Fact]
    public void An_unwritten_chunk_slot_is_not_reported_as_a_crc_failure()
    {
        var file = EvtxBuilder.WrapChunks([EvtxBuilder.RecordsForChunk(1, 3)]);
        var withSlot = new byte[file.Length + EvtxParser.ChunkSize]; // trailing all-zero slot
        file.CopyTo(withSlot, 0);

        var parsed = EvtxParser.Parse(withSlot, includeRawXml: false, maxRecordsTotal: int.MaxValue);

        var unwritten = parsed!.Chunks.Single(c => !c.MagicValid);
        Assert.False(unwritten.HeaderCrcValid);
        // The collector's Log Integrity fact must count this as absence-of-data, not corruption: the
        // bad-header-CRC list is guarded by MagicValid, so an unwritten slot never reaches it.
        Assert.Empty(parsed.Chunks.Where(c => c.MagicValid && !c.HeaderCrcValid));
    }

    // A7 regression: a truncated trailing partial chunk is dropped by integer division. On a carved
    // file that is the NEWEST chunk, so its size must be disclosed rather than silently discarded.
    [Fact]
    public void A_truncated_trailing_chunk_is_disclosed_not_silently_dropped()
    {
        var file = EvtxBuilder.WrapChunks([EvtxBuilder.RecordsForChunk(1, 3)]);
        var truncated = file.Concat(new byte[1024]).ToArray();

        var parsed = EvtxParser.Parse(truncated, includeRawXml: false, maxRecordsTotal: int.MaxValue);

        Assert.Equal(1024, parsed!.FileHeader.TrailingPartialChunkBytes);
    }
}

internal static class EvtxBuilder
{
    public static byte[] BuildSingleRecordFile(
        int eventId, string provider, string channel, string computer, uint processId, uint threadId,
        (string Name, string Value)[] eventData)
    {
        var record = BuildRecord(1, EvtxParser.ChunkHeaderSize, eventId, provider, channel, computer, processId, threadId, eventData);
        return Wrap(chunkCount: 1, [record]);
    }

    public static byte[] BuildMultiRecordFile(int recordCount)
    {
        var records = new List<byte[]>();
        var chunkRelativeStart = EvtxParser.ChunkHeaderSize;
        for (var i = 1; i <= recordCount; i++)
        {
            var record = BuildRecord((ulong)i, chunkRelativeStart, 4624, "Prov", "Security", "HOST", 4, (uint)(100 + i), []);
            records.Add(record);
            chunkRelativeStart += record.Length;
        }
        return Wrap(chunkCount: 1, records);
    }

    /// <summary>One fully-formed 64KB chunk (magic, header, records region, both CRCs).</summary>
    internal static byte[] BuildChunk(List<byte[]> records)
    {
        var recordsBytes = records.SelectMany(r => r).ToArray();
        if (EvtxParser.ChunkHeaderSize + recordsBytes.Length > EvtxParser.ChunkSize)
            throw new InvalidOperationException("test fixture exceeds one chunk");

        var chunk = new byte[EvtxParser.ChunkSize];
        Encoding.ASCII.GetBytes("ElfChnk\0").CopyTo(chunk, 0);
        WriteU64(chunk, 8, 1);
        WriteU64(chunk, 16, (ulong)records.Count);
        WriteU64(chunk, 24, 1);
        WriteU64(chunk, 32, (ulong)records.Count);
        WriteU32(chunk, 40, 0x80);
        WriteU32(chunk, 44, (uint)(EvtxParser.ChunkHeaderSize + recordsBytes.Length));
        WriteU32(chunk, 48, (uint)(EvtxParser.ChunkHeaderSize + recordsBytes.Length));
        recordsBytes.CopyTo(chunk, EvtxParser.ChunkHeaderSize);
        WriteU32(chunk, 52, FormatStructure.Crc32(chunk.AsSpan(EvtxParser.ChunkHeaderSize, recordsBytes.Length)));
        WriteU32(chunk, 120, 0);

        var crcInput = new byte[120 + (EvtxParser.ChunkHeaderSize - 128)];
        chunk.AsSpan(0, 120).CopyTo(crcInput);
        chunk.AsSpan(128, EvtxParser.ChunkHeaderSize - 128).CopyTo(crcInput.AsSpan(120));
        WriteU32(chunk, 124, FormatStructure.Crc32(crcInput));
        return chunk;
    }

    /// <summary>Multi-chunk fixture: one inner list per chunk, each written into its OWN 64KB slot.
    /// `oldestChunkNumber` fakes a WRAPPED circular buffer (file header 0x08), the state in which
    /// physical chunk order stops being chronological.</summary>
    internal static byte[] WrapChunks(List<List<byte[]>> chunks, ulong oldestChunkNumber = 0)
    {
        var file = new byte[EvtxParser.FileHeaderSize + EvtxParser.ChunkSize * chunks.Count];
        Encoding.ASCII.GetBytes("ElfFile\0").CopyTo(file, 0);
        WriteU64(file, 0x08, oldestChunkNumber);                  // first (oldest) chunk number
        WriteU64(file, 0x10, (ulong)(chunks.Count - 1));          // current chunk number
        WriteU64(file, 24, 1);                                    // next_record_number
        WriteU32(file, 0x20, 0x80);
        WriteU16(file, 0x24, 2);
        WriteU16(file, 0x26, 3);
        WriteU16(file, 0x28, EvtxParser.FileHeaderSize);
        WriteU16(file, 0x2A, (ushort)chunks.Count);
        WriteU32(file, 0x78, 0);
        WriteU32(file, 0x7C, FormatStructure.Crc32(file.AsSpan(0, 120)));

        for (var i = 0; i < chunks.Count; i++)
            BuildChunk(chunks[i]).CopyTo(file, EvtxParser.FileHeaderSize + i * EvtxParser.ChunkSize);
        return file;
    }

    /// <summary>Records for ONE chunk, laid out at their chunk-relative offsets.</summary>
    internal static List<byte[]> RecordsForChunk(ulong firstRecordId, int count, int eventId = 4624)
    {
        var records = new List<byte[]>();
        var chunkRelativeStart = EvtxParser.ChunkHeaderSize;
        for (var i = 0; i < count; i++)
        {
            var record = BuildRecord(firstRecordId + (ulong)i, chunkRelativeStart, eventId, "Prov", "Security", "HOST", 4, (uint)(100 + i), []);
            records.Add(record);
            chunkRelativeStart += record.Length;
        }
        return records;
    }

    /// <summary>One single-chunk file holding the given events (id, time, EventData), recorded in order.</summary>
    internal static byte[] BuildFileOfEvents(string channel, params (int EventId, DateTime TimeUtc, (string Name, string Value)[] Data)[] events)
    {
        var records = new List<byte[]>();
        var start = EvtxParser.ChunkHeaderSize;
        ulong id = 1;
        foreach (var e in events)
        {
            var r = BuildRecord(id++, start, e.EventId, "Prov", channel, "HOST", 4, 8, e.Data, e.TimeUtc);
            records.Add(r);
            start += r.Length;
        }
        return Wrap(chunkCount: 1, records);
    }

    private static byte[] Wrap(int chunkCount, List<byte[]> records)
    {
        var recordsBytes = records.SelectMany(r => r).ToArray();
        if (EvtxParser.ChunkHeaderSize + recordsBytes.Length > EvtxParser.ChunkSize)
            throw new InvalidOperationException("test fixture exceeds one chunk — add another chunk to the builder if a bigger fixture is needed");

        var chunk = new byte[EvtxParser.ChunkSize];
        Encoding.ASCII.GetBytes("ElfChnk\0").CopyTo(chunk, 0);
        WriteU64(chunk, 8, 1);                                    // file_first_record_number
        WriteU64(chunk, 16, (ulong)records.Count);                // file_last_record_number
        WriteU64(chunk, 24, 1);                                   // log_first_record_number
        WriteU64(chunk, 32, (ulong)records.Count);                // log_last_record_number
        WriteU32(chunk, 40, 0x80);                                // header_size
        WriteU32(chunk, 44, (uint)(EvtxParser.ChunkHeaderSize + recordsBytes.Length)); // last_record_data_offset (approx, unused by the parser)
        var freeSpaceOffset = EvtxParser.ChunkHeaderSize + recordsBytes.Length;
        WriteU32(chunk, 48, (uint)freeSpaceOffset);               // free_space_offset
        recordsBytes.CopyTo(chunk, EvtxParser.ChunkHeaderSize);
        var recordsCrc = FormatStructure.Crc32(chunk.AsSpan(EvtxParser.ChunkHeaderSize, recordsBytes.Length));
        WriteU32(chunk, 52, recordsCrc);                          // records checksum
        WriteU32(chunk, 120, 0);                                  // flags

        // Chunk header CRC over [0,120) ++ [128,512) — verified layout, see EvtxParser.Crc32Matches.
        var crcInput = new byte[120 + (EvtxParser.ChunkHeaderSize - 128)];
        chunk.AsSpan(0, 120).CopyTo(crcInput);
        chunk.AsSpan(128, EvtxParser.ChunkHeaderSize - 128).CopyTo(crcInput.AsSpan(120));
        WriteU32(chunk, 124, FormatStructure.Crc32(crcInput));

        var file = new byte[EvtxParser.FileHeaderSize + EvtxParser.ChunkSize * chunkCount];
        Encoding.ASCII.GetBytes("ElfFile\0").CopyTo(file, 0);
        WriteU64(file, 24, (ulong)records.Count + 1);             // next_record_number
        WriteU32(file, 0x20, 0x80);                               // header_size
        WriteU16(file, 0x24, 2);                                  // minor version
        WriteU16(file, 0x26, 3);                                  // major version
        WriteU16(file, 0x28, EvtxParser.FileHeaderSize);          // header block size
        WriteU16(file, 0x2A, (ushort)chunkCount);                 // chunk count
        WriteU32(file, 0x78, 0);                                  // flags
        WriteU32(file, 0x7C, FormatStructure.Crc32(file.AsSpan(0, 120))); // header checksum

        chunk.CopyTo(file, EvtxParser.FileHeaderSize);
        return file;
    }

    private static byte[] BuildRecord(
        ulong recordId, int chunkRelativeRecordStart, int eventId, string provider, string channel, string computer,
        uint processId, uint threadId, (string Name, string Value)[] eventData, DateTime? timeUtc = null)
    {
        // The record's own fixed header (magic4+size4+recordid8+filetime8 = 24 bytes) precedes the
        // BinXML content this writer emits — the fragment-header byte (0x0f) it writes first therefore
        // lands at chunk-relative (chunkRelativeRecordStart + 24), which is what every on-disk
        // CHUNK-RELATIVE offset field this writer emits (template-instance/name offsets) must be
        // computed against — see EvtxParser's matching "chunk-relative, not absolute" fix.
        var w = new BinXmlWriter(chunkRelativeBinXmlStart: chunkRelativeRecordStart + 24);
        w.BeginTemplateInstance(templateId: 1);

        w.BeginElement("Event", hasAttrs: false);
        {
            w.BeginElement("System", hasAttrs: false);
            {
                w.BeginElement("Provider", hasAttrs: true);
                w.WriteAttribute("Name", provider);
                w.EndAttributes();
                w.CloseEmptyElement();

                w.BeginElement("EventID", hasAttrs: false);
                w.WriteText(eventId.ToString());
                w.EndElement();

                w.BeginElement("Execution", hasAttrs: true);
                w.WriteAttribute("ProcessID", processId.ToString());
                w.WriteAttribute("ThreadID", threadId.ToString());
                w.EndAttributes();
                w.CloseEmptyElement();

                w.BeginElement("Channel", hasAttrs: false);
                w.WriteText(channel);
                w.EndElement();

                w.BeginElement("Computer", hasAttrs: false);
                w.WriteText(computer);
                w.EndElement();
            }
            w.EndElement(); // System

            if (eventData.Length > 0)
            {
                w.BeginElement("EventData", hasAttrs: false);
                foreach (var (name, value) in eventData)
                {
                    w.BeginElement("Data", hasAttrs: true);
                    w.WriteAttribute("Name", name);
                    w.EndAttributes();
                    w.WriteText(value);
                    w.EndElement();
                }
                w.EndElement(); // EventData
            }
        }
        w.EndElement(); // Event

        var binXml = w.EndTemplateInstance();

        using var ms = new MemoryStream();
        using var bw = new BinaryWriter(ms);
        bw.Write((byte)0x2a); bw.Write((byte)0x2a); bw.Write((byte)0x00); bw.Write((byte)0x00); // magic
        var sizePlaceholderPos = ms.Position;
        bw.Write(0u); // size — patched below
        bw.Write(recordId);
        bw.Write((timeUtc ?? DateTime.UtcNow).ToFileTimeUtc());
        bw.Write(binXml);
        var totalSize = (uint)(ms.Position + 4); // + trailing size copy
        bw.Write(totalSize);

        var bytes = ms.ToArray();
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan((int)sizePlaceholderPos, 4), totalSize);
        return bytes;
    }

    private static void WriteU16(byte[] b, int o, ushort v) => BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(o, 2), v);
    private static void WriteU32(byte[] b, int o, uint v) => BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(o, 4), v);
    private static void WriteU64(byte[] b, int o, ulong v) => BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(o, 8), v);
}

/// <summary>Minimal BinXML ENCODER — just enough to emit the fixed shapes
/// <see cref="EvtxBuilder"/> needs (elements, attributes with literal string values, literal text
/// children), always as an INLINE template definition (never a backward reference), matching the
/// exact byte layout <see cref="EvtxParser"/> decodes.</summary>
internal sealed class BinXmlWriter
{
    // All positions this writer computes and PATCHES INTO the bytes are on-disk CHUNK-RELATIVE
    // offsets (0-based from the chunk's own start) — the same convention EvtxParser reads (it adds
    // chunkBase itself after reading the raw stored value). This writer therefore needs to know,
    // up front, the chunk-relative position where the record's own leading fragment-header byte will
    // land, so every "here" it computes lines up with what the parser will later add chunkBase to.
    private readonly int _templateBodyChunkRelativeBase;
    private readonly MemoryStream _template = new();
    private readonly BinaryWriter _tw;
    private readonly MemoryStream _parent = new();
    private readonly BinaryWriter _pw;
    private long _templateInstanceOffsetFieldPos;

    private sealed class OpenElement
    {
        public bool CloseStartWritten;
    }
    private readonly Stack<OpenElement> _openElements = new();
    private readonly Stack<long> _attrListSizePositions = new();

    /// <param name="chunkRelativeBinXmlStart">Chunk-relative position of the FIRST byte this writer
    /// emits (the record's leading 0x0f fragment-header byte) — i.e. <c>chunkHeaderSize(512) + sum of
    /// prior records' byte lengths in this chunk + 24 (this record's own magic/size/id/filetime
    /// header)</c>.</param>
    public BinXmlWriter(int chunkRelativeBinXmlStart)
    {
        _tw = new BinaryWriter(_template);
        _pw = new BinaryWriter(_parent);
        // Template-instance envelope layout, fixed size regardless of content: frag-header(4) +
        // token(1) + unknown(1) + templateId(4) + offset(4) = 14, then (once EndTemplateInstance
        // writes the inline definition) next_offset(4) + guid(16) + data_len(4) = 24, then the
        // template body's OWN nested fragment-header(4) — verified against real bytes.
        _templateBodyChunkRelativeBase = chunkRelativeBinXmlStart + 14 + 24 + 4;
    }

    public void BeginTemplateInstance(uint templateId)
    {
        _pw.Write((byte)0x0f); _pw.Write((byte)0x01); _pw.Write((byte)0x01); _pw.Write((byte)0x00); // fragment header
        _pw.Write((byte)0x0c); // TemplateInstance token
        _pw.Write((byte)0x01); // unknown
        _pw.Write(templateId);
        _templateInstanceOffsetFieldPos = _parent.Position;
        _pw.Write(0u); // offset placeholder — patched in EndTemplateInstance to equal "here" (inline definition)
    }

    public void BeginElement(string name, bool hasAttrs)
    {
        // This new element is itself a CHILD of whatever element is currently open (if any) — the
        // enclosing element's CloseStartElement token (0x02) must precede its first child's bytes,
        // exactly like WriteText's lazy write below, just triggered by starting a CHILD ELEMENT
        // instead of a text value.
        EnsureParentCloseStartWritten();

        _tw.Write((byte)(0x01 | (hasAttrs ? 0x40 : 0x00)));
        _tw.Write((ushort)0); // unknown
        _tw.Write(0u); // size placeholder — not consumed by EvtxParser, left as 0
        WriteNameOffsetAndInlineName(name);
        if (hasAttrs)
        {
            var attrListSizePos = _template.Position;
            _tw.Write(0u); // attr_list_size placeholder
            _attrListSizePositions.Push(attrListSizePos);
        }
        _openElements.Push(new OpenElement());
    }

    private void EnsureParentCloseStartWritten()
    {
        if (_openElements.Count == 0) return;
        var parent = _openElements.Peek();
        if (!parent.CloseStartWritten)
        {
            _tw.Write((byte)0x02); // CloseStartElement — first child now being written
            parent.CloseStartWritten = true;
        }
    }

    public void WriteAttribute(string name, string value)
    {
        _tw.Write((byte)0x06);
        WriteNameOffsetAndInlineName(name);
        _tw.Write((byte)0x05); // ValueText
        _tw.Write((byte)0x01); // StringType
        var bytes = Encoding.Unicode.GetBytes(value);
        _tw.Write((ushort)(bytes.Length / 2));
        _tw.Write(bytes);
    }

    public void EndAttributes()
    {
        var startPos = _attrListSizePositions.Pop();
        var size = (uint)(_template.Position - startPos - 4);
        PatchU32(_template, startPos, size);
    }

    public void CloseEmptyElement()
    {
        _tw.Write((byte)0x03);
        _openElements.Pop();
    }

    public void EndElement()
    {
        var el = _openElements.Peek();
        if (!el.CloseStartWritten)
            _tw.Write((byte)0x02); // CloseStartElement — no children were ever written
        _tw.Write((byte)0x04); // EndElement
        _openElements.Pop();
    }

    public void WriteText(string text)
    {
        EnsureParentCloseStartWritten();
        _tw.Write((byte)0x05); // ValueText
        _tw.Write((byte)0x01); // StringType
        var bytes = Encoding.Unicode.GetBytes(text);
        _tw.Write((ushort)(bytes.Length / 2));
        _tw.Write(bytes);
    }

    /// <summary>Writes the element/attribute's <c>name_offset(4)</c> field, computed as the
    /// CHUNK-RELATIVE position right after that field (where the inline Name struct is about to be
    /// written) — matching EvtxParser's <c>nameOff == q</c> inline-definition check — then the Name
    /// struct itself (<c>next_offset(4) hash(2) num_chars(2) chars null(2)</c>).</summary>
    private void WriteNameOffsetAndInlineName(string name)
    {
        var nameStructChunkRelativePos = _templateBodyChunkRelativeBase + _template.Position + 4;
        _tw.Write((uint)nameStructChunkRelativePos);
        _tw.Write(0u); // next_offset (unused — no shared string cache in this minimal encoder)
        _tw.Write((ushort)0); // hash
        _tw.Write((ushort)name.Length);
        _tw.Write(Encoding.Unicode.GetBytes(name));
        _tw.Write((ushort)0); // null terminator
    }

    public byte[] EndTemplateInstance()
    {
        _tw.Write((byte)0x00); // EOF token closing the template body fragment

        var templateBody = _template.ToArray();
        // "here" = chunk-relative position right after the offset FIELD — matches
        // _templateBodyChunkRelativeBase's own derivation (offset field ends at
        // chunkRelativeBinXmlStart+14, then +24+4 to reach the template body) so both agree.
        var here = (uint)(_templateBodyChunkRelativeBase - 24 - 4);
        PatchU32(_parent, _templateInstanceOffsetFieldPos, here);

        _pw.Write(0u);              // next_offset
        _pw.Write(new byte[16]);    // guid (unused by the parser beyond skipping)
        _pw.Write((uint)(4 + templateBody.Length)); // data_len: nested frag-header(4) + body
        _pw.Write((byte)0x0f); _pw.Write((byte)0x01); _pw.Write((byte)0x01); _pw.Write((byte)0x00); // template's own nested fragment header
        _pw.Write(templateBody);

        _pw.Write(0u); // substitution count (this minimal encoder never emits substitution placeholders)

        return _parent.ToArray();
    }

    private static void PatchU32(MemoryStream ms, long pos, uint value)
    {
        var buf = ms.GetBuffer();
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan((int)pos, 4), value);
    }
}

/// <summary>
/// The Lab tier's Gateway #19 §6 target set. These assert the two things that make the dismissal
/// defensible rather than merely smaller: it never drops a record that carries a finding, and it keys
/// on the record's own event ID rather than on which channel produced it.
/// </summary>
public sealed class EventLogTargetSetTests
{
    [Theory]
    [InlineData("Security", 5145)]   // detailed file-share access — a finding, but no Bucket entry
    [InlineData("Security", 4768)]   // Kerberos TGT request
    [InlineData("Security", 4698)]   // scheduled task created
    [InlineData("System", 7045)]     // service installed
    [InlineData("Windows PowerShell", 800)] // classic channel's pipeline command text
    [InlineData("Microsoft-Windows-Sysmon/Operational", 3)]
    public void Investigative_records_are_in_the_target_set(string channel, int eventId) =>
        Assert.True(EventLogChannels.IsHighValueRecord(channel, eventId));

    [Theory]
    [InlineData("Microsoft-Windows-Store/Operational", 8001)]
    [InlineData("Microsoft-Windows-AppXDeploymentServer/Operational", 400)]
    [InlineData("Microsoft-Windows-PushNotification-Platform/Operational", 1)]
    [InlineData("Windows PowerShell", 600)] // provider lifecycle — the classic channel's own noise
    public void Platform_chatter_is_not(string channel, int eventId) =>
        Assert.False(EventLogChannels.IsHighValueRecord(channel, eventId));

    [Fact]
    public void Sysmon_is_matched_by_channel_because_its_presence_is_itself_the_signal()
    {
        // Sysmon does not ship with Windows: someone installed it to audit execution, so there is no
        // such thing as a Sysmon record the target set should drop. This is the one channel-keyed rule
        // and it is a statement about what the artifact IS, not where it sits.
        Assert.True(EventLogChannels.IsHighValueRecord("Microsoft-Windows-Sysmon/Operational", 99999));
        Assert.False(EventLogChannels.IsHighValueRecord("Microsoft-Windows-Sysmon-Lookalike/Operational", 99999));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Installer_events_name_the_program_in_both_string_layouts(bool oneArray)
    {
        string[] parts = ["Eraser", "6.2", "1033", "0", "Heidi"];
        var data = oneArray ? new Dictionary<string, string?> { ["Data"] = string.Join('\0', parts) }
            : parts.Select((v, i) => (Key: i == 0 ? "Data" : $"Data_{i}", v)).ToDictionary(x => x.Key, x => (string?)x.v);
        EvtxParser.EventRecord Rec(int id, string provider) => new(1, DateTime.UnixEpoch, id, null, provider, null, "Application", "HOST", "S-1-5-21-1", 1, 1, 4, 0, null, data, null);

        Assert.Null(EventLogsCollector.BucketOf("Application", Rec(1034, "Software Protection Platform Service")));   // same id, unrelated provider
        var removed = Rec(1034, "MsiInstaller");
        Assert.Equal(EventLogsCollector.SubInstalls, EventLogsCollector.BucketOf("Application", removed));
        var f = EventLogsCollector.ToFact("windows.eventlogs", EventLogsCollector.SubInstalls, "Application", removed).Fields;
        Assert.Equal(("Eraser", "Removed", "6.2", "Heidi", "Successful"), (f["application"], f["action"], f["version"], f["publisher"], f["result"]));
        Assert.DoesNotContain(f.Keys, k => k.StartsWith("data_Data", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("Security", 1102)]
    [InlineData("System", 104)]
    public void Log_clearing_survives_both_gates(string channel, int eventId)
    {
        // §6.3 constraint 4 — a dismissal rule may never outrank a severity floor. Log clearing is the
        // record class that floor exists for, so it must be kept by BOTH tests the collector applies,
        // not just by whichever happens to run first.
        Assert.NotNull(EventLogsCollector.Bucket(channel, eventId));
        Assert.True(EventLogChannels.IsHighValueRecord(channel, eventId));
    }
}
