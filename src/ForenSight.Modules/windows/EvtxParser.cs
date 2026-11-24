using System.Buffers.Binary;
using System.Text;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.Windows;

/// <summary>
/// Hand-rolled EVTX (Windows Event Log) file + chunk + BinXML parser — Gateway #20 (docs/decisions/
/// windows-event-logs.md), Option C, APPROVED 2026-08-21. NO external package (specifically NOT Eric
/// Zimmerman's <c>evtx</c>, which hard-depends on ServiceStack.Text's commercial-terms licence — see
/// the gateway §2/§4). Every offset here is bounds-checked against the byte layout VERIFIED against
/// real <c>.evtx</c> bytes pulled from the Windows VM (file header, chunk header, record framing,
/// BinXML template-instance/element/substitution shapes) before this file was written — not guessed
/// from a spec.
///
/// Scope, deliberately narrow per the gateway: extract <c>System</c> (EventID/TimeCreated/Provider/
/// Computer/Channel/SID/RecordID/ProcessId/ThreadId) and <c>EventData</c>/<c>UserData</c> name/value
/// pairs. This is NOT a general-purpose XML renderer — no YAML message-map layer, no faithful
/// namespace handling. <see cref="RenderXmlBounded"/> exists only for the Lab-tier raw-XML field and
/// is a best-effort, bounded-length approximation, not a byte-perfect re-serialization.
///
/// Hardening (§4.3 — every byte here is attacker-controlled seized-device data): every chunk read is
/// bounds-checked against ITS OWN 64KB window (never the whole file array — an unchecked read past a
/// chunk boundary would silently return bytes from the NEXT chunk instead of throwing, exactly the
/// "plausible but wrong" bug class CLAUDE.md warns about). A bad file/chunk magic or failed CRC is
/// disclosed, never guessed past. A malformed record's BinXML failure is isolated to that ONE record
/// (record framing — magic/size/trailing-size-copy — is validated independently of BinXML content, so
/// the chunk walk always advances by a bounds-checked declared size regardless of whether the BinXML
/// decode inside it succeeds). Template/element recursion and substitution counts are depth/count
/// capped to bound a hostile file's CPU/stack cost.
/// </summary>
internal static class EvtxParser
{
    public const int FileHeaderSize = 4096;
    public const int ChunkSize = 65536;
    public const int ChunkHeaderSize = 512;

    private static ReadOnlySpan<byte> FileMagic => "ElfFile\0"u8;
    private static ReadOnlySpan<byte> ChunkMagicBytes => "ElfChnk\0"u8;
    private static ReadOnlySpan<byte> RecordMagic => [0x2a, 0x2a, 0x00, 0x00];

    // Hostile-input caps (§4.3) — generous over any real EVTX shape, bounding cost, not correctness.
    private const int MaxElementDepth = 64;
    private const int MaxNestedBinXmlDepth = 8;
    private const int MaxSubstitutions = 512;
    private const int MaxAttributesPerElement = 256;
    private const int MaxRawXmlChars = 8_000; // Lab-tier bounded raw-XML field (§ Q3)

    /// <param name="OldestChunkNumber">File header offset 0x08 — which PHYSICAL chunk slot currently
    /// holds the OLDEST retained records. EVTX's chunk array is a circular buffer (Security/System/
    /// Application default to overwrite-oldest-in-place once full): once a channel has wrapped,
    /// physical chunk 0 is NOT necessarily chronologically first. Surfaced so an analyst can SEE a
    /// wrapped log rather than assume physical order — record ordering itself is decided by
    /// <c>RecordId</c> (monotonic for the log's lifetime), never by chunk position; see
    /// <c>EventLogsCollector.CollectChannel</c>.</param>
    /// <param name="CurrentChunkNumber">File header offset 0x10 — the chunk currently being written.
    /// </param>
    public sealed record FileDiagnostics(
        int DeclaredChunkCount, bool Dirty, bool Full, bool HeaderCrcValid,
        ulong OldestChunkNumber, ulong CurrentChunkNumber, int TrailingPartialChunkBytes);

    public sealed record ChunkDiagnostics(
        int ChunkIndex, bool MagicValid, bool HeaderCrcValid, bool RecordsCrcValid,
        int Flags, int RecordsParsed, int MalformedRecordSpans);

    public sealed record EventRecord(
        ulong RecordId, DateTime? TimeCreatedUtc, int EventId, int? EventIdQualifiers,
        string? Provider, string? ProviderGuid, string? Channel, string? Computer, string? UserSid,
        long? ProcessId, long? ThreadId, long? Level, long? Task, string? KeywordsHex,
        IReadOnlyDictionary<string, string?> EventData, string? RawXml);

    public sealed record ParseResult(
        FileDiagnostics FileHeader, IReadOnlyList<ChunkDiagnostics> Chunks,
        IReadOnlyList<EventRecord> Records, bool RecordCapHit);

    /// <summary>Parse a whole <c>.evtx</c> file's bytes. Returns null (fail closed) only if the FILE
    /// header itself doesn't match — not a recognizable EVTX file at all. Anything past that degrades
    /// per-chunk/per-record rather than failing the whole parse. <paramref name="maxRecordsTotal"/>
    /// bounds a Live-tier disclosed record cap (newest-first is the CALLER's job — chunks are walked
    /// oldest-first here since that's the on-disk order; the caller reverses/truncates per its own
    /// cap policy). Pass <see cref="int.MaxValue"/> for Lab's uncapped read.</summary>
    public static ParseResult? Parse(byte[] data, bool includeRawXml, int maxRecordsTotal)
    {
        if (data.Length < FileHeaderSize || !data.AsSpan(0, 8).SequenceEqual(FileMagic))
            return null;

        var chunkCount = BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan(0x2A, 2));
        var flags = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(0x78, 4));
        var headerCrcValid = Crc32Matches(data, 0, 120, 0, 0, expectedOffset: 0x7C);
        // 0x08/0x10 are the circular buffer's oldest and currently-written chunk numbers. They are
        // what tells an analyst the log has WRAPPED, i.e. that physical chunk order is no longer
        // chronological — see EventLogsCollector's RecordId sort.
        var oldestChunk = BinaryPrimitives.ReadUInt64LittleEndian(data.AsSpan(0x08, 8));
        var currentChunk = BinaryPrimitives.ReadUInt64LittleEndian(data.AsSpan(0x10, 8));
        // A partial trailing chunk is dropped by the integer division below; on a carved or truncated
        // file that is the NEWEST chunk, so its size is disclosed rather than silently discarded.
        var trailingPartialBytes = (data.Length - FileHeaderSize) % ChunkSize;
        var fileHeader = new FileDiagnostics(chunkCount, (flags & 0x1) != 0, (flags & 0x2) != 0, headerCrcValid,
            oldestChunk, currentChunk, trailingPartialBytes);

        var chunks = new List<ChunkDiagnostics>();
        var records = new List<EventRecord>();
        bool capHit = false;

        // Chunk count is FILE-DECLARED and untrusted — walk chunks by what actually FITS in the
        // buffer, not by trusting the header's count past the data we actually have.
        var actualChunks = (data.Length - FileHeaderSize) / ChunkSize;
        for (var ci = 0; ci < actualChunks; ci++)
        {
            if (records.Count >= maxRecordsTotal)
            {
                capHit = true;
                break;
            }
            var chunkBase = FileHeaderSize + ci * ChunkSize;
            var diag = ParseChunk(data, chunkBase, ci, includeRawXml, maxRecordsTotal - records.Count, records, out var chunkCapHit);
            chunks.Add(diag);
            if (chunkCapHit)
            {
                capHit = true;
                break;
            }
        }

        return new ParseResult(fileHeader, chunks, records, capHit);
    }

    private static ChunkDiagnostics ParseChunk(
        byte[] data, int chunkBase, int chunkIndex, bool includeRawXml, int maxRecordsThisChunk,
        List<EventRecord> outRecords, out bool capHit)
    {
        capHit = false;
        var chunkEnd = chunkBase + ChunkSize;
        var magicValid = data.AsSpan(chunkBase, 8).SequenceEqual(ChunkMagicBytes);
        if (!magicValid)
            return new ChunkDiagnostics(chunkIndex, false, false, false, 0, 0, 0);

        var headerCrcValid = Crc32Matches(data, chunkBase, 120, chunkBase + 128, ChunkHeaderSize - 128, expectedOffset: chunkBase + 124);
        var freeSpaceOffset = (int)BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(chunkBase + 48, 4));
        var flags = (int)BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(chunkBase + 120, 4));

        // freeSpaceOffset is FILE-DECLARED. Clamping an out-of-range value UP to the whole chunk fails
        // OPEN — it widens both the record walk and the CRC region on an untrusted number, and then
        // blames the resulting mismatch on a "bad records CRC". Fail closed instead: treat the chunk
        // as carrying no verifiable record region and say why.
        var freeSpaceOffsetValid = freeSpaceOffset >= ChunkHeaderSize && freeSpaceOffset <= ChunkSize;
        if (!freeSpaceOffsetValid)
            freeSpaceOffset = ChunkHeaderSize;

        var recordsCrcValid = false;
        if (freeSpaceOffset >= ChunkHeaderSize)
        {
            var expectedRecordsCrc = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(chunkBase + 52, 4));
            var actualRecordsCrc = FormatStructure.Crc32(data.AsSpan(chunkBase + ChunkHeaderSize, freeSpaceOffset - ChunkHeaderSize));
            recordsCrcValid = actualRecordsCrc == expectedRecordsCrc;
        }

        var templateCache = new Dictionary<int, BinXmlElement>();
        var recordsParsed = 0;
        var malformedSpans = 0;
        var pos = chunkBase + ChunkHeaderSize;

        while (pos + 24 <= chunkEnd && pos < chunkBase + freeSpaceOffset)
        {
            if (recordsParsed >= maxRecordsThisChunk)
            {
                capHit = true;
                break;
            }

            if (!data.AsSpan(pos, 4).SequenceEqual(RecordMagic))
            {
                // Not a record start here (end of written data, or corruption). Chunks don't have
                // sparse holes the way $UsnJrnl does — a bad magic here just ends the walk for this
                // chunk rather than skip-scanning, since there is no reliable resync point.
                break;
            }

            var declaredSize = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(pos + 4, 4));
            // Bounds-check the DECLARED size BEFORE trusting it for anything (§4.3, same discipline as
            // UsnJrnlCollector.ParseRecord): too small to hold the fixed header+trailer, or it would
            // read past this chunk's own window.
            if (declaredSize < 28 || pos + declaredSize > chunkEnd)
            {
                malformedSpans++;
                break; // no reliable resync point within a chunk — stop rather than guess
            }

            var trailingCopy = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(pos + (int)declaredSize - 4, 4));
            if (trailingCopy != declaredSize)
            {
                malformedSpans++;
                pos += (int)declaredSize; // still a plausible framing — advance past it, don't resync-scan
                continue;
            }

            var recordId = BinaryPrimitives.ReadUInt64LittleEndian(data.AsSpan(pos + 8, 8));
            var fileTime = BinaryPrimitives.ReadInt64LittleEndian(data.AsSpan(pos + 16, 8));
            DateTime? timeCreated;
            try { timeCreated = DateTime.FromFileTimeUtc(fileTime); }
            catch (ArgumentOutOfRangeException) { timeCreated = null; } // unparsed time is null, never MinValue

            try
            {
                var binXmlStart = pos + 24;
                var binXmlEnd = pos + (int)declaredSize - 4;
                var record = ParseRecordBinXml(data, chunkBase, chunkEnd, binXmlStart, binXmlEnd,
                    recordId, timeCreated, includeRawXml, templateCache);
                if (record is not null)
                {
                    outRecords.Add(record);
                    recordsParsed++;
                }
                else
                {
                    malformedSpans++;
                }
            }
            catch (Exception ex) when (ex is EvtxFormatException or IndexOutOfRangeException
                or ArgumentOutOfRangeException or OverflowException or DecoderFallbackException)
            {
                // Malformed/hostile BinXML in THIS record only — record framing already advanced the
                // walk correctly above, so isolating here never stalls or discards sibling records.
                malformedSpans++;
            }

            pos += (int)declaredSize;
        }

        return new ChunkDiagnostics(chunkIndex, true, headerCrcValid, recordsCrcValid, flags, recordsParsed, malformedSpans);
    }

    /// <summary>Thrown internally for any bounds/format violation while decoding BinXML — always
    /// caught by <see cref="ParseChunk"/>'s per-record try/catch, never escapes this file.</summary>
    private sealed class EvtxFormatException(string message) : Exception(message);

    // ---- BinXML: fragment / template / element tree -----------------------------------------------

    private sealed class BinXmlElement
    {
        public required string Name;
        public readonly List<(string Name, object? Value)> Attributes = [];
        // Child is either a BinXmlElement, or a text value: a literal string/number, or a
        // ('subst', index) placeholder resolved against the CURRENT instantiation's substitution array.
        public readonly List<object> Children = [];
    }

    private readonly record struct Subst(int Index);

    private readonly record struct ResolvedValue(byte Type, int AbsOffset, int Length);

    /// <summary>Bounds-checked absolute-offset reader over ONE chunk's 64KB window. Every method
    /// throws <see cref="EvtxFormatException"/> (fail closed) rather than read past
    /// <paramref name="chunkEnd"/> — the chunk boundary, not the whole file buffer, matters here
    /// (§4.3: reading past it would silently return the NEXT chunk's unrelated bytes).</summary>
    private static void Check(int chunkBase, int chunkEnd, int offset, int length)
    {
        if (offset < chunkBase || length < 0 || (long)offset + length > chunkEnd)
            throw new EvtxFormatException($"BinXML read [{offset},{offset + length}) escapes chunk window [{chunkBase},{chunkEnd})");
    }

    private static byte U8(byte[] data, int chunkBase, int chunkEnd, int o) { Check(chunkBase, chunkEnd, o, 1); return data[o]; }
    private static ushort U16(byte[] data, int chunkBase, int chunkEnd, int o) { Check(chunkBase, chunkEnd, o, 2); return BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan(o, 2)); }
    private static uint U32(byte[] data, int chunkBase, int chunkEnd, int o) { Check(chunkBase, chunkEnd, o, 4); return BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(o, 4)); }

    /// <summary>Read a BinXML Name structure (<c>next_offset(4) + hash(2) + num_chars(2) + UTF-16
    /// chars + null(2)</c>) at an ABSOLUTE offset — verified against real bytes. Returns the decoded
    /// text and the structure's own byte length (only meaningful when the caller is skipping past an
    /// INLINE definition; a cached/backward reference does not consume these bytes from the current
    /// cursor).</summary>
    private static (string Text, int StructLength) ReadName(byte[] data, int chunkBase, int chunkEnd, int off)
    {
        var numChars = U16(data, chunkBase, chunkEnd, off + 6);
        if (numChars > 4096)
            throw new EvtxFormatException($"BinXML name at {off} declares {numChars} chars — refused as implausible");
        Check(chunkBase, chunkEnd, off + 8, numChars * 2);
        var text = Encoding.Unicode.GetString(data, off + 8, numChars * 2);
        return (text, 8 + numChars * 2 + 2);
    }

    /// <summary>Decode a fragment's CONTENT — the position right AFTER its 4-byte StreamStart/
    /// fragment-header (<c>0x0f, major, minor, flags</c>). Handles the two shapes verified against
    /// real bytes: a leading TemplateInstance token (0x0c, the normal top-level record shape) whose
    /// definition may be INLINE (first use in this chunk) or a backward reference to an
    /// already-defined template elsewhere in the SAME chunk's template cache; or a bare element
    /// (0x01) with no template wrapper. Returns the resolved element tree plus the resolved
    /// substitution VALUES for THIS instantiation (empty for the bare-element shape, which has none).
    /// </summary>
    private static (BinXmlElement? Root, IReadOnlyList<ResolvedValue> Values, int EndOffset) DecodeFragment(
        byte[] data, int chunkBase, int chunkEnd, int p, Dictionary<int, BinXmlElement> templateCache, int depth)
    {
        if (depth > MaxNestedBinXmlDepth)
            throw new EvtxFormatException("BinXML nested-fragment recursion exceeded the cap");

        var tok = U8(data, chunkBase, chunkEnd, p) & 0x3f;
        if (tok == 0x0c) // TemplateInstance
        {
            var q = p + 6; // token(1) + unknown(1) + templateId(4)
            // Every offset field on-disk (this one, and element/attribute NAME offsets below) is
            // CHUNK-RELATIVE — 0-based from the chunk's OWN start, not an absolute file offset and
            // not accounting for the 4096-byte file header — verified against real bytes (Gateway #20
            // dev notes). Convert to this parser's absolute-file-offset coordinate space immediately.
            var offset = chunkBase + (int)U32(data, chunkBase, chunkEnd, q);
            q += 4;

            BinXmlElement root;
            if (offset == q)
            {
                // Inline definition: next_offset(4) + guid(16) + data_len(4), then the template's OWN
                // nested fragment (frag-header(4) + element tree) — verified against real bytes.
                var dataLen = (int)U32(data, chunkBase, chunkEnd, q + 20);
                var bodyStart = q + 24;
                if (dataLen < 4 || (long)bodyStart + dataLen > chunkEnd)
                    throw new EvtxFormatException($"BinXML inline template data_len {dataLen} at {bodyStart} escapes chunk window");
                (root, _) = DecodeElement(data, chunkBase, chunkEnd, bodyStart + 4, templateCache, depth + 1);
                templateCache[offset] = root;
                q = bodyStart + dataLen;
            }
            else
            {
                // Backward reference to an already-defined template elsewhere in this chunk. Per the
                // format, the SAME physical bytes (next_offset/guid/data_len/body) exist at `offset`
                // regardless of how it's reached — reuse the cache if we already parsed it, otherwise
                // parse it on demand (bounded by the same recursion cap; no unbounded chunk-wide walk).
                if (!templateCache.TryGetValue(offset, out root!))
                {
                    if (offset < chunkBase || offset >= chunkEnd)
                        throw new EvtxFormatException($"BinXML template reference offset {offset} outside chunk window");
                    (root, _) = DecodeElement(data, chunkBase, chunkEnd, offset + 24 + 4, templateCache, depth + 1);
                    templateCache[offset] = root;
                }
                // q already sits right after the offset field — the substitution array follows here,
                // with NO inline redefinition bytes to skip.
            }

            var count = (int)U32(data, chunkBase, chunkEnd, q);
            q += 4;
            if (count > MaxSubstitutions)
                throw new EvtxFormatException($"BinXML substitution count {count} exceeds the cap");
            var descs = new (int Size, byte Type)[count];
            for (var i = 0; i < count; i++)
            {
                var size = U16(data, chunkBase, chunkEnd, q);
                var type = U8(data, chunkBase, chunkEnd, q + 2);
                descs[i] = (size, type);
                q += 4;
            }
            var values = new ResolvedValue[count];
            for (var i = 0; i < count; i++)
            {
                Check(chunkBase, chunkEnd, q, descs[i].Size);
                values[i] = new ResolvedValue(descs[i].Type, q, descs[i].Size);
                q += descs[i].Size;
            }
            return (root, values, q);
        }
        if (tok == 0x01) // bare element, no template wrapper
        {
            var (el, end) = DecodeElement(data, chunkBase, chunkEnd, p, templateCache, depth + 1);
            return (el, [], end);
        }
        return (null, [], p);
    }

    /// <summary>Decode ONE element (its OpenStartElement token through its matching EndElement/
    /// CloseEmptyElement) — token layout <c>token(1) unknown(2) size(4) name_offset(4)
    /// [attr_list_size(4) attrs...] close_token children... end_token</c>, verified against real
    /// bytes. <paramref name="p"/> must point AT the OpenStartElement token. Returns the built element
    /// AND the offset immediately past its end token, so a caller walking sibling content never needs
    /// a second, independent traversal just to find where this element ended.</summary>
    private static (BinXmlElement El, int EndOffset) DecodeElement(
        byte[] data, int chunkBase, int chunkEnd, int p, Dictionary<int, BinXmlElement> templateCache, int depth)
    {
        if (depth > MaxElementDepth)
            throw new EvtxFormatException("BinXML element nesting exceeded the cap");

        var tok = U8(data, chunkBase, chunkEnd, p);
        if ((tok & 0x3f) != 0x01)
            throw new EvtxFormatException($"expected OpenStartElement (0x01) at {p}, got 0x{tok:x2}");
        var hasAttrs = (tok & 0x40) != 0;
        var nameOff = chunkBase + (int)U32(data, chunkBase, chunkEnd, p + 7); // chunk-relative on disk
        var q = p + 11;

        var (name, nameLen) = ReadName(data, chunkBase, chunkEnd, nameOff);
        if (nameOff == q)
            q += nameLen;

        var el = new BinXmlElement { Name = name };

        if (hasAttrs)
        {
            var attrListSize = (int)U32(data, chunkBase, chunkEnd, q);
            q += 4;
            var attrEnd = q + attrListSize;
            // A declared size >= 0x80000000 casts NEGATIVE, which puts attrEnd BELOW q and slips past
            // an upper-bound-only check. Reject it explicitly rather than relying on a later throw.
            if (attrListSize < 0 || attrEnd > chunkEnd)
                throw new EvtxFormatException($"BinXML attribute list size {attrListSize} at {q} escapes chunk window");
            var attrCount = 0;
            while (q < attrEnd)
            {
                if (++attrCount > MaxAttributesPerElement)
                    throw new EvtxFormatException("BinXML attribute count exceeded the cap");
                var atok = U8(data, chunkBase, chunkEnd, q);
                if ((atok & 0x3f) != 0x06)
                    break; // not an AttributeNode — malformed attribute list, stop rather than misread
                q += 1;
                var anameOff = chunkBase + (int)U32(data, chunkBase, chunkEnd, q); // chunk-relative on disk
                q += 4;
                var (aname, anameLen) = ReadName(data, chunkBase, chunkEnd, anameOff);
                if (anameOff == q)
                    q += anameLen;
                object? aval;
                (aval, q) = DecodeValueOrSubst(data, chunkBase, chunkEnd, q);
                el.Attributes.Add((aname, aval));
            }
        }

        var closeTok = U8(data, chunkBase, chunkEnd, q) & 0x3f;
        if (closeTok == 0x03) // CloseEmptyElement — no children
            return (el, q + 1);
        if (closeTok != 0x02) // CloseStartElement expected before children
            throw new EvtxFormatException($"expected CloseStartElement/CloseEmptyElement at {q}, got 0x{closeTok:x2}");
        q += 1;

        while (true)
        {
            var ctok = U8(data, chunkBase, chunkEnd, q);
            var cbase = ctok & 0x3f;
            if (cbase == 0x04) // EndElement
                return (el, q + 1);
            if (cbase == 0x00) // EOF token — truncated content, degrade rather than throw
                return (el, q + 1);
            if (cbase == 0x01)
            {
                BinXmlElement child;
                (child, q) = DecodeElement(data, chunkBase, chunkEnd, q, templateCache, depth + 1);
                el.Children.Add(child);
            }
            else if (cbase is 0x05 or 0x0d or 0x0e)
            {
                object? val;
                (val, q) = DecodeValueOrSubst(data, chunkBase, chunkEnd, q);
                el.Children.Add(val ?? "");
            }
            else if (cbase == 0x07) // CDataSection — same 2-byte-length-prefixed UTF-16 shape as ValueText
            {
                var n = U16(data, chunkBase, chunkEnd, q + 1);
                Check(chunkBase, chunkEnd, q + 3, n * 2);
                el.Children.Add(Encoding.Unicode.GetString(data, q + 3, n * 2));
                q += 3 + n * 2;
            }
            else
            {
                throw new EvtxFormatException($"unhandled BinXML child token 0x{ctok:x2} at {q}");
            }
        }
    }

    /// <summary>Decode a ValueText node (<c>0x05</c>, type byte + content) or a substitution
    /// reference (<c>0x0d</c> normal / <c>0x0e</c> optional — same 4-byte <c>index(2)+type(1)+
    /// unused(1)</c> shape). Returns either a literal string or a <see cref="Subst"/> placeholder to
    /// be resolved against the current instantiation's values array.</summary>
    private static (object? Value, int NewP) DecodeValueOrSubst(byte[] data, int chunkBase, int chunkEnd, int p)
    {
        var tok = U8(data, chunkBase, chunkEnd, p);
        var baseTok = tok & 0x3f;
        if (baseTok == 0x05)
        {
            var vtype = U8(data, chunkBase, chunkEnd, p + 1);
            if (vtype == 0x01)
            {
                var n = U16(data, chunkBase, chunkEnd, p + 2);
                Check(chunkBase, chunkEnd, p + 4, n * 2);
                return (Encoding.Unicode.GetString(data, p + 4, n * 2), p + 4 + n * 2);
            }
            // Other inline-value types are not emitted by real EVTX ValueText nodes in the fields
            // this parser targets (System/EventData text is always UTF-16 String in practice) — degrade
            // to an empty string rather than guess an unverified layout.
            return ("", p + 2);
        }
        if (baseTok is 0x0d or 0x0e)
        {
            var idx = U16(data, chunkBase, chunkEnd, p + 1);
            return (new Subst(idx), p + 4);
        }
        throw new EvtxFormatException($"expected ValueText/Substitution token at {p}, got 0x{tok:x2}");
    }

    // ---- value rendering + record assembly -----------------------------------------------------

    private static string? RenderValue(
        byte[] data, int chunkBase, int chunkEnd, ResolvedValue v, Dictionary<int, BinXmlElement> templateCache,
        int depth, out BinXmlElement? nestedRoot, out IReadOnlyList<ResolvedValue> nestedValues)
    {
        nestedRoot = null;
        nestedValues = [];
        var baseType = v.Type & 0x7f; // high bit = array-of-type, not decoded distinctly here (§ scope)
        var span = data.AsSpan(v.AbsOffset, v.Length);
        switch (baseType)
        {
            case 0x00: return null; // NullType — an omitted OPTIONAL field, not a finding
            case 0x01: return Encoding.Unicode.GetString(span).TrimEnd('\0');
            case 0x02: return Encoding.ASCII.GetString(span).TrimEnd('\0');
            case 0x03: return span.Length >= 1 ? ((sbyte)span[0]).ToString() : null;
            case 0x04: return span.Length >= 1 ? span[0].ToString() : null;
            case 0x05: return span.Length >= 2 ? BinaryPrimitives.ReadInt16LittleEndian(span).ToString() : null;
            case 0x06: return span.Length >= 2 ? BinaryPrimitives.ReadUInt16LittleEndian(span).ToString() : null;
            case 0x07: return span.Length >= 4 ? BinaryPrimitives.ReadInt32LittleEndian(span).ToString() : null;
            case 0x08: return span.Length >= 4 ? BinaryPrimitives.ReadUInt32LittleEndian(span).ToString() : null;
            case 0x09: return span.Length >= 8 ? BinaryPrimitives.ReadInt64LittleEndian(span).ToString() : null;
            case 0x0a: return span.Length >= 8 ? BinaryPrimitives.ReadUInt64LittleEndian(span).ToString() : null;
            case 0x0b: return span.Length >= 4 ? BinaryPrimitives.ReadSingleLittleEndian(span).ToString("G", System.Globalization.CultureInfo.InvariantCulture) : null;
            case 0x0c: return span.Length >= 8 ? BinaryPrimitives.ReadDoubleLittleEndian(span).ToString("G", System.Globalization.CultureInfo.InvariantCulture) : null;
            case 0x0d: return span.Length >= 4 && BinaryPrimitives.ReadInt32LittleEndian(span) != 0 ? "true" : "false";
            case 0x0e: return span.Length == 0 ? null : Convert.ToHexString(span);
            case 0x0f: return span.Length == 16 ? new Guid(span).ToString() : Convert.ToHexString(span);
            case 0x10: return span.Length >= 8 ? BinaryPrimitives.ReadUInt64LittleEndian(span).ToString()
                           : span.Length >= 4 ? BinaryPrimitives.ReadUInt32LittleEndian(span).ToString() : null;
            case 0x11: // FileTime
                if (span.Length < 8) return null;
                var ft = BinaryPrimitives.ReadInt64LittleEndian(span);
                try { return DateTime.FromFileTimeUtc(ft).ToString("O"); }
                catch (ArgumentOutOfRangeException) { return null; }
            case 0x12: return span.Length == 16 ? FormatSystemTime(span) : null; // SYSTEMTIME
            case 0x13: return span.Length >= 8 ? FormatSid(span) : Convert.ToHexString(span);
            case 0x14: return span.Length >= 4 ? "0x" + BinaryPrimitives.ReadUInt32LittleEndian(span).ToString("x8") : null;
            case 0x15: return span.Length >= 8 ? "0x" + BinaryPrimitives.ReadUInt64LittleEndian(span).ToString("x16") : null;
            case 0x21: // nested BinXML — MAY or MAY NOT carry its own leading fragment header;
                       // verified BOTH shapes occur on real records (System.evtx had one, Security.evtx
                       // did not) — peek and skip conditionally rather than assume either.
                if (span.Length == 0) return null;
                var nestedP = span[0] == 0x0f ? v.AbsOffset + 4 : v.AbsOffset;
                var (root, vals, _) = DecodeFragment(data, chunkBase, chunkEnd, nestedP, templateCache, depth + 1);
                nestedRoot = root;
                nestedValues = vals;
                return null;
            default:
                return Convert.ToHexString(span);
        }
    }

    private static string FormatSid(ReadOnlySpan<byte> span)
    {
        var revision = span[0];
        var subAuthCount = span[1];
        if (span.Length < 8 + subAuthCount * 4)
            return Convert.ToHexString(span);
        long authority = 0;
        for (var i = 0; i < 6; i++)
            authority = (authority << 8) | span[2 + i];
        var sb = new StringBuilder("S-").Append(revision).Append('-').Append(authority);
        for (var i = 0; i < subAuthCount; i++)
            sb.Append('-').Append(BinaryPrimitives.ReadUInt32LittleEndian(span[(8 + i * 4)..]));
        return sb.ToString();
    }

    private static string FormatSystemTime(ReadOnlySpan<byte> span)
    {
        try
        {
            var year = BinaryPrimitives.ReadUInt16LittleEndian(span[0..]);
            var month = BinaryPrimitives.ReadUInt16LittleEndian(span[2..]);
            var day = BinaryPrimitives.ReadUInt16LittleEndian(span[6..]);
            var hour = BinaryPrimitives.ReadUInt16LittleEndian(span[8..]);
            var minute = BinaryPrimitives.ReadUInt16LittleEndian(span[10..]);
            var second = BinaryPrimitives.ReadUInt16LittleEndian(span[12..]);
            var ms = BinaryPrimitives.ReadUInt16LittleEndian(span[14..]);
            var dt = new DateTime(year, Math.Max(1, (int)month), Math.Max(1, (int)day), hour, minute, second, ms, DateTimeKind.Utc);
            return dt.ToString("O");
        }
        catch (ArgumentOutOfRangeException) { return Convert.ToHexString(span); }
    }

    private static string? ResolvePlaceholder(
        object? raw, byte[] data, int chunkBase, int chunkEnd, IReadOnlyList<ResolvedValue> values,
        Dictionary<int, BinXmlElement> templateCache, int depth,
        out BinXmlElement? nestedRoot, out IReadOnlyList<ResolvedValue> nestedValues)
    {
        nestedRoot = null;
        nestedValues = [];
        if (raw is Subst s)
        {
            if (s.Index < 0 || s.Index >= values.Count)
                return null;
            return RenderValue(data, chunkBase, chunkEnd, values[s.Index], templateCache, depth, out nestedRoot, out nestedValues);
        }
        return raw as string;
    }

    /// <summary>Parse one record's BinXML content into the flat System-field shape plus an
    /// EventData/UserData name/value dictionary — the two things this parser exists to extract
    /// (§ scope). Returns null if the fragment doesn't resolve to a recognizable <c>Event</c> root.
    /// </summary>
    private static EventRecord? ParseRecordBinXml(
        byte[] data, int chunkBase, int chunkEnd, int binXmlStart, int binXmlEnd,
        ulong recordId, DateTime? timeCreated, bool includeRawXml, Dictionary<int, BinXmlElement> templateCache)
    {
        var frag = U8(data, chunkBase, chunkEnd, binXmlStart);
        if ((frag & 0x3f) != 0x0f)
            return null; // not a fragment header — not a recognizable record
        var (root, values, _) = DecodeFragment(data, chunkBase, chunkEnd, binXmlStart + 4, templateCache, 0);
        if (root is null || !string.Equals(root.Name, "Event", StringComparison.Ordinal))
            return null;

        var system = root.Children.OfType<BinXmlElement>().FirstOrDefault(c => c.Name == "System");
        if (system is null)
            return null;

        // Null-safe by construction (§4.3: a hostile/truncated template can legitimately omit any of
        // these — a missing field must degrade to null, never NullReferenceException, which none of
        // ParseChunk's catch clauses would isolate).
        string? Text(BinXmlElement? el)
        {
            if (el is null) return null;
            foreach (var c in el.Children)
            {
                if (c is Subst or string)
                {
                    var v = ResolvePlaceholder(c, data, chunkBase, chunkEnd, values, templateCache, 0, out _, out _);
                    if (v is not null) return v;
                }
            }
            return null;
        }
        string? Attr(BinXmlElement? el, string name)
        {
            if (el is null) return null;
            foreach (var (an, av) in el.Attributes)
                if (an == name)
                    return ResolvePlaceholder(av, data, chunkBase, chunkEnd, values, templateCache, 0, out _, out _);
            return null;
        }
        BinXmlElement? Child(BinXmlElement? el, string name) => el?.Children.OfType<BinXmlElement>().FirstOrDefault(c => c.Name == name);

        var provider = Child(system, "Provider");
        var eventIdEl = Child(system, "EventID");
        var execution = Child(system, "Execution");
        var security = Child(system, "Security");

        int.TryParse(Text(eventIdEl) ?? "0", out var eventId);
        int? qualifiers = int.TryParse(Attr(eventIdEl, "Qualifiers"), out var q) ? q : null;
        long.TryParse(Attr(execution, "ProcessID"), out var pid);
        long.TryParse(Attr(execution, "ThreadID"), out var tid);
        // Absent must stay null, not 0 — Level=0 is LogAlways, a real value, and Task=0 is "None".
        // pid/tid on the constructor below already map 0 -> null; these two must agree with them.
        long? level = long.TryParse(Text(Child(system, "Level")) ?? "", out var lv) ? lv : null;
        long? task = long.TryParse(Text(Child(system, "Task")) ?? "", out var tk) ? tk : null;

        var eventData = new Dictionary<string, string?>(StringComparer.Ordinal);
        var eventDataOrUserData = root.Children.OfType<BinXmlElement>()
            .FirstOrDefault(c => c.Name is "EventData" or "UserData");
        BinXmlElement? nestedPayloadRoot = null;
        IReadOnlyList<ResolvedValue> nestedPayloadValues = values;
        if (eventDataOrUserData is null)
        {
            // The whole EventData/UserData payload is commonly delivered as a single nested-BinXML
            // TEXT child of <Event> (verified — neither wrapped by a literal element name in the
            // outer template, since the nested fragment carries its own root element name).
            foreach (var c in root.Children)
            {
                if (c is not Subst s || s.Index >= values.Count) continue;
                var rv = RenderValue(data, chunkBase, chunkEnd, values[s.Index], templateCache, 0, out var nr, out var nv);
                if (nr is not null && nr.Name is "EventData" or "UserData")
                {
                    eventDataOrUserData = nr;
                    nestedPayloadRoot = nr;
                    nestedPayloadValues = nv;
                }
                _ = rv;
            }
        }
        if (eventDataOrUserData is not null)
            FlattenEventData(eventDataOrUserData, data, chunkBase, chunkEnd,
                nestedPayloadRoot is null ? values : nestedPayloadValues, templateCache, eventData);

        string? rawXml = null;
        if (includeRawXml)
        {
            var sb = new StringBuilder();
            RenderXmlBounded(root, data, chunkBase, chunkEnd, values, templateCache, sb, 0);
            rawXml = sb.Length > MaxRawXmlChars ? sb.ToString(0, MaxRawXmlChars) + "…[truncated]" : sb.ToString();
        }

        return new EventRecord(
            recordId, timeCreated, eventId, qualifiers,
            Attr(provider, "Name"), Attr(provider, "Guid"),
            Text(Child(system, "Channel")), Text(Child(system, "Computer")),
            Attr(security, "UserID"),
            pid == 0 ? null : pid, tid == 0 ? null : tid, level, task,
            Text(Child(system, "Keywords")),
            eventData, rawXml);
    }

    /// <summary>Flatten an EventData/UserData payload into name/value pairs — each descendant LEAF
    /// element (no element children of its own) becomes one entry, keyed by its <c>Name</c> attribute
    /// when present (the classic <c>&lt;Data Name="X"&gt;value&lt;/Data&gt;</c> shape) else its own
    /// tag name (manifest-based UserData's named fields), disambiguated on collision. Recurses through
    /// pure-wrapper elements (nested <c>EventXML</c>, an unnamed <c>Data</c> holding further
    /// structure) exactly once per level — bounded by <see cref="MaxElementDepth"/> transitively via
    /// the tree's own construction depth cap.</summary>
    private static void FlattenEventData(
        BinXmlElement container, byte[] data, int chunkBase, int chunkEnd, IReadOnlyList<ResolvedValue> values,
        Dictionary<int, BinXmlElement> templateCache, Dictionary<string, string?> outMap)
    {
        var seen = new Dictionary<string, int>(StringComparer.Ordinal);
        void Walk(BinXmlElement el, IReadOnlyList<ResolvedValue> scope, int depth)
        {
            if (depth > MaxElementDepth)
                return;
            foreach (var c in el.Children)
            {
                // A manifest-based UserData payload arrives as a NESTED BinXML FRAGMENT in a
                // substitution slot inside <UserData>, not as literal child elements — so a walk that
                // only follows BinXmlElement children steps straight over it and the record flattens
                // to NOTHING. The caller already handles this shape one level up, at <Event>; it was
                // never handled here.
                //
                // MEASURED on the W11 real-host sweep: all 796 'Interactive Sessions' rows carried
                // ZERO data_* fields. Their <User>, <SessionID> and <Address> sat unparsed inside
                // raw_xml, so the actor never reached user_account (leaving user_sid = S-1-5-18, the
                // WRITER — the exact §1b trap), the SessionID never reached data_SessionID, and the
                // §2c episode merge keyed on it could not fire on a single record. Both of those
                // features were correctly built and were dead code against a real host.
                if (c is Subst s2 && s2.Index < scope.Count)
                {
                    var _unused = RenderValue(data, chunkBase, chunkEnd, scope[s2.Index], templateCache, 0,
                        out var nestedRoot, out var nestedValues);
                    if (nestedRoot is not null)
                        Walk(nestedRoot, nestedValues, depth + 1);
                    continue;
                }
                if (c is not BinXmlElement child)
                    continue;
                if (child.Children.OfType<BinXmlElement>().Any())
                {
                    Walk(child, scope, depth + 1);
                    continue;
                }
                var nameAttr = child.Attributes.FirstOrDefault(a => a.Name == "Name").Value;
                var key = (nameAttr is not null
                    ? ResolvePlaceholder(nameAttr, data, chunkBase, chunkEnd, scope, templateCache, 0, out _, out _)
                    : null) ?? child.Name;
                if (seen.TryGetValue(key, out var n))
                {
                    seen[key] = n + 1;
                    key = $"{key}_{n + 1}";
                }
                else
                {
                    seen[key] = 0;
                }
                string? text = null;
                foreach (var gc in child.Children)
                {
                    if (gc is Subst or string)
                    {
                        text = ResolvePlaceholder(gc, data, chunkBase, chunkEnd, scope, templateCache, 0, out _, out _);
                        if (text is not null) break;
                    }
                }
                outMap[key] = text;
            }
        }
        Walk(container, values, 0);
    }

    /// <summary>Best-effort, BOUNDED XML text rendering — Lab-tier only (§ Q3). Not a faithful
    /// re-serialization (no namespace/escaping edge cases beyond the basics); good enough for an
    /// analyst to eyeball the raw record shape without depending on it for parsing.</summary>
    private static void RenderXmlBounded(
        BinXmlElement el, byte[] data, int chunkBase, int chunkEnd, IReadOnlyList<ResolvedValue> values,
        Dictionary<int, BinXmlElement> templateCache, StringBuilder sb, int depth)
    {
        // A hostile file can chain nested BinXml substitutions far deeper than MaxRawXmlChars bounds
        // (empty element names cost ~2 chars a level), and a StackOverflowException is UNCATCHABLE —
        // it would kill the whole scan, not just this record. The depth budget must therefore be
        // enforced here AND carried into ResolvePlaceholder, not restarted at 0 on every level.
        if (depth > MaxNestedBinXmlDepth) return;
        if (sb.Length > MaxRawXmlChars) return;
        sb.Append('<').Append(Escape(el.Name));
        foreach (var (an, av) in el.Attributes)
        {
            var v = ResolvePlaceholder(av, data, chunkBase, chunkEnd, values, templateCache, depth, out _, out _);
            if (v is not null)
                sb.Append(' ').Append(Escape(an)).Append("=\"").Append(Escape(v)).Append('"');
        }
        if (el.Children.Count == 0)
        {
            sb.Append("/>");
            return;
        }
        sb.Append('>');
        foreach (var c in el.Children)
        {
            if (sb.Length > MaxRawXmlChars) break;
            if (c is BinXmlElement ce)
                RenderXmlBounded(ce, data, chunkBase, chunkEnd, values, templateCache, sb, depth + 1);
            else if (c is Subst or string)
            {
                var v = ResolvePlaceholder(c, data, chunkBase, chunkEnd, values, templateCache, depth, out var nr, out var nv);
                if (nr is not null)
                    RenderXmlBounded(nr, data, chunkBase, chunkEnd, values: nv, templateCache, sb, depth + 1);
                else if (v is not null)
                    sb.Append(Escape(v));
            }
        }
        sb.Append("</").Append(Escape(el.Name)).Append('>');
    }

    private static string Escape(string s) =>
        s.Replace("&", "&amp;").Replace("<", "&lt;").Replace(">", "&gt;").Replace("\"", "&quot;");

    // ---- CRC32 -------------------------------------------------------------------------------------

    /// <summary>True if the standard CRC32 (ISO-3309/gzip polynomial — reusing
    /// <see cref="FormatStructure.Crc32"/>, already vendored in this assembly for the carver's PNG/ZIP
    /// checksums; O2 — no new dependency, no second hand-rolled CRC table) over
    /// <c>bytes[part1Offset..part1Offset+part1Len) ++ bytes[part2Offset..part2Offset+part2Len)</c>
    /// equals the little-endian uint32 at <paramref name="expectedOffset"/> — verified against real
    /// file/chunk header bytes (both the file header's single-range shape, <c>part2Len == 0</c>, and
    /// the chunk header's two-range-with-a-gap shape). <see cref="FormatStructure.Crc32"/> only takes
    /// one contiguous span, so the two ranges are copied into one small scratch buffer first — both
    /// ranges together are at most 512 bytes (a chunk header), never worth streaming.</summary>
    private static bool Crc32Matches(byte[] data, int part1Offset, int part1Len, int part2Offset, int part2Len, int expectedOffset)
    {
        if (part1Offset + part1Len > data.Length || part2Offset + part2Len > data.Length || expectedOffset + 4 > data.Length)
            return false;
        Span<byte> scratch = stackalloc byte[part1Len + part2Len];
        data.AsSpan(part1Offset, part1Len).CopyTo(scratch);
        if (part2Len > 0)
            data.AsSpan(part2Offset, part2Len).CopyTo(scratch[part1Len..]);
        var actual = FormatStructure.Crc32(scratch);
        var expected = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(expectedOffset, 4));
        return actual == expected;
    }
}
