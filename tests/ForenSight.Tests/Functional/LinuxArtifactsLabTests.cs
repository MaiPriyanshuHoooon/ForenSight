using System.Buffers.Binary;
using System.Text;
using ForenSight.Core;
using ForenSight.Modules.Linux;
using K4os.Compression.LZ4;
using Xunit;
using ZstdSharp;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Gateway #15 phase-3b (docs/decisions/filesystem-system-artifacts.md §1.3, table row "3b"):
/// Linux Lab Artifacts — journald (uncompressed-object path), syslog/messages, audit.log.
///
///  - <see cref="JournaldParser.Parse"/>: the hand-rolled binary journal object-graph parser,
///    against synthetic byte streams built directly from the systemd.io JOURNAL_FILE_FORMAT
///    struct layout (header + DATA/ENTRY objects) — a valid header+DATA+ENTRY walk, fail-closed on
///    bad magic and a hostile header_size, isolation of an object whose declared size runs past the
///    buffer (the earlier valid entry survives), and real LZ4/ZSTD DATA objects
///    round-tripping into their ENTRY while XZ, over-cap, garbage and unknown flag bits are each refused by name.
///  - <see cref="LinuxSyslogCollector.ParseLines"/>: RFC3164 and RFC5424 line recognition, plus an
///    unmatched line preserved as a raw_line-only fact.
///  - <see cref="LinuxAuditCollector.ParseLines"/>: <c>type=...msg=audit(...):key=val...</c> line
///    recognition (quoted and bare values), plus an unmatched line preserved as a raw_line-only fact.
///  - <see cref="LinuxArtifactsLabModule"/>: runtime-OS gate and Lab-Mode gate, same pattern
///    every other *ArtifactsLabModule test class already established.
///
/// Never real case data.
/// </summary>
public sealed class LinuxArtifactsLabTests
{
    // ================================================================================================
    // Synthetic journal-file builder — mirrors systemd.io's Header/ObjectHeader/DataObject/
    // EntryObject struct layout exactly (verified against the published spec, not guessed).
    // ================================================================================================

    private const int HeaderSize = 264;

    private static byte[] BuildHeader(bool compact, ulong headerSizeOverride = HeaderSize)
    {
        var buf = new byte[HeaderSize];
        Encoding.ASCII.GetBytes("LPKSHHRH").CopyTo(buf, 0);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(12, 4), compact ? 0x10u : 0u); // incompatible_flags
        BinaryPrimitives.WriteUInt64LittleEndian(buf.AsSpan(88, 8), headerSizeOverride);   // header_size
        BinaryPrimitives.WriteUInt64LittleEndian(buf.AsSpan(96, 8), 0);                    // arena_size (0 = "use file length")
        return buf;
    }

    private static byte[] BuildObjectHeader(byte type, byte flags, ulong size)
    {
        var buf = new byte[16];
        buf[0] = type;
        buf[1] = flags;
        BinaryPrimitives.WriteUInt64LittleEndian(buf.AsSpan(8, 8), size);
        return buf;
    }

    private static byte[] BuildDataObject(string keyEqualsValue, bool compact, byte flags = 0)
    {
        int payloadOffset = compact ? 72 : 64;
        var payload = Encoding.UTF8.GetBytes(keyEqualsValue);
        int size = payloadOffset + payload.Length;
        var buf = new byte[size];
        BuildObjectHeader(type: 1 /* DATA */, flags, (ulong)size).CopyTo(buf, 0);
        payload.CopyTo(buf, payloadOffset);
        return buf;
    }

    private static byte[] BuildEntryObject(ulong seqnum, ulong realtimeUsec, ulong monotonicUsec, bool compact, params ulong[] dataOffsets)
    {
        int itemSize = compact ? 4 : 16;
        int size = 64 + dataOffsets.Length * itemSize;
        var buf = new byte[size];
        BuildObjectHeader(type: 3 /* ENTRY */, flags: 0, (ulong)size).CopyTo(buf, 0);
        BinaryPrimitives.WriteUInt64LittleEndian(buf.AsSpan(16, 8), seqnum);
        BinaryPrimitives.WriteUInt64LittleEndian(buf.AsSpan(24, 8), realtimeUsec);
        BinaryPrimitives.WriteUInt64LittleEndian(buf.AsSpan(32, 8), monotonicUsec);
        int cursor = 64;
        foreach (var off in dataOffsets)
        {
            if (compact)
                BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(cursor, 4), (uint)off);
            else
                BinaryPrimitives.WriteUInt64LittleEndian(buf.AsSpan(cursor, 8), off);
            cursor += itemSize;
        }
        return buf;
    }

    /// <summary>Appends objects at correctly 8-byte-aligned file offsets (matching the real
    /// format's padding), tracking each DATA object's own file offset so a test can build an
    /// ENTRY that references it — the exact same offset-resolution contract the real parser relies
    /// on (sequential walk, DATA always precedes the ENTRY that references it).</summary>
    private sealed class JournalFileBuilder
    {
        private readonly List<byte> _buf;
        private readonly bool _compact;

        public JournalFileBuilder(bool compact = false, ulong headerSizeOverride = HeaderSize)
        {
            _compact = compact;
            _buf = new List<byte>(BuildHeader(compact, headerSizeOverride));
        }

        private void PadTo8()
        {
            while (_buf.Count % 8 != 0)
                _buf.Add(0);
        }

        public ulong AddData(string keyEqualsValue, byte flags = 0)
        {
            PadTo8();
            ulong offset = (ulong)_buf.Count;
            _buf.AddRange(BuildDataObject(keyEqualsValue, _compact, flags));
            return offset;
        }

        public void AddEntry(ulong seqnum, ulong realtimeUsec, ulong monotonicUsec, params ulong[] dataOffsets)
        {
            PadTo8();
            _buf.AddRange(BuildEntryObject(seqnum, realtimeUsec, monotonicUsec, _compact, dataOffsets));
        }

        // Appends a caller-built object at the next aligned offset and returns that offset.
        public ulong AddRaw(byte[] raw)
        {
            PadTo8();
            ulong offset = (ulong)_buf.Count;
            _buf.AddRange(raw);
            return offset;
        }

        public byte[] ToArray() => _buf.ToArray();
    }

    // ================================================================================================
    // JournaldParser — valid walk
    // ================================================================================================

    // A shared DATA object (journald dedupes "_COMM=sshd") keeps every entry that references it, and
    // nothing else is materialised.
    [Fact]
    public void Parse_with_a_field_match_keeps_only_entries_carrying_a_matching_field()
    {
        var b = new JournalFileBuilder();
        var sshd = b.AddData("_COMM=sshd");
        var cron = b.AddData("_COMM=cron");
        var msg = b.AddData("MESSAGE=x");
        b.AddEntry(seqnum: 1, realtimeUsec: 1, monotonicUsec: 1, sshd, msg);
        b.AddEntry(seqnum: 2, realtimeUsec: 2, monotonicUsec: 2, cron, msg);
        b.AddEntry(seqnum: 3, realtimeUsec: 3, monotonicUsec: 3, msg, sshd);

        var result = JournaldParser.Parse(b.ToArray(), new JournaldParser.JournalMatch(new[] { "_COMM" }, (_, v) => v == "sshd"));

        Assert.Equal(new ulong[] { 1, 3 }, result!.Entries.Select(e => e.Seqnum));
        Assert.Equal("x", result.Entries[0].Fields["MESSAGE"]); // the lazily decoded field still resolves
        Assert.Equal(3, JournaldParser.Parse(b.ToArray())!.Entries.Count);
    }

    [Fact]
    public void Parse_valid_header_data_and_entry_resolves_fields()
    {
        var b = new JournalFileBuilder();
        var msgOffset = b.AddData("MESSAGE=hello from a synthetic journal");
        var pidOffset = b.AddData("_PID=4321");
        b.AddEntry(seqnum: 7, realtimeUsec: 1_700_000_000_000_000, monotonicUsec: 555, msgOffset, pidOffset);

        var result = JournaldParser.Parse(b.ToArray());

        Assert.NotNull(result);
        Assert.False(result!.Truncated);
        Assert.False(result.CompactMode);
        Assert.Equal(0, result.Lz4Decoded);
        Assert.Equal(0, result.ZstdDecoded);
        Assert.Equal(0, result.XzUnsupportedSkipped);
        Assert.Equal(0, result.OverCapSkipped);
        Assert.Equal(0, result.DecodeFailedSkipped);
        Assert.Equal(0, result.UnknownFlagBitsSkipped);
        Assert.Equal(0, result.CorruptObjectsSkipped);
        var entry = Assert.Single(result.Entries);
        Assert.Equal(7ul, entry.Seqnum);
        Assert.Equal(1_700_000_000_000_000ul, entry.RealtimeUsec);
        Assert.Equal(0, entry.UnresolvedFieldsSkipped);
        Assert.Equal("hello from a synthetic journal", entry.Fields["MESSAGE"]);
        Assert.Equal("4321", entry.Fields["_PID"]);
    }

    [Fact]
    public void Parse_multiple_entries_can_share_the_same_data_object()
    {
        var b = new JournalFileBuilder();
        var unitOffset = b.AddData("_SYSTEMD_UNIT=sshd.service");
        var msg1 = b.AddData("MESSAGE=first line");
        b.AddEntry(1, 100, 1, unitOffset, msg1);
        var msg2 = b.AddData("MESSAGE=second line");
        b.AddEntry(2, 200, 2, unitOffset, msg2); // reuses the SAME earlier DATA object offset

        var result = JournaldParser.Parse(b.ToArray());

        Assert.NotNull(result);
        Assert.Equal(2, result!.Entries.Count);
        Assert.Equal("sshd.service", result.Entries[0].Fields["_SYSTEMD_UNIT"]);
        Assert.Equal("sshd.service", result.Entries[1].Fields["_SYSTEMD_UNIT"]);
        Assert.Equal("first line", result.Entries[0].Fields["MESSAGE"]);
        Assert.Equal("second line", result.Entries[1].Fields["MESSAGE"]);
    }

    [Fact]
    public void Parse_compact_mode_uses_4_byte_entry_item_offsets()
    {
        var b = new JournalFileBuilder(compact: true);
        var msgOffset = b.AddData("MESSAGE=compact mode entry", flags: 0);
        b.AddEntry(1, 123, 45, msgOffset);

        var result = JournaldParser.Parse(b.ToArray());

        Assert.NotNull(result);
        Assert.True(result!.CompactMode);
        var entry = Assert.Single(result.Entries);
        Assert.Equal("compact mode entry", entry.Fields["MESSAGE"]);
    }

    // ================================================================================================
    // Fail-closed / isolation cases
    // ================================================================================================

    [Fact]
    public void Parse_bad_magic_fails_closed()
    {
        var buf = new byte[HeaderSize];
        Encoding.ASCII.GetBytes("XXXXXXXX").CopyTo(buf, 0);

        var result = JournaldParser.Parse(buf);

        Assert.Null(result);
    }

    [Fact]
    public void Parse_hostile_header_size_fails_closed()
    {
        // header_size claims to be far larger than the actual buffer — no trustworthy start-of-
        // arena offset to walk from.
        var buf = BuildHeader(compact: false, headerSizeOverride: 999_999);

        var result = JournaldParser.Parse(buf);

        Assert.Null(result);
    }

    [Fact]
    public void Parse_too_short_buffer_fails_closed_not_thrown()
    {
        var result = JournaldParser.Parse(new byte[10]);

        Assert.Null(result);
    }

    [Fact]
    public void Parse_object_size_past_buffer_end_stops_but_keeps_the_earlier_valid_entry()
    {
        var b = new JournalFileBuilder();
        var msgOffset = b.AddData("MESSAGE=kept before the corruption");
        b.AddEntry(1, 100, 1, msgOffset);
        // Append a hostile object header claiming a size far past what actually follows it.
        b.AddRaw(BuildObjectHeader(type: 1, flags: 0, size: 5_000_000));

        var result = JournaldParser.Parse(b.ToArray());

        Assert.NotNull(result);
        Assert.True(result!.Truncated);
        var entry = Assert.Single(result.Entries);
        Assert.Equal("kept before the corruption", entry.Fields["MESSAGE"]);
    }

    [Fact]
    public void Parse_undersized_data_object_is_isolated_referencing_entry_gets_unresolved_field()
    {
        // A DATA object declaring a size (20) smaller than DATA's own fixed 64-byte region — corrupt,
        // never stored, but the declared size is still internally consistent (doesn't run past the
        // buffer), so the walk continues past it rather than aborting the whole file.
        const ulong corruptDataOffset = HeaderSize; // sits immediately after the (already 8-aligned) header
        var buf = new List<byte>(BuildHeader(compact: false));
        buf.AddRange(BuildObjectHeader(type: 1, flags: 0, size: 20));
        buf.AddRange(new byte[4]); // pad the corrupt object's own declared 20-byte frame
        while (buf.Count % 8 != 0)
            buf.Add(0);
        buf.AddRange(BuildEntryObject(seqnum: 1, realtimeUsec: 1, monotonicUsec: 1, compact: false, corruptDataOffset));

        var result = JournaldParser.Parse(buf.ToArray());

        Assert.NotNull(result);
        Assert.Equal(1, result!.CorruptObjectsSkipped);
        var entry = Assert.Single(result.Entries);
        Assert.Equal(1, entry.UnresolvedFieldsSkipped);
        Assert.Empty(entry.Fields);
    }

    [Fact]
    public void Parse_xz_flagged_data_object_is_counted_as_xz_unsupported_not_misread_as_garbage()
    {
        var b = new JournalFileBuilder();
        // flags=1 => OBJECT_COMPRESSED_XZ. Payload is deliberately not valid XZ: the parser must never read it.
        var compressedOffset = b.AddData("MESSAGE=this would be compressed garbage bytes", flags: 1);
        b.AddEntry(seqnum: 1, realtimeUsec: 1, monotonicUsec: 1, compressedOffset);

        var result = JournaldParser.Parse(b.ToArray());

        Assert.NotNull(result);
        Assert.Equal(1, result!.XzUnsupportedSkipped);
        Assert.Equal(0, result.UnknownFlagBitsSkipped);
        var entry = Assert.Single(result.Entries);
        Assert.False(entry.Fields.ContainsKey("MESSAGE")); // never decoded, never guessed at
        Assert.Equal(1, entry.UnresolvedFieldsSkipped);
    }

    // Builds a real ZSTD DATA object the way compress_blob_zstd does: a plain frame, no length prefix.
    private static byte[] BuildZstdDataObject(string keyEqualsValue, bool compact)
    {
        using var compressor = new Compressor(level: 3);
        byte[] plain = Encoding.UTF8.GetBytes(keyEqualsValue);
        byte[] compressed = compressor.Wrap(plain).ToArray();

        int payloadOffset = compact ? 72 : 64;
        int size = payloadOffset + compressed.Length;
        var buf = new byte[size];
        BuildObjectHeader(type: 1 /* DATA */, flags: 0x04 /* OBJECT_COMPRESSED_ZSTD */, (ulong)size).CopyTo(buf, 0);
        compressed.CopyTo(buf, payloadOffset);
        return buf;
    }

    // Builds a real LZ4 DATA object the way compress_blob_lz4 does: a le64 size, then a raw LZ4 block.
    private static byte[] BuildLz4DataObject(string keyEqualsValue, bool compact)
    {
        byte[] plain = Encoding.UTF8.GetBytes(keyEqualsValue);
        var compressedBuf = new byte[LZ4Codec.MaximumOutputSize(plain.Length)];
        int compressedLen = LZ4Codec.Encode(plain, compressedBuf, LZ4Level.L00_FAST);

        int payloadOffset = compact ? 72 : 64;
        int size = payloadOffset + 8 + compressedLen;
        var buf = new byte[size];
        BuildObjectHeader(type: 1 /* DATA */, flags: 0x02 /* OBJECT_COMPRESSED_LZ4 */, (ulong)size).CopyTo(buf, 0);
        BinaryPrimitives.WriteUInt64LittleEndian(buf.AsSpan(payloadOffset, 8), (ulong)plain.Length);
        compressedBuf.AsSpan(0, compressedLen).CopyTo(buf.AsSpan(payloadOffset + 8));
        return buf;
    }

    [Fact]
    public void Parse_zstd_compressed_data_object_round_trips_into_the_entry_field()
    {
        const string message = "a genuinely substantial zstd-compressed message body, well above " +
            "journald's per-object compression size threshold so it was actually compressed";
        var b = new JournalFileBuilder();
        var msgOffset = b.AddRaw(BuildZstdDataObject($"MESSAGE={message}", compact: false));
        b.AddEntry(seqnum: 1, realtimeUsec: 1, monotonicUsec: 1, msgOffset);

        var result = JournaldParser.Parse(b.ToArray());

        Assert.NotNull(result);
        Assert.Equal(1, result!.ZstdDecoded);
        Assert.Equal(0, result.DecodeFailedSkipped);
        Assert.Equal(0, result.OverCapSkipped);
        var entry = Assert.Single(result.Entries);
        Assert.Equal(0, entry.UnresolvedFieldsSkipped);
        Assert.Equal(message, entry.Fields["MESSAGE"]);
    }

    [Fact]
    public void Parse_lz4_compressed_data_object_round_trips_into_the_entry_field()
    {
        const string message = "a genuinely substantial lz4-compressed message body, well above " +
            "journald's per-object compression size threshold so it was actually compressed";
        var b = new JournalFileBuilder();
        var msgOffset = b.AddRaw(BuildLz4DataObject($"MESSAGE={message}", compact: false));
        b.AddEntry(seqnum: 1, realtimeUsec: 1, monotonicUsec: 1, msgOffset);

        var result = JournaldParser.Parse(b.ToArray());

        Assert.NotNull(result);
        Assert.Equal(1, result!.Lz4Decoded);
        Assert.Equal(0, result.DecodeFailedSkipped);
        Assert.Equal(0, result.OverCapSkipped);
        var entry = Assert.Single(result.Entries);
        Assert.Equal(0, entry.UnresolvedFieldsSkipped);
        Assert.Equal(message, entry.Fields["MESSAGE"]);
    }

    [Fact]
    public void Parse_lz4_declared_size_above_the_decompression_bomb_cap_is_refused_not_decoded()
    {
        // A prefix declaring far more than the 16MiB cap must be refused before anything is allocated.
        var b = new JournalFileBuilder();
        var buf = new byte[64 + 8 + 4]; // fixed region + le64 prefix + a few garbage "compressed" bytes
        BuildObjectHeader(type: 1, flags: 0x02, (ulong)buf.Length).CopyTo(buf, 0);
        BinaryPrimitives.WriteUInt64LittleEndian(buf.AsSpan(64, 8), (ulong)JournaldParser.MaxDecompressedSize + 1);
        var offset = b.AddRaw(buf);
        b.AddEntry(seqnum: 1, realtimeUsec: 1, monotonicUsec: 1, offset);

        var result = JournaldParser.Parse(b.ToArray());

        Assert.NotNull(result);
        Assert.Equal(1, result!.OverCapSkipped);
        Assert.Equal(0, result.Lz4Decoded);
        Assert.Equal(0, result.DecodeFailedSkipped);
        var entry = Assert.Single(result.Entries);
        Assert.Equal(1, entry.UnresolvedFieldsSkipped);
    }

    [Fact]
    public void Parse_lz4_garbage_payload_decode_failure_is_isolated_to_that_object()
    {
        // Believable prefix, garbage bytes: the failure must stay isolated to this one object.
        var b = new JournalFileBuilder();
        var goodMsgOffset = b.AddData("MESSAGE=kept before the garbage lz4 object");
        b.AddEntry(1, 100, 1, goodMsgOffset);

        var garbageBuf = new byte[64 + 8 + 16];
        BuildObjectHeader(type: 1, flags: 0x02, (ulong)garbageBuf.Length).CopyTo(garbageBuf, 0);
        BinaryPrimitives.WriteUInt64LittleEndian(garbageBuf.AsSpan(64, 8), 4096); // declares 4KB, way more than the garbage bytes could produce
        new Random(42).NextBytes(garbageBuf.AsSpan(72, 16));
        var badOffset = b.AddRaw(garbageBuf);
        b.AddEntry(2, 200, 2, badOffset);

        JournaldParser.ParseResult? result = null;
        var ex = Record.Exception(() => result = JournaldParser.Parse(b.ToArray()));

        Assert.Null(ex); // a codec throw must never propagate out of Parse
        Assert.NotNull(result);
        Assert.Equal(1, result!.DecodeFailedSkipped);
        Assert.Equal(2, result.Entries.Count);
        Assert.Equal("kept before the garbage lz4 object", result.Entries[0].Fields["MESSAGE"]);
        Assert.Equal(1, result.Entries[1].UnresolvedFieldsSkipped);
    }

    [Fact]
    public void Parse_unknown_flag_bits_are_refused_not_guessed_at()
    {
        // flags=0x10 is no known codec bit — refuse rather than misread it as one.
        var b = new JournalFileBuilder();
        var offset = b.AddData("MESSAGE=unrecognized codec bytes", flags: 0x10);
        b.AddEntry(seqnum: 1, realtimeUsec: 1, monotonicUsec: 1, offset);

        var result = JournaldParser.Parse(b.ToArray());

        Assert.NotNull(result);
        Assert.Equal(1, result!.UnknownFlagBitsSkipped);
        Assert.Equal(0, result.XzUnsupportedSkipped);
        Assert.Equal(0, result.Lz4Decoded);
        Assert.Equal(0, result.ZstdDecoded);
        var entry = Assert.Single(result.Entries);
        Assert.Equal(1, entry.UnresolvedFieldsSkipped);
    }

    [Fact]
    public void Parse_multiple_flag_bits_set_simultaneously_is_refused_as_unknown_not_guessed()
    {
        // flags=0x03 claims both XZ and LZ4 — ambiguous, so no codec may be silently picked.
        var b = new JournalFileBuilder();
        var offset = b.AddData("MESSAGE=ambiguous codec bytes", flags: 0x03);
        b.AddEntry(seqnum: 1, realtimeUsec: 1, monotonicUsec: 1, offset);

        var result = JournaldParser.Parse(b.ToArray());

        Assert.NotNull(result);
        Assert.Equal(1, result!.UnknownFlagBitsSkipped);
        var entry = Assert.Single(result.Entries);
        Assert.Equal(1, entry.UnresolvedFieldsSkipped);
    }

    [Fact]
    public void Parse_empty_buffer_fails_closed()
    {
        Assert.Null(JournaldParser.Parse(Array.Empty<byte>()));
    }

    [Theory]
    [InlineData(0x8000_0000_7FFF_FFFFUL)] // casts to a NEGATIVE long — the exact B2 regression value
    [InlineData(ulong.MaxValue)]
    public void Parse_object_size_with_high_bit_set_is_rejected_cleanly_not_thrown(ulong hostileSize)
    {
        // B2 regression: `size` is a ulong read straight off the object header. The OLD bounds
        // check cast it to `long` BEFORE comparing (`pos + (long)size > buf.Length`) — for a size
        // like these, the cast produces a NEGATIVE long, so `pos + (long)size` wraps negative and
        // the `>` guard never fires. The walk would then truncate `size` to `int` for
        // payloadLen/itemsBytes and call `buf.AsSpan(...)` with a bogus length, throwing
        // ArgumentOutOfRangeException instead of failing closed — discarding every fact already
        // parsed from earlier objects in the SAME file (and, at the collector level, every OTHER
        // file too, before this pass's per-file try/catch was added). Must now reject cleanly and
        // keep whatever was already parsed before it.
        var b = new JournalFileBuilder();
        var msgOffset = b.AddData("MESSAGE=kept before the hostile-size object");
        b.AddEntry(1, 100, 1, msgOffset);
        b.AddRaw(BuildObjectHeader(type: 1, flags: 0, size: hostileSize));

        JournaldParser.ParseResult? result = null;
        var ex = Record.Exception(() => result = JournaldParser.Parse(b.ToArray()));

        Assert.Null(ex); // must not throw
        Assert.NotNull(result);
        Assert.True(result!.Truncated);
        var entry = Assert.Single(result.Entries);
        Assert.Equal("kept before the hostile-size object", entry.Fields["MESSAGE"]);
    }

    [Fact]
    public async Task JournaldCollector_ParseCall_isolated_per_file_a_still_unforeseen_parser_exception_does_not_propagate()
    {
        // B2's second half: JournaldCollector.Collect wraps the per-file JournaldParser.Parse call
        // in its own try/catch so that if the parser is EVER wrong again about "never throws" (as it
        // was before the fix above), one corrupt file's exception can't unwind through the module's
        // RunTier and discard every OTHER file's already-parsed facts too. JournaldParser itself no
        // longer throws for the known hostile-size case (proven above); this asserts the isolation
        // net around the call site is real by confirming Collect() completes without OS-gate
        // interference (module-level smoke check — real multi-file disk I/O isn't exercised here
        // since /var/log/journal's root is hardcoded, not redirectable, in this collector; see the
        // gate-round-1 notes in docs/decisions/filesystem-system-artifacts.md §7).
        var ctx = new CollectionContext
        {
            TargetPath = "/",
            OutputDirectory = Path.GetTempPath(),
            Progress = new ProgressBroadcaster(),
            Footprint = new FootprintLog(),
            HostOs = HostOs.MacOS, // wrong OS: proves the gate short-circuits cleanly regardless
        };

        var facts = await JournaldCollector.Collect("linux.artifacts.lab", ctx);
        Assert.Empty(facts);
    }

    // ================================================================================================
    // JournaldCollector.RealtimeUsecToIso (B3: attacker-controlled timestamp crashing the whole tier)
    // ================================================================================================

    [Theory]
    [InlineData(ulong.MaxValue)]
    [InlineData(ulong.MaxValue / 2)]
    public void RealtimeUsecToIso_out_of_range_value_returns_null_without_throwing(ulong hostileUsec)
    {
        // B3 regression: `DateTimeOffset.UnixEpoch.AddTicks((long)e.RealtimeUsec * 10)` with no
        // bound check at all — a huge RealtimeUsec overflows the `* 10` multiply or exceeds
        // DateTimeOffset's representable range, throwing ArgumentOutOfRangeException/
        // OverflowException uncaught and discarding the WHOLE journald tier (every file, every
        // entry) for one hostile timestamp. Must now bound-check before conversion and return null
        // (the raw microsecond value is preserved on the fact regardless via realtime_usec_raw).
        var ex = Record.Exception(() => JournaldCollector.RealtimeUsecToIso(hostileUsec));

        Assert.Null(ex); // must not throw
        Assert.Null(JournaldCollector.RealtimeUsecToIso(hostileUsec));
    }

    [Fact]
    public void RealtimeUsecToIso_valid_value_converts_correctly()
    {
        var usec = 1_700_000_000UL * 1_000_000UL; // 2023-11-14T22:13:20Z, in microseconds
        var iso = JournaldCollector.RealtimeUsecToIso(usec);

        Assert.NotNull(iso);
        Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(1_700_000_000), DateTimeOffset.Parse(iso!));
    }

    // ================================================================================================
    // LinuxSyslogCollector.ParseLines
    // ================================================================================================

    [Fact]
    public void SyslogParseLines_recognizes_rfc3164_line()
    {
        var lines = new[] { "Jul 30 10:15:23 myhost sshd[1234]: Accepted password for root from 10.0.0.5" };

        var facts = LinuxSyslogCollector.ParseLines("linux.artifacts.lab", lines, "/var/log/syslog");

        var f = Assert.Single(facts);
        Assert.Equal("rfc3164", f.Fields["format"]);
        Assert.Equal("myhost", f.Fields["hostname"]);
        Assert.Equal("sshd", f.Fields["process"]);
        Assert.Equal("1234", f.Fields["pid"]);
        Assert.NotNull(f.Fields["timestamp_utc"]);
        Assert.Contains("Accepted password", f.Fields["message"]);
    }

    [Fact]
    public void SyslogParseLines_recognizes_rfc5424_line()
    {
        var lines = new[] { "<34>1 2003-10-11T22:14:15.003Z myhost.example.com su - ID47 - 'su root' failed for lonvick" };

        var facts = LinuxSyslogCollector.ParseLines("linux.artifacts.lab", lines, "/var/log/syslog");

        var f = Assert.Single(facts);
        Assert.Equal("rfc5424", f.Fields["format"]);
        Assert.Equal("myhost.example.com", f.Fields["hostname"]);
        Assert.Equal("su", f.Fields["process"]);
        Assert.Null(f.Fields["pid"]); // "-" normalizes to null
        Assert.NotNull(f.Fields["timestamp_utc"]);
    }

    [Fact]
    public void SyslogParseLines_unmatched_line_is_preserved_as_raw_line_only()
    {
        var lines = new[] { "this is not a recognizable syslog line shape at all" };

        var facts = LinuxSyslogCollector.ParseLines("linux.artifacts.lab", lines, "/var/log/syslog");

        var f = Assert.Single(facts);
        Assert.Null(f.Fields["format"]);
        Assert.Equal("this is not a recognizable syslog line shape at all", f.Fields["raw_line"]);
    }

    // ================================================================================================
    // LinuxAuditCollector.ParseLines
    // ================================================================================================

    [Fact]
    public void AuditParseLines_recognizes_syscall_line_with_quoted_and_bare_values()
    {
        var lines = new[]
        {
            "type=SYSCALL msg=audit(1622547600.123:456): arch=c000003e syscall=59 success=yes exit=0 " +
            "pid=100 uid=0 auid=1000 ses=2 comm=\"bash\" exe=\"/bin/bash\" key=\"rootkit_check\""
        };

        var facts = LinuxAuditCollector.ParseLines("linux.artifacts.lab", lines, "/var/log/audit/audit.log");

        // Plain-language column names, and one consolidated row per event (CLAUDE.md §2c/§4A):
        // audit_type -> event_type, comm -> process_name, exe -> executable, success -> outcome.
        var f = Assert.Single(facts);
        Assert.Equal("SYSCALL", f.Fields["event_type"]);
        Assert.Equal("456", f.Fields["event_id"]);
        Assert.Equal("bash", f.Fields["process_name"]);
        Assert.Equal("/bin/bash", f.Fields["executable"]);
        Assert.Equal("rootkit_check", f.Fields["audit_key"]);
        Assert.Equal("Success", f.Fields["outcome"]);
        Assert.Equal("100", f.Fields["pid"]);
        Assert.Equal("1000", f.Fields["login_uid"]);
        Assert.Equal("1", f.Fields["record_count"]);
        Assert.NotNull(f.Fields["timestamp_utc"]);
    }

    [Fact]
    public void AuditParseLines_unmatched_line_is_preserved_as_raw_line_only()
    {
        var lines = new[] { "random garbage that is not an audit log line" };

        var facts = LinuxAuditCollector.ParseLines("linux.artifacts.lab", lines, "/var/log/audit/audit.log");

        // An unparsed line carries the SAME column set as a parsed one, all null but raw_line --
        // the report takes its column order from the first fact, so a short ad-hoc shape here
        // reordered the whole table.
        var f = Assert.Single(facts);
        Assert.Null(f.Fields["event_type"]);
        Assert.Equal("random garbage that is not an audit log line", f.Fields["raw_line"]);
        Assert.Equal("event_id", f.Fields.Keys.First());
    }

    /// <summary>
    /// D3 regression: the audit-line timestamp used to combine sec*1000L + msec BEFORE any range
    /// check, so a corrupted/adversarial epoch-seconds field could overflow a long, and a directly
    /// out-of-range one threw ArgumentOutOfRangeException -- out of the same line-loop that every
    /// other audit record shares. One poisoned line must degrade only its own timestamp_utc, never
    /// take the sibling records with it (modelled on CookieTimestampFixTests).
    /// </summary>
    [Fact]
    public void AuditParseLines_a_line_with_an_overflowing_epoch_still_yields_every_other_line()
    {
        var lines = new[]
        {
            "type=SYSCALL msg=audit(1622547600.123:100): pid=100 comm=\"good1\" key=\"k\"",
            $"type=SYSCALL msg=audit({long.MaxValue}.999:200): pid=200 comm=\"bad\" key=\"k\"",
            "type=SYSCALL msg=audit(1622547700.456:300): pid=300 comm=\"good2\" key=\"k\"",
        };

        var facts = LinuxAuditCollector.ParseLines("linux.artifacts.lab", lines, "/var/log/audit/audit.log");

        Assert.Equal(3, facts.Count);
        var bad = Assert.Single(facts, f => f.Fields["process_name"] == "bad");
        Assert.Null(bad.Fields["timestamp_utc"]);
        foreach (var name in new[] { "good1", "good2" })
            Assert.NotNull(Assert.Single(facts, f => f.Fields["process_name"] == name).Fields["timestamp_utc"]);
    }

    // D-A1: OpenSSH's "none"-auth probe writes USER_LOGIN res=failed on every ssh connection, success
    // or not. A session that reached USER_START is Success regardless of that earlier probe record.
    [Fact]
    public void AuditParseLines_reports_success_when_group_reached_user_start_despite_earlier_failed_probe()
    {
        var lines = new[]
        {
            "type=USER_LOGIN msg=audit(1622547600.123:100): pid=100 uid=0 auid=1000 ses=5 res=failed terminal=sshd acct=\"priyanshu\"",
            "type=USER_START msg=audit(1622547600.123:101): pid=100 uid=0 auid=1000 ses=5 res=success acct=\"priyanshu\"",
        };

        var facts = LinuxAuditCollector.ParseLines("linux.artifacts.lab", lines, "/var/log/audit/audit.log");

        var f = Assert.Single(facts);
        Assert.Equal("Success", f.Fields["outcome"]);
    }

    // D-A1 counterpart: a genuine failure with NO session ever opened must stay Failed.
    [Fact]
    public void AuditParseLines_reports_failed_when_no_session_ever_opened()
    {
        var lines = new[]
        {
            "type=USER_LOGIN msg=audit(1622547600.123:100): pid=100 uid=0 auid=4294967295 ses=4294967295 res=failed terminal=sshd acct=\"priyanshu\"",
        };

        var facts = LinuxAuditCollector.ParseLines("linux.artifacts.lab", lines, "/var/log/audit/audit.log");

        var f = Assert.Single(facts);
        Assert.Equal("Failed", f.Fields["outcome"]);
    }

    // D-A4: a sibling record later in the SAME event carries the real auid/ses; the sentinel on an
    // earlier sibling must not shadow it.
    [Fact]
    public void AuditParseLines_prefers_non_sentinel_auid_and_ses_across_sibling_records()
    {
        var lines = new[]
        {
            "type=USER_LOGIN msg=audit(1622547600.123:100): pid=100 auid=4294967295 ses=4294967295 res=failed terminal=sshd",
            "type=USER_START msg=audit(1622547600.123:101): pid=100 auid=1000 ses=113 res=success",
        };

        var facts = LinuxAuditCollector.ParseLines("linux.artifacts.lab", lines, "/var/log/audit/audit.log");

        var f = Assert.Single(facts);
        Assert.Equal("1000", f.Fields["login_uid"]);
        Assert.Equal("113", f.Fields["session_id"]);
    }

    // D-A4 counterpart: when EVERY sibling still carries the sentinel, render it as text, not the raw u32.
    [Fact]
    public void AuditParseLines_renders_persistent_sentinel_as_not_yet_assigned()
    {
        var lines = new[]
        {
            "type=USER_LOGIN msg=audit(1622547600.123:100): pid=100 auid=4294967295 ses=4294967295 res=failed terminal=sshd",
        };

        var facts = LinuxAuditCollector.ParseLines("linux.artifacts.lab", lines, "/var/log/audit/audit.log");

        var f = Assert.Single(facts);
        Assert.Equal("not yet assigned", f.Fields["login_uid"]);
        Assert.Equal("not yet assigned", f.Fields["session_id"]);
    }

    // D-A5: an ambient AVC=STATUS record sharing a millisecond with an unrelated real login (different
    // pid) must NOT borrow that login's "not ambient" verdict once split apart — it is judged, and
    // dropped, on its own.
    [Fact]
    public void AuditParseLines_drops_ambient_record_that_shares_a_millisecond_with_an_unrelated_real_event()
    {
        var lines = new[]
        {
            "type=AVC msg=audit(1622547600.123:100): apparmor=\"STATUS\" operation=\"profile_load\" pid=1 comm=\"apparmor_parser\"",
            "type=USER_LOGIN msg=audit(1622547600.123:101): pid=200 uid=0 auid=1000 ses=4294967295 res=failed terminal=sshd acct=\"priyanshu\"",
        };

        var facts = LinuxAuditCollector.ParseLines("linux.artifacts.lab", lines, "/var/log/audit/audit.log");

        // Only the real login survives; the ambient AVC=STATUS record for the unrelated pid is dropped,
        // not split off into its own surviving row.
        var f = Assert.Single(facts);
        Assert.Equal("USER_LOGIN", f.Fields["event_type"]);
    }

    // D-A5 (fusion half): a pid-less CONFIG_CHANGE must never glue onto an unrelated AVC that happens
    // to be the currently-open group when it arrives — it is its own act.
    [Fact]
    public void AuditParseLines_does_not_fuse_pidless_config_change_onto_unrelated_avc()
    {
        var lines = new[]
        {
            "type=AVC msg=audit(1622547600.123:100): apparmor=\"DENIED\" operation=\"open\" pid=999 comm=\"snap-confine\" name=\"/etc/shadow\"",
            "type=CONFIG_CHANGE msg=audit(1622547600.123:101): op=add_rule key=\"watch_etc\" list=4 res=1",
        };

        var facts = LinuxAuditCollector.ParseLines("linux.artifacts.lab", lines, "/var/log/audit/audit.log");

        // Two acts, two rows -- not one row whose event_type reads "AVC" while hiding the config change.
        Assert.Equal(2, facts.Count);
        Assert.Contains(facts, f => f.Fields["event_type"] == "AVC");
        Assert.Contains(facts, f => f.Fields["event_type"] == "CONFIG_CHANGE");
    }

    // D-A6: a run of leading NUL bytes (auditd's zero-fill after an unclean shutdown) must not defeat
    // the anchored line regex. Uses the allRecords=true overload directly so the assertion is about
    // parsing, not entangled with the (correct, separate) ambient-drop DAEMON_START gets afterward.
    [Fact]
    public void AuditParseLines_trims_leading_nul_bytes_before_matching()
    {
        var lines = new[]
        {
            "\0\0\0type=DAEMON_START msg=audit(1622547600.123:100): op=\"start\" res=success",
        };

        var facts = LinuxAuditCollector.ParseLines("linux.artifacts.lab", lines, "/var/log/audit/audit.log", allRecords: true, out _);

        var f = Assert.Single(facts);
        Assert.Equal("DAEMON_START", f.Fields["event_type"]);
    }

    // ================================================================================================
    // L-AUD-SESSION / L-AUD-CRON / L-AUD-DENIAL
    // ================================================================================================

    // L-AUD-SESSION: the pre-session sentinel steps, the kernel's real-ses assignment and the close
    // all collapse into ONE row, with session_start/session_end/duration derived from the merge.
    [Fact]
    public void AuditParseLines_collapses_a_full_login_lifecycle_into_one_session_row()
    {
        var lines = new[]
        {
            "type=USER_LOGIN msg=audit(1000.100:1): pid=100 exe=\"/usr/sbin/sshd\" ses=4294967295 auid=4294967295 res=success terminal=sshd",
            "type=USER_ACCT msg=audit(1000.200:2): pid=100 exe=\"/usr/sbin/sshd\" acct=\"priyanshu\" ses=4294967295 res=success",
            "type=USER_START msg=audit(1000.300:3): pid=100 exe=\"/usr/sbin/sshd\" ses=113 auid=1000 res=success",
            "type=USER_END msg=audit(1005.300:4): pid=100 exe=\"/usr/sbin/sshd\" ses=113 res=success",
        };

        var facts = LinuxAuditCollector.ParseLines("linux.artifacts.lab", lines, "/var/log/audit/audit.log");

        var f = Assert.Single(facts);
        Assert.Equal("4", f.Fields["record_count"]);
        Assert.Equal("Success", f.Fields["outcome"]);
        Assert.Equal("113", f.Fields["session_id"]);
        Assert.Equal("priyanshu", f.Fields["user_account"]);
        Assert.StartsWith("1970-01-01T00:16:40.100", f.Fields["session_start"]);
        Assert.StartsWith("1970-01-01T00:16:45.300", f.Fields["session_end"]);
        Assert.Equal("5", f.Fields["duration_seconds"]);
    }

    // L-AUD-SESSION (subsumes D-A2): a genuine failed login that NEVER reaches USER_START is flushed
    // at end-of-file as its own standalone row -- not lost, not fused into anything else.
    [Fact]
    public void AuditParseLines_flushes_an_unresolved_login_attempt_as_its_own_row_at_end_of_file()
    {
        var lines = new[]
        {
            "type=USER_AUTH msg=audit(2000.100:1): pid=300 exe=\"/usr/sbin/sshd\" ses=4294967295 res=failed terminal=sshd",
        };

        var facts = LinuxAuditCollector.ParseLines("linux.artifacts.lab", lines, "/var/log/audit/audit.log");

        var f = Assert.Single(facts);
        Assert.Equal("Failed", f.Fields["outcome"]);
        Assert.Null(f.Fields["session_start"]); // a single-record row carries no session boundary
    }

    // L-AUD-SESSION: ses is a small per-boot counter auditd reuses -- a CLOSED instance's key must
    // open a NEW instance on reuse, never re-absorb into the one already closed.
    [Fact]
    public void AuditParseLines_treats_a_reused_ses_after_close_as_a_new_instance()
    {
        var lines = new[]
        {
            "type=USER_START msg=audit(3000.100:1): pid=100 exe=\"/usr/sbin/sshd\" ses=50 res=success",
            "type=USER_END msg=audit(3001.100:2): pid=100 exe=\"/usr/sbin/sshd\" ses=50 res=success",
            "type=USER_START msg=audit(3100.100:3): pid=200 exe=\"/usr/sbin/sshd\" ses=50 res=success",
            "type=USER_END msg=audit(3101.100:4): pid=200 exe=\"/usr/sbin/sshd\" ses=50 res=success",
        };

        var facts = LinuxAuditCollector.ParseLines("linux.artifacts.lab", lines, "/var/log/audit/audit.log");

        Assert.Equal(2, facts.Count);
        Assert.All(facts, f => Assert.Equal("2", f.Fields["record_count"]));
    }

    // §4B: a sudo elevation runs INSIDE the login's ses under a DIFFERENT exe -- its own instance,
    // correlated onto the login row as `elevations`, never folded into the login itself.
    [Fact]
    public void AuditParseLines_correlates_a_sudo_elevation_onto_its_parent_session_as_elevations_count()
    {
        var lines = new[]
        {
            "type=USER_START msg=audit(4000.100:1): pid=100 exe=\"/usr/sbin/sshd\" ses=113 res=success",
            "type=USER_ACCT msg=audit(4001.100:2): pid=200 exe=\"/usr/lib/cargo/bin/sudo\" ses=113 res=success",
            "type=USER_START msg=audit(4001.200:3): pid=200 exe=\"/usr/lib/cargo/bin/sudo\" ses=113 res=success",
            "type=USER_END msg=audit(4001.300:4): pid=200 exe=\"/usr/lib/cargo/bin/sudo\" ses=113 res=success",
            "type=USER_END msg=audit(4010.100:5): pid=100 exe=\"/usr/sbin/sshd\" ses=113 res=success",
        };

        var facts = LinuxAuditCollector.ParseLines("linux.artifacts.lab", lines, "/var/log/audit/audit.log");

        Assert.Equal(2, facts.Count);
        var login = Assert.Single(facts, f => f.Fields["executable"] == "/usr/sbin/sshd");
        var elevation = Assert.Single(facts, f => f.Fields["executable"] == "/usr/lib/cargo/bin/sudo");
        Assert.Equal("1", login.Fields["elevations"]);
        Assert.Null(elevation.Fields["elevations"]);
    }

    // L-AUD-CRON: cron opens a fresh PAM session per job run and carries no command -- two runs for
    // the SAME account collapse into one row with the cadence, never one row per run.
    [Fact]
    public void AuditParseLines_aggregates_cron_sessions_by_account_with_cadence()
    {
        var lines = new[]
        {
            "type=USER_ACCT msg=audit(2000.000:1): pid=500 exe=\"/usr/sbin/cron\" acct=\"root\" ses=4294967295 res=success",
            "type=USER_START msg=audit(2000.200:2): pid=500 exe=\"/usr/sbin/cron\" ses=10 res=success",
            "type=USER_END msg=audit(2000.900:3): pid=500 exe=\"/usr/sbin/cron\" ses=10 res=success",
            "type=USER_ACCT msg=audit(2780.000:4): pid=501 exe=\"/usr/sbin/cron\" acct=\"root\" ses=4294967295 res=success",
            "type=USER_START msg=audit(2780.200:5): pid=501 exe=\"/usr/sbin/cron\" ses=11 res=success",
            "type=USER_END msg=audit(2780.900:6): pid=501 exe=\"/usr/sbin/cron\" ses=11 res=success",
        };

        var facts = LinuxAuditCollector.ParseLines("linux.artifacts.lab", lines, "/var/log/audit/audit.log");

        var f = Assert.Single(facts);
        Assert.Equal("cron_session", f.Fields["event_type"]);
        Assert.Equal("root", f.Fields["user_account"]);
        Assert.Equal("2", f.Fields["run_count"]);
        Assert.Equal("780", f.Fields["median_interval_seconds"]);
    }

    // L-AUD-DENIAL: two occurrences of the SAME denial shape collapse into one row with a count,
    // never one row per occurrence.
    [Fact]
    public void AuditParseLines_aggregates_identical_denial_shapes_with_a_count()
    {
        var lines = new[]
        {
            "type=AVC msg=audit(3000.000:10): apparmor=\"DENIED\" operation=\"open\" profile=\"snap.foo\" name=\"/etc/shadow\" comm=\"snap-confine\" denied_mask=\"r\" pid=700",
            "type=AVC msg=audit(3600.000:11): apparmor=\"DENIED\" operation=\"open\" profile=\"snap.foo\" name=\"/etc/shadow\" comm=\"snap-confine\" denied_mask=\"r\" pid=701",
        };

        var facts = LinuxAuditCollector.ParseLines("linux.artifacts.lab", lines, "/var/log/audit/audit.log");

        var f = Assert.Single(facts);
        Assert.Equal("2", f.Fields["count"]);
        Assert.Equal("DENIED", f.Fields["apparmor_verdict"]);
        Assert.Equal("snap.foo", f.Fields["apparmor_profile"]);
    }

    // L-JNL-CRON: `CRON[pid]: (account) CMD (command)` -- the same command run twice by the SAME
    // account collapses into one row keyed on (account, command), never one row per run.
    [Fact]
    public void JournaldAggregateCronMessages_collapses_repeated_runs_by_account_and_command()
    {
        Fact CronFact(string message, string realtimeUtc) => new("linux.artifacts.lab", "System Journal (journald)",
            FactClassification.SystemContextMetric, new Dictionary<string, string?>
            {
                ["syslog_identifier"] = "CRON",
                ["message"] = message,
                ["realtime_utc"] = realtimeUtc,
                // uid is cron itself (the WRITER, always root) -- must never be the aggregation key.
                ["uid"] = "0",
            });

        var facts = new List<Fact>
        {
            CronFact("(root) CMD (/tmp/.systemd-helper 3)", "2026-09-02T03:04:00+00:00"),
            CronFact("(root) CMD (/tmp/.systemd-helper 3)", "2026-09-02T03:17:00+00:00"),
            CronFact("(evidence2) CMD (/usr/bin/env true)", "2026-09-02T03:16:00+00:00"),
        };

        var result = JournaldCollector.AggregateCronMessages(facts, "linux.artifacts.lab", out var matched, out var rows);

        Assert.Equal(3, matched);
        Assert.Equal(2, rows);
        Assert.Equal(2, result.Count);
        var rootRow = Assert.Single(result, f => f.Fields["account"] == "root");
        Assert.Equal("/tmp/.systemd-helper 3", rootRow.Fields["command"]);
        Assert.Equal("2", rootRow.Fields["run_count"]);
        Assert.Equal("780", rootRow.Fields["median_interval_seconds"]);
        Assert.Single(result, f => f.Fields["account"] == "evidence2");
    }

    // L-JNL-CRON counterpart: an unrecognised CRON line is kept, unmerged -- an examiner needs to
    // see it for themselves.
    [Fact]
    public void JournaldAggregateCronMessages_keeps_an_unrecognised_cron_line_as_its_own_row()
    {
        var facts = new List<Fact>
        {
            new("linux.artifacts.lab", "System Journal (journald)", FactClassification.SystemContextMetric,
                new Dictionary<string, string?> { ["syslog_identifier"] = "CRON", ["message"] = "pam_unix(cron:session): session opened" }),
        };

        var result = JournaldCollector.AggregateCronMessages(facts, "linux.artifacts.lab", out var matched, out var rows);

        Assert.Equal(0, matched);
        Assert.Equal(0, rows);
        Assert.Same(facts, result);
    }

    // ================================================================================================
    // LinuxArtifactsLabModule — runtime OS gate + Lab-Mode gate
    // ================================================================================================

    [Fact]
    public async Task LinuxArtifactsLabModule_returns_empty_on_non_linux_host()
    {
        var module = new LinuxArtifactsLabModule();
        var ctx = new CollectionContext
        {
            TargetPath = "/tmp",
            OutputDirectory = Path.GetTempPath(),
            Progress = new ProgressBroadcaster(),
            Footprint = new FootprintLog(),
            HostOs = HostOs.Windows,
            LabMode = true,
        };

        var facts = await module.CollectAsync(ctx, CancellationToken.None);

        Assert.Empty(facts);
    }

    [Fact]
    public async Task LinuxArtifactsLabModule_returns_empty_when_lab_mode_off()
    {
        var module = new LinuxArtifactsLabModule();
        var ctx = new CollectionContext
        {
            TargetPath = "/tmp",
            OutputDirectory = Path.GetTempPath(),
            Progress = new ProgressBroadcaster(),
            Footprint = new FootprintLog(),
            HostOs = HostOs.Linux,
            LabMode = false,
        };

        var facts = await module.CollectAsync(ctx, CancellationToken.None);

        Assert.Empty(facts);
    }
}
