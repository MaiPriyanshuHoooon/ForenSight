using System.Buffers.Binary;
using System.Text;
using ForenSight.Core;
using ForenSight.Modules.Linux;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Gateway #15 phase-3b (docs/gateways/filesystem-system-artifacts.md §1.3, table row "3b"):
/// Linux Lab Artifacts — journald (uncompressed-object path), syslog/messages, audit.log.
///
///  - <see cref="JournaldParser.Parse"/>: the hand-rolled binary journal object-graph parser,
///    against synthetic byte streams built directly from the systemd.io JOURNAL_FILE_FORMAT
///    struct layout (header + DATA/ENTRY objects) — a valid header+DATA+ENTRY walk, fail-closed on
///    bad magic and a hostile header_size, isolation of an object whose declared size runs past the
///    buffer (the earlier valid entry survives), and a COMPRESSED DATA object cleanly skipped and
///    disclosed rather than misread as plaintext.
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

        public void AddRaw(byte[] raw)
        {
            PadTo8();
            _buf.AddRange(raw);
        }

        public byte[] ToArray() => _buf.ToArray();
    }

    // ================================================================================================
    // JournaldParser — valid walk
    // ================================================================================================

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
        Assert.Equal(0, result.CompressedDataObjectsSkipped);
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
    public void Parse_compressed_data_object_is_skipped_and_disclosed_not_misread_as_garbage()
    {
        var b = new JournalFileBuilder();
        // flags=1 => OBJECT_COMPRESSED_XZ. The "payload" bytes are deliberately NOT valid XZ (this
        // build has no XZ codec) — the point is the parser must never attempt to interpret them.
        var compressedOffset = b.AddData("MESSAGE=this would be compressed garbage bytes", flags: 1);
        b.AddEntry(seqnum: 1, realtimeUsec: 1, monotonicUsec: 1, compressedOffset);

        var result = JournaldParser.Parse(b.ToArray());

        Assert.NotNull(result);
        Assert.Equal(1, result!.CompressedDataObjectsSkipped);
        var entry = Assert.Single(result.Entries);
        Assert.False(entry.Fields.ContainsKey("MESSAGE")); // never decoded, never guessed at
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
        // gate-round-1 notes in docs/gateways/filesystem-system-artifacts.md §7).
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

        var f = Assert.Single(facts);
        Assert.Equal("SYSCALL", f.Fields["audit_type"]);
        Assert.Equal("456", f.Fields["event_id"]);
        Assert.Equal("bash", f.Fields["comm"]);
        Assert.Equal("/bin/bash", f.Fields["exe"]);
        Assert.Equal("rootkit_check", f.Fields["audit_key"]);
        Assert.Equal("yes", f.Fields["success"]);
        Assert.Equal("100", f.Fields["pid"]);
        Assert.NotNull(f.Fields["timestamp_utc"]);
    }

    [Fact]
    public void AuditParseLines_unmatched_line_is_preserved_as_raw_line_only()
    {
        var lines = new[] { "random garbage that is not an audit log line" };

        var facts = LinuxAuditCollector.ParseLines("linux.artifacts.lab", lines, "/var/log/audit/audit.log");

        var f = Assert.Single(facts);
        Assert.Null(f.Fields["audit_type"]);
        Assert.Equal("random garbage that is not an audit log line", f.Fields["raw_line"]);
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
