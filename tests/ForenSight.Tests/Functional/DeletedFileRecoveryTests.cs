using System.Buffers.Binary;
using System.Text;
using ForenSight.Core;
using ForenSight.Modules.Crossplatform;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Deleted-File Recovery (docs/gateways/deleted-file-recovery.md, Gateway #11 Option B). Exercises
/// the pure byte-parsers — the money paths — against synthetic artifacts (never real case data):
/// the Windows $I Recycle-Bin record, the NTFS FILE-record parser (fixup + $SI/$FN/$DATA), and the
/// data-run decoder. Plus the runtime-OS / elevation gates that keep the raw-read tier from ever
/// firing on the wrong platform.
/// </summary>
public sealed class DeletedFileRecoveryTests
{
    // ---- Windows $I Recycle-Bin metadata --------------------------------------------------------

    [Fact]
    public void Parses_v2_recycle_bin_metadata()
    {
        const string original = @"C:\Users\bob\secret.docx";
        var name = Encoding.Unicode.GetBytes(original + "\0"); // NUL-terminated UTF-16
        var buf = new byte[28 + name.Length];
        BinaryPrimitives.WriteInt64LittleEndian(buf, 2);                                   // version 2
        BinaryPrimitives.WriteInt64LittleEndian(buf.AsSpan(8), 4096);                      // original size
        var deleted = new DateTime(2024, 1, 2, 3, 4, 5, DateTimeKind.Utc);
        BinaryPrimitives.WriteInt64LittleEndian(buf.AsSpan(16), deleted.ToFileTimeUtc());  // deletion FILETIME
        BinaryPrimitives.WriteInt32LittleEndian(buf.AsSpan(24), original.Length + 1);      // char count incl NUL
        name.CopyTo(buf.AsSpan(28));

        var meta = RecycleTrashCollector.ParseRecycleMetadata(buf);
        Assert.NotNull(meta);
        Assert.Equal(4096, meta!.Value.Size);
        Assert.Equal(original, meta.Value.OriginalPath);
        Assert.Equal(deleted.ToFileTimeUtc(), meta.Value.DeletionFileTime);
    }

    [Fact]
    public void Rejects_truncated_recycle_bin_metadata() =>
        Assert.Null(RecycleTrashCollector.ParseRecycleMetadata(new byte[10]));

    // ---- NTFS FILE-record parser (the deleted-entry core) ---------------------------------------

    [Fact]
    public void Parses_deleted_file_record_with_resident_data()
    {
        var created = new DateTime(2023, 5, 6, 7, 8, 9, DateTimeKind.Utc).ToFileTimeUtc();
        var rec = BuildFileRecord("test.txt", parentRecord: 5, inUse: false, residentBody: "hello", siCreated: created);

        var parsed = MftDeletedCollector.ParseRecord(rec, 42);

        Assert.NotNull(parsed);
        Assert.False(parsed!.InUse);          // deleted
        Assert.False(parsed.IsDirectory);
        Assert.Equal("test.txt", parsed.FileName);
        Assert.Equal(5, parsed.ParentRecord);
        Assert.Equal(created, parsed.SiCreated);
        Assert.True(parsed.ResidentData);
        Assert.Equal("hello", Encoding.ASCII.GetString(parsed.ResidentContent!));
        Assert.Equal(5, parsed.RealSize); // $DATA content length wins over the $FILE_NAME fallback
    }

    [Fact]
    public void Rejects_non_file_signature() =>
        Assert.Null(MftDeletedCollector.ParseRecord(new byte[1024], 0)); // all-zero → no "FILE" magic

    [Fact]
    public void Rejects_torn_record_failing_fixup()
    {
        var rec = BuildFileRecord("x.txt", 5, inUse: false, residentBody: "hi", siCreated: 0);
        rec[510] = 0xFF; // corrupt the sector-end that fixup checks against the USN → torn record
        Assert.Null(MftDeletedCollector.ParseRecord(rec, 0));
    }

    // ---- data-run decoder -----------------------------------------------------------------------

    [Fact]
    public void Decodes_data_runs_with_signed_offsets()
    {
        // run1: 8 clusters @ LCN +52; run2: 4 clusters @ LCN -32 (relative) → 20; end.
        byte[] runs = { 0x21, 0x08, 0x34, 0x00, 0x11, 0x04, 0xE0, 0x00 };
        var decoded = MftDeletedCollector.DecodeDataRuns(runs);
        Assert.Equal(new (long, long)[] { (8, 52), (4, 20) }, decoded);
    }

    [Fact]
    public void Decodes_sparse_run_as_negative_lcn()
    {
        byte[] runs = { 0x01, 0x05, 0x00 }; // 5 clusters, no offset field → sparse hole
        var decoded = MftDeletedCollector.DecodeDataRuns(runs);
        Assert.Equal(new (long, long)[] { (5, -1) }, decoded);
    }

    // ---- runtime gates --------------------------------------------------------------------------

    [Fact]
    public void Mft_tier_returns_empty_off_windows()
    {
        var ctx = NewContext(HostOs.MacOS);
        var facts = MftDeletedCollector.Collect("crossplatform.deletedfiles", ctx, CancellationToken.None);
        Assert.Empty(facts);
        Assert.Contains(ctx.Footprint.Snapshot(), e => e.Detail.Contains("not a Windows host"));
    }

    [Fact]
    public async Task Module_returns_empty_on_unsupported_os()
    {
        var ctx = NewContext(HostOs.Unknown);
        var facts = await new DeletedFileRecoveryModule().CollectAsync(ctx, CancellationToken.None);
        Assert.Empty(facts);
    }

    // ---- helpers --------------------------------------------------------------------------------

    private static CollectionContext NewContext(HostOs os) => new()
    {
        TargetPath = Path.GetTempPath(),
        OutputDirectory = Path.GetTempPath(),
        Progress = new ProgressBroadcaster(),
        Footprint = new FootprintLog(),
        HostOs = os,
    };

    /// <summary>Build a synthetic 1024-byte NTFS FILE record: header + fixup array + $STANDARD_INFORMATION
    /// + $FILE_NAME (Win32 namespace) + resident unnamed $DATA + end marker.</summary>
    private static byte[] BuildFileRecord(string fileName, long parentRecord, bool inUse, string residentBody, long siCreated)
    {
        var rec = new byte[1024];
        "FILE"u8.CopyTo(rec);
        BinaryPrimitives.WriteUInt16LittleEndian(rec.AsSpan(0x04), 0x30); // USA offset
        BinaryPrimitives.WriteUInt16LittleEndian(rec.AsSpan(0x06), 3);    // USA count (1 USN + 2 sectors)
        BinaryPrimitives.WriteUInt16LittleEndian(rec.AsSpan(0x14), 0x38); // first attribute offset
        BinaryPrimitives.WriteUInt16LittleEndian(rec.AsSpan(0x16), (ushort)(inUse ? 0x01 : 0x00));
        BinaryPrimitives.WriteUInt32LittleEndian(rec.AsSpan(0x1C), 1024); // allocated size

        // Fixup: USN=0x0001; the last 2 bytes of each 512-byte sector currently equal the USN, and
        // the saved originals sit in the USA. After ApplyFixup the sector ends become 0xAAAA / 0xBBBB.
        BinaryPrimitives.WriteUInt16LittleEndian(rec.AsSpan(0x30), 0x0001);
        BinaryPrimitives.WriteUInt16LittleEndian(rec.AsSpan(0x32), 0xAAAA);
        BinaryPrimitives.WriteUInt16LittleEndian(rec.AsSpan(0x34), 0xBBBB);
        BinaryPrimitives.WriteUInt16LittleEndian(rec.AsSpan(510), 0x0001);
        BinaryPrimitives.WriteUInt16LittleEndian(rec.AsSpan(1022), 0x0001);

        // $STANDARD_INFORMATION @ 0x38, content @ +24, 48-byte content, attrLen 72.
        int p = 0x38;
        BinaryPrimitives.WriteUInt32LittleEndian(rec.AsSpan(p), 0x10);
        BinaryPrimitives.WriteUInt32LittleEndian(rec.AsSpan(p + 4), 72);
        BinaryPrimitives.WriteUInt32LittleEndian(rec.AsSpan(p + 0x10), 48);
        BinaryPrimitives.WriteUInt16LittleEndian(rec.AsSpan(p + 0x14), 24);
        BinaryPrimitives.WriteInt64LittleEndian(rec.AsSpan(p + 24), siCreated); // SI created @ content+0
        p += 72;

        // $FILE_NAME @ 0x80, content @ +24; parentRef(8)+4×time(32)+alloc(8)+real(8)+flags(8)+
        // nameLen(1@64)+ns(1@65)+name. content len 66 + name*2, attrLen padded to 8.
        var nameBytes = Encoding.Unicode.GetBytes(fileName);
        int fnContent = 66 + nameBytes.Length;
        int fnLen = (24 + fnContent + 7) & ~7;
        BinaryPrimitives.WriteUInt32LittleEndian(rec.AsSpan(p), 0x30);
        BinaryPrimitives.WriteUInt32LittleEndian(rec.AsSpan(p + 4), (uint)fnLen);
        BinaryPrimitives.WriteUInt32LittleEndian(rec.AsSpan(p + 0x10), (uint)fnContent);
        BinaryPrimitives.WriteUInt16LittleEndian(rec.AsSpan(p + 0x14), 24);
        int c = p + 24;
        BinaryPrimitives.WriteInt64LittleEndian(rec.AsSpan(c), parentRecord);      // parent reference
        BinaryPrimitives.WriteInt64LittleEndian(rec.AsSpan(c + 40), 4096);         // FN allocated size
        BinaryPrimitives.WriteInt64LittleEndian(rec.AsSpan(c + 48), 1234);         // FN real size (fallback)
        rec[c + 64] = (byte)fileName.Length;                                       // name length (chars)
        rec[c + 65] = 1;                                                           // namespace = Win32
        nameBytes.CopyTo(rec.AsSpan(c + 66));
        p += fnLen;

        // Unnamed resident $DATA @ 0x80.
        var body = Encoding.ASCII.GetBytes(residentBody);
        int dataLen = (24 + body.Length + 7) & ~7;
        BinaryPrimitives.WriteUInt32LittleEndian(rec.AsSpan(p), 0x80);
        BinaryPrimitives.WriteUInt32LittleEndian(rec.AsSpan(p + 4), (uint)dataLen);
        BinaryPrimitives.WriteUInt32LittleEndian(rec.AsSpan(p + 0x10), (uint)body.Length);
        BinaryPrimitives.WriteUInt16LittleEndian(rec.AsSpan(p + 0x14), 24);
        body.CopyTo(rec.AsSpan(p + 24));
        p += dataLen;

        BinaryPrimitives.WriteUInt32LittleEndian(rec.AsSpan(p), 0xFFFFFFFF); // end marker
        BinaryPrimitives.WriteUInt32LittleEndian(rec.AsSpan(0x18), (uint)(p + 4)); // used size
        return rec;
    }
}
