using System.Buffers.Binary;
using System.Text;
using ForenSight.Core;
using ForenSight.Modules.Crossplatform;
using ForenSight.Tests.ForensicIntegrity;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Deleted-File Recovery (docs/decisions/deleted-file-recovery.md, Gateway #11 Option B). Exercises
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

    /// <summary>A sparse hole must never be reported as an address. DecodeDataRuns marks one with
    /// StartLcn = -1, and printing that sentinel verbatim told an examiner to carve "LCN -1" — an
    /// address no tool can read — for a body that was never allocated. 60 of the 435 rows carrying
    /// runs on the real Windows 11 host did exactly that.</summary>
    [Fact]
    public void A_sparse_run_is_reported_as_sparse_not_as_a_negative_cluster_address()
    {
        var rec = new MftDeletedCollector.MftRecord
        {
            RecordNumber = 7, FileName = "resources.pri", ResidentData = false,
            DataRuns = new (long, long)[] { (208, -1), (5, 4781173) },
        };

        var clusters = MftDeletedCollector.ToFact("crossplatform.deletedfiles", rec).Fields["content_clusters"];

        Assert.Equal("sparse x208; LCN 4781173 x5", clusters);
        Assert.DoesNotContain("-1", clusters);
    }

    /// <summary>
    /// The run-header nibbles are 0-15, but only 0-8 fit a long. Above 8 the decoder's shifts mask
    /// their counts: `(long)b &lt;&lt; 64` wraps to a shift of 0 and corrupts the low byte, and the
    /// sign-extension `64 - offBytes*8` goes NEGATIVE (offBytes=15 → -56, which masks to 8) and
    /// produces a wildly wrong delta. That delta feeds a raw-volume seek, so a crafted run list
    /// could make the reader return unrelated sectors as artifact content. Reject, don't decode.
    /// Remove the `> 8` guard in DecodeDataRuns and this goes red.
    /// </summary>
    [Theory]
    [InlineData(0x19)] // lenBytes = 9  (over-long length field)
    [InlineData(0x91)] // offBytes = 9  (over-long offset field)
    [InlineData(0xF9)] // both maxed at 15/9
    public void Rejects_run_headers_whose_field_widths_exceed_eight_bytes(int header)
    {
        // 32 bytes so the widest header (15+9) still fits — otherwise the pre-existing buffer-overrun
        // check would reject it and this case would pass with the width guard removed.
        var runs = new byte[32];
        runs[0] = (byte)header;
        for (int i = 1; i < runs.Length - 1; i++)
            runs[i] = 0xFF;
        Assert.Empty(MftDeletedCollector.DecodeDataRuns(runs));
    }

    // ---- forensic-integrity: trash tier never writes, never mutates mtime/ctime -----------------
    // RecycleTrashCollector's Windows branch is pure File-API I/O keyed off context.TargetPath (no
    // P/Invoke, no \\.\ raw handle), so it's exercisable directly against a synthetic tree
    // regardless of the actual dev host OS — same posture as the pure-parser tests above, just
    // driven through the real Collect() entry point to also exercise the disclosure/footprint path.

    [Fact]
    public async Task Windows_trash_tier_writes_nothing_and_leaves_mtime_ctime_unchanged()
    {
        using var target = new TempDirectory();
        using var output = new TempDirectory();

        var sidDir = Path.Combine(target.Path, "$Recycle.Bin", "S-1-5-21-FAKE-1001");
        Directory.CreateDirectory(sidDir);
        var iPath = Path.Combine(sidDir, "$I3TESTID.docx");
        var rPath = Path.Combine(sidDir, "$R3TESTID.docx");
        File.WriteAllBytes(iPath, BuildRecycleMetadataV2(@"C:\Users\bob\secret.docx", 4096,
            new DateTime(2024, 1, 2, 3, 4, 5, DateTimeKind.Utc).ToFileTimeUtc()));
        File.WriteAllText(rPath, "synthetic recovered content, not real case data\n");

        await Task.Delay(1100); // let filesystem timestamp granularity settle before the "before" snapshot
        var trackedFiles = new[] { iPath, rPath };
        var before = trackedFiles.ToDictionary(f => f, FileStat.Capture);
        var beforeEntries = Directory.GetFileSystemEntries(sidDir).OrderBy(x => x, StringComparer.Ordinal).ToArray();

        var ctx = new CollectionContext
        {
            TargetPath = target.Path,
            OutputDirectory = output.Path,
            Progress = new ProgressBroadcaster(),
            Footprint = new FootprintLog(),
            HostOs = HostOs.Windows,
        };
        var facts = RecycleTrashCollector.Collect("crossplatform.deletedfiles", ctx, CancellationToken.None);

        // Functional: the deleted file was actually found and reported recoverable.
        var hit = Assert.Single(facts, f => f.SubArtifact == "Recycle Bin");
        Assert.Equal(@"C:\Users\bob\secret.docx", hit.Fields["original_path"]);
        Assert.Equal("true", hit.Fields["recoverable"]);

        // (a) writes nothing to the target tree — same file set, same bytes.
        var afterEntries = Directory.GetFileSystemEntries(sidDir).OrderBy(x => x, StringComparer.Ordinal).ToArray();
        Assert.Equal(beforeEntries, afterEntries);

        // (b) no mtime/ctime mutation (the module's own footprint discloses a possible atime
        // bump on strictatime/non-NtfsDisableLastAccessUpdate mounts — that caveat is asserted
        // below rather than hard-failing atime here, same posture as the Stage-2 file-category test).
        foreach (var f in trackedFiles)
        {
            var after = FileStat.Capture(f);
            Assert.Equal(before[f].SizeBytes, after.SizeBytes);
            Assert.Equal(before[f].MtimeEpoch, after.MtimeEpoch);
            Assert.Equal(before[f].CtimeEpoch, after.CtimeEpoch);
        }
        Assert.Contains(ctx.Footprint.Snapshot(), e => e.Detail.Contains("may update the metadata file's atime"));

        // (d)-adjacent: this module never writes to --output at all.
        Assert.Empty(Directory.GetFileSystemEntries(output.Path));
    }

    private static byte[] BuildRecycleMetadataV2(string originalPath, long size, long deletionFileTime)
    {
        var name = Encoding.Unicode.GetBytes(originalPath + "\0");
        var buf = new byte[28 + name.Length];
        BinaryPrimitives.WriteInt64LittleEndian(buf, 2);
        BinaryPrimitives.WriteInt64LittleEndian(buf.AsSpan(8), size);
        BinaryPrimitives.WriteInt64LittleEndian(buf.AsSpan(16), deletionFileTime);
        BinaryPrimitives.WriteInt32LittleEndian(buf.AsSpan(24), originalPath.Length + 1);
        name.CopyTo(buf.AsSpan(28));
        return buf;
    }

    // ---- runtime gates --------------------------------------------------------------------------

    [Fact]
    public void Mft_tier_returns_empty_off_windows()
    {
        var ctx = NewContext(HostOs.MacOS);
        var facts = MftDeletedCollector.Collect("crossplatform.deletedfiles", ctx, CancellationToken.None);
        Assert.Empty(facts);
        Assert.Contains(ctx.Footprint.Snapshot(), e => e.Detail.Contains("not a Windows computer"));
    }

    /// <summary>
    /// The elevation gate (as opposed to the OS gate above) was previously untested anywhere in
    /// this suite — only "wrong OS" was pinned, never "right OS but unprivileged". Runs the real
    /// gate on whichever host actually executes this (skips cleanly elsewhere, and if the runner
    /// happens to be elevated), so a real Windows CI leg exercises the genuine branch: no raw
    /// \\.\C: handle is ever opened without elevation.
    /// </summary>
    [Fact]
    public void Mft_tier_discloses_elevation_gate_when_unprivileged_on_real_windows_host()
    {
        if (!OperatingSystem.IsWindows() || Environment.IsPrivilegedProcess)
            return;

        var ctx = NewContext(HostOs.Windows);
        var facts = MftDeletedCollector.Collect("crossplatform.deletedfiles", ctx, CancellationToken.None);
        Assert.Empty(facts);
        Assert.Contains(ctx.Footprint.Snapshot(),
            e => e.Kind == FootprintKind.Elevation && e.Detail.Contains("requires elevation"));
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
