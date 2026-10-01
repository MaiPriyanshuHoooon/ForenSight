using System.Buffers.Binary;
using System.Text;
using ForenSight.Core;
using ForenSight.Modules.Common;
using ForenSight.Modules.Crossplatform;
using ForenSight.Modules.Windows;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>Deleted-file path and deletion-time recovery from $UsnJrnl, on synthetic journal data only.</summary>
public sealed class UsnJournalPathRecoveryTests
{
    private const string Mod = "crossplatform.deletedfiles";
    private const uint Dir = 0x10;
    private const uint Delete = 0x200;

    private static ulong Ref(long record, ushort seq) => (ulong)record | ((ulong)seq << 48);

    private static UsnJrnlCollector.UsnEntry E(long rec, ushort seq, long parent, ushort pseq, string name, uint attrs, uint reason, long ts = 0) =>
        new(2, Ref(rec, seq), Ref(parent, pseq), 0, ts, reason, 0, attrs, name);

    private static UsnJournalLookup Journal(params UsnJrnlCollector.UsnEntry[] entries)
    {
        var j = new UsnJournalLookup();
        foreach (var e in entries) j.Add(e);
        return j;
    }

    private static Dictionary<long, (string Name, long? Parent, ushort Sequence, ushort ParentSequence, bool InUse)> Mft() => new()
    {
        [10] = ("Users", 5, 1, 1, true),
        [11] = ("bob", 10, 1, 1, true),
        [12] = ("Documents", 11, 1, 1, true),
    };

    private static Dictionary<(long, ushort?), (string? Path, bool ViaJournal)> Memo() => new() { [(5, null)] = (string.Empty, false) };

    [Fact]
    public void A_reused_mft_record_is_bypassed_by_the_journal_and_the_path_is_rebuilt()
    {
        var dirs = Mft();
        dirs[41] = ("__PSScriptPolicyTest", 12, 26, 1, true); // the record the deleted folder used to own
        var j = Journal(E(41, 20, 12, 1, "seed", Dir, Delete));
        var memo = Memo();

        Assert.Equal(@"Users\bob\Documents\seed", MftDeletedCollector.ResolveDirectory(41, dirs, memo, 20, j));
        Assert.True(memo[(41, 20)].ViaJournal);
        Assert.Null(MftDeletedCollector.ResolveDirectory(41, dirs, Memo(), 20)); // MFT-only stays unlocated
    }

    [Fact]
    public void A_two_level_journal_only_chain_resolves()
    {
        var j = Journal(E(41, 20, 42, 7, "seed", Dir, Delete), E(42, 7, 12, 1, "files", Dir, Delete));
        Assert.Equal(@"Users\bob\Documents\files\seed", MftDeletedCollector.ResolveDirectory(41, Mft(), Memo(), 20, j));
    }

    [Fact]
    public void A_journal_chain_that_misses_the_root_is_null()
    {
        var j = Journal(E(41, 20, 99, 1, "seed", Dir, Delete));
        Assert.Null(MftDeletedCollector.ResolveDirectory(41, Mft(), Memo(), 20, j));
    }

    [Fact]
    public void A_cycle_in_journal_data_terminates()
    {
        var j = Journal(E(41, 20, 42, 1, "a", Dir, Delete), E(42, 1, 41, 20, "b", Dir, Delete));
        Assert.Null(MftDeletedCollector.ResolveDirectory(41, Mft(), Memo(), 20, j));
    }

    [Fact]
    public void A_journal_record_for_the_wrong_sequence_is_not_used()
    {
        var j = Journal(E(41, 19, 12, 1, "seed", Dir, Delete));
        Assert.Null(MftDeletedCollector.ResolveDirectory(41, Mft(), Memo(), 20, j));
    }

    private static Fact Deleted(string name, long parent, ushort parentSeq, long record, ushort recordSeq) => new(
        Mod, "NTFS $MFT (Deleted)", FactClassification.SystemContextMetric,
        new Dictionary<string, string?>
        {
            ["record_number"] = record.ToString(), ["_record_sequence"] = recordSeq.ToString(), ["file_name"] = name,
            ["parent_record"] = parent.ToString(), ["parent_sequence"] = parentSeq.ToString(), ["size_bytes"] = "10",
            ["si_mft_changed_utc"] = "2026-09-13T14:00:00Z",
        });

    private static (List<Fact> Facts, FootprintLog Log) Run(UsnJournalLookup? journal, long parent, ushort parentSeq)
    {
        var log = new FootprintLog();
        var ctx = new CollectionContext
        {
            TargetPath = "C:\\", OutputDirectory = Path.GetTempPath(), Progress = new ProgressBroadcaster(), Footprint = log, HostOs = HostOs.Windows,
        };
        var dirs = Mft();
        dirs[41] = ("__PSScriptPolicyTest", 12, 26, 1, true);
        var facts = new List<Fact> { Deleted("report.docx", parent, parentSeq, 500, 26) };
        MftDeletedCollector.ResolvePaths(Mod, ctx, facts, 0, dirs, NtfsCollectionScope.For(ctx, null),
            new ServicingArtifactFilter.Tally(), filterServicing: false, userDeletionsOnly: true, journal: journal);
        return (facts, log);
    }

    [Fact]
    public void Journal_recovers_path_source_and_deleted_utc_matching_the_pre_free_sequence()
    {
        var ft = new DateTime(2026, 9, 30, 12, 0, 0, DateTimeKind.Utc).ToFileTimeUtc();
        var j = Journal(E(41, 20, 12, 1, "seed", Dir, Delete), E(500, 25, 41, 20, "report.docx", 0x20, Delete, ft));

        var (facts, log) = Run(j, 41, 20);

        var f = Assert.Single(facts).Fields;
        Assert.Equal(@"Users\bob\Documents\seed\report.docx", f["path"]);
        Assert.Equal("MFT + $UsnJrnl", f["path_source"]);
        Assert.StartsWith("2026-09-30T12:00:00", f["deleted_utc"]);
        Assert.False(f.ContainsKey("_record_sequence"));
        Assert.Contains(log.Snapshot(), e => e.Detail.Contains("1 resolved via $UsnJrnl", StringComparison.Ordinal)
            && e.Detail.Contains("1 record(s) received a deleted_utc", StringComparison.Ordinal));
    }

    [Fact]
    public void Without_a_delete_record_deleted_utc_is_absent_and_mft_paths_say_mft()
    {
        var (facts, _) = Run(Journal(), 12, 1);

        var f = Assert.Single(facts).Fields;
        Assert.Equal(@"Users\bob\Documents\report.docx", f["path"]);
        Assert.Equal("MFT", f["path_source"]);
        Assert.False(f.ContainsKey("deleted_utc"));
    }

    [Fact]
    public void A_missing_journal_keeps_mft_only_behaviour_and_the_footprint_says_so()
    {
        var (facts, log) = Run(null, 41, 20);

        var f = Assert.Single(facts).Fields;
        Assert.True(MftDeletedCollector.IsOrphanPath(f["path"]));
        Assert.False(f.ContainsKey("path_source"));
        Assert.False(f.ContainsKey("deleted_utc"));
        Assert.Contains(log.Snapshot(), e => e.Detail.Contains("no journal lookup was available", StringComparison.Ordinal));
    }

    [Fact]
    public void The_stream_loader_reads_records_across_chunk_edges_and_holes()
    {
        static byte[] Rec(ulong fr, ulong pr, uint reason, uint attrs, string name, long ts)
        {
            var nb = Encoding.Unicode.GetBytes(name);
            var len = (60 + nb.Length + 7) & ~7;
            var b = new byte[len];
            BinaryPrimitives.WriteUInt32LittleEndian(b, (uint)len);
            BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(4), 2);
            BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(8), fr);
            BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(16), pr);
            BinaryPrimitives.WriteInt64LittleEndian(b.AsSpan(32), ts);
            BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(40), reason);
            BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(52), attrs);
            BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(56), (ushort)nb.Length);
            BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(58), 60);
            nb.CopyTo(b.AsSpan(60));
            return b;
        }
        var ms = new MemoryStream();
        ms.Write(new byte[4096]); // leading sparse hole
        var r1 = Rec(Ref(41, 20), Ref(12, 1), Delete, Dir, "seed", 1000);
        ms.Write(r1);
        ms.Write(new byte[8 * 1024 * 1024 - 4096 - r1.Length - 40]); // pad so the next record straddles the 8 MB chunk edge
        var r2 = Rec(Ref(500, 25), Ref(41, 20), Delete, 0x20, "report.docx", 2000);
        ms.Write(r2);
        ms.Position = 0;

        var j = UsnJournalLookup.LoadFromStream(ms, 0, CancellationToken.None);

        Assert.Equal(2, j.RecordsRead);
        Assert.True(j.TryGetDirectory(41, 20, out var d) && d.Name == "seed" && d.ParentRecord == 12);
        Assert.Equal(2000, j.DeleteTime(500, 26, "REPORT.docx"));
    }

    [Fact]
    public void A_delete_time_needs_the_file_name_to_match()
    {
        var j = Journal(E(500, 25, 41, 20, "other.txt", 0x20, Delete, 777));
        Assert.Null(j.DeleteTime(500, 26, "report.docx"));
        Assert.Equal(777, j.DeleteTime(500, 26, "OTHER.TXT"));
        var (facts, _) = Run(j, 12, 1);
        Assert.False(Assert.Single(facts).Fields.ContainsKey("deleted_utc"));
    }

    [Fact]
    public void A_record_whose_length_has_a_zero_low_byte_is_found_after_a_zero_gap()
    {
        var nb = Encoding.Unicode.GetBytes("big");
        var b = new byte[0x100]; // length 0x100: bytes 00 01 00 00
        BinaryPrimitives.WriteUInt32LittleEndian(b, 0x100);
        BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(4), 2);
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(8), Ref(77, 3));
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(40), Delete);
        BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(56), (ushort)nb.Length);
        BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(58), 60);
        nb.CopyTo(b.AsSpan(60));
        var buf = new byte[4096 + 0x100];
        b.CopyTo(buf, 4096);

        var entries = UsnJrnlCollector.WalkBuffer(buf, 10, out var skipped);
        Assert.Equal("big", Assert.Single(entries).FileName);
        Assert.Equal(0, skipped);
        var j = UsnJournalLookup.LoadFromStream(new MemoryStream(buf), 0, CancellationToken.None);
        Assert.Equal(1, j.RecordsRead);
    }

    private static byte[] UsnRec(ulong fr, string name, uint reason = Delete)
    {
        var nb = Encoding.Unicode.GetBytes(name);
        var b = new byte[(60 + nb.Length + 7) & ~7];
        BinaryPrimitives.WriteUInt32LittleEndian(b, (uint)b.Length);
        BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(4), 2);
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(8), fr);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(40), reason);
        BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(56), (ushort)nb.Length);
        BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(58), 60);
        nb.CopyTo(b.AsSpan(60));
        return b;
    }

    [Fact]
    public void Walk_never_returns_past_the_span_and_rejects_odd_declared_lengths()
    {
        var good = UsnRec(Ref(5, 1), "a");
        var odd = new byte[8]; BinaryPrimitives.WriteUInt32LittleEndian(odd, 0x45); // declared length not a multiple of 8
        var tail = new byte[] { 0xFF, 0xFF, 0xFF, 0xFF }; // 4 bytes: a corrupt step of 8 would overshoot
        var buf = good.Concat(odd).Concat(UsnRec(Ref(6, 1), "b")).Concat(tail).ToArray();
        int skipped = 0, unsupported = 0, seen = 0;

        var consumed = UsnJrnlCollector.Walk(buf, false, 0, _ => { seen++; return true; }, ref skipped, ref unsupported);

        Assert.Equal(2, seen);
        Assert.True(skipped >= 1);
        Assert.InRange(consumed, 0, buf.Length);
    }

    [Fact]
    public void A_hostile_chunk_edge_neither_throws_nor_loses_the_records_around_it()
    {
        var ms = new MemoryStream();
        ms.Write(UsnRec(Ref(41, 20), "seed", Delete | 0));
        var odd = new byte[8]; BinaryPrimitives.WriteUInt32LittleEndian(odd, 0x45);
        ms.Write(odd);
        var last = UsnRec(Ref(500, 25), "report.docx");
        ms.Write(new byte[8 * 1024 * 1024 - (int)ms.Length - 4 - last.Length + 4 - 4]); // zeros up to just before the chunk edge
        ms.Write(new byte[4]);
        ms.Position = ms.Length - 4;
        ms.Write(new byte[] { 0xFF, 0xFF, 0xFF, 0xFF }); // 0xFFFFFFFF in the chunk's last 4 bytes
        ms.Write(last);
        ms.Position = 0;

        var j = UsnJournalLookup.LoadFromStream(ms, 0, CancellationToken.None);

        Assert.True(j.RecordsRead >= 1);
        Assert.True(j.SkippedCorrupt >= 1);
    }
}
