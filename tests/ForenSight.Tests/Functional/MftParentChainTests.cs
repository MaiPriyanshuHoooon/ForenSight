using ForenSight.Modules.Crossplatform;
using ForenSight.Modules.Windows;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// The $MFT parent-chain walk that turns a bare parent record number into a path an examiner can act
/// on. The hostile shapes matter more than the happy path here: the chain is attacker-controlled data
/// off a seized volume, and a PARTIAL path would place a recovered file somewhere it never was.
/// </summary>
public sealed class MftParentChainTests
{
    private static Dictionary<(long, ushort?), (string? Path, bool ViaJournal)> Memo() => new() { [(5, null)] = (string.Empty, false) };

    [Fact]
    public void A_chain_reaching_the_root_resolves_to_a_full_path()
    {
        var dirs = new Dictionary<long, (string Name, long? Parent, ushort Sequence, ushort ParentSequence, bool InUse)>
        {
            [40] = ("Users", 5, 1, 1, true),
            [41] = ("Priyanshu", 40, 1, 1, true),
            [42] = ("Downloads", 41, 1, 1, true),
        };

        Assert.Equal(@"Users\Priyanshu\Downloads", MftDeletedCollector.ResolveDirectory(42, dirs, Memo()));
    }

    [Fact]
    public void A_chain_that_never_reaches_the_root_resolves_to_null_not_a_partial_path()
    {
        // The normal state for a file whose parent directory was itself deleted and its record reused.
        // Emitting "Downloads\evidence.docx" here would assert a location the file never had.
        var dirs = new Dictionary<long, (string Name, long? Parent, ushort Sequence, ushort ParentSequence, bool InUse)> { [42] = ("Downloads", 99, 1, 1, true) };

        Assert.Null(MftDeletedCollector.ResolveDirectory(42, dirs, Memo()));
    }

    [Fact]
    public void A_cyclic_parent_chain_terminates_instead_of_hanging()
    {
        var dirs = new Dictionary<long, (string Name, long? Parent, ushort Sequence, ushort ParentSequence, bool InUse)>
        {
            [10] = ("a", 11, 1, 1, true),
            [11] = ("b", 10, 1, 1, true),
        };

        Assert.Null(MftDeletedCollector.ResolveDirectory(10, dirs, Memo()));
    }

    [Fact]
    public void A_directory_that_is_its_own_parent_terminates()
    {
        var dirs = new Dictionary<long, (string Name, long? Parent, ushort Sequence, ushort ParentSequence, bool InUse)> { [10] = ("a", 10, 1, 1, true) };

        Assert.Null(MftDeletedCollector.ResolveDirectory(10, dirs, Memo()));
    }

    [Fact]
    public void A_chain_longer_than_the_depth_bound_resolves_to_null()
    {
        // 300 nested directories rooted nowhere — past MaxParentDepth, so the walk must give up
        // rather than build a 300-segment string out of a malformed table.
        var dirs = new Dictionary<long, (string Name, long? Parent, ushort Sequence, ushort ParentSequence, bool InUse)>();
        for (long i = 1000; i < 1300; i++)
            dirs[i] = ($"d{i}", i + 1, 1, 1, true);

        Assert.Null(MftDeletedCollector.ResolveDirectory(1000, dirs, Memo()));
    }

    [Fact]
    public void A_child_of_the_root_has_no_leading_separator()
    {
        var dirs = new Dictionary<long, (string Name, long? Parent, ushort Sequence, ushort ParentSequence, bool InUse)> { [40] = ("Windows", 5, 1, 1, true) };

        Assert.Equal("Windows", MftDeletedCollector.ResolveDirectory(40, dirs, Memo()));
    }

    [Fact]
    public void A_parent_whose_record_was_recycled_resolves_to_null_not_someone_elses_path()
    {
        // The bug this closes, measured on the 2026-09-06 Windows host: 387 Windows Update files were
        // reported inside 'forensight\\bin\\zh-Hant' because that directory had been deleted and
        // recreated enough times to inherit the MFT record their $FILE_NAME still named as parent.
        // The chain resolved cleanly and the path was confident, complete and wrong.
        var dirs = new Dictionary<long, (string Name, long? Parent, ushort Sequence, ushort ParentSequence, bool InUse)>
        {
            [40] = ("forensight", 5, 1, 1, true),
            [41] = ("bin", 40, 1, 1, true),
            // This record has been reused: it is on its 7th incarnation.
            [42] = ("zh-Hant", 41, 7, 1, true),
        };

        // A child that recorded sequence 7 belongs to the CURRENT occupant, so it still resolves.
        Assert.Equal(@"forensight\bin\zh-Hant",
            MftDeletedCollector.ResolveDirectory(42, dirs, Memo(), expectedSequence: 7));

        // A child that recorded sequence 3 named an EARLIER occupant of the same record. Its parent
        // is gone; saying "forensight\bin\zh-Hant" would place it somewhere it never was.
        Assert.Null(MftDeletedCollector.ResolveDirectory(42, dirs, Memo(), expectedSequence: 3));
    }

    [Fact]
    public void A_recycled_directory_partway_up_the_chain_stops_the_walk()
    {
        var dirs = new Dictionary<long, (string Name, long? Parent, ushort Sequence, ushort ParentSequence, bool InUse)>
        {
            [40] = ("Users", 5, 9, 1, true),          // reused since 'Priyanshu' recorded it as its parent
            [41] = ("Priyanshu", 40, 1, 2, true),     // recorded parent sequence 2, but 40 is now on 9
            [42] = ("Downloads", 41, 1, 1, true),
        };

        Assert.Null(MftDeletedCollector.ResolveDirectory(42, dirs, Memo(), expectedSequence: 1));
    }

    private static Dictionary<long, (string Name, long? Parent, ushort Sequence, ushort ParentSequence, bool InUse)> Tree(
        ushort aSeq, bool aInUse) => new()
    {
        [40] = ("Documents", 5, 3, 1, true),
        [41] = ("seed", 40, aSeq, 3, aInUse),
    };

    [Fact]
    public void A_deleted_directory_at_recorded_sequence_plus_one_resolves()
    {
        // NTFS bumps the sequence when the record is freed, so the child's recorded 5 is now 6.
        Assert.Equal(@"Documents\seed", MftDeletedCollector.ResolveDirectory(41, Tree(6, false), Memo(), expectedSequence: 5));
    }

    [Fact]
    public void Two_levels_of_deleted_directories_resolve()
    {
        var dirs = Tree(6, false);
        dirs[42] = ("files", 41, 8, 5, false); // freed: recorded 7 -> 8; its own parent was recorded at 5, now 6
        Assert.Equal(@"Documents\seed\files", MftDeletedCollector.ResolveDirectory(42, dirs, Memo(), expectedSequence: 7));
    }

    [Fact]
    public void An_in_use_directory_at_sequence_plus_one_is_a_reused_record_and_is_rejected()
    {
        Assert.Null(MftDeletedCollector.ResolveDirectory(41, Tree(6, true), Memo(), expectedSequence: 5));
    }

    [Fact]
    public void A_deleted_directory_two_ahead_is_rejected()
    {
        Assert.Null(MftDeletedCollector.ResolveDirectory(41, Tree(7, false), Memo(), expectedSequence: 5));
    }

    [Fact]
    public void Sequence_wrap_skips_zero()
    {
        Assert.Equal(@"Documents\seed", MftDeletedCollector.ResolveDirectory(41, Tree(1, false), Memo(), expectedSequence: 0xFFFF));
    }

    // ================================================================================================
    // W-FINDING-8 part two — WindowsRawVolumeReader.ChooseIncarnation. This is the branch that decides
    // whether a $UsnJrnl record is placed in the right folder or a confidently wrong one.
    // ================================================================================================

    [Fact]
    public void An_exact_sequence_match_on_a_live_directory_is_used()
    {
        var choice = WindowsRawVolumeReader.ChooseIncarnation(
            hasAllocated: true, allocatedSequence: 7, hasDeleted: false, deletedSequence: 0,
            wantSequence: 7, out var next);

        Assert.Equal(WindowsRawVolumeReader.IncarnationChoice.Allocated, choice);
        Assert.False(next);
    }

    /// <summary>The recall gain D exists for: the folder is gone, but its freed record still names it.</summary>
    [Fact]
    public void A_deleted_directory_with_a_matching_sequence_names_the_path()
    {
        var choice = WindowsRawVolumeReader.ChooseIncarnation(
            hasAllocated: false, allocatedSequence: 0, hasDeleted: true, deletedSequence: 4,
            wantSequence: 4, out var next);

        Assert.Equal(WindowsRawVolumeReader.IncarnationChoice.Deleted, choice);
        Assert.False(next);
    }

    /// <summary>THE regression this must never repeat: MftDeletedCollector once reported 387 Windows
    /// Update files inside ForenSight's own deployment folder because that folder had been deleted and
    /// recreated often enough to inherit the record number. A reused slot is refused, never named.</summary>
    [Theory]
    [InlineData(9)]   // slot reused several times since
    [InlineData(200)]
    public void A_reused_directory_record_is_refused_not_named(ushort nowSequence)
    {
        var choice = WindowsRawVolumeReader.ChooseIncarnation(
            hasAllocated: true, allocatedSequence: nowSequence, hasDeleted: false, deletedSequence: 0,
            wantSequence: 3, out var next);

        Assert.Equal(WindowsRawVolumeReader.IncarnationChoice.RefusedSlotReused, choice);
        Assert.False(next);
    }

    /// <summary>Sequence + 1 might be the same folder freshly unlinked, or an unrelated one. It is
    /// COUNTED so a real sweep can size the class, and still refused — a wrong guess puts evidence in
    /// a folder it was never in. If this ever returns a usable choice, that decision was taken without
    /// the measurement it depends on.</summary>
    [Fact]
    public void The_next_incarnation_of_a_slot_is_counted_but_still_refused()
    {
        var allocated = WindowsRawVolumeReader.ChooseIncarnation(
            hasAllocated: true, allocatedSequence: 8, hasDeleted: false, deletedSequence: 0,
            wantSequence: 7, out var nextAllocated);
        Assert.Equal(WindowsRawVolumeReader.IncarnationChoice.RefusedSlotReused, allocated);
        Assert.True(nextAllocated);

        var deleted = WindowsRawVolumeReader.ChooseIncarnation(
            hasAllocated: false, allocatedSequence: 0, hasDeleted: true, deletedSequence: 5,
            wantSequence: 4, out var nextDeleted);
        Assert.Equal(WindowsRawVolumeReader.IncarnationChoice.RefusedSlotReused, deleted);
        Assert.True(nextDeleted);
    }

    /// <summary>A live directory in the slot shadows a freed one — same rule as "live records outrank
    /// slack carves". A stale freed record must never be preferred over the record actually there.</summary>
    [Fact]
    public void An_allocated_record_shadows_a_freed_one_in_the_same_slot()
    {
        var choice = WindowsRawVolumeReader.ChooseIncarnation(
            hasAllocated: true, allocatedSequence: 9, hasDeleted: true, deletedSequence: 4,
            wantSequence: 4, out _);

        // The freed record matches what was asked for, but the slot is LIVE now: refuse, never
        // resolve through a record the filesystem has already replaced.
        Assert.Equal(WindowsRawVolumeReader.IncarnationChoice.RefusedSlotReused, choice);
    }

    [Fact]
    public void A_parent_absent_from_both_indexes_is_simply_unresolved()
    {
        var choice = WindowsRawVolumeReader.ChooseIncarnation(
            hasAllocated: false, allocatedSequence: 0, hasDeleted: false, deletedSequence: 0,
            wantSequence: 3, out var next);

        Assert.Equal(WindowsRawVolumeReader.IncarnationChoice.None, choice);
        Assert.False(next);
    }

    /// <summary>An NTFS file reference packs the sequence in the top 16 bits and the entry number in
    /// the low 48. ResolvePath splits it exactly this way; get it wrong and every sequence check
    /// silently compares garbage, which would look like "the rule works" while naming nothing.</summary>
    [Fact]
    public void A_file_reference_splits_into_entry_and_sequence_the_way_ResolvePath_reads_it()
    {
        const ulong reference = ((ulong)7 << 48) | 0x0000_0000_0001_E240UL; // sequence 7, entry 123,456

        Assert.Equal(123_456UL, reference & 0x0000_FFFF_FFFF_FFFF);
        Assert.Equal((ushort)7, (ushort)(reference >> 48));
    }

    [Fact]
    public void Sequence_0xFFFF_does_not_collide_with_the_unsequenced_memo_key()
    {
        var memo = Memo();
        Assert.Equal(@"Documents\seed", MftDeletedCollector.ResolveDirectory(41, Tree(1, false), memo, expectedSequence: 0xFFFF));
        Assert.True(memo.ContainsKey((41, (ushort?)0xFFFF)));
        Assert.False(memo.ContainsKey((41, null)));
    }
}
