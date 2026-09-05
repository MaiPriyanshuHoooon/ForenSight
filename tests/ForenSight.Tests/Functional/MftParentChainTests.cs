using ForenSight.Modules.Crossplatform;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// The $MFT parent-chain walk that turns a bare parent record number into a path an examiner can act
/// on. The hostile shapes matter more than the happy path here: the chain is attacker-controlled data
/// off a seized volume, and a PARTIAL path would place a recovered file somewhere it never was.
/// </summary>
public sealed class MftParentChainTests
{
    private static Dictionary<long, string?> Memo() => new() { [5] = string.Empty };

    [Fact]
    public void A_chain_reaching_the_root_resolves_to_a_full_path()
    {
        var dirs = new Dictionary<long, (string Name, long? Parent, ushort Sequence, ushort ParentSequence)>
        {
            [40] = ("Users", 5, 1, 1),
            [41] = ("Priyanshu", 40, 1, 1),
            [42] = ("Downloads", 41, 1, 1),
        };

        Assert.Equal(@"Users\Priyanshu\Downloads", MftDeletedCollector.ResolveDirectory(42, dirs, Memo()));
    }

    [Fact]
    public void A_chain_that_never_reaches_the_root_resolves_to_null_not_a_partial_path()
    {
        // The normal state for a file whose parent directory was itself deleted and its record reused.
        // Emitting "Downloads\evidence.docx" here would assert a location the file never had.
        var dirs = new Dictionary<long, (string Name, long? Parent, ushort Sequence, ushort ParentSequence)> { [42] = ("Downloads", 99, 1, 1) };

        Assert.Null(MftDeletedCollector.ResolveDirectory(42, dirs, Memo()));
    }

    [Fact]
    public void A_cyclic_parent_chain_terminates_instead_of_hanging()
    {
        var dirs = new Dictionary<long, (string Name, long? Parent, ushort Sequence, ushort ParentSequence)>
        {
            [10] = ("a", 11, 1, 1),
            [11] = ("b", 10, 1, 1),
        };

        Assert.Null(MftDeletedCollector.ResolveDirectory(10, dirs, Memo()));
    }

    [Fact]
    public void A_directory_that_is_its_own_parent_terminates()
    {
        var dirs = new Dictionary<long, (string Name, long? Parent, ushort Sequence, ushort ParentSequence)> { [10] = ("a", 10, 1, 1) };

        Assert.Null(MftDeletedCollector.ResolveDirectory(10, dirs, Memo()));
    }

    [Fact]
    public void A_chain_longer_than_the_depth_bound_resolves_to_null()
    {
        // 300 nested directories rooted nowhere — past MaxParentDepth, so the walk must give up
        // rather than build a 300-segment string out of a malformed table.
        var dirs = new Dictionary<long, (string Name, long? Parent, ushort Sequence, ushort ParentSequence)>();
        for (long i = 1000; i < 1300; i++)
            dirs[i] = ($"d{i}", i + 1, 1, 1);

        Assert.Null(MftDeletedCollector.ResolveDirectory(1000, dirs, Memo()));
    }

    [Fact]
    public void A_child_of_the_root_has_no_leading_separator()
    {
        var dirs = new Dictionary<long, (string Name, long? Parent, ushort Sequence, ushort ParentSequence)> { [40] = ("Windows", 5, 1, 1) };

        Assert.Equal("Windows", MftDeletedCollector.ResolveDirectory(40, dirs, Memo()));
    }

    [Fact]
    public void A_parent_whose_record_was_recycled_resolves_to_null_not_someone_elses_path()
    {
        // The bug this closes, measured on the 2026-09-06 Windows host: 387 Windows Update files were
        // reported inside 'forensight\\bin\\zh-Hant' because that directory had been deleted and
        // recreated enough times to inherit the MFT record their $FILE_NAME still named as parent.
        // The chain resolved cleanly and the path was confident, complete and wrong.
        var dirs = new Dictionary<long, (string Name, long? Parent, ushort Sequence, ushort ParentSequence)>
        {
            [40] = ("forensight", 5, 1, 1),
            [41] = ("bin", 40, 1, 1),
            // This record has been reused: it is on its 7th incarnation.
            [42] = ("zh-Hant", 41, 7, 1),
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
        var dirs = new Dictionary<long, (string Name, long? Parent, ushort Sequence, ushort ParentSequence)>
        {
            [40] = ("Users", 5, 9, 1),          // reused since 'Priyanshu' recorded it as its parent
            [41] = ("Priyanshu", 40, 1, 2),     // recorded parent sequence 2, but 40 is now on 9
            [42] = ("Downloads", 41, 1, 1),
        };

        Assert.Null(MftDeletedCollector.ResolveDirectory(42, dirs, Memo(), expectedSequence: 1));
    }
}
