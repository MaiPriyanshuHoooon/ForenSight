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
        var dirs = new Dictionary<long, (string Name, long? Parent)>
        {
            [40] = ("Users", 5),
            [41] = ("Priyanshu", 40),
            [42] = ("Downloads", 41),
        };

        Assert.Equal(@"Users\Priyanshu\Downloads", MftDeletedCollector.ResolveDirectory(42, dirs, Memo()));
    }

    [Fact]
    public void A_chain_that_never_reaches_the_root_resolves_to_null_not_a_partial_path()
    {
        // The normal state for a file whose parent directory was itself deleted and its record reused.
        // Emitting "Downloads\evidence.docx" here would assert a location the file never had.
        var dirs = new Dictionary<long, (string Name, long? Parent)> { [42] = ("Downloads", 99) };

        Assert.Null(MftDeletedCollector.ResolveDirectory(42, dirs, Memo()));
    }

    [Fact]
    public void A_cyclic_parent_chain_terminates_instead_of_hanging()
    {
        var dirs = new Dictionary<long, (string Name, long? Parent)>
        {
            [10] = ("a", 11),
            [11] = ("b", 10),
        };

        Assert.Null(MftDeletedCollector.ResolveDirectory(10, dirs, Memo()));
    }

    [Fact]
    public void A_directory_that_is_its_own_parent_terminates()
    {
        var dirs = new Dictionary<long, (string Name, long? Parent)> { [10] = ("a", 10) };

        Assert.Null(MftDeletedCollector.ResolveDirectory(10, dirs, Memo()));
    }

    [Fact]
    public void A_chain_longer_than_the_depth_bound_resolves_to_null()
    {
        // 300 nested directories rooted nowhere — past MaxParentDepth, so the walk must give up
        // rather than build a 300-segment string out of a malformed table.
        var dirs = new Dictionary<long, (string Name, long? Parent)>();
        for (long i = 1000; i < 1300; i++)
            dirs[i] = ($"d{i}", i + 1);

        Assert.Null(MftDeletedCollector.ResolveDirectory(1000, dirs, Memo()));
    }

    [Fact]
    public void A_child_of_the_root_has_no_leading_separator()
    {
        var dirs = new Dictionary<long, (string Name, long? Parent)> { [40] = ("Windows", 5) };

        Assert.Equal("Windows", MftDeletedCollector.ResolveDirectory(40, dirs, Memo()));
    }
}
