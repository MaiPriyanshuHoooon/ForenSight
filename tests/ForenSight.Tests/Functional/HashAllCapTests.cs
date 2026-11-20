using ForenSight.Core;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// --hash-all (gateway keyword-hash §5 #6). The flag was referenced by FileHashProvider's own
/// footprint text long before it existed, so the report told operators to use a flag the CLI would
/// reject — these lock the three states apart so that cannot recur silently.
/// </summary>
public sealed class HashAllCapTests
{
    private static CollectionContext NewContext(bool hashAll, bool lab) => new()
    {
        TargetPath = "/unused",
        OutputDirectory = "/unused",
        Progress = new ProgressBroadcaster(),
        Footprint = new FootprintLog(),
        SidecarBaseDirectory = "/unused",
        HashAllOptIn = hashAll,
        LabMode = lab,
    };

    private static ScanSetting Row(bool hashAll, bool lab) =>
        ScanSettings.Describe(NewContext(hashAll, lab))
            .Single(s => s.Name.StartsWith("Hash All Files", StringComparison.Ordinal));

    [Fact]
    public void Off_by_default_and_says_a_missing_hash_is_not_a_failed_match()
    {
        var row = Row(hashAll: false, lab: true);
        Assert.Equal(ScanSettings.StateOff, row.State);
        // The whole reason the row exists: absence of a hash must never read as "it didn't match".
        Assert.Contains("not recorded as a non-match", row.Note);
        Assert.Contains("500MB", row.Note);
    }

    [Fact]
    public void On_only_under_lab_mode_and_inert_outside_it()
    {
        Assert.Equal(ScanSettings.StateOn, Row(hashAll: true, lab: true).State);

        var inert = Row(hashAll: true, lab: false);
        Assert.Equal(ScanSettings.StateInert, inert.State);
        Assert.Contains("no effect", inert.Note);
    }

    [Fact]
    public void Off_note_names_the_size_less_scoping_so_a_non_match_is_not_read_as_a_clearance()
    {
        // The 6.12GB case: a size-less set cannot prefilter, so without --hash-all the
        // Downloads/Desktop sweep is deliberately withheld from it. The report must say so,
        // or those files silently look "checked and clean".
        var note = Row(hashAll: false, lab: true).Note;
        Assert.Contains("without file sizes", note);
        Assert.Contains("catalogue-matched files only", note);
        Assert.Contains("sets with sizes received the full sweep", note);
    }

    [Fact]
    public void On_note_states_the_widened_scope_and_the_one_thing_still_skipped()
    {
        // The malware pipeline's scope widening (docs/PLAN-MALWARE-DETECTION-PIPELINE.md §3): the
        // note must say the sweep now covers the whole volume INCLUDING stock system directories,
        // and must not let the Stage-1/2 inert skip read as "everything was hashed".
        var note = Row(hashAll: true, lab: true).Note;
        Assert.Contains("every readable file", note);
        Assert.Contains("including stock operating system folders", note);
        Assert.Contains("is skipped", note);
    }
}
