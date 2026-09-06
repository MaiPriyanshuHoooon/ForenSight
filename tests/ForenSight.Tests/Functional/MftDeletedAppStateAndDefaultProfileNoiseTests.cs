using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Step 18 of docs/PLAN-SYSTEM-NOISE-FILTERING.md §7.7, the noise-rules.json half: the same
/// AppData\Local\Microsoft/Google app-state rule already classified in File Activity Timeline and
/// NTFS $UsnJrnl (see EventVolumeAndAppStateNoiseTests) extended to NTFS $MFT (Deleted) — it leaked
/// past UserDeletionScope's own C# rules there (TokenBroker cache, Edge cache/lockfile). And the OS
/// profile TEMPLATE, Users\Default, classified in File Activity Timeline.
/// </summary>
public sealed class MftDeletedAppStateAndDefaultProfileNoiseTests
{
    private const string Sidecar = "/nonexistent-sidecar";
    private const string MftDeletedSub = "NTFS $MFT (Deleted)";

    private static Fact Row(string sub, string path) => new(
        "windows.artifacts.lab", sub, FactClassification.SystemContextMetric,
        new Dictionary<string, string?> { ["path"] = path });

    [Theory]
    [InlineData(@"Users\Priyanshu\AppData\Local\Microsoft\TokenBroker\Cache\a1b2c3.tbres")]
    [InlineData(@"Users\Priyanshu\AppData\Local\Microsoft\Edge\User Data\Default\Cache\No_Vary_Search\journal.baj")]
    [InlineData(@"Users\Priyanshu\AppData\Local\Microsoft\Edge\User Data\lockfile")]
    [InlineData(@"Users\Priyanshu\AppData\Local\Google\Chrome\User Data\Default\Cache\f_00001")]
    public void App_state_that_leaked_past_UserDeletionScope_is_classified_hidden(string path)
    {
        var result = NoiseClassifier.Classify(new[] { Row(MftDeletedSub, path) }, HostOs.Windows, null, Sidecar, new FootprintLog());
        Assert.Equal(NoiseClassifier.ClassSystemChurn, result[0].Fields[NoiseClassifier.NoiseClassField]);
    }

    /// <summary>What must survive: the genuinely-deleted user documents §7.4 checked by name sit in
    /// the SAME 27-row visible set and are untouched by this glob — they are under Desktop, not
    /// AppData.</summary>
    [Theory]
    [InlineData(@"Users\Priyanshu\Desktop\file8.txt")]
    [InlineData(@"Users\Priyanshu\Desktop\file9.txt")]
    [InlineData(@"Users\Priyanshu\Desktop\file10.txt")]
    [InlineData(@"Users\Priyanshu\Documents\payout-ledger.xlsx")]
    public void Genuinely_deleted_user_documents_are_never_classified(string path)
    {
        var result = NoiseClassifier.Classify(new[] { Row(MftDeletedSub, path) }, HostOs.Windows, null, Sidecar, new FootprintLog());
        Assert.False(result[0].Fields.ContainsKey(NoiseClassifier.NoiseClassField));
    }

    [Theory]
    [InlineData(@"Users\Default\Desktop\desktop.ini")]
    [InlineData(@"Users\Default\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\evil.lnk")]
    public void The_profile_template_is_classified_hidden_in_the_timeline(string path)
    {
        var result = NoiseClassifier.Classify(new[] { Row("File Activity Timeline", path) }, HostOs.Windows, null, Sidecar, new FootprintLog());
        Assert.Equal(NoiseClassifier.ClassSystemChurn, result[0].Fields[NoiseClassifier.NoiseClassField]);
    }

    /// <summary>A real account named 'Default' is not the profile template and must never be caught
    /// by a path-segment-boundary miss — 'Users\Default' matches, 'Users\DefaultUser' must not.</summary>
    [Fact]
    public void A_similarly_named_real_profile_is_not_caught_by_the_default_profile_rule()
    {
        var fact = Row("File Activity Timeline", @"Users\DefaultUser\Desktop\notes.txt");
        var result = NoiseClassifier.Classify(new[] { fact }, HostOs.Windows, null, Sidecar, new FootprintLog());
        Assert.False(result[0].Fields.ContainsKey(NoiseClassifier.NoiseClassField));
    }
}
