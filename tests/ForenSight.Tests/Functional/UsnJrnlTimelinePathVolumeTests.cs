using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Step 17 of docs/PLAN-SYSTEM-NOISE-FILTERING.md §7.7: sub-scoped <c>noise-rules.json</c> entries for
/// the journal churn of files the dedicated Prefetch/Scheduled Tasks/Amcache collectors already parse
/// (Windows\Prefetch, Windows\System32\Tasks, Windows\appcompat), Windows Search's and Edge's own
/// background churn (ProgramData\Microsoft\Search, \EdgeUpdate), and the Content Delivery Manager
/// cache (AppData\Roaming\Microsoft\Windows\CloudStore). All CLASSIFY-AND-HIDE, all sub-scoped.
///
/// Measured on vm-results/windows/baseline-20260905T225315Z/facts.json:
///   NTFS $UsnJrnl:          -344 additional rows classified
///   File Activity Timeline: -629 additional rows classified
/// </summary>
public sealed class UsnJrnlTimelinePathVolumeTests
{
    private const string Sidecar = "/nonexistent-sidecar";

    private static Fact Row(string sub, string path) => new(
        "windows.artifacts.lab", sub, FactClassification.SystemContextMetric,
        new Dictionary<string, string?> { ["path"] = path });

    [Theory]
    [InlineData("NTFS $UsnJrnl", @"Windows\Prefetch\NOTEPAD.EXE-A1B2C3D4.pf")]
    [InlineData("File Activity Timeline", @"Windows\Prefetch\NOTEPAD.EXE-A1B2C3D4.pf")]
    [InlineData("NTFS $UsnJrnl", @"Windows\System32\Tasks\Microsoft\Windows\Defender\Windows Defender Scheduled Scan")]
    [InlineData("File Activity Timeline", @"Windows\System32\Tasks\Microsoft\Windows\Defender\Windows Defender Scheduled Scan")]
    [InlineData("NTFS $UsnJrnl", @"Windows\appcompat\Programs\Amcache.hve")]
    [InlineData("File Activity Timeline", @"Windows\appcompat\Programs\Amcache.hve")]
    [InlineData("NTFS $UsnJrnl", @"ProgramData\Microsoft\Search\Data\Applications\Windows\Windows.edb")]
    [InlineData("File Activity Timeline", @"ProgramData\Microsoft\Search\Data\Applications\Windows\Windows.edb")]
    [InlineData("NTFS $UsnJrnl", @"ProgramData\Microsoft\EdgeUpdate\Log\edgeupdate.log")]
    [InlineData("File Activity Timeline", @"ProgramData\Microsoft\EdgeUpdate\Log\edgeupdate.log")]
    [InlineData("NTFS $UsnJrnl", @"Users\Priyanshu\AppData\Roaming\Microsoft\Windows\CloudStore\cache.dat")]
    public void Journal_and_search_update_churn_is_classified_hidden(string sub, string path)
    {
        var result = NoiseClassifier.Classify(new[] { Row(sub, path) }, HostOs.Windows, null, Sidecar, new FootprintLog());
        Assert.Equal(NoiseClassifier.ClassSystemChurn, result[0].Fields[NoiseClassifier.NoiseClassField]);
    }

    /// <summary>What must survive. The Desktop rows the plan's own real-host sweep checked by name,
    /// registry hive writes, Windows Defender's own Scans/Support (a detection is evidence), and —
    /// critically — the SIBLING directories in the SAME parent as CloudStore (Recent, Start Menu) that
    /// a real shell-activity module owns.</summary>
    [Theory]
    [InlineData("NTFS $UsnJrnl", @"Users\Priyanshu\Desktop\case_notes.txt")]
    [InlineData("File Activity Timeline", @"Users\Priyanshu\Desktop\case_notes.txt")]
    [InlineData("NTFS $UsnJrnl", @"Windows\System32\config\SAM")]
    [InlineData("NTFS $UsnJrnl", @"Users\Priyanshu\NTUSER.DAT")]
    [InlineData("NTFS $UsnJrnl", @"ProgramData\Microsoft\Windows Defender\Scans\History\a.txt")]
    [InlineData("NTFS $UsnJrnl", @"Users\Priyanshu\AppData\Roaming\Microsoft\Windows\Recent\case.lnk")]
    [InlineData("NTFS $UsnJrnl", @"Users\Priyanshu\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\evil.lnk")]
    public void User_documents_hives_defender_detections_and_cloudstores_siblings_survive(string sub, string path)
    {
        var result = NoiseClassifier.Classify(new[] { Row(sub, path) }, HostOs.Windows, null, Sidecar, new FootprintLog());
        Assert.False(result[0].Fields.ContainsKey(NoiseClassifier.NoiseClassField));
    }

    /// <summary>CloudStore is deliberately NOT scoped to File Activity Timeline — the plan measured it
    /// as a $UsnJrnl-only problem — so a Timeline row at the same path must stay untouched by this
    /// specific rule (it may still legitimately match some OTHER rule; here it must not).</summary>
    [Fact]
    public void CloudStore_rule_is_scoped_to_usnjrnl_only()
    {
        var fact = Row("File Activity Timeline", @"Users\Priyanshu\AppData\Roaming\Microsoft\Windows\CloudStore\cache.dat");
        var result = NoiseClassifier.Classify(new[] { fact }, HostOs.Windows, null, Sidecar, new FootprintLog());
        // AppData\Roaming\Microsoft is not one of the AppData\Local rules either, so this must be
        // completely untouched by any rule.
        Assert.False(result[0].Fields.ContainsKey(NoiseClassifier.NoiseClassField));
    }
}
