using ForenSight.Core;
using Xunit;
using static ForenSight.Tests.Functional.CorrelationKit;

namespace ForenSight.Tests.Functional;

/// <summary>Skips unless FS_P7_CAPTURE names a real facts.json.</summary>
public sealed class PackReplayFactAttribute : FactAttribute
{
    public PackReplayFactAttribute()
    {
        if (!File.Exists(Environment.GetEnvironmentVariable("FS_P7_CAPTURE"))) Skip = "set FS_P7_CAPTURE to a real capture's facts.json";
    }
}

/// <summary>P7 equivalence: HQ- packs restating four built-in playbooks give the same findings as the built-ins on a real capture (all fields but finding_id, rule_id, rule_source).</summary>
public sealed class CorrelationPackReplayTests
{
    private const string Flag = """[{"field":"tag","op":"equals","value":"flagfile"},{"field":"signal","op":"exists"},{"field":"path","op":"exists"}]""";

    private static string Pb(string id, string name, string group, string others, string note, string steps) =>
        $$"""{"id":"HQ-{{id}}","name":"{{name}}","group":"{{group}}","other_explanations":[{{others}}],"note":"{{note}}","steps":[{{steps}}]}""";

    private static string Folder(string tag, string name) =>
        $$"""{"name":"{{name}}","kinds":["FileSeen"],"where":[{"field":"tag","op":"equals","value":"{{tag}}"}],"on":"Path","allow_undated":true,"path_rel":"FolderOfPrev"}""";

    private static readonly string Pack = "{\"playbooks\":[" + string.Join(",",
        Pb("HIDDENVM-01", "Virtual machine with its disk files", "Hiding", "\"Ordinary local virtualization for development or testing.\"",
            "the disk must sit inside the folder of the machine's configuration file; whether the disk is on removable or external storage is not part of this link",
            """{"name":"Virtual machine registered","kinds":["FileSeen"],"where":[{"field":"tag","op":"equals","value":"vminv"}]},{"name":"Disk file in the machine's folder","kinds":["FileSeen"],"where":[{"field":"tag","op":"equals","value":"vmdisk"}],"on":"Path","allow_undated":true,"path_rel":"InsidePrev"}"""),
        Pb("CLOUDHIT-01", "Flagged file in a cloud-sync folder", "Removable", "\"An innocuous file that happens to live in a synced folder.\",\"A file placed in the folder by a colleague or by the sync program itself.\"",
            "a PII hit never anchors; the record cannot say the file was uploaded, only that it sits inside the folder the sync client watches",
            "{\"name\":\"Flagged file\",\"kinds\":[\"Flagged\"],\"where\":" + Flag + "}," + Folder("cloudroot", "Cloud-sync folder")),
        Pb("P2PSHARE-01", "Flagged file in a file-sharing download folder", "Removable", "\"The file was downloaded for personal use and never shared.\",\"A shared folder that holds unrelated files next to the sharing program's own.\"",
            "the link is that the flagged file is, or sits inside, the file or folder named by an uploading torrent under its save location; a torrent that never uploaded, and other files beside it, do not link; a renamed content folder, or a multi-file torrent without its own subfolder, cannot link",
            "{\"name\":\"Flagged file\",\"kinds\":[\"Flagged\"],\"where\":" + Flag + "}," + Folder("torrent", "File or folder a file-sharing program shares")),
        Pb("ARCHIVESTAGE-01", "Archive inside a cloud-sync folder", "Removable", "\"A normal backup, or a file sent to a colleague.\"",
            "no egress identified for an archive that never sat in a sync folder, and a copy on removable media is not evaluated here (see the same file on removable media and in a user folder); the run of an archive program has no identifier that ties it to one archive and is not evaluated",
            """{"name":"Archive file","kinds":["FileSeen"],"where":[{"field":"tag","op":"equals","value":"archive"}]},""" + Folder("cloudroot", "Cloud-sync folder"))) + "]}";

    private static string Body(Fact f) =>
        string.Join("|", f.Fields.Where(k => k.Key is not ("finding_id" or "rule_id" or "rule_source")).OrderBy(k => k.Key, StringComparer.Ordinal).Select(k => k.Key + "=" + k.Value)) + "|" + f.Severity;

    [PackReplayFact]
    public void Packs_restating_built_ins_match_them_on_a_real_capture()
    {
        var facts = CorrelationReplayTests.Load(Environment.GetEnvironmentVariable("FS_P7_CAPTURE")!).Where(f => f.ModuleId != Corr).ToList();
        using var d = new TempDirectory();
        Directory.CreateDirectory(Path.Combine(d.Path, "correlation"));
        File.WriteAllText(Path.Combine(d.Path, "correlation", "restated.json"), Pack);
        var fp = new FootprintLog();
        var builtIn = Findings(Run(facts));
        var packed = Findings(Run(facts, fp, d.Path));
        Assert.DoesNotContain(fp.Snapshot(), e => e.Detail.Contains("was rejected"));
        var report = new List<string>();
        var fired = 0;
        foreach (var id in new[] { "HIDDENVM-01", "CLOUDHIT-01", "P2PSHARE-01", "ARCHIVESTAGE-01" })
        {
            var a = builtIn.Where(f => f.Fields["rule_id"] == "COR-" + id).Select(Body).OrderBy(x => x, StringComparer.Ordinal).ToList();
            var b = packed.Where(f => f.Fields["rule_id"] == "HQ-" + id).Select(Body).OrderBy(x => x, StringComparer.Ordinal).ToList();
            var only = a.Except(b).Concat(b.Except(a)).ToList();
            report.Add($"{id}: built-in {a.Count}, pack {b.Count}, differing {only.Count}");
            report.AddRange(only.Select(x => "  DIFF " + x));
            fired += a.Count;
            Assert.Equal(a, b);
        }
        Assert.Equal(builtIn.Count(f => f.Fields["rule_id"]!.StartsWith("COR-", StringComparison.Ordinal)), packed.Count(f => f.Fields["rule_id"]!.StartsWith("COR-", StringComparison.Ordinal)));
        if (Environment.GetEnvironmentVariable("FS_P7_OUT") is { Length: > 0 } outFile) File.WriteAllLines(outFile, report);
        Assert.True(fired > 0, "no restated built-in fired on this capture");
    }
}
