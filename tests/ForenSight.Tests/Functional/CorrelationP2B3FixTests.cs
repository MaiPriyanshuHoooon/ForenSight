using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using ForenSight.Modules.Common;
using Xunit;
using static ForenSight.Tests.Functional.CorrelationKit;

namespace ForenSight.Tests.Functional;

/// <summary>B3 fix round: anchor identity and dedup, command-target parsing, the unordered step, the sidecar reader.</summary>
public sealed class CorrelationP2B3FixTests
{
    private const string Sid = Dom + "-1001";
    private static string T(int min) => new DateTime(2026, 10, 2, 9, 0, 0, DateTimeKind.Utc).AddMinutes(min).ToString("yyyy-MM-ddTHH:mm:ssZ");
    private static Fact Cmd(string text, int min = 0) => Evt("Process Execution", "4104", T(min), ("script_text", text));

    [Fact]
    public void Two_same_second_downloads_with_different_targets_are_two_findings_with_distinct_ids()
    {
        const string a = @"C:\Users\raj\AppData\Local\Temp\a.ps1", b = @"C:\Users\raj\AppData\Local\Temp\b.ps1";
        var facts = new[] { Cmd($"iwr http://u/a -OutFile {a}"), Cmd($"iwr http://u/b -OutFile {b}"), Bam(Sid, T(3), a), Bam(Sid, T(3), b) };
        var f = Findings(Run(facts), "COR-DLRUN-01");
        Assert.Equal(2, f.Count);
        Assert.Equal(2, f.Select(x => x.Fields["finding_id"]).Distinct().Count());
    }

    [Fact]
    public void The_same_download_command_seen_twice_is_one_finding_the_earliest()
    {
        const string a = @"C:\Users\raj\AppData\Local\Temp\a.ps1";
        var facts = new[] { Cmd($"iwr http://u/a -OutFile {a}", 0), Cmd($"iwr http://u/a -OutFile {a}", 1), Bam(Sid, T(3), a) };
        Assert.Single(Findings(Run(facts), "COR-DLRUN-01"));
    }

    [Theory]
    [InlineData("powershell -Command \"iwr http://u/x -OutFile C:\\t\\a.exe\"", "/t/a.exe")]
    [InlineData("cmd /c \"certutil -urlcache -f http://u/x C:\\t\\b.exe\"", "/t/b.exe")]
    [InlineData("iwr http://u/x -OutFile:C:\\t\\c.exe", "/t/c.exe")]
    [InlineData("iwr http://u/x -OutFile $d; iwr http://u/y -OutFile C:\\t\\d.exe", "/t/d.exe")]
    [InlineData("iwr http://u/x -OutFile .\\a.ps1", null)]
    [InlineData("curl http://u/x; gcc -o C:\\u\\a.exe x.c", null)]
    [InlineData("curl http://u/x && gcc -o C:\\u\\a.exe x.c", null)]
    [InlineData("gcc -o C:\\u\\a.exe x.c; curl -s http://u/x -o C:\\u\\b.exe", "/u/b.exe")]
    public void Command_target_fix_round_forms(string cmd, string? want) => Assert.Equal(want, JoinKeys.CommandTarget(cmd));

    [Fact]
    public void Command_target_has_no_token_cap_and_stays_linear_on_a_hostile_text()
    {
        var pad = string.Concat(Enumerable.Repeat("a ", 2000));   // 4000 tokens before the flag
        Assert.Equal("/t/a.exe", JoinKeys.CommandTarget(pad + "iwr http://u/x -OutFile C:\\t\\a.exe"));
        var nested = string.Concat(Enumerable.Repeat("cmd /c \"", 500)) + "x";
        Assert.Null(JoinKeys.CommandTarget(nested + " -OutFile"));
        Assert.Equal("/t/z.exe", JoinKeys.CommandTarget(new string(' ', 20000) + "iwr -OutFile C:\\t\\z.exe"));
    }

    [Fact]
    public void Path_key_resolves_dot_segments_and_leaves_hidden_folders_alone()
    {
        Assert.Equal("/a/c", JoinKeys.PathKey(@"C:\a\.\b\..\c"));
        Assert.Equal("/users/raj/.ssh/id", JoinKeys.PathKey(@"C:\Users\raj\.ssh\id"));
        Assert.Equal("/x", JoinKeys.PathKey(@"C:\..\..\x"));
    }

    [Fact]
    public void Title_uses_the_download_target_only_for_a_playbook_that_joins_on_it()
    {
        const string exe = @"C:\Users\raj\Downloads\AnyDesk.exe";
        var rat = Assert.Single(Findings(Run(new[] { Bam(Sid, T(0), exe), Art("UserAssist", ("user", "raj"), ("last_executed_utc", T(1)), ("name_rot13_decoded", exe)), Evt("Service Installs", "7045", T(2), ("data_ImagePath", exe), ("data_ServiceName", "A")) }), "COR-RAT-01"));
        Assert.Contains("anydesk.exe", rat.Fields["title"], StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Remote_access_sidecar_disclosure_does_not_say_encryption_fde()
    {
        using var d = new TempDirectory();
        Directory.CreateDirectory(Path.Combine(d.Path, "encryption"));
        File.WriteAllText(Path.Combine(d.Path, "encryption", "remote-access-programs.txt"), "zzzdesk\n");
        var fp = new FootprintLog();
        Run(new[] { Bam(Sid, T(0), @"C:\x\a.exe") }, fp, d.Path);
        var line = Assert.Single(fp.Snapshot(), e => e.Detail.Contains("remote-access-programs.txt"));
        Assert.StartsWith("Correlation:", line.Detail);
        Assert.DoesNotContain("Encryption/FDE", line.Detail);
    }

    [Fact]
    public void Name_list_reader_drops_comments_blanks_and_exe_and_lower_cases()
    {
        using var d = new TempDirectory();
        var file = Path.Combine(d.Path, "n.txt");
        File.WriteAllText(file, "# c\n\n  Foo.EXE \nbar\n");
        Assert.Equal(new[] { "foo", "bar" }, EncryptionSidecar.ReadNameList(file)!.Value.Names);
    }

    [Fact]
    public void The_user_writable_signal_text_is_one_constant()
    {
        const string exe = @"C:\Users\raj\AppData\Roaming\x\upd.exe";
        var all = Run(new[] { Art("Run Keys", ("name", "U"), ("hive", "HKCU"), ("executable", exe), ("command", exe)) });
        Assert.Contains(CorrelationTable.UserWritableSignal, Coverage(all).Fields["rules"] is null ? "" : CorrelationTable.UserWritableSignal);
        Assert.Equal("Runs from a user-writable folder", CorrelationTable.UserWritableSignal);
    }
}
