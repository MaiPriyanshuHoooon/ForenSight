using System.Text;
using ForenSight.Core;
using ForenSight.Modules.Mobile;
using ForenSight.Modules.Mobile.Ios;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>Security-audit fixes: a phone-controlled symlink is never followed, extracted names never overwrite each other, and a stock name reused at a non-stock path is not stock.</summary>
public sealed class MobileHostSafetyTests
{
    private const string Top = "sysdiagnose_2026.10.30_20-30-08+0530_iPhone-OS_iPhone_23D771330a";
    private const string PsHead = "USER               UID PRSNA   PID  PPID        F  %CPU %MEM PRI NI      VSZ    RSS WCHAN    TT  STAT STARTED      TIME COMMAND\n";
    private static string Ps(int pid, string cmd) => $"root                 0   200{pid,6}     1  4004004   0.0  0.0   0  0        0      0 -        ??  ?s   Fri01PM   0:02.00 {cmd}\n";

    [Fact]
    public async Task A_symlinked_sysdiagnose_pointing_outside_the_case_is_skipped_and_disclosed()
    {
        if (OperatingSystem.IsWindows()) return;
        using var c = new MobileSysdiagnoseTests.Case();
        var real = c.Archive();
        // a newer-looking archive that is only a link to a file outside the case folder, and a folder link to somewhere else
        var outside = Path.Combine(c.Parent, "elsewhere.tar.gz");
        File.Copy(real, outside);
        var folder = Path.GetDirectoryName(real)!;
        File.CreateSymbolicLink(Path.Combine(folder, "sysdiagnose_2099.01.01_00-00-00+0000_x.tar.gz"), outside);
        var otherDir = Path.Combine(c.Parent, "other-case");
        Directory.CreateDirectory(otherDir);
        File.Copy(real, Path.Combine(otherDir, "sysdiagnose_2098.01.01_00-00-00+0000_y.tar.gz"));
        Directory.CreateSymbolicLink(Path.Combine(folder, "linked-folder"), otherDir);

        var archives = IosSysdiagnose.FindArchives(c.Crash, out var skipped);
        Assert.Equal(new[] { Top + ".tar.gz" }, archives.Select(a => a.Name));
        Assert.Equal(2, skipped);

        var facts = await c.Run();
        Assert.NotEmpty(facts);
        Assert.Contains("2 symbolic link(s) or reparse point(s)", c.Notes);
        Assert.Contains("NOT followed, hashed or parsed", c.Notes);
        c.Evidence.Write(new CollectionContext { TargetPath = "x", OutputDirectory = Path.Combine(c.Parent, "case"), Progress = new ProgressBroadcaster(), Footprint = c.Footprint }, "mobile.ios", c.Phone);
        var manifest = File.ReadAllText(Path.Combine(c.Phone, PhoneEvidenceManifest.FileName));
        Assert.DoesNotContain("2099", manifest);
        Assert.DoesNotContain("2098", manifest);
    }

    [Fact]
    public void Crash_report_hashing_skips_links_and_says_how_many()
    {
        if (OperatingSystem.IsWindows()) return;
        using var dir = new TempDirectory();
        var folder = Path.Combine(dir.Path, "crash");
        Directory.CreateDirectory(folder);
        File.WriteAllText(Path.Combine(folder, "Foo-2026-10-25-211400.ips"), "{}\nbody");
        var secret = Path.Combine(dir.Path, "secret.ips");
        File.WriteAllText(secret, "{}\nnot from the phone");
        File.CreateSymbolicLink(Path.Combine(folder, "Evil-2026-10-25-211400.ips"), secret);
        var evidence = new PhoneEvidenceManifest(dir.Path);
        var noted = 0;
        var facts = IosParsers.CrashLogs("mobile.ios", folder, evidence, n => noted = n);
        Assert.Single(facts);
        Assert.Equal(1, noted);
    }

    [Fact]
    public void Syslogs_ignores_a_symlinked_zip_in_its_folder()
    {
        if (OperatingSystem.IsWindows()) return;
        using var dir = new TempDirectory();
        var folder = Path.Combine(dir.Path, "syslogs");
        Directory.CreateDirectory(folder);
        var outside = Path.Combine(dir.Path, "other.zip");
        File.WriteAllBytes(outside, new byte[] { 1 });
        File.CreateSymbolicLink(Path.Combine(folder, "bugreport-link.zip"), outside);
        File.WriteAllBytes(Path.Combine(folder, "bugreport-real.zip"), new byte[] { 2 });
        var found = PhoneFiles.Regular(folder, n => n.EndsWith(".zip", StringComparison.OrdinalIgnoreCase), recurse: false, out var skipped);
        Assert.Equal(new[] { Path.Combine(folder, "bugreport-real.zip") }, found);
        Assert.Equal(1, skipped);
    }

    [Fact]
    public async Task Names_that_collide_after_normalisation_or_trailing_dot_never_overwrite_the_first_copy()
    {
        using var c = new MobileSysdiagnoseTests.Case();
        var nfc = "shutdown-café.log";
        var nfd = "shutdown-café.log";
        c.Archive(minimal: true, extra: t => t
            .File(Top + "/ps.txt", PsHead + Ps(1, "/sbin/launchd"))
            .File(Top + "/ps.txt.", PsHead + Ps(2, "/private/var/db/implant/x"))       // Windows drops the dot: same file as ps.txt
            .File(Top + "/" + nfc, "first")
            .File(Top + "/" + nfd, "second"));                                          // APFS: same name as the NFC spelling
        var facts = await c.Run();
        Assert.Equal(new[] { "launchd" }, facts.Where(f => f.SubArtifact == "Running Processes").Select(f => f.Fields["process_name"]));   // ps.txt kept, ps.txt. refused
        Assert.Contains("Refused 1 entr(ies)", c.Notes);
        Assert.Contains("1 duplicate, case-only-different or Unicode-equivalent name(s) ignored", c.Notes);
        var kept = Directory.EnumerateFiles(Path.Combine(c.Phone, "sysdiagnose"), "shutdown-caf*", SearchOption.AllDirectories).ToList();
        Assert.Single(kept);
        Assert.Equal("first", File.ReadAllText(kept[0]));
    }

    [Fact]
    public void A_name_seen_at_both_a_stock_and_a_non_stock_path_is_not_a_stock_daemon()
    {
        var text = PsHead + Ps(1, "/sbin/launchd") + Ps(2, "/usr/libexec/UserEventAgent (System)") + Ps(3, "/private/var/db/implant/UserEventAgent");
        var r = IosParsers.RunningProcesses("mobile.ios", text.Split('\n'), "ps.txt");
        Assert.Contains("launchd", r.StockNames);
        Assert.DoesNotContain("UserEventAgent", r.StockNames);   // so its powerlog rows keep runs_at_stock_path=false and are not dropped by name
        Assert.Contains("UserEventAgent", r.AllNames);
    }
}
