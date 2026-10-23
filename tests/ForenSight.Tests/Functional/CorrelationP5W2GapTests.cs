using ForenSight.Core;
using Xunit;
using static ForenSight.Tests.Functional.CorrelationKit;

namespace ForenSight.Tests.Functional;

/// <summary>P5 / W2 fix-round gap tests: SSHKEY prior-use guard, PWGUESS loopback key, P2PSHARE torrent-content key, replay over the P5 Linux capture. Synthetic facts only.</summary>
public sealed class CorrelationP5W2GapTests
{
    private static readonly DateTime T0 = new(2026, 10, 2, 9, 0, 0, DateTimeKind.Utc);
    private static string L(int min) => T0.AddMinutes(min).ToString("yyyy-MM-ddTHH:mm:ss.fffffffzzz");
    private const string FpA = "SHA256:JkZsq3Xn0Ry4mUP6T3x9yFh2uVbEoQKLw1aCdNzS8gE";

    private static Fact Lx(string sub, params (string K, string V)[] f) => Mod("linux.artifacts", sub, f);
    private static List<string> Rules(IEnumerable<Fact> facts) => Findings(Run(facts)).Select(f => f.Fields["rule_id"]!).ToList();
    private static Fact AuthKey(string fp, int min, string file = "/home/raj/.ssh/authorized_keys") =>
        Lx("SSH Keys/Trust", ("artifact", "authorized_keys"), ("key_type", "ssh-ed25519"), ("fingerprint_sha256", fp), ("source_file", file), ("file_modified_utc", L(min)));
    private static Fact SshIn(int min, string fp, string user = "raj", string from = "198.51.100.7:50001", string ev = "login_success") =>
        Lx("Auth / Logons (journald)", ("event_type", ev), ("user", user), ("remote", from), ("detail", "publickey"), ("process", "sshd-session"), ("fingerprint_sha256", fp), ("timestamp_utc", L(min)));
    private static Fact Fail(int sec, string user, string from) =>
        Lx("Auth / Logons (journald)", ("event_type", "login_failure"), ("user", user), ("remote", from), ("detail", "invalid_user"), ("process", "sshd-session"), ("timestamp_utc", T0.AddSeconds(sec).ToString("yyyy-MM-ddTHH:mm:ss.fffffffzzz")));
    private static Fact Ok(int sec, string user, string from) =>
        Lx("Auth / Logons (journald)", ("event_type", "login_success"), ("user", user), ("remote", from), ("detail", "password"), ("process", "sshd-session"), ("timestamp_utc", T0.AddSeconds(sec).ToString("yyyy-MM-ddTHH:mm:ss.fffffffzzz")));
    private static Fact Torrent(string save, string? name, string up = "100") =>
        Mod("crossplatform.filecategory", "P2P Apps", name is null ? new[] { ("record_type", "torrent activity"), ("save_path", save), ("bytes_uploaded", up) }
            : new[] { ("record_type", "torrent activity"), ("save_path", save), ("torrent_name", name), ("bytes_uploaded", up) });
    private static Fact Flag(string path) => Finding("analyzers.keywordhash", "Hash Match", Severity.High, ("path", path), ("matchedValue", "ab12"));

    // ---- SSHKEY prior-use guard -------------------------------------------------------------------------------

    [Fact]
    public void Sshkey_prior_use_guard_boundaries()
    {
        Assert.Contains("COR-SSHKEY-01", Rules(new[] { AuthKey(FpA, -5), SshIn(0, FpA) }));   // equal to the file time is not before it
        Assert.Contains("COR-SSHKEY-01", Rules(new[] { AuthKey(FpA, -5), SshIn(-6, FpA, ev: "login_failure"), SshIn(10, FpA) }));   // a failed attempt is not a prior sign-in
        Assert.DoesNotContain("COR-SSHKEY-01", Rules(new[] { AuthKey(FpA, -5), SshIn(-60 * 24 * 90, FpA), SshIn(10, FpA) }));   // any earlier use, however old
        Assert.DoesNotContain("COR-SSHKEY-01", Rules(new[] { AuthKey(FpA, -5), SshIn(-6, FpA), SshIn(10, FpA, from: "203.0.113.9:1") }));   // the key was there first whatever the source
    }

    [Fact]
    public void Sshkey_an_undated_earlier_sign_in_cannot_suppress_and_a_prior_use_of_another_key_does_not()
    {
        var undated = Lx("Auth / Logons (journald)", ("event_type", "login_success"), ("user", "raj"), ("remote", "198.51.100.7:1"), ("process", "sshd-session"), ("fingerprint_sha256", FpA));
        Assert.Contains("COR-SSHKEY-01", Rules(new[] { AuthKey(FpA, -5), undated, SshIn(10, FpA) }));
        Assert.Contains("COR-SSHKEY-01", Rules(new[] { AuthKey(FpA, -5), SshIn(-30, "SHA256:" + new string('Z', 43)), SshIn(10, FpA) }));
    }

    // ---- review fixes: SSHKEY account, ROOTCRON staging, SHELLDLRUN copy ------------------------------------

    private static Fact Sudo(int min) =>
        Lx("Auth / Logons (journald)", ("event_type", "sudo"), ("user", "raj"), ("detail", "/usr/bin/apt update"), ("elevated_to", "root"), ("process", "sudo"), ("uid", "1000"), ("timestamp_utc", L(min)), ("raw_line", "raj : TTY=/dev/pts/0 ; USER=root ; COMMAND=/usr/bin/apt update"));
    private static Fact Hist(string cmd) => Lx("Shell Command History", ("shell", "bash"), ("sequence", "1"), ("command", cmd), ("source_file", "/home/raj/.bash_history"));

    [Fact]
    public void Sshkey_links_only_the_account_that_owns_the_file()
    {
        const string root = "/root/.ssh/authorized_keys";
        Assert.Contains("COR-SSHKEY-01", Rules(new[] { AuthKey(FpA, -5, root), SshIn(10, FpA, user: "root") }));
        Assert.Contains("COR-SSHKEY-01", Rules(new[] { AuthKey(FpA, -5, root), SshIn(-60, FpA, user: "alice"), SshIn(10, FpA, user: "root") }));   // alice's earlier use is not root's
        Assert.DoesNotContain("COR-SSHKEY-01", Rules(new[] { AuthKey(FpA, -5, "/home/alice/.ssh/authorized_keys"), SshIn(10, FpA, user: "bob") }));
        Assert.DoesNotContain("COR-SSHKEY-01", Rules(new[] { AuthKey(FpA, -5, root), SshIn(-60, FpA, user: "root"), SshIn(10, FpA, user: "root") }));   // root's own earlier use still suppresses
    }

    [Fact]
    public void Rootcron_needs_a_staging_path_not_a_home_or_root_folder()
    {
        var cron = Lx("Persistence (cron)", ("source_kind", "user_crontab"), ("owner", "root"), ("has_embedded_user_field", "False"), ("entry", "0 * * * * /root/bin/backup.sh"), ("source_file", "/var/spool/cron/crontabs/root"));
        var xdg = Lx("Persistence (XDG autostart)", ("name", "Dropbox"), ("exec", "/home/raj/.dropbox-dist/dropboxd"), ("autostart_enabled", "true"), ("source_file", "/home/raj/.config/autostart/d.desktop"));
        Assert.DoesNotContain("COR-ROOTCRON-01", Rules(new[] { xdg, Sudo(5) }));
        Assert.DoesNotContain("COR-ROOTCRON-01", Rules(new[] { cron, Sudo(5) }));
        var tmp = Lx("Persistence (XDG autostart)", ("name", "U"), ("exec", "/tmp/.h"), ("autostart_enabled", "true"), ("source_file", "/home/raj/.config/autostart/u.desktop"));
        Assert.Contains("COR-ROOTCRON-01", Rules(new[] { tmp, Sudo(5) }));
    }

    [Fact]
    public void Shelldlrun_a_copy_or_move_is_not_running_the_download()
    {
        var dl = "curl -o /tmp/report.pdf http://203.0.113.9/report.pdf";
        Assert.DoesNotContain("COR-SHELLDLRUN-01", Rules(new[] { Hist(dl), Hist("cp /tmp/report.pdf /media/usb/") }));
        Assert.DoesNotContain("COR-SHELLDLRUN-01", Rules(new[] { Hist(dl), Hist("mv /tmp/report.pdf /media/usb/") }));
        Assert.Contains("COR-SHELLDLRUN-01", Rules(new[] { Hist(dl), Hist("chmod +x /tmp/report.pdf") }));
    }

    // ---- PWGUESS loopback key ---------------------------------------------------------------------------------

    [Fact]
    public void Pwguess_loopback_is_one_source_for_any_port_and_never_borrows_a_real_address()
    {
        var burst = Enumerable.Range(0, 12).Select(i => Fail(i * 5, "p5guess", $"127.0.0.1:{40000 + i}")).ToList();
        Assert.Contains("COR-PWGUESS-01", Rules(burst.Append(Ok(70, "p5guess", "[::1]:5"))));   // ::1 is the same host source
        Assert.DoesNotContain("COR-PWGUESS-01", Rules(burst.Append(Ok(70, "p5guess", "198.51.100.7:5"))));
        Assert.DoesNotContain("COR-PWGUESS-01", Rules(burst.Append(Ok(70, "p5guess", "0.0.0.0:5"))));   // unspecified still names nobody
    }

    [Fact]
    public void Pwguess_loopback_logins_of_different_accounts_never_link_each_other()
    {
        var facts = new List<Fact> { Ok(0, "alice", "127.0.0.1:1"), Ok(30, "bob", "127.0.0.1:2"), Fail(60, "carol", "127.0.0.1:3") };
        Assert.DoesNotContain(Rules(facts), r => r == "COR-PWGUESS-01");
        Assert.DoesNotContain(Findings(Run(facts)), f => Steps(f).Skip(1).Any(s => s.GetProperty("link_type").GetString() == "sidebyside"));
    }

    [Fact]
    public void Loopback_key_applies_to_ssh_logins_only_not_to_network_connection_rows()
    {
        var conn = Mod("windows.artifacts", "Network Connections", ("remote_address", "127.0.0.1"), ("remote_port", "80"));
        Assert.Null(Record.Exception(() => Run(new[] { conn, Ok(0, "raj", "127.0.0.1:1") })));
        Assert.Empty(Rules(new[] { conn, Ok(0, "raj", "127.0.0.1:1") }));
    }

    // ---- P2PSHARE torrent-content key ---------------------------------------------------------------------------

    [Theory]
    [InlineData("..")]
    [InlineData(".")]
    [InlineData("a/b")]
    [InlineData("a\\b")]
    [InlineData("/etc")]
    [InlineData("")]
    [InlineData("pack/../../x")]
    public void P2pshare_hostile_or_pathlike_torrent_names_never_link(string name)
    {
        Assert.DoesNotContain("COR-P2PSHARE-01", Rules(new[] { Torrent("/home/raj/dl", name), Flag("/home/raj/dl/x.iso"), Flag("/home/raj/a.iso"), Flag("/etc/passwd") }));
    }

    [Fact]
    public void P2pshare_whitespace_only_torrent_name_must_not_key_the_save_folder() =>
        Assert.DoesNotContain("COR-P2PSHARE-01", Rules(new[] { Torrent("/home/raj/dl", "   "), Flag("/home/raj/dl/x.iso") }));

    [Fact]
    public void P2pshare_missing_name_nul_name_and_oversize_name_neither_throw_nor_link()
    {
        var facts = new[] { Torrent("/home/raj/dl", null), Torrent("/home/raj/dl", "a\0b"), Torrent("/home/raj/dl", new string('n', 200_000)), Torrent("", "pack"), Flag("/home/raj/dl/pack/a.rar") };
        Assert.DoesNotContain("COR-P2PSHARE-01", Rules(facts));
    }

    [Fact]
    public void P2pshare_name_match_ignores_case_and_a_trailing_slash_on_the_save_path_and_never_matches_a_longer_name()
    {
        Assert.Contains("COR-P2PSHARE-01", Rules(new[] { Torrent("/home/raj/DL/", "Pack"), Flag("/home/raj/dl/pack/a.rar") }));
        Assert.DoesNotContain("COR-P2PSHARE-01", Rules(new[] { Torrent("/home/raj/dl", "pack"), Flag("/home/raj/dl/pack.rar") }));
        Assert.DoesNotContain("COR-P2PSHARE-01", Rules(new[] { Torrent("/home/raj/dl", "pack"), Flag("/home/raj/dl/packet/a.rar") }));
    }

    [Fact]
    public void P2pshare_many_torrents_in_one_save_folder_link_only_the_flagged_ones_content()
    {
        var facts = Enumerable.Range(0, 30).Select(i => Torrent("/home/raj/dl", "t" + i)).Append(Flag("/home/raj/dl/t7/a.rar")).Append(Flag("/home/raj/dl/unrelated.rar")).ToList();
        Assert.Single(Rules(facts), "COR-P2PSHARE-01");
    }

    // ---- replay over the real P5 Linux capture ------------------------------------------------------------------

    private const string P5Capture = "/Volumes/exFAT/ForenSight-runs/p5/vmout/20261023T121819Z/P5-EARLY-20261023T121819Z/facts.json";

    [Fact]
    public void Real_p5_linux_capture_replays_cleanly_and_deterministically()
    {
        if (!File.Exists(P5Capture)) return;   // external capture: skip cleanly when absent
        var facts = CorrelationReplayTests.Load(P5Capture).Where(f => f.ModuleId != Corr).ToList();
        var all = Run(facts);
        var found = Findings(all);
        Assert.DoesNotContain(found, f => f.Severity is Severity.CriticalFde or Severity.CriticalIoc);
        Assert.Equal("", Coverage(all).Fields["unknown_subartifacts"]);
        Assert.Equal("0", Coverage(all).Fields["subartifacts_deferred_w2"]);
        Assert.Equal(Activity(all).Sum(r => int.Parse(r.Fields["total_acts"]!)).ToString(), Coverage(all).Fields["dated_acts_counted"]);
        var rules = found.Select(f => f.Fields["rule_id"]!).ToList();
        foreach (var seeded in new[] { "COR-SHELLDLRUN-01", "COR-ROOTCRON-01", "COR-HIDDENVM-01", "COR-CLOUDHIT-01", "COR-WALLET-01", "COR-PWGUESS-01" })
            Assert.Contains(seeded, rules);
        Assert.True(rules.Count(r => r == "COR-P2PSHARE-01") <= 2, "P2PSHARE fan-out: " + rules.Count(r => r == "COR-P2PSHARE-01"));
        Assert.True(rules.Count(r => r == "COR-SSHKEY-01") <= 1, "SSHKEY fired " + rules.Count(r => r == "COR-SSHKEY-01") + " times");
        Assert.Equal(Dump(all), Dump(Run(Shuffled(facts, 3))));
    }
}
