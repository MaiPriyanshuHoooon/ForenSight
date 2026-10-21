using ForenSight.Core;
using Xunit;
using static ForenSight.Tests.Functional.CorrelationKit;

namespace ForenSight.Tests.Functional;

/// <summary>Fixes for the three bugs the real seeded Windows sweep found: merged logon rows, one Tor act as three findings, a service whose only run predates its install.</summary>
public sealed class CorrelationP2SweepFixTests
{
    private const string Pri = Dom + "-1001", Adm = Dom + "-1003", Other = Dom + "-1002";
    private const string TorDev = @"\Device\HarddiskVolume3\Users\Priyanshu\Desktop\Tor Browser\Browser\TorBrowser\Tor\tor.exe";
    private const string TorWin = @"C:\Users\Priyanshu\Desktop\Tor Browser\Browser\TorBrowser\Tor\tor.exe";
    private static string T(int sec) => new DateTime(2026, 10, 19, 21, 0, 0, DateTimeKind.Utc).AddSeconds(sec).ToString("yyyy-MM-ddTHH:mm:ss.fffffffZ");

    private static Fact Fail(int sec) => Evt("Logon Events", "4625", T(sec), ("data_TargetUserName", "p2-admin"), ("data_IpAddress", "172.16.247.1"), ("data_LogonType", "3"));
    private static Fact Merged(string events, int sec) => Evt("Logon Events", "4672", T(sec), ("data_SubjectUserSid", Adm), ("data_TargetUserSid", Adm), ("data_TargetUserName", "p2-admin"),
        ("data_IpAddress", "172.16.247.1"), ("data_LogonType", "3"), ("session_events", events), ("record_count", "4"), ("first_event_utc", T(sec)), ("last_event_utc", T(sec + 13)));

    [Fact]
    public void A_merged_logon_row_headed_by_4672_is_the_success_step_of_a_password_guess()
    {
        var facts = Enumerable.Range(0, 10).Select(i => Fail(i * 3)).Append(Merged("4624,4634,4672", 40)).ToList();
        Assert.Single(Findings(Run(facts), "COR-PWGUESS-01"));
    }

    [Fact]
    public void A_privileges_only_row_without_a_4624_is_no_success()
    {
        var facts = Enumerable.Range(0, 10).Select(i => Fail(i * 3)).Append(Merged("4634,4672", 40)).ToList();
        Assert.Empty(Findings(Run(facts), "COR-PWGUESS-01"));
    }

    [Fact]
    public void A_merged_logon_row_counts_as_signed_in_for_an_account_abuse_chain()
    {
        var facts = new List<Fact>
        {
            UserAccount(Adm, "p2-admin"),
            Evt("Account Changes", "4720", T(0), ("data_TargetSid", Adm), ("data_TargetUserName", "p2-admin"), ("data_SubjectUserSid", Pri)),
            Evt("Account Changes", "4732", T(5), ("data_MemberSid", Adm), ("data_TargetSid", "S-1-5-32-544"), ("data_SubjectUserSid", Pri)),
            Merged("4624,4672", 60),
        };
        Assert.NotEmpty(Findings(Run(facts)).Where(f => f.Fields["steps"].Contains("Logon Events")));
    }

    private static List<Fact> TorAct(string bamSid = Pri) => new()
    {
        UserAccount(Pri, "Priyanshu"),
        Bam(bamSid, T(100), TorDev),
        Art("Prefetch", ("executable", "TOR.EXE"), ("executable_path", @"\USERS\PRIYANSHU\DESKTOP\TOR BROWSER\BROWSER\TORBROWSER\TOR\TOR.EXE"), ("volume_serial", "F243A779"),
            ("run_count", "2"), ("last_run_times_utc", T(90) + ";" + T(100))),
        Evt("Process Execution", "4688", T(99), ("data_NewProcessName", TorWin), ("data_ParentProcessName", @"C:\Windows\System32\wbem\WmiPrvSE.exe"), ("data_SubjectUserSid", "S-1-5-20")),
        Mod("crossplatform.liveioc", "Process Snapshot", ("pid", "3836"), ("ppid", "4180"), ("image", TorWin), ("user", ""), ("parent_process", "WmiPrvSE.exe (4180) (pid 4180)")),
        Mod("crossplatform.liveioc", "Network Connections", ("protocol", "TCP"), ("local_address", "127.0.0.1:9050"), ("remote_address", "0.0.0.0:0"), ("state", "LISTEN"), ("pid", "3836"), ("owner_command", "tor.exe")),
    };

    [Fact]
    public void One_tor_run_seen_by_bam_prefetch_and_a_service_account_process_is_one_finding_with_a_clean_title()
    {
        var f = Assert.Single(Findings(Run(TorAct()), "COR-ANON-01"));
        Assert.DoesNotContain("HarddiskVolume", f.Fields["title"]);
        Assert.Contains("Priyanshu", f.Fields["title"]);
    }

    private static Fact Dl(string u) => Mod("crossplatform.browser", "Downloads", ("target_path", $@"C:\Users\{u}\Downloads\torbrowser-install-win64-13.exe"), ("start_utc", T(50)), ("source_url", "https://example.test/f"));

    [Fact]
    public void Two_named_people_running_the_same_tor_folder_stay_two_findings()
    {
        var facts = new List<Fact> { UserAccount(Pri, "Priyanshu"), UserAccount(Other, "raj"), Bam(Pri, T(100), TorDev), Bam(Other, T(110), TorDev), Dl("Priyanshu"), Dl("raj") };
        Assert.Equal(2, Findings(Run(facts), "COR-ANON-01").Count);
    }

    [Fact]
    public void No_finding_title_or_step_shows_a_device_volume_path()
    {
        var all = Findings(Run(TorAct()));
        Assert.All(all, f => { Assert.DoesNotContain("HarddiskVolume", f.Fields["title"]); Assert.DoesNotContain("HarddiskVolume", f.Fields["evidence"]); });
    }

    private const string Svc = @"C:\Users\Public\SeedSvc\updsvc.exe";
    private static Fact Install(int sec) => Mod("crossplatform.liveioc", "Persistence (Live Snapshot)", ("type", "Service"), ("name", "SeedUserSvc"), ("target", Svc), ("run_as_account", "LocalSystem")) with { };
    private static Fact SvcEvt(int sec) => Evt("Service Installs", "7045", T(sec), ("data_ServiceName", "Seed User Service"), ("data_ImagePath", Svc));
    private static Fact Ran(int sec) => Art("Prefetch", ("executable", "UPDSVC.EXE"), ("executable_path", @"\USERS\PUBLIC\SEEDSVC\UPDSVC.EXE"), ("volume_serial", "F243A779"), ("run_count", "1"), ("last_run_times_utc", T(sec)));

    [Fact]
    public void A_run_that_predates_the_service_install_is_not_the_service_running()
    {
        Assert.Empty(Findings(Run(new[] { Ran(34), SvcEvt(57), Install(0) }), "COR-SVCUSER-01"));
    }

    [Fact]
    public void A_run_after_the_service_install_fires_svcuser()
    {
        Assert.Single(Findings(Run(new[] { SvcEvt(57), Ran(80) }), "COR-SVCUSER-01"));
    }
}
