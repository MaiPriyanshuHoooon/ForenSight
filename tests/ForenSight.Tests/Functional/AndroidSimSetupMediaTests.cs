using ForenSight.Core;
using ForenSight.Modules.Mobile;
using ForenSight.Modules.Mobile.Android;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>Android SIM Cards, Setup and Reset History and trashed or favourite Media, from synthetic command output and Collector stream lines.</summary>
[Collection(CollectorApkPin.Name)]
public sealed class AndroidSimSetupMediaTests
{
    private const string Mod = "mobile.android";
    private const string A = "89910000000000000001", B = "89910000000000000002";

    // ---- SIM Cards ----

    [Fact]
    public void Siminfo_content_query_text_is_parsed_with_slot_and_carrier_fallbacks()
    {
        var sims = AndroidSimCards.ParseSimInfo(string.Join("\n",
            $"Row: 0 _id=1, icc_id={A}, number=+910000000001, carrier_name=TestTel, mcc=404, mnc=45, sim_id=0",
            $"Row: 1 _id=2, icc_id={B}, number=, carrier_name=NULL, mcc=404, mnc=10, sim_id=-1",
            "Row: 2 _id=3, icc_id=NULL, number=NULL, carrier_name=NULL, mcc=0, mnc=0, sim_id=1",
            "Row: 3 _id=4, icc_id='; DROP TABLE x, number=abc, carrier_name=NULL, mcc=0, mnc=0, sim_id=0"));
        Assert.Equal(new[] { A, B }, sims.Select(s => s.Iccid).ToArray()); // the blank and the hostile rows carry nothing and are dropped
        Assert.Equal(("+910000000001", "TestTel", 0), (sims[0].Number, sims[0].Carrier, sims[0].Slot));
        Assert.Equal(("MCC 404 / MNC 10", -1), (sims[1].Carrier, sims[1].Slot)); // no carrier name and no display_name column: the codes are shown
        Assert.Null(sims[1].Number);

        var f0 = AndroidSimCards.ToFact(Mod, sims[0]).Fields;
        Assert.Equal(("1", "true", null, null, null), (f0["slot"], f0["in_use_at_capture"], f0["imsi"], f0["first_seen_utc"], f0["last_seen_utc"]));
        var f1 = AndroidSimCards.ToFact(Mod, sims[1]).Fields;
        Assert.Equal((null, "false"), (f1["slot"], f1["in_use_at_capture"]));
        Assert.Null(AndroidSimCards.ToFact(Mod, sims[0]).Severity);
    }

    [Fact]
    public void The_siminfo_projection_has_a_numeric_column_last_and_no_free_text_display_name()
    {
        Assert.Equal(new[] { "_id", "icc_id", "number", "carrier_name", "mcc", "mnc", "sim_id" }, AndroidSimCards.Projection);
    }

    [Fact]
    public void A_siminfo_row_missing_a_requested_column_rejects_the_whole_output()
    {
        var sims = AndroidSimCards.ParseSimInfo($"Row: 0 _id=1, icc_id={A}, number=+910000000001, carrier_name=TestTel, mcc=404, mnc=45", out var rejected); // sim_id cut off
        Assert.True(rejected);
        Assert.Empty(sims);
    }

    [Fact]
    public void A_siminfo_value_that_forges_the_next_row_number_rejects_the_whole_output()
    {
        // the number holds a line that opens "Row: 1", so the genuine Row: 1 that follows arrives out of sequence
        var text = $"Row: 0 _id=1, icc_id={A}, number=+91\nRow: 1 _id=7, icc_id={B}, number=+1, carrier_name=Evil, mcc=1, mnc=1, sim_id=0, carrier_name=TestTel, mcc=404, mnc=45, sim_id=0\n" +
                   $"Row: 1 _id=2, icc_id={B}, number=+910000000002, carrier_name=Real, mcc=404, mnc=10, sim_id=1";
        var sims = AndroidSimCards.ParseSimInfo(text, out var rejected);
        Assert.True(rejected);
        Assert.Empty(sims); // the module then falls back to 'dumpsys isub'
    }

    [Fact]
    public void A_well_formed_siminfo_output_is_not_rejected()
    {
        AndroidSimCards.ParseSimInfo($"Row: 0 _id=1, icc_id={A}, number=+910000000001, carrier_name=TestTel, mcc=404, mnc=45, sim_id=0", out var rejected);
        Assert.False(rejected);
    }

    [Fact]
    public async Task The_module_falls_back_to_dumpsys_isub_and_discloses_when_siminfo_is_refused()
    {
        if (OperatingSystem.IsWindows()) return; // the fake adb is a POSIX script
        using var dir = new TempDirectory();
        var forged = $"Row: 0 _id=1, icc_id={A}, number=+91\nRow: 1 _id=7, icc_id={B}, number=+1, carrier_name=Evil, mcc=1, mnc=1, sim_id=0, mnc=45, sim_id=0\nRow: 1 _id=2, icc_id={B}, number=+2, carrier_name=Real, mcc=404, mnc=10, sim_id=1\n";
        using var fake = new FakeAdb(dir.Path, new[]
        {
            ("get-state", "device\n"),
            ("shell getprop", "[ro.product.model]: [SM-TEST]\n[ro.build.version.release]: [14]\n[ro.build.version.sdk]: [34]\n"),
            ("content://telephony/siminfo", forged),
            ("dumpsys isub", $"  SubscriptionInfo{{id=1, iccId={A}, simSlotIndex=0, carrierName=IsubTel, mcc=404, mnc=45, number=+910000000001}}\n"),
        }, null);
        var footprint = new FootprintLog();
        var context = new CollectionContext
        {
            TargetPath = "android:R58N91XYZAB", OutputDirectory = Path.Combine(dir.Path, "out"), Progress = new ProgressBroadcaster(), Footprint = footprint,
            SidecarBaseDirectory = fake.Sidecar, Device = new DeviceTarget(TargetKind.AndroidDevice, "R58N91XYZAB"), PhoneCategories = new HashSet<string> { "os" },
        };
        var facts = await new AndroidPhoneModule().CollectAsync(context, CancellationToken.None);
        var sim = Assert.Single(facts, f => f.SubArtifact == "SIM Cards");
        Assert.Equal(("IsubTel", A), (sim.Fields["carrier"], sim.Fields["iccid"]));
        Assert.Contains("dumpsys isub", sim.Fields["sources"]);
        Assert.Contains(fake.Calls, c => c.Contains("dumpsys isub"));
        Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("the siminfo output was refused"));
    }

    [Fact]
    public void Dumpsys_isub_fallback_is_parsed_dedupes_by_id_and_keeps_a_masked_iccid_as_printed()
    {
        var text = string.Join("\n",
            "Active subscriptions:",
            "  SubscriptionInfo{id=1, iccId=8991000000xxxxxxxxxx, simSlotIndex=0, displayName=Test, carrierName=TestTel, mcc=404, mnc=45, number=+910000000001, isEmbedded=false}",
            "  SubscriptionInfo{id=1, iccId=8991000000xxxxxxxxxx, simSlotIndex=0, displayName=Test, carrierName=TestTel}",
            $"  SubscriptionInfo{{id=2, iccId={B}, simSlotIndex=-1, displayName=Spare, carrierName=SpareTel, mcc=404}}");
        var sims = AndroidSimCards.ParseIsub(text);
        Assert.Equal(2, sims.Count);
        Assert.Equal("8991000000xxxxxxxxxx", sims[0].Iccid);
        Assert.Equal(("TestTel", "+910000000001"), (sims[0].Carrier, sims[0].Number));
        Assert.Contains("dumpsys isub", sims[0].Sources);
    }

    [Fact]
    public void Sims_merge_by_iccid_naming_every_source_and_a_row_without_iccid_stays_separate()
    {
        var one = AndroidSimCards.ParseSimInfo($"Row: 0 _id=1, icc_id={A}, number=NULL, carrier_name=TestTel, mcc=0, mnc=0, sim_id=-1");
        var two = AndroidSimCards.ParseIsub($"SubscriptionInfo{{id=1, iccId={A}, simSlotIndex=0, number=+910000000001, carrierName=Other}}");
        var noIccid = AndroidSimCards.ParseSimInfo("Row: 0 _id=9, icc_id=NULL, number=+910000000002, carrier_name=NULL, mcc=0, mnc=0, sim_id=0");
        var merged = AndroidSimCards.Merge(one.Concat(two).Concat(noIccid));
        Assert.Equal(2, merged.Count);
        var m = merged[0];
        Assert.Equal(("TestTel", "+910000000001", 0), (m.Carrier, m.Number, m.Slot)); // a slot -1 is replaced by the later read's real slot
        Assert.Equal(new[] { "content://telephony/siminfo", "dumpsys isub" }, m.Sources.OrderBy(x => x, StringComparer.Ordinal).ToArray());
    }

    // ---- Setup and Reset History ----

    [Fact]
    public void Earliest_folder_time_takes_only_the_five_exact_paths_and_plausible_times()
    {
        var future = DateTimeOffset.UtcNow.ToUnixTimeSeconds() + 10 * 86400;
        var r = AndroidSetupHistory.EarliestFolder(string.Join("\r\n",
            "1700000500:/storage/emulated/0/Ringtones",
            "1700000100:/storage/emulated/0/Alarms",
            "1400000000:/storage/emulated/0/Android",
            "1000000000:/storage/emulated/0/Podcasts",            // before 2010: rejected
            $"{future}:/storage/emulated/0/Notifications",         // in the future: rejected
            "1600000000:/storage/emulated/0/Download",             // not one of the five paths
            "1600000000:/storage/emulated/0/Alarms/../DCIM",       // not an exact path
            "stat: cannot statx: No such file"));
        Assert.Equal((1400000000L, "/storage/emulated/0/Android", 3), r);
        Assert.Null(AndroidSetupHistory.EarliestFolder("garbage"));
        Assert.Null(AndroidSetupHistory.EarliestFolder(null));
    }

    private static Fact App(string package, string installType, string? installedOn, string? label = null) => PhoneFacts.Make(Mod, PhoneFacts.InstalledApplications,
        new Dictionary<string, string?> { ["package"] = package, ["install_type"] = installType, ["installed_on"] = installedOn, ["application"] = label });

    [Fact]
    public void Earliest_user_install_ignores_system_apps_the_collector_and_implausible_dates()
    {
        var facts = new[]
        {
            App("com.android.chrome", "system", "2019-01-01T00:00:00Z", "Chrome"),
            App(CollectorSession.Package, "user", "2020-01-01T00:00:00Z"),
            App("com.example.epoch", "user", "1970-01-02T00:00:00Z"),
            App("com.example.late", "user", "2025-05-05T05:05:05Z", "Late"),
            App("com.example.early", "user", "2024-02-02T02:02:02Z", "Early"),
            App("com.example.undated", "user", null),
        };
        Assert.Equal(("2024-02-02T02:02:02Z", "Early"), AndroidSetupHistory.EarliestUserInstall(facts));
        Assert.Null(AndroidSetupHistory.EarliestUserInstall(new[] { facts[0], facts[1] }));
    }

    [Theory]
    [InlineData("1\n", "1")]
    [InlineData("null", null)]
    [InlineData("", null)]
    [InlineData("1; id", null)]
    [InlineData("12345678901234567", null)]
    public void Setting_values_are_short_alphanumerics_only(string raw, string? expected) => Assert.Equal(expected, AndroidSetupHistory.SettingValue(raw));

    [Fact]
    public void Setup_rows_are_upper_bounds_and_never_use_the_first_boot_property()
    {
        var rows = AndroidSetupHistory.ToFacts(Mod, (1700000000L, "/storage/emulated/0/Alarms", 4), ("2024-02-02T02:02:02Z", "Early"), "1", "0");
        Assert.Equal(new[] { "Phone storage first set up (no later than)", "Earliest app still installed from setup", "Setup wizard state" }, rows.Select(r => r.Fields["event"]).ToArray());
        Assert.Equal("2023-11-14T22:13:20Z", rows[0].Fields["timestamp_utc"]);
        Assert.Contains("not an exact reset time", rows[0].Fields["detail"]);
        Assert.Null(rows[2].Fields["timestamp_utc"]);
        Assert.Contains("Setup complete: yes; device provisioned: no", rows[2].Fields["detail"]);
        Assert.All(rows, r => Assert.Null(r.Severity));
        Assert.DoesNotContain(rows.SelectMany(r => r.Fields.Values), v => v?.Contains("firstboot", StringComparison.OrdinalIgnoreCase) == true);
        Assert.Empty(AndroidSetupHistory.ToFacts(Mod, null, null, null, null));
    }

    [Fact]
    public void No_command_asks_the_phone_for_ro_runtime_firstboot()
    {
        var root = RepoRoot();
        foreach (var rel in new[] { "AndroidPhoneModule.cs", "AndroidSetupHistory.cs", "AdbFallback.cs", "AdbSystemCollectors.cs" })
            Assert.DoesNotContain("\"ro.runtime.firstboot\"", File.ReadAllText(Path.Combine(root, "src", "ForenSight.Modules", "mobile", "android", rel)));
    }

    // ---- Media: deleted / deleted_utc / favorite ----

    private static AgentStreamParser Stream(params string[] lines)
    {
        var p = new AgentStreamParser(Mod, "n1");
        Assert.True(p.Accept($"{{\"t\":\"hello\",\"nonce\":\"n1\",\"protocol\":{AgentStreamParser.Protocol},\"agent_version\":\"1.0\"}}"));
        foreach (var l in lines)
            p.Accept(l);
        return p;
    }

    [Fact]
    public void Media_trashed_and_favourite_items_carry_a_derived_deletion_time()
    {
        const long trashAt = 1700000000, expires = trashAt + 30 * 86400;
        var p = Stream(
            $$"""{"t":"media","path":"/sdcard/DCIM/trashed.jpg","trashed":1,"favorite":1,"expires_s":{{expires}}}""",
            """{"t":"media","path":"/sdcard/DCIM/plain.jpg","trashed":0,"favorite":0}""",
            """{"t":"media","path":"/sdcard/DCIM/no-expiry.jpg","trashed":1}""",
            """{"t":"media","path":"/sdcard/DCIM/tiny-expiry.jpg","trashed":1,"expires_s":86400}""");
        var m = p.Facts.Where(f => f.SubArtifact == "Media").ToDictionary(f => f.Fields["path"]!, f => f.Fields);
        Assert.Equal(("true", "2023-11-14T22:13:20Z", "true"), (m["/sdcard/DCIM/trashed.jpg"]["deleted"], m["/sdcard/DCIM/trashed.jpg"]["deleted_utc"], m["/sdcard/DCIM/trashed.jpg"]["favorite"]));
        Assert.Equal((null, null, null), (m["/sdcard/DCIM/plain.jpg"]["deleted"], m["/sdcard/DCIM/plain.jpg"]["deleted_utc"], m["/sdcard/DCIM/plain.jpg"]["favorite"]));
        Assert.Equal(("true", null), (m["/sdcard/DCIM/no-expiry.jpg"]["deleted"], m["/sdcard/DCIM/no-expiry.jpg"]["deleted_utc"]));
        Assert.Equal(("true", null), (m["/sdcard/DCIM/tiny-expiry.jpg"]["deleted"], m["/sdcard/DCIM/tiny-expiry.jpg"]["deleted_utc"]));
        Assert.All(p.Facts, f => Assert.Null(f.Severity));
    }

    private static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "ForenSight.sln")))
            dir = dir.Parent;
        return dir?.FullName ?? throw new InvalidOperationException("repo root not found");
    }
}
