using System.Text.Json;
using ForenSight.Core;
using ForenSight.Modules.Mobile.Android;
using ForenSight.Modules.Mobile.Ios;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>Operator-chosen phone data categories (--phone-data / CollectionContext.PhoneCategories).</summary>
[Collection(CollectorApkPin.Name)]
public sealed class PhoneDataCategoryTests
{
    private const string Udid = MobileIosTests.Udid;

    [Theory]
    [InlineData(TargetKind.IosDevice, "mobile.ios")]
    [InlineData(TargetKind.AndroidDevice, "mobile.android")]
    public void Catalog_is_a_subset_of_the_report_groups_and_exactly_what_the_module_emits(TargetKind kind, string module)
    {
        using var doc = JsonDocument.Parse(File.ReadAllText(Path.Combine(CorrelationKit.RepoRoot(), "src", "report-template", "src", "modules", "report-groups.json")));
        var parents = doc.RootElement.GetProperty("parents").EnumerateObject().Where(p => p.Name.StartsWith(module + "/", StringComparison.Ordinal))
            .Select(p => (p.Name[(module.Length + 1)..], p.Value.GetString()!)).ToList();
        var catalog = PhoneDataCategories.For(kind).Select(c => (c.Id, c.Label)).ToList();
        Assert.Equal(catalog, parents.Where(catalog.Contains).ToList()); // a subset, in the report's order and with its labels
        var ours = PhoneDataCategories.Map(kind);
        Assert.Equal(catalog.Select(c => c.Id).Order(), ours.Values.Distinct().Order()); // every category offered has something the module emits
        var report = doc.RootElement.GetProperty("map").GetProperty(module).EnumerateObject().ToDictionary(p => p.Name, p => p.Value.GetString()![(module.Length + 1)..]);
        foreach (var (sub, cat) in report)
            if (catalog.Any(c => c.Id == cat))
                Assert.True(ours.TryGetValue(sub, out var mine) && mine == cat, $"{sub} → {cat}"); // the report's grouping is ours for every offered category
            else
                Assert.False(ours.ContainsKey(sub), sub); // nothing mapped to a category the catalog does not offer
        foreach (var (sub, cat) in ours.Where(k => report.ContainsKey(k.Key)))
            Assert.Equal(report[sub], cat);
    }

    [Fact]
    public void Every_ios_backup_parser_has_a_category()
    {
        Assert.All(IosParsers.Registry, p => Assert.True(PhoneDataCategories.Map(TargetKind.IosDevice).ContainsKey(p.SubArtifact), p.SubArtifact));
    }

    [Fact]
    public void Parse_rejects_an_unknown_or_wrong_platform_id()
    {
        Assert.Null(PhoneDataCategories.Parse(TargetKind.AndroidDevice, "os,notes", out var err));
        Assert.Contains("'notes'", err);
        Assert.Null(PhoneDataCategories.Parse(TargetKind.AndroidDevice, "whatsapp", out err)); // Android collects no WhatsApp today
        Assert.Contains("'whatsapp'", err);
        Assert.Null(PhoneDataCategories.Parse(TargetKind.IosDevice, " , ", out _));
        Assert.Equal(new[] { "comms", "os" }, PhoneDataCategories.Parse(TargetKind.IosDevice, "OS, comms", out err)!.Order());
        Assert.Null(err);
    }

    [Fact]
    public async Task Cli_rejects_an_unknown_category_before_anything_is_written()
    {
        if (OperatingSystem.IsWindows()) return;
        using var dir = new TempDirectory();
        var output = Path.Combine(dir.Path, "out");
        var (exit, _, stderr) = await MobileCliTests.RunCliAsync("scan", "--device", "ios:" + Udid, "-m", "all", "--phone-data", "os,sms",
            "--output", output, "--case-number", "TEST-CASE-0001", "--license", Path.Combine(dir.Path, "none.forensight"));
        Assert.NotEqual(0, exit);
        Assert.Contains("--phone-data", stderr);
        Assert.Contains("'sms'", stderr);
        Assert.False(Directory.Exists(output));
    }

    [Fact]
    public void Unselected_backup_parsers_are_skipped_and_disclosed_as_not_selected()
    {
        using var dir = new TempDirectory();
        var backupDir = Path.Combine(dir.Path, "backup");
        IosBackupFixture.Build(backupDir, "pw-1");
        var footprint = new FootprintLog();
        var context = new CollectionContext
        {
            TargetPath = "ios:" + Udid, OutputDirectory = Path.Combine(dir.Path, "out"), Progress = new ProgressBroadcaster(), Footprint = footprint,
            Device = new DeviceTarget(TargetKind.IosDevice, Udid), PhoneCategories = new HashSet<string> { "comms" },
        };
        var parsed = new IosPhoneModule().ParseBackup(context, backupDir, "pw-1", new Dictionary<string, string?>());
        Assert.Contains(parsed.Facts, f => f.SubArtifact == "Messages");
        Assert.DoesNotContain(parsed.Facts, f => f.SubArtifact is "Browsing History" or "Accounts" or "Notes" or "Photos" or "iPhone Wi-Fi Networks" || f.SubArtifact.StartsWith("WhatsApp", StringComparison.Ordinal));
        var log = string.Join("\n", footprint.Snapshot().Select(e => e.Detail));
        Assert.Contains("Browsing History (Safari History.db): not selected by the operator", log);
        Assert.DoesNotContain("Safari History.db): not in the backup", log);
        Assert.Contains("not selected", parsed.Inventory!.ParserResults["com.apple.mobilesafari"]);
    }

    private static CollectionContext IosContext(FakeIdevice fake, string output, FootprintLog footprint, params string[] categories) => new()
    {
        TargetPath = "ios:" + Udid, OutputDirectory = output, Progress = new ProgressBroadcaster(), Footprint = footprint,
        SidecarBaseDirectory = fake.Sidecar, Device = new DeviceTarget(TargetKind.IosDevice, Udid), PhoneCategories = categories.ToHashSet(),
    };

    [Fact]
    public async Task Os_only_takes_the_backup_and_reads_its_os_artifacts()
    {
        if (OperatingSystem.IsWindows()) return;
        using var dir = new TempDirectory();
        using var fake = new FakeIdevice(dir.Path, willEncrypt: false);
        var footprint = new FootprintLog();
        var facts = await new IosPhoneModule().CollectAsync(IosContext(fake, Path.Combine(dir.Path, "out"), footprint, "os"), CancellationToken.None);
        Assert.Contains(fake.Calls, c => c.Contains("backup --full"));
        Assert.Equal("collected (encrypted backup)", Assert.Single(facts, f => f.SubArtifact == "Device").Fields["backup_status"]);
        Assert.Contains(facts, f => f.SubArtifact == "Installed Applications");
        Assert.Contains(facts, f => f.SubArtifact == "Crash Logs");
        Assert.DoesNotContain(facts, f => f.SubArtifact is "Messages" or "Browsing History" or "Notes" or "Photos");
        var log = string.Join("\n", footprint.Snapshot().Select(e => e.Detail));
        // The fixture backup has no Accounts3.sqlite or Wi-Fi plist: proof here is that both were LOOKED FOR, not skipped as unselected.
        Assert.Contains("Accounts (Accounts3.sqlite): not in the backup", log);
        Assert.Contains("iPhone Wi-Fi networks: 0 networks", log); // read from the backup, not skipped
        Assert.Contains("Messages (sms.db): not selected by the operator", log);
    }

    [Fact]
    public async Task An_empty_selection_takes_no_backup_and_keeps_only_the_device_row()
    {
        if (OperatingSystem.IsWindows()) return;
        using var dir = new TempDirectory();
        using var fake = new FakeIdevice(dir.Path, willEncrypt: false);
        var footprint = new FootprintLog();
        var facts = await new IosPhoneModule().CollectAsync(IosContext(fake, Path.Combine(dir.Path, "out"), footprint), CancellationToken.None);
        Assert.DoesNotContain(fake.Calls, c => c.Contains("encryption on") || c.Contains("backup --full") || c.Contains("WillEncrypt"));
        var device = Assert.Single(facts).Fields; // Device only
        Assert.Equal(IosPhoneModule.BackupNotNeeded, device["backup_status"]);
        Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("no backup taken"));
    }

    [Fact]
    public async Task Without_os_the_device_row_stays_and_apps_and_crash_logs_are_not_read()
    {
        if (OperatingSystem.IsWindows()) return;
        using var dir = new TempDirectory();
        using var fake = new FakeIdevice(dir.Path, willEncrypt: false);
        var facts = await new IosPhoneModule().CollectAsync(IosContext(fake, Path.Combine(dir.Path, "out"), new FootprintLog(), "comms"), CancellationToken.None);
        Assert.Contains(fake.Calls, c => c.Contains("backup --full"));
        Assert.DoesNotContain(fake.Calls, c => c.StartsWith("ideviceinstaller", StringComparison.Ordinal) || c.StartsWith("idevicecrashreport", StringComparison.Ordinal));
        var device = Assert.Single(facts, f => f.SubArtifact == "Device").Fields;
        Assert.StartsWith("not selected", device["jailbreak_indicators"]);
        Assert.Contains(facts, f => f.SubArtifact == "Messages");
        Assert.DoesNotContain(facts, f => f.SubArtifact is "Installed Applications" or "Crash Logs" or "Accounts" or "Browsing History");
    }

    [Fact]
    public async Task Android_with_an_empty_selection_never_installs_the_collector_app()
    {
        if (OperatingSystem.IsWindows()) return;
        using var dir = new TempDirectory();
        using var fake = new FakeAdb(dir.Path, new[]
        {
            ("get-state", "device\n"),
            ("shell getprop", "[ro.product.manufacturer]: [samsung]\n[ro.product.model]: [SM-A546E]\n"),
        }, agentLines: null);
        CollectorSession.PinnedApkSha256Override = fake.ApkSha256;
        try
        {
            var footprint = new FootprintLog();
            var facts = await new AndroidPhoneModule().CollectAsync(new CollectionContext
            {
                TargetPath = "android:R58N91XYZAB", OutputDirectory = Path.Combine(dir.Path, "out"), Progress = new ProgressBroadcaster(), Footprint = footprint,
                SidecarBaseDirectory = fake.Sidecar, Device = new DeviceTarget(TargetKind.AndroidDevice, "R58N91XYZAB"), PhoneCategories = new HashSet<string>(),
            }, CancellationToken.None);
            Assert.DoesNotContain(fake.Calls, c => c.Contains("install") || c.Contains("content query") || c.Contains("dumpsys"));
            Assert.Equal("Device", Assert.Single(facts).SubArtifact);
            Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("Collector app was not installed"));
        }
        finally { CollectorSession.PinnedApkSha256Override = null; }
    }

    [Fact]
    public void Phone_data_none_is_an_empty_selection_on_a_phone_and_an_error_on_a_computer()
    {
        foreach (var kind in new[] { TargetKind.IosDevice, TargetKind.AndroidDevice })
        {
            var none = PhoneDataCategories.Parse(kind, " None ", out var error);
            Assert.Null(error);
            Assert.NotNull(none);
            Assert.Empty(none!);
        }
        Assert.Null(PhoneDataCategories.Parse(TargetKind.Computer, "none", out var computerError));
        Assert.NotNull(computerError);
    }

    [Fact]
    public void Describe_names_the_selected_labels_or_none_and_the_computer_map_is_shared_and_empty()
    {
        Assert.Contains("OS Artifacts, Photos. ", PhoneDataCategories.Describe(TargetKind.AndroidDevice, new HashSet<string> { "os", "photos" }));
        Assert.Contains("categories: none. ", PhoneDataCategories.Describe(TargetKind.IosDevice, new HashSet<string>()));
        Assert.Same(PhoneDataCategories.Map(TargetKind.Computer), PhoneDataCategories.Map(TargetKind.Computer));
        Assert.Empty(PhoneDataCategories.Map(TargetKind.Computer));
    }

    [Fact]
    public void Every_android_artifact_has_an_explicit_category_that_the_catalog_offers()
    {
        var offered = PhoneDataCategories.For(TargetKind.AndroidDevice).Select(c => c.Id).Where(id => id != PhoneDataCategories.Files).ToHashSet(); // Files is read over adb find/pull, not by the app
        foreach (var artifact in AndroidPhoneModule.FallbackArtifacts.Concat(AndroidPhoneModule.AppOnly.Select(a => a.Artifact)))
            Assert.Contains(AndroidPhoneModule.CategoryOf(artifact), offered); // an unlisted artifact throws instead of silently landing in OS Artifacts
        Assert.True(PhoneDataCategories.SelectedFor(TargetKind.AndroidDevice, new HashSet<string> { "files" }, "Phone Documents")); // Phone Documents rides the Files category
        Assert.False(PhoneDataCategories.SelectedFor(TargetKind.AndroidDevice, new HashSet<string> { "os" }, "Phone Documents"));
        Assert.Throws<ArgumentOutOfRangeException>(() => AndroidPhoneModule.CategoryOf("not-an-artifact"));
        Assert.Equal(offered, AndroidPhoneModule.FallbackArtifacts.Concat(AndroidPhoneModule.AppOnly.Select(a => a.Artifact)).Select(AndroidPhoneModule.CategoryOf).ToHashSet()); // so "any category selected" means the app is needed
    }

    [Fact]
    public async Task Sibling_modules_read_nothing_and_say_so_when_os_artifacts_is_not_selected()
    {
        using var dir = new TempDirectory();
        var picked = new HashSet<string> { "comms" };
        var iosFp = new FootprintLog();
        var ios = await new ForenSight.Modules.Mobile.Ios.IosSysdiagnoseModule().CollectAsync(new CollectionContext
        {
            TargetPath = "ios:" + Udid, OutputDirectory = Path.Combine(dir.Path, "ios"), Progress = new ProgressBroadcaster(), Footprint = iosFp,
            Device = new DeviceTarget(TargetKind.IosDevice, Udid), PhoneCategories = picked,
        }, CancellationToken.None);
        Assert.Empty(ios);
        Assert.Contains(iosFp.Snapshot(), e => e.Detail.Contains("not selected by the operator (OS Artifacts)"));
        Assert.False(Directory.Exists(Path.Combine(dir.Path, "ios", "phone"))); // no crash-report pull was started
        var andFp = new FootprintLog();
        var android = await new AndroidSyslogsModule().CollectAsync(new CollectionContext
        {
            TargetPath = "android:R58N91XYZAB", OutputDirectory = Path.Combine(dir.Path, "and"), Progress = new ProgressBroadcaster(), Footprint = andFp,
            Device = new DeviceTarget(TargetKind.AndroidDevice, "R58N91XYZAB"), PhoneCategories = new HashSet<string>(),
        }, CancellationToken.None);
        Assert.Empty(android);
        Assert.Contains(andFp.Snapshot(), e => e.Detail.Contains("not selected by the operator (OS Artifacts)"));
        Assert.DoesNotContain(andFp.Snapshot(), e => e.Detail.Contains("adb at"));
    }
}
