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
    public void Catalog_matches_the_report_groups_json(TargetKind kind, string module)
    {
        using var doc = JsonDocument.Parse(File.ReadAllText(Path.Combine(CorrelationKit.RepoRoot(), "src", "report-template", "src", "modules", "report-groups.json")));
        var parents = doc.RootElement.GetProperty("parents").EnumerateObject().Where(p => p.Name.StartsWith(module + "/", StringComparison.Ordinal))
            .Select(p => (p.Name[(module.Length + 1)..], p.Value.GetString()!)).ToList();
        Assert.Equal(parents, PhoneDataCategories.For(kind).Select(c => (c.Id, c.Label)).ToList());
        var map = doc.RootElement.GetProperty("map").GetProperty(module).EnumerateObject().ToDictionary(p => p.Name, p => p.Value.GetString()![(module.Length + 1)..]);
        Assert.Equal(map.OrderBy(k => k.Key), PhoneDataCategories.Map(kind).OrderBy(k => k.Key));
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
    public async Task Os_only_never_takes_a_backup_so_encryption_is_never_turned_on()
    {
        if (OperatingSystem.IsWindows()) return;
        using var dir = new TempDirectory();
        using var fake = new FakeIdevice(dir.Path, willEncrypt: false);
        var footprint = new FootprintLog();
        var facts = await new IosPhoneModule().CollectAsync(IosContext(fake, Path.Combine(dir.Path, "out"), footprint, "os"), CancellationToken.None);
        Assert.DoesNotContain(fake.Calls, c => c.Contains("encryption on") || c.Contains("backup --full") || c.Contains("WillEncrypt"));
        var device = Assert.Single(facts, f => f.SubArtifact == "Device").Fields;
        Assert.Equal(IosPhoneModule.BackupNotNeeded, device["backup_status"]);
        var app = Assert.Single(facts, f => f.SubArtifact == "Installed Applications").Fields;
        Assert.StartsWith("not selected", app["data_coverage"]);
        Assert.Contains(facts, f => f.SubArtifact == "Crash Logs");
        Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("NO BACKUP TAKEN"));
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
    public async Task Android_without_an_app_category_never_installs_the_collector_app()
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
                SidecarBaseDirectory = fake.Sidecar, Device = new DeviceTarget(TargetKind.AndroidDevice, "R58N91XYZAB"), PhoneCategories = new HashSet<string> { "whatsapp" },
            }, CancellationToken.None);
            Assert.DoesNotContain(fake.Calls, c => c.Contains("install") || c.Contains("content query") || c.Contains("dumpsys"));
            Assert.Equal("Device", Assert.Single(facts).SubArtifact);
            Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("Collector app was NOT installed"));
        }
        finally { CollectorSession.PinnedApkSha256Override = null; }
    }
}
