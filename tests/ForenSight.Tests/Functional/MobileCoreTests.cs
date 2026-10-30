using System.Text.Json;
using ForenSight.Core;
using ForenSight.Modules.Mobile.Android;
using ForenSight.Modules.Mobile.Ios;
using Microsoft.Data.Sqlite;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>Core seams for phone triage (Gateways #26/#27): the device target, registry filtering by
/// target kind, and the evidence source in the report and case.sqlite. No phone is needed.</summary>
public sealed class MobileCoreTests
{
    [Theory]
    [InlineData("android:R58N91XYZAB", TargetKind.AndroidDevice, "R58N91XYZAB")]
    [InlineData("ANDROID:192.168.1.5:5555", TargetKind.AndroidDevice, "192.168.1.5:5555")]
    [InlineData("ios:00008110-001A2B3C4D5E", TargetKind.IosDevice, "00008110-001A2B3C4D5E")]
    public void Device_specs_parse(string spec, TargetKind kind, string id)
    {
        var device = DeviceTarget.TryParse(spec, out var error);
        Assert.Null(error);
        Assert.Equal(kind, device!.Kind);
        Assert.Equal(id, device.Identifier);
    }

    [Theory]
    [InlineData("")]
    [InlineData("R58N91XYZAB")]
    [InlineData("android:")]
    [InlineData("android:-s")]           // would become an adb option
    [InlineData("android:abc;reboot")]   // shell metacharacter
    [InlineData("ios:../../etc")]        // path
    [InlineData("ios:abc def")]
    public void Unsafe_or_malformed_device_specs_are_refused(string spec)
    {
        Assert.Null(DeviceTarget.TryParse(spec, out var error));
        Assert.False(string.IsNullOrEmpty(error));
    }

    [Fact]
    public void Registry_offers_phone_modules_only_for_a_phone_target()
    {
        var registry = new ModuleRegistry().Register(new Stub("pc", TargetKind.Computer)).Register(new Stub("droid", TargetKind.AndroidDevice));
        Assert.Equal(new[] { "pc" }, registry.ForHost(HostOs.Linux).Select(m => m.Id));
        Assert.Equal(new[] { "pc" }, registry.ForHost(HostOs.Linux, UnenforcedLicenseGate.Instance).Select(m => m.Id));
        Assert.Equal(new[] { "droid" }, registry.ForHost(HostOs.Linux, UnenforcedLicenseGate.Instance, TargetKind.AndroidDevice).Select(m => m.Id));
        Assert.Empty(registry.ForHost(HostOs.Linux, TargetKind.IosDevice));
    }

    [Fact]
    public async Task A_phone_scan_refuses_a_computer_module_before_creating_output()
    {
        using var output = new TempDirectory();
        var outDir = Path.Combine(output.Path, "out");
        await Assert.ThrowsAsync<ArgumentException>(() => ScanRunner.RunAsync(
            new Stub("pc", TargetKind.Computer), Array.Empty<IAnalyzerModule>(), "", outDir, labMode: false,
            new ProgressBroadcaster(), new FootprintLog(), CancellationToken.None, licenseGate: UnenforcedLicenseGate.Instance,
            device: new DeviceTarget(TargetKind.AndroidDevice, "SER1")));
        Assert.False(Directory.Exists(outDir));
    }

    [Fact]
    public async Task Phone_scan_carries_the_device_and_enriches_the_evidence_source_from_its_Device_fact()
    {
        using var output = new TempDirectory();
        var device = new DeviceTarget(TargetKind.AndroidDevice, "SER1");
        var seen = new List<CollectionContext>();
        var module = new Stub("droid", TargetKind.AndroidDevice, ctx =>
        {
            seen.Add(ctx);
            return new[]
            {
                new Fact("mobile.android", "Device", FactClassification.SystemContextMetric, new Dictionary<string, string?>
                {
                    ["model"] = "Samsung Galaxy A54 5G", ["manufacturer"] = "samsung", ["os_version"] = "Android 14",
                    ["connected_via"] = "ADB + Collector app v1.0",
                }),
            };
        });

        var result = await ScanRunner.RunAsync(module, Array.Empty<IAnalyzerModule>(), "", output.Path, labMode: false,
            new ProgressBroadcaster(), new FootprintLog(), CancellationToken.None, licenseGate: UnenforcedLicenseGate.Instance,
            saveCaseDatabase: true, device: device);

        Assert.Equal(device, Assert.Single(seen).Device);
        Assert.Equal("android:SER1", seen[0].TargetPath);
        var source = result.Metadata.EvidenceSource!;
        Assert.Equal(EvidenceKind.AndroidPhone, source.Kind);
        Assert.Equal("Samsung Galaxy A54 5G", source.Model);
        Assert.Equal("Android 14", source.OsVersion);
        Assert.Equal("SER1", source.Identifier);
        Assert.Equal("ADB + Collector app v1.0", source.ConnectedVia);
        Assert.Equal("Logical", source.ExtractionType);

        // The report island and case.sqlite carry the same record.
        var html = await File.ReadAllTextAsync(result.ReportPath);
        Assert.Contains("\"EvidenceSource\":{\"Kind\":\"AndroidPhone\"", ReportIsland.ShellJson(html));
        var db = Path.Combine(Path.GetDirectoryName(result.ReportPath)!, ScanRunner.CaseDatabaseFileName);
        using var conn = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = db, Mode = SqliteOpenMode.ReadOnly, Pooling = false }.ToString());
        conn.Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT kind, model, identifier, extraction_type FROM evidence_source";
        using var r = cmd.ExecuteReader();
        Assert.True(r.Read());
        Assert.Equal(("AndroidPhone", "Samsung Galaxy A54 5G", "SER1", "Logical"), (r.GetString(0), r.GetString(1), r.GetString(2), r.GetString(3)));
        Assert.False(r.Read());
    }

    [Fact]
    public async Task A_computer_scan_describes_the_computer()
    {
        using var target = new TempDirectory();
        using var output = new TempDirectory();
        var result = await ScanRunner.RunAsync(new Stub("pc", TargetKind.Computer), Array.Empty<IAnalyzerModule>(), target.Path, output.Path,
            labMode: false, new ProgressBroadcaster(), new FootprintLog(), CancellationToken.None, licenseGate: UnenforcedLicenseGate.Instance);
        var source = result.Metadata.EvidenceSource!;
        Assert.Equal(EvidenceKind.Computer, source.Kind);
        Assert.Equal(Environment.MachineName, source.Identifier);
        Assert.Equal("Live triage", source.ExtractionType);
    }

    [Fact]
    public void Adb_devices_output_parses_every_state()
    {
        const string text = """
            * daemon started successfully
            List of devices attached
            R58N91XYZAB            device usb:1-1 product:a54xnsxx model:SM_A546E device:a54x transport_id:1
            emulator-5554          unauthorized transport_id:2
            0123456789ABCDEF       no permissions (missing udev rules? user is in the plugdev group); see [http://developer.android.com/tools/device.html] usb:1-2 transport_id:3

            """;
        var lines = AdbText.ParseDevices(text);
        Assert.Equal(3, lines.Count);
        Assert.Equal(("R58N91XYZAB", "device", "SM_A546E"), (lines[0].Serial, lines[0].State, lines[0].Props["model"]));
        Assert.Equal("unauthorized", lines[1].State);
        Assert.Equal("no permissions", lines[2].State);
        Assert.True(AdbText.DescribeState("device").Ready);
        Assert.False(AdbText.DescribeState("unauthorized").Ready);
        Assert.NotNull(AdbText.DescribeState("unauthorized").Action);
        // Field run 2026-10-30: Allow without the tick lasted one adb server, so the scan after `devices` was refused.
        Assert.Contains("Always allow from this computer", AdbText.DescribeState("unauthorized").Action);
    }

    [Fact]
    public void Getprop_parses_and_names_the_phone()
    {
        var map = AdbText.ParseGetprop("""
            [ro.build.version.release]: [14]
            [ro.product.manufacturer]: [samsung]
            [ro.product.model]: [SM-A546E]
            [ro.product.marketname]: [Galaxy A54 5G]
            [persist.sys.timezone]: [Asia/Kolkata]
            [weird line without brackets
            """);
        Assert.Equal("Galaxy A54 5G", AdbText.ModelName(map));
        Assert.Equal("Android 14", AdbText.OsVersion(map));
        Assert.Equal("Asia/Kolkata", map["persist.sys.timezone"]);
        map = AdbText.ParseGetprop("[ro.product.manufacturer]: [Google]\n[ro.product.model]: [Pixel 7]\n");
        Assert.Equal("Google Pixel 7", AdbText.ModelName(map));
    }

    [Fact]
    public void Ideviceinfo_parses_top_level_keys_and_lockdown_errors_are_worded_for_the_operator()
    {
        var map = IdeviceText.ParseInfo("DeviceName: Raj's iPhone\nProductType: iPhone14,5\nProductVersion: 18.1\nNested:\n  Inner: x\n");
        Assert.Equal("Raj's iPhone", map["DeviceName"]);
        Assert.False(map.ContainsKey("Inner"));
        Assert.Equal("iPhone 13", IdeviceText.ModelName(map["ProductType"]));
        Assert.Equal("iPhone99,9", IdeviceText.ModelName("iPhone99,9"));
        Assert.Contains("Trust", IdeviceText.DescribeLockdownError("ERROR: Could not connect to lockdownd: Pairing dialog response pending (-19)").Action);
        Assert.Contains("passcode", IdeviceText.DescribeLockdownError("ERROR: Could not connect to lockdownd: Password protected (-17)").Action);
        Assert.Equal(new[] { "00008110-001A2B3C4D5E" }, IdeviceText.ParseUdids("00008110-001A2B3C4D5E\n00008110-001A2B3C4D5E\n\n"));
    }

    [Fact]
    public void Adb_shell_tokens_refuse_shell_metacharacters()
    {
        Assert.True(AdbClient.IsSafeShellToken("dumpsys"));
        Assert.True(AdbClient.IsSafeShellToken("content://sms"));
        Assert.True(AdbClient.IsSafeShellToken("_id:thread_id:body"));
        foreach (var bad in new[] { "a b", "a;b", "$(id)", "`id`", "a|b", "a&b", "'x'", "a>b", "*", "" })
            Assert.False(AdbClient.IsSafeShellToken(bad), bad);
        Assert.True(AdbClient.IsPackageName("com.whatsapp"));
        Assert.False(AdbClient.IsPackageName("com.x;reboot"));
        Assert.False(AdbClient.IsPackageName("nodots"));
    }

    private sealed class Stub(string id, TargetKind kind, Func<CollectionContext, IReadOnlyList<Fact>>? collect = null) : ICollectorModule
    {
        public string Id => id;
        public string DisplayName => id;
        public IReadOnlySet<HostOs> SupportedOs { get; } = new HashSet<HostOs> { HostOs.Windows, HostOs.MacOS, HostOs.Linux };
        public TargetKind TargetKind => kind;
        public Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken cancellationToken) =>
            Task.FromResult(collect?.Invoke(context) ?? Array.Empty<Fact>());
    }
}
