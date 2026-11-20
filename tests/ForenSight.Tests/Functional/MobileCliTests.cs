using System.Diagnostics;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>The phone commands as the real CLI runs them, out of process, against the fake adb / idevice*
/// scripts (Gateways #26/#27, docs/mobile/HANDOFF.md step 7). Proves the pipeline end to end, not the phone.</summary>
[Collection(CollectorApkPin.Name)]
[Trait("RequiresBoundMedia", "true")] // mints a licence bound to this host's storage serial; a CI runner has none
public sealed class MobileCliTests
{
    [Fact]
    public async Task Devices_lists_the_phone_and_prints_its_footprint()
    {
        if (OperatingSystem.IsWindows()) return; // the fakes are POSIX scripts
        using var dir = new TempDirectory();
        using var fake = new FakeAdb(dir.Path, new[] { ("shell getprop", "[ro.product.marketname]: [Galaxy A54 5G]\n[ro.build.version.release]: [14]\n") },
            agentLines: null, withApk: false);

        var (exit, stdout, stderr) = await RunCliAsync("devices", "--sidecar", fake.Sidecar);

        Assert.Equal(0, exit);
        Assert.Contains("android:R58N91XYZAB", stdout);
        Assert.Contains("Galaxy A54 5G", stdout);
        Assert.Contains("Scan Activity Log for this command:", stderr);
        Assert.Contains("spawned", stderr);          // every adb spawn is listed
        Assert.Contains("127.0.0.1:5037", stderr);   // and what adb leaves on this computer
        Assert.Contains(fake.Calls, c => c == "kill-server");
    }

    [Fact]
    public async Task A_computer_module_named_for_a_phone_points_at_all_and_devices()
    {
        if (OperatingSystem.IsWindows()) return;
        using var dir = new TempDirectory();
        var license = await ForenSight.Tests.ForensicIntegrity.DevLicense.IssueAsync(Path.Combine(dir.Path, "test.forensight"));
        var output = Path.Combine(dir.Path, "out");
        var (exit, _, stderr) = await RunCliAsync("scan", "--device", "android:R58N91XYZAB", "-m", "linux.artifacts",
            "--output", output, "--case-number", "TEST-CASE-0001", "--license", license);
        Assert.NotEqual(0, exit);
        Assert.Contains("'-m all'", stderr);
        Assert.Contains("triage devices", stderr);
        Assert.DoesNotContain("list-modules --device", stderr); // the old hint named a command that does not take --device
        Assert.False(Directory.Exists(output));
    }

    // ---- step 7: a whole phone scan, out of process ------------------------------------------------

    private const string Serial = "R58N91XYZAB";
    private const string Udid = "00008110-001A2B3C4D5E";

    /// <summary>Runs 'triage scan --device … -m all' and returns the case folder (the parent of facts.json).</summary>
    private static async Task<(string CaseFolder, string StdOut, string StdErr)> ScanAsync(string root, string device, string sidecar)
    {
        var license = await ForenSight.Tests.ForensicIntegrity.DevLicense.IssueAsync(Path.Combine(root, "test.forensight"));
        var (exit, stdout, stderr) = await RunCliAsync(new Dictionary<string, string> { ["HOME"] = Path.Combine(root, "examiner-home") },
            "scan", "--device", device, "-m", "all", "--output", Path.Combine(root, "out"), "--case-number", "TEST-CASE-0001",
            "--license", license, "--sidecar", sidecar);
        Assert.True(exit == 0, $"exit {exit}\n{stdout}\n{stderr}");
        var factsPath = stdout.Split('\n').Select(l => l.Trim()).Single(l => l.EndsWith("facts.json", StringComparison.Ordinal));
        return (Path.GetDirectoryName(factsPath)!, stdout, stderr);
    }

    private static List<(string Sub, Dictionary<string, string?> Fields)> Facts(string caseFolder)
    {
        // facts.json is one fact per line.
        return File.ReadLines(Path.Combine(caseFolder, "facts.json")).Where(l => l.Trim().Length > 0).Select(l =>
        {
            using var f = JsonDocument.Parse(l);
            return (f.RootElement.GetProperty("SubArtifact").GetString()!,
                f.RootElement.GetProperty("Fields").EnumerateObject().ToDictionary(p => p.Name, p => p.Value.ValueKind == JsonValueKind.Null ? null : p.Value.ToString()));
        }).ToList();
    }

    /// <summary>The report's embedded EvidenceSource (the device card's data), read the way the report test does.</summary>
    private static JsonElement ReportEvidenceSource(string caseFolder)
    {
        var shell = JsonDocument.Parse(ReportIsland.ShellJson(File.ReadAllText(Path.Combine(caseFolder, "report.html"))));
        return shell.RootElement.GetProperty("ScanMetadata").GetProperty("EvidenceSource").Clone();
    }

    private static Dictionary<string, string?> EvidenceSourceRow(string caseFolder)
    {
        using var conn = new SqliteConnection($"Data Source={Path.Combine(caseFolder, "case.sqlite")};Mode=ReadOnly;Pooling=False");
        conn.Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT * FROM evidence_source";
        using var r = cmd.ExecuteReader();
        Assert.True(r.Read());
        return Enumerable.Range(0, r.FieldCount).ToDictionary(r.GetName, i => r.IsDBNull(i) ? null : Convert.ToString(r.GetValue(i)));
    }

    [Fact]
    public async Task Android_scan_end_to_end_takes_the_adb_fallback_and_writes_every_output()
    {
        if (OperatingSystem.IsWindows()) return;
        using var dir = new TempDirectory();
        using var fake = new FakeAdb(dir.Path, new[]
        {
            ("get-state", "device\n"),
            ("shell getprop", "[ro.product.manufacturer]: [samsung]\n[ro.product.model]: [SM-A546E]\n[ro.product.marketname]: [Galaxy A54 5G]\n[ro.build.version.release]: [14]\n[persist.sys.timezone]: [Asia/Kolkata]\n"),
            ("shell date", "+0530\n"),
            ("airplane_mode_on", "1\n"),
            ("content://sms", "Row: 0 _id=1, thread_id=3, address=+919876544102, date=1761426840000, date_sent=0, read=1, type=2, sub_id=1, body=Sending now. Same id na?\n"),
            ("content://call_log/calls", "Row: 0 _id=1, number=+919876544102, date=1761431460000, duration=252, type=2, subscription_id=1, subscription_component_name=com.android.phone/x, name=NULL\n"),
            ("dumpsys account", "    Account {name=raj.k@gmail.com, type=com.google}\n"),
            ("logcat -d", "10-26 14:00:00.000 UTC 1 1 I test: hello\n"),
        }, agentLines: null);

        var (caseFolder, _, _) = await ScanAsync(dir.Path, "android:" + Serial, fake.Sidecar);

        var facts = Facts(caseFolder);
        Assert.Equal("Galaxy A54 5G", facts.Single(f => f.Sub == "Device").Fields["model"]);
        var sms = facts.Single(f => f.Sub == "Messages").Fields;
        Assert.Equal(("outgoing", "adb"), (sms["direction"], sms["source"]));
        Assert.Single(facts, f => f.Sub == "Call Log");
        var card = ReportEvidenceSource(caseFolder);
        Assert.Equal(("AndroidPhone", "Galaxy A54 5G", Serial), (card.GetProperty("Kind").GetString(), card.GetProperty("Model").GetString(), card.GetProperty("Identifier").GetString()));

        var source = EvidenceSourceRow(caseFolder);
        Assert.Contains(source, kv => kv.Value == Serial);
        Assert.Contains(source, kv => kv.Value == "Galaxy A54 5G");
        Assert.Contains(source, kv => kv.Value == "USB (ADB)");

        var footprint = File.ReadAllText(Path.Combine(caseFolder, "footprint.json"));
        Assert.Contains("Other makers and Android versions have not been verified", footprint);
        Assert.Contains("127.0.0.1:5037", footprint);
        Assert.Contains("not the pinned", footprint);              // the fake APK is not the pinned build: ADB fallback, disclosed
        // The adbkey path is the examiner's HOME, absolute even when that folder does not exist yet (it was '.android/adbkey').
        Assert.Contains(Path.Combine(dir.Path, "examiner-home", ".android", "adbkey"), footprint);
        Assert.DoesNotContain(fake.Calls, c => c.Contains(" install "));
        Assert.Equal("kill-server", fake.Calls[^1]);
        Assert.False(File.Exists(Path.Combine(caseFolder, "phone", "logcat.txt"))); // logcat moved to the Syslogs module (phone/syslogs/)
    }

    [Fact]
    public async Task Iphone_scan_end_to_end_backs_up_decrypts_and_restores_encryption()
    {
        if (OperatingSystem.IsWindows()) return;
        using var dir = new TempDirectory();
        using var fake = new FakeIdevice(dir.Path, willEncrypt: false, Udid);

        var (caseFolder, _, _) = await ScanAsync(dir.Path, "ios:" + Udid, fake.Sidecar);

        var facts = Facts(caseFolder);
        Assert.Equal("iPhone 13", facts.Single(f => f.Sub == "Device").Fields["model"]);
        Assert.Equal(2, facts.Count(f => f.Sub == "Messages"));
        Assert.Contains(facts, f => f.Sub == "Call Log");
        Assert.Contains(facts, f => f.Sub == "Browsing History");
        var card = ReportEvidenceSource(caseFolder);
        Assert.Equal(("iPhone 13", Udid), (card.GetProperty("Model").GetString(), card.GetProperty("Identifier").GetString()));

        var source = EvidenceSourceRow(caseFolder);
        Assert.Contains(source, kv => kv.Value == Udid);
        Assert.Contains(source, kv => kv.Value == "iPhone 13");

        var footprint = File.ReadAllText(Path.Combine(caseFolder, "footprint.json"));
        Assert.Contains("verified on hardware on one iPhone 15 Pro", footprint); // the iPhone passed the gate; Android has not
        Assert.Contains("turned off again", footprint);
        Assert.Contains("pairing", footprint);                    // libimobiledevice's host-side record is disclosed
        var password = File.ReadAllText(Path.Combine(caseFolder, "phone", ForenSight.Modules.Mobile.Ios.IosPhoneModule.TemporaryPasswordFile)).Trim();
        Assert.DoesNotContain(password, footprint);
        Assert.DoesNotContain(password, File.ReadAllText(Path.Combine(caseFolder, "report.html")));
        Assert.Contains(fake.Calls, c => c.Contains("encryption off"));

        // The evidence manifest is a CSV in the phone folder, covered by SHA256SUMS.txt, and lists the parsed databases.
        var csv = File.ReadAllText(Path.Combine(caseFolder, "phone", "evidence-manifest.csv"));
        Assert.Contains("HomeDomain/Library/SMS/sms.db", csv);
        Assert.Contains("phone/evidence-manifest.csv", File.ReadAllText(Path.Combine(caseFolder, "SHA256SUMS.txt")));
        Assert.DoesNotContain(facts, f => f.Sub.Contains("Evidence Manifest"));
    }

    internal static Task<(int Exit, string StdOut, string StdErr)> RunCliAsync(params string[] args) =>
        RunCliAsync(new Dictionary<string, string>(), args);

    internal static async Task<(int Exit, string StdOut, string StdErr)> RunCliAsync(IReadOnlyDictionary<string, string> env, params string[] args)
    {
        var dll = FindTriageDll();
        var psi = new ProcessStartInfo("dotnet")
        {
            RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false,
            CreateNoWindow = true, WorkingDirectory = Path.GetDirectoryName(dll)!,
        };
        psi.ArgumentList.Add(dll);
        foreach (var a in args) psi.ArgumentList.Add(a);
        psi.Environment["DOTNET_ROLL_FORWARD"] = "LatestMajor";
        // The fakes are found in the sidecar; a real adb/idevice* on this PATH must never be reached instead.
        psi.Environment["PATH"] = "/usr/bin:/bin";
        foreach (var (k, v) in env)
            psi.Environment[k] = v;
        using var proc = Process.Start(psi)!;
        using var cts = new CancellationTokenSource(TimeSpan.FromMinutes(3));
        var so = proc.StandardOutput.ReadToEndAsync(cts.Token);
        var se = proc.StandardError.ReadToEndAsync(cts.Token);
        await proc.WaitForExitAsync(cts.Token);
        return (proc.ExitCode, await so, await se);
    }

    private static string FindTriageDll()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "ForenSight.sln")))
            dir = dir.Parent;
        var cliBinDir = Path.Combine(dir!.FullName, "src", "ForenSight.Cli", "bin");
        return Directory.EnumerateFiles(cliBinDir, "forensight.dll", SearchOption.AllDirectories)
            .OrderByDescending(File.GetLastWriteTimeUtc).First();
    }
}
