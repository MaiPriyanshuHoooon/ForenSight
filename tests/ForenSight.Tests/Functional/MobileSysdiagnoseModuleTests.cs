using ForenSight.Core;
using ForenSight.Modules;
using ForenSight.Modules.Mobile;
using ForenSight.Modules.Mobile.Ios;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>The sysdiagnose as its own collector (mobile.ios.sysdiagnose): registration, reuse-vs-pull, and the iPhone module no longer emitting its sub-artifacts.</summary>
public sealed class MobileSysdiagnoseModuleTests
{
    private const string Udid = "00008110-001A2B3C4D5E";
    private static readonly string[] Subs = { "Shutdown Delays", "Running Processes", "App Install History", "Activation History", "Process Activity", "iPhone Unified Log Events" };

    private static CollectionContext Ctx(FakeIdevice fake, string output, FootprintLog fp) => new()
    {
        TargetPath = "ios:" + Udid, OutputDirectory = output, Progress = new ProgressBroadcaster(), Footprint = fp,
        SidecarBaseDirectory = fake.Sidecar, Device = new DeviceTarget(TargetKind.IosDevice, Udid), HostOs = HostOs.Linux,
    };

    // A fake idevicecrashreport that records its arguments and drops a prepared sysdiagnose where the real one would.
    private static void FakeSysdiagnosePull(FakeIdevice fake, string tarball)
    {
        var script = Path.Combine(fake.Sidecar, "mobile", "libimobiledevice", MobileTools.Rid, "idevicecrashreport");
        File.WriteAllText(script, $"#!/bin/sh\nprintf '%s %s\\n' idevicecrashreport \"$*\" >> '{fake.CallsLog}'\nfor last; do :; done\nmkdir -p \"$last/DiagnosticLogs/sysdiagnose\" && cp '{tarball}' \"$last/DiagnosticLogs/sysdiagnose/\"\n");
        File.SetUnixFileMode(script, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
    }

    private static string Tarball(MobileSysdiagnoseTests.Case c) => Directory.EnumerateFiles(c.Crash, "*.tar.gz", SearchOption.AllDirectories).Single();

    [Fact]
    public void The_module_is_registered_after_the_iphone_module_and_listed_for_an_iphone_run()
    {
        var registry = new ModuleRegistry().RegisterDefaults();
        var ids = registry.ForHost(HostOs.MacOS, TargetKind.IosDevice).Select(m => m.Id).ToList();
        Assert.Equal(new[] { "mobile.ios", "mobile.ios.sysdiagnose" }, ids);
        Assert.DoesNotContain("mobile.ios.sysdiagnose", registry.ForHost(HostOs.MacOS, TargetKind.AndroidDevice).Select(m => m.Id));
        var m = new IosSysdiagnoseModule();
        Assert.Equal(("Sysdiagnose", ModuleLoad.None), (m.DisplayName, m.LoadFor(new CollectionContext { TargetPath = "x", OutputDirectory = "x", Progress = new ProgressBroadcaster(), Footprint = new FootprintLog() })));
        Assert.Equal(new[] { "-k", "-f", "sysdiagnose", "/x" }, IosSysdiagnoseModule.PullArgs("/x"));
    }

    [Fact]
    public async Task With_no_copy_from_the_iphone_module_the_sysdiagnose_is_pulled_with_keep_and_a_name_filter()
    {
        if (OperatingSystem.IsWindows()) return;
        using var src = new MobileSysdiagnoseTests.Case();
        src.Archive();
        using var dir = new TempDirectory();
        using var fake = new FakeIdevice(dir.Path, willEncrypt: true);
        FakeSysdiagnosePull(fake, Tarball(src));
        var fp = new FootprintLog();
        var facts = await new IosSysdiagnoseModule().CollectAsync(Ctx(fake, Path.Combine(dir.Path, "out"), fp), CancellationToken.None);
        Assert.NotEmpty(facts);
        Assert.All(facts, f => Assert.Equal("mobile.ios.sysdiagnose", f.ModuleId));
        Assert.Contains("idevicecrashreport -u " + Udid + " -k -f sysdiagnose", File.ReadAllText(fake.CallsLog));
        var notes = string.Join('\n', fp.Snapshot().Select(e => e.Detail));
        Assert.Contains("pulled by this module", notes);
        Assert.DoesNotContain("reused the copy", notes);
        Assert.Contains("unverified on hardware as a standalone module", notes);
        Assert.True(File.Exists(Path.Combine(dir.Path, "out", "phone", IosSysdiagnoseModule.ManifestFile)));
        Assert.False(File.Exists(Path.Combine(dir.Path, "out", "phone", PhoneEvidenceManifest.FileName)));   // the iPhone module's manifest is not overwritten
    }

    [Fact]
    public async Task A_copy_the_iphone_module_already_pulled_is_reused_without_touching_the_phone_again()
    {
        if (OperatingSystem.IsWindows()) return;
        using var src = new MobileSysdiagnoseTests.Case();
        src.Archive();
        using var dir = new TempDirectory();
        using var fake = new FakeIdevice(dir.Path, willEncrypt: true);
        var already = Path.Combine(dir.Path, "out", "phone", "crash-reports", "DiagnosticLogs", "sysdiagnose");
        Directory.CreateDirectory(already);
        File.Copy(Tarball(src), Path.Combine(already, Path.GetFileName(Tarball(src))));
        var fp = new FootprintLog();
        var facts = await new IosSysdiagnoseModule().CollectAsync(Ctx(fake, Path.Combine(dir.Path, "out"), fp), CancellationToken.None);
        Assert.NotEmpty(facts);
        Assert.DoesNotContain("idevicecrashreport", File.ReadAllText(fake.CallsLog));
        Assert.Contains("reused the copy the iPhone module pulled", string.Join('\n', fp.Snapshot().Select(e => e.Detail)));
        Assert.False(Directory.Exists(Path.Combine(dir.Path, "out", "phone", "sysdiagnose-pull")));
    }

    [Fact]
    public async Task The_iphone_module_no_longer_emits_the_sysdiagnose_sub_artifacts()
    {
        if (OperatingSystem.IsWindows()) return;
        using var dir = new TempDirectory();
        using var fake = new FakeIdevice(dir.Path, willEncrypt: true);
        var fp = new FootprintLog();
        var facts = await new IosPhoneModule().CollectAsync(Ctx(fake, Path.Combine(dir.Path, "out"), fp), CancellationToken.None);
        Assert.NotEmpty(facts);
        Assert.DoesNotContain(facts, f => Subs.Contains(f.SubArtifact));
        Assert.DoesNotContain(fp.Snapshot(), e => e.Detail.StartsWith("Sysdiagnose:"));
    }

    private static CollectionContext RunCtx(FootprintLog fp, params string[] ids) => new()
    {
        TargetPath = "x", OutputDirectory = "x", Progress = new ProgressBroadcaster(), Footprint = fp,
        ModuleIdsInRun = new HashSet<string>(ids, StringComparer.Ordinal),
    };

    [Fact]
    public async Task The_backup_waits_for_the_crash_report_copy_when_the_sysdiagnose_module_is_in_the_run()
    {
        var fp = new FootprintLog();
        var pull = new TaskCompletionSource<(int, string, string)>();
        var wait = IosPhoneModule.SysdiagnoseFirstAsync(RunCtx(fp, IosPhoneModule.ModuleId, IosSysdiagnoseModule.ModuleId), pull.Task, new IosPhoneModule.CrashCopy(), CancellationToken.None);
        await Task.Delay(100);
        Assert.False(wait.IsCompleted);
        pull.SetResult((0, "", ""));
        await wait;
        Assert.Contains("backup waits", string.Join('\n', fp.Snapshot().Select(e => e.Detail)));
    }

    [Fact]
    public async Task A_failed_copy_still_releases_the_backup_and_nothing_waits_without_the_sysdiagnose_module()
    {
        var failed = Task.FromException<(int, string, string)>(new IOException("pull failed"));
        await IosPhoneModule.SysdiagnoseFirstAsync(RunCtx(new FootprintLog(), IosPhoneModule.ModuleId, IosSysdiagnoseModule.ModuleId), failed, new IosPhoneModule.CrashCopy(), CancellationToken.None);
        var never = new TaskCompletionSource<(int, string, string)>().Task;
        await IosPhoneModule.SysdiagnoseFirstAsync(RunCtx(new FootprintLog(), IosPhoneModule.ModuleId), never, new IosPhoneModule.CrashCopy(), CancellationToken.None);
        await IosPhoneModule.SysdiagnoseFirstAsync(RunCtx(new FootprintLog(), IosPhoneModule.ModuleId, IosSysdiagnoseModule.ModuleId), null, new IosPhoneModule.CrashCopy(), CancellationToken.None);
    }
}
