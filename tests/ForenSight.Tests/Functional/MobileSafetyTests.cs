using ForenSight.Core;
using ForenSight.Modules.Mobile.Android;
using ForenSight.Modules.Mobile.Ios;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>Regression tests for the phone-safety review findings (docs/mobile/HANDOFF.md, blocking 1–8):
/// what ForenSight may and may not leave behind on a phone and on the examiner's computer.</summary>
[Collection(CollectorApkPin.Name)]
public sealed class MobileSafetyTests
{
    private const string Serial = "R58N91XYZAB";

    private static readonly (string, string)[] Ready =
    {
        ("get-state", "device\n"),
        ("airplane_mode_on", "1\n"),
    };

    private static CollectionContext Context(FakeAdb fake, string output, FootprintLog footprint) => new()
    {
        TargetPath = "android:" + Serial, OutputDirectory = output, Progress = new ProgressBroadcaster(), Footprint = footprint,
        SidecarBaseDirectory = fake.Sidecar, Device = new DeviceTarget(TargetKind.AndroidDevice, Serial),
    };

    private static string Log(FootprintLog footprint) => string.Join("\n", footprint.Snapshot().Select(e => e.Detail));

    [Fact]
    public async Task A_collector_package_already_on_the_phone_is_never_replaced_or_removed()
    {
        if (OperatingSystem.IsWindows()) return; // the fake adb is a POSIX script
        using var dir = new TempDirectory();
        using var fake = new FakeAdb(dir.Path, Ready, agentLines: new[] { """{"t":"end"}""" }, preinstalled: true);
        CollectorSession.PinnedApkSha256Override = fake.ApkSha256;
        try
        {
            var footprint = new FootprintLog();
            await new AndroidPhoneModule().CollectAsync(Context(fake, Path.Combine(dir.Path, "out"), footprint), CancellationToken.None);

            Assert.Contains(fake.Calls, c => c.Contains("pm path app.forensight.collector"));
            Assert.DoesNotContain(fake.Calls, c => c.Contains(" install "));
            Assert.DoesNotContain(fake.Calls, c => c.Contains("uninstall"));
            Assert.DoesNotContain(fake.Calls, c => c.Contains("force-stop"));
            Assert.True(fake.CollectorInstalled); // someone else's copy is left exactly as it was
            Assert.Contains("ALREADY INSTALLED", Log(footprint));
        }
        finally
        {
            CollectorSession.PinnedApkSha256Override = null;
        }
    }

    [Fact]
    public async Task An_install_cancelled_midway_is_probed_and_removed()
    {
        if (OperatingSystem.IsWindows()) return;
        using var dir = new TempDirectory();
        using var fake = new FakeAdb(dir.Path, Ready, agentLines: null, installHangs: true);
        CollectorSession.PinnedApkSha256Override = fake.ApkSha256;
        try
        {
            var footprint = new FootprintLog();
            var context = Context(fake, Path.Combine(dir.Path, "out"), footprint);
            var adb = AdbClient.Create(fake.Sidecar, Serial, footprint, "mobile.android")!;
            using var cts = new CancellationTokenSource();
            var run = new CollectorSession(adb, context, "mobile.android").RunAsync(Path.Combine(dir.Path, "out", "phone"), cts.Token);
            for (var i = 0; i < 200 && !fake.CollectorInstalled; i++)
                await Task.Delay(50);
            Assert.True(fake.CollectorInstalled); // the install reached the phone but has not returned
            cts.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => run);

            Assert.Contains(fake.Calls, c => c.Contains("uninstall app.forensight.collector"));
            Assert.False(fake.CollectorInstalled);
            Assert.Contains("Uninstalled the Collector app", Log(footprint));
        }
        finally
        {
            CollectorSession.PinnedApkSha256Override = null;
        }
    }

    [Fact]
    public async Task An_ios_encryption_on_that_is_cancelled_still_turns_encryption_off()
    {
        if (OperatingSystem.IsWindows()) return;
        const string udid = "00008110-001A2B3C4D5E";
        using var dir = new TempDirectory();
        using var fake = new FakeIdevice(dir.Path, willEncrypt: false, udid, encryptionOnHangs: true);
        var footprint = new FootprintLog();
        var context = new CollectionContext
        {
            TargetPath = "ios:" + udid, OutputDirectory = Path.Combine(dir.Path, "out"), Progress = new ProgressBroadcaster(), Footprint = footprint,
            SidecarBaseDirectory = fake.Sidecar, Device = new DeviceTarget(TargetKind.IosDevice, udid),
        };
        using var cts = new CancellationTokenSource();
        var run = new IosPhoneModule().CollectAsync(context, cts.Token);
        for (var i = 0; i < 200 && !File.Exists(fake.PasswordSetFile); i++)
            await Task.Delay(50);
        Assert.True(File.Exists(fake.PasswordSetFile)); // the phone has the password; the call has not returned
        cts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => run);

        Assert.Contains(fake.Calls, c => c.Contains("encryption off"));
        Assert.Contains("turned OFF again", Log(footprint));
    }
}
