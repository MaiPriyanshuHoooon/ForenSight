using ForenSight.Core;
using ForenSight.Modules.Common;
using ForenSight.Modules.Mobile.Android;
using ForenSight.Modules.Mobile.Ios;

namespace ForenSight.Modules.Mobile;

/// <summary>
/// Lists the phones on this computer's USB bus for <c>triage devices</c> and the GUI Scope step
/// ("Connected phone"). Read-only toward the phone: <c>adb devices -l</c> and <c>getprop</c> for
/// Android, <c>idevice_id -l</c>, <c>idevicepair validate</c> and <c>ideviceinfo</c> for iPhone. Neither starts a pairing — an
/// untrusted iPhone is reported as such, it is never asked to trust this computer from here.
/// </summary>
public static class DeviceDiscovery
{
    public const string ModuleId = "mobile.discovery";

    /// <summary>The phones found, plus one sentence per tool that could not run (a missing tool is
    /// never reported as "no phones").</summary>
    /// <summary>How long one iPhone may take to answer each discovery probe. Settable only as a test seam.</summary>
    internal static TimeSpan ProbeTimeout { get; set; } = TimeSpan.FromSeconds(30);

    public sealed record Result(IReadOnlyList<ConnectedDevice> Devices, IReadOnlyList<string> Notes, bool AdbServerLeftRunning = false);

    /// <summary><paramref name="keepAdbWhileApproving"/>: the GUI's live poll leaves the adb server up while a phone shows the
    /// "Allow USB debugging?" prompt, so restarting it every poll cannot keep re-raising that prompt; the caller stops it later.</summary>
    public static async Task<Result> ListAsync(string sidecarBase, FootprintLog footprint, CancellationToken ct, bool keepAdbWhileApproving = false)
    {
        var devices = new List<ConnectedDevice>();
        var notes = new List<string>();
        var adbLeft = await ListAndroidAsync(sidecarBase, footprint, devices, notes, ct, keepAdbWhileApproving);
        await ListIosAsync(sidecarBase, footprint, devices, notes, ct);
        return new Result(devices, notes, adbLeft);
    }

    /// <summary>Stops the adb server a <c>keepAdbWhileApproving</c> poll left running.</summary>
    public static async Task StopAdbServerAsync(string sidecarBase, FootprintLog footprint)
    {
        if (AdbClient.Create(sidecarBase, serial: null, footprint, ModuleId) is { } adb)
            await adb.StopServerAsync();
    }

    /// <summary>One device's discovery record, for a scan that was given its id directly. The id is matched without
    /// regard to case (an operator types a UDID in lower case, idevice_id prints upper, or the reverse); the caller
    /// then continues with the DISCOVERED target, whose spelling is the one the tools answer to.</summary>
    public static async Task<ConnectedDevice?> FindAsync(string sidecarBase, DeviceTarget target, FootprintLog footprint, CancellationToken ct)
    {
        var result = await ListAsync(sidecarBase, footprint, ct);
        return result.Devices.FirstOrDefault(d => d.Target == target)
               ?? result.Devices.FirstOrDefault(d => d.Target.Kind == target.Kind
                                                     && string.Equals(d.Target.Identifier, target.Identifier, StringComparison.OrdinalIgnoreCase));
    }

    private static async Task<bool> ListAndroidAsync(string sidecarBase, FootprintLog footprint, List<ConnectedDevice> devices, List<string> notes, CancellationToken ct, bool keepWhileApproving)
    {
        var adb = AdbClient.Create(sidecarBase, serial: null, footprint, ModuleId);
        if (adb is null)
        {
            notes.Add("Android: " + MobileTools.Missing("adb", MobileTools.AdbFolder));
            return false;
        }
        var approving = false;
        try
        {
            var (exit, stdout, stderr) = await adb.RunAsync("Device discovery", new[] { "devices", "-l" }, ct, TimeSpan.FromSeconds(30));
            if (exit != 0)
            {
                notes.Add($"Android: 'adb devices' failed (exit {exit}): {MobileTools.Trim(stderr)}");
                return false;
            }
            foreach (var line in AdbText.ParseDevices(stdout))
            {
                if (!DeviceTarget.IsSafeIdentifier(line.Serial))
                {
                    notes.Add($"Android: skipped a device whose serial is not a plain identifier ('{Printable(line.Serial)}').");
                    continue;
                }
                var (state, ready, action) = AdbText.DescribeState(line.State);
                var network = AdbText.Transport(line, OperatingSystem.IsWindows()) == AdbText.AdbTransport.Network;
                if (network)
                    (state, ready, action) = ("Network adb (refused)", false, AdbText.NetworkRefusal);
                approving |= line.State == "unauthorized";
                string? model = line.Props.TryGetValue("model", out var m) ? m.Replace('_', ' ') : null;
                string? maker = null, os = null;
                bool? airplane = null;
                if (ready)
                {
                    var device = AdbClient.Create(sidecarBase, line.Serial, footprint, ModuleId)!;
                    if (await device.ShellAsync("Device discovery", ct, "getprop") is { } props)
                    {
                        var map = AdbText.ParseGetprop(props);
                        model = AdbText.ModelName(map) ?? model;
                        maker = map.GetValueOrDefault("ro.product.manufacturer");
                        os = AdbText.OsVersion(map);
                    }
                    airplane = AdbSystemCollectors.AirplaneOn(await device.ShellAsync("Device discovery", ct, "settings", "get", "global", "airplane_mode_on"));
                }
                devices.Add(new ConnectedDevice(new DeviceTarget(TargetKind.AndroidDevice, line.Serial),
                    model, maker, os, state, ready, action, network ? "Network (ADB over TCP)" : "USB (ADB)", airplane));
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            notes.Add($"Android: discovery failed — {ex.GetType().Name}: {ex.Message}");
        }
        finally
        {
            footprint.Record(FootprintKind.Other, ModuleId, AdbClient.HostFootprint());
            if (!(keepWhileApproving && approving))
                await adb.StopServerAsync();
        }
        return keepWhileApproving && approving;
    }

    private static async Task ListIosAsync(string sidecarBase, FootprintLog footprint, List<ConnectedDevice> devices, List<string> notes, CancellationToken ct)
    {
        var idevice = IdeviceClient.Create(sidecarBase, udid: null, footprint, ModuleId);
        if (idevice is null)
        {
            notes.Add("iPhone: " + MobileTools.Missing("idevice_id", MobileTools.LibimobiledeviceFolder));
            return;
        }
        try
        {
            var (exit, stdout, stderr) = await idevice.RunAsync("idevice_id", "Device discovery", new[] { "-l" }, ct, TimeSpan.FromSeconds(30));
            if (exit != 0)
            {
                notes.Add($"iPhone: 'idevice_id -l' failed (exit {exit}): {MobileTools.Trim(stderr)}. " +
                          "On Windows this needs Apple Mobile Device Support; on Linux the usbmuxd service.");
                return;
            }
            footprint.Record(FootprintKind.Other, ModuleId, IdeviceClient.HostFootprint());
            foreach (var udid in IdeviceText.ParseUdids(stdout))
            {
                if (!DeviceTarget.IsSafeIdentifier(udid))
                {
                    notes.Add($"iPhone: skipped a device whose UDID is not a plain identifier ('{Printable(udid)}').");
                    continue;
                }
                var target = new DeviceTarget(TargetKind.IosDevice, udid);
                // Per device: one iPhone that hangs or errors is named as such, and the others are still listed.
                try { devices.Add(await DescribeIosAsync(sidecarBase, footprint, target, notes, ct)); }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    notes.Add($"iPhone {Printable(udid)}: discovery failed — {ex.GetType().Name}: {ex.Message}");
                    devices.Add(new ConnectedDevice(target, null, "Apple", null, "Not answering", false,
                        "Unplug and reconnect it, unlock it, then refresh", "USB (lockdown)"));
                }
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            notes.Add($"iPhone: discovery failed — {ex.GetType().Name}: {ex.Message}");
        }
    }

    private static async Task<ConnectedDevice> DescribeIosAsync(string sidecarBase, FootprintLog footprint, DeviceTarget target, List<string> notes, CancellationToken ct)
    {
        var udid = target.Identifier;
        var client = IdeviceClient.Create(sidecarBase, udid, footprint, ModuleId)!;
        // Plain 'ideviceinfo' starts a lockdown session, which on an iPhone with no pairing record pops the
        // "Trust This Computer?" dialog. Discovery must never do that, so trust is checked first with
        // 'idevicepair validate' (uses an existing record, never pairs) and an untrusted phone is only named
        // with 'ideviceinfo -s' (no session).
        string state, action;
        if (client.Tool("idevicepair") is null)
        {
            notes.Add("iPhone: " + MobileTools.Missing("idevicepair", MobileTools.LibimobiledeviceFolder) +
                      " Without it trust cannot be checked without prompting the phone, so iPhones are listed as not ready.");
            (state, action) = ("Trust not checked (idevicepair missing)", "Put idevicepair on the tool medium, then refresh");
        }
        else
        {
            var (pairExit, pairOut, pairErr) = await client.RunAsync("idevicepair", "Device discovery", new[] { "validate" }, ct, ProbeTimeout);
            if (pairExit == 0)
            {
                var (infoExit, info, infoErr) = await client.RunAsync("ideviceinfo", "Device discovery", Array.Empty<string>(), ct, ProbeTimeout);
                if (infoExit == 0)
                {
                    var map = IdeviceText.ParseInfo(info);
                    return new ConnectedDevice(target,
                        IdeviceText.ModelName(map.GetValueOrDefault("ProductType")), "Apple",
                        map.TryGetValue("ProductVersion", out var v) ? "iOS " + v : null,
                        "Ready, trusted", true, null, "USB (lockdown)");
                }
                (state, action) = IdeviceText.DescribeLockdownError(infoErr + info);
            }
            else
                (state, action) = IdeviceText.DescribeLockdownError(pairErr + pairOut);
        }
        var (simpleExit, simple, _) = await client.RunAsync("ideviceinfo", "Device discovery", new[] { "-s" }, ct, ProbeTimeout);
        var basic = simpleExit == 0 ? IdeviceText.ParseInfo(simple) : new Dictionary<string, string>();
        return new ConnectedDevice(target,
            IdeviceText.ModelName(basic.GetValueOrDefault("ProductType")), "Apple",
            basic.TryGetValue("ProductVersion", out var sv) ? "iOS " + sv : null,
            state, false, action, "USB (lockdown)");
    }

    /// <summary>A device-supplied value (serial, model, OS version) made safe to print on a terminal: control
    /// characters (an escape sequence planted in a rooted phone's getprop) become '?', and it is cut at 80
    /// characters. Every phone-supplied string the CLI prints goes through here.</summary>
    public static string Printable(string s)
    {
        var clean = new string(s.Select(c => char.IsControl(c) ? '?' : c).ToArray());
        return clean.Length <= 80 ? clean : clean[..80] + "…";
    }
}
