using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.Mobile.Ios;

/// <summary>
/// Every libimobiledevice invocation ForenSight makes (Gateway #27 §5): <c>idevice_id</c>,
/// <c>ideviceinfo</c>, <c>ideviceinstaller</c>, <c>idevicebackup2</c>, <c>idevicecrashreport</c>. The tools
/// ship unchanged as separate sidecar programs (LGPL-2.1; ideviceinstaller GPL-2.0), spawned and never linked. Every spawn goes through
/// <see cref="ProcessRunner"/> with an argument array; a backup password is passed as one argv element and
/// shown as <c>&lt;redacted&gt;</c> in the footprint log, never written to it.
/// </summary>
internal sealed class IdeviceClient
{
    private static readonly TimeSpan DefaultTimeout = TimeSpan.FromSeconds(60);

    private readonly string _sidecarBase;
    private readonly FootprintLog _footprint;
    private readonly string _moduleId;

    public string? Udid { get; }

    private IdeviceClient(string sidecarBase, string? udid, FootprintLog footprint, string moduleId)
    {
        _sidecarBase = sidecarBase;
        Udid = udid;
        _footprint = footprint;
        _moduleId = moduleId;
    }

    /// <summary>Null when <c>idevice_id</c> itself is unavailable — the rest of the suite ships beside it.</summary>
    public static IdeviceClient? Create(string sidecarBase, string? udid, FootprintLog footprint, string moduleId)
    {
        if (udid is not null && !DeviceTarget.IsSafeIdentifier(udid))
            throw new ArgumentException($"Unsafe device UDID '{udid}'.", nameof(udid));
        return MobileTools.Resolve(sidecarBase, MobileTools.LibimobiledeviceFolder, "idevice_id") is null
            ? null
            : new IdeviceClient(sidecarBase, udid, footprint, moduleId);
    }

    /// <summary>What libimobiledevice leaves on the EXAMINER's computer, worded for the footprint log.</summary>
    public static string HostFootprint()
    {
        var records = OperatingSystem.IsWindows()
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData, Environment.SpecialFolderOption.DoNotVerify), "Apple", "Lockdown")
            : OperatingSystem.IsMacOS() ? "/var/db/lockdown" : "/var/lib/lockdown";
        return "An iPhone pairing record can stay on this computer. With libimobiledevice, when an iPhone trusts this computer, a pairing " +
               $"record for it (<UDID>.plist, holding the pairing keys and the phone's escrow keybag) is kept in '{records}' by usbmuxd " +
               "(Apple Mobile Device Support on Windows); it stays after the scan, and anyone holding it can pair with that phone again " +
               "while the phone keeps trusting this computer. Discovery itself never creates one: it does not ask the phone to trust.";
    }

    /// <summary>The resolved path of one tool, or null (disclosed by the caller).</summary>
    public (string Path, string Origin)? Tool(string tool) =>
        MobileTools.Resolve(_sidecarBase, MobileTools.LibimobiledeviceFolder, tool);

    /// <summary>Runs <paramref name="tool"/> with <c>-u &lt;udid&gt;</c> prepended when this client names a device.
    /// <paramref name="secretArgIndexes"/> index into <paramref name="args"/> (not the -u prefix).</summary>
    public async Task<(int ExitCode, string StdOut, string StdErr)> RunAsync(
        string tool, string subArtifact, IReadOnlyList<string> args, CancellationToken ct,
        TimeSpan? timeout = null, IReadOnlySet<int>? secretArgIndexes = null, Action<string>? stdoutLineSink = null)
    {
        var resolved = Tool(tool) ?? throw new FileNotFoundException(MobileTools.Missing(tool, MobileTools.LibimobiledeviceFolder));
        var argv = new List<string>(args.Count + 2);
        var shift = 0;
        if (Udid is not null && tool != "idevice_id")
        {
            argv.Add("-u");
            argv.Add(Udid);
            shift = 2;
        }
        argv.AddRange(args);
        var secrets = secretArgIndexes?.Select(i => i + shift).ToHashSet();
        return await ProcessRunner.RunAsync(resolved.Path, argv, _moduleId, subArtifact, _footprint, ct,
            timeout ?? DefaultTimeout, stdoutLineSink: stdoutLineSink, secretArgIndexes: secrets);
    }
}
