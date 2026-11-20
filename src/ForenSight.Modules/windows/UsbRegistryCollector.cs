using ForenSight.Core;
using ForenSight.Modules.Licensing;

namespace ForenSight.Modules.Windows;

/// <summary>
/// USB Device History (Gateway #15 phase-1a, extended per docs/PLAN-USB-DEVICE-HISTORY.md; no new gateway).
/// ONE row per physical device, correlated by <see cref="UsbDeviceCorrelator"/> from: SYSTEM Enum\USB / USBSTOR /
/// SCSI / SWD\WPDBUSENUM / STORAGE\Volume + Properties 0064-0067 + MountedDevices, SOFTWARE Portable Devices /
/// EMDMgmt / VolumeInfoCache, every NTUSER.DAT MountPoints2, Partition/Diagnostic 1006, Kernel-PnP 400/410/420 and
/// setupapi.dev.log. Runs inside crossplatform.osmetrics (OS Artifacts) on every OS, so SYSTEM/SOFTWARE/NTUSER come from the sibling sub-artifacts' shared parse cache. OWNER of the Partition/Diagnostic and Kernel-PnP/Configuration channels: windows.eventlogs
/// (Live and Lab) never reads them, so nothing is double counted. The old separate "Mounted Devices" sub-artifact
/// is retired (its removable entries fold into the device rows). MountedDevices is a ROOT-LEVEL key of SYSTEM.
/// </summary>
internal static class UsbRegistryCollector
{
    private const string Sub = UsbDeviceCorrelator.Sub;
    private const int MaxUserProfiles = 200;
    private const int MaxEvents = 200_000;
    private const long MaxSetupApiBytes = 64L * 1024 * 1024;
    internal const string PartitionChannel = "Microsoft-Windows-Partition/Diagnostic";
    internal const string KernelPnpChannel = "Microsoft-Windows-Kernel-PnP/Configuration";

    public static IReadOnlyList<Fact> Collect(
        string moduleId, CollectionContext context, WindowsRawVolumeReader? raw, CancellationToken ct)
    {
        if (context.HostOs != HostOs.Windows)
            return Array.Empty<Fact>();

        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        var sw = System.Diagnostics.Stopwatch.StartNew();
        var phases = new List<string>();
        T Phase<T>(string name, Func<T> f) { var t0 = sw.Elapsed; var r = f(); phases.Add($"{name} {(sw.Elapsed - t0).TotalSeconds:0.0}s"); return r; }

        var system = Phase("SYSTEM hive", () => WindowsHiveAccess.TryOpenHive(moduleId, context, raw, Path.Combine(windows, "System32", "config", "SYSTEM"), Sub));
        if (system is null)
            return Array.Empty<Fact>();
        var software = Phase("SOFTWARE hive", () => WindowsHiveAccess.TryOpenHive(moduleId, context, raw, Path.Combine(windows, "System32", "config", "SOFTWARE"), Sub));
        var users = Phase("NTUSER hives", () => OpenUserHives(moduleId, context, raw, ct));
        var partition = Phase("Partition/Diagnostic evtx", () => ReadEvents(moduleId, context, raw, windows, PartitionChannel, UsbEventSources.ToPartitionEvent, ct));
        var pnp = Phase("Kernel-PnP evtx", () => ReadEvents(moduleId, context, raw, windows, KernelPnpChannel, UsbEventSources.ToPnpEvent, ct));
        var setup = Phase("setupapi", () => ReadSetupApi(moduleId, context, raw, windows));
        var examiner = Phase("examiner serial", () => ReadExaminerSerial(moduleId, context, ct));
        var inputs = new UsbInputs
        {
            System = system,
            ControlSet = WindowsHiveAccess.ResolveCurrentControlSet(system, moduleId, context),
            Software = software, Users = users, PartitionEvents = partition, PnpEvents = pnp, SetupSections = setup, ExaminerSerial = examiner,
        };
        context.Footprint.Record(FootprintKind.Other, moduleId, $"{Sub}: the registry and logs were read in these steps: {string.Join(", ", phases)}.");
        return CollectFrom(moduleId, context, inputs);
    }

    /// <summary>Correlates already-loaded inputs and discloses the counts; the seam the synthetic-fixture tests drive.</summary>
    internal static IReadOnlyList<Fact> CollectFrom(string moduleId, CollectionContext context, UsbInputs inputs)
    {
        var r = UsbDeviceCorrelator.Build(moduleId, inputs);
        foreach (var n in r.Notes)
            context.Footprint.Record(FootprintKind.Other, moduleId, $"{Sub}: {n}");
        var excluded = r.Exclusions.Count == 0 ? "none" : string.Join(", ", r.Exclusions.OrderBy(k => k.Key).Select(k => $"{k.Key} {k.Value}"));
        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"{Sub}: {r.Facts.Count} USB devices were listed, one per physical device. Grouped on ContainerID with ParentIdPrefix/serial fallbacks; " +
            $"hard-excluded as non-evidentiary: {excluded}. Mass storage, phones/cameras (MTP/PTP) and unclassified USB devices are always kept. " +
            "Times: Properties 0065/0066/0067 are written by Windows at install/arrival/removal; Partition/Diagnostic 1006 is cleared by feature updates; " +
            "Kernel-PnP and setupapi.dev.log roll over, so a device may show fewer connections than really occurred. " +
            "Running ForenSight from a USB stick writes that stick's own entries into these keys and logs; it is flagged is_examiner_media=yes, not hidden. " +
            "Per-row caveats (no per-row evidence column): first_connected taken from setupapi.dev.log is host local time (marked in the value); " +
            "mount_point is the current MountedDevices mapping and may have been reassigned since; users are those whose NTUSER MountPoints2 holds the volume " +
            "(Explorer mounted it in their session); last_removed older than last_connected means the device may still be attached or its removal was not recorded; " +
            "serial_is_unique=no means Windows invented the instance id, so identical units cannot be told apart; connection_count merges records within 2 minutes; " +
            "capacity, filesystem and volume_serial need a retained Partition/Diagnostic 1006 record (cleared by feature updates). " +
            "'attached_now' is 'unknown' since an offline hive cannot say whether a device is plugged in.");
        return r.Facts;
    }

    private static string? ReadExaminerSerial(string moduleId, CollectionContext context, CancellationToken ct)
    {
        // Cache-only: the licence gate already read the serial; this collector must never start that PowerShell read itself.
        var memo = DeviceFingerprint.TryGetMemoised();
        if (memo is null)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: the examiner's own USB drive was not identified. The examiner-media serial was not memoised by the licence gate in this process, so is_examiner_media was not assessed (this module never starts that read, since it spawns PowerShell).");
        return memo?.Serial;
    }

    private static IReadOnlyList<(string User, Registry.RegistryHive Hive)> OpenUserHives(
        string moduleId, CollectionContext context, WindowsRawVolumeReader? raw, CancellationToken ct)
    {
        var result = new List<(string, Registry.RegistryHive)>();
        var usersRoot = Directory.GetParent(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile))?.FullName;
        if (usersRoot is null || !Directory.Exists(usersRoot))
        {
            context.Footprint.Record(FootprintKind.Other, moduleId, $"{Sub}: the Users folder was not found, so USB use was not tied to user accounts. Per-user MountPoints2 attribution skipped.");
            return result;
        }
        WindowsHiveAccess.DiscloseHostRootedEnumeration(moduleId, context, Sub, usersRoot);
        try
        {
            foreach (var dir in Directory.EnumerateDirectories(usersRoot).Take(MaxUserProfiles))
            {
                ct.ThrowIfCancellationRequested();
                var ntuser = Path.Combine(dir, "NTUSER.DAT");
                if (WindowsHiveAccess.TryOpenHive(moduleId, context, raw, ntuser, Sub) is { } h)
                    result.Add((Path.GetFileName(dir), h));
            }
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId, $"{Sub}: USB use was only partly tied to user accounts. Listing '{usersRoot}' failed ({ex.GetType().Name}); per-user attribution is partial.");
        }
        return result;
    }

    private static IReadOnlyList<T> ReadEvents<T>(
        string moduleId, CollectionContext context, WindowsRawVolumeReader? raw, string windows, string channel,
        Func<EvtxParser.EventRecord, T?> select, CancellationToken ct) where T : class
    {
        var path = Path.Combine(windows, "System32", "winevt", "Logs", EventLogChannels.ChannelToFileName(channel));
        if (!File.Exists(path))
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: the '{channel}' event log was not found on this computer. '{path}' does not exist on this host (never enabled, rolled or purged); no connection records from it.");
            return [];
        }
        var bytes = WindowsHiveAccess.TryReadFileBytes(moduleId, context, raw, path);
        if (bytes is null) return [];
        try
        {
            var parsed = EvtxParser.Parse(bytes, includeRawXml: false, MaxEvents);
            if (parsed is null)
            {
                context.Footprint.Record(FootprintKind.Other, moduleId, $"{Sub}: an event log file was not valid and was skipped. '{path}' is not a valid EVTX file.");
                return [];
            }
            var list = parsed.Records.Select(select).Where(x => x is not null).Select(x => x!).ToList();
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: {list.Count:N0} USB-related events were found in the '{channel}' event log. {parsed.Records.Count:N0} record(s) read, {list.Count:N0} relevant (events " +
                (channel == PartitionChannel ? "1006" : "400/410/420") + ")" + (parsed.RecordCapHit ? " — record cap hit, oldest records not read." : "."));
            return list;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId, $"{Sub}: an event log file could not be read and was skipped. '{path}' failed to parse ({ex.GetType().Name}: {ex.Message}).");
            return [];
        }
    }

    private static IReadOnlyList<UsbSetupSection> ReadSetupApi(string moduleId, CollectionContext context, WindowsRawVolumeReader? raw, string windows)
    {
        var path = Path.Combine(windows, "INF", "setupapi.dev.log");
        if (!File.Exists(path))
        {
            context.Footprint.Record(FootprintKind.Other, moduleId, $"{Sub}: the Windows driver install log was not found, so first-install times are missing. '{path}' does not exist; no first-install fallback from setupapi.");
            return [];
        }
        var bytes = WindowsHiveAccess.TryReadFileBytes(moduleId, context, raw, path);
        if (bytes is null) return [];
        var len = (int)Math.Min(bytes.Length, MaxSetupApiBytes);
        var list = UsbEventSources.ParseSetupApi(System.Text.Encoding.UTF8.GetString(bytes, 0, len));
        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"{Sub}: {list.Count:N0} USB install entries were read from the driver install log (setupapi.dev.log)" +
            (bytes.Length > len ? $"; only the first {MaxSetupApiBytes / (1024 * 1024)} MB of {bytes.Length / (1024 * 1024)} MB read (cap)" : "") +
            ". Timestamps are the host's local time with no UTC offset; rotated setupapi.dev.*.log archives are not read.");
        return list;
    }

    /// <summary>D-MACHEX: MountedDevices' REG_BINARY value for a removable device is the UTF-16LE
    /// encoding of its PnP interface path — plain, printable ASCII text stored as bytes, not a
    /// binary structure. Decoded to that text when the bytes actually look like it; otherwise (a
    /// fixed-disk drive signature, genuinely binary) the caller's library-formatted hex is kept
    /// unchanged. Internal for direct testing against real MountedDevices byte shapes.</summary>
    internal static string? DecodeMountedDeviceValue(byte[]? raw, string? libraryFormattedFallback) =>
        TryDecodeUtf16LeText(raw) ?? libraryFormattedFallback;

    private static string? TryDecodeUtf16LeText(byte[]? raw)
    {
        if (raw is null || raw.Length == 0)
            return null;

        var bytes = raw;
        // A device-signature string is conventionally NUL-terminated in UTF-16LE; strip exactly one
        // trailing terminator before decoding, never more (a genuine empty trailing field is data).
        if (bytes.Length >= 2 && bytes[^1] == 0 && bytes[^2] == 0)
            bytes = bytes[..^2];
        if (bytes.Length == 0 || bytes.Length % 2 != 0)
            return null;

        string decoded;
        try { decoded = System.Text.Encoding.Unicode.GetString(bytes); }
        catch (ArgumentException) { return null; }

        if (decoded.Length == 0)
            return null;
        // Printable ASCII only — the device-path convention this value actually uses. Anything else
        // (control bytes, non-ASCII) means the blob is not a UTF-16LE string and must stay hex.
        foreach (var c in decoded)
            if (c < 0x20 || c > 0x7E)
                return null;
        return decoded;
    }
}
