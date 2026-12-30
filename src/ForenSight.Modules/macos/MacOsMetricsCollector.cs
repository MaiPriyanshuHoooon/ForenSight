using System.Globalization;
using System.Text.Json;
using System.Text;
using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.MacOS;

/// <summary>
/// macOS sub-collector for the OS Artifacts / Operating System Metrics module
/// (docs/decisions/os-artifacts-metrics.md §5 locked decision #4: CLI shell-out for v1 —
/// `system_profiler`/`scutil`/`dscl`/`networksetup`/`security`, all via argument arrays,
/// each child recorded to the footprint log; native IOKit/SystemConfiguration reads are
/// a deferred low-footprint optimization, not v1 scope).
///
/// Every sub-artifact runs independently and is wrapped so a TCC/Full Disk Access denial,
/// a missing binary, or malformed output degrades that ONE sub-artifact (skip + footprint
/// entry) rather than aborting the whole module (§4 graceful degradation, mirrors OUTRIDER's
/// normal-vs-admin split).
/// </summary>
internal static class MacOsMetricsCollector
{
    private static readonly TimeSpan DefaultTimeout = TimeSpan.FromSeconds(20);
    // SPApplicationsDataType hashes/verifies every app's code signature — a well-known slow
    // system_profiler data type on machines with a large /Applications tree.
    private static readonly TimeSpan InstalledAppsTimeout = TimeSpan.FromSeconds(90);

    public static async Task<IReadOnlyList<Fact>> CollectAsync(string moduleId, CollectionContext context, CancellationToken ct)
    {
        if (context.HostOs != HostOs.MacOS)
            return Array.Empty<Fact>(); // Defensive OS gate (§4) — never blindly runs off-host.

        var facts = new List<Fact>();

        // Record the privilege the whole scan runs at once, up front — elevation gates several
        // sub-artifacts, and a host with no Wi-Fi interface would otherwise leave no privilege
        // record at all (that entry only fired inside the Wi-Fi sub-artifact).
        context.Footprint.Record(FootprintKind.Elevation, moduleId,
            $"The scan started with {(Environment.IsPrivilegedProcess ? "elevated (root)" : "unprivileged")} access.");

        await SubArtifactRunner.RunAsync(moduleId, context, facts, "USB Device History",
            () => CollectUsbDevicesAsync(moduleId, context, ct), ct);
        await SubArtifactRunner.RunAsync(moduleId, context, facts, BluetoothDevices.Sub, async () =>
        {
            var devices = await BluetoothDevices.FromMacAsync(moduleId, context, ct);
            BluetoothDevices.Disclose(moduleId, context, devices.Count);
            return devices;
        }, ct);
        await SubArtifactRunner.RunAsync(moduleId, context, facts, "Recently Logged-On Users",
            () => CollectLoggedOnUsersAsync(moduleId, context, ct), ct);
        await SubArtifactRunner.RunAsync(moduleId, context, facts, "Installed Applications",
            () => CollectInstalledApplicationsAsync(moduleId, context, ct), ct);
        await SubArtifactRunner.RunAsync(moduleId, context, facts, "Mapped Network Drives",
            () => CollectMappedDrivesAsync(moduleId, context, ct), ct);
        await SubArtifactRunner.RunAsync(moduleId, context, facts, "Saved Wi-Fi Networks",
            () => CollectWifiNetworksAsync(moduleId, context, ct), ct);
        await SubArtifactRunner.RunAsync(moduleId, context, facts, "User Accounts",
            () => CollectUserAccountsAsync(moduleId, context, ct), ct);
        await SubArtifactRunner.RunAsync(moduleId, context, facts, "OS Install Info",
            () => CollectOsInstallInfoAsync(moduleId, context, ct), ct);
        await SubArtifactRunner.RunAsync(moduleId, context, facts, "Hardware Footprint",
            () => CollectHardwareFootprintAsync(moduleId, context, ct), ct);

        DiscloseDelegatedSubArtifacts(moduleId, context);
        return facts;
    }

    /// <summary>Names the sub-artifacts in this module's §7 scope that are collected by a DIFFERENT
    /// module on macOS, so an investigator never reads their absence here as absence on the host.
    /// Same routing rule Windows and Linux follow — one module owns each artifact, no double-count.</summary>
    private static void DiscloseDelegatedSubArtifacts(string moduleId, CollectionContext context) =>
        context.Footprint.Record(FootprintKind.Other, moduleId,
            "OS Artifacts (macOS): some artifact types are collected by other modules. Active network connections and the external IP lookup are collected by 'Live System', and scheduled tasks and services by 'macOS Artifacts'. They are not repeated here.");

    // ---- USB / external-media history: persistent bookmark volumes + live hardware, joined on volume UUID ----
    private const int MaxVolumeHistoryEntries = 2_000;
    private const string VolumesRoot = "/Volumes/";
    private const string UsbSub = "USB Device History";

    /// <summary>One device/volume row under construction; many sources fold into it.</summary>
    internal sealed class UsbRow
    {
        public Dictionary<string, string?> F { get; } = new(StringComparer.Ordinal);
        public SortedSet<string> Users { get; } = new(StringComparer.Ordinal);
        public DateTime? LastSeen { get; set; }
        public long? SizeBytes { get; set; }
        public DateTime? CreatedUtc { get; set; }
        public AttachedUsb? Hw { get; set; }
    }

    internal sealed record AttachedVolume(
        string? Bsd, string? Mount, string? Name, string? Uuid, string? FileSystem, long? Size,
        string? Protocol, string? Product, string? Media);

    internal sealed record AttachedUsb(
        string? Name, string? Vendor, string? VendorId, string? ProductId, string? Serial,
        string? Revision, bool IsStorage, IReadOnlyList<string> Disks, long? SessionTicks = null, long? WholeSize = null);

    private static async Task<IReadOnlyList<Fact>> CollectUsbDevicesAsync(string moduleId, CollectionContext context, CancellationToken ct)
    {
        var usb = await ReadIoregUsbAsync(moduleId, context, ct);
        var ioregUsed = usb.Count > 0;
        if (!ioregUsed)
            usb = await ReadSpUsbAsync(moduleId, context, ct);
        var volumes = await ReadAttachedVolumesAsync(moduleId, context, ct);
        var rows = new List<UsbRow>();
        var byUuid = new Dictionary<string, UsbRow>(StringComparer.OrdinalIgnoreCase);
        var counts = CollectVolumeHistory(moduleId, context, rows, byUuid);

        var clock = MacClock.Sample();
        var timeStats = new TimeStats();
        var joinedToPersistent = 0;
        var attachedOnly = 0;
        var consumedUsb = new HashSet<AttachedUsb>();
        foreach (var vol in volumes)
        {
            // Internal buses and disk images are not removable media; an unknown protocol is KEPT.
            if (vol.Protocol is "Apple Fabric" or "SATA" or "PCI-Express" or "NVMExpress" or "Disk Image")
                continue;
            var hw = vol.Bsd is null ? null : usb.FirstOrDefault(u => u.Disks.Contains(WholeDisk(vol.Bsd), StringComparer.Ordinal));
            if (hw is not null)
                consumedUsb.Add(hw);

            UsbRow row;
            if (vol.Uuid is not null && byUuid.TryGetValue(vol.Uuid, out var existing))
            {
                row = existing;
                joinedToPersistent++;
            }
            else
            {
                if (rows.Count >= MaxVolumeHistoryEntries)
                    continue;
                row = new UsbRow();
                row.F["volume_name"] = vol.Name;
                row.F["volume_guid"] = vol.Uuid;
                rows.Add(row);
                if (vol.Uuid is not null)
                    byUuid[vol.Uuid] = row;
                attachedOnly++;
            }
            ApplyAttached(row, vol, hw, clock, timeStats, m => context.Footprint.Record(FootprintKind.Other, moduleId, m));
        }

        var unmatchedUsb = 0;
        var skippedNonStorage = 0;
        foreach (var node in usb.Where(u => !consumedUsb.Contains(u)))
        {
            if (ioregUsed && !node.IsStorage) { skippedNonStorage++; continue; }
            if (rows.Count >= MaxVolumeHistoryEntries)
                break;
            var row = new UsbRow();
            ApplyUsb(row, node);
            row.F["attached_now"] = "yes";
            if (node.SessionTicks is { } nt && clock.AttachTimeFor(nt) is { } nat)
            {
                if (nat.Exact) { row.F["last_connected"] = Iso(nat.Utc); row.F["connect_times"] = Iso(nat.Utc); }
            }
            rows.Add(row);
            unmatchedUsb++;
        }

        var historicalSeen = 0;
        foreach (var r in rows.Where(r => r.F.GetValueOrDefault("attached_now") == "no" && r.LastSeen is not null))
        {
            r.F["last_connected"] = Iso(r.LastSeen!.Value);
            historicalSeen++;
        }
        // One lead device per physical USB node, not per label: two identical models stay two devices.
        var devices = rows.Where(r => r.Hw?.WholeSize is > 0 && r.F.GetValueOrDefault("physical_device") is not null)
            .GroupBy(r => r.Hw!)
            .Select(g => new LeadDevice(g.First().F["physical_device"]!, g.Key.WholeSize!.Value,
                g.Where(r => r.SizeBytes is > 0).Select(r => (r.F.GetValueOrDefault("volume_name") ?? "?", r.SizeBytes!.Value, r.CreatedUtc)).ToList()))
            .ToList();
        var leads = 0;
        foreach (var r in rows.Where(r => r.F.GetValueOrDefault("attached_now") == "no" && r.SizeBytes is > 0))
            if (PossiblySame(r.SizeBytes!.Value, r.CreatedUtc, devices) is { } lead)
            {
                r.F["possibly_same_device"] = lead;
                leads++;
            }
        var facts = rows.Select(r => ToFact(moduleId, r)).ToList();
        var storageDeviceFields = volumes.Any(v => v.Product is not null);

        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"USB Device History: {facts.Count:N0} {(facts.Count == 1 ? "artifact" : "artifacts")} collected. {counts.Persistent} persistent external volume(s) from Finder FavoriteVolumes bookmarks (one row per volume UUID, merged across .sfl2/.sfl3/.sfl4 and users), " +
$"{joinedToPersistent} of them attached now (joined on volume UUID via SPStorageDataType), " +
$"{attachedOnly} attached external volume(s) with no bookmark history, {unmatchedUsb} attached USB device(s) with no mounted volume. " +
$"Excluded as system activity (counted, by the bookmark's own NSURL volume flags, not by name): {counts.DiskImage} disk-image or installer volume(s) or file(s), {counts.Internal} internal volume(s), " +
$"{counts.Network} non-local volume(s) (network shares are under Mapped Network Drives), {counts.NotVolume} bookmark(s) whose target is not a /Volumes mount point. " +
$"Device links: {rows.Count(r => r.F.ContainsKey("physical_device"))} attached row(s) carry physical_device (joined to an ioreg USB device by whole disk, and only when that device reports a serial number); " +
$"{leads} detached row(s) carry possibly_same_device, a lead only: detached capacity at most the attached device's whole-disk size and either capacity within 1% of that size or of one of its current volumes, or volume_created within 24 h of one of its current volumes. " +
"macOS keeps no serial for unplugged volumes, so a lead is never promoted to physical_device. " +
$"Times: {timeStats.Exact} attached row(s) have an exact attach time from the USB enumeration sessionID (ioreg mach ticks and hw.tbfrequency against CLOCK_UPTIME_RAW, valid when kern.waketime shows no sleep since attach); " +
$"{timeStats.SleptFallback} attached row(s) had a sessionID but the Mac slept since attach, so the time is only an upper bound in connect_times; " +
$"{timeStats.NoTime} attached row(s) have no exact time and no last_connected (Finder's DateLastSeen and the fseventsd-uuid birth are not used for attached rows); {historicalSeen} detached row(s) carry Finder's DateLastSeen as last_connected. " +
"First-connected, last-removed and per-mount times of detached devices are not stored by macOS outside the unified log and are not collected; FSEvents Mount and Unmount records on Volumes/<name> are collected by the Lab-tier FSEvents module (macos.artifacts.lab) and are not joined here. No time is estimated. " +
"Volume fields are read from the bookmark's target table of contents only (id 0x1); the boot-volume table (0xF000) is not merged. " +
$"Live hardware: {usb.Count} USB device(s) read from " +
(ioregUsed ? $"ioreg IOUSBHostDevice (IOService plane, plist output; {skippedNonStorage} attached device(s) with no storage volume, such as hubs and keyboards, were not listed)" : "SPUSBDataType (ioreg returned nothing)") +
(usb.Count == 0 && volumes.Count > 0 ? "; neither source returned a USB node, so serial number, vendor ID and product ID are not available for attached drives" + (storageDeviceFields ? " (SPStorageDataType's drive name is used as product instead)" : "") : "") +
". macOS stores no first or last connected time, serial number or vendor and product ID for a device that is no longer attached, so those columns are omitted for historical rows.");
        return facts;
    }

    internal readonly record struct AttachTime(DateTime Utc, bool Exact);

    /// <summary>A paired sample of the uptime clock, wall clock and last wake, so tick conversions share one "now".</summary>
    internal sealed record MacClock(double TickHz, double UptimeNowSec, DateTime NowUtc, DateTime? LastWakeUtc, bool WakeKnown)
    {
        public static MacClock Sample()
        {
            var uptime = MacNative.UptimeRawNs() / 1e9;
            var now = DateTime.UtcNow;
            var hz = MacNative.SysctlU64("hw.tbfrequency") ?? 0;
            var wake = MacNative.WakeTimeUtc(out var known);
            return new MacClock(hz, uptime, now, wake, known);
        }

        /// <summary>Converts a mach-tick sessionID to wall time. Exact only if the uptime clock (which stops during
        /// sleep) has run continuously since the attach, i.e. the attach is after the last wake.</summary>
        public AttachTime? AttachTimeFor(long ticks)
        {
            if (TickHz <= 0 || UptimeNowSec <= 0 || ticks <= 0) return null;
            var sessionSec = ticks / TickHz;
            if (sessionSec > UptimeNowSec) return null;
            var utc = NowUtc - TimeSpan.FromSeconds(UptimeNowSec - sessionSec);
            // Uptime at the last wake = uptime now minus wall time elapsed since the wake.
            var exact = WakeKnown && (LastWakeUtc is null || sessionSec >= UptimeNowSec - (NowUtc - LastWakeUtc.Value).TotalSeconds - 1);
            return new AttachTime(utc, exact);
        }
    }

    private static class MacNative
    {
        [System.Runtime.InteropServices.DllImport("libSystem.dylib", EntryPoint = "clock_gettime_nsec_np")]
        private static extern ulong ClockNs(uint clockId);

        [System.Runtime.InteropServices.DllImport("libSystem.dylib", EntryPoint = "sysctlbyname")]
        private static extern int Sysctl([System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.LPStr)] string name,
            byte[]? oldp, ref nuint oldlen, IntPtr newp, nuint newlen);

        public static ulong UptimeRawNs() => ClockNs(8); // CLOCK_UPTIME_RAW: no tick during sleep, same base as mach_absolute_time

        private static byte[]? Raw(string name)
        {
            try
            {
                nuint len = 0;
                if (Sysctl(name, null, ref len, IntPtr.Zero, 0) != 0 || len == 0 || len > 64) return null;
                var buf = new byte[len];
                return Sysctl(name, buf, ref len, IntPtr.Zero, 0) == 0 ? buf : null;
            }
            catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException) { return null; }
        }

        public static ulong? SysctlU64(string name) =>
            Raw(name) is { Length: 8 } b ? BitConverter.ToUInt64(b) : Raw(name) is { Length: 4 } c ? BitConverter.ToUInt32(c) : null;

        /// <summary>kern.waketime is a struct timeval; sec==0 means the Mac has not slept since boot.</summary>
        public static DateTime? WakeTimeUtc(out bool known)
        {
            known = false;
            if (Raw("kern.waketime") is not { Length: >= 12 } b) return null;
            known = true;
            var sec = BitConverter.ToInt64(b, 0);
            return sec <= 0 ? null : DateTimeOffset.FromUnixTimeSeconds(sec).UtcDateTime.AddTicks(BitConverter.ToInt32(b, 8) * 10L);
        }
    }

    internal sealed record LeadDevice(string Label, long WholeSize, IReadOnlyList<(string Name, long Size, DateTime? Created)> Volumes);

    private static bool Within1Pct(long a, long b) => b > 0 && Math.Abs(a - b) <= b / 100.0;

    /// <summary>A lead (never proof) that a detached volume lived on an attached physical device; null when no rule fires.</summary>
    internal static string? PossiblySame(long size, DateTime? created, IReadOnlyList<LeadDevice> devices)
    {
        var parts = new List<string>();
        foreach (var d in devices.Where(d => size <= d.WholeSize))
        {
            string? reason = null;
            if (Within1Pct(size, d.WholeSize))
                reason = $"capacity matches the device's whole-disk size ({HardwareText.DescribeCapacity(size)} vs {HardwareText.DescribeCapacity(d.WholeSize)})";
            else if (d.Volumes.FirstOrDefault(v => Within1Pct(size, v.Size)) is { Size: > 0 } sv)
                reason = $"capacity matches its current {sv.Name} volume ({HardwareText.DescribeCapacity(size)} vs {HardwareText.DescribeCapacity(sv.Size)})";
            else if (created is { } c && d.Volumes.FirstOrDefault(v => v.Created is { } vc && Math.Abs((vc - c).TotalHours) <= 24) is { Created: { } vcr } cv)
                reason = $"created within 24 h of its current {cv.Name} volume ({Iso(c)} vs {Iso(vcr)})";
            if (reason is not null)
                parts.Add($"Possibly {d.Label} — {reason}; not proven: macOS keeps no serial for unplugged volumes");
        }
        return parts.Count > 0 ? string.Join(" | ", parts) : null;
    }

    private static string WholeDisk(string bsd)
    {
        var m = System.Text.RegularExpressions.Regex.Match(bsd, @"^disk\d+");
        return m.Success ? m.Value : bsd;
    }

    internal static string Iso(DateTime utc) => utc.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'");

    internal sealed class TimeStats { public int Exact, SleptFallback, NoTime; }

    private static void ApplyAttached(UsbRow row, AttachedVolume vol, AttachedUsb? hw, MacClock clock, TimeStats stats, Action<string> log)
    {
        row.F["attached_now"] = "yes";
        row.F["mount_point"] = vol.Mount;
        row.F["filesystem"] = vol.FileSystem;
        row.F.TryAdd("capacity", Capacity(vol.Size));
        row.F["product"] = vol.Product ?? vol.Media;
        row.F.TryAdd("device_name", vol.Product ?? vol.Name);
        row.SizeBytes ??= vol.Size;
        if (hw is not null)
        {
            ApplyUsb(row, hw);
            row.Hw = hw;
            var label = string.Join(' ', new[] { hw.Vendor, hw.Name }.Where(x => !string.IsNullOrWhiteSpace(x)));
            if (hw.Serial is { Length: > 0 } sn)
                row.F["physical_device"] = $"{(label.Length > 0 ? label : "USB device")} (serial {sn})";
        }

        var note = new System.Text.StringBuilder();
        note.Append("Currently attached: the live storage map confirms this volume UUID is mounted right now")
            .Append(hw is null ? ", but no USB device registry node matched, so serial number and vendor/product ID are unavailable." : ".");

        string? last = null;
        AttachTime? at = hw?.SessionTicks is { } ticks ? clock.AttachTimeFor(ticks) : null;
        if (at is { Exact: true } ex)
        {
            last = Iso(ex.Utc);
            row.F["connect_times"] = last;
            stats.Exact++;
            note.Append($" Connect time {last} is exact: the USB host controller's enumeration sessionID ({hw!.SessionTicks} mach ticks) " +
                        $"converted with hw.tbfrequency to seconds of uptime and subtracted from now; kern.waketime shows no sleep since attach.");
        }
        else
        {
            // Finder's DateLastSeen and the fseventsd-uuid birth are not this attach's time, so an attached row without an exact time has none.
            stats.NoTime++;
            if (at is { } approx)
            {
                stats.SleptFallback++;
                note.Append($" The USB sessionID converts to {Iso(approx.Utc)}, but the Mac slept since the device attached, so that is only an " +
                            "upper bound on the attach time and is not used as last_connected.");
            }
        }
        if (last is not null) row.F["last_connected"] = last;
        if (row.LastSeen is { } s2 && at is { Exact: true })
            note.Append($" Finder DateLastSeen {Iso(s2)} corroborates.");
        log($"USB Device History: attach-time note for the drive mounted at {vol.Mount} (volume UUID {vol.Uuid}, {vol.Bsd}): {note}");
    }


    private static void ApplyUsb(UsbRow row, AttachedUsb n)
    {
        row.F["device_name"] ??= n.Name;
        row.F["product"] = n.Name ?? row.F.GetValueOrDefault("product");
        row.F["vendor"] = n.Vendor;
        row.F["vendor_id"] = n.VendorId;
        row.F["product_id"] = n.ProductId;
        row.F["serial_number"] = n.Serial;
        row.F["revision"] = n.Revision;
    }

    private static string? Capacity(long? bytes) => bytes is > 0 ? HardwareText.DescribeCapacity(bytes.Value) : null;

    private static Fact ToFact(string moduleId, UsbRow r)
    {
        var f = new Dictionary<string, string?>(r.F.Where(kv => !string.IsNullOrWhiteSpace(kv.Value)), StringComparer.Ordinal);
        if (r.Users.Count > 0) f["users"] = string.Join("; ", r.Users);
        // volume_name is the one name column; the others appear only when they add information.
        if (f.TryGetValue("volume_name", out var vn))
        {
            if (string.Equals(f.GetValueOrDefault("device_name"), vn, StringComparison.OrdinalIgnoreCase)) f.Remove("device_name");
            if (f.GetValueOrDefault("mount_point") == VolumesRoot + vn) f.Remove("mount_point");
        }
        return new Fact(moduleId, UsbSub, FactClassification.SystemContextMetric, UsbColumns.Ordered(f));
    }

    internal readonly record struct VolumeCounts(int Persistent, int DiskImage, int Internal, int Network, int NotVolume);

    // Finder's FavoriteVolumes lists every volume mounted for this user, including long-unplugged USB media.
    private static VolumeCounts CollectVolumeHistory(
        string moduleId, CollectionContext context, List<UsbRow> rows, Dictionary<string, UsbRow> byUuid)
    {
        var byName = new Dictionary<string, UsbRow>(StringComparer.Ordinal);
        int diskImages = 0, internalVolumes = 0, network = 0, notVolume = 0, persistent = 0;

        foreach (var home in BrowserHomes.ResolveHomeDirectories(moduleId, context))
        {
            var sflDir = Path.Combine(home, "Library", "Application Support", "com.apple.sharedfilelist");
            if (!Directory.Exists(sflDir))
                continue;
            var user = Path.GetFileName(home);

            string[] files;
            try
            {
                files = Directory.GetFiles(sflDir, "com.apple.LSSharedFileList.FavoriteVolumes.sfl*");
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"USB Device History: could not list the folder '{sflDir}'. The error was {ex.GetType().Name}; external-media history is skipped for this user.");
                continue;
            }

            foreach (var file in files)
            {
                try
                {
                    using var stream = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                    var bytes = BoundedFileReader.ReadAllBytesCapped(stream);
                    var items = AppleBookmark.ReadItems(bytes, out var overBudget);
                    if (overBudget)
                        context.Footprint.Record(FootprintKind.Other, moduleId,
                            $"USB Device History: '{file}' was only partly read. This keyed archive exceeded the parse work budget (crafted or corrupt); per-item dates were skipped and bookmark blobs were read by the plain scan instead.");
                    if (items.Count == 0)
                        items = AppleBookmark.EnumerateBlobs(bytes).Select(b => new AppleBookmark.Item(b, null)).ToList();
                    foreach (var item in items)
                    {
                        var blob = item.Blob;
                        var target = AppleBookmark.TryReadTarget(blob);
                        var vol = AppleBookmark.TryReadVolume(blob);
                        if (target is null || !target.Path.StartsWith(VolumesRoot, StringComparison.Ordinal))
                        {
                            if (target is not null) notVolume++;
                            continue;
                        }
                        if (target.ImageBacked || vol is { DiskImage: true }) { diskImages++; continue; }
                        if (vol is { Internal: true }) { internalVolumes++; continue; }
                        if (vol is { HasFlags: true, Local: false }) { network++; continue; }

                        var slash = target.Path.IndexOf('/', VolumesRoot.Length);
                        var mountPoint = slash < 0 ? target.Path : target.Path[..slash];
                        var name = vol?.Name ?? mountPoint[VolumesRoot.Length..];
                        if (name.Length == 0)
                            continue;

                        var uuid = vol?.Uuid;
                        UsbRow? row = null;
                        if (uuid is not null) byUuid.TryGetValue(uuid, out row);
                        else byName.TryGetValue(name, out row);
                        if (row is null)
                        {
                            if (rows.Count >= MaxVolumeHistoryEntries)
                                continue;
                            row = new UsbRow();
                            row.F["attached_now"] = "no";
                            row.F["volume_name"] = name;
                            row.F["device_name"] = name;
                            row.F["mount_point"] = mountPoint;
                            row.F["volume_guid"] = uuid;
                            row.F["capacity"] = Capacity(vol?.Size);
                            row.SizeBytes = vol?.Size;
                            row.CreatedUtc = vol?.CreatedUtc;
                            row.F["volume_created"] = vol?.CreatedUtc is { } cu ? Iso(cu) : null;
                            rows.Add(row);
                            persistent++;
                            if (uuid is not null) byUuid[uuid] = row; else byName[name] = row;
                        }
                        row.Users.Add(user);
                        if (item.LastSeenUtc is { } seen && (row.LastSeen is null || seen > row.LastSeen))
                            row.LastSeen = seen;
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
                {
                    context.Footprint.Record(FootprintKind.Other, moduleId,
                        $"USB Device History: could not read '{file}'. Reading failed ({ex.GetType().Name}); skipped.");
                }
            }
        }
        return new VolumeCounts(persistent, diskImages, internalVolumes, network, notVolume);
    }


    private static async Task<IReadOnlyList<AttachedVolume>> ReadAttachedVolumesAsync(
        string moduleId, CollectionContext context, CancellationToken ct)
    {
        var list = new List<AttachedVolume>();
        var (exitCode, stdOut, _) = await ProcessRunner.RunAsync(
            "/usr/sbin/system_profiler", new[] { "SPStorageDataType", "-json" },
            moduleId, UsbSub, context.Footprint, ct, DefaultTimeout);
        if (exitCode != 0 || string.IsNullOrWhiteSpace(stdOut))
            return list;
        using var doc = JsonDocument.Parse(stdOut);
        if (!doc.RootElement.TryGetProperty("SPStorageDataType", out var volumes))
            return list;
        foreach (var v in volumes.EnumerateArray())
        {
            string? protocol = null, product = null, media = null;
            if (v.TryGetProperty("physical_drive", out var drive))
            {
                protocol = GetString(drive, "protocol");
                product = GetString(drive, "device_name");
                media = GetString(drive, "media_name");
            }
            long? size = v.TryGetProperty("size_in_bytes", out var s) && s.ValueKind == JsonValueKind.Number ? s.GetInt64() : null;
            list.Add(new AttachedVolume(GetString(v, "bsd_name"), GetString(v, "mount_point"), GetString(v, "_name"),
                GetString(v, "volume_uuid"), GetString(v, "file_system"), size, protocol, product, media));
        }
        return list;
    }

    // ioreg's IOService plane keeps serial/VID/PID where SPUSBDataType is empty (macOS 27); the device's descendant IOMedia carries the BSD name.
    private static async Task<IReadOnlyList<AttachedUsb>> ReadIoregUsbAsync(
        string moduleId, CollectionContext context, CancellationToken ct)
    {
        var list = new List<AttachedUsb>();
        var (exitCode, stdOut, _) = await ProcessRunner.RunAsync(
            "/usr/sbin/ioreg", new[] { "-r", "-c", "IOUSBHostDevice", "-l", "-w0", "-a" },
            moduleId, UsbSub, context.Footprint, ct, DefaultTimeout);
        if (exitCode != 0 || string.IsNullOrWhiteSpace(stdOut))
            return list;
        try
        {
            // Devices behind a hub or dock are IOUSBHostDevice children of the hub's node, so walk the whole tree once.
            var seen = new HashSet<object>(ReferenceEqualityComparer.Instance);
            var stack = new Stack<(Dictionary<string, object?> Node, int Depth)>();
            if (PlistReader.ParseAny(Encoding.UTF8.GetBytes(stdOut)) is List<object?> roots)
                foreach (var d in roots.OfType<Dictionary<string, object?>>()) stack.Push((d, 0));
            while (stack.Count > 0 && list.Count < MaxVolumeHistoryEntries)
            {
                var (d, depth) = stack.Pop();
                if (!seen.Add(d) || depth > 64) continue;
                if (d.GetValueOrDefault("IOObjectClass") is null or "IOUSBHostDevice" && IoregUsbDevice(d) is { } dev
                    && !list.Any(x => x.SessionTicks is not null && x.SessionTicks == dev.SessionTicks && x.VendorId == dev.VendorId))
                    list.Add(dev);
                if (d.GetValueOrDefault("IORegistryEntryChildren") is List<object?> kids)
                    foreach (var k in kids.OfType<Dictionary<string, object?>>()) stack.Push((k, depth + 1));
            }
        }
        catch (Exception ex) when (ex is System.Xml.XmlException or InvalidDataException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"USB Device History: the attached USB device list could not be read. The ioreg IOUSBHostDevice output could not be parsed ({ex.GetType().Name}); SPUSBDataType is used instead.");
        }
        return list;
    }

    internal static AttachedUsb? IoregUsbDevice(Dictionary<string, object?> d)
    {
        if (!d.TryGetValue("idVendor", out var v) || v is not long vid)
            return null;
        var disks = new List<string>();
        var wholeSizes = new List<long>();
        CollectBsdNames(d, disks, wholeSizes, 0);
        var pid = d.GetValueOrDefault("idProduct") as long?;
        var bcd = d.GetValueOrDefault("bcdDevice") as long?;
        return new AttachedUsb(d.GetValueOrDefault("USB Product Name") as string, d.GetValueOrDefault("USB Vendor Name") as string,
            $"0x{vid:X4}", pid is { } p ? $"0x{p:X4}" : null, d.GetValueOrDefault("USB Serial Number") as string,
            bcd is { } b ? $"{b >> 8:X}.{b & 0xFF:X2}" : null, disks.Count > 0, disks.Distinct().ToList(),
            d.GetValueOrDefault("sessionID") as long?, wholeSizes.Count > 0 ? wholeSizes.Max() : null);
    }

    private static void CollectBsdNames(Dictionary<string, object?> node, List<string> disks, List<long> wholeSizes, int depth)
    {
        if (depth > 64 || !node.TryGetValue("IORegistryEntryChildren", out var c) || c is not List<object?> kids)
            return;
        foreach (var k in kids.OfType<Dictionary<string, object?>>())
        {
            if (k.GetValueOrDefault("IOObjectClass") as string == "IOUSBHostDevice")
                continue; // a downstream hub child is its own device
            if (k.GetValueOrDefault("BSD Name") is string bsd)
                disks.Add(WholeDisk(bsd));
            if (k.GetValueOrDefault("Whole") is true && k.GetValueOrDefault("Size") is long ws && ws > 0)
                wholeSizes.Add(ws); // IOMedia Whole=Yes is the physical disk, not a partition
            CollectBsdNames(k, disks, wholeSizes, depth + 1);
        }
    }

    private static async Task<IReadOnlyList<AttachedUsb>> ReadSpUsbAsync(
        string moduleId, CollectionContext context, CancellationToken ct)
    {
        var list = new List<AttachedUsb>();
        var (exitCode, stdOut, _) = await ProcessRunner.RunAsync(
            "/usr/sbin/system_profiler", new[] { "SPUSBDataType", "-json" },
            moduleId, UsbSub, context.Footprint, ct, DefaultTimeout);
        if (exitCode != 0 || string.IsNullOrWhiteSpace(stdOut))
            return list;
        using var doc = JsonDocument.Parse(stdOut);
        if (doc.RootElement.TryGetProperty("SPUSBDataType", out var buses))
            foreach (var bus in buses.EnumerateArray())
                WalkUsbNode(bus, list);
        return list;
    }

    private static void WalkUsbNode(JsonElement node, List<AttachedUsb> list)
    {
        var hasIdentity = node.TryGetProperty("serial_num", out _)
            || node.TryGetProperty("vendor_id", out _)
            || node.TryGetProperty("manufacturer", out _);

        if (hasIdentity)
        {
            var disks = new List<string>();
            if (GetString(node, "bsd_name") is { } b) disks.Add(WholeDisk(b));
            if (node.TryGetProperty("Media", out var media) && media.ValueKind == JsonValueKind.Array)
                foreach (var m in media.EnumerateArray())
                    if (GetString(m, "bsd_name") is { } mb) disks.Add(WholeDisk(mb));
            list.Add(new AttachedUsb(GetString(node, "_name"), GetString(node, "manufacturer"),
                GetString(node, "vendor_id"), GetString(node, "product_id"), GetString(node, "serial_num"),
                GetString(node, "bcd_device"), disks.Count > 0 || node.TryGetProperty("Media", out _), disks));
        }

        if (node.TryGetProperty("_items", out var children))
            foreach (var child in children.EnumerateArray())
                WalkUsbNode(child, list);
    }

    // ---- Recently logged-on users (login records via `last`, read-only) --------------------
    // Volume guard only. `last` output on macOS is bounded by ASL retention (a few hundred rows
    // on a workstation); this exists so a long-lived server cannot balloon the fact set.
    private const int MaxLoginRecords = 5000;

    // A sub-minute session is an open-and-close inside the same reporting minute — launchd/Terminal
    // machinery, not a person typing. Three or more on the same tty on the same day are rolled into
    // one summary row so the exhibit stays readable (the originals are kept, never dropped).
    private static readonly TimeSpan SubMinuteSession = TimeSpan.FromMinutes(1);
    private const int MinSessionsToGroup = 3;

    /// <summary>One parsed row of `last` output. Times are local-host times, as `last` prints them.</summary>
    internal sealed record LoginSession(
        string User, string Line, string? Host, DateTime? LoginLocal,
        DateTime? LogoutLocal, TimeSpan? Duration, string EndState, string Raw);

    private static async Task<IReadOnlyList<Fact>> CollectLoggedOnUsersAsync(string moduleId, CollectionContext context, CancellationToken ct)
    {
        context.Footprint.Record(FootprintKind.Other, moduleId,
            "Recently Logged-On Users: the login records were read with the `last` command (read-only). It opens the utmpx/wtmp login records.");
        var (exitCode, stdOut, _) = await ProcessRunner.RunAsync(
            "/usr/bin/last", Array.Empty<string>(),
            moduleId, "Recently Logged-On Users", context.Footprint, ct, DefaultTimeout,
            environment: new Dictionary<string, string> { ["LC_ALL"] = "C", ["LANG"] = "C" }); // fixed C locale keeps the date layout stable
        if (exitCode != 0 || string.IsNullOrWhiteSpace(stdOut))
            return Array.Empty<Fact>();

        var sessions = ParseLastOutput(stdOut, DateTime.Now, out var unparsed, out var truncated);

        // Group key = user + tty + local calendar day, so a burst of sub-minute sessions collapses
        // per day rather than across the whole retention window.
        var groups = sessions
            .Select((s, i) => (Session: s, Index: i))
            .Where(x => x.Session.Duration is { } d && d < SubMinuteSession)
            .GroupBy(x => (x.Session.User, x.Session.Line, x.Session.LoginLocal?.Date))
            .Where(g => g.Count() >= MinSessionsToGroup)
            .ToDictionary(g => g.Key, g => g.ToList());
        var groupedIndexes = groups.Values.SelectMany(g => g.Select(x => x.Index)).ToHashSet();
        var groupEmitted = new HashSet<(string, string, DateTime?)>();

        var facts = new List<Fact>();
        for (var i = 0; i < sessions.Count; i++)
        {
            var s = sessions[i];
            var key = (s.User, s.Line, s.LoginLocal?.Date);

            // The summary row goes in immediately before the first member it summarises, so the two
            // read together when the noise toggle is switched on.
            if (groupedIndexes.Contains(i) && groupEmitted.Add(key))
                facts.Add(GroupedLoginFact(moduleId, groups[key].Select(x => x.Session).ToList()));

            var fields = LoginFields(s);
            if (groupedIndexes.Contains(i))
            {
                fields[Analyzers.NoiseClassifier.NoiseClassField] = Analyzers.NoiseClassifier.ClassSystemChurn;
                fields[Analyzers.NoiseClassifier.NoiseReasonField] =
                    $"Sub-minute {s.Line} session: opened and closed within the same minute. " +
                    "Summarised in the grouped " +
                    $"row for {s.Line} on {s.LoginLocal:yyyy-MM-dd}. This record is unchanged " +
                    "here and is in facts.json in full.";
            }
            facts.Add(new Fact(moduleId, "Recently Logged-On Users", FactClassification.SystemContextMetric, fields));
        }

        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"Recently Logged-On Users: read {sessions.Count} login {(sessions.Count == 1 ? "record" : "records")} with `last`" +
(unparsed > 0 ? $" ({unparsed} line(s) in an unrecognised format kept as raw text)" : "") +
(truncated ? $"; output was limited to {MaxLoginRecords} record(s) and older records were not read" : "; the full retained history was read") +
$". {groupedIndexes.Count} sub-minute session(s) in {groups.Count} burst(s) are summarised by a grouped row; none were removed. " +
"`last` prints no year, so each year is inferred by walking the newest-first output back from the scan clock; a gap of more than 12 months between two records dates the older one a year late.");

        return facts;
    }

    private static Dictionary<string, string?> LoginFields(LoginSession s) => new()
    {
        ["user"] = s.User,
        ["source_meaning"] = SourceMeaning(s),
        ["tty_or_source"] = s.Line,
        ["remote_host"] = s.Host,
        ["login_time_utc"] = s.LoginLocal is { } l ? ToUtc(l) : null,
        ["logout_time_utc"] = s.LogoutLocal is { } o ? ToUtc(o) : null,
        ["session_duration"] = s.Duration is { } d ? HumanDuration(d) : null,
        ["session_end"] = s.EndState,
        ["raw_entry"] = s.Raw,
    };

    private static Fact GroupedLoginFact(string moduleId, IReadOnlyList<LoginSession> members)
    {
        var first = members[^1]; // `last` prints newest first, so the last member is the earliest.
        var lastOne = members[0];
        var sample = members[0];
        return new Fact(moduleId, "Recently Logged-On Users", FactClassification.SystemContextMetric,
            new Dictionary<string, string?>
            {
                ["user"] = sample.User,
                ["source_meaning"] = SourceMeaning(sample),
                ["tty_or_source"] = sample.Line,
                ["remote_host"] = sample.Host,
                ["login_time_utc"] = first.LoginLocal is { } fl ? ToUtc(fl) : null,
                ["logout_time_utc"] = (lastOne.LogoutLocal ?? lastOne.LoginLocal) is { } lo ? ToUtc(lo) : null,
                ["session_duration"] = $"{members.Count} sessions, each under 1 min",
                ["session_end"] = "grouped summary",
                ["raw_entry"] =
                    $"{sample.User} opened {members.Count} sub-minute {sample.Line} sessions between " +
                    $"{first.LoginLocal:HH:mm} and {lastOne.LoginLocal:HH:mm} on {first.LoginLocal:yyyy-MM-dd} " +
                    "(host local time). The individual records are in this table and in facts.json in full.",
            });
    }

    /// <summary>Plain-English reading of the tty/source column, for a non-technical reader.</summary>
    private static string SourceMeaning(LoginSession s)
    {
        if (string.Equals(s.User, "reboot", StringComparison.Ordinal)) return "System startup";
        if (string.Equals(s.User, "shutdown", StringComparison.Ordinal)) return "System shutdown";
        if (!string.IsNullOrEmpty(s.Host)) return "Remote login (network)";
        if (s.Line.StartsWith("console", StringComparison.Ordinal)) return "Desktop login (GUI)";
        if (s.Line.StartsWith("tty", StringComparison.Ordinal)) return "Terminal window";
        return "Other";
    }

    private static string ToUtc(DateTime local) =>
        DateTime.SpecifyKind(local, DateTimeKind.Local).ToUniversalTime().ToString("o");

    private static string HumanDuration(TimeSpan d)
    {
        if (d < SubMinuteSession) return "under 1 min";
        if (d.TotalHours < 1) return $"{(int)d.TotalMinutes}m";
        if (d.TotalDays < 1) return $"{(int)d.TotalHours}h {d.Minutes:00}m";
        return $"{(int)d.TotalDays}d {d.Hours:00}h";
    }

    private static readonly string[] DayNames = { "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat" };
    private static readonly string[] MonthNames = { "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec" };

    /// <summary>
    /// Parses `last` output into structured sessions. `last` prints "Dow Mon DD HH:MM" with NO year,
    /// so the year is recovered by walking the newest-first output backwards from <paramref name="nowLocal"/>
    /// and rolling the year back each time the month jumps forward.
    /// ponytail: a gap longer than 12 months between two consecutive records dates the older one a
    /// year late — the text carries nothing to detect that; parse the binary records if it ever matters.
    /// </summary>
    internal static IReadOnlyList<LoginSession> ParseLastOutput(string stdOut, DateTime nowLocal, out int unparsed, out bool truncated)
    {
        unparsed = 0;
        var sessions = new List<LoginSession>();
        var lines = stdOut.Split('\n');
        truncated = false;
        var year = nowLocal.Year;
        DateTime? previous = null;

        foreach (var raw in lines)
        {
            var trimmed = raw.Trim();
            if (trimmed.Length == 0 || trimmed.StartsWith("wtmp begins", StringComparison.Ordinal))
                continue;
            if (sessions.Count >= MaxLoginRecords) { truncated = true; break; }

            var tokens = trimmed.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            var d = IndexOfDate(tokens);
            if (d < 2 || !TryReadDate(tokens, d, out var month, out var day, out var hour, out var minute))
            {
                unparsed++;
                sessions.Add(new LoginSession(tokens.Length > 0 ? tokens[0] : "", tokens.Length > 1 ? tokens[1] : "",
                    null, null, null, null, "unrecognised record format", trimmed));
                continue;
            }

            // Descending walk: any date that reads as LATER than the one above it has wrapped a year.
            DateTime login;
            while (true)
            {
                login = SafeDate(year, month, day, hour, minute);
                if (previous is { } p ? login <= p : login <= nowLocal.AddDays(1)) break;
                year--;
            }
            previous = login;

            var user = tokens[0];
            var line = tokens[1];
            var host = d > 2 ? tokens[2] : null;
            var (duration, endState) = ReadSessionEnd(tokens, d + 4);
            sessions.Add(new LoginSession(user, line, host, login,
                duration is { } dur && endState != "still logged in" ? login + dur : null,
                duration, endState, trimmed));
        }

        return sessions;
    }

    // Guards a malformed day-of-month (e.g. "Feb 31") rather than throwing out the whole record.
    private static DateTime SafeDate(int year, int month, int day, int hour, int minute) =>
        day > DateTime.DaysInMonth(year, month)
            ? new DateTime(year, month, DateTime.DaysInMonth(year, month), hour, minute, 0, DateTimeKind.Unspecified)
            : new DateTime(year, month, day, hour, minute, 0, DateTimeKind.Unspecified);

    /// <summary>Index of the "Dow Mon DD HH:MM" run, which is where the leading user/tty/host columns end.</summary>
    private static int IndexOfDate(string[] tokens)
    {
        for (var i = 2; i + 3 < tokens.Length; i++)
            if (Array.IndexOf(DayNames, tokens[i]) >= 0
                && (Array.IndexOf(MonthNames, tokens[i + 1]) >= 0 || Array.IndexOf(MonthNames, tokens[i + 2]) >= 0))
                return i; // accepts "Mon Nov 23" and "Mon 23 Nov"
        return -1;
    }

    private static bool TryReadDate(string[] tokens, int d, out int month, out int day, out int hour, out int minute)
    {
        month = day = hour = minute = 0;
        if (d + 3 >= tokens.Length) return false;
        var dayFirst = Array.IndexOf(MonthNames, tokens[d + 2]) >= 0;
        month = Array.IndexOf(MonthNames, tokens[dayFirst ? d + 2 : d + 1]) + 1;
        if (month == 0 || !int.TryParse(tokens[dayFirst ? d + 1 : d + 2], out day) || day is < 1 or > 31) return false;
        var hm = tokens[d + 3].Split(':');
        return hm.Length == 2 && int.TryParse(hm[0], out hour) && int.TryParse(hm[1], out minute)
               && hour is >= 0 and < 24 && minute is >= 0 and < 60;
    }

    /// <summary>Reads the tail after the login date: "still logged in", "- HH:MM (dur)", "- shutdown (dur)", or nothing.</summary>
    private static (TimeSpan? Duration, string EndState) ReadSessionEnd(string[] tokens, int start)
    {
        if (start >= tokens.Length) return (null, "n/a (system event)");
        var tail = tokens[start..];
        if (tail[0] != "-") return (null, "still logged in");

        var duration = tail.Length > 2 ? ParseDuration(tail[^1]) : null;
        var endState = tail.Length > 1 && tail[1] switch { "shutdown" => true, "crash" => true, "down" => true, _ => false }
            ? $"ended by {tail[1]}"
            : "logged out";
        return (duration, endState);
    }

    /// <summary>`last` durations read "(HH:MM)" or "(DD+HH:MM)".</summary>
    private static TimeSpan? ParseDuration(string token)
    {
        var text = token.Trim('(', ')');
        var days = 0;
        var plus = text.IndexOf('+');
        if (plus > 0)
        {
            if (!int.TryParse(text[..plus], out days)) return null;
            text = text[(plus + 1)..];
        }
        var hm = text.Split(':');
        if (hm.Length != 2 || !int.TryParse(hm[0], out var h) || !int.TryParse(hm[1], out var m)) return null;
        return new TimeSpan(days, h, m, 0);
    }

    // ---- Installed applications ------------------------------------------------------------
    private static async Task<IReadOnlyList<Fact>> CollectInstalledApplicationsAsync(string moduleId, CollectionContext context, CancellationToken ct)
    {
        context.Footprint.Record(FootprintKind.Other, moduleId,
            "Installed Applications: the app list was read with `system_profiler SPApplicationsDataType`. It reads each bundle's Info.plist and checks its code signature in /Applications; this may update file access times and add Unified Log entries.");
        var (exitCode, stdOut, _) = await ProcessRunner.RunAsync(
            "/usr/sbin/system_profiler", new[] { "SPApplicationsDataType", "-json" },
            moduleId, "Installed Applications", context.Footprint, ct, InstalledAppsTimeout);
        var facts = new List<Fact>();
        var dropped = 0;
        using var doc = JsonDocument.Parse(exitCode != 0 || string.IsNullOrWhiteSpace(stdOut) ? "{}" : stdOut);
        if (doc.RootElement.TryGetProperty("SPApplicationsDataType", out var apps))
            foreach (var app in apps.EnumerateArray())
            {
                var path = GetString(app, "path");
                var version = GetString(app, "version");
                if (!IsUserInstalledApp(path) || string.IsNullOrWhiteSpace(version))
                {
                    dropped++;
                    continue;
                }
                facts.Add(new Fact(moduleId, "Installed Applications", FactClassification.SystemContextMetric,
                    new Dictionary<string, string?>
                    {
                        ["name"] = GetString(app, "_name"),
                        ["version"] = version,
                        ["obtained_from"] = GetString(app, "obtained_from"),
                        ["last_modified"] = GetString(app, "lastModified") ?? GetString(app, "last_modified"),
                        ["install_location"] = path,
                    }));
            }

        // system_profiler leaves out apps on a volume with Spotlight indexing off, so the app folders are read as well.
        var listed = facts.Select(f => f.Fields["install_location"]!).ToHashSet(StringComparer.Ordinal);
        var roots = BrowserHomes.ResolveHomeDirectories(moduleId, context)
            .SelectMany(h => new[] { Path.Combine(h, "Applications"), Path.Combine(h, "Downloads") }).Prepend("/Applications");
        var direct = ReadAppBundles(roots, moduleId, ct).Where(f => listed.Add(f.Fields["install_location"]!)).ToList();
        facts.AddRange(direct);
        if (direct.Count > 0)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"Installed Applications: {direct.Count} of the reported applications were missing from the system_profiler list and were read from their own Info.plist in the application and download folders. " +
                "macOS can leave applications out of that list when Spotlight indexing is off. Where these applications were obtained from is not recorded.");

        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"Installed Applications: {facts.Count} {(facts.Count == 1 ? "application" : "applications")} reported, {dropped} excluded as system activity. " +
"Excluded: bundles under /System, /Library, /usr and /private (helpers, embedded agents, Xcode tools) and bundles with no version string (uninstaller stubs and cloud placeholders). " +
"Only bundles under /Applications, a user's ~/Applications or a download folder are reported.");

        return facts;
    }

    /// <summary>App bundles up to two folders below each root, from their own Info.plist (no child process).</summary>
    internal static IEnumerable<Fact> ReadAppBundles(IEnumerable<string> roots, string moduleId, CancellationToken ct)
    {
        var options = new EnumerationOptions { IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint };
        var pending = new Stack<(string Dir, int Depth)>(roots.Where(Directory.Exists).Select(r => (r, 0)));
        while (pending.TryPop(out var next))
        {
            string[] children;
            try { children = Directory.GetDirectories(next.Dir, "*", options); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { continue; }
            foreach (var dir in children)
            {
                ct.ThrowIfCancellationRequested();
                if (!dir.EndsWith(".app", StringComparison.OrdinalIgnoreCase))
                {
                    if (next.Depth < 2) pending.Push((dir, next.Depth + 1));
                    continue;
                }
                Fact? fact = null;
                try
                {
                    using var s = ReadOnlyOpen.Open(Path.Combine(dir, "Contents", "Info.plist"));
                    if (PlistReader.ParseAny(BoundedFileReader.ReadAllBytesCapped(s, 4 * 1024 * 1024)) is IDictionary<string, object?> p
                        && (p.TryGetValue("CFBundleShortVersionString", out var v) || p.TryGetValue("CFBundleVersion", out v))
                        && v is string { Length: > 0 } version)
                        fact = new Fact(moduleId, "Installed Applications", FactClassification.SystemContextMetric,
                            new Dictionary<string, string?>
                            {
                                ["name"] = Path.GetFileNameWithoutExtension(dir),
                                ["version"] = version,
                                ["obtained_from"] = null,
                                ["last_modified"] = Directory.GetLastWriteTimeUtc(dir).ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture),
                                ["install_location"] = dir,
                            });
                }
                catch (Exception ex) when (ex is not (OperationCanceledException or OutOfMemoryException)) { }   // one unreadable bundle never stops the list
                if (fact is not null) yield return fact;
            }
        }
    }

    /// <summary>True for a bundle a person actually installed. /System, /Library, /usr and /private hold
    /// OS and vendor plumbing (CoreServices, frameworks, helper agents) — noise, not installed software.</summary>
    private static bool IsUserInstalledApp(string? path)
    {
        if (string.IsNullOrEmpty(path))
            return false;
        if (path.StartsWith("/System/", StringComparison.Ordinal)
            || path.StartsWith("/Library/", StringComparison.Ordinal)
            || path.StartsWith("/usr/", StringComparison.Ordinal)
            || path.StartsWith("/private/", StringComparison.Ordinal))
            return false;
        // Covers /Applications, ~/Applications, and any Downloads folder (incl. cloud-synced ones).
        return path.Contains("/Applications/", StringComparison.Ordinal)
            || path.Contains("/Downloads/", StringComparison.Ordinal);
    }

    // ---- Mapped network drives (mounted network filesystems) ------------------------------
    private static readonly string[] NetworkFsTypes = { "smbfs", "afpfs", "nfs", "cifs", "webdav" };

    private static async Task<IReadOnlyList<Fact>> CollectMappedDrivesAsync(string moduleId, CollectionContext context, CancellationToken ct)
    {
        var (exitCode, stdOut, _) = await ProcessRunner.RunAsync(
            "/sbin/mount", Array.Empty<string>(),
            moduleId, "Mapped Network Drives", context.Footprint, ct, DefaultTimeout);
        if (exitCode != 0 || string.IsNullOrWhiteSpace(stdOut))
            return Array.Empty<Fact>();

        var facts = new List<Fact>();
        foreach (var line in stdOut.Split('\n'))
        {
            var trimmed = line.Trim();
            var onIdx = trimmed.IndexOf(" on ", StringComparison.Ordinal);
            var parenIdx = trimmed.IndexOf(" (", StringComparison.Ordinal);
            if (onIdx < 0 || parenIdx < onIdx)
                continue;

            var optionsBlock = trimmed.EndsWith(")", StringComparison.Ordinal)
                ? trimmed[(parenIdx + 2)..^1]
                : trimmed[(parenIdx + 2)..];
            var fsType = optionsBlock.Split(',')[0].Trim();
            if (!NetworkFsTypes.Contains(fsType, StringComparer.OrdinalIgnoreCase))
                continue;

            facts.Add(new Fact(moduleId, "Mapped Network Drives", FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["source"] = trimmed[..onIdx],
                    ["mount_point"] = trimmed[(onIdx + 4)..parenIdx],
                    ["fs_type"] = fsType,
                }));
        }

        return facts;
    }

    // ---- Saved Wi-Fi networks: history + elevation-gated cleartext passwords ---------------
    // ONE table, not three. An SSID list on its own says almost nothing; the password, when it was
    // first added, when it was last joined, whether the MACHINE auto-joined it or a PERSON chose it,
    // and which networks were in range alongside it are all attributes OF that network, so they are
    // columns on its row rather than separate sub-artifacts an investigator has to join by hand.
    private static async Task<IReadOnlyList<Fact>> CollectWifiNetworksAsync(string moduleId, CollectionContext context, CancellationToken ct)
    {
        var device = await GetWifiDeviceNameAsync(moduleId, context, ct);
        var preferred = new List<string>();
        if (device is not null)
        {
            var (exitCode, stdOut, _) = await ProcessRunner.RunAsync(
                "/usr/sbin/networksetup", new[] { "-listpreferredwirelessnetworks", device },
                moduleId, "Saved Wi-Fi Networks", context.Footprint, ct, DefaultTimeout);
            if (exitCode == 0 && !string.IsNullOrWhiteSpace(stdOut))
                foreach (var line in stdOut.Split('\n').Skip(1))
                {
                    // Strip ONLY the tab indent networksetup prints and the line ending. An SSID may
                    // legitimately begin or end with a space — this host has one ("Malik_1st floor ").
                    // A blanket Trim() rewrote that name, the rewritten name then failed to match the
                    // known-networks store, and the network appeared TWICE: once with history under
                    // the real name, once empty under the corrupted one.
                    var ssid = line.TrimEnd('\r', '\n').TrimStart('\t');
                    if (ssid.Length > 0)
                        preferred.Add(ssid);
                }
        }

        var history = ReadKnownNetworks(moduleId, context);

        var merged = MergeNetworks(preferred, history);
        var ssids = merged.Select(m => m.Ssid).ToList();

        var elevated = Environment.IsPrivilegedProcess;
        context.Footprint.Record(FootprintKind.Elevation, moduleId,
            $"Saved Wi-Fi Networks: read with {(elevated ? "elevated (root)" : "unprivileged")} access. " +
$"{preferred.Count} network(s) from `networksetup -listpreferredwirelessnetworks`, " +
$"{history.Count} from {MacWifiKnownNetworks.KnownNetworksPath}, {ssids.Count} distinct in total " +
"(the two sources are matched ignoring case and surrounding spaces; the store's exact spelling is shown where it has one).");

        var passwords = ReadWifiPasswords(moduleId, context, ssids, elevated);

        var facts = new List<Fact>();
        foreach (var (ssid, h) in merged)
        {
            facts.Add(new Fact(moduleId, "Saved Wi-Fi Networks", FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["ssid"] = ssid,
                    ["password"] = passwords.GetValueOrDefault(ssid),
                    ["security_type"] = h?.SecurityType,
                    ["bssid"] = h?.Bssid,
                    // Normalized cross-OS Wi-Fi timestamps (one schema on Windows/macOS/Linux).
                    // first_seen_utc = earliest evidence THIS device holds of the network. On macOS it
                    // is the earlier of AddedAt (record creation — e.g. 2022 for a long-known net) and
                    // the earliest retained join, so it stays <= last_connected even for a Cloud-Sync'd
                    // network whose AddedAt (sync time) post-dates the origin device's joins. "Seen"
                    // not "connected" because AddedAt is a record event, not a join. Windows fills the
                    // same column from DateCreated (a genuine first connect). Raw joins remain below.
                    ["first_seen_utc"] = Iso(h?.FirstSeenUtc),
                    ["last_connected_utc"] = Iso(h?.LastConnectedUtc),
                    ["connect_mode"] = h?.ConnectMode,
                    ["auto_joined_utc"] = Iso(h?.AutoJoinedUtc),
                    ["user_joined_utc"] = Iso(h?.UserJoinedUtc),
                    ["auto_join_disabled"] = Bool(h?.AutoJoinDisabled),
                    ["hidden_network"] = Bool(h?.Hidden),
                    ["networks_seen_alongside"] = h is { CollocatedSsids.Count: > 0 } ? string.Join(", ", h.CollocatedSsids) : null,
                    ["channels_seen"] = h is { Channels.Count: > 0 } ? string.Join(", ", h.Channels) : null,
                    ["channel_observations"] = h is { ChannelObservations: > 0 } ? h.ChannelObservations.ToString() : null,
                    ["how_it_was_added"] = h?.AddReason,
                    ["interface"] = device,
                }));
        }

        return facts;
    }

    /// <summary>
    /// One row per network across BOTH sources. The preferred list is the ordered auto-join list; the
    /// known-networks store can hold networks that have dropped off it — both are saved networks, so
    /// a network the machine still remembers must not vanish because it is no longer preferred.
    ///
    /// Networks are matched on a whitespace- and case-insensitive key so one network can never occupy
    /// two rows, and the displayed name is the STORE's spelling when it has one: that comes from the
    /// raw `SSID` bytes and is exact, where `networksetup` output has already been through a text
    /// pipeline. Preferred-list order is preserved; store-only networks follow.
    /// </summary>
    internal static List<(string Ssid, MacWifiKnownNetworks.WifiHistory? History)> MergeNetworks(
        IReadOnlyList<string> preferred, IReadOnlyDictionary<string, MacWifiKnownNetworks.WifiHistory> history)
    {
        static string Key(string ssid) => ssid.Trim().ToLowerInvariant();

        // The STORE can itself hold two entries that normalise the same (e.g. "Net" and "Net "), so
        // this collapses rather than assuming uniqueness — ToDictionary would have thrown on that.
        // The more recently connected entry wins, so the surviving row is the one with live evidence.
        var byKey = new Dictionary<string, MacWifiKnownNetworks.WifiHistory>(StringComparer.Ordinal);
        foreach (var entry in history.Values)
        {
            var key = Key(entry.Ssid);
            if (!byKey.TryGetValue(key, out var existing)
                || (entry.LastConnectedUtc ?? DateTimeOffset.MinValue) > (existing.LastConnectedUtc ?? DateTimeOffset.MinValue))
                byKey[key] = entry;
        }
        var rows = new List<(string, MacWifiKnownNetworks.WifiHistory?)>();
        var placed = new HashSet<string>(StringComparer.Ordinal);

        foreach (var ssid in preferred)
        {
            var key = Key(ssid);
            if (!placed.Add(key))
                continue; // The preferred list itself listed this network twice.
            var match = byKey.GetValueOrDefault(key);
            rows.Add((match?.Ssid ?? ssid, match));
        }

        foreach (var (key, entry) in byKey)
            if (placed.Add(key))
                rows.Add((entry.Ssid, entry));

        return rows;
    }

    private static string? Iso(DateTimeOffset? value) => value?.UtcDateTime.ToString("o");
    private static string? Bool(bool? value) => value is null ? null : value.Value ? "yes" : "no";

    /// <summary>Connection history, or an empty map with the reason disclosed. The store is
    /// root-readable only, so an unprivileged scan legitimately gets nothing — and that has to read
    /// differently from "this Mac has never joined a network".</summary>
    private static IReadOnlyDictionary<string, MacWifiKnownNetworks.WifiHistory> ReadKnownNetworks(
        string moduleId, CollectionContext context)
    {
        var path = MacWifiKnownNetworks.KnownNetworksPath;
        try
        {
            var history = MacWifiKnownNetworks.Read();
            context.Footprint.Record(FootprintKind.Other, moduleId,
                history.Count > 0
    ? $"Saved Wi-Fi Networks: read the connection history of {history.Count} {(history.Count == 1 ? "network" : "networks")} from {path} (read-only). " +
      "It records the last connection, whether the system or the user joined, the security type and the networks seen alongside. " +
      $"Keys present in this store: {string.Join(", ", MacWifiKnownNetworks.LastSeenKeys)}. " +
      "'first_seen_utc' is the earlier of the record's creation time and the earliest join the store keeps; it is not a first connection. " +
      "The store holds only the latest system join and user join ('auto_joined_utc', 'user_joined_utc'), so there is no connection count: 'channel_observations' counts channel sightings. " +
      "Current macOS does not keep the access point's BSSID here, so 'bssid' is empty unless an older entry carries one. " +
      "'networks seen alongside' lists the other networks in range at the same place."
    : $"Saved Wi-Fi Networks: {path} has no entries. It exists but yielded none; connection-history columns are empty.");
            return history;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException or FormatException)
        {
            context.Footprint.Record(FootprintKind.Elevation, moduleId,
                $"Saved Wi-Fi Networks: could not read the connection history. {path} failed with {ex.GetType().Name}. The store is readable only by root, so connection-history columns " +
"(first and last connected, auto-join, security type, nearby networks) are empty for this scan.");
            return new Dictionary<string, MacWifiKnownNetworks.WifiHistory>();
        }
    }

    /// <summary>
    /// Cleartext Wi-Fi PSKs recovered by decrypting the System keychain IN-PROCESS (gateway Option B),
    /// against /private/var/db/SystemKey — no `security` shell-out, and so ZERO authorization dialogs
    /// on the target and no per-scan cap. This is what every tier-one tool does: the keychain is a
    /// file format, not a service to interrogate one item at a time.
    ///
    /// Two read-only file reads replace the old wall of SecurityAgent dialogs (measured 2026-08-24: 63
    /// saved networks produced 63 dialogs and the operator aborted — /usr/bin/security is not in the
    /// item ACL and the System keychain has no typeable password, so no credential satisfies them).
    ///
    /// SCOPE (gateway guardrail 6): only items whose description is "AirPort network password" are
    /// decrypted — the Wi-Fi PSKs. This is not a general keychain dumper.
    /// </summary>
    private static Dictionary<string, string> ReadWifiPasswords(
        string moduleId, CollectionContext context, IReadOnlyList<string> ssids, bool elevated)
    {
        var passwords = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        if (!elevated)
        {
            context.Footprint.Record(FootprintKind.Elevation, moduleId,
                "Saved Wi-Fi passwords: not read. They are always collected on an elevated scan, but this scan is unprivileged. " +
$"Reading {SystemKeyPath} (the System keychain's master key) needs root and this scan is unprivileged. The 'password' column is empty.");
            return passwords;
        }

        var systemKey = ReadFileCapped(SystemKeyPath);
        var keychain = ReadFileCapped(SystemKeychainPath);
        if (systemKey is null || keychain is null)
        {
            // VERIFIED on a real Apple M1 with FileVault on (2026-08-24): SystemKey EXISTS (48 bytes,
            // -r-------- root) but is unreadable even under root — a raw `dd` as root reads 0 bytes.
            // On Apple Silicon the keychain master key is held by the Secure Enclave and never released
            // to userspace, so the offline System-keychain decrypt is not possible on this hardware
            // class. This is an OS restriction, not a permissions bug we can fix; Wi-Fi PSKs live ONLY
            // in the System keychain (the login keychain carries none), so they are simply unavailable
            // offline here — by Apple's design, not because the networks are open.
            var missing = systemKey is null ? SystemKeyPath : SystemKeychainPath;
            var present = File.Exists(missing);
            context.Footprint.Record(FootprintKind.Elevation, moduleId,
                $"Saved Wi-Fi passwords: not recovered. {missing} " +
(present
    ? "exists but is unreadable even as root. On Apple Silicon with FileVault the keychain master key is sealed in the Secure Enclave, so Wi-Fi keys cannot be recovered offline there. (Intel Macs without FileVault read SystemKey and recover the keys.)"
    : "is missing from a fixed OS location.") +
" The 'password' column is empty.");
            return passwords;
        }

        var master = MacKeychainDecryptor.MasterKeyFromSystemKey(systemKey);
        var items = master is null
            ? Array.Empty<MacKeychainDecryptor.GenericPassword>()
            : MacKeychainDecryptor.DecryptGenericPasswords(keychain, master);

        var wifiItems = 0;
        var decrypted = 0;
        foreach (var item in items)
        {
            if (item.Description != "AirPort network password" || item.Account is null)
                continue;   // Gateway guardrail 6: Wi-Fi PSK items only, nothing else in the store.
            wifiItems++;
            if (item.Secret is { } secret && TryUtf8(secret, out var psk))
            {
                passwords[item.Account] = psk;
                decrypted++;
            }
        }

        context.Footprint.Record(FootprintKind.Elevation, moduleId,
            $"Saved Wi-Fi passwords: the System keychain was decrypted to read them. The decryption ran in-process from two read-only reads ({SystemKeychainPath} and {SystemKeyPath}), with no authorisation dialogs. " +
$"Found {wifiItems} AirPort network-password item(s) across {ssids.Count} saved network(s); recovered {decrypted} cleartext key(s). " +
"Only AirPort items were decrypted. Keys show in cleartext on screen and are masked in the CSV and JSON exports. " +
"Behaviour on Apple Silicon with FileVault enabled is unverified.");
        return passwords;
    }

    private const string SystemKeychainPath = "/Library/Keychains/System.keychain";
    private const string SystemKeyPath = "/private/var/db/SystemKey";

    /// <summary>Read-only, size-capped read of a fixed OS path; null if absent or unreadable. Shares
    /// the target-file-read discipline (no write, no truncate) with every other collector.</summary>
    private static byte[]? ReadFileCapped(string path)
    {
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            return BoundedFileReader.ReadAllBytesCapped(stream);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
        {
            return null;
        }
    }

    private static bool TryUtf8(byte[] bytes, out string value)
    {
        try
        {
            value = new UTF8Encoding(false, throwOnInvalidBytes: true).GetString(bytes);
            return true;
        }
        catch (DecoderFallbackException)
        {
            value = string.Empty;
            return false;   // A non-text secret is not a Wi-Fi PSK; leave the column empty.
        }
    }

    private static async Task<string?> GetWifiDeviceNameAsync(string moduleId, CollectionContext context, CancellationToken ct)
    {
        var (exitCode, stdOut, _) = await ProcessRunner.RunAsync(
            "/usr/sbin/networksetup", new[] { "-listallhardwareports" },
            moduleId, "Saved Wi-Fi Networks", context.Footprint, ct, DefaultTimeout);
        if (exitCode != 0)
            return null;

        var lines = stdOut.Split('\n');
        for (var i = 0; i < lines.Length - 1; i++)
        {
            var port = lines[i].Trim();
            if (port is "Hardware Port: Wi-Fi" or "Hardware Port: AirPort")
            {
                var deviceLine = lines[i + 1].Trim();
                const string prefix = "Device: ";
                if (deviceLine.StartsWith(prefix, StringComparison.Ordinal))
                    return deviceLine[prefix.Length..];
            }
        }

        return null;
    }

    // ---- User accounts ----------------------------------------------------------------------
    private static async Task<IReadOnlyList<Fact>> CollectUserAccountsAsync(string moduleId, CollectionContext context, CancellationToken ct)
    {
        var (exitCode, stdOut, _) = await ProcessRunner.RunAsync(
            "/usr/bin/dscl", new[] { ".", "-list", "/Users" },
            moduleId, "User Accounts", context.Footprint, ct, DefaultTimeout);
        if (exitCode != 0 || string.IsNullOrWhiteSpace(stdOut))
            return Array.Empty<Fact>();

        var facts = new List<Fact>();
        foreach (var line in stdOut.Split('\n'))
        {
            var user = line.Trim();
            // Leading "_" is macOS's own convention for system/service accounts, not real users.
            if (user.Length == 0 || user.StartsWith('_'))
                continue;

            facts.Add(new Fact(moduleId, "User Accounts", FactClassification.SystemContextMetric,
                new Dictionary<string, string?> { ["username"] = user }));
        }

        return facts;
    }

    // ---- OS install info (owner, install date, time zone) ---------------------------------
    private static async Task<IReadOnlyList<Fact>> CollectOsInstallInfoAsync(string moduleId, CollectionContext context, CancellationToken ct)
    {
        var (exitCode, stdOut, _) = await ProcessRunner.RunAsync(
            "/usr/sbin/system_profiler", new[] { "SPSoftwareDataType", "-json" },
            moduleId, "OS Install Info", context.Footprint, ct, DefaultTimeout);
        if (exitCode != 0 || string.IsNullOrWhiteSpace(stdOut))
            return Array.Empty<Fact>();

        using var doc = JsonDocument.Parse(stdOut);
        JsonElement? software = null;
        if (doc.RootElement.TryGetProperty("SPSoftwareDataType", out var arr) && arr.GetArrayLength() > 0)
            software = arr[0];

        // Install-date proxy: creation time of a fixed, well-known OS-setup marker file
        // (AutoMacTC precedent). This is a metadata-only stat() — it does not open/read the
        // file's content, so it cannot bump atime. Not a per-user path, so
        // Environment.GetFolderPath does not apply; /var/db is a fixed OS location on every
        // macOS install.
        string? installDateUtc = null;
        try
        {
            const string setupMarker = "/var/db/.AppleSetupDone";
            if (File.Exists(setupMarker))
                installDateUtc = File.GetCreationTimeUtc(setupMarker).ToString("O");
        }
        catch (UnauthorizedAccessException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                "OS Install Info: could not read the install-date marker. Permission was denied.");
        }

        const string dataVolume = "/System/Volumes/Data";
        string? formattedUtc = null;
        if (Directory.Exists(dataVolume))
        {
            formattedUtc = Directory.GetCreationTimeUtc(dataVolume).ToString("O");
            context.Footprint.Record(FootprintKind.Other, moduleId,
                "OS Install Info: 'system_volume_formatted_utc' is the creation time of the top folder of the Data volume, made when the disk was last erased. " +
                "On a Mac that was never erased it is the factory date. A macOS update does not change it.");
        }

        var facts = new List<Fact>
        {
            new(moduleId, "OS Install Info", FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["os_version"] = software is { } s1 ? GetString(s1, "os_version") : null,
                    ["computer_name"] = software is { } s2 ? GetString(s2, "local_host_name") : null,
                    ["owner_user_name"] = software is { } s3 ? GetString(s3, "user_name") : null,
                    ["boot_volume"] = software is { } s4 ? GetString(s4, "boot_volume") : null,
                    ["time_zone"] = TimeZoneInfo.Local.Id,
                    ["install_date_utc"] = installDateUtc,
                    ["install_date_source"] = installDateUtc is null ? null : "/var/db/.AppleSetupDone creation time (proxy)",
                    ["system_volume_formatted_utc"] = formattedUtc,
                }),
        };

        return facts;
    }

    // ---- System UUID / hardware footprint --------------------------------------------------
    private static async Task<IReadOnlyList<Fact>> CollectHardwareFootprintAsync(string moduleId, CollectionContext context, CancellationToken ct)
    {
        var (exitCode, stdOut, _) = await ProcessRunner.RunAsync(
            "/usr/sbin/system_profiler", new[] { "SPHardwareDataType", "-json" },
            moduleId, "Hardware Footprint", context.Footprint, ct, DefaultTimeout);
        if (exitCode != 0 || string.IsNullOrWhiteSpace(stdOut))
            return Array.Empty<Fact>();

        using var doc = JsonDocument.Parse(stdOut);
        if (!doc.RootElement.TryGetProperty("SPHardwareDataType", out var arr) || arr.GetArrayLength() == 0)
            return Array.Empty<Fact>();

        var hw = arr[0];
        return new List<Fact>
        {
            new(moduleId, "Hardware Footprint", FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["platform_uuid"] = GetString(hw, "platform_UUID"),
                    ["serial_number"] = GetString(hw, "serial_number"),
                    ["model_name"] = GetString(hw, "machine_name") ?? GetString(hw, "model_name"),
                    ["model_identifier"] = GetString(hw, "machine_model") ?? GetString(hw, "model_identifier"),
                    // Normalized cross-OS value from the shared probe/formatter, not system_profiler's
                    // own "8 GB" string — Windows and Linux fill the same column the same way.
                    ["physical_memory"] = HardwareText.DescribeMemory(RamCapacityCheck.ProbePhysicalRam().Bytes),
                    // Apple Silicon dropped `cpu_type` for `chip_type` ("Apple M1"); Intel Macs still use the old key.
                    ["cpu_type"] = GetString(hw, "cpu_type") ?? GetString(hw, "chip_type"),
                }),
        };
    }

    private static string? GetString(JsonElement element, string property) =>
        element.TryGetProperty(property, out var value) && value.ValueKind == JsonValueKind.String
            ? value.GetString()
            : null;
}
