using System.Buffers.Binary;
using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using ForenSight.Core;
using ForenSight.Modules.Common;
using Registry;
using Registry.Abstractions;

namespace ForenSight.Modules.Windows;

/// <summary>Everything the correlator reads, already loaded; tests feed synthetic hives and event lists straight in.</summary>
internal sealed class UsbInputs
{
    public RegistryHive? System { get; init; }
    public string ControlSet { get; init; } = "ControlSet001";
    public RegistryHive? Software { get; init; }
    public IReadOnlyList<(string User, RegistryHive Hive)> Users { get; init; } = [];
    public IReadOnlyList<UsbPartitionEvent> PartitionEvents { get; init; } = [];
    public IReadOnlyList<UsbPnpEvent> PnpEvents { get; init; } = [];
    public IReadOnlyList<UsbSetupSection> SetupSections { get; init; } = [];
    public string? ExaminerSerial { get; init; }
}

internal sealed record UsbBuildResult(List<Fact> Facts, Dictionary<string, int> Exclusions, List<string> Notes);

/// <summary>
/// Windows USB Device History correlator: folds Enum\USB, USBSTOR, SCSI, SWD\WPDBUSENUM and STORAGE\Volume nodes
/// into ONE row per physical device (ContainerID, with ParentIdPrefix / serial fallbacks), then joins MountedDevices,
/// MountPoints2, Portable Devices / EMDMgmt / VolumeInfoCache, Partition/Diagnostic 1006, Kernel-PnP and setupapi.
/// Emits the cross-OS schema; severity is never set here.
/// </summary>
internal static class UsbDeviceCorrelator
{
    internal const string Sub = "USB Device History";
    private const string PropsGuid = "{83da6326-97a6-4088-9453-a1923f573b29}";
    private const string InternalContainer = "00000000-0000-0000-ffff-ffffffffffff";
    private const int MaxNodes = 10_000;
    private const int ConnectCap = 50;
    private const int RawCap = 20;
    private static readonly TimeSpan ConnectMergeWindow = TimeSpan.FromMinutes(2);

    private static readonly Regex VidPid = new(@"VID_(?<v>[0-9A-Fa-f]{4})&PID_(?<p>[0-9A-Fa-f]{4})",
        RegexOptions.Compiled | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));

    private enum Kind { Usb, UsbInterface, UsbStor, Scsi, Wpd, Volume }

    private sealed class Node
    {
        public Kind Kind;
        public string Path = "";            // registry path shown in raw_records
        public string IdRoot = "";          // "USB", "USBSTOR", "SWD\WPDBUSENUM" ...
        public string ClassKey = "";        // device-class key, "" for WPD/Volume
        public string Instance = "";
        public string? Container, Friendly, Desc, Mfg, Service, Class, ParentIdPrefix;
        public string? Vid, Pid, Vendor, Product, Revision, Bcd;
        public DateTime? Installed, FirstInstall, LastArrival, LastRemoval;
        public string FullId => ClassKey.Length > 0 ? $"{IdRoot}\\{ClassKey}\\{Instance}" : $"{IdRoot}\\{Instance}";
    }

    private sealed class Group
    {
        public readonly List<Node> Nodes = [];
        public readonly List<UsbPartitionEvent> Partition = [];
        public readonly List<UsbPnpEvent> Pnp = [];
        public readonly List<UsbSetupSection> Setup = [];
        public readonly SortedSet<string> DriveLetters = new(StringComparer.OrdinalIgnoreCase);
        public readonly SortedSet<string> VolumeGuids = new(StringComparer.OrdinalIgnoreCase);
        public readonly List<string> Labels = [];                 // label provenance, priority order
        public readonly SortedSet<string> Vsns = new(StringComparer.Ordinal);
        public readonly Dictionary<string, DateTimeOffset?> Users = new(StringComparer.OrdinalIgnoreCase);
        public bool EventSerialSynthesised;
        public string? EventSerial, EventVendor, EventProduct, EventRevision, EventVid, EventPid, EventDeviceType;
    }

    public static UsbBuildResult Build(string moduleId, UsbInputs inp)
    {
        var notes = new List<string>();
        var excl = new Dictionary<string, int>(StringComparer.Ordinal);
        var facts = new List<Fact>();
        if (inp.System is null)
            return new UsbBuildResult(facts, excl, notes);

        var nodes = ReadNodes(inp.System, inp.ControlSet, excl, notes);
        var groups = GroupNodes(nodes);
        var tokens = BuildTokenIndex(groups);

        AttachPartitionEvents(inp, groups, tokens, notes);
        AttachPnpEvents(inp, groups, tokens);
        AttachSetupSections(inp, groups, tokens, notes);
        AttachMountedDevices(inp, groups, tokens, notes);
        AttachSoftwareLabels(inp, groups, tokens);
        AttachMountPointUsers(inp, groups, notes);

        var examiner = Licensing.DeviceFingerprint.CanonicalUsbSerial(inp.ExaminerSerial);
        var rows = new List<(DateTime? Last, string Name, Dictionary<string, string?> Fields, long Cap)>();
        foreach (var g in groups)
        {
            var reason = ExclusionReason(g);
            if (reason is not null)
            {
                excl[reason] = excl.GetValueOrDefault(reason) + 1;
                continue;
            }
            var (fields, last, cap) = BuildFields(g, examiner);
            rows.Add((last, fields.GetValueOrDefault("volume_name") ?? fields.GetValueOrDefault("device_name") ?? "", fields, cap));
        }

        // Lead only: a serial-less row has no provable identity, so it is linked to a proven row by vendor/product ID + product + capacity within 1%.
        var proven = rows.Where(r => r.Fields.ContainsKey("physical_device") && r.Cap > 0).ToList();
        var leads = 0;
        foreach (var r in rows.Where(r => r.Fields.GetValueOrDefault("serial_is_unique") == "no" && r.Cap > 0))
        {
            var parts = new List<string>();
            foreach (var c in proven)
            {
                if (!Same(r.Fields, c.Fields, "vendor_id") || !Same(r.Fields, c.Fields, "product_id") || !Same(r.Fields, c.Fields, "product")) continue;
                if (Math.Abs(r.Cap - c.Cap) > 0.01 * Math.Max(r.Cap, c.Cap)) continue;
                parts.Add($"Possibly {c.Fields["physical_device"]} — same vendor/product ID and product, capacity {Common.HardwareText.DescribeCapacity(r.Cap)} vs {Common.HardwareText.DescribeCapacity(c.Cap)}; not proven: Windows assigned this device a non-unique serial, so it cannot be tied to one physical unit");
            }
            if (parts.Count > 0) { r.Fields["possibly_same_device"] = string.Join(" | ", parts); leads++; }
        }
        notes.Add($"USB devices were linked to their drives and mount points. {rows.Count(r => r.Fields.ContainsKey("physical_device"))} row(s) carry physical_device (proven: Windows serial is unique, and every volume, drive letter, MountPoints2 GUID and WPD label folded into the row joined by device path / ContainerID / 1006 partition table); " +
                  $"{leads} row(s) with a synthesised (non-unique) serial carry possibly_same_device, a lead only (same vendor ID, product ID and product, capacity within 1% of a proven row, both capacities known) and are never given physical_device. " +
                  "Volume records that join to no device (unmatched MountedDevices / MountPoints2 GUIDs) are not kept as rows, so they produce no lead; their counts are disclosed above.");
        facts.AddRange(rows.OrderByDescending(r => r.Last ?? DateTime.MinValue).ThenBy(r => r.Name, StringComparer.Ordinal)
            .Select(r => new Fact(moduleId, Sub, FactClassification.SystemContextMetric, UsbColumns.Ordered(r.Fields))));
        return new UsbBuildResult(facts, excl, notes);
    }

    // ---- 1. Enum nodes ------------------------------------------------------------------------

    private static string? Val(RegistryKey k, string name) =>
        k.Values.FirstOrDefault(v => v.ValueName.Equals(name, StringComparison.OrdinalIgnoreCase))?.ValueData;

    /// <summary>"@usbstor.inf,%generic%;Compatible USB storage device" -> "Compatible USB storage device".</summary>
    private static bool Same(Dictionary<string, string?> a, Dictionary<string, string?> b, string k) =>
        a.GetValueOrDefault(k) is { } x && string.Equals(x, b.GetValueOrDefault(k), StringComparison.OrdinalIgnoreCase);

    private static string? Localized(string? v)
    {
        if (string.IsNullOrWhiteSpace(v)) return null;
        var i = v.LastIndexOf(';');
        var t = (i >= 0 ? v[(i + 1)..] : v).Trim();
        return t.Length == 0 || t.StartsWith('@') ? null : t;
    }

    private static string? NormContainer(string? c)
    {
        var t = c?.Trim().Trim('{', '}').ToLowerInvariant();
        return string.IsNullOrEmpty(t) ? null : t;
    }

    private static DateTime? FileTimeAt(RegistryKey instance, string id)
    {
        var props = instance.SubKeys.FirstOrDefault(k => k.KeyName.Equals("Properties", StringComparison.OrdinalIgnoreCase));
        var guid = props?.SubKeys.FirstOrDefault(k => k.KeyName.Equals(PropsGuid, StringComparison.OrdinalIgnoreCase));
        var pk = guid?.SubKeys.FirstOrDefault(k => k.KeyName.Equals(id, StringComparison.OrdinalIgnoreCase));
        if (pk is null) return null;
        // The FILETIME is an 8-byte value, in the key itself on older builds or under its 00000000 child on newer ones.
        foreach (var v in pk.Values.Concat(pk.SubKeys.SelectMany(s => s.Values)))
        {
            var raw = v.ValueDataRaw;
            if (raw is { Length: 8 })
            {
                var ft = BinaryPrimitives.ReadInt64LittleEndian(raw);
                if (ft > 0 && ft < 2_650_467_743_999_999_999L)
                    return DateTime.FromFileTimeUtc(ft);
            }
        }
        return null;
    }

    private static List<Node> ReadNodes(RegistryHive hive, string cs, Dictionary<string, int> excl, List<string> notes)
    {
        var nodes = new List<Node>();
        void Add(Node n, RegistryKey inst)
        {
            n.Container = NormContainer(Val(inst, "ContainerID"));
            n.Friendly = Val(inst, "FriendlyName");
            n.Desc = Localized(Val(inst, "DeviceDesc"));
            n.Mfg = Localized(Val(inst, "Mfg"));
            n.Service = Val(inst, "Service");
            n.Class = Val(inst, "Class");
            n.ParentIdPrefix = Val(inst, "ParentIdPrefix");
            if (n.Kind is Kind.Usb && inst.Values.FirstOrDefault(v => v.ValueName.Equals("HardwareID", StringComparison.OrdinalIgnoreCase))?.ValueDataRaw is { Length: > 0 } hw
                && BcdFromHardwareIds(Encoding.Unicode.GetString(hw)) is { } bcd)
                n.Bcd = bcd;
            n.Installed = FileTimeAt(inst, "0064");
            n.FirstInstall = FileTimeAt(inst, "0065");
            n.LastArrival = FileTimeAt(inst, "0066");
            n.LastRemoval = FileTimeAt(inst, "0067");
            nodes.Add(n);
        }

        void WalkClass(string root, string idRoot, Func<string, Kind> kindOf)
        {
            var k = hive.GetKey($@"{cs}\Enum\{root}");
            if (k is null) { notes.Add($"The USB device list was not found in the SYSTEM registry file. '{cs}\\Enum\\{root}' not present in this SYSTEM hive."); return; }
            foreach (var cls in k.SubKeys)
            {
                if (idRoot == "USB" && !cls.KeyName.StartsWith("VID_", StringComparison.OrdinalIgnoreCase))
                {
                    excl["root hubs"] = excl.GetValueOrDefault("root hubs") + cls.SubKeys.Count; // ROOT_HUB20/30 controllers
                    continue;
                }
                foreach (var inst in cls.SubKeys)
                {
                    if (nodes.Count >= MaxNodes) { notes.Add($"The USB device list was cut short at {MaxNodes} entries. Enum\\{root} truncated at {MaxNodes} nodes."); return; }
                    var n = new Node { Kind = kindOf(cls.KeyName), IdRoot = idRoot, ClassKey = cls.KeyName, Instance = inst.KeyName,
                        Path = $@"SYSTEM\{cs}\Enum\{root}\{cls.KeyName}\{inst.KeyName}" };
                    var vp = VidPid.Match(cls.KeyName);
                    if (vp.Success) { n.Vid = vp.Groups["v"].Value.ToLowerInvariant(); n.Pid = vp.Groups["p"].Value.ToLowerInvariant(); }
                    if (idRoot is "USBSTOR" or "SCSI")
                        (n.Vendor, n.Product, n.Revision) = ParseDeviceClass(cls.KeyName);
                    Add(n, inst);
                }
            }
        }

        void WalkFlat(string root, string idRoot, Kind kind)
        {
            var k = hive.GetKey($@"{cs}\Enum\{root}");
            if (k is null) { notes.Add($"The USB device list was not found in the SYSTEM registry file. '{cs}\\Enum\\{root}' not present in this SYSTEM hive."); return; }
            foreach (var inst in k.SubKeys)
            {
                if (nodes.Count >= MaxNodes) { notes.Add($"The USB device list was cut short at {MaxNodes} entries. Enum\\{root} truncated at {MaxNodes} nodes."); return; }
                var n = new Node { Kind = kind, IdRoot = idRoot, Instance = inst.KeyName, Path = $@"SYSTEM\{cs}\Enum\{root}\{inst.KeyName}" };
                Add(n, inst);
                var (cls, instance) = SplitDevicePath(inst.KeyName);
                if (instance is not null)
                {
                    (n.Vendor, n.Product, n.Revision) = ParseDeviceClass(cls ?? "");
                    n.ClassKey = ""; // flat key; the embedded USBSTOR instance is read through TokensOf
                }
            }
        }

        WalkClass("USB", "USB", name => name.Contains("&MI_", StringComparison.OrdinalIgnoreCase) ? Kind.UsbInterface : Kind.Usb);
        WalkClass("USBSTOR", "USBSTOR", _ => Kind.UsbStor);
        WalkClass("SCSI", "SCSI", _ => Kind.Scsi);
        WalkFlat(@"SWD\WPDBUSENUM", @"SWD\WPDBUSENUM", Kind.Wpd);
        WalkFlat(@"STORAGE\Volume", @"STORAGE\Volume", Kind.Volume);
        return nodes;
    }

    /// <summary>"Disk&amp;Ven_SanDisk&amp;Prod_Cruzer_Blade&amp;Rev_1.00" -> ("SanDisk","Cruzer Blade","1.00"); never throws.</summary>
    internal static (string? Vendor, string? Product, string? Revision) ParseDeviceClass(string keyName)
    {
        string? Extract(string tag)
        {
            var start = keyName.IndexOf(tag, StringComparison.OrdinalIgnoreCase);
            if (start < 0) return null;
            start += tag.Length;
            var end = keyName.IndexOf('&', start);
            var v = (end < 0 ? keyName[start..] : keyName[start..end]).Replace('_', ' ').Trim();
            return v.Length == 0 ? null : v;
        }
        var rev = keyName.IndexOf("Rev_", StringComparison.OrdinalIgnoreCase) is var r and >= 0 ? keyName[(r + 4)..].Trim() : null;
        return (Extract("Ven_"), Extract("Prod_"), string.IsNullOrEmpty(rev) ? null : rev);
    }

    /// <summary>Splits a device path ("_??_USBSTOR#Disk&amp;Ven_X&amp;Prod_Y#SERIAL&amp;0#{guid}") into (class segment, instance).</summary>
    internal static (string? Class, string? Instance) SplitDevicePath(string path)
    {
        var parts = path.Replace('\\', '#').Split('#', StringSplitOptions.RemoveEmptyEntries);
        for (var i = 0; i + 1 < parts.Length; i++)
            if (parts[i].StartsWith("Disk&Ven_", StringComparison.OrdinalIgnoreCase) || parts[i].StartsWith("CdRom&Ven_", StringComparison.OrdinalIgnoreCase))
                return (parts[i], parts[i + 1]);
        return (null, null);
    }

    // ---- 2. Grouping ---------------------------------------------------------------------------

    /// <summary>"USB\VID_04E8&amp;PID_4001&amp;REV_0100" in a HardwareID list -> "1.00" (the USB bcdDevice, the revision macOS and Linux report).</summary>
    internal static string? BcdFromHardwareIds(string multiSz)
    {
        var m = Regex.Match(multiSz, @"&REV_(?<r>[0-9A-Fa-f]{4})", RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));
        if (!m.Success) return null;
        var r = m.Groups["r"].Value;
        // bcdDevice is BCD: REV_1000 is 10.00, not 0x10.
        return int.TryParse(r[..2], NumberStyles.None, CultureInfo.InvariantCulture, out var major) && r[2..].All(char.IsAsciiDigit) ? $"{major}.{r[2..]}" : "0x" + r.ToUpperInvariant();
    }

    /// <summary>Windows prefixes some UAS/Microsoft-OS-descriptor serials with "MSFT30"; the device's own serial is what follows.</summary>
    internal static string RealSerial(string instance) =>
        instance.StartsWith("MSFT30", StringComparison.Ordinal) && instance.Length > 6 ? instance[6..] : instance;

    private static string StripLun(string inst) { var i = inst.LastIndexOf('&'); return i > 0 ? inst[..i] : inst; }
    private static bool Synthesised(string inst) => inst.Length > 1 && inst[1] == '&';

    private static IEnumerable<string> LinkKeys(Node n)
    {
        if (n.Container is { } c && c != InternalContainer) yield return "C:" + c;
        switch (n.Kind)
        {
            case Kind.Usb:
                if (!Synthesised(n.Instance)) yield return "S:" + n.Instance.ToUpperInvariant();
                if (!string.IsNullOrEmpty(n.ParentIdPrefix)) yield return "P:" + n.ParentIdPrefix.ToUpperInvariant();
                break;
            case Kind.UsbInterface:
                yield return "P:" + StripLun(n.Instance).ToUpperInvariant();
                break;
            case Kind.UsbStor:
                yield return (Synthesised(n.Instance) ? "P:" : "S:") + StripLun(n.Instance).ToUpperInvariant();
                break;
            case Kind.Wpd or Kind.Volume:
                var (_, inst) = SplitDevicePath(n.Instance);
                if (inst is not null)
                    yield return (Synthesised(inst) ? "P:" : "S:") + StripLun(inst).ToUpperInvariant();
                break;
        }
    }

    private static List<Group> GroupNodes(List<Node> nodes)
    {
        var parent = Enumerable.Range(0, nodes.Count).ToArray();
        int Find(int x) { while (parent[x] != x) { parent[x] = parent[parent[x]]; x = parent[x]; } return x; }
        // A serial/prefix key never merges two devices whose ContainerIDs differ (generic serials repeat across VID/PID).
        var cont = nodes.Select(n => n.Container is { } c && c != InternalContainer ? c : null).ToArray();
        var firstByKey = new Dictionary<string, int>(StringComparer.Ordinal);
        for (var i = 0; i < nodes.Count; i++)
            foreach (var key in LinkKeys(nodes[i]))
                if (firstByKey.TryGetValue(key, out var j))
                {
                    int ri = Find(i), rj = Find(j);
                    if (ri == rj || (cont[ri] is { } a && cont[rj] is { } b && !string.Equals(a, b, StringComparison.OrdinalIgnoreCase))) continue;
                    parent[ri] = rj; cont[rj] ??= cont[ri];
                }
                else firstByKey[key] = i;

        var map = new Dictionary<int, Group>();
        for (var i = 0; i < nodes.Count; i++)
        {
            var root = Find(i);
            if (!map.TryGetValue(root, out var g)) map[root] = g = new Group();
            g.Nodes.Add(nodes[i]);
        }
        // Only groups backed by a real USB devnode (or a USBSTOR path in a WPD/volume key) are USB history.
        return map.Values.Where(g => g.Nodes.Any(n => n.Kind is Kind.Usb or Kind.UsbInterface or Kind.UsbStor
            || (n.Kind is Kind.Wpd or Kind.Volume && n.Instance.Contains("USBSTOR", StringComparison.OrdinalIgnoreCase)))).ToList();
    }

    // ---- 3. Token index (device ids / serials -> group) --------------------------------------

    private sealed class TokenIndex
    {
        public readonly Dictionary<string, List<Group>> Map = new(StringComparer.OrdinalIgnoreCase);
        public void Add(string token, Group g)
        {
            if (token.Length < 6) return;
            if (!Map.TryGetValue(token, out var l)) Map[token] = l = [];
            if (!l.Contains(g)) l.Add(g);
        }
        /// <summary>The single group any segment of <paramref name="text"/> names; null when none or ambiguous.</summary>
        public Group? Find(string? text)
        {
            if (string.IsNullOrWhiteSpace(text)) return null;
            if (Map.TryGetValue(text.Trim(), out var whole) && whole.Count == 1) return whole[0];
            Group? hit = null;
            foreach (var raw in text.Split(['#', '\\'], StringSplitOptions.RemoveEmptyEntries))
            {
                // STORAGE#RemovableMedia#<USBSTOR ParentIdPrefix>&RM
                var seg = raw.Trim();
                if (seg.EndsWith("&RM", StringComparison.OrdinalIgnoreCase)) seg = seg[..^3];
                if (!Map.TryGetValue(seg, out var l)) continue;
                if (l.Count != 1) return null;
                if (hit is not null && hit != l[0]) return null;
                hit = l[0];
            }
            return hit;
        }
    }

    private static TokenIndex BuildTokenIndex(List<Group> groups)
    {
        var idx = new TokenIndex();
        foreach (var g in groups)
            IndexGroup(idx, g);
        return idx;
    }

    private static void IndexGroup(TokenIndex idx, Group g)
    {
        foreach (var n in g.Nodes)
        {
            idx.Add(n.FullId, g);
            if (n.Kind is Kind.Wpd or Kind.Volume)
            {
                var (_, inst) = SplitDevicePath(n.Instance);
                if (inst is not null) { idx.Add(inst, g); idx.Add(StripLun(inst), g); }
            }
            else
            {
                idx.Add(n.Instance, g);
                idx.Add(RealSerial(n.Instance), g);
                if (n.Kind is Kind.UsbStor or Kind.UsbInterface) idx.Add(StripLun(n.Instance), g);
                if (n.Kind is Kind.UsbStor && !string.IsNullOrEmpty(n.ParentIdPrefix)) idx.Add(n.ParentIdPrefix, g);
            }
        }
    }

    // ---- 4. Event sources ----------------------------------------------------------------------

    private static Group NewEventOnlyGroup(List<Group> groups, TokenIndex idx, string token)
    {
        var g = new Group { EventSerial = token, EventSerialSynthesised = Synthesised(token) };
        groups.Add(g);
        idx.Add(token, g);
        return g;
    }

    private static string? SerialFromId(string? id)
    {
        if (string.IsNullOrWhiteSpace(id)) return null;
        var parts = id.Split('\\', '#');
        return parts.Length >= 3 ? StripLun(parts[^1]) : null;
    }

    private static void AttachPartitionEvents(UsbInputs inp, List<Group> groups, TokenIndex idx, List<string> notes)
    {
        var orphan = 0;
        foreach (var e in inp.PartitionEvents)
        {
            var g = idx.Find(e.ParentId) ?? (string.IsNullOrWhiteSpace(e.SerialNumber) ? null : idx.Find(e.SerialNumber.Trim()));
            if (g is null)
            {
                // Event-only device: the 1006 names a USB parent whose Enum keys are gone (cleaned or never retained).
                if (e.ParentId?.StartsWith("USB", StringComparison.OrdinalIgnoreCase) == true
                    && (SerialFromId(e.ParentId) is { } sid ? RealSerial(sid) : e.SerialNumber?.Trim()) is { Length: >= 4 } serial)
                {
                    g = NewEventOnlyGroup(groups, idx, serial.ToUpperInvariant());
                    g.EventVendor = e.Manufacturer; g.EventProduct = e.Model; g.EventRevision = e.Revision;
                    g.EventDeviceType = "Mass storage (USB)";
                }
                else { orphan++; continue; }
            }
            g.Partition.Add(e);
        }
        if (orphan > 0)
            notes.Add($"{orphan} drive events were not tied to a USB device. {orphan} Partition/Diagnostic 1006 record(s) belong to non-USB disks (internal drives) or carry no USB parent id — not attributed.");
    }

    private static void AttachPnpEvents(UsbInputs inp, List<Group> groups, TokenIndex idx)
    {
        foreach (var e in inp.PnpEvents)
        {
            var g = idx.Find(e.InstanceId);
            if (g is null && e.InstanceId.StartsWith("USBSTOR\\", StringComparison.OrdinalIgnoreCase) && SerialFromId(e.InstanceId) is { Length: >= 4 } s)
            {
                g = NewEventOnlyGroup(groups, idx, s.ToUpperInvariant());
                g.EventDeviceType = "Mass storage (USB)";
                var (v, p, r) = ParseDeviceClass(e.InstanceId.Split('\\').ElementAtOrDefault(1) ?? "");
                g.EventVendor = v; g.EventProduct = p; g.EventRevision = r;
            }
            if (g is null) continue;
            g.Pnp.Add(e);
        }
    }

    private static void AttachSetupSections(UsbInputs inp, List<Group> groups, TokenIndex idx, List<string> notes)
    {
        var unmatched = 0;
        // USBSTOR sections first, so an event-only storage row exists before its USB\VID_ sibling looks for it.
        foreach (var s in inp.SetupSections.OrderByDescending(x => x.InstanceId.StartsWith("USBSTOR\\", StringComparison.OrdinalIgnoreCase)))
        {
            var g = idx.Find(s.InstanceId);
            if (g is null && s.InstanceId.StartsWith("USBSTOR\\", StringComparison.OrdinalIgnoreCase) && SerialFromId(s.InstanceId) is { Length: >= 4 } ser)
            {
                g = NewEventOnlyGroup(groups, idx, ser.ToUpperInvariant());
                g.EventDeviceType = "Mass storage (USB)";
                var (v, p, r) = ParseDeviceClass(s.InstanceId.Split('\\').ElementAtOrDefault(1) ?? "");
                g.EventVendor = v; g.EventProduct = p; g.EventRevision = r;
            }
            if (g is null) { unmatched++; continue; }
            var vp = VidPid.Match(s.InstanceId);
            if (vp.Success && g.EventVid is null && g.Nodes.Count == 0) { g.EventVid = vp.Groups["v"].Value.ToLowerInvariant(); g.EventPid = vp.Groups["p"].Value.ToLowerInvariant(); }
            g.Setup.Add(s);
        }
        if (unmatched > 0)
            notes.Add($"{unmatched} driver install log entries matched no storage device. {unmatched} setupapi.dev.log USB install section(s) matched no mass-storage device (hubs, HID and other classes) — not shown.");
    }

    // ---- 5. MountedDevices ---------------------------------------------------------------------

    private static void AttachMountedDevices(UsbInputs inp, List<Group> groups, TokenIndex idx, List<string> notes)
    {
        var mounted = inp.System!.GetKey("MountedDevices");
        if (mounted is null) { notes.Add("No drive-letter mappings were found. 'MountedDevices' not found at the root of this SYSTEM hive."); return; }

        // A partition id claimed by two devices is ambiguous: stored as null so neither gets the mapping.
        var mbr = new Dictionary<(uint, ulong), Group?>();
        var gpt = new Dictionary<Guid, Group?>();
        var conflicts = 0;
        void Claim<TK>(Dictionary<TK, Group?> d, TK k, Group g) where TK : notnull
        {
            if (!d.TryGetValue(k, out var prev)) d[k] = g;
            else if (prev is not null && prev != g) { d[k] = null; conflicts++; }
        }
        foreach (var g in groups)
            foreach (var p in g.Partition)
                foreach (var part in UsbEventSources.ParsePartitionTable(p.PartitionTable))
                    if (part.Gpt) Claim(gpt, part.Id, g); else Claim(mbr, (part.Signature, part.Offset), g);
        if (conflicts > 0)
            notes.Add($"{conflicts} drive-letter mappings were not tied to a device. MountedDevices: {conflicts} partition id(s) appear on more than one USB device's partition table — those mappings were not attributed.");

        // One physical mapping is stored under several value names (drive letter AND \??\Volume{guid}) with identical bytes.
        var blobs = new Dictionary<string, (byte[] Raw, List<string> Names)>(StringComparer.Ordinal);
        foreach (var v in mounted.Values.Take(MaxNodes))
        {
            var raw = v.ValueDataRaw;
            if (raw is not { Length: > 0 }) continue;
            var key = Convert.ToHexString(raw);
            if (!blobs.TryGetValue(key, out var b)) blobs[key] = b = (raw, []);
            b.Names.Add(v.ValueName);
        }

        int matched = 0, dropped = 0, orphanRows = 0;
        foreach (var (raw, names) in blobs.Values)
        {
            Group? g = null;
            var text = UsbRegistryCollector.DecodeMountedDeviceValue(raw, null);
            if (text is not null)
                g = idx.Find(text);
            else if (raw.Length == 24 && Encoding.ASCII.GetString(raw, 0, 8) == "DMIO:ID:")
                gpt.TryGetValue(new Guid(raw.AsSpan(8, 16)), out g);
            else if (raw.Length == 12)
                mbr.TryGetValue((BinaryPrimitives.ReadUInt32LittleEndian(raw), BinaryPrimitives.ReadUInt64LittleEndian(raw.AsSpan(4, 8))), out g);

            if (g is null && text is not null && text.Contains("USBSTOR", StringComparison.OrdinalIgnoreCase)
                && SplitDevicePath(text) is ({ } cls, { } inst) && StripLun(inst) is { Length: >= 4 } core)
            {
                // A USB mass-storage volume Windows still maps but whose Enum keys are gone: keep it as an event-only device row.
                g = idx.Find(inst) ?? NewEventOnlyGroup(groups, idx, core.ToUpperInvariant());
                if (g.Nodes.Count == 0 && g.EventDeviceType is null)
                {
                    g.EventSerialSynthesised = Synthesised(inst);
                    (g.EventVendor, g.EventProduct, g.EventRevision) = ParseDeviceClass(cls);
                    g.EventDeviceType = "Mass storage (USB)";
                    idx.Add(inst, g);
                }
                orphanRows++;
            }
            if (g is null) { dropped++; continue; }
            matched++;
            foreach (var name in names)
            {
                if (name.StartsWith(@"\DosDevices\", StringComparison.OrdinalIgnoreCase) && name.Length == 14 && name[13] == ':')
                    g.DriveLetters.Add(name[12..]);
                else if (name.StartsWith(@"\??\Volume{", StringComparison.OrdinalIgnoreCase))
                    g.VolumeGuids.Add(name[10..].Trim('{', '}').ToLowerInvariant());
            }
        }
        notes.Add($"{matched} drive-letter mappings were tied to USB devices. MountedDevices: {matched} mapping(s) attached to a USB device row ({orphanRows} of them to device-only rows built from the mapped USBSTOR path since no Enum key remains); {dropped} mapping(s) do not belong to a USB device " +
                  "(internal disks, optical drives, or devices whose identifiers are no longer in the registry or the Partition/Diagnostic log) — dropped.");
    }

    // ---- 6. SOFTWARE labels --------------------------------------------------------------------

    private static void AttachSoftwareLabels(UsbInputs inp, List<Group> groups, TokenIndex idx)
    {
        var sw = inp.Software;
        if (sw is null) return;

        var devices = sw.GetKey(@"Microsoft\Windows Portable Devices\Devices");
        if (devices is not null)
            foreach (var d in devices.SubKeys)
            {
                var g = idx.Find(d.KeyName);
                var label = Val(d, "FriendlyName");
                if (g is null || string.IsNullOrWhiteSpace(label)) continue;
                g.Labels.Add(label.Trim());
            }

        var emd = sw.GetKey(@"Microsoft\Windows NT\CurrentVersion\EMDMgmt");
        if (emd is not null)
            foreach (var e in emd.SubKeys)
            {
                var g = idx.Find(e.KeyName);
                if (g is null) continue;
                // Key name ends "...}_<label>_<volume serial, decimal>".
                var tail = e.KeyName[(e.KeyName.LastIndexOf('}') + 1)..].TrimStart('_');
                var us = tail.LastIndexOf('_');
                var labelPart = us > 0 ? tail[..us] : null;
                if (uint.TryParse(us >= 0 ? tail[(us + 1)..] : tail, NumberStyles.None, CultureInfo.InvariantCulture, out var vsn) && vsn != 0)
                    g.Vsns.Add($"{vsn >> 16:X4}-{vsn & 0xFFFF:X4}");
                if (!string.IsNullOrWhiteSpace(labelPart)) g.Labels.Add(labelPart.Trim());
            }

    }

    // ---- 7. NTUSER MountPoints2 ----------------------------------------------------------------

    private static void AttachMountPointUsers(UsbInputs inp, List<Group> groups, List<string> notes)
    {
        var byGuid = new Dictionary<string, Group>(StringComparer.OrdinalIgnoreCase);
        foreach (var g in groups)
            foreach (var vg in g.VolumeGuids) byGuid.TryAdd(vg, g);
        int hits = 0, noMatch = 0;
        foreach (var (user, hive) in inp.Users)
        {
            var mp = hive.GetKey(@"Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2");
            if (mp is null) continue;
            foreach (var k in mp.SubKeys)
            {
                if (!k.KeyName.StartsWith('{')) continue;
                if (!byGuid.TryGetValue(k.KeyName.Trim('{', '}'), out var g)) { noMatch++; continue; }
                hits++;
                if (!g.Users.TryGetValue(user, out var prev) || (k.LastWriteTime is { } t && (prev is null || t > prev)))
                    g.Users[user] = k.LastWriteTime;
            }
        }
        if (inp.Users.Count > 0)
            notes.Add($"{hits} USB volumes were tied to user accounts. MountPoints2: {hits} user/volume link(s) attributed across {inp.Users.Count} profile hive(s); {noMatch} volume GUID(s) match no USB device (internal or network volumes, or devices no longer mapped).");
    }

    // ---- 8. Classification --------------------------------------------------------------------

    private static readonly HashSet<string> HubServices = new(StringComparer.OrdinalIgnoreCase) { "usbhub", "usbhub3", "usbhub30" };
    private static readonly HashSet<string> HidServices = new(StringComparer.OrdinalIgnoreCase) { "hidusb", "kbdhid", "mouhid", "hidclass", "hidbth" };
    private static readonly HashSet<string> BtServices = new(StringComparer.OrdinalIgnoreCase) { "btusb", "bthusb" };
    private static readonly HashSet<string> MediaServices = new(StringComparer.OrdinalIgnoreCase) { "usbvideo", "usbaudio", "usbaudio2", "usbaudio3" };
    private static readonly HashSet<string> MtpServices = new(StringComparer.OrdinalIgnoreCase) { "wudfwpdmtp", "wpdusb", "wudfusbccidDriver" };

    private static bool IsStorage(Group g) =>
        g.EventDeviceType is not null || g.Nodes.Any(n => n.Kind is Kind.UsbStor || n.Service?.Equals("USBSTOR", StringComparison.OrdinalIgnoreCase) == true
            || n.Service?.Equals("UASPStor", StringComparison.OrdinalIgnoreCase) == true
            || (n.Kind is Kind.Wpd or Kind.Volume && n.Instance.Contains("USBSTOR", StringComparison.OrdinalIgnoreCase)));

    private static bool IsMtp(Group g) =>
        g.Nodes.Any(n => (n.Kind == Kind.Wpd && !n.Instance.Contains("USBSTOR", StringComparison.OrdinalIgnoreCase))
            || (n.Service is { } s && MtpServices.Contains(s))
            || string.Equals(n.Class, "WPD", StringComparison.OrdinalIgnoreCase));

    private static string? KindReason(Node n)
    {
        var s = n.Service ?? "";
        if (HubServices.Contains(s)) return "hubs";
        if (HidServices.Contains(s) || string.Equals(n.Class, "HIDClass", StringComparison.OrdinalIgnoreCase)) return "keyboards, mice and other HID";
        if (BtServices.Contains(s) || string.Equals(n.Class, "Bluetooth", StringComparison.OrdinalIgnoreCase)) return "Bluetooth radios";
        if (MediaServices.Contains(s)) return "webcams and audio";
        return null;
    }

    /// <summary>null keeps the device. Storage and MTP/PTP always stay; anything unclassified stays too.</summary>
    private static string? ExclusionReason(Group g)
    {
        if (IsStorage(g) || IsMtp(g)) return null;
        var informative = g.Nodes.Where(n => n.Kind is Kind.Usb or Kind.UsbInterface
            && !string.IsNullOrEmpty(n.Service) && !n.Service.Equals("usbccgp", StringComparison.OrdinalIgnoreCase)).ToList();
        if (informative.Count > 0 && informative.All(n => KindReason(n) is not null))
            return KindReason(informative[0]);
        if (g.Nodes.Count > 0 && g.Nodes.All(n => n.Container == InternalContainer || n.Container is null) && g.Nodes.Any(n => n.Container == InternalContainer))
            return "internal (integrated) devices";
        if (g.Nodes.Count == 0)
            return "event-only records with no device class";
        return null;
    }

    // ---- 9. Row construction -------------------------------------------------------------------

    // setupapi.dev.log is local text with no zone; today's zone may not be the one it was written in, so mark rather than convert.
    private static string LocalToUtc(DateTime local) =>
        local.ToString("yyyy-MM-dd'T'HH:mm:ss", CultureInfo.InvariantCulture) + " (host local time, UTC offset not recorded)";

    private static string Fmt(DateTime? t) => t is { } v ? v.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture) : "";

    private static (Dictionary<string, string?> Fields, DateTime? Last, long Cap) BuildFields(Group g, string? examinerSerial)
    {
        var f = new Dictionary<string, string?>();
        void Put(string k, string? v) { if (!string.IsNullOrWhiteSpace(v)) f[k] = v; }
        Node? Pick(params Kind[] kinds) => kinds.Select(k => g.Nodes.FirstOrDefault(n => n.Kind == k)).FirstOrDefault(n => n is not null);

        var usb = Pick(Kind.Usb, Kind.UsbInterface);
        var stor = Pick(Kind.UsbStor);
        var scsi = g.Nodes.FirstOrDefault(n => n.Kind == Kind.Scsi);
        var wpd = g.Nodes.FirstOrDefault(n => n.Kind == Kind.Wpd && !n.Instance.Contains("USBSTOR", StringComparison.OrdinalIgnoreCase));

        // identity
        var vendor = stor?.Vendor ?? scsi?.Vendor ?? g.EventVendor ?? (usb?.Mfg is { } mfg && !mfg.StartsWith('(') ? mfg : null) ?? g.Partition.FirstOrDefault()?.Manufacturer?.Trim();
        var product = stor?.Product ?? scsi?.Product ?? g.EventProduct ?? g.Partition.FirstOrDefault()?.Model?.Trim();
        var revision = g.Nodes.FirstOrDefault(n => n.Kind == Kind.Usb)?.Bcd ?? usb?.Bcd ?? stor?.Revision ?? scsi?.Revision ?? g.EventRevision;
        var vid = g.Nodes.FirstOrDefault(n => n.Kind == Kind.Usb)?.Vid ?? usb?.Vid ?? g.EventVid;
        var pid = g.Nodes.FirstOrDefault(n => n.Kind == Kind.Usb)?.Pid ?? usb?.Pid ?? g.EventPid;
        var name = new[] { stor?.Friendly, scsi?.Friendly, g.Nodes.FirstOrDefault(n => n.Kind == Kind.Usb)?.Friendly, wpd?.Friendly, usb?.Desc, product }
            .FirstOrDefault(s => !string.IsNullOrWhiteSpace(s))?.Trim();
        if (name is null && vendor is not null) name = vendor;

        // serial: the USB devnode instance is the device's iSerialNumber; USBSTOR carries it with a "&0" LUN suffix
        string? serial = null; var unique = true;
        var serialSrc = g.Nodes.FirstOrDefault(n => n.Kind == Kind.Usb);
        if (serialSrc is not null) { unique = !Synthesised(serialSrc.Instance); serial = RealSerial(serialSrc.Instance); }
        else if (stor is not null) { serial = StripLun(stor.Instance); unique = !Synthesised(stor.Instance); }
        else if (g.EventSerial is not null) { serial = g.EventSerial; unique = !g.EventSerialSynthesised; }
        else if (usb is not null) { serial = StripLun(usb.Instance); unique = false; }

        Put("vendor", vendor); Put("product", product);
        Put("vendor_id", vid is null ? null : "0x" + vid.ToUpperInvariant()); Put("product_id", pid is null ? null : "0x" + pid.ToUpperInvariant());
        Put("revision", revision);
        Put("serial_number", serial);
        if (serial is not null && !unique) f["serial_is_unique"] = "no";
        if (serial is not null && unique)
        {
            var label = string.Join(' ', new[] { vendor, product }.Where(x => !string.IsNullOrWhiteSpace(x)));
            if (label.Length == 0) label = name ?? "USB device";
            f["physical_device"] = $"{label} (serial {serial})";
        }

        // times: Properties 0065/0066/0067, with event and setupapi cross-checks
        var firstProp = g.Nodes.Select(n => n.FirstInstall).Where(t => t is not null).Min();
        var lastArrivalProp = g.Nodes.Select(n => n.LastArrival).Where(t => t is not null).Max();
        var lastRemovalProp = g.Nodes.Select(n => n.LastRemoval).Where(t => t is not null).Max();

        var connects = ConnectClusters(g);
        var firstEvent = connects.Count > 0 ? connects[0] : (DateTime?)null;
        var setupFirst = g.Setup.Count > 0 ? g.Setup.OrderBy(s => s.Local).First() : null;
        var removals = g.Partition.Where(p => !p.Connect).Select(p => p.TimeUtc).Concat(g.Pnp.Where(p => p.EventId == 420).Select(p => p.TimeUtc)).ToList();

        string? firstSrc = null, lastSrc = null, removedSrc = null;
        DateTime? first = firstProp; if (first is not null) firstSrc = "Properties 0065 (first install)";
        if (first is null && firstEvent is not null) { first = firstEvent; firstSrc = "earliest Partition/Diagnostic or Kernel-PnP connect record"; }
        DateTime? last = lastArrivalProp; if (last is not null) lastSrc = "Properties 0066 (last arrival)";
        if (connects.Count > 0 && (last is null || connects[^1] > last)) { last = connects[^1]; lastSrc = "latest Partition/Diagnostic or Kernel-PnP connect record (newer than, or in place of, Properties 0066)"; }
        DateTime? removed = lastRemovalProp; if (removed is not null) removedSrc = "Properties 0067 (last removal)";
        if (removals.Count > 0 && (removed is null || removals.Max() > removed)) { removed = removals.Max(); removedSrc = "latest Partition/Diagnostic disconnect or Kernel-PnP 420 record"; }

        if (first is not null) Put("first_connected", Fmt(first));
        else if (setupFirst is not null) Put("first_connected", LocalToUtc(setupFirst.Local));
        Put("last_connected", Fmt(last));
        Put("last_removed", Fmt(removed));

        f["connection_count"] = connects.Count.ToString(CultureInfo.InvariantCulture);
        if (connects.Count == 0) f.Remove("connection_count");
        else Put("connect_times", string.Join("; ", connects.TakeLast(ConnectCap).Select(t => Fmt(t)))
                + (connects.Count > ConnectCap ? $" (latest {ConnectCap} of {connects.Count})" : ""));
        f["attached_now"] = "unknown";

        // volume
        var vol = g.Labels.Count > 0 ? g.Labels.First(l => !string.IsNullOrWhiteSpace(l)) : wpd?.Friendly?.Trim();
        Put("volume_name", vol);
        if (!string.Equals(name, vol, StringComparison.OrdinalIgnoreCase)) Put("device_name", name);
        var letters = string.Join("; ", g.DriveLetters);
        if (letters.Length > 0 && !string.Equals(letters, vol, StringComparison.OrdinalIgnoreCase)) Put("mount_point", letters);
        if (g.VolumeGuids.Count > 0) Put("volume_guid", string.Join("; ", g.VolumeGuids.Select(x => "{" + x + "}")));

        var vbrs = g.Partition.SelectMany(p => p.Vbrs).Select(UsbEventSources.ParseVbr).Where(v => v is not null).Select(v => v!).ToList();
        var vsns = new SortedSet<string>(g.Vsns, StringComparer.Ordinal);
        foreach (var v in vbrs) vsns.Add(v.VolumeSerial);
        if (vsns.Count > 0) Put("volume_serial", string.Join("; ", vsns));
        var fs = vbrs.Select(v => v.Filesystem).Distinct().ToList();
        if (fs.Count > 0) Put("filesystem", string.Join("; ", fs));
        Put("reformatted_between", ReformattedBetween(g.Partition));
        var cap = g.Partition.Where(p => p.Capacity > 0).Select(p => p.Capacity!.Value).DefaultIfEmpty(0).Max();
        if (cap > 0) Put("capacity", Common.HardwareText.DescribeCapacity(cap));

        // users
        if (g.Users.Count > 0) Put("users", string.Join("; ", g.Users.Keys.OrderBy(u => u, StringComparer.OrdinalIgnoreCase)));

        // examiner media
        if (examinerSerial is not null && serial is not null && unique
            && string.Equals(Licensing.DeviceFingerprint.CanonicalUsbSerial(serial), examinerSerial, StringComparison.Ordinal))
            f["is_examiner_media"] = "yes";

        return (f, last ?? first, cap);
    }

    /// <summary>Formatting writes a new volume serial, so two connections of one drive that share no serial bracket a reformat.</summary>
    internal static string? ReformattedBetween(IEnumerable<UsbPartitionEvent> events)
    {
        var spans = new List<string>();
        (DateTime At, HashSet<string> Serials)? prev = null;
        foreach (var e in events.Where(p => p.Connect).OrderBy(p => p.TimeUtc))
        {
            var now = e.Vbrs.Select(UsbEventSources.ParseVbr).Where(v => v is not null).Select(v => v!.VolumeSerial).ToHashSet(StringComparer.Ordinal);
            if (now.Count == 0) continue; // encrypted or unreadable boot records prove nothing
            if (prev is { } p && !p.Serials.Overlaps(now)) spans.Add($"{Fmt(p.At)} and {Fmt(e.TimeUtc)}");
            prev = (e.TimeUtc, now);
        }
        return spans.Count == 0 ? null : string.Join("; ", spans);
    }

    /// <summary>Connection times: 1006 arrivals plus Kernel-PnP 400/410, merged within two minutes so one plug-in is one entry.</summary>
    private static List<DateTime> ConnectClusters(Group g)
    {
        var times = g.Partition.Where(p => p.Connect).Select(p => p.TimeUtc)
            .Concat(g.Pnp.Where(p => p.EventId is 400 or 410).Select(p => p.TimeUtc)).OrderBy(t => t).ToList();
        var clusters = new List<DateTime>();
        foreach (var t in times)
            if (clusters.Count == 0 || t - clusters[^1] > ConnectMergeWindow) clusters.Add(t);
        return clusters;
    }
}
