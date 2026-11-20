using System.Globalization;
using System.IO.Compression;
using System.Text;
using System.Text.RegularExpressions;
using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.Linux;

/// <summary>One kernel or udisksd log record, from journald or a rotated text log.</summary>
internal readonly record struct UsbLogLine(DateTimeOffset Time, string Boot, string Ident, string Message, string Origin);

/// <summary>One physical device (VID, PID, serial) with every connect folded in (CLAUDE.md 2c).</summary>
internal sealed class UsbHistoryDevice
{
    public string Vid = "", Pid = "";
    public string? Product, Manufacturer, Serial, Revision, Filesystem, FsUuid;
    public long CapacityBytes;
    public bool IsStorage, IsUas;
    public string? ExcludedKind;
    public List<DateTimeOffset> Connects = new();
    public DateTimeOffset? LastRemoved;
    public List<(DateTimeOffset T, string Path, int Uid)> Mounts = new();
    public string Key => LinuxUsbHistory.KeyOf(Vid, Pid, Serial, Product);
}

/// <summary>
/// Linux USB device history (docs/PLAN-USB-DEVICE-HISTORY.md 4.3). Linux keeps no USBSTOR registry, so the
/// history is carved from the kernel's own USB lines (journald natively, rotated text logs only for the
/// time range before the journal begins) and the udisks mount lines, then folded into one row per device.
/// This type is pure (lines in, devices out); the I/O lives in <see cref="ReadLogs"/>.
/// </summary>
internal static class LinuxUsbHistory
{
    public const long JournalByteBudget = 1L << 30;                       // plan 6: 1 GB
    public static readonly TimeSpan JournalTimeBudget = TimeSpan.FromSeconds(20);
    public const long TextByteBudget = 256L * 1024 * 1024;                // plan 6: gz/text logs 256 MB total
    private const int ConnectCap = 50;
    private static readonly TimeSpan Rx = TimeSpan.FromSeconds(1);

    internal static readonly JournaldParser.JournalMatch Match = new(
        new[] { "_TRANSPORT", "SYSLOG_IDENTIFIER" },
        static (k, v) => k == "_TRANSPORT" ? v == "kernel" : v == "udisksd");

    private const string PortRx = @"(?:usb\d+|\d+-\d+(?:\.\d+)*)";
    private static readonly Regex NewDevRe = new($@"^usb ({PortRx}): new .*?USB device number (\d+)", RegexOptions.Compiled, Rx);
    private static readonly Regex FoundRe = new($@"^usb ({PortRx}): New USB device found, idVendor=([0-9a-fA-F]{{4}}), idProduct=([0-9a-fA-F]{{4}}), bcdDevice=\s*([0-9a-fA-F.]+)", RegexOptions.Compiled, Rx);
    private static readonly Regex StrRe = new($@"^usb ({PortRx}): (Product|Manufacturer|SerialNumber): (.*)$", RegexOptions.Compiled, Rx);
    private static readonly Regex DiscRe = new($@"^usb ({PortRx}): USB disconnect, device number", RegexOptions.Compiled, Rx);
    private static readonly Regex DriverRe = new(@"^(usb-storage|uas|hub|usbhid|hid-generic|uvcvideo|btusb|snd-usb-audio) (\d+-\d+(?:\.\d+)*):\d+\.\d+: ", RegexOptions.Compiled, Rx);
    private static readonly Regex InputRe = new(@"^input: .* as /devices/.*/(\d+-\d+(?:\.\d+)*):\d+\.\d+/", RegexOptions.Compiled, Rx);
    private static readonly Regex HostRe = new(@"^scsi host(\d+): (usb-storage|uas)(?: (\d+-\d+(?:\.\d+)*):\d+\.\d+)?", RegexOptions.Compiled, Rx);
    private static readonly Regex DiskRe = new(@"^sd (\d+):\d+:\d+:\d+: \[(sd[a-z]+)\] (\d+) (\d+)-byte logical blocks: \((.+?)\)", RegexOptions.Compiled, Rx);
    private static readonly Regex FsRe = new(@"^(EXT4-fs|FAT-fs|exFAT-fs|XFS|ntfs3?) \((sd[a-z]+)\d*\)", RegexOptions.Compiled, Rx);
    private static readonly Regex UuidRe = new(@"mounted filesystem ([0-9a-fA-F-]{36})", RegexOptions.Compiled, Rx);
    private static readonly Regex MountRe = new(@"^Mounted (/dev/(sd[a-z]+)\d*) at (.+) on behalf of uid (\d+)\s*$", RegexOptions.Compiled, Rx);

    public static string KeyOf(string vid, string pid, string? serial, string? product) =>
        string.IsNullOrEmpty(serial) ? $"{vid}:{pid}:p:{product}".ToLowerInvariant() : $"{vid}:{pid}:s:{serial}".ToLowerInvariant();

    /// <summary>Cheap pre-filter so a year of kernel text never reaches the state machine.</summary>
    internal static bool IsRelevant(string ident, string msg) =>
        ident == "udisksd"
            ? msg.StartsWith("Mounted ", StringComparison.Ordinal) || msg.StartsWith("Unmounted ", StringComparison.Ordinal)
            : msg.StartsWith("Linux version ", StringComparison.Ordinal) || msg.Contains("usb", StringComparison.OrdinalIgnoreCase) || msg.StartsWith("scsi host", StringComparison.Ordinal)
              || msg.StartsWith("sd ", StringComparison.Ordinal) || msg.StartsWith("input:", StringComparison.Ordinal)
              || msg.Contains("-fs (sd", StringComparison.Ordinal) || msg.StartsWith("XFS (sd", StringComparison.Ordinal)
              || msg.StartsWith("ntfs", StringComparison.Ordinal) || msg.StartsWith("hub ", StringComparison.Ordinal)
              || msg.StartsWith("uvcvideo", StringComparison.Ordinal) || msg.StartsWith("btusb", StringComparison.Ordinal);

    private sealed class Session
    {
        public string Port = "", Boot = "";
        public DateTimeOffset Start;
        public DateTimeOffset? End;
        public string Vid = "", Pid = "";
        public string? Product, Mfr, Serial, Rev, Fs, Uuid, Excl;
        public long CapBytes;
        public bool Storage, Uas, Bound;
        public List<(DateTimeOffset, string, int)> Mounts = new();
    }

    /// <summary>Runs the per-(boot, bus-port) state machine over time-ordered lines and folds sessions into devices.</summary>
    public static (List<UsbHistoryDevice> Devices, Dictionary<string, int> Excluded, int UnattributedMounts, HashSet<string> ExcludedKeys, int AmbiguousUas) Build(IEnumerable<UsbLogLine> input, bool keepExcluded = false)
    {
        var open = new Dictionary<(string, string), Session>();
        var hosts = new Dictionary<(string, string), Session>();
        var disks = new Dictionary<(string, string), Session>();
        var all = new List<Session>();
        int unattributed = 0, ambiguousUas = 0;

        Session Open(UsbLogLine l, string port)
        {
            if (open.TryGetValue((l.Boot, port), out var prev) && prev.End is null)
                Release(prev, null); // port reused with no disconnect seen (reboot in a text log): end time unknown
            var s = new Session { Port = port, Boot = l.Boot, Start = l.Time };
            open[(l.Boot, port)] = s;
            all.Add(s);
            return s;
        }
        Session? Cur(UsbLogLine l, string port) => open.TryGetValue((l.Boot, port), out var s) && s.End is null ? s : null;
        void Release(Session s, DateTimeOffset? end)
        {
            s.End = end;
            open.Remove((s.Boot, s.Port));
            foreach (var d in hosts.Where(x => x.Value == s).Select(x => x.Key).ToList()) hosts.Remove(d);
            foreach (var d in disks.Where(x => x.Value == s).Select(x => x.Key).ToList()) disks.Remove(d);
        }
        static void Bind(Session s, string driver)
        {
            s.Bound = true;
            switch (driver)
            {
                case "usb-storage": s.Storage = true; break;
                case "uas": s.Storage = true; s.Uas = true; break;
                case "hub": s.Excl ??= "hub"; break;
                case "usbhid" or "hid-generic" or "input": s.Excl ??= "HID (keyboard/mouse/etc.)"; break;
                case "uvcvideo": s.Excl ??= "webcam"; break;
                case "btusb": s.Excl ??= "Bluetooth adapter"; break;
                case "snd-usb-audio": s.Excl ??= "audio"; break;
            }
        }

        foreach (var l in input.OrderBy(x => x.Time))
        {
            var m = l.Message;
            if (l.Ident == "udisksd")
            {
                var um = MountRe.Match(m);
                if (um.Success)
                {
                    if (disks.TryGetValue((l.Boot, um.Groups[2].Value), out var ds) && int.TryParse(um.Groups[4].Value, out var uid))
                    {
                        ds.Mounts.Add((l.Time, um.Groups[3].Value, uid));
                    }
                    else unattributed++;
                }
                continue;
            }

            Match x;
            if ((x = NewDevRe.Match(m)).Success) { Open(l, x.Groups[1].Value); }
            else if ((x = FoundRe.Match(m)).Success)
            {
                var s = Cur(l, x.Groups[1].Value) ?? Open(l, x.Groups[1].Value);
                s.Vid = x.Groups[2].Value.ToLowerInvariant(); s.Pid = x.Groups[3].Value.ToLowerInvariant(); s.Rev = x.Groups[4].Value;
                if (s.Vid == "1d6b") s.Excl = "root hub";
            }
            else if ((x = StrRe.Match(m)).Success)
            {
                if (Cur(l, x.Groups[1].Value) is { } s)
                {
                    var v = EncryptionScan.Sanitize(x.Groups[3].Value.Trim());
                    switch (x.Groups[2].Value) { case "Product": s.Product = v; break; case "Manufacturer": s.Mfr = v; break; default: s.Serial = v; break; }
                }
            }
            else if ((x = DiscRe.Match(m)).Success)
            {
                if (Cur(l, x.Groups[1].Value) is { } s) { Release(s, l.Time); }
            }
            else if ((x = DriverRe.Match(m)).Success)
            {
                if (Cur(l, x.Groups[2].Value) is { } s) { Bind(s, x.Groups[1].Value); }
            }
            else if ((x = InputRe.Match(m)).Success)
            {
                if (Cur(l, x.Groups[1].Value) is { } s) { Bind(s, "input"); }
            }
            else if ((x = HostRe.Match(m)).Success)
            {
                Session? s;
                if (x.Groups[3].Success) s = Cur(l, x.Groups[3].Value);
                else
                {
                    // UAS logs no port: join only when exactly one non-excluded, non-storage device connected in this boot within the 30 s before the line.
                    var cands = open.Values.Where(o => o.Boot == l.Boot && o.Excl is null && !o.Storage && !o.Bound && o.Vid.Length > 0 && (l.Time - o.Start).TotalSeconds is >= 0 and <= 30).ToList();
                    s = cands.Count == 1 ? cands[0] : null;
                    if (s is null) ambiguousUas++;
                }
                if (s is not null) { Bind(s, x.Groups[2].Value); hosts[(l.Boot, x.Groups[1].Value)] = s; }
            }
            else if ((x = DiskRe.Match(m)).Success)
            {
                if (hosts.TryGetValue((l.Boot, x.Groups[1].Value), out var s))
                {
                    if (long.TryParse(x.Groups[3].Value, out var blocks) && long.TryParse(x.Groups[4].Value, out var bsz) && blocks > 0 && bsz > 0 && blocks <= long.MaxValue / bsz) s.CapBytes = blocks * bsz;
                    disks[(l.Boot, x.Groups[2].Value)] = s;
                }
            }
            else if ((x = FsRe.Match(m)).Success)
            {
                if (disks.TryGetValue((l.Boot, x.Groups[2].Value), out var s))
                {
                    s.Fs = x.Groups[1].Value switch { "EXT4-fs" => "ext4", "FAT-fs" => "vfat", "exFAT-fs" => "exfat", "XFS" => "xfs", _ => "ntfs" };
                    var u = UuidRe.Match(m);
                    if (u.Success) s.Uuid = u.Groups[1].Value;
                }
            }
        }

        var devices = new Dictionary<string, UsbHistoryDevice>();
        foreach (var s in all)
        {
            if (s.Vid.Length == 0) continue; // never saw an idVendor line: nothing to identify the device by
            var key = KeyOf(s.Vid, s.Pid, s.Serial, s.Product);
            if (!devices.TryGetValue(key, out var d))
                devices[key] = d = new UsbHistoryDevice { Vid = s.Vid, Pid = s.Pid, Serial = s.Serial, Product = s.Product };
            d.Product ??= s.Product; d.Manufacturer ??= s.Mfr; d.Revision = s.Rev ?? d.Revision;
            d.Connects.Add(s.Start);
            if (s.End is { } e && (d.LastRemoved is null || e > d.LastRemoved)) d.LastRemoved = e;
            d.IsStorage |= s.Storage || s.CapBytes > 0; d.IsUas |= s.Uas;
            if (s.CapBytes > 0) d.CapacityBytes = s.CapBytes; d.Filesystem = s.Fs ?? d.Filesystem; d.FsUuid = s.Uuid ?? d.FsUuid;
            d.ExcludedKind ??= s.Excl;
            foreach (var mt in s.Mounts) d.Mounts.Add((mt.Item1, mt.Item2, mt.Item3));
        }

        var excluded = new Dictionary<string, int>();
        var excludedKeys = new HashSet<string>();
        var kept = new List<UsbHistoryDevice>();
        foreach (var d in devices.Values)
        {
            if (!keepExcluded && !d.IsStorage && d.ExcludedKind is not null)
            {
                excluded[d.ExcludedKind] = excluded.GetValueOrDefault(d.ExcludedKind) + 1;
                excludedKeys.Add(d.Key);
                continue;
            }
            kept.Add(d);
        }
        return (kept.OrderBy(d => d.Connects.Min()).ToList(), excluded, unattributed, excludedKeys, ambiguousUas);
    }

    /// <summary>Fact fields for one device in the cross-OS USB Device History schema; empty keys omitted.</summary>
    public static Dictionary<string, string?> ToFields(UsbHistoryDevice d, bool? attachedNow, Func<int, string?> uidName)
    {
        static string T(DateTimeOffset t) => t.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);
        var f = new Dictionary<string, string?>();
        void Put(string k, string? v) { if (!string.IsNullOrWhiteSpace(v)) f[k] = v; }

        var connects = d.Connects.OrderBy(t => t).ToList();
        var lastMount = d.Mounts.OrderBy(m => m.T).Select(m => ((DateTimeOffset, string, int)?)(m.T, m.Path, m.Uid)).LastOrDefault();
        var users = d.Mounts.Select(m => uidName(m.Uid) ?? $"uid {m.Uid}").Distinct().ToList();
        string mountPath = lastMount?.Item2 ?? "";

        var volName = mountPath.Length > 0 ? mountPath.TrimEnd('/').Split('/')[^1] : null;
        Put("volume_name", volName);
        if (!string.Equals(d.Product, volName, StringComparison.OrdinalIgnoreCase)) Put("device_name", d.Product);
        Put("vendor", d.Manufacturer); Put("product", d.Product);
        Put("vendor_id", Hex(d.Vid)); Put("product_id", Hex(d.Pid)); Put("revision", d.Revision); Put("serial_number", d.Serial);
        if (string.IsNullOrEmpty(d.Serial)) f["serial_is_unique"] = "no";
        Put("first_connected", T(connects[0]));
        Put("last_connected", T(connects[^1]));
        Put("last_removed", d.LastRemoved is { } r ? T(r) : null);
        f["connection_count"] = connects.Count.ToString(CultureInfo.InvariantCulture);
        Put("connect_times", string.Join("; ", connects.TakeLast(ConnectCap).Select(T)) + (connects.Count > ConnectCap ? $" (latest {ConnectCap} of {connects.Count})" : ""));
        if (attachedNow is { } a) f["attached_now"] = a ? "yes" : "no";
        var seg = mountPath.Split('/');
        var plain = volName is not null && (seg.Length == 4 && seg[1] == "media" || seg.Length == 5 && seg[1] == "run" && seg[2] == "media");
        if (!plain) Put("mount_point", mountPath); // /media/<user>/<volume> and /run/media/<user>/<volume> are implied by volume_name
        Put("volume_guid", d.FsUuid); Put("filesystem", d.Filesystem);
        if (d.CapacityBytes > 0) Put("capacity", HardwareText.DescribeCapacity(d.CapacityBytes));
        Put("users", users.Count > 0 ? string.Join("; ", users) : null);
        return f;
    }

    internal static string? Hex(string? id) => string.IsNullOrEmpty(id) ? null : "0x" + id.ToUpperInvariant();

    internal sealed record LinkRow(string Vid, string Pid, string? Serial, string? Product, string? Mfr, long Cap, Dictionary<string, string?> F);

    private static string Label(LinkRow r)
    {
        var l = string.Join(' ', new[] { r.Mfr, r.Product }.Where(x => !string.IsNullOrWhiteSpace(x)));
        return l.Length > 0 ? l : $"USB device 0x{r.Vid.ToUpperInvariant()}/0x{r.Pid.ToUpperInvariant()}";
    }

    private static bool Within1Pct(long a, long b) => a > 0 && b > 0 && Math.Abs(a - b) <= Math.Max(a, b) / 100;

    /// <summary>Adds physical_device (proven: the kernel logged a real SerialNumber) and possibly_same_device (a lead, never promoted).</summary>
    public static (int Proven, int Leads) Link(IReadOnlyList<LinkRow> rows)
    {
        int proven = 0, leads = 0;
        foreach (var r in rows)
        {
            var hasSerial = !string.IsNullOrEmpty(r.Serial);
            var label = hasSerial ? $"{Label(r)} (serial {r.Serial})" : Label(r);
            var parts = new List<string>();
            if (hasSerial) { r.F["physical_device"] = label; proven++; }
            if (!hasSerial)
                foreach (var o in rows.Where(o => o != r && o.Vid == r.Vid && o.Pid == r.Pid && Within1Pct(r.Cap, o.Cap)
                             && (string.IsNullOrEmpty(r.Product) || string.IsNullOrEmpty(o.Product) || string.Equals(r.Product, o.Product, StringComparison.OrdinalIgnoreCase))))
                    parts.Add($"Possibly {(!string.IsNullOrEmpty(o.Serial) ? $"{Label(o)} (serial {o.Serial})" : Label(o))} (0x{r.Vid.ToUpperInvariant()}/0x{r.Pid.ToUpperInvariant()}) — same vendor/product ID and capacity ({HardwareText.DescribeCapacity(r.Cap)}); not proven: the device reports no serial number");
            if (parts.Count > 0) { r.F["possibly_same_device"] = string.Join(" | ", parts); leads++; }
        }
        return (proven, leads);
    }

    // ---- I/O ----------------------------------------------------------------------------------

    public static (List<UsbLogLine> Lines, int JournalLines, int TextLines, DateTimeOffset? JournalEarliest) ReadLogs(
        string moduleId, CollectionContext context, string sub, CancellationToken ct = default, string logDir = "/var/log", bool readJournal = true, DateTimeOffset? cutoffOverride = null)
    {
        var lines = new List<UsbLogLine>();
        DateTimeOffset? earliest = cutoffOverride;
        int journal = 0;
        foreach (var se in readJournal ? JournaldCollector.ReadEntries(moduleId, context, sub, Match, JournalByteBudget, JournalTimeBudget, f => Path.GetFileName(f).StartsWith("system", StringComparison.Ordinal)) : new())
        {
            ct.ThrowIfCancellationRequested();
            var e = se.Entry;
            if (e.RealtimeUsec == 0 || e.RealtimeUsec > 253_402_300_799UL * 1_000_000UL) continue;
            var t = DateTimeOffset.UnixEpoch.AddTicks((long)e.RealtimeUsec * 10);
            if (earliest is null || t < earliest) earliest = t;
            e.Fields.TryGetValue("MESSAGE", out var msg);
            e.Fields.TryGetValue("SYSLOG_IDENTIFIER", out var ident);
            ident = ident == "udisksd" ? "udisksd" : "kernel";
            if (msg is null || !IsRelevant(ident, msg)) continue;
            lines.Add(new UsbLogLine(t, e.BootIdHex, ident, msg, "journald"));
            journal++;
        }

        int text = 0;
        var seen = new HashSet<string>(StringComparer.Ordinal);
        long budget = TextByteBudget;
        var skipped = new List<string>();
        var files = new List<string>();
        try
        {
            if (Directory.Exists(logDir))
                files = Directory.EnumerateFiles(logDir).Where(f =>
                {
                    var n = Path.GetFileName(f);
                    return n.StartsWith("kern.log", StringComparison.Ordinal) || n.StartsWith("syslog", StringComparison.Ordinal) || n.StartsWith("messages", StringComparison.Ordinal);
                }).OrderByDescending(f => File.GetLastWriteTimeUtc(f)).Take(64).ToList();
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException) { }

        foreach (var f in files)
        {
            ct.ThrowIfCancellationRequested();
            var name = Path.GetFileName(f);
            if (name.EndsWith(".xz", StringComparison.Ordinal) || name.EndsWith(".bz2", StringComparison.Ordinal) || name.EndsWith(".zst", StringComparison.Ordinal))
            { skipped.Add(name); continue; }
            if (budget <= 0) { skipped.Add(name + " (byte budget)"); continue; }
            try
            {
                var mtime = new DateTimeOffset(File.GetLastWriteTime(f)); // local: syslog stamps are host-local
                using var fs = new FileStream(f, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                using Stream inner = name.EndsWith(".gz", StringComparison.Ordinal) ? new GZipStream(fs, CompressionMode.Decompress) : fs;
                using var limited = new LimitedStream(inner, budget); // caps DECOMPRESSED bytes, so a gzip bomb stops here
                using var rd = new StreamReader(limited, Encoding.UTF8);
                int fileLines = 0;
                string? raw;
                while ((raw = ReadBoundedLine(rd)) is not null)
                {
                    UsbLogLine? ll;
                    try { ll = ParseTextLine(raw, mtime, name); }
                    catch (RegexMatchTimeoutException) { continue; }
                    if (ll is null) continue;
                    if (earliest is { } cut && ll.Value.Time >= cut) continue; // journald covers this range
                    if (!seen.Add($"{ll.Value.Time.Ticks}|{ll.Value.Ident}|{ll.Value.Message}")) continue; // kern.log and syslog carry the same line
                    lines.Add(ll.Value);
                    fileLines++;
                }
                budget -= limited.Consumed;
                if (limited.Hit) skipped.Add(name + " (byte budget, read partially)");
                text += fileLines;
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"{sub}: read the log file '{f}'. It was opened with the standard file API ({(name.EndsWith(".gz", StringComparison.Ordinal) ? "gzip-decompressed in memory" : "plain text")}); " +
$"{fileLines:N0} USB or storage kernel or udisks line(s) kept from the time range before the journal begins. This may update access time on a strictatime mount.");
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
            {
                skipped.Add($"{name} ({ex.GetType().Name})");
            }
        }
        if (skipped.Count > 0)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{sub}: some text logs were not read in full: {string.Join(", ", skipped)}. xz, bz2 and zst rotations have no decoder here; others hit the {TextByteBudget / (1024 * 1024):N0} MB budget or were unreadable.");
        // Text logs have no boot id: each kernel "Linux version" banner starts a new boot, in time order across files.
        var boot = 0;
        var ordered = lines.Select((l, i) => (l, i)).Where(x => x.l.Boot == "text").OrderBy(x => x.l.Time).ToList();
        foreach (var (l, i) in ordered)
        {
            if (l.Ident == "kernel" && l.Message.StartsWith("Linux version ", StringComparison.Ordinal)) boot++;
            lines[i] = l with { Boot = "text:" + boot };
        }
        return (lines, journal, text, earliest);
    }

    /// <summary>Reads one line keeping at most MaxLineLengthChars and discarding the rest, so a newline-free stream never builds a huge string.</summary>
    internal static string? ReadBoundedLine(StreamReader rd)
    {
        var sb = new StringBuilder();
        int c; bool any = false;
        while ((c = rd.Read()) >= 0)
        {
            any = true;
            if (c == '\n') break;
            if (sb.Length < LinuxTextLogReader.MaxLineLengthChars && c != '\r') sb.Append((char)c);
        }
        return any ? sb.ToString() : null;
    }

    /// <summary>Read-only wrapper that reports EOF after a byte limit and records that it did.</summary>
    internal sealed class LimitedStream : Stream
    {
        private readonly Stream _s; private long _left;
        public long Consumed { get; private set; }
        public bool Hit { get; private set; }
        public LimitedStream(Stream s, long limit) { _s = s; _left = Math.Max(0, limit); }
        public override int Read(byte[] buffer, int offset, int count)
        {
            if (_left <= 0) { Hit = true; return 0; }
            var n = _s.Read(buffer, offset, (int)Math.Min(count, _left));
            _left -= n; Consumed += n;
            return n;
        }
        public override bool CanRead => true; public override bool CanSeek => false; public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override long Seek(long o, SeekOrigin r) => throw new NotSupportedException();
        public override void SetLength(long v) => throw new NotSupportedException();
        public override void Write(byte[] b, int o, int c) => throw new NotSupportedException();
    }

    private static readonly Regex IsoRe = new(@"^(\d{4}-\d\d-\d\dT[\d:.]+(?:Z|[+-]\d\d:?\d\d)?) \S+ ([^\s:\[]+)(?:\[\d+\])?: (.*)$", RegexOptions.Compiled, Rx);
    private static readonly Regex TradRe = new(@"^([A-Z][a-z]{2}\s+\d{1,2} \d\d:\d\d:\d\d) \S+ ([^\s:\[]+)(?:\[\d+\])?: (.*)$", RegexOptions.Compiled, Rx);
    private static readonly Regex UptimeRe = new(@"^\[\s*\d+\.\d+\]\s*", RegexOptions.Compiled, Rx);

    /// <summary>Parses one rsyslog line (ISO or traditional) to a kernel/udisksd record; traditional stamps are host-local with no year, so the year comes from the file's mtime.</summary>
    internal static UsbLogLine? ParseTextLine(string line, DateTimeOffset fileMtime, string origin)
    {
        if (!line.Contains(" kernel:", StringComparison.Ordinal) && !line.Contains(" udisksd", StringComparison.Ordinal)) return null;
        DateTimeOffset t; string ident, msg;
        var m = IsoRe.Match(line);
        if (m.Success)
        {
            if (!DateTimeOffset.TryParse(m.Groups[1].Value, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out t)) return null;
            ident = m.Groups[2].Value; msg = m.Groups[3].Value;
        }
        else if ((m = TradRe.Match(line)).Success)
        {
            var stamp = Regex.Replace(m.Groups[1].Value, @"\s+", " ");
            if (!DateTime.TryParseExact($"{fileMtime.Year} {stamp}", "yyyy MMM d HH:mm:ss", CultureInfo.InvariantCulture, DateTimeStyles.None, out var local)) return null;
            if (local > fileMtime.DateTime.AddDays(1)) local = local.AddYears(-1); // December line in a January-rotated file
            t = new DateTimeOffset(local, TimeZoneInfo.Local.GetUtcOffset(local));
            ident = m.Groups[2].Value; msg = m.Groups[3].Value;
        }
        else return null;
        if (ident != "kernel" && ident != "udisksd") return null;
        msg = UptimeRe.Replace(msg, "");
        return IsRelevant(ident, msg) ? new UsbLogLine(t, "text", ident, msg, origin) : null;
    }
}
