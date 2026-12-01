using System.Globalization;
using System.IO.Compression;
using System.Text;
using System.Text.RegularExpressions;
using ForenSight.Core;

namespace ForenSight.Modules.Mobile.Android;

/// <summary>
/// The phone's IMEI / MEID, read without root, in order: <c>service call iphonesubinfo</c>, maker getprops, the saved bugreport text.
/// Every IMEI is accepted only when its Luhn check digit holds; the source that gave it is recorded. Pure parsers plus one adb orchestration.
/// </summary>
internal static partial class AndroidImei
{
    internal const string NotFoundAdvice = "Not recovered over adb. Dial *#06# on the phone and photograph the screen.";

    internal sealed record Found(string? Imei1, string? Imei2, string? Meid, string Source, string Note)
    {
        public bool Any => Imei1 is not null || Imei2 is not null || Meid is not null;
    }

    /// <summary>Maker props known to carry the numbers (RIL/NV-backed; absent on most phones). A wrong name is harmless: the value must pass Luhn.</summary>
    internal static readonly string[] ImeiProps =
    {
        "ro.ril.oem.imei", "ro.ril.oem.imei1", "persist.radio.imei", "persist.radio.imei1", "vendor.gsm.imei", "ro.gsm.imei", "ro.ril.oem.imei2", "persist.radio.imei2",
    };
    internal static readonly string[] MeidProps = { "ro.ril.oem.meid", "persist.radio.meid" };

    /// <summary>The 15-digit IMEI check (Luhn over all digits).</summary>
    internal static bool ValidImei(string? s)
    {
        if (s is not { Length: 15 } || !s.All(char.IsAsciiDigit)) return false;
        var sum = 0;
        for (var i = 0; i < 15; i++)
        {
            var d = s[14 - i] - '0';
            if (i % 2 == 1) { d *= 2; if (d > 9) d -= 9; }
            sum += d;
        }
        return sum % 10 == 0;
    }

    private static bool ValidMeid(string? s) => s is { Length: 14 } && s.All(char.IsAsciiHexDigit) && s.Any(char.IsAsciiLetterOrDigit) && !s.All(c => c == '0');

    [GeneratedRegex(@"0x[0-9a-fA-F]+:\s*((?:[0-9a-fA-F]{8}\s*)+)")] private static partial Regex ParcelRowRx();

    /// <summary>Decodes a <c>service call</c> Parcel dump: word 0 is the status (non-zero = the service threw), then a UTF-16 string (length, then two chars per word).
    /// Returns null when the text is not a parcel. Untrusted input: every index is bounds-checked.</summary>
    internal static (int Status, string Text)? DecodeParcel(string? output)
    {
        if (string.IsNullOrEmpty(output) || !output.Contains("Parcel(", StringComparison.Ordinal)) return null;
        var words = new List<uint>();
        foreach (Match m in ParcelRowRx().Matches(output))
            foreach (var w in m.Groups[1].Value.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries))
                if (words.Count < 512) words.Add(uint.Parse(w, NumberStyles.HexNumber, CultureInfo.InvariantCulture));
        if (words.Count < 2) return null;
        var status = unchecked((int)words[0]);
        var len = unchecked((int)words[1]);
        if (len <= 0 || len > 400) return (status, "");
        var sb = new StringBuilder();
        for (var i = 0; i < len && 2 + i / 2 < words.Count; i++)
        {
            var w = words[2 + i / 2];
            sb.Append((char)(i % 2 == 0 ? w & 0xFFFF : w >> 16));
        }
        return (status, sb.ToString());
    }

    private static IEnumerable<string> Split(string? v) => (v ?? "").Split(new[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

    /// <summary>Maker getprops: the first valid IMEI is slot 1, the next distinct one slot 2.</summary>
    internal static Found? FromProps(IReadOnlyDictionary<string, string> props)
    {
        var imeis = new List<string>();
        var used = new List<string>();
        foreach (var p in ImeiProps)
            if (props.TryGetValue(p, out var v))
                foreach (var c in Split(v))
                    if (ValidImei(c) && !imeis.Contains(c)) { imeis.Add(c); used.Add(p); }
        string? meid = null;
        foreach (var p in MeidProps)
            if (props.TryGetValue(p, out var v) && Split(v).FirstOrDefault(ValidMeid) is { } m) { meid = m.ToUpperInvariant(); used.Add(p); break; }
        if (imeis.Count == 0 && meid is null) return null;
        return new Found(imeis.ElementAtOrDefault(0), imeis.ElementAtOrDefault(1), meid, "maker system property (" + string.Join(", ", used) + ")", "");
    }

    [GeneratedRegex(@"(?:\bIMEI(?:\s?\d)?|\bMEID|\bDevice ?ID|\bmImei|\bmMeid)\s*[:=]\s*(?<v>\d{15}|[0-9A-Fa-f]{14})\b", RegexOptions.IgnoreCase)] private static partial Regex TextRx();

    /// <summary>Scans bugreport text lines for IMEI / MEID / "Device ID" lines (older Android prints them in dumpsys iphonesubinfo; Android 10+ redacts them).</summary>
    internal static Found? FromText(IEnumerable<string> lines, string sourceName)
    {
        var imeis = new List<string>();
        string? meid = null;
        foreach (var line in lines)
        {
            if (line.Length > 400 || line.IndexOf("IMEI", StringComparison.OrdinalIgnoreCase) < 0 && line.IndexOf("MEID", StringComparison.OrdinalIgnoreCase) < 0
                && line.IndexOf("Device ID", StringComparison.OrdinalIgnoreCase) < 0 && line.IndexOf("DeviceID", StringComparison.OrdinalIgnoreCase) < 0 && line.IndexOf("mImei", StringComparison.OrdinalIgnoreCase) < 0) continue;
            foreach (Match m in TextRx().Matches(line))
            {
                var v = m.Groups["v"].Value;
                if (ValidImei(v)) { if (!imeis.Contains(v)) imeis.Add(v); }
                else if (v.Length == 14 && ValidMeid(v)) meid ??= v.ToUpperInvariant();
            }
            if (imeis.Count >= 2 && meid is not null) break;
        }
        return imeis.Count == 0 && meid is null ? null
            : new Found(imeis.ElementAtOrDefault(0), imeis.ElementAtOrDefault(1), meid, "the saved bugreport text (" + sourceName + ")", "");
    }

    /// <summary>Streams the main dumpstate text of each kept bugreport zip. Entries are read, never extracted.</summary>
    internal static Found? FromBugreportZip(string zipPath, CancellationToken ct)
    {
        using var zip = ZipFile.OpenRead(zipPath);
        var main = AndroidSyslogs.MainEntry(zip);
        if (main is null) return null;
        IEnumerable<string> Lines()
        {
            using var r = new StreamReader(main.Open(), new UTF8Encoding(false), false, 1 << 20);
            string? l;
            while ((l = r.ReadLine()) is not null) { ct.ThrowIfCancellationRequested(); yield return l; }
        }
        return FromText(Lines(), Path.GetFileName(zipPath));
    }

    /// <summary>The shell attempts for <c>service call iphonesubinfo</c>. Codes differ by Android version, so several are tried and Luhn decides: 1 = getDeviceId (Android up to 9,
    /// no argument before 5.1, calling package after); 3 = getDeviceIdForPhone(slot, package); 4 = getImeiForSubscriber(subId, package) (Android 7 to 9; 10+ add a feature id). Android 10+ denies the shell
    /// (READ_PRIVILEGED_PHONE_STATE). Transaction numbers follow IPhoneSubInfo.aidl and community write-ups; they are NOT verified on hardware.</summary>
    internal static IEnumerable<(int Slot, string[] Args)> Attempts()
    {
        const string Pkg = "com.android.shell";
        yield return (0, new[] { "1" });
        yield return (0, new[] { "1", "s16", Pkg });
        for (var slot = 0; slot < 2; slot++)
        {
            var s = slot.ToString(CultureInfo.InvariantCulture);
            yield return (slot, new[] { "3", "i32", s, "s16", Pkg });
            yield return (slot, new[] { "4", "i32", s, "s16", Pkg });
            yield return (slot, new[] { "3", "i32", s });
        }
    }

    /// <summary>Runs the three sources in order and returns the first that yields a number, plus what each source said (for the footprint).</summary>
    internal static async Task<(Found? Result, List<string> Trail)> ResolveAsync(AdbClient adb, IReadOnlyDictionary<string, string> props, string phoneFolder, CancellationToken ct)
    {
        var trail = new List<string>();
        // (a) service call iphonesubinfo
        string? i1 = null, i2 = null;
        var denied = false;
        foreach (var (slot, args) in Attempts())
        {
            if (denied) break;
            if (slot == 0 && i1 is not null) continue; // slot 1 is read only once slot 0 answered
            if (slot == 1 && (i1 is null || i2 is not null)) continue;
            string? output;
            try { output = await adb.ShellAsync("Device", ct, new[] { "service", "call", "iphonesubinfo" }.Concat(args).ToArray()); }
            catch (Exception ex) when (ex is not OperationCanceledException) { trail.Add("service call failed: " + ex.GetType().Name); break; }
            if (DecodeParcel(output) is not { } p) continue;
            if (p.Status != 0) { denied |= p.Text.Contains("Security", StringComparison.OrdinalIgnoreCase) || p.Text.Contains("permission", StringComparison.OrdinalIgnoreCase); continue; }
            var digits = new string(p.Text.Where(char.IsAsciiDigit).ToArray());
            if (!ValidImei(digits)) continue;
            if (slot == 0 && i1 is null) i1 = digits;
            else if (slot == 1 && digits != i1) i2 ??= digits;
        }
        trail.Add(i1 is not null ? "service call iphonesubinfo: a valid IMEI was decoded" : denied ? "service call iphonesubinfo: refused (Android 10+ denies the shell READ_PRIVILEGED_PHONE_STATE)" : "service call iphonesubinfo: no valid IMEI in the reply");
        if (i1 is not null)
            return (new Found(i1, i2, null, "adb 'service call iphonesubinfo' (decoded Parcel; transaction code varies by Android version)", ""), trail);

        // (b) maker getprops
        if (FromProps(props) is { } fp) { trail.Add("maker system properties: found"); return (fp, trail); }
        trail.Add("maker system properties: none of " + string.Join(", ", ImeiProps.Concat(MeidProps)) + " held a valid number");

        // (c) bugreport zips already saved by the Syslogs module (never re-run here)
        var syslogs = Path.Combine(phoneFolder, "syslogs");
        List<string> zips;
        try { zips = Directory.Exists(syslogs) ? PhoneFiles.Regular(syslogs, n => n.EndsWith(".zip", StringComparison.OrdinalIgnoreCase), recurse: false, out _) : new List<string>(); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { zips = new List<string>(); }
        foreach (var z in zips)
            try
            {
                if (await Task.Run(() => FromBugreportZip(z, ct), ct) is { } fz) { trail.Add("saved bugreport: found"); return (fz, trail); }
            }
            catch (Exception ex) when (ex is InvalidDataException or IOException or NotSupportedException or UnauthorizedAccessException) { trail.Add($"saved bugreport '{Path.GetFileName(z)}' unreadable ({ex.GetType().Name})"); }
        trail.Add(zips.Count == 0 ? "saved bugreport: none in the case folder yet (the Syslogs module may run after this one)" : $"saved bugreport: {zips.Count:N0} zip(s) checked, no IMEI line (Android 10+ redacts it)");
        // (d) The Collector app: TelephonyManager.getImei needs READ_PRIVILEGED_PHONE_STATE on Android 10+, which an ordinary app cannot hold, so it is not attempted.
        return (null, trail);
    }
}
