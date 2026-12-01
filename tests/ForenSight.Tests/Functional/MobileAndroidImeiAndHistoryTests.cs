using System.IO.Compression;
using System.Text;
using ForenSight.Modules.Mobile.Android;
using Xunit;
using static ForenSight.Modules.Mobile.Android.AndroidSyslogsParsers;

namespace ForenSight.Tests.Functional;

/// <summary>Android IMEI recovery and the older-history parsers, on SYNTHETIC text only (the IMEI is the public Luhn example).</summary>
public sealed class MobileAndroidImeiAndHistoryTests
{
    private const string Imei = "490154203237518";
    private static readonly Clock Ist = new(TimeZoneInfo.FindSystemTimeZoneById("Asia/Kolkata"), null, "test");

    private static string Parcel(int status, string text)
    {
        var words = new List<uint> { unchecked((uint)status), (uint)text.Length };
        for (var i = 0; i < text.Length; i += 2) words.Add(text[i] | (i + 1 < text.Length ? (uint)text[i + 1] << 16 : 0));
        return "Result: Parcel(\n" + string.Join("\n", words.Chunk(4).Select((c, r) => $"  0x{r * 16:x8}: " + string.Join(" ", c.Select(w => w.ToString("x8"))) + "   '........')")) ;
    }

    [Fact]
    public void Luhn_accepts_a_real_imei_and_rejects_a_changed_digit()
    {
        Assert.True(AndroidImei.ValidImei(Imei));
        Assert.False(AndroidImei.ValidImei("490154203237519"));
        Assert.False(AndroidImei.ValidImei("12345"));
    }

    [Fact]
    public void Parcel_decodes_the_imei_and_a_security_denial_is_a_non_zero_status()
    {
        var ok = AndroidImei.DecodeParcel(Parcel(0, Imei));
        Assert.Equal((0, Imei), ok);
        var denied = AndroidImei.DecodeParcel(Parcel(-1, "SecurityException: READ_PRIVILEGED_PHONE_STATE"));
        Assert.NotEqual(0, denied!.Value.Status);
        Assert.Contains("Security", denied.Value.Text);
        Assert.Null(AndroidImei.DecodeParcel("Error: service not found"));
        Assert.Null(AndroidImei.DecodeParcel(null));
    }

    [Fact]
    public void Props_give_two_slots_and_ignore_a_value_that_fails_luhn()
    {
        var f = AndroidImei.FromProps(new Dictionary<string, string> { ["ro.ril.oem.imei1"] = Imei, ["persist.radio.imei2"] = "358240051111110", ["ro.ril.oem.imei"] = "111111111111111" });
        Assert.Equal((Imei, "358240051111110"), (f!.Imei1, f.Imei2));
        Assert.Contains("ro.ril.oem.imei1", f.Source);
        Assert.Null(AndroidImei.FromProps(new Dictionary<string, string> { ["ro.ril.oem.imei"] = "111111111111111" }));
    }

    [Fact]
    public void Bugreport_text_yields_imei_and_meid_but_not_a_redacted_line()
    {
        var f = AndroidImei.FromText(new[] { "  Device ID = " + Imei, "  MEID: A0000012345678", "IMEI: [REDACTED]" }, "x.zip");
        Assert.Equal((Imei, "A0000012345678"), (f!.Imei1, f.Meid));
        Assert.Null(AndroidImei.FromText(new[] { "mImeInsetsConsumed=false", "DeviceID: 4133842146570434312" }, "x.zip"));
    }

    [Fact]
    public void A_saved_bugreport_zip_is_read_without_being_extracted()
    {
        var dir = Path.Combine(Path.GetTempPath(), "fs-imei-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var zip = Path.Combine(dir, "bugreport.zip");
            using (var z = ZipFile.Open(zip, ZipArchiveMode.Create))
            {
                using (var w = new StreamWriter(z.CreateEntry("main_entry.txt").Open())) w.Write("dumpstate.txt");
                using (var w = new StreamWriter(z.CreateEntry("dumpstate.txt").Open())) w.Write("== dumpstate: 2026-01-01 10:00:00\nPhone Subscriber Info:\n  Device ID = " + Imei + "\n");
            }
            Assert.Equal(Imei, AndroidImei.FromBugreportZip(zip, CancellationToken.None)!.Imei1);
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void Usage_events_keep_screen_and_unlock_drop_keyguard_shown_duplicates_and_log_covered_rows()
    {
        var lines = new[]
        {
            "  Last 24 hour events (timeRange=\"x\" )",
            "    time=\"2026-11-26 17:07:19\" type=SCREEN_NON_INTERACTIVE package=android flags=0x0 ",
            "    time=\"2026-11-26 17:07:19\" type=KEYGUARD_SHOWN package=android flags=0x0 ",
            "    time=\"2026-11-26 17:07:19\" type=ACTIVITY_PAUSED package=com.example.app class=x",
            "    time=\"2026-11-26 17:34:17\" type=KEYGUARD_HIDDEN package=android flags=0x0 ",
            "    time=\"2026-11-26 17:34:17\" type=KEYGUARD_HIDDEN package=android flags=0x0 ", // same event listed by a second profile
            "    time=\"2026-11-27 16:50:00\" type=SCREEN_INTERACTIVE package=android flags=0x0 ", // the live log covers this one
        };
        var r = UsageEvents("m", lines, Ist, new Dictionary<string, DateTime> { ["Screen turned on"] = new DateTime(2026, 11, 27, 16, 40, 0) });
        Assert.Equal(new[] { "Screen turned off", "Phone unlocked" }, r.Rows.Select(f => f.Fields["event"]));
        Assert.Equal((1, 1, 1), (r.KeyguardShown, r.Duplicates, r.CoveredByLog));
        Assert.Equal("2026-11-26T11:37:19Z", r.Rows[0].Fields["timestamp_utc"]);
        Assert.Equal("usagestats", r.Rows[0].Fields["log_buffer"]);
        Assert.All(r.Rows, f => Assert.Null(f.Severity));
    }

    [Fact]
    public void Boot_reason_history_becomes_dated_rows_and_a_bad_epoch_is_skipped()
    {
        var rows = BootHistory("m", new[] { "[persist.sys.other]: [1]", "[persist.sys.boot.reason.history]: [shutdown,userrequested,1793779205", "reboot,ota,1795599327", "reboot,x,12]", "[next]: [1]" });
        Assert.Equal(new[] { "Phone shut down", "Phone restarted" }, rows.Select(f => f.Fields["event"]));
        Assert.Equal("2026-11-04T08:00:05Z", rows[0].Fields["timestamp_utc"]);
        Assert.Contains("shutdown,userrequested", rows[0].Fields["detail"]);
    }

    [Fact]
    public void Log_span_leaves_clock_unset_lines_out_of_the_start_and_says_how_many()
    {
        var s = new LogSpan();
        s.Add(new DateTime(2026, 5, 20, 0, 0, 23)); // a 1971-stamped boot line misread as May
        s.Add(new DateTime(2026, 11, 27, 11, 30, 45));
        s.Add(new DateTime(2026, 11, 27, 17, 3, 17));
        var r = s.Range()!.Value;
        Assert.Equal((new DateTime(2026, 11, 27, 11, 30, 45), new DateTime(2026, 11, 27, 17, 3, 17), 1), (r.Earliest, r.Latest, r.ClockUnset));
        Assert.Contains("5 h 32 min", s.Describe("SYSTEM buffer"));
        Assert.Contains("no dated lines", new LogSpan().Describe("EVENT buffer"));
    }

    [Fact]
    public void Real_saved_bugreports_hold_no_imei_on_android_14_when_FORENSIGHT_REAL_BUGREPORT_is_set()
    {
        var real = Environment.GetEnvironmentVariable("FORENSIGHT_REAL_BUGREPORT");
        if (string.IsNullOrEmpty(real) || !File.Exists(real)) return;
        Assert.Null(AndroidImei.FromBugreportZip(real, CancellationToken.None)); // Android 14 redacts it: the *#06# advice is the right answer there
    }

    private static ForenSight.Core.Fact Slice(string pkg, string begin, string end) =>
        ForenSight.Modules.Mobile.PhoneFacts.Make("mobile.android", "App Usage", new Dictionary<string, string?> { ["package"] = pkg, ["start_utc"] = begin, ["end_utc"] = end, ["duration_seconds"] = "0" });

    [Fact]
    public void An_unpaired_foreground_slice_is_closed_when_another_app_starts_and_the_original_end_is_kept()
    {
        var facts = new List<ForenSight.Core.Fact>
        {
            Slice("com.example.bank", "2026-11-26T08:00:00Z", "2026-11-27T20:00:00Z"), // pause lost: 36 h
            Slice("com.example.chat", "2026-11-26T08:10:00Z", "2026-11-26T08:20:00Z"),
            Slice("com.example.bank", "2026-11-26T09:00:00Z", "2026-11-26T09:05:00Z"), // same package inside: does not close
            Slice("com.example.solo", "2026-11-28T08:00:00Z", "2026-11-28T08:30:00Z"), // nothing follows: kept as reported
        };
        var r = AgentStreamParser.CloseUnpairedSessions(facts);
        Assert.Equal((4, 1), (r.Slices, r.Cut));
        Assert.Equal("2026-11-26T08:10:00Z", facts[0].Fields["end_utc"]);
        Assert.Equal("2026-11-27T20:00:00Z", facts[0].Fields["collector_end_utc"]);
        Assert.Equal("600", facts[0].Fields["duration_seconds"]);
        Assert.Equal("2026-11-26T09:05:00Z", facts[2].Fields["end_utc"]);
        Assert.False(facts[3].Fields.ContainsKey("end_rule"));
        Assert.True(r.LongestBeforeSeconds >= 36 * 3600 && r.LongestAfterSeconds < 3600);
    }

    [Fact]
    public void Real_collector_stream_is_closed_when_FORENSIGHT_REAL_STREAM_is_set()
    {
        var path = Environment.GetEnvironmentVariable("FORENSIGHT_REAL_STREAM");
        if (string.IsNullOrEmpty(path) || !File.Exists(path)) return;
        var p = AgentStreamParser.ForFallback("mobile.android");
        foreach (var line in File.ReadLines(path)) if (line.Contains("\"t\":\"usage\"")) p.Accept(line);
        var r = AgentStreamParser.CloseUnpairedSessions(p.Facts);
        Console.WriteLine($"SESSIONS slices={r.Slices} cut={r.Cut} hours {r.HoursBefore:N1}->{r.HoursAfter:N1} longest {r.LongestBeforeSeconds / 3600.0:N1}h->{r.LongestAfterSeconds / 3600.0:N1}h");
        Assert.True(r.LongestAfterSeconds <= r.LongestBeforeSeconds);
    }
}
