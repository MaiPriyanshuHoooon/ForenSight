using System.Runtime.CompilerServices;
using ForenSight.Modules.Mobile.Android;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>Android saved Wi-Fi passwords: the shell-user helper's NDJSON, its merge into the Wi-Fi rows, the SDK gate and the apk path check. Synthetic lines only.</summary>
[Collection(CollectorApkPin.Name)]
public sealed class AndroidWifiKeysTests
{
    private static string Lines(params string[] l) => string.Join("\n", l) + "\n";

    private const string Ok = """{"t":"wifi_status","state":"ok"}""";

    [Fact]
    public void Ndjson_is_parsed_quotes_stripped_wep_and_enterprise_identity_kept()
    {
        var o = AndroidWifiKeys.Parse(Lines(
            Ok,
            """{"t":"wifi","id":3,"ssid":"\"HomeNet\"","psk":"\"correct horse\"","km":[1,4],"hidden":true}""",
            """{"t":"wifi","id":4,"ssid":"\"OldWep\"","wep":["\"abcde\"","\"fghij\""],"km":[0]}""",
            """{"t":"wifi","id":5,"ssid":"\"Corp\"","identity":"user@example.test","km":[2,3]}""",
            """{"t":"wifi","id":6,"ssid":"\"Sae\"","psk":"\"pw\"","km":[8]}""",
            """{"t":"wifi","id":7,"ssid":"\"NoPerm\"","psk":"*","km":[1]}"""));
        Assert.Equal("ok", o.State);
        Assert.Equal(0, o.Malformed);
        var k = o.Keys.ToDictionary(x => x.Ssid);
        Assert.Equal(("correct horse", "WPA/WPA2-Personal", true, "3"), (k["HomeNet"].Password, k["HomeNet"].Security, k["HomeNet"].Hidden, k["HomeNet"].NetworkId));
        Assert.Equal(("abcde; fghij", "WEP"), (k["OldWep"].Password, k["OldWep"].Security));
        Assert.Equal(("user@example.test", "Enterprise (802.1X)", null), (k["Corp"].Identity, k["Corp"].Security, k["Corp"].Password));
        Assert.Equal("WPA3-Personal", k["Sae"].Security);
        Assert.Null(k["NoPerm"].Password); // "*" is what a caller without the permission is given
    }

    [Fact]
    public void Hostile_or_broken_helper_lines_are_counted_never_thrown()
    {
        var o = AndroidWifiKeys.Parse(Lines(
            "not json", "[1,2]", """{"t":"unknown"}""", """{"t":"wifi","ssid":"\"A\"","psk":"x"} trailing""", new string('{', 70_000), Ok, """{"t":"wifi","ssid":"","psk":"x"}"""));
        Assert.Empty(o.Keys);
        Assert.Equal(5, o.Malformed);
        Assert.Equal("ok", o.State);
    }

    [Fact]
    public void Status_line_carries_unsupported_state_and_message()
    {
        var o = AndroidWifiKeys.Parse(Lines("""{"t":"wifi_status","state":"unsupported","message":"SecurityException: psk=hunter2"}"""));
        Assert.Equal("unsupported", o.State);
        Assert.Empty(o.Keys);
    }

    [Theory]
    [InlineData("\"abc\"", "abc")]
    [InlineData("0123456789abcdef", "0123456789abcdef")]
    [InlineData("*", null)]
    [InlineData("\"*\"", null)]
    [InlineData("<removed>", null)]
    [InlineData("null", null)]
    [InlineData("\"\"", null)]
    [InlineData("", null)]
    [InlineData(null, null)]
    public void Secret_unwraps_the_stored_quotes_and_drops_placeholders(string? raw, string? expected) => Assert.Equal(expected, AndroidWifiKeys.Secret(raw));

    private static AndroidWifiKeys.Key K(string ssid, string? id, string? pw, bool notUser = false, string? identity = null) =>
        new(ssid, id, pw, identity, "WPA/WPA2-Personal", false, notUser);

    [Fact]
    public void Keys_merge_into_rows_by_network_id_and_name_then_by_name_and_unmatched_keys_get_their_own_row()
    {
        var nets = new List<AndroidWifi.Net>
        {
            new() { Ssid = "HomeNet", NetworkId = "3" },
            new() { Ssid = "Cafe" },
        };
        var (matched, added, skipped) = AndroidWifiKeys.Apply(nets, new[]
        {
            K("HomeNet", "3", "pw-home"),
            K("Cafe", "9", "pw-cafe"),                 // no id match: falls back to the name
            K("Ghost", "11", "pw-ghost"),              // unmatched user network: own row
            K("Passpoint", "12", "pw-pp", notUser: true),   // unmatched Passpoint/suggestion/temporary/carrier: skipped
            K("Open", "13", null),                     // nothing to add
        });
        Assert.Equal((2, 1, 1), (matched, added, skipped));
        Assert.Equal(new[] { "HomeNet", "Cafe", "Ghost" }, nets.Select(n => n.Ssid));
        Assert.Equal("pw-home", nets[0].Password);
        Assert.Equal("pw-cafe", nets[1].Password);
        var ghost = nets[2];
        Assert.Equal(("pw-ghost", "WPA/WPA2-Personal", "11"), (ghost.Password, ghost.Security, ghost.NetworkId));
        Assert.Contains("getPrivilegedConfiguredNetworks (shell helper)", ghost.Sources);
        Assert.DoesNotContain(nets, n => n.Ssid is "Passpoint" or "Open");
    }

    [Fact]
    public void A_not_user_key_that_matches_an_existing_row_still_fills_it()
    {
        var nets = new List<AndroidWifi.Net> { new() { Ssid = "Shared" } };
        var (matched, added, _) = AndroidWifiKeys.Apply(nets, new[] { K("Shared", null, "pw", notUser: true) });
        Assert.Equal((1, 0), (matched, added));
        Assert.Equal("pw", nets[0].Password);
    }

    [Fact]
    public void Password_and_identity_columns_carry_the_raw_value_while_footprint_quoting_is_redacted()
    {
        var net = new AndroidWifi.Net { Ssid = "HomeNet", Password = "PSK=hunter2-raw", Identity = "user@example.test" };
        var f = AndroidWifi.ToFact("mobile.android", net).Fields;
        Assert.Equal("PSK=hunter2-raw", f["password"]); // never run through Redact
        Assert.Equal("user@example.test", f["enterprise_identity"]);

        Assert.Equal("PSK=<redacted>", AndroidWifi.Redact("PSK=hunter2-raw"));
        Assert.DoesNotContain("hunter2", AndroidWifi.Redact("sae_password: hunter2 and password hunter3"));
        Assert.Equal("PSK/SAE: *", AndroidWifi.Redact("PSK/SAE: *")); // dumpsys's own mask is not a secret
    }

    private static CollectorSession Session(string? output, string? whyNot, bool want = true, bool started = true, bool timedOut = false)
    {
        var s = (CollectorSession)RuntimeHelpers.GetUninitializedObject(typeof(CollectorSession));
        s.WantWifiKeys = want;
        s.WifiHelperStarted = started;
        s.WifiHelperTimedOut = timedOut;
        typeof(CollectorSession).GetProperty(nameof(CollectorSession.WifiKeysOutput))!.GetSetMethod(true)!.Invoke(s, new object?[] { output });
        typeof(CollectorSession).GetProperty(nameof(CollectorSession.WifiKeysWhyNot))!.GetSetMethod(true)!.Invoke(s, new object?[] { whyNot });
        return s;
    }

    [Fact]
    public void Disclosure_redacts_the_helpers_message_and_states_the_counts()
    {
        var bad = AndroidPhoneModule.WifiKeysDisclosure(Session("x", null), AndroidWifiKeys.Parse(Lines("""{"t":"wifi_status","state":"refused","message":"denied PSK=hunter2"}""")), 0, 0, 0);
        Assert.DoesNotContain("hunter2", bad);
        Assert.Contains("PSK=<redacted>", bad);
        Assert.Contains("Android 11 or later", bad);

        var good = AndroidPhoneModule.WifiKeysDisclosure(Session("x", null), AndroidWifiKeys.Parse(Lines(Ok, """{"t":"wifi","ssid":"\"A\"","psk":"x"}""")), 1, 2, 3);
        Assert.Contains("returned 1 saved network", good);
        Assert.Contains("1 password/identity value were put", good);
        Assert.Contains("2 networks with a password had no row", good);
        Assert.Contains("3 Passpoint", good);
        Assert.Contains("a process ran on the phone", good, StringComparison.OrdinalIgnoreCase);

        var none = AndroidPhoneModule.WifiKeysDisclosure(Session(null, "needs Android 11 or later"), AndroidWifiKeys.Parse(null), 0, 0, 0);
        Assert.Contains("needs Android 11 or later", none);
        Assert.Contains("not evidence the networks have none", none);
    }

    [Fact]
    public void The_process_disclosure_is_said_on_every_path_once_the_helper_was_started()
    {
        var noKeys = AndroidWifiKeys.Parse(null);
        var noOutput = AndroidPhoneModule.WifiKeysDisclosure(Session(null, "the helper printed nothing (exit 1): boom"), noKeys, 0, 0, 0);
        Assert.Contains("A process ran on the phone as the adb shell user", noOutput);
        Assert.Contains("the helper printed nothing", noOutput);
        Assert.DoesNotContain("It timed out", noOutput);

        var timeout = AndroidPhoneModule.WifiKeysDisclosure(Session(null, "the helper did not finish within 60 s and was stopped on this computer", timedOut: true), noKeys, 0, 0, 0);
        Assert.Contains("A process ran on the phone", timeout);
        Assert.Contains("It timed out, and the phone-side process may have outlived the host's kill", timeout);

        var exception = AndroidPhoneModule.WifiKeysDisclosure(Session(null, "the helper failed to start (IOException: x)"), noKeys, 0, 0, 0);
        Assert.Contains("A process ran on the phone", exception);

        var notStarted = AndroidPhoneModule.WifiKeysDisclosure(Session(null, "needs Android 11 or later; no process was started on the phone", started: false), noKeys, 0, 0, 0);
        Assert.DoesNotContain("A process ran on the phone", notStarted);
        Assert.Contains("no process was started", notStarted);
    }

    [Fact]
    public void A_key_only_reaches_a_same_name_row_of_a_compatible_security_family()
    {
        AndroidWifiKeys.Key Key(string security) => new("Cafe", null, "pw", null, security, false, false);
        AndroidWifi.Net Row(string? security) => new() { Ssid = "Cafe", Security = security };

        // a WPA2 key must not land on an open network of the same name; it gets its own row instead
        var open = new List<AndroidWifi.Net> { Row("Open") };
        var (m, added, _) = AndroidWifiKeys.Apply(open, new[] { Key("WPA/WPA2-Personal") });
        Assert.Equal((0, 1), (m, added));
        Assert.Null(open[0].Password);
        Assert.Equal(2, open.Count);

        var enterprise = new List<AndroidWifi.Net> { Row("Enterprise (802.1X)") };
        Assert.Equal(0, AndroidWifiKeys.Apply(enterprise, new[] { Key("WPA/WPA2-Personal") }).Matched);

        // personal families (WPA2 and WPA3), an unknown security and a missing security are compatible
        foreach (var rowSecurity in new string?[] { "WPA3-Personal", "WPA/WPA2-Personal", "Unknown", null })
        {
            var rows = new List<AndroidWifi.Net> { Row(rowSecurity) };
            Assert.Equal(1, AndroidWifiKeys.Apply(rows, new[] { Key("WPA/WPA2-Personal") }).Matched);
            Assert.Equal("pw", rows[0].Password);
        }
    }

    // ---- SDK gate: a phone below Android 11 starts no process ----

    [Theory]
    [InlineData(29)]
    [InlineData(null)]
    public async Task Below_android_11_or_unknown_sdk_runs_no_process_and_says_so(int? sdk)
    {
        // A null adb client would throw if the helper tried to reach the phone; the gate must return first.
        var (output, whyNot) = await AndroidWifiKeys.RunAsync(null!, sdk, CancellationToken.None);
        Assert.Null(output);
        Assert.Contains("needs Android 11 or later", whyNot);
        Assert.Contains("no process was started on the phone", whyNot);
    }

    // ---- pm path output is the phone's text: a strict shape only ----

    [Fact]
    public void Apk_path_accepts_the_real_shape_and_picks_the_valid_line()
    {
        const string good = "/data/app/~~x1y2z3==/app.forensight.collector-AbC123==/base.apk";
        Assert.Equal(good, AndroidWifiKeys.ApkPath("package:" + good + "\r\n"));
        Assert.Equal(good, AndroidWifiKeys.ApkPath("package:/data/app/evil;x/base.apk\npackage:" + good));
    }

    [Theory]
    [InlineData("package:/data/app/x/base.apk; rm -rf /sdcard")]
    [InlineData("package:/data/app/x y/base.apk")]
    [InlineData("package:/data/app/x`id`/base.apk")]
    [InlineData("package:/data/app/$(id)/base.apk")]
    [InlineData("package:/data/app/x\"/base.apk")]
    [InlineData("package:/data/app/x|cat/base.apk")]
    [InlineData("package:/sdcard/x/base.apk")]
    [InlineData("package:/data/app/x/split_config.apk")]
    [InlineData("/data/app/x/base.apk")]
    [InlineData("")]
    [InlineData(null)]
    public void Apk_path_rejects_hostile_pm_path_output(string? output)
    {
        Assert.Null(AndroidWifiKeys.ApkPath(output));
    }
}
