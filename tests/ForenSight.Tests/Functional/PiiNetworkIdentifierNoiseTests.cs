using ForenSight.Modules.Analyzers;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// P4-3, measured on the ELEVATED M6C macOS sweep of 2026-09-22. Three network/device identifier
/// patterns were producing 2,322 findings that were not identifiers at all — and they did more damage
/// than their row count suggests, because <b>348 of 467 noise-classified <c>Document Content</c> facts
/// survived ONLY because one of these scored them Medium</b>, tripping CLAUDE.md §2a's scored floor.
/// Five correctly-written noise rules (<c>mac-doc-ngl-logs</c>, <c>mac-doc-spitfireaudio</c>,
/// <c>mac-doc-ableton-prefs</c>, <c>mac-doc-ableton</c>, <c>mac-office-solution-packages</c>) were
/// being defeated by their own false positives.
///
/// <b>The KEEP assertions are the important ones</b>, and in every one of the three cases the blanket
/// rule — "make <c>text_content</c> ineligible for network identifiers", which is how the question was
/// originally posed — would have deleted real evidence.
/// </summary>
public sealed class PiiNetworkIdentifierNoiseTests
{
    private static bool Found(PiiKind kind, string text, string value, string field = "text_content") =>
        PiiEngine.FindMatches(field, text).Any(h => h.Kind == kind && h.MatchedValue == value);

    // ── P4-3a: MAC addresses ──────────────────────────────────────────────────────────────────────
    // 1,334 of 1,388 findings. Verbatim lines from the sweep: a Spitfire Audio licence manager and
    // its log both writing the machine's own interface list at startup, 147 times across 147 files.
    [Theory]
    [InlineData("[1621627] [I] bridge0: 36-56-47-df-ce-80 2025-04-22 18:28:14", "36-56-47-df-ce-80")]
    [InlineData("(tid:00000002042cb240) en1: 36-56-47-df-ce-80 [3 Jan 2025", "36-56-47-df-ce-80")]
    [InlineData("[I] en0: 7a-1d-99-eb-16-61 2025-04-22", "7a-1d-99-eb-16-61")]
    [InlineData("wlan0 = b6-1f-b1-0b-87-70", "b6-1f-b1-0b-87-70")]   // Linux convention, same shape
    [InlineData("eth0: b6-1f-b1-0b-87-71", "b6-1f-b1-0b-87-71")]
    public void A_mac_the_machine_logged_about_its_own_interface_is_not_reported(string text, string mac) =>
        Assert.False(Found(PiiKind.MacAddress, text, mac));

    // THE SURVIVAL CASE, and the reason a blanket text_content rule was refused. A previous round
    // found this exact value in a shell transcript the user had typed and flagged it as "arguably a
    // correct hit" — it is a person's act and stays reported.
    [Theory]
    [InlineData("arp -s 3c:21:9c:17:70:96 to spoof the gateway", "3c:21:9c:17:70:96")]
    [InlineData("the router's hardware address is 00:1A:2B:3C:4D:5E", "00:1A:2B:3C:4D:5E")]
    [InlineData("target device 14-8E-50-5A-65-B2 seen on site", "14-8E-50-5A-65-B2")]
    public void A_mac_a_person_wrote_is_still_reported(string text, string mac) =>
        Assert.True(Found(PiiKind.MacAddress, text, mac));

    // The interface name must actually INTRODUCE the address. A bare mention of an interface
    // somewhere in the sentence is not the log format and must not suppress anything.
    [Fact]
    public void An_interface_named_elsewhere_in_the_text_does_not_suppress_a_mac() =>
        Assert.True(Found(PiiKind.MacAddress,
            "en0 was down, so I noted the handset's 00:1B:44:11:3A:B7 by hand", "00:1B:44:11:3A:B7"));

    // ── P4-3b: IPv4 ───────────────────────────────────────────────────────────────────────────────
    // 202 of 808. Both of these defeat the pre-existing version tests — 151.1.93.136 has an octet
    // >= 100, and "AkamaiGHost" contains the network context word "host".
    [Theory]
    [InlineData("Brave Browser Framework.framework/Versions/151.1.93.136/Helpers", "151.1.93.136")]
    [InlineData("6.deploy.akamaitechnologies.com (AkamaiGHost/11.7.2.1-9611f29bef8", "11.7.2.1")]
    [InlineData("UserAgent: NGL Client/1.27.0.12 (MAC/12.0.1)", "1.27.0.12")]
    public void A_dotted_quad_that_is_a_version_path_component_is_not_reported(string text, string quad) =>
        Assert.False(Found(PiiKind.IpAddress, text, quad));

    // The second signal, added after the first real-host run showed 11 of 17 survivors were STILL
    // versions -- announced by a WORD rather than a slash. Verbatim from that sweep. The leading \b is
    // deliberately absent so a compound label ("NGLLibVersion=") is caught; with it, these survived.
    [Theory]
    [InlineData("Description=\"SetConfig: NGLLibVersion=1.18.0.39, Environment", "1.18.0.39")]
    [InlineData("[9004:317858] Daemon ondisk version: 1.3.3.225 2023-12", "1.3.3.225")]
    [InlineData("INFO PlugPlug version : 9.4.0.146 2021-09", "9.4.0.146")]
    [InlineData("#c.i.i.StartupUtil - JVM: 11.0.14.1+1-b2043", "11.0.14.1")]
    [InlineData("961844 | 0 | Build Version - 10.0.0.254 10/12", "10.0.0.254")]
    [InlineData("Size 4087052288, Target Version: 2.1.1.5, Source", "2.1.1.5")]
    public void A_dotted_quad_labelled_as_a_version_is_not_reported(string text, string quad) =>
        Assert.False(Found(PiiKind.IpAddress, text, quad));

    // ADJACENCY BEATS PROXIMITY. The pre-existing tests clear a quad when a network word appears
    // anywhere in the +/-80 window, which "AkamaiGHost" satisfies from inside a product name. A label
    // touching the match wins over a word merely co-occurring with it -- but a network word touching
    // the match must still clear a real address even when the word "version" is elsewhere in the line.
    [Fact]
    public void A_network_word_touching_the_match_still_wins_over_a_distant_version_word() =>
        Assert.True(Found(PiiKind.IpAddress,
            "app version 3.2 started; connect to host 192.168.4.21 for the share", "192.168.4.21"));

    // SURVIVAL. A URL host is preceded by '//' and is kept — one of these is a known-bad endpoint on
    // the real sweep. The Tor bridge lines are exactly the evidence this module exists to surface.
    [Theory]
    [InlineData("reached http://13.233.140.32/ from the browser", "13.233.140.32")]
    [InlineData("beacon to http://45.93.20.61:5466/api/h", "45.93.20.61")]
    [InlineData("obfs4 192.0.2.44:9001 8C4C0E cert=demo", "192.0.2.44")]
    [InlineData("snowflake 192.0.2.99:443 2B8F1D4", "192.0.2.99")]
    [InlineData("ssh into 192.168.1.77 as root", "192.168.1.77")]
    public void A_real_address_including_a_url_host_and_a_tor_bridge_is_still_reported(string text, string ip) =>
        Assert.True(Found(PiiKind.IpAddress, text, ip));

    // ── P4-3c: IMEI ───────────────────────────────────────────────────────────────────────────────
    // 122 of 126, and ALL 126 shipped at HIGH because a 15-digit fraction passes Luhn one time in
    // ten. Every string here is verbatim from the sweep.
    [Theory]
    [InlineData("0.181359312696375f, 0.172956129664913f, 0.162878413543512f", "172956129664913")]
    [InlineData("log1p 10000000000.000000 -> 23.025850930040455 -- other", "025850930040455")]
    [InlineData("/System/Volumes/Data|3|7097708544|0|6.989833416666666 P2024-09-02", "989833416666666")]
    [InlineData("Downloaded 5.058878715555991% (7065551/139666345)", "058878715555991")]
    public void The_fractional_digits_of_a_decimal_are_not_an_imei(string text, string digits) =>
        Assert.False(Found(PiiKind.Imei, text, digits));

    // The other half of the boundary: an RTF colour table's hex, which is what the FIRST version of
    // this fix was aimed at. It is kept as a case in its own right precisely because that fix removed
    // the decimals only by accident, via C's 'f' float suffix.
    [Fact]
    public void A_digit_run_inside_a_hex_blob_is_not_an_imei() =>
        Assert.False(Found(PiiKind.Imei,
            @"tx2=""dk2""646b322220616363656e74313d22616363", "322220616363656"));

    // SURVIVAL — a real IMEI, including one ending a sentence, which is why the trailing guard is
    // (?!\.\d) and not (?!\.). NOTE the value is Luhn-VALID: the first draft of this test used
    // 355123456789012, which is not, and it failed correctly — the pre-existing Accept had rejected
    // it on the checksum long before any of this round's boundaries were reached.
    [Theory]
    [InlineData("IMEI: 355123456789016", "355123456789016")]
    [InlineData("imei 355123456789016.", "355123456789016")]
    [InlineData("device 355123456789016 seized at the scene", "355123456789016")]
    public void A_real_imei_is_still_reported(string text, string imei) =>
        Assert.True(Found(PiiKind.Imei, text, imei));
}
