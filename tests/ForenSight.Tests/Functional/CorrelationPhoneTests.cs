using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using Xunit;
using static ForenSight.Tests.Functional.CorrelationKit;

namespace ForenSight.Tests.Functional;

/// <summary>Phone playbooks (docs/mobile/PHONE-PLAYBOOKS-DESIGN.md): synthetic facts, one positive and one negative each.</summary>
public class CorrelationPhoneTests
{
    private const string A = "mobile.android", I = "mobile.ios";
    private static string T(int h, int m) => $"2026-10-10T{h:00}:{m:00}:00Z";

    private static Fact Msg(string dir, string who, string body, string t, string mod = A) =>
        Mod(mod, "Messages", ("direction", dir), ("counterpart", who), ("body", body), ("timestamp_utc", t));
    private static Fact CallTo(string who, string t, string dir = "outgoing", string mod = A) =>
        Mod(mod, "Call Log", ("direction", dir), ("counterpart", who), ("timestamp_utc", t));
    private static Fact Contact(string number, string mod = A) => Mod(mod, "Contacts", ("name", "Friend"), ("phone_numbers", number));
    private static Fact App(string pkg, string t, string mod = A, params (string K, string V)[] extra) =>
        Mod(mod, "Installed Applications", new[] { ("package", pkg), ("application", pkg), ("installed_on", t), ("install_type", "user"), ("installer", "Google Play Store") }.Concat(extra).ToArray());
    private static Fact Use(string pkg, string t, string mod = A) => Mod(mod, "App Usage", ("package", pkg), ("start_utc", t), ("end_utc", t.Replace(":00Z", ":30Z")));

    private static List<Fact> Rule(IEnumerable<Fact> facts, string id) => Findings(Run(facts), id);

    // ---- PH-1 ----
    private static List<Fact> OtpScenario(string bodyOut = "otp is 482913", string outAt = "10:10", string to = "+91 98111 22233", bool call = true, bool contact = false)
    {
        var l = new List<Fact> { Msg("incoming", "VK-HDFCBK", "482913 is your OTP for login. Do not share.", T(10, 0)), Msg("outgoing", to, bodyOut, T(10, int.Parse(outAt[3..]) + 60 * (int.Parse(outAt[..2]) - 10))) };
        if (call) l.Add(CallTo(to, T(9, 50)));
        l.Add(Contact(contact ? "09811122233" : "09000000001"));   // Contacts collected; the recipient is in it only when asked
        return l;
    }

    [Fact]
    public void Ph1_code_passed_to_unsaved_number_after_call_is_High()
    {
        var f = Assert.Single(Rule(OtpScenario(), "COR-PH1-01"));
        Assert.Equal(Severity.High, f.Severity);
    }

    [Fact]
    public void Ph1_whatsapp_rows_in_their_own_sub_artifacts_join_like_messages_and_calls()
    {
        var wa = OtpScenario().Select(f => f.SubArtifact switch { "Messages" => f with { SubArtifact = "WhatsApp Messages" }, "Call Log" => f with { SubArtifact = "WhatsApp Calls" }, _ => f }).ToList();
        Assert.Contains(wa, f => f.SubArtifact == "WhatsApp Messages");
        Assert.Contains(wa, f => f.SubArtifact == "WhatsApp Calls");
        Assert.Equal(Severity.High, Assert.Single(Rule(wa, "COR-PH1-01")).Severity);
    }

    [Fact]
    public void Ph1_saved_recipient_is_Medium_and_no_call_is_Medium()
    {
        Assert.Equal(Severity.Medium, Assert.Single(Rule(OtpScenario(contact: true), "COR-PH1-01")).Severity);
        Assert.Equal(Severity.Medium, Assert.Single(Rule(OtpScenario(call: false), "COR-PH1-01")).Severity);
    }

    [Fact]
    public void Ph1_negatives_other_code_late_send_own_number_short_code_year()
    {
        Assert.Empty(Rule(OtpScenario(bodyOut: "otp is 111222"), "COR-PH1-01"));
        Assert.Empty(Rule(OtpScenario(outAt: "10:45"), "COR-PH1-01"));
        var own = OtpScenario().Append(Mod(A, "Device", ("phone_number", "+919811122233")));
        Assert.Empty(Rule(own, "COR-PH1-01"));
        Assert.Empty(Rule(OtpScenario(to: "56161"), "COR-PH1-01"));
        var year = new[] { Msg("incoming", "VK-HDFCBK", "Your OTP is valid till 2026. Code 482913", T(10, 0)), Msg("outgoing", "+91 98111 22233", "see you in 2026", T(10, 5)) };
        Assert.Empty(Rule(year, "COR-PH1-01"));
    }

    [Fact]
    public void Ph1_login_alert_from_the_same_sender_after_the_code_is_an_optional_step_and_another_sender_is_not()
    {
        var same = OtpScenario().Append(Msg("incoming", "VK-HDFCBK", "New login to your account from a new device", T(10, 20)));
        Assert.Contains("Sign-in alert", Assert.Single(Rule(same, "COR-PH1-01")).Fields["steps"]);
        var other = OtpScenario().Append(Msg("incoming", "AX-OTHERB", "New login to your account from a new device", T(10, 20)));
        Assert.DoesNotContain("Sign-in alert", Assert.Single(Rule(other, "COR-PH1-01")).Fields["steps"]);
        var alone = new[] { Msg("incoming", "VK-HDFCBK", "482913 is your OTP", T(10, 0)), Msg("incoming", "VK-HDFCBK", "New login to your account", T(10, 20)) };
        Assert.Empty(Rule(alone, "COR-PH1-01"));
    }

    [Fact]
    public void Ph1_alert_from_the_same_bank_under_another_operator_prefix_still_joins()
    {
        var f = OtpScenario().Append(Msg("incoming", "AX-HDFCBK", "New login to your account from a new device", T(10, 20)));
        Assert.Contains("Sign-in alert", Assert.Single(Rule(f, "COR-PH1-01")).Fields["steps"]);
    }

    [Fact]
    public void Ph1_incoming_without_otp_wording_is_not_a_code()
    {
        var f = new[] { Msg("incoming", "+91 90000 11111", "your order 482913 shipped", T(10, 0)), Msg("outgoing", "+91 98111 22233", "482913", T(10, 5)) };
        Assert.Empty(Rule(f, "COR-PH1-01"));
    }

    [Fact]
    public void Without_a_Contacts_collection_the_unsaved_rules_stay_Medium_and_say_so()
    {
        var noBook = OtpScenario().Where(f => f.SubArtifact != "Contacts");
        var f1 = Assert.Single(Rule(noBook, "COR-PH1-01"));
        Assert.Equal(Severity.Medium, f1.Severity);
        Assert.Contains("Contacts was not collected", f1.Fields["completeness"]);
        var link = LinkScenario().Where(f => f.SubArtifact != "Contacts");
        Assert.Equal(Severity.Medium, Assert.Single(Rule(link, "COR-PH5-01")).Severity);
        var pay = PayScenario().Where(f => f.SubArtifact != "Contacts");
        var f6 = Assert.Single(Rule(pay, "COR-PH6-01"));
        Assert.Equal(Severity.Medium, f6.Severity);
        Assert.Contains("Contacts was not collected", f6.Fields["completeness"]);
        Assert.DoesNotContain("Contacts was not collected", Assert.Single(Rule(OtpScenario(), "COR-PH1-01")).Fields["completeness"]);
    }

    // ---- PH-2 ----
    private static Fact Sideload(string pkg = "com.evil.kyc", string perms = "read SMS; receive SMS", string risk = "Sideloaded + can read SMS") =>
        App(pkg, T(9, 0), A, ("installer", "ADB / sideloaded (no installer recorded)"), ("risk_indicator", risk), ("granted_permissions", perms), ("launchable", "false"));

    [Fact]
    public void Ph2_sideloaded_with_sms_access_then_used_is_High_and_unused_is_Medium()
    {
        Assert.Equal(Severity.High, Assert.Single(Rule(new[] { Sideload(), Use("com.evil.kyc", T(11, 0)) }, "COR-PH2-01")).Severity);
        Assert.Equal(Severity.Medium, Assert.Single(Rule(new[] { Sideload() }, "COR-PH2-01")).Severity);
        Assert.Equal(Severity.Medium, Assert.Single(Rule(new[] { Sideload(perms: "device admin"), Use("com.evil.kyc", T(11, 0)) }, "COR-PH2-01")).Severity);
    }

    [Fact]
    public void Ph2_store_install_no_permission_maker_package_or_use_before_install_do_not_anchor_or_link()
    {
        Assert.Empty(Rule(new[] { App("com.evil.kyc", T(9, 0), A, ("granted_permissions", "read SMS")) }, "COR-PH2-01"));
        Assert.Empty(Rule(new[] { Sideload(perms: "camera") }, "COR-PH2-01"));
        Assert.Equal(1, Steps(Assert.Single(Rule(new[] { Sideload(), Use("com.evil.kyc", T(8, 0)) }, "COR-PH2-01"))).Count);
    }

    [Fact]
    public void Ph2_maker_named_sideloaded_package_still_fires()
    {
        var f = Assert.Single(Rule(new[] { Sideload("com.samsung.update"), Mod(A, "Device", ("manufacturer", "samsung")), Use("com.samsung.update", T(11, 0)) }, "COR-PH2-01"));
        Assert.Equal(Severity.High, f.Severity);
    }

    [Fact]
    public void Rate_never_lowers_a_High_constituent()
    {
        var bank = Msg("incoming", "VK-HDFCBK", "Rs 4500.00 debited from A/c XX1234 and credited to VPA 9811122233@ybl", T(9, 30)) with { Severity = Severity.High };
        var f = Assert.Single(Rule(new[] { CallTo("+91 98111 22233", T(9, 0), "incoming"), Contact("09811122233"), bank }, "COR-PH6-01"));
        Assert.Equal(Severity.High, f.Severity);   // saved contact alone would be Medium
    }

    [Fact]
    public void Ph6_upi_id_a_stranger_sent_then_paid_links_and_a_different_id_does_not()
    {
        Fact Pay(string id) => Msg("incoming", "VK-HDFCBK", $"Rs 900.00 debited from A/c XX1234 and credited to VPA {id} (UPI Ref 2)", T(9, 30));
        var ask = Msg("incoming", "+91 90000 11111", "send the fee to scam.fee@okaxis now", T(9, 0));
        Assert.Equal(Severity.High, Assert.Single(Rule(new[] { ask, Pay("scam.fee@okaxis"), Contact("09000000001") }, "COR-PH6-01")).Severity);
        Assert.Empty(Rule(new[] { ask, Pay("other.person@okaxis") }, "COR-PH6-01"));
    }

    [Fact]
    public void Ph6_checksum_valid_wallet_a_stranger_sent_then_paid_links()
    {
        const string w = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa";
        var ask = Msg("incoming", "+91 90000 11111", $"send usdt to {w}", T(9, 0));
        var pay = Msg("incoming", "EXCHG", $"Withdrawal sent to {w} completed. payment ref 7", T(9, 30));
        Assert.Single(Rule(new[] { ask, pay }, "COR-PH6-01"));
        Assert.Empty(Rule(new[] { Msg("incoming", "+91 90000 11111", "send usdt to 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb", T(9, 0)), pay }, "COR-PH6-01"));
    }

    [Fact]
    public void Ph6_otp_message_naming_a_number_is_not_a_payment()
    {
        var f = new[] { CallTo("+91 98111 22233", T(9, 0), "incoming"), Msg("incoming", "VK-HDFCBK", "OTP for payment of Rs 500 to 9811122233 is 482913", T(9, 30)) };
        Assert.Empty(Rule(f, "COR-PH6-01"));
    }

    [Fact]
    public void Ph5_six_digit_short_code_sender_is_Medium()
    {
        Assert.Equal(Severity.Medium, Assert.Single(Rule(LinkScenario(sender: "567678"), "COR-PH5-01")).Severity);
    }

    [Fact]
    public void Coverage_rules_carry_what_was_checked_and_the_span_and_sources()
    {
        var o = Run(OtpScenario().Append(App("com.example.notes", T(8, 0))));
        var cov = Coverage(o);
        var rules = System.Text.Json.JsonDocument.Parse(cov.Fields["rules"]!).RootElement.EnumerateArray().ToDictionary(e => e.GetProperty("rule_id").GetString()!);
        Assert.Equal("1 code messages received; 1 sent on", rules["COR-PH1-01"].GetProperty("checked").GetString());
        Assert.Equal("1 installed applications; 0 in the remote-control list; 0 used", rules["COR-PH3-01"].GetProperty("checked").GetString());
        Assert.Equal("2026-10-10 \u2192 2026-10-10", cov.Fields["checked_span"]);
        Assert.Contains("Messages 2", cov.Fields["checked_sources"]);
    }

    // ---- PH-3 / 7 / 8 / 9 ----
    [Fact]
    public void Ph3_remote_control_app_android_used_High_iphone_installed_Medium()
    {
        Assert.Equal(Severity.High, Assert.Single(Rule(new[] { App("com.anydesk.anydeskandroid", T(9, 0)), Use("com.anydesk.anydeskandroid", T(9, 30)) }, "COR-PH3-01")).Severity);
        Assert.Empty(Rule(new[] { App("com.anydesk.anydeskandroid", T(9, 0)) }, "COR-PH3-01"));   // install only: an unlinked signal, not a finding
        Assert.Empty(Rule(new[] { App("com.anydesk.AnyDesk", T(9, 0), I) }, "COR-PH3-01"));
        var o = Run(new[] { App("com.anydesk.AnyDesk", T(9, 0), I) });
        Assert.Contains("unlinked", string.Join(" ", Findings(o).SelectMany(f => f.Fields.Values)).ToLowerInvariant());
    }

    [Fact]
    public void Ph3_other_package_or_use_of_a_different_app_does_not_fire_or_link()
    {
        Assert.Empty(Rule(new[] { App("com.whatsapp", T(9, 0)), Use("com.whatsapp", T(9, 30)) }, "COR-PH3-01"));
        Assert.Empty(Rule(new[] { App("com.anydesk.anydeskandroid", T(9, 0)), Use("com.other", T(9, 30)) }, "COR-PH3-01"));
    }

    [Theory]
    [InlineData("COR-PH7-01", "org.torproject.android")]
    [InlineData("COR-PH8-01", "io.metamask")]
    [InlineData("COR-PH9-01", "com.kii.safe")]
    [InlineData("COR-PH23-01", "com.cbinnovations.androideraser")]
    public void App_families_fire_on_a_catalogue_package_and_not_on_others(string rule, string pkg)
    {
        Assert.Single(Rule(new[] { App(pkg, T(9, 0)), Use(pkg, T(10, 0)) }, rule));
        Assert.Empty(Rule(new[] { App(pkg, T(9, 0)) }, rule));
        Assert.Empty(Rule(new[] { App("com.example.notes", T(9, 0)), Use("com.example.notes", T(10, 0)) }, rule));
    }

    [Fact]
    public void Ph17_catalogue_app_used_with_no_install_row_fires_only_when_installs_were_collected()
    {
        var other = App("com.example.notes", T(8, 0));
        var f = Assert.Single(Rule(new[] { other, Use("com.anydesk.anydeskandroid", T(10, 0)) }, "COR-PH17-01"));
        Assert.Equal(Severity.High, f.Severity);
        Assert.Empty(Rule(new[] { App("com.anydesk.anydeskandroid", T(8, 0)), Use("com.anydesk.anydeskandroid", T(10, 0)) }, "COR-PH17-01"));
        Assert.Empty(Rule(new[] { Use("com.anydesk.anydeskandroid", T(10, 0)) }, "COR-PH17-01"));   // no Installed Applications at all: absence means nothing
        Assert.Empty(Rule(new[] { other, Use("com.example.maps", T(10, 0)) }, "COR-PH17-01"));   // not a catalogue app
    }

    [Fact]
    public void Ph31_person_sent_a_messaging_code_and_an_account_is_registered_to_their_number()
    {
        var code = Msg("incoming", "+91 90000 11111", "my WhatsApp code is 482-913 can u read it", T(10, 0));
        var acct = Mod(A, "Accounts", ("account_type", "com.whatsapp"), ("account_name", "919000011111"));
        Assert.Equal(Severity.High, Assert.Single(Rule(new[] { code, acct }, "COR-PH31-01")).Severity);
        Assert.Empty(Rule(new[] { code, Mod(A, "Accounts", ("account_type", "com.whatsapp"), ("account_name", "919000099999")) }, "COR-PH31-01"));
        Assert.Empty(Rule(new[] { code, acct, Mod(A, "Device", ("phone_number", "+919000011111")) }, "COR-PH31-01"));
        Assert.Empty(Rule(new[] { Msg("incoming", "AX-WHATSA", "WhatsApp code 482913", T(10, 0)), acct }, "COR-PH31-01"));
    }

    [Fact]
    public void Phone_package_joins_a_generic_chain_across_sources_and_a_stock_hub_package_does_not()
    {
        var list = new List<Fact> { App("com.anydesk.anydeskandroid", T(9, 0), A), Use("com.anydesk.anydeskandroid", T(8, 0), I) };   // used before the install, so the named app-family rule does not take both rows
        Assert.Single(Findings(Run(list), "COR-CHAIN-01"));
        var hub = new List<Fact> { App("com.anydesk.anydeskandroid", T(9, 0), A) };
        for (var i = 0; i < 14; i++) hub.Add(Use("com.anydesk.anydeskandroid", T(7, i), I));
        Assert.DoesNotContain(Findings(Run(hub), "COR-CHAIN-01"), f => f.Fields["evidence"].Contains("anydesk") && f.Fields["steps"].Contains("Used"));
    }

    [Fact]
    public void A_counterpart_with_several_incoming_texts_is_not_a_hub_that_cuts_a_real_chain()
    {
        var list = new List<Fact> { App("com.anydesk.anydeskandroid", T(9, 0), A), Use("com.anydesk.anydeskandroid", T(8, 0), I) };
        for (var i = 0; i < 4; i++) list.Add(Msg("incoming", "+91 90000 11111", $"hello {i} https://x.example/p{i}", T(7, i)));
        Assert.Single(Findings(Run(list), "COR-CHAIN-01"));
    }

    private const string Sha = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    private static Fact Flag(string who, string t, string sha = Sha) => Mod("analyzers.keywordhash", "Hash Match", ("sourceModuleId", A), ("sourceSubArtifact", "Messages"), ("matchKind", "hash"), ("sha256", sha), ("counterpart", who), ("direction", "incoming"), ("timestamp_utc", t));
    private static Fact Att(string dir, string who, string t, string hashes = Sha) => Mod(A, "Messages", ("direction", dir), ("counterpart", who), ("attachment_sha256", hashes), ("timestamp_utc", t));

    [Fact]
    public void Ph11_flagged_attachment_sent_on_to_someone_else_is_High()
    {
        var f = new[] { Att("incoming", "+91 90000 11111", T(10, 0)), Flag("+91 90000 11111", T(10, 0)), Att("outgoing", "+91 98111 22233", T(11, 0), Sha.ToUpperInvariant() + ";" + new string('b', 64)) };
        Assert.Equal(Severity.High, Assert.Single(Rule(f, "COR-PH11-01")).Severity);
    }

    [Fact]
    public void Ph11_negatives_same_person_other_file_own_number_or_not_a_phone_hash()
    {
        Assert.Empty(Rule(new[] { Flag("+91 90000 11111", T(10, 0)), Att("outgoing", "+91 90000 11111", T(11, 0)) }, "COR-PH11-01"));
        Assert.Empty(Rule(new[] { Flag("+91 90000 11111", T(10, 0)), Att("outgoing", "+91 98111 22233", T(11, 0), new string('b', 64)) }, "COR-PH11-01"));
        Assert.Empty(Rule(new[] { Flag("+91 90000 11111", T(10, 0)), Att("outgoing", "+91 98111 22233", T(11, 0)), Mod(A, "Device", ("phone_number", "+919811122233")) }, "COR-PH11-01"));
        Assert.Empty(Rule(new[] { Flag("+91 90000 11111", T(10, 0)) with { Fields = new Dictionary<string, string?>(Flag("x", T(10, 0)).Fields) { ["sourceModuleId"] = "windows.artifacts", ["counterpart"] = "+91 90000 11111" } }, Att("outgoing", "+91 98111 22233", T(11, 0)) }, "COR-PH11-01"));
    }

    [Fact]
    public void Ph11_flagged_attachment_has_a_label_and_the_sources_count_matches_the_acts_counted()
    {
        var o = Run(new[] { Att("incoming", "+91 90000 11111", T(10, 0)), Flag("+91 90000 11111", T(10, 0)) with { Severity = Severity.High } });
        var text = string.Join("\n", Findings(o).SelectMany(f => f.Fields.Values));
        Assert.Contains(Sha, text);
        var cov = Coverage(o);
        Assert.Equal("Messages 1", cov.Fields["checked_sources"]);
        Assert.Equal("1", cov.Fields["dated_acts_counted"]);
    }

    // ---- PH-5 ----
    private static List<Fact> LinkScenario(string visit = "https://www.Parcel-Track.example/hold?id=7/", string sender = "+91 90000 11111", bool contact = false)
    {
        var l = new List<Fact> { Msg("incoming", sender, "Parcel held, pay fee: https://parcel-track.example/hold?id=7", T(10, 0), I),
            Mod(I, "Browsing History", ("url", visit), ("visit_time_utc", T(10, 20))) };
        l.Add(Contact(contact ? "09000011111" : "09000000001", I));
        return l;
    }

    [Fact]
    public void Ph5_exact_link_opened_High_for_unsaved_number_Medium_for_sender_id_or_saved()
    {
        Assert.Equal(Severity.High, Assert.Single(Rule(LinkScenario(), "COR-PH5-01")).Severity);
        Assert.Equal(Severity.Medium, Assert.Single(Rule(LinkScenario(sender: "VK-PARCEL"), "COR-PH5-01")).Severity);
        Assert.Equal(Severity.Medium, Assert.Single(Rule(LinkScenario(contact: true), "COR-PH5-01")).Severity);
    }

    [Fact]
    public void Ph5_same_site_different_link_or_visit_before_message_does_not_link()
    {
        Assert.Empty(Rule(LinkScenario(visit: "https://parcel-track.example/other"), "COR-PH5-01"));
        var before = LinkScenario();
        before[1] = Mod(I, "Browsing History", ("url", "https://parcel-track.example/hold?id=7"), ("visit_time_utc", T(9, 0)));
        Assert.Empty(Rule(before, "COR-PH5-01"));
    }

    [Fact]
    public void Ph5_bare_domain_link_does_not_join_a_later_homepage_visit_and_path_case_matters()
    {
        var bare = LinkScenario(visit: "https://parcel-track.example/");
        bare[0] = Msg("incoming", "+91 90000 11111", "Hold: https://parcel-track.example", T(10, 0), I);
        Assert.Empty(Rule(bare, "COR-PH5-01"));
        var upper = LinkScenario(visit: "https://bit.ly/abc");
        upper[0] = Msg("incoming", "+91 90000 11111", "see https://bit.ly/AbC", T(10, 0), I);
        Assert.Empty(Rule(upper, "COR-PH5-01"));
        upper[1] = Mod(I, "Browsing History", ("url", "https://BIT.ly/AbC"), ("visit_time_utc", T(10, 20)));
        Assert.Single(Rule(upper, "COR-PH5-01"));
    }

    // ---- PH-6 ----
    private static List<Fact> PayScenario(string payee = "9811122233", bool contact = false)
    {
        var l = new List<Fact> { CallTo("+91 98111 22233", T(9, 0), "incoming"),
            Msg("incoming", "VK-HDFCBK", $"Rs 4500.00 debited from A/c XX1234 on 10-10-26 and credited to VPA {payee}@ybl (UPI Ref 1)", T(9, 30)) };
        l.Add(Contact(contact ? "09811122233" : "09000000001"));
        return l;
    }

    [Fact]
    public void Ph6_paying_an_earlier_counterpart_High_unsaved_Medium_saved()
    {
        Assert.Equal(Severity.High, Assert.Single(Rule(PayScenario(), "COR-PH6-01")).Severity);
        Assert.Equal(Severity.Medium, Assert.Single(Rule(PayScenario(contact: true), "COR-PH6-01")).Severity);
    }

    [Fact]
    public void Ph6_other_payee_or_payment_before_the_call_or_credit_does_not_link()
    {
        Assert.Empty(Rule(PayScenario(payee: "9899988877"), "COR-PH6-01"));
        var before = PayScenario();
        before[0] = CallTo("+91 98111 22233", T(10, 0), "incoming");
        Assert.Empty(Rule(before, "COR-PH6-01"));
        var credit = new[] { CallTo("+91 98111 22233", T(9, 0), "incoming"), Msg("incoming", "VK-HDFCBK", "Rs 100 credited to your A/c XX1234 from 9811122233@ybl", T(9, 30)) };
        Assert.Empty(Rule(credit, "COR-PH6-01"));
    }

    // ---- coverage wording ----
    [Fact]
    public void Phone_rule_with_an_empty_source_uses_phone_wording_not_the_windows_hint()
    {
        var o = Run(new[] { Msg("incoming", "VK-HDFCBK", "hello", T(9, 0)) });
        var rules = System.Text.Json.JsonDocument.Parse(Coverage(o).Fields["rules"]!).RootElement.EnumerateArray().ToDictionary(e => e.GetProperty("rule_id").GetString()!);
        var all = string.Join("\n", rules.Where(kv => kv.Key.StartsWith("COR-PH")).Select(kv => kv.Value.GetProperty("status").GetString()));
        Assert.Contains("source present, 0 rows", all);
        Assert.DoesNotContain("auditing off", all);
        Assert.DoesNotContain("BAM", all);
        Assert.DoesNotContain("Flagged did not run", all);   // the analyzers' Hash Match is a source for the media rule
    }

    [Fact]
    public void Phone_only_scan_says_computer_playbooks_are_not_applicable_to_a_phone()
    {
        var cov = Coverage(Run(new[] { Msg("incoming", "+91 90000 11111", "hi", T(9, 0)) })).Fields.Values.Where(v => v is not null).ToList();
        var text = string.Join("\n", cov);
        Assert.Contains("not applicable to a phone", text);
        Assert.DoesNotContain("windows.", text.Replace("windows.* ", ""));
    }
}
