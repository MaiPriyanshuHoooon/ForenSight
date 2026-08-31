using ForenSight.Modules.Analyzers;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Precision round 3: system-log text must not read as personal data.
///
/// Every value below was taken verbatim from a real <c>-m all --lab</c> sweep of an Ubuntu 26.04
/// host, where the PII engine produced 273,717 Medium hits out of 443,092 facts and inflated
/// report.html to 261 MB. 186,707 of those hits were "email addresses" that were really systemd
/// unit names and journald file names, and 76,686 were "phone numbers" that were really journald's
/// monotonic microsecond counter and auditd's UINT32_MAX "unset" sentinel.
///
/// The genuine hits from the seeded document corpus were a three-figure tail underneath all of it,
/// which is the actual harm: an examiner cannot find 29 real Aadhaar numbers inside a quarter of a
/// million machine identifiers.
/// </summary>
public sealed class PiiSystemLogNoiseTests
{
    [Theory]
    // journald's own file names, from the source_file field carried on every journal fact.
    [InlineData("source_file", "system@38011c2b784c4ad39fcd2a58969f5bff-000000000000184f-0006592c9dfcaa5b.journal")]
    [InlineData("source_file", "user-1000@38011c2b784c4ad39fcd2a58969f5bff-0000000000001866-0006592ca037072c.journal")]
    // systemd templated units, from the systemd_unit field.
    [InlineData("systemd_unit", "user@1000.service")]
    [InlineData("systemd_unit", "user-runtime-dir@1001.service")]
    [InlineData("systemd_unit", "org.gnome.Shell@gdm.service")]
    [InlineData("systemd_unit", "modprobe@configfs.service")]
    [InlineData("systemd_unit", "gnome-session@gnome-login.target")]
    // Extension identifiers are written exactly like addresses and have real TLDs, so only the
    // field name can reject them.
    [InlineData("extension_id", "langpack-en-US@firefox.mozilla.org")]
    [InlineData("extension_id", "ubuntu-dock@ubuntu.com")]
    [InlineData("extension_id", "ding@rastersoft.com")]
    public void Machine_identifiers_are_not_reported_as_email_addresses(string field, string value)
    {
        Assert.DoesNotContain(PiiEngine.FindMatches(field, value), h => h.Kind == PiiKind.Email);
    }

    [Theory]
    // journald monotonic clock: a bare 10-digit run, which is the national-phone rule exactly.
    [InlineData("monotonic_usec", "3517024512")]
    [InlineData("monotonic_usec", "5700979902")]
    // auditd writes UINT32_MAX when the audit login uid is unset.
    [InlineData("auid", "4294967295")]
    [InlineData("session_id", "4294967295")]
    [InlineData("raw_line", "type=SYSCALL msg=audit(1756612345.678:901): auid=4294967295 ses=4294967295")]
    public void Log_counters_and_sentinels_are_not_reported_as_phone_numbers(string field, string value)
    {
        Assert.DoesNotContain(PiiEngine.FindMatches(field, value), h => h.Kind == PiiKind.Phone);
    }

    /// <summary>
    /// The point of the fix is precision, not silence. A real address and a real number in the
    /// fields that carry human text must still be found, or the change has traded one failure for
    /// a worse one.
    /// </summary>
    [Fact]
    public void Real_contact_details_in_human_text_are_still_found()
    {
        var hits = PiiEngine.FindMatches("text_content",
            "reach raj.kapoor@example.com or call +91 98765 43210 about the settlement");

        Assert.Contains(hits, h => h.Kind == PiiKind.Email && h.MatchedValue == "raj.kapoor@example.com");
        Assert.Contains(hits, h => h.Kind == PiiKind.Phone);
    }

    /// <summary>A log MESSAGE is free text a human string can legitimately appear in, so it stays
    /// eligible - only the machine-identifier fields around it were gated.</summary>
    [Fact]
    public void An_address_inside_a_log_message_is_still_found()
    {
        Assert.Contains(
            PiiEngine.FindMatches("message", "postfix/smtpd: client login for meena.iyer@example.org accepted"),
            h => h.Kind == PiiKind.Email && h.MatchedValue == "meena.iyer@example.org");
    }

    /// <summary>".network" and ".link" are systemd-networkd unit suffixes AND real TLDs. The
    /// suffix denylist deliberately omits them, so an address at one is still reported.</summary>
    [Fact]
    public void Addresses_at_tlds_that_collide_with_unit_suffixes_are_kept()
    {
        Assert.Contains(PiiEngine.FindMatches("text_content", "billing@acme.network"),
            h => h.Kind == PiiKind.Email);
    }
}
