using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using ForenSight.Modules.Common;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Two precision fixes found by reading a real report rather than a test fixture, both measured on
/// the Windows 11 host sweep `full-forensic-sweep-20260905T225315Z`:
///
///  - every non-international, non-bare PHONE_NUMBER hit on that host was a false positive, and each
///    had a digit grouping no dialing plan uses;
///  - 508 of the 528 visible Logon Events rows named an OpenSSH per-connection virtual account and
///    were reported as if a person had logged on.
///
/// Every literal below is a value that actually appeared in that report.
/// </summary>
public sealed class PhoneGroupingAndPrincipalTests
{
    [Theory]
    // Build versions — 40 of the 109 hits, every one of them dotted.
    [InlineData("Microsoft.WindowsAppRuntime 5001.373.1736.0 arm64")]
    [InlineData("uninstall string 153.0809.0004 here")]
    [InlineData("package 2026.818.100 neutral")]
    [InlineData("UusSettings 1023.201.1012 applied")]
    [InlineData("PcaAppLaunchDic 176.0821.0002 entry")]
    // Windows Update log-file id ranges. [5,5] IS the Indian mobile grouping — the leading digit is
    // the only thing that separates them, which is why the rule keys on it.
    [InlineData("Update_2026-09-04_090245_10680-10404.log")]
    [InlineData("Install_2026-09-05_095401_10164-10168.log")]
    // Fragments of a GUID, seen in a hex preview.
    [InlineData("8cfc804a-d777-2361-1670-4569e516397e.xml")]
    [InlineData("f1d940d0-b5b2-0083-8403-807a8db430d5.xml")]
    public void A_national_grouping_no_dialing_plan_uses_is_not_a_phone_number(string text) =>
        Assert.DoesNotContain(PiiEngine.FindMatches("content", text), h => h.Kind == PiiKind.Phone);

    /// <summary>Two adjacent SHA-256 hashes on consecutive lines of a malware hashset, joined into one
    /// "phone number" because the pattern's \s separator class matches a newline.</summary>
    [Fact]
    public void A_separator_that_crossed_a_line_break_never_joined_one_number()
    {
        var hits = PiiEngine.FindMatches("content", "a1b202321\n00077c3d4\n");
        Assert.DoesNotContain(hits, h => h.Kind == PiiKind.Phone);
    }

    [Theory]
    [InlineData("call 9876543210 today", "9876543210")]              // India, bare
    [InlineData("mobile 98765 43210 here", "98765 43210")]           // India, [5,5]
    [InlineData("dial 212-555-0173 now", "212-555-0173")]            // NANP, [3,3,4]
    [InlineData("fax 555.123.4567 ok", "555.123.4567")]              // NANP, dotted
    [InlineData("ring 020 7946 0958 please", "020 7946 0958")]       // UK trunk prefix
    [InlineData("reach me on +91 98765 43210", "+91 98765 43210")]   // international
    [InlineData("or +1 (415) 555-0142", "+1 (415) 555-0142")]        // international, NANP
    public void A_real_number_still_fires(string text, string expected)
    {
        var phone = Assert.Single(PiiEngine.FindMatches("content", text), h => h.Kind == PiiKind.Phone);
        Assert.Equal(expected, phone.MatchedValue);
    }

    /// <summary>
    /// A bare unseparated run carries no grouping, so its leading digit is the only evidence about it.
    /// Every value here is a 32-bit integer or HRESULT that reached the report as a "phone number" on
    /// the measured host — out of Defender's Detections.log, DiagTrack, StructuredQuery.log and a font
    /// cache. None can be told from a real number by shape: 2147519003 parses as NANP area code 214
    /// (Dallas), exchange 751. Operator decision 2026-09-06: bare runs are read only in 6-9.
    /// </summary>
    [Theory]
    [InlineData("HRESULT 2147519003 reported")]
    [InlineData("0x80000000 decimal 2147483658 here")]
    [InlineData("value 2684354572 logged")]
    [InlineData("fontset entry 3364409389")]
    [InlineData("telemetry 2147942974 utc")]
    [InlineData("forecast 2135486742 json")]
    public void A_bare_run_below_the_mobile_range_is_a_number_not_a_phone(string text) =>
        Assert.DoesNotContain(PiiEngine.FindMatches("content", text), h => h.Kind == PiiKind.Phone);

    /// <summary>The stated ceiling of that decision, pinned so it is a KNOWN limit rather than a
    /// surprise: a NANP number in the low area codes, written with no separator at all, is not read by
    /// the bare pattern. Give it any separator or a country code and it is read in full — which the
    /// second case here proves, so the ceiling is bounded exactly where it is claimed to be.</summary>
    [Fact]
    public void The_bare_range_has_a_stated_ceiling_and_a_separator_lifts_it()
    {
        Assert.DoesNotContain(PiiEngine.FindMatches("content", "call 4155550142 now"), h => h.Kind == PiiKind.Phone);

        var written = Assert.Single(PiiEngine.FindMatches("content", "call 415-555-0142 now"), h => h.Kind == PiiKind.Phone);
        Assert.Equal("415-555-0142", written.MatchedValue);
    }

    // ---- OpenSSH per-connection virtual accounts ----

    /// <summary>Its SID form (S-1-5-111-*) was already recognised; a 4648 explicit-credential record
    /// carries NO SID, so the name is all there is — exactly the gap DWM-/UMFD- already had covered.
    /// </summary>
    [Theory]
    [InlineData("sshd_7936")]
    [InlineData("sshd_600")]
    [InlineData("sshd_10172")]
    public void An_sshd_virtual_account_named_without_a_sid_is_os_created(string name)
    {
        Assert.True(WindowsPrincipals.IsOsCreated(null, name));
        Assert.Contains("OpenSSH", WindowsPrincipals.Describe(null, name));
    }

    [Theory]
    [InlineData("sshd")]        // the daemon's own name, no session number
    [InlineData("sshd_")]
    [InlineData("sshd_abc")]
    [InlineData("sshd-7936")]   // OpenSSH writes an underscore; a dash is someone else's name
    [InlineData("Priyanshu")]
    public void A_name_that_is_not_the_generated_shape_is_never_os_created(string name) =>
        Assert.False(WindowsPrincipals.IsOsCreated(null, name));

    /// <summary>The name fallback fires ONLY when the record carries no SID. An attacker who creates a
    /// REAL local account called 'sshd_666' gets an S-1-5-21-* SID with it, and that SID must win —
    /// otherwise the rule would hand them a way to name themselves into the hidden set.</summary>
    [Theory]
    [InlineData("sshd_666")]
    [InlineData("DWM-9")]
    [InlineData("UMFD-4")]
    public void A_real_account_wearing_a_generated_name_is_still_a_user_account(string name)
    {
        var sid = "S-1-5-21-3603412363-1425006129-1808225342-1001";
        Assert.False(WindowsPrincipals.IsOsCreated(sid, name));
        Assert.Equal("user account", WindowsPrincipals.Describe(sid, name));
    }
}
