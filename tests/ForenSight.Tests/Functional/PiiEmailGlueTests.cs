using ForenSight.Modules.Analyzers;
using Xunit;

namespace ForenSight.Tests.Functional;

public sealed class PiiEmailGlueTests
{
    private static string[] Emails(string text) =>
        PiiEngine.FindMatches("text_content", text, "Document Content", out _, out _)
            .Where(h => h.Kind == PiiKind.Email).Select(h => h.MatchedValue).ToArray();

    [Fact]
    public void Dotted_prefix_is_a_separate_mailbox()
    {
        var got = Emails("jo.smith@corp.com and smith@corp.com");
        Assert.Contains("jo.smith@corp.com", got);
        Assert.Contains("smith@corp.com", got);
    }

    [Fact]
    public void Digit_prefixed_address_is_its_own_value()
    {
        var got = Emails("abc1jane@x.com and jane@x.com, Kaksha1mallik03@gmail.com mallik03@gmail.com");
        Assert.Contains("abc1jane@x.com", got);
        Assert.Contains("jane@x.com", got);
        Assert.Contains("Kaksha1mallik03@gmail.com", got);
    }

    [Fact]
    public void Uppercase_word_glued_after_a_lowercase_tld_is_cut()
    {
        Assert.Equal(new[] { "IDmallikpriyanshu03@gmail.com" }, Emails("IDmallikpriyanshu03@gmail.comMobile"));
        Assert.Equal(new[] { "A@EXAMPLE.COM" }, Emails("A@EXAMPLE.COM"));
    }

    [Fact]
    public void Ocr_misreads_and_real_longer_domains_are_left_alone()
    {
        var got = Emails("mallikpriyanshu0O3@gmail.com mallikpriyanshu03@gmail.com a@b.com a@b.com.au");
        Assert.Contains("mallikpriyanshu0O3@gmail.com", got);
        Assert.Contains("a@b.com.au", got);
    }

    [Fact]
    public void Real_addresses_that_share_a_tail_are_both_kept()
    {
        var list = Emails("To: admin@corp.com, sysadmin@corp.com");
        Assert.Contains("admin@corp.com", list);
        Assert.Contains("sysadmin@corp.com", list);
        var pair = Emails("jane@x.com and mary.jane@x.com");
        Assert.Contains("jane@x.com", pair);
        Assert.Contains("mary.jane@x.com", pair);
    }

    [Fact]
    public void Lowercase_word_glued_after_a_real_ending_is_cut_back()
    {
        Assert.Equal(new[] { "jad@magnetforensics.com" }, Emails("contact jad@magnetforensics.comd for help"));
        Assert.Equal(new[] { "wayne@wayneperkins.net" }, Emails("wayne@wayneperkins.netor call"));
    }

    [Fact]
    public void Real_and_unknown_endings_are_left_alone()
    {
        var got = Emails("a@b.community c@d.co.in e@f.photography g@h.co x@y.zzzq");
        Assert.Contains("a@b.community", got);
        Assert.Contains("c@d.co.in", got);
        Assert.Contains("e@f.photography", got);
        Assert.Contains("g@h.co", got);
        Assert.DoesNotContain("x@y.zzzq", got);
    }

    [Theory]
    [InlineData("test")] [InlineData("example")] [InlineData("invalid")] [InlineData("localhost")] [InlineData("local")]
    [InlineData("localdomain")] [InlineData("internal")] [InlineData("intranet")] [InlineData("private")] [InlineData("corp")]
    [InlineData("lan")] [InlineData("home")] [InlineData("lab")] [InlineData("domain")]
    public void Private_ending_is_never_rewritten(string ending)
    {
        Assert.Equal(ending, PiiEngine.RealTld(ending));
        Assert.Contains("admin@dc01." + ending, Emails("contact admin@dc01." + ending + " now"));
    }

    [Fact]
    public void Glue_cut_still_works()
    {
        Assert.Equal("com", PiiEngine.RealTld("comd"));
        Assert.Equal("net", PiiEngine.RealTld("netor"));
        Assert.Contains("a@b.com", Emails("a@b.comSchedule"));
    }

    [Theory]
    [InlineData("uacloudhelper@1.8.2.3442.mac")] [InlineData("changelogen@0.6.2.pa(tches)")] [InlineData("openssl@3.rb")]
    [InlineData("icu4c@79.rb")] [InlineData("foo@1.2.rb")] [InlineData("Z@P.....Zu")] [InlineData("F@-3D.FC")]
    [InlineData("U.I8......@2..cV")] [InlineData("8tdubazns3y9bbiooiecyw@xmpp.zoom.us.encks.db")]
    [InlineData("ref <C6_=9OR=rgg@mail.gmail.c")] [InlineData("help@uidai.gov.iin")]
    public void Non_email_shapes_are_dropped(string text) => Assert.Empty(Emails(text));

    [Theory]
    [InlineData("help@uidai.gov.in")] [InlineData("devinroth@existential.audio")] [InlineData("jocelyn@boullier.bzh")] [InlineData("newelevenken@163.com")] [InlineData("admin@dc01.corp")]
    public void Real_and_private_addresses_are_kept(string a) => Assert.Contains(a, Emails("mail " + a + " ok"));

    [Fact]
    public void Glue_onto_a_common_ending_is_cut() => Assert.Equal("com", PiiEngine.RealTld("comd"));
}
