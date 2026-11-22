using ForenSight.Modules.Analyzers;
using Xunit;

namespace ForenSight.Tests.Functional;

public sealed class PiiEmailGlueTests
{
    private static string[] Emails(string text) =>
        PiiEngine.FindMatches("text_content", text, "Document Content", out _, out _)
            .Where(h => h.Kind == PiiKind.Email).Select(h => h.MatchedValue).ToArray();

    [Fact]
    public void Short_dotted_prefix_collapses_to_the_standalone_address()
    {
        var got = Emails("page text mallikpriyanshu03@gmail.com etc.mallikpriyanshu03@gmail.com");
        Assert.All(got, v => Assert.Equal("mallikpriyanshu03@gmail.com", v));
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
        Assert.Contains("x@y.zzzq", got);
    }
}
