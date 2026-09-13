using ForenSight.Modules.Linux;
using Xunit;

namespace ForenSight.Tests.Functional;

public class DpkgFileOwnershipTests
{
    // The usr-merge twin is the whole reason this helper exists: dpkg records
    // /usr/lib/systemd/system/x.service while the directory walk hands over
    // /lib/systemd/system/x.service, and a lookup of only the literal path finds nothing. A
    // one-character slicing error here reported every vendor unit as "not shipped by any package"
    // — the filter's exact inverse — and nothing failed, because "kept it" is always a legal result.
    [Theory]
    [InlineData("/lib/systemd/system/sshd.service", "/usr/lib/systemd/system/sshd.service")]
    [InlineData("/usr/lib/systemd/system/sshd.service", "/lib/systemd/system/sshd.service")]
    [InlineData("/bin/ls", "/usr/bin/ls")]
    [InlineData("/usr/sbin/cron", "/sbin/cron")]
    public void Twins_produces_the_usr_merged_spelling_with_exactly_one_slash(string input, string expected)
    {
        var twins = DpkgFileOwnership.Twins(input).ToList();
        Assert.Contains(input, twins);
        Assert.Contains(expected, twins);
        Assert.DoesNotContain(twins, t => t.Contains("//", StringComparison.Ordinal));
    }

    [Xunit.Fact]
    public void Twins_leaves_a_path_outside_the_merged_roots_alone()
    {
        Assert.Equal(new[] { "/etc/systemd/system/x.service" },
            DpkgFileOwnership.Twins("/etc/systemd/system/x.service").ToList());
    }
}
