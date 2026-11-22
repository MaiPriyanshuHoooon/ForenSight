using ForenSight.Modules.Analyzers;
using Xunit;

namespace ForenSight.Tests.Functional;

public sealed class PiiVersionLabelTests
{
    [Theory]
    [InlineData("AppVer: 5.6.1.17")]
    [InlineData("NGLLibVersion=1.18.0.39")]
    [InlineData("version 1.2.3.4")]
    [InlineData("rev 1.2.3.4")]
    [InlineData("v1.2.3.4")]
    [InlineData("C:\\app\\1.2.3.4")]
    public void Version_labelled_quads_are_version_components(string context) =>
        Assert.True(PiiPatterns.IsVersionPathComponent(context.Contains("5.6.1.17") ? "5.6.1.17" : context.Contains("1.18.0.39") ? "1.18.0.39" : "1.2.3.4", context));

    [Theory]
    [InlineData("server 1.2.3.4")]
    [InlineData("driver: 1.2.3.4")]
    [InlineData("prev 1.2.3.4")]
    [InlineData("appver: 1.2.3.4")]
    [InlineData("xv1.2.3.4")]
    [InlineData("http://1.2.3.4/")]
    public void Words_merely_ending_in_ver_rev_or_v_are_not_version_labels(string context) =>
        Assert.False(PiiPatterns.IsVersionPathComponent("1.2.3.4", context));
}
