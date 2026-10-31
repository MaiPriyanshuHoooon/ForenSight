using ForenSight.Modules.Mobile;
using Xunit;

namespace ForenSight.Tests.Functional;

public class PhoneProgressTextTests
{
    [Theory]
    [InlineData("[##########                                        ]  21% (523.4 MB/2.4 GB)", "21% · 523.4 MB of 2.4 GB")]
    [InlineData("[==================================================] 100% Finished", "100%")]
    [InlineData("[ 45%] generating bugreport-a54-2026.zip", "45%")]
    [InlineData("Receiving files", null)]
    public void Tool_progress_lines_lose_the_bar_and_keep_the_numbers(string line, string? expected) =>
        Assert.Equal(expected, MobileTools.ProgressText(line));
}
