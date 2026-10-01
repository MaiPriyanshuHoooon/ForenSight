using ForenSight.Modules.Crossplatform;
using Xunit;

namespace ForenSight.Tests.Functional;

public class CarvingZeroFootprintTests
{
    [Fact]
    public void Near_total_zeros_never_prints_100_percent_and_kept_objects_change_the_wording()
    {
        var s = CarvingModule.ZeroFootprint(99_999, 100_000, 6);
        Assert.Contains(">99.9%", s);
        Assert.DoesNotContain("100.0%", s);
        Assert.DoesNotContain("absence of recovered pictures", s);
        Assert.Contains("6 recovered object(s)", s);
    }

    [Fact]
    public void Truly_all_zero_with_nothing_kept_keeps_the_expected_wording()
    {
        var s = CarvingModule.ZeroFootprint(500, 500, 0);
        Assert.Contains("100.0%", s);
        Assert.Contains("absence of recovered pictures here is expected", s);
    }
}
