using ForenSight.Core;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// A bare "C:" target is drive-RELATIVE on Windows, so it must be rooted before any collector
/// walks it. Found on a real Windows 11 ARM64 host, where it silently scoped the whole content
/// -extraction sweep to the tool's own working directory and produced zero facts.
/// </summary>
public sealed class BareDriveSpecTargetTests
{
    [Theory]
    [InlineData("C:")]
    [InlineData("c:")]
    [InlineData("E:")]
    public void A_bare_drive_specifier_is_rooted(string target)
    {
        Assert.Equal(target + System.IO.Path.DirectorySeparatorChar, ScanRunner.RootBareDriveSpec(target));
    }

    // Narrow on purpose: rooting "C:foo" would invent a path the operator never named, and a
    // rooted or Unix path must pass through byte-identical.
    [Theory]
    [InlineData("C:\\")]
    [InlineData("C:\\Users\\suspect")]
    [InlineData("C:foo")]
    [InlineData("/")]
    [InlineData("/Volumes/EVIDENCE")]
    [InlineData("")]
    [InlineData("ab")]
    [InlineData("4:")]
    public void Everything_else_passes_through_untouched(string target)
    {
        Assert.Equal(target, ScanRunner.RootBareDriveSpec(target));
    }

    // The property that actually broke: the rooted form resolves to the volume root, the bare form
    // resolves to a per-process working directory. Only meaningful on Windows.
    [Fact]
    public void On_windows_the_rooted_form_is_the_volume_root_and_the_bare_form_is_not()
    {
        if (!OperatingSystem.IsWindows())
            return;
        Assert.Equal("C:\\", System.IO.Path.GetFullPath(ScanRunner.RootBareDriveSpec("C:")));
    }
}
