using ForenSight.Modules.Common;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Which sidecar OCR directory each platform resolves to. Exercised through the explicit
/// (os, arch) overload so the Windows-on-ARM case is testable from ANY dev host — it is the one
/// combination whose failure mode is invisible (a missing bundle disclosed as "not provisioned"
/// reads exactly like an image with no text).
/// </summary>
public sealed class OcrPlatformSlotTests
{
    [Theory]
    [InlineData("windows", "x64", "windows-x64")]
    [InlineData("macos", "arm64", "macos-arm64")]
    [InlineData("linux", "arm64", "linux-arm64")]
    [InlineData("linux", "x64", "linux-x64")]
    public void Each_platform_prefers_its_own_os_arch_slot_then_the_bare_os_directory(string os, string arch, string expected)
    {
        Assert.Equal(new[] { expected, os }, OcrSidecarRunner.PlatformSidecarDirectories(os, arch));
    }

    // No native ARM64 Windows tesseract is published anywhere (conda-forge's win-arm64 channel has
    // neither tesseract nor leptonica), and Windows on ARM runs x64 child processes under the OS's
    // own emulation — verified on a real Windows 11 ARM64 26100 host, tesseract 5.5.3, 94.6% mean
    // confidence on a known probe. So windows-x64 MUST be in ARM64 Windows' search path, after a
    // native windows-arm64 bundle should an operator ever provision one.
    [Fact]
    public void Windows_on_arm_falls_back_to_the_x64_bundle_because_no_native_arm64_build_exists()
    {
        Assert.Equal(
            new[] { "windows-arm64", "windows-x64", "windows" },
            OcrSidecarRunner.PlatformSidecarDirectories("windows", "arm64"));
    }

    [Fact]
    public void This_hosts_resolution_matches_the_explicit_overload_for_this_hosts_os_and_arch()
    {
        var os = OperatingSystem.IsWindows() ? "windows" : OperatingSystem.IsMacOS() ? "macos" : "linux";
        var arch = System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture.ToString().ToLowerInvariant();
        Assert.Equal(OcrSidecarRunner.PlatformSidecarDirectories(os, arch), OcrSidecarRunner.PlatformSidecarDirectories());
    }
}
