using ForenSight.Core;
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

/// <summary>
/// Which LANGUAGES the sidecar tessdata folder resolves to. Lives beside the platform-slot tests
/// because both answer the same question — what OcrSidecarRunner pulls out of an operator-provisioned
/// sidecar — and both guard the same invisible failure: a bad tesseract argument degrades to "no
/// text in this image", which reads exactly like an image with no writing in it.
/// </summary>
public sealed class OcrLanguageSelectionTests
{
    // Synthetic tessdata only — the .traineddata files here are empty placeholders; nothing is OCR'd.
    private static CollectionContext ContextFor(string sidecarBase) => new()
    {
        TargetPath = sidecarBase,
        OutputDirectory = Path.Combine(TempDirectory.SandboxRoot, "forensight-tests-fake-output-" + Guid.NewGuid().ToString("N")),
        Progress = new ProgressBroadcaster(),
        Footprint = new FootprintLog(),
        SidecarBaseDirectory = sidecarBase,
    };

    /// <summary>The sidecar ships on exFAT/FAT, where macOS writes an AppleDouble "._x" twin beside
    /// every file it touches — a real stick carried 238. Enumerating "*.traineddata" therefore saw
    /// eng.traineddata TWICE, and a real run built "-l eng+._eng+._hin+hin". "._eng" is a 4 KB binary
    /// blob, not a language model; that run only survived because eng happened to sort first.</summary>
    [Fact]
    public void An_appledouble_twin_is_not_offered_to_tesseract_as_a_language()
    {
        using var dir = new TempDirectory();
        var tessdata = Path.Combine(dir.Path, "ocr", "tessdata");
        Directory.CreateDirectory(tessdata);
        File.WriteAllBytes(Path.Combine(tessdata, "eng.traineddata"), new byte[] { 1, 2, 3, 4 });
        File.WriteAllBytes(Path.Combine(tessdata, "._eng.traineddata"), new byte[] { 0, 5, 22, 7 });

        Assert.Equal("eng", OcrSidecarRunner.OcrLanguages(ContextFor(dir.Path)));
    }

    /// <summary>The ordering half of the same bug: with only hin provisioned, "._hin" sorted FIRST
    /// and became tesseract's primary language. Nothing would have made that survive.</summary>
    [Fact]
    public void A_sidecar_with_no_eng_still_offers_only_real_languages()
    {
        using var dir = new TempDirectory();
        var tessdata = Path.Combine(dir.Path, "ocr", "tessdata");
        Directory.CreateDirectory(tessdata);
        File.WriteAllBytes(Path.Combine(tessdata, "hin.traineddata"), new byte[] { 1, 2, 3, 4 });
        File.WriteAllBytes(Path.Combine(tessdata, "._hin.traineddata"), new byte[] { 0, 5, 22, 7 });

        Assert.Equal("hin", OcrSidecarRunner.OcrLanguages(ContextFor(dir.Path)));
    }
}
