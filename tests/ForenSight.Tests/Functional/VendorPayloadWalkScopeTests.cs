using ForenSight.Core;
using ForenSight.Modules.Common;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// The content walk's application-payload skip (2026-09-21).
///
/// WHY IT EXISTS, measured on the W11 real host: 7,586 tesseract spawns produced 91 surviving image
/// rows, and 81.2% of those spawns were outside the user's own folders — Program Files 843,
/// Program Files (x86) 759, Windows 626. A full-volume sweep was projecting ELEVEN HOURS, almost
/// entirely in OCR whose rows W-VENDORROOT then deletes non-rescuably.
///
/// The assertions that matter here are the SURVIVAL ones. A skip that is merely fast is easy; a skip
/// that never eats a user's document is the requirement.
/// </summary>
public sealed class VendorPayloadWalkScopeTests
{
    private const string NoTarget = "";

    [Theory]
    [InlineData(@"C:\Program Files\Git\mingw64\share\antiword\8859-10.txt")]
    [InlineData(@"C:\Program Files (x86)\Microsoft\Edge\Application\icon.png")]
    [InlineData(@"C:\ProgramData\Microsoft\Windows\ClipSVC\Archive\Apps\x.xml")]
    public void Windows_application_payload_is_skipped(string path) =>
        Assert.True(SystemPathExclusions.IsVendorPayloadTree(path, NoTarget, HostOs.Windows), path);

    [Theory]
    [InlineData("/Applications/Safari.app/Contents/Resources/logo.png")]
    [InlineData("/System/Applications/Mail.app/Contents/Resources/x.png")]
    [InlineData("/Library/Application Support/Vendor/cache.db")]
    public void MacOs_application_payload_is_skipped(string path) =>
        Assert.True(SystemPathExclusions.IsVendorPayloadTree(path, NoTarget, HostOs.MacOS), path);

    [Theory]
    [InlineData("/var/lib/flatpak/app/org.x/current/files/share/icons/a.png")]
    [InlineData("/usr/share/doc/coreutils/README")]
    [InlineData("/usr/share/icons/Adwaita/16x16/x.png")]
    public void Linux_application_payload_is_skipped(string path) =>
        Assert.True(SystemPathExclusions.IsVendorPayloadTree(path, NoTarget, HostOs.Linux), path);

    /// <summary>The user's own material, on every OS, is never in this rule's reach. If any of these
    /// starts being skipped, the rule has been widened past what was measured and approved.</summary>
    [Theory]
    [InlineData(HostOs.Windows, @"C:\Users\suspect\Pictures\holiday.jpg")]
    [InlineData(HostOs.Windows, @"C:\Users\suspect\Desktop\notes.docx")]
    [InlineData(HostOs.Windows, @"C:\Users\suspect\Downloads\statement.pdf")]
    [InlineData(HostOs.Windows, @"C:\Users\suspect\AppData\Local\Temp\staged.exe")]
    [InlineData(HostOs.Windows, @"C:\Windows\Temp\payload.png")]
    [InlineData(HostOs.MacOS, "/Users/suspect/Pictures/holiday.jpg")]
    [InlineData(HostOs.MacOS, "/Users/suspect/Library/Containers/com.x/Data/note.txt")]
    [InlineData(HostOs.Linux, "/home/suspect/Documents/ledger.ods")]
    [InlineData(HostOs.Linux, "/usr/local/bin/suspicious")]   // locally installed software, deliberately kept
    [InlineData(HostOs.Linux, "/opt/tool/payload.bin")]       // same reason
    [InlineData(HostOs.Linux, "/tmp/staged.png")]
    public void User_material_and_suspect_writable_trees_are_never_skipped(HostOs os, string path) =>
        Assert.False(SystemPathExclusions.IsVendorPayloadTree(path, NoTarget, os), path);

    /// <summary>Naming a tree with --target is the operator overriding the default, and it must win —
    /// the same rule IsStockSystemPath already honours.</summary>
    [Fact]
    public void A_tree_the_operator_targets_directly_is_still_walked() =>
        Assert.False(SystemPathExclusions.IsVendorPayloadTree(
            @"C:\Program Files\Git\README.md", @"C:\Program Files\Git", HostOs.Windows));

    [Fact]
    public void An_empty_path_is_never_skipped() =>
        Assert.False(SystemPathExclusions.IsVendorPayloadTree("", NoTarget, HostOs.Windows));
}
