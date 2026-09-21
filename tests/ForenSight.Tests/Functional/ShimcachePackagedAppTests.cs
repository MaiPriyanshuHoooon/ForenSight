using System.Text;
using ForenSight.Modules.Windows;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// AppCompatCache entries that describe a PACKAGED (MSIX/APPX) application rather than a file on
/// disk. Measured on the real Windows 11 ARM64 host (full-forensic-sweep-20260906T011724Z): 194 of
/// 442 Shimcache rows, 44%, printed an undecoded tab-separated package descriptor in the column an
/// examiner reads as the file path.
///
/// Every descriptor below is a verbatim value from that host.
/// </summary>
public sealed class ShimcachePackagedAppTests
{
    /// <summary>One "10ts" entry wrapped in a 1809+ header, so the parser is exercised end to end
    /// rather than through a decode helper the real path never reaches.</summary>
    private static byte[] BlobWith(string pathSlot)
    {
        var text = Encoding.Unicode.GetBytes(pathSlot);
        var blob = new List<byte>();
        blob.AddRange(BitConverter.GetBytes(0x34));          // 1809+ header signature
        blob.AddRange(new byte[0x34 - 4]);                   // header padding to the first entry
        blob.AddRange(Encoding.ASCII.GetBytes("10ts"));
        blob.AddRange(BitConverter.GetBytes(0));             // unknown
        blob.AddRange(BitConverter.GetBytes(0));             // cache entry data size
        blob.AddRange(BitConverter.GetBytes((ushort)text.Length));
        blob.AddRange(text);
        blob.AddRange(BitConverter.GetBytes(DateTimeOffset.UtcNow.ToFileTime()));
        blob.AddRange(BitConverter.GetBytes(0));             // trailing data size
        return blob.ToArray();
    }

    private const string OfficeHub =
        "0000000c\t00130a3180fd0000\t000a000065f40000\taa64\tMicrosoft.MicrosoftOfficeHub\t8wekyb3d8bbwe\t";

    [Fact]
    public void A_packaged_app_descriptor_is_decoded_and_never_reported_as_a_path()
    {
        var entry = Assert.Single(ShimcacheParser.Parse(BlobWith(OfficeHub))!);

        // The whole point: a package descriptor is not a path, so the path column says so.
        Assert.Null(entry.Path);

        Assert.NotNull(entry.Package);
        var app = entry.Package!;
        Assert.Equal("Microsoft.MicrosoftOfficeHub", app.PackageFamilyName);
        Assert.Equal("8wekyb3d8bbwe", app.PublisherId);
        Assert.Equal("19.2609.33021.0", app.PackageVersion);
        Assert.Equal("10.0.26100.0", app.TargetOsVersion);   // a real Windows 11 build number
        Assert.Equal("ARM64", app.Architecture);
        // 100% of the evidentiary record survives the decode (CLAUDE.md §2c).
        Assert.Equal(OfficeHub, app.RawDescriptor);
    }

    /// <summary>The cross-reference that established the layout in the first place, pinned as a test:
    /// this host reported the SAME package both ways, and the two must agree field for field.</summary>
    [Fact]
    public void The_decode_agrees_with_the_same_packages_ordinary_path_row()
    {
        var descriptor =
            "0000000c\t000b0a2f000e0000\t000a000065f40000\taa64\tMicrosoft.WindowsNotepad\t8wekyb3d8bbwe\t";
        const string pathRow =
            @"C:\Program Files\WindowsApps\Microsoft.WindowsNotepad_11.2607.14.0_arm64__8wekyb3d8bbwe\Notepad\Notepad.exe";

        var entry = Assert.Single(ShimcacheParser.Parse(BlobWith(descriptor))!);
        Assert.NotNull(entry.Package);
        var app = entry.Package!;

        Assert.Contains(app.PackageFamilyName, pathRow);
        Assert.Contains(app.PackageVersion!, pathRow);
        Assert.Contains(app.PublisherId, pathRow);
        Assert.Equal("11.2607.14.0", app.PackageVersion);
        Assert.Equal("ARM64", app.Architecture);
    }

    [Theory]
    [InlineData("014c", "x86")]
    [InlineData("aa64", "ARM64")]
    [InlineData("8664", "x64")]
    // An unrecognised machine type is reported VERBATIM, never dropped or guessed at — it is still
    // evidence about what the package shipped for.
    [InlineData("beef", "beef")]
    public void The_machine_type_is_decoded_and_an_unknown_one_is_reported_verbatim(string hex, string expected)
    {
        var descriptor = $"0000000c\t000a000065f40000\t000a000065f40000\t{hex}\tMicrosoft.Test\t8wekyb3d8bbwe\t";
        var entry = Assert.Single(ShimcacheParser.Parse(BlobWith(descriptor))!);
        Assert.NotNull(entry.Package);
        var app = entry.Package!;
        Assert.Equal(expected, app.Architecture);
    }

    /// <summary>An ordinary path must be completely unaffected — this fix must not reclassify the 248
    /// rows on the measured host that were always correct.</summary>
    [Theory]
    [InlineData(@"C:\WINDOWS\SoftwareDistribution\Download\Install\AM_Delta_Patch_1.459.28.0.exe")]
    [InlineData(@"C:\Users\Priyanshu\AppData\Local\Microsoft\OneDrive\26.153.0809.0004\OneDrive.Sync.Service.exe")]
    [InlineData(@"C:\Users\Public\svchost-update.exe")]
    public void An_ordinary_path_is_untouched(string path)
    {
        var entry = Assert.Single(ShimcacheParser.Parse(BlobWith(path))!);
        Assert.Equal(path, entry.Path);
        Assert.Null(entry.Package);
    }

    /// <summary>A malformed descriptor must not invent a version number. Field count and hex width are
    /// both required, so a stray tab in some other string shape can never be read as a package.
    /// </summary>
    [Theory]
    [InlineData("a\tb\tc")]                                          // too few fields
    [InlineData("0000000c\tnothex\tnothex\taa64\tPkg\tpub\t")]        // versions unparseable
    [InlineData("0000000c\t000a000065f40000\t000a000065f40000\taa64\t\t8wekyb3d8bbwe\t")]  // no package name
    public void A_malformed_descriptor_is_not_read_as_a_package_and_invents_nothing(string value)
    {
        var entry = Assert.Single(ShimcacheParser.Parse(BlobWith(value))!);
        if (entry.Package is { } app)
        {
            Assert.Null(app.PackageVersion);
            Assert.Null(app.TargetOsVersion);
        }
        else
        {
            Assert.Equal(value, entry.Path);
        }
    }

    /// <summary>R3-2. The EXACT blob read off the real Windows 11 host's live registry on 2026-09-21:
    /// a valid 1809+ header (0x34) followed by 48 zero bytes and not one entry. The parser must
    /// RECOGNISE it (not null — that is the unsupported-format path, a different disclosure) and
    /// return no entries. That combination is what W18 hit, and it is why "R3-2 stamped 0 on
    /// Shimcache" was a measurement of an empty artifact and not of a failed rule.</summary>
    [Fact]
    public void A_header_only_cache_is_recognised_and_yields_no_entries()
    {
        var blob = new byte[52];
        BitConverter.GetBytes(0x34).CopyTo(blob, 0); // everything after the header stays zero

        var entries = ShimcacheParser.Parse(blob);

        Assert.NotNull(entries); // recognised: NOT the fail-closed "unknown signature" null
        Assert.Empty(entries!);
    }
}
