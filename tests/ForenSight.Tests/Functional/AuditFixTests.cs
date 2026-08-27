using ForenSight.Core;
using ForenSight.Modules.Common;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Regression cover for the security audit findings on the File Category intelligence stage.
/// Each of these guards a hole that a passing test suite did not previously notice.
/// </summary>
public sealed class AuditFixTests
{
    // ---- forced authentication: a suspect-planted UNC path must never be probed ----

    [Theory]
    [InlineData(@"\\10.20.30.40\share\bait.hc")]
    [InlineData(@"\\evil@SSL\DavWWWRoot\bait2.hc")]
    [InlineData("//attacker/share/bait.hc")]
    [InlineData("smb://attacker/share/bait.hc")]
    [InlineData("http://attacker/bait.hc")]
    public void A_remote_path_is_recognised_as_remote(string path) =>
        Assert.True(PathLocality.IsRemote(path), $"'{path}' must be treated as a network path");

    [Theory]
    [InlineData("/Volumes/USB/archive.hc")]
    [InlineData("/Users/x/Documents/vault.tc")]
    public void An_ordinary_local_path_is_not_treated_as_remote(string path) =>
        Assert.False(PathLocality.IsRemote(path));

    [Fact]
    public void A_remote_path_yields_null_presence_and_a_disclosure_instead_of_a_probe()
    {
        // Probing it would make this host authenticate to a server the suspect chose, leaking the
        // examiner's credentials and revealing that the machine was examined.
        var footprint = new FootprintLog();
        var result = PathLocality.ExistsLocally(@"\\10.20.30.40\share\bait.hc", "test.module", "Test", footprint);

        Assert.Null(result);
        var entry = Assert.Single(footprint.Snapshot());
        Assert.Contains("NETWORK path", entry.Detail);
        Assert.Contains("NOT probed", entry.Detail);
        Assert.Contains("needs separate legal process", entry.Detail);
    }

    [Fact]
    public void A_windows_device_path_is_still_not_probed()
    {
        var footprint = new FootprintLog();
        Assert.Null(PathLocality.ExistsLocally(@"\Device\Harddisk0\Partition1", "test.module", "Test", footprint));
        Assert.Null(PathLocality.ExistsLocally(@"\\?\Volume{guid}\", "test.module", "Test", footprint));
    }

    // ---- macOS stat ABI: the self-check must reject a mis-bound symbol ----

    [Fact]
    public void Darwin_stat_agrees_with_the_runtime_about_file_size()
    {
        if (!OperatingSystem.IsMacOS())
            return;

        // The whole point of the self-check: on the legacy x86_64 layout, offset 96 is st_blocks
        // rather than st_size, so a mis-bound symbol disagrees here and fails loudly instead of
        // reporting every file as present on disk.
        using var directory = new TempDirectory();
        var path = Path.Combine(directory.Path, "sized.bin");
        File.WriteAllBytes(path, new byte[7919]);

        Assert.True(CloudSyncCollector.TryGetDarwinFlags(path, out var flags, out var size));
        Assert.Equal(7919, size);
        Assert.Equal(0u, flags & 0x4000_0000u);
    }

    // ---- evidence-record integrity: bidi overrides must not survive into a fact ----

    [Fact]
    public void A_bidi_override_is_replaced_so_the_report_cannot_render_a_false_filename()
    {
        // "invoice\u202Egpj.exe" renders as "invoiceexe.jpg" — a real filename disguise, inside a
        // document meant to be court-defensible.
        var cleaned = SuspectText.Clean("invoice\u202Egpj.exe");
        Assert.DoesNotContain('\u202E', cleaned!);
        Assert.Contains('\uFFFD', cleaned!);
    }

    [Theory]
    [InlineData("\u200Bzero-width")]
    [InlineData("\u2066isolate")]
    [InlineData("tab\there")]
    public void Other_unsafe_shapes_are_neutralised_too(string input)
    {
        var cleaned = SuspectText.Clean(input)!;
        Assert.Contains('\uFFFD', cleaned);
    }

    [Fact]
    public void Ordinary_text_is_returned_unchanged()
    {
        const string plain = "Ubuntu 26.04 desktop amd64";
        Assert.Same(plain, SuspectText.Clean(plain));
    }

    // ---- disclosure accuracy ----

    [Fact]
    public void Inline_openvpn_key_blocks_beyond_the_key_tag_are_counted_as_skipped()
    {
        if (!OperatingSystem.IsMacOS())
            return;

        // <tls-crypt> carries key material exactly as <key> does; counting only <key> made the
        // "N secret fields skipped" line under-report while claiming precision.
        using var home = new TempDirectory();
        var directory = Path.Combine(home.Path, "Library", "Application Support", "Tunnelblick", "Configurations");
        Directory.CreateDirectory(directory);
        File.WriteAllText(Path.Combine(directory, "p.ovpn"),
            "client\nremote a.mullvad.net 1301\n<tls-crypt>\nSECRET\n</tls-crypt>\n<key>\nSECRET\n</key>\n");

        var footprint = new FootprintLog();
        var facts = VpnConfigCollector.Collect("test.module", new CollectionContext
        {
            TargetPath = home.Path,
            OutputDirectory = home.Path,
            Progress = new ProgressBroadcaster(),
            Footprint = footprint,
            SidecarBaseDirectory = home.Path,
            HomeDirectoryOverride = home.Path,
        });

        Assert.Equal("2", Assert.Single(facts).Fields["secret_fields_skipped"]);
        Assert.DoesNotContain(footprint.Snapshot(), e => e.Detail.Contains("SECRET", StringComparison.Ordinal));
    }

    [Fact]
    public void No_cloud_root_discloses_that_nothing_was_examined()
    {
        using var home = new TempDirectory();
        var footprint = new FootprintLog();
        CloudSyncCollector.Collect("test.module", new CollectionContext
        {
            TargetPath = home.Path,
            OutputDirectory = home.Path,
            Progress = new ProgressBroadcaster(),
            Footprint = footprint,
            SidecarBaseDirectory = home.Path,
            HomeDirectoryOverride = home.Path,
        });

        // "nothing to examine" must not read as "the synced content is here".
        Assert.Contains(footprint.Snapshot(), e =>
            e.Detail.Contains("no cloud-sync folder exists", StringComparison.Ordinal) &&
            e.Detail.Contains("NOT 'the synced content is present on this disk'", StringComparison.Ordinal));
    }
}
