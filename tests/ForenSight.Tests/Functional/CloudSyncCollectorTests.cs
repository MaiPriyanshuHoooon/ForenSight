using System.Text;
using ForenSight.Core;
using ForenSight.Modules.Common;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Cloud-Sync intelligence: whose account, and how much of the synced tree is not actually on
/// this disk. Fixtures are synthetic config files — never real case data.
/// </summary>
public sealed class CloudSyncCollectorTests
{
    private static (IReadOnlyList<Fact> Facts, FootprintLog Footprint) Run(Action<string> seed)
    {
        using var home = new TempDirectory();
        seed(home.Path);
        var footprint = new FootprintLog();
        var context = new CollectionContext
        {
            TargetPath = home.Path,
            OutputDirectory = home.Path,
            Progress = new ProgressBroadcaster(),
            Footprint = footprint,
            SidecarBaseDirectory = home.Path,
        };

        var previous = Environment.GetEnvironmentVariable("HOME");
        try
        {
            Environment.SetEnvironmentVariable("HOME", home.Path);
            return (CloudSyncCollector.Collect("test.module", context), footprint);
        }
        finally { Environment.SetEnvironmentVariable("HOME", previous); }
    }

    /// <summary>
    /// TRIPWIRE for the hand-computed macOS `struct stat` layout. st_flags is read at offset 116,
    /// which is only correct if the whole 144-byte layout is — and a wrong offset would report
    /// every file as present on disk, which looks exactly like a legitimately clean result. Reading
    /// st_size back at offset 96 proves the layout without needing a kernel-set SF_DATALESS file.
    /// </summary>
    [Fact]
    public void Darwin_stat_struct_offsets_still_match_the_real_kernel_layout()
    {
        if (!OperatingSystem.IsMacOS())
            return;

        using var directory = new TempDirectory();
        var path = Path.Combine(directory.Path, "sized.bin");
        var payload = new byte[7919]; // a distinctive, non-round length
        File.WriteAllBytes(path, payload);

        Assert.True(CloudSyncCollector.TryGetDarwinFlags(path, out var flags, out var size),
            "stat() failed on a file that exists — the P/Invoke itself is broken.");
        Assert.Equal(payload.Length, size);
        // A freshly written local file must NOT carry the cloud-only bit.
        Assert.Equal(0u, flags & 0x4000_0000u);
    }

    [Fact]
    public void Stat_on_a_missing_path_returns_false_rather_than_throwing()
    {
        if (!OperatingSystem.IsMacOS())
            return;
        Assert.False(CloudSyncCollector.TryGetDarwinFlags("/definitely/not/here/xyzzy", out _, out _));
    }

    [Fact]
    public void Recovers_the_apple_id_from_the_icloud_accounts_plist()
    {
        var (facts, _) = Run(home =>
        {
            var preferences = Path.Combine(home, "Library", "Preferences");
            Directory.CreateDirectory(preferences);
            File.WriteAllText(Path.Combine(preferences, "MobileMeAccounts.plist"), """
                <?xml version="1.0" encoding="UTF-8"?>
                <plist version="1.0"><dict><key>Accounts</key><array><dict>
                  <key>AccountID</key><string>suspect@example.com</string>
                  <key>AccountDSID</key><string>123456789</string>
                  <key>DisplayName</key><string>Test Suspect</string>
                  <key>Services</key><array><dict>
                    <key>Name</key><string>CLOUDDOCS</string><key>status</key><string>active</string>
                  </dict></array>
                </dict></array></dict></plist>
                """, Encoding.UTF8);
        });

        var fact = Assert.Single(facts, f => f.Fields["provider"] == "iCloud");
        // The identifier a preservation request is addressed to.
        Assert.Equal("suspect@example.com", fact.Fields["account_id"]);
        Assert.Equal("123456789", fact.Fields["account_dsid"]);
        Assert.Equal("CLOUDDOCS", fact.Fields["active_services"]);
    }

    [Fact]
    public void Recovers_the_dropbox_host_id_and_local_path()
    {
        var (facts, _) = Run(home =>
        {
            Directory.CreateDirectory(Path.Combine(home, ".dropbox"));
            File.WriteAllText(Path.Combine(home, ".dropbox", "info.json"),
                """{"personal": {"path": "/Users/x/Dropbox", "host": 25138073281, "is_team": false, "subscription_type": "Basic"}}""");
        });

        var fact = Assert.Single(facts, f => f.Fields["provider"] == "Dropbox");
        Assert.Equal("25138073281", fact.Fields["account_host_id"]);
        Assert.Equal("personal", fact.Fields["account_type"]);
        Assert.Equal("/Users/x/Dropbox", fact.Fields["local_path"]);
    }

    [Fact]
    public void An_installed_but_signed_out_onedrive_is_reported_as_unbound_not_omitted()
    {
        // Omitting it would read as "OneDrive was not installed", which is a different finding.
        var (facts, _) = Run(home =>
        {
            var profile = Path.Combine(home, "Library", "Application Support", "OneDrive", "settings", "Personal");
            Directory.CreateDirectory(profile);
            File.WriteAllText(Path.Combine(profile, "global.ini"), "cid = \nIsCleanShutdown = true\n");
        });

        var fact = Assert.Single(facts, f => f.Fields["provider"] == "OneDrive");
        Assert.Null(fact.Fields["account_cid"]);
        Assert.Equal("False", fact.Fields["account_bound"]);
        Assert.Contains("signed out", fact.Fields["note"]!);
    }

    [Fact]
    public void A_malformed_config_is_skipped_and_disclosed_not_thrown()
    {
        var (facts, footprint) = Run(home =>
        {
            Directory.CreateDirectory(Path.Combine(home, ".dropbox"));
            File.WriteAllText(Path.Combine(home, ".dropbox", "info.json"), "{ this is not json");
        });

        Assert.DoesNotContain(facts, f => f.Fields["provider"] == "Dropbox");
        Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("info.json' not read", StringComparison.Ordinal));
    }

    [Fact]
    public void No_client_config_discloses_that_this_is_not_evidence_of_no_cloud_use()
    {
        var (facts, footprint) = Run(_ => { });
        Assert.Empty(facts);
        var entry = Assert.Single(footprint.Snapshot(),
            e => e.Detail.Contains("no cloud-client account configuration", StringComparison.Ordinal));
        Assert.Contains("NOT 'no cloud storage in use'", entry.Detail);
    }
}
