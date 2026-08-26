using ForenSight.Core;
using ForenSight.Modules.Common;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Intelligence for the three categories where "installed" is nearly meaningless on its own:
/// container tools, Tor, and VPN clients. Fixtures are synthetic config files — never real case data.
/// </summary>
public sealed class AntiForensicsTorVpnTests
{
    private static (IReadOnlyList<Fact> Facts, FootprintLog Footprint) Run(
        Func<string, CollectionContext, IReadOnlyList<Fact>> collect, Action<string> seed)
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
            return (collect("test.module", context), footprint);
        }
        finally { Environment.SetEnvironmentVariable("HOME", previous); }
    }

    private static string Seed(string home, string relative, string name, string content)
    {
        var directory = Path.Combine(home, relative.Replace('/', Path.DirectorySeparatorChar));
        Directory.CreateDirectory(directory);
        var path = Path.Combine(directory, name);
        File.WriteAllText(path, content);
        return path;
    }

    // ---- VeraCrypt history: the seizure-scope finding ----

    [Fact]
    public void Container_history_flags_a_volume_whose_media_is_not_attached()
    {
        if (!OperatingSystem.IsMacOS())
            return;

        var (facts, _) = Run(AntiForensicsCollector.Collect, home =>
            Seed(home, "Library/Application Support/VeraCrypt", "History.xml",
                """
                <?xml version="1.0" encoding="utf-8"?>
                <VeraCrypt><history>
                  <volume>/Volumes/NOT-ATTACHED-USB/archive.hc</volume>
                </history></VeraCrypt>
                """));

        var fact = Assert.Single(facts);
        Assert.Equal("/Volumes/NOT-ATTACHED-USB/archive.hc", fact.Fields["volume_path"]);
        // The whole point: a recorded container on media that is not here is a device to go find.
        Assert.Equal("False", fact.Fields["currently_present"]);
        Assert.Equal("recent volume history", fact.Fields["list_kind"]);
    }

    [Fact]
    public void Pinned_favourites_are_distinguished_from_mere_recent_history()
    {
        if (!OperatingSystem.IsMacOS())
            return;

        var (facts, _) = Run(AntiForensicsCollector.Collect, home =>
            Seed(home, "Library/Application Support/VeraCrypt", "Favorite Volumes.xml",
                """
                <?xml version="1.0" encoding="utf-8"?>
                <VeraCrypt><favorites>
                  <volume mountpoint="/Volumes/Vault" readonly="0">/Volumes/USB/archive.hc</volume>
                </favorites></VeraCrypt>
                """));

        var fact = Assert.Single(facts);
        Assert.Equal("pinned favourite volumes", fact.Fields["list_kind"]);
        Assert.Equal("/Volumes/Vault", fact.Fields["mount_point"]);
    }

    [Fact]
    public void No_history_discloses_that_the_list_is_user_clearable()
    {
        var (_, footprint) = Run(AntiForensicsCollector.Collect, _ => { });
        var entry = Assert.Single(footprint.Snapshot(),
            e => e.Detail.Contains("no VeraCrypt/TrueCrypt volume history", StringComparison.Ordinal));
        Assert.Contains("NOT 'no container was ever mounted'", entry.Detail);
        Assert.Contains("user-clearable", entry.Detail);
    }

    // ---- wiper configuration ----

    [Fact]
    public void Wiper_config_calls_out_free_space_overwrite_and_labels_the_timestamp_honestly()
    {
        if (!OperatingSystem.IsMacOS())
            return;

        var (facts, _) = Run(AntiForensicsCollector.Collect, home =>
            Seed(home, "Library/Application Support/BleachBit", "bleachbit.ini",
                "[bleachbit]\nshred = True\n[tree]\nsystem.free_disk_space = True\nfirefox.history = True\n"));

        var fact = Assert.Single(facts);
        Assert.Equal("True", fact.Fields["free_space_overwrite_enabled"]);
        Assert.Equal("True", fact.Fields["secure_shred_enabled"]);
        // A config mtime is not a run record, and the fact must not let anyone read it as one.
        Assert.Contains("PROXY", fact.Fields["timestamp_meaning"]!);
        Assert.Contains("NOT a record that a wipe ran", fact.Fields["timestamp_meaning"]!);
    }

    // ---- Tor ----

    [Fact]
    public void Tor_state_yields_self_recorded_last_use_and_bridge_configuration()
    {
        if (!OperatingSystem.IsMacOS())
            return;

        var (facts, _) = Run(TorStateCollector.Collect, home =>
        {
            Seed(home, "Library/Application Support/TorBrowser-Data/Tor", "state",
                "TorVersion Tor 0.4.8.12\nLastWritten 2026-08-20 14:32:11\n");
            Seed(home, "Library/Application Support/TorBrowser-Data/Tor", "torrc",
                "UseBridges 1\nBridge obfs4 192.0.2.44:9001 FINGERPRINT cert=x\nBridge snowflake 192.0.2.99:443 FP2\n");
        });

        var fact = Assert.Single(facts);
        // Tor writes this itself, so it dates execution rather than a file copy.
        Assert.Equal("2026-08-20 14:32:11", fact.Fields["tor_last_written"]);
        Assert.Equal("Tor 0.4.8.12", fact.Fields["tor_version"]);
        // Bridges are never a default — configuring one is deliberate censorship evasion.
        Assert.Equal("True", fact.Fields["uses_bridges"]);
        Assert.Equal("2", fact.Fields["bridge_count"]);
        Assert.Equal("obfs4, snowflake", fact.Fields["bridge_transports"]);
    }

    [Fact]
    public void No_tor_directory_discloses_that_portable_installs_leave_nothing_here()
    {
        var (_, footprint) = Run(TorStateCollector.Collect, _ => { });
        var entry = Assert.Single(footprint.Snapshot(),
            e => e.Detail.Contains("no Tor data directory", StringComparison.Ordinal));
        Assert.Contains("NOT 'Tor was never used'", entry.Detail);
    }

    // ---- VPN: the security-critical one ----

    [Fact]
    public void Vpn_records_the_endpoint_and_provider_but_never_the_private_key()
    {
        if (!OperatingSystem.IsMacOS())
            return;

        const string sentinel = "SENTINEL-PRIVATE-KEY-MUST-NOT-LEAK";
        var (facts, footprint) = Run(VpnConfigCollector.Collect, home =>
            Seed(home, "Library/Application Support/WireGuard", "proton-nl.conf",
                $"[Interface]\nPrivateKey = {sentinel}\nDNS = 10.2.0.1\n" +
                "[Peer]\nPublicKey = xY7pQm3RvKd8=\nEndpoint = nl-free-42.protonvpn.net:51820\n"));

        var fact = Assert.Single(facts);
        Assert.Equal("WireGuard", fact.Fields["vpn_type"]);
        Assert.Equal("nl-free-42.protonvpn.net:51820", fact.Fields["endpoints"]);
        // The provider a production order is addressed to.
        Assert.Equal("protonvpn.net", fact.Fields["provider_hint"]);
        Assert.Equal("xY7pQm3RvKd8=", fact.Fields["peer_public_key"]);

        // The secret must appear in NO emitted field and in NO footprint entry.
        Assert.DoesNotContain(fact.Fields.Values, v => v is not null && v.Contains(sentinel, StringComparison.Ordinal));
        Assert.DoesNotContain(footprint.Snapshot(), e => e.Detail.Contains(sentinel, StringComparison.Ordinal));
        Assert.Equal("1", fact.Fields["secret_fields_skipped"]);
    }

    [Fact]
    public void An_openvpn_profile_yields_the_remote_and_counts_its_skipped_secrets()
    {
        if (!OperatingSystem.IsMacOS())
            return;

        var (facts, _) = Run(VpnConfigCollector.Collect, home =>
            Seed(home, "Library/Application Support/Tunnelblick/Configurations", "mullvad-se.ovpn",
                "client\nproto udp\nremote se-mma-001.mullvad.net 1301\nauth-user-pass creds.txt\n"));

        var fact = Assert.Single(facts);
        Assert.Equal("OpenVPN", fact.Fields["vpn_type"]);
        Assert.Equal("mullvad.net", fact.Fields["provider_hint"]);
        Assert.Equal("1", fact.Fields["secret_fields_skipped"]);
    }

    [Fact]
    public void A_bare_ip_endpoint_yields_no_provider_hint_rather_than_a_guess()
    {
        if (!OperatingSystem.IsMacOS())
            return;

        // Resolving it would be a network egress from the target; asserting a provider we cannot
        // confirm would be worse than saying nothing.
        var (facts, _) = Run(VpnConfigCollector.Collect, home =>
            Seed(home, "Library/Application Support/OpenVPN", "direct.ovpn",
                "client\nremote 198.51.100.7 1194\n"));

        Assert.Null(Assert.Single(facts).Fields["provider_hint"]);
    }
}
