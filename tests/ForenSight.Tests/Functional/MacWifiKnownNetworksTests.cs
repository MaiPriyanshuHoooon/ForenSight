using System.Text;
using ForenSight.Modules.MacOS;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// The macOS known-networks reader. The fixture is transcribed from REAL
/// /Library/Preferences/com.apple.wifi.known-networks.plist output captured on a Sonoma+ host
/// (2026-08-24) — same keys, same nesting, same value types — because a collector written against a
/// guessed schema returns empty on every host while every test still passes.
/// </summary>
public class MacWifiKnownNetworksTests
{
    private static string B64(string s) => Convert.ToBase64String(Encoding.UTF8.GetBytes(s));
    private static string Hex(string s) => Convert.ToHexString(Encoding.UTF8.GetBytes(s)).ToLowerInvariant();

    private static string Fixture() => $"""
        <?xml version="1.0" encoding="UTF-8"?>
        <plist version="1.0">
        <dict>
          <key>wifi.network.ssid.915</key>
          <dict>
            <key>__OSSpecific__</key>
            <dict>
              <key>ChannelHistory</key>
              <array>
                <dict><key>Channel</key><integer>7</integer><key>Timestamp</key><date>2022-03-21T11:45:41Z</date></dict>
                <dict><key>Channel</key><integer>11</integer><key>Timestamp</key><date>2022-04-13T11:14:06Z</date></dict>
                <dict><key>Channel</key><integer>7</integer><key>Timestamp</key><date>2022-04-14T11:14:06Z</date></dict>
              </array>
              <key>CollocatedGroup</key><array/>
              <key>TemporarilyDisabled</key><false/>
            </dict>
            <key>AddedAt</key><date>2021-12-24T06:53:02Z</date>
            <key>AddReason</key><string>WiFi Menu</string>
            <key>Hidden</key><false/>
            <key>JoinedBySystemAt</key><date>2022-04-13T11:14:06Z</date>
            <key>JoinedByUserAt</key><date>2021-12-24T06:53:02Z</date>
            <key>SSID</key><data>{B64("915")}</data>
            <key>SupportedSecurityTypes</key><string>WPA/WPA2 Personal</string>
          </dict>
          <key>wifi.network.ssid.Annob_5G</key>
          <dict>
            <key>__OSSpecific__</key>
            <dict>
              <key>CollocatedGroup</key>
              <array>
                <string>wifi.ssid.{Hex("Realme 2 Pro")}</string>
                <string>wifi.ssid.{Hex("LIBRARY")}</string>
                <string>not-a-collocated-entry</string>
                <string>wifi.ssid.zzzz</string>
              </array>
              <key>TemporarilyDisabled</key><true/>
            </dict>
            <key>AddedAt</key><date>2024-01-02T03:04:05Z</date>
            <key>JoinedByUserAt</key><date>2026-05-05T05:05:05Z</date>
            <key>JoinedBySystemAt</key><date>2025-01-01T00:00:00Z</date>
            <key>Hidden</key><true/>
            <key>SSID</key><data>{B64("Annob_5G")}</data>
          </dict>
          <key>wifi.network.ssid.my.dotted.net</key>
          <dict>
            <key>SSID</key><data>{B64("my.dotted.net")}</data>
            <key>AddedAt</key><date>2020-06-01T00:00:00Z</date>
          </dict>
          <key>wifi.network.ssid.SyncedLate</key>
          <dict>
            <key>SSID</key><data>{B64("SyncedLate")}</data>
            <key>AddedAt</key><date>2026-08-01T00:00:00Z</date>
            <key>JoinedBySystemAt</key><date>2022-04-13T11:14:06Z</date>
            <key>JoinedByUserAt</key><date>2022-01-01T00:00:00Z</date>
          </dict>
        </dict>
        </plist>
        """;

    private static IReadOnlyDictionary<string, MacWifiKnownNetworks.WifiHistory> Read()
    {
        var path = Path.Combine(Path.GetTempPath(), $"forensight-wifi-{Guid.NewGuid():N}.plist");
        File.WriteAllText(path, Fixture());
        try { return MacWifiKnownNetworks.Read(path); }
        finally { File.Delete(path); }
    }

    [Fact]
    public void Reads_added_and_last_connected_from_the_real_key_names()
    {
        var net = Read()["915"];
        Assert.Equal(new DateTimeOffset(2021, 12, 24, 6, 53, 2, TimeSpan.Zero), net.AddedToThisMacUtc);
        Assert.Equal(new DateTimeOffset(2022, 4, 13, 11, 14, 6, TimeSpan.Zero), net.AutoJoinedUtc);
        Assert.Equal(new DateTimeOffset(2021, 12, 24, 6, 53, 2, TimeSpan.Zero), net.UserJoinedUtc);
        // Last connected is the later of the two join routes, whichever it was.
        Assert.Equal(net.AutoJoinedUtc, net.LastConnectedUtc);
        Assert.Equal("auto-joined by system", net.ConnectMode);
        Assert.Equal("WPA/WPA2 Personal", net.SecurityType);
        Assert.Equal("WiFi Menu", net.AddReason);
        Assert.False(net.Hidden);
        Assert.False(net.AutoJoinDisabled);
    }

    [Fact]
    public void A_later_user_join_reads_as_a_user_join_not_an_auto_join()
    {
        var net = Read()["Annob_5G"];
        Assert.Equal(new DateTimeOffset(2026, 5, 5, 5, 5, 5, TimeSpan.Zero), net.LastConnectedUtc);
        Assert.Equal("joined by user", net.ConnectMode);
        Assert.True(net.Hidden);
        Assert.True(net.AutoJoinDisabled);
    }

    [Fact]
    public void Collocated_networks_are_hex_decoded_and_junk_entries_are_dropped()
    {
        // These name the other networks in range at the same place — the location signal that
        // survives Apple no longer storing the AP's BSSID.
        Assert.Equal(new[] { "Realme 2 Pro", "LIBRARY" }, Read()["Annob_5G"].CollocatedSsids);
    }

    [Fact]
    public void Channels_are_deduplicated_but_the_observation_count_is_not()
    {
        var net = Read()["915"];
        Assert.Equal(new[] { 7, 11 }, net.Channels);
        // Three ChannelHistory entries, two distinct channels — the raw count is the activity signal
        // and must not be collapsed away with the duplicates.
        Assert.Equal(3, net.ChannelObservations);
    }

    [Fact]
    public void First_connected_can_never_post_date_last_connected()
    {
        // The regression this pins: 12 of 64 networks on a real host reported a first connection AFTER
        // their last connection, because AddedAt was being used as the first-connection time. Both
        // ends now come from the join timestamps, so the inversion is unrepresentable.
        foreach (var net in Read().Values)
            if (net.EarliestConnectedUtc is { } first && net.LastConnectedUtc is { } last)
                Assert.True(first <= last, $"{net.Ssid}: first {first:o} is after last {last:o}");
    }

    [Fact]
    public void First_connected_is_the_earlier_join_by_either_route()
    {
        var net = Read()["Annob_5G"];
        Assert.Equal(new DateTimeOffset(2025, 1, 1, 0, 0, 0, TimeSpan.Zero), net.EarliestConnectedUtc); // system join
        Assert.Equal(new DateTimeOffset(2026, 5, 5, 5, 5, 5, TimeSpan.Zero), net.LastConnectedUtc);     // later user join
    }

    [Fact]
    public void First_seen_is_the_earliest_signal_and_never_post_dates_last_connected()
    {
        // first_seen_utc = min(AddedAt, earliest retained join). For every network it must stay <=
        // last_connected, even a Cloud-Sync'd one whose AddedAt lands years after the origin device's
        // joins — otherwise the report prints "first seen" AFTER "last connected", which reads as a bug.
        foreach (var net in Read().Values)
            if (net.FirstSeenUtc is { } first && net.LastConnectedUtc is { } last)
                Assert.True(first <= last, $"{net.Ssid}: first_seen {first:o} is after last {last:o}");

        var nets = Read();
        // SyncedLate: AddedAt 2026-08 is AFTER both joins, so the min must fall back to the earliest
        // join (2022-01), NOT AddedAt — proving the inversion is designed out.
        Assert.Equal(new DateTimeOffset(2022, 1, 1, 0, 0, 0, TimeSpan.Zero), nets["SyncedLate"].FirstSeenUtc);
        // Annob_5G: AddedAt 2024-01 is earlier than the earliest join (2025-01), so AddedAt is used —
        // the "known since" signal a long-lived network carries.
        Assert.Equal(nets["Annob_5G"].AddedToThisMacUtc, nets["Annob_5G"].FirstSeenUtc);
    }

    [Fact]
    public void AddedAt_is_surfaced_as_an_add_time_and_may_post_date_the_last_join()
    {
        // Real host: a Cloud-Sync'd network carries the ORIGINATING device's join timestamps next to
        // an AddedAt from when it landed here — 3.1 years later in the worst measured case. Labelling
        // it "first connected" would tell an examiner the person was there on the wrong date.
        var net = Read()["Annob_5G"];
        Assert.Equal(new DateTimeOffset(2024, 1, 2, 3, 4, 5, TimeSpan.Zero), net.AddedToThisMacUtc);
        Assert.True(net.AddedToThisMacUtc < net.LastConnectedUtc);
    }

    [Fact]
    public void Every_key_in_the_store_is_inventoried_for_disclosure()
    {
        Read();
        // Makes "macOS does not store a BSSID / a connection count" checkable against the real schema.
        Assert.Contains("JoinedBySystemAt", MacWifiKnownNetworks.LastSeenKeys);
        Assert.Contains("__OSSpecific__.CollocatedGroup", MacWifiKnownNetworks.LastSeenKeys);
        Assert.DoesNotContain("BSSIDList", MacWifiKnownNetworks.LastSeenKeys);
    }

    [Fact]
    public void An_ssid_containing_a_dot_comes_from_the_ssid_bytes_not_the_ambiguous_key()
    {
        var networks = Read();
        Assert.True(networks.ContainsKey("my.dotted.net"));
        Assert.Equal("my.dotted.net", networks["my.dotted.net"].Ssid);
    }

    [Fact]
    public void Bssid_is_left_empty_rather_than_synthesised_when_the_store_has_none()
    {
        // Current macOS does not retain the access point's hardware address here. Reporting anything
        // in this column would be an invented fact — and this one would be used to place a person.
        Assert.All(Read().Values, n => Assert.Null(n.Bssid));
    }

    [Fact]
    public void A_missing_store_is_an_empty_map_not_a_throw()
    {
        Assert.Empty(MacWifiKnownNetworks.Read(Path.Combine(Path.GetTempPath(), $"absent-{Guid.NewGuid():N}.plist")));
    }
}
