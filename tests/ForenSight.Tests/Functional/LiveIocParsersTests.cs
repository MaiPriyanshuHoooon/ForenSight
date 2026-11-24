using System.Net;
using ForenSight.Core;
using ForenSight.Modules.Common;
using ForenSight.Modules.Crossplatform;
using ForenSight.Modules.Linux;
using ForenSight.Modules.MacOS;
using ForenSight.Modules.Windows;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Self-checks for Gateway #6 Live System Artifacts &amp; IoC Radar (docs/decisions/live-ioc.md,
/// Option C). macOS parsers are validated against output ACTUALLY CAPTURED on this dev Mac (see
/// inline comments citing the real command); Windows/Linux parsers are validated against
/// synthetic fixtures built to the documented struct/text layouts — "fixture-tested real code",
/// never a fabricated real Windows/Linux run (same discipline as FdeStateParsers, Gateway #5).
/// </summary>
public sealed class LiveIocParsersTests
{
    // ============================================================================================
    // macOS — validated against real captured `ps`/`lsof`/`netstat`/`arp` output on this dev Mac.
    // ============================================================================================

    [Fact]
    public void MacOs_ParsePsProcessLine_splits_pid_ppid_user_and_preserves_spaces_in_cmdline()
    {
        // Real `ps -axo pid=,ppid=,user=,command=` row (this Mac).
        var row = MacOsLiveIocParsers.ParsePsProcessLine("  354     1 root             /usr/libexec/UserEventAgent (System)");
        Assert.NotNull(row);
        Assert.Equal(354, row!.Value.Pid);
        Assert.Equal(1, row.Value.Ppid);
        Assert.Equal("root", row.Value.User);
        Assert.Equal("/usr/libexec/UserEventAgent (System)", row.Value.CommandLine);
    }

    [Fact]
    public void MacOs_ParsePsLstartLine_parses_space_padded_single_digit_day()
    {
        var result = MacOsLiveIocParsers.ParsePsLstartLine("    1 Sat Jun 13 07:05:25 2026    ");
        Assert.NotNull(result);
        Assert.Equal(1, result!.Value.Pid);
        Assert.NotNull(result.Value.StartUtc);
    }

    [Fact]
    public void MacOs_ParseLsofLine_extracts_proto_pid_local_remote_and_state_regardless_of_hex_device_width()
    {
        // Real `lsof -i -n -P` row (this Mac) — an ESTABLISHED IPv6 connection.
        const string line = "rapportd    637 priyanshu   18u  IPv6 0x80dae361b8d06266      0t0    TCP " +
                             "[fe80:b::10a2:19c3:7ded:cea0]:55514->[fe80:b::a4f6:e8ff:fe96:564]:49385 (ESTABLISHED)";
        var row = MacOsLiveIocParsers.ParseLsofLine(line);
        Assert.NotNull(row);
        Assert.Equal("TCP", row!.Value.Proto);
        Assert.Equal(637, row.Value.Pid);
        Assert.Equal("rapportd", row.Value.OwnerCommand);
        Assert.Equal("ESTABLISHED", row.Value.State);
        Assert.StartsWith("[fe80:b::10a2:19c3:7ded:cea0]:55514", row.Value.LocalAddress);
        Assert.StartsWith("[fe80:b::a4f6:e8ff:fe96:564]:49385", row.Value.RemoteAddress!);
    }

    [Fact]
    public void MacOs_ParseLsofLine_handles_a_LISTEN_row_with_no_remote_endpoint()
    {
        const string line = "ControlCe   706 priyanshu   10u  IPv4 0xa7aa4aefcb336175      0t0    TCP *:7000 (LISTEN)";
        var row = MacOsLiveIocParsers.ParseLsofLine(line);
        Assert.NotNull(row);
        Assert.Equal("*:7000", row!.Value.LocalAddress);
        Assert.Null(row.Value.RemoteAddress);
        Assert.Equal("LISTEN", row.Value.State);
    }

    [Fact]
    public void MacOs_ParseLsofLine_handles_a_UDP_row_with_no_state()
    {
        const string line = "identitys   661 priyanshu    7u  IPv4 0xd4335411635867f4      0t0    UDP *:*";
        var row = MacOsLiveIocParsers.ParseLsofLine(line);
        Assert.NotNull(row);
        Assert.Equal("UDP", row!.Value.Proto);
        Assert.Null(row.Value.State);
    }

    [Fact]
    public void MacOs_ParseLsofLine_returns_null_for_the_header_row()
    {
        const string header = "COMMAND     PID      USER   FD   TYPE             DEVICE SIZE/OFF   NODE NAME";
        Assert.Null(MacOsLiveIocParsers.ParseLsofLine(header));
    }

    [Fact]
    public void MacOs_ParseNetstatAnvLine_extracts_process_and_pid_from_the_truncated_process_column()
    {
        // Real `netstat -anv -p tcp` row (this Mac) — command name truncated by netstat itself.
        const string line = "tcp4       0      0  172.20.10.3.55976      151.101.105.91.443     ESTABLISHED         " +
                             "4144         2618  131072  131352 Brave Browser He:894    00102 00000008 0000000000c3286e 00000080 04000800      2      0 000000";
        var row = MacOsLiveIocParsers.ParseNetstatAnvLine(line);
        Assert.NotNull(row);
        Assert.Equal("TCP", row!.Value.Proto);
        Assert.Equal(894, row.Value.Pid);
        Assert.Equal("Brave Browser He", row.Value.OwnerCommand);
        Assert.Equal("ESTABLISHED", row.Value.State);
    }

    [Fact]
    public void MacOs_ParseArpLine_pairs_ip_with_mac_and_skips_incomplete_entries()
    {
        // Real `arp -an` rows (this Mac) — note the SINGLE-digit octet "5" (not "05") in the MAC.
        var resolved = MacOsLiveIocParsers.ParseArpLine("? (172.20.10.1) at a6:f6:e8:96:5:64 on en0 ifscope [ethernet]");
        Assert.NotNull(resolved);
        Assert.Equal("172.20.10.1", resolved!.Value.Ip);
        Assert.Equal("a6:f6:e8:96:05:64", resolved.Value.Mac); // zero-padded
        Assert.Equal("en0", resolved.Value.Interface);

        var incomplete = MacOsLiveIocParsers.ParseArpLine("? (169.254.169.254) at (incomplete) on en0 [ethernet]");
        Assert.NotNull(incomplete);
        Assert.Null(incomplete!.Value.Mac);
    }

    [Fact]
    public void MacOs_NormalizeMac_zero_pads_every_single_digit_octet()
    {
        Assert.Equal("01:00:5e:00:00:fb", MacOsLiveIocParsers.NormalizeMac("1:0:5e:0:0:fb"));
        Assert.Equal("aa:bb:cc:dd:ee:ff", MacOsLiveIocParsers.NormalizeMac("aa:bb:cc:dd:ee:ff"));
    }

    [Fact]
    public void MacOs_ParseFirewallGlobalState_matches_real_socketfilterfw_getglobalstate_output()
    {
        Assert.Equal("disabled", MacOsLiveIocParsers.ParseFirewallGlobalState("Firewall is disabled. (State = 0)"));
        Assert.Equal("enabled", MacOsLiveIocParsers.ParseFirewallGlobalState("Firewall is enabled. (State = 1)"));
        Assert.Null(MacOsLiveIocParsers.ParseFirewallGlobalState("unrecognised output"));
        Assert.Null(MacOsLiveIocParsers.ParseFirewallGlobalState(""));
    }

    [Fact]
    public void MacOs_ParseFirewallStealthMode_matches_real_socketfilterfw_getstealthmode_output()
    {
        Assert.Equal("off", MacOsLiveIocParsers.ParseFirewallStealthMode("Stealth mode is off."));
        Assert.Equal("on", MacOsLiveIocParsers.ParseFirewallStealthMode("Stealth mode is on."));
        Assert.Null(MacOsLiveIocParsers.ParseFirewallStealthMode("nothing relevant here"));
    }

    [Fact]
    public void MacOs_ParseFirewallBlockAll_matches_real_socketfilterfw_getblockall_output()
    {
        Assert.Equal("disabled", MacOsLiveIocParsers.ParseFirewallBlockAll("Block all DIRECTION is disabled."));
        Assert.Equal("enabled", MacOsLiveIocParsers.ParseFirewallBlockAll("Block all DIRECTION is enabled."));
        Assert.Null(MacOsLiveIocParsers.ParseFirewallBlockAll("nothing relevant here"));
    }

    [Fact]
    public void MacOs_ParseFirewallAllowSigned_extracts_builtin_and_downloaded_independently()
    {
        var both = MacOsLiveIocParsers.ParseFirewallAllowSigned(
            "Automatically allow built-in signed software to receive incoming connections? enabled\n" +
            "Automatically allow downloaded signed software to receive incoming connections? disabled\n");
        Assert.Equal("enabled", both.Builtin);
        Assert.Equal("disabled", both.Downloaded);

        var neither = MacOsLiveIocParsers.ParseFirewallAllowSigned("unrelated line\nanother unrelated line\n");
        Assert.Null(neither.Builtin);
        Assert.Null(neither.Downloaded);
    }

    [Fact]
    public void MacOs_ParseFirewallListApps_pairs_each_app_path_with_its_following_permission_line()
    {
        const string output =
            "1 : /Applications/Signal.app\n(Allow incoming connections)\n" +
            "2 : /System/Library/CoreServices/AirPlayXPCHelper\n(Block incoming connections)\n" +
            "3 : /Applications/NoPermissionLine.app\n";

        var rows = MacOsLiveIocParsers.ParseFirewallListApps(output);

        Assert.Equal(3, rows.Count);
        Assert.Equal("/Applications/Signal.app", rows[0].AppPath);
        Assert.Equal("Allow incoming connections", rows[0].Permission);
        Assert.Equal("/System/Library/CoreServices/AirPlayXPCHelper", rows[1].AppPath);
        Assert.Equal("Block incoming connections", rows[1].Permission);
        Assert.Equal("/Applications/NoPermissionLine.app", rows[2].AppPath);
        Assert.Null(rows[2].Permission);
    }

    [Fact]
    public void MacOs_ParseFirewallListApps_returns_empty_for_output_with_no_numbered_rows()
    {
        Assert.Empty(MacOsLiveIocParsers.ParseFirewallListApps(""));
        Assert.Empty(MacOsLiveIocParsers.ParseFirewallListApps("no colon here at all\nnot numbered: either\n"));
    }

    [Fact]
    public void MacOs_firewall_parsers_never_throw_on_hostile_or_pathological_input()
    {
        foreach (var pathological in new[]
        {
            "", "   ", new string('Z', 10_000),
            "State = 1 State = 0 both present is contradictory",
            "1 : \n(unterminated",
        })
        {
            _ = MacOsLiveIocParsers.ParseFirewallGlobalState(pathological);
            _ = MacOsLiveIocParsers.ParseFirewallStealthMode(pathological);
            _ = MacOsLiveIocParsers.ParseFirewallBlockAll(pathological);
            _ = MacOsLiveIocParsers.ParseFirewallAllowSigned(pathological);
            _ = MacOsLiveIocParsers.ParseFirewallListApps(pathological);
        }
    }

    [Fact]
    public void MacOs_socketfilterfw_binary_resolves_on_this_host()
    {
        if (!OperatingSystem.IsMacOS())
            return;
        Assert.True(File.Exists("/usr/libexec/ApplicationFirewall/socketfilterfw"),
            "the macOS Application Firewall CLI moved or was removed — CollectFirewallAsync's fixed path no longer resolves on this host, which means the collector is silently producing a legitimate-looking empty result instead of real facts.");
    }

    [Fact]
    public async Task MacOs_Firewall_RealHostRun_ProducesRealStateStealthAndBlockAll()
    {
        if (!OperatingSystem.IsMacOS())
            return;

        using var target = new TempDirectory();
        using var output = new TempDirectory();
        var footprint = new FootprintLog();
        var ctx = new CollectionContext
        {
            TargetPath = target.Path, OutputDirectory = output.Path,
            Progress = new ProgressBroadcaster(), Footprint = footprint, HostOs = HostOs.MacOS,
        };

        var facts = await MacOsLiveIocCollector.CollectAsync("macos.liveioc", ctx, CancellationToken.None);

        var firewallState = Assert.Single(facts, f => f.SubArtifact == "Firewall" && f.Fields.ContainsKey("state"));
        Assert.Contains(firewallState.Fields["state"], new[] { "enabled", "disabled" });
        Assert.Contains(firewallState.Fields["stealth_mode"], new[] { "on", "off" });
        Assert.Contains(firewallState.Fields["block_all"], new[] { "enabled", "disabled" });
    }

    [Fact]
    public async Task MacOs_Wifi_RealHostRun_FiresTheUnsupportedDisclosure_NotASilentEmptyResult()
    {
        if (!OperatingSystem.IsMacOS())
            return;

        using var target = new TempDirectory();
        using var output = new TempDirectory();
        var footprint = new FootprintLog();
        var ctx = new CollectionContext
        {
            TargetPath = target.Path, OutputDirectory = output.Path,
            Progress = new ProgressBroadcaster(), Footprint = footprint, HostOs = HostOs.MacOS,
        };

        var facts = await MacOsLiveIocCollector.CollectAsync("macos.liveioc", ctx, CancellationToken.None);

        Assert.DoesNotContain(facts, f => f.SubArtifact == "Wi-Fi Networks (Visible)");
        Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("not supported on this macOS version"));
    }

    // ============================================================================================
    // Windows — synthetic MIB_*TABLE_OWNER_PID / MIB_IPNETTABLE buffers, built to the documented
    // iphlpapi.h layout, never a real Windows run (fixture-tested, §6 Q6/Q7).
    // ============================================================================================

    [Fact]
    public void Windows_ParseTcpOwnerPidTable_round_trips_a_synthetic_established_row()
    {
        var buffer = BuildTcpTable(
            (state: 5u /* ESTABLISHED */, localIp: "10.0.0.5", localPort: 54321, remoteIp: "93.184.216.34", remotePort: 443, pid: 4242u));

        var rows = WindowsLiveIocParsers.ParseTcpOwnerPidTable(buffer);
        var row = Assert.Single(rows);
        Assert.Equal("10.0.0.5:54321", row.LocalAddress);
        Assert.Equal("93.184.216.34:443", row.RemoteAddress);
        Assert.Equal("ESTABLISHED", row.State);
        Assert.Equal(4242u, row.OwningPid);
    }

    [Fact]
    public void Windows_ParseTcpOwnerPidTable_maps_the_listen_state_code()
    {
        var buffer = BuildTcpTable((state: 2u /* LISTEN */, localIp: "0.0.0.0", localPort: 445, remoteIp: "0.0.0.0", remotePort: 0, pid: 4u));
        var row = Assert.Single(WindowsLiveIocParsers.ParseTcpOwnerPidTable(buffer));
        Assert.Equal("LISTEN", row.State);
    }

    [Fact]
    public void Windows_ParseTcpOwnerPidTable_tolerates_a_truncated_buffer_without_throwing()
    {
        var buffer = BuildTcpTable((state: 5u, localIp: "10.0.0.1", localPort: 1, remoteIp: "10.0.0.2", remotePort: 2, pid: 1u));
        var truncated = buffer[..(buffer.Length - 5)]; // chop the last row short
        var rows = WindowsLiveIocParsers.ParseTcpOwnerPidTable(truncated); // must not throw
        Assert.Empty(rows); // the one (only) row didn't fully fit
    }

    [Fact]
    public void Windows_ParseUdpOwnerPidTable_round_trips_a_synthetic_row()
    {
        var buffer = BuildUdpTable((localIp: "192.168.1.10", localPort: 5353, pid: 900u));
        var row = Assert.Single(WindowsLiveIocParsers.ParseUdpOwnerPidTable(buffer));
        Assert.Equal("192.168.1.10:5353", row.LocalAddress);
        Assert.Equal(900u, row.OwningPid);
    }

    [Fact]
    public void Windows_ParseIpNetTable_extracts_ip_mac_and_omits_a_zero_length_physaddr()
    {
        var buffer = BuildIpNetTable(
            (ip: "192.168.1.1", mac: new byte[] { 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF }, type: 3u),
            (ip: "192.168.1.2", mac: Array.Empty<byte>(), type: 2u)); // incomplete entry — physAddrLen 0

        var rows = WindowsLiveIocParsers.ParseIpNetTable(buffer);
        Assert.Equal(2, rows.Count);
        Assert.Equal("aa:bb:cc:dd:ee:ff", rows[0].Mac);
        Assert.Equal("dynamic", rows[0].Type switch { 3 => "dynamic", _ => "other" });
        Assert.Null(rows[1].Mac);
    }

    [Fact]
    public void Windows_ParseCsvLine_handles_quoted_fields_with_embedded_commas_and_escaped_quotes()
    {
        var fields = WindowsLiveIocParsers.ParseCsvLine("\"TaskName\",\"Next Run Time\",\"Status\"");
        Assert.Equal(new[] { "TaskName", "Next Run Time", "Status" }, fields);

        var withComma = WindowsLiveIocParsers.ParseCsvLine("\"\\Updater, Nightly\",\"C:\\bin\\\"\"quoted\"\"\\a.exe\",Ready");
        Assert.Equal(3, withComma.Count);
        Assert.Equal(@"\Updater, Nightly", withComma[0]);
        Assert.Contains("\"quoted\"", withComma[1]);
        Assert.Equal("Ready", withComma[2]);
    }

    // ---- Windows fixture builders (documented MIB_*_OWNER_PID / MIB_IPNETROW byte layouts) ----

    private static byte[] BuildTcpTable(params (uint state, string localIp, int localPort, string remoteIp, int remotePort, uint pid)[] rows)
    {
        var buffer = new byte[4 + rows.Length * 24];
        BitConverter.GetBytes((uint)rows.Length).CopyTo(buffer, 0);
        var offset = 4;
        foreach (var r in rows)
        {
            BitConverter.GetBytes(r.state).CopyTo(buffer, offset);
            IPAddress.Parse(r.localIp).GetAddressBytes().CopyTo(buffer, offset + 4);
            WritePort(buffer, offset + 8, r.localPort);
            IPAddress.Parse(r.remoteIp).GetAddressBytes().CopyTo(buffer, offset + 12);
            WritePort(buffer, offset + 16, r.remotePort);
            BitConverter.GetBytes(r.pid).CopyTo(buffer, offset + 20);
            offset += 24;
        }
        return buffer;
    }

    private static byte[] BuildUdpTable(params (string localIp, int localPort, uint pid)[] rows)
    {
        var buffer = new byte[4 + rows.Length * 12];
        BitConverter.GetBytes((uint)rows.Length).CopyTo(buffer, 0);
        var offset = 4;
        foreach (var r in rows)
        {
            IPAddress.Parse(r.localIp).GetAddressBytes().CopyTo(buffer, offset);
            WritePort(buffer, offset + 4, r.localPort);
            BitConverter.GetBytes(r.pid).CopyTo(buffer, offset + 8);
            offset += 12;
        }
        return buffer;
    }

    private static byte[] BuildIpNetTable(params (string ip, byte[] mac, uint type)[] rows)
    {
        var buffer = new byte[4 + rows.Length * 24];
        BitConverter.GetBytes((uint)rows.Length).CopyTo(buffer, 0);
        var offset = 4;
        foreach (var r in rows)
        {
            BitConverter.GetBytes(0u).CopyTo(buffer, offset);           // dwIndex (unused by our parser)
            BitConverter.GetBytes((uint)r.mac.Length).CopyTo(buffer, offset + 4); // dwPhysAddrLen
            r.mac.CopyTo(buffer, offset + 8);                            // bPhysAddr[8]
            IPAddress.Parse(r.ip).GetAddressBytes().CopyTo(buffer, offset + 16); // dwAddr
            BitConverter.GetBytes(r.type).CopyTo(buffer, offset + 20);   // dwType
            offset += 24;
        }
        return buffer;
    }

    /// <summary>Port stored big-endian in the low 16 bits of a little-endian DWORD — byte[0]=high, byte[1]=low.</summary>
    private static void WritePort(byte[] buffer, int offset, int port)
    {
        buffer[offset] = (byte)(port >> 8);
        buffer[offset + 1] = (byte)port;
    }

    [Fact]
    public void Windows_ParseWlanShowNetworks_pairs_each_bssid_with_its_owning_ssid_block()
    {
        const string output =
            "SSID 1 : HomeNetwork\n" +
            "    Network type            : Infrastructure\n" +
            "    Authentication          : WPA2-Personal\n" +
            "    Encryption               : CCMP\n" +
            "    BSSID 1                 : aa:bb:cc:dd:ee:ff\n" +
            "         Signal             : 78%\n" +
            "         Radio type         : 802.11ac\n" +
            "         Channel            : 6\n" +
            "    BSSID 2                 : 11:22:33:44:55:66\n" +
            "         Signal             : 40%\n" +
            "         Radio type         : 802.11n\n" +
            "         Channel            : 6\n" +
            "SSID 2 : CoffeeShopWiFi\n" +
            "    Authentication          : Open\n" +
            "    Encryption               : None\n" +
            "    BSSID 1                 : 77:88:99:aa:bb:cc\n" +
            "         Signal             : 55%\n" +
            "         Radio type         : 802.11ax\n" +
            "         Channel            : 11\n";

        var rows = WindowsLiveIocParsers.ParseWlanShowNetworks(output);

        Assert.Equal(3, rows.Count);
        Assert.Equal("HomeNetwork", rows[0].Ssid);
        Assert.Equal("aa:bb:cc:dd:ee:ff", rows[0].Bssid);
        Assert.Equal("WPA2-Personal", rows[0].Authentication);
        Assert.Equal("78%", rows[0].Signal);
        Assert.Equal("HomeNetwork", rows[1].Ssid);
        Assert.Equal("11:22:33:44:55:66", rows[1].Bssid);
        Assert.Equal("CoffeeShopWiFi", rows[2].Ssid);
        Assert.Equal("77:88:99:aa:bb:cc", rows[2].Bssid);
        Assert.Equal("Open", rows[2].Authentication);
    }

    [Fact]
    public void Windows_ParseWlanShowNetworks_returns_empty_when_no_adapter_or_networks_present()
    {
        Assert.Empty(WindowsLiveIocParsers.ParseWlanShowNetworks("There is 0 network currently visible.\n"));
        Assert.Empty(WindowsLiveIocParsers.ParseWlanShowNetworks(""));
    }

    [Fact]
    public void Windows_ParseAdvFirewallShowAllProfiles_splits_each_profile_block()
    {
        const string output =
            "Domain Profile Settings:\n" +
            "----------------------------------------------------------------------\n" +
            "State                                 ON\n" +
            "Firewall Policy                       BlockInbound,AllowOutbound\n" +
            "\n" +
            "Private Profile Settings:\n" +
            "----------------------------------------------------------------------\n" +
            "State                                 OFF\n" +
            "Firewall Policy                       AllowInbound,AllowOutbound\n" +
            "\n" +
            "Public Profile Settings:\n" +
            "----------------------------------------------------------------------\n" +
            "State                                 ON\n" +
            "Firewall Policy                       BlockInbound,BlockOutbound\n";

        var rows = WindowsLiveIocParsers.ParseAdvFirewallShowAllProfiles(output);

        Assert.Equal(3, rows.Count);
        Assert.Equal("Domain", rows[0].Profile);
        Assert.Equal("ON", rows[0].State);
        Assert.Equal("BlockInbound,AllowOutbound", rows[0].Policy);
        Assert.Equal("Private", rows[1].Profile);
        Assert.Equal("OFF", rows[1].State);
        Assert.Equal("Public", rows[2].Profile);
        Assert.Equal("ON", rows[2].State);
        Assert.Equal("BlockInbound,BlockOutbound", rows[2].Policy);
    }

    [Fact]
    public void Windows_ParseAdvFirewallShowAllProfiles_returns_empty_for_unrecognised_output()
    {
        Assert.Empty(WindowsLiveIocParsers.ParseAdvFirewallShowAllProfiles(""));
        Assert.Empty(WindowsLiveIocParsers.ParseAdvFirewallShowAllProfiles("access is denied\n"));
    }

    [Fact]
    public void Windows_wifi_and_firewall_parsers_never_throw_on_hostile_or_pathological_input()
    {
        foreach (var pathological in new[]
        {
            "", "   ", new string('Q', 10_000),
            "SSID 1 : \nBSSID 1 : not-a-real-mac\n",
            "Domain Profile Settings:\nState\nFirewall Policy\n",
        })
        {
            _ = WindowsLiveIocParsers.ParseWlanShowNetworks(pathological);
            _ = WindowsLiveIocParsers.ParseAdvFirewallShowAllProfiles(pathological);
        }
    }

    [Theory]
    [InlineData("0", "Boot")]
    [InlineData("1", "System")]
    [InlineData("2", "Automatic")]
    [InlineData("3", "Manual")]
    [InlineData("4", "Disabled")]
    [InlineData("9", "9")]
    [InlineData(null, null)]
    public void Windows_DecodeServiceStartType_maps_the_documented_registry_start_codes(string? raw, string? expected)
    {
        Assert.Equal(expected, WindowsLiveIocParsers.DecodeServiceStartType(raw));
    }

    [Theory]
    [InlineData(@"C:\Windows\System32\svchost.exe -k netsvcs", @"C:\Windows\System32\svchost.exe")]
    [InlineData(@"""C:\Program Files\App\app.exe"" -flag value", @"C:\Program Files\App\app.exe")]
    [InlineData(@"C:\NoExeExtensionHere", @"C:\NoExeExtensionHere")]
    public void Windows_ExtractServiceExecutablePath_isolates_the_leading_executable_token(string imagePath, string expected)
    {
        Assert.Equal(expected, WindowsLiveIocParsers.ExtractServiceExecutablePath(imagePath));
    }

    [Fact]
    public void Windows_IsUnquotedServicePathWithSpaces_flags_the_classic_service_path_hijack_shape()
    {
        Assert.True(WindowsLiveIocParsers.IsUnquotedServicePathWithSpaces(@"C:\Program Files\App\app.exe -k svc"));
        Assert.False(WindowsLiveIocParsers.IsUnquotedServicePathWithSpaces(@"""C:\Program Files\App\app.exe"" -k svc"));
        Assert.False(WindowsLiveIocParsers.IsUnquotedServicePathWithSpaces(@"C:\NoSpacesHere\app.exe"));
    }

    [Fact]
    public void Windows_IsOutsideSystemDirs_flags_a_path_outside_the_supplied_system_directories()
    {
        var systemDirs = new[] { @"C:\Windows", @"C:\Program Files", @"C:\Program Files (x86)" };

        Assert.False(WindowsLiveIocParsers.IsOutsideSystemDirs(@"C:\Windows\System32\svchost.exe", systemDirs));
        Assert.True(WindowsLiveIocParsers.IsOutsideSystemDirs(@"C:\Users\Public\evil.exe", systemDirs));
        Assert.Null(WindowsLiveIocParsers.IsOutsideSystemDirs(@"C:\Anything\app.exe", Array.Empty<string>()));
    }

    [Fact]
    public void Windows_IsOutsideSystemDirs_requires_a_path_separator_boundary_not_a_bare_string_prefix()
    {
        var systemDirs = new[] { @"C:\Windows", @"C:\Program Files", @"C:\Program Files (x86)" };

        Assert.True(WindowsLiveIocParsers.IsOutsideSystemDirs(@"C:\WindowsTemp\evil.exe", systemDirs));
        Assert.True(WindowsLiveIocParsers.IsOutsideSystemDirs(@"C:\Program Files Common\evil.exe", systemDirs));
        Assert.False(WindowsLiveIocParsers.IsOutsideSystemDirs(@"C:\Windows", systemDirs));
    }

    [Theory]
    [InlineData(@"\SystemRoot\System32\drivers\afd.sys", @"C:\Windows\System32\drivers\afd.sys")]
    [InlineData(@"\??\C:\Windows\System32\drivers\afd.sys", @"C:\Windows\System32\drivers\afd.sys")]
    [InlineData(@"system32\DRIVERS\vgauth.sys", @"C:\Windows\system32\DRIVERS\vgauth.sys")]
    [InlineData(@"%SystemRoot%\System32\svchost.exe", @"C:\Windows\System32\svchost.exe")]
    [InlineData(@"C:\Users\Public\evil.exe", @"C:\Users\Public\evil.exe")]
    [InlineData(@"\\server\share\svc.exe", @"\\server\share\svc.exe")]
    public void Windows_ExpandServiceImageRoot_resolves_the_registry_driver_path_forms_against_SystemRoot(
        string imagePath, string expected)
    {
        Assert.Equal(expected, WindowsLiveIocParsers.ExpandServiceImageRoot(imagePath, @"C:\Windows"));
    }

    [Fact]
    public void Windows_kernel_driver_service_paths_are_not_reported_as_outside_the_system_dirs()
    {
        var systemDirs = new[] { @"C:\Windows", @"C:\Program Files", @"C:\Program Files (x86)" };

        foreach (var imagePath in new[]
        {
            @"\SystemRoot\System32\drivers\afd.sys",
            @"system32\DRIVERS\vgauth.sys",
            @"\??\C:\Windows\System32\drivers\tcpip.sys",
        })
        {
            var exe = WindowsLiveIocParsers.ExtractServiceExecutablePath(imagePath);
            var expanded = WindowsLiveIocParsers.ExpandServiceImageRoot(exe, @"C:\Windows");
            Assert.False(WindowsLiveIocParsers.IsOutsideSystemDirs(expanded, systemDirs),
                $"'{imagePath}' is a normal Windows driver — reporting it as outside the system directories fabricates a suspicious finding on every driver service on the host.");
        }
    }

    // ============================================================================================
    // Linux — synthetic /proc text fixtures, built to the documented /proc/net/{tcp,arp} and
    // /proc/<pid>/stat layouts, never a real Linux run (fixture-tested, §6 Q6/Q7).
    // ============================================================================================

    [Fact]
    public void Linux_ParseHexAddressPort_decodes_the_reversed_word_ipv4_encoding()
    {
        // "0100007F:0050" is the real /proc/net/tcp encoding of 127.0.0.1:80 (kernel quirk: each
        // 4-byte group is a little-endian word, port is plain big-endian hex).
        Assert.Equal("127.0.0.1:80", LinuxLiveIocParsers.ParseHexAddressPort("0100007F:0050"));
        Assert.Equal("192.168.1.1:8080", LinuxLiveIocParsers.ParseHexAddressPort("0101A8C0:1F90"));
    }

    [Fact]
    public void Linux_ParseProcNetLine_extracts_local_remote_state_uid_and_inode_for_tcp()
    {
        // Real-shaped /proc/net/tcp row (127.0.0.1:80 listening).
        const string line = "   0: 0100007F:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345 1 0000000000000000 100 0 0 10 0";
        var row = LinuxLiveIocParsers.ParseProcNetLine(line, hasState: true);
        Assert.NotNull(row);
        Assert.Equal("127.0.0.1:80", row!.Value.LocalAddress);
        Assert.Equal("LISTEN", row.Value.State);
        Assert.Equal(12345, row.Value.Inode);
        Assert.Equal("0", row.Value.Uid);
    }

    [Fact]
    public void Linux_ParseProcNetLine_returns_null_for_the_header_row()
    {
        const string header = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode";
        Assert.Null(LinuxLiveIocParsers.ParseProcNetLine(header, hasState: true));
    }

    [Fact]
    public void Linux_ParseProcNetLine_udp_row_has_no_state()
    {
        const string line = "  100: 00000000:14E9 00000000:0000 07 00000000:00000000 00:00000000 00000000  1000        0 54321 2 0000000000000000 0";
        var row = LinuxLiveIocParsers.ParseProcNetLine(line, hasState: false);
        Assert.NotNull(row);
        Assert.Null(row!.Value.State);
        Assert.Equal(54321, row.Value.Inode);
    }

    [Fact]
    public void Linux_ParseArpLine_pairs_ip_mac_device_and_treats_all_zero_mac_as_unresolved()
    {
        const string header = "IP address       HW type     Flags       HW address            Mask     Device";
        Assert.Null(LinuxLiveIocParsers.ParseArpLine(header));

        var resolved = LinuxLiveIocParsers.ParseArpLine("192.168.1.1      0x1         0x2         aa:bb:cc:dd:ee:ff     *        eth0");
        Assert.NotNull(resolved);
        Assert.Equal("192.168.1.1", resolved!.Value.Ip);
        Assert.Equal("aa:bb:cc:dd:ee:ff", resolved.Value.Mac);
        Assert.Equal("eth0", resolved.Value.Device);

        var incomplete = LinuxLiveIocParsers.ParseArpLine("192.168.1.9      0x1         0x0         00:00:00:00:00:00     *        eth0");
        Assert.NotNull(incomplete);
        Assert.Null(incomplete!.Value.Mac);
    }

    [Fact]
    public void Linux_ParseStat_handles_a_process_name_containing_spaces_and_parens()
    {
        // comm = "(my (weird) app)" — the classic reason naive whitespace-splitting of /proc/stat
        // is wrong; parsing must anchor on the LAST ')'.
        var fields = new string[42];
        Array.Fill(fields, "0");
        fields[0] = "1"; // state (index0 in postParen array corresponds to field3=state)
        fields[1] = "999"; // ppid
        fields[19] = "123456"; // starttime
        var postParen = string.Join(' ', fields);
        var content = $"4321 (my (weird) app) {postParen}";

        var row = LinuxLiveIocParsers.ParseStat(content);
        Assert.NotNull(row);
        Assert.Equal(4321, row!.Value.Pid);
        Assert.Equal(999, row.Value.Ppid);
        Assert.Equal(123456, row.Value.StartTimeTicks);
    }

    [Fact]
    public void Linux_ParseStat_returns_null_on_malformed_input_never_throws()
    {
        Assert.Null(LinuxLiveIocParsers.ParseStat(""));
        Assert.Null(LinuxLiveIocParsers.ParseStat("not a stat line"));
        Assert.Null(LinuxLiveIocParsers.ParseStat("123 (short)"));
    }

    [Fact]
    public void Linux_ParseStatusUid_extracts_the_real_uid_field()
    {
        const string status = "Name:\tbash\nState:\tS (sleeping)\nPPid:\t100\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\n";
        Assert.Equal("1000", LinuxLiveIocParsers.ParseStatusUid(status));
    }

    [Fact]
    public void Linux_ParsePasswd_maps_uid_to_username()
    {
        var map = LinuxLiveIocParsers.ParsePasswd(new[]
        {
            "root:x:0:0:root:/root:/bin/bash",
            "alice:x:1000:1000:Alice:/home/alice:/bin/zsh",
            "malformed-line-no-colons",
        });
        Assert.Equal("root", map["0"]);
        Assert.Equal("alice", map["1000"]);
    }

    [Fact]
    public void Linux_ParseCmdline_splits_nul_separated_argv()
    {
        var raw = System.Text.Encoding.UTF8.GetBytes("/usr/bin/python3\0-m\0http.server\0");
        Assert.Equal("/usr/bin/python3 -m http.server", LinuxLiveIocParsers.ParseCmdline(raw));
        Assert.Null(LinuxLiveIocParsers.ParseCmdline(Array.Empty<byte>()));
    }

    [Fact]
    public void Linux_ParseNmcliWifiListLine_unescapes_colon_within_the_bssid_field()
    {
        var row = LinuxLiveIocParsers.ParseNmcliWifiListLine(
            @"HomeWiFi:AA\:BB\:CC\:DD\:EE\:FF:78:WPA2:6:2437 MHz");

        Assert.NotNull(row);
        Assert.Equal("HomeWiFi", row!.Value.Ssid);
        Assert.Equal("AA:BB:CC:DD:EE:FF", row.Value.Bssid);
        Assert.Equal("78", row.Value.Signal);
        Assert.Equal("WPA2", row.Value.Security);
        Assert.Equal("6", row.Value.Channel);
        Assert.Equal("2437 MHz", row.Value.Freq);
    }

    [Fact]
    public void Linux_ParseNmcliWifiListLine_treats_an_empty_leading_field_as_a_hidden_ssid()
    {
        var row = LinuxLiveIocParsers.ParseNmcliWifiListLine(@":11\:22\:33\:44\:55\:66:40::11:2462 MHz");

        Assert.NotNull(row);
        Assert.Null(row!.Value.Ssid);
        Assert.Equal("11:22:33:44:55:66", row.Value.Bssid);
        Assert.Null(row.Value.Security);
    }

    [Fact]
    public void Linux_ParseNmcliWifiListLine_returns_null_for_a_malformed_short_line()
    {
        Assert.Null(LinuxLiveIocParsers.ParseNmcliWifiListLine(""));
        Assert.Null(LinuxLiveIocParsers.ParseNmcliWifiListLine("too:few:fields"));
    }

    [Fact]
    public void Linux_ParseIwDevInterfaceName_extracts_the_first_interface_name()
    {
        const string output = "phy#0\n\tInterface wlan0\n\t\tifindex 3\n\t\ttype managed\n";
        Assert.Equal("wlan0", LinuxLiveIocParsers.ParseIwDevInterfaceName(output));
        Assert.Null(LinuxLiveIocParsers.ParseIwDevInterfaceName("no interface here\n"));
    }

    [Fact]
    public void Linux_ParseIwScan_splits_each_bss_block_and_pairs_it_with_ssid_freq_and_signal()
    {
        const string output =
            "BSS aa:bb:cc:dd:ee:ff(on wlan0)\n" +
            "\tfreq: 2412\n" +
            "\tsignal: -45.00 dBm\n" +
            "\tSSID: TestNet\n" +
            "BSS 11:22:33:44:55:66(on wlan0) -- associated\n" +
            "\tfreq: 5180\n" +
            "\tsignal: -60.00 dBm\n" +
            "\tSSID: OtherNet\n";

        var rows = LinuxLiveIocParsers.ParseIwScan(output);

        Assert.Equal(2, rows.Count);
        Assert.Equal("aa:bb:cc:dd:ee:ff", rows[0].Bssid);
        Assert.Equal("2412", rows[0].Freq);
        Assert.Equal("-45.00 dBm", rows[0].SignalDbm);
        Assert.Equal("TestNet", rows[0].Ssid);
        Assert.Equal("11:22:33:44:55:66", rows[1].Bssid);
        Assert.Equal("OtherNet", rows[1].Ssid);
    }

    [Fact]
    public void Linux_ParseUfwStatus_extracts_active_or_inactive()
    {
        Assert.Equal("active", LinuxLiveIocParsers.ParseUfwStatus("Status: active\nTo    Action    From\n"));
        Assert.Equal("inactive", LinuxLiveIocParsers.ParseUfwStatus("Status: inactive\n"));
        Assert.Null(LinuxLiveIocParsers.ParseUfwStatus("unrelated output\n"));
    }

    [Fact]
    public void Linux_ParseIptablesChainPolicies_maps_each_builtin_chain_to_its_default_policy()
    {
        const string output =
            "Chain INPUT (policy ACCEPT)\n" +
            "target     prot opt source               destination\n" +
            "\n" +
            "Chain FORWARD (policy DROP)\n" +
            "\n" +
            "Chain OUTPUT (policy ACCEPT)\n";

        var policies = LinuxLiveIocParsers.ParseIptablesChainPolicies(output);

        Assert.Equal(3, policies.Count);
        Assert.Equal("ACCEPT", policies["INPUT"]);
        Assert.Equal("DROP", policies["FORWARD"]);
        Assert.Equal("ACCEPT", policies["OUTPUT"]);
    }

    [Fact]
    public void Linux_ParseIptablesChainPolicies_returns_empty_for_output_with_no_chain_lines()
    {
        Assert.Empty(LinuxLiveIocParsers.ParseIptablesChainPolicies(""));
        Assert.Empty(LinuxLiveIocParsers.ParseIptablesChainPolicies("iptables: command not found\n"));
    }

    [Fact]
    public void Linux_wifi_and_firewall_parsers_never_throw_on_hostile_or_pathological_input()
    {
        foreach (var pathological in new[]
        {
            "", "   ", new string('W', 10_000),
            "BSS \n\tfreq: \n\tsignal: not-a-number\n",
            "Chain (policy )\n",
        })
        {
            _ = LinuxLiveIocParsers.ParseNmcliWifiListLine(pathological);
            _ = LinuxLiveIocParsers.ParseIwDevInterfaceName(pathological);
            _ = LinuxLiveIocParsers.ParseIwScan(pathological);
            _ = LinuxLiveIocParsers.ParseUfwStatus(pathological);
            _ = LinuxLiveIocParsers.ParseIptablesChainPolicies(pathological);
        }
    }

    // ============================================================================================
    // Shared common/ helpers (OuiLookup, BinaryIntegrityScan) — OS-agnostic, exercised directly.
    // ============================================================================================

    [Fact]
    public void OuiLookup_resolves_a_loaded_prefix_and_omits_an_absent_one_without_throwing()
    {
        using var sidecar = new TempDirectory();
        var ouiDir = Path.Combine(sidecar.Path, "oui");
        Directory.CreateDirectory(ouiDir);
        File.WriteAllText(Path.Combine(ouiDir, "oui.csv"), "AA:BB:CC,Acme Corp\n# comment\n\nDDEEFF,Widget Inc\n");

        var footprint = new FootprintLog();
        var ctx = new CollectionContext
        {
            TargetPath = "/unused", OutputDirectory = "/unused",
            Progress = new ProgressBroadcaster(), Footprint = footprint, SidecarBaseDirectory = sidecar.Path,
        };

        var table = OuiLookup.Load("crossplatform.liveioc", ctx);
        Assert.Equal("Acme Corp", OuiLookup.Resolve(table, "aa:bb:cc:11:22:33"));
        Assert.Equal("Widget Inc", OuiLookup.Resolve(table, "dd:ee:ff:00:00:01")); // bare-hex prefix form
        Assert.Null(OuiLookup.Resolve(table, "11:22:33:44:55:66"));
        Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("Loaded the manufacturer lookup table"));
    }

    [Fact]
    public void OuiLookup_returns_empty_table_and_never_throws_when_sidecar_absent()
    {
        using var sidecar = new TempDirectory(); // no oui/ subfolder at all
        var ctx = new CollectionContext
        {
            TargetPath = "/unused", OutputDirectory = "/unused",
            Progress = new ProgressBroadcaster(), Footprint = new FootprintLog(), SidecarBaseDirectory = sidecar.Path,
        };
        var table = OuiLookup.Load("crossplatform.liveioc", ctx);
        Assert.Empty(table);
        Assert.Null(OuiLookup.Resolve(table, "aa:bb:cc:dd:ee:ff"));
    }

    [Fact]
    public void BinaryIntegrityScan_detects_known_magics_and_double_extensions()
    {
        using var dir = new TempDirectory();
        var elf = Path.Combine(dir.Path, "a.out");
        File.WriteAllBytes(elf, new byte[] { 0x7F, (byte)'E', (byte)'L', (byte)'F', 1, 1, 1, 0 });
        Assert.Equal("ELF", BinaryIntegrityScan.ReadMagic(elf).Format);

        var pe = Path.Combine(dir.Path, "invoice.pdf.exe");
        File.WriteAllBytes(pe, new byte[] { 0x4D, 0x5A, 0x90, 0x00 });
        Assert.Equal("PE (MZ)", BinaryIntegrityScan.ReadMagic(pe).Format);
        Assert.True(BinaryIntegrityScan.HasDoubleExtension("invoice.pdf.exe"));
        Assert.False(BinaryIntegrityScan.HasDoubleExtension("readme.txt"));

        var unknown = Path.Combine(dir.Path, "data.bin");
        File.WriteAllBytes(unknown, new byte[] { 0x01, 0x02, 0x03 });
        Assert.Null(BinaryIntegrityScan.ReadMagic(unknown).Format);

        var missing = Path.Combine(dir.Path, "does-not-exist");
        Assert.False(BinaryIntegrityScan.ReadMagic(missing).Readable);
    }

    // ============================================================================================
    // ExternalIpProbe refactor-safety (extracted OUT of MacOsMetricsCollector into common/ —
    // docs/decisions/live-ioc.md §0.2 row 3, "reuse the same egress mechanism/footprint wording
    // instead of a second implementation"). Never asserts a specific online/offline OUTCOME (that
    // would depend on this machine's live network state); asserts the CONTRACT that survives the
    // extraction regardless of which branch actually runs: never throws, and discloses exactly one
    // footprint entry whose wording matches the branch actually taken. Opts IN explicitly since
    // net-1 — the default is now no egress at all, covered by ExternalIpProbeTests.
    // ============================================================================================

    [Fact]
    public async Task ExternalIpProbe_never_throws_and_discloses_exactly_one_consistent_footprint_entry()
    {
        var footprint = new FootprintLog();
        var ctx = new CollectionContext
        {
            TargetPath = "/unused", OutputDirectory = "/unused",
            Progress = new ProgressBroadcaster(), Footprint = footprint, SidecarBaseDirectory = "/unused",
            ExternalIpOptIn = true,
        };

        string? ip = null;
        var ex = await Record.ExceptionAsync(async () =>
            ip = await ExternalIpProbe.TryGetAsync("crossplatform.liveioc", "External IP", ctx, CancellationToken.None));
        Assert.Null(ex);

        var entries = footprint.Snapshot().Where(e => e.Detail.StartsWith("The external IP lookup", StringComparison.Ordinal)).ToList();
        var entry = Assert.Single(entries);
        if (ip is null)
            Assert.True(entry.Detail.Contains("skipped") || entry.Detail.Contains("failed"),
                $"null result must disclose skip-or-failure, got: {entry.Detail}");
        else
            Assert.Contains("succeeded", entry.Detail);
    }

    // ============================================================================================
    // EncryptionScan.Sanitize — the control-char/ANSI-escape defense applied to every hostile
    // target-derived string (process cmdline/user/owner_command, persistence targets, shell-
    // profile snippets) before it lands in a Fact field or a footprint Detail line. Never tested
    // directly before this round despite being load-bearing across every liveioc collector.
    // ============================================================================================

    [Fact]
    public void Sanitize_strips_every_control_character_including_ansi_escape_and_embedded_newlines()
    {
        // ESC (0x1B) starts an ANSI escape sequence — stripping just the ESC byte defuses it,
        // since char.IsControl(0x1B) is true. \n and \t are also control chars (footprint-log-line
        // and report-table-row corruption vectors from a hostile process name/cmdline).
        const string hostile = "evil[31mRED[0m\nname\twith\rcontrolbytes";
        var sanitized = EncryptionScan.Sanitize(hostile);

        Assert.DoesNotContain(sanitized, char.IsControl);
        Assert.Contains('�', sanitized); // replacement char present where control bytes were
        // Ordinary characters survive untouched.
        Assert.Contains("evil", sanitized);
        Assert.Contains("RED", sanitized);
        Assert.Contains("name", sanitized);
        Assert.Contains("with", sanitized);
        Assert.Contains("control", sanitized);
        Assert.Contains("bytes", sanitized);
    }

    [Fact]
    public void Sanitize_never_throws_on_null_or_empty_and_leaves_plain_text_untouched()
    {
        Assert.Equal("", EncryptionScan.Sanitize(null));
        Assert.Equal("", EncryptionScan.Sanitize(""));
        Assert.Equal("/usr/bin/plain-tool --flag value", EncryptionScan.Sanitize("/usr/bin/plain-tool --flag value"));
    }

    // ============================================================================================
    // Hostile-input hardening: a poisoned process table / lsof / netstat / arp / schtasks-CSV row
    // (control chars, embedded newlines mid-field, oversized fields, truncated/garbage tokens)
    // must parse safely — return null/empty for that row, never throw and never corrupt the
    // parse of surrounding rows. Every OS parser is exercised directly (pure functions, no process
    // spawn needed) since the collectors themselves can't be fed a fabricated process table.
    // ============================================================================================

    [Fact]
    public void MacOs_parsers_never_throw_on_hostile_or_pathological_input()
    {
        var hostileCmdline = "  1234     1 root             /bin/evil[31m --flag \"" + new string('A', 5000) + "\"";
        var row = MacOsLiveIocParsers.ParsePsProcessLine(hostileCmdline);
        Assert.NotNull(row); // parses structurally; the control-char stripping is Sanitize's job downstream
        Assert.Equal(1234, row!.Value.Pid);

        // An embedded newline mid-record just becomes two lines once split on '\n' upstream — the
        // parser itself must tolerate whatever partial garbage rides in on either half.
        foreach (var line in hostileCmdline.Split('\n'))
            _ = MacOsLiveIocParsers.ParsePsProcessLine(line); // must not throw

        foreach (var pathological in new[]
        {
            "", "   ", "not a valid ps row at all", " ",
            "COMMAND     PID      USER   FD   TYPE             DEVICE SIZE/OFF   NODE NAME",
            new string('X', 10_000),
        })
        {
            _ = MacOsLiveIocParsers.ParsePsProcessLine(pathological);
            _ = MacOsLiveIocParsers.ParseLsofLine(pathological);
            _ = MacOsLiveIocParsers.ParseNetstatAnvLine(pathological);
            _ = MacOsLiveIocParsers.ParseArpLine(pathological);
            _ = MacOsLiveIocParsers.ParsePsLstartLine(pathological); // must not throw
        }
    }

    [Fact]
    public void Windows_ParseCsvLine_never_throws_on_hostile_or_pathological_input()
    {
        foreach (var pathological in new[]
        {
            "", "   ", " ", "\"unterminated quote with no close",
            "\"" + new string('A', 20_000) + "\"", "a,b,\"c\"\"d\"\"e\",f\ng,h", ",,,,,",
        })
            _ = WindowsLiveIocParsers.ParseCsvLine(pathological); // must not throw
    }

    [Fact]
    public void Linux_parsers_never_throw_on_hostile_or_pathological_input()
    {
        foreach (var pathological in new[]
        {
            "", "   ", " ", new string('F', 10_000),
            "not: a: valid: proc: net: line: at: all: really: not",
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
        })
        {
            _ = LinuxLiveIocParsers.ParseProcNetLine(pathological, hasState: true);
            _ = LinuxLiveIocParsers.ParseProcNetLine(pathological, hasState: false);
            _ = LinuxLiveIocParsers.ParseArpLine(pathological);
            _ = LinuxLiveIocParsers.ParseStat(pathological); // must not throw
        }

        // /proc/<pid>/cmdline: hostile NUL-heavy / oversized argv must never throw.
        _ = LinuxLiveIocParsers.ParseCmdline(new byte[] { 0, 0, 0, 0 });
        _ = LinuxLiveIocParsers.ParseCmdline(System.Text.Encoding.UTF8.GetBytes(new string('\0', 5000) + "tail"));
    }

    // ============================================================================================
    // Module-level runtime OS gating (mirrors the EncryptionDetectionModule gating precedent).
    // ============================================================================================

    [Fact]
    public async Task LiveIocModule_returns_empty_on_an_unsupported_host_and_never_throws()
    {
        using var target = new TempDirectory();
        using var output = new TempDirectory();
        using var sidecar = new TempDirectory();
        var module = new LiveIocModule();

        var unsupported = await module.CollectAsync(Context(target, output, sidecar, HostOs.Unknown), CancellationToken.None);
        Assert.Empty(unsupported);
    }

    [Fact]
    public async Task LiveIocModule_never_throws_when_forced_to_a_foreign_or_native_host_os()
    {
        using var target = new TempDirectory();
        using var output = new TempDirectory();
        using var sidecar = new TempDirectory();
        var module = new LiveIocModule();

        // Forced-Windows: off Windows the real-host gate short-circuits to empty, proving the CA1416 guard restructuring didn't break OS gating; ON Windows the collector legitimately runs and returns facts, so only the never-throws half holds.
        var forcedWindows = await module.CollectAsync(Context(target, output, sidecar, HostOs.Windows), CancellationToken.None);
        if (OperatingSystem.IsWindows())
            Assert.NotNull(forcedWindows);
        else
            Assert.Empty(forcedWindows);

        // Forced-Linux-on-Mac: real /proc reads will all fail/return nothing on this host, but the
        // module must degrade cleanly (empty or near-empty), never throw.
        var forcedLinux = await module.CollectAsync(Context(target, output, sidecar, HostOs.Linux), CancellationToken.None);
        Assert.NotNull(forcedLinux);
    }

    [Fact]
    public async Task LiveIocModule_real_macos_run_produces_process_and_network_facts_with_no_severity()
    {
        using var target = new TempDirectory();
        using var output = new TempDirectory();
        using var sidecar = new TempDirectory();
        var module = new LiveIocModule();

        var facts = await module.CollectAsync(Context(target, output, sidecar, HostOsDetector.Current), CancellationToken.None);

        if (HostOsDetector.Current != HostOs.MacOS)
            return; // this assertion only makes sense on the real hardware-verified OS

        Assert.Contains(facts, f => f.SubArtifact == "Process Snapshot");
        // §0.1: collectors NEVER set severity — every fact from this module must carry Severity=null.
        Assert.All(facts, f => Assert.Null(f.Severity));
        Assert.All(facts, f => Assert.Equal(FactClassification.SystemContextMetric, f.Classification));
    }

    // ---- helpers -----------------------------------------------------------------------------

    private static CollectionContext Context(TempDirectory target, TempDirectory output, TempDirectory sidecar, HostOs os) =>
        new()
        {
            TargetPath = target.Path,
            OutputDirectory = output.Path,
            Progress = new ProgressBroadcaster(),
            Footprint = new FootprintLog(),
            SidecarBaseDirectory = sidecar.Path,
            HostOs = os,
        };
}
